#!/usr/bin/env python3
"""Recover a single-peer Cloudflare WARP interface on Linux."""

import argparse
import fcntl
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


INGRESS = 'engage.cloudflareclient.com'
CONSUMER_NET = ipaddress.ip_network('162.159.192.0/23')
SEED_ADDRESSES = (
    '162.159.192.1',
    '162.159.192.2',
    '162.159.192.3',
    '162.159.193.1',
    '162.159.193.2',
    '162.159.193.3',
)
PORTS = (2408, 1701, 4500, 500)
TRACE_URL = 'https://www.cloudflare.com/cdn-cgi/trace'
GOOGLE_URL = 'https://www.google.com/generate_204'
GOOGLE_BODY_URL = 'https://www.google.com/'
MIN_GOOGLE_BODY_BYTES = 32768  # catches zombie warp tunnels stuck at low throughput
GEMINI_URL = 'https://gemini.google.com/'
GEMINI_REGION = re.compile(r',2,1,200,"([A-Z]{2,3})"')
RETRY_DELAY = 240
DEGRADED_RETRY_DELAY = 1800
REREGISTER_FAIL_THRESHOLD = 3
REREGISTER_COOLDOWN = 6 * 3600
MAX_REREGISTER_BACKUPS = 3
ENDPOINT_LINE = re.compile(r'^([ \t]*Endpoint[ \t]*=[ \t]*)([^\s#]+)(?=[ \t]*(?:#|$))', re.MULTILINE)
PRIVATE_KEY_LINE = re.compile(r'^([ \t]*PrivateKey[ \t]*=[ \t]*)([^\s#]+)(?=[ \t]*(?:#|$))', re.MULTILINE)
PUBLIC_KEY_LINE = re.compile(r'^([ \t]*PublicKey[ \t]*=[ \t]*)([^\s#]+)(?=[ \t]*(?:#|$))', re.MULTILINE)
ADDRESS_LINE = re.compile(r'^([ \t]*Address[ \t]*=[ \t]*)([^\r\n#]+)', re.MULTILINE)
ALLOWED_IPS_LINE = re.compile(r'^([ \t]*AllowedIPs[ \t]*=[ \t]*)([^\r\n#]+)', re.MULTILINE)
POSTUP_LINE = re.compile(r'^[ \t]*PostUp[ \t]*=[ \t]*(.+)$', re.MULTILINE)


def parse_ipv6_policy(config, interface):
    if not config.exists():
        return []
    text = config.read_text(encoding='utf-8').replace('%i', interface)
    iface = re.escape(interface)
    rule_re = re.compile(rf'\bip\s+-6\s+rule\s+(?:add|replace)\s+pref\s+(\d+)\s+oif\s+{iface}\s+lookup\s+(\d+)\b')
    pairs = []
    for match in POSTUP_LINE.finditer(text):
        for pref, table in rule_re.findall(match[1]):
            pair = (int(pref), int(table))
            if pair not in pairs:
                pairs.append(pair)
    return pairs


def ensure_ipv6_routing(interface, config):
    pairs = parse_ipv6_policy(config, interface)
    if not pairs:
        return False
    rules = subprocess.check_output(
        ['ip', '-6', 'rule', 'show'], text=True, timeout=3, env={**os.environ, 'LC_ALL': 'C'}
    )
    restored = False
    for pref, table in pairs:
        changed = False
        try:
            routes = subprocess.check_output(
                ['ip', '-6', 'route', 'show', 'table', str(table)],
                text=True, timeout=3, stderr=subprocess.PIPE, env={**os.environ, 'LC_ALL': 'C'},
            )
        except subprocess.CalledProcessError as exc:
            # iproute2 can signal a missing FIB with a nonzero exit instead of an empty dump.
            if 'FIB table does not exist' not in (exc.stderr or ''):
                raise
            routes = ''
        if not re.search(rf'^default\s+dev\s+{re.escape(interface)}(?=\s|$)', routes, re.MULTILINE):
            subprocess.run(
                ['ip', '-6', 'route', 'replace', 'default', 'dev', interface, 'table', str(table)],
                check=True,
                timeout=3,
                capture_output=True,
            )
            changed = True
        rule_pat = rf'^{pref}:\s+.*\boif\s+{re.escape(interface)}(?=\s|$).*\blookup\s+{table}\b'
        if not re.search(rule_pat, rules, re.MULTILINE):
            subprocess.run(
                ['ip', '-6', 'rule', 'add', 'pref', str(pref), 'oif', interface, 'lookup', str(table)],
                check=True,
                timeout=3,
                capture_output=True,
            )
            changed = True
        if changed:
            restored = True
            print(f'Restored IPv6 policy routing for {interface} (pref {pref}, table {table})')
    return restored


def ipv6_policy_ok(interface, config):
    pairs = parse_ipv6_policy(config, interface)
    if not pairs:
        return None
    env = {**os.environ, 'LC_ALL': 'C'}
    rules = subprocess.check_output(['ip', '-6', 'rule', 'show'], text=True, timeout=3, env=env)
    for pref, table in pairs:
        try:
            routes = subprocess.check_output(
                ['ip', '-6', 'route', 'show', 'table', str(table)],
                text=True, timeout=3, stderr=subprocess.PIPE, env=env,
            )
        except subprocess.CalledProcessError as exc:
            if 'FIB table does not exist' in (exc.stderr or ''):
                return False
            raise
        if not re.search(rf'^default\s+dev\s+{re.escape(interface)}(?=\s|$)', routes, re.MULTILINE):
            return False
        rule_pat = rf'^{pref}:\s+.*\boif\s+{re.escape(interface)}(?=\s|$).*\blookup\s+{table}\b'
        if not re.search(rule_pat, rules, re.MULTILINE):
            return False
    return True


def peer_state(interface):
    output = subprocess.check_output(['wg', 'show', interface, 'endpoints'], text=True, timeout=3)
    (record,) = output.splitlines()
    peer, endpoint = record.split()
    if endpoint == '(none)':
        raise ValueError('WARP peer has no current endpoint')
    return peer, endpoint


def set_endpoint(interface, peer, endpoint):
    subprocess.run(['wg', 'set', interface, 'peer', peer, 'endpoint', endpoint], check=True, timeout=3, capture_output=True)


def set_private_key(interface, private_key):
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', delete=False) as temp:
        try:
            os.fchmod(temp.fileno(), 0o600)
            temp.write(private_key.strip() + '\n')
            temp.flush()
            subprocess.run(['wg', 'set', interface, 'private-key', temp.name], check=True, timeout=3, capture_output=True)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def current_global_ipv6(interface):
    out = subprocess.check_output(
        ['ip', '-6', '-o', 'addr', 'show', 'dev', interface, 'scope', 'global'],
        text=True, timeout=3, env={**os.environ, 'LC_ALL': 'C'},
    )
    addrs = []
    for line in out.splitlines():
        match = re.search(r'\binet6\s+(\S+)', line)
        if match:
            addrs.append(match[1])
    return addrs


def replace_global_ipv6(interface, new_addrs):
    subprocess.run(['ip', '-6', 'addr', 'flush', 'dev', interface, 'scope', 'global'], check=True, timeout=3, capture_output=True)
    for addr in new_addrs:
        subprocess.run(['ip', '-6', 'addr', 'add', addr, 'dev', interface], check=True, timeout=3, capture_output=True)


def curl(url, *, interface=None, family=4, status_only=False, connect_timeout=7, max_time=12):
    args = [
        'curl', '--disable', '--silent', '--noproxy', '*', f'-{family}',
        '--connect-timeout', str(connect_timeout), '--max-time', str(max_time),
    ]
    if interface:
        args += ['--interface', f'if!{interface}']
    if status_only:
        args += ['--output', '/dev/null', '--write-out', '%{http_code}']
    else:
        args.append('--fail')
    result = subprocess.run([*args, url], capture_output=True, text=True, errors='replace', timeout=max_time + 3)
    return result.stdout if result.returncode == 0 else ''


def curl_with_status(url, *, interface=None, family=4, connect_timeout=7, max_time=12):
    marker = '\n__HTTP_CODE__:'
    args = [
        'curl', '--disable', '--silent', '--noproxy', '*', f'-{family}',
        '--connect-timeout', str(connect_timeout), '--max-time', str(max_time),
        '--write-out', f'{marker}%{{http_code}}',
    ]
    if interface:
        args += ['--interface', f'if!{interface}']
    result = subprocess.run([*args, url], capture_output=True, text=True, errors='replace', timeout=max_time + 3)
    body, sep, code = result.stdout.rpartition(marker)
    if result.returncode != 0 or not sep:
        return '', ''
    return body, code.strip()


def traffic_works(interface=None, family=4, *, connect_timeout=7, max_time=12):
    expected = {'warp=on', 'warp=plus'} if interface else {'warp=off'}
    trace = curl(TRACE_URL, interface=interface, family=family, connect_timeout=connect_timeout, max_time=max_time)
    if not (
        bool(expected.intersection(trace.splitlines()))
        and curl(
            GOOGLE_URL, interface=interface, family=family, status_only=True,
            connect_timeout=connect_timeout, max_time=max_time,
        ) == '204'
    ):
        return False
    if interface:
        body, code = curl_with_status(
            GOOGLE_BODY_URL, interface=interface, family=family,
            connect_timeout=min(connect_timeout, 4), max_time=min(max_time, 5),
        )
        if code != '200' or len(body) < MIN_GOOGLE_BODY_BYTES:
            return False
    return True


def gemini_probe(interface, family):
    body, code = curl_with_status(GEMINI_URL, interface=interface, family=family)
    match = GEMINI_REGION.search(body) if code == '200' else None
    return code, (match[1] if match else None)


def gemini_region(interface, family):
    marker = GEMINI_REGION.search(curl(GEMINI_URL, interface=interface, family=family))
    return marker[1] if marker else None


def healthy(interface, family, regions, dual_stack=False, *, connect_timeout=7, max_time=12):
    if dual_stack:
        if not (
            traffic_works(interface, 6, connect_timeout=connect_timeout, max_time=max_time)
            and traffic_works(interface, 4, connect_timeout=connect_timeout, max_time=max_time)
        ):
            return False
        probe_family = 6
    else:
        if not traffic_works(interface, family, connect_timeout=connect_timeout, max_time=max_time):
            return False
        probe_family = family
    return not regions or gemini_region(interface, probe_family) in regions


def candidates():
    try:
        answers = socket.getaddrinfo(INGRESS, None, socket.AF_INET, socket.SOCK_DGRAM)
    except socket.gaierror:
        answers = []
    addresses = [record[4][0] for record in answers if ipaddress.ip_address(record[4][0]) in CONSUMER_NET]
    unique_addresses = list(dict.fromkeys([*addresses, *SEED_ADDRESSES]))
    return [f'{address}:{port}' for address in unique_addresses[:6] for port in PORTS]


def write_atomic(path, content, mode=0o600, uid=None, gid=None):
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as temp:
        try:
            os.fchmod(temp.fileno(), mode)
            if uid is not None and gid is not None:
                os.fchown(temp.fileno(), uid, gid)
            temp.write(content)
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def persist_endpoint(path, endpoint):
    previous = path.read_text(encoding='utf-8')
    metadata = path.stat()
    updated, count = ENDPOINT_LINE.subn(lambda match: match[1] + endpoint, previous)
    if count != 1:
        raise ValueError('Expected exactly one Endpoint')
    write_atomic(path, updated, metadata.st_mode & 0o777, metadata.st_uid, metadata.st_gid)


def parse_wgcf_profile(text):
    priv = PRIVATE_KEY_LINE.search(text)
    pub = PUBLIC_KEY_LINE.search(text)
    addr = ADDRESS_LINE.search(text)
    if not (priv and pub and addr):
        raise ValueError('Incomplete wgcf profile')
    addresses = [part.strip() for part in addr[2].split(',') if part.strip()]
    v4 = [a for a in addresses if ':' not in a]
    v6 = [a for a in addresses if ':' in a]
    if not v4:
        raise ValueError('wgcf profile missing IPv4 address')
    return {
        'private_key': priv[2].strip(),
        'public_key': pub[2].strip(),
        'v4': v4,
        'v6': v6,
        'addresses': addresses,
    }


def apply_profile_to_config(previous, profile, endpoint, *, family=4, dual_stack=False):
    updated, count = PRIVATE_KEY_LINE.subn(lambda m: m[1] + profile['private_key'], previous, count=1)
    if count != 1:
        raise ValueError('Expected exactly one PrivateKey')
    updated, count = PUBLIC_KEY_LINE.subn(lambda m: m[1] + profile['public_key'], updated, count=1)
    if count != 1:
        raise ValueError('Expected exactly one PublicKey')
    updated, count = ENDPOINT_LINE.subn(lambda m: m[1] + endpoint, updated, count=1)
    if count != 1:
        raise ValueError('Expected exactly one Endpoint')
    addr_val = ', '.join(profile['addresses'])
    updated, count = ADDRESS_LINE.subn(lambda m: m[1] + addr_val, updated, count=1)
    if count != 1:
        raise ValueError('Expected exactly one Address')
    allowed_val = '0.0.0.0/0, ::/0' if (dual_stack and profile['v6']) else ('::/0' if family == 6 else '0.0.0.0/0')
    if ALLOWED_IPS_LINE.search(updated):
        updated = ALLOWED_IPS_LINE.sub(lambda m: m[1] + allowed_val, updated, count=1)
    return updated


def read_fail_count(path):
    try:
        return max(0, int(path.read_text(encoding='utf-8').strip()))
    except (OSError, ValueError):
        return 0


def write_fail_count(path, count):
    write_atomic(path, f'{count}\n', 0o600)


def find_wgcf():
    return shutil.which('wgcf') or ('/usr/local/bin/wgcf' if Path('/usr/local/bin/wgcf').is_file() else None)


def rotate_backups(state_dir, interface, keep=MAX_REREGISTER_BACKUPS):
    backups = sorted(state_dir.glob(f'{interface}.conf.pre-reregister.*.bak'))
    for stale in backups[:-keep]:
        stale.unlink(missing_ok=True)


def reregister_account(interface, config, state_dir, family=4, dual_stack=False):
    wgcf_bin = find_wgcf()
    if not wgcf_bin:
        print('wgcf binary not found; skipping auto-reregister', file=sys.stderr)
        return False
    previous_config = config.read_text(encoding='utf-8')
    metadata = config.stat()
    old_priv_match = PRIVATE_KEY_LINE.search(previous_config)
    if not old_priv_match:
        print('Could not parse old PrivateKey; skipping auto-reregister', file=sys.stderr)
        return False
    old_priv = old_priv_match[2].strip()
    old_peer, original = peer_state(interface)
    old_v6 = current_global_ipv6(interface) if (dual_stack or family == 6) else []

    reregister_marker = state_dir / f'{interface}.last-reregister'
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            subprocess.run([wgcf_bin, 'register', '--accept-tos'], cwd=tmp, check=True, timeout=30, capture_output=True)
            subprocess.run([wgcf_bin, 'generate'], cwd=tmp, check=True, timeout=30, capture_output=True)
            profile_text = (tmp / 'wgcf-profile.conf').read_text(encoding='utf-8')
            account_text = (tmp / 'wgcf-account.toml').read_text(encoding='utf-8')
            profile = parse_wgcf_profile(profile_text)
    except (subprocess.SubprocessError, OSError, ValueError) as exc:
        reregister_marker.touch()
        print(f'wgcf registration failed: {type(exc).__name__}', file=sys.stderr)
        return False

    if (dual_stack or family == 6) and not profile['v6']:
        reregister_marker.touch()
        print('New wgcf profile missing IPv6 address; keeping old account', file=sys.stderr)
        return False

    backup_path = state_dir / f'{interface}.conf.pre-reregister.{int(time.time())}.bak'
    write_atomic(backup_path, previous_config, 0o600)
    rotate_backups(state_dir, interface)

    applied = False
    new_peer = profile['public_key']
    try:
        set_private_key(interface, profile['private_key'])
        if new_peer != old_peer:
            subprocess.run(
                ['wg', 'set', interface, 'peer', old_peer, 'remove'],
                check=True, timeout=3, capture_output=True,
            )
            allowed = '0.0.0.0/0,::/0' if (dual_stack or family == 6) else '0.0.0.0/0'
            subprocess.run(
                ['wg', 'set', interface, 'peer', new_peer, 'allowed-ips', allowed, 'persistent-keepalive', '25',
                 'endpoint', original],
                check=True, timeout=3, capture_output=True,
            )
        if dual_stack or family == 6:
            replace_global_ipv6(interface, profile['v6'])
            ensure_ipv6_routing(interface, config)

        search_endpoints = list(dict.fromkeys([original, *candidates()]))
        for endpoint in search_endpoints:
            set_endpoint(interface, new_peer, endpoint)
            if not healthy(interface, family, (), dual_stack=dual_stack, connect_timeout=4, max_time=7):
                continue
            current = peer_state(interface)
            if current == (new_peer, endpoint):
                updated_config = apply_profile_to_config(
                    previous_config, profile, endpoint, family=family, dual_stack=dual_stack,
                )
                write_atomic(config, updated_config, metadata.st_mode & 0o777, metadata.st_uid, metadata.st_gid)
                account_name = 'wgcf-account.toml' if interface == 'warp' else f'wgcf-account-{interface}.toml'
                account_path = config.parent / account_name
                write_atomic(account_path, account_text, 0o600, metadata.st_uid, metadata.st_gid)
                reregister_marker.touch()
                applied = True
                print(f'WARP account re-registered on {interface}: endpoint {endpoint} (backup {backup_path.name})')
                return True
    finally:
        if not applied:
            reregister_marker.touch()
            set_private_key(interface, old_priv)
            if new_peer != old_peer:
                subprocess.run(
                    ['wg', 'set', interface, 'peer', new_peer, 'remove'],
                    check=False, timeout=3, capture_output=True,
                )
                allowed = '0.0.0.0/0,::/0' if (dual_stack or family == 6) else '0.0.0.0/0'
                subprocess.run(
                    ['wg', 'set', interface, 'peer', old_peer, 'allowed-ips', allowed, 'persistent-keepalive', '25',
                     'endpoint', original],
                    check=False, timeout=3, capture_output=True,
                )
            else:
                set_endpoint(interface, old_peer, original)
            if dual_stack or family == 6:
                restore_v6 = old_v6
                if not restore_v6:
                    try:
                        restore_v6 = parse_wgcf_profile(previous_config)['v6']
                    except ValueError:
                        restore_v6 = []
                replace_global_ipv6(interface, restore_v6)
                ensure_ipv6_routing(interface, config)
    print(f'WARP auto-reregister failed verification on {interface}; restored old account', file=sys.stderr)
    return False


def recover(interface, config, state_dir, family=4, regions=(), *, dual_stack=False, allow_reregister=False):
    if family == 6 or dual_stack:
        ensure_ipv6_routing(interface, config)
    retry_marker = state_dir / f'{interface}.last-failed-search'
    degraded_marker = state_dir / f'{interface}.last-degraded-search'
    fail_counter = state_dir / f'{interface}.failed-searches'
    reregister_marker = state_dir / f'{interface}.last-reregister'
    for _ in range(2):
        if healthy(interface, family, regions, dual_stack=dual_stack):
            retry_marker.unlink(missing_ok=True)
            degraded_marker.unlink(missing_ok=True)
            fail_counter.unlink(missing_ok=True)
            return 0
    if (
        dual_stack
        and degraded_marker.exists()
        and time.time() - degraded_marker.stat().st_mtime < DEGRADED_RETRY_DELAY
        and traffic_works(interface, 6)
    ):
        print('IPv6 tunnel is alive; deferring degraded IPv4 endpoint search', file=sys.stderr)
        return 0
    if retry_marker.exists() and time.time() - retry_marker.stat().st_mtime < RETRY_DELAY:
        print('Verified endpoint search will retry after the cooldown', file=sys.stderr)
        return 1
    if not traffic_works():
        print('Direct probes also failed; WARP endpoint left alone', file=sys.stderr)
        return 1
    if regions:
        direct_code, direct_marker = gemini_probe(None, 4)
        # stop only if direct gemini returned 200 without a recognized region marker
        if direct_code == '200' and direct_marker is None:
            print('Direct Gemini probe returned 200 without region marker; WARP endpoint left alone', file=sys.stderr)
            return 1

    v6_was_alive = traffic_works(interface, 6) if dual_stack else False
    peer, original = peer_state(interface)
    selected = None
    try:
        for endpoint in candidates():
            if endpoint == original:
                continue
            set_endpoint(interface, peer, endpoint)
            if not healthy(interface, family, regions, dual_stack=dual_stack, connect_timeout=4, max_time=7):
                continue
            current = peer_state(interface)
            # retry once if an in-flight packet roamed the peer back to the old endpoint
            if current == (peer, original):
                set_endpoint(interface, peer, endpoint)
                if not healthy(interface, family, regions, dual_stack=dual_stack, connect_timeout=4, max_time=7):
                    continue
                current = peer_state(interface)
            if current == (peer, endpoint):
                persist_endpoint(config, endpoint)
                selected = endpoint
                retry_marker.unlink(missing_ok=True)
                degraded_marker.unlink(missing_ok=True)
                fail_counter.unlink(missing_ok=True)
                print(f'WARP recovered: {original} -> {endpoint} (egress verified)')
                return 0
    finally:
        if selected is None:
            set_endpoint(interface, peer, original)

    if dual_stack and v6_was_alive and any(traffic_works(interface, 6) for _ in range(2)):
        fail_counter.unlink(missing_ok=True)
        degraded_marker.touch()
        print(f'WARP IPv4 degraded; IPv6 healthy on {original}, deferring next IPv4 search', file=sys.stderr)
        return 0

    fails = read_fail_count(fail_counter) + 1
    write_fail_count(fail_counter, fails)
    if (
        allow_reregister
        and not regions
        and fails >= REREGISTER_FAIL_THRESHOLD
        and (not reregister_marker.exists() or time.time() - reregister_marker.stat().st_mtime >= REREGISTER_COOLDOWN)
    ):
        if reregister_account(interface, config, state_dir, family=family, dual_stack=dual_stack):
            retry_marker.unlink(missing_ok=True)
            degraded_marker.unlink(missing_ok=True)
            fail_counter.unlink(missing_ok=True)
            return 0
    retry_marker.touch()
    print(f'No verified WARP endpoint found; restored {original} (failed searches: {fails})', file=sys.stderr)
    return 1


def stop(_signum, _frame):
    raise SystemExit(143)


def report(interface, config, family, regions, *, dual_stack=False):
    _, endpoint = peer_state(interface)
    if dual_stack:
        v4_ok = traffic_works(interface, 4)
        v6_ok = traffic_works(interface, 6)
        works = v4_ok and v6_ok
        probe_family = 6 if v6_ok else 4
        marker = gemini_region(interface, probe_family) if (v4_ok or v6_ok) else None
        payload = {
            'interface': interface,
            'endpoint': endpoint,
            'ipv': 'dual',
            'warp_v4_verified': v4_ok,
            'warp_v6_verified': v6_ok,
            'warp_verified': works,
            'gemini_region_marker': marker,
        }
        policy_ok = ipv6_policy_ok(interface, config)
        if policy_ok is not None:
            payload['ipv6_policy_ok'] = policy_ok
        print(json.dumps(payload))
        return 0 if works and (not regions or marker in regions) else 1

    works = traffic_works(interface, family)
    marker = gemini_region(interface, family) if works else None
    payload = {'interface': interface, 'endpoint': endpoint, 'ipv': family, 'warp_verified': works,
               'gemini_region_marker': marker}
    if family == 6:
        policy_ok = ipv6_policy_ok(interface, config)
        if policy_ok is not None:
            payload['ipv6_policy_ok'] = policy_ok
    print(json.dumps(payload))
    return 0 if works and (not regions or marker in regions) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interface', default='warp')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--state-dir', type=Path, default=Path(os.environ.get(
        'STATE_DIRECTORY', '/var/lib/megafort-warp-guard'
    )))
    parser.add_argument('--family', type=int, choices=[4, 6], default=4, help='Address family for tunnel probes')
    parser.add_argument('--dual-stack', action='store_true', help='Ensure IPv6 routing and verify both IPv4 and IPv6')
    parser.add_argument(
        '--allow-reregister', action='store_true',
        help='Allow wgcf account re-registration after repeated failed searches (forbidden with --region)',
    )
    parser.add_argument('--region', action='append', default=[], help='Require this Gemini region marker, repeatable')
    parser.add_argument('--status', action='store_true', help='Check the tunnel and report the Gemini region marker')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', args.interface):
        parser.error('invalid interface name')
    if any(not re.fullmatch(r'[A-Z]{2,3}', region) for region in args.region):
        parser.error('invalid Gemini region marker')
    if args.allow_reregister and args.region:
        parser.error('--allow-reregister cannot be used with --region')
    config = args.config or Path('/etc/wireguard') / f'{args.interface}.conf'
    signal.signal(signal.SIGTERM, stop)
    try:
        if args.status:
            return report(args.interface, config, args.family, args.region, dual_stack=args.dual_stack)
        args.state_dir.mkdir(mode=0o700, exist_ok=True)
        with (args.state_dir / f'{args.interface}.lock').open('a', encoding='utf-8') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return 0
            return recover(
                args.interface,
                config,
                args.state_dir,
                args.family,
                args.region,
                dual_stack=args.dual_stack,
                allow_reregister=args.allow_reregister,
            )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'WARP recovery stopped: {type(error).__name__}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
