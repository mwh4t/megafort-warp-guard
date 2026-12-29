#!/usr/bin/env python3
"""Recover a single-peer Cloudflare WARP interface on Linux."""

import argparse
import fcntl
import ipaddress
import json
import os
import re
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
ENDPOINT_LINE = re.compile(r'^([ \t]*Endpoint[ \t]*=[ \t]*)([^\s#]+)(?=[ \t]*(?:#|$))', re.MULTILINE)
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


def curl(url, *, interface=None, family=4, status_only=False):
    args = ['curl', '--disable', '--silent', '--noproxy', '*', f'-{family}', '--connect-timeout', '7', '--max-time', '12']
    if interface:
        args += ['--interface', f'if!{interface}']
    if status_only:
        args += ['--output', '/dev/null', '--write-out', '%{http_code}']
    else:
        args.append('--fail')
    result = subprocess.run([*args, url], capture_output=True, text=True, errors='replace', timeout=15)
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


def traffic_works(interface=None, family=4):
    expected = {'warp=on', 'warp=plus'} if interface else {'warp=off'}
    trace = curl(TRACE_URL, interface=interface, family=family)
    if not (
        bool(expected.intersection(trace.splitlines()))
        and curl(GOOGLE_URL, interface=interface, family=family, status_only=True) == '204'
    ):
        return False
    if interface:
        body, code = curl_with_status(GOOGLE_BODY_URL, interface=interface, family=family, connect_timeout=4, max_time=5)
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


def healthy(interface, family, regions):
    return traffic_works(interface, family) and (not regions or gemini_region(interface, family) in regions)


def candidates():
    try:
        answers = socket.getaddrinfo(INGRESS, None, socket.AF_INET, socket.SOCK_DGRAM)
    except socket.gaierror:
        answers = []
    addresses = [record[4][0] for record in answers if ipaddress.ip_address(record[4][0]) in CONSUMER_NET]
    unique_addresses = list(dict.fromkeys([*addresses, *SEED_ADDRESSES]))
    return [f'{address}:{port}' for address in unique_addresses[:6] for port in PORTS]


def persist_endpoint(path, endpoint):
    previous = path.read_text(encoding='utf-8')
    metadata = path.stat()
    updated, count = ENDPOINT_LINE.subn(lambda match: match[1] + endpoint, previous)
    if count != 1:
        raise ValueError('Expected exactly one Endpoint')
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as temp:
        try:
            os.fchmod(temp.fileno(), metadata.st_mode & 0o777)
            os.fchown(temp.fileno(), metadata.st_uid, metadata.st_gid)
            temp.write(updated)
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def recover(interface, config, state_dir, family=4, regions=()):
    if family == 6:
        ensure_ipv6_routing(interface, config)
    retry_marker = state_dir / f'{interface}.last-failed-search'
    for _ in range(2):
        if healthy(interface, family, regions):
            retry_marker.unlink(missing_ok=True)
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

    peer, original = peer_state(interface)
    selected = None
    try:
        for endpoint in candidates():
            if endpoint == original:
                continue
            set_endpoint(interface, peer, endpoint)
            if not healthy(interface, family, regions):
                continue
            current = peer_state(interface)
            # retry once if an in-flight packet roamed the peer back to the old endpoint
            if current == (peer, original):
                set_endpoint(interface, peer, endpoint)
                if not healthy(interface, family, regions):
                    continue
                current = peer_state(interface)
            if current == (peer, endpoint):
                persist_endpoint(config, endpoint)
                selected = endpoint
                retry_marker.unlink(missing_ok=True)
                print(f'WARP recovered: {original} -> {endpoint} (egress verified)')
                return 0
    finally:
        if selected is None:
            set_endpoint(interface, peer, original)
    retry_marker.touch()
    print(f'No verified WARP endpoint found; restored {original}', file=sys.stderr)
    return 1


def stop(_signum, _frame):
    raise SystemExit(143)


def report(interface, config, family, regions):
    _, endpoint = peer_state(interface)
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
    parser.add_argument('--region', action='append', default=[], help='Require this Gemini region marker, repeatable')
    parser.add_argument('--status', action='store_true', help='Check the tunnel and report the Gemini region marker')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', args.interface):
        parser.error('invalid interface name')
    if any(not re.fullmatch(r'[A-Z]{2,3}', region) for region in args.region):
        parser.error('invalid Gemini region marker')
    config = args.config or Path('/etc/wireguard') / f'{args.interface}.conf'
    signal.signal(signal.SIGTERM, stop)
    try:
        if args.status:
            return report(args.interface, config, args.family, args.region)
        args.state_dir.mkdir(mode=0o700, exist_ok=True)
        with (args.state_dir / f'{args.interface}.lock').open('a', encoding='utf-8') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return 0
            return recover(args.interface, config, args.state_dir, args.family, args.region)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'WARP recovery stopped: {type(error).__name__}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
