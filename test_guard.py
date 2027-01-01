import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch


spec = importlib.util.spec_from_file_location('guard', Path(__file__).with_name('megafort-warp-guard.py'))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
OLD = '162.159.192.1:1701'
NEW = '162.159.192.1:2408'


class GuardTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.state = Path(scratch.name)
        self.config = self.state / 'wan.conf'
        self.config.write_text(f'[Peer]\nEndpoint = {OLD}\n')
        self.config.chmod(0o600)

    def test_healthy_leaves_peer_alone(self):
        with patch.object(guard, 'traffic_works', return_value=True) as probe, patch.object(guard, 'set_endpoint') as set_:
            self.assertEqual(guard.recover('wan', self.config, self.state, 6), 0)
            probe.assert_called_once_with('wan', 6, connect_timeout=7, max_time=12)
            set_.assert_not_called()

    def test_direct_failure_leaves_peer_alone(self):
        with patch.object(guard, 'traffic_works', return_value=False), patch.object(guard, 'set_endpoint') as set_:
            self.assertEqual(guard.recover('wan', self.config, self.state), 1)
            set_.assert_not_called()

    def test_verified_change_is_written_atomically(self):
        with (
            patch.object(guard, 'traffic_works', side_effect=[False, False, True, True]),
            patch.object(guard, 'peer_state', side_effect=[('peer', OLD), ('peer', NEW)]),
            patch.object(guard, 'candidates', return_value=[OLD, NEW]),
            patch.object(guard, 'set_endpoint') as set_,
        ):
            self.assertEqual(guard.recover('wan', self.config, self.state), 0)
            set_.assert_called_once_with('wan', 'peer', NEW)
        self.assertIn(NEW, self.config.read_text())
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)

    def test_failed_candidates_restore_endpoint_and_cool_down(self):
        with (
            patch.object(guard, 'traffic_works', side_effect=[False, False, True, False, False, False]),
            patch.object(guard, 'peer_state', return_value=('peer', OLD)),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint') as set_,
        ):
            self.assertEqual(guard.recover('wan', self.config, self.state), 1)
            self.assertEqual(guard.recover('wan', self.config, self.state), 1)
            self.assertEqual(set_.call_args_list, [call('wan', 'peer', NEW), call('wan', 'peer', OLD)])
        self.assertIn(OLD, self.config.read_text())

    def test_regional_check_rejects_a_healthy_tunnel_in_a_different_region(self):
        with (
            patch.object(guard, 'traffic_works', return_value=True),
            patch.object(guard, 'gemini_probe', return_value=('200', 'FIN')),
            patch.object(guard, 'gemini_region', side_effect=['RUS', 'RUS', 'RUS']),
            patch.object(guard, 'peer_state', return_value=('peer', OLD)),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint') as set_,
        ):
            self.assertEqual(guard.recover('wan', self.config, self.state, 6, ('FIN',)), 1)
            self.assertEqual(set_.call_args_list, [call('wan', 'peer', NEW), call('wan', 'peer', OLD)])
        self.assertIn(OLD, self.config.read_text())

    def test_parse_ipv6_policy_expands_interface_placeholder(self):
        cfg = self.state / 'warp-ai.conf'
        cfg.write_text(
            '[Interface]\n'
            'PostUp = ip -6 route add default dev %i table 62117; ip -6 rule add pref 31777 oif %i lookup 62117\n'
            'PostUp = ip -6 rule add pref 31800 oif warp-ai lookup 62118\n'
        )
        self.assertEqual(guard.parse_ipv6_policy(cfg, 'warp-ai'), [(31777, 62117), (31800, 62118)])

    def test_ensure_ipv6_routing_restores_missing_rule_only(self):
        cfg = self.state / 'warp-ai.conf'
        cfg.write_text(
            '[Interface]\n'
            'PostUp = ip -6 route add default dev %i table 62117; ip -6 rule add pref 31777 oif %i lookup 62117\n'
        )
        with (
            patch.object(
                guard.subprocess,
                'check_output',
                side_effect=[
                    '0:\tfrom all lookup local\n32766:\tfrom all lookup main\n',
                    'default dev warp-ai metric 1024 pref medium\n',
                ],
            ),
            patch.object(guard.subprocess, 'run') as run_,
        ):
            self.assertTrue(guard.ensure_ipv6_routing('warp-ai', cfg))
            run_.assert_called_once_with(
                ['ip', '-6', 'rule', 'add', 'pref', '31777', 'oif', 'warp-ai', 'lookup', '62117'],
                check=True,
                timeout=3,
                capture_output=True,
            )

    def test_ensure_ipv6_routing_restores_route_and_rule_when_both_missing(self):
        cfg = self.state / 'warp-ai.conf'
        cfg.write_text(
            '[Interface]\n'
            'PostUp = ip -6 route add default dev %i table 62117; ip -6 rule add pref 31777 oif %i lookup 62117\n'
        )
        with (
            patch.object(guard.subprocess, 'check_output', side_effect=['0:\tfrom all lookup local\n', '']),
            patch.object(guard.subprocess, 'run') as run_,
        ):
            self.assertTrue(guard.ensure_ipv6_routing('warp-ai', cfg))
            self.assertEqual(
                run_.call_args_list,
                [
                    call(
                        ['ip', '-6', 'route', 'replace', 'default', 'dev', 'warp-ai', 'table', '62117'],
                        check=True,
                        timeout=3,
                        capture_output=True,
                    ),
                    call(
                        ['ip', '-6', 'rule', 'add', 'pref', '31777', 'oif', 'warp-ai', 'lookup', '62117'],
                        check=True,
                        timeout=3,
                        capture_output=True,
                    ),
                ],
            )

    def test_missing_fib_is_recreated_but_other_read_errors_stop_recovery(self):
        cfg = self.state / 'warp-ai.conf'
        cfg.write_text('PostUp = ip -6 rule add pref 31777 oif %i lookup 62117\n')
        for message in ['Error: ipv6: FIB table does not exist.', 'Operation not permitted']:
            error = guard.subprocess.CalledProcessError(2, 'ip', stderr=message)
            with (
                self.subTest(message=message),
                patch.object(guard.subprocess, 'check_output', side_effect=['', error]),
                patch.object(guard.subprocess, 'run') as run_,
            ):
                if 'FIB' in message:
                    self.assertTrue(guard.ensure_ipv6_routing('warp-ai', cfg))
                    self.assertEqual(run_.call_count, 2)
                else:
                    with self.assertRaises(guard.subprocess.CalledProcessError):
                        guard.ensure_ipv6_routing('warp-ai', cfg)
                    run_.assert_not_called()

    def test_similarly_named_interface_is_not_a_match(self):
        cfg = self.state / 'warp-ai.conf'
        cfg.write_text('PostUp = ip -6 rule add pref 31777 oif %i lookup 62117\n')
        with (
            patch.object(guard.subprocess, 'check_output', side_effect=[
                '31777: from all oif warp-ai-old lookup 62117', 'default dev warp-ai-old',
            ]),
            patch.object(guard.subprocess, 'run') as run_,
        ):
            self.assertTrue(guard.ensure_ipv6_routing('warp-ai', cfg))
            self.assertEqual(run_.call_count, 2)

    def test_ensure_ipv6_routing_skips_when_present(self):
        cfg = self.state / 'warp-ai.conf'
        cfg.write_text(
            '[Interface]\n'
            'PostUp = ip -6 route add default dev %i table 62117; ip -6 rule add pref 31777 oif %i lookup 62117\n'
        )
        with (
            patch.object(
                guard.subprocess,
                'check_output',
                side_effect=[
                    '0:\tfrom all lookup local\n31777:\tfrom all oif warp-ai lookup 62117\n',
                    'default dev warp-ai metric 1024 pref medium\n',
                ],
            ),
            patch.object(guard.subprocess, 'run') as run_,
        ):
            self.assertFalse(guard.ensure_ipv6_routing('warp-ai', cfg))
            run_.assert_not_called()

    def test_recover_ipv6_restores_routing_before_endpoint_search(self):
        self.config.write_text(
            f'[Interface]\nPostUp = ip -6 rule add pref 31777 oif %i lookup 62117\n[Peer]\nEndpoint = {OLD}\n'
        )
        with (
            patch.object(guard, 'ensure_ipv6_routing', return_value=True) as ensure_,
            patch.object(guard, 'traffic_works', return_value=True),
            patch.object(guard, 'gemini_region', return_value='FIN'),
            patch.object(guard, 'set_endpoint') as set_,
        ):
            self.assertEqual(guard.recover('wan', self.config, self.state, 6, ('FIN',)), 0)
            ensure_.assert_called_once_with('wan', self.config)
            set_.assert_not_called()

    def test_candidates_include_193_subnet_seeds(self):
        with patch.object(guard.socket, 'getaddrinfo', return_value=[]):
            cands = guard.candidates()
        self.assertIn('162.159.193.1:2408', cands)
        self.assertEqual(len(cands), 24)

    def test_direct_gemini_429_does_not_block_recovery(self):
        with (
            patch.object(guard, 'traffic_works', return_value=True),
            patch.object(guard, 'gemini_probe', return_value=('429', None)),
            patch.object(guard, 'gemini_region', side_effect=['RUS', 'RUS', 'FIN']),
            patch.object(guard, 'peer_state', side_effect=[('peer', OLD), ('peer', NEW)]),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint') as set_,
        ):
            self.assertEqual(guard.recover('wan', self.config, self.state, 6, ('FIN',)), 0)
            set_.assert_called_once_with('wan', 'peer', NEW)
        self.assertIn(NEW, self.config.read_text())

    def test_direct_gemini_200_without_marker_stops_recovery(self):
        with (
            patch.object(guard, 'traffic_works', return_value=True),
            patch.object(guard, 'gemini_probe', return_value=('200', None)),
            patch.object(guard, 'gemini_region', return_value='RUS'),
            patch.object(guard, 'set_endpoint') as set_,
        ):
            self.assertEqual(guard.recover('wan', self.config, self.state, 6, ('FIN',)), 1)
            set_.assert_not_called()

    def test_roaming_race_retries_endpoint_once(self):
        with (
            patch.object(guard, 'traffic_works', side_effect=[False, False, True, True, True]),
            patch.object(guard, 'peer_state', side_effect=[('peer', OLD), ('peer', OLD), ('peer', NEW)]),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint') as set_,
        ):
            self.assertEqual(guard.recover('wan', self.config, self.state), 0)
            self.assertEqual(set_.call_args_list, [call('wan', 'peer', NEW), call('wan', 'peer', NEW)])
        self.assertIn(NEW, self.config.read_text())

    def test_curl_uses_replace_errors_and_longer_timeout(self):
        completed = guard.subprocess.CompletedProcess([], 0, stdout='ok', stderr='')
        with patch.object(guard.subprocess, 'run', return_value=completed) as run_:
            self.assertEqual(guard.curl(guard.GEMINI_URL, interface='warp-ai', family=6), 'ok')
        kwargs = run_.call_args.kwargs
        args = run_.call_args.args[0]
        self.assertEqual(kwargs['errors'], 'replace')
        self.assertEqual(kwargs['timeout'], 15)
        self.assertIn('12', args)

    def test_report_includes_ipv6_policy_ok(self):
        self.config.write_text('PostUp = ip -6 rule add pref 31777 oif %i lookup 62117\n')
        import io
        import json
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with (
            patch.object(guard, 'peer_state', return_value=('peer', NEW)),
            patch.object(guard, 'traffic_works', return_value=True),
            patch.object(guard, 'gemini_region', return_value='FIN'),
            patch.object(guard, 'ipv6_policy_ok', return_value=True),
            redirect_stdout(buf),
        ):
            rc = guard.report('warp-ai', self.config, 6, ('FIN',))
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data['ipv6_policy_ok'])
        self.assertEqual(data['gemini_region_marker'], 'FIN')

    def test_traffic_works_rejects_slow_or_truncated_body(self):
        with (
            patch.object(guard, 'curl', side_effect=['warp=on', '204']),
            patch.object(guard, 'curl_with_status', return_value=('x' * 1024, '200')),
        ):
            self.assertFalse(guard.traffic_works('warp', 4))
        with (
            patch.object(guard, 'curl', side_effect=['warp=on', '204']),
            patch.object(guard, 'curl_with_status', return_value=('x' * guard.MIN_GOOGLE_BODY_BYTES, '200')),
        ):
            self.assertTrue(guard.traffic_works('warp', 4))
        with (
            patch.object(guard, 'curl', side_effect=['warp=off', '204']),
            patch.object(guard, 'curl_with_status') as body_probe,
        ):
            self.assertTrue(guard.traffic_works())
            body_probe.assert_not_called()

    def test_dual_stack_recover_ensures_ipv6_and_checks_both_families(self):
        self.config.write_text(
            '[Interface]\nPostUp = ip -6 rule add pref 31778 oif %i lookup 62118\n'
            f'[Peer]\nEndpoint = {OLD}\n'
        )
        with (
            patch.object(guard, 'ensure_ipv6_routing', return_value=True) as ensure_,
            patch.object(guard, 'traffic_works', side_effect=[True, True]) as probe,
            patch.object(guard, 'set_endpoint') as set_,
        ):
            self.assertEqual(guard.recover('warp', self.config, self.state, dual_stack=True), 0)
            ensure_.assert_called_once_with('warp', self.config)
            self.assertEqual(
                probe.call_args_list,
                [call('warp', 6, connect_timeout=7, max_time=12), call('warp', 4, connect_timeout=7, max_time=12)],
            )
            set_.assert_not_called()

    def test_dual_stack_report_includes_v4_v6_and_policy(self):
        import io
        import json
        from contextlib import redirect_stdout
        self.config.write_text('PostUp = ip -6 rule add pref 31778 oif %i lookup 62118\n')
        buf = io.StringIO()
        with (
            patch.object(guard, 'peer_state', return_value=('peer', NEW)),
            patch.object(guard, 'traffic_works', side_effect=[True, False]),
            patch.object(guard, 'gemini_region', return_value='DEU'),
            patch.object(guard, 'ipv6_policy_ok', return_value=True),
            redirect_stdout(buf),
        ):
            rc = guard.report('warp', self.config, 4, (), dual_stack=True)
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertTrue(data['warp_v4_verified'])
        self.assertFalse(data['warp_v6_verified'])
        self.assertFalse(data['warp_verified'])
        self.assertTrue(data['ipv6_policy_ok'])
        self.assertEqual(data['ipv'], 'dual')

    def test_failed_search_counter_increments_and_resets(self):
        counter = self.state / 'wan.failed-searches'
        with (
            patch.object(guard, 'traffic_works', side_effect=[False, False, True, False]),
            patch.object(guard, 'peer_state', return_value=('peer', OLD)),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint'),
        ):
            self.assertEqual(guard.recover('wan', self.config, self.state), 1)
        self.assertEqual(guard.read_fail_count(counter), 1)
        with patch.object(guard, 'traffic_works', return_value=True):
            self.assertEqual(guard.recover('wan', self.config, self.state), 0)
        self.assertFalse(counter.exists())

    def test_reregister_triggers_on_third_failure_and_respects_cooldown(self):
        counter = self.state / 'wan.failed-searches'
        guard.write_fail_count(counter, 2)
        with (
            patch.object(guard, 'traffic_works', side_effect=[False, False, True, False]),
            patch.object(guard, 'peer_state', return_value=('peer', OLD)),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint'),
            patch.object(guard, 'reregister_account', return_value=True) as rereg,
        ):
            rc = guard.recover('wan', self.config, self.state, allow_reregister=True)
        self.assertEqual(rc, 0)
        rereg.assert_called_once()
        self.assertFalse(counter.exists())

        guard.write_fail_count(counter, 5)
        (self.state / 'wan.last-reregister').touch()
        with (
            patch.object(guard, 'traffic_works', side_effect=[False, False, True, False]),
            patch.object(guard, 'peer_state', return_value=('peer', OLD)),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint'),
            patch.object(guard, 'reregister_account') as rereg,
        ):
            rc = guard.recover('wan', self.config, self.state, allow_reregister=True)
        self.assertEqual(rc, 1)
        rereg.assert_not_called()

    def test_reregister_forbidden_with_region_flag(self):
        with (
            patch.object(guard.sys, 'argv', ['guard', '--allow-reregister', '--region', 'FIN']),
            self.assertRaises(SystemExit) as ctx,
        ):
            guard.main()
        self.assertEqual(ctx.exception.code, 2)

    def test_reregister_account_rolls_back_on_verification_failure(self):
        self.config.write_text(
            '[Interface]\nPrivateKey = oldkey=\nAddress = 172.16.0.2/32, 2606:4700:110::1/128\nMTU = 1280\nTable = off\n'
            'PostUp = ip -6 rule add pref 31778 oif %i lookup 62118\n'
            f'[Peer]\nPublicKey = oldpeer=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {OLD}\n'
        )
        fake_profile = (
            '[Interface]\nPrivateKey = newkey=\nAddress = 172.16.0.2/32, 2606:4700:110::2/128\n'
            f'[Peer]\nPublicKey = oldpeer=\nEndpoint = engage.cloudflareclient.com:2408\n'
        )

        def fake_run(cmd, **kwargs):
            if cmd[0] == '/usr/bin/wgcf' and cmd[1] == 'generate':
                (Path(kwargs['cwd']) / 'wgcf-profile.conf').write_text(fake_profile)
                (Path(kwargs['cwd']) / 'wgcf-account.toml').write_text('device_id = "new"\n')
            return guard.subprocess.CompletedProcess(cmd, 0)

        with (
            patch.object(guard, 'find_wgcf', return_value='/usr/bin/wgcf'),
            patch.object(guard, 'peer_state', return_value=('oldpeer=', OLD)),
            patch.object(guard, 'current_global_ipv6', return_value=['2606:4700:110::1/128']),
            patch.object(guard, 'set_private_key') as set_priv,
            patch.object(guard, 'replace_global_ipv6') as rep_v6,
            patch.object(guard, 'ensure_ipv6_routing'),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint') as set_ep,
            patch.object(guard, 'healthy', return_value=False),
            patch.object(guard.subprocess, 'run', side_effect=fake_run),
        ):
            ok = guard.reregister_account('warp', self.config, self.state, dual_stack=True)
        self.assertFalse(ok)
        self.assertEqual(set_priv.call_args_list, [call('warp', 'newkey='), call('warp', 'oldkey=')])
        self.assertEqual(
            rep_v6.call_args_list,
            [call('warp', ['2606:4700:110::2/128']), call('warp', ['2606:4700:110::1/128'])],
        )
        self.assertEqual(set_ep.call_args_list[-1], call('warp', 'oldpeer=', OLD))
        self.assertIn('oldkey=', self.config.read_text())
        self.assertTrue((self.state / 'warp.last-reregister').exists())
        self.assertTrue(list(self.state.glob('warp.conf.pre-reregister.*.bak')))

    def test_apply_profile_to_config_allowed_ips_by_mode(self):
        base = (
            '[Interface]\nPrivateKey = old=\nAddress = 172.16.0.2/32\n'
            '[Peer]\nPublicKey = oldp=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:2408\n'
        )
        profile_v4 = {'private_key': 'new=', 'public_key': 'newp=', 'v4': ['172.16.0.2/32'], 'v6': [], 'addresses': ['172.16.0.2/32']}
        profile_dual = {
            'private_key': 'new=', 'public_key': 'newp=',
            'v4': ['172.16.0.2/32'], 'v6': ['2606:4700:110::2/128'],
            'addresses': ['172.16.0.2/32', '2606:4700:110::2/128'],
        }
        out_v4 = guard.apply_profile_to_config(base, profile_v4, NEW, family=4, dual_stack=False)
        self.assertIn('AllowedIPs = 0.0.0.0/0\n', out_v4)
        out_v6 = guard.apply_profile_to_config(base, profile_dual, NEW, family=6, dual_stack=False)
        self.assertIn('AllowedIPs = ::/0\n', out_v6)
        out_dual = guard.apply_profile_to_config(base, profile_dual, NEW, family=4, dual_stack=True)
        self.assertIn('AllowedIPs = 0.0.0.0/0, ::/0\n', out_dual)

    def test_reregister_wgcf_error_sets_cooldown_without_backup(self):
        self.config.write_text(
            '[Interface]\nPrivateKey = oldkey=\nAddress = 172.16.0.2/32, 2606:4700:110::1/128\n'
            f'[Peer]\nPublicKey = oldpeer=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {OLD}\n'
        )
        with (
            patch.object(guard, 'find_wgcf', return_value='/usr/bin/wgcf'),
            patch.object(guard, 'peer_state', return_value=('oldpeer=', OLD)),
            patch.object(guard, 'current_global_ipv6', return_value=['2606:4700:110::1/128']),
            patch.object(guard.subprocess, 'run', side_effect=guard.subprocess.CalledProcessError(1, 'wgcf')),
        ):
            ok = guard.reregister_account('warp', self.config, self.state, dual_stack=True)
        self.assertFalse(ok)
        self.assertTrue((self.state / 'warp.last-reregister').exists())
        self.assertEqual(list(self.state.glob('warp.conf.pre-reregister.*.bak')), [])

    def test_degraded_retry_delay_protects_live_ipv6(self):
        self.config.write_text(
            '[Interface]\nPostUp = ip -6 rule add pref 31778 oif %i lookup 62118\n'
            f'[Peer]\nEndpoint = {OLD}\n'
        )
        degraded = self.state / 'warp.last-degraded-search'
        retry = self.state / 'warp.last-failed-search'
        counter = self.state / 'warp.failed-searches'
        # healthy() fails (v6=True, v4=False) x2, then degraded check sees v6=True and returns 0
        with (
            patch.object(guard, 'ensure_ipv6_routing'),
            patch.object(guard, 'traffic_works', side_effect=[True, False, True, False, True]),
            patch.object(guard, 'set_endpoint') as set_,
        ):
            degraded.touch()
            rc = guard.recover('warp', self.config, self.state, dual_stack=True)
        self.assertEqual(rc, 0)
        set_.assert_not_called()

        # when marker is absent, search runs; live IPv6 stays green even if first post-restore check races handshake
        degraded.unlink()
        guard.write_fail_count(counter, 5)
        with (
            patch.object(guard, 'ensure_ipv6_routing'),
            patch.object(guard, 'healthy', return_value=False),
            # direct check (True), v6_was_alive (True), post-restore check #1 (False), #2 (True)
            patch.object(guard, 'traffic_works', side_effect=[True, True, False, True]),
            patch.object(guard, 'peer_state', return_value=('peer', OLD)),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint') as set_,
            patch.object(guard, 'reregister_account') as rereg,
        ):
            rc = guard.recover('warp', self.config, self.state, dual_stack=True, allow_reregister=True)
        self.assertEqual(rc, 0)
        self.assertTrue(degraded.exists())
        self.assertFalse(retry.exists())
        self.assertFalse(counter.exists())
        rereg.assert_not_called()
        self.assertEqual(set_.call_args_list, [call('warp', 'peer', NEW), call('warp', 'peer', OLD)])

    def test_dual_stack_ipv6_failure_bypasses_degraded_delay_and_fails(self):
        self.config.write_text(
            '[Interface]\nPostUp = ip -6 rule add pref 31778 oif %i lookup 62118\n'
            f'[Peer]\nEndpoint = {OLD}\n'
        )
        degraded = self.state / 'warp.last-degraded-search'
        retry = self.state / 'warp.last-failed-search'
        counter = self.state / 'warp.failed-searches'
        degraded.touch()
        with (
            patch.object(guard, 'ensure_ipv6_routing'),
            patch.object(guard, 'healthy', return_value=False),
            # degraded check (v6=False), direct check (True), v6_was_alive (False)
            patch.object(guard, 'traffic_works', side_effect=[False, True, False]),
            patch.object(guard, 'peer_state', return_value=('peer', OLD)),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint') as set_,
        ):
            rc = guard.recover('warp', self.config, self.state, dual_stack=True)
        self.assertEqual(rc, 1)
        self.assertTrue(retry.exists())
        self.assertEqual(guard.read_fail_count(counter), 1)
        self.assertEqual(set_.call_args_list, [call('warp', 'peer', NEW), call('warp', 'peer', OLD)])

    def test_rotate_backups_and_per_interface_account_path(self):
        for ts in (1, 2, 3, 4, 5):
            (self.state / f'warp.conf.pre-reregister.{ts}.bak').write_text(str(ts))
        guard.rotate_backups(self.state, 'warp')
        kept = sorted(p.name for p in self.state.glob('warp.conf.pre-reregister.*.bak'))
        self.assertEqual(
            kept,
            [
                'warp.conf.pre-reregister.3.bak',
                'warp.conf.pre-reregister.4.bak',
                'warp.conf.pre-reregister.5.bak',
            ],
        )

        alt_cfg = self.state / 'warp-alt.conf'
        alt_cfg.write_text(
            '[Interface]\nPrivateKey = oldkey=\nAddress = 172.16.0.2/32, 2606:4700:110::1/128\n'
            f'[Peer]\nPublicKey = oldpeer=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {OLD}\n'
        )
        alt_cfg.chmod(0o600)
        fake_profile = (
            '[Interface]\nPrivateKey = newkey=\nAddress = 172.16.0.2/32, 2606:4700:110::2/128\n'
            '[Peer]\nPublicKey = oldpeer=\nEndpoint = engage.cloudflareclient.com:2408\n'
        )

        def fake_run(cmd, **kwargs):
            if cmd[0] == '/usr/bin/wgcf' and cmd[1] == 'generate':
                (Path(kwargs['cwd']) / 'wgcf-profile.conf').write_text(fake_profile)
                (Path(kwargs['cwd']) / 'wgcf-account.toml').write_text('device_id = "alt"\n')
            return guard.subprocess.CompletedProcess(cmd, 0)

        with (
            patch.object(guard, 'find_wgcf', return_value='/usr/bin/wgcf'),
            patch.object(guard, 'peer_state', side_effect=[('oldpeer=', OLD), ('oldpeer=', OLD)]),
            patch.object(guard, 'current_global_ipv6', return_value=['2606:4700:110::1/128']),
            patch.object(guard, 'set_private_key'),
            patch.object(guard, 'replace_global_ipv6'),
            patch.object(guard, 'ensure_ipv6_routing'),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint'),
            patch.object(guard, 'healthy', return_value=True),
            patch.object(guard.subprocess, 'run', side_effect=fake_run),
        ):
            ok = guard.reregister_account('warp-alt', alt_cfg, self.state, dual_stack=True)
        self.assertTrue(ok)
        self.assertTrue((self.state / 'wgcf-account-warp-alt.toml').exists())
        self.assertFalse((self.state / 'wgcf-account.toml').exists())
