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
            probe.assert_called_once_with('wan', 6)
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
