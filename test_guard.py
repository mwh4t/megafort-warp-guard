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
            patch.object(guard, 'gemini_region', side_effect=['RUS', 'RUS', 'FIN', 'RUS']),
            patch.object(guard, 'peer_state', return_value=('peer', OLD)),
            patch.object(guard, 'candidates', return_value=[NEW]),
            patch.object(guard, 'set_endpoint') as set_,
        ):
            self.assertEqual(guard.recover('wan', self.config, self.state, 6, ('FIN',)), 1)
            self.assertEqual(set_.call_args_list, [call('wan', 'peer', NEW), call('wan', 'peer', OLD)])
        self.assertIn(OLD, self.config.read_text())
