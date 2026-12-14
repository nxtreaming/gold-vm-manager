"""Unit tests for TigerVNC single-window deduplication, focus verification, and safe replacement."""
from __future__ import annotations

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import debian_artifacts as artifacts  # noqa: E402
import debian_engine  # noqa: E402


class _FakeCompleted:
    def __init__(self, returncode: int = 0, stdout: str = '', stderr: str = '') -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class TestTigerVncParsersAndLiveness(unittest.TestCase):
    def test_parse_etime_seconds(self):
        self.assertEqual(debian_engine._parse_etime_seconds('00:00'), 0)
        self.assertEqual(debian_engine._parse_etime_seconds('00:04'), 4)
        self.assertEqual(debian_engine._parse_etime_seconds('02:35'), 155)
        self.assertEqual(debian_engine._parse_etime_seconds('01:02:03'), 3723)
        self.assertEqual(debian_engine._parse_etime_seconds('2-03:04:05'), 2 * 86400 + 3 * 3600 + 4 * 60 + 5)
        self.assertIsNone(debian_engine._parse_etime_seconds('00:60'))
        self.assertIsNone(debian_engine._parse_etime_seconds('1-25:00:00'))
        self.assertIsNone(debian_engine._parse_etime_seconds('bad'))

    def test_clipboard_mode_truth_table(self):
        f = debian_engine._parse_tigervnc_clipboard_mode
        # Legacy viewer with no explicit clipboard flags -> enabled.
        self.assertEqual(f(['-Shared', '-PasswordFile', '/dev/stdin']), 'enabled')
        # Explicit enabled pair -> enabled.
        self.assertEqual(
            f(['-Shared', '-AcceptClipboard=1', '-SendClipboard=1', '-MaxCutText=1048576', '-PasswordFile', '/dev/stdin']),
            'enabled',
        )
        # Explicit disabled pair -> disabled.
        self.assertEqual(
            f(['-Shared', '-AcceptClipboard=0', '-SendClipboard=0', '-PasswordFile', '/dev/stdin']),
            'disabled',
        )
        # PasswordFile path containing substring 'clipboard' must not trigger false unknown.
        self.assertEqual(
            f(['-Shared', '-AcceptClipboard=0', '-SendClipboard=0', '-PasswordFile', '/tmp/clipboard-pass']),
            'disabled',
        )
        # Single flag, mixed values, duplicate flags, double-dash, non-numeric values -> unknown.
        for bad_args in (
            ['-AcceptClipboard=1'],
            ['-SendClipboard=0'],
            ['-AcceptClipboard=1', '-SendClipboard=0'],
            ['-AcceptClipboard=0', '-SendClipboard=1'],
            ['-AcceptClipboard=1', '-AcceptClipboard=1', '-SendClipboard=1'],
            ['-AcceptClipboard=1', '-AcceptClipboard=0', '-SendClipboard=1'],
            ['--AcceptClipboard=0', '--SendClipboard=0'],
            ['-AcceptClipboard=off', '-SendClipboard=off'],
            ['-AcceptClipboard', '0', '-SendClipboard', '0'],
            ['-AcceptClipboard=yes', '-SendClipboard=yes'],
            ['-Shared', '-PasswordFile'],
        ):
            self.assertEqual(f(bad_args), 'unknown', f'Expected unknown for {bad_args}')

    def test_find_tigervnc_viewers_handles_spaces_official_bundle_and_port_boundaries(self):
        viewer = Path('/Users/alice bob/Applications/TigerVNC Viewer 1.15.0.app/Contents/MacOS/TigerVNC Viewer')
        ps_list = '\n'.join([
            f'  101 S    {viewer}',
            f'  102 Z    {viewer}',
            f'  103 S    {viewer}',
            '  104 S    /usr/local/bin/other-tool',
            f'  105 S    {viewer}',
        ])
        ps_details = {
            '101': f'101 S 00:42 {viewer} -Shared -AcceptClipboard=1 -SendClipboard=1 -PasswordFile /dev/stdin 127.0.0.1::5910',
            '103': f'103 S 00:12 {viewer} -Shared -AcceptClipboard=1 -SendClipboard=1 127.0.0.1::591',
            '105': f'105 S 00:03 {viewer} -Shared -AcceptClipboard=0 -SendClipboard=0 -PasswordFile /dev/stdin 127.0.0.1::5910',
        }

        seen_envs = []

        def fake_run(cmd, **kwargs):
            seen_envs.append(kwargs.get('env') or {})
            if '-u' in cmd:
                return _FakeCompleted(0, ps_list)
            pid = cmd[-1]
            return _FakeCompleted(0, ps_details.get(pid, ''))

        with patch.dict(os.environ, {'COLUMNS': '40'}), \
                patch.object(debian_engine.subprocess, 'run', side_effect=fake_run):
            found = debian_engine._find_tigervnc_viewers(viewer, 5910)
            found_591 = debian_engine._find_tigervnc_viewers(viewer, 591)

        # COLUMNS must be stripped from ps env to avoid truncation.
        self.assertTrue(seen_envs and all('COLUMNS' not in env for env in seen_envs))
        self.assertEqual([v['pid'] for v in found], [101, 105])
        self.assertEqual(found[0]['clipboard_mode'], 'enabled')
        self.assertEqual(found[0]['etime_sec'], 42)
        self.assertEqual(found[1]['clipboard_mode'], 'disabled')
        self.assertEqual(found[1]['etime_sec'], 3)
        # Port 591 must never collide with port 5910.
        self.assertEqual([v['pid'] for v in found_591], [103])

    def test_lsof_established_port_boundary(self):
        with patch.object(
            debian_engine.subprocess,
            'run',
            return_value=_FakeCompleted(0, 'p50026\nf5\nn127.0.0.1:57326->127.0.0.1:5910\n'),
        ):
            self.assertTrue(debian_engine._tigervnc_has_established_connection(50026, 5910))
            self.assertFalse(debian_engine._tigervnc_has_established_connection(50026, 591))

    def test_is_process_alive_real_subprocess_sigterm_and_zombie(self):
        proc = subprocess.Popen(
            [sys.executable, '-c', 'import time; time.sleep(30)'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        tracked: dict[int, object] = {proc.pid: proc}
        try:
            self.assertTrue(debian_engine._is_process_alive(proc.pid, tracked))
            os.kill(proc.pid, signal.SIGTERM)
            # Wait briefly without calling wait() yet to test zombie/poll detection.
            deadline = time.monotonic() + 2.0
            alive = True
            while time.monotonic() < deadline:
                alive = debian_engine._is_process_alive(proc.pid, tracked)
                if not alive:
                    break
                time.sleep(0.05)
            self.assertFalse(alive)
            self.assertNotIn(proc.pid, tracked)
        finally:
            try:
                proc.kill()
            except OSError:
                pass
            proc.wait()

    def test_is_process_alive_treats_ps_zombie_stat_as_dead(self):
        with patch.object(debian_engine.subprocess, 'run', return_value=_FakeCompleted(0, 'ZN\n')):
            self.assertFalse(debian_engine._is_process_alive(99999))

    def test_is_process_alive_stale_tracked_entry_does_not_mask_reused_live_pid(self):
        stale_proc = type('ExitedProc', (), {'poll': lambda self: 0})()
        tracked: dict[int, object] = {os.getpid(): stale_proc}
        # Stale exited Popen sharing a PID with a live process must be evicted AND report alive via ps.
        self.assertTrue(debian_engine._is_process_alive(os.getpid(), tracked))
        self.assertNotIn(os.getpid(), tracked)

    def test_verify_pid_for_signal_rejects_different_uid(self):
        viewer = Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer')
        other_uid = os.getuid() + 1
        with patch.object(
            debian_engine.subprocess, 'run',
            return_value=_FakeCompleted(0, f'55555 {other_uid} S {viewer}\n'),
        ):
            self.assertEqual(debian_engine._verify_tigervnc_pid_for_signal(55555, viewer, 5910), 'other')

    def test_verify_pid_for_signal_matches_path_with_spaces_and_fails_closed_on_ps_error(self):
        viewer = Path('/Users/alice bob/Applications/TigerVNC Viewer 1.15.0.app/Contents/MacOS/TigerVNC Viewer')
        uid = os.getuid()
        responses = [
            _FakeCompleted(0, f'55556 {uid} S {viewer}\n'),
            _FakeCompleted(0, f'55556 S {viewer} -Shared -AcceptClipboard=1 -SendClipboard=1 127.0.0.1::5910\n'),
        ]
        with patch.object(debian_engine.subprocess, 'run', side_effect=responses):
            self.assertEqual(debian_engine._verify_tigervnc_pid_for_signal(55556, viewer, 5910), 'match')

        # ps non-zero while PID is still alive (not ESRCH) -> uncertain (never dead!)
        with patch.object(debian_engine.subprocess, 'run', return_value=_FakeCompleted(1, '')), \
                patch.object(debian_engine, '_pid_is_esrch', return_value=False):
            self.assertEqual(debian_engine._verify_tigervnc_pid_for_signal(55556, viewer, 5910), 'uncertain')
            self.assertTrue(debian_engine._is_process_alive(55556))

    def test_find_tigervnc_viewers_fails_closed_on_ps_errors_and_timeouts(self):
        viewer = Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer')
        with patch.object(debian_engine.subprocess, 'run', return_value=_FakeCompleted(1, '')):
            self.assertIsNone(debian_engine._find_tigervnc_viewers(viewer, 5910))
        with patch.object(debian_engine.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['ps'], 3)):
            self.assertIsNone(debian_engine._find_tigervnc_viewers(viewer, 5910))
        # Candidate found, but per-PID detail ps fails while PID is still alive -> None (fail closed)
        with patch.object(
            debian_engine.subprocess, 'run',
            side_effect=[_FakeCompleted(0, f'42001 S {viewer}\n'), _FakeCompleted(1, '')],
        ), patch.object(debian_engine, '_pid_is_esrch', return_value=False):
            self.assertIsNone(debian_engine._find_tigervnc_viewers(viewer, 5910))

    def test_focus_script_compiles_and_macos_smoke_exits_cleanly_on_missing_pid(self):
        compile(debian_engine._FOCUS_AND_VERIFY_SCRIPT, '<focus_verify>', 'exec')
        if sys.platform == 'darwin':
            ok = debian_engine._focus_and_verify_tigervnc(
                99999999, Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer')
            )
            self.assertFalse(ok)
        with patch.object(debian_engine.sys, 'executable', ''):
            self.assertFalse(debian_engine._focus_and_verify_tigervnc(12345, Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer')))

    def test_terminate_verified_viewers_fails_closed_on_uncertain_and_permission_error(self):
        viewer = Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer')
        with patch.object(debian_engine, '_is_process_alive', return_value=True), \
                patch.object(debian_engine, '_verify_tigervnc_pid_for_signal', return_value='uncertain'), \
                patch.object(debian_engine.os, 'kill') as kill_mock:
            self.assertFalse(debian_engine._terminate_verified_viewers([55557], viewer, 5910, timeout_s=0.05))
            kill_mock.assert_not_called()

        with patch.object(debian_engine, '_is_process_alive', return_value=True), \
                patch.object(debian_engine, '_verify_tigervnc_pid_for_signal', return_value='match'), \
                patch.object(debian_engine.os, 'kill', side_effect=PermissionError('denied')):
            self.assertFalse(debian_engine._terminate_verified_viewers([55558], viewer, 5910, timeout_s=0.05))

    def test_focus_subprocess_sanitizes_env_and_fails_closed_on_timeout_or_error(self):
        captured = {}

        def fake_run(cmd, **kwargs):
            captured['cmd'] = cmd
            captured['env'] = kwargs.get('env', {})
            return _FakeCompleted(0, 'OK\n')

        with patch.dict(os.environ, {'PYTHONPATH': '/tmp/evil', 'DYLD_INSERT_LIBRARIES': '/tmp/x.dylib'}), \
                patch.object(debian_engine.subprocess, 'run', side_effect=fake_run):
            ok = debian_engine._focus_and_verify_tigervnc(12345, Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer'))
        self.assertTrue(ok)
        self.assertEqual(captured['cmd'][:4], [sys.executable, '-I', '-S', '-B'])
        self.assertNotIn('PYTHONPATH', captured['env'])
        self.assertNotIn('DYLD_INSERT_LIBRARIES', captured['env'])

        with patch.object(debian_engine.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['py'], 5)):
            self.assertFalse(debian_engine._focus_and_verify_tigervnc(12345, Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer')))
        with patch.object(debian_engine.subprocess, 'run', return_value=_FakeCompleted(9, '')):
            self.assertFalse(debian_engine._focus_and_verify_tigervnc(12345, Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer')))


class TestOpenVncSingleWindowStateMachine(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name).resolve()
        self.root.chmod(0o700)
        self.state_dir = self.root / 'state'
        self.state_dir.mkdir(mode=0o700)
        self.state_dir.chmod(0o700)
        self.src_disk = self.root / 'golden.raw'
        self.src_efi = self.root / 'golden.efi'
        with open(self.src_disk, 'wb') as f:
            f.truncate(600 * 1024 * 1024)
        self.src_disk.chmod(0o600)
        self.src_efi.write_bytes(b'\x00' * 131072)
        self.src_efi.chmod(0o600)
        artifacts.import_golden_template(self.state_dir, self.src_disk, self.src_efi)
        self.ctrl = debian_engine.DebianController(self.state_dir, ROOT)
        self.vm = self.ctrl.create_vm({'name': 'vnc-dedup', 'cpus': 2, 'memory_gib': 4})['vm']
        self.viewer = Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer')

    def tearDown(self):
        self._td.cleanup()

    def _run_open_vnc(
        self,
        existing: list[dict],
        *,
        clip_eff: bool = True,
        established_pids: set[int] | None = None,
        focus_ok_pids: set[int] | None = None,
        terminate_ok: bool = True,
    ):
        established = established_pids if established_pids is not None else set()
        focus_ok = focus_ok_pids if focus_ok_pids is not None else set()
        status = {'gvproxy_pid': os.getpid(), 'vnc_ready': True, 'clipboard_enabled': clip_eff}
        fake_proc = type('FakeProc', (), {'pid': 77777, 'poll': lambda self: None})()

        with patch.object(self.ctrl, '_live_state', return_value=('running', status, os.getpid())), \
                patch.object(self.ctrl, '_verify_gvproxy_listening', return_value=None), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=self.viewer), \
                patch.object(debian_engine, '_find_tigervnc_viewers', return_value=existing), \
                patch.object(debian_engine, '_tigervnc_has_established_connection', side_effect=lambda p, _port: p in established), \
                patch.object(debian_engine, '_focus_and_verify_tigervnc', side_effect=lambda p, _v: p in focus_ok), \
                patch.object(debian_engine, '_terminate_verified_viewers', return_value=terminate_ok) as term_mock, \
                patch.object(debian_engine, '_open_tigervnc', return_value=fake_proc) as launch_mock:
            res = self.ctrl.action('vnc-dedup', {'action': 'open-vnc'})
            return res, term_mock, launch_mock

    def test_reuse_existing_connected_and_verified_window(self):
        existing = [{'pid': 41001, 'comm': str(self.viewer), 'etime_sec': 30, 'args': [], 'clipboard_mode': 'enabled'}]
        res, term_mock, launch_mock = self._run_open_vnc(
            existing, clip_eff=True, established_pids={41001}, focus_ok_pids={41001},
        )
        self.assertTrue(res['ok'])
        self.assertTrue(res['reused'])
        term_mock.assert_not_called()
        launch_mock.assert_not_called()

    def test_fast_double_click_within_5s_reuses_only_when_clipboard_matches(self):
        existing_ok = [{'pid': 41002, 'comm': str(self.viewer), 'etime_sec': 2, 'args': [], 'clipboard_mode': 'enabled'}]
        res, term_mock, launch_mock = self._run_open_vnc(existing_ok, clip_eff=True)
        self.assertTrue(res['reused'])
        self.assertIn('正在打开', res['message'])
        term_mock.assert_not_called()
        launch_mock.assert_not_called()

        # Clipboard mismatch within 5s must NOT take fast-click shortcut: must terminate & relaunch.
        existing_conflict = [{'pid': 41003, 'comm': str(self.viewer), 'etime_sec': 2, 'args': [], 'clipboard_mode': 'enabled'}]
        res2, term_mock2, launch_mock2 = self._run_open_vnc(existing_conflict, clip_eff=False)
        self.assertFalse(res2['reused'])
        term_mock2.assert_called_once()
        self.assertEqual(term_mock2.call_args.args[0], [41003])
        launch_mock2.assert_called_once()

    def test_focus_failure_replaces_old_window_with_single_new_viewer(self):
        existing = [{'pid': 41004, 'comm': str(self.viewer), 'etime_sec': 60, 'args': [], 'clipboard_mode': 'enabled'}]
        res, term_mock, launch_mock = self._run_open_vnc(
            existing, clip_eff=True, established_pids={41004}, focus_ok_pids=set(),
        )
        self.assertFalse(res['reused'])
        term_mock.assert_called_once()
        self.assertEqual(term_mock.call_args.args[0], [41004])
        launch_mock.assert_called_once()

    def test_disconnected_dead_window_replaced_instead_of_reused(self):
        existing = [{'pid': 41005, 'comm': str(self.viewer), 'etime_sec': 120, 'args': [], 'clipboard_mode': 'enabled'}]
        res, term_mock, launch_mock = self._run_open_vnc(
            existing, clip_eff=True, established_pids=set(), focus_ok_pids={41005},
        )
        self.assertFalse(res['reused'])
        term_mock.assert_called_once()
        self.assertEqual(term_mock.call_args.args[0], [41005])
        launch_mock.assert_called_once()

    def test_multiple_duplicates_focuses_newest_and_closes_extras(self):
        existing = [
            {'pid': 41010, 'comm': str(self.viewer), 'etime_sec': 300, 'args': [], 'clipboard_mode': 'enabled'},
            {'pid': 41011, 'comm': str(self.viewer), 'etime_sec': 25, 'args': [], 'clipboard_mode': 'enabled'},
        ]
        res, term_mock, launch_mock = self._run_open_vnc(
            existing, clip_eff=True, established_pids={41010, 41011}, focus_ok_pids={41011},
        )
        self.assertTrue(res['reused'])
        term_mock.assert_called_once()
        self.assertEqual(term_mock.call_args.args[0], [41010])
        launch_mock.assert_not_called()

    def test_unknown_clipboard_conflict_and_stubborn_viewer_raises_409_without_launching(self):
        existing = [{'pid': 41020, 'comm': str(self.viewer), 'etime_sec': 20, 'args': [], 'clipboard_mode': 'unknown'}]
        with self.assertRaises(debian_engine.DebianControllerError) as ctx:
            self._run_open_vnc(existing, clip_eff=True, established_pids={41020}, focus_ok_pids={41020}, terminate_ok=False)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, 'vnc_viewer_busy')

    def test_terminate_reverify_skips_unrelated_reused_pid(self):
        with patch.object(debian_engine, '_is_process_alive', return_value=True), \
                patch.object(debian_engine, '_verify_tigervnc_pid_for_signal', return_value='other'), \
                patch.object(debian_engine.os, 'kill') as kill_mock:
            ok = debian_engine._terminate_verified_viewers([55555], self.viewer, 5910, timeout_s=0.1)
        self.assertTrue(ok)
        kill_mock.assert_not_called()

    def test_ps_probe_failure_fails_closed_with_503_and_never_launches(self):
        status = {'gvproxy_pid': os.getpid(), 'vnc_ready': True, 'clipboard_enabled': False}
        with patch.object(self.ctrl, '_live_state', return_value=('running', status, os.getpid())), \
                patch.object(self.ctrl, '_verify_gvproxy_listening', return_value=None), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=self.viewer), \
                patch.object(debian_engine, '_find_tigervnc_viewers', return_value=None), \
                patch.object(debian_engine, '_open_tigervnc') as launch_mock:
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                self.ctrl.action('vnc-dedup', {'action': 'open-vnc'})
        self.assertEqual(ctx.exception.status, 503)
        self.assertEqual(ctx.exception.code, 'vnc_viewer_probe_failed')
        launch_mock.assert_not_called()

    def test_concurrent_open_vnc_calls_launch_exactly_once(self):
        status = {'gvproxy_pid': os.getpid(), 'vnc_ready': True, 'clipboard_enabled': True}
        entered = threading.Event()
        release = threading.Event()
        launch_calls = []

        def slow_launch(viewer, port, pw, **kwargs):
            launch_calls.append((viewer, port))
            entered.set()
            release.wait(timeout=3.0)
            return type('FakeProc', (), {'pid': 77778, 'poll': lambda self: None})()

        results = {}
        errors = []

        def worker(key):
            try:
                results[key] = self.ctrl.action('vnc-dedup', {'action': 'open-vnc'})
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        with patch.object(self.ctrl, '_live_state', return_value=('running', status, os.getpid())), \
                patch.object(self.ctrl, '_verify_gvproxy_listening', return_value=None), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=self.viewer), \
                patch.object(debian_engine, '_find_tigervnc_viewers', return_value=[]), \
                patch.object(debian_engine, '_open_tigervnc', side_effect=slow_launch):
            t1 = threading.Thread(target=worker, args=('first',))
            t1.start()
            self.assertTrue(entered.wait(timeout=2.0))
            t2 = threading.Thread(target=worker, args=('second',))
            t2.start()
            t2.join(timeout=2.0)
            release.set()
            t1.join(timeout=2.0)

        self.assertEqual(errors, [])
        self.assertEqual(len(launch_calls), 1)
        self.assertFalse(results['first']['reused'])
        self.assertTrue(results['second']['reused'])

    def test_record_viewer_proc_evicts_exited_handles(self):
        dead = type('DeadProc', (), {'pid': 81001, 'poll': lambda self: 0})()
        live = type('LiveProc', (), {'pid': 81002, 'poll': lambda self: None})()
        self.ctrl._record_viewer_proc(dead)
        self.ctrl._record_viewer_proc(live)
        self.assertNotIn(81001, self.ctrl._viewer_procs)
        self.assertIn(81002, self.ctrl._viewer_procs)

    def test_focus_ok_but_stubborn_extra_duplicate_raises_409(self):
        existing = [
            {'pid': 42010, 'comm': str(self.viewer), 'etime_sec': 300, 'args': [], 'clipboard_mode': 'enabled'},
            {'pid': 42011, 'comm': str(self.viewer), 'etime_sec': 25, 'args': [], 'clipboard_mode': 'enabled'},
        ]
        with self.assertRaises(debian_engine.DebianControllerError) as ctx:
            self._run_open_vnc(
                existing, clip_eff=True, established_pids={42010, 42011},
                focus_ok_pids={42011}, terminate_ok=False,
            )
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, 'vnc_viewer_busy')


class TestPlan011ThreeStateViewerClipboard(unittest.TestCase):
    """PLAN_011 B1: three-state viewer parser and host_to_guest viewer replacement (appended)."""

    setUp = TestOpenVncSingleWindowStateMachine.setUp
    tearDown = TestOpenVncSingleWindowStateMachine.tearDown

    def test_parse_mode3_recognises_one_way_pair_and_rejects_ambiguity(self):
        f = debian_engine._parse_tigervnc_clipboard_mode3
        self.assertEqual(f(['-Shared', '-PasswordFile', '/dev/stdin', '127.0.0.1::5901']), 'enabled')
        self.assertEqual(f(['-AcceptClipboard=1', '-SendClipboard=1', '-MaxCutText=1048576']), 'enabled')
        self.assertEqual(f(['-AcceptClipboard=0', '-SendClipboard=0']), 'disabled')
        self.assertEqual(f(['-AcceptClipboard=0', '-SendClipboard=1']), 'host_to_guest')
        self.assertEqual(f(['-AcceptClipboard=0', '-SendClipboard=1', '-MaxCutText=1048576']), 'host_to_guest')
        self.assertEqual(f(['-AcceptClipboard=0', '-SendClipboard=1', '-PasswordFile', '/tmp/clipboard-cuttext']), 'host_to_guest')
        for bad in (
            ['-AcceptClipboard=1', '-SendClipboard=0'],
            ['-AcceptClipboard=0', '-SendClipboard=1', '-MaxCutText=1', '-MaxCutText=2'],
            ['-AcceptClipboard=0', '-SendClipboard=1', '-MaxCutText=abc'],
            ['-AcceptClipboard=0', '-SendClipboard=1', '-MaxCutText='],
            ['-AcceptClipboard=0', '-SendClipboard=1', '-MaxCutText=12345678901'],
            ['-AcceptClipboard=0', '-SendClipboard=1', '-SetPrimary=0', '-SendPrimary=1', '-CutTextExtra'],
            ['-AcceptClipboard=0', '-SendClipboard=1', '-SendClipboard=1'],
            ['-AcceptClipboard=0'],
            ['-Shared', '-PasswordFile'],
        ):
            self.assertEqual(f(bad), 'unknown', bad)
        # The two-state parser keeps its historical answer for the one-way pair.
        self.assertEqual(debian_engine._parse_tigervnc_clipboard_mode(['-AcceptClipboard=0', '-SendClipboard=1']), 'unknown')

    def _open(self, status: dict, existing: list[dict], *, entry_mode: str):
        import debian_registry as dreg
        dreg.set_debian_clipboard(self.state_dir, 'vnc-dedup', mode=entry_mode)
        fake_proc = type('FakeProc', (), {'pid': 77778, 'poll': lambda self: None})()
        with patch.object(self.ctrl, '_live_state', return_value=('running', status, os.getpid())), \
                patch.object(self.ctrl, '_verify_gvproxy_listening', return_value=None), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=self.viewer), \
                patch.object(debian_engine, '_find_tigervnc_viewers', return_value=existing), \
                patch.object(debian_engine, '_tigervnc_has_established_connection', return_value=True), \
                patch.object(debian_engine, '_focus_and_verify_tigervnc', return_value=True), \
                patch.object(debian_engine, '_terminate_verified_viewers', return_value=True) as term_mock, \
                patch.object(debian_engine, '_open_tigervnc', return_value=fake_proc) as launch_mock:
            res = self.ctrl.action('vnc-dedup', {'action': 'open-vnc'})
        return res, term_mock, launch_mock

    def test_tightened_config_replaces_bidirectional_viewer_with_host_to_guest(self):
        status = {'gvproxy_pid': os.getpid(), 'vnc_ready': True, 'clipboard_enabled': True, 'clipboard_mode': 'bidirectional'}
        existing = [{'pid': 43001, 'comm': str(self.viewer), 'etime_sec': 60, 'args': [], 'clipboard_mode': 'enabled'}]
        res, term_mock, launch_mock = self._open(status, existing, entry_mode='host_to_guest')
        self.assertFalse(res['reused'])
        self.assertEqual(res['clipboard_mode'], 'host_to_guest')
        self.assertIn('third_party_client_warning', res)
        term_mock.assert_called_once()
        self.assertEqual(term_mock.call_args.args[0], [43001])
        launch_mock.assert_called_once()
        self.assertEqual(launch_mock.call_args.kwargs, {'clipboard_mode': 'host_to_guest'})

    def test_matching_host_to_guest_viewer_is_reused(self):
        status = {'gvproxy_pid': os.getpid(), 'vnc_ready': True, 'clipboard_enabled': True, 'clipboard_mode': 'host_to_guest'}
        existing = [{'pid': 43002, 'comm': str(self.viewer), 'etime_sec': 60, 'args': [], 'clipboard_mode': 'host_to_guest'}]
        res, term_mock, launch_mock = self._open(status, existing, entry_mode='host_to_guest')
        self.assertTrue(res['reused'])
        term_mock.assert_not_called()
        launch_mock.assert_not_called()

    def test_unknown_viewer_mode_is_never_trusted(self):
        status = {'gvproxy_pid': os.getpid(), 'vnc_ready': True, 'clipboard_enabled': True, 'clipboard_mode': 'host_to_guest'}
        existing = [{'pid': 43003, 'comm': str(self.viewer), 'etime_sec': 2, 'args': [], 'clipboard_mode': 'unknown'}]
        res, term_mock, launch_mock = self._open(status, existing, entry_mode='host_to_guest')
        self.assertFalse(res['reused'])
        term_mock.assert_called_once()
        launch_mock.assert_called_once()


if __name__ == '__main__':
    unittest.main()
