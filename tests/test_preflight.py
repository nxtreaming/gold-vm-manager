"""PLAN_011 Wave-2: clipboard mode chain, viewer trust boundary, read-only preflight,
golden rollback lock discipline and content-free fault manifest export.

Run: python3 -B -m unittest discover -s tests -p test_preflight.py -v
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import bootstrap  # noqa: E402
import debian_artifacts as artifacts  # noqa: E402
import debian_engine  # noqa: E402
import debian_launcher  # noqa: E402
import debian_registry as dreg  # noqa: E402
import platform_compat as pcompat  # noqa: E402


def _no_rich_clipboard():
    return patch.object(debian_engine.clipboard_guard, 'inspect_host_clipboard', return_value={
        'protected_rich': False, 'categories': [], 'recommended_mode': 'ok', 'probe_status': 'ok',
    })


def _rich_clipboard():
    return patch.object(debian_engine.clipboard_guard, 'inspect_host_clipboard', return_value={
        'protected_rich': True, 'categories': ['excel_spreadsheet', 'bogus-category'],
        'recommended_mode': 'host_to_guest', 'probe_status': 'ok',
    })


def _windows_pcompat():
    """A pcompat stand-in that only flips IS_WINDOWS for debian_engine's own checks.

    Helper functions keep their real (macOS/Linux) implementation, so file I/O in the
    registry is unaffected; only debian_engine's `pcompat.IS_WINDOWS` branches change.
    """
    attrs = {k: getattr(pcompat, k) for k in dir(pcompat) if not k.startswith('__')}
    attrs['IS_WINDOWS'] = True
    return patch.object(debian_engine, 'pcompat', SimpleNamespace(**attrs))


def _lock_free_from_other_thread(lock) -> bool:
    """True when another thread can take `lock` right now (i.e. the caller does not hold it)."""
    result = {}

    def probe():
        got = lock.acquire(timeout=0.5)
        result['free'] = got
        if got:
            lock.release()

    t = threading.Thread(target=probe)
    t.start()
    t.join(2)
    return bool(result.get('free'))


class _FakeProc:
    def __init__(self, pid: int, *, hang: bool = False) -> None:
        self.pid = pid
        self.terminated = False
        self.killed = False
        self._hang = hang

    def poll(self):
        return 0 if (self.killed or (self.terminated and not self._hang)) else None

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        if self._hang and not self.killed:
            raise subprocess.TimeoutExpired('viewer', timeout)
        return 0


class _ControllerFixture(unittest.TestCase):
    VM = 'pf-vm'

    def setUp(self):
        tmp_base = '/private/tmp' if Path('/private/tmp').is_dir() else tempfile.gettempdir()
        self.root = Path(tempfile.mkdtemp(prefix='gold-pf-test-', dir=tmp_base)).resolve(strict=True)
        self.root.chmod(0o700)
        self.addCleanup(lambda: shutil.rmtree(self.root, ignore_errors=True))
        self.home = self.root / 'home'
        self.state_dir = self.home / 'state'
        for d in (self.home, self.state_dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            d.chmod(0o700)
        src = self.root / 'src-golden'
        src.mkdir(mode=0o700)
        disk = src / 'disk.raw'
        with disk.open('wb') as f:
            f.truncate(600 * 1024 * 1024)
        disk.chmod(0o600)
        efi = src / 'efi-vars.bin'
        efi.write_bytes(b'\x00' * 131072)
        efi.chmod(0o600)
        artifacts.import_golden_template(self.state_dir, disk, efi)
        self.events = []
        self.ctrl = debian_engine.DebianController(self.state_dir, ROOT, event_cb=lambda *a: self.events.append(a))
        self.vm = self.ctrl.create_vm({'name': self.VM, 'cpus': 2, 'memory_gib': 4})['vm']
        self.vm_id = self.vm['vm_id']
        self.vdir = dreg.vm_dir(self.state_dir, self.vm_id)

    def entry(self) -> dict:
        return dreg.load_debian_registry(self.state_dir)['vms'][self.VM]

    def legacy_source(self, text: str) -> Path:
        src = self.state_dir / f'legacy-src-{len(list(self.state_dir.glob("legacy-src-*")))}'
        src.mkdir(mode=0o700)
        (src / 'debian_launcher.py').write_text(text, encoding='utf-8')
        return src


class LauncherClipboardChainTests(_ControllerFixture):
    """B1: engine -> launcher argv -> launcher argparse -> guest Xvnc flags, per mode."""

    def _spawn(self, mode: str, *, enabled=None):
        argvs = []
        kwargs = {'clipboard_mode': mode}
        if enabled is not None:
            kwargs['clipboard_enabled'] = enabled
        with patch.object(debian_engine.subprocess, 'Popen', side_effect=lambda argv, **kw: (argvs.append(argv), _FakeProc(4242))[1]), \
                patch.object(debian_engine, '_reap_process'):
            self.ctrl._spawn_launcher(self.VM, self.vm_id, 'offline', self.vm['vnc_port'], **kwargs)
        return argvs

    def test_current_launcher_receives_clipboard_mode_for_every_mode(self):
        expected_tail = {
            'off': ['--clipboard-mode', 'off', '--no-clipboard'],
            'host_to_guest': ['--clipboard-mode', 'host_to_guest'],
            'bidirectional': ['--clipboard-mode', 'bidirectional'],
        }
        for mode, tail in expected_tail.items():
            with self.subTest(mode=mode):
                argvs = self._spawn(mode)
                self.assertEqual(len(argvs), 1)
                argv = argvs[0]
                idx = argv.index('--network-mode')
                self.assertEqual(argv[idx + 2:], tail)
                reservation = debian_engine.registry.read_private(self.vdir / 'status.json')
                self.assertEqual(reservation['clipboard_mode'], mode)
                self.assertEqual(reservation['clipboard_enabled'], mode != 'off')

                # The launcher's own parser accepts the exact tail and resolves the same mode.
                captured = {}
                with patch.object(debian_launcher, 'run_vm', side_effect=lambda **kw: captured.update(kw) or 0), \
                        patch.object(debian_launcher.diag, 'configure_sink'):
                    rc = debian_launcher.main(['--state-dir', str(self.state_dir), '--vm-id', self.vm_id, *tail])
                self.assertEqual(rc, 0)
                self.assertEqual(captured['clipboard_mode'], mode)
                if captured['clipboard_enabled'] is not None:
                    self.assertEqual(captured['clipboard_enabled'], mode != 'off')
        # Metadata only: the build that last started this VM is recorded.
        self.assertEqual(self.entry().get('last_started_build_number'), bootstrap.BUILD_NUMBER)

    def test_guest_script_enforces_host_to_guest_one_way(self):
        script = debian_launcher._build_guest_boot_script(network_mode='offline', share_mounts=[], clipboard_mode='host_to_guest')
        self.assertIn('CLIP_ENABLED=1', script)
        self.assertIn('CLIP_SEND=0', script)
        with self.assertRaises(ValueError):
            debian_launcher._build_guest_boot_script(network_mode='offline', share_mounts=[], clipboard_mode='host_to_guest', clipboard_enabled=False)

    def test_invalid_mode_is_rejected_before_any_reservation(self):
        with patch.object(debian_engine.subprocess, 'Popen', side_effect=AssertionError('must not spawn')):
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                self.ctrl._spawn_launcher(self.VM, self.vm_id, 'offline', self.vm['vnc_port'], clipboard_mode='guest_to_host')
        self.assertEqual((ctx.exception.code, ctx.exception.status), ('invalid_clipboard_setting', 400))
        self.assertFalse((self.vdir / 'status.json').exists())

    def test_legacy_launcher_refuses_host_to_guest_and_falls_back_for_off_and_bidirectional(self):
        self.ctrl.source_dir = self.legacy_source(
            "LAUNCHER_CAPABILITIES = ('headless', 'no-clipboard')\n"
            "# accepts --no-clipboard\n"
        )
        with patch.object(debian_engine.subprocess, 'Popen', side_effect=AssertionError('must not spawn')):
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                self.ctrl._spawn_launcher(self.VM, self.vm_id, 'offline', self.vm['vnc_port'], clipboard_mode='host_to_guest')
        self.assertEqual((ctx.exception.code, ctx.exception.status), ('launcher_outdated', 409))
        self.assertFalse((self.vdir / 'status.json').exists(), 'no reservation may be written on refusal')

        argv_off = self._spawn('off')[0]
        self.assertEqual(argv_off[argv_off.index('--network-mode') + 2:], ['--no-clipboard'])
        self.assertNotIn('--clipboard-mode', argv_off)
        argv_bi = self._spawn('bidirectional')[0]
        self.assertEqual(argv_bi[argv_bi.index('--network-mode') + 2:], [])

        # A launcher that knows neither flag: 'off' cannot be passed, so the reservation stays unknown.
        self.ctrl.source_dir = self.legacy_source("LAUNCHER_CAPABILITIES = ('headless',)\n")
        argv_none = self._spawn('off')[0]
        self.assertEqual(argv_none[argv_none.index('--network-mode') + 2:], [])
        reservation = debian_engine.registry.read_private(self.vdir / 'status.json')
        self.assertIsNone(reservation['clipboard_mode'])
        self.assertIsNone(reservation['clipboard_enabled'])

    def test_start_action_passes_resolved_mode(self):
        dreg.set_debian_clipboard(self.state_dir, self.VM, mode='host_to_guest')
        with patch.object(artifacts, 'golden_status', return_value={
            'gvproxy_ready': True, 'mihomo_ready': True, 'golden_ready': True, 'helper_ready': True,
        }), patch.object(self.ctrl, '_spawn_launcher') as spawn:
            res = self.ctrl.action(self.VM, {'action': 'start', 'network_mode': 'offline'})
        self.assertTrue(res['ok'])
        self.assertEqual(spawn.call_args.kwargs['clipboard_mode'], 'host_to_guest')
        self.assertIs(spawn.call_args.kwargs['clipboard_enabled'], True)


class ViewerTrustBoundaryTests(unittest.TestCase):
    """H3: the host viewer argv is the boundary; conflicts raise ValueError before any spawn."""

    def test_viewer_args_table(self):
        f = debian_engine._viewer_clipboard_args
        self.assertEqual(f(), ['-AcceptClipboard=1', '-SendClipboard=1', '-MaxCutText=1048576'])
        self.assertEqual(f(False), ['-AcceptClipboard=0', '-SendClipboard=0'])
        self.assertEqual(f(True, 'host_to_guest'), ['-AcceptClipboard=0', '-SendClipboard=1', '-MaxCutText=1048576'])
        self.assertEqual(f(False, 'off'), ['-AcceptClipboard=0', '-SendClipboard=0'])
        self.assertEqual(f(True, 'off'), ['-AcceptClipboard=0', '-SendClipboard=0'])
        self.assertEqual(f(clipboard_mode='bidirectional'), ['-AcceptClipboard=1', '-SendClipboard=1', '-MaxCutText=1048576'])
        for kwargs in (
            {'clipboard_mode': 'guest_to_host'},
            {'clipboard_mode': ''},
            {'clipboard_enabled': False, 'clipboard_mode': 'host_to_guest'},
            {'clipboard_enabled': False, 'clipboard_mode': 'bidirectional'},
            {'clipboard_enabled': 1, 'clipboard_mode': 'off'},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                f(**kwargs)

    def test_open_tigervnc_host_to_guest_argv_has_no_password(self):
        password = 'pfTest12'
        argvs = []
        with patch.object(debian_engine.subprocess, 'Popen', side_effect=lambda argv, **kw: (argvs.append(argv), _FakeProc(5151))[1]), \
                patch.object(debian_engine, '_reap_process'):
            proc = debian_engine._open_tigervnc(Path('/test/vncviewer'), 5901, password, clipboard_mode='host_to_guest')
        self.assertEqual(proc.pid, 5151)
        argv = argvs[0]
        self.assertEqual(argv[:2], ['/test/vncviewer', '-Shared'])
        self.assertIn('-AcceptClipboard=0', argv)
        self.assertIn('-SendClipboard=1', argv)
        self.assertIn('-MaxCutText=1048576', argv)
        self.assertEqual(argv[-1], '127.0.0.1::5901')
        self.assertNotIn(password, ' '.join(argv))
        self.assertEqual(debian_engine._parse_tigervnc_clipboard_mode3(argv[1:]), 'host_to_guest')

    def test_open_tigervnc_conflict_raises_value_error_without_spawning(self):
        with patch.object(debian_engine.subprocess, 'Popen', side_effect=AssertionError('must not spawn')):
            with self.assertRaises(ValueError) as ctx:
                debian_engine._open_tigervnc(Path('/test/vncviewer'), 5901, 'pfTest12', clipboard_enabled=False, clipboard_mode='bidirectional')
        self.assertNotIsInstance(ctx.exception, debian_engine.DebianControllerError)

    def test_viewer_mode_round_trip_through_parser(self):
        for mode, expected in debian_engine._VIEWER_MODE_BY_CLIPBOARD.items():
            with self.subTest(mode=mode):
                args = ['-Shared', *debian_engine._VIEWER_CLIP_ARGS[mode], '-PasswordFile', '/dev/stdin', '127.0.0.1::5901']
                self.assertEqual(debian_engine._parse_tigervnc_clipboard_mode3(args), expected)

    def test_rich_clipboard_warning_is_content_free_and_never_raises(self):
        with _rich_clipboard():
            w = debian_engine._rich_clipboard_warning()
        self.assertEqual(w['code'], 'rich_clipboard_detected')
        self.assertEqual(w['recommended_mode'], 'host_to_guest')
        self.assertNotIn('bogus-category', w['categories'])
        with _no_rich_clipboard():
            self.assertIsNone(debian_engine._rich_clipboard_warning())
        with patch.object(debian_engine.clipboard_guard, 'inspect_host_clipboard', side_effect=OSError('probe failed')):
            self.assertIsNone(debian_engine._rich_clipboard_warning())


class WindowsViewerTrackingTests(_ControllerFixture):
    """N5: Windows has no argv probe; viewers this controller launched are tracked and closed."""

    def test_terminate_tracked_viewers_respects_vm_and_keep(self):
        p_bi = _FakeProc(9001)
        p_h2g = _FakeProc(9002)
        p_other = _FakeProc(9003)
        self.ctrl._record_viewer_proc(p_bi, self.VM, 'bidirectional')
        self.ctrl._record_viewer_proc(p_h2g, self.VM, 'host_to_guest')
        self.ctrl._record_viewer_proc(p_other, 'other-vm', 'bidirectional')

        # Not Windows: no-op.
        self.assertEqual(self.ctrl._terminate_tracked_viewers(self.VM), 0)
        self.assertFalse(p_bi.terminated)

        rank = debian_engine._clipboard_rank
        with _windows_pcompat():
            closed = self.ctrl._terminate_tracked_viewers(self.VM, keep=lambda m: rank(m) <= rank('host_to_guest'))
            self.assertEqual(closed, 1)
            self.assertTrue(p_bi.terminated)
            self.assertFalse(p_h2g.terminated)
            self.assertFalse(p_other.terminated)
            self.assertEqual(self.ctrl._tracked_viewer_vms(), {self.VM, 'other-vm'})
            self.assertEqual(self.ctrl._terminate_tracked_viewers(self.VM), 1)
            self.assertTrue(p_h2g.terminated)
            self.assertEqual(self.ctrl._tracked_viewer_vms(), {'other-vm'})
            self.assertFalse(p_other.terminated)

    def test_unknown_mode_viewer_is_never_spared_and_hung_viewer_is_killed(self):
        hung = _FakeProc(9101, hang=True)
        self.ctrl._record_viewer_proc(hung, self.VM, 'not-a-mode')
        with _windows_pcompat():
            closed = self.ctrl._terminate_tracked_viewers(self.VM, keep=lambda m: True, timeout_s=0.01)
        self.assertEqual(closed, 1)
        self.assertTrue(hung.terminated)
        self.assertTrue(hung.killed)

    def test_windows_open_vnc_closes_other_mode_viewers_and_records_target_mode(self):
        dreg.set_debian_clipboard(self.state_dir, self.VM, mode='host_to_guest')
        old = _FakeProc(9201)
        same = _FakeProc(9202)
        self.ctrl._record_viewer_proc(old, self.VM, 'bidirectional')
        self.ctrl._record_viewer_proc(same, self.VM, 'host_to_guest')
        new_proc = _FakeProc(9203)
        status = {'gvproxy_pid': os.getpid(), 'vnc_ready': True, 'clipboard_enabled': True, 'clipboard_mode': 'bidirectional'}
        with _windows_pcompat(), \
                patch.object(self.ctrl, '_live_state', return_value=('running', status, os.getpid())), \
                patch.object(self.ctrl, '_verify_gvproxy_listening', return_value=None), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=Path('/test/vncviewer.exe')), \
                patch.object(debian_engine, '_open_tigervnc', return_value=new_proc) as launch:
            res = self.ctrl.action(self.VM, {'action': 'open-vnc'})
        self.assertEqual(res['clipboard_mode'], 'host_to_guest')
        self.assertIn('third_party_client_warning', res)
        self.assertTrue(old.terminated)
        self.assertFalse(same.terminated)
        self.assertEqual(launch.call_args.kwargs['clipboard_mode'], 'host_to_guest')
        self.assertIs(launch.call_args.kwargs['clipboard_enabled'], True)
        self.assertEqual(self.ctrl._viewer_meta.get(9203), (self.VM, 'host_to_guest'))


class ClipboardSettingTests(_ControllerFixture):
    def test_state_rows_expose_mode_fields(self):
        dreg.set_debian_clipboard(self.state_dir, self.VM, mode='host_to_guest')
        row = self.ctrl.state()['vms'][0]
        self.assertEqual(row['clipboard_mode'], 'host_to_guest')
        self.assertIs(row['clipboard_enabled'], True)
        self.assertIsNone(row['clipboard_mode_effective'])
        self.assertIn('golden_rollback_active', self.ctrl.state())

    def test_invalid_payloads_are_rejected(self):
        for payload in ({}, {'foo': 1}, {'enabled': 1}, {'mode': 'guest_to_host'}, {'mode': None},
                        {'enabled': True, 'mode': 'off'}, {'enabled': False, 'mode': 'host_to_guest'}, ['off']):
            with self.subTest(payload=payload):
                with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                    self.ctrl.set_clipboard(self.VM, payload)
                self.assertEqual((ctx.exception.code, ctx.exception.status), ('invalid_clipboard_setting', 400))
        self.assertNotIn(self.VM, self.ctrl.operations)

    def test_tightening_closes_looser_tracked_viewers_and_loosening_warns_on_rich_clipboard(self):
        with patch.object(self.ctrl, '_terminate_tracked_viewers', return_value=2) as term, _no_rich_clipboard():
            res = self.ctrl.set_clipboard(self.VM, {'mode': 'host_to_guest'})
        self.assertEqual(res['clipboard_mode'], 'host_to_guest')
        self.assertIs(res['clipboard_enabled'], True)
        self.assertEqual(res['viewers_closed'], 2)
        self.assertIn('已自动关闭 2 个', res['message'])
        keep = term.call_args.kwargs['keep']
        self.assertFalse(keep('bidirectional'))
        self.assertTrue(keep('host_to_guest'))
        self.assertTrue(keep('off'))
        self.assertNotIn('rich_clipboard_warning', res)

        # {enabled: true} never widens host_to_guest back to bidirectional.
        with patch.object(self.ctrl, '_terminate_tracked_viewers', return_value=0) as term2:
            res2 = self.ctrl.set_clipboard(self.VM, {'enabled': True})
        self.assertEqual(res2['clipboard_mode'], 'host_to_guest')
        term2.assert_not_called()

        with patch.object(self.ctrl, '_terminate_tracked_viewers', return_value=0) as term3, _rich_clipboard():
            res3 = self.ctrl.set_clipboard(self.VM, {'mode': 'bidirectional'})
        term3.assert_not_called()
        self.assertEqual(res3['clipboard_mode'], 'bidirectional')
        self.assertEqual(res3['rich_clipboard_warning']['code'], 'rich_clipboard_detected')
        self.assertTrue(any(e[1] == 'clipboard_rich_warning' for e in self.events))
        self.assertNotIn(self.VM, self.ctrl.operations)

    def test_open_vnc_rich_probe_is_opt_in_and_only_for_bidirectional(self):
        status = {'gvproxy_pid': os.getpid(), 'vnc_ready': True, 'clipboard_enabled': True, 'clipboard_mode': 'bidirectional'}
        probe = Mock(return_value={'protected_rich': True, 'categories': [], 'probe_status': 'ok'})
        with patch.object(self.ctrl, '_live_state', return_value=('running', status, os.getpid())), \
                patch.object(self.ctrl, '_verify_gvproxy_listening', return_value=None), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=Path('/test/viewer')), \
                patch.object(debian_engine, '_find_tigervnc_viewers', return_value=[]), \
                patch.object(debian_engine, '_open_tigervnc', return_value=_FakeProc(9301)), \
                patch.object(debian_engine.clipboard_guard, 'inspect_host_clipboard', probe):
            res = self.ctrl.action(self.VM, {'action': 'open-vnc'})
            probe.assert_not_called()
            self.assertNotIn('rich_clipboard_warning', res)
            res2 = self.ctrl.action(self.VM, {'action': 'open-vnc', 'check_rich_clipboard': True})
            self.assertEqual(res2['rich_clipboard_warning']['code'], 'rich_clipboard_detected')
            with self.assertRaises(debian_engine.DebianControllerError):
                self.ctrl.action(self.VM, {'action': 'open-vnc', 'check_rich_clipboard': 'yes'})
            with self.assertRaises(debian_engine.DebianControllerError):
                self.ctrl.action(self.VM, {'action': 'shutdown', 'check_rich_clipboard': True})


class VmPreflightTests(_ControllerFixture):
    GSTATUS = {'helper_ready': False, 'gvproxy_ready': True, 'mihomo_ready': True, 'golden_ready': True}

    def _checks(self, res) -> dict:
        return {c['id']: c for c in res['checks']}

    def test_checks_run_outside_controller_lock_and_report_static_messages(self):
        seen = {}

        def port_probe(port):
            seen['port_free_lock_free'] = _lock_free_from_other_thread(self.ctrl.lock)
            return True

        def golden(*_a, **_k):
            seen['golden_lock_free'] = _lock_free_from_other_thread(self.ctrl.lock)
            return dict(self.GSTATUS)

        with patch.object(artifacts, 'golden_status', side_effect=golden), \
                patch.object(debian_engine, '_probe_loopback_port_free', side_effect=port_probe), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=None), \
                _no_rich_clipboard():
            res = self.ctrl.preflight_vm(self.VM)
        self.assertTrue(seen['port_free_lock_free'])
        self.assertTrue(seen['golden_lock_free'])
        checks = self._checks(res)
        self.assertEqual(res['state'], 'stopped')
        self.assertFalse(res['busy'])
        self.assertEqual(res['build_number'], bootstrap.BUILD_NUMBER)
        self.assertEqual(checks['vm_state']['code'], 'vm_stopped')
        self.assertEqual(checks['vnc_port']['code'], 'port_free')
        self.assertEqual(checks['run_lock']['code'], 'run_lock_free')
        self.assertEqual(checks['engine']['status'], 'fail')
        self.assertEqual(res['overall'], 'fail')
        for c in res['checks']:
            self.assertEqual(c['message'], debian_engine.PREFLIGHT_MESSAGES[c['code']])
        self.assertNotIn(str(self.state_dir), json.dumps(res, ensure_ascii=False))

    def test_busy_or_running_vm_skips_lock_and_port_probes(self):
        with self.ctrl.lock:
            self.ctrl.operations[self.VM] = {'action': 'start', 'started_at': 'now'}
        try:
            with patch.object(artifacts, 'golden_status', return_value=dict(self.GSTATUS)), \
                    patch.object(debian_engine, '_probe_loopback_port_free', side_effect=AssertionError('must not bind')), \
                    patch.object(debian_engine.dreg, 'is_vm_run_locked', side_effect=AssertionError('must not probe lock')), \
                    patch.object(debian_engine, '_tigervnc_viewer', return_value=None), \
                    _no_rich_clipboard():
                res = self.ctrl.preflight_vm(self.VM)
        finally:
            with self.ctrl.lock:
                self.ctrl.operations.pop(self.VM, None)
        checks = self._checks(res)
        self.assertTrue(res['busy'])
        self.assertEqual((checks['run_lock']['status'], checks['run_lock']['code']), ('warn', 'skipped_busy'))
        self.assertEqual((checks['vnc_port']['status'], checks['vnc_port']['code']), ('warn', 'skipped_busy'))

        status = {'gvproxy_pid': os.getpid(), 'vnc_ready': True}
        with patch.object(self.ctrl, '_live_state', return_value=('running', status, os.getpid())), \
                patch.object(artifacts, 'golden_status', return_value=dict(self.GSTATUS)), \
                patch.object(debian_engine, '_probe_loopback_port_free', side_effect=AssertionError('must not bind')), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=None), \
                _no_rich_clipboard():
            res2 = self.ctrl.preflight_vm(self.VM)
        self.assertEqual(self._checks(res2)['vnc_port']['code'], 'skipped_busy')
        self.assertEqual(self._checks(res2)['run_lock']['code'], 'skipped_busy')

    def test_qemu_img_info_u_and_codesign_run_outside_lock_plus_h1_copy(self):
        seen = {'argv': [], 'locks': []}

        class _Res:
            returncode = 0
            stdout = json.dumps({'format': 'qcow2'})

        def fake_run(cmd, **_kw):
            seen['argv'].append(list(cmd))
            seen['locks'].append(_lock_free_from_other_thread(self.ctrl.lock))
            return _Res()

        import managed_registry as mreg
        dreg.vm_dir(self.state_dir, self.vm_id)
        qcow = dreg.vm_dir(self.state_dir, self.vm_id) / 'disk.qcow2'
        qcow.write_bytes(b'QFI\xfb')
        with self.ctrl.lock:
            reg = dreg.load_debian_registry(self.state_dir)
            reg['vms'][self.VM]['disk_format'] = 'qcow2'
            mreg.write_private(dreg.registry_path(self.state_dir), reg)

        with patch.object(artifacts, 'golden_status', return_value=dict(self.GSTATUS)), \
                patch.object(artifacts, 'locate_qemu_img_binary', return_value=Path('/usr/bin/qemu-img')), \
                patch.object(debian_engine.subprocess, 'run', side_effect=fake_run), \
                patch.object(debian_engine, '_probe_loopback_port_free', return_value=True), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=None), \
                _no_rich_clipboard():
            res = self.ctrl.preflight_vm(self.VM)
        self.assertTrue(seen['argv'], 'qemu-img must have run')
        self.assertEqual(seen['argv'][0][1:4], ['info', '-U', '--output=json'])
        self.assertTrue(all(seen['locks']), f'subprocess.run must execute outside self.lock: {seen}')
        self.assertEqual(self._checks(res)['disk_image']['code'], 'qcow2_ok')
        self.assertIn('防止客机回写宿主机', debian_engine.RICH_CLIPBOARD_WARNING_TEXT)

    def test_macos_tightening_clipboard_closes_looser_viewers_and_legacy_effective_mode(self):
        dreg.set_debian_clipboard(self.state_dir, self.VM, mode='bidirectional')
        closed = []
        with patch.object(debian_engine.pcompat, 'IS_WINDOWS', False), \
                patch.object(self.ctrl, '_live_state', return_value=('running', {'clipboard_enabled': True}, 1234)), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=Path('/Applications/TigerVNC Viewer.app')), \
                patch.object(debian_engine, '_find_tigervnc_viewers', return_value=[
                    {'pid': 4242, 'clipboard_mode': 'bidirectional', 'etime_sec': 10},
                ]), \
                patch.object(debian_engine, '_terminate_verified_viewers', side_effect=lambda pids, *_a, **_k: closed.extend(pids) or True):
            res = self.ctrl.set_clipboard(self.VM, {'mode': 'host_to_guest'})
        self.assertEqual(closed, [4242])
        self.assertEqual(res['viewers_closed'], 1)
        # L9: legacy launcher only reporting clipboard_enabled=True still reflects bidirectional runtime state.
        self.assertEqual(res['clipboard_mode_effective'], 'bidirectional')

    def test_shares_are_reported_by_status_only_and_symlinks_rejected(self):
        real = self.home / 'work'
        real.mkdir(mode=0o700)
        link = self.home / 'work-link'
        link.symlink_to(real)
        shares = [
            {'id': 'a', 'name': 'work', 'path': str(real), 'read_only': True, 'enabled': True, 'invalid': False},
            {'id': 'b', 'name': 'linked', 'path': str(link), 'read_only': True, 'enabled': True, 'invalid': False},
            {'id': 'c', 'name': 'gone', 'path': str(self.home / 'missing'), 'read_only': True, 'enabled': True, 'invalid': False},
            {'id': 'd', 'name': 'off', 'path': str(real), 'read_only': True, 'enabled': False, 'invalid': False},
        ]
        with patch.object(debian_engine.dreg, 'read_debian_shares_for_ui', return_value=shares), \
                patch.object(artifacts, 'golden_status', return_value=dict(self.GSTATUS)), \
                patch.object(debian_engine, '_probe_loopback_port_free', return_value=True), \
                patch.object(debian_engine, '_tigervnc_viewer', return_value=None), \
                _no_rich_clipboard():
            res = self.ctrl.preflight_vm(self.VM)
        self.assertEqual(res['shares'], [
            {'name': 'work', 'status': 'ok'},
            {'name': 'linked', 'status': 'symlink_rejected'},
            {'name': 'gone', 'status': 'missing'},
            {'name': 'off', 'status': 'disabled'},
        ])
        self.assertEqual(self._checks(res)['shares']['code'], 'share_missing')
        self.assertNotIn(str(self.home), json.dumps(res, ensure_ascii=False))

    def test_clipboard_checks_follow_the_configured_mode(self):
        base = [
            patch.object(artifacts, 'golden_status', return_value=dict(self.GSTATUS)),
            patch.object(debian_engine, '_probe_loopback_port_free', return_value=True),
            patch.object(debian_engine, '_tigervnc_viewer', return_value=None),
        ]
        for p in base:
            p.start()
            self.addCleanup(p.stop)
        with _rich_clipboard():
            res = self.ctrl.preflight_vm(self.VM)
        self.assertEqual(self._checks(res)['clipboard']['code'], 'rich_clipboard_detected')
        self.assertEqual(self._checks(res)['clipboard']['recommended_mode'], 'host_to_guest')

        dreg.set_debian_clipboard(self.state_dir, self.VM, mode='host_to_guest')
        with patch.object(debian_engine.clipboard_guard, 'inspect_host_clipboard', side_effect=AssertionError('no probe for h2g')):
            res2 = self.ctrl.preflight_vm(self.VM)
        self.assertEqual(self._checks(res2)['launcher']['code'], 'launcher_ok')
        self.assertEqual(self._checks(res2)['clipboard']['code'], 'clipboard_host_to_guest')

        self.ctrl.source_dir = self.legacy_source("LAUNCHER_CAPABILITIES = ('headless', 'no-clipboard')\n")
        res3 = self.ctrl.preflight_vm(self.VM)
        self.assertEqual((self._checks(res3)['launcher']['status'], self._checks(res3)['launcher']['code']), ('fail', 'launcher_outdated'))

    def test_unknown_vm_is_404(self):
        with self.assertRaises(debian_engine.DebianControllerError) as ctx:
            self.ctrl.preflight_vm('nope')
        self.assertEqual((ctx.exception.code, ctx.exception.status), ('unknown_vm', 404))


class GoldenRollbackTests(_ControllerFixture):
    def test_lock_order_and_golden_claim_cleared_on_success(self):
        order = []

        def acquire(state_dir):
            order.append(('acquire', _lock_free_from_other_thread(self.ctrl.lock), '__golden__' in self.ctrl.operations))
            return 99

        def rollback(state_dir, **kw):
            order.append(('rollback',))
            return {'ok': True, 'generation': 'gen-a', 'rolled_back_from': 'gen-b', 'previous_generation': None,
                    'quarantined_generations': ['gen-b'], 'legacy_target': False, 'template': {}}

        with patch.object(self.ctrl, 'golden_build_status', return_value=None), \
                patch.object(debian_engine.debian_builder, 'acquire_build_lock', side_effect=acquire), \
                patch.object(debian_engine.debian_builder, 'release_build_lock', side_effect=lambda fd: order.append(('release', fd))), \
                patch.object(artifacts, 'rollback_golden_template', side_effect=rollback):
            res = self.ctrl.rollback_golden_template({})
        self.assertEqual(order, [('acquire', True, True), ('rollback',), ('release', 99)])
        self.assertEqual(res['generation'], 'gen-a')
        self.assertEqual(res['quarantined_generations'], ['gen-b'])
        self.assertNotIn('__golden__', self.ctrl.operations)
        self.assertTrue(any(e[1] == 'golden_rollback' for e in self.events))

    def test_invalid_target_is_409_with_reason_and_claim_cleared(self):
        released = []
        with patch.object(self.ctrl, 'golden_build_status', return_value=None), \
                patch.object(debian_engine.debian_builder, 'acquire_build_lock', return_value=77), \
                patch.object(debian_engine.debian_builder, 'release_build_lock', side_effect=released.append), \
                patch.object(artifacts, 'rollback_golden_template', side_effect=artifacts.GoldenRollbackError('efi_digest_mismatch')):
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                self.ctrl.rollback_golden_template()
        self.assertEqual((ctx.exception.code, ctx.exception.status), ('rollback_target_invalid', 409))
        self.assertEqual(ctx.exception.details, {'reason': 'efi_digest_mismatch'})
        self.assertEqual(released, [77])
        self.assertNotIn('__golden__', self.ctrl.operations)

    def test_busy_build_lock_and_bad_payload(self):
        with self.assertRaises(debian_engine.DebianControllerError) as ctx:
            self.ctrl.rollback_golden_template({'force': True})
        self.assertEqual(ctx.exception.status, 400)

        with self.ctrl.lock:
            self.ctrl.operations['__golden__'] = {'action': 'build', 'started_at': 'now'}
        try:
            with patch.object(debian_engine.debian_builder, 'acquire_build_lock', side_effect=AssertionError('must not lock')):
                with self.assertRaises(debian_engine.DebianControllerError) as ctx2:
                    self.ctrl.rollback_golden_template({})
            self.assertEqual((ctx2.exception.code, ctx2.exception.status), ('busy', 409))
        finally:
            with self.ctrl.lock:
                self.ctrl.operations.pop('__golden__', None)

        with patch.object(self.ctrl, 'golden_build_status', return_value=None), \
                patch.object(debian_engine.debian_builder, 'acquire_build_lock',
                             side_effect=artifacts.DebianArtifactError('build_in_progress', 'busy')), \
                patch.object(artifacts, 'rollback_golden_template', side_effect=AssertionError('must not roll back')):
            with self.assertRaises(debian_engine.DebianControllerError) as ctx3:
                self.ctrl.rollback_golden_template({})
        self.assertEqual((ctx3.exception.code, ctx3.exception.status), ('build_in_progress', 409))
        self.assertNotIn('__golden__', self.ctrl.operations)

    def test_upgrade_preflight_reports_busy_vms_and_never_takes_build_lock(self):
        captured = {}

        def fake(state_dir, **kw):
            captured.update(kw)
            return {'ok': True, 'can_rollback': False, 'warnings': []}

        status = {'gvproxy_pid': os.getpid(), 'vnc_ready': True}
        with patch.object(artifacts, 'debian_upgrade_preflight', side_effect=fake), \
                patch.object(debian_engine.debian_builder, 'acquire_build_lock', side_effect=AssertionError('read-only')), \
                patch.object(self.ctrl, '_live_state', return_value=('running', status, os.getpid())):
            res = self.ctrl.upgrade_preflight()
        self.assertEqual(captured['busy_vm_names'], [self.VM])
        self.assertIs(res['golden_operation_busy'], False)
        with patch.object(artifacts, 'debian_upgrade_preflight', side_effect=RuntimeError('boom')):
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                self.ctrl.upgrade_preflight()
        self.assertEqual((ctx.exception.code, ctx.exception.status), ('upgrade_preflight_failed', 500))


class ManifestExportTests(_ControllerFixture):
    NAME_RE = re.compile(r'^GoldVM-UserData-[0-9a-f]{8}-\d{8}-\d{6}-[0-9a-f]{4}\.json$')

    def setUp(self):
        super().setUp()
        self.export_dir = self.home / 'exports'

    def _export(self, payload=None, shares=None, export_dir=None):
        target = self.export_dir if export_dir is None else export_dir
        with patch.object(debian_engine.dreg, 'read_debian_shares_for_ui', return_value=shares or []), \
                patch.object(debian_engine.pcompat, 'reveal_file_in_file_manager', return_value=True) as reveal:
            res = self.ctrl.export_vm_user_data(self.VM, payload, export_dir=target)
        return res, reveal

    def test_only_stopped_vms_can_export(self):
        for state in ('running', 'starting', 'stopping', 'orphaned', 'unknown'):
            with self.subTest(state=state):
                with patch.object(self.ctrl, '_live_state', return_value=(state, {}, None)):
                    with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                        self.ctrl.export_vm_user_data(self.VM, {}, export_dir=self.export_dir)
                self.assertEqual((ctx.exception.code, ctx.exception.status), ('wrong_state', 409))
        self.assertFalse(self.export_dir.exists())
        for payload in ({'reveal': 'yes'}, {'path': '/tmp'}, ['reveal']):
            with self.subTest(payload=payload), self.assertRaises(debian_engine.DebianControllerError):
                self.ctrl.export_vm_user_data(self.VM, payload, export_dir=self.export_dir)
        self.assertNotIn(self.VM, self.ctrl.operations)

    def test_manifest_is_content_free_redacted_and_never_follows_links(self):
        work = self.home / 'work'
        work.mkdir(mode=0o700)
        (work / 'a.txt').write_bytes(b'hello')
        (work / 'sub').mkdir()
        outside = self.root / 'outside-secret.txt'
        outside.write_text('TOP-SECRET-FILE-CONTENT', encoding='utf-8')
        (work / 'b-link').symlink_to(outside)
        linked_share = self.home / 'linked-share'
        linked_share.symlink_to(self.root)
        shares = [
            {'id': 'a', 'name': 'work', 'path': str(work), 'read_only': False, 'enabled': True, 'invalid': False},
            {'id': 'b', 'name': 'linked', 'path': str(linked_share), 'read_only': True, 'enabled': True, 'invalid': False},
        ]
        password = dreg.read_vnc_password(self.state_dir, self.vm_id)
        serial = self.vdir / 'serial.log'
        serial.write_text(f'boot ok\nvnc password is {password}\nlast line\n', encoding='utf-8')
        serial.chmod(0o600)

        res, reveal = self._export({'reveal': True}, shares)
        reveal.assert_called_once()
        self.assertTrue(res['revealed'])
        self.assertTrue(self.NAME_RE.fullmatch(res['filename']))
        self.assertEqual(res['shares_listed'], 2)
        self.assertTrue(res['serial_tail_included'])
        out = self.export_dir / res['filename']
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.export_dir.stat().st_mode), 0o700)
        raw = out.read_text(encoding='utf-8')
        doc = json.loads(raw)
        self.assertEqual(doc['schema'], 'gold-vm-user-data-manifest')
        self.assertEqual(doc['vm']['vm_name'], self.VM)
        by_name = {s['name']: s for s in doc['shares']}
        self.assertEqual((by_name['work']['status'], by_name['work']['regular_files'], by_name['work']['total_bytes']), ('ok', 1, 5))
        self.assertEqual((by_name['linked']['status'], by_name['linked']['regular_files']), ('symlink_rejected', 0))
        self.assertNotIn(password, raw)
        self.assertNotIn('TOP-SECRET-FILE-CONTENT', raw)
        self.assertNotIn(str(work), raw)
        self.assertNotIn(str(self.state_dir), raw)
        self.assertIn('last line', doc['serial_log_tail']['text'])
        self.assertNotIn(self.VM, self.ctrl.operations)

        res2, reveal2 = self._export({}, shares)
        reveal2.assert_not_called()
        self.assertFalse(res2['revealed'])

    def test_export_dir_inside_state_dir_or_symlinked_is_refused(self):
        for bad in (self.state_dir / 'exports', self.state_dir):
            with self.subTest(bad=bad):
                with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                    self._export({}, export_dir=bad)
                self.assertEqual((ctx.exception.code, ctx.exception.status), ('invalid_export_dir', 400))
        link = self.home / 'exports-link'
        real = self.home / 'exports-real'
        real.mkdir(mode=0o700)
        link.symlink_to(real)
        with self.assertRaises(debian_engine.DebianControllerError) as ctx2:
            self._export({}, export_dir=link)
        self.assertEqual(ctx2.exception.code, 'invalid_export_dir')
        # A symlink that points back into the state dir is caught by realpath as well.
        sneaky = self.home / 'sneaky'
        sneaky.symlink_to(self.state_dir)
        with self.assertRaises(debian_engine.DebianControllerError):
            self._export({}, export_dir=sneaky / 'x')
        with self.assertRaises(debian_engine.DebianControllerError):
            self._export({}, export_dir=Path('relative/exports'))
        self.assertEqual(list(real.iterdir()), [])
        self.assertNotIn(self.VM, self.ctrl.operations)

    def test_rotation_keeps_newest_twenty_manifests_only(self):
        self.export_dir.mkdir(mode=0o700)
        now = time.time()
        olds = []
        for i in range(25):
            p = self.export_dir / f'GoldVM-UserData-0000aaaa-20260101-0000{i:02d}-{i:04x}.json'
            p.write_text('{}', encoding='utf-8')
            os.utime(p, (now - 10_000 + i, now - 10_000 + i))
            olds.append(p)
        keep = self.export_dir / 'notes.txt'
        keep.write_text('user file', encoding='utf-8')
        os.utime(keep, (now - 99_999, now - 99_999))

        res, _ = self._export({})
        manifests = sorted(p.name for p in self.export_dir.iterdir() if self.NAME_RE.fullmatch(p.name))
        self.assertEqual(len(manifests), debian_engine.EXPORT_MAX_FILES)
        self.assertIn(res['filename'], manifests)
        for p in olds[:6]:
            self.assertFalse(p.exists(), p.name)
        for p in olds[6:]:
            self.assertTrue(p.exists(), p.name)
        self.assertTrue(keep.exists(), 'non-manifest files are never rotated')


if __name__ == '__main__':
    unittest.main()
