"""Regression tests for default bidirectional host-guest clipboard sync (Debian 13 & Tart macOS)."""
from __future__ import annotations

import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

import bootstrap
import debian_engine
import debian_launcher
import debian_registry as dreg
import install_app
import manager
import oneclick
import preinstall_runtime as runtime


ROOT = Path(__file__).resolve().parents[1]


def _extract_gui_su_body(script: str) -> str:
    """Extract the single-quoted command passed to `su - golduser -c '...'`."""
    marker = "su - golduser -c '"
    start = script.index(marker) + len(marker)
    end = script.index("' >/dev/null 2>&1 &", start)
    return script[start:end]


class TestDebianClipboardDefaults(unittest.TestCase):
    def _run_clipboard_stub(
        self,
        *,
        clipboard_enabled: bool,
        xvnc_help: str,
        xvnc_reject_args: bool = False,
        vncconfig_help: str = '',
    ) -> dict:
        """Actually execute the generated clipboard shell section under bash with stub binaries."""
        script = debian_launcher._build_guest_boot_script(
            network_mode='offline',
            share_mounts=[],
            clipboard_enabled=clipboard_enabled,
        )
        # H-1 invariant: ZERO unescaped single quotes anywhere inside the clipboard section
        # (inside `su - golduser -c '...'`, any raw `'` breaks out to the outer shell!).
        clip_start = script.index('CLIP_ENABLED=')
        clip_end = script.index('  tint2 ', clip_start)
        clip_section = script[clip_start:clip_end]
        self.assertNotIn("'", clip_section, 'Raw single quote found inside single-quoted su -c body!')
        self.assertNotIn('autocutsel', clip_section)

        # Also verify the full script passes bash -n.
        proc_syntax = subprocess.run(['/bin/bash', '-n'], input=script, text=True, capture_output=True)
        self.assertEqual(proc_syntax.returncode, 0, f'bash -n failed: {proc_syntax.stderr}')

        # Execute the clipboard section in an isolated temp dir with stub binaries on PATH.
        tmp = Path(tempfile.mkdtemp(prefix='gvm-clip-stub-')).resolve()
        self.addCleanup(shutil.rmtree, tmp, True)
        bin_dir = tmp / 'bin'
        bin_dir.mkdir(mode=0o700)
        home_dir = tmp / 'home'
        home_dir.mkdir(mode=0o700)
        (home_dir / '.vnc').mkdir(mode=0o700)
        (home_dir / '.vnc' / 'passwd').write_bytes(b'12345678')
        xdg_dir = tmp / 'xdg'
        xdg_dir.mkdir(mode=0o700)
        xvnc_log = tmp / 'xvnc_calls.log'
        vncconfig_log = tmp / 'vncconfig_calls.log'
        hvc_log = tmp / 'hvc0.log'

        # Stub Xtigervnc: returns xvnc_help on -help; rejects extra args on 1st call if requested.
        xvnc_stub = bin_dir / 'Xtigervnc'
        xvnc_stub.write_text(
            '#!/bin/bash\n'
            'if [ "$1" = "-help" ]; then\n'
            f'  cat <<\'HELP\'\n{xvnc_help}\nHELP\n'
            '  exit 0\n'
            'fi\n'
            f'printf "%s\\n" "$*" >> "{xvnc_log}"\n'
            + (
                'if printf "%s" "$*" | grep -qE "AcceptCutText|SendCutText|AllowOverride|SendPrimary"; then\n'
                '  exit 1\n'
                'fi\n'
                if xvnc_reject_args else ''
            )
            + 'trap "kill $SP 2>/dev/null || true; exit 0" TERM INT\n'
            + 'sleep 5 & SP=$!\nwait $SP\n',
            encoding='utf-8',
        )
        xvnc_stub.chmod(0o755)

        if vncconfig_help:
            vc_stub = bin_dir / 'vncconfig'
            vc_stub.write_text(
                '#!/bin/bash\n'
                'if [ "$1" = "-help" ]; then\n'
                f'  cat <<\'HELP\'\n{vncconfig_help}\nHELP\n'
                '  exit 0\n'
                'fi\n'
                f'printf "%s\\n" "$*" >> "{vncconfig_log}"\n'
                'sleep 0.2\n',
                encoding='utf-8',
            )
            vc_stub.chmod(0o755)

        for name, body in (
            ('pkill', '#!/bin/bash\nexit 0\n'),
            ('pgrep', '#!/bin/bash\nexit 1\n'),
            ('dbus-launch', '#!/bin/bash\necho "DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/fake"\n'),
            ('xdg-mime', '#!/bin/bash\nexit 0\n'),
            ('xsetroot', '#!/bin/bash\nexit 0\n'),
            ('openbox', '#!/bin/bash\nexit 0\n'),
            ('xset', '#!/bin/bash\nexit 0\n'),
        ):
            p = bin_dir / name
            p.write_text(body, encoding='utf-8')
            p.chmod(0o755)

        # Redirect /dev/hvc0 writes and speed up sleeps inside the stub run.
        run_snippet = (
            clip_section
            .replace('/dev/hvc0', str(hvc_log))
            .replace('sleep 1.2', 'sleep 0.15')
            .replace('sleep 0.8', 'sleep 0.1')
            .replace('sleep 0.5', 'sleep 0.05')
            .replace('sleep 2', 'sleep 0.15')
        )
        root_fwd = ''
        if '# Root-side one-shot clipboard state forwarder' in script:
            fwd_start = script.index('# Root-side one-shot clipboard state forwarder')
            root_fwd = (
                '\n' + script[fwd_start:]
                .replace('/dev/hvc0', str(hvc_log))
                .replace('/run/user/$_gid/gold-clipboard/state.json', f'{xdg_dir}/gold-clipboard/state.json')
                .replace('sleep 0.5', 'sleep 0.05')
            )
        # Wrap in the EXACT single-quote structure of `su - golduser -c '...'`!
        wait_vc = f' && [ -f "{vncconfig_log}" ]' if (clipboard_enabled and vncconfig_help) else ''
        wait_hvc = f' && [ -s "{hvc_log}" ]' if (not clipboard_enabled and root_fwd) else ''
        outer = (
            f"bash -c '\n{run_snippet}\n"
            f"for _t in $(seq 1 40); do [ -f \"$CLIP_DIR/state.json\" ]{wait_vc} && break; sleep 0.05; done\n"
            f"kill \"$XVNC_PID\" 2>/dev/null || true\n'"
            + root_fwd
            + (f"\nfor _t in $(seq 1 40); do [ -s \"{hvc_log}\" ]{wait_hvc} && break; sleep 0.05; done\nwait\n" if root_fwd else '')
        )
        env = {
            'PATH': f'{bin_dir}:/usr/bin:/bin',
            'HOME': str(home_dir),
            'XDG_RUNTIME_DIR': str(xdg_dir),
        }
        res = subprocess.run(['/bin/bash', '-c', outer], env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, f'Stub run failed: {res.stderr}')

        state_file = xdg_dir / 'gold-clipboard' / 'state.json'
        self.assertTrue(state_file.is_file(), f'state.json missing; stderr={res.stderr}')
        state_data = json.loads(state_file.read_text(encoding='utf-8'))
        self.assertEqual(stat.S_IMODE((xdg_dir / 'gold-clipboard').stat().st_mode), 0o700)
        return {
            'state': state_data,
            'xvnc_calls': xvnc_log.read_text(encoding='utf-8').splitlines() if xvnc_log.exists() else [],
            'vncconfig_calls': vncconfig_log.read_text(encoding='utf-8').splitlines() if vncconfig_log.exists() else [],
            'hvc0': hvc_log.read_text(encoding='utf-8') if hvc_log.exists() else '',
        }

    def test_stub_exec_modern_tigervnc_enabled_sets_server_params_and_valid_json(self):
        # Realistic TigerVNC 1.15 -help output (no leading dashes!).
        modern_help = (
            'Global Parameters:\n'
            '  AcceptCutText  - Accept clipboard updates from clients (default=1)\n'
            '  SendCutText    - Send clipboard changes to clients (default=1)\n'
            '  MaxCutText     - Maximum permitted length of an incoming clipboard update (default=262144)\n'
            '  SetPrimary     - Set the PRIMARY as well as the CLIPBOARD selection (default=1)\n'
            '  SendPrimary    - Send the primary selection and cut buffer to the server (default=1)\n'
            '  AllowOverride  - Comma separated list of parameters that can be modified (default=...)\n'
        )
        out = self._run_clipboard_stub(clipboard_enabled=True, xvnc_help=modern_help)
        self.assertEqual(out['state'], {'mode': 'enabled', 'reason': '', 'daemon': 'server'})
        self.assertEqual(len(out['xvnc_calls']), 1)
        cmd = out['xvnc_calls'][0]
        self.assertIn('-AcceptCutText=1', cmd)
        self.assertIn('-SendCutText=1', cmd)
        self.assertIn('-MaxCutText=1048576', cmd)
        self.assertIn('-SetPrimary=1 -SendPrimary=0', cmd)
        self.assertEqual(out['vncconfig_calls'], [])

    def test_stub_exec_legacy_tigervnc_enabled_supervises_vncconfig(self):
        legacy_help = (
            '  AcceptCutText  - Accept clipboard updates (default=1)\n'
            '  SendCutText    - Send clipboard updates (default=1)\n'
        )
        vc_help = '  SendPrimary  - Send primary selection\n  SetPrimary   - Set primary selection\n'
        out = self._run_clipboard_stub(clipboard_enabled=True, xvnc_help=legacy_help, vncconfig_help=vc_help)
        self.assertEqual(out['state'], {'mode': 'enabled', 'reason': '', 'daemon': 'vncconfig'})
        self.assertNotIn('-SetPrimary', out['xvnc_calls'][0])
        self.assertEqual(len(out['vncconfig_calls']), 1)
        self.assertIn('-nowin -SetPrimary=1 -SendPrimary=0', out['vncconfig_calls'][0])

    def test_stub_exec_disabled_enforces_zero_and_allow_override_and_skips_vncconfig(self):
        modern_help = (
            '  AcceptCutText  - Accept clipboard updates (default=1)\n'
            '  SendCutText    - Send clipboard updates (default=1)\n'
            '  AllowOverride  - Parameters that can be modified\n'
        )
        vc_help = '  SendPrimary  - Send primary selection\n'
        out = self._run_clipboard_stub(clipboard_enabled=False, xvnc_help=modern_help, vncconfig_help=vc_help)
        self.assertEqual(out['state'], {'mode': 'disabled', 'reason': '', 'daemon': 'none'})
        self.assertIn('-AcceptCutText=0', out['xvnc_calls'][0])
        self.assertIn('-SendCutText=0', out['xvnc_calls'][0])
        self.assertIn('-AllowOverride=desktop', out['xvnc_calls'][0])
        self.assertEqual(out['vncconfig_calls'], [])
        self.assertIn('GOLD_CLIPBOARD_ENFORCED', out['hvc0'])
        self.assertNotIn('GOLD_CLIPBOARD_UNENFORCED', out['hvc0'])

    def test_stub_exec_disabled_fallback_keeps_gui_alive_and_reports_unenforced_over_serial(self):
        modern_help = '  AcceptCutText  - Accept\n  SendCutText    - Send\n  AllowOverride  - Lock\n'
        out = self._run_clipboard_stub(clipboard_enabled=False, xvnc_help=modern_help, xvnc_reject_args=True)
        self.assertEqual(len(out['xvnc_calls']), 2)  # 1st rejected, 2nd fallback succeeded
        self.assertEqual(out['state'], {'mode': 'disabled_unenforced', 'reason': 'clipboard_args_rejected', 'daemon': 'none'})
        self.assertIn('GOLD_CLIPBOARD_UNENFORCED', out['hvc0'])

    def test_serial_scanner_detects_clipboard_unenforced_marker(self):
        tmp = Path(tempfile.mkdtemp(prefix='gvm-ser-')).resolve()
        self.addCleanup(shutil.rmtree, tmp, True)
        slog = tmp / 'serial.log'
        slog.write_text('booting...\n', encoding='utf-8')
        off, found = debian_launcher._scan_serial_for_clipboard_unenforced(slog, 0)
        self.assertFalse(found)
        self.assertGreater(off, 0)
        with slog.open('a', encoding='utf-8') as f:
            f.write('GOLD_CLIPBOARD_UNENFORCED\n')
        off2, found2 = debian_launcher._scan_serial_for_clipboard_unenforced(slog, off)
        self.assertTrue(found2)
        self.assertGreater(off2, off)

    def test_open_tigervnc_passes_explicit_clipboard_flags_and_max_cut_text(self):
        for enabled, expected in ((True, '1'), (False, '0')):
            with self.subTest(enabled=enabled):
                with mock.patch.object(debian_engine.subprocess, 'Popen') as popen, \
                        mock.patch.object(debian_engine, '_reap_process'):
                    debian_engine._open_tigervnc(Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer'),
                                                 5910, 'abcdefgh', clipboard_enabled=enabled)
                argv = popen.call_args.args[0]
                self.assertIn(f'-AcceptClipboard={expected}', argv)
                self.assertIn(f'-SendClipboard={expected}', argv)
                self.assertEqual('-MaxCutText=1048576' in argv, enabled)

    def test_spawn_launcher_omits_flag_when_enabled_and_gates_no_clipboard_on_launcher_support(self):
        tmp = Path(tempfile.mkdtemp(prefix='gvm-deb-spawn-')).resolve()
        self.addCleanup(shutil.rmtree, tmp, True)
        vm_id = 'b' * 32
        vdir = dreg.vm_dir(tmp, vm_id)
        vdir.mkdir(parents=True, mode=0o700)
        ctrl = debian_engine.DebianController(tmp, ROOT)

        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                with mock.patch.object(debian_engine.subprocess, 'Popen') as popen, \
                        mock.patch.object(debian_engine, '_reap_process'):
                    ctrl._spawn_launcher('deb1', vm_id, 'offline', 5910, clipboard_enabled=enabled)
                argv = popen.call_args.args[0]
                self.assertNotIn('--clipboard', argv)
                self.assertEqual('--no-clipboard' in argv, not enabled)

        # Older launcher without --no-clipboard: cheap skew gate omits flag and marks effective None!
        old_src = tmp / 'old-src'
        old_src.mkdir(mode=0o700)
        (old_src / 'debian_launcher.py').write_text('# legacy launcher without clip flag\n', encoding='utf-8')
        old_ctrl = debian_engine.DebianController(tmp, old_src)
        with mock.patch.object(debian_engine.subprocess, 'Popen') as popen, \
                mock.patch.object(debian_engine, '_reap_process'):
            old_ctrl._spawn_launcher('deb1', vm_id, 'offline', 5910, clipboard_enabled=False)
        self.assertNotIn('--no-clipboard', popen.call_args.args[0])
        st = json.loads((vdir / 'status.json').read_text(encoding='utf-8'))
        self.assertIsNone(st['clipboard_enabled'])

    def test_registry_default_and_controller_set_clipboard_and_state_unknown_effective(self):
        tmp = Path(tempfile.mkdtemp(prefix='gvm-deb-clip-')).resolve()
        self.addCleanup(shutil.rmtree, tmp, True)
        reg_path = dreg.registry_path(tmp)
        vm_id = 'a' * 32
        vdir = dreg.vm_dir(tmp, vm_id)
        vdir.mkdir(parents=True, mode=0o700)
        entry = {
            'vm_id': vm_id,
            'name': 'deb1',
            'engine': 'debian-vz',
            'mac': '52:54:00:11:22:33',
            'vnc_port': 5910,
            'cpus': 4,
            'memory_gib': 4,
            'disk_gib': 16,
            'vpn_configured': False,
        }
        reg_path.parent.mkdir(parents=True, exist_ok=True)
        dreg.registry.write_private(vdir / 'config.json', entry)
        dreg.registry.write_private(reg_path, {'version': 1, 'vms': {'deb1': entry}})

        # Legacy entry without clipboard_enabled validates cleanly and defaults to True.
        loaded = dreg.load_debian_registry(tmp)
        self.assertNotIn('clipboard_enabled', loaded['vms']['deb1'])

        with self.assertRaises(dreg.DebianRegistryError):
            dreg.set_debian_clipboard(tmp, 'deb1', 'yes')  # type: ignore[arg-type]

        ctrl = debian_engine.DebianController(tmp, ROOT)
        # Running VM started by legacy launcher (no clipboard_enabled in status.json) -> clipboard_effective is None!
        with mock.patch.object(ctrl, '_live_state', return_value=('running', {'vnc_ready': True}, os.getpid())):
            res = ctrl.set_clipboard('deb1', {'enabled': False})
            self.assertTrue(res['ok'])
            self.assertFalse(res['clipboard_enabled'])
            self.assertIsNone(res['clipboard_effective'])
            self.assertTrue(res['restart_required'])

        # Running VM started by 1.7.8 launcher with clipboard_enabled=True -> restart_required=True & effective=True.
        with mock.patch.object(ctrl, '_live_state', return_value=('running', {'vnc_ready': True, 'clipboard_enabled': True, 'clipboard_guest_enforced': False}, os.getpid())):
            res2 = ctrl.set_clipboard('deb1', {'enabled': True})
            self.assertTrue(res2['clipboard_enabled'])
            self.assertIs(res2['clipboard_effective'], True)
            self.assertTrue(res2['restart_required'])
            st = ctrl.state()
            vm_row = st['vms'][0]
            self.assertIs(vm_row['clipboard_effective'], True)
            self.assertIs(vm_row['clipboard_guest_enforced'], False)


class TestTartClipboardPolicyAndHardening(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-tart-clip-')).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.base = self.tmp / 'env'
        self.base.mkdir(mode=0o700)

    def _meta(self, vm_name: str = 'vm1') -> dict:
        return {
            'version': 3,
            'vm_name': vm_name,
            'tart_binding': {'path': '/opt/homebrew/bin/tart'},
        }

    def test_clipboard_policy_truth_table_mark_isolated_and_build_tart_command(self):
        plan = SimpleNamespace(shares=[], arguments=[])
        meta = self._meta('vm1')

        # 1) Missing -> conservative False & --no-clipboard
        pol = runtime.clipboard_policy(self.base)
        self.assertEqual(pol, {'enabled': False, 'state': 'missing', 'locked': False, 'locked_reason': None, 'warning': None})
        self.assertIn('--no-clipboard', runtime.build_tart_command(self.base, meta, 'vm1', 3, plan))

        # 2) Toggle on -> shared (0600) & omits --no-clipboard
        pol_on = runtime.set_clipboard_shared(self.base, True)
        self.assertEqual(pol_on['state'], 'shared')
        self.assertTrue(pol_on['enabled'])
        self.assertNotIn('--no-clipboard', runtime.build_tart_command(self.base, meta, 'vm1', 3, plan))

        # 3) Recovery always overrides to locked disabled & passes --no-clipboard
        pol_rec = runtime.clipboard_policy(self.base, recovery=True)
        self.assertFalse(pol_rec['enabled'])
        self.assertTrue(pol_rec['locked'])
        self.assertEqual(pol_rec['locked_reason'], 'recovery')
        self.assertIn('--no-clipboard', runtime.build_tart_command(self.base, meta, 'vm1', 3, plan, recovery=True))

        # 4) Explicit isolated=True conflicts with shared -> refuses launch
        with self.assertRaisesRegex(runtime.RuntimePreparationError, '^isolated-clipboard-conflict$'):
            runtime.build_tart_command(self.base, meta, 'vm1', 3, plan, isolated=True)
        with self.assertRaisesRegex(runtime.RuntimePreparationError, '^isolated-clipboard-locked$'):
            runtime.set_clipboard_shared(self.base, True, isolated=True)

        # 5) Corrupt record degrades safely to --no-clipboard (never bricks non-isolated VM!) & repairable via API
        rec = self.base / runtime.CLIPBOARD_NAME
        rec.write_bytes(b'{corrupt')
        rec.chmod(0o600)
        pol_bad = runtime.clipboard_policy(self.base)
        self.assertEqual(pol_bad['state'], 'corrupt')
        self.assertEqual(pol_bad['warning'], 'invalid-clipboard-record')
        self.assertIn('--no-clipboard', runtime.build_tart_command(self.base, meta, 'vm1', 3, plan))
        pol_fixed = runtime.set_clipboard_shared(self.base, True)
        self.assertTrue(pol_fixed['enabled'])

        # 6) Empty directory at clipboard.json is repairable (L-2)
        rec.unlink()
        rec.mkdir(mode=0o700)
        pol_repaired = runtime.set_clipboard_shared(self.base, False)
        self.assertEqual(pol_repaired['state'], 'disabled')

        # 7) mark_isolated persists isolation.json idempotently & blocks launch when shared
        runtime.set_clipboard_shared(self.base, True)
        runtime.mark_isolated(self.base)
        runtime.mark_isolated(self.base)  # idempotent
        self.assertTrue(runtime.is_isolated_environment(self.base))
        with self.assertRaisesRegex(runtime.RuntimePreparationError, '^isolated-clipboard-conflict$'):
            runtime.build_tart_command(self.base, meta, 'vm1', 3, plan)
        # Disabling resolves conflict; launch now succeeds with --no-clipboard
        runtime.set_clipboard_shared(self.base, False)
        self.assertIn('--no-clipboard', runtime.build_tart_command(self.base, meta, 'vm1', 3, plan))

    def test_set_clipboard_shared_refuses_while_run_lock_is_held(self):
        fd = os.open(str(self.base / 'run.lock'), os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaisesRegex(runtime.RuntimePreparationError, '^environment-in-use$'):
            runtime.set_clipboard_shared(self.base, True)
        self.assertEqual(runtime.clipboard_policy(self.base)['state'], 'missing')

    def test_controller_set_vm_clipboard_validation_states_and_errors(self):
        ctrl = manager.Controller.__new__(manager.Controller)
        ctrl.lock = threading.Lock()
        ctrl.operations = {}
        ctrl.events = []
        ctrl.event = mock.Mock()
        ctrl.build_busy = mock.Mock(return_value=False)
        ctrl._vm = mock.Mock(return_value=self.base)
        ctrl._environment = mock.Mock(return_value={'version': 3})
        (self.base / 'environment.json').write_text('{"version":3}', encoding='utf-8')

        # Invalid payload -> 400
        with self.assertRaises(manager.AppError) as ctx:
            ctrl.set_vm_clipboard('vm1', {'enabled': 'yes'})
        self.assertEqual(ctx.exception.status, 400)

        # Missing VM -> 404
        ctrl.inventory = mock.Mock(return_value={})
        with self.assertRaises(manager.AppError) as ctx:
            ctrl.set_vm_clipboard('vm1', {'enabled': True})
        self.assertEqual(ctx.exception.status, 404)

        # Running VM -> 409 wrong_state
        ctrl.inventory = mock.Mock(return_value={'vm1': {'State': 'running'}})
        with self.assertRaises(manager.AppError) as ctx:
            ctrl.set_vm_clipboard('vm1', {'enabled': True})
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, 'wrong_state')

        # Isolated VM enabling -> 409 clipboard_locked
        ctrl.inventory = mock.Mock(return_value={'vm1': {'State': 'stopped'}})
        with mock.patch.object(manager, 'ISOLATED_VMS', frozenset({'VM1'})):
            with self.assertRaises(manager.AppError) as ctx:
                ctrl.set_vm_clipboard('vm1', {'enabled': True})
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, 'clipboard_locked')

        # Write error -> 500 (L-2)
        with mock.patch.object(runtime, 'set_clipboard_shared',
                               side_effect=runtime.RuntimePreparationError('clipboard-record-write-failed')):
            with self.assertRaises(manager.AppError) as ctx:
                ctrl.set_vm_clipboard('vm1', {'enabled': True})
            self.assertEqual(ctx.exception.status, 500)

        # Stopped managed VM -> 200 & operations cleaned up
        res = ctrl.set_vm_clipboard('vm1', {'enabled': True})
        self.assertTrue(res['ok'])
        self.assertTrue(res['clipboard_shared'])
        self.assertNotIn('vm1', ctrl.operations)

    def test_isolated_vm_name_normalization_and_no_raw_membership_checks(self):
        with mock.patch.object(manager, 'ISOLATED_VMS', frozenset({'Café-Iso'})):
            self.assertTrue(manager._is_isolated_vm('café-iso'))
            self.assertTrue(manager._is_isolated_vm('Cafe\u0301-ISO'))  # NFD
            self.assertFalse(manager._is_isolated_vm('gold-fresh'))
        src = Path(manager.__file__).read_text(encoding='utf-8')
        # Only the single comprehension inside _is_isolated_vm may reference `in ISOLATED_VMS`!
        self.assertEqual(len(re.findall(r'\b(?:not in|in) ISOLATED_VMS\b', src)), 1)

    def test_oneclick_clipboard_script_hardening(self):
        script = oneclick.clipboard_script('a' * 64)
        self.assertIn('LimitLoadToSessionType -string "Aqua"', script)
        self.assertIn('KeepAlive -dictionary "$PLIST.tmp"', script)
        self.assertIn('KeepAlive.SuccessfulExit -bool false "$PLIST.tmp"', script)
        self.assertIn('ThrottleInterval -integer 10', script)
        self.assertIn('RunAtLoad -bool true', script)


class TestReleaseVersionConsistency(unittest.TestCase):
    def test_version_1721_is_consistent_across_repo_and_packager(self):
        self.assertEqual(manager.VERSION, '1.7.21')
        self.assertEqual(bootstrap.CONTROLLER_VERSION, '1.7.21')
        src = Path(install_app.__file__).read_text(encoding='utf-8')
        self.assertIn("'CFBundleShortVersionString':'1.7.21'", src)
        m_build = re.search(r"'CFBundleVersion'\s*:\s*'(\d+)'", src)
        self.assertIsNotNone(m_build)
        self.assertEqual(int(m_build.group(1)), 37)
        self.assertEqual(int(m_build.group(1)), bootstrap.BUILD_NUMBER)
        # Scan all root markdown docs for gold-vm-manager release URLs to ensure zero stale links (N-6).
        for doc_path in sorted(ROOT.glob('*.md')):
            text = doc_path.read_text(encoding='utf-8')
            for ver in re.findall(r'gold-vm-manager/releases/download/v(\d+\.\d+\.\d+)', text):
                self.assertEqual(ver, manager.VERSION, f'Stale release link v{ver} in {doc_path.name}')
            for ver in re.findall(r'Gold-VM-Manager-(\d+\.\d+\.\d+)-arm64\.dmg', text):
                self.assertEqual(ver, manager.VERSION, f'Stale DMG version {ver} in {doc_path.name}')
        # Ensure source_snapshot Python import closure still passes cleanly.
        snap = install_app.source_snapshot()
        self.assertIn('manager.py', snap)
        self.assertIn('debian_launcher.py', snap)
        self.assertIn('preinstall_runtime.py', snap)


class TestClipboardHTTPRoutesAndAuth(unittest.TestCase):
    class _FakeController:
        def __init__(self):
            self.calls = []

        def debian_clipboard(self, vm, payload):
            self.calls.append(('debian_clipboard', vm, payload))
            return {'ok': True, 'clipboard_enabled': payload.get('enabled')}

        def set_vm_clipboard(self, vm, payload):
            self.calls.append(('set_vm_clipboard', vm, payload))
            return {'ok': True, 'clipboard_shared': payload.get('enabled')}

    @classmethod
    def setUpClass(cls):
        cls.fake = cls._FakeController()
        cls.token = 'clip-test-token-123456'
        cls.server = manager.AppServer(('127.0.0.1', 0), cls.fake, cls.token, 'clip-test-instance')
        cls.thread = threading.Thread(target=cls.server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def setUp(self):
        self.fake.calls.clear()
        self.port = self.server.server_address[1]
        self.origin = f'http://127.0.0.1:{self.port}'

    def _post(self, path, payload, auth=True):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=3)
        self.addCleanup(conn.close)
        headers = {
            'Host': f'127.0.0.1:{self.port}',
            'Origin': self.origin,
            'Content-Type': 'application/json',
            'Connection': 'close',
        }
        if auth:
            headers['Authorization'] = f'Bearer {self.token}'
        conn.request('POST', path, body=json.dumps(payload).encode('utf-8'), headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode('utf-8'))
        return resp.status, data

    def test_clipboard_endpoints_require_auth_and_dispatch(self):
        st1, _ = self._post('/api/debian/vms/deb1/clipboard', {'enabled': False}, auth=False)
        st2, _ = self._post('/api/vms/gold-fresh/clipboard', {'enabled': True}, auth=False)
        self.assertEqual(st1, 401)
        self.assertEqual(st2, 401)
        self.assertEqual(self.fake.calls, [])

        st3, body3 = self._post('/api/debian/vms/deb1/clipboard', {'enabled': False}, auth=True)
        st4, body4 = self._post('/api/vms/gold-fresh/clipboard', {'enabled': True}, auth=True)
        self.assertEqual(st3, 200)
        self.assertTrue(body3['ok'])
        self.assertEqual(st4, 200)
        self.assertTrue(body4['ok'])
        self.assertEqual(self.fake.calls, [
            ('debian_clipboard', 'deb1', {'enabled': False}),
            ('set_vm_clipboard', 'gold-fresh', {'enabled': True}),
        ])


if __name__ == '__main__':
    unittest.main()
