"""Regression tests for default bidirectional host-guest clipboard sync (Debian 13 & Tart macOS)."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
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


class TestDebianClipboardDefaults(unittest.TestCase):
    def test_boot_script_default_enabled_probes_xtigervnc_and_supervises_vncconfig(self):
        script = debian_launcher._build_guest_boot_script(
            network_mode='offline',
            share_mounts=[],
            clipboard_enabled=True,
        )
        self.assertIn('CLIP_ENABLED=1', script)
        # Never pass vncconfig-only -SetPrimary to Xtigervnc!
        self.assertNotIn('Xtigervnc :1 -SecurityTypes VncAuth -PasswordFile "$HOME/.vnc/passwd" -BlacklistThreshold=0 -localhost no -geometry 1440x900 -dpi 96 -SetPrimary', script)
        # Probing Xtigervnc -help for AcceptCutText / SendCutText / MaxCutText + fallback.
        self.assertIn("grep -q -- '-AcceptCutText'", script)
        self.assertIn("grep -q -- '-SendCutText'", script)
        self.assertIn("grep -q -- '-MaxCutText'", script)
        self.assertIn('-MaxCutText=1048576', script)
        self.assertIn('clipboard_args_rejected', script)
        # Safe pkill with user scope and || true; supervised vncconfig with SendPrimary=0; no autocutsel loop.
        self.assertIn('pkill -x -u "$(id -u)" vncconfig 2>/dev/null || true', script)
        self.assertIn('vncconfig -nowin -SetPrimary=1 -SendPrimary=0', script)
        self.assertNotIn('autocutsel', script)

    def test_boot_script_disabled_sets_flag_zero_and_skips_vncconfig(self):
        script = debian_launcher._build_guest_boot_script(
            network_mode='offline',
            share_mounts=[],
            clipboard_enabled=False,
        )
        self.assertIn('CLIP_ENABLED=0', script)
        self.assertIn('pkill -x -u "$(id -u)" vncconfig 2>/dev/null || true', script)

    def test_boot_script_passes_bash_syntax_check_and_preserves_degraded_state(self):
        for enabled in (True, False):
            script = debian_launcher._build_guest_boot_script(
                network_mode='offline',
                share_mounts=[],
                clipboard_enabled=enabled,
            )
            self.assertIn('XVNC_DEGRADED=1', script)
            proc = subprocess.run(['/bin/bash', '-n'], input=script, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, f'bash -n failed (enabled={enabled}): {proc.stderr}')

    def test_open_tigervnc_passes_explicit_clipboard_flags(self):
        for enabled, expected in ((True, '1'), (False, '0')):
            with self.subTest(enabled=enabled):
                with mock.patch.object(debian_engine.subprocess, 'Popen') as popen, \
                        mock.patch.object(debian_engine, '_reap_process'):
                    debian_engine._open_tigervnc(Path('/Applications/TigerVNC.app/Contents/MacOS/vncviewer'),
                                                 5910, 'abcdefgh', clipboard_enabled=enabled)
                argv = popen.call_args.args[0]
                self.assertIn(f'-AcceptClipboard={expected}', argv)
                self.assertIn(f'-SendClipboard={expected}', argv)

    def test_registry_default_and_toggle_validation(self):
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

        # Legacy entry without clipboard_enabled validates cleanly and defaults to True in engine.
        loaded = dreg.load_debian_registry(tmp)
        self.assertNotIn('clipboard_enabled', loaded['vms']['deb1'])

        # Reject non-bool
        with self.assertRaises(dreg.DebianRegistryError):
            dreg.set_debian_clipboard(tmp, 'deb1', 'yes')  # type: ignore[arg-type]

        # Toggle False -> True
        updated = dreg.set_debian_clipboard(tmp, 'deb1', False)
        self.assertIs(updated['clipboard_enabled'], False)
        self.assertIs(dreg.load_debian_registry(tmp)['vms']['deb1']['clipboard_enabled'], False)
        updated2 = dreg.set_debian_clipboard(tmp, 'deb1', True)
        self.assertIs(updated2['clipboard_enabled'], True)


class TestTartClipboardPolicyAndHardening(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-tart-clip-')).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.base = self.tmp / 'env'
        self.base.mkdir(mode=0o700)

    def test_clipboard_policy_truth_table_and_set_clipboard_shared(self):
        # 1) Missing -> conservative False
        pol = runtime.clipboard_policy(self.base)
        self.assertEqual(pol, {'enabled': False, 'state': 'missing', 'locked': False, 'locked_reason': None, 'warning': None})

        # 2) Toggle on -> shared (0600)
        pol_on = runtime.set_clipboard_shared(self.base, True)
        self.assertEqual(pol_on['state'], 'shared')
        self.assertTrue(pol_on['enabled'])
        self.assertTrue(runtime.clipboard_shared(self.base))

        # 3) Recovery always overrides to locked disabled
        pol_rec = runtime.clipboard_policy(self.base, recovery=True)
        self.assertFalse(pol_rec['enabled'])
        self.assertTrue(pol_rec['locked'])
        self.assertEqual(pol_rec['locked_reason'], 'recovery')

        # 4) Isolated VM (explicit or isolation.json) locks disabled & flags conflict when shared
        pol_iso = runtime.clipboard_policy(self.base, isolated=True)
        self.assertFalse(pol_iso['enabled'])
        self.assertTrue(pol_iso['locked'])
        self.assertEqual(pol_iso['locked_reason'], 'isolated')
        self.assertEqual(pol_iso['warning'], 'isolated-clipboard-conflict')
        with self.assertRaisesRegex(runtime.RuntimePreparationError, '^isolated-clipboard-locked$'):
            runtime.set_clipboard_shared(self.base, True, isolated=True)

        # 5) Explicit disabled
        pol_off = runtime.set_clipboard_shared(self.base, False)
        self.assertEqual(pol_off['state'], 'disabled')
        self.assertFalse(pol_off['enabled'])
        self.assertFalse(runtime.clipboard_shared(self.base))

        # 6) Corrupt record reported without crashing clipboard_policy, and repairable via set_clipboard_shared
        rec = self.base / runtime.CLIPBOARD_NAME
        rec.write_bytes(b'{corrupt')
        rec.chmod(0o600)
        pol_bad = runtime.clipboard_policy(self.base)
        self.assertEqual(pol_bad['state'], 'corrupt')
        self.assertEqual(pol_bad['warning'], 'invalid-clipboard-record')
        pol_fixed = runtime.set_clipboard_shared(self.base, True)
        self.assertTrue(pol_fixed['enabled'])
        self.assertEqual(pol_fixed['state'], 'shared')

        # 7) Persistent isolation.json locks environment
        iso_file = self.base / runtime.ISOLATION_NAME
        iso_file.write_bytes(b'{"isolated":true,"version":1}')
        iso_file.chmod(0o600)
        self.assertTrue(runtime.is_isolated_environment(self.base))
        with self.assertRaisesRegex(runtime.RuntimePreparationError, '^isolated-clipboard-locked$'):
            runtime.set_clipboard_shared(self.base, True)

    def test_isolated_vm_name_normalization_nfc_nfd_and_casefold(self):
        with mock.patch.object(manager, 'ISOLATED_VMS', frozenset({'Café-Iso'})):
            self.assertTrue(manager._is_isolated_vm('café-iso'))
            self.assertTrue(manager._is_isolated_vm('Cafe\u0301-ISO'))  # NFD
            self.assertFalse(manager._is_isolated_vm('gold-fresh'))

    def test_oneclick_clipboard_script_has_aqua_and_throttle_interval(self):
        script = oneclick.clipboard_script('a' * 64)
        self.assertIn('LimitLoadToSessionType -string "Aqua"', script)
        self.assertIn('ThrottleInterval -integer 10', script)
        self.assertIn('RunAtLoad -bool true', script)


class TestReleaseVersionConsistency(unittest.TestCase):
    def test_version_178_is_consistent_across_controller_bootstrap_and_packager(self):
        self.assertEqual(manager.VERSION, '1.7.8')
        self.assertEqual(bootstrap.CONTROLLER_VERSION, '1.7.8')
        src = Path(install_app.__file__).read_text(encoding='utf-8')
        self.assertIn("'CFBundleShortVersionString':'1.7.8'", src)
        self.assertIn("'CFBundleVersion':'23'", src)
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
        # Missing token -> 401 on both Tart & Debian routes
        st1, _ = self._post('/api/debian/vms/deb1/clipboard', {'enabled': False}, auth=False)
        st2, _ = self._post('/api/vms/gold-fresh/clipboard', {'enabled': True}, auth=False)
        self.assertEqual(st1, 401)
        self.assertEqual(st2, 401)
        self.assertEqual(self.fake.calls, [])

        # Authorized requests dispatch to matching controller methods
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
