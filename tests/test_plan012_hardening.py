#!/usr/bin/env python3
"""Regression & positive/negative tests for PLAN_012 v1.1 security hardening (G-1..G-8, N1..N8)."""

from __future__ import annotations

import base64
import http.client
import io
import json
import os
import shutil
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import addon_bridge
import diagnostics
import platform_compat as pcompat
import win_share_server as wss


def _make_release_tarball(dest_tar: Path, version: str, *, meta_version: str | None = None) -> Path:
    top = f'goldvmmanager-mailbox-v{version}'
    meta = json.dumps({'version': meta_version if meta_version is not None else version}).encode('utf-8')
    entry = b'#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps({"ok": True, "version": "%s"}))\n' % version.encode('ascii')
    with tarfile.open(dest_tar, 'w:gz') as tf:
        for rel, data in [
            (f'{top}/release.json', meta),
            (f'{top}/installer/entry.py', entry),
        ]:
            ti = tarfile.TarInfo(rel)
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    return dest_tar


class TestPlan012AddonBridgeHardening(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-plan012-')).resolve()
        self.home_dir = self.tmp / 'home'
        self.home_dir.mkdir(mode=0o700)
        self.store: dict[str, object] = {}
        self.store_lock = threading.Lock()
        self.now = 1000.0
        self.tar_path = _make_release_tarball(self.tmp / 'rel-1.0.9.tar.gz', '1.0.9')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _read_json(self, name, default=None):
        with self.store_lock:
            val = self.store.get(name, default)
            if isinstance(val, Exception):
                raise val
            return val

    def _write_json(self, name, obj):
        with self.store_lock:
            self.store[name] = json.loads(json.dumps(obj))

    def _delete_file(self, name):
        with self.store_lock:
            self.store.pop(name, None)

    def _make_svc(self, *, tar_source: Path | None = None):
        src_tar = tar_source or self.tar_path

        def fake_http_json(method, url, body_obj=None, headers=None, timeout=15):
            return 200, {
                'download_url': 'https://goldvmmanager.com/api/files/1.0.9/tarball?lid=GVM-MB-TEST0001&exp=1&sig=aa',
                'signature_url': 'https://goldvmmanager.com/api/files/1.0.9/sig?lid=GVM-MB-TEST0001&exp=1&sig=bb',
            }

        def fake_http_download(url, dest_path, max_bytes=0, cancel_ev=None):
            if url.endswith('/tarball') or '/tarball?' in url:
                shutil.copyfile(src_tar, dest_path)
            else:
                Path(dest_path).write_bytes(b'SIG')

        return addon_bridge.AddonUpgradeService(
            self._read_json,
            self._write_json,
            self._delete_file,
            home_dir=self.home_dir,
            http_json=fake_http_json,
            http_download=fake_http_download,
            verify_sig=lambda tar_p, sig_p: True,
            clock=lambda: self.now,
        )

    # --- G-6: parse_semver strict fullmatch ---
    def test_parse_semver_rejects_newline_and_non_str(self):
        self.assertEqual(addon_bridge.parse_semver('1.0.9'), (1, 0, 9))
        for bad in ('1.0.10\n', '1.0.10\r\n', ' 1.0.10', 123, None, ['1.0.9']):
            with self.subTest(bad=bad):
                with self.assertRaises(addon_bridge.AddonError) as ctx:
                    addon_bridge.parse_semver(bad)
                self.assertEqual(ctx.exception.code, 'invalid_version')

    def test_sanitize_status_payload_rejects_dirty_version(self):
        clean = addon_bridge._sanitize_status_payload({'version': '1.0.9\n'})
        self.assertEqual(clean['version'], '')
        ok = addon_bridge._sanitize_status_payload({'version': '1.0.9'})
        self.assertEqual(ok['version'], '1.0.9')

    # --- G-7: validate_download_url safe query & diag host ---
    def test_validate_download_url_allows_signed_and_t1_rejects_unsafe(self):
        for good in (
            'https://goldvmmanager.com/api/files/1.0.9/tarball?lid=GVM-MB-TEST0001&exp=1799999999&sig=aa+b/c=',
            'https://goldvmmanager.com/api/files/1.0.9/sig?t=1',
            'https://goldvmmanager.com/api/files/1.0.9/tarball',
        ):
            self.assertEqual(addon_bridge.validate_download_url(good), good)
        for bad in (
            'https://goldvmmanager.com/api/files/1.0.9/tarball?a=1;b=2',
            'https://goldvmmanager.com/api/files/1.0.9/tarball?a="x"',
            'https://goldvmmanager.com/api/files/1.0.9/tarball?a=1#frag',
            'https://goldvmmanager.com/api/files/1.0.9/tarball?a=<script>',
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(addon_bridge.AddonError) as ctx:
                    addon_bridge.validate_download_url(bad)
                self.assertEqual(ctx.exception.code, 'invalid_download_url')

    def test_http_json_records_actual_sanitized_host(self):
        events = []
        with mock.patch.object(addon_bridge.diag, 'record_download_event', side_effect=lambda **kw: events.append(kw)):
            with mock.patch.object(addon_bridge, 'build_opener', side_effect=OSError('boom')):
                with self.assertRaises(addon_bridge.AddonError):
                    addon_bridge._http_json('GET', 'https://staging.example.com/api/health?sig=SECRET')
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['url_host'], 'staging.example.com')
        self.assertEqual(events[0]['url_route'], 'addon_api')

    # --- G-1: HWM monotonic seeding, fail-closed & recovery, concurrency ---
    def test_hwm_fresh_install_seeds_and_blocks_downgrade(self):
        tar120 = _make_release_tarball(self.tmp / 'rel-1.2.0.tar.gz', '1.2.0')
        svc = self._make_svc(tar_source=tar120)
        with mock.patch.object(svc, '_run_entry', return_value=(0, {'ok': True, 'version': '1.2.0', 'capabilities': ['win_pointer_v1']})):
            with mock.patch.object(pcompat, 'IS_WINDOWS', False):
                svc._flow = {'flow_id': 'f1', 'status': 'installing', 'step': 'downloading', 'order_id': None}
                svc._execute_verified_install('f1', license_obj={'payload': 'x', 'signature': 'y'})
        self.assertEqual(svc._flow['status'], 'installed')
        self.assertEqual(self.store['addon_install_hwm.json']['min_installed_version'], '1.2.0')

        # Re-installing same 1.2.0 is allowed
        svc2 = self._make_svc(tar_source=tar120)
        with mock.patch.object(svc2, '_run_entry', return_value=(0, {'ok': True, 'version': '1.2.0'})):
            with mock.patch.object(pcompat, 'IS_WINDOWS', False):
                svc2._flow = {'flow_id': 'f2', 'status': 'installing', 'step': 'downloading', 'order_id': None}
                svc2._execute_verified_install('f2', license_obj={'payload': 'x', 'signature': 'y'})
        self.assertEqual(svc2._flow['status'], 'installed')

        # Installing older 1.0.9 is rejected by HWM even when entry.py is absent
        svc3 = self._make_svc(tar_source=self.tar_path)
        with mock.patch.object(pcompat, 'IS_WINDOWS', False):
            svc3._flow = {'flow_id': 'f3', 'status': 'installing', 'step': 'downloading', 'order_id': None}
            svc3._execute_verified_install('f3', license_obj={'payload': 'x', 'signature': 'y'})
        self.assertEqual(svc3._flow['status'], 'failed')
        self.assertEqual(svc3._flow['error_code'], 'rollback_rejected')

    def test_hwm_probe_fail_with_existing_entry_fail_closed_without_hwm_and_recovers_with_hwm(self):
        svc = self._make_svc()
        ep = svc._entry_path()
        ep.parent.mkdir(parents=True, exist_ok=True)
        ep.write_text('# damaged', encoding='utf-8')

        # Without HWM -> fail-closed installed_version_unknown
        with mock.patch.object(svc, '_installed_version', return_value=None):
            with mock.patch.object(svc, '_probe_entry_status_strict', side_effect=addon_bridge.AddonError('entry_timeout', 'timeout', 502)):
                with mock.patch.object(pcompat, 'IS_WINDOWS', False):
                    svc._flow = {'flow_id': 'f-no-hwm', 'status': 'installing', 'step': 'downloading', 'order_id': None}
                    svc._execute_verified_install('f-no-hwm', license_obj={'payload': 'x', 'signature': 'y'})
        self.assertEqual(svc._flow['status'], 'failed')
        self.assertEqual(svc._flow['error_code'], 'installed_version_unknown')

        # With HWM=1.0.9 -> recovers and allows reinstalling 1.0.9!
        self._write_json('addon_install_hwm.json', {'schema': 1, 'min_installed_version': '1.0.9', 'updated_at': '2026-12-14T00:00:00Z'})
        with mock.patch.object(svc, '_installed_version', return_value=None):
            with mock.patch.object(svc, '_probe_entry_status_strict', side_effect=addon_bridge.AddonError('entry_timeout', 'timeout', 502)):
                with mock.patch.object(svc, '_run_entry', return_value=(0, {'ok': True, 'version': '1.0.9'})):
                    with mock.patch.object(pcompat, 'IS_WINDOWS', False):
                        svc._flow = {'flow_id': 'f-with-hwm', 'status': 'installing', 'step': 'downloading', 'order_id': None}
                        svc._execute_verified_install('f-with-hwm', license_obj={'payload': 'x', 'signature': 'y'})
        self.assertEqual(svc._flow['status'], 'installed')

    def test_hwm_corrupted_surfaces_explicit_error_code(self):
        svc = self._make_svc()
        self.store['addon_install_hwm.json'] = RuntimeError('symlink or bad perms')
        with mock.patch.object(pcompat, 'IS_WINDOWS', False):
            svc._flow = {'flow_id': 'f-corrupt', 'status': 'installing', 'step': 'downloading', 'order_id': None}
            svc._execute_verified_install('f-corrupt', license_obj={'payload': 'x', 'signature': 'y'})
        self.assertEqual(svc._flow['status'], 'failed')
        self.assertEqual(svc._flow['error_code'], 'hwm_corrupted')

        self.store['addon_install_hwm.json'] = {'schema': 1, 'min_installed_version': '1.0.9', 'extra': 1}
        with mock.patch.object(pcompat, 'IS_WINDOWS', False):
            svc._flow = {'flow_id': 'f-corrupt2', 'status': 'installing', 'step': 'downloading', 'order_id': None}
            svc._execute_verified_install('f-corrupt2', license_obj={'payload': 'x', 'signature': 'y'})
        self.assertEqual(svc._flow['error_code'], 'hwm_corrupted')

    def test_hwm_concurrent_seeding_keeps_max(self):
        svc = self._make_svc()
        versions = ['1.0.9', '1.3.0', '1.1.0', '1.2.5', '1.0.10', '1.3.0', '1.2.0']
        barrier = threading.Barrier(len(versions))
        threads = []
        for v in versions:
            def _worker(ver=v):
                barrier.wait()
                svc._seed_hwm(ver)
            t = threading.Thread(target=_worker)
            t.start()
            threads.append(t)
        for t in threads:
            t.join()
        self.assertEqual(self.store['addon_install_hwm.json']['min_installed_version'], '1.3.0')

    # --- G-2: apply_update expected_version binding & check_update clearing ---
    def test_apply_update_binds_expected_version_and_skips_entry_on_mismatch(self):
        tar130 = _make_release_tarball(self.tmp / 'rel-1.3.0.tar.gz', '1.3.0')
        svc = self._make_svc(tar_source=tar130)

        # Without check_update -> update_confirmation_required
        with self.assertRaises(addon_bridge.AddonError) as ctx:
            svc.apply_update('1.1.0')
        self.assertEqual(ctx.exception.code, 'update_confirmation_required')

        # check_update returns 1.1.0, then check_update returns no update -> clears old check!
        with mock.patch.object(svc, '_run_entry', return_value=(0, {
            'ok': True, 'update_available': True, 'within_update_window': True,
            'installed_version': '1.0.9', 'latest_version': '1.1.0',
        })):
            svc.check_update()
        with mock.patch.object(svc, '_run_entry', return_value=(0, {
            'ok': True, 'update_available': False, 'within_update_window': True,
        })):
            svc.check_update()
        with self.assertRaises(addon_bridge.AddonError) as ctx2:
            svc.apply_update('1.1.0')
        self.assertEqual(ctx2.exception.code, 'update_confirmation_required')

        # Expired check_update -> update_confirmation_required
        with mock.patch.object(svc, '_run_entry', return_value=(0, {
            'ok': True, 'update_available': True, 'within_update_window': True,
            'installed_version': '1.0.9', 'latest_version': '1.1.0',
        })):
            svc.check_update()
        self.now += addon_bridge.FLOW_TTL_SECONDS + 5
        with self.assertRaises(addon_bridge.AddonError) as ctx3:
            svc.apply_update('1.1.0')
        self.assertEqual(ctx3.exception.code, 'update_confirmation_required')

        # Fresh check_update for 1.1.0, server hands back 1.3.0 -> update_version_mismatch & entry.py never runs!
        with mock.patch.object(svc, '_run_entry', return_value=(0, {
            'ok': True, 'update_available': True, 'within_update_window': True,
            'installed_version': '1.0.9', 'latest_version': '1.1.0',
        })):
            svc.check_update()
        entry_called = []
        with mock.patch.object(svc, '_installed_version', return_value='1.0.9'):
            with mock.patch.object(svc, '_run_entry', side_effect=lambda *a, **k: entry_called.append(a) or (0, {'ok': True})):
                with mock.patch.object(pcompat, 'IS_WINDOWS', False):
                    svc._flow = {'flow_id': 'f-upd', 'status': 'installing', 'step': 'downloading', 'order_id': None}
                    svc._execute_verified_install(
                        'f-upd',
                        use_existing_license=True,
                        prepared_download={
                            'download_url': 'https://goldvmmanager.com/api/files/1.3.0/tarball?t=1',
                            'signature_url': 'https://goldvmmanager.com/api/files/1.3.0/sig?t=1',
                        },
                        strict_greater_than='1.0.9',
                        expected_version='1.1.0',
                    )
        self.assertEqual(svc._flow['status'], 'failed')
        self.assertEqual(svc._flow['error_code'], 'update_version_mismatch')
        self.assertEqual(entry_called, [])

    # --- P1-1: Windows G-1 marker & HWM regression tests (runnable on macOS/Linux CI too!) ---
    def test_hwm_windows_first_install_and_corrupt_pointer_recovery(self):
        with mock.patch.object(pcompat, 'IS_WINDOWS', True), \
                mock.patch.object(pcompat, 'verify_windows_owner', return_value=True), \
                mock.patch.object(pcompat, 'harden_private_path', return_value=None), \
                mock.patch.object(pcompat, 'open_nofollow', side_effect=lambda p, f, m=0o600: os.open(str(p), f, m)):
            svc = self._make_svc()
            # (1) Empty Windows home -> _has_existing_install_marker() MUST return False (not NameError!)
            self.assertFalse(svc._has_existing_install_marker())

            # (2) Corrupt current-release.txt exists -> marker is True; without HWM -> installed_version_unknown
            inst_root = self.home_dir / 'AppData' / 'Local' / 'GoldVMManager-Mailbox'
            inst_root.mkdir(parents=True, exist_ok=True)
            (inst_root / addon_bridge.WIN_POINTER_FILENAME).write_bytes(b'../evil\n')
            self.assertTrue(svc._has_existing_install_marker())

            svc._flow = {'flow_id': 'f_win_unknown', 'status': 'installing', 'step': 'downloading'}
            svc._execute_verified_install(
                'f_win_unknown',
                license_obj={'payload': '{}', 'signature': 'sig'},
                prepared_download={
                    'download_url': 'https://goldvmmanager.com/api/files/1.0.10/tarball?lid=GVM-MB-0123456789abcdef&exp=1799999999&sig=AbCdEf0123_-',
                    'signature_url': 'https://goldvmmanager.com/api/files/1.0.10/sig?lid=GVM-MB-0123456789abcdef&exp=1799999999&sig=AbCdEf0123_-',
                },
            )
            self.assertEqual(svc._flow['status'], 'failed')
            self.assertEqual(svc._flow['error_code'], 'installed_version_unknown')

            # (3) With HWM = 1.0.10 -> rejects 1.0.9 rollback; allows >= 1.0.10 self-heal (and proceeds past marker gate)
            svc._seed_hwm('1.0.10')
            tar_109 = _make_release_tarball(self.tmp / 'v109.tar.gz', '1.0.9')
            svc._http_download = lambda url, dest, **_kw: (
                shutil.copyfile(tar_109, dest) if '/tarball' in url else Path(dest).write_text('sig', encoding='ascii')
            )
            svc._flow = {'flow_id': 'f_win_hwm_rb', 'status': 'installing', 'step': 'downloading'}
            svc._execute_verified_install(
                'f_win_hwm_rb',
                license_obj={'payload': '{}', 'signature': 'sig'},
                prepared_download={
                    'download_url': 'https://goldvmmanager.com/api/files/1.0.9/tarball?t=1',
                    'signature_url': 'https://goldvmmanager.com/api/files/1.0.9/sig?t=1',
                },
            )
            self.assertEqual(svc._flow['status'], 'failed')
            self.assertEqual(svc._flow['error_code'], 'rollback_rejected')

    # --- P2-2 / P2-4 / P2-5: apply_update positive, invalid_version, mismatch clears check, HWM >= vs strict > ---
    def test_apply_update_positive_clears_check_and_mismatch_invalidates(self):
        with mock.patch.object(pcompat, 'IS_WINDOWS', False):
            tar_110 = _make_release_tarball(self.tmp / 'v110.tar.gz', '1.1.0')
            svc = self._make_svc(tar_source=tar_110)
            # P2-2: installed = 1.0.9, HWM = 1.1.0 -> upgrading to 1.1.0 MUST be allowed (>= HWM and > installed)
            svc._seed_hwm('1.1.0')

            # P2-5 negative: target with trailing newline rejected with invalid_version
            with self.assertRaises(addon_bridge.AddonError) as ctx_nl:
                svc.apply_update('1.1.0\n')
            self.assertEqual(ctx_nl.exception.code, 'invalid_version')

            # Simulate check_update -> 1.1.0
            def fake_run(args, entry_path=None, timeout=60):
                if args[0] == 'check-update':
                    return 0, {'ok': True, 'update_available': True, 'within_update_window': True, 'installed_version': '1.0.9', 'latest_version': '1.1.0'}
                if args[0] == 'prepare-update':
                    return 0, {
                        'ok': True,
                        'download_url': 'https://goldvmmanager.com/api/files/1.1.0/tarball?lid=GVM-MB-0123456789abcdef&exp=1799999999&sig=AbCdEf0123_-',
                        'signature_url': 'https://goldvmmanager.com/api/files/1.1.0/sig?lid=GVM-MB-0123456789abcdef&exp=1799999999&sig=AbCdEf0123_-',
                    }
                if args[0] == 'install':
                    return 0, {'ok': True, 'version': '1.1.0'}
                return 0, {'ok': True, 'version': '1.0.9'}

            svc._run_entry = fake_run
            svc._installed_version = lambda: '1.0.9'
            svc.check_update()
            self.assertIsNotNone(svc._last_update_check)

            # Positive upgrade executes and clears _last_update_check
            svc._flow = {'flow_id': 'f_up_ok', 'status': 'installing', 'step': 'downloading'}
            svc._execute_verified_install(
                'f_up_ok',
                use_existing_license=True,
                prepared_download={
                    'download_url': 'https://goldvmmanager.com/api/files/1.1.0/tarball?lid=GVM-MB-0123456789abcdef&exp=1799999999&sig=AbCdEf0123_-',
                    'signature_url': 'https://goldvmmanager.com/api/files/1.1.0/sig?lid=GVM-MB-0123456789abcdef&exp=1799999999&sig=AbCdEf0123_-',
                },
                strict_greater_than='1.0.9',
                expected_version='1.1.0',
            )
            self.assertEqual(svc._flow['status'], 'installed', svc._flow)
            self.assertIsNone(svc._last_update_check)

            # P2-4: update_version_mismatch also invalidates _last_update_check
            svc.check_update()
            self.assertIsNotNone(svc._last_update_check)
            tar_120 = _make_release_tarball(self.tmp / 'v120.tar.gz', '1.2.0')
            svc._http_download = lambda url, dest, **_kw: (
                shutil.copyfile(tar_120, dest) if '/tarball' in url else Path(dest).write_text('sig', encoding='ascii')
            )
            svc._flow = {'flow_id': 'f_up_mm', 'status': 'installing', 'step': 'downloading'}
            svc._execute_verified_install(
                'f_up_mm',
                use_existing_license=True,
                prepared_download={
                    'download_url': 'https://goldvmmanager.com/api/files/1.2.0/tarball?t=1',
                    'signature_url': 'https://goldvmmanager.com/api/files/1.2.0/sig?t=1',
                },
                strict_greater_than='1.0.9',
                expected_version='1.1.0',
            )
            self.assertEqual(svc._flow['error_code'], 'update_version_mismatch')
            self.assertIsNone(svc._last_update_check)

    # --- N2: Real worker.js signed download URL query format smoke check ---
    def test_validate_download_url_matches_live_worker_query_format(self):
        live_url = (
            'https://goldvmmanager.com/api/files/1.0.10/tarball'
            '?lid=GVM-MB-0123456789abcdef0123456789abcdef&exp=1799999999&sig=AbCdEf0123456789_-zZ'
        )
        self.assertEqual(
            addon_bridge.validate_download_url(live_url, 'https://goldvmmanager.com'),
            live_url,
        )
        # Disallowed characters outside PLAN G-7 charset MUST fail
        for bad_q in ('?lid=1&sig=a:b', '?lid=1&sig=a,b', '?lid=1&sig=a$b'):
            with self.assertRaises(addon_bridge.AddonError):
                addon_bridge.validate_download_url(
                    'https://goldvmmanager.com/api/files/1.0.10/tarball' + bad_q,
                    'https://goldvmmanager.com',
                )

    # --- G-3: _validate_bind_dirs depth, sibling structure, sensitive roots, lexical ancestor symlink ---
    def test_validate_bind_dirs_positive_and_negative(self):
        svc = self._make_svc()
        # Positive: dry-run (not yet existing) and live (must actually exist on disk!)
        good_in = self.home_dir / 'mailboxes' / 'vm1' / 'in'
        good_out = self.home_dir / 'mailboxes' / 'vm1' / 'out'
        res = svc._validate_bind_dirs({'in_dir': str(good_in), 'out_dir': str(good_out)})
        self.assertEqual(res, (os.path.normpath(str(good_in)), os.path.normpath(str(good_out))))

        # P2-8: live-stage check MUST fail if directories were not actually created
        with self.assertRaises(addon_bridge.AddonError) as ctx_live_missing:
            svc._validate_bind_dirs(
                {'in_dir': str(good_in), 'out_dir': str(good_out)},
                live={'in_dir': str(good_in), 'out_dir': str(good_out)},
            )
        self.assertEqual(ctx_live_missing.exception.code, 'invalid_bind_response')

        # Once created, live-stage check succeeds
        good_in.mkdir(parents=True)
        good_out.mkdir(parents=True)
        res_live = svc._validate_bind_dirs(
            {'in_dir': str(good_in), 'out_dir': str(good_out)},
            live={'in_dir': str(good_in), 'out_dir': str(good_out)},
        )
        self.assertEqual(res_live, (os.path.normpath(str(good_in)), os.path.normpath(str(good_out))))

        # Negative: sensitive roots including OneDrive_Acme (P2-6)
        for root_name in ('AppData', 'Documents', 'Applications', '.ssh', 'OneDrive', 'OneDrive - Acme Corp', 'OneDrive_Acme', '3D Objects'):
            bad_in = self.home_dir / root_name / 'vm1' / 'in'
            bad_out = self.home_dir / root_name / 'vm1' / 'out'
            with self.subTest(root_name=root_name):
                with self.assertRaises(addon_bridge.AddonError) as ctx:
                    svc._validate_bind_dirs({'in_dir': str(bad_in), 'out_dir': str(bad_out)})
                self.assertEqual(ctx.exception.code, 'invalid_bind_response')

        # P2-7: lexical '..' / '.' segments rejected before abspath folding
        with self.assertRaises(addon_bridge.AddonError) as ctx_dotdot:
            svc._validate_bind_dirs({
                'in_dir': str(self.home_dir) + '/link/../mailboxes/vm1/in',
                'out_dir': str(self.home_dir) + '/link/../mailboxes/vm1/out',
            })
        self.assertEqual(ctx_dotdot.exception.code, 'invalid_bind_response')

        # P2-8: Windows UNC path rejected
        with mock.patch.object(pcompat, 'IS_WINDOWS', True):
            with self.assertRaises(addon_bridge.AddonError) as ctx_unc:
                svc._validate_bind_dirs({
                    'in_dir': r'\\evil\share\vm1\in',
                    'out_dir': r'\\evil\share\vm1\out',
                })
            self.assertEqual(ctx_unc.exception.code, 'invalid_bind_response')

        # Negative: wrong leaf names or non-sibling
        with self.assertRaises(addon_bridge.AddonError):
            svc._validate_bind_dirs({
                'in_dir': str(self.home_dir / 'mailboxes' / 'vm1' / 'read'),
                'out_dir': str(self.home_dir / 'mailboxes' / 'vm1' / 'write'),
            })
        with self.assertRaises(addon_bridge.AddonError):
            svc._validate_bind_dirs({
                'in_dir': str(self.home_dir / 'in'),
                'out_dir': str(self.home_dir / 'out'),
            })

        # Negative: lexical intermediate ancestor symlink
        if not pcompat.IS_WINDOWS:
            outside = self.tmp / 'outside_target'
            outside.mkdir()
            link_root = self.home_dir / 'linked_box'
            link_root.symlink_to(outside)
            with self.assertRaises(addon_bridge.AddonError) as ctx:
                svc._validate_bind_dirs({
                    'in_dir': str(link_root / 'vm1' / 'in'),
                    'out_dir': str(link_root / 'vm1' / 'out'),
                })
            self.assertEqual(ctx.exception.code, 'invalid_bind_response')


class TestPlan012WinShareServerAndDiagnostics(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-plan012-wss-')).resolve()
        self.rw_root = self.tmp / 'rw'
        self.rw_root.mkdir(mode=0o700)
        self.srv = wss.LoopbackShareServer(
            [{'name': 'work', 'path': str(self.rw_root), 'read_only': False}]
        )
        self.auth_header = 'Basic ' + base64.b64encode(f'{self.srv.username}:{self.srv.password}'.encode()).decode('ascii')
        self.srv.start()

    def tearDown(self):
        self.srv.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        conn = http.client.HTTPConnection('127.0.0.1', self.srv.port, timeout=10)
        hdrs = {'Authorization': self.auth_header}
        if headers:
            hdrs.update(headers)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, data
        finally:
            conn.close()

    # --- G-4: Option A positive dev files + CLSID dir blocking + MOVE MOTW ---
    def test_rw_share_allows_dev_artifacts_and_blocks_shortcuts_and_clsid(self):
        # Positive: normal dev files and github.com directory MUST succeed!
        for fname in ('index.js', 'tool.exe', 'run.ps1', 'build.bat'):
            st, _ = self._req('PUT', f'/work/{fname}', b'ok')
            self.assertEqual(st, 201, fname)
        st_dir, _ = self._req('MKCOL', '/work/github.com')
        self.assertEqual(st_dir, 201)

        # Positive: MOVE a.tmp -> a.js succeeds and calls _apply_motw on dst
        st_tmp, _ = self._req('PUT', '/work/a.tmp', b'console.log(1);')
        self.assertEqual(st_tmp, 201)
        motw_calls = []
        with mock.patch.object(wss, '_apply_motw', side_effect=lambda p: motw_calls.append(p)):
            st_mv, _ = self._req('MOVE', '/work/a.tmp', headers={'Destination': '/work/a.js'})
        self.assertEqual(st_mv, 204)
        self.assertEqual(len(motw_calls), 1)
        self.assertEqual(motw_calls[0].name, 'a.js')

        # Negative: shortcuts and CLSID directories (including trailing dot/space) blocked with 403
        for bad_put in ('evil.lnk', 'desktop.ini', 'trap.url'):
            st, _ = self._req('PUT', f'/work/{bad_put}', b'x')
            self.assertEqual(st, 403, bad_put)
        for bad_dir in (
            'foo.{645FF040-5081-101B-9F08-00AA002F954E}',
            'foo.{645ff040-5081-101b-9f08-00aa002f954e}.',
            'foo.{645FF040-5081-101B-9F08-00AA002F954E}. ',
        ):
            self.assertTrue(wss._is_dangerous_write_name(bad_dir), bad_dir)
        st_clsid, _ = self._req('MKCOL', '/work/foo.%7B645FF040-5081-101B-9F08-00AA002F954E%7D')
        self.assertEqual(st_clsid, 403)
        # P2-10: MOVE onto CLSID directory name MUST also return 403
        st_mv_dir_src, _ = self._req('MKCOL', '/work/plain_dir')
        self.assertEqual(st_mv_dir_src, 201)
        st_mv_clsid, _ = self._req(
            'MOVE', '/work/plain_dir',
            headers={'Destination': '/work/plain.%7B645FF040-5081-101B-9F08-00AA002F954E%7D'},
        )
        self.assertEqual(st_mv_clsid, 403)

    # --- G-8: Bounded PROPFIND with 4N scan cap ---
    def test_propfind_bounded_scan_and_sorted_output(self):
        for i in range(8):
            (self.rw_root / f'f{i:02d}.txt').write_text('x', encoding='utf-8')
        with mock.patch.object(wss, 'MAX_PROPFIND_ENTRIES', 4):
            events = []
            with mock.patch.object(wss.diag, 'record_download_event', side_effect=lambda *a, **k: events.append(k)):
                st, body = self._req('PROPFIND', '/work/', headers={'Depth': '1'})
        self.assertEqual(st, 207)
        # 1 root response + 4 child responses = 5 <D:response> elements
        self.assertEqual(body.count(b'<D:response>'), 5)
        self.assertTrue(any(e.get('error_code') == 'propfind_truncated' for e in events))

    # --- G-5: Diagnostics order/license redaction adjacent to _ and hex ---
    def test_diagnostics_redacts_adjacent_order_and_license_ids(self):
        cases = [
            ('order=GVMUS1234567890123ABCDEF12', '[REDACTED_ORDER_ID]', 'GVMUS1234567890123ABCDEF12'),
            ('order_GVMUS1234567890123ABCDEF12 x', '[REDACTED_ORDER_ID]', 'GVMUS1234567890123ABCDEF12'),
            ('GVMCN1234567890123abcdef12_retry', '[REDACTED_ORDER_ID]', 'GVMCN1234567890123abcdef12'),
            ('GVMUS1234567890123ABCDEF01a9', '[REDACTED_ORDER_ID]', 'ABCDEF01a9'),
            ('id_GVM-MB-0123456789abcdef', '[REDACTED_LICENSE_ID]', '0123456789abcdef'),
            ('xGVM-MB-0123456789abcdef99z', '[REDACTED_LICENSE_ID]', '0123456789abcdef99'),
            ('gvmus1234567890123abcdef12', '[REDACTED_ORDER_ID]', '1234567890123abcdef12'),
            ('gvm-mb-0123456789abcdef', '[REDACTED_LICENSE_ID]', '0123456789abcdef'),
        ]
        for raw, token, secret in cases:
            with self.subTest(raw=raw):
                out = diagnostics.redact_text(raw)
                self.assertIn(token, out)
                self.assertNotIn(secret, out)


if __name__ == '__main__':
    unittest.main()
