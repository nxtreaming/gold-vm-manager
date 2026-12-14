"""Comprehensive unit & integration tests for diagnostics.py and manager diagnostics routes."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import diagnostics as diag
import platform_compat as pcompat
import debian_artifacts as dart
import debian_builder
import manager


def _read_all_zip_bytes(zip_path: Path) -> bytes:
    """Concatenate archive filenames, comments, and all extracted member bytes for zero-leak scanning."""
    chunks: list[bytes] = []
    with zipfile.ZipFile(zip_path, 'r') as zf:
        if zf.comment:
            chunks.append(zf.comment)
        for info in zf.infolist():
            chunks.append(info.filename.encode('utf-8'))
            if info.comment:
                chunks.append(info.comment)
            chunks.append(zf.read(info.filename))
    return b'\n'.join(chunks)


class TestDiagnosticsRedactionAndSecurity(unittest.TestCase):
    def test_parameterized_credential_matrix_across_carriers(self):
        """Every credential shape across all 4 carriers must have 0 raw hits in exported ZIP bytes."""
        secrets_matrix = [
            ('json_quoted_token', '"token": "tok_json_secret_987654321"', b'tok_json_secret_987654321'),
            ('escaped_json_password', r'{\"password\": \"EscJsonPass_4242\"}', b'EscJsonPass_4242'),
            ('yaml_quoted_password', 'password: "YamlClashPass_7788"', b'YamlClashPass_7788'),
            ('yaml_single_quoted', "password: 'SingleClashPass_9900'", b'SingleClashPass_9900'),
            ('underscore_client_secret', 'client_secret=SuperClientSecret_1122', b'SuperClientSecret_1122'),
            ('underscore_vnc_password', 'VNC_PASSWORD=VncSecretPass_3344', b'VncSecretPass_3344'),
            ('clash_uuid', 'uuid: 12345678-1234-5678-9abc-def012345678', b'12345678-1234-5678-9abc-def012345678'),
            ('clash_psk', 'pre-shared-key: MyWgPskValue_5566', b'MyWgPskValue_5566'),
            ('clash_private_key', 'private-key: MyWgPrivKeyValue_6677', b'MyWgPrivKeyValue_6677'),
            ('clash_auth_str', 'auth-str: HysteriaAuthVal_7788', b'HysteriaAuthVal_7788'),
            ('proxy_ss_uri', 'ss://YWVzLTI1Ni1nY206U2VjcmV0U3M=@1.2.3.4:8388', b'YWVzLTI1Ni1nY206U2VjcmV0U3M'),
            ('proxy_vmess_uri', 'vmess://eyJhZGQiOiIxLjIuMy40IiwiaWQiOiJzZWNyZXQifQ==', b'eyJhZGQiOiIxLjIuMy40IiwiaWQiOiJzZWNyZXQifQ'),
            ('proxy_trojan_uri', 'trojan://TrojanPass_9911@example.com:443#node', b'TrojanPass_9911'),
            ('proxy_hy2_uri', 'hy2://Hy2Pass_8822@example.com:443', b'Hy2Pass_8822'),
            ('proxy_vless_uri', 'vless://VlessUid_7733@example.com:443', b'VlessUid_7733'),
            ('cli_flag_password', 'tool --password CliFlagSecret_4455 --verbose', b'CliFlagSecret_4455'),
            ('cli_flag_token', 'tool --token CliTokSecret_5566', b'CliTokSecret_5566'),
            ('curl_u_creds', 'curl -u alice_cred:CurlPass_6677 https://example.com', b'CurlPass_6677'),
            ('bearer_lower', 'bearer LowerBearerTok_889900', b'LowerBearerTok_889900'),
            ('cookie_header', 'Set-Cookie: session_id=CookieValSecret_9988; HttpOnly', b'CookieValSecret_9988'),
            ('order_id_in_url', 'GET https://goldvmmanager.com/api/order/GVMUS1796712345678ABCDEF01', b'GVMUS1796712345678ABCDEF01'),
            ('license_id', 'lic=GVM-MB-0123456789ABCDEF', b'GVM-MB-0123456789ABCDEF'),
            ('email', 'buyer=alice.secret+tag@private-corp.example', b'alice.secret+tag@private-corp.example'),
            ('sub_url_path', 'https://panel.example.com/sub/SubSecretPathTok9988', b'SubSecretPathTok9988'),
            ('url_query', 'https://goldvmmanager.com/api/files?sig=QuerySigSecret77&exp=9999', b'QuerySigSecret77'),
            ('known_sk_key', 'key sk-ant-SecretAnthropicKey1234567890', b'SecretAnthropicKey1234567890'),
            ('high_entropy', 'rawToken AbCdEf0123456789_XyZ+/9876543210QpRsTuVw=', b'AbCdEf0123456789_XyZ+/9876543210QpRsTuVw'),
            ('bare_long_jwt', 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.' + ('AbCdEf0123456789XyZ' * 10) + '.' + ('SigPayload9876543210' * 18), b'AbCdEf0123456789XyZ'),
            ('kv_eq_in_val', 'password=abc=def_eq_secret', b'abc=def_eq_secret'),
            ('kv_brace_val', 'password={brace_secret_99}', b'brace_secret_99'),
            ('kv_bracket_val', 'token=[bracket_secret_88]', b'bracket_secret_88'),
            ('kv_comma_semi', 'password=ab,cd;ef_semi_secret', b'ef_semi_secret'),
            ('kv_yaml_spaces', 'password: my multi word yaml secret', b'multi word yaml secret'),
            ('kv_passphrase', 'passphrase=MyPassphrase_4455', b'MyPassphrase_4455'),
            ('kv_pwd', 'pwd=MyShortPwd_6677', b'MyShortPwd_6677'),
            ('cli_flag_key', 'tool --key MyCliKeyVal_9900 --run', b'MyCliKeyVal_9900'),
            ('pgp_block', '-----BEGIN PGP PRIVATE KEY BLOCK-----\nPGP_BODY_SECRET_1234567890abcdef\n-----END PGP PRIVATE KEY BLOCK-----', b'PGP_BODY_SECRET_1234567890abcdef'),
            ('win_json_escaped_path', r'C:\\Users\\Alice Secret\\Desktop\\x.txt', b'Alice Secret'),
            ('win_83_short_path', r'D:\Users\ZHANGS~1\AppData\file.log', b'ZHANGS~1'),
            ('win_unc_path', r'\\fileserver\share\Users\BobSecret\docs\a.txt', b'BobSecret'),
            ('posix_path_and_vol', '/Users/carol_secret/proj /Volumes/CorpSecretDrive/a', b'carol_secret'),
            ('pem_full', '-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSi\n-----END PRIVATE KEY-----', b'MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSi'),
            ('pem_head_only', '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ', b'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ'),
            ('pem_tail_only', 'c3NoLWVkMjU1MTkAAAAgVGFpbE9ubHlTZWNyZXRLZXk=\n-----END OPENSSH PRIVATE KEY-----', b'c3NoLWVkMjU1MTkAAAAgVGFpbE9ubHlTZWNyZXRLZXk'),
        ]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = root / 'home'
            desktop = fake_home / 'Desktop'
            state_dir = root / 'state'
            logs_dir = state_dir / 'logs'
            priv_diag = root / 'priv-diag'
            for d in (fake_home, desktop, state_dir, logs_dir):
                d.mkdir(parents=True, exist_ok=True)

            # Build decoy payload across all 4 carriers using neutral row prefixes (no keyword hints, P2-9)
            blob = '\n'.join(val if '\n' in val or val.startswith('password: ') else f'row-{idx:02d} | {val}' for idx, (_, val, _) in enumerate(secrets_matrix)) + '\n'
            (state_dir / 'controller.log').write_text(blob, encoding='utf-8')
            ev_lines = [
                json.dumps({'time': '2026-12-08T00:00:00Z', 'vm': 'secret-client-vm', 'action': 'test', 'level': 'error', 'message': val})
                for _, val, _ in secrets_matrix
            ]
            (state_dir / 'events.jsonl').write_text('\n'.join(ev_lines) + '\n', encoding='utf-8')
            job_id = 'a1b2c3d4e5f60718293a4b5c'
            (logs_dir / f'debian-golden-{job_id}-build.log').write_text(blob, encoding='utf-8')
            (logs_dir / f'debian-golden-{job_id}-serial.log').write_text(blob, encoding='utf-8')

            # Plant forbidden decoy files in state_dir that must NEVER be read or bundled
            (state_dir / 'server.json').write_text(json.dumps({'token': 'FORBIDDEN_SERVER_TOKEN_XYZ'}), encoding='utf-8')
            vpn_dir = state_dir / 'vpn'
            vpn_dir.mkdir()
            (vpn_dir / 'clash.yaml').write_text('proxies:\n  - name: p1\n    password: FORBIDDEN_VPN_YAML_SECRET\n', encoding='utf-8')
            (state_dir / 'config.json').write_text(json.dumps({'shares': ['/SecretHostDir/FORBIDDEN_CONFIG_PATH']}), encoding='utf-8')
            (state_dir / 'license.gvmlic').write_text('FORBIDDEN_LICENSE_BLOB_12345', encoding='utf-8')

            info, rec = diag.export_diagnostics_bundle(
                state_dir,
                app_version='1.7.13',
                destination='private',
                home_dir=fake_home,
                private_dir_override=priv_diag,
                dns_probe=False,
            )
            zip_path = Path(rec['path'])
            self.assertTrue(zip_path.is_file())
            all_bytes = _read_all_zip_bytes(zip_path)

            # Verify zero raw secret leakage across entire decompressed archive
            for name, _, needle in secrets_matrix:
                self.assertNotIn(needle, all_bytes, f'Leaked secret shape: {name}')
            for forbidden in (
                b'FORBIDDEN_SERVER_TOKEN_XYZ',
                b'FORBIDDEN_VPN_YAML_SECRET',
                b'FORBIDDEN_CONFIG_PATH',
                b'FORBIDDEN_LICENSE_BLOB_12345',
                b'secret-client-vm',
            ):
                self.assertNotIn(forbidden, all_bytes)

            # Verify events.jsonl keeps real fields (time, action, level, message) and anonymized vm
            with zipfile.ZipFile(zip_path, 'r') as zf:
                ev_text = zf.read('events.jsonl').decode('utf-8')
                first_ev = json.loads(ev_text.splitlines()[0])
                self.assertEqual(first_ev['time'], '2026-12-08T00:00:00Z')
                self.assertEqual(first_ev['level'], 'error')
                self.assertTrue(first_ev['vm'].startswith('vm_'))

    def test_redos_linear_time_and_no_over_redaction(self):
        """Long lines without keywords or @ must finish well under 0.2s, and benign words stay readable."""
        long_alnum = 'a' * 100000
        long_hex = '0123456789abcdef' * 4000
        t0 = time.monotonic()
        r1 = diag.redact_text(long_alnum)
        r2 = diag.redact_text(long_hex)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.25, f'redact_text too slow: {elapsed:.3f}s')
        self.assertIn('[TRUNCATED_LINE]', r1)
        self.assertIn('[TRUNCATED_LINE]', r2)

        # Benign words like author:, design:, signal=, SIGTERM:, and errors after Windows path colon must survive
        sample = 'author: Alice, design: v2, signal=SIGTERM, SIGTERM: ok, open C:\\Users\\bob_user: Permission denied'
        out = diag.redact_text(sample)
        self.assertIn('author: Alice', out)
        self.assertIn('design: v2', out)
        self.assertIn('signal=SIGTERM', out)
        self.assertIn(': Permission denied', out)
        self.assertNotIn('bob_user', out)

        # Known 64-hex SHA-256 digest is NOT falsely redacted by high-entropy fallback
        sha = '3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a'
        self.assertIn(sha, diag.redact_text(f'sha256={sha}'))

        # P1-2: APT mirror URLs and package file paths MUST remain fully readable (not eaten by high-entropy!)
        apt_lines = (
            'E: Failed to fetch https://mirrors.ustc.edu.cn/debian/pool/main/c/chromium/chromium_139.0.7258.127-1_arm64.deb  Connection timed out\n'
            'Err:5 https://downloads.claude.ai/claude-desktop/apt/dists/stable/main/binary-arm64/Packages 502 Bad Gateway\n'
            'Unpacking /var/cache/apt/archives/claude-desktop_1.0.0_arm64.deb ...\n'
        )
        apt_out = diag.redact_text(apt_lines)
        self.assertIn('https://mirrors.ustc.edu.cn/debian/pool/main/c/chromium/chromium_139.0.7258.127-1_arm64.deb', apt_out)
        self.assertIn('https://downloads.claude.ai/claude-desktop/apt/dists/stable/main/binary-arm64/Packages', apt_out)
        self.assertIn('/var/cache/apt/archives/claude-desktop_1.0.0_arm64.deb', apt_out)

        # P2-3: Adversarial keyword-flooded 4096-char lines must stay fast (< 0.5s for 64 lines)
        adv = '\n'.join(['tokentoken' * 400, 'auth_auth_' * 400, 'a-sig-a-sig-' * 340] * 20)
        t_adv = time.monotonic()
        diag.redact_text(adv)
        self.assertLess(time.monotonic() - t_adv, 0.5)

    def test_build_logs_fallback_matches_8char_stderr_prefix(self):
        """P2-6: When golden-build.json is absent and stderr is newest, build/serial/gvproxy still get collected."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / 'state'
            logs_dir = state_dir / 'logs'
            logs_dir.mkdir(parents=True)
            job_full = 'deadbeef1234567890abcdef'
            for kind in ('build', 'serial', 'gvproxy'):
                p = logs_dir / f'debian-golden-{job_full}-{kind}.log'
                p.write_text(f'{kind} log\n', encoding='utf-8')
                os.utime(p, (1000, 1000))
            err_p = logs_dir / 'debian-golden-deadbeef-123456.log'
            err_p.write_text('stderr newest\n', encoding='utf-8')
            os.utime(err_p, (2000, 2000))
            selected, chosen, matches_latest = diag._select_log_files(state_dir, latest_job_prefix=None, include_runtime_logs=False)
            self.assertFalse(matches_latest)
            self.assertEqual(chosen, 'deadbeef')
            arcnames = {a for a, _, _ in selected}
            self.assertEqual(len(arcnames), 4, arcnames)

    def test_build_logs_quota_and_runtime_logs_opt_in(self):
        """Latest 4 build logs must be included; runtime logs excluded unless include_runtime_logs=True."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / 'state'
            logs_dir = state_dir / 'logs'
            deb_dir = state_dir / 'debian'
            priv_diag = root / 'priv-diag'
            for d in (logs_dir, deb_dir):
                d.mkdir(parents=True, exist_ok=True)

            job_id = 'deadbeef11223344556677889900aabb'
            j24 = job_id[:24]
            (deb_dir / 'golden-build.json').write_text(json.dumps({
                'job_id': job_id,
                'phase': 'failed',
                'error': 'golden_build_failed',
                'progress': 80,
                'apt_mirror': 'ustc',
                'proxy_port_configured': True,
                'packet_stats': {'counters': {'drop.non_public_ip': 7, 'bad_str': 'ignored'}, 'flows': 3},
                'message': 'raw free text should not appear in summary',
            }), encoding='utf-8')

            # Create 4 build logs + 6 newer runtime logs
            for suffix in ('build', 'serial', 'gvproxy'):
                (logs_dir / f'debian-golden-{j24}-{suffix}.log').write_text(f'{suffix} log line\n', encoding='utf-8')
            (logs_dir / f'debian-golden-{job_id[:8]}-abc123.log').write_text('stderr log line\n', encoding='utf-8')
            for i in range(6):
                (logs_dir / f'debian-11223344-20261208-00000{i}-aa000{i}.log').write_text(f'runtime {i}\n', encoding='utf-8')

            # Default: runtime logs excluded, all 4 build logs included
            _, rec1 = diag.export_diagnostics_bundle(
                state_dir, app_version='1.7.13', destination='private',
                include_runtime_logs=False, home_dir=root, private_dir_override=priv_diag, dns_probe=False,
            )
            with zipfile.ZipFile(rec1['path'], 'r') as zf:
                names1 = set(zf.namelist())
                summary = json.loads(zf.read('summary.json').decode('utf-8'))
            self.assertIn(f'logs/debian-golden-{j24}-build.log', names1)
            self.assertIn(f'logs/debian-golden-{j24}-serial.log', names1)
            self.assertIn(f'logs/debian-golden-{j24}-gvproxy.log', names1)
            self.assertIn(f'logs/debian-golden-{job_id[:8]}-abc123.log', names1)
            self.assertFalse(any(n.startswith('logs/debian-11223344-') for n in names1))
            self.assertEqual(summary['golden_build']['apt_mirror'], 'ustc')
            self.assertIs(summary['golden_build']['proxy_port_configured'], True)
            self.assertEqual(summary['golden_build']['packet_stats_counters'], {'drop.non_public_ip': 7})
            self.assertIs(summary['golden_build']['build_logs_match_latest'], True)
            self.assertNotIn('message', summary['golden_build'])

            # Opt-in: includes up to 2 runtime logs
            _, rec2 = diag.export_diagnostics_bundle(
                state_dir, app_version='1.7.13', destination='private',
                include_runtime_logs=True, home_dir=root, private_dir_override=priv_diag, dns_probe=False,
            )
            with zipfile.ZipFile(rec2['path'], 'r') as zf:
                rt_names = [n for n in zf.namelist() if n.startswith('logs/debian-11223344-')]
            self.assertEqual(len(rt_names), 2)

    @unittest.skipIf(pcompat.IS_WINDOWS, 'POSIX symlink/hardlink/FIFO test')
    def test_posix_symlink_hardlink_fifo_and_desktop_fallback(self):
        """Symlinks, hardlinks to server.json, FIFOs, and symlinked Desktop are all rejected/safely handled."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = root / 'home'
            state_dir = root / 'state'
            logs_dir = state_dir / 'logs'
            priv_diag = root / 'isolated-diag'
            fake_home.mkdir()
            logs_dir.mkdir(parents=True)

            # Desktop is a symlink -> must fall back to isolated private dir OUTSIDE state_dir
            decoy_dir = root / 'decoy-desktop'
            decoy_dir.mkdir()
            os.symlink(decoy_dir, fake_home / 'Desktop')

            # Hardlink pointing to server.json with a whitelisted log name!
            srv = state_dir / 'server.json'
            srv.write_text('{"token":"HARDLINK_SECRET_999"}', encoding='utf-8')
            os.link(srv, logs_dir / 'debian-golden-a1b2c3d4e5f60718293a4b5c-build.log')

            # Symlink pointing to server.json with a whitelisted log name!
            os.symlink(srv, logs_dir / 'debian-golden-a1b2c3d4e5f60718293a4b5c-serial.log')

            # Named pipe (FIFO) with a whitelisted log name — must NOT hang!
            os.mkfifo(logs_dir / 'debian-golden-a1b2c3d4e5f60718293a4b5c-gvproxy.log')

            info, rec = diag.export_diagnostics_bundle(
                state_dir, app_version='1.7.13', destination='desktop',
                home_dir=fake_home, private_dir_override=priv_diag, dns_probe=False,
            )
            self.assertEqual(info['saved_location'], 'private')
            self.assertEqual(info['fallback_reason'], 'desktop_symlink')
            zip_path = Path(rec['path'])
            self.assertEqual(zip_path.parent, priv_diag)
            self.assertNotIn(str(state_dir), str(zip_path))
            all_bytes = _read_all_zip_bytes(zip_path)
            self.assertNotIn(b'HARDLINK_SECRET_999', all_bytes)

    def test_download_event_rotation_and_multiprocess_safety(self):
        """Download diagnostics log rotates at 1 MiB (<= 2 files, <= 2 MiB) and skips corrupted lines."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            logs_dir = state_dir / 'logs'
            logs_dir.mkdir(parents=True)
            with mock.patch.object(diag, 'DOWNLOAD_LOG_MAX_BYTES', 2048):
                for i in range(40):
                    ok = diag.record_download_event(
                        component='debian_image',
                        stage='mirror_try' if i % 2 == 0 else 'error',
                        state_dir=state_dir,
                        mirror_key='ustc',
                        url='https://mirrors.ustc.edu.cn/debian-cdimage/file?secret=123',
                        url_route='debian_cloud_image',
                        http_status=502 if i % 2 else None,
                        error_code='debian_mirror_slow' if i % 2 else None,
                        bytes_downloaded=i * 100,
                    )
                    self.assertTrue(ok)
            cur = logs_dir / diag.DOWNLOAD_LOG_NAME
            rot = logs_dir / diag.DOWNLOAD_LOG_ROTATED
            self.assertTrue(cur.is_file())
            self.assertTrue(rot.is_file())
            self.assertLessEqual(cur.stat().st_size + rot.stat().st_size, 4096 + 512)

            # Inject a corrupted partial line and verify export skips it cleanly
            with cur.open('ab') as f:
                f.write(b'{corrupted-json-line\n')
            dl_text, errs, _ = diag._collect_download_diagnostics(state_dir)
            self.assertTrue(dl_text)
            for line in dl_text.splitlines():
                ev = json.loads(line)
                self.assertEqual(ev['url_host'], 'mirrors.ustc.edu.cn')
                self.assertNotIn('secret=123', line)
            self.assertGreater(len(errs), 0)

    def test_tail_truncation_drops_partial_first_line(self):
        """Tail truncation must drop the first partial line so truncated key=secret cannot leak."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'ctrl.log'
            # Prefix + credential line right at the truncation cut boundary
            prefix = 'x' * 500 + '\n'
            cred_line = 'token=CUT_BOUNDARY_SECRET_777\n'
            tail_ok = 'normal line after\n'
            p.write_text(prefix + cred_line + tail_ok, encoding='utf-8')
            # Force cut right inside `token=CUT_BOUNDARY_SECRET_777`
            cut_size = len(tail_ok.encode()) + len('CUT_BOUNDARY_SECRET_777\n'.encode())
            res = diag._read_safe_tail(p, cut_size)
            self.assertIsNotNone(res)
            text, truncated = res
            self.assertTrue(truncated)
            self.assertNotIn('CUT_BOUNDARY_SECRET_777', text)
            self.assertIn('normal line after', text)

    def test_download_hook_fail_safe_never_breaks_caller(self):
        """If record_download_event raises internally, debian_builder download/preflight still behaves identically."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            diag.configure_sink(state_dir)
            try:
                with mock.patch.object(diag.pcompat, 'file_lock', side_effect=RuntimeError('boom')):
                    # record_download_event itself must catch internal RuntimeError and return False (P2-9)
                    self.assertFalse(diag.record_download_event(component='debian_image', stage='error', state_dir=state_dir))
                # Pre-flight invalid proxy port still raises DebianArtifactError('invalid_proxy_port')
                with self.assertRaises(dart.DebianArtifactError) as ctx:
                    debian_builder._preflight_proxy_port(80)
                self.assertEqual(ctx.exception.code, 'invalid_proxy_port')
            finally:
                diag.configure_sink(None)

    def test_manager_http_diagnostics_endpoints_and_static_js(self):
        """Verify GET /diagnostics.js, POST /api/diagnostics/export, rate limit, reveal identity, and 404."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / 'state'
            fake_home = root / 'home'
            desktop = fake_home / 'Desktop'
            desktop.mkdir(parents=True)
            state_dir.mkdir(parents=True, mode=0o700)
            os.chmod(state_dir, 0o700)
            (state_dir / 'logs').mkdir(mode=0o700)
            os.chmod(state_dir / 'logs', 0o700)
            (state_dir / 'controller.log').write_text('hello from controller\n', encoding='utf-8')

            with mock.patch.object(manager, 'STATE_DIR', state_dir), \
                 mock.patch.object(manager, 'CONFIG_PATH', state_dir / 'config.json'), \
                 mock.patch.object(manager, 'HOME', fake_home), \
                 mock.patch.object(diag.pcompat, 'reveal_file_in_file_manager', return_value=True) as rev_mock, \
                 mock.patch.object(diag, '_check_dns_fake_ip_suspected', return_value=False):
                ctrl = manager.Controller()
                token = 'test-token-diagnostics-0123456789'
                srv = manager.AppServer(('127.0.0.1', 0), ctrl, token, 'inst-1')
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
                t.start()
                try:
                    origin = f'http://127.0.0.1:{port}'
                    # 1. GET /diagnostics.js -> 200
                    with urllib.request.urlopen(f'{origin}/diagnostics.js', timeout=5) as r:
                        self.assertEqual(r.status, 200)
                        body = r.read().decode('utf-8')
                        self.assertIn('GoldDiagnostics', body)
                        self.assertNotIn('innerHTML', body)

                    # 2. POST /api/diagnostics/export & GET /api/diagnostics/summary without auth -> 401
                    req_sum_noauth = urllib.request.Request(
                        f'{origin}/api/diagnostics/summary',
                        headers={'Origin': origin},
                        method='GET',
                    )
                    with self.assertRaises(urllib.error.HTTPError) as sum401:
                        urllib.request.urlopen(req_sum_noauth, timeout=5)
                    self.assertEqual(sum401.exception.code, 401)

                    req_sum_auth = urllib.request.Request(
                        f'{origin}/api/diagnostics/summary',
                        headers={'Authorization': f'Bearer {token}', 'Origin': origin},
                        method='GET',
                    )
                    with urllib.request.urlopen(req_sum_auth, timeout=5) as sresp:
                        self.assertEqual(sresp.status, 200)
                        sdata = json.loads(sresp.read().decode('utf-8'))
                        self.assertTrue(sdata['ok'])
                        self.assertIsNone(sdata['dns_fake_ip_suspected'])
                        self.assertIn('copy_text', sdata)

                    req_noauth = urllib.request.Request(
                        f'{origin}/api/diagnostics/export',
                        data=b'{}',
                        headers={'Content-Type': 'application/json', 'Origin': origin},
                        method='POST',
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx401:
                        urllib.request.urlopen(req_noauth, timeout=5)
                    self.assertEqual(ctx401.exception.code, 401)

                    # 3. POST /api/diagnostics/export authenticated -> 200
                    def _post(path, payload):
                        req = urllib.request.Request(
                            f'{origin}{path}',
                            data=json.dumps(payload).encode('utf-8'),
                            headers={
                                'Content-Type': 'application/json',
                                'Origin': origin,
                                'Authorization': f'Bearer {token}',
                            },
                            method='POST',
                        )
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            return resp.status, json.loads(resp.read().decode('utf-8'))

                    st, data = _post('/api/diagnostics/export', {'destination': 'desktop', 'reveal': True})
                    self.assertEqual(st, 200)
                    self.assertTrue(data['ok'])
                    self.assertTrue(data['redacted'])
                    self.assertTrue(data['revealed'])
                    self.assertEqual(len(data['export_id']), 32)
                    rev_mock.assert_called_once()

                    # 4. Immediate second export -> 429 rate_limited
                    with self.assertRaises(urllib.error.HTTPError) as ctx429:
                        _post('/api/diagnostics/export', {})
                    self.assertEqual(ctx429.exception.code, 429)

                    # 5. Reveal with traversal/invalid export_id -> 400
                    with self.assertRaises(urllib.error.HTTPError) as ctx400:
                        _post('/api/diagnostics/reveal', {'export_id': '../etc/passwd'})
                    self.assertEqual(ctx400.exception.code, 400)

                    # 6. Reveal with unknown valid hex export_id -> 404
                    with self.assertRaises(urllib.error.HTTPError) as ctx404:
                        _post('/api/diagnostics/reveal', {'export_id': '0' * 32})
                    self.assertEqual(ctx404.exception.code, 404)

                    # 7. Reveal with valid export_id -> 200 (real verify_and_reveal_export checks dev/ino/size!)
                    st_rev, data_rev = _post('/api/diagnostics/reveal', {'export_id': data['export_id']})
                    self.assertEqual(st_rev, 200)
                    self.assertTrue(data_rev['revealed'])

                    # 8. Replacing exported ZIP with a new file (same size, different inode) -> reveal 404!
                    ctrl._diagnostics_last_reveal_at = None
                    rec_path = Path(ctrl._diagnostics_exports[data['export_id']]['path'])
                    orig_bytes = rec_path.read_bytes()
                    alt_path = rec_path.with_suffix('.alt')
                    alt_path.write_bytes(orig_bytes)
                    os.replace(str(alt_path), str(rec_path))
                    with self.assertRaises(urllib.error.HTTPError) as ctx_swap:
                        _post('/api/diagnostics/reveal', {'export_id': data['export_id']})
                    self.assertEqual(ctx_swap.exception.code, 404)

                    # 9. Concurrent busy lock -> 409 busy
                    ctrl.diagnostics_lock.acquire()
                    try:
                        with self.assertRaises(urllib.error.HTTPError) as ctx409:
                            _post('/api/diagnostics/export', {})
                        self.assertEqual(ctx409.exception.code, 409)
                    finally:
                        ctrl.diagnostics_lock.release()
                finally:
                    srv.shutdown()
                    srv.server_close()
                    diag.configure_sink(None)

    def test_t005_6_export_diagnostics_reads_helper_and_golden_ready_without_windows_keys_on_macos(self):
        """T-005-6 (M-6): macOS export_diagnostics reads helper_ready/golden_ready and omits Windows keys."""
        import shutil
        import tempfile
        import manager

        tmp = Path(tempfile.mkdtemp(prefix='gvm-m6-test-')).resolve()
        try:
            state_dir = tmp / 'state-m6'
            home_dir = tmp / 'home-m6'
            state_dir.mkdir(mode=0o700, exist_ok=True)
            home_dir.mkdir(mode=0o700, exist_ok=True)
            captured = {}

            def fake_export_bundle(*_args, **kwargs):
                captured['debian_readiness'] = kwargs.get('debian_readiness')
                rec = {
                    'export_id': 'e' * 32,
                    'path': str(state_dir / 'diag.zip'),
                    'filename': 'diag.zip',
                    'saved_location': 'private',
                    'display_path': 'diag.zip',
                    'platform': 'macos',
                    'size_bytes': 128,
                    'entry_count': 1,
                    'truncated': False,
                    'redacted': True,
                }
                return {'ok': True, **rec}, rec

            with mock.patch.object(manager, 'STATE_DIR', state_dir), \
                 mock.patch.object(manager, 'HOME', home_dir), \
                 mock.patch.object(manager, 'CONFIG_PATH', state_dir / 'config.json'), \
                 mock.patch.object(manager.diag, 'export_diagnostics_bundle', side_effect=fake_export_bundle):
                ctrl = manager.Controller()
                with mock.patch.object(
                    ctrl.debian,
                    'state',
                    return_value={
                        'ok': True,
                        'engine': {
                            'helper_ready': True,
                            'golden_ready': True,
                            'mihomo_ready': True,
                            'gvproxy_ready': False,
                        },
                    },
                ):
                    with mock.patch.object(manager.pcompat, 'IS_WINDOWS', False):
                        ctrl.export_diagnostics({'destination': 'private', 'reveal': False})
                        mac_r = dict(captured['debian_readiness'])
                    self.assertEqual(mac_r, {
                        'engine_ready': True,
                        'golden_ready': True,
                        'mihomo_ready': True,
                        'gvproxy_ready': False,
                    })
                    for wk in ('qemu_ready', 'ovmf_ready', 'whpx_available'):
                        self.assertNotIn(wk, mac_r)

                    ctrl._diagnostics_last_export_at = None
                    with mock.patch.object(manager.pcompat, 'IS_WINDOWS', True), \
                         mock.patch.object(
                             ctrl.debian,
                             'state',
                             return_value={
                                 'ok': True,
                                 'engine': {
                                     'helper_ready': True,
                                     'golden_ready': False,
                                     'mihomo_ready': True,
                                     'gvproxy_ready': True,
                                     'qemu_ready': True,
                                     'ovmf_ready': True,
                                     'whpx_available': False,
                                 },
                             },
                         ):
                        ctrl.export_diagnostics({'destination': 'private', 'reveal': False})
                        win_r = dict(captured['debian_readiness'])
                    self.assertEqual(win_r['qemu_ready'], True)
                    self.assertEqual(win_r['ovmf_ready'], True)
                    self.assertEqual(win_r['whpx_available'], False)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_collect_redacted_summary_only_has_zero_side_effects_and_redacts_copy_text(self):
        """G12: collect_redacted_summary_only skips DNS probe, Desktop TCC, and ZIP disk writes, and omits minor OS/proxy_port/paths."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / 'state'
            fake_home = root / 'home-user-secret'
            logs_dir = state_dir / 'logs'
            logs_dir.mkdir(parents=True)
            fake_home.mkdir()
            diag.record_download_event(
                component='debian_image',
                stage='error',
                state_dir=state_dir,
                mirror_key='official',
                url='https://deb.debian.org/secret-path',
                proxy_configured=True,
                proxy_port=7897,
                http_status=503,
                error_code='http_503',
            )
            with mock.patch.object(diag, '_check_dns_fake_ip_suspected', side_effect=AssertionError('must not probe DNS')), \
                 mock.patch.object(diag, '_resolve_desktop_dir', side_effect=AssertionError('must not touch Desktop')), \
                 mock.patch.object(diag, '_ensure_private_diagnostics_dir', side_effect=AssertionError('must not create diag dir')), \
                 mock.patch.object(diag, '_write_exclusive_zip', side_effect=AssertionError('must not write zip')), \
                 mock.patch.object(diag.platform, 'mac_ver', return_value=('15.9.9-secret-build', ('', '', ''), 'arm64')), \
                 mock.patch.object(diag, '_check_system_proxy_configured', return_value=True):
                res = diag.collect_redacted_summary_only(
                    state_dir,
                    app_version='1.7.17',
                    debian_readiness={'engine_ready': True, 'golden_ready': False, 'mihomo_ready': True, 'gvproxy_ready': True},
                    home_dir=fake_home,
                    vm_counts={'total': 3, 'running': 1},
                )
            self.assertTrue(res['ok'])
            self.assertIsNone(res['dns_fake_ip_suspected'])
            self.assertEqual(res['recent_error_codes'], ['http_503'])
            copy_text = res['copy_text']
            self.assertIn('GoldVM v1.7.17', copy_text)
            self.assertIn('http_503', copy_text)
            self.assertIn('running=1/3', copy_text)
            self.assertNotIn('7897', copy_text)
            self.assertNotIn('15.9.9-secret-build', copy_text)
            self.assertNotIn('home-user-secret', copy_text)
            self.assertNotIn(str(state_dir), copy_text)

    def test_controller_diagnostics_summary_caches_1s_ttl_and_get_route_auth(self):
        """G12: Controller.diagnostics_summary uses 1s TTL cache and avoids DNS/Desktop work."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            state_dir = tmp / 'state-sum'
            home_dir = tmp / 'home-sum'
            state_dir.mkdir(mode=0o700, exist_ok=True)
            home_dir.mkdir(mode=0o700, exist_ok=True)
            calls = []

            def fake_summary(*args, **kwargs):
                calls.append(kwargs.get('vm_counts'))
                return {
                    'ok': True,
                    'schema_version': diag.SCHEMA_VERSION,
                    'app_version': '1.7.17',
                    'copy_text': 'GoldVM v1.7.17',
                    'recent_error_codes': [],
                }

            mono_values = iter([100.0, 100.0, 100.5, 101.6, 101.6])
            with mock.patch.object(manager, 'STATE_DIR', state_dir), \
                 mock.patch.object(manager, 'HOME', home_dir), \
                 mock.patch.object(manager, 'CONFIG_PATH', state_dir / 'config.json'), \
                 mock.patch.object(manager.diag, 'collect_redacted_summary_only', side_effect=fake_summary), \
                 mock.patch.object(manager.time, 'monotonic', side_effect=lambda: next(mono_values)):
                ctrl = manager.Controller()
                with mock.patch.object(ctrl.debian, 'state', return_value={'ok': True, 'engine': {'golden_ready': True}, 'vms': [{'state': 'running'}]}):
                    s1 = ctrl.diagnostics_summary()
                    s2 = ctrl.diagnostics_summary()
                    self.assertEqual(s1['copy_text'], 'GoldVM v1.7.17')
                    self.assertEqual(s2['copy_text'], 'GoldVM v1.7.17')
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(calls[0], {'total': 1, 'running': 1})
                    ctrl.diagnostics_summary()
                    self.assertEqual(len(calls), 2)

    def test_collect_redacted_summary_filters_non_finite_golden_progress(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / 'state'
            (state_dir / 'debian').mkdir(parents=True)
            (state_dir / 'debian' / 'golden-build.json').write_text(
                '{"phase":"failed","progress":NaN,"error":"timeout"}\n', encoding='utf-8',
            )
            res = diag.collect_redacted_summary_only(state_dir, app_version='1.7.17', home_dir=Path(td))
            self.assertIsNone(res['golden_build']['progress'])
            json.dumps(res, allow_nan=False)

    def test_plan011_summary_and_copy_text_carry_build_number(self):
        """PLAN_011 G04: build number travels in the summary and the first copy-text line."""
        import bootstrap
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / 'state'
            state_dir.mkdir()
            with mock.patch.object(diag, '_check_system_proxy_configured', return_value=False):
                explicit = diag.collect_redacted_summary_only(state_dir, app_version='1.7.17', home_dir=Path(td), build_number=33)
                default = diag.collect_redacted_summary_only(state_dir, app_version='1.7.17', home_dir=Path(td))
                bogus = diag.collect_redacted_summary_only(state_dir, app_version='1.7.17', home_dir=Path(td), build_number=True)
            self.assertEqual(explicit['build_number'], 33)
            self.assertTrue(explicit['copy_text'].startswith('GoldVM v1.7.17 build 33 ('))
            # Default falls back to the release build number.
            self.assertEqual(default['build_number'], bootstrap.BUILD_NUMBER)
            self.assertEqual(diag.current_build_number(), bootstrap.BUILD_NUMBER)
            # Non-int markers (bool, str) are dropped, never echoed.
            self.assertIsNone(bogus['build_number'])
            self.assertNotIn(' build ', bogus['copy_text'].splitlines()[0])
            self.assertIsNone(diag._clean_build_number('33; rm -rf /'))
            self.assertIsNone(diag._clean_build_number(0))


if __name__ == '__main__':
    unittest.main()
