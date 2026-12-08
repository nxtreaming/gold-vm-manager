"""Windows-targeted diagnostics tests (automatically selected by Windows CI `test_windows_*.py`)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import diagnostics as diag
import platform_compat as pcompat


class TestWindowsDiagnostics(unittest.TestCase):
    def test_windows_path_and_credential_redaction(self):
        samples = [
            r'C:\Users\Zhang San\Desktop\secret.txt',
            r'C:\\Users\\Li Si\\AppData\\Local\\GoldVMManager\\controller.log',
            r'D:\Users\ZHANGS~1\file.log',
            r'\\corp-fs\home\Users\WangWu\doc.txt',
            'file:///C:/Users/Alice/test.yaml',
            'password: "WinSecretPassword_99"',
            r'{\"token\": \"WinEscapedTok_88\"}',
        ]
        out = diag.redact_text('\n'.join(samples))
        for forbidden in ('Zhang San', 'Li Si', 'ZHANGS~1', 'WangWu', 'Alice', 'WinSecretPassword_99', 'WinEscapedTok_88'):
            self.assertNotIn(forbidden, out)

    def test_private_diagnostics_dir_outside_state_dir(self):
        fake_home = Path(r'C:\Users\TestUser') if pcompat.IS_WINDOWS else Path('/tmp/fake-home')
        st = pcompat.default_state_dir(fake_home)
        dd = pcompat.default_diagnostics_dir(fake_home)
        self.assertNotEqual(st, dd)
        self.assertFalse(str(dd).startswith(str(st) + os.sep))

    def test_export_bundle_and_identity_verified_reveal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / 'state'
            (state_dir / 'logs').mkdir(parents=True)
            priv_diag = root / 'GoldVMManager-Diagnostics'
            (state_dir / 'controller.log').write_text('Bearer WinTokenSecret_123456\n', encoding='utf-8')
            (state_dir / 'server.json').write_text('{"token":"WIN_FORBIDDEN_SERVER_TOK"}', encoding='utf-8')

            diag.record_download_event(
                component='gvproxy',
                stage='error',
                state_dir=state_dir,
                artifact_key='gvproxy-windows-amd64',
                url='https://github.com/containers/gvisor-tap-vsock/releases/download/v0.9.1/gvproxy-windows.exe',
                url_route='github_release',
                proxy_configured=True,
                proxy_port=7890,
                error_code='connect_failed',
            )

            info, rec = diag.export_diagnostics_bundle(
                state_dir,
                app_version='1.7.13',
                destination='private',
                home_dir=root,
                private_dir_override=priv_diag,
                dns_probe=False,
            )
            self.assertTrue(info['ok'])
            self.assertEqual(info['saved_location'], 'private')
            zip_path = Path(rec['path'])
            self.assertTrue(zip_path.is_file())
            with zipfile.ZipFile(zip_path, 'r') as zf:
                blob = b''.join(zf.read(n) for n in zf.namelist())
                summary = json.loads(zf.read('summary.json').decode('utf-8'))
            self.assertNotIn(b'WinTokenSecret_123456', blob)
            self.assertNotIn(b'WIN_FORBIDDEN_SERVER_TOK', blob)
            self.assertEqual(summary['app_version'], '1.7.13')
            self.assertEqual(len(summary['recent_download_errors']), 1)

            # Unmodified file MUST pass verify_and_reveal_export (st_dev/st_ino/st_size parity on Windows fstat vs lstat)
            with mock.patch.object(pcompat, 'reveal_file_in_file_manager', return_value=True) as m_ok:
                self.assertTrue(diag.verify_and_reveal_export(rec))
                m_ok.assert_called_once()

            # Mutating file size must cause verify_and_reveal_export to fail closed
            zip_path.write_bytes(zip_path.read_bytes() + b'x')
            with mock.patch.object(pcompat, 'reveal_file_in_file_manager', return_value=True) as m_rev:
                self.assertFalse(diag.verify_and_reveal_export(rec))
                m_rev.assert_not_called()

    @unittest.skipUnless(pcompat.IS_WINDOWS, 'Windows live owner/desktop API test')
    def test_windows_live_desktop_and_owner_sid_only(self):
        """Live Windows check: default inherited Desktop passes verify_windows_owner_sid_only and exports cleanly."""
        desktop = pcompat.windows_desktop_dir()
        self.assertIsNotNone(desktop)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # Inherited ACL temp directory MUST pass verify_windows_owner_sid_only (unlike verify_windows_owner)
            self.assertTrue(pcompat.verify_windows_owner_sid_only(d, is_dir=True, allow_cloud_reparse=True))
            # Exporting to desktop must not call harden_private_path on the desktop file
            state_dir = d / 'state'
            (state_dir / 'logs').mkdir(parents=True)
            with mock.patch.object(pcompat, 'windows_desktop_dir', return_value=d), \
                 mock.patch.object(pcompat, 'harden_private_path') as m_harden:
                info, rec = diag.export_diagnostics_bundle(
                    state_dir, app_version='1.7.13', destination='desktop', home_dir=d, dns_probe=False,
                )
                self.assertEqual(info['saved_location'], 'desktop')
                self.assertTrue(Path(rec['path']).is_file())
                m_harden.assert_not_called()


if __name__ == '__main__':
    unittest.main()
