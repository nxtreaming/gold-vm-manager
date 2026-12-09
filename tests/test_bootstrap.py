"""Tests for bootstrap.py structured startup error codes and NativeApp.swift pipe/sanitization (M-5, L-5)."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import bootstrap


ROOT = Path(__file__).resolve().parent.parent


class TestBootstrapStructuredErrors(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-boot-test-')).resolve()
        self.home = self.tmp / 'home'
        self.home.mkdir(mode=0o700)
        self.state = self.home / 'Library' / 'Application Support' / 'GoldVMManager'

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_symlink_home_or_state_emits_symlink_state_marker(self):
        real_home = self.tmp / 'real-home'
        real_home.mkdir(mode=0o700)
        sym_home = self.tmp / 'sym-home'
        sym_home.symlink_to(real_home)
        sym_state = sym_home / 'state'

        stderr_buf = []
        with mock.patch.object(bootstrap, 'HOME', sym_home), \
             mock.patch.object(bootstrap, 'STATE', sym_state), \
             mock.patch('sys.stderr') as fake_err:
            fake_err.write.side_effect = stderr_buf.append
            with self.assertRaises(SystemExit):
                bootstrap.main()
        joined = ''.join(stderr_buf)
        self.assertIn('GVM_BOOTSTRAP_ERROR=symlink_state', joined)

    def test_state_not_private_emits_marker(self):
        self.state.mkdir(parents=True, mode=0o755)
        os.chmod(self.state, 0o755)
        stderr_buf = []
        with mock.patch.object(bootstrap, 'HOME', self.home), \
             mock.patch.object(bootstrap, 'STATE', self.state), \
             mock.patch.object(bootstrap.pcompat, 'is_owned_private_stat', return_value=False), \
             mock.patch('sys.stderr') as fake_err:
            fake_err.write.side_effect = stderr_buf.append
            with self.assertRaises(SystemExit):
                bootstrap.main()
        self.assertIn('GVM_BOOTSTRAP_ERROR=state_not_private', ''.join(stderr_buf))

    def test_port_conflict_gvm_validates_semver_and_port_conflict_other(self):
        with mock.patch.object(bootstrap.OPENER, 'open') as fake_open:
            # Valid semver
            resp = mock.MagicMock()
            resp.__enter__.return_value = resp
            resp.read.return_value = b'{"ok":true,"app":"gold-vm-manager","version":"1.7.14"}'
            import io
            fake_open.return_value = io.BytesIO(b'{"ok":true,"app":"gold-vm-manager","version":"1.7.14"}')
            code, ver, _msg = bootstrap._port_conflict_error()
            self.assertEqual((code, ver), ('port_conflict_gvm', '1.7.14'))

            # Hostile version with bidi/injection must NOT survive _emit_bootstrap_error
            stderr_buf = []
            with mock.patch('sys.stderr') as fake_err:
                fake_err.write.side_effect = stderr_buf.append
                with self.assertRaises(SystemExit):
                    bootstrap._emit_bootstrap_error('port_conflict_gvm', version='1.7.14\x1b[31m;evil=1')
            line = ''.join(stderr_buf).strip()
            self.assertEqual(line, 'GVM_BOOTSTRAP_ERROR=port_conflict_gvm')

            # Non-GVM process on port -> port_conflict_other
            fake_open.side_effect = OSError('conn refused')
            code2, ver2, _msg2 = bootstrap._port_conflict_error()
            self.assertEqual((code2, ver2), ('port_conflict_other', None))

    def test_controller_not_ready_emits_marker(self):
        self.state.mkdir(parents=True, mode=0o700)
        stderr_buf = []
        fake_sock = mock.MagicMock()
        with mock.patch.object(bootstrap, 'HOME', self.home), \
             mock.patch.object(bootstrap, 'STATE', self.state), \
             mock.patch.object(bootstrap, 'running_info', return_value=None), \
             mock.patch.object(bootstrap.socket, 'socket', return_value=fake_sock), \
             mock.patch.object(bootstrap.subprocess, 'Popen'), \
             mock.patch.object(bootstrap.time, 'monotonic', side_effect=[0.0, 20.0]), \
             mock.patch('sys.stderr') as fake_err:
            fake_err.write.side_effect = stderr_buf.append
            with self.assertRaises(SystemExit):
                bootstrap.main()
        self.assertIn('GVM_BOOTSTRAP_ERROR=controller_not_ready', ''.join(stderr_buf))


class TestNativeAppSwiftContract(unittest.TestCase):
    def test_swift_typecheck_and_runtime_parser_plus_1mib_drain(self):
        swift_src = (ROOT / 'NativeApp.swift').read_text(encoding='utf-8')
        # Verify no manual raw fd close on Pipe (N-L8b) and concurrent drain
        self.assertNotIn('close(errPipe', swift_src)
        self.assertNotIn('close(outPipe', swift_src)
        self.assertIn('DispatchGroup', swift_src)
        self.assertIn('其他版本的 Gold VM', swift_src)

        if not Path('/usr/bin/xcrun').is_file():
            self.skipTest('xcrun not available')

        # Compile and execute real Swift test harness exercising Delegate.parseBootstrapErrorMessage + >1 MiB pipe drain
        tmp = Path(tempfile.mkdtemp(prefix='gvm-swift-test-')).resolve()
        try:
            driver = tmp / 'driver.swift'
            driver.write_text(
                '''
import Foundation

@main
struct Driver {
    static func main() throws {
        // 1. Valid version
        let msg1 = Delegate.parseBootstrapErrorMessage(fromStderr: Data("noise\\nGVM_BOOTSTRAP_ERROR=port_conflict_gvm;version=1.7.14\\n".utf8))
        assert(msg1 == "本机服务端口 18765 已被其他版本的 Gold VM（1.7.14）占用，请先完全退出该版本 App 后重新打开", "msg1 mismatch: \\(String(describing: msg1))")

        // 2. Hostile bidi / control chars / HTML injection in stderr must NOT render
        let hostile = "GVM_BOOTSTRAP_ERROR=port_conflict_gvm;version=1.7.14\\u{202E}<b>evil</b>\\u{001B}[31m\\n"
        let msg2 = Delegate.parseBootstrapErrorMessage(fromStderr: Data(hostile.utf8))
        assert(msg2 == nil, "hostile line must not match strict semver: \\(String(describing: msg2))")

        // 3. Bidi/control stripped when wrapping valid code line (not inside version)
        let wrapped = "\\u{202E}\\u{0007}GVM_BOOTSTRAP_ERROR=symlink_state\\u{2066}\\n"
        let msg3 = Delegate.parseBootstrapErrorMessage(fromStderr: Data(wrapped.utf8))
        assert(msg3 == "主目录或状态目录包含符号链接，出于安全限制已拒绝启动；请从真实规范路径运行")

        // 4. >1 MiB concurrent stdout/stderr drain without deadlock
        let p = Process()
        let outPipe = Pipe()
        let errPipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = ["-c", "import sys; sys.stderr.buffer.write(b'x' * (1200 * 1024)); sys.stderr.buffer.write(b'\\\\nGVM_BOOTSTRAP_ERROR=controller_not_ready\\\\n'); sys.stdout.buffer.write(b'y' * (1200 * 1024)); sys.exit(1)"]
        p.standardOutput = outPipe
        p.standardError = errPipe
        try p.run()
        let grp = DispatchGroup()
        var oData = Data()
        var eData = Data()
        grp.enter()
        DispatchQueue.global().async {
            oData = Delegate.drainBounded(outPipe.fileHandleForReading, maxBytes: 8192)
            grp.leave()
        }
        grp.enter()
        DispatchQueue.global().async {
            eData = Delegate.drainBounded(errPipe.fileHandleForReading, maxBytes: 8192)
            grp.leave()
        }
        grp.wait()
        p.waitUntilExit()
        assert(oData.count == 8192 && eData.count == 8192, "bounded drain size mismatch")
        print("SWIFT_HARNESS_OK")
    }
}
''',
                encoding='utf-8',
            )
            native_copy = tmp / 'NativeApp.swift'
            native_copy.write_text(swift_src.split('@main')[0], encoding='utf-8')
            guest_copy = tmp / 'GuestInitialization.swift'
            guest_copy.write_text((ROOT / 'GuestInitialization.swift').read_text(encoding='utf-8'), encoding='utf-8')
            bin_path = tmp / 'driver'
            sdk = subprocess.check_output(['/usr/bin/xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True).strip()
            comp = subprocess.run(
                [
                    '/usr/bin/xcrun', '--sdk', 'macosx', 'swiftc',
                    '-swift-version', '5', '-parse-as-library', '-target', 'arm64-apple-macos14.0',
                    '-sdk', sdk,
                    str(driver), str(native_copy), str(guest_copy),
                    '-framework', 'AppKit', '-framework', 'WebKit',
                    '-framework', 'ScreenCaptureKit', '-framework', 'Vision',
                    '-o', str(bin_path),
                ],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(comp.returncode, 0, msg=comp.stderr)
            run_res = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=15)
            self.assertEqual(run_res.returncode, 0, msg=run_res.stderr)
            self.assertIn('SWIFT_HARNESS_OK', run_res.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
