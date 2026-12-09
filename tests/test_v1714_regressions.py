"""Regression tests for PLAN_004 / v1.7.14 fixes (T-1, T-3, T-4, E-5, R-3..R-12)."""

import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import debian_artifacts as artifacts
import debian_builder
import debian_launcher
import diagnostics
import platform_compat as pcompat


# Verbatim fixtures extracted from pinned debian-13-genericcloud-arm64-20261130-2678.tar.xz
# SHA-256: 456dce80d4fa7e45479f5a5ea6a9abeeded45bdfb12fefdeb1bc1aa8c9b76926
PINNED_DEBIAN13_SOURCES = """\
Types: deb deb-src
URIs: mirror+file:///etc/apt/mirrors/debian.list
Suites: trixie trixie-updates trixie-backports
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb deb-src
URIs: mirror+file:///etc/apt/mirrors/debian-security.list
Suites: trixie-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
"""
PINNED_DEBIAN13_MAIN_LIST = "https://deb.debian.org/debian\n"
PINNED_DEBIAN13_SEC_LIST = "https://deb.debian.org/debian-security\n"
PINNED_DEBIAN13_FSTAB = (
    "UUID=3306ad12-bf8d-44b2-9b56-1a575ff4fa13 / ext4 rw,discard,errors=remount-ro,x-systemd.growfs 0 1\n"
    "PARTUUID=ba6d3792-27d8-4fdd-936f-477f6ede6215 /boot/efi vfat defaults,umask=077 0 2\n"
)


def _install_timeout_shim(bin_dir: Path) -> None:
    """Provide a POSIX `timeout` shim (supporting `-k <grace> <secs> cmd...`) on macOS where GNU timeout is absent."""
    if shutil.which('timeout'):
        return
    shim = bin_dir / 'timeout'
    shim.write_text(
        f'#!{sys.executable}\n'
        'import os, signal, subprocess, sys\n'
        'args = sys.argv[1:]\n'
        'while args and args[0].startswith("-"):\n'
        '    if args[0] == "-k":\n'
        '        args = args[2:]\n'
        '    else:\n'
        '        args = args[1:]\n'
        'secs = float(args[0])\n'
        'cmd = args[1:]\n'
        'p = subprocess.Popen(cmd, start_new_session=True)\n'
        'try:\n'
        '    sys.exit(p.wait(timeout=secs))\n'
        'except subprocess.TimeoutExpired:\n'
        '    try:\n'
        '        os.killpg(p.pid, signal.SIGKILL)\n'
        '    except OSError:\n'
        '        p.kill()\n'
        '    p.wait()\n'
        '    sys.exit(124)\n',
        encoding='utf-8',
    )
    os.chmod(shim, 0o755)


class TestDiskCacheAndHelperBinary(unittest.TestCase):
    """T-1 & M-2 & R-5: GoldDebianVM .cached + .full, concurrency lock, stale fallback, and Windows isolation."""

    def test_gold_debian_vm_swift_explicit_cached_full_and_compiles(self):
        src = (ROOT / 'GoldDebianVM.swift').read_text(encoding='utf-8')
        self.assertIn('var diskCacheMode: VZDiskImageCachingMode = .cached', src)
        self.assertIn('case "--disk-cache":', src)
        self.assertIn('cachingMode: opts.diskCacheMode', src)
        self.assertIn('synchronizationMode: .full', src)
        self.assertIn('cachingMode: .cached,\n            synchronizationMode: .none', src)
        # Keep CleanVMInstaller untouched for macOS APFS guests
        cvi = (ROOT / 'CleanVMInstaller.swift').read_text(encoding='utf-8')
        self.assertIn('cachingMode: .automatic, synchronizationMode: .full', cvi)

        if sys.platform == 'darwin' and Path('/usr/bin/swiftc').is_file():
            with tempfile.TemporaryDirectory(prefix='gvm-swiftc-') as td:
                out_bin = Path(td) / 'GoldDebianVM'
                res = subprocess.run(
                    ['/usr/bin/swiftc', '-swift-version', '5', '-O', '-target', 'arm64-apple-macos14.0',
                     str(ROOT / 'GoldDebianVM.swift'), '-framework', 'Foundation', '-framework', 'Virtualization',
                     '-o', str(out_bin)],
                    capture_output=True, text=True, timeout=180,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                # Invalid --disk-cache value rejected with exit 2
                bad = subprocess.run([str(out_bin), '--disk-cache', 'unsafe'], capture_output=True, text=True)
                self.assertEqual(bad.returncode, 2)
                self.assertIn('Invalid --disk-cache', bad.stderr)

    def test_resolve_disk_cache_override_validation(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('GVM_DEBIAN_DISK_CACHE', None)
            self.assertIsNone(artifacts.resolve_disk_cache_override())
        with patch.dict(os.environ, {'GVM_DEBIAN_DISK_CACHE': 'cached'}):
            self.assertEqual(artifacts.resolve_disk_cache_override(), 'cached')
        with patch.dict(os.environ, {'GVM_DEBIAN_DISK_CACHE': 'automatic'}):
            self.assertEqual(artifacts.resolve_disk_cache_override(), 'automatic')
        with patch.dict(os.environ, {'GVM_DEBIAN_DISK_CACHE': 'unsafe'}):
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                artifacts.resolve_disk_cache_override()
            self.assertEqual(ctx.exception.code, 'invalid_disk_cache_mode')

    def test_ensure_helper_binary_concurrency_compile_once_and_stale_fallback(self):
        if sys.platform == 'win32':
            self.skipTest('macOS helper binary test')
        with tempfile.TemporaryDirectory(prefix='gvm-helper-') as td:
            root = Path(td).resolve()
            src_dir = root / 'src'
            build_dir = root / 'state' / 'bin'
            src_dir.mkdir(mode=0o700)
            (src_dir / artifacts.HELPER_SOURCE).write_text('// v1\n', encoding='utf-8')
            (src_dir / artifacts.HELPER_ENTITLEMENTS).write_text('<plist/>\n', encoding='utf-8')

            compile_calls = []
            compile_lock = threading.Lock()

            def fake_run(cmd, **kw):
                if cmd[0] == '/usr/bin/swiftc':
                    with compile_lock:
                        compile_calls.append(cmd)
                    time.sleep(0.15)
                    out_p = Path(cmd[cmd.index('-o') + 1])
                    out_p.write_bytes(b'#!/bin/sh\n# compiled-' + (src_dir / artifacts.HELPER_SOURCE).read_bytes())
                    return subprocess.CompletedProcess(cmd, 0, '', '')
                return subprocess.CompletedProcess(cmd, 0, '', '')

            # 1. Two concurrent launches compile ONLY ONCE
            results = []
            errors = []

            def worker():
                try:
                    results.append(artifacts.ensure_helper_binary(src_dir, build_dir))
                except Exception as exc:
                    errors.append(exc)

            with patch.object(artifacts.subprocess, 'run', side_effect=fake_run):
                t1 = threading.Thread(target=worker)
                t2 = threading.Thread(target=worker)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
            self.assertEqual(errors, [])
            self.assertEqual(len(results), 2)
            self.assertEqual(len(compile_calls), 1, 'Concurrent calls must share file lock and compile only once')
            old_bytes = (build_dir / artifacts.HELPER_NAME).read_bytes()
            old_receipt = (build_dir / (artifacts.HELPER_NAME + '.receipt.json')).read_text(encoding='utf-8')
            self.assertIn('compile_args_sha256', old_receipt)

            # 2. Update Swift source, simulate broken swiftc -> fail-closed when allow_stale_fallback=False
            (src_dir / artifacts.HELPER_SOURCE).write_text('// v2\n', encoding='utf-8')

            def failing_run(cmd, **kw):
                return subprocess.CompletedProcess(cmd, 1, '', 'xcode-select: error: no developer tools')

            with patch.object(artifacts.subprocess, 'run', side_effect=failing_run):
                with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                    artifacts.ensure_helper_binary(src_dir, build_dir, allow_stale_fallback=False)
                self.assertEqual(ctx.exception.code, 'swift_compile_failed')
                self.assertIn('xcode-select --install', str(ctx.exception))
                # Old binary & receipt MUST remain completely intact
                self.assertEqual((build_dir / artifacts.HELPER_NAME).read_bytes(), old_bytes)
                self.assertEqual((build_dir / (artifacts.HELPER_NAME + '.receipt.json')).read_text(encoding='utf-8'), old_receipt)

                # 3. With allow_stale_fallback=True (existing VM launch), returns intact old binary + warning
                notices = []
                fb = artifacts.ensure_helper_binary(src_dir, build_dir, allow_stale_fallback=True, fallback_notice=notices)
                self.assertEqual(fb, build_dir / artifacts.HELPER_NAME)
                self.assertEqual(len(notices), 1)
                self.assertIn('stale_helper_binary_fallback', notices[0])

    def test_launcher_does_not_pass_disk_cache_on_stale_fallback_and_windows_never_compiles_helper(self):
        lsrc = (ROOT / 'debian_launcher.py').read_text(encoding='utf-8')
        self.assertIn('allow_stale_fallback=True', lsrc)
        self.assertIn('if (disk_cache_override and not stale_helper_warnings) else []', lsrc)
        # Windows golden build path must never invoke ensure_helper_binary
        bsrc = (ROOT / 'debian_builder.py').read_text(encoding='utf-8')
        win_idx = bsrc.index('if pcompat.IS_WINDOWS:')
        helper_idx = bsrc.index('artifacts.ensure_helper_binary(')
        self.assertLess(win_idx, helper_idx)


class TestDebian13AptMirrorAndIntegrityGate(unittest.TestCase):
    """T-3, T-4, E-5: Real generated script bash execution for APT mirror, integrity gate, and gvm_on_exit trap."""

    def test_generated_scripts_pass_bash_syntax_check_on_both_macos_and_windows_modes(self):
        for use_serial in (False, True):
            for mirror in ('official', 'nju', 'ustc'):
                script = debian_builder._build_builder_script(
                    proxy_port=7897,
                    mirror=mirror,
                    mirror_direct=(mirror != 'official'),
                    guest_arch='amd64' if use_serial else 'arm64',
                    use_serial_markers=use_serial,
                    build_nonce='0123456789abcdef0123456789abcdef' if use_serial else '',
                )
                with self.subTest(use_serial=use_serial, mirror=mirror):
                    # Ensure no Python tuple/f-string evaluation artifacts like /(1, 3)
                    self.assertNotIn('(1, 3)', script)
                    res = subprocess.run(['/bin/bash', '-n'], input=script, text=True, capture_output=True)
                    self.assertEqual(res.returncode, 0, f'bash -n failed: {res.stderr}')

    def test_t3_real_generated_mirror_setup_restore_verify_with_pinned_debian13_fixture(self):
        script = debian_builder._build_builder_script(
            proxy_port=None,
            mirror='nju',
            mirror_direct=False,
            guest_arch='arm64',
            use_serial_markers=False,
        )
        # Extract real mirror_setup, mirror_restore, mirror_verify directly from generated script!
        m_setup = re.search(r'(MIRROR_ACTIVE=0.*?)\nstage=gui_deps\n', script, re.S)
        m_restore = re.search(r'(restore_official_mirrors\nif \[ "\$MIRROR_ACTIVE" -eq 1 \]; then.*?rm -rf /root/\.gold-apt-mirrors\.orig\n)', script, re.S)
        m_verify = re.search(r'(if \[ -e /etc/apt/apt\.conf\.d/79gold-mirror-direct \].*?fi\n)', script, re.S)
        self.assertIsNotNone(m_setup)
        self.assertIsNotNone(m_restore)
        self.assertIsNotNone(m_verify)

        def run_mirror_scenario(sources_text, *, include_sec_list=True, repeat_setup=False):
            with tempfile.TemporaryDirectory(prefix='gvm-mirror-') as td:
                root = Path(td).resolve()
                (root / 'etc/apt/mirrors').mkdir(parents=True)
                (root / 'etc/apt/sources.list.d').mkdir(parents=True)
                (root / 'etc/apt/apt.conf.d').mkdir(parents=True)
                (root / 'root').mkdir(parents=True)
                (root / 'etc/apt/sources.list.d/debian.sources').write_text(sources_text, encoding='utf-8')
                (root / 'etc/apt/mirrors/debian.list').write_text(PINNED_DEBIAN13_MAIN_LIST, encoding='utf-8')
                if include_sec_list:
                    (root / 'etc/apt/mirrors/debian-security.list').write_text(PINNED_DEBIAN13_SEC_LIST, encoding='utf-8')

                # Rewrite root paths cleanly once (preserving exact regex & shell logic verbatim!)
                def reroot(s):
                    return (
                        s.replace('/etc/apt/', f'{root}/etc/apt/')
                         .replace('/root/.gold-apt-mirrors.orig', f'{root}/root/.gold-apt-mirrors.orig')
                    )

                setup_code = reroot(m_setup.group(1))
                restore_code = reroot(m_restore.group(1))
                verify_code = reroot(m_verify.group(1))
                state_out = root / 'mirror-state.txt'
                driver = (
                    'set -euo pipefail\n'
                    f'emit_mirror_state() {{ printf "%s\\n" "$1" > "{state_out}"; }}\n'
                    + setup_code + '\n'
                    + (setup_code + '\n' if repeat_setup else '')
                    + 'echo "MIRROR_ACTIVE=$MIRROR_ACTIVE"\n'
                    + f'cat "{root}/etc/apt/mirrors/debian.list"\n'
                    + restore_code + '\n'
                    + verify_code + '\n'
                )
                r = subprocess.run(['/bin/bash', '-c', driver], capture_output=True, text=True)
                state_val = state_out.read_text(encoding='utf-8').strip() if state_out.is_file() else ''
                return r, state_val

        # 1. Real pinned Debian 13 triple-slash debian.sources -> activates NJU mirror and restores cleanly!
        r, st = run_mirror_scenario(PINNED_DEBIAN13_SOURCES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('MIRROR_ACTIVE=1', r.stdout)
        self.assertIn('https://mirrors.nju.edu.cn/debian\tpriority:1', r.stdout)
        self.assertEqual(st, 'active')

        # 2. Idempotent repeated setup does NOT clobber original backup (L-8 #2)
        r_rep, st_rep = run_mirror_scenario(PINNED_DEBIAN13_SOURCES, repeat_setup=True)
        self.assertEqual(r_rep.returncode, 0, r_rep.stdout + r_rep.stderr)
        self.assertEqual(st_rep, 'active')

        # 3. Commented-out mirror+file URI with real https://deb.debian.org -> MUST NOT activate (M-5)!
        commented = (
            "# URIs: mirror+file:///etc/apt/mirrors/debian.list\n"
            "# URIs: mirror+file:///etc/apt/mirrors/debian-security.list\n"
            "Types: deb\nURIs: https://deb.debian.org/debian\n"
        )
        r_cmt, st_cmt = run_mirror_scenario(commented)
        self.assertEqual(r_cmt.returncode, 0, r_cmt.stdout + r_cmt.stderr)
        self.assertIn('MIRROR_ACTIVE=0', r_cmt.stdout)
        self.assertEqual(st_cmt, 'inactive')
        self.assertIn('debian.sources-no-main-mirror-uri', r_cmt.stderr)

        # 4. Double-slash and .bak suffix rejected (M-5)
        bad_uri = (
            "Types: deb\nURIs: mirror+file://etc/apt/mirrors/debian.list.bak\n"
            "URIs: mirror+file:///etc/apt/mirrors/debian-security.list\n"
        )
        r_bad, st_bad = run_mirror_scenario(bad_uri)
        self.assertEqual(r_bad.returncode, 0, r_bad.stdout + r_bad.stderr)
        self.assertIn('MIRROR_ACTIVE=0', r_bad.stdout)
        self.assertEqual(st_bad, 'inactive')

        # 5. Missing debian-security.list emits exact missing file diagnostic and stays inactive
        r_msec, st_msec = run_mirror_scenario(PINNED_DEBIAN13_SOURCES, include_sec_list=False)
        self.assertEqual(r_msec.returncode, 0, r_msec.stdout + r_msec.stderr)
        self.assertIn('MIRROR_ACTIVE=0', r_msec.stdout)
        self.assertEqual(st_msec, 'inactive')
        self.assertIn('missing:', r_msec.stderr)

    def test_t4_integrity_gate_and_serial_marker_anchoring_and_kernel_log_export(self):
        # 1. Verify fstrim -> sync -> _gvm_integrity_gate -> BUILD_OK ordering in both macOS & Windows scripts
        for use_serial in (False, True):
            sc = debian_builder._build_builder_script(
                proxy_port=None, mirror='official', use_serial_markers=use_serial,
                build_nonce='0123456789abcdef0123456789abcdef' if use_serial else '',
            )
            i_trim = sc.index('fstrim -v /')
            i_gate = sc.index('\n_gvm_integrity_gate\n')
            i_ok = sc.index('GVM_BUILD_OK=' if use_serial else '/mnt/gvm-out/BUILD_OK')
            self.assertLess(i_trim, i_gate)
            self.assertLess(i_gate, i_ok)

            # Execute real extracted _gvm_rootfs_healthy & _gvm_integrity_gate in bash
            m_funcs = re.search(r'(_gvm_rootfs_healthy\(\) \{.*?\n\}\n_gvm_integrity_gate\(\) \{.*?\n\})', sc, re.S)
            self.assertIsNotNone(m_funcs)
            with tempfile.TemporaryDirectory(prefix='gvm-gate-') as td:
                troot = Path(td)
                mounts = troot / 'mounts'
                sys_ext4 = troot / 'ext4' / 'vda1'
                sys_ext4.mkdir(parents=True)
                fbin = troot / 'bin'
                fbin.mkdir()

                def run_gate(mount_line, err_count, dmesg_script):
                    mounts.write_text(mount_line + '\n', encoding='utf-8')
                    ec_file = sys_ext4 / 'errors_count'
                    if err_count is None:
                        if ec_file.exists():
                            ec_file.unlink()
                    else:
                        ec_file.write_text(f'{err_count}\n', encoding='utf-8')
                    dm = fbin / 'dmesg'
                    dm.write_text('#!/bin/sh\n' + dmesg_script + '\n', encoding='utf-8')
                    os.chmod(dm, 0o755)
                    code = (
                        m_funcs.group(1)
                        .replace('/proc/mounts', str(mounts))
                        .replace('/sys/fs/ext4/*/errors_count', str(troot / 'ext4' / '*' / 'errors_count'))
                        + '\n_gvm_integrity_gate\n'
                    )
                    env = {'PATH': f'{fbin}:/usr/bin:/bin', 'LANG': 'C'}
                    return subprocess.run(['/bin/bash', '-c', code], env=env, capture_output=True, text=True)

                # Healthy passes
                self.assertEqual(run_gate('/dev/vda1 / ext4 rw,relatime 0 0', '0', 'exit 0').returncode, 0)
                # Read-only rootfs fails
                self.assertNotEqual(run_gate('/dev/vda1 / ext4 ro,relatime 0 0', '0', 'exit 0').returncode, 0)
                # Non-zero errors_count fails
                self.assertNotEqual(run_gate('/dev/vda1 / ext4 rw,relatime 0 0', '2', 'exit 0').returncode, 0)
                # Missing errors_count glob match fails (R-4)
                self.assertNotEqual(run_gate('/dev/vda1 / ext4 rw,relatime 0 0', None, 'exit 0').returncode, 0)
                # dmesg failing (exit 1) fails closed (R-4)
                self.assertNotEqual(run_gate('/dev/vda1 / ext4 rw,relatime 0 0', '0', 'exit 1').returncode, 0)
                # dmesg reporting EXT4-fs / critical medium error fails closed (R-4)
                self.assertNotEqual(
                    run_gate('/dev/vda1 / ext4 rw,relatime 0 0', '0', 'echo "[12.3] critical medium error, dev sda, sector 42"; exit 0').returncode,
                    0,
                )

        # 2. Line-start anchored serial markers with \r carriage returns + injection rejection (R-6 / R-11)
        nonce = '0123456789abcdef0123456789abcdef'
        ok_tok = debian_builder._build_ok_token(nonce)
        with tempfile.TemporaryDirectory(prefix='gvm-ser-') as td:
            ser = Path(td) / 'serial.log'
            ser.write_text(
                f'Progress: [ 50%]\rGVM_STEP=gui_deps\n'
                f'| [12.34] dmesg line mentioning GVM_FAILED={nonce} fake_stage 99\n'
                f'echo GVM_FAILED={nonce} echoed 1\n'
                f'GVM_MIRROR_STATE={nonce} invalid_garbage_value\n'
                f'Progress: [ 99%]\rGVM_MIRROR_STATE={nonce} active\n'
                f'Progress: [100%]\rGVM_BUILD_OK={ok_tok}\n',
                encoding='utf-8',
            )
            step, _apt, failed, ok, mir = debian_builder._parse_serial_markers_ex(ser, nonce)
            self.assertEqual(step, 'STEP=gui_deps')
            self.assertIsNone(failed, 'Mid-line GVM_FAILED in dmesg/echo must NOT match anchored fail_re')
            self.assertTrue(ok, 'GVM_BUILD_OK after \\r carriage return MUST be recognized')
            self.assertEqual(mir, 'active', 'Only valid enum mirror states accepted')

        # 3. _preserve_failure_logs + diagnostics.export_diagnostics_bundle collects & redacts kernel.log (M-6)
        with tempfile.TemporaryDirectory(prefix='gvm-klog-') as td:
            root = Path(td).resolve()
            state_dir = root / 'state'
            work = root / 'work'
            gvm_out = work / 'gvm-out'
            state_dir.mkdir(mode=0o700)
            gvm_out.mkdir(parents=True)
            (gvm_out / 'build.log').write_text('unpacking packages...\n', encoding='utf-8')
            (gvm_out / 'kernel.log').write_text(
                '--- guest kernel messages (err+), may be unrelated ---\n'
                '[12.34] EXT4-fs error (device vda1): token=sk-ant-secret1234567890abcdef\n',
                encoding='utf-8',
            )
            (work / 'serial.log').write_text('serial ok\n', encoding='utf-8')
            saved = debian_builder._preserve_failure_logs(state_dir, work, gvm_out, 'job12345678')
            self.assertTrue(any(p.name == 'debian-golden-job12345678-kernel.log' for p in saved))
            (state_dir / 'debian').mkdir(mode=0o700, exist_ok=True)
            (state_dir / 'debian' / 'golden-build.json').write_text(
                '{"job_id":"job12345678","phase":"failed","error":"golden_build_failed","apt_mirror":"nju","apt_mirror_effective":"active"}\n',
                encoding='utf-8',
            )
            _pub, internal = diagnostics.export_diagnostics_bundle(state_dir, app_version='1.7.14', destination='private', dns_probe=False)
            with zipfile.ZipFile(internal['path'], 'r') as zf:
                names = zf.namelist()
                self.assertIn('logs/debian-golden-job12345678-kernel.log', names)
                ktxt = zf.read('logs/debian-golden-job12345678-kernel.log').decode('utf-8')
                self.assertIn('EXT4-fs error', ktxt)
                self.assertNotIn('sk-ant-secret1234567890abcdef', ktxt)
                import json
                summ = json.loads(zf.read('summary.json').decode('utf-8'))
                self.assertEqual(summ['golden_build']['apt_mirror_effective'], 'active')

    def test_e5_real_execution_of_generated_gvm_on_exit_trap_macos_and_windows(self):
        """E-5: Execute real extracted gvm_on_exit across missing/hanging/10k-line/spoofed dmesg + missing mv + rc=0."""
        nonce = 'abcdef0123456789abcdef0123456789'
        for use_serial in (False, True):
            sc = debian_builder._build_builder_script(
                proxy_port=None, mirror='official', use_serial_markers=use_serial,
                build_nonce=nonce if use_serial else '',
            )
            m_block = re.search(r'(_gvm_format_dmesg\(\) \{.*?\ntrap gvm_on_exit EXIT\n)', sc, re.S)
            self.assertIsNotNone(m_block)

            with tempfile.TemporaryDirectory(prefix='gvm-trap-') as td:
                troot = Path(td)
                fbin = troot / 'bin'
                fbin.mkdir()
                _install_timeout_shim(fbin)
                for stub in ('sync', 'poweroff', 'sleep'):
                    sp = fbin / stub
                    sp.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
                    os.chmod(sp, 0o755)
                # Deliberately make `mv` fail (simulating EIO rootfs where external mv cannot run!)
                mv_stub = fbin / 'mv'
                mv_stub.write_text('#!/bin/sh\nexit 126\n', encoding='utf-8')
                os.chmod(mv_stub, 0o755)

                gvm_out = troot / 'gvm-out'
                gvm_out.mkdir()
                tty_out = troot / 'ttyS0'
                hvc_out = troot / 'hvc0'
                sysrq_en = troot / 'sysrq_en'
                sysrq_tr = troot / 'sysrq_tr'
                build_log = gvm_out / 'build.log'
                build_log.write_text('PREEXISTING_BUILD_LOG\n', encoding='utf-8')

                def run_trap(dmesg_body, exit_rc, *, wd_secs=2, hang_poweroff=False):
                    for p in (gvm_out / 'failed', gvm_out / 'kernel.log', tty_out, hvc_out, sysrq_en, sysrq_tr):
                        if p.exists():
                            p.unlink()
                    dm = fbin / 'dmesg'
                    if dmesg_body is None:
                        if dm.exists():
                            dm.unlink()
                    else:
                        dm.write_text('#!/bin/sh\n' + dmesg_body + '\n', encoding='utf-8')
                        os.chmod(dm, 0o755)
                    po = fbin / 'poweroff'
                    if hang_poweroff:
                        po.write_text(f'#!{sys.executable}\nimport time; time.sleep(5)\n', encoding='utf-8')
                    else:
                        po.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
                    os.chmod(po, 0o755)

                    code = (
                        'set -euo pipefail\n'
                        f'BUILD_NONCE="{nonce}"\n'
                        'stage=gui_deps\n'
                        + m_block.group(1)
                            .replace('/mnt/gvm-out', str(gvm_out))
                            .replace('/dev/ttyS0', str(tty_out))
                            .replace('/dev/hvc0', str(hvc_out))
                            .replace('/proc/sys/kernel/sysrq', str(sysrq_en))
                            .replace('/proc/sysrq-trigger', str(sysrq_tr))
                            .replace('_gvm_start_sysrq_watchdog 15', f'_gvm_start_sysrq_watchdog {wd_secs}')
                        + f'\nexit {exit_rc}\n'
                    )
                    env = {'PATH': f'{fbin}:/usr/bin:/bin', 'LANG': 'C'}
                    t0 = time.monotonic()
                    r = subprocess.run(['/bin/bash', '-c', code], env=env, capture_output=True, text=True, timeout=20)
                    return r, time.monotonic() - t0

                # Case A: rc=0 -> no failed marker, no kernel.log (R-3)
                run_trap('echo "[1.0] ignored"', 0)
                if not use_serial:
                    self.assertFalse((gvm_out / 'failed').exists())
                    self.assertFalse((gvm_out / 'kernel.log').exists())
                else:
                    self.assertFalse(tty_out.exists())

                # Case B: Missing dmesg & broken mv -> terminal failure marker STILL written cleanly
                run_trap(None, 2)
                if not use_serial:
                    self.assertEqual((gvm_out / 'failed').read_text(encoding='utf-8').strip(), 'gui_deps 2')
                    self.assertEqual(build_log.read_text(encoding='utf-8'), 'PREEXISTING_BUILD_LOG\n')
                else:
                    _, _, failed, _, _ = debian_builder._parse_serial_markers_ex(tty_out, nonce)
                    self.assertEqual(failed, 'gui_deps 2')

                # Case C: 10,000-line dmesg with unique line 1, line 10000, long line, and spoofed GVM_FAILED=
                gen_10k = (
                    f'{sys.executable} -c "'
                    f'print(\'[0.001] ROOT_CAUSE_FIRST_LINE \' + \'X\'*400); '
                    f'[print(f\'[{{i}}] middle line GVM_FAILED={nonce} spoof 9\') for i in range(2, 10000)]; '
                    f'print(\'[9999.0] LAST_LINE_10000\')"'
                )
                run_trap(gen_10k, 100)
                if not use_serial:
                    ktxt = (gvm_out / 'kernel.log').read_text(encoding='utf-8')
                    self.assertIn('--- guest kernel messages (err+), may be unrelated ---', ktxt)
                    self.assertIn('ROOT_CAUSE_FIRST_LINE', ktxt)
                    self.assertIn('lines omitted', ktxt)
                    self.assertIn('LAST_LINE_10000', ktxt)
                    for ln in ktxt.splitlines():
                        self.assertLessEqual(len(ln), 305)
                    # build.log never touched by trap (M-6)
                    self.assertEqual(build_log.read_text(encoding='utf-8'), 'PREEXISTING_BUILD_LOG\n')
                else:
                    stxt = tty_out.read_text(encoding='utf-8')
                    self.assertIn('| --- guest kernel messages (err+), may be unrelated ---', stxt)
                    self.assertIn('ROOT_CAUSE_FIRST_LINE', stxt)
                    self.assertIn('LAST_LINE_10000', stxt)
                    # Spoofed GVM_FAILED inside dmesg MUST NOT override real gui_deps 100!
                    _, _, failed, _, _ = debian_builder._parse_serial_markers_ex(tty_out, nonce)
                    self.assertEqual(failed, 'gui_deps 100')

                # Case D: Hanging dmesg (60s) bounded by timeout 3 -> finishes fast & marker present!
                _, elapsed = run_trap(f'{sys.executable} -c "import time; time.sleep(60)"', 5, wd_secs=10)
                self.assertLess(elapsed, 8.0, f'Hanging dmesg should be cut by timeout 3, took {elapsed:.1f}s')
                if not use_serial:
                    self.assertEqual((gvm_out / 'failed').read_text(encoding='utf-8').strip(), 'gui_deps 5')
                else:
                    _, _, failed, _, _ = debian_builder._parse_serial_markers_ex(tty_out, nonce)
                    self.assertEqual(failed, 'gui_deps 5')

                # Case E: Watchdog fires sysrq when poweroff hangs (R-3)
                run_trap('exit 0', 7, wd_secs=1, hang_poweroff=True)
                time.sleep(0.3)
                self.assertTrue(sysrq_tr.exists() and sysrq_tr.read_text(encoding='utf-8').strip() == 'o')


if __name__ == '__main__':
    unittest.main()
