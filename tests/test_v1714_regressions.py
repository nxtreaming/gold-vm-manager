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
from unittest.mock import MagicMock, patch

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

    def test_resolve_disk_cache_override_env_file_and_clean_env_passthrough(self):
        with tempfile.TemporaryDirectory(prefix='gvm-cache-mode-') as td:
            sdir = Path(td).resolve()
            (sdir / 'debian').mkdir(mode=0o700)
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('GVM_DEBIAN_DISK_CACHE', None)
                self.assertIsNone(artifacts.resolve_disk_cache_override(sdir))
                # File-based override works for GUI Finder / Login Item launches (M-5)
                mode_file = sdir / 'debian' / 'disk-cache.mode'
                mode_file.write_text('automatic\n', encoding='utf-8')
                self.assertEqual(artifacts.resolve_disk_cache_override(sdir), 'automatic')
                mode_file.write_text('unsafe\n', encoding='utf-8')
                with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                    artifacts.resolve_disk_cache_override(sdir)
                self.assertEqual(ctx.exception.code, 'invalid_disk_cache_mode')
                mode_file.unlink()
            with patch.dict(os.environ, {'GVM_DEBIAN_DISK_CACHE': 'automatic'}):
                self.assertEqual(artifacts.resolve_disk_cache_override(sdir), 'automatic')
                if not pcompat.IS_WINDOWS:
                    # clean_subprocess_env MUST forward valid GVM_DEBIAN_DISK_CACHE (M-5)
                    self.assertEqual(pcompat.clean_subprocess_env().get('GVM_DEBIAN_DISK_CACHE'), 'automatic')
            with patch.dict(os.environ, {'GVM_DEBIAN_DISK_CACHE': 'unsafe'}):
                with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                    artifacts.resolve_disk_cache_override(sdir)
                self.assertEqual(ctx.exception.code, 'invalid_disk_cache_mode')
                if not pcompat.IS_WINDOWS:
                    self.assertNotIn('GVM_DEBIAN_DISK_CACHE', pcompat.clean_subprocess_env())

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

    def test_behavioral_launcher_disk_cache_omitted_on_stale_fallback_and_windows_never_compiles_helper(self):
        """M-4 #3 & M-2: Real behavioral checks (no string assertions) for launcher argv & Windows isolation."""
        # 1. Windows build_golden_template path must never invoke ensure_helper_binary
        with tempfile.TemporaryDirectory(prefix='gvm-win-iso-') as td:
            sdir = Path(td).resolve()
            with patch.object(pcompat, 'IS_WINDOWS', True), \
                 patch.object(pcompat, 'harden_private_path', return_value=None), \
                 patch.object(pcompat, 'is_owned_private_stat', return_value=True), \
                 patch.object(debian_builder, '_acquire_build_lock', return_value=None), \
                 patch.object(debian_builder, '_preflight_build_network', return_value=False), \
                 patch.object(debian_builder, '_build_golden_windows_qemu', return_value={'ok': True}) as mock_win, \
                 patch.object(artifacts, 'ensure_helper_binary', side_effect=AssertionError('Windows must never call ensure_helper_binary')) as mock_helper:
                res = debian_builder.build_golden_template(sdir, ROOT, job_id='winiso01')
                self.assertEqual(res, {'ok': True})
                self.assertEqual(mock_win.call_count, 1)
                self.assertEqual(mock_helper.call_count, 0)

        # 2. Verify debian_engine.DebianController.state() surfaces stale_helper_binary & apt_mirror_effective (M-4 / L-1)
        import debian_engine
        import debian_registry as dreg
        with tempfile.TemporaryDirectory(prefix='gvm-eng-state-') as td:
            sdir = Path(td).resolve()
            droot = artifacts.debian_root(sdir)
            droot.mkdir(parents=True, mode=0o700)
            (droot / 'golden-build.json').write_text(
                '{"version":1,"job_id":"job99","pid":999999,"phase":"completed","progress":100,"message":"ok",'
                '"started_at":"2026-12-08T00:00:00Z","updated_at":"2026-12-08T00:01:00Z","error":null,'
                '"apt_mirror":"nju","apt_mirror_effective":"fallback"}\n',
                encoding='utf-8',
            )
            os.chmod(droot / 'golden-build.json', 0o600)
            ctrl = debian_engine.DebianController(sdir, ROOT)
            gb = ctrl.golden_build_status()
            self.assertEqual(gb.get('apt_mirror_effective'), 'fallback')

        # 3. Verify run_vm omits --disk-cache on stale fallback and passes it when healthy + override set (M-4 #3 / R-5)
        if sys.platform != 'win32':
            with tempfile.TemporaryDirectory(prefix='gvm-launch-beh-') as td:
                sdir = Path(td).resolve()
                vm_id = '0123456789abcdef0123456789abcdef'
                vdir = dreg.vm_dir(sdir, vm_id)
                vdir.mkdir(parents=True, mode=0o700)
                for pdir in (sdir, artifacts.debian_root(sdir), dreg.vms_root(sdir), vdir):
                    os.chmod(pdir, 0o700)
                (vdir / 'disk.raw').write_bytes(b'\x00' * 4096)
                (vdir / 'efi-vars.bin').write_bytes(b'\x00' * 16)
                (vdir / 'config.json').write_text(
                    f'{{"version":1,"vm_id":"{vm_id}","name":"beh1","mac":"52:54:00:11:22:33","vnc_port":5915,"cpus":2,"memory_gib":2}}\n',
                    encoding='utf-8',
                )
                os.chmod(vdir / 'config.json', 0o600)
                fake_helper = sdir / 'fake-helper'
                fake_helper.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
                os.chmod(fake_helper, 0o700)
                fake_gv = sdir / 'fake-gvproxy'
                fake_gv.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
                os.chmod(fake_gv, 0o700)

                def run_with_fallback(stale: bool):
                    captured_cmds = []

                    def fake_ensure(_src, _bdir, *, allow_stale_fallback=False, fallback_notice=None):
                        self.assertTrue(allow_stale_fallback)
                        if stale and fallback_notice is not None:
                            fallback_notice.append('stale_helper_binary_fallback: test')
                        return fake_helper

                    class _StopNow(Exception):
                        pass

                    def fake_popen(cmd, **kw):
                        captured_cmds.append(cmd)
                        if cmd[0] == str(fake_gv):
                            # Create expected gvproxy.sock immediately so launcher proceeds to helper Popen
                            cfg_path = Path(cmd[cmd.index('--config') + 1])
                            sock_url = cmd[cmd.index('--listen-vfkit') + 1]
                            sock_path = Path(sock_url.removeprefix('unixgram://'))
                            import socket
                            s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                            s.bind(str(sock_path))
                            self.addCleanup(s.close)
                            p = MagicMock()
                            p.poll.return_value = None
                            p.pid = 99991
                            return p
                        # Captured helper_bin Popen -> abort cleanly!
                        raise _StopNow()

                    with patch.dict(os.environ, {'GVM_DEBIAN_DISK_CACHE': 'automatic'}), \
                         patch.object(artifacts, 'ensure_helper_binary', side_effect=fake_ensure), \
                         patch.object(artifacts, 'ensure_debian_gvproxy', return_value=fake_gv), \
                         patch.object(dreg, 'read_vnc_password', return_value='secret12'), \
                         patch.object(dreg, 'read_debian_shares', return_value=[]), \
                         patch.object(debian_launcher, 'build_seed_iso', side_effect=lambda p, **kw: p.write_bytes(b'iso')), \
                         patch.object(debian_launcher.subprocess, 'Popen', side_effect=fake_popen):
                        debian_launcher.run_vm(state_dir=sdir, source_dir=ROOT, vm_id=vm_id, network_mode='offline')
                    helper_cmds = [c for c in captured_cmds if c and c[0] == str(fake_helper)]
                    self.assertEqual(len(helper_cmds), 1, f'Expected helper Popen, got {captured_cmds}')
                    return helper_cmds[0]

                cmd_stale = run_with_fallback(stale=True)
                self.assertNotIn('--disk-cache', cmd_stale, f'Stale fallback must NEVER pass --disk-cache: {cmd_stale}')
                cmd_fresh = run_with_fallback(stale=False)
                self.assertIn('--disk-cache', cmd_fresh)
                self.assertEqual(cmd_fresh[cmd_fresh.index('--disk-cache') + 1], 'automatic')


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
            i_gate = sc.index('_gvm_integrity_gate || exit 1')
            i_ok = sc.index('GVM_BUILD_OK=' if use_serial else '/mnt/gvm-out/BUILD_OK')
            self.assertLess(i_trim, i_gate)
            self.assertLess(i_gate, i_ok)

            # Execute real extracted _gvm_rootfs_healthy & _gvm_integrity_gate in bash
            m_funcs = re.search(r'(_gvm_rootfs_healthy\(\) \{.*?\n\}\n_gvm_integrity_gate\(\) \{.*?\n\})', sc, re.S)
            self.assertIsNotNone(m_funcs)
            with tempfile.TemporaryDirectory(prefix='gvm-gate-') as td:
                troot = Path(td).resolve()
                mounts = troot / 'mounts'
                sys_ext4 = troot / 'ext4' / 'vda1'
                sys_ext4.mkdir(parents=True)
                fbin = troot / 'bin'
                fbin.mkdir()
                _install_timeout_shim(fbin)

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
                # M-3: Harmless sr0 CD-ROM / fd0 floppy probe I/O noise MUST NOT fail gate when root is vda1!
                self.assertEqual(
                    run_gate(
                        '/dev/vda1 / ext4 rw,relatime 0 0', '0',
                        'echo "[2.1] Buffer I/O error on dev sr0, logical block 0, async page read"; '
                        'echo "[2.2] I/O error, dev fd0, sector 0"; exit 0',
                    ).returncode,
                    0,
                )
                # Read-only rootfs fails
                self.assertNotEqual(run_gate('/dev/vda1 / ext4 ro,relatime 0 0', '0', 'exit 0').returncode, 0)
                # Non-zero errors_count fails
                self.assertNotEqual(run_gate('/dev/vda1 / ext4 rw,relatime 0 0', '2', 'exit 0').returncode, 0)
                # Missing errors_count glob match fails (R-4)
                self.assertNotEqual(run_gate('/dev/vda1 / ext4 rw,relatime 0 0', None, 'exit 0').returncode, 0)
                # dmesg failing (exit 1) fails closed (R-4)
                self.assertNotEqual(run_gate('/dev/vda1 / ext4 rw,relatime 0 0', '0', 'exit 1').returncode, 0)
                # M-3: Root block device vda error fails closed AND prints the offending line to stderr!
                r_vda = run_gate('/dev/vda1 / ext4 rw,relatime 0 0', '0', 'echo "[12.3] critical medium error, dev vda, sector 42"; exit 0')
                self.assertNotEqual(r_vda.returncode, 0)
                self.assertIn('critical medium error, dev vda', r_vda.stderr)
                # Global EXT4-fs error fails closed AND prints the offending line!
                r_ext4 = run_gate('/dev/vda1 / ext4 rw,relatime 0 0', '0', 'echo "[15.0] EXT4-fs error (device vda1): ext4_mb_release"; exit 0')
                self.assertNotEqual(r_ext4.returncode, 0)
                self.assertIn('EXT4-fs error', r_ext4.stderr)

        # 2. Line-start anchored serial markers with \r carriage returns + injection rejection + incomplete line guard (R-6 / L-4)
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
                f'Progress: [100%]\rGVM_BUILD_OK={ok_tok}\n'
                f'GVM_FAILED={nonce} gui_deps 10',  # Unterminated partial trailing line (L-4)!
                encoding='utf-8',
            )
            # During live polling (require_newline=True), unterminated partial line is skipped
            step, _apt, failed_live, ok, mir = debian_builder._parse_serial_markers_ex(ser, nonce, require_newline=True)
            self.assertEqual(step, 'STEP=gui_deps')
            self.assertIsNone(failed_live, 'Unterminated partial trailing line must be skipped during live polling')
            self.assertTrue(ok, 'GVM_BUILD_OK after \\r carriage return MUST be recognized')
            self.assertEqual(mir, 'active', 'Only valid enum mirror states accepted')
            # After VM exits (require_newline=False), final line is parsed
            _, _, failed_final, _, _ = debian_builder._parse_serial_markers_ex(ser, nonce, require_newline=False)
            self.assertEqual(failed_final, 'gui_deps 10')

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
        """E-5 & M-2: Execute real extracted gvm_on_exit preferring bash >= 4, with real sleep timing & anti-early-trigger."""
        # Prefer GNU bash 5+ when present (Linux CI / Homebrew) so the real coproc branch is exercised (M-2)
        bash_bin = '/bin/bash'
        for cand in ('/opt/homebrew/bin/bash', '/usr/local/bin/bash', '/usr/bin/bash', '/bin/bash'):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                ver = subprocess.run([cand, '-c', 'echo "${BASH_VERSINFO[0]:-0}"'], capture_output=True, text=True)
                if ver.returncode == 0 and ver.stdout.strip().isdigit() and int(ver.stdout.strip()) >= 4:
                    bash_bin = cand
                    break

        nonce = 'abcdef0123456789abcdef0123456789'
        for use_serial in (False, True):
            sc = debian_builder._build_builder_script(
                proxy_port=None, mirror='official', use_serial_markers=use_serial,
                build_nonce=nonce if use_serial else '',
            )
            m_block = re.search(r'(_gvm_format_dmesg\(\) \{.*?\ntrap gvm_on_exit EXIT\n)', sc, re.S)
            self.assertIsNotNone(m_block)

            with tempfile.TemporaryDirectory(prefix='gvm-trap-') as td:
                troot = Path(td).resolve()
                fbin = troot / 'bin'
                fbin.mkdir()
                _install_timeout_shim(fbin)
                # Keep real `/bin/sleep` intact so watchdog timing is NEVER mocked as no-op (M-2)!
                for stub in ('sync', 'poweroff'):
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

                def build_trap_code(exit_rc, *, wd_secs=10):
                    return (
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

                def run_trap(dmesg_body, exit_rc, *, wd_secs=10, hang_poweroff_secs=0):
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
                    if hang_poweroff_secs > 0:
                        po.write_text(f'#!{sys.executable}\nimport time; time.sleep({hang_poweroff_secs})\n', encoding='utf-8')
                    else:
                        po.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
                    os.chmod(po, 0o755)

                    env = {'PATH': f'{fbin}:/usr/bin:/bin', 'LANG': 'C'}
                    t0 = time.monotonic()
                    r = subprocess.run([bash_bin, '-c', build_trap_code(exit_rc, wd_secs=wd_secs)], env=env, capture_output=True, text=True, timeout=20)
                    return r, time.monotonic() - t0

                # Case A: rc=0 -> no failed marker, no kernel.log (R-3)
                run_trap('echo "[1.0] ignored"', 0)
                if not use_serial:
                    self.assertFalse((gvm_out / 'failed').exists())
                    self.assertFalse((gvm_out / 'kernel.log').exists())
                else:
                    self.assertFalse(tty_out.exists())

                # Case B: Missing dmesg & broken mv -> terminal failure marker written, NO empty kernel.log (L-11), NO early watchdog trigger (M-2)
                run_trap(None, 2, wd_secs=10)
                if not use_serial:
                    self.assertEqual((gvm_out / 'failed').read_text(encoding='utf-8').strip(), 'gui_deps 2')
                    self.assertFalse((gvm_out / 'kernel.log').exists(), 'Empty kernel.log must not be created (L-11)')
                    self.assertEqual(build_log.read_text(encoding='utf-8'), 'PREEXISTING_BUILD_LOG\n')
                else:
                    _, _, failed, _, _ = debian_builder._parse_serial_markers_ex(tty_out, nonce)
                    self.assertEqual(failed, 'gui_deps 2')
                self.assertFalse(sysrq_tr.exists(), 'Watchdog must NOT fire prematurely (M-2)')

                # Case C: 10,000-line dmesg with unique line 1, line 10000, long line, and spoofed GVM_FAILED=
                gen_10k = (
                    f'{sys.executable} -c "'
                    f'print(\'[0.001] ROOT_CAUSE_FIRST_LINE \' + \'X\'*400); '
                    f'[print(f\'[{{i}}] middle line GVM_FAILED={nonce} spoof 9\') for i in range(2, 10000)]; '
                    f'print(\'[9999.0] LAST_LINE_10000\')"'
                )
                run_trap(gen_10k, 100, wd_secs=15)
                if not use_serial:
                    ktxt = (gvm_out / 'kernel.log').read_text(encoding='utf-8')
                    self.assertIn('--- guest kernel messages (err+), may be unrelated ---', ktxt)
                    self.assertIn('ROOT_CAUSE_FIRST_LINE', ktxt)
                    self.assertIn('lines omitted', ktxt)
                    self.assertIn('LAST_LINE_10000', ktxt)
                    for ln in ktxt.splitlines():
                        self.assertLessEqual(len(ln), 305)
                    self.assertEqual(build_log.read_text(encoding='utf-8'), 'PREEXISTING_BUILD_LOG\n')
                else:
                    stxt = tty_out.read_text(encoding='utf-8')
                    self.assertIn('| --- guest kernel messages (err+), may be unrelated ---', stxt)
                    self.assertIn('ROOT_CAUSE_FIRST_LINE', stxt)
                    self.assertIn('LAST_LINE_10000', stxt)
                    _, _, failed, _, _ = debian_builder._parse_serial_markers_ex(tty_out, nonce)
                    self.assertEqual(failed, 'gui_deps 100')
                self.assertFalse(sysrq_tr.exists(), 'Watchdog must NOT fire prematurely during normal 10k dmesg capture')

                # Case D: Hanging dmesg (60s) bounded by timeout 3 -> finishes fast & marker present!
                _, elapsed = run_trap(f'{sys.executable} -c "import time; time.sleep(60)"', 5, wd_secs=15)
                self.assertLess(elapsed, 9.0, f'Hanging dmesg should be cut by timeout 3, took {elapsed:.1f}s')
                if not use_serial:
                    self.assertEqual((gvm_out / 'failed').read_text(encoding='utf-8').strip(), 'gui_deps 5')
                else:
                    _, _, failed, _, _ = debian_builder._parse_serial_markers_ex(tty_out, nonce)
                    self.assertEqual(failed, 'gui_deps 5')

                # Case E (M-2 real timing + anti-early-trigger): use isolated sysrq paths so prior
                # background watchdogs from Cases B-D cannot cross-write; wd_secs=3 while poweroff hangs 4.5s ->
                # at t=1.0s sysrq_tr_e MUST NOT exist yet; after proc exits (~4.5s) sysrq_tr_e MUST contain 'o'!
                sysrq_en_e = troot / 'sysrq_en_case_e'
                sysrq_tr_e = troot / 'sysrq_tr_case_e'
                for p in (gvm_out / 'failed', gvm_out / 'kernel.log', tty_out, hvc_out, sysrq_en_e, sysrq_tr_e):
                    if p.exists():
                        p.unlink()
                (fbin / 'dmesg').write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
                os.chmod(fbin / 'dmesg', 0o755)
                (fbin / 'poweroff').write_text(f'#!{sys.executable}\nimport time; time.sleep(4.5)\n', encoding='utf-8')
                os.chmod(fbin / 'poweroff', 0o755)
                code_e = (
                    build_trap_code(7, wd_secs=3)
                    .replace(str(sysrq_en), str(sysrq_en_e))
                    .replace(str(sysrq_tr), str(sysrq_tr_e))
                )
                env = {'PATH': f'{fbin}:/usr/bin:/bin', 'LANG': 'C'}
                proc = subprocess.Popen([bash_bin, '-c', code_e], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    time.sleep(1.0)
                    self.assertFalse(sysrq_tr_e.exists(), 'M-2: Watchdog fired too early (< 1s for wd_secs=3)!')
                    proc.wait(timeout=15)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                self.assertTrue(sysrq_tr_e.exists() and sysrq_tr_e.read_text(encoding='utf-8').strip() == 'o', 'M-2: Watchdog failed to fire after wd_secs=3')


if __name__ == '__main__':
    unittest.main()
