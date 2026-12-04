#!/usr/bin/env python3
"""Reproducible builder for the Gold Debian 13 ARM64 + Claude Desktop golden template.

Downloads (or verifies a locally staged) official Debian 13 genericcloud ARM64 image,
installs Openbox + TigerVNC + tigervnc-tools + Chromium + tint2 + lxterminal + Noto CJK
+ official Anthropic signed APT claude-desktop + Claude Code CLI inside an isolated VZ boot,
verifies clean guest poweroff (exit code 0) + post-sync BUILD_OK, and atomically publishes
the new immutable generation to STATE_DIR/debian/golden/.

No import side effects; never touches ~/.tart/vms or host credentials.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import errno
import hashlib
import http.client
import os
from pathlib import Path
import secrets
import selectors
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import urllib.error

import debian_artifacts as artifacts
import iso9660_builder
import managed_registry as registry
import platform_compat as pcompat
import qemu_net_relay

GUEST_MAC = '52:54:00:12:34:5e'


BUILD_STEPS = {
    'STEP=gui_deps': (55, '正在准备桌面和 Chromium'),
    'STEP=claude_desktop': (75, '正在准备 Claude Desktop 签名密钥和软件包'),
    'STEP=claude_cli': (88, '正在安装 Claude Code CLI 并清理缓存'),
}


def _guest_marker(path: Path) -> str:
    # The guest controls this directory. Only read small regular files.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return ''
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ''
        return os.read(fd, 128).decode('ascii', errors='replace').strip()
    finally:
        os.close(fd)


def _guest_failure(path: Path) -> artifacts.DebianArtifactError:
    fields = _guest_marker(path).split()
    stages = {'setup': '初始化', 'gui_deps': '桌面依赖安装', 'signing_key': 'Anthropic 签名密钥下载或校验',
              'claude_desktop': 'Claude Desktop 软件包安装', 'claude_cli': 'Claude Code CLI 安装及收尾'}
    stage = stages.get(fields[0], '环境准备') if fields else '环境准备'
    code = fields[1] if len(fields) == 2 and fields[1].isascii() and fields[1].isdigit() else '未知'
    return artifacts.DebianArtifactError('golden_build_failed', f'{stage}失败（退出码 {code}）')


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _report_progress(
    status_file: Path | None,
    *,
    job_id: str,
    phase: str,
    progress: int,
    message: str,
    started_at: str,
    error: str | None = None,
) -> None:
    if status_file is None:
        return
    registry.write_private(status_file, {
        'version': 1,
        'job_id': job_id,
        'pid': os.getpid(),
        'phase': phase,
        'progress': max(0, min(100, int(progress))),
        'message': message,
        'started_at': started_at,
        'updated_at': _now_iso(),
        'error': error,
    })


def ensure_debian_base_image(
    state_dir: Path,
    *,
    arch: str | None = None,
    staged_file: Path | None = None,
    proxy_port: int | None = None,
    progress_cb=None,
) -> Path:
    artifact = artifacts.select_debian_image(arch)
    cdir = artifacts.cache_dir(state_dir)
    registry.private_dir(artifacts.debian_root(state_dir))
    registry.private_dir(cdir)
    target = cdir / artifact.filename
    if staged_file is not None:
        try:
            return artifacts.copy_staged_verified(staged_file, cdir, artifact)
        except artifacts.DebianArtifactError as exc:
            raise artifacts.DebianArtifactError('debian_digest_mismatch', str(exc)) from None

    if target.is_file() and not pcompat.is_reparse_or_symlink(target):
        if (target.stat().st_size == artifact.size_bytes
                and artifacts.hash_file(target, artifact.hash_algo) == artifact.sha256):
            if callable(progress_cb):
                progress_cb('downloading_debian', 37, f'已命中本地缓存且校验通过的 Debian 13 ({arch or artifacts.active_guest_arch()}) 官方镜像')
            return target

    fd, tmp_name = tempfile.mkstemp(prefix='.debian13-', suffix='.part', dir=str(cdir))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        max_attempts = 3
        total = 0
        digest = ''
        for attempt in range(1, max_attempts + 1):
            try:
                with artifacts.pinned_urlopen(artifact, timeout=300, proxy_port=proxy_port) as resp, tmp_path.open('wb') as out:
                    h = hashlib.new(artifact.hash_algo)
                    total = 0
                    last_report = time.monotonic()
                    last_total = 0
                    while True:
                        chunk = resp.read(512 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > artifact.size_bytes + 4096:
                            raise artifacts.DebianArtifactError('debian_size_exceeded', 'Debian 镜像下载体积超出预期')
                        h.update(chunk)
                        out.write(chunk)
                        now = time.monotonic()
                        if callable(progress_cb) and (now - last_report >= 1.5 or total == artifact.size_bytes):
                            fraction = min(1.0, total / artifact.size_bytes)
                            pct = 26 + int(11 * fraction)
                            speed = (total - last_total) / max(now - last_report, 0.001) / 1048576
                            mib = total / (1024 * 1024)
                            arch_label = (arch or artifacts.active_guest_arch()).upper()
                            progress_cb('downloading_debian', pct, f'正在下载官方 Debian 13 {arch_label} 镜像（{fraction:.1%}，{mib:.1f} / {artifact.size_bytes / 1048576:.1f} MiB，{speed:.2f} MiB/s）')
                            last_report = now
                            last_total = total
                    out.flush()
                    os.fsync(out.fileno())
                    digest = h.hexdigest()
                break
            except artifacts.DebianArtifactError:
                raise
            except (ConnectionResetError, ConnectionAbortedError, TimeoutError, urllib.error.URLError, http.client.HTTPException, OSError):
                if attempt >= max_attempts:
                    raise
                if callable(progress_cb):
                    progress_cb('downloading_debian', 26, f'镜像下载连接中断，正在重试（第 {attempt + 1}/{max_attempts} 次）')
                time.sleep(2.0 * attempt)
        if total != artifact.size_bytes or digest != artifact.sha256:
            raise artifacts.DebianArtifactError('debian_digest_mismatch', 'Debian 13 官方镜像校验和不匹配')
        pcompat.harden_private_path(tmp_path, is_dir=False)
        os.replace(str(tmp_path), str(target))
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(target, is_dir=False)
        return target
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def ensure_debian_base_tar(
    state_dir: Path,
    *,
    staged_tar: Path | None = None,
    proxy_port: int | None = None,
    progress_cb=None,
) -> Path:
    return ensure_debian_base_image(
        state_dir,
        arch='arm64',
        staged_file=staged_tar,
        proxy_port=proxy_port,
        progress_cb=progress_cb,
    )


def _make_builder_seed(
    seed_iso: Path,
    *,
    work_root: Path,
    proxy_port: int | None,
    guest_arch: str = 'arm64',
    use_serial_markers: bool = False,
    build_nonce: str = '',
) -> None:
    proxy_lines = ''
    if proxy_port:
        proxy_lines = (
            f'export http_proxy="http://192.168.127.254:{proxy_port}"\n'
            f'export https_proxy="http://192.168.127.254:{proxy_port}"\n'
            'export HTTP_PROXY="$http_proxy"\n'
            'export HTTPS_PROXY="$https_proxy"\n'
        )
    extra_pkgs = ' davfs2' if use_serial_markers else ''
    if use_serial_markers:
        setup_io = (
            'exec > >(tee /dev/ttyS0) 2>&1\n'
            'stage=setup\n'
            f'trap \'rc=$?; if ((rc)); then echo "GVM_FAILED={build_nonce} $stage $rc" > /dev/ttyS0; sync; sleep 1; poweroff; fi\' EXIT\n'
            'emit_step() { echo "GVM_STEP=$1" > /dev/ttyS0; }\n'
            'emit_apt() { echo "GVM_APT=$1 $2 $3" > /dev/ttyS0; }\n'
            f'emit_ok() {{ sync; echo "GVM_BUILD_OK={build_nonce}" > /dev/ttyS0; sync; sleep 1; }}\n'
        )
    else:
        setup_io = (
            'mkdir -p /mnt/gvm-out\n'
            'mount -t virtiofs gvm-out /mnt/gvm-out\n'
            'exec > >(tee /mnt/gvm-out/build.log /dev/hvc0) 2>&1\n'
            '# Notify the host even when cloud-init leaves the VM running after a failed command.\n'
            'stage=setup\n'
            'trap \'rc=$?; if ((rc)); then echo "$stage $rc" > /mnt/gvm-out/failed.tmp; mv /mnt/gvm-out/failed.tmp /mnt/gvm-out/failed; poweroff; fi\' EXIT\n'
            'emit_step() { echo "STEP=$1" > /mnt/gvm-out/step.txt; }\n'
            'emit_apt() { echo "$1 $2 $3" > /mnt/gvm-out/apt.tmp; mv /mnt/gvm-out/apt.tmp /mnt/gvm-out/apt; }\n'
            'emit_ok() { sync; echo "OK" > /mnt/gvm-out/BUILD_OK; sync; }\n'
        )
    script = f"""#!/usr/bin/env bash
set -euo pipefail
{setup_io}export DEBIAN_FRONTEND=noninteractive
{proxy_lines}
cat <<'APTCFG' > /etc/apt/apt.conf.d/80gold-retries
Acquire::Retries "5";
Acquire::http::Timeout "30";
APTCFG

install_packages() {{
  apt-get -o APT::Status-Fd=3 install -y "$@" 3> >(while IFS=: read -r kind pkg pct rest; do
    if [[ $kind == dlstatus || $kind == pmstatus ]]; then
      emit_apt "$stage" "$kind" "$pct"
    fi
  done)
}}

stage=gui_deps
emit_step gui_deps
for _i in 1 2 3; do apt-get update -y && break || {{ rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 3; }}; done
install_packages --no-install-recommends \\
  ca-certificates curl gnupg dbus-x11 xauth x11-xserver-utils \\
  openbox tint2 lxterminal tigervnc-standalone-server tigervnc-tools \\
  {' '.join(artifacts.PINYIN_PACKAGES)}{extra_pkgs} chromium xdg-utils fonts-liberation fonts-dejavu-core fonts-noto-cjk \\
  libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libgbm1 libasound2t64 libgtk-3-0

stage=signing_key
emit_step claude_desktop
mkdir -p /etc/apt/keyrings
curl --connect-timeout 15 --max-time 90 --retry 5 --retry-all-errors --retry-delay 2 -fsSL https://downloads.claude.ai/claude-desktop/key.asc -o /tmp/anthropic.asc
# Enforce exact single primary key fingerprint matching pinned Anthropic signing key
PRIMARY_FPRS="$(gpg --show-keys --with-colons /tmp/anthropic.asc | awk -F: '/^pub:/ {{want=1; next}} want && /^fpr:/ {{print $10; want=0}}')"
if [ "$PRIMARY_FPRS" != "{artifacts.ANTHROPIC_APT_GPG_FPR}" ]; then
  echo "ERROR: Anthropic primary GPG fingerprint mismatch: $PRIMARY_FPRS"
  exit 1
fi
gpg --dearmor < /tmp/anthropic.asc > /etc/apt/keyrings/anthropic-claude.gpg
chmod 0644 /etc/apt/keyrings/anthropic-claude.gpg
rm -f /tmp/anthropic.asc

cat <<'REPO' > /etc/apt/sources.list.d/anthropic-claude.sources
Types: deb
URIs: https://downloads.claude.ai/claude-desktop/apt/stable
Suites: stable
Components: main
Architectures: {guest_arch}
Signed-By: /etc/apt/keyrings/anthropic-claude.gpg
REPO

stage=claude_desktop
for _i in 1 2 3; do apt-get update -y && break || {{ rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 3; }}; done
install_packages claude-desktop

stage=claude_cli
emit_step claude_cli
id -u golduser >/dev/null 2>&1 || useradd -m -s /bin/bash golduser
for _i in 1 2 3; do su - golduser -c 'curl --connect-timeout 15 --max-time 180 --retry 5 --retry-all-errors --retry-delay 3 -fsSL https://claude.ai/install.sh | bash' && break || {{ rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 5; }}; done
su - golduser -c 'export PATH="$HOME/.local/bin:$PATH"; command -v claude >/dev/null'
command -v vncpasswd >/dev/null

cat <<'DESK' > /usr/share/applications/gold-browser.desktop
[Desktop Entry]
Name=Chromium (Gold VM)
Exec=/usr/local/bin/gold-browser %U
Terminal=false
Type=Application
Categories=Network;WebBrowser;
MimeType=text/html;text/xml;application/xhtml+xml;x-scheme-handler/http;x-scheme-handler/https;
DESK
update-desktop-database /usr/share/applications 2>/dev/null || true

apt-get clean
rm -rf /var/lib/apt/lists/*
emit_ok
poweroff
"""
    meta_data = f'instance-id: gold-build-{int(time.time())}\nlocal-hostname: gold-golden\n'
    b64 = base64.b64encode(script.encode('utf-8')).decode('ascii')
    user_data = (
        '#cloud-config\n'
        'write_files:\n'
        '  - path: /usr/local/bin/gold-build-golden.sh\n'
        "    permissions: '0755'\n"
        '    encoding: b64\n'
        f'    content: {b64}\n'
        'runcmd:\n'
        '  - [bash, /usr/local/bin/gold-build-golden.sh]\n'
    )
    if use_serial_markers or pcompat.IS_WINDOWS or not Path('/usr/bin/hdiutil').is_file():
        iso9660_builder.write_iso_file(
            seed_iso,
            'cidata',
            {
                'meta-data': meta_data.encode('utf-8'),
                'user-data': user_data.encode('utf-8'),
            },
        )
        return
    tmp = Path(tempfile.mkdtemp(prefix='seed-', dir=str(work_root)))
    os.chmod(tmp, 0o700)
    try:
        (tmp / 'meta-data').write_text(meta_data, encoding='utf-8')
        (tmp / 'user-data').write_text(user_data, encoding='utf-8')
        subprocess.run(
            ['/usr/bin/hdiutil', 'makehybrid', '-iso', '-joliet', '-default-volume-name', 'cidata', '-o', str(seed_iso), str(tmp)],
            check=True, capture_output=True, text=True,
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _parse_serial_markers(serial_path: Path, expected_nonce: str) -> tuple[str, str | None, str | None, bool]:
    """Parse structured GVM_* markers from builder serial log.

    Returns (last_step, last_apt, failed_marker, ok_matched).
    """
    if not serial_path.is_file():
        return '', None, None, False
    last_step = ''
    last_apt: str | None = None
    failed_marker: str | None = None
    ok_matched = False
    ok_token = f'GVM_BUILD_OK={expected_nonce}'
    fail_prefix = f'GVM_FAILED={expected_nonce} '
    try:
        with serial_path.open('r', encoding='utf-8', errors='replace') as fin:
            for raw in fin:
                line = raw.strip()
                if line.startswith('GVM_STEP='):
                    last_step = 'STEP=' + line.removeprefix('GVM_STEP=').strip()
                elif line.startswith('GVM_APT='):
                    last_apt = line.removeprefix('GVM_APT=').strip()
                elif line.startswith(fail_prefix):
                    failed_marker = line.removeprefix(fail_prefix).strip()
                elif line == ok_token:
                    ok_matched = True
    except OSError:
        pass
    return last_step, last_apt, failed_marker, ok_matched


def _build_golden_windows_qemu(
    state_dir: Path,
    source_dir: Path,
    *,
    staged_file: Path | None,
    disk_gib: int,
    proxy_port: int | None,
    report,
) -> dict:
    tcg_dev = pcompat.windows_tcg_dev_enabled()
    accel_label = 'TCG 软件模拟（开发测试模式）' if tcg_dev else 'WHPX 加速'
    report('preparing_tools', 5, f'正在检查 QEMU 虚拟化引擎、OVMF 固件与 {accel_label}')
    if pcompat.IS_WINDOWS and not tcg_dev and not pcompat.check_whpx_available():
        raise artifacts.DebianArtifactError(
            'whpx_unavailable',
            'Windows 虚拟机监控程序平台（WHPX）未启用；请在“启用或关闭 Windows 功能”中开启后重启电脑',
        )
    qemu_bin = artifacts.locate_qemu_binary(state_dir, source_dir=source_dir)
    qemu_img = artifacts.locate_qemu_img_binary(state_dir, source_dir=source_dir)
    ovmf = artifacts.locate_ovmf_firmware(state_dir, source_dir=source_dir)
    if qemu_bin is None or qemu_img is None or ovmf is None:
        raise artifacts.DebianArtifactError('qemu_missing', '缺少 QEMU 或 OVMF UEFI 固件组件')
    ovmf_code, ovmf_vars_tpl = ovmf

    report('preparing_tools', 12, '正在校验并准备官方 Windows gvproxy 网络后端')
    gvproxy_bin = artifacts.ensure_debian_gvproxy(
        state_dir, allow_download=True, source_dir=source_dir, proxy_port=proxy_port
    )

    report('preparing_tools', 20, '正在下载并校验官方 Linux AMD64 Mihomo 核心')
    artifacts.ensure_mihomo_linux(state_dir, allow_download=True, proxy_port=proxy_port, arch='amd64')

    report('downloading_debian', 26, '正在获取并校验官方 Debian 13 AMD64 镜像')
    base_qcow2 = ensure_debian_base_image(
        state_dir, arch='amd64', staged_file=staged_file, proxy_port=proxy_port, progress_cb=report
    )

    work_base = artifacts.tmp_root(state_dir)
    work = Path(tempfile.mkdtemp(prefix='gold-deb-builder-', dir=str(work_base))).resolve(strict=True)
    pcompat.harden_private_path(work, is_dir=True)
    try:
        report('extracting_disk', 38, f'正在准备 qcow2 系统盘并调整容量至 {disk_gib} GiB')
        disk = work / 'disk.qcow2'
        efi = work / 'efi-vars.bin'
        shutil.copyfile(base_qcow2, disk)
        shutil.copyfile(ovmf_vars_tpl, efi)
        pcompat.harden_private_path(disk, is_dir=False)
        pcompat.harden_private_path(efi, is_dir=False)

        resize_res = subprocess.run(
            [str(qemu_img), 'resize', str(disk), f'{disk_gib}G'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False,
            **pcompat.popen_hidden_kwargs(),
        )
        if resize_res.returncode != 0:
            raise artifacts.DebianArtifactError('qcow2_resize_failed', '无法调整 Debian qcow2 磁盘容量')

        build_nonce = secrets.token_hex(16)
        seed_iso = work / 'seed.iso'
        _make_builder_seed(
            seed_iso,
            work_root=work,
            proxy_port=proxy_port,
            guest_arch='amd64',
            use_serial_markers=True,
            build_nonce=build_nonce,
        )

        gv_port = qemu_net_relay.reserve_loopback_port()
        gv_cfg = work / 'gv.yaml'
        gv_cfg.write_text(
            'stack:\n'
            '  subnet: "192.168.127.0/24"\n'
            '  gatewayIP: "192.168.127.1"\n'
            '  deviceIP: "192.168.127.2"\n'
            '  hostIP: "192.168.127.254"\n'
            '  gatewayMacAddress: "5a:94:ef:e4:0c:dd"\n'
            '  dhcpStaticLeases:\n'
            f'    "192.168.127.2": "{GUEST_MAC}"\n',
            encoding='utf-8',
        )

        job_obj = pcompat.WindowsJobObject()
        backend_log = (work / 'gvproxy.log').open('wb')
        backend = subprocess.Popen(
            [str(gvproxy_bin), '--config', str(gv_cfg),
             '--listen-qemu', f'tcp://127.0.0.1:{gv_port}',
             '--mtu', '1500'],
            stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT,
            **pcompat.popen_hidden_kwargs(),
        )
        job_obj.assign(backend.pid)
        relay: qemu_net_relay.QemuPacketRelay | None = None
        child: subprocess.Popen | None = None
        serial_log = work / 'serial.log'
        try:
            relay = qemu_net_relay.QemuPacketRelay(
                gvproxy_port=gv_port,
                policy=None,
                expected_peer_pid_fn=lambda: child.pid if child is not None else None,
                peer_pid_lookup_fn=pcompat.lookup_loopback_peer_pid if pcompat.IS_WINDOWS else None,
            )
            relay.connect_backend(timeout=15.0, expected_backend_pid=backend.pid)
            eta_hint = '（TCG 软件模拟开发模式，耗时较长）' if tcg_dev else '（约 4 分钟）'
            report('installing_desktop_claude', 45, f'正在启动隔离 QEMU VM 安装桌面环境、Chromium 与官方 Claude Desktop{eta_hint}')
            qemu_cmd = [
                str(qemu_bin),
                '-no-user-config',
                '-machine', f'q35,accel={pcompat.windows_qemu_accel()}',
                '-cpu', pcompat.windows_qemu_cpu(),
                '-smp', '4',
                '-m', '4096',
                '-nodefaults',
                '-display', 'none',
                '-monitor', 'none',
                '-drive', f'if=pflash,format=raw,readonly=on,file={ovmf_code}',
                '-drive', f'if=pflash,format=raw,file={efi}',
                '-drive', f'if=virtio,format=qcow2,file={disk}',
                '-drive', f'id=cd-seed,if=none,media=cdrom,readonly=on,format=raw,file={seed_iso}',
                '-device', 'ide-cd,bus=ide.0,drive=cd-seed',
                '-netdev', f'socket,id=net0,connect=127.0.0.1:{relay.listen_port}',
                '-device', f'virtio-net-pci,netdev=net0,mac={GUEST_MAC}',
                '-device', 'virtio-rng-pci',
                '-serial', f'file:{serial_log}',
            ]
            child = subprocess.Popen(qemu_cmd, stdin=subprocess.DEVNULL, cwd=str(qemu_bin.parent), **pcompat.popen_hidden_kwargs())
            job_obj.assign(child.pid)

            t_end = time.monotonic() + (3600.0 if tcg_dev else 1500.0)
            last_step = ''
            last_poll = time.monotonic() - 2
            received = 0
            while child.poll() is None and time.monotonic() < t_end:
                received += relay.step(timeout=0.05)
                now = time.monotonic()
                if now - last_poll >= 1.0:
                    cur, apt_line, failed_marker, _ok = _parse_serial_markers(serial_log, build_nonce)
                    if failed_marker is not None:
                        fields = failed_marker.split()
                        stages = {'setup': '初始化', 'gui_deps': '桌面依赖安装', 'signing_key': 'Anthropic 签名密钥下载或校验',
                                  'claude_desktop': 'Claude Desktop 软件包安装', 'claude_cli': 'Claude Code CLI 安装及收尾'}
                        stage = stages.get(fields[0], '环境准备') if fields else '环境准备'
                        code = fields[1] if len(fields) == 2 and fields[1].isdigit() else '未知'
                        raise artifacts.DebianArtifactError('golden_build_failed', f'{stage}失败（退出码 {code}）')
                    if cur in BUILD_STEPS:
                        pct, message = BUILD_STEPS[cur]
                        if apt_line:
                            fields = apt_line.split()
                            if len(fields) == 3 and fields[0] == cur.removeprefix('STEP='):
                                try:
                                    percent = float(fields[2])
                                except ValueError:
                                    percent = -1
                                if 0 <= percent <= 100 and fields[1] in ('dlstatus', 'pmstatus'):
                                    action = '软件包下载' if fields[1] == 'dlstatus' else '软件包安装'
                                    message += f' · {action} {percent:.1f}%'
                        rate = received / (now - last_poll) / 1048576
                        message += f' · 虚拟机接收 {rate:.2f} MiB/s'
                        if message != last_step:
                            report('installing_desktop_claude', pct, message)
                            last_step = message
                    received = 0
                    last_poll = now

            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                raise artifacts.DebianArtifactError('golden_build_timeout', 'Debian 13 母镜像构建超时，未发布不完整磁盘')

            _cur, _apt, failed_marker, ok_matched = _parse_serial_markers(serial_log, build_nonce)
            if failed_marker is not None:
                raise artifacts.DebianArtifactError('golden_build_failed', 'Debian 13 母镜像构建阶段报告失败')
            if child.returncode != 0 or not ok_matched:
                raise artifacts.DebianArtifactError('golden_build_failed', 'Debian 13 母镜像构建未正常完成，已保留上一代模板')

            report('importing_golden', 95, '正在发布新代际 Debian 13 AMD64 母镜像并原子切换')
            meta = artifacts.import_golden_template(
                state_dir,
                disk,
                efi,
                disk_format='qcow2',
                guest_os='debian-13-amd64',
                logical_gib_override=float(disk_gib),
            )
            report('completed', 100, f'Debian 13 AMD64 母镜像已构建完成（实占 {meta["allocated_mib"]} MiB）')
            return meta
        except Exception:
            try:
                cur_step, _apt, fail_m, ok_m = _parse_serial_markers(serial_log, build_nonce)
                print(
                    f'[debian_builder] Diagnostic: backend_rc={backend.poll()} child_rc={child.poll() if child else None} '
                    f'relay_connected={relay.connected if relay else None} vm_closed={relay.vm_closed if relay else None} '
                    f'step={cur_step!r} failed_marker={fail_m!r} ok_matched={ok_m}',
                    file=sys.stderr,
                    flush=True,
                )
                gv_log_path = work / 'gvproxy.log'
                if gv_log_path.is_file():
                    gv_tail = gv_log_path.read_text(encoding='utf-8', errors='replace')[-2000:]
                    if gv_tail.strip():
                        print(f'[debian_builder] gvproxy.log tail:\n{gv_tail}', file=sys.stderr, flush=True)
                if serial_log.is_file():
                    ser_tail = serial_log.read_text(encoding='utf-8', errors='replace')[-4000:]
                    if build_nonce:
                        ser_tail = ser_tail.replace(build_nonce, '<redacted>')
                    if ser_tail.strip():
                        print(f'[debian_builder] serial.log tail:\n{ser_tail}', file=sys.stderr, flush=True)
            except Exception:
                pass
            raise
        finally:
            if relay is not None:
                relay.close()
            if child and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
            if backend.poll() is None:
                backend.terminate()
                try:
                    backend.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    backend.kill()
                    backend.wait(timeout=5)
            job_obj.terminate_all()
            job_obj.close()
            backend_log.close()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def build_golden_template(
    state_dir: Path,
    source_dir: Path,
    *,
    staged_tar: Path | None = None,
    disk_gib: int = 16,
    proxy_port: int | None = None,
    status_file: Path | None = None,
    job_id: str = 'cli-build',
) -> dict:
    started_at = _now_iso()

    def report(phase: str, progress: int, message: str, error: str | None = None) -> None:
        _report_progress(
            status_file,
            job_id=job_id,
            phase=phase,
            progress=progress,
            message=message,
            started_at=started_at,
            error=error,
        )

    try:
        if pcompat.IS_WINDOWS:
            return _build_golden_windows_qemu(
                state_dir,
                source_dir,
                staged_file=staged_tar,
                disk_gib=disk_gib,
                proxy_port=proxy_port,
                report=report,
            )
        report('preparing_tools', 5, '正在编译并签名原生虚拟化引擎 GoldDebianVM')
        helper_bin = artifacts.ensure_helper_binary(source_dir, artifacts.debian_root(state_dir) / 'bin')

        report('preparing_tools', 12, '正在校验并准备 Red Hat 公证版 gvproxy 网络后端')
        gvproxy_bin = artifacts.ensure_debian_gvproxy(state_dir, allow_download=True)

        report('preparing_tools', 20, '正在下载并校验官方 Linux ARM64 Mihomo 核心')
        artifacts.ensure_mihomo_linux(state_dir, allow_download=True, proxy_port=proxy_port)

        report('downloading_debian', 26, '正在获取并校验官方 Debian 13 ARM64 镜像')
        tar_path = ensure_debian_base_tar(state_dir, staged_tar=staged_tar, proxy_port=proxy_port, progress_cb=report)

        # Canonical private 0700 workdir under STATE_DIR/debian/tmp (never symlinked /tmp!).
        work_base = artifacts.tmp_root(state_dir)
        work = Path(tempfile.mkdtemp(prefix='gold-deb-builder-', dir=str(work_base))).resolve(strict=True)
        os.chmod(work, 0o700)
        sock_dir: Path | None = None
        try:
            report('extracting_disk', 38, f'正在解压基础磁盘并调整容量至 {disk_gib} GiB')
            disk = work / 'disk.raw'
            efi = work / 'efi-vars.bin'
            gvm_out = work / 'out'
            gvm_out.mkdir(mode=0o700)
            with tarfile.open(tar_path, 'r:xz') as tf:
                member = next((m for m in tf.getmembers() if m.name.endswith('disk.raw')), None)
                if member is None:
                    raise artifacts.DebianArtifactError('missing_disk_raw', 'Debian 镜像归档中未找到 disk.raw')
                with tf.extractfile(member) as src, disk.open('wb') as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
            os.truncate(disk, disk_gib * 1024 ** 3)
            os.chmod(disk, 0o600)

            seed_iso = work / 'seed.iso'
            _make_builder_seed(seed_iso, work_root=work, proxy_port=proxy_port)

            # Use short /private/tmp socket dir so AF_UNIX sun_path stays well under Darwin's 104-byte cap!
            sock_dir = artifacts.short_socket_dir('gb-')
            gv_sock, api_sock, client_sock = sock_dir / 'gv.sock', sock_dir / 'api.sock', sock_dir / 'f.sock'
            gv_cfg = work / 'gv.yaml'
            gv_cfg.write_text(
                'stack:\n'
                '  subnet: "192.168.127.0/24"\n'
                '  gatewayIP: "192.168.127.1"\n'
                '  deviceIP: "192.168.127.2"\n'
                '  hostIP: "192.168.127.254"\n'
                '  gatewayMacAddress: "5a:94:ef:e4:0c:dd"\n'
                '  dhcpStaticLeases:\n'
                f'    "192.168.127.2": "{GUEST_MAC}"\n',
                encoding='utf-8',
            )
            backend_log = (work / 'gvproxy.log').open('wb')
            backend = subprocess.Popen(
                [str(gvproxy_bin), '--config', str(gv_cfg), '--listen-vfkit', f'unixgram://{gv_sock}',
                 '--services', f'unix://{api_sock}', '--mtu', '1500'],
                stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT, close_fds=True,
            )
            child = None
            host_sock = vm_sock = backend_sock = None
            sel = selectors.DefaultSelector()
            try:
                deadline = time.monotonic() + 15.0
                while not gv_sock.exists():
                    if backend.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('gvproxy failed to start')
                    time.sleep(0.05)
                backend_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                backend_sock.bind(str(client_sock))
                backend_sock.connect(str(gv_sock))
                host_sock, vm_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                for s in (backend_sock, host_sock, vm_sock):
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                backend_sock.send(b'VFKT')
                backend_sock.setblocking(False)
                host_sock.setblocking(False)
                vm_fd = vm_sock.fileno()
                os.set_inheritable(vm_fd, True)
                report('installing_desktop_claude', 45, '正在启动隔离 VM 安装桌面环境、Chromium 与官方 Claude Desktop（约 4 分钟）')
                child = subprocess.Popen(
                    [str(helper_bin), '--disk', str(disk), '--seed-iso', str(seed_iso),
                     '--efi-vars', str(efi), '--mac', GUEST_MAC, '--cpus', '4', '--memory-mib', '4096',
                     '--net-fd', str(vm_fd), '--serial-log', str(work / 'serial.log'),
                     '--share', f'gvm-out:{gvm_out}:rw'],
                    pass_fds=(vm_fd,), stdin=subprocess.DEVNULL, close_fds=True,
                )
                vm_sock.close()
                vm_sock = None
                sel.register(host_sock, selectors.EVENT_READ, 'from_vm')
                sel.register(backend_sock, selectors.EVENT_READ, 'from_gv')
                t_end = time.monotonic() + 1200.0
                last_step = ''
                last_poll = time.monotonic() - 2
                received = 0
                failure_path = gvm_out / 'failed'
                while child.poll() is None and time.monotonic() < t_end:
                    step_file = gvm_out / 'step.txt'
                    now = time.monotonic()
                    if now - last_poll >= 1:
                        if failure_path.exists():
                            raise _guest_failure(failure_path)
                        cur = _guest_marker(step_file)
                        if cur in BUILD_STEPS:
                            pct, message = BUILD_STEPS[cur]
                            apt_file = gvm_out / 'apt'
                            if apt_file.is_file():
                                fields = _guest_marker(apt_file).split()
                                if len(fields) == 3 and fields[0] == cur.removeprefix('STEP='):
                                    try:
                                        percent = float(fields[2])
                                    except ValueError:
                                        percent = -1
                                    if 0 <= percent <= 100 and fields[1] in ('dlstatus', 'pmstatus'):
                                        action = '软件包下载' if fields[1] == 'dlstatus' else '软件包安装'
                                        message += f' · {action} {percent:.1f}%'
                            rate = received / (now - last_poll) / 1048576
                            message += f' · 虚拟机接收 {rate:.2f} MiB/s'
                            if message != last_step:
                                report('installing_desktop_claude', pct, message)
                                last_step = message
                        received = 0
                        last_poll = now
                    for key, _ in sel.select(timeout=0.05):
                        try:
                            data, _, flags, _ = key.fileobj.recvmsg(4096)
                        except BlockingIOError:
                            continue
                        if not data or (flags & socket.MSG_TRUNC):
                            continue
                        target = backend_sock if key.data == 'from_vm' else host_sock
                        try:
                            sent = target.send(data)
                            if key.data == 'from_gv':
                                received += sent
                        except OSError as exc:
                            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                pass
                            else:
                                raise

                # Require BOTH clean guest poweroff (returncode == 0) AND post-sync BUILD_OK!
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=15)
                    raise artifacts.DebianArtifactError('golden_build_timeout', 'Debian 13 母镜像构建超时，未发布不完整磁盘')
                if failure_path.exists():
                    raise _guest_failure(failure_path)
                if child.returncode != 0 or not (gvm_out / 'BUILD_OK').is_file():
                    raise artifacts.DebianArtifactError('golden_build_failed', 'Debian 13 母镜像构建未正常完成，已保留上一代模板')

                report('importing_golden', 95, '正在发布新代际 Debian 13 母镜像并原子切换')
                meta = artifacts.import_golden_template(state_dir, disk, efi)
                report('completed', 100, f'Debian 13 母镜像已构建完成（实占 {meta["allocated_mib"]} MiB）')
                return meta
            finally:
                sel.close()
                for s in (host_sock, vm_sock, backend_sock):
                    if s is not None:
                        s.close()
                if child and child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=5)
                if backend.poll() is None:
                    backend.terminate()
                    try:
                        backend.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        backend.kill()
                        backend.wait(timeout=5)
                backend_log.close()
        finally:
            if sock_dir is not None:
                shutil.rmtree(sock_dir, ignore_errors=True)
            shutil.rmtree(work, ignore_errors=True)
    except Exception as exc:
        msg = str(exc) if isinstance(exc, artifacts.DebianArtifactError) else f'母镜像构建失败：{type(exc).__name__}'
        report('failed', 0, msg, error=getattr(exc, 'code', type(exc).__name__))
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--state-dir', type=Path, default=registry.STATE_DIR)
    ap.add_argument('--source-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--debian-tar-xz', type=Path, default=None)
    ap.add_argument('--disk-gib', type=int, default=16)
    ap.add_argument('--proxy-port', type=int, default=None)
    ap.add_argument('--status-file', type=Path, default=None)
    ap.add_argument('--job-id', default='cli-build')
    args = ap.parse_args(argv)
    try:
        meta = build_golden_template(
            args.state_dir,
            args.source_dir,
            staged_tar=args.debian_tar_xz,
            disk_gib=args.disk_gib,
            proxy_port=args.proxy_port,
            status_file=args.status_file,
            job_id=args.job_id,
        )
    except Exception as exc:
        if not isinstance(exc, artifacts.DebianArtifactError):
            traceback.print_exc(file=sys.stderr)
        print(f'[debian_builder] Failed: {exc}', file=sys.stderr, flush=True)
        return 1
    print(meta)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
