#!/usr/bin/env python3
"""Per-VM protected launcher for native Debian 13 ARM64 VMs.

Runs Red Hat verified gvproxy + DebianPacketPolicy (atop unmodified packet_policy.py)
+ GoldDebianVM (Apple Virtualization.framework) with zero Tart dependency.
Never writes VNC secrets into 0755 scripts or guest login passwords, never auto-kills
on graceful SIGUSR2 shutdown, and never falls back to host networking.
"""
from __future__ import annotations

LAUNCHER_CAPABILITIES = ('headless', 'no-clipboard', 'clipboard-mode', 'upgrade-claude')

import argparse
import base64
import errno
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Iterable

import debian_artifacts as artifacts
import debian_policy
import debian_registry as dreg
import debian_upgrade_tx as utx
import iso9660_builder
import diagnostics as diag
import managed_registry as registry
import platform_compat as pcompat
import qemu_net_relay
import win_share_server

GUEST_IP = '192.168.127.2'
GATEWAY_IP = '192.168.127.1'
HOST_IP = '192.168.127.254'
GATEWAY_MAC = '5a:94:ef:e4:0c:dd'
GUEST_VNC_PORT = 5901
GUEST_MIHOMO_PORT = 7890

RUN_LOCK_MAX_ATTEMPTS = 20
RUN_LOCK_RETRY_DELAY = 0.1
ACPI_RETRY_INTERVAL_SECONDS = 20.0
ACPI_MAX_RETRIES = 5
MAX_FRAMES_PER_POLL = 64
STATUS_FLUSH_INTERVAL_SECONDS = 10.0
IME_WAIT_MAX_SECONDS = 300
UPGRADE_TIMEOUT_DEFAULT = 600
UPGRADE_TIMEOUT_MIN = 240
UPGRADE_TIMEOUT_MAX = 1800
UPGRADE_BOOT_TIMEOUT = 120.0
UPGRADE_SHUTDOWN_GRACE = 10.0
UPGRADE_SHUTDOWN_TIMEOUT = 60.0
_SEED_SCRIPT_PATHS = {
    'gui': '/usr/local/bin/gold-start-gui.sh',
    'upgrade_claude': '/usr/local/bin/gold-upgrade-claude.sh',
}
_TZ_RE = re.compile(r'^[A-Za-z0-9_+/-]{1,64}$')


class LauncherError(RuntimeError):
    """Fail-closed launcher error carrying a stable machine-readable error_type."""

    def __init__(self, error_type: str, message: str) -> None:
        super().__init__(message)
        self.error_type = error_type


class _AcpiShutdownTracker:
    """Tracks initial ACPI SIGUSR2 delivery and bounded periodic retries."""

    def __init__(
        self,
        *,
        interval: float = ACPI_RETRY_INTERVAL_SECONDS,
        max_retries: int = ACPI_MAX_RETRIES,
    ) -> None:
        self.interval = float(interval)
        self.max_retries = int(max_retries)
        self.sent_initial = False
        self.retry_count = 0
        self.last_sent = 0.0

    def step(self, *, graceful_requested: bool, vm_ready: bool, child_alive: bool, now: float) -> bool:
        """Return True if SIGUSR2 should be sent right now."""
        if not graceful_requested or not vm_ready or not child_alive:
            return False
        if not self.sent_initial:
            self.sent_initial = True
            self.last_sent = now
            return True
        if self.retry_count < self.max_retries and (now - self.last_sent) >= self.interval:
            self.retry_count += 1
            self.last_sent = now
            return True
        return False


def _acquire_run_lock(
    lock_path: Path,
    *,
    max_attempts: int = RUN_LOCK_MAX_ATTEMPTS,
    retry_delay: float = RUN_LOCK_RETRY_DELAY,
) -> int | None:
    """Acquire exclusive run.lock with bounded short backoff to avoid status-poll races."""
    if pcompat.is_reparse_or_symlink(lock_path):
        raise RuntimeError('Refusing symlinked run.lock')
    lock_fd = pcompat.open_nofollow(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    if pcompat.IS_WINDOWS:
        pcompat.harden_private_path(lock_path, is_dir=False)
        if not pcompat.verify_windows_owner(lock_path, is_dir=False):
            os.close(lock_fd)
            raise RuntimeError('Unsafe run.lock owner/ACL')
    for attempt in range(max(1, int(max_attempts))):
        try:
            pcompat.lock_fd_exclusive(lock_fd, blocking=False)
            return lock_fd
        except BlockingIOError:
            if attempt + 1 < max_attempts:
                time.sleep(retry_delay)
    os.close(lock_fd)
    return None


def _secure_unlink(path: Path | None, *, retries: int | None = None, retry_delay: float = 0.12) -> bool:
    """Best-effort overwrite + unlink of a staged secret file (with Windows handle-release retry)."""
    if path is None:
        return False
    attempts = retries if retries is not None else (5 if pcompat.IS_WINDOWS else 1)
    for attempt in range(max(1, int(attempts))):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return attempt > 0
        except OSError:
            return False
        overwrite_ok = True
        if stat.S_ISREG(info.st_mode) and not pcompat.is_reparse_or_symlink(path):
            try:
                fd = pcompat.open_nofollow(path, os.O_WRONLY)
                try:
                    # Wipe full file up to ISO safety cap + header margin (136 MiB) so
                    # secrets at any offset are guaranteed overwritten before unlink (P2-2).
                    remaining = min(info.st_size, 136 * 1024 * 1024)
                    chunk = b'\x00' * min(remaining, 1024 * 1024)
                    while remaining > 0:
                        to_write = chunk if remaining >= len(chunk) else b'\x00' * remaining
                        written = os.write(fd, to_write)
                        if written <= 0:
                            overwrite_ok = False
                            break
                        remaining -= written
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError:
                overwrite_ok = False
        try:
            path.unlink()
            return overwrite_ok
        except FileNotFoundError:
            return overwrite_ok
        except OSError:
            if attempt + 1 < attempts:
                time.sleep(retry_delay)
    return False


def _cleanup_stage_secrets(paths: Iterable[Path | None]) -> int:
    removed = 0
    for p in paths:
        if _secure_unlink(p):
            removed += 1
    return removed


def _cleanup_stale_run_dirs(work_base: Path, vm_id: str, *, exclude: Path | None = None) -> int:
    """Remove unlocked stale run-<vm_id[:8]>-* directories for the same VM."""
    removed = 0
    if not work_base.is_dir() or pcompat.is_reparse_or_symlink(work_base):
        return 0
    uid = None if pcompat.IS_WINDOWS else os.getuid()
    prefix = f'run-{vm_id[:8]}-'
    for entry in sorted(work_base.glob(prefix + '*')):
        if exclude is not None and entry == exclude:
            continue
        if pcompat.is_reparse_or_symlink(entry):
            continue
        try:
            info = entry.lstat()
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode):
            continue
        if pcompat.IS_WINDOWS:
            if not pcompat.verify_windows_owner(entry, is_dir=True):
                continue
        elif info.st_uid != uid:
            continue
        dir_lock = entry / '.run.lock'
        if dir_lock.exists() and not pcompat.is_reparse_or_symlink(dir_lock):
            try:
                lfd = pcompat.open_nofollow(dir_lock, os.O_RDWR)
            except OSError:
                continue
            try:
                try:
                    pcompat.lock_fd_exclusive(lfd, blocking=False)
                except BlockingIOError:
                    continue
                pcompat.unlock_fd(lfd)
            finally:
                os.close(lfd)
        shutil.rmtree(entry, ignore_errors=True)
        removed += 1
    return removed


def _detect_host_timezone(localtime_path: Path = Path('/etc/localtime')) -> str | None:
    """Resolve host timezone to a validated IANA timezone string."""
    if pcompat.IS_WINDOWS:
        tz = pcompat.windows_iana_timezone()
        if tz and '..' not in tz.split('/') and _TZ_RE.fullmatch(tz):
            return tz
        return None
    try:
        resolved = os.path.realpath(str(localtime_path))
    except OSError:
        return None
    marker = 'zoneinfo/'
    idx = resolved.rfind(marker)
    if idx < 0:
        return None
    tz = resolved[idx + len(marker):].strip('/')
    if not tz or '..' in tz.split('/') or not _TZ_RE.fullmatch(tz):
        return None
    return tz


def _check_gvproxy_vnc_listener(gvproxy_pid: int, vnc_port: int) -> str:
    """Verify 127.0.0.1:<vnc_port> LISTEN ownership strictly on loopback.

    Returns 'owned', 'in_use_by_other', 'not_listening', or 'unverified'.
    """
    if pcompat.IS_WINDOWS:
        MIB_TCP_STATE_LISTEN = 2
        rows = pcompat._iter_windows_tcp_rows()
        if not rows:
            return 'unverified'
        owned_loopback = False
        for state, local_ip, local_port, _rip, _rport, owner_pid in rows:
            if state != MIB_TCP_STATE_LISTEN or local_port != vnc_port:
                continue
            if local_ip != '127.0.0.1' or owner_pid != gvproxy_pid:
                return 'in_use_by_other'
            owned_loopback = True
        return 'owned' if owned_loopback else 'not_listening'

    lsof_bin = '/usr/sbin/lsof' if Path('/usr/sbin/lsof').exists() else shutil.which('lsof')
    if not lsof_bin:
        return 'unverified'
    try:
        own_res = subprocess.run(
            [lsof_bin, '-nP', '-a', '-p', str(gvproxy_pid),
             f'-iTCP@127.0.0.1:{vnc_port}', '-sTCP:LISTEN', '-Fn'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 'unverified'
    if own_res.returncode == 0 and f'n127.0.0.1:{vnc_port}' in own_res.stdout.splitlines():
        return 'owned'

    try:
        any_res = subprocess.run(
            [lsof_bin, '-nP', f'-iTCP@127.0.0.1:{vnc_port}', '-sTCP:LISTEN', '-Fp'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 'unverified'
    if any_res.returncode == 0:
        for line in any_res.stdout.splitlines():
            if line.startswith('p') and line[1:].isdigit() and int(line[1:]) != gvproxy_pid:
                return 'in_use_by_other'
    return 'not_listening'


def _open_serial_ro(serial_log: Path) -> int:
    flags = os.O_RDONLY | (0 if pcompat.IS_WINDOWS else os.O_NONBLOCK)
    return pcompat.open_nofollow(serial_log, flags)


def _scan_serial_for_mihomo_failure(serial_log: Path, offset: int) -> tuple[int, str | None]:
    """Incrementally scan serial.log for GOLD_MIHOMO_FAILED lines."""
    try:
        fd = _open_serial_ro(serial_log)
    except OSError:
        return offset, None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= offset:
            return offset, None
        os.lseek(fd, offset, os.SEEK_SET)
        chunk = os.read(fd, 65536)
        new_offset = offset + len(chunk)
    finally:
        os.close(fd)
    text = chunk.decode('utf-8', errors='replace')
    for line in text.splitlines():
        if 'GOLD_MIHOMO_FAILED:' in line:
            detail = line.split('GOLD_MIHOMO_FAILED:', 1)[1].strip()
            return new_offset, (detail[:200] or 'mihomo failed to start')
    return new_offset, None


def _scan_serial_for_clipboard_unenforced(serial_log: Path, offset: int) -> tuple[int, bool]:
    """Incrementally scan serial.log for GOLD_CLIPBOARD_UNENFORCED markers (with 32-byte overlap)."""
    try:
        fd = _open_serial_ro(serial_log)
    except OSError:
        return offset, False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= offset:
            return offset, False
        read_start = max(0, offset - 32)
        os.lseek(fd, read_start, os.SEEK_SET)
        chunk = os.read(fd, 65536 + (offset - read_start))
        new_offset = read_start + len(chunk)
    finally:
        os.close(fd)
    text = chunk.decode('utf-8', errors='replace')
    return new_offset, ('GOLD_CLIPBOARD_UNENFORCED' in text)


def _scan_serial_for_clipboard_enforced(serial_log: Path, offset: int) -> tuple[int, bool]:
    """Incrementally scan serial.log for positive GOLD_CLIPBOARD_ENFORCED markers (with 32-byte overlap)."""
    try:
        fd = _open_serial_ro(serial_log)
    except OSError:
        return offset, False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= offset:
            return offset, False
        read_start = max(0, offset - 32)
        os.lseek(fd, read_start, os.SEEK_SET)
        chunk = os.read(fd, 65536 + (offset - read_start))
        new_offset = read_start + len(chunk)
    finally:
        os.close(fd)
    text = chunk.decode('utf-8', errors='replace')
    return new_offset, ('GOLD_CLIPBOARD_ENFORCED' in text)


H2G_OK_MARKER = 'GOLD_CLIPBOARD_H2G_OK'
H2G_UNENFORCED_MARKER = 'GOLD_CLIPBOARD_H2G_UNENFORCED'


def _scan_serial_for_clipboard_h2g(serial_log: Path, offset: int) -> tuple[int, bool, bool]:
    """Incrementally scan serial.log for host_to_guest receipts (with 32-byte overlap).

    Returns ``(new_offset, saw_ok, saw_unenforced)``. The two markers are never
    substrings of each other nor of the 'off'-mode markers.
    """
    try:
        fd = _open_serial_ro(serial_log)
    except OSError:
        return offset, False, False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= offset:
            return offset, False, False
        read_start = max(0, offset - 32)
        os.lseek(fd, read_start, os.SEEK_SET)
        chunk = os.read(fd, 65536 + (offset - read_start))
        new_offset = read_start + len(chunk)
    finally:
        os.close(fd)
    text = chunk.decode('utf-8', errors='replace')
    return new_offset, (H2G_OK_MARKER in text), (H2G_UNENFORCED_MARKER in text)


def _resolve_launch_clipboard_mode(
    config: dict,
    clipboard_enabled: bool | None,
    clipboard_mode: str | None,
) -> str:
    """Effective clipboard mode for this boot.

    Explicit ``--clipboard-mode`` wins; legacy ``--clipboard``/``--no-clipboard`` map to
    bidirectional/off; otherwise the registry's single source of truth decides.
    """
    if clipboard_mode is not None:
        if clipboard_mode not in dreg.CLIPBOARD_MODES:
            raise LauncherError('invalid_clipboard_mode', 'Unsupported clipboard mode')
        if clipboard_enabled is not None and bool(clipboard_enabled) != (clipboard_mode != 'off'):
            raise LauncherError('clipboard_mode_conflict', 'Conflicting clipboard arguments')
        return clipboard_mode
    if clipboard_enabled is not None:
        return 'bidirectional' if clipboard_enabled else 'off'
    return dreg.resolve_clipboard_mode(config)


def _apply_clipboard_status(status: dict, eff_mode: str, *, headless: bool) -> None:
    """Write clipboard fields into status.json payload (H4: off/host_to_guest start unverified)."""
    status['clipboard_mode'] = None if headless else eff_mode
    status['clipboard_enabled'] = eff_mode != 'off'
    status['clipboard_effective'] = None if headless else (eff_mode != 'off')
    status['clipboard_guest_enforced'] = None if (headless or eff_mode in ('off', 'host_to_guest')) else True


def _record_started_build(state_dir: Path, config: dict) -> None:
    """Best-effort metadata: remember which build last started this VM (never blocks launch)."""
    name = config.get('name')
    if not isinstance(name, str) or not name:
        return
    try:
        dreg.record_debian_started_build(state_dir, name)
    except Exception:
        pass


def _probe_rfb(port: int, timeout: float = 0.8) -> str | None:
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = sock.recv(32)
            if banner.startswith(b'RFB '):
                return banner.decode('ascii', errors='replace').strip()
    except OSError:
        return None
    return None


def _build_guest_boot_script(
    *,
    network_mode: str,
    share_mounts: list[tuple[str, str, bool]],
    host_timezone: str | None = None,
    host_utc_epoch: int | None = None,
    clipboard_enabled: bool | None = None,
    share_transport: str = 'virtiofs',
    share_port: int | None = None,
    secrets_nonce: str = '',
    ready_nonce: str = '',
    headless: bool = False,
    clipboard_mode: str | None = None,
) -> str:
    """Return a secret-free bash boot script injected via cloud-init seed ISO.

    VNC credentials are NEVER embedded here and golduser's login password is NEVER set.
    - On macOS VZ (`virtiofs`): VNC/VPN secrets arrive via private 0700/0600 read-only
      VirtioFS shares (`gvm-vnc`, `gvm-vpn`) and are unmounted immediately.
    - On Windows QEMU (`qemu-iso-davfs`): VNC/VPN/share secrets arrive via a separate
      private read-only ISO (`LABEL=GVMSECRETS`), consumed, unmounted immediately,
      and ejected via QMP once consumed or VNC is ready.

    Clipboard (guest Xvnc flags are defence in depth only; the trusted boundary is the
    host TigerVNC viewer started by this app):
    - ``off``: ``-AcceptCutText=0 -SendCutText=0`` (+ ``-AllowOverride=desktop``).
    - ``host_to_guest``: ``-AcceptCutText=1 -SendCutText=0`` (+ ``-AllowOverride=desktop``);
      receipts ``GOLD_CLIPBOARD_H2G_OK`` / ``GOLD_CLIPBOARD_H2G_UNENFORCED``.
    - ``bidirectional``: ``-AcceptCutText=1 -SendCutText=1 -MaxCutText=1048576``.
    """
    if clipboard_mode is None:
        clip_mode = 'bidirectional' if (clipboard_enabled is None or clipboard_enabled) else 'off'
    elif clipboard_mode in dreg.CLIPBOARD_MODES:
        if clipboard_enabled is not None and bool(clipboard_enabled) != (clipboard_mode != 'off'):
            raise ValueError('clipboard_enabled conflicts with clipboard_mode')
        clip_mode = clipboard_mode
    else:
        raise ValueError(f'Unsupported clipboard_mode: {clipboard_mode}')
    clip_flag = '0' if clip_mode == 'off' else '1'
    clip_send = '1' if clip_mode == 'bidirectional' else '0'
    serial_dev = '/dev/ttyS0' if share_transport == 'qemu-iso-davfs' else '/dev/hvc0'
    secrets_nonce_line = (
        f'([ -w {serial_dev} ] && echo "GVM_SECRETS_CONSUMED={secrets_nonce}" > {serial_dev}) || true\n'
        if secrets_nonce else ''
    )
    if share_transport == 'virtiofs':
        mount_lines = ['mkdir -p /mnt/shared']
        for tag, name, read_only in share_mounts:
            safe_dest = '/mnt/shared/' + name.replace('/', '_')
            opts = 'ro' if read_only else 'rw'
            q_dest = shlex.quote(safe_dest)
            q_tag = shlex.quote(tag)
            mount_lines.append(
                f'mkdir -p {q_dest} && mount -t virtiofs -o {opts} {q_tag} {q_dest} 2>/dev/null || true'
            )
        mount_block = '\n'.join(mount_lines)
        secret_preamble = (
            '# Keep /dev/hvc0 root-only (never chmod 0666) so unprivileged golduser cannot flood serial.log or spoof markers.\n'
            'chown root:root /dev/hvc0 2>/dev/null || true\n'
            'chmod 0600 /dev/hvc0 2>/dev/null || true'
        )
        vpn_source_block = """# Start per-VM Mihomo core from read-only VirtioFS share gvm-vpn
mkdir -p /run/gold-vpn /etc/mihomo
chmod 0700 /run/gold-vpn /etc/mihomo
mount -t virtiofs -o ro gvm-vpn /run/gold-vpn 2>/dev/null || true
if [ -x /run/gold-vpn/mihomo ] && [ -f /run/gold-vpn/config.yaml ]; then
  install -m 0755 /run/gold-vpn/mihomo /usr/local/bin/mihomo
  install -m 0600 /run/gold-vpn/config.yaml /etc/mihomo/config.yaml
  umount /run/gold-vpn 2>/dev/null || true
  modprobe tun 2>/dev/null || true
  pkill -x mihomo 2>/dev/null || true
  nohup /usr/local/bin/mihomo -d /etc/mihomo -f /etc/mihomo/config.yaml >/var/log/mihomo-gold.log 2>&1 &
  mihomo_pid=$!
  sleep 1
  if ! kill -0 "$mihomo_pid" 2>/dev/null; then
    echo "GOLD_MIHOMO_FAILED: mihomo exited immediately" > /dev/hvc0 2>/dev/null || true
  fi
else
  umount /run/gold-vpn 2>/dev/null || true
  echo "GOLD_MIHOMO_FAILED: missing mihomo binary or config.yaml" > /dev/hvc0 2>/dev/null || true
fi"""
        if headless:
            vnc_secret_block = ''
            secret_cleanup = secrets_nonce_line if network_mode == 'protected' else ''
        else:
            vnc_secret_block = """# Provision VNC-only secret from private 0700 VirtioFS share gvm-vnc and unmount immediately.
mkdir -p /run/gold-vnc /home/golduser/.vnc /home/golduser/.config/openbox
chmod 0700 /run/gold-vnc /home/golduser/.vnc
mount -t virtiofs -o ro gvm-vnc /run/gold-vnc 2>/dev/null || true
if [ -f /run/gold-vnc/vnc-pass ]; then
  vncpasswd -f < /run/gold-vnc/vnc-pass > /home/golduser/.vnc/passwd
  chown -R golduser:golduser /home/golduser/.vnc /home/golduser/.config
  chmod 0600 /home/golduser/.vnc/passwd
fi
umount /run/gold-vnc 2>/dev/null || true
rmdir /run/gold-vnc 2>/dev/null || true"""
            secret_cleanup = secrets_nonce_line
    elif share_transport == 'qemu-iso-davfs':
        has_qemu_secrets = (not headless) or (network_mode == 'protected') or bool(share_mounts)
        if has_qemu_secrets:
            vnc_mkdir = ' /home/golduser/.vnc /home/golduser/.config/openbox' if not headless else ''
            secret_preamble = (
                '# Keep /dev/ttyS0 root-only (never chmod 0666) so unprivileged golduser cannot flood serial.log or spoof markers.\n'
                'chown root:root /dev/ttyS0 2>/dev/null || true\n'
                'chmod 0600 /dev/ttyS0 2>/dev/null || true\n'
                '# Mount private read-only GVMSECRETS ISO once, consume secrets, then unmount.\n'
                f'mkdir -p /run/gold-secrets /etc/mihomo{vnc_mkdir}\n'
                f'chmod 0700 /run/gold-secrets /etc/mihomo{(" /home/golduser/.vnc" if not headless else "")}\n'
                'mount -t iso9660 -o ro LABEL=GVMSECRETS /run/gold-secrets 2>/dev/null || true'
            )
        else:
            secret_preamble = (
                '# Keep /dev/ttyS0 root-only (never chmod 0666).\n'
                'chown root:root /dev/ttyS0 2>/dev/null || true\n'
                'chmod 0600 /dev/ttyS0 2>/dev/null || true'
            )
        mount_lines = ['mkdir -p /mnt/shared']
        if share_mounts and share_port is not None:
            mount_lines.append(
                'if [ -f /run/gold-secrets/dav-secret ] && command -v mount.davfs >/dev/null; then\n'
                '  mkdir -p /etc/davfs2\n'
                '  chmod 0700 /etc/davfs2\n'
                '  touch /etc/davfs2/davfs2.conf\n'
                '  sed -i -E \'/^[[:space:]]*(use_locks|delay_upload|dir_refresh|file_refresh|use_proxy)[[:space:]]/d\' /etc/davfs2/davfs2.conf\n'
                '  sed -i \'/^# BEGIN GOLD-VM-MANAGER DAVFS2$/,/^# END GOLD-VM-MANAGER DAVFS2$/d\' /etc/davfs2/davfs2.conf\n'
                '  cat >> /etc/davfs2/davfs2.conf <<\'GVM_DAVFS2_EOF\'\n'
                '# BEGIN GOLD-VM-MANAGER DAVFS2\n'
                'use_locks 0\n'
                'delay_upload 0\n'
                'dir_refresh 1\n'
                'file_refresh 1\n'
                'use_proxy 0\n'
                '# END GOLD-VM-MANAGER DAVFS2\n'
                'GVM_DAVFS2_EOF\n'
                '  DAV_PASS="$(tr -d "\\r\\n" < /run/gold-secrets/dav-secret)"\n'
                '  : > /etc/davfs2/secrets\n'
                '  chmod 0600 /etc/davfs2/secrets\n'
                '  _gvm_mount_deadline=$(( $(date +%s) + 20 ))'
            )
            for _tag, name, read_only in share_mounts:
                if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}', str(name)):
                    raise ValueError(f'Unsafe share name for davfs2 boot script: {name!r}')
                safe_name = str(name)
                safe_dest = '/mnt/shared/' + safe_name
                opts = 'ro' if read_only else 'rw'
                q_dest = shlex.quote(safe_dest)
                q_url = shlex.quote(f'http://{HOST_IP}:{share_port}/{safe_name}/')
                q_name = shlex.quote(safe_name)
                pid_file = f'/var/run/mount.davfs/mnt-shared-{safe_name}.pid'
                q_pid = shlex.quote(pid_file)
                mount_lines.append(
                    f'  printf "%s goldshare %s\\n" {q_dest} "$DAV_PASS" >> /etc/davfs2/secrets\n'
                    f'  mkdir -p {q_dest}\n'
                    f'  _gvm_mounted=0\n'
                    f'  for _gvm_try in 1 2 3; do\n'
                    f'    _gvm_rem=$(( _gvm_mount_deadline - $(date +%s) ))\n'
                    f'    if [ "$_gvm_rem" -le 0 ]; then break; fi\n'
                    f'    _gvm_to=3\n'
                    f'    if [ "$_gvm_rem" -lt 3 ]; then _gvm_to=$_gvm_rem; fi\n'
                    f'    if timeout "$_gvm_to" mount -t davfs -o {opts},uid=golduser,gid=golduser,file_mode=0644,dir_mode=0755 {q_url} {q_dest} && mountpoint -q {q_dest}; then\n'
                    f'      _gvm_mounted=1\n'
                    f'      break\n'
                    f'    fi\n'
                    f'    if [ -f {q_pid} ]; then\n'
                    f'      _gvm_pid="$(cat {q_pid} 2>/dev/null || true)"\n'
                    f'      if [ -n "$_gvm_pid" ] && [ "$(cat "/proc/$_gvm_pid/comm" 2>/dev/null || true)" = "mount.davfs" ]; then\n'
                    f'        kill "$_gvm_pid" 2>/dev/null || true\n'
                    f'      fi\n'
                    f'    fi\n'
                    f'    if mountpoint -q {q_dest}; then umount -l {q_dest} 2>/dev/null || true; fi\n'
                    f'    rm -f {q_pid}\n'
                    f'    if [ "$_gvm_try" -lt 3 ] && [ "$(date +%s)" -lt "$_gvm_mount_deadline" ]; then sleep 1; fi\n'
                    f'  done\n'
                    f'  if [ "$_gvm_mounted" = "1" ]; then\n'
                    f'    [ -w /dev/ttyS0 ] && printf "gold-share-mounted: %s\\n" {q_name} > /dev/ttyS0 || true\n'
                    f'  else\n'
                    f'    [ -w /dev/ttyS0 ] && printf "gold-share-mount-failed: %s\\n" {q_name} > /dev/ttyS0 || true\n'
                    f'  fi'
                )
            mount_lines.append('  unset DAV_PASS\nfi')
        mount_block = '\n'.join(mount_lines)
        vpn_source_block = """# Start per-VM Mihomo core from private GVMSECRETS ISO
if [ -f /run/gold-secrets/mihomo ] && [ -f /run/gold-secrets/config.yaml ]; then
  install -m 0755 /run/gold-secrets/mihomo /usr/local/bin/mihomo
  install -m 0600 /run/gold-secrets/config.yaml /etc/mihomo/config.yaml
  modprobe tun 2>/dev/null || true
  pkill -x mihomo 2>/dev/null || true
  nohup /usr/local/bin/mihomo -d /etc/mihomo -f /etc/mihomo/config.yaml >/var/log/mihomo-gold.log 2>&1 &
  mihomo_pid=$!
  sleep 1
  if ! kill -0 "$mihomo_pid" 2>/dev/null; then
    echo "GOLD_MIHOMO_FAILED: mihomo exited immediately" > /dev/ttyS0 2>/dev/null || true
  fi
else
  echo "GOLD_MIHOMO_FAILED: missing mihomo binary or config.yaml" > /dev/ttyS0 2>/dev/null || true
fi"""
        if headless:
            vnc_secret_block = ''
        else:
            vnc_secret_block = """# Provision VNC-only secret from private GVMSECRETS ISO
if [ -f /run/gold-secrets/vnc-pass ]; then
  vncpasswd -f < /run/gold-secrets/vnc-pass > /home/golduser/.vnc/passwd
  chown -R golduser:golduser /home/golduser/.vnc /home/golduser/.config
  chmod 0600 /home/golduser/.vnc/passwd
fi"""
        has_qemu_secrets = (not headless) or (network_mode == 'protected') or bool(share_mounts)
        secret_cleanup = (
            'umount /run/gold-secrets 2>/dev/null || true\n'
            'rmdir /run/gold-secrets 2>/dev/null || true\n'
            + (secrets_nonce_line if has_qemu_secrets else '')
            if has_qemu_secrets else ''
        )
    else:
        raise ValueError(f'Unsupported share_transport: {share_transport}')

    if network_mode == 'protected':
        ime_install_block = ''
        if not headless:
            ime_install_block = f"""# Older templates acquire the desktop input method through the guest proxy.
ime_packages=({' '.join(artifacts.PINYIN_PACKAGES)})
if ! dpkg-query -W -f='${{db:Status-Status}}\\n' "${{ime_packages[@]}}" 2>/dev/null | grep -xc installed | grep -qx "${{#ime_packages[@]}}"; then
  touch /run/gold-ime-preparing
  (
    trap 'rm -f /run/gold-ime-preparing' EXIT
    export DEBIAN_FRONTEND=noninteractive
    apt_opts=(-o "Acquire::http::Proxy=$http_proxy" -o "Acquire::https::Proxy=$https_proxy"
              -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o DPkg::Lock::Timeout=60)
    apt-get "${{apt_opts[@]}}" update && apt-get "${{apt_opts[@]}}" install -y --no-install-recommends "${{ime_packages[@]}}"
  ) >/var/log/gold-ime-install.log 2>&1 &
fi
"""
        vpn_block = f"""
{vpn_source_block}
export http_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"
export https_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"
export HTTP_PROXY="$http_proxy"
export HTTPS_PROXY="$https_proxy"
export ALL_PROXY="socks5h://127.0.0.1:{GUEST_MIHOMO_PORT}"
{ime_install_block}# Detect the public exit through the same explicit proxy the desktop uses.
# Start independently so a slow geolocation service cannot delay VNC.
(
  log_console() {{
    if [ -w /dev/hvc0 ]; then echo "$1" > /dev/hvc0
    elif [ -w /dev/ttyS0 ]; then echo "$1" > /dev/ttyS0
    fi
  }}
  lookup() {{
    curl --disable --fail --silent --show-error --noproxy '' --proxy "$https_proxy" \\
      --connect-timeout 5 --max-time 12 --max-filesize 4096 "$1"
  }}
  for delay in 0 5 30 120; do
    sleep "$delay"
    zone=$(lookup https://ipapi.co/timezone/) || zone=''
    if ! [[ "$zone" =~ ^[A-Za-z0-9_+/-]+$ ]]; then
      zone=$(lookup 'https://ipwho.is/?fields=success,timezone.id' | \\
        python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["timezone"]["id"] if d["success"] else "")') || continue
    fi
    [[ "$zone" =~ ^[A-Za-z0-9_+/-]+$ ]] || continue
    timedatectl list-timezones | grep -Fx -- "$zone" >/dev/null || continue
    timedatectl set-timezone "$zone" || continue
    actual=$(timedatectl show --property=Timezone --value)
    if [[ "$actual" == "$zone" ]]; then
      log_console "gold-vpn-timezone: applied $actual"
      exit 0
    fi
  done
  log_console "gold-vpn-timezone: could not synchronize via proxy"
) </dev/null >/var/log/gold-vpn-timezone.log 2>&1 &
cat <<'WRAP' > /usr/local/bin/gold-browser
#!/usr/bin/env bash
exec /usr/bin/chromium --no-sandbox --disable-gpu --password-store=basic --no-first-run --no-default-browser-check --proxy-server="http://127.0.0.1:{GUEST_MIHOMO_PORT}" "$@"
WRAP
chmod 0755 /usr/local/bin/gold-browser
"""
        proxy_exports = (
            f'  export http_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export https_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export HTTP_PROXY="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export HTTPS_PROXY="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export ALL_PROXY="socks5h://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
        )
    else:
        epoch = int(host_utc_epoch) if isinstance(host_utc_epoch, int) and host_utc_epoch > 0 else int(time.time())
        offline_clock_lines = [
            f"date -u -s '@{epoch}' >/dev/null 2>&1 || true",
        ]
        if (
            isinstance(host_timezone, str)
            and host_timezone
            and '..' not in host_timezone.split('/')
            and _TZ_RE.fullmatch(host_timezone)
        ):
            q_tz = shlex.quote(host_timezone)
            offline_clock_lines.append(
                f'if timedatectl list-timezones 2>/dev/null | grep -Fx -- {q_tz} >/dev/null; then '
                f'timedatectl set-timezone {q_tz} 2>/dev/null || true; fi'
            )
        offline_clock_block = '\n'.join(offline_clock_lines)
        vpn_block = f"""
# Offline sandbox mode: no external egress and no host proxy forwarding.
pkill -x mihomo 2>/dev/null || true
{offline_clock_block}
cat <<'WRAP' > /usr/local/bin/gold-browser
#!/usr/bin/env bash
exec /usr/bin/chromium --no-sandbox --disable-gpu --password-store=basic --no-first-run --no-default-browser-check "$@"
WRAP
chmod 0755 /usr/local/bin/gold-browser
"""
        proxy_exports = ''

    if headless:
        ready_marker_line = (
            f'([ -w {serial_dev} ] && echo "GVM_HEADLESS_READY={ready_nonce}" > {serial_dev}) || true\n'
            if ready_nonce else ''
        )
        env_lines = 'GOLD_HEADLESS=1\n'
        if network_mode == 'protected':
            env_lines += (
                f'http_proxy=http://127.0.0.1:{GUEST_MIHOMO_PORT}\n'
                f'https_proxy=http://127.0.0.1:{GUEST_MIHOMO_PORT}\n'
                f'HTTP_PROXY=http://127.0.0.1:{GUEST_MIHOMO_PORT}\n'
                f'HTTPS_PROXY=http://127.0.0.1:{GUEST_MIHOMO_PORT}\n'
                f'ALL_PROXY=socks5h://127.0.0.1:{GUEST_MIHOMO_PORT}\n'
            )
        script = f"""#!/usr/bin/env bash
set -u
{secret_preamble}
{mount_block}
{vpn_block}

{secret_cleanup}
pkill -f Xtigervnc 2>/dev/null || true
install -m 0644 -o root -g root /dev/stdin /run/gold-headless.env <<'HEADLESS_ENV'
{env_lines.rstrip()}
HEADLESS_ENV
# Zero root writes inside /home/golduser: root inspects read-only, log dir and redirection run unprivileged.
HOOK="/home/golduser/.config/gold-headless/autostart"
HOOK_PARENT="/home/golduser/.config/gold-headless"
HOOK_CFG="/home/golduser/.config"
HOOK_HOME="/home/golduser"
GOLD_UID="$(id -u golduser 2>/dev/null || echo '')"
if [ -z "$GOLD_UID" ] || [ -L "$HOOK_HOME" ] || [ -L "$HOOK_CFG" ] || [ -L "$HOOK_PARENT" ] || [ -L "$HOOK" ]; then
  echo "GVM_HEADLESS_HOOK=rejected" > {serial_dev} 2>/dev/null || true
elif [ ! -e "$HOOK_HOME" ] || [ ! -e "$HOOK_CFG" ] || [ ! -e "$HOOK_PARENT" ] || [ ! -e "$HOOK" ]; then
  echo "GVM_HEADLESS_HOOK=absent" > {serial_dev} 2>/dev/null || true
else
  CANON_HOOK="$(realpath -e -- "$HOOK" 2>/dev/null || echo '')"
  HOME_DEV="$(stat -Lc '%d' /home 2>/dev/null || echo h)"
  HOOK_DEV="$(stat -Lc '%d' "$HOOK" 2>/dev/null || echo x)"
  _dir_ok() {{
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    _m="$(stat -c '%u:%a' "$1" 2>/dev/null || echo '')"
    _u="${{_m%%:*}}"; _p="${{_m#*:}}"
    [ "$_u" = "0" ] || [ "$_u" = "$GOLD_UID" ] || return 1
    [ $(( (8#$_p) & 8#022 )) -eq 0 ]
  }}
  _file_ok() {{
    [ -f "$HOOK" ] && [ ! -L "$HOOK" ] && [ -x "$HOOK" ] || return 1
    [ "$CANON_HOOK" = "$HOOK" ] && [ "$HOME_DEV" = "$HOOK_DEV" ] || return 1
    case "$CANON_HOOK" in /mnt/*) return 1;; esac
    _m="$(stat -c '%u:%a' "$HOOK" 2>/dev/null || echo '')"
    _u="${{_m%%:*}}"; _p="${{_m#*:}}"
    [ "$_u" = "$GOLD_UID" ] && [ $(( (8#$_p) & 8#022 )) -eq 0 ]
  }}
  if _dir_ok "$HOOK_HOME" && _dir_ok "$HOOK_CFG" && _dir_ok "$HOOK_PARENT" && _file_ok; then
    runuser -u golduser -- /usr/bin/setsid -f /bin/sh -c '
      [ -r /run/gold-headless.env ] && . /run/gold-headless.env
      umask 077
      mkdir -p "/home/golduser/.local/state/gold-headless" || exit 0
      exec >>"/home/golduser/.local/state/gold-headless/autostart.log" 2>&1 </dev/null
      exec "/home/golduser/.config/gold-headless/autostart"
    ' </dev/null >/dev/null 2>&1
    echo "GVM_HEADLESS_HOOK=started" > {serial_dev} 2>/dev/null || true
  else
    echo "GVM_HEADLESS_HOOK=rejected" > {serial_dev} 2>/dev/null || true
  fi
fi
{ready_marker_line}"""
        return script

    script = f"""#!/usr/bin/env bash
set -u
{secret_preamble}
{mount_block}
{vpn_block}

{vnc_secret_block}
{secret_cleanup}

pkill -f Xtigervnc 2>/dev/null || true
# Drop clipboard receipts left by a previous boot before the forwarder starts (as golduser, never root writes in its home).
_gold_clip_uid="$(id -u golduser 2>/dev/null || echo 1000)"
runuser -u golduser -- rm -f "/run/user/$_gold_clip_uid/gold-clipboard/state.json" /home/golduser/.cache/gold-clipboard/state.json /home/golduser/.gold-clipboard/state.json >/dev/null 2>&1 || true
su - golduser -c '
  cat <<'"'"'OBMENU'"'"' > "$HOME/.config/openbox/menu.xml"
<?xml version="1.0" encoding="UTF-8"?>
<openbox_menu xmlns="http://openbox.org/3.4/menu">
  <menu id="root-menu" label="Gold Debian">
    <menu id="client-list-combined-menu" />
    <separator />
    <item label="启动 Claude Desktop">
      <action name="Execute"><command>claude-desktop --no-sandbox --disable-gpu --password-store=basic</command></action>
    </item>
    <item label="打开 Chromium 浏览器">
      <action name="Execute"><command>/usr/local/bin/gold-browser</command></action>
    </item>
    <item label="切换中英文输入（Ctrl + ;）">
      <action name="Execute"><command>fcitx5-remote -t</command></action>
    </item>
    <item label="打开终端 (lxterminal)">
      <action name="Execute"><command>lxterminal</command></action>
    </item>
  </menu>
</openbox_menu>
OBMENU
  export DISPLAY=:1
  export XMODIFIERS=@im=fcitx GTK_IM_MODULE=fcitx QT_IM_MODULE=fcitx
  export LC_CTYPE=C.UTF-8
  ime_dir="$HOME/.config/fcitx5"
  mkdir -p "$ime_dir"
  if [ ! -e "$ime_dir/profile" ]; then
    cat > "$ime_dir/profile" <<PROFILE
[Groups/0]
Name=Default
Default Layout=us
DefaultIM=pinyin

[Groups/0/Items/0]
Name=keyboard-us

[Groups/0/Items/1]
Name=pinyin

[GroupOrder]
0=Default
PROFILE
  fi
  if [ ! -e "$ime_dir/config" ]; then
    cat > "$ime_dir/config" <<CONFIG
[Behavior]
ActiveByDefault=True

[Hotkey/TriggerKeys]
0=Control+space
1=Control+semicolon
CONFIG
  fi
{proxy_exports}  export BROWSER=/usr/local/bin/gold-browser
  CLIP_ENABLED={clip_flag}
  CLIP_MODE={clip_mode}
  CLIP_SEND={clip_send}
  CLIP_DIR="${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}/gold-clipboard"
  mkdir -p "$CLIP_DIR" 2>/dev/null || CLIP_DIR="$HOME/.cache/gold-clipboard"
  mkdir -p "$CLIP_DIR" 2>/dev/null || true
  chmod 0700 "$CLIP_DIR" 2>/dev/null || true
  rm -f "$CLIP_DIR/state.json" "$CLIP_DIR/state.json.tmp" 2>/dev/null || true
  clip_state() {{
    printf "{{\\"mode\\":\\"%s\\",\\"reason\\":\\"%s\\",\\"daemon\\":\\"%s\\"}}\\n" "$1" "$2" "$3" \
      > "$CLIP_DIR/state.json.tmp" 2>/dev/null \
      && mv -f "$CLIP_DIR/state.json.tmp" "$CLIP_DIR/state.json" 2>/dev/null || true
  }}
  has_param() {{
    printf "%s" "$1" | grep -Eqi "(^|[^A-Za-z])$2([^A-Za-z]|\\$)"
  }}
  pkill -x -u "$(id -u)" vncconfig 2>/dev/null || true
  for _w in 1 2 3 4 5 6 7 8 9 10; do
    pgrep -x -u "$(id -u)" vncconfig >/dev/null 2>&1 || break
    sleep 0.2
  done
  XVNC_HELP="$(Xtigervnc -help 2>&1 || true)"
  XVNC_CLIP_ARGS=""
  XVNC_LOCK_ARGS=""
  CLIP_DAEMON="none"
  CLIP_H2G_NOTE=""
  if has_param "$XVNC_HELP" AcceptCutText; then
    XVNC_CLIP_ARGS="$XVNC_CLIP_ARGS -AcceptCutText=$CLIP_ENABLED"
  fi
  if has_param "$XVNC_HELP" SendCutText; then
    XVNC_CLIP_ARGS="$XVNC_CLIP_ARGS -SendCutText=$CLIP_SEND"
  elif [ "$CLIP_MODE" = "host_to_guest" ]; then
    CLIP_H2G_NOTE="unenforced"
  fi
  if [ "$CLIP_MODE" = "bidirectional" ]; then
    if has_param "$XVNC_HELP" MaxCutText; then
      XVNC_CLIP_ARGS="$XVNC_CLIP_ARGS -MaxCutText=1048576"
    fi
    if has_param "$XVNC_HELP" SendPrimary; then
      XVNC_CLIP_ARGS="$XVNC_CLIP_ARGS -SetPrimary=1 -SendPrimary=0"
      CLIP_DAEMON="server"
    elif command -v vncconfig >/dev/null 2>&1 && has_param "$(vncconfig -help 2>&1 || true)" SendPrimary; then
      CLIP_DAEMON="vncconfig"
    fi
  else
    if has_param "$XVNC_HELP" AllowOverride; then
      XVNC_LOCK_ARGS="-AllowOverride=desktop"
    fi
    if [ "$CLIP_MODE" = "host_to_guest" ]; then
      if has_param "$XVNC_HELP" MaxCutText; then
        XVNC_CLIP_ARGS="$XVNC_CLIP_ARGS -MaxCutText=1048576"
      fi
      if has_param "$XVNC_HELP" SendPrimary; then
        XVNC_CLIP_ARGS="$XVNC_CLIP_ARGS -SetPrimary=1 -SendPrimary=0"
        CLIP_DAEMON="server"
      elif [ -z "$XVNC_LOCK_ARGS" ]; then
        # Older Xvnc without AllowOverride: SendCutText cannot be locked, so never add vncconfig.
        [ -n "$CLIP_H2G_NOTE" ] || CLIP_H2G_NOTE="degraded"
      elif command -v vncconfig >/dev/null 2>&1 && has_param "$(vncconfig -help 2>&1 || true)" SendPrimary; then
        CLIP_DAEMON="vncconfig"
      fi
    fi
  fi
  clip_supervise_vncconfig() {{
    (
      for _x in $(seq 1 30); do
        xset q >/dev/null 2>&1 && break
        sleep 0.5
      done
      if [ "$XVNC_DEGRADED" = "1" ]; then
        clip_state degraded clipboard_args_rejected vncconfig
      else
        clip_state "$1" "" vncconfig
      fi
      _restarts=0
      while kill -0 "$XVNC_PID" 2>/dev/null && [ "$_restarts" -lt 10 ]; do
        _t0=$(date +%s 2>/dev/null || echo 0)
        vncconfig -nowin -SetPrimary=1 -SendPrimary=0 2>&1 | tail -c 16384 > "$CLIP_DIR/vncconfig.log.new" || true
        mv -f "$CLIP_DIR/vncconfig.log.new" "$CLIP_DIR/vncconfig.log" 2>/dev/null || true
        _t1=$(date +%s 2>/dev/null || echo 0)
        if [ $((_t1 - _t0)) -ge 60 ]; then
          _restarts=0
        else
          _restarts=$((_restarts + 1))
        fi
        sleep 2
      done
      if kill -0 "$XVNC_PID" 2>/dev/null; then
        clip_state daemon_gave_up vncconfig_exited vncconfig
      fi
    ) >/dev/null 2>&1 &
  }}
  XVNC_DEGRADED=0
  # shellcheck disable=SC2086
  Xtigervnc :1 -SecurityTypes VncAuth -PasswordFile "$HOME/.vnc/passwd" -BlacklistThreshold=0 -localhost no -geometry 1440x900 -dpi 96 $XVNC_CLIP_ARGS $XVNC_LOCK_ARGS >/tmp/vnc.log 2>&1 &
  XVNC_PID=$!
  sleep 1.2
  if ! kill -0 "$XVNC_PID" 2>/dev/null && [ -n "$XVNC_CLIP_ARGS$XVNC_LOCK_ARGS" ]; then
    XVNC_DEGRADED=1
    if [ "$CLIP_MODE" = "off" ]; then
      clip_state disabled_unenforced clipboard_args_rejected none
    elif [ "$CLIP_MODE" = "host_to_guest" ]; then
      clip_state host_to_guest_unenforced clipboard_args_rejected none
    else
      clip_state degraded clipboard_args_rejected "$CLIP_DAEMON"
    fi
    Xtigervnc :1 -SecurityTypes VncAuth -PasswordFile "$HOME/.vnc/passwd" -BlacklistThreshold=0 -localhost no -geometry 1440x900 -dpi 96 >/tmp/vnc.log 2>&1 &
    XVNC_PID=$!
    sleep 1.2
  fi
  eval "$(dbus-launch --sh-syntax)"
  xdg-mime default gold-browser.desktop x-scheme-handler/http x-scheme-handler/https 2>/dev/null || true
  xsetroot -solid "#1c1c1e" 2>/dev/null || true
  openbox >/tmp/openbox.log 2>&1 &
  sleep 0.8
  if [ "$CLIP_MODE" = "bidirectional" ]; then
    if [ "$CLIP_DAEMON" = "vncconfig" ]; then
      clip_supervise_vncconfig enabled
    elif [ "$XVNC_DEGRADED" != "1" ]; then
      if [ -z "$XVNC_CLIP_ARGS" ]; then
        clip_state enabled_unprobed clipboard_args_unprobed "$CLIP_DAEMON"
      else
        clip_state enabled "" "$CLIP_DAEMON"
      fi
    fi
  elif [ "$CLIP_MODE" = "host_to_guest" ]; then
    if [ "$XVNC_DEGRADED" = "1" ]; then
      :
    elif [ "$CLIP_H2G_NOTE" = "unenforced" ]; then
      clip_state host_to_guest_unenforced clipboard_args_rejected none
    elif [ "$CLIP_H2G_NOTE" = "degraded" ]; then
      clip_state host_to_guest_degraded clipboard_args_rejected none
    elif [ "$CLIP_DAEMON" = "vncconfig" ]; then
      clip_supervise_vncconfig host_to_guest
    else
      clip_state host_to_guest "" "$CLIP_DAEMON"
    fi
  elif [ "$XVNC_DEGRADED" != "1" ]; then
    if [ -z "$XVNC_CLIP_ARGS" ]; then
      clip_state disabled_unenforced clipboard_args_unprobed none
    else
      clip_state disabled "" none
    fi
  fi
  tint2 >/tmp/tint2.log 2>&1 &
  ime_wait=0
  while [ -e /run/gold-ime-preparing ] && [ "$ime_wait" -lt {IME_WAIT_MAX_SECONDS} ]; do
    sleep 1
    ime_wait=$((ime_wait + 1))
  done
  if [ -e /run/gold-ime-preparing ]; then
    echo "gold-ime: timed out waiting for IME install after {IME_WAIT_MAX_SECONDS}s" >/tmp/gold-ime-session.log 2>&1 || true
  fi
  if command -v fcitx5 >/dev/null; then
    fcitx5 -d >/tmp/gold-ime-session.log 2>&1
  fi
  claude-desktop --no-sandbox --disable-gpu --password-store=basic >/tmp/claude-desk.log 2>&1 &
' >/dev/null 2>&1 &
"""
    if clip_mode == 'off':
        script += f"""# Root-side one-shot clipboard state forwarder (keeps {serial_dev} root-only on both platforms)
(
  _gid="$(id -u golduser 2>/dev/null || echo 1000)"
  for _w in $(seq 1 60); do
    for _cf in "/run/user/$_gid/gold-clipboard/state.json" "/home/golduser/.cache/gold-clipboard/state.json" "/home/golduser/.gold-clipboard/state.json"; do
      if [ -f "$_cf" ]; then
        if grep -q '"mode":"disabled_unenforced"' "$_cf" 2>/dev/null; then
          echo "GOLD_CLIPBOARD_UNENFORCED" > {serial_dev} 2>/dev/null || true
          exit 0
        elif grep -q '"mode":"disabled"' "$_cf" 2>/dev/null; then
          echo "GOLD_CLIPBOARD_ENFORCED" > {serial_dev} 2>/dev/null || true
          exit 0
        fi
      fi
    done
    sleep 0.5
  done
) >/dev/null 2>&1 &
"""
    elif clip_mode == 'host_to_guest':
        # Exact quoted matches: '"mode":"host_to_guest"' is never a substring of the
        # '_unenforced' / '_degraded' states because the closing quote must follow directly.
        script += f"""# Root-side one-shot clipboard state forwarder (keeps {serial_dev} root-only on both platforms)
(
  _gid="$(id -u golduser 2>/dev/null || echo 1000)"
  for _w in $(seq 1 60); do
    for _cf in "/run/user/$_gid/gold-clipboard/state.json" "/home/golduser/.cache/gold-clipboard/state.json" "/home/golduser/.gold-clipboard/state.json"; do
      if [ -f "$_cf" ]; then
        if grep -q '"mode":"host_to_guest_unenforced"' "$_cf" 2>/dev/null || grep -q '"mode":"host_to_guest_degraded"' "$_cf" 2>/dev/null; then
          echo "{H2G_UNENFORCED_MARKER}" > {serial_dev} 2>/dev/null || true
          exit 0
        elif grep -q '"mode":"host_to_guest"' "$_cf" 2>/dev/null; then
          echo "{H2G_OK_MARKER}" > {serial_dev} 2>/dev/null || true
          exit 0
        fi
      fi
    done
    sleep 0.5
  done
) >/dev/null 2>&1 &
"""
    return script


def _build_claude_upgrade_boot_script(
    *,
    target: str,
    share_transport: str,
    secrets_nonce: str,
    upgrade_nonce: str,
    guest_arch: str,
    guest_budget_seconds: int,
    instance_id: str,
) -> str:
    """Return a secret-free one-shot maintenance script for in-place Claude upgrade (PLAN_013 v1.5).

    Enforces:
    - Zero VNC, zero clipboard, zero user shares, zero gold-headless/autostart execution.
    - Ephemeral Mihomo strictly in /run/gold-upgrade-vpn (zero persistent writes to /etc/mihomo).
    - Pinned Anthropic GPG fingerprint (ANTHROPIC_APT_GPG_FPR) with same-dir atomic install,
      isolated APT lists/preferences, Stage 1 SHA-256-verified .deb download, and Stage 2 pure
      official Debian 13 trixie dependency fallback (never copying guest /etc/apt/sources.list*).
    - Unprivileged CLI upgrade via runuser -u golduser with split download/exec, curl --disable,
      and zero root writes in /home/golduser.
    - Unambiguous `|`-delimited protocol over root-only serial with dynamic usable = rem - 15
      budget on every bounded command including post-upgrade CLI version probe.
    """
    if target not in utx.VALID_TARGETS:
        raise ValueError(f'Unsupported upgrade target: {target!r}')
    if guest_arch not in ('arm64', 'amd64'):
        raise ValueError(f'Unsupported guest_arch: {guest_arch!r}')
    if share_transport not in ('virtiofs', 'qemu-iso-davfs'):
        raise ValueError(f'Unsupported share_transport: {share_transport!r}')
    budget = max(60, int(guest_budget_seconds))
    serial_dev = '/dev/ttyS0' if share_transport == 'qemu-iso-davfs' else '/dev/hvc0'
    fpr = artifacts.ANTHROPIC_APT_GPG_FPR

    if share_transport == 'virtiofs':
        vpn_consume_block = f"""mkdir -p /run/gold-vpn "$UP_VPN" || fail_out "mihomo_failed"
chmod 0700 /run/gold-vpn "$UP_VPN" || fail_out "mihomo_failed"
VPN_UMOUNTED=0
if mount -t virtiofs -o ro gvm-vpn /run/gold-vpn 2>/dev/null; then
  if [ -x /run/gold-vpn/mihomo ] && [ -f /run/gold-vpn/config.yaml ]; then
    if install -m 0700 -o root -g root /run/gold-vpn/mihomo "$UP_VPN/mihomo" \
       && install -m 0600 -o root -g root /run/gold-vpn/config.yaml "$UP_VPN/config.yaml" \
       && [ -s "$UP_VPN/mihomo" ] && [ -s "$UP_VPN/config.yaml" ]; then
      VPN_STAGED=1
    fi
  fi
  if umount /run/gold-vpn 2>/dev/null && ! mountpoint -q /run/gold-vpn 2>/dev/null; then
    VPN_UMOUNTED=1
  fi
fi
rmdir /run/gold-vpn 2>/dev/null || true
if [ "$VPN_STAGED" = "1" ] && [ "$VPN_UMOUNTED" = "1" ]; then
  emit_serial "GVM_SECRETS_CONSUMED={secrets_nonce}"
fi
"""
    else:
        vpn_consume_block = f"""mkdir -p /run/gold-secrets "$UP_VPN" || fail_out "mihomo_failed"
chmod 0700 /run/gold-secrets "$UP_VPN" || fail_out "mihomo_failed"
VPN_UMOUNTED=0
_sec_dev="$(blkid -L GVMSECRETS 2>/dev/null || true)"
if [ -n "$_sec_dev" ] && mount -t iso9660 -o ro "$_sec_dev" /run/gold-secrets 2>/dev/null; then
  if [ -f /run/gold-secrets/mihomo ] && [ -f /run/gold-secrets/config.yaml ]; then
    if install -m 0700 -o root -g root /run/gold-secrets/mihomo "$UP_VPN/mihomo" \
       && install -m 0600 -o root -g root /run/gold-secrets/config.yaml "$UP_VPN/config.yaml" \
       && [ -s "$UP_VPN/mihomo" ] && [ -s "$UP_VPN/config.yaml" ]; then
      VPN_STAGED=1
    fi
  fi
  if umount /run/gold-secrets 2>/dev/null && ! mountpoint -q /run/gold-secrets 2>/dev/null; then
    VPN_UMOUNTED=1
  fi
fi
rmdir /run/gold-secrets 2>/dev/null || true
if [ "$VPN_STAGED" = "1" ] && [ "$VPN_UMOUNTED" = "1" ]; then
  emit_serial "GVM_SECRETS_CONSUMED={secrets_nonce}"
fi
"""

    q_instance = shlex.quote(instance_id)
    script = f"""#!/usr/bin/env bash
set -u -o pipefail
umask 077
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"

SERIAL_DEV={shlex.quote(serial_dev)}
TARGET={shlex.quote(target)}
GUEST_ARCH={shlex.quote(guest_arch)}
UPGRADE_NONCE={shlex.quote(upgrade_nonce)}
EXPECTED_FPR={shlex.quote(fpr)}
GUEST_BUDGET_SECONDS={budget}
GUEST_DEADLINE=$((SECONDS + GUEST_BUDGET_SECONDS))
INSTANCE_ID={q_instance}
MIHOMO_PORT={GUEST_MIHOMO_PORT}

# CR-M04: Fail-closed serial device type, owner, and 0600 verification before any use.
if [ ! -c "$SERIAL_DEV" ] || [ -L "$SERIAL_DEV" ]; then
  exit 1
fi
chown root:root "$SERIAL_DEV" || exit 1
chmod 0600 "$SERIAL_DEV" || exit 1
_serial_stat="$(stat -c '%u:%g:%a' "$SERIAL_DEV" 2>/dev/null || echo '')"
if [ "$_serial_stat" != "0:0:600" ]; then
  exit 1
fi

UP_RUN=""
UP_VPN="/run/gold-upgrade-vpn"
UP_APT=""
MIHOMO_PID=""
VPN_STAGED=0

# CR-L01: Targeted components default to 'failed' (never 'skipped'); non-targeted are 'skipped'.
DESKTOP_STATUS="skipped"
DESKTOP_BEFORE="none"
DESKTOP_AFTER="none"
CLI_STATUS="skipped"
CLI_BEFORE="none"
CLI_AFTER="none"
HEALTH_STATUS="not_applicable"
if [ "$TARGET" = "all" ] || [ "$TARGET" = "desktop" ]; then
  DESKTOP_STATUS="failed"
  HEALTH_STATUS="ok"
fi
if [ "$TARGET" = "all" ] || [ "$TARGET" = "cli" ]; then
  CLI_STATUS="failed"
fi
OVERALL_STATUS="failed"
ERR_CODE="upgrade_interrupted"
RESULT_EMITTED=0
LAST_PHASE=""

emit_serial() {{
  [ -c "$SERIAL_DEV" ] && [ -w "$SERIAL_DEV" ] && printf '%s\\n' "$1" > "$SERIAL_DEV" 2>/dev/null || true
}}

emit_phase() {{
  LAST_PHASE="$1"
  emit_serial "GVM_UPGRADE_PHASE|${{UPGRADE_NONCE}}|${{1}}"
}}

sanitize_ver() {{
  local raw="${{1:-}}"
  raw="$(printf '%s' "$raw" | tr -d '\\r\\n' | awk '{{print $1}}')"
  if [[ "$raw" =~ ^[A-Za-z0-9._:+~-]{{1,64}}$ ]]; then
    printf '%s' "$raw"
  else
    printf 'none'
  fi
}}

step_budget() {{
  local cap="$1"
  local min_req="$2"
  local rem=$((GUEST_DEADLINE - SECONDS))
  local usable=$((rem - 15))
  if [ "$usable" -lt "$min_req" ]; then
    return 1
  fi
  if [ "$usable" -gt "$cap" ]; then
    printf '%s' "$cap"
  else
    printf '%s' "$usable"
  fi
  return 0
}}

require_safe_tmpdir() {{
  local dir="$1"
  local prefix="$2"
  if [ -z "$dir" ] || [[ "$dir" != "$prefix"* ]] || [ ! -d "$dir" ] || [ -L "$dir" ]; then
    return 1
  fi
  chmod 0700 "$dir" || return 1
  return 0
}}

emit_final_result() {{
  if [ "$RESULT_EMITTED" = "1" ]; then
    return 0
  fi
  RESULT_EMITTED=1
  sync || true
  if [ "$LAST_PHASE" != "finishing" ]; then
    emit_phase "finishing"
  fi
  local d_b d_a c_b c_a
  d_b="$(sanitize_ver "$DESKTOP_BEFORE")"
  d_a="$(sanitize_ver "$DESKTOP_AFTER")"
  c_b="$(sanitize_ver "$CLI_BEFORE")"
  c_a="$(sanitize_ver "$CLI_AFTER")"
  emit_serial "GVM_UPGRADE_RESULT|${{UPGRADE_NONCE}}|${{OVERALL_STATUS}}|${{DESKTOP_STATUS}}|${{d_b}}|${{d_a}}|${{CLI_STATUS}}|${{c_b}}|${{c_a}}|${{HEALTH_STATUS}}|${{ERR_CODE}}"
}}

cleanup_and_poweroff() {{
  set +e
  if [ "$RESULT_EMITTED" != "1" ]; then
    OVERALL_STATUS="failed"
    if [ "$ERR_CODE" = "none" ] || [ -z "$ERR_CODE" ]; then
      ERR_CODE="upgrade_interrupted"
    fi
    emit_final_result
  fi
  if [ -n "$MIHOMO_PID" ]; then
    kill "$MIHOMO_PID" 2>/dev/null || true
    wait "$MIHOMO_PID" 2>/dev/null || true
  fi
  if [ -n "$UP_RUN" ] && [[ "$UP_RUN" == /run/gold-upgrade.* ]] && [ -d "$UP_RUN" ]; then
    rm -rf "$UP_RUN"
  fi
  rm -rf "$UP_VPN"
  if [ -n "$UP_APT" ] && [[ "$UP_APT" == /var/cache/gold-upgrade.* ]] && [ -d "$UP_APT" ]; then
    rm -rf "$UP_APT"
  fi
  rm -f /usr/local/bin/gold-upgrade-claude.sh
  if [ -n "$INSTANCE_ID" ] && [ -d "/var/lib/cloud/instances/$INSTANCE_ID" ]; then
    rm -f "/var/lib/cloud/instances/$INSTANCE_ID/user-data.txt" "/var/lib/cloud/instances/$INSTANCE_ID/user-data.txt.i" 2>/dev/null || true
  fi
  sync || true
  systemctl --no-block poweroff 2>/dev/null || poweroff 2>/dev/null || true
}}
trap cleanup_and_poweroff EXIT

fail_out() {{
  local code="$1"
  OVERALL_STATUS="failed"
  ERR_CODE="$code"
  exit 1
}}

# CR-H10: Fail-closed UP_RUN creation and prefix verification.
UP_RUN="$(mktemp -d /run/gold-upgrade.XXXXXX)" || fail_out "guest_prerequisite_missing"
require_safe_tmpdir "$UP_RUN" "/run/gold-upgrade." || fail_out "guest_prerequisite_missing"

check_mihomo_alive() {{
  if [ -z "$MIHOMO_PID" ] || ! kill -0 "$MIHOMO_PID" 2>/dev/null; then
    fail_out "mihomo_failed"
  fi
}}

verify_root_dir() {{
  local d="$1"
  [ -d "$d" ] && [ ! -L "$d" ] || return 1
  local st u perm
  st="$(stat -c '%u:%a' "$d" 2>/dev/null || echo '')"
  u="${{st%%:*}}"; perm="${{st#*:}}"
  [ "$u" = "0" ] && [ $(( (8#$perm) & 8#022 )) -eq 0 ]
}}

verify_root_file_if_exists() {{
  local f="$1"
  if [ ! -e "$f" ] && [ ! -L "$f" ]; then
    return 0
  fi
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  local st u nlink perm
  st="$(stat -c '%u:%h:%a' "$f" 2>/dev/null || echo '')"
  IFS=':' read -r u nlink perm <<< "$st"
  [ "$u" = "0" ] && [ "$nlink" = "1" ] && [ $(( (8#$perm) & 8#022 )) -eq 0 ]
}}

check_fs_space_and_inodes() {{
  local path="$1"
  local min_kib="$2"
  local min_inodes="$3"
  local avail_kib avail_inodes
  avail_kib="$(df -Pk "$path" 2>/dev/null | awk 'NR==2 {{print $4}}')"
  avail_inodes="$(df -Pi "$path" 2>/dev/null | awk 'NR==2 {{print $4}}')"
  if ! [[ "$avail_kib" =~ ^[0-9]+$ ]] || [ "$avail_kib" -lt "$min_kib" ]; then
    return 1
  fi
  if [[ "$avail_inodes" =~ ^[0-9]+$ ]] && [ "$avail_inodes" -lt "$min_inodes" ]; then
    return 1
  fi
  return 0
}}

# 1. Stage ephemeral Mihomo strictly in /run/gold-upgrade-vpn and consume secrets.
{vpn_consume_block}
emit_phase "starting_proxy"
if [ "$VPN_STAGED" != "1" ] || [ "$VPN_UMOUNTED" != "1" ]; then
  fail_out "mihomo_failed"
fi
modprobe tun 2>/dev/null || true
pkill -x mihomo 2>/dev/null || true
"$UP_VPN/mihomo" -d "$UP_VPN" -f "$UP_VPN/config.yaml" >"$UP_RUN/mihomo.log" 2>&1 &
MIHOMO_PID=$!

export http_proxy="http://127.0.0.1:${{MIHOMO_PORT}}"
export https_proxy="http://127.0.0.1:${{MIHOMO_PORT}}"
export HTTP_PROXY="$http_proxy"
export HTTPS_PROXY="$https_proxy"
export ALL_PROXY="socks5h://127.0.0.1:${{MIHOMO_PORT}}"
export NO_PROXY=""
export no_proxy=""

PROXY_TO="$(step_budget 30 10)" || fail_out "upgrade_timeout"
PROXY_DEADLINE=$((SECONDS + PROXY_TO))
PROBE_URL="https://downloads.claude.ai/claude-desktop/key.asc"
if [ "$TARGET" = "cli" ]; then
  PROBE_URL="https://claude.ai/install.sh"
fi
PROXY_OK=0
while [ "$SECONDS" -lt "$PROXY_DEADLINE" ]; do
  check_mihomo_alive
  _p_rem=$((PROXY_DEADLINE - SECONDS))
  if [ "$_p_rem" -le 0 ]; then
    break
  fi
  _p_max=$((_p_rem < 8 ? _p_rem : 8))
  _p_conn=$((_p_max < 5 ? _p_max : 5))
  if timeout --kill-after=3 "$_p_max" curl --disable --fail --silent --show-error --noproxy '' --proxy "$https_proxy" \
      --proto '=https' --tlsv1.2 --head --connect-timeout "$_p_conn" --max-time "$_p_max" \
      "$PROBE_URL" >/dev/null 2>"$UP_RUN/probe.log"; then
    PROXY_OK=1
    break
  fi
  sleep 1
done
if [ "$PROXY_OK" != "1" ]; then
  fail_out "mihomo_failed"
fi

# 2. Precheck environment, tools, architecture, space, clock, and pre-existing dpkg health.
emit_phase "checking"
if ! awk '$2 == "/" {{ split($4, o, ","); for (i in o) if (o[i] == "rw") ok=1 }} END {{ exit ok ? 0 : 1 }}' /proc/mounts; then
  fail_out "rootfs_readonly"
fi
CUR_ARCH="$(dpkg --print-architecture 2>/dev/null || echo '')"
if [ "$CUR_ARCH" != "$GUEST_ARCH" ]; then
  fail_out "guest_prerequisite_missing"
fi
if [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
  fail_out "guest_prerequisite_missing"
fi
CUR_YEAR="$(date -u +%Y 2>/dev/null || echo 0)"
if ! [[ "$CUR_YEAR" =~ ^[0-9]+$ ]] || [ "$CUR_YEAR" -lt 2024 ]; then
  fail_out "guest_prerequisite_missing"
fi

if [ "$TARGET" = "all" ] || [ "$TARGET" = "desktop" ]; then
  for _tool in dpkg-query apt-get apt-cache gpg curl timeout sha256sum; do
    command -v "$_tool" >/dev/null 2>&1 || fail_out "guest_prerequisite_missing"
  done
  check_fs_space_and_inodes "/" 524288 20000 || fail_out "guest_disk_full"
  check_fs_space_and_inodes "/var/cache" 524288 20000 || fail_out "guest_disk_full"

  # CR-H10 & CR-H12: Capture dpkg --audit rc + output AND run apt-get check under budget & isolated sources.
  _pre_to="$(step_budget 30 10)" || fail_out "upgrade_timeout"
  _pre_audit_rc=0
  _pre_audit="$(timeout --kill-after=10 "$_pre_to" dpkg --audit 2>&1)" || _pre_audit_rc=$?
  if [ "$_pre_audit_rc" -eq 124 ] || [ "$_pre_audit_rc" -eq 137 ]; then
    fail_out "upgrade_timeout"
  fi
  _pre_check_to="$(step_budget 30 10)" || fail_out "upgrade_timeout"
  _pre_check_rc=0
  timeout --kill-after=10 "$_pre_check_to" apt-get \
    -o "Dir::Etc::sourcelist=/dev/null" -o "Dir::Etc::sourceparts=-" \
    -o "DPkg::Lock::Timeout=30" check >"$UP_RUN/apt-precheck.log" 2>&1 || _pre_check_rc=$?
  if [ "$_pre_check_rc" -eq 124 ] || [ "$_pre_check_rc" -eq 137 ]; then
    fail_out "upgrade_timeout"
  fi
  if [ "$_pre_audit_rc" -ne 0 ] || [ -n "$_pre_audit" ] || [ "$_pre_check_rc" -ne 0 ]; then
    HEALTH_STATUS="dirty_preexisting"
    fail_out "dpkg_preexisting_dirty"
  fi
  _dq="$(dpkg-query -W -f='${{Status}}\\t${{Version}}\\n' claude-desktop 2>/dev/null || true)"
  if [[ "$_dq" == install\\ ok\\ installed$'\t'* ]]; then
    DESKTOP_BEFORE="${{_dq#*$'\t'}}"
  fi
fi

GOLD_UID=""
GOLD_HOME=""
if [ "$TARGET" = "all" ] || [ "$TARGET" = "cli" ]; then
  for _tool in runuser curl timeout setsid realpath; do
    command -v "$_tool" >/dev/null 2>&1 || fail_out "guest_prerequisite_missing"
  done
  GOLD_UID="$(id -u golduser 2>/dev/null || echo '')"
  GOLD_HOME="$(getent passwd golduser 2>/dev/null | cut -d: -f6 || echo '')"
  if ! [[ "$GOLD_UID" =~ ^[0-9]+$ ]] || [ "$GOLD_UID" -eq 0 ] || [ "$GOLD_HOME" != "/home/golduser" ]; then
    fail_out "guest_prerequisite_missing"
  fi
  if [ ! -d /home/golduser ] || [ -L /home/golduser ] || [ "$(stat -c '%u' /home/golduser 2>/dev/null || echo '')" != "$GOLD_UID" ]; then
    fail_out "guest_prerequisite_missing"
  fi
  check_fs_space_and_inodes "/home/golduser" 262144 5000 || fail_out "guest_disk_full"
fi

# CR-H11: Unified verified CLI binary resolution shared by pre-probe, update, and post-probe.
resolve_verified_cli_bin() {{
  local cand real st u perm
  for cand in "/home/golduser/.local/bin/claude" "/usr/local/bin/claude" "/usr/bin/claude"; do
    [ -e "$cand" ] || continue
    real="$(realpath -e -- "$cand" 2>/dev/null || true)"
    [ -n "$real" ] && [ -f "$real" ] && [ -x "$real" ] || continue
    st="$(stat -c '%u:%a' "$real" 2>/dev/null || echo '')"
    u="${{st%%:*}}"; perm="${{st#*:}}"
    [ -n "$u" ] && [ -n "$perm" ] || continue
    if [ $(( (8#$perm) & 8#022 )) -ne 0 ]; then
      continue
    fi
    case "$real" in
      /home/golduser/.local/*)
        [ "$u" = "$GOLD_UID" ] || continue
        printf '%s' "$real"
        return 0
        ;;
      /usr/local/bin/*|/usr/bin/*)
        [ "$u" = "0" ] || continue
        printf '%s' "$real"
        return 0
        ;;
    esac
  done
  return 1
}}

# CR-H11: Capture exact exit code without pipeline masking; timeout runs under trusted root PATH; validate semver.
probe_cli_version() {{
  local bin pto raw_out rc tok
  bin="$(resolve_verified_cli_bin)" || return 2
  pto="$(step_budget 15 5)" || return 124
  rc=0
  raw_out="$(timeout --kill-after=10 "$pto" runuser -u golduser -- setsid env -i \
    HOME=/home/golduser USER=golduser LOGNAME=golduser \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    "$bin" --version </dev/null 2>/dev/null)" || rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    return 124
  fi
  if [ "$rc" -ne 0 ]; then
    return 1
  fi
  tok="$(printf '%s\\n' "$raw_out" | awk 'NR==1 {{ gsub(/\\r/, ""); print $1; exit }}')"
  if ! [[ "$tok" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+([._+-][A-Za-z0-9._+-]{{1,32}})?$ ]]; then
    return 1
  fi
  printf '%s' "$tok"
  return 0
}}

if [ "$TARGET" = "all" ] || [ "$TARGET" = "cli" ]; then
  _cb=""
  _cb_rc=0
  _cb="$(probe_cli_version)" || _cb_rc=$?
  if [ "$_cb_rc" -eq 124 ]; then
    fail_out "upgrade_timeout"
  elif [ "$_cb_rc" -eq 0 ] && [ -n "$_cb" ]; then
    CLI_BEFORE="$_cb"
  fi
fi

# 3. Desktop upgrade (isolated APT + pinned GPG + Stage 1 SHA-256 .deb + Stage 2 pure Debian deps).
if [ "$TARGET" = "all" ] || [ "$TARGET" = "desktop" ]; then
  emit_phase "upgrading_desktop"
  check_mihomo_alive

  verify_root_dir /etc/apt || fail_out "apt_source_conflict"
  if [ ! -e /etc/apt/keyrings ] && [ ! -L /etc/apt/keyrings ]; then
    install -d -m 0755 -o root -g root /etc/apt/keyrings || fail_out "apt_source_conflict"
  fi
  verify_root_dir /etc/apt/keyrings || fail_out "apt_source_conflict"
  verify_root_dir /etc/apt/sources.list.d || fail_out "apt_source_conflict"
  verify_root_file_if_exists /etc/apt/keyrings/anthropic-claude.gpg || fail_out "apt_source_conflict"
  verify_root_file_if_exists /etc/apt/sources.list.d/anthropic-claude.sources || fail_out "apt_source_conflict"

  # Reject duplicate/conflicting Anthropic source entries in other APT source files.
  if [ -f /etc/apt/sources.list ] && grep -Eqi 'downloads\\.claude\\.ai|claude-desktop' /etc/apt/sources.list 2>/dev/null; then
    fail_out "apt_source_conflict"
  fi
  for _sf in /etc/apt/sources.list.d/*; do
    [ -e "$_sf" ] || continue
    [ "$_sf" = "/etc/apt/sources.list.d/anthropic-claude.sources" ] && continue
    if [ -f "$_sf" ] && grep -Eqi 'downloads\\.claude\\.ai|claude-desktop' "$_sf" 2>/dev/null; then
      fail_out "apt_source_conflict"
    fi
  done

  check_keyring_fpr() {{
    local kf="$1"
    [ -f "$kf" ] && [ ! -L "$kf" ] && [ -s "$kf" ] || return 1
    local fprs
    fprs="$(gpg --batch --show-keys --with-colons "$kf" 2>/dev/null | awk -F: '/^pub:/ {{want=1; next}} want && /^fpr:/ {{print $10; want=0}}')" || return 1
    [ "$fprs" = "$EXPECTED_FPR" ]
  }}

  # CR-H10: Distinguish legitimately absent keyring (old template self-heal) from existing invalid/tampered keyring (fail-closed!).
  KEYRING_PATH="/etc/apt/keyrings/anthropic-claude.gpg"
  if [ -e "$KEYRING_PATH" ] || [ -L "$KEYRING_PATH" ]; then
    if ! check_keyring_fpr "$KEYRING_PATH"; then
      fail_out "gpg_fingerprint_mismatch"
    fi
  else
    KEY_TO="$(step_budget 60 15)" || fail_out "upgrade_timeout"
    _k_rc=0
    timeout --kill-after=10 "$KEY_TO" curl --disable --fail --silent --show-error \
        --noproxy '' --proxy "$https_proxy" --proto '=https' --tlsv1.2 \
        --connect-timeout 15 --max-time "$KEY_TO" --retry 3 --retry-delay 2 \
        "https://downloads.claude.ai/claude-desktop/key.asc" -o "$UP_RUN/anthropic.asc" 2>"$UP_RUN/key.log" || _k_rc=$?
    if [ "$_k_rc" -eq 124 ] || [ "$_k_rc" -eq 137 ]; then
      fail_out "upgrade_timeout"
    elif [ "$_k_rc" -ne 0 ]; then
      fail_out "desktop_upgrade_failed"
    fi
    check_keyring_fpr "$UP_RUN/anthropic.asc" || fail_out "gpg_fingerprint_mismatch"
    TMP_GPG="$(mktemp /etc/apt/keyrings/.anthropic-claude.gpg.XXXXXX)" || fail_out "apt_source_conflict"
    chmod 0644 "$TMP_GPG" || {{ rm -f "$TMP_GPG"; fail_out "apt_source_conflict"; }}
    chown root:root "$TMP_GPG" || {{ rm -f "$TMP_GPG"; fail_out "apt_source_conflict"; }}
    if ! gpg --batch --dearmor < "$UP_RUN/anthropic.asc" > "$TMP_GPG" 2>"$UP_RUN/dearmor.log"; then
      rm -f "$TMP_GPG"
      fail_out "gpg_fingerprint_mismatch"
    fi
    if ! check_keyring_fpr "$TMP_GPG"; then
      rm -f "$TMP_GPG"
      fail_out "gpg_fingerprint_mismatch"
    fi
    sync || true
    mv -f "$TMP_GPG" "$KEYRING_PATH" || {{ rm -f "$TMP_GPG"; fail_out "apt_source_conflict"; }}
  fi

  TMP_SRC="$(mktemp /etc/apt/sources.list.d/.anthropic-claude.sources.XXXXXX)" || fail_out "apt_source_conflict"
  chmod 0644 "$TMP_SRC" || {{ rm -f "$TMP_SRC"; fail_out "apt_source_conflict"; }}
  chown root:root "$TMP_SRC" || {{ rm -f "$TMP_SRC"; fail_out "apt_source_conflict"; }}
  cat <<REPO > "$TMP_SRC" || {{ rm -f "$TMP_SRC"; fail_out "apt_source_conflict"; }}
Types: deb
URIs: https://downloads.claude.ai/claude-desktop/apt/stable
Suites: stable
Components: main
Architectures: $GUEST_ARCH
Signed-By: /etc/apt/keyrings/anthropic-claude.gpg
REPO
  sync || true
  mv -f "$TMP_SRC" /etc/apt/sources.list.d/anthropic-claude.sources || {{ rm -f "$TMP_SRC"; fail_out "apt_source_conflict"; }}

  # CR-H10: Fail-closed UP_APT creation and prefix check.
  UP_APT="$(mktemp -d /var/cache/gold-upgrade.XXXXXX)" || fail_out "desktop_upgrade_failed"
  require_safe_tmpdir "$UP_APT" "/var/cache/gold-upgrade." || fail_out "desktop_upgrade_failed"
  mkdir -p "$UP_APT/lists/partial" "$UP_APT/archives/partial" "$UP_APT/pkg" \
           "$UP_APT/sources-anthropic.d" "$UP_APT/sources-deps.d" "$UP_APT/preferences.d" || fail_out "desktop_upgrade_failed"
  : > "$UP_APT/preferences" || fail_out "desktop_upgrade_failed"
  cp -f /etc/apt/sources.list.d/anthropic-claude.sources "$UP_APT/sources-anthropic.d/anthropic-claude.sources" || fail_out "desktop_upgrade_failed"

  export DEBIAN_FRONTEND=noninteractive
  APT_BASE_OPTS=(
    -o "Dir::State::lists=$UP_APT/lists"
    -o "Dir::Cache::archives=$UP_APT/archives"
    -o "Dir::Etc::preferences=$UP_APT/preferences"
    -o "Dir::Etc::preferencesparts=$UP_APT/preferences.d"
    -o "Acquire::http::Proxy=$http_proxy"
    -o "Acquire::https::Proxy=$https_proxy"
    -o "Acquire::Retries=3"
    -o "Acquire::http::Timeout=30"
    -o "Acquire::https::Timeout=30"
    -o "DPkg::Lock::Timeout=60"
    -o "APT::Update::Error-Mode=any"
    -o "Acquire::AllowInsecureRepositories=false"
    -o "Acquire::AllowDowngradeToInsecureRepositories=false"
    -o "APT::Get::AllowUnauthenticated=false"
    -o "Dpkg::Options::=--force-confdef"
    -o "Dpkg::Options::=--force-confold"
  )
  STAGE1_SRC_OPTS=(
    -o "Dir::Etc::sourcelist=/dev/null"
    -o "Dir::Etc::sourceparts=$UP_APT/sources-anthropic.d"
  )

  verify_lists_populated() {{
    local list_dir="$1"
    local has_rel has_pkg
    has_rel="$(find "$list_dir" -maxdepth 1 -type f \\( -name '*_InRelease' -o -name '*_Release' \\) | head -n 1)"
    has_pkg="$(find "$list_dir" -maxdepth 1 -type f -name '*_Packages*' | head -n 1)"
    [ -n "$has_rel" ] && [ -n "$has_pkg" ]
  }}

  DESK_TO="$(step_budget 210 35)" || fail_out "upgrade_timeout"
  _s1_rc=0
  timeout --kill-after=10 "$DESK_TO" apt-get "${{APT_BASE_OPTS[@]}}" "${{STAGE1_SRC_OPTS[@]}}" update >"$UP_RUN/apt-s1-update.log" 2>&1 || _s1_rc=$?
  if [ "$_s1_rc" -eq 124 ] || [ "$_s1_rc" -eq 137 ]; then
    fail_out "upgrade_timeout"
  elif [ "$_s1_rc" -ne 0 ]; then
    if grep -Eqi 'NO_PUBKEY|BADSIG|EXPKEYSIG|KEYEXPIRED|not signed|signature' "$UP_RUN/apt-s1-update.log" 2>/dev/null; then
      fail_out "apt_signature_failed"
    fi
    fail_out "desktop_upgrade_failed"
  fi
  verify_lists_populated "$UP_APT/lists" || fail_out "desktop_upgrade_failed"

  # CR-H09 & CR-H12: Deterministic signed candidate + URI + SHA-256 binding under budget (zero awk quoting issues).
  POL_TO="$(step_budget 30 10)" || fail_out "upgrade_timeout"
  _pol_rc=0
  _pol_out="$(timeout --kill-after=10 "$POL_TO" apt-cache "${{APT_BASE_OPTS[@]}}" "${{STAGE1_SRC_OPTS[@]}}" policy claude-desktop 2>/dev/null)" || _pol_rc=$?
  if [ "$_pol_rc" -eq 124 ] || [ "$_pol_rc" -eq 137 ]; then
    fail_out "upgrade_timeout"
  elif [ "$_pol_rc" -ne 0 ]; then
    fail_out "desktop_upgrade_failed"
  fi
  CAND_VER="$(printf '%s\\n' "$_pol_out" | awk '/Candidate:/ {{print $2; exit}}')"
  if [ -z "$CAND_VER" ] || [ "$CAND_VER" = "(none)" ]; then
    fail_out "desktop_upgrade_failed"
  fi

  CAND_URI=""
  CAND_SHA256=""
  verify_stage1_candidate() {{
    local cand_ver="$1"
    local qto uri_rc uri_out uri_lines uri_line raw_uri deb_fname deb_size deb_hash cand_uri uri_sha
    local show_rc show_out show_stanzas cand_arch cand_sha
    qto="$(step_budget 30 10)" || return 124
    uri_rc=0
    uri_out="$(timeout --kill-after=10 "$qto" apt-get "${{APT_BASE_OPTS[@]}}" "${{STAGE1_SRC_OPTS[@]}}" download --print-uris "claude-desktop=${{cand_ver}}" 2>/dev/null)" || uri_rc=$?
    if [ "$uri_rc" -eq 124 ] || [ "$uri_rc" -eq 137 ]; then
      return 124
    fi
    [ "$uri_rc" -eq 0 ] || return 1
    uri_lines="$(printf '%s\\n' "$uri_out" | awk 'NF {{ c++ }} END {{ print c+0 }}')"
    [ "$uri_lines" = "1" ] || return 1
    uri_line="$(printf '%s\\n' "$uri_out" | awk 'NF {{ print; exit }}')"
    IFS=' ' read -r raw_uri deb_fname deb_size deb_hash <<< "$uri_line"
    cand_uri="${{raw_uri#\\'}}"
    cand_uri="${{cand_uri%\\'}}"
    [ -n "$cand_uri" ] || return 1
    [[ "$cand_uri" == https://downloads.claude.ai/claude-desktop/apt/stable/* ]] || return 1
    [[ "$deb_hash" == SHA256:* ]] || return 1
    uri_sha="${{deb_hash#SHA256:}}"
    [[ "$uri_sha" =~ ^[0-9a-fA-F]{{64}}$ ]] || return 1

    qto="$(step_budget 30 10)" || return 124
    show_rc=0
    show_out="$(timeout --kill-after=10 "$qto" apt-cache "${{APT_BASE_OPTS[@]}}" "${{STAGE1_SRC_OPTS[@]}}" show "claude-desktop=${{cand_ver}}" 2>/dev/null)" || show_rc=$?
    if [ "$show_rc" -eq 124 ] || [ "$show_rc" -eq 137 ]; then
      return 124
    fi
    [ "$show_rc" -eq 0 ] || return 1
    show_stanzas="$(printf '%s\\n' "$show_out" | awk '/^Package:[[:space:]]*claude-desktop$/ {{ c++ }} END {{ print c+0 }}')"
    [ "$show_stanzas" = "1" ] || return 1
    cand_arch="$(printf '%s\\n' "$show_out" | awk -F': ' '/^Architecture:/ {{ print $2; exit }}')"
    cand_sha="$(printf '%s\\n' "$show_out" | awk -F': ' '/^SHA256:/ {{ print $2; exit }}')"
    [ "$cand_arch" = "$GUEST_ARCH" ] || return 1
    [[ "$cand_sha" =~ ^[0-9a-fA-F]{{64}}$ ]] || return 1
    [ "$(printf '%s' "$cand_sha" | tr '[:upper:]' '[:lower:]')" = "$(printf '%s' "$uri_sha" | tr '[:upper:]' '[:lower:]')" ] || return 1

    CAND_URI="$cand_uri"
    CAND_SHA256="$cand_sha"
    return 0
  }}

  _cand_rc=0
  verify_stage1_candidate "$CAND_VER" || _cand_rc=$?
  if [ "$_cand_rc" -eq 124 ]; then
    fail_out "upgrade_timeout"
  elif [ "$_cand_rc" -ne 0 ]; then
    fail_out "apt_source_conflict"
  fi

  NEED_DESKTOP_INSTALL=1
  if [ "$DESKTOP_BEFORE" != "none" ]; then
    if dpkg --compare-versions "$CAND_VER" eq "$DESKTOP_BEFORE"; then
      DESKTOP_STATUS="already_latest"
      DESKTOP_AFTER="$DESKTOP_BEFORE"
      NEED_DESKTOP_INSTALL=0
    elif dpkg --compare-versions "$CAND_VER" lt "$DESKTOP_BEFORE"; then
      fail_out "apt_source_conflict"
    fi
  fi

  if [ "$NEED_DESKTOP_INSTALL" = "1" ]; then
    DL_TO="$(step_budget 180 35)" || fail_out "upgrade_timeout"
    _dl_rc=0
    (cd "$UP_APT/pkg" && timeout --kill-after=10 "$DL_TO" apt-get "${{APT_BASE_OPTS[@]}}" "${{STAGE1_SRC_OPTS[@]}}" download "claude-desktop=$CAND_VER") >"$UP_RUN/apt-dl.log" 2>&1 || _dl_rc=$?
    if [ "$_dl_rc" -eq 124 ] || [ "$_dl_rc" -eq 137 ]; then
      fail_out "upgrade_timeout"
    elif [ "$_dl_rc" -ne 0 ]; then
      fail_out "desktop_upgrade_failed"
    fi
    DEB_CNT="$(find "$UP_APT/pkg" -maxdepth 1 -type f -name '*.deb' | wc -l | awk '{{print $1}}')"
    [ "$DEB_CNT" = "1" ] || fail_out "desktop_upgrade_failed"
    DEB_FILE="$(find "$UP_APT/pkg" -maxdepth 1 -type f -name '*.deb' | head -n 1)"
    [ -n "$DEB_FILE" ] && [ -f "$DEB_FILE" ] || fail_out "desktop_upgrade_failed"
    ACTUAL_SHA256="$(sha256sum "$DEB_FILE" | awk '{{print $1}}')"
    if [ "$(printf '%s' "$ACTUAL_SHA256" | tr '[:upper:]' '[:lower:]')" != "$(printf '%s' "$CAND_SHA256" | tr '[:upper:]' '[:lower:]')" ]; then
      fail_out "apt_signature_failed"
    fi

    # Stage 1 simulation on verified local .deb (no third-party repos), under budget.
    SIM_OPTS=("${{STAGE1_SRC_OPTS[@]}}")
    SIM1_TO="$(step_budget 60 15)" || fail_out "upgrade_timeout"
    _sim1_rc=0
    timeout --kill-after=10 "$SIM1_TO" apt-get -s "${{APT_BASE_OPTS[@]}}" "${{STAGE1_SRC_OPTS[@]}}" install --no-install-recommends "$DEB_FILE" >"$UP_RUN/apt-sim1.log" 2>&1 || _sim1_rc=$?
    if [ "$_sim1_rc" -eq 124 ] || [ "$_sim1_rc" -eq 137 ]; then
      fail_out "upgrade_timeout"
    fi
    if [ "$_sim1_rc" -ne 0 ]; then
      # Stage 2 controlled fallback: ONLY when Stage 1 failed due to missing Debian dependencies.
      if ! grep -Eqi 'Depends:|unmet dependencies|not going to be installed' "$UP_RUN/apt-sim1.log" 2>/dev/null; then
        fail_out "desktop_upgrade_failed"
      fi
      verify_root_file_if_exists /usr/share/keyrings/debian-archive-keyring.gpg || fail_out "apt_source_conflict"
      [ -s /usr/share/keyrings/debian-archive-keyring.gpg ] || fail_out "apt_source_conflict"
      cat <<DEBSRC > "$UP_APT/sources-deps.d/debian-official.sources" || fail_out "desktop_upgrade_failed"
Types: deb
URIs: https://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
Architectures: $GUEST_ARCH
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: https://deb.debian.org/debian-security
Suites: trixie-security
Components: main
Architectures: $GUEST_ARCH
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
DEBSRC
      cat <<PIN > "$UP_APT/preferences.d/pin-claude" || fail_out "desktop_upgrade_failed"
Package: claude-desktop
Pin: release *
Pin-Priority: -1
PIN
      SIM_OPTS=(-o "Dir::Etc::sourcelist=/dev/null" -o "Dir::Etc::sourceparts=$UP_APT/sources-deps.d")
      S2_TO="$(step_budget 120 35)" || fail_out "upgrade_timeout"
      _s2_rc=0
      timeout --kill-after=10 "$S2_TO" apt-get "${{APT_BASE_OPTS[@]}}" "${{SIM_OPTS[@]}}" update >"$UP_RUN/apt-s2-update.log" 2>&1 || _s2_rc=$?
      if [ "$_s2_rc" -eq 124 ] || [ "$_s2_rc" -eq 137 ]; then
        fail_out "upgrade_timeout"
      elif [ "$_s2_rc" -ne 0 ]; then
        if grep -Eqi 'NO_PUBKEY|BADSIG|EXPKEYSIG|KEYEXPIRED|not signed|signature' "$UP_RUN/apt-s2-update.log" 2>/dev/null; then
          fail_out "apt_signature_failed"
        fi
        fail_out "desktop_upgrade_failed"
      fi
      verify_lists_populated "$UP_APT/lists" || fail_out "desktop_upgrade_failed"
      SIM2_TO="$(step_budget 60 15)" || fail_out "upgrade_timeout"
      _sim2_rc=0
      timeout --kill-after=10 "$SIM2_TO" apt-get -s "${{APT_BASE_OPTS[@]}}" "${{SIM_OPTS[@]}}" install --no-install-recommends "$DEB_FILE" >"$UP_RUN/apt-sim2.log" 2>&1 || _sim2_rc=$?
      if [ "$_sim2_rc" -eq 124 ] || [ "$_sim2_rc" -eq 137 ]; then
        fail_out "upgrade_timeout"
      elif [ "$_sim2_rc" -ne 0 ]; then
        fail_out "desktop_upgrade_failed"
      fi
      SIM_LOG="$UP_RUN/apt-sim2.log"
    else
      SIM_LOG="$UP_RUN/apt-sim1.log"
    fi

    # Reject removals, downgrades, or excessive new dependencies (>32).
    if grep -Eq '^Remv |DOWNGRADED' "$SIM_LOG" 2>/dev/null; then
      fail_out "desktop_upgrade_failed"
    fi
    NEW_INST_CNT="$(grep -Ec '^Inst ' "$SIM_LOG" 2>/dev/null || echo 0)"
    if [ "$NEW_INST_CNT" -gt 33 ]; then
      fail_out "desktop_upgrade_failed"
    fi

    INST_TO="$(step_budget 180 35)" || fail_out "upgrade_timeout"
    INSTALL_RC=0
    timeout --kill-after=10 "$INST_TO" apt-get "${{APT_BASE_OPTS[@]}}" "${{SIM_OPTS[@]}}" install -y --no-install-recommends "$DEB_FILE" >"$UP_RUN/apt-install.log" 2>&1 || INSTALL_RC=$?

    # Unconditional post-install dpkg/apt health verification (CR-H10: capture rc + output under budget).
    _pa_to="$(step_budget 30 5)" || _pa_to=15
    _post_audit_rc=0
    _post_audit="$(timeout --kill-after=10 "$_pa_to" dpkg --audit 2>&1)" || _post_audit_rc=$?
    _pc_to="$(step_budget 30 5)" || _pc_to=15
    _check_rc=0
    timeout --kill-after=10 "$_pc_to" apt-get "${{APT_BASE_OPTS[@]}}" "${{SIM_OPTS[@]}}" check >"$UP_RUN/apt-postcheck.log" 2>&1 || _check_rc=$?
    if [ "$_post_audit_rc" -ne 0 ] || [ -n "$_post_audit" ] || [ "$_check_rc" -ne 0 ]; then
      DESKTOP_STATUS="failed"
      HEALTH_STATUS="broken"
      fail_out "dpkg_broken"
    fi
    if [ "$INSTALL_RC" -eq 124 ] || [ "$INSTALL_RC" -eq 137 ]; then
      DESKTOP_STATUS="failed"
      fail_out "upgrade_timeout"
    elif [ "$INSTALL_RC" -ne 0 ]; then
      DESKTOP_STATUS="failed"
      fail_out "desktop_upgrade_failed"
    fi

    _dq_after="$(dpkg-query -W -f='${{Status}}\\t${{Architecture}}\\t${{Version}}\\n' claude-desktop 2>/dev/null || true)"
    if [ "$_dq_after" != "install ok installed	${{GUEST_ARCH}}	${{CAND_VER}}" ]; then
      DESKTOP_STATUS="failed"
      fail_out "desktop_upgrade_failed"
    fi
    DESKTOP_AFTER="$CAND_VER"
    DESKTOP_STATUS="updated"
  fi
fi

# 4. Unprivileged CLI upgrade as golduser (zero root writes in /home/golduser).
if [ "$TARGET" = "all" ] || [ "$TARGET" = "cli" ]; then
  emit_phase "upgrading_cli"
  check_mihomo_alive
  CLI_OK=0

  if [ "$CLI_BEFORE" != "none" ]; then
    CLI_BIN="$(resolve_verified_cli_bin 2>/dev/null || true)"
    if [ -n "$CLI_BIN" ]; then
      CLI_TO="$(step_budget 120 20)" || fail_out "upgrade_timeout"
      _cli_upd_rc=0
      timeout --kill-after=10 "$CLI_TO" runuser -u golduser -- setsid env -i \
          HOME=/home/golduser USER=golduser LOGNAME=golduser \
          PATH="/usr/local/bin:/usr/bin:/bin" \
          http_proxy="$http_proxy" https_proxy="$https_proxy" \
          HTTP_PROXY="$HTTP_PROXY" HTTPS_PROXY="$HTTPS_PROXY" \
          ALL_PROXY="$ALL_PROXY" NO_PROXY="" no_proxy="" \
          "$CLI_BIN" update </dev/null >"$UP_RUN/cli-update.log" 2>&1 || _cli_upd_rc=$?
      # CR-H12: Timeout MUST fail_out upgrade_timeout immediately (NEVER fall into partial commit!).
      if [ "$_cli_upd_rc" -eq 124 ] || [ "$_cli_upd_rc" -eq 137 ]; then
        CLI_STATUS="failed"
        fail_out "upgrade_timeout"
      elif [ "$_cli_upd_rc" -eq 0 ]; then
        CLI_OK=1
      fi
    fi
  fi

  if [ "$CLI_OK" != "1" ]; then
    FB_TO="$(step_budget 120 20)" || fail_out "upgrade_timeout"
    _fb_rc=0
    timeout --kill-after=10 "$FB_TO" runuser -u golduser -- setsid env -i \
        HOME=/home/golduser USER=golduser LOGNAME=golduser \
        PATH="/usr/local/bin:/usr/bin:/bin" \
        http_proxy="$http_proxy" https_proxy="$https_proxy" \
        HTTP_PROXY="$HTTP_PROXY" HTTPS_PROXY="$HTTPS_PROXY" \
        ALL_PROXY="$ALL_PROXY" NO_PROXY="" no_proxy="" \
        FB_TO="$FB_TO" /bin/bash -c '
          set -e -o pipefail
          cli_tmp="$(/usr/bin/mktemp -d)"
          cleanup_cli_tmp() {{ /bin/rm -rf "$cli_tmp"; }}
          trap cleanup_cli_tmp EXIT
          /usr/bin/curl --disable --fail --silent --show-error --location \
            --proto "=https" --tlsv1.2 --noproxy "" --proxy "$https_proxy" \
            --connect-timeout 20 --max-time "$FB_TO" --retry 2 \
            "https://claude.ai/install.sh" -o "$cli_tmp/install.sh"
          [ -s "$cli_tmp/install.sh" ]
          /bin/bash "$cli_tmp/install.sh"
        ' </dev/null >"$UP_RUN/cli-fallback.log" 2>&1 || _fb_rc=$?
    if [ "$_fb_rc" -eq 124 ] || [ "$_fb_rc" -eq 137 ]; then
      CLI_STATUS="failed"
      fail_out "upgrade_timeout"
    elif [ "$_fb_rc" -eq 0 ]; then
      CLI_OK=1
    fi
  fi

  if [ "$CLI_OK" = "1" ]; then
    _ca=""
    _ca_rc=0
    _ca="$(probe_cli_version)" || _ca_rc=$?
    if [ "$_ca_rc" -eq 124 ]; then
      CLI_STATUS="failed"
      fail_out "upgrade_timeout"
    elif [ "$_ca_rc" -eq 0 ] && [ -n "$_ca" ]; then
      CLI_AFTER="$_ca"
      if [ "$CLI_BEFORE" != "none" ] && [ "$CLI_AFTER" = "$CLI_BEFORE" ]; then
        CLI_STATUS="already_latest"
      else
        CLI_STATUS="updated"
      fi
    else
      CLI_STATUS="failed"
    fi
  else
    CLI_STATUS="failed"
  fi
fi

# 5. Finalize overall status, sync disk, emit unique result, and power off cleanly.
emit_phase "verifying"
if [ "$TARGET" = "desktop" ]; then
  if [ "$DESKTOP_STATUS" = "updated" ]; then
    OVERALL_STATUS="ok"; ERR_CODE="none"
  elif [ "$DESKTOP_STATUS" = "already_latest" ]; then
    OVERALL_STATUS="already_latest"; ERR_CODE="none"
  else
    OVERALL_STATUS="failed"; ERR_CODE="desktop_upgrade_failed"
  fi
elif [ "$TARGET" = "cli" ]; then
  if [ "$CLI_STATUS" = "updated" ]; then
    OVERALL_STATUS="ok"; ERR_CODE="none"
  elif [ "$CLI_STATUS" = "already_latest" ]; then
    OVERALL_STATUS="already_latest"; ERR_CODE="none"
  else
    OVERALL_STATUS="failed"; ERR_CODE="cli_upgrade_failed"
  fi
else
  if [ "$DESKTOP_STATUS" = "failed" ]; then
    OVERALL_STATUS="failed"; ERR_CODE="desktop_upgrade_failed"
  elif [ "$CLI_STATUS" = "failed" ]; then
    OVERALL_STATUS="partial"; ERR_CODE="cli_upgrade_failed"
  elif [ "$DESKTOP_STATUS" = "updated" ] || [ "$CLI_STATUS" = "updated" ]; then
    OVERALL_STATUS="ok"; ERR_CODE="none"
  else
    OVERALL_STATUS="already_latest"; ERR_CODE="none"
  fi
fi

emit_final_result
exit 0
"""
    return script


def build_seed_iso(
    seed_iso: Path,
    *,
    work_root: Path,
    instance_id: str,
    hostname: str,
    boot_script: str,
    timezone: str | None = None,
    script_profile: str = 'gui',
) -> None:
    if script_profile not in _SEED_SCRIPT_PATHS:
        raise ValueError(f'Unsupported script_profile: {script_profile!r}')
    script_path = _SEED_SCRIPT_PATHS[script_profile]
    meta_data = f'instance-id: {instance_id}\nlocal-hostname: {hostname}\n'
    b64 = base64.b64encode(boot_script.encode('utf-8')).decode('ascii')
    tz_line = ''
    if (
        isinstance(timezone, str)
        and timezone
        and '..' not in timezone.split('/')
        and _TZ_RE.fullmatch(timezone)
    ):
        tz_line = f'timezone: {timezone}\n'
    user_data = (
        '#cloud-config\n'
        f'{tz_line}'
        'write_files:\n'
        f'  - path: {script_path}\n'
        "    permissions: '0700'\n"
        '    encoding: b64\n'
        f'    content: {b64}\n'
        'runcmd:\n'
        f'  - [bash, {script_path}]\n'
    )
    if pcompat.IS_WINDOWS or not Path('/usr/bin/hdiutil').is_file():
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
        res = subprocess.run(
            ['/usr/bin/hdiutil', 'makehybrid', '-iso', '-joliet',
             '-default-volume-name', 'cidata', '-o', str(seed_iso), str(tmp)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False,
        )
        if res.returncode != 0:
            raise RuntimeError('Failed to build cloud-init seed ISO')
        os.chmod(seed_iso, 0o600)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _scan_serial_for_share_mount_failures(
    serial_log: Path, offset: int, allowed_names: set[str], existing: list[str],
) -> tuple[int, list[str]]:
    """Incrementally scan serial.log for whitelisted `gold-share-mount-failed: <name>` markers."""
    if not allowed_names or len(existing) >= 16:
        return offset, existing
    try:
        fd = _open_serial_ro(serial_log)
    except OSError:
        return offset, existing
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= offset:
            return offset, existing
        read_start = max(0, offset - 128)
        os.lseek(fd, read_start, os.SEEK_SET)
        chunk = os.read(fd, 65536)
        new_offset = read_start + len(chunk)
    finally:
        os.close(fd)
    text = chunk.decode('utf-8', errors='replace')
    found = list(existing)
    seen = set(found)
    prefix = 'gold-share-mount-failed:'
    for line in text.splitlines():
        idx = line.find(prefix)
        if idx < 0:
            continue
        name = line[idx + len(prefix):].strip()
        if name in allowed_names and name not in seen:
            found.append(name)
            seen.add(name)
            if len(found) >= 16:
                break
    return new_offset, found


def _scan_serial_for_marker(serial_log: Path, offset: int, marker: str) -> tuple[int, bool]:
    """Incrementally scan serial.log for an arbitrary exact substring marker (with overlap)."""
    try:
        fd = _open_serial_ro(serial_log)
    except OSError:
        return offset, False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= offset:
            return offset, False
        overlap = max(len(marker), 64)
        read_start = max(0, offset - overlap)
        os.lseek(fd, read_start, os.SEEK_SET)
        chunk = os.read(fd, 65536)
        new_offset = read_start + len(chunk)
    finally:
        os.close(fd)
    text = chunk.decode('utf-8', errors='replace')
    return new_offset, (marker in text)


def _verify_vm_qcow2_backing_chain(
    disk_path: Path,
    *,
    qemu_img_bin: Path,
    state_dir: Path,
    expected_backing_generation: str | None,
) -> list[dict]:
    """Fail-closed qcow2 backing chain verification before launching Windows QEMU (P2-6).

    - When `expected_backing_generation` is set (overlay VM): asserts chain length == 2,
      backing format == 'qcow2', backing path resolves to the exact pinned
      `golden/releases/<gen>/disk.qcow2`, and base layer has neither backing-filename nor data-file.
    - When `expected_backing_generation` is None (standalone qcow2 VM): asserts chain length == 1
      and no backing-filename / data-file.
    """
    safe_disk = registry.safe_path(disk_path, must_exist=True)
    res = subprocess.run(
        [str(qemu_img_bin), 'info', '--output=json', '--backing-chain', str(safe_disk)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=False,
        env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
    )
    if res.returncode != 0:
        raise LauncherError('unsafe_backing_chain', '无法校验虚拟机 qcow2 磁盘链')
    try:
        chain = json.loads(res.stdout)
    except ValueError:
        raise LauncherError('unsafe_backing_chain', 'qemu-img 磁盘链输出格式无效') from None
    if not isinstance(chain, list) or not chain:
        raise LauncherError('unsafe_backing_chain', '虚拟机 qcow2 磁盘链为空')

    def _has_data_file(layer: dict) -> bool:
        fs = layer.get('format-specific')
        if isinstance(fs, dict):
            data = fs.get('data')
            if isinstance(data, dict) and data.get('data-file'):
                return True
        return False

    if expected_backing_generation is None:
        if len(chain) != 1 or chain[0].get('format') != 'qcow2' or chain[0].get('backing-filename') or _has_data_file(chain[0]):
            raise LauncherError('unsafe_backing_chain', '独立 qcow2 磁盘存在未授权的 backing/data-file 引用')
        return chain

    if len(chain) != 2:
        raise LauncherError('unsafe_backing_chain', f'虚拟机 qcow2 磁盘链长度异常（{len(chain)} != 2）')
    top, base = chain[0], chain[1]
    if top.get('format') != 'qcow2' or base.get('format') != 'qcow2':
        raise LauncherError('unsafe_backing_chain', '虚拟机磁盘链必须全为 qcow2 格式')
    if top.get('backing-filename-format') not in (None, 'qcow2'):
        raise LauncherError('unsafe_backing_chain', '虚拟机磁盘 backing 格式非 qcow2')
    if _has_data_file(top) or _has_data_file(base) or base.get('backing-filename') or base.get('full-backing-filename'):
        raise LauncherError('unsafe_backing_chain', '母镜像基底层存在未授权的外部引用')

    raw_backing = top.get('full-backing-filename') or top.get('backing-filename')
    if not isinstance(raw_backing, str) or not raw_backing:
        raise LauncherError('unsafe_backing_chain', '虚拟机 overlay 缺少 backing 路径')
    expected_base = (artifacts.golden_dir(state_dir) / 'releases' / expected_backing_generation / 'disk.qcow2')
    try:
        actual_resolved = Path(raw_backing).resolve(strict=True)
        expected_resolved = expected_base.resolve(strict=True)
    except OSError:
        raise LauncherError('unsafe_backing_chain', '虚拟机母镜像基底层不存在或不可访问') from None
    same = (
        os.path.normcase(str(actual_resolved)) == os.path.normcase(str(expected_resolved))
        if pcompat.IS_WINDOWS else actual_resolved == expected_resolved
    )
    if not same:
        raise LauncherError('unsafe_backing_chain', '虚拟机 qcow2 backing 路径与已登记母镜像代际不匹配')
    return chain


def _qemu_escape(path: Path) -> str:
    """Escape commas in QEMU QemuOpts file=/path= values."""
    return str(path).replace(',', ',,')


def build_qemu_vm_command(
    *,
    qemu_bin: Path,
    ovmf_code: Path,
    efi_vars: Path,
    disk_path: Path,
    disk_format: str,
    seed_iso: Path,
    secrets_iso: Path | None,
    mac: str,
    cpus: int,
    memory_mib: int,
    relay_port: int,
    qmp_socket: Path | None = None,
    qmp_port: int | None = None,
    serial_log: Path,
    accel: str | None = None,
    cpu: str | None = None,
    start_paused: bool = True,
) -> list[str]:
    """Construct the hardened QEMU command line for a Windows Debian 13 AMD64 VM.

    Uses either a reverse-connect loopback QMP client (`qmp_port`, accepted exclusively from
    the spawned QEMU PID via `QmpReverseServer` — never an unauthenticated QEMU server port)
    or a private AF_UNIX QMP socket (`qmp_socket`), disables HMP monitor (`-monitor none`),
    disables user config (`-no-user-config`), and starts paused (`-S`) until QMP connects and
    issues `cont`.
    """
    if qmp_port is not None:
        qmp_chardev = f'socket,id=qmp0,host=127.0.0.1,port={int(qmp_port)}'
    elif qmp_socket is not None:
        qmp_chardev = f'socket,id=qmp0,path={_qemu_escape(qmp_socket)},server=on,wait=off'
    else:
        raise ValueError('Either qmp_port or qmp_socket is required')
    eff_accel = pcompat.windows_qemu_accel() if accel is None else accel
    eff_cpu = pcompat.windows_qemu_cpu() if cpu is None else cpu
    cmd = [
        str(qemu_bin),
        '-no-user-config',
        '-machine', f'q35,accel={eff_accel}',
        '-cpu', eff_cpu,
        '-smp', str(cpus),
        '-m', str(memory_mib),
        '-nodefaults',
        '-display', 'none',
        '-monitor', 'none',
        '-drive', f'if=pflash,format=raw,readonly=on,file={_qemu_escape(ovmf_code)}',
        '-drive', f'if=pflash,format=raw,file={_qemu_escape(efi_vars)}',
        '-drive', f'if=virtio,format={disk_format},file={_qemu_escape(disk_path)}',
        '-drive', f'id=cd-seed,if=none,media=cdrom,readonly=on,format=raw,file={_qemu_escape(seed_iso)}',
        '-device', 'ide-cd,bus=ide.0,id=dev-seed,drive=cd-seed',
    ]
    if secrets_iso is not None:
        cmd.extend([
            '-drive', f'id=cd-secrets,if=none,media=cdrom,readonly=on,format=raw,file={_qemu_escape(secrets_iso)}',
            '-device', 'ide-cd,bus=ide.1,id=dev-secrets,drive=cd-secrets',
        ])
    cmd.extend([
        '-netdev', f'socket,id=net0,connect=127.0.0.1:{relay_port}',
        '-device', f'virtio-net-pci,netdev=net0,mac={mac}',
        '-device', 'virtio-rng-pci',
        '-chardev', qmp_chardev,
        '-mon', 'chardev=qmp0,mode=control',
        '-serial', f'file:{serial_log}',
    ])
    if start_paused:
        cmd.append('-S')
    return cmd


def _vm_policy(
    guest_mac: str,
    endpoints: Iterable[tuple[str, str, int]] = (),
    *,
    offline: bool,
    host_share_port: int | None = None,
    headless: bool = False,
) -> debian_policy.DebianPacketPolicy:
    """Unified L2/L3/L4 policy factory for Windows QEMU and macOS VZ (desktop and headless)."""
    return debian_policy.DebianPacketPolicy(
        guest_mac,
        endpoints,
        vnc_port=None if headless else GUEST_VNC_PORT,
        offline=offline,
        guest_ip=GUEST_IP,
        gateway_ip=GATEWAY_IP,
        gateway_mac=GATEWAY_MAC,
        host_ip=HOST_IP,
        host_share_port=host_share_port,
    )


def _offline_policy(
    guest_mac: str,
    *,
    host_share_port: int | None = None,
    headless: bool = False,
) -> debian_policy.DebianPacketPolicy:
    """First-class zero-egress Debian policy constructed with no external endpoints."""
    return _vm_policy(guest_mac, (), offline=True, host_share_port=host_share_port, headless=headless)


def _write_status(vdir: Path, payload: dict) -> None:
    registry.write_private(vdir / 'status.json', payload)


def _stop_proc(proc: subprocess.Popen | None, signum: int = signal.SIGTERM, timeout: float = 12.0) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        if pcompat.IS_WINDOWS:
            proc.terminate()
        else:
            proc.send_signal(signum)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    except (ProcessLookupError, OSError):
        pass


def _confirm_child_exited(proc: subprocess.Popen | None, *, timeout: float = 15.0) -> bool:
    """Confirm child process exited (INV-C); return True only when proc.poll() is not None."""
    if proc is None:
        return True
    if proc.poll() is not None:
        return True
    _stop_proc(proc, timeout=timeout)
    deadline = time.monotonic() + 3.0
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    return proc.poll() is not None


def _consume_control_request(
    req_path: Path,
    *,
    expected_vm_id: str,
    expected_run_instance_id: str | None,
) -> bool:
    """Validate and consume a Windows shutdown.request / forcestop.request bound to run_instance_id (CR-M01)."""
    if not req_path.exists():
        return False
    if pcompat.is_reparse_or_symlink(req_path):
        return False
    try:
        raw = req_path.read_text(encoding='utf-8')
    except OSError:
        return False
    try:
        doc = json.loads(raw)
    except ValueError:
        if expected_run_instance_id is None:
            try:
                req_path.unlink(missing_ok=True)
            except OSError:
                pass
            return True
        # Stale/unformatted legacy request cannot terminate a run_instance_id-bound launcher.
        try:
            req_path.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    if not isinstance(doc, dict):
        try:
            req_path.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    if doc.get('vm_id') != expected_vm_id:
        try:
            req_path.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    req_rid = doc.get('run_instance_id')
    if req_rid != expected_run_instance_id:
        # Stale or mismatched run_instance_id (including controller-bound request hitting direct CLI launcher): ignore!
        try:
            req_path.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    try:
        req_path.unlink(missing_ok=True)
    except OSError:
        pass
    return True


def _acquire_launcher_lock_and_claim(
    *,
    vdir: Path,
    vm_id: str,
    run_instance_id: str | None,
    maintenance_mode: str | None,
    upgrade_claude: str | None,
    initial_status: dict,
) -> tuple[int | None, str | None]:
    """Acquire control.lock -> run.lock in canonical order, verify reservation/tx, and claim status.json (CR-H08).

    Returns (lock_fd, error_reason). When lock_fd is None, caller exits cleanly without clobbering state.
    """
    with pcompat.control_lock(vdir, timeout=5.0):
        status_file = vdir / 'status.json'
        cur = None
        if status_file.exists() or pcompat.is_reparse_or_symlink(status_file):
            try:
                cur = registry.read_private(status_file)
            except (ValueError, OSError):
                return None, 'corrupt_status_reservation'
            if cur is not None and not isinstance(cur, dict):
                return None, 'corrupt_status_reservation'

        if run_instance_id is not None:
            if not isinstance(cur, dict):
                return None, 'missing_reservation'
            if cur.get('vm_id') != vm_id:
                return None, 'vm_id_mismatch'
            if cur.get('run_instance_id') != run_instance_id:
                return None, 'reservation_superseded'
            if cur.get('state') != 'starting':
                return None, 'reservation_not_starting'
            if cur.get('maintenance_mode') != maintenance_mode:
                return None, 'reservation_mode_mismatch'
            if maintenance_mode is not None and cur.get('upgrade_target') != upgrade_claude:
                return None, 'reservation_target_mismatch'
        else:
            # Direct CLI launcher invocation must NEVER hijack an active controller reservation!
            if isinstance(cur, dict):
                cur_state = cur.get('state')
                cur_rid = cur.get('run_instance_id')
                started = cur.get('started_unix')
                if cur_state in ('starting', 'running', 'stopping') and (
                    isinstance(cur_rid, str) and cur_rid
                ):
                    if not isinstance(started, (int, float)) or (time.time() - float(started)) < 30.0:
                        return None, 'active_reservation_conflict'
                if cur.get('maintenance_mode') and cur_state in ('starting', 'running', 'stopping'):
                    return None, 'maintenance_active'

        # Fail-closed transaction and live disk-tool check under control.lock BEFORE claiming run.lock.
        try:
            utx.check_no_live_disk_tool(vdir)
        except utx.UpgradeTxError:
            return None, 'disk_tool_active'
        tx_exists, _tx_doc, tx_corrupt = utx.inspect_transaction(vdir)
        if tx_exists or tx_corrupt:
            return None, 'recovery_required'

        lock_fd = _acquire_run_lock(vdir / 'run.lock')
        if lock_fd is None:
            return None, 'already_running'

        _write_status(vdir, initial_status)
        return lock_fd, None


def _verify_launcher_reservation(vdir: Path, run_instance_id: str | None) -> bool:
    """Backward-compatible strict reservation check helper (CR-H08)."""
    with pcompat.control_lock(vdir, timeout=3.0):
        status_file = vdir / 'status.json'
        if not status_file.exists() and not pcompat.is_reparse_or_symlink(status_file):
            return run_instance_id is None
        try:
            cur = registry.read_private(status_file)
        except (ValueError, OSError):
            return False
        if not isinstance(cur, dict):
            return False
        if run_instance_id is not None:
            return (
                cur.get('run_instance_id') == run_instance_id
                and cur.get('state') == 'starting'
            )
        cur_rid = cur.get('run_instance_id')
        started = cur.get('started_unix')
        if isinstance(cur_rid, str) and cur_rid and cur.get('state') in ('starting', 'running', 'stopping'):
            if not isinstance(started, (int, float)) or (time.time() - float(started)) < 30.0:
                return False
    return True


def _run_vm_windows_qemu(
    *,
    state_dir: Path,
    source_dir: Path,
    vm_id: str,
    network_mode: str,
    self_test: bool = False,
    clipboard_enabled: bool | None = None,
    headless: bool = False,
    clipboard_mode: str | None = None,
    upgrade_claude: str | None = None,
    upgrade_timeout: int = UPGRADE_TIMEOUT_DEFAULT,
    run_instance_id: str | None = None,
) -> int:
    maintenance_mode = 'upgrade-claude' if upgrade_claude is not None else None
    launch_mode = 'maintenance_upgrade_claude' if maintenance_mode else ('headless' if headless else 'desktop')
    if launch_mode == 'maintenance_upgrade_claude':
        if upgrade_claude not in utx.VALID_TARGETS:
            raise ValueError(f'Unsupported upgrade_claude target: {upgrade_claude!r}')
        if network_mode != 'protected':
            raise ValueError('Maintenance upgrade requires network_mode=protected')
        if self_test:
            raise ValueError('--upgrade-claude cannot be combined with --self-test')
        if not (UPGRADE_TIMEOUT_MIN <= int(upgrade_timeout) <= UPGRADE_TIMEOUT_MAX):
            raise ValueError(f'upgrade_timeout must be in [{UPGRADE_TIMEOUT_MIN}, {UPGRADE_TIMEOUT_MAX}]')
        headless = True
        clipboard_enabled = False
        clipboard_mode = 'off'

    vdir = dreg.vm_dir(state_dir, vm_id)
    registry.safe_path(vdir, must_exist=True)

    status: dict = {
        'version': 1,
        'vm_id': vm_id,
        'state': 'starting',
        'network_mode': network_mode,
        'network_protected': True,
        'headless': bool(headless),
        'maintenance_mode': maintenance_mode,
        'upgrade_target': upgrade_claude,
        'upgrade_phase': 'preparing_backup' if maintenance_mode else None,
        'can_force_stop': False if maintenance_mode else True,
        'run_instance_id': run_instance_id,
        'launcher_pid': os.getpid(),
        'vm_pid': None,
        'gvproxy_pid': None,
        'vnc_port': None,
        'vnc_ready': False,
        'started_unix': time.time(),
        'active_shares': [],
        'packet_stats': {},
        'exit_code': None,
    }

    lock_fd, lock_err = _acquire_launcher_lock_and_claim(
        vdir=vdir,
        vm_id=vm_id,
        run_instance_id=run_instance_id,
        maintenance_mode=maintenance_mode,
        upgrade_claude=upgrade_claude,
        initial_status=status,
    )
    if lock_fd is None:
        print(f'Debian VM launch refused ({lock_err})', file=sys.stderr, flush=True)
        return 1 if lock_err in ('recovery_required', 'disk_tool_active') else 3

    shutdown_req = vdir / 'shutdown.request'
    forcestop_req = vdir / 'forcestop.request'
    for ctrl in (shutdown_req, forcestop_req):
        # Drop any stale request from earlier instances without touching a valid request for this instance.
        if ctrl.exists() and not pcompat.is_reparse_or_symlink(ctrl):
            try:
                doc = json.loads(ctrl.read_text(encoding='utf-8'))
                if isinstance(doc, dict) and run_instance_id is not None and doc.get('run_instance_id') == run_instance_id:
                    continue
            except Exception:
                pass
            try:
                ctrl.unlink()
            except FileNotFoundError:
                pass

    policy: debian_policy.DebianPacketPolicy | None = None
    backend: subprocess.Popen | None = None
    child: subprocess.Popen | None = None
    job_obj = pcompat.WindowsJobObject()
    relay: qemu_net_relay.QemuPacketRelay | None = None
    qmp_srv: qemu_net_relay.QmpReverseServer | None = None
    qmp: qemu_net_relay.QmpClient | None = None
    share_server: win_share_server.LoopbackShareServer | None = None
    backend_log = None
    run_dir: Path | None = None
    secrets_iso: Path | None = None
    probe_stop = threading.Event()
    user_force_stop = False
    stop_for_timeout = False
    graceful_requested = False
    upgrade_tx: dict | None = None
    upgrade_parser: utx.UpgradeSerialParser | None = None
    upgrade_finalized = False
    upgrade_timed_out = False
    boot_timed_out = False
    shutdown_timed_out = False
    qimg_bin: Path | None = None
    disk_path: Path | None = None
    backing_gen: str | None = None
    verify_chain_fn = None
    serial_log_id: dict | None = None

    def _on_tx_phase_change(phase: str) -> None:
        status['can_force_stop'] = False
        status['upgrade_phase'] = phase
        _write_status(vdir, status)

    try:
        # Direct-launcher transaction gate (INV-B / T-23): refuse normal or new maintenance starts if tx unresolved!
        tx_exists, _tx_doc, tx_corrupt = utx.inspect_transaction(vdir)
        if tx_exists or tx_corrupt:
            raise LauncherError('recovery_required', '检测到上次 Claude 升级未完成，请先执行恢复操作')

        config = registry.read_private(vdir / 'config.json')
        if not isinstance(config, dict) or config.get('vm_id') != vm_id:
            raise RuntimeError('Invalid Debian VM config.json')

        tcg_dev = pcompat.windows_tcg_dev_enabled()
        if pcompat.IS_WINDOWS and not tcg_dev and not pcompat.check_whpx_available():
            raise RuntimeError('Windows Hypervisor Platform (WHPX) is not enabled')

        qemu_bin = artifacts.locate_qemu_binary(state_dir, source_dir=source_dir)
        ovmf = artifacts.locate_ovmf_firmware(state_dir, source_dir=source_dir)
        if qemu_bin is None or ovmf is None:
            raise RuntimeError('QEMU or OVMF UEFI firmware missing')
        ovmf_code, _ovmf_vars_tpl = ovmf
        gvproxy_bin = artifacts.ensure_debian_gvproxy(state_dir, allow_download=False, source_dir=source_dir)

        mac = str(config['mac'])
        vnc_port = int(config['vnc_port'])
        cpus = int(config['cpus'])
        memory_mib = int(config['memory_gib']) * 1024
        disk_path = dreg.vm_disk_path(state_dir, vm_id, config)
        disk_format = 'qcow2' if disk_path.suffix.lower() == '.qcow2' else 'raw'
        backing_gen = str(config['backing_generation']) if config.get('backing_generation') else None

        def _verify_chain() -> object:
            assert qimg_bin is not None and disk_path is not None
            return _verify_vm_qcow2_backing_chain(
                disk_path,
                qemu_img_bin=qimg_bin,
                state_dir=state_dir,
                expected_backing_generation=backing_gen,
            )

        verify_chain_fn = _verify_chain if disk_format == 'qcow2' else None

        if disk_format == 'qcow2':
            qimg_bin = artifacts.locate_qemu_img_binary(state_dir, source_dir=source_dir)
            if qimg_bin is None:
                raise LauncherError('qemu_missing', '缺少 qemu-img，无法校验虚拟机磁盘 backing 链')
            _verify_chain()

        # P0-01 / INV-A: Create & verify pre-upgrade snapshot BEFORE starting any guest!
        if launch_mode == 'maintenance_upgrade_claude':
            assert upgrade_claude is not None
            try:
                upgrade_tx = utx.create_verified_backup(
                    vdir=vdir,
                    vm_id=vm_id,
                    disk_path=disk_path,
                    disk_format=disk_format,
                    target=upgrade_claude,
                    backing_generation=backing_gen,
                    qemu_img_bin=qimg_bin,
                    verify_backing_chain_fn=_verify_chain if disk_format == 'qcow2' else None,
                    is_windows=True,
                )
            except utx.UpgradeTxError as exc:
                raise LauncherError(exc.code, str(exc)) from None
            status['upgrade_phase'] = 'booting'
            _write_status(vdir, status)

        status['vnc_port'] = None if headless else vnc_port
        vnc_password = None if headless else dreg.read_vnc_password(state_dir, vm_id)

        # P0-05 / INV-I: Maintenance mode NEVER reads shares or creates LoopbackShareServer!
        enabled_shares: list[dict] = []
        share_port: int | None = None
        if launch_mode != 'maintenance_upgrade_claude':
            configured_shares = dreg.read_debian_shares(state_dir, vm_id)
            enabled_shares = [s for s in configured_shares if s.get('enabled', True)]
            if enabled_shares:
                share_server = win_share_server.LoopbackShareServer(enabled_shares)
                share_server.start()
                share_port = share_server.port

        if network_mode == 'protected':
            bundle = dreg.read_vpn_bundle(state_dir, vm_id)
            if bundle is None:
                raise RuntimeError('Protected mode requires validated atomic vpn-bundle.json')
            endpoints = [tuple(ep) for ep in bundle['endpoints']]
            mihomo_cfg = bundle['mihomo_config']
            policy = _vm_policy(
                mac,
                endpoints,
                offline=False,
                host_share_port=share_port,
                headless=headless,
            )
            mihomo_bin = artifacts.ensure_mihomo_linux(state_dir, allow_download=False, arch='amd64')
        elif network_mode == 'offline':
            mihomo_cfg = None
            mihomo_bin = None
            policy = _offline_policy(mac, host_share_port=share_port, headless=headless)
        else:
            raise RuntimeError('Unsupported network mode: ' + network_mode)

        work_base = artifacts.tmp_root(state_dir)
        _cleanup_stale_run_dirs(work_base, vm_id)
        run_dir = Path(tempfile.mkdtemp(prefix=f'run-{vm_id[:8]}-', dir=str(work_base))).resolve(strict=True)
        pcompat.harden_private_path(run_dir, is_dir=True)

        eff_mode = _resolve_launch_clipboard_mode(config, clipboard_enabled, clipboard_mode)
        _apply_clipboard_status(status, eff_mode, headless=headless)
        _record_started_build(state_dir, config)
        status['active_shares'] = enabled_shares
        status['packet_stats'] = policy.snapshot()
        _write_status(vdir, status)

        guest_mounts = [(f'gvm-s{idx}', sh['name'], bool(sh['read_only'])) for idx, sh in enumerate(enabled_shares)]
        secret_files: dict[str, bytes] = {}
        if not headless and vnc_password is not None:
            secret_files['vnc-pass'] = (vnc_password + '\n').encode('utf-8')
        if network_mode == 'protected':
            assert mihomo_bin is not None and mihomo_cfg is not None
            secret_files['mihomo'] = mihomo_bin.read_bytes()
            secret_files['config.yaml'] = (
                json.dumps(mihomo_cfg, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n'
            ).encode('utf-8')
        if share_server is not None:
            secret_files['dav-secret'] = (share_server.password + '\n').encode('utf-8')

        secrets_nonce = secrets.token_hex(16)
        ready_nonce = secrets.token_hex(16)
        has_secrets_media = bool(secret_files)
        secrets_iso: Path | None = None
        if has_secrets_media:
            secrets_iso = run_dir / 'secrets.iso'
            iso9660_builder.write_iso_file(secrets_iso, 'GVMSECRETS', secret_files)

        host_tz = _detect_host_timezone() if network_mode == 'offline' else None
        seed_iso = run_dir / 'seed.iso'
        upgrade_nonce = secrets.token_hex(16) if launch_mode == 'maintenance_upgrade_claude' else ''
        if launch_mode == 'maintenance_upgrade_claude':
            assert upgrade_claude is not None
            guest_budget = max(60, int(upgrade_timeout) - int(UPGRADE_BOOT_TIMEOUT) - int(UPGRADE_SHUTDOWN_TIMEOUT))
            inst_id = f'gold-deb-upg-{vm_id[:8]}-{int(time.time())}-{upgrade_nonce[:6]}'
            boot_script = _build_claude_upgrade_boot_script(
                target=upgrade_claude,
                share_transport='qemu-iso-davfs',
                secrets_nonce=secrets_nonce,
                upgrade_nonce=upgrade_nonce,
                guest_arch='amd64',
                guest_budget_seconds=guest_budget,
                instance_id=inst_id,
            )
            build_seed_iso(
                seed_iso,
                work_root=run_dir,
                instance_id=inst_id,
                hostname=f'gold-{vm_id[:8]}',
                boot_script=boot_script,
                timezone=None,
                script_profile='upgrade_claude',
            )
            upgrade_parser = utx.UpgradeSerialParser(upgrade_nonce, upgrade_claude, is_windows=True)
        else:
            boot_script = _build_guest_boot_script(
                network_mode=network_mode,
                share_mounts=guest_mounts,
                host_timezone=host_tz,
                host_utc_epoch=int(time.time()),
                clipboard_mode=('off' if headless else eff_mode),
                share_transport='qemu-iso-davfs',
                share_port=share_port,
                secrets_nonce=secrets_nonce,
                ready_nonce=ready_nonce,
                headless=headless,
            )
            build_seed_iso(
                seed_iso,
                work_root=run_dir,
                instance_id=f'gold-deb-{vm_id[:8]}-{int(time.time())}',
                hostname=f'gold-{vm_id[:8]}',
                boot_script=boot_script,
                timezone=host_tz,
                script_profile='gui',
            )

        gv_port = qemu_net_relay.reserve_loopback_port()
        qmp_srv = qemu_net_relay.QmpReverseServer(
            timeout=5.0,
            peer_pid_lookup_fn=pcompat.lookup_loopback_peer_pid if pcompat.IS_WINDOWS else None,
        )
        serial_log = vdir / 'serial.log'
        # CR-M09: Pre-create serial.log with strict Protected DACL / no-reparse / nlink==1 and bind FileID.
        serial_log_id = pcompat.prepare_private_serial_log(serial_log)
        if upgrade_parser is not None:
            upgrade_parser.expected_file_id = serial_log_id
            if isinstance(serial_log_id, dict) and serial_log_id.get('file_id'):
                upgrade_parser.win_file_id = list(serial_log_id['file_id'])

        gv_cfg = run_dir / 'gv.yaml'
        forwards_block = (
            ''
            if headless
            else '  forwards:\n' f'    "127.0.0.1:{vnc_port}": "{GUEST_IP}:{GUEST_VNC_PORT}"\n'
        )
        gv_cfg.write_text(
            'stack:\n'
            '  subnet: "192.168.127.0/24"\n'
            f'  gatewayIP: "{GATEWAY_IP}"\n'
            f'  deviceIP: "{GUEST_IP}"\n'
            f'  hostIP: "{HOST_IP}"\n'
            f'  gatewayMacAddress: "{GATEWAY_MAC}"\n'
            '  dhcpStaticLeases:\n'
            f'    "{GUEST_IP}": "{mac}"\n'
            + forwards_block,
            encoding='utf-8',
        )

        # Note: Do NOT expose gvproxy services API on loopback TCP (prevents dynamic port-forward abuse).
        backend_log = (run_dir / 'gvproxy.log').open('wb')
        backend = pcompat.popen_in_job(
            [str(gvproxy_bin), '--config', str(gv_cfg),
             '--listen-qemu', f'tcp://127.0.0.1:{gv_port}',
             '--mtu', '1500'],
            job_obj,
            stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT,
            env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
        )

        relay = qemu_net_relay.QemuPacketRelay(
            gvproxy_port=gv_port,
            policy=policy,
            expected_peer_pid_fn=lambda: child.pid if child is not None else None,
            peer_pid_lookup_fn=pcompat.lookup_loopback_peer_pid if pcompat.IS_WINDOWS else None,
        )
        relay.connect_backend(timeout=15.0, expected_backend_pid=backend.pid)

        cmd = build_qemu_vm_command(
            qemu_bin=qemu_bin,
            ovmf_code=ovmf_code,
            efi_vars=vdir / 'efi-vars.bin',
            disk_path=disk_path,
            disk_format=disk_format,
            seed_iso=seed_iso,
            secrets_iso=secrets_iso,
            mac=mac,
            cpus=cpus,
            memory_mib=memory_mib,
            relay_port=relay.listen_port,
            qmp_port=qmp_srv.listen_port,
            serial_log=serial_log,
            accel=pcompat.windows_qemu_accel(),
            cpu=pcompat.windows_qemu_cpu(),
            start_paused=True,
        )
        if launch_mode == 'maintenance_upgrade_claude' and upgrade_tx is not None:
            upgrade_tx = utx.mark_guest_running(vdir, upgrade_tx)

        # CR-H12: Anchor absolute maintenance deadline BEFORE spawning QEMU!
        t_start = time.monotonic()
        child = pcompat.popen_in_job(
            cmd,
            job_obj,
            stdin=subprocess.DEVNULL, cwd=str(qemu_bin.parent),
            env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
        )
        status.update(state='starting', vm_pid=child.pid, gvproxy_pid=backend.pid)
        if launch_mode == 'maintenance_upgrade_claude':
            status['can_force_stop'] = True
        _write_status(vdir, status)

        qmp = qmp_srv.accept_client(expected_pid=child.pid, deadline_seconds=15.0)
        if not pcompat.verify_private_serial_log(serial_log, serial_log_id):
            raise LauncherError('serial_protocol_error', '串口日志文件安全属性或 FileID 校验未通过')
        qmp.cont()
        status['state'] = 'running'
        _write_status(vdir, status)

        vnc_banner: list[str] = []

        def _probe_loop() -> None:
            while not probe_stop.is_set() and not vnc_banner:
                banner = _probe_rfb(vnc_port, timeout=0.8)
                if banner:
                    vnc_banner.append(banner)
                    return
                probe_stop.wait(0.8)

        if not headless:
            threading.Thread(target=_probe_loop, daemon=True).start()

        last_status_flush = time.monotonic()
        sent_acpi = False
        ejected_secrets = not has_secrets_media
        eject_attempts = 0
        saw_secrets_receipt = False
        secrets_marker = f'GVM_SECRETS_CONSUMED={secrets_nonce}'
        ready_marker = f'GVM_HEADLESS_READY={ready_nonce}'
        headless_ready = False
        status['headless_ready'] = False
        ready_scan_offset = 0
        receipt_warning_recorded = False
        mihomo_scan_offset = 0
        clip_unenforced_offset = 0
        clip_enforced_offset = 0
        clip_h2g_offset = 0
        share_fail_offset = 0
        allowed_share_names = {str(s['name']).replace('/', '_') for s in enabled_shares}
        result_received_at: float | None = None

        def _eject_and_wipe_secrets() -> None:
            nonlocal ejected_secrets, eject_attempts
            if ejected_secrets:
                return
            eject_attempts += 1
            if not has_secrets_media:
                ejected_secrets = True
                return
            eject_ok = False
            try:
                assert qmp is not None
                qmp.eject_device('dev-secrets', force=True)
                eject_ok = True
            except Exception as exc:
                status['secrets_wipe_warning'] = f'eject_failed:{type(exc).__name__}'
            unlink_ok = True
            if secrets_iso is not None and secrets_iso.exists():
                unlink_ok = _secure_unlink(secrets_iso, retries=6, retry_delay=0.15)
                if not unlink_ok:
                    status['secrets_wipe_warning'] = 'secrets_iso_pending_cleanup'
            if eject_ok and unlink_ok:
                ejected_secrets = True
                status.pop('secrets_wipe_warning', None)

        acpi_tracker = _AcpiShutdownTracker()
        secrets_scan_offset = 0
        last_serial_scan = 0.0
        while child.poll() is None and not user_force_stop and not stop_for_timeout:
            now = time.monotonic()
            if qmp is not None:
                qmp.drain_events()

            if _consume_control_request(
                forcestop_req,
                expected_vm_id=vm_id,
                expected_run_instance_id=run_instance_id,
            ):
                user_force_stop = True
                break

            if launch_mode != 'maintenance_upgrade_claude' and not graceful_requested and _consume_control_request(
                shutdown_req,
                expected_vm_id=vm_id,
                expected_run_instance_id=run_instance_id,
            ):
                graceful_requested = True

            if launch_mode == 'maintenance_upgrade_claude' and upgrade_parser is not None:
                if not upgrade_parser.saw_any_protocol_line and (now - t_start) > UPGRADE_BOOT_TIMEOUT:
                    boot_timed_out = True
                    stop_for_timeout = True
                    break
                # CR-H12: Total absolute deadline stays enforced even after result_received_at!
                if (now - t_start) > float(upgrade_timeout):
                    upgrade_timed_out = True
                    stop_for_timeout = True
                    break
                if result_received_at is not None:
                    elapsed_post = now - result_received_at
                    if elapsed_post >= UPGRADE_SHUTDOWN_GRACE and not graceful_requested:
                        graceful_requested = True
                    if elapsed_post >= UPGRADE_SHUTDOWN_TIMEOUT:
                        shutdown_timed_out = True
                        stop_for_timeout = True
                        break

            if acpi_tracker.step(
                graceful_requested=graceful_requested,
                vm_ready=True,
                child_alive=child.poll() is None,
                now=now,
            ):
                sent_acpi = True
                try:
                    qmp.system_powerdown()
                except Exception:
                    pass
                status['state'] = 'stopping'
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now

            if (now - last_serial_scan) >= 0.5 and serial_log.is_file():
                last_serial_scan = now
                try:
                    if serial_log.stat().st_size > 64 * 1024 * 1024:
                        raise LauncherError('serial_flood', '客机串口日志超过 64 MiB 安全上限，已强制终止虚拟机')
                except OSError:
                    pass
                if network_mode == 'protected' and not status.get('mihomo_error'):
                    mihomo_scan_offset, mihomo_err = _scan_serial_for_mihomo_failure(serial_log, mihomo_scan_offset)
                    if mihomo_err:
                        status['mihomo_failed'] = True
                        status['mihomo_error'] = mihomo_err
                        _write_status(vdir, status)
                if not headless and eff_mode == 'host_to_guest' and status.get('clipboard_guest_enforced') is not False:
                    clip_h2g_offset, h2g_ok, h2g_un = _scan_serial_for_clipboard_h2g(serial_log, clip_h2g_offset)
                    if h2g_un:
                        status['clipboard_guest_enforced'] = False
                        _write_status(vdir, status)
                    elif h2g_ok and status.get('clipboard_guest_enforced') is None:
                        status['clipboard_guest_enforced'] = True
                        _write_status(vdir, status)
                if not headless and eff_mode == 'off':
                    if status.get('clipboard_guest_enforced') is not False:
                        clip_unenforced_offset, saw_un = _scan_serial_for_clipboard_unenforced(serial_log, clip_unenforced_offset)
                        if saw_un:
                            status['clipboard_guest_enforced'] = False
                            _write_status(vdir, status)
                    if status.get('clipboard_guest_enforced') is None:
                        clip_enforced_offset, saw_en = _scan_serial_for_clipboard_enforced(serial_log, clip_enforced_offset)
                        if saw_en:
                            status['clipboard_guest_enforced'] = True
                            _write_status(vdir, status)
                if allowed_share_names:
                    prev_fails = list(status.get('share_mount_failures') or [])
                    share_fail_offset, cur_fails = _scan_serial_for_share_mount_failures(
                        serial_log, share_fail_offset, allowed_share_names, prev_fails,
                    )
                    if cur_fails != prev_fails:
                        status['share_mount_failures'] = cur_fails
                        _write_status(vdir, status)
                if not ejected_secrets:
                    if not saw_secrets_receipt:
                        secrets_scan_offset, saw_secrets = _scan_serial_for_marker(serial_log, secrets_scan_offset, secrets_marker)
                        if saw_secrets:
                            saw_secrets_receipt = True
                    if saw_secrets_receipt and eject_attempts < 5:
                        _eject_and_wipe_secrets()
                        _write_status(vdir, status)
                if launch_mode == 'maintenance_upgrade_claude' and upgrade_parser is not None:
                    if upgrade_parser.poll_file(serial_log):
                        if upgrade_parser.current_phase:
                            status['upgrade_phase'] = upgrade_parser.current_phase
                        if upgrade_parser.result is not None and result_received_at is None:
                            result_received_at = now
                        _write_status(vdir, status)
                if launch_mode == 'headless' and not headless_ready:
                    next_ready_offset, saw_ready = _scan_serial_for_marker(serial_log, ready_scan_offset, ready_marker)
                    if saw_ready and ejected_secrets:
                        ready_scan_offset = next_ready_offset
                        headless_ready = True
                        status['headless_ready'] = True
                        status['state'] = 'running'
                        _write_status(vdir, status)
                        if self_test and not sent_acpi:
                            graceful_requested = True
                    elif not saw_ready:
                        ready_scan_offset = next_ready_offset

            if has_secrets_media and not ejected_secrets and not receipt_warning_recorded and (now - t_start > 120.0):
                receipt_warning_recorded = True
                status['secrets_wipe_warning'] = 'consumption_receipt_missing'
                _write_status(vdir, status)

            if not headless and not status['vnc_ready'] and vnc_banner:
                listener_state = _check_gvproxy_vnc_listener(backend.pid, vnc_port)
                if listener_state == 'in_use_by_other':
                    raise LauncherError('vnc_port_hijacked', f'本地 VNC 端口 127.0.0.1:{vnc_port} 被非本机 gvproxy 进程占用或绑定到非回环地址')
                if listener_state == 'owned':
                    status['vnc_ready'] = True
                    status['packet_stats'] = policy.snapshot()
                    _eject_and_wipe_secrets()
                    _write_status(vdir, status)
                    last_status_flush = now
                    if self_test and not sent_acpi:
                        graceful_requested = True

            if self_test and not (headless_ready if headless else status['vnc_ready']) and now - t_start > 90.0:
                raise RuntimeError(
                    'Self-test timeout waiting for headless VM ready marker'
                    if headless
                    else 'Self-test timeout waiting for VNC RFB banner'
                )
            if self_test and sent_acpi and now - t_start > 130.0:
                raise RuntimeError('Self-test timeout waiting for graceful ACPI poweroff')

            if now - last_status_flush >= 3.0:
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now

            relay.step(timeout=0.05)

            if (
                relay.vm_closed
                and not graceful_requested
                and relay.vm_closed_at is not None
                and (time.monotonic() - relay.vm_closed_at) > 15.0
                and child.poll() is None
            ):
                raise RuntimeError('VM network peer closed unexpectedly while VM is still running')

        if (user_force_stop or stop_for_timeout) and child.poll() is None:
            try:
                if qmp is not None:
                    qmp.quit()
            except Exception:
                pass
            _stop_proc(child, timeout=8.0)

        child_exited = _confirm_child_exited(child, timeout=15.0)
        # CR-M05: Drain QMP events AFTER confirming child exit to capture late SHUTDOWN events until EOF!
        qmp_drain_ok = True
        if qmp is not None:
            qmp_drain_ok = qmp.drain_events_until_eof(timeout_sec=1.5)
        rc = child.poll()
        status['exit_code'] = rc

        if launch_mode == 'maintenance_upgrade_claude' and upgrade_tx is not None and upgrade_parser is not None:
            status['can_force_stop'] = False
            _write_status(vdir, status)
            # CR-H02: Deterministically drain serial_log all the way to EOF (never single-batch poll_file)!
            serial_drained = bool(child_exited and upgrade_parser.drain_to_eof(serial_log))
            clean_shutdown = bool(
                rc == 0
                and qmp is not None
                and qmp_drain_ok
                and qmp.saw_guest_shutdown
                and not user_force_stop
                and not stop_for_timeout
                and not shutdown_timed_out
            )
            summary, cleared = utx.finalize_upgrade_transaction(
                vdir=vdir,
                tx=upgrade_tx,
                disk_path=disk_path,
                child_exited=child_exited,
                parsed_result=upgrade_parser.result,
                child_exit_code=rc,
                clean_shutdown_confirmed=clean_shutdown,
                serial_drain_completed=serial_drained,
                force_stop=user_force_stop,
                upgrade_timeout=upgrade_timed_out,
                boot_timeout=boot_timed_out,
                shutdown_timeout=shutdown_timed_out,
                backend_error=None,
                serial_error=upgrade_parser.protocol_error,
                qemu_img_bin=qimg_bin,
                verify_backing_chain_fn=verify_chain_fn,
                is_windows=True,
                on_phase_change=_on_tx_phase_change,
            )
            upgrade_finalized = True
            status['upgrade_phase'] = 'done' if summary['overall_status'] in ('ok', 'already_latest', 'partial') else ('recovery_required' if not cleared else 'failed')
            status['state'] = 'stopped'
            return 0 if summary['overall_status'] in ('ok', 'already_latest', 'partial') else 1

        if not user_force_stop and not stop_for_timeout and rc not in (0, None):
            status['state'] = 'failed'
            status['error_type'] = f'vm_exit_{rc}'
            return 1
        status['state'] = 'stopped'
        return 0
    except Exception as exc:
        if launch_mode == 'maintenance_upgrade_claude' and upgrade_tx is not None and not upgrade_finalized:
            status['can_force_stop'] = False
            _write_status(vdir, status)
            child_exited = _confirm_child_exited(child, timeout=15.0)
            try:
                assert disk_path is not None
                # CR-H01 & CR-H05: Re-read on-disk tx (never reverse persisted commit) & ALWAYS pass verify_chain_fn!
                utx.finalize_after_exception(
                    vdir=vdir,
                    vm_id=vm_id,
                    disk_path=disk_path,
                    child_exited=child_exited,
                    qemu_img_bin=qimg_bin,
                    verify_backing_chain_fn=verify_chain_fn,
                    is_windows=True,
                    on_phase_change=_on_tx_phase_change,
                )
            except Exception:
                pass
        status['state'] = 'failed-closed'
        status['error_type'] = getattr(exc, 'error_type', type(exc).__name__)
        print(f'[debian_launcher] Failed closed ({status["error_type"]}): {exc}', file=sys.stderr, flush=True)
        return 1
    finally:
        probe_stop.set()
        if qmp is not None:
            qmp.close()
        if qmp_srv is not None:
            qmp_srv.close()
        if relay is not None:
            relay.close()
        if child is not None and child.poll() is None:
            _stop_proc(child, timeout=10.0)
        _stop_proc(backend, timeout=5.0)
        job_obj.terminate_all()
        job_obj.close()
        if share_server is not None:
            try:
                share_server.stop()
            except Exception:
                pass
        if backend_log is not None:
            backend_log.close()
        for ctrl in (shutdown_req, forcestop_req):
            try:
                ctrl.unlink()
            except FileNotFoundError:
                pass
        if secrets_iso is not None and secrets_iso.exists():
            if _secure_unlink(secrets_iso, retries=6, retry_delay=0.15):
                status.pop('secrets_wipe_warning', None)
        if run_dir is not None:
            shutil.rmtree(run_dir, ignore_errors=True)
        status['ended_unix'] = time.time()
        if policy is not None:
            status['packet_stats'] = policy.snapshot()
        try:
            _write_status(vdir, status)
        finally:
            try:
                pcompat.unlock_fd(lock_fd)
            except OSError:
                pass
            os.close(lock_fd)


def run_vm(
    *,
    state_dir: Path,
    source_dir: Path,
    vm_id: str,
    network_mode: str,
    self_test: bool = False,
    clipboard_enabled: bool | None = None,
    headless: bool = False,
    clipboard_mode: str | None = None,
    upgrade_claude: str | None = None,
    upgrade_timeout: int = UPGRADE_TIMEOUT_DEFAULT,
    run_instance_id: str | None = None,
) -> int:
    if pcompat.IS_WINDOWS:
        return _run_vm_windows_qemu(
            state_dir=state_dir,
            source_dir=source_dir,
            vm_id=vm_id,
            network_mode=network_mode,
            self_test=self_test,
            clipboard_enabled=clipboard_enabled,
            headless=headless,
            clipboard_mode=clipboard_mode,
            upgrade_claude=upgrade_claude,
            upgrade_timeout=upgrade_timeout,
            run_instance_id=run_instance_id,
        )
    maintenance_mode = 'upgrade-claude' if upgrade_claude is not None else None
    launch_mode = 'maintenance_upgrade_claude' if maintenance_mode else ('headless' if headless else 'desktop')
    if launch_mode == 'maintenance_upgrade_claude':
        if upgrade_claude not in utx.VALID_TARGETS:
            raise ValueError(f'Unsupported upgrade_claude target: {upgrade_claude!r}')
        if network_mode != 'protected':
            raise ValueError('Maintenance upgrade requires network_mode=protected')
        if self_test:
            raise ValueError('--upgrade-claude cannot be combined with --self-test')
        if not (UPGRADE_TIMEOUT_MIN <= int(upgrade_timeout) <= UPGRADE_TIMEOUT_MAX):
            raise ValueError(f'upgrade_timeout must be in [{UPGRADE_TIMEOUT_MIN}, {UPGRADE_TIMEOUT_MAX}]')
        headless = True
        clipboard_enabled = False
        clipboard_mode = 'off'

    os.umask(0o077)
    vdir = dreg.vm_dir(state_dir, vm_id)
    registry.safe_path(vdir, must_exist=True)

    status: dict = {
        'version': 1,
        'vm_id': vm_id,
        'state': 'starting',
        'network_mode': network_mode,
        'network_protected': True,
        'headless': bool(headless),
        'maintenance_mode': maintenance_mode,
        'upgrade_target': upgrade_claude,
        'upgrade_phase': 'preparing_backup' if maintenance_mode else None,
        'can_force_stop': False if maintenance_mode else True,
        'run_instance_id': run_instance_id,
        'launcher_pid': os.getpid(),
        'vm_pid': None,
        'gvproxy_pid': None,
        'gvproxy_config': None,
        'vnc_port': None,
        'vnc_ready': False,
        'started_unix': time.time(),
        'active_shares': [],
        'packet_stats': {},
        'exit_code': None,
    }

    # CR-H08: Canonical control.lock -> run.lock order with strict reservation + tx check + status claim!
    lock_fd, lock_err = _acquire_launcher_lock_and_claim(
        vdir=vdir,
        vm_id=vm_id,
        run_instance_id=run_instance_id,
        maintenance_mode=maintenance_mode,
        upgrade_claude=upgrade_claude,
        initial_status=status,
    )
    if lock_fd is None:
        print(f'Debian VM launch refused ({lock_err})', file=sys.stderr, flush=True)
        return 1 if lock_err in ('recovery_required', 'disk_tool_active') else 3

    user_force_stop = False
    stop_for_timeout = False
    graceful_requested = False
    user_requested_stop = False
    prev_sigterm = prev_sigint = prev_sigusr2 = None
    installed_signals = False

    def _on_signal(signum: int, _frame: object) -> None:
        nonlocal user_force_stop, graceful_requested, user_requested_stop
        if signum == signal.SIGUSR2:
            if launch_mode != 'maintenance_upgrade_claude':
                graceful_requested = True
                user_requested_stop = True
        else:
            user_force_stop = True
            user_requested_stop = True

    # NEW-L-3: Register signal handlers IMMEDIATELY after acquiring run.lock (before ensure_helper_binary).
    if threading.current_thread() is threading.main_thread():
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        prev_sigint = signal.getsignal(signal.SIGINT)
        prev_sigusr2 = signal.getsignal(signal.SIGUSR2)
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGUSR2, _on_signal)
        installed_signals = True

    def _on_tx_phase_change(phase: str) -> None:
        status['can_force_stop'] = False
        status['upgrade_phase'] = phase
        _write_status(vdir, status)

    policy: debian_policy.DebianPacketPolicy | None = None
    backend: subprocess.Popen | None = None
    child: subprocess.Popen | None = None
    host_sock = vm_sock = backend_sock = None
    backend_log = None
    run_dir: Path | None = None
    run_dir_lock_fd: int | None = None
    sock_dir: Path | None = None
    sel = selectors.DefaultSelector()
    probe_stop = threading.Event()
    vnc_verified = threading.Event()
    vnc_pass_file: Path | None = None
    vpn_config_file: Path | None = None
    upgrade_tx: dict | None = None
    upgrade_parser: utx.UpgradeSerialParser | None = None
    upgrade_finalized = False
    upgrade_timed_out = False
    boot_timed_out = False
    shutdown_timed_out = False
    disk_path = vdir / 'disk.raw'

    try:
        # Direct-launcher transaction gate (INV-B / T-23): refuse normal or new maintenance starts if tx unresolved!
        tx_exists, _tx_doc, tx_corrupt = utx.inspect_transaction(vdir)
        if tx_exists or tx_corrupt:
            raise LauncherError('recovery_required', '检测到上次 Claude 升级未完成，请先执行恢复操作')

        # M-3: Sweep unlocked stale run-<vm_id[:8]>-* directories for this VM after holding run.lock.
        work_base = artifacts.tmp_root(state_dir)
        _cleanup_stale_run_dirs(work_base, vm_id)

        if user_force_stop or graceful_requested:
            status['state'] = 'stopped'
            return 0

        config = registry.read_private(vdir / 'config.json')
        if not isinstance(config, dict) or config.get('vm_id') != vm_id:
            raise RuntimeError('Invalid Debian VM config.json')

        # P0-01 / INV-A: Create & verify APFS CoW backup BEFORE starting guest!
        if launch_mode == 'maintenance_upgrade_claude':
            assert upgrade_claude is not None
            try:
                upgrade_tx = utx.create_verified_backup(
                    vdir=vdir,
                    vm_id=vm_id,
                    disk_path=disk_path,
                    disk_format='raw',
                    target=upgrade_claude,
                    is_windows=False,
                )
            except utx.UpgradeTxError as exc:
                raise LauncherError(exc.code, str(exc)) from None
            status['upgrade_phase'] = 'booting'
            _write_status(vdir, status)

        eff_mode = _resolve_launch_clipboard_mode(config, clipboard_enabled, clipboard_mode)
        _apply_clipboard_status(status, eff_mode, headless=headless)
        _write_status(vdir, status)
        _record_started_build(state_dir, config)

        mac = str(config['mac'])
        vnc_port = int(config['vnc_port'])
        cpus = int(config['cpus'])
        memory_mib = int(config['memory_gib']) * 1024
        status['vnc_port'] = None if headless else vnc_port
        vnc_password = None if headless else dreg.read_vnc_password(state_dir, vm_id)

        stale_helper_warnings: list[str] = []
        helper_bin = artifacts.ensure_helper_binary(
            source_dir,
            artifacts.debian_root(state_dir) / 'bin',
            allow_stale_fallback=True,
            fallback_notice=stale_helper_warnings,
        )
        status['stale_helper_binary'] = bool(stale_helper_warnings)
        disk_cache_override = artifacts.resolve_disk_cache_override(state_dir)
        if user_force_stop or graceful_requested:
            status['state'] = 'stopped'
            return 0

        gvproxy_bin = artifacts.ensure_debian_gvproxy(state_dir, allow_download=False)
        if user_force_stop or graceful_requested:
            status['state'] = 'stopped'
            return 0

        if network_mode == 'protected':
            bundle = dreg.read_vpn_bundle(state_dir, vm_id)
            if bundle is None:
                raise RuntimeError('Protected mode requires validated atomic vpn-bundle.json')
            endpoints = [tuple(ep) for ep in bundle['endpoints']]
            mihomo_cfg = bundle['mihomo_config']
            policy = _vm_policy(
                mac,
                endpoints,
                offline=False,
                headless=headless,
            )
            mihomo_bin = artifacts.ensure_mihomo_linux(state_dir, allow_download=False)
        elif network_mode == 'offline':
            mihomo_cfg = None
            mihomo_bin = None
            policy = _offline_policy(mac, headless=headless)
        else:
            raise RuntimeError('Unsupported network mode: ' + network_mode)

        if user_force_stop or graceful_requested:
            status['state'] = 'stopped'
            return 0

        # P0-05 / INV-I: Maintenance mode NEVER reads or mounts user shares!
        if launch_mode == 'maintenance_upgrade_claude':
            enabled_shares = []
        else:
            configured_shares = dreg.read_debian_shares(state_dir, vm_id)
            enabled_shares = [s for s in configured_shares if s.get('enabled', True)]

        run_dir = Path(tempfile.mkdtemp(prefix=f'run-{vm_id[:8]}-', dir=str(work_base))).resolve(strict=True)
        os.chmod(run_dir, 0o700)
        run_dir_lock_fd = os.open(str(run_dir / '.run.lock'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        pcompat.lock_fd_exclusive(run_dir_lock_fd, blocking=False)

        status['active_shares'] = enabled_shares
        status['packet_stats'] = policy.snapshot()
        _write_status(vdir, status)

        share_args: list[str] = []
        guest_mounts: list[tuple[str, str, bool]] = []

        # Dedicated private 0700 read-only share for VNC password (omitted in headless/maintenance mode).
        if not headless and vnc_password is not None:
            vnc_stage = run_dir / 'vnc-stage'
            vnc_stage.mkdir(mode=0o700)
            vnc_pass_file = vnc_stage / 'vnc-pass'
            vnc_pass_file.write_text(vnc_password + '\n', encoding='utf-8')
            os.chmod(vnc_pass_file, 0o600)
            share_args.extend(['--share', f'gvm-vnc:{vnc_stage}:ro'])

        if network_mode == 'protected':
            assert mihomo_bin is not None and mihomo_cfg is not None
            vpn_stage = run_dir / 'vpn-stage'
            vpn_stage.mkdir(mode=0o700)
            shutil.copyfile(mihomo_bin, vpn_stage / 'mihomo')
            os.chmod(vpn_stage / 'mihomo', 0o755)
            vpn_config_file = vpn_stage / 'config.yaml'
            vpn_config_file.write_text(
                json.dumps(mihomo_cfg, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n',
                encoding='utf-8',
            )
            os.chmod(vpn_config_file, 0o600)
            share_args.extend(['--share', f'gvm-vpn:{vpn_stage}:ro'])

        if launch_mode != 'maintenance_upgrade_claude':
            for idx, sh in enumerate(enabled_shares):
                tag = f'gvm-s{idx}'
                mode = 'ro' if sh['read_only'] else 'rw'
                share_args.extend(['--share', f'{tag}:{sh["path"]}:{mode}'])
                guest_mounts.append((tag, sh['name'], bool(sh['read_only'])))

        secrets_nonce = secrets.token_hex(16)
        ready_nonce = secrets.token_hex(16)
        has_secrets_media = (not headless) or (network_mode == 'protected')
        seed_iso = run_dir / 'seed.iso'
        host_tz = _detect_host_timezone() if network_mode == 'offline' else None
        host_epoch = int(time.time()) if network_mode == 'offline' else None
        if launch_mode == 'maintenance_upgrade_claude':
            assert upgrade_claude is not None
            upgrade_nonce = secrets.token_hex(16)
            guest_budget = max(60, int(upgrade_timeout) - int(UPGRADE_BOOT_TIMEOUT) - int(UPGRADE_SHUTDOWN_TIMEOUT))
            inst_id = f'gold-deb-upg-{vm_id[:8]}-{int(time.time())}-{upgrade_nonce[:6]}'
            boot_script = _build_claude_upgrade_boot_script(
                target=upgrade_claude,
                share_transport='virtiofs',
                secrets_nonce=secrets_nonce,
                upgrade_nonce=upgrade_nonce,
                guest_arch='arm64',
                guest_budget_seconds=guest_budget,
                instance_id=inst_id,
            )
            build_seed_iso(
                seed_iso,
                work_root=run_dir,
                instance_id=inst_id,
                hostname=f'gold-{vm_id[:8]}',
                boot_script=boot_script,
                timezone=None,
                script_profile='upgrade_claude',
            )
            upgrade_parser = utx.UpgradeSerialParser(upgrade_nonce, upgrade_claude, is_windows=False)
        else:
            boot_script = _build_guest_boot_script(
                network_mode=network_mode,
                share_mounts=guest_mounts,
                host_timezone=host_tz,
                host_utc_epoch=host_epoch,
                clipboard_mode=('off' if headless else eff_mode),
                secrets_nonce=secrets_nonce,
                ready_nonce=ready_nonce,
                headless=headless,
            )
            build_seed_iso(
                seed_iso,
                work_root=run_dir,
                instance_id=f'gold-deb-{vm_id[:8]}-{int(time.time())}',
                hostname=f'gold-{vm_id[:8]}',
                boot_script=boot_script,
                timezone=host_tz,
                script_profile='gui',
            )
        if user_force_stop or graceful_requested:
            status['state'] = 'stopped'
            return 0

        # Use short /private/tmp dir for AF_UNIX sockets so sun_path stays << 104 bytes on Darwin!
        sock_dir = artifacts.short_socket_dir('gl-')
        gv_sock = sock_dir / 'gv.sock'
        client_sock = sock_dir / 'f.sock'
        gv_cfg = run_dir / 'gv.yaml'
        forwards_block = (
            ''
            if headless
            else '  forwards:\n' f'    "127.0.0.1:{vnc_port}": "{GUEST_IP}:{GUEST_VNC_PORT}"\n'
        )
        gv_cfg.write_text(
            'stack:\n'
            '  subnet: "192.168.127.0/24"\n'
            f'  gatewayIP: "{GATEWAY_IP}"\n'
            f'  deviceIP: "{GUEST_IP}"\n'
            f'  hostIP: "{HOST_IP}"\n'
            f'  gatewayMacAddress: "{GATEWAY_MAC}"\n'
            '  dhcpStaticLeases:\n'
            f'    "{GUEST_IP}": "{mac}"\n'
            + forwards_block,
            encoding='utf-8',
        )
        status['gvproxy_config'] = str(gv_cfg)

        backend_log = (run_dir / 'gvproxy.log').open('wb')
        backend = subprocess.Popen(
            [str(gvproxy_bin), '--config', str(gv_cfg), '--listen-vfkit', f'unixgram://{gv_sock}',
             '--mtu', '1500'],
            stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT, close_fds=True,
        )

        deadline = time.monotonic() + 15.0
        while not gv_sock.exists():
            if user_force_stop or graceful_requested:
                status['state'] = 'stopped'
                return 0
            if backend.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('gvproxy backend failed to start')
            time.sleep(0.05)

        backend_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        backend_sock.bind(str(client_sock))
        backend_sock.connect(str(gv_sock))
        host_sock, vm_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        for sock in (backend_sock, host_sock, vm_sock):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        backend_sock.send(b'VFKT')
        backend_sock.setblocking(False)
        host_sock.setblocking(False)

        vm_fd = vm_sock.fileno()
        os.set_inheritable(vm_fd, True)
        # Inherit lock_fd into GoldDebianVM so the kernel holds run.lock as long as
        # the VZ helper lives, even if debian_launcher.py is killed abruptly (closes P0-3!).
        os.set_inheritable(lock_fd, True)

        ready_file = run_dir / 'vm.ready'
        serial_log = vdir / 'serial.log'
        cmd = [
            str(helper_bin),
            '--disk', str(vdir / 'disk.raw'),
            '--seed-iso', str(seed_iso),
            '--efi-vars', str(vdir / 'efi-vars.bin'),
            '--machine-id', str(vdir / 'machine-id.bin'),
            '--ready-file', str(ready_file),
            '--mac', mac,
            '--cpus', str(cpus),
            '--memory-mib', str(memory_mib),
            '--net-fd', str(vm_fd),
            '--serial-log', str(serial_log),
            *(['--disk-cache', disk_cache_override] if (disk_cache_override and not stale_helper_warnings) else []),
            *share_args,
        ]
        if launch_mode == 'maintenance_upgrade_claude' and upgrade_tx is not None:
            upgrade_tx = utx.mark_guest_running(vdir, upgrade_tx)

        # CR-H12: Anchor absolute maintenance deadline BEFORE spawning GoldDebianVM!
        t_start = time.monotonic()
        child = subprocess.Popen(cmd, pass_fds=(vm_fd, lock_fd), stdin=subprocess.DEVNULL, close_fds=True)
        vm_sock.close()
        vm_sock = None

        # Stay in 'starting' until GoldDebianVM writes vm.ready (confirming vm.start + SIGUSR2 handler ready!).
        status.update(state='starting', vm_pid=child.pid, gvproxy_pid=backend.pid)
        if launch_mode == 'maintenance_upgrade_claude':
            status['can_force_stop'] = True
        _write_status(vdir, status)

        sel.register(host_sock, selectors.EVENT_READ, 'from_vm')
        sel.register(backend_sock, selectors.EVENT_READ, 'from_gv')

        vnc_banner: list[str] = []

        def _probe_loop() -> None:
            while not probe_stop.is_set() and not vnc_verified.is_set():
                if not vnc_banner:
                    banner = _probe_rfb(vnc_port, timeout=0.8)
                    if banner:
                        vnc_banner.append(banner)
                probe_stop.wait(0.8)

        if not headless:
            threading.Thread(target=_probe_loop, daemon=True).start()

        last_status_flush = time.monotonic()
        last_port_check = t_start
        last_serial_check = t_start
        last_clip_serial_check = t_start
        last_receipt_scan = 0.0
        serial_offset = 0
        clip_serial_offset = 0
        secrets_scan_offset = 0
        ready_scan_offset = 0
        secrets_marker = f'GVM_SECRETS_CONSUMED={secrets_nonce}'
        ready_marker = f'GVM_HEADLESS_READY={ready_nonce}'
        secrets_wiped = not has_secrets_media
        headless_ready = False
        status['headless_ready'] = False
        receipt_warning_recorded = False
        vm_ready = False
        backend_dead = False
        backend_error: str | None = None
        acpi = _AcpiShutdownTracker()
        result_received_at: float | None = None

        def _wipe_mac_stage_secrets() -> bool:
            targets = [p for p in (vnc_pass_file, vpn_config_file) if p is not None and p.exists()]
            if not targets:
                return True
            _cleanup_stage_secrets(targets)
            return all(not p.exists() for p in targets)

        def _handle_backend_failure(reason: str) -> None:
            nonlocal backend_dead, backend_error, graceful_requested
            if backend_dead:
                return
            backend_dead = True
            try:
                sel.unregister(backend_sock)
            except (KeyError, ValueError):
                pass
            if not user_requested_stop and backend_error is None:
                backend_error = reason
            graceful_requested = True
            print(f'[debian_launcher] gvproxy failure ({reason}); requesting graceful ACPI shutdown', file=sys.stderr, flush=True)

        while child.poll() is None and not user_force_stop and not stop_for_timeout:
            now = time.monotonic()

            # Monitor gvproxy backend health every iteration.
            if not backend_dead and backend.poll() is not None:
                _handle_backend_failure(f'gvproxy_exit_{backend.returncode}')

            if launch_mode == 'maintenance_upgrade_claude' and upgrade_parser is not None:
                if not upgrade_parser.saw_any_protocol_line and (now - t_start) > UPGRADE_BOOT_TIMEOUT:
                    boot_timed_out = True
                    stop_for_timeout = True
                    break
                # CR-H12: Enforce absolute total deadline even after result_received_at!
                if (now - t_start) > float(upgrade_timeout):
                    upgrade_timed_out = True
                    stop_for_timeout = True
                    break
                if result_received_at is not None:
                    elapsed_post = now - result_received_at
                    if elapsed_post >= UPGRADE_SHUTDOWN_GRACE and not graceful_requested:
                        graceful_requested = True
                    if elapsed_post >= UPGRADE_SHUTDOWN_TIMEOUT:
                        shutdown_timed_out = True
                        stop_for_timeout = True
                        break

            # M-3: NEVER delete staged secrets at vm.ready (guest may not have mounted/read them yet).
            if not vm_ready and (ready_file.is_file() or (upgrade_parser is not None and upgrade_parser.saw_any_protocol_line)):
                vm_ready = True
                if status['state'] == 'starting':
                    status['state'] = 'running'
                    status['packet_stats'] = policy.snapshot()
                    _write_status(vdir, status)
                    last_status_flush = now

            # NEW-M-2: Send ACPI SIGUSR2 once vm_ready, then resend every 20s up to 5 times while stopping.
            if acpi.step(
                graceful_requested=graceful_requested,
                vm_ready=vm_ready,
                child_alive=(child.poll() is None),
                now=now,
            ):
                try:
                    child.send_signal(signal.SIGUSR2)
                except ProcessLookupError:
                    pass
                if status['state'] != 'stopping':
                    status['state'] = 'stopping'
                    status['packet_stats'] = policy.snapshot()
                    _write_status(vdir, status)
                    last_status_flush = now

            # Scan serial receipts (GVM_SECRETS_CONSUMED + GVM_HEADLESS_READY + GVM_UPGRADE_*) and scrub secrets.
            if (not secrets_wiped or (launch_mode == 'headless' and not headless_ready) or launch_mode == 'maintenance_upgrade_claude') and (now - last_receipt_scan >= 0.5) and serial_log.is_file():
                last_receipt_scan = now
                if not secrets_wiped:
                    secrets_scan_offset, saw_secrets = _scan_serial_for_marker(serial_log, secrets_scan_offset, secrets_marker)
                    if saw_secrets:
                        if _wipe_mac_stage_secrets():
                            secrets_wiped = True
                            status.pop('secrets_wipe_warning', None)
                        else:
                            status['secrets_wipe_warning'] = 'stage_secrets_pending_cleanup'
                        _write_status(vdir, status)
                if launch_mode == 'maintenance_upgrade_claude' and upgrade_parser is not None:
                    if upgrade_parser.poll_file(serial_log):
                        if upgrade_parser.current_phase:
                            status['upgrade_phase'] = upgrade_parser.current_phase
                        if upgrade_parser.result is not None and result_received_at is None:
                            result_received_at = now
                        _write_status(vdir, status)
                if launch_mode == 'headless' and not headless_ready:
                    next_ready_offset, saw_ready = _scan_serial_for_marker(serial_log, ready_scan_offset, ready_marker)
                    if saw_ready and secrets_wiped:
                        ready_scan_offset = next_ready_offset
                        headless_ready = True
                        status['headless_ready'] = True
                        if status['state'] == 'starting':
                            status['state'] = 'running'
                        _write_status(vdir, status)
                        if self_test and not acpi.sent_initial:
                            graceful_requested = True
                            user_requested_stop = True
                    elif not saw_ready:
                        ready_scan_offset = next_ready_offset

            if has_secrets_media and not secrets_wiped and not receipt_warning_recorded and (now - t_start > 120.0):
                receipt_warning_recorded = True
                status['secrets_wipe_warning'] = 'consumption_receipt_missing'
                _write_status(vdir, status)

            # M-13 + NEW-L-4 + M-3: Verify VNC listener belongs to our gvproxy before setting vnc_ready=True,
            # and immediately scrub staged secret files once vnc_ready first becomes True (idempotent).
            if not headless and not status['vnc_ready'] and vnc_banner:
                owner = _check_gvproxy_vnc_listener(backend.pid, vnc_port)
                if owner == 'owned':
                    status['vnc_ready'] = True
                    vnc_verified.set()
                    if not secrets_wiped:
                        secrets_wiped = True
                        status.pop('secrets_wipe_warning', None)
                    _cleanup_stage_secrets((vnc_pass_file, vpn_config_file))
                    status['packet_stats'] = policy.snapshot()
                    _write_status(vdir, status)
                    last_status_flush = now
                    if self_test and not acpi.sent_initial:
                        graceful_requested = True
                        user_requested_stop = True
                elif owner == 'in_use_by_other':
                    raise LauncherError(
                        'vnc_port_in_use',
                        f'本地 VNC 端口 127.0.0.1:{vnc_port} 已被其他进程占用',
                    )
                else:
                    vnc_banner.clear()
            elif not headless and not status['vnc_ready'] and not backend_dead and (now - last_port_check >= 2.0):
                last_port_check = now
                if _check_gvproxy_vnc_listener(backend.pid, vnc_port) == 'in_use_by_other':
                    raise LauncherError(
                        'vnc_port_in_use',
                        f'本地 VNC 端口 127.0.0.1:{vnc_port} 已被其他进程占用',
                    )

            # L-11: Detect Mihomo startup failure emitted to /dev/hvc0 -> serial.log.
            if (
                network_mode == 'protected'
                and not status.get('mihomo_failed')
                and (now - last_serial_check >= 2.0)
            ):
                last_serial_check = now
                serial_offset, mihomo_err = _scan_serial_for_mihomo_failure(serial_log, serial_offset)
                if mihomo_err is not None:
                    status['mihomo_failed'] = True
                    status['mihomo_error'] = mihomo_err
                    status['packet_stats'] = policy.snapshot()
                    _write_status(vdir, status)
                    last_status_flush = now

            if (
                not headless
                and eff_mode in ('off', 'host_to_guest')
                and status.get('clipboard_guest_enforced') is not False
                and (now - last_clip_serial_check >= 2.0)
            ):
                last_clip_serial_check = now
                if eff_mode == 'host_to_guest':
                    next_off, clip_enforced, clip_unenforced = _scan_serial_for_clipboard_h2g(serial_log, clip_serial_offset)
                else:
                    next_off, clip_unenforced = _scan_serial_for_clipboard_unenforced(serial_log, clip_serial_offset)
                    _, clip_enforced = _scan_serial_for_clipboard_enforced(serial_log, clip_serial_offset)
                clip_serial_offset = next_off
                if clip_unenforced:
                    status['clipboard_guest_enforced'] = False
                    status['packet_stats'] = policy.snapshot()
                    _write_status(vdir, status)
                    last_status_flush = now
                elif clip_enforced and status.get('clipboard_guest_enforced') is None:
                    status['clipboard_guest_enforced'] = True
                    status['packet_stats'] = policy.snapshot()
                    _write_status(vdir, status)
                    last_status_flush = now

            if self_test and not (headless_ready if headless else status['vnc_ready']) and now - t_start > 45.0:
                raise RuntimeError(
                    'Self-test timeout waiting for headless VM ready marker'
                    if headless
                    else 'Self-test timeout waiting for VNC RFB banner'
                )
            if self_test and acpi.sent_initial and now - t_start > 75.0:
                raise RuntimeError('Self-test timeout waiting for graceful ACPI poweroff')

            # Opt 2: Throttle packet_stats persistence (every 10s, only when changed).
            if now - last_status_flush >= STATUS_FLUSH_INTERVAL_SECONDS:
                snap = policy.snapshot()
                if snap != status.get('packet_stats'):
                    status['packet_stats'] = snap
                    _write_status(vdir, status)
                last_status_flush = now

            # Opt 1: Batch-drain ready frames with per-turn cap to prevent starvation.
            for key, _ in sel.select(timeout=0.05):
                sock = key.fileobj
                for _ in range(MAX_FRAMES_PER_POLL):
                    try:
                        data, _, flags, _ = sock.recvmsg(4096)
                    except BlockingIOError:
                        break
                    if not data or (flags & socket.MSG_TRUNC):
                        continue
                    if key.data == 'from_vm':
                        if backend_dead:
                            continue
                        if policy.allow_outbound(data):
                            try:
                                backend_sock.send(data)
                            except OSError as exc:
                                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                    # L-8: Trigger graceful ACPI shutdown instead of hard-killing guest.
                                    _handle_backend_failure(f'gvproxy_send_{exc.errno}')
                                    break
                    else:
                        if policy.allow_inbound(data):
                            try:
                                host_sock.send(data)
                            except OSError as exc:
                                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                    graceful_requested = True
                                    break

        if (user_force_stop or stop_for_timeout) and child.poll() is None:
            _stop_proc(child, signum=signal.SIGTERM, timeout=10.0)

        child_exited = _confirm_child_exited(child, timeout=15.0)
        rc = child.poll()
        status['exit_code'] = rc

        if launch_mode == 'maintenance_upgrade_claude' and upgrade_tx is not None and upgrade_parser is not None:
            status['can_force_stop'] = False
            _write_status(vdir, status)
            # CR-H02: Deterministically drain serial_log all the way to EOF (never single-batch poll_file)!
            serial_drained = bool(child_exited and upgrade_parser.drain_to_eof(serial_log))
            clean_shutdown = bool(
                rc == 0
                and not user_force_stop
                and not stop_for_timeout
                and not shutdown_timed_out
                and not backend_error
            )
            summary, cleared = utx.finalize_upgrade_transaction(
                vdir=vdir,
                tx=upgrade_tx,
                disk_path=disk_path,
                child_exited=child_exited,
                parsed_result=upgrade_parser.result,
                child_exit_code=rc,
                clean_shutdown_confirmed=clean_shutdown,
                serial_drain_completed=serial_drained,
                force_stop=user_force_stop,
                upgrade_timeout=upgrade_timed_out,
                boot_timeout=boot_timed_out,
                shutdown_timeout=shutdown_timed_out,
                backend_error=backend_error,
                serial_error=upgrade_parser.protocol_error,
                is_windows=False,
                on_phase_change=_on_tx_phase_change,
            )
            upgrade_finalized = True
            status['upgrade_phase'] = 'done' if summary['overall_status'] in ('ok', 'already_latest', 'partial') else ('recovery_required' if not cleared else 'failed')
            status['state'] = 'stopped'
            return 0 if summary['overall_status'] in ('ok', 'already_latest', 'partial') else 1

        if backend_error and not user_force_stop and not stop_for_timeout:
            status['state'] = 'failed-closed'
            status['error_type'] = backend_error
            return 1
        if not user_force_stop and not stop_for_timeout and rc not in (0, None):
            status['state'] = 'failed'
            status['error_type'] = f'vm_exit_{rc}'
            return 1
        status['state'] = 'stopped'
        return 0
    except Exception as exc:
        if launch_mode == 'maintenance_upgrade_claude' and upgrade_tx is not None and not upgrade_finalized:
            status['can_force_stop'] = False
            _write_status(vdir, status)
            child_exited = _confirm_child_exited(child, timeout=15.0)
            try:
                # CR-H01: Re-read persisted tx so a committed decision can NEVER be reversed into rollback!
                utx.finalize_after_exception(
                    vdir=vdir,
                    vm_id=vm_id,
                    disk_path=disk_path,
                    child_exited=child_exited,
                    is_windows=False,
                    on_phase_change=_on_tx_phase_change,
                )
            except Exception:
                pass
        status['state'] = 'failed-closed'
        status['error_type'] = getattr(exc, 'error_type', type(exc).__name__)
        print(f'[debian_launcher] Failed closed ({status["error_type"]}): {exc}', file=sys.stderr, flush=True)
        return 1
    finally:
        probe_stop.set()
        sel.close()
        if child is not None and child.poll() is None:
            _stop_proc(child, signum=signal.SIGTERM, timeout=10.0)
        for sock in (host_sock, vm_sock, backend_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        _stop_proc(backend, signum=signal.SIGTERM, timeout=5.0)
        if backend_log is not None:
            backend_log.close()
        _cleanup_stage_secrets((vnc_pass_file, vpn_config_file))
        if run_dir_lock_fd is not None:
            try:
                os.close(run_dir_lock_fd)
            except OSError:
                pass
        if run_dir is not None:
            shutil.rmtree(run_dir, ignore_errors=True)
        if sock_dir is not None:
            shutil.rmtree(sock_dir, ignore_errors=True)
        status['ended_unix'] = time.time()
        if policy is not None:
            status['packet_stats'] = policy.snapshot()
        try:
            _write_status(vdir, status)
        finally:
            os.close(lock_fd)
            if installed_signals:
                signal.signal(signal.SIGTERM, prev_sigterm)
                signal.signal(signal.SIGINT, prev_sigint)
                signal.signal(signal.SIGUSR2, prev_sigusr2)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description='Protected launcher for Gold Debian 13 ARM64 VMs')
    ap.add_argument('--state-dir', type=Path, default=registry.STATE_DIR)
    ap.add_argument('--source-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--vm-id', required=True)
    ap.add_argument('--network-mode', choices=('protected', 'offline'), default='protected')
    ap.add_argument('--headless', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--upgrade-claude', dest='upgrade_claude', choices=utx.VALID_TARGETS, default=None)
    ap.add_argument('--upgrade-timeout', dest='upgrade_timeout', type=int, default=UPGRADE_TIMEOUT_DEFAULT)
    ap.add_argument('--run-instance-id', dest='run_instance_id', default=None)
    clip_grp = ap.add_mutually_exclusive_group()
    clip_grp.add_argument('--clipboard', dest='clipboard_enabled', action='store_true', default=None)
    clip_grp.add_argument('--no-clipboard', dest='clipboard_enabled', action='store_false')
    ap.add_argument('--clipboard-mode', dest='clipboard_mode', choices=dreg.CLIPBOARD_MODES, default=None)
    args = ap.parse_args(argv)
    if (
        args.clipboard_mode is not None
        and args.clipboard_enabled is not None
        and bool(args.clipboard_enabled) != (args.clipboard_mode != 'off')
    ):
        ap.error('--clipboard-mode conflicts with --clipboard/--no-clipboard')
    if args.upgrade_claude is not None:
        if args.network_mode != 'protected':
            ap.error('--upgrade-claude requires --network-mode protected')
        if args.self_test:
            ap.error('--upgrade-claude conflicts with --self-test')
        if args.clipboard_enabled is True or (args.clipboard_mode is not None and args.clipboard_mode != 'off'):
            ap.error('--upgrade-claude does not allow enabled clipboard')
        if not (UPGRADE_TIMEOUT_MIN <= args.upgrade_timeout <= UPGRADE_TIMEOUT_MAX):
            ap.error(f'--upgrade-timeout must be between {UPGRADE_TIMEOUT_MIN} and {UPGRADE_TIMEOUT_MAX}')
    diag.configure_sink(args.state_dir)
    return run_vm(
        state_dir=args.state_dir,
        source_dir=args.source_dir,
        vm_id=args.vm_id,
        network_mode=args.network_mode,
        self_test=args.self_test,
        clipboard_enabled=args.clipboard_enabled,
        headless=args.headless,
        clipboard_mode=args.clipboard_mode,
        upgrade_claude=args.upgrade_claude,
        upgrade_timeout=args.upgrade_timeout,
        run_instance_id=args.run_instance_id,
    )


if __name__ == '__main__':
    raise SystemExit(main())
