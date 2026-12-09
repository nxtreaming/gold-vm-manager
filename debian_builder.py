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
from collections import deque
from datetime import datetime, timezone
import errno
import hashlib
import http.client
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse

import debian_artifacts as artifacts
import debian_policy
import debian_registry
import diagnostics as diag
import iso9660_builder
import managed_registry as registry
import platform_compat as pcompat
import qemu_net_relay

GUEST_MAC = '52:54:00:12:34:5e'
DEFAULT_BUILD_TIMEOUT_SECONDS = 1800
MIN_BUILD_TIMEOUT_SECONDS = 300
MAX_BUILD_TIMEOUT_SECONDS = 7200
MAX_PRESERVED_LOG_BYTES = 1024 * 1024
_SPARSE_CHUNK_SIZE = 64 * 1024
_ZERO_CHUNK = b'\x00' * _SPARSE_CHUNK_SIZE
_MAX_FRAMES_PER_POLL = 64
_PREFLIGHT_HOSTS = ('deb.debian.org', 'security.debian.org', 'downloads.claude.ai', 'claude.ai')
_NETWORK_BLOCK_ABORT_SECONDS = 90.0
_STALL_ABORT_SECONDS = 360.0
_PROXY_PREFLIGHT_CONNECT_TIMEOUT_SECONDS = 5.0
_PROXY_PREFLIGHT_TIMEOUT_SECONDS = 12.0
_MIRROR_CONNECT_TIMEOUT_SECONDS = 30
_OFFICIAL_CONNECT_TIMEOUT_SECONDS = 60
_MIRROR_MIN_RATE_BYTES = 256 * 1024
_MIRROR_SLOW_WINDOW_SECONDS = 60.0
_FALLBACK_ARTIFACT_ERROR_CODES = frozenset({
    'disallowed_redirect',
    'debian_size_exceeded',
    'debian_digest_mismatch',
    'debian_short_read',
    'debian_mirror_slow',
    'debian_bad_response',
})


BUILD_STAGE_LABELS = {
    'setup': '初始化',
    'gui_deps': '桌面与 Chromium 依赖安装',
    'signing_key': 'Anthropic 签名密钥下载或校验',
    'claude_desktop': 'Claude Desktop 软件包安装',
    'claude_cli': 'Claude Code CLI 安装及收尾',
}
_GUEST_EXIT_HINTS = {
    '6': '，可能原因：DNS 解析失败',
    '7': '，可能原因：无法连接目标服务器',
    '22': '，可能原因：服务器返回 HTTP 错误',
    '28': '，可能原因：网络请求超时',
    '35': '，可能原因：TLS/SSL 握手失败',
    '100': '，可能原因：APT 软件包下载或安装失败',
    '124': '，可能原因：阶段执行超时',
}

BUILD_STEPS = {
    'STEP=gui_deps': (55, '正在准备桌面和 Chromium'),
    'STEP=claude_desktop': (75, '正在准备 Claude Desktop 签名密钥和软件包'),
    'STEP=claude_cli': (88, '正在安装 Claude Code CLI 并清理缓存'),
}


def _guest_marker(path: Path) -> str:
    # The guest controls this directory. Only read small regular files.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return ''
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ''
        return os.read(fd, 128).decode('ascii', errors='replace').strip()
    except OSError:
        return ''
    finally:
        os.close(fd)


def _safe_regular_size(path: Path) -> int:
    try:
        st = path.lstat()
    except OSError:
        return -1
    return st.st_size if stat.S_ISREG(st.st_mode) else -1


def _preflight_proxy_port(
    proxy_port: int,
    *,
    timeout: float = _PROXY_PREFLIGHT_TIMEOUT_SECONDS,
    connect_timeout: float = _PROXY_PREFLIGHT_CONNECT_TIMEOUT_SECONDS,
) -> None:
    """Verify the host loopback proxy accepts HTTP CONNECT before booting the builder VM."""
    if type(proxy_port) is not int or not 1024 <= proxy_port <= 65535:
        raise artifacts.DebianArtifactError('invalid_proxy_port', '下载代理端口必须是 1024 到 65535 之间的整数')
    if proxy_port == 18765 or debian_registry.VNC_PORT_MIN <= proxy_port <= debian_registry.VNC_PORT_MAX:
        raise artifacts.DebianArtifactError('invalid_proxy_port', '下载代理端口不能与管理器控制面或虚拟机 VNC 端口冲突')
    sock = None
    try:
        try:
            sock = socket.create_connection(('127.0.0.1', proxy_port), timeout=connect_timeout)
        except ConnectionRefusedError as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_port_not_listening', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_port_not_listening',
                f'本机 127.0.0.1:{proxy_port} 未在监听（连接被拒绝），请确认代理软件已开启并监听该端口',
            ) from None
        except PermissionError as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_port_not_listening', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_port_not_listening',
                f'连接本机 127.0.0.1:{proxy_port} 被系统防火墙或安全软件拒绝，请检查本机权限与代理监听设置',
            ) from None
        except (TimeoutError, socket.timeout) as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_connect_timeout', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_connect_timeout',
                f'连接本机端口 127.0.0.1:{proxy_port} 超时，请检查本机防火墙或代理软件状态',
            ) from None
        except OSError as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_preflight_failed', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_preflight_failed',
                f'无法连接本机 HTTP 代理 127.0.0.1:{proxy_port}，请确认代理软件已开启并监听 127.0.0.1:{proxy_port}',
            ) from None

        try:
            deadline = time.monotonic() + float(timeout)
            sock.settimeout(max(0.1, deadline - time.monotonic()))
            sock.sendall(b'CONNECT deb.debian.org:443 HTTP/1.1\r\nHost: deb.debian.org:443\r\n\r\n')
            data = b''
            while b'\r\n' not in data and len(data) < 512:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('proxy response overall deadline exceeded')
                sock.settimeout(max(0.1, remaining))
                chunk = sock.recv(512 - len(data))
                if not chunk:
                    break
                data += chunk
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_not_http_protocol', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_not_http_protocol',
                f'端口 127.0.0.1:{proxy_port} 已监听，但连接被代理立即断开，请确认填写的是 HTTP/混合端口（不是 SOCKS5 端口）',
            ) from None
        except (TimeoutError, socket.timeout) as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_response_timeout', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_response_timeout',
                f'端口 127.0.0.1:{proxy_port} 已监听，但在 {int(round(timeout))} 秒内未返回 HTTP 代理响应，请确认填的是 HTTP/混合端口且代理未卡死',
            ) from None
        except OSError as exc:
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, error_code='proxy_preflight_failed', exc=exc,
            )
            raise artifacts.DebianArtifactError(
                'proxy_preflight_failed',
                f'无法通过本机 HTTP 代理 127.0.0.1:{proxy_port} 完成预检，请检查代理软件状态',
            ) from None

        first_line = data.split(b'\r\n', 1)[0]
        if re.match(rb'^HTTP/1\.[01]\s+2[0-9]{2}\b', first_line):
            return
        m_status = re.match(rb'^HTTP/1\.[01]\s+([1-5][0-9]{2})\b', first_line)
        if m_status:
            status_code = int(m_status.group(1))
            diag.record_download_event(
                component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
                proxy_configured=True, proxy_port=proxy_port, http_status=status_code,
                error_code='proxy_http_rejected',
            )
            if status_code == 407:
                msg = f'本机 HTTP 代理 127.0.0.1:{proxy_port} 要求代理认证（HTTP 407），请关闭本地代理认证或改用免认证本地混合端口'
            elif status_code in (400, 404, 405, 501):
                msg = f'端口 127.0.0.1:{proxy_port} 返回 HTTP {status_code}，不支持 HTTP CONNECT 代理协议（疑似填成了普通 Web 服务端口），请改填代理软件的 HTTP/混合端口'
            else:
                msg = f'本机 HTTP 代理 127.0.0.1:{proxy_port} 转发 CONNECT 请求失败（HTTP {status_code}），请检查代理节点连通性或切换节点后重试'
            raise artifacts.DebianArtifactError('proxy_http_rejected', msg)
        diag.record_download_event(
            component='golden_build', stage='preflight', url_host='deb.debian.org', url_route='custom',
            proxy_configured=True, proxy_port=proxy_port, error_code='proxy_not_http_protocol',
        )
        raise artifacts.DebianArtifactError(
            'proxy_not_http_protocol',
            f'端口 127.0.0.1:{proxy_port} 已监听，但返回的不是 HTTP 代理协议（疑似填成了 SOCKS5 端口），请改填代理软件的 HTTP/混合端口',
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _host_resolves_public_ipv4(host: str, *, timeout: float = 5.0) -> bool:
    """Return True iff host resolves >=1 IPv4 A record and all are public unicast within timeout."""
    result: dict[str, object] = {'ok': False}

    def _lookup() -> None:
        try:
            infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
            ips = {info[4][0] for info in infos}
            if not ips:
                return
            for ip in ips:
                if not debian_policy._is_public_unicast_ipv4(socket.inet_aton(ip)):
                    return
            result['ok'] = True
        except OSError:
            return

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout=timeout)
    return bool(result['ok'])


def _preflight_build_network(*, proxy_port: int | None, mirror: str = 'official') -> bool:
    """Fail fast before booting VM on invalid proxy port or host Fake-IP DNS without proxy_port.

    Returns a best-effort host hint indicating whether the selected non-official APT mirror
    currently resolves to public IPv4 (guest still re-verifies with getent ahostsv4).
    """
    mirror_key = artifacts.validate_debian_mirror(mirror)
    if proxy_port is not None:
        _preflight_proxy_port(proxy_port)
        if mirror_key != 'official':
            return _host_resolves_public_ipv4(artifacts.DEBIAN_MIRRORS[mirror_key].apt_host)
        return False
    hosts = list(_PREFLIGHT_HOSTS)
    if mirror_key != 'official':
        mirror_host = artifacts.DEBIAN_MIRRORS[mirror_key].apt_host
        if mirror_host not in hosts:
            hosts.append(mirror_host)
    for host in hosts:
        try:
            infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            continue
        for info in infos:
            ip = info[4][0]
            try:
                raw = socket.inet_aton(ip)
            except OSError:
                continue
            if not debian_policy._is_public_unicast_ipv4(raw):
                diag.record_download_event(
                    component='golden_build', stage='preflight', url_host=host, url_route='custom',
                    mirror_key=mirror_key, proxy_configured=False, error_code='fake_ip_dns_detected',
                )
                raise artifacts.DebianArtifactError(
                    'fake_ip_dns_detected',
                    '检测到本机代理/TUN 使用了 Fake-IP 或非公网 DNS 解析，未填代理端口时构建虚拟机无法直连；请点击「重新准备」并在「下载时用的本机代理端口」填入代理软件的 HTTP 端口（如 7897 / 7890）后重试',
                )
    return False


def _format_build_diagnostics(
    base_message: str,
    *,
    last_step: str,
    avg_rate_mib: float,
    packet_stats: dict | None,
    job_id: str,
    proxy_port: int | None,
) -> str:
    details: list[str] = []
    if last_step:
        details.append(f'最后阶段：{last_step}')
    details.append(f'近期平均接收 {avg_rate_mib:.2f} MiB/s')
    counters = (packet_stats or {}).get('counters') or {}
    drops = [
        f'{k.removeprefix("drop.")}={counters[k]}'
        for k in ('drop.non_public_ip', 'drop.flow_cache_full', 'drop.tcp_unexpected_syn')
        if counters.get(k)
    ]
    if drops:
        details.append('策略丢包：' + ', '.join(drops))
    safe_job = ''.join(c for c in str(job_id)[:24] if c.isalnum() or c in '-_') or 'build'
    details.append(f'日志：logs/debian-golden-{safe_job}-*')
    hint = '建议在准备弹窗中填写本机代理软件的 HTTP 端口（如 7897 / 7890）后重试。' if proxy_port is None else '请检查本机代理节点连通性或切换更快节点后重试。'
    return f'{base_message}（{"；".join(details)}）。{hint}'


def _format_guest_failure(raw_marker: str) -> artifacts.DebianArtifactError:
    fields = (raw_marker or '').split()
    stage = BUILD_STAGE_LABELS.get(fields[0], '环境准备') if fields else '环境准备'
    code = fields[1] if len(fields) == 2 and re.fullmatch(r'[0-9]{1,3}', fields[1]) else '未知'
    hint = _GUEST_EXIT_HINTS.get(code, '')
    return artifacts.DebianArtifactError('golden_build_failed', f'{stage}失败（退出码 {code}{hint}）')


def _format_unmarked_failure(last_step_marker: str) -> artifacts.DebianArtifactError:
    key = (last_step_marker or '').strip()
    if key.startswith('STEP='):
        key = key[len('STEP='):]
    label = BUILD_STAGE_LABELS.get(key)
    if label:
        return artifacts.DebianArtifactError(
            'golden_build_failed',
            f'Debian 13 母镜像构建未正常完成（最后到达：{label}），已保留上一代模板',
        )
    return artifacts.DebianArtifactError('golden_build_failed', 'Debian 13 母镜像构建未正常完成，已保留上一代模板')


def _guest_failure(path: Path) -> artifacts.DebianArtifactError:
    return _format_guest_failure(_guest_marker(path))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _resolve_build_timeout_seconds(
    explicit: float | int | None = None,
    *,
    tcg_dev: bool | None = None,
) -> float:
    """Resolve build timeout with precedence: explicit > env (clamped) > platform default."""
    if explicit is not None:
        if isinstance(explicit, bool):
            raise ValueError('build_timeout_seconds must be an integer between 300 and 7200')
        val = float(explicit)
        if not (MIN_BUILD_TIMEOUT_SECONDS <= val <= MAX_BUILD_TIMEOUT_SECONDS):
            raise ValueError(f'build_timeout_seconds must be between {MIN_BUILD_TIMEOUT_SECONDS} and {MAX_BUILD_TIMEOUT_SECONDS}')
        return val
    raw = os.environ.get('GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS', '').strip()
    if raw:
        try:
            env_val = int(raw)
            return float(max(MIN_BUILD_TIMEOUT_SECONDS, min(MAX_BUILD_TIMEOUT_SECONDS, env_val)))
        except ValueError:
            pass
    is_tcg = pcompat.windows_tcg_dev_enabled() if tcg_dev is None else bool(tcg_dev)
    return 3600.0 if is_tcg else float(DEFAULT_BUILD_TIMEOUT_SECONDS)


def _build_timeout_seconds(tcg_dev: bool | None = None) -> float:
    return _resolve_build_timeout_seconds(None, tcg_dev=tcg_dev)


def _acquire_build_lock(state_dir: Path) -> int:
    root = artifacts.debian_root(state_dir)
    registry.private_dir(root)
    lock_path = root / 'build.lock'
    if pcompat.is_reparse_or_symlink(lock_path):
        raise artifacts.DebianArtifactError('unsafe_build_lock', '构建锁路径异常')
    fd = pcompat.open_nofollow(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(lock_path, is_dir=False)
            if not pcompat.verify_windows_owner(lock_path, is_dir=False):
                os.close(fd)
                raise artifacts.DebianArtifactError('unsafe_build_lock', '构建锁权限异常')
        pcompat.lock_fd_exclusive(fd, blocking=False)
    except BlockingIOError:
        os.close(fd)
        raise artifacts.DebianArtifactError('build_in_progress', '已有 Debian 13 母镜像构建任务正在执行') from None
    return fd


def _cleanup_stale_builder_dirs(work_base: Path, *, exclude: Path | None = None) -> int:
    """Remove unlocked leftover gold-deb-builder-* workdirs under debian/tmp."""
    removed = 0
    if not work_base.is_dir() or pcompat.is_reparse_or_symlink(work_base):
        return 0
    uid = None if pcompat.IS_WINDOWS else os.getuid()
    for entry in sorted(work_base.glob('gold-deb-builder-*')):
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
        dir_lock = entry / 'build.lock'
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


_ALLOWED_MIRROR_EFFECTIVE = frozenset(('official', 'active', 'inactive', 'fallback'))


def _sanitize_mirror_effective(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    return val if val in _ALLOWED_MIRROR_EFFECTIVE else None


def _preserve_failure_logs(state_dir: Path, work: Path, gvm_out: Path | None, job_id: str) -> list[Path]:
    """Copy up to 1 MiB (tail) of build/kernel/serial/gvproxy logs to STATE_DIR/logs with private perms."""
    logs_dir = Path(state_dir) / 'logs'
    registry.private_dir(logs_dir)
    safe_job = ''.join(c for c in str(job_id)[:24] if c.isalnum() or c in '-_') or 'build'
    sources: list[tuple[str, Path]] = []
    if gvm_out is not None:
        sources.append(('build.log', gvm_out / 'build.log'))
        sources.append(('kernel.log', gvm_out / 'kernel.log'))
    sources.extend([
        ('serial.log', work / 'serial.log'),
        ('gvproxy.log', work / 'gvproxy.log'),
    ])
    saved: list[Path] = []
    for label, src in sources:
        if not src.exists() or pcompat.is_reparse_or_symlink(src):
            continue
        try:
            open_flags = os.O_RDONLY | (0 if pcompat.IS_WINDOWS else os.O_NONBLOCK)
            sfd = pcompat.open_nofollow(src, open_flags)
        except OSError:
            continue
        try:
            st = os.fstat(sfd)
            if not stat.S_ISREG(st.st_mode):
                continue
            size = st.st_size
            if size > MAX_PRESERVED_LOG_BYTES:
                os.lseek(sfd, size - MAX_PRESERVED_LOG_BYTES, os.SEEK_SET)
            chunks: list[bytes] = []
            remaining = MAX_PRESERVED_LOG_BYTES
            while remaining > 0:
                buf = os.read(sfd, min(65536, remaining))
                if not buf:
                    break
                chunks.append(buf)
                remaining -= len(buf)
            data = b''.join(chunks)
        finally:
            os.close(sfd)

        dst = logs_dir / f'debian-golden-{safe_job}-{label}'
        if pcompat.is_reparse_or_symlink(dst):
            continue
        dfd = pcompat.open_nofollow(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            if not pcompat.IS_WINDOWS:
                os.fchmod(dfd, 0o600)
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(dfd, view[written:])
                if n <= 0:
                    break
                written += n
        finally:
            os.close(dfd)
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(dst, is_dir=False)
        saved.append(dst)
    return saved


def _extract_sparse_disk_raw(
    tar_path: Path,
    dst_path: Path,
    *,
    disk_gib: int,
    cancel_check=None,
) -> None:
    """Single-pass streaming tar.xz extraction of disk.raw skipping all-zero chunks."""
    target_bytes = disk_gib * (1024 ** 3)
    found = False
    with tarfile.open(tar_path, 'r:xz') as tf:
        for member in tf:
            if callable(cancel_check) and cancel_check():
                raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
            if member.name == 'disk.raw' or member.name.endswith('/disk.raw'):
                if not member.isfile():
                    raise artifacts.DebianArtifactError('invalid_disk_raw', 'Debian 镜像归档中的 disk.raw 不是普通文件')
                src = tf.extractfile(member)
                if src is None:
                    raise artifacts.DebianArtifactError('invalid_disk_raw', '无法读取 Debian 镜像归档中的 disk.raw')
                with src, dst_path.open('wb') as dst:
                    offset = 0
                    while True:
                        if callable(cancel_check) and cancel_check():
                            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                        chunk = src.read(_SPARSE_CHUNK_SIZE)
                        if not chunk:
                            break
                        is_zero = (
                            chunk == _ZERO_CHUNK
                            if len(chunk) == _SPARSE_CHUNK_SIZE
                            else not any(chunk)
                        )
                        if is_zero:
                            offset += len(chunk)
                        else:
                            dst.seek(offset)
                            dst.write(chunk)
                            offset += len(chunk)
                    dst.truncate(max(offset, target_bytes))
                found = True
                break
    if not found:
        raise artifacts.DebianArtifactError('missing_disk_raw', 'Debian 镜像归档中未找到 disk.raw')


def _report_progress(
    status_file: Path | None,
    *,
    job_id: str,
    phase: str,
    progress: int,
    message: str,
    started_at: str,
    error: str | None = None,
    packet_stats: dict | None = None,
    apt_mirror: str | None = None,
    apt_mirror_effective: str | None = None,
    proxy_port_configured: bool | None = None,
    timeout_seconds: int | float | None = None,
) -> None:
    if status_file is None:
        return
    payload = {
        'version': 1,
        'job_id': job_id,
        'pid': os.getpid(),
        'phase': phase,
        'progress': max(0, min(100, int(progress))),
        'message': message,
        'started_at': started_at,
        'updated_at': _now_iso(),
        'error': error,
    }
    if packet_stats is not None:
        payload['packet_stats'] = packet_stats
    if apt_mirror is not None:
        payload['apt_mirror'] = apt_mirror
    eff = _sanitize_mirror_effective(apt_mirror_effective)
    if eff is not None:
        payload['apt_mirror_effective'] = eff
    if proxy_port_configured is not None:
        payload['proxy_port_configured'] = bool(proxy_port_configured)
    if timeout_seconds is not None:
        payload['timeout_seconds'] = int(timeout_seconds)
    registry.write_private(status_file, payload)


def _short_download_error(exc: Exception) -> str:
    if isinstance(exc, artifacts.DebianArtifactError):
        return exc.code
    code = getattr(exc, 'code', None)
    if isinstance(code, int):
        return f'http_{code}'
    reason = getattr(exc, 'reason', None)
    if isinstance(exc, (TimeoutError, socket.timeout)) or isinstance(reason, (TimeoutError, socket.timeout)):
        return 'timeout'
    if isinstance(exc, ssl.SSLError) or isinstance(reason, ssl.SSLError):
        return 'tls'
    return type(exc).__name__


def ensure_debian_base_image(
    state_dir: Path,
    *,
    arch: str | None = None,
    staged_file: Path | None = None,
    proxy_port: int | None = None,
    mirror: str = 'official',
    progress_cb=None,
    cancel_check=None,
    return_source: bool = False,
) -> Path | tuple[Path, str]:
    target_arch = arch or artifacts.active_guest_arch()
    artifact = artifacts.select_debian_image(target_arch)
    mirror_key = artifacts.validate_debian_mirror(mirror)
    cdir = artifacts.cache_dir(state_dir)
    registry.private_dir(artifacts.debian_root(state_dir))
    registry.private_dir(cdir)
    target = cdir / artifact.filename
    if callable(cancel_check) and cancel_check():
        raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
    if staged_file is not None:
        try:
            copied = artifacts.copy_staged_verified(staged_file, cdir, artifact)
            return (copied, 'staged') if return_source else copied
        except artifacts.DebianArtifactError as exc:
            raise artifacts.DebianArtifactError('debian_digest_mismatch', str(exc)) from None

    if target.is_file() and not pcompat.is_reparse_or_symlink(target):
        if artifacts.verify_digest(artifact, target):
            diag.record_download_event(
                component='debian_image', stage='cache_hit', state_dir=state_dir,
                mirror_key=mirror_key, artifact_key=artifact.key, url=artifact.url, url_route='debian_cloud_image',
                proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                expected_bytes=artifact.size_bytes, sha256_matched=True,
            )
            if callable(progress_cb):
                algo_label = artifact.hash_algo.upper()
                progress_cb('downloading_debian', 37, f'已命中本地缓存且 {algo_label} 校验通过的 Debian 13 ({target_arch.upper()}) 官方镜像')
            return (target, 'cache') if return_source else target

    candidates = artifacts.debian_cloud_image_candidates(mirror_key, arch=target_arch)
    failures: list[str] = []
    arch_label = target_arch.upper()
    algo_label = artifact.hash_algo.upper()
    suffix = '.qcow2.part' if target_arch == 'amd64' else '.tar.xz.part'
    for idx, (source_key, candidate) in enumerate(candidates):
        has_fallback = idx + 1 < len(candidates)
        if callable(cancel_check) and cancel_check():
            diag.record_download_event(
                component='debian_image', stage='cancelled', state_dir=state_dir,
                mirror_key=source_key, artifact_key=candidate.key, url=candidate.url, url_route='debian_cloud_image',
                proxy_configured=proxy_port is not None, proxy_port=proxy_port, error_code='golden_build_cancelled',
            )
            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
        source_label = '官方源' if source_key == 'official' else artifacts.DEBIAN_MIRRORS[source_key].label
        req_timeout = _OFFICIAL_CONNECT_TIMEOUT_SECONDS if source_key == 'official' else _MIRROR_CONNECT_TIMEOUT_SECONDS
        fd, tmp_name = tempfile.mkstemp(prefix='.debian13-', suffix=suffix, dir=str(cdir))
        os.close(fd)
        tmp_path = Path(tmp_name)
        t_cand = time.monotonic()
        total = 0
        resp_status = None
        redir_count = 0
        diag.record_download_event(
            component='debian_image', stage='mirror_try', state_dir=state_dir,
            mirror_key=source_key, artifact_key=candidate.key, url=candidate.url, url_route='debian_cloud_image',
            proxy_configured=proxy_port is not None, proxy_port=proxy_port, expected_bytes=candidate.size_bytes,
        )
        try:
            with artifacts.pinned_urlopen(candidate, timeout=req_timeout, proxy_port=proxy_port, cancel_check=cancel_check) as resp, tmp_path.open('wb') as out:
                if callable(cancel_check) and cancel_check():
                    raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                status = getattr(resp, 'status', 200)
                resp_status = status if isinstance(status, int) else None
                redir_count = getattr(resp, '_gvm_redirect_count', 0)
                if status is not None and status != 200:
                    raise artifacts.DebianArtifactError('debian_bad_response', f'镜像返回状态码 {status}')
                final_url = resp.geturl() if callable(getattr(resp, 'geturl', None)) else None
                if isinstance(final_url, str) and final_url:
                    parsed_final = urllib.parse.urlparse(final_url)
                    if parsed_final.scheme != 'https' or not artifacts._host_allowed(parsed_final.hostname or '', candidate.allowed_hosts):
                        raise artifacts.DebianArtifactError('disallowed_redirect', '下载重定向到未授权地址，已拒绝')
                headers = getattr(resp, 'headers', None)
                cl_raw = headers.get('Content-Length') if headers is not None and callable(getattr(headers, 'get', None)) else None
                if cl_raw is not None:
                    try:
                        cl_val = int(str(cl_raw).strip())
                    except ValueError:
                        raise artifacts.DebianArtifactError('debian_bad_response', '镜像返回的 Content-Length 无效') from None
                    if cl_val != candidate.size_bytes:
                        raise artifacts.DebianArtifactError('debian_bad_response', '镜像返回的体积与预期不一致')
                h = hashlib.new(candidate.hash_algo)
                now_init = time.monotonic()
                last_report = now_init
                last_total = 0
                slow_since: float | None = None
                slow_bytes = 0
                read_fn = getattr(resp, 'read1', None)
                if not callable(read_fn):
                    read_fn = resp.read
                while True:
                    if callable(cancel_check) and cancel_check():
                        raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                    chunk = read_fn(64 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > candidate.size_bytes:
                        raise artifacts.DebianArtifactError('debian_size_exceeded', 'Debian 镜像下载体积超出预期')
                    h.update(chunk)
                    try:
                        out.write(chunk)
                    except OSError as exc:
                        raise artifacts.DebianArtifactError('debian_disk_write_failed', f'写入本地缓存盘失败（{exc.errno or type(exc).__name__}）') from None
                    now = time.monotonic()
                    if has_fallback:
                        if slow_since is None:
                            slow_since = now_init
                        slow_bytes += len(chunk)
                        elapsed_slow = now - slow_since
                        if elapsed_slow >= _MIRROR_SLOW_WINDOW_SECONDS:
                            if slow_bytes / elapsed_slow < _MIRROR_MIN_RATE_BYTES:
                                raise artifacts.DebianArtifactError('debian_mirror_slow', f'{source_label}下载速率过低，切换回退源')
                            slow_since = now
                            slow_bytes = 0
                    if callable(progress_cb) and (now - last_report >= 1.5 or total == candidate.size_bytes):
                        fraction = min(1.0, total / candidate.size_bytes)
                        pct = 26 + int(11 * fraction)
                        speed = (total - last_total) / max(now - last_report, 0.001) / 1048576
                        mib = total / (1024 * 1024)
                        prefix = f'正在下载官方 Debian 13 {arch_label} 镜像' if source_key == 'official' else f'正在经 {source_label} 下载 Debian 13 {arch_label} 官方镜像（完成后校验 {algo_label}）'
                        progress_cb('downloading_debian', pct, f'{prefix}（{fraction:.1%}，{mib:.1f} / {candidate.size_bytes / 1048576:.1f} MiB，{speed:.2f} MiB/s）')
                        last_report = now
                        last_total = total
                try:
                    out.flush()
                    os.fsync(out.fileno())
                except OSError as exc:
                    raise artifacts.DebianArtifactError('debian_disk_write_failed', f'刷盘保存本地缓存失败（{exc.errno or type(exc).__name__}）') from None
            if total < candidate.size_bytes:
                raise artifacts.DebianArtifactError('debian_short_read', 'Debian 13 镜像下载不完整（连接提前中断）')
            if total != candidate.size_bytes or h.hexdigest() != candidate.digest:
                raise artifacts.DebianArtifactError('debian_digest_mismatch', 'Debian 13 官方镜像校验和不匹配')
            try:
                pcompat.harden_private_path(tmp_path, is_dir=False)
                os.replace(str(tmp_path), str(target))
                if pcompat.IS_WINDOWS:
                    pcompat.harden_private_path(target, is_dir=False)
            except OSError as exc:
                raise artifacts.DebianArtifactError('debian_disk_write_failed', f'保存 Debian 13 镜像缓存失败（{exc.errno or type(exc).__name__}）') from None
            diag.record_download_event(
                component='debian_image', stage='success', state_dir=state_dir,
                mirror_key=source_key, artifact_key=candidate.key, url=candidate.url, url_route='debian_cloud_image',
                proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                http_status=resp_status or 200, redirect_count=redir_count,
                bytes_downloaded=total, expected_bytes=candidate.size_bytes,
                duration_ms=int((time.monotonic() - t_cand) * 1000), sha256_matched=True,
            )
            return (target, source_key) if return_source else target
        except artifacts.DebianArtifactError as exc:
            st_kind = 'cancelled' if exc.code == 'golden_build_cancelled' else (
                'mirror_fallback' if (exc.code in _FALLBACK_ARTIFACT_ERROR_CODES and has_fallback) else 'error'
            )
            diag.record_download_event(
                component='debian_image', stage=st_kind, state_dir=state_dir,
                mirror_key=source_key, artifact_key=candidate.key, url=candidate.url, url_route='debian_cloud_image',
                proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                http_status=resp_status, redirect_count=redir_count,
                error_code=exc.code, exc=exc, bytes_downloaded=total, expected_bytes=candidate.size_bytes,
                duration_ms=int((time.monotonic() - t_cand) * 1000),
                sha256_matched=False if exc.code == 'debian_digest_mismatch' else None,
            )
            if exc.code not in _FALLBACK_ARTIFACT_ERROR_CODES or not has_fallback:
                if len(candidates) > 1 and exc.code in _FALLBACK_ARTIFACT_ERROR_CODES:
                    failures.append(f'{source_key}:{_short_download_error(exc)}')
                    raise artifacts.DebianArtifactError('debian_download_failed', f'Debian 13 镜像下载失败（{", ".join(failures)}）') from None
                raise
            failures.append(f'{source_key}:{_short_download_error(exc)}')
            if callable(progress_cb):
                progress_cb('downloading_debian', 26, f'{source_label}下载失败（{_short_download_error(exc)}），改用官方源下载…')
        except (OSError, http.client.HTTPException) as exc:
            diag.record_download_event(
                component='debian_image', stage='mirror_fallback' if has_fallback else 'error', state_dir=state_dir,
                mirror_key=source_key, artifact_key=candidate.key, url=candidate.url, url_route='debian_cloud_image',
                proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                http_status=getattr(exc, 'code', None) if isinstance(getattr(exc, 'code', None), int) else resp_status,
                redirect_count=redir_count,
                error_code=_short_download_error(exc).lower(), exc=exc,
                bytes_downloaded=total, expected_bytes=candidate.size_bytes,
                duration_ms=int((time.monotonic() - t_cand) * 1000),
            )
            reason = _short_download_error(exc)
            failures.append(f'{source_key}:{reason}')
            if not has_fallback:
                if len(candidates) == 1:
                    raise
                raise artifacts.DebianArtifactError('debian_download_failed', f'Debian 13 镜像下载失败（{", ".join(failures)}）') from None
            if callable(progress_cb):
                progress_cb('downloading_debian', 26, f'{source_label}下载失败（{reason}），改用官方源下载…')
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
    raise artifacts.DebianArtifactError('debian_download_failed', f'Debian 13 镜像下载失败（{", ".join(failures)}）')


def ensure_debian_base_tar(
    state_dir: Path,
    *,
    staged_tar: Path | None = None,
    proxy_port: int | None = None,
    mirror: str = 'official',
    progress_cb=None,
    cancel_check=None,
    return_source: bool = False,
) -> Path | tuple[Path, str]:
    return ensure_debian_base_image(
        state_dir,
        arch='arm64',
        staged_file=staged_tar,
        proxy_port=proxy_port,
        mirror=mirror,
        progress_cb=progress_cb,
        cancel_check=cancel_check,
        return_source=return_source,
    )


def _build_ok_token(build_nonce: str) -> str:
    """Compute the expected runtime BUILD_OK token so raw script echoes cannot forge success."""
    return hashlib.sha256(f'{build_nonce}:BUILD_OK'.encode('ascii')).hexdigest()


def _build_builder_script(
    *,
    proxy_port: int | None,
    mirror: str = 'official',
    mirror_direct: bool = False,
    guest_arch: str = 'arm64',
    use_serial_markers: bool = False,
    build_nonce: str = '',
) -> str:
    if guest_arch not in ('arm64', 'amd64'):
        raise artifacts.DebianArtifactError('invalid_arch', f'不支持的构建架构：{guest_arch}')
    mirror_key = artifacts.validate_debian_mirror(mirror)
    proxy_lines = ''
    if proxy_port:
        proxy_lines = (
            f'export http_proxy="http://192.168.127.254:{proxy_port}"\n'
            f'export https_proxy="http://192.168.127.254:{proxy_port}"\n'
            'export HTTP_PROXY="$http_proxy"\n'
            'export HTTPS_PROXY="$https_proxy"\n'
            'export no_proxy="127.0.0.1,localhost"\n'
            'export NO_PROXY="$no_proxy"\n'
        )
    extra_pkgs = ' davfs2' if use_serial_markers else ''
    gui_pkgs = (
        "  ca-certificates curl gnupg dbus-x11 xauth x11-xserver-utils \\\n"
        "  openbox tint2 lxterminal tigervnc-standalone-server tigervnc-tools \\\n"
        f"  {' '.join(artifacts.PINYIN_PACKAGES)}{extra_pkgs} chromium xdg-utils fonts-liberation fonts-dejavu-core fonts-noto-cjk \\\n"
        "  libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libgbm1 libasound2t64 libgtk-3-0"
    )
    dmesg_helper = (
        '_gvm_format_dmesg() {\n'
        '  local _raw _cnt _p="${1:-}"\n'
        '  _raw="$(timeout -k 2 3 dmesg -T -l err,crit,alert,emerg 2>/dev/null || true)"\n'
        '  [ -z "$_raw" ] && return 0\n'
        '  printf \'%s--- guest kernel messages (err+), may be unrelated ---\\n\' "$_p"\n'
        '  _cnt="$(printf \'%s\\n\' "$_raw" | wc -l | tr -d \'[:space:]\')"\n'
        '  if [ "${_cnt:-0}" -le 30 ]; then\n'
        '    printf \'%s\\n\' "$_raw" | cut -c 1-300 | sed "s/^/${_p}/"\n'
        '  else\n'
        '    printf \'%s\\n\' "$_raw" | head -n 10 | cut -c 1-300 | sed "s/^/${_p}/"\n'
        '    printf \'%s... (%s lines omitted) ...\\n\' "$_p" "$((_cnt - 30))"\n'
        '    printf \'%s\\n\' "$_raw" | tail -n 20 | cut -c 1-300 | sed "s/^/${_p}/"\n'
        '  fi\n'
        '}\n'
        '_gvm_start_sysrq_watchdog() {\n'
        '  local _wd_secs="${1:-15}"\n'
        '  (\n'
        '    set +eu\n'
        '    if [ "${BASH_VERSINFO[0]:-0}" -ge 4 ]; then\n'
        '      eval \'coproc _gvm_wd_p { read -r _ || true; }; read -t "$_wd_secs" -u "${_gvm_wd_p[0]}" || true\'\n'
        '    else\n'
        '      sleep "$_wd_secs" 2>/dev/null || true\n'
        '    fi\n'
        '    echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true\n'
        '    echo o > /proc/sysrq-trigger 2>/dev/null || true\n'
        '  ) </dev/null >/dev/null 2>&1 &\n'
        '}\n'
        '_gvm_rootfs_healthy() {\n'
        '  local _dev _mnt _fs _opts _rest _rw_ok=0 _ec_found=0 _ec_f _ec_val\n'
        '  while read -r _dev _mnt _fs _opts _rest; do\n'
        '    if [ "$_mnt" = "/" ]; then\n'
        '      case ",$_opts," in\n'
        '        *,rw,*) _rw_ok=1 ;;\n'
        '      esac\n'
        '    fi\n'
        '  done < /proc/mounts\n'
        '  [ "$_rw_ok" -eq 1 ] || { echo "ERROR: root filesystem is not mounted rw" >&2; return 1; }\n'
        '  for _ec_f in /sys/fs/ext4/*/errors_count; do\n'
        '    [ -f "$_ec_f" ] || continue\n'
        '    _ec_found=1\n'
        '    _ec_val="$(cat "$_ec_f" 2>/dev/null | tr -d \'[:space:]\')"\n'
        '    if [ "$_ec_val" != "0" ]; then\n'
        '      echo "ERROR: ext4 errors_count non-zero ($_ec_f=$_ec_val)" >&2\n'
        '      return 1\n'
        '    fi\n'
        '  done\n'
        '  [ "$_ec_found" -eq 1 ] || { echo "ERROR: no /sys/fs/ext4/*/errors_count found" >&2; return 1; }\n'
        '  return 0\n'
        '}\n'
        '_gvm_integrity_gate() {\n'
        '  _gvm_rootfs_healthy || return 1\n'
        '  local _dev _mnt _fs _opts _rest _root_dev="" _root_base="" _dmesg_out _hits\n'
        '  while read -r _dev _mnt _fs _opts _rest; do\n'
        '    if [ "$_mnt" = "/" ]; then _root_dev="$_dev"; fi\n'
        '  done < /proc/mounts\n'
        '  case "$_root_dev" in\n'
        '    /dev/nvme*p[0-9]*) _root_base="${_root_dev#/dev/}"; _root_base="${_root_base%p[0-9]*}" ;;\n'
        '    /dev/*) _root_base="${_root_dev#/dev/}"; _root_base="${_root_base%%[0-9]*}" ;;\n'
        '  esac\n'
        '  if ! _dmesg_out="$(timeout -k 2 5 dmesg -l err,crit,alert,emerg 2>&1)"; then\n'
        '    echo "ERROR: dmesg failed during build integrity gate" >&2\n'
        '    return 1\n'
        '  fi\n'
        '  _hits="$(printf \'%s\\n\' "$_dmesg_out" | grep -E \'EXT4-fs error|Remounting filesystem read-only|Aborting journal\' || true)"\n'
        '  if [ -n "$_root_base" ]; then\n'
        '    _dev_hits="$(printf \'%s\\n\' "$_dmesg_out" | grep -E "(Buffer I/O error|critical medium error|critical target error|I/O error, dev).*\\b${_root_base}[0-9a-z]*\\b" || true)"\n'
        '  else\n'
        '    _dev_hits="$(printf \'%s\\n\' "$_dmesg_out" | grep -E \'Buffer I/O error|critical medium error|critical target error|I/O error, dev\' || true)"\n'
        '  fi\n'
        '  if [ -n "$_hits" ] || [ -n "$_dev_hits" ]; then\n'
        '    echo "ERROR: kernel block/ext4 error detected during build integrity gate:" >&2\n'
        '    [ -n "$_hits" ] && printf \'%s\\n\' "$_hits" >&2\n'
        '    [ -n "$_dev_hits" ] && printf \'%s\\n\' "$_dev_hits" >&2\n'
        '    return 1\n'
        '  fi\n'
        '  return 0\n'
        '}\n'
    )
    if use_serial_markers:
        if not build_nonce or not re.fullmatch(r'[0-9a-f]{16,64}', build_nonce):
            raise ValueError('build_nonce must be a 16..64 char lowercase hex token for serial markers')
        setup_io = (
            f'BUILD_NONCE="{build_nonce}"\n'
            'exec > >(tee /dev/ttyS0) 2>&1\n'
            'stage=setup\n'
            f'{dmesg_helper}'
            'gvm_on_exit() {\n'
            '  local rc=$?\n'
            '  set +eu\n'
            '  set +o pipefail\n'
            '  if [ "$rc" -eq 0 ]; then\n'
            '    return 0\n'
            '  fi\n'
            '  printf \'\\nGVM_FAILED=%s %s %s\\n\' "$BUILD_NONCE" "${stage:-unknown}" "$rc" >> /dev/ttyS0 2>/dev/null || true\n'
            '  _gvm_start_sysrq_watchdog 15\n'
            '  _gvm_format_dmesg "| " >> /dev/ttyS0 2>/dev/null || true\n'
            '  exec >&- 2>&- || true\n'
            '  sleep 1 2>/dev/null || true\n'
            '  sync 2>/dev/null || true\n'
            '  poweroff -ff 2>/dev/null || { echo 1 > /proc/sys/kernel/sysrq 2>/dev/null; echo o > /proc/sysrq-trigger 2>/dev/null; }\n'
            '}\n'
            'trap gvm_on_exit EXIT\n'
            'emit_step() { printf "\\nGVM_STEP=%s\\n" "$1" > /dev/ttyS0; }\n'
            'emit_apt() { printf "\\nGVM_APT=%s %s %s\\n" "$1" "$2" "$3" > /dev/ttyS0; }\n'
            'emit_mirror_state() { printf "\\nGVM_MIRROR_STATE=%s %s\\n" "$BUILD_NONCE" "$1" > /dev/ttyS0; }\n'
        )
        emit_ok_final = (
            'if timeout -k 5 60 fstrim -v / 2>&1; then echo "fstrim: ok"; else echo "fstrim: skipped/failed (non-fatal)"; fi\n'
            'sync\n'
            'stage=integrity_gate\n'
            '_gvm_integrity_gate || exit 1\n'
            '_ok_tok="$(printf \'%s:BUILD_OK\' "$BUILD_NONCE" | sha256sum | awk \'{print $1}\')"\n'
            'printf "\\nGVM_BUILD_OK=%s\\n" "${_ok_tok}" > /dev/ttyS0\n'
            'sync\n'
            'sleep 1\n'
        )
        davfs_cleanup = (
            'command -v mount.davfs >/dev/null\n'
            'rm -f /etc/davfs2/secrets\n'
            'if [ -f /etc/davfs2/secrets ] || grep -qE \'\\bdavfs\\b\' /etc/fstab 2>/dev/null; then\n'
            '  echo "ERROR: davfs2 residue detected" >&2\n'
            '  exit 1\n'
            'fi\n'
        )
    else:
        setup_io = (
            'stage=setup\n'
            f'{dmesg_helper}'
            'gvm_on_exit() {\n'
            '  local rc=$?\n'
            '  set +eu\n'
            '  set +o pipefail\n'
            '  if [ "$rc" -eq 0 ]; then\n'
            '    return 0\n'
            '  fi\n'
            '  printf \'%s %s\\n\' "${stage:-unknown}" "$rc" > /mnt/gvm-out/failed 2>/dev/null || true\n'
            '  _gvm_start_sysrq_watchdog 15\n'
            '  local _kmsg\n'
            '  _kmsg="$(_gvm_format_dmesg "" 2>/dev/null || true)"\n'
            '  if [ -n "$_kmsg" ]; then\n'
            '    printf \'%s\\n\' "$_kmsg" > /mnt/gvm-out/kernel.log 2>/dev/null || true\n'
            '    printf \'%s\\n\' "$_kmsg" >> /dev/hvc0 2>/dev/null || true\n'
            '  fi\n'
            '  exec >&- 2>&- || true\n'
            '  sleep 1 2>/dev/null || true\n'
            '  sync 2>/dev/null || true\n'
            '  poweroff -ff 2>/dev/null || { echo 1 > /proc/sys/kernel/sysrq 2>/dev/null; echo o > /proc/sysrq-trigger 2>/dev/null; }\n'
            '}\n'
            'trap gvm_on_exit EXIT\n'
            'mkdir -p /mnt/gvm-out\n'
            'mount -t virtiofs gvm-out /mnt/gvm-out\n'
            'exec > >(tee /mnt/gvm-out/build.log /dev/hvc0) 2>&1\n'
            'emit_step() { echo "STEP=$1" > /mnt/gvm-out/step.txt; }\n'
            'emit_apt() { echo "$1 $2 $3" > /mnt/gvm-out/apt.tmp 2>/dev/null && mv /mnt/gvm-out/apt.tmp /mnt/gvm-out/apt 2>/dev/null; }\n'
            'emit_mirror_state() { printf \'%s\\n\' "$1" > /mnt/gvm-out/mirror-state.txt 2>/dev/null || true; }\n'
        )
        emit_ok_final = (
            'if timeout -k 5 60 fstrim -v / 2>&1; then echo "fstrim: ok"; else echo "fstrim: skipped/failed (non-fatal)"; fi\n'
            'sync\n'
            'stage=integrity_gate\n'
            '_gvm_integrity_gate || exit 1\n'
            'echo "OK" > /mnt/gvm-out/BUILD_OK\n'
            'sync\n'
        )
        davfs_cleanup = ''

    mirror_setup = 'emit_mirror_state official\n'
    mirror_restore = ''
    mirror_verify = ''
    gui_install_block = (
        'for _i in 1 2 3; do apt-get update -y && break || { rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 3; }; done\n'
        'install_packages --no-install-recommends \\\n'
        f'{gui_pkgs}'
    )
    if mirror_key != 'official':
        mirror_host = artifacts.DEBIAN_MIRRORS[mirror_key].apt_host
        all_mirror_hosts_re = '|'.join(
            spec.apt_host.replace('.', r'\.')
            for k, spec in artifacts.DEBIAN_MIRRORS.items()
            if k != 'official'
        )
        direct_block = ''
        if proxy_port and mirror_direct:
            direct_block = (
                f'MIRROR_IPS="$(getent ahostsv4 {mirror_host} 2>/dev/null | awk \'{{print $1}}\' | sort -u || true)"\n'
                'if [ -n "$MIRROR_IPS" ] && ! printf "%s\\n" "$MIRROR_IPS" | grep -qE '
                '\'^(0\\.|10\\.|127\\.|169\\.254\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|192\\.168\\.|100\\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\\.|198\\.1[89]\\.|22[4-9]\\.|23[0-9]\\.|24[0-9]\\.|25[0-5]\\.)\'; then\n'
                '  cat <<\'DIRECTCFG\' > /etc/apt/apt.conf.d/79gold-mirror-direct\n'
                f'Acquire::https::Proxy::{mirror_host} "DIRECT";\n'
                f'Acquire::http::Proxy::{mirror_host} "DIRECT";\n'
                'DIRECTCFG\n'
                'fi\n'
            )
        mirror_setup = (
            'MIRROR_ACTIVE=0\n'
            'restore_official_mirrors() {\n'
            '  if [ -f /root/.gold-apt-mirrors.orig/debian.list ]; then\n'
            '    cp -f /root/.gold-apt-mirrors.orig/debian.list /etc/apt/mirrors/debian.list\n'
            '  fi\n'
            '  if [ -f /root/.gold-apt-mirrors.orig/debian-security.list ]; then\n'
            '    cp -f /root/.gold-apt-mirrors.orig/debian-security.list /etc/apt/mirrors/debian-security.list\n'
            '  fi\n'
            '  rm -f /etc/apt/apt.conf.d/79gold-mirror-direct\n'
            '}\n'
            '_clean_sources="$(sed \'s/#.*//\' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true)"\n'
            '_has_main_mirror=0\n'
            '_has_sec_mirror=0\n'
            'if printf \'%s\\n\' "$_clean_sources" | grep -qE \'^[[:space:]]*URIs:[[:space:]]*mirror[+]file:(/|///)etc/apt/mirrors/debian[.]list([[:space:]]|$)\'; then _has_main_mirror=1; fi\n'
            'if printf \'%s\\n\' "$_clean_sources" | grep -qE \'^[[:space:]]*URIs:[[:space:]]*mirror[+]file:(/|///)etc/apt/mirrors/debian-security[.]list([[:space:]]|$)\'; then _has_sec_mirror=1; fi\n'
            'if [ -f /etc/apt/mirrors/debian.list ] && [ -f /etc/apt/mirrors/debian-security.list ] && [ "$_has_main_mirror" -eq 1 ] && [ "$_has_sec_mirror" -eq 1 ]; then\n'
            '  mkdir -p /root/.gold-apt-mirrors.orig\n'
            '  [ -f /root/.gold-apt-mirrors.orig/debian.list ] || cp -a /etc/apt/mirrors/debian.list /root/.gold-apt-mirrors.orig/debian.list\n'
            '  [ -f /root/.gold-apt-mirrors.orig/debian-security.list ] || cp -a /etc/apt/mirrors/debian-security.list /root/.gold-apt-mirrors.orig/debian-security.list\n'
            f"  printf 'https://{mirror_host}/debian\\tpriority:1\\nhttps://deb.debian.org/debian\\tpriority:2\\n' > /etc/apt/mirrors/debian.list\n"
            f"  printf 'https://{mirror_host}/debian-security\\tpriority:1\\nhttps://deb.debian.org/debian-security\\tpriority:2\\n' > /etc/apt/mirrors/debian-security.list\n"
            '  MIRROR_ACTIVE=1\n'
            '  emit_mirror_state active\n'
            f'{direct_block}'
            'else\n'
            '  _miss=""\n'
            '  [ -f /etc/apt/mirrors/debian.list ] || _miss="${_miss} missing:/etc/apt/mirrors/debian.list"\n'
            '  [ -f /etc/apt/mirrors/debian-security.list ] || _miss="${_miss} missing:/etc/apt/mirrors/debian-security.list"\n'
            '  [ "$_has_main_mirror" -eq 1 ] || _miss="${_miss} debian.sources-no-main-mirror-uri"\n'
            '  [ "$_has_sec_mirror" -eq 1 ] || _miss="${_miss} debian.sources-no-security-mirror-uri"\n'
            '  echo "WARNING: APT mirror preconditions failed (${_miss# }); continuing with official Debian mirrors" >&2\n'
            '  emit_mirror_state inactive\n'
            'fi\n\n'
        )
        gui_install_block = (
            'if [ "$MIRROR_ACTIVE" -eq 1 ]; then\n'
            '  if ! ( (for _i in 1 2 3; do apt-get -o Acquire::Retries=2 update -y && break || { rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 3; }; done) && install_packages -o Acquire::Retries=2 --no-install-recommends \\\n'
            f'{gui_pkgs}); then\n'
            '    if ! _gvm_rootfs_healthy; then\n'
            '      echo "ERROR: root filesystem unhealthy after APT failure; aborting without official fallback" >&2\n'
            '      exit 1\n'
            '    fi\n'
            '    echo "Mirror APT failed, falling back to official Debian mirrors" >&2\n'
            '    emit_mirror_state fallback\n'
            '    restore_official_mirrors\n'
            '    dpkg --configure -a || true\n'
            '    rm -rf /var/lib/apt/lists/*\n'
            '    for _i in 1 2 3; do apt-get update -y && break || { rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 3; }; done\n'
            '    install_packages --no-install-recommends \\\n'
            f'{gui_pkgs}\n'
            '  fi\n'
            'else\n'
            '  for _i in 1 2 3; do apt-get update -y && break || { rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 3; }; done\n'
            '  install_packages --no-install-recommends \\\n'
            f'{gui_pkgs}\n'
            'fi'
        )
        mirror_restore = (
            'restore_official_mirrors\n'
            'if [ "$MIRROR_ACTIVE" -eq 1 ]; then\n'
            '  for _f in debian.list debian-security.list; do\n'
            '    if ! cmp -s "/root/.gold-apt-mirrors.orig/$_f" "/etc/apt/mirrors/$_f"; then\n'
            '      echo "ERROR: $_f not restored to official mirror" >&2\n'
            '      exit 1\n'
            '    fi\n'
            '  done\n'
            'fi\n'
            'rm -rf /root/.gold-apt-mirrors.orig\n'
        )
        mirror_verify = (
            f"if [ -e /etc/apt/apt.conf.d/79gold-mirror-direct ] || grep -rqE '{all_mirror_hosts_re}' /etc/apt/ || ( [ \"$MIRROR_ACTIVE\" -eq 1 ] && ( ! grep -q 'deb.debian.org' /etc/apt/mirrors/debian.list || ! grep -q 'deb.debian.org' /etc/apt/mirrors/debian-security.list ) ); then\n"
            '  echo "ERROR: apt mirror residue detected" >&2\n'
            '  exit 1\n'
            'fi\n'
        )
    return f"""#!/usr/bin/env bash
set -euo pipefail
set +x
{setup_io}export DEBIAN_FRONTEND=noninteractive
{proxy_lines}
sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 2>/dev/null || true
if mount -o remount,nodiscard / 2>&1; then
  echo "rootfs remount nodiscard: ok"
else
  echo "rootfs remount nodiscard: skipped/failed (non-fatal)"
fi
systemctl stop --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service 2>/dev/null || true
if [ -f /etc/apt/sources.list.d/debian.sources ]; then
  sed -i 's/^Types: deb deb-src$/Types: deb/' /etc/apt/sources.list.d/debian.sources
  sed -i 's/ trixie-backports//g' /etc/apt/sources.list.d/debian.sources
fi
cat <<'APTCFG' > /etc/apt/apt.conf.d/80gold-retries
Acquire::Retries "5";
Acquire::http::Timeout "30";
Acquire::https::Timeout "30";
Acquire::ForceIPv4 "true";
Acquire::Languages "none";
DPkg::Lock::Timeout "600";
APTCFG

install_packages() {{
  apt-get -o APT::Status-Fd=3 install -y "$@" 3> >(set +e; while IFS=: read -r kind pkg pct rest; do
    if [[ $kind == dlstatus || $kind == pmstatus ]]; then
      emit_apt "$stage" "$kind" "$pct"
    fi
  done)
}}

{mirror_setup}stage=gui_deps
emit_step gui_deps
{gui_install_block}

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
cat <<'CURLRC' > /home/golduser/.curlrc
connect-timeout = 30
speed-limit = 10240
speed-time = 60
retry = 3
CURLRC
chown golduser:golduser /home/golduser/.curlrc
chmod 0600 /home/golduser/.curlrc
for _i in 1 2 3; do timeout 900 runuser -u golduser -- env http_proxy="${{http_proxy:-}}" https_proxy="${{https_proxy:-}}" HTTP_PROXY="${{HTTP_PROXY:-}}" HTTPS_PROXY="${{HTTPS_PROXY:-}}" no_proxy="${{no_proxy:-}}" NO_PROXY="${{NO_PROXY:-}}" bash -c 'curl -fsSL --connect-timeout 30 --max-time 300 https://claude.ai/install.sh | bash' && break || {{ rc=$?; [ "$_i" -eq 3 ] && exit "$rc"; sleep 5; }}; done
rm -f /home/golduser/.curlrc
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

{mirror_restore}apt-get clean
rm -rf /var/lib/apt/lists/*
cloud-init clean --logs --machine-id || {{ echo "cloud-init clean failed, using shell fallback" >&2; rm -rf /var/lib/cloud/instances /var/lib/cloud/instance /var/lib/cloud/sem /var/lib/cloud/data /var/log/cloud-init*; }}
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed /etc/ssh/ssh_host_*
rm -rf /home/golduser/.cache /tmp/*
find /var/log -type f -delete
{davfs_cleanup}{mirror_verify}{emit_ok_final}trap - EXIT
set +e
timeout 10 systemctl --no-block poweroff 2>/dev/null || true
sleep 5
sync
echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
echo s > /proc/sysrq-trigger 2>/dev/null || true
sleep 1
echo u > /proc/sysrq-trigger 2>/dev/null || true
sleep 1
poweroff -ff 2>/dev/null || echo o > /proc/sysrq-trigger 2>/dev/null || poweroff
"""


def _make_builder_seed(
    seed_iso: Path,
    *,
    work_root: Path,
    proxy_port: int | None,
    mirror: str = 'official',
    mirror_direct: bool = False,
    guest_arch: str = 'arm64',
    use_serial_markers: bool = False,
    build_nonce: str = '',
) -> None:
    script = _build_builder_script(
        proxy_port=proxy_port,
        mirror=mirror,
        mirror_direct=mirror_direct,
        guest_arch=guest_arch,
        use_serial_markers=use_serial_markers,
        build_nonce=build_nonce,
    )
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
            check=True, capture_output=True, text=True, timeout=60,
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _parse_serial_markers_ex(
    serial_path: Path,
    expected_nonce: str,
    *,
    require_newline: bool = False,
) -> tuple[str, str | None, str | None, bool, str | None]:
    """Parse line-start anchored structured GVM_* markers from builder serial log.

    Splits on both `\\r` and `\\n` before matching `^GVM_*` so progress lines using
    carriage returns never hide subsequent markers, while mid-line text (e.g. dmesg
    lines prefixed with `| `) can never spoof a marker.
    When `require_newline=True` (live polling while VM is still writing), an
    unterminated trailing partial line is skipped until flushed (L-4).
    Returns (last_step, last_apt, failed_marker, ok_matched, mirror_state).
    """
    if not serial_path.is_file():
        return '', None, None, False, None
    last_step = ''
    last_apt: str | None = None
    failed_marker: str | None = None
    ok_matched = False
    mirror_state: str | None = None
    ok_token = _build_ok_token(expected_nonce)
    # GVM_BUILD_OK carries the 256-bit preimage SHA-256(nonce:BUILD_OK), so allow
    # preceding kernel serial noise on the same line (P2-10); line-anchor all other
    # markers after splitting on \r and \n (R-6) so dmesg lines cannot spoof markers
    # (note: if kernel printk collides on the same line as GVM_FAILED, host degrades
    # safely to unmarked failure rather than falsely succeeding — L-4).
    ok_re = re.compile(r'(?:^|\s)GVM_BUILD_OK=([0-9a-f]{64})(?:\s|$)')
    step_re = re.compile(r'^GVM_STEP=([A-Za-z0-9_.-]+)(?:\s*$)')
    apt_re = re.compile(r'^GVM_APT=([^\r\n]+)$')
    fail_re = re.compile(rf'^GVM_FAILED={re.escape(expected_nonce)}\s+([^\r\n]+)$')
    mirror_re = re.compile(rf'^GVM_MIRROR_STATE={re.escape(expected_nonce)}\s+([a-z]+)(?:\s*$)')
    try:
        with serial_path.open('r', encoding='utf-8', errors='replace') as fin:
            for raw in fin:
                if require_newline and not (raw.endswith('\n') or raw.endswith('\r')):
                    continue
                for line in raw.replace('\r', '\n').splitlines():
                    if line.startswith('| '):
                        continue
                    m_step = step_re.match(line)
                    if m_step:
                        last_step = 'STEP=' + m_step.group(1).strip()
                    m_apt = apt_re.match(line)
                    if m_apt:
                        last_apt = m_apt.group(1).strip()
                    m_fail = fail_re.match(line)
                    if m_fail:
                        failed_marker = m_fail.group(1).strip()
                    m_ok = ok_re.search(line)
                    if m_ok and m_ok.group(1) == ok_token:
                        ok_matched = True
                    m_mir = mirror_re.match(line)
                    if m_mir:
                        clean_m = _sanitize_mirror_effective(m_mir.group(1))
                        if clean_m is not None:
                            mirror_state = clean_m
    except OSError:
        pass
    return last_step, last_apt, failed_marker, ok_matched, mirror_state


def _parse_serial_markers(serial_path: Path, expected_nonce: str) -> tuple[str, str | None, str | None, bool]:
    """Parse structured GVM_* markers from builder serial log (4-tuple compatibility wrapper)."""
    step, apt, failed, ok, _mir = _parse_serial_markers_ex(serial_path, expected_nonce)
    return step, apt, failed, ok


def _qemu_escape(path: Path) -> str:
    """Escape commas in QEMU QemuOpts file= values."""
    return str(path).replace(',', ',,')


def _build_windows_qemu_cmd(
    *,
    qemu_bin: Path,
    ovmf_code: Path,
    efi: Path,
    disk: Path,
    seed_iso: Path,
    relay_port: int,
    serial_log: Path,
) -> list[str]:
    """Build fail-closed QEMU argv for Windows golden image build (-nodefaults, single netdev, no -no-shutdown)."""
    return [
        str(qemu_bin),
        '-no-user-config',
        '-machine', f'q35,accel={pcompat.windows_qemu_accel()}',
        '-cpu', pcompat.windows_qemu_cpu(),
        '-smp', '4',
        '-m', '4096',
        '-nodefaults',
        '-display', 'none',
        '-monitor', 'none',
        '-drive', f'if=pflash,format=raw,readonly=on,file={_qemu_escape(ovmf_code)}',
        '-drive', f'if=pflash,format=raw,file={_qemu_escape(efi)}',
        '-drive', f'if=virtio,format=qcow2,file={_qemu_escape(disk)}',
        '-drive', f'id=cd-seed,if=none,media=cdrom,readonly=on,format=raw,file={_qemu_escape(seed_iso)}',
        '-device', 'ide-cd,bus=ide.0,drive=cd-seed',
        '-netdev', f'socket,id=net0,connect=127.0.0.1:{relay_port}',
        '-device', f'virtio-net-pci,netdev=net0,mac={GUEST_MAC}',
        '-device', 'virtio-rng-pci',
        '-serial', f'file:{serial_log}',
    ]


def _build_golden_windows_qemu(
    state_dir: Path,
    source_dir: Path,
    *,
    staged_file: Path | None,
    disk_gib: int,
    proxy_port: int | None,
    mirror: str,
    mirror_direct: bool,
    job_id: str,
    build_timeout_seconds: float | None,
    cancel_check,
    set_policy_cb,
    report,
    set_mirror_effective_cb=None,
) -> dict:
    def _check_cancel() -> None:
        if callable(cancel_check) and cancel_check():
            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')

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
    _check_cancel()

    report('preparing_tools', 12, '正在校验并准备官方 Windows gvproxy 网络后端')
    gvproxy_bin = artifacts.ensure_debian_gvproxy(
        state_dir, allow_download=True, source_dir=source_dir, proxy_port=proxy_port, cancel_check=cancel_check
    )
    _check_cancel()

    report('preparing_tools', 20, '正在下载并校验官方 Linux AMD64 Mihomo 核心')
    artifacts.ensure_mihomo_linux(
        state_dir, allow_download=True, proxy_port=proxy_port, cancel_check=cancel_check, arch='amd64'
    )
    _check_cancel()

    dl_source_label = '官方源' if mirror == 'official' else artifacts.DEBIAN_MIRRORS[artifacts.DEBIAN_MIRRORS[mirror].cloud_mirror_key or 'official'].label
    report('downloading_debian', 26, f'正在获取并校验官方 Debian 13 AMD64 镜像（来源：{dl_source_label}）')
    img_res = ensure_debian_base_image(
        state_dir,
        arch='amd64',
        staged_file=staged_file,
        proxy_port=proxy_port,
        mirror=mirror,
        progress_cb=report,
        cancel_check=cancel_check,
        return_source=True,
    )
    base_qcow2, cloud_source = img_res if isinstance(img_res, tuple) else (img_res, 'official')
    _check_cancel()

    work_base = artifacts.tmp_root(state_dir)
    work = Path(tempfile.mkdtemp(prefix='gold-deb-builder-', dir=str(work_base))).resolve(strict=True)
    pcompat.harden_private_path(work, is_dir=True)
    build_succeeded = False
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
            env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
        )
        if resize_res.returncode != 0:
            raise artifacts.DebianArtifactError('qcow2_resize_failed', '无法调整 Debian qcow2 磁盘容量')
        _check_cancel()

        build_nonce = secrets.token_hex(16)
        seed_iso = work / 'seed.iso'
        _make_builder_seed(
            seed_iso,
            work_root=work,
            proxy_port=proxy_port,
            mirror=mirror,
            mirror_direct=mirror_direct,
            guest_arch='amd64',
            use_serial_markers=True,
            build_nonce=build_nonce,
        )
        _check_cancel()

        build_policy = debian_policy.DebianBuildPacketPolicy(proxy_port=proxy_port, guest_mac=GUEST_MAC)
        set_policy_cb(build_policy)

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

        job_obj: pcompat.WindowsJobObject | None = None
        backend_log = None
        backend: subprocess.Popen | None = None
        relay: qemu_net_relay.QemuPacketRelay | None = None
        child: subprocess.Popen | None = None
        serial_log = work / 'serial.log'
        try:
            job_obj = pcompat.WindowsJobObject()
            backend_log = (work / 'gvproxy.log').open('wb')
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
                policy=build_policy,
                expected_peer_pid_fn=lambda: child.pid if child is not None else None,
                peer_pid_lookup_fn=pcompat.lookup_loopback_peer_pid if pcompat.IS_WINDOWS else None,
            )
            relay.connect_backend(timeout=15.0, expected_backend_pid=backend.pid)
            eta_hint = '（TCG 软件模拟开发模式，耗时较长）' if tcg_dev else '（通常 5-15 分钟）'
            report('installing_desktop_claude', 45, f'正在启动隔离 QEMU VM 安装桌面环境、Chromium 与官方 Claude Desktop{eta_hint}')
            qemu_cmd = _build_windows_qemu_cmd(
                qemu_bin=qemu_bin,
                ovmf_code=ovmf_code,
                efi=efi,
                disk=disk,
                seed_iso=seed_iso,
                relay_port=relay.listen_port,
                serial_log=serial_log,
            )
            child = pcompat.popen_in_job(
                qemu_cmd,
                job_obj,
                stdin=subprocess.DEVNULL, cwd=str(qemu_bin.parent),
                env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
            )

            timeout_secs = _resolve_build_timeout_seconds(build_timeout_seconds, tcg_dev=tcg_dev)
            t_start = time.monotonic()
            t_end = t_start + timeout_secs
            stall_limit = _STALL_ABORT_SECONDS * 2.0 if tcg_dev else _STALL_ABORT_SECONDS
            last_step = ''
            last_poll = t_start - 2
            received = 0
            total_received = 0
            rate_window: deque[tuple[float, int]] = deque()
            last_activity_at = t_start
            last_progress_sig = ('', '', -1)
            blocked_since: float | None = None

            while child.poll() is None and time.monotonic() < t_end:
                _check_cancel()
                if backend.poll() is not None:
                    raise artifacts.DebianArtifactError('gvproxy_exited', '构建网络后端 gvproxy 异常退出')
                try:
                    step_rx = relay.step(timeout=0.05)
                except Exception as exc:
                    # Fail closed: any relay/policy/protocol error kills the VM immediately.
                    job_obj.terminate_all()
                    raise artifacts.DebianArtifactError('relay_error', f'构建网络中继异常中止（{type(exc).__name__}）') from None
                received += step_rx
                total_received += step_rx
                now = time.monotonic()
                if now - last_poll >= 1.0:
                    _check_cancel()
                    cur, apt_line, failed_marker, _ok, mir_eff = _parse_serial_markers_ex(
                        serial_log, build_nonce, require_newline=True
                    )
                    if mir_eff is not None and callable(set_mirror_effective_cb):
                        set_mirror_effective_cb(mir_eff)
                    serial_size = _safe_regular_size(serial_log)
                    progress_sig = (cur, apt_line or '', serial_size)
                    if received >= 4096 or progress_sig != last_progress_sig:
                        last_activity_at = now
                        last_progress_sig = progress_sig
                    rate_window.append((now, received))
                    while rate_window and now - rate_window[0][0] > 60.0:
                        rate_window.popleft()
                    if failed_marker is not None:
                        raise _format_guest_failure(failed_marker)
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
                    snap = build_policy.snapshot()
                    counters = snap.get('counters') or {}
                    if (proxy_port is None or mirror_direct) and counters.get('drop.non_public_ip', 0) >= 5 and total_received < 16384:
                        if blocked_since is None:
                            blocked_since = now
                        elif now - blocked_since >= _NETWORK_BLOCK_ABORT_SECONDS:
                            avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                            block_msg = (
                                '国内镜像直连出站被策略拦截（疑似本机代理 Fake-IP），请改用官方源后重试'
                                if proxy_port is not None
                                else '构建虚拟机出站被策略拦截（疑似本机代理 Fake-IP 或非公网 DNS 解析）'
                            )
                            diag.record_download_event(
                                component='golden_build', stage='error', state_dir=state_dir,
                                mirror_key=mirror, proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                                error_code='packet_drop_non_public_ip',
                            )
                            raise artifacts.DebianArtifactError(
                                'fake_ip_dns_detected',
                                _format_build_diagnostics(
                                    block_msg,
                                    last_step=last_step,
                                    avg_rate_mib=avg_rate,
                                    packet_stats=snap,
                                    job_id=job_id,
                                    proxy_port=proxy_port,
                                ),
                            )
                    else:
                        blocked_since = None
                    if now - last_activity_at >= stall_limit:
                        avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                        raise artifacts.DebianArtifactError(
                            'golden_build_stalled',
                            _format_build_diagnostics(
                                'Debian 13 母镜像构建长时间无进展，已提前中止且未发布不完整磁盘',
                                last_step=last_step,
                                avg_rate_mib=avg_rate,
                                packet_stats=snap,
                                job_id=job_id,
                                proxy_port=proxy_port,
                            ),
                        )
                    received = 0
                    last_poll = now

            _check_cancel()

            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                now = time.monotonic()
                avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                raise artifacts.DebianArtifactError(
                    'golden_build_timeout',
                    _format_build_diagnostics(
                        'Debian 13 母镜像构建超时，未发布不完整磁盘',
                        last_step=last_step,
                        avg_rate_mib=avg_rate,
                        packet_stats=build_policy.snapshot(),
                        job_id=job_id,
                        proxy_port=proxy_port,
                    ),
                )

            _cur, _apt, failed_marker, ok_matched, mir_eff = _parse_serial_markers_ex(serial_log, build_nonce)
            if mir_eff is not None and callable(set_mirror_effective_cb):
                set_mirror_effective_cb(mir_eff)
            if failed_marker is not None:
                raise _format_guest_failure(failed_marker)
            if child.returncode != 0 or not ok_matched:
                raise _format_unmarked_failure(_cur)

            report('importing_golden', 95, '正在校验并发布新代际 Debian 13 AMD64 母镜像')
            win_features = {
                'claude_desktop': True,
                'claude_cli': True,
                'chromium': True,
                'tint2': True,
                'lxterminal': True,
                'cjk_fonts': True,
                'apt_mirror': mirror,
                'cloud_image_source': cloud_source,
            }
            if mir_eff is not None:
                win_features['apt_mirror_effective'] = mir_eff
            meta = artifacts.import_golden_template(
                state_dir,
                disk,
                efi,
                disk_format='qcow2',
                guest_os='debian-13-amd64',
                logical_gib_override=float(disk_gib),
                qemu_img_bin=qemu_img,
                features=win_features,
            )
            build_succeeded = True
            report('completed', 100, f'Debian 13 AMD64 母镜像已构建完成（实占 {meta["allocated_mib"]} MiB）')
            return meta
        except Exception:
            try:
                cur_step, _apt, fail_m, ok_m = _parse_serial_markers(serial_log, build_nonce)
                print(
                    f'[debian_builder] Diagnostic: backend_rc={backend.poll() if backend else None} child_rc={child.poll() if child else None} '
                    f'relay_connected={relay.connected if relay else None} vm_closed={relay.vm_closed if relay else None} '
                    f'step={cur_step!r} failed_marker={fail_m!r} ok_matched={ok_m} policy={build_policy.snapshot()}',
                    file=sys.stderr,
                    flush=True,
                )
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
            if backend is not None and backend.poll() is None:
                backend.terminate()
                try:
                    backend.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    backend.kill()
                    backend.wait(timeout=5)
            if job_obj is not None:
                job_obj.terminate_all()
                job_obj.close()
            if backend_log is not None:
                backend_log.close()
    finally:
        if not build_succeeded:
            try:
                _preserve_failure_logs(state_dir, work, None, job_id)
            except OSError:
                pass
        shutil.rmtree(work, ignore_errors=True)


def build_golden_template(
    state_dir: Path,
    source_dir: Path,
    *,
    staged_tar: Path | None = None,
    disk_gib: int = 16,
    proxy_port: int | None = None,
    mirror: str = 'official',
    status_file: Path | None = None,
    job_id: str = 'cli-build',
    build_timeout_seconds: float | None = None,
    cancel_file: Path | None = None,
) -> dict:
    mirror_key = artifacts.validate_debian_mirror(mirror)
    effective_timeout = _resolve_build_timeout_seconds(build_timeout_seconds)
    started_at = _now_iso()
    cancel_requested = False
    prev_sigterm = None
    prev_sigint = None
    installed_signals = False
    build_policy: debian_policy.DebianBuildPacketPolicy | None = None

    def is_cancelled() -> bool:
        nonlocal cancel_requested
        if cancel_requested:
            return True
        if cancel_file is not None and cancel_file.exists() and not pcompat.is_reparse_or_symlink(cancel_file):
            cancel_requested = True
            return True
        return False

    def _check_cancelled() -> None:
        if is_cancelled():
            raise artifacts.DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')

    def _on_signal(_signum: int, _frame: object) -> None:
        nonlocal cancel_requested
        cancel_requested = True

    def _set_policy(pol: debian_policy.DebianBuildPacketPolicy) -> None:
        nonlocal build_policy
        build_policy = pol

    mirror_effective: str | None = None

    def _set_mirror_effective(state: str | None) -> None:
        nonlocal mirror_effective
        clean = _sanitize_mirror_effective(state)
        if clean is not None:
            mirror_effective = clean

    def report(phase: str, progress: int, message: str, error: str | None = None) -> None:
        _report_progress(
            status_file,
            job_id=job_id,
            phase=phase,
            progress=progress,
            message=message,
            started_at=started_at,
            error=error,
            packet_stats=build_policy.snapshot() if build_policy is not None else None,
            apt_mirror=mirror_key,
            apt_mirror_effective=mirror_effective,
            proxy_port_configured=proxy_port is not None,
            timeout_seconds=int(effective_timeout),
        )

    if threading.current_thread() is threading.main_thread():
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        prev_sigint = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
        installed_signals = True

    build_lock_fd: int | None = None
    try:
        build_lock_fd = _acquire_build_lock(state_dir)
        work_base = artifacts.tmp_root(state_dir)
        _cleanup_stale_builder_dirs(work_base)
        _check_cancelled()

        report('preparing_tools', 5, '正在检查网络环境并准备虚拟化构建组件')
        mirror_direct = _preflight_build_network(proxy_port=proxy_port, mirror=mirror_key)
        _check_cancelled()

        if pcompat.IS_WINDOWS:
            return _build_golden_windows_qemu(
                state_dir,
                source_dir,
                staged_file=staged_tar,
                disk_gib=disk_gib,
                proxy_port=proxy_port,
                mirror=mirror_key,
                mirror_direct=mirror_direct,
                job_id=job_id,
                build_timeout_seconds=effective_timeout,
                cancel_check=is_cancelled,
                set_policy_cb=_set_policy,
                report=report,
                set_mirror_effective_cb=_set_mirror_effective,
            )
        helper_bin = artifacts.ensure_helper_binary(source_dir, artifacts.debian_root(state_dir) / 'bin')
        disk_cache_override = artifacts.resolve_disk_cache_override(state_dir)
        _check_cancelled()

        report('preparing_tools', 12, '正在校验并准备 Red Hat 公证版 gvproxy 网络后端')
        gvproxy_bin = artifacts.ensure_debian_gvproxy(
            state_dir,
            allow_download=True,
            proxy_port=proxy_port,
            cancel_check=is_cancelled,
        )
        _check_cancelled()

        report('preparing_tools', 20, '正在下载并校验官方 Linux ARM64 Mihomo 核心')
        artifacts.ensure_mihomo_linux(
            state_dir,
            allow_download=True,
            proxy_port=proxy_port,
            cancel_check=is_cancelled,
        )
        _check_cancelled()

        dl_source_label = '官方源' if mirror_key == 'official' else artifacts.DEBIAN_MIRRORS[artifacts.DEBIAN_MIRRORS[mirror_key].cloud_mirror_key or 'official'].label
        report('downloading_debian', 26, f'正在获取并校验 Debian 13 官方镜像（来源：{dl_source_label}）')
        tar_result = ensure_debian_base_tar(
            state_dir,
            staged_tar=staged_tar,
            proxy_port=proxy_port,
            mirror=mirror_key,
            progress_cb=report,
            cancel_check=is_cancelled,
            return_source=True,
        )
        if not isinstance(tar_result, tuple):
            raise RuntimeError('expected (path, source) tuple from ensure_debian_base_tar')
        tar_path, cloud_source = tar_result
        _check_cancelled()

        # Canonical private 0700 workdir under STATE_DIR/debian/tmp (never symlinked /tmp!).
        work = Path(tempfile.mkdtemp(prefix='gold-deb-builder-', dir=str(work_base))).resolve(strict=True)
        os.chmod(work, 0o700)
        gvm_out = work / 'out'
        sock_dir: Path | None = None
        build_succeeded = False
        try:
            report('extracting_disk', 38, f'正在解压基础磁盘并调整容量至 {disk_gib} GiB')
            disk = work / 'disk.raw'
            efi = work / 'efi-vars.bin'
            gvm_out.mkdir(mode=0o700)
            _extract_sparse_disk_raw(tar_path, disk, disk_gib=disk_gib, cancel_check=is_cancelled)
            os.chmod(disk, 0o600)
            _check_cancelled()

            seed_iso = work / 'seed.iso'
            _make_builder_seed(
                seed_iso,
                work_root=work,
                proxy_port=proxy_port,
                mirror=mirror_key,
                mirror_direct=mirror_direct,
            )
            _check_cancelled()

            build_policy = debian_policy.DebianBuildPacketPolicy(proxy_port=proxy_port, guest_mac=GUEST_MAC)

            # Use short /private/tmp socket dir so AF_UNIX sun_path stays well under Darwin's 104-byte cap!
            sock_dir = artifacts.short_socket_dir('gb-')
            gv_sock, client_sock = sock_dir / 'gv.sock', sock_dir / 'f.sock'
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
                 '--mtu', '1500'],
                stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT, close_fds=True,
            )
            child = None
            host_sock = vm_sock = backend_sock = None
            sel = selectors.DefaultSelector()
            try:
                deadline = time.monotonic() + 15.0
                while not gv_sock.exists():
                    _check_cancelled()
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
                os.set_inheritable(build_lock_fd, True)
                report('installing_desktop_claude', 45, '正在启动隔离 VM 安装桌面环境、Chromium 与官方 Claude Desktop（耗时取决于网络速度）')
                child = subprocess.Popen(
                    [str(helper_bin), '--disk', str(disk), '--seed-iso', str(seed_iso),
                     '--efi-vars', str(efi), '--mac', GUEST_MAC, '--cpus', '4', '--memory-mib', '4096',
                     '--net-fd', str(vm_fd), '--serial-log', str(work / 'serial.log'),
                     *(['--disk-cache', disk_cache_override] if disk_cache_override else []),
                     '--share', f'gvm-out:{gvm_out}:rw'],
                    pass_fds=(vm_fd, build_lock_fd), stdin=subprocess.DEVNULL, close_fds=True,
                )
                vm_sock.close()
                vm_sock = None
                sel.register(host_sock, selectors.EVENT_READ, 'from_vm')
                sel.register(backend_sock, selectors.EVENT_READ, 'from_gv')
                timeout_secs = effective_timeout
                t_start = time.monotonic()
                t_end = t_start + timeout_secs
                last_step = ''
                last_poll = t_start - 2
                received = 0
                total_received = 0
                rate_window: deque[tuple[float, int]] = deque()
                last_activity_at = t_start
                last_progress_sig = ('', '', -1)
                blocked_since: float | None = None
                failure_path = gvm_out / 'failed'
                step_file = gvm_out / 'step.txt'
                mirror_state_file = gvm_out / 'mirror-state.txt'
                build_log_path = gvm_out / 'build.log'
                while child.poll() is None and time.monotonic() < t_end and not is_cancelled():
                    if backend.poll() is not None:
                        raise artifacts.DebianArtifactError('gvproxy_exited', '构建网络后端 gvproxy 异常退出')
                    now = time.monotonic()
                    if now - last_poll >= 1:
                        _set_mirror_effective(_guest_marker(mirror_state_file))
                        if failure_path.exists():
                            fail_txt = _guest_marker(failure_path)
                            if fail_txt:
                                raise _format_guest_failure(fail_txt)
                        cur = _guest_marker(step_file)
                        apt_raw = _guest_marker(gvm_out / 'apt')
                        log_size = _safe_regular_size(build_log_path)
                        progress_sig = (cur, apt_raw, log_size)
                        if received >= 4096 or progress_sig != last_progress_sig:
                            last_activity_at = now
                            last_progress_sig = progress_sig
                        rate_window.append((now, received))
                        while rate_window and now - rate_window[0][0] > 60.0:
                            rate_window.popleft()
                        if cur in BUILD_STEPS:
                            pct, message = BUILD_STEPS[cur]
                            if apt_raw:
                                fields = apt_raw.split()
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
                        snap = build_policy.snapshot()
                        counters = snap.get('counters') or {}
                        if (proxy_port is None or mirror_direct) and counters.get('drop.non_public_ip', 0) >= 5 and total_received < 16384:
                            if blocked_since is None:
                                blocked_since = now
                            elif now - blocked_since >= _NETWORK_BLOCK_ABORT_SECONDS:
                                avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                                block_msg = (
                                    '国内镜像直连出站被策略拦截（疑似本机代理 Fake-IP），请改用官方源后重试'
                                    if proxy_port is not None
                                    else '构建虚拟机出站被策略拦截（疑似本机代理 Fake-IP 或非公网 DNS 解析）'
                                )
                                diag.record_download_event(
                                    component='golden_build', stage='error', state_dir=state_dir,
                                    mirror_key=mirror_key, proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                                    error_code='packet_drop_non_public_ip',
                                )
                                raise artifacts.DebianArtifactError(
                                    'fake_ip_dns_detected',
                                    _format_build_diagnostics(
                                        block_msg,
                                        last_step=last_step,
                                        avg_rate_mib=avg_rate,
                                        packet_stats=snap,
                                        job_id=job_id,
                                        proxy_port=proxy_port,
                                    ),
                                )
                        else:
                            blocked_since = None
                        if now - last_activity_at >= _STALL_ABORT_SECONDS:
                            avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                            raise artifacts.DebianArtifactError(
                                'golden_build_stalled',
                                _format_build_diagnostics(
                                    'Debian 13 母镜像构建长时间无进展，已提前中止且未发布不完整磁盘',
                                    last_step=last_step,
                                    avg_rate_mib=avg_rate,
                                    packet_stats=snap,
                                    job_id=job_id,
                                    proxy_port=proxy_port,
                                ),
                            )
                        received = 0
                        last_poll = now
                    for key, _ in sel.select(timeout=0.05):
                        for _ in range(_MAX_FRAMES_PER_POLL):
                            try:
                                data, _, flags, _ = key.fileobj.recvmsg(4096)
                            except BlockingIOError:
                                break
                            if not data or (flags & socket.MSG_TRUNC):
                                continue
                            if key.data == 'from_vm':
                                if not build_policy.allow_outbound(data):
                                    continue
                                target = backend_sock
                            else:
                                if not build_policy.allow_inbound(data):
                                    continue
                                target = host_sock
                            try:
                                sent = target.send(data)
                                if key.data == 'from_gv':
                                    received += sent
                                    total_received += sent
                            except OSError as exc:
                                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                    pass
                                else:
                                    raise

                _check_cancelled()

                # Require BOTH clean guest poweroff (returncode == 0) AND post-sync BUILD_OK!
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        try:
                            child.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            pass
                    now = time.monotonic()
                    avg_rate = sum(b for _, b in rate_window) / max(1.0, min(60.0, now - t_start)) / 1048576
                    raise artifacts.DebianArtifactError(
                        'golden_build_timeout',
                        _format_build_diagnostics(
                            'Debian 13 母镜像构建超时，未发布不完整磁盘',
                            last_step=last_step,
                            avg_rate_mib=avg_rate,
                            packet_stats=build_policy.snapshot(),
                            job_id=job_id,
                            proxy_port=proxy_port,
                        ),
                    )
                _set_mirror_effective(_guest_marker(mirror_state_file))
                if failure_path.exists():
                    raise _guest_failure(failure_path)
                if child.returncode != 0 or not (gvm_out / 'BUILD_OK').is_file():
                    raise _format_unmarked_failure(_guest_marker(step_file))

                report('importing_golden', 95, '正在发布新代际 Debian 13 母镜像并原子切换')
                mac_features = {
                    'claude_desktop': True,
                    'claude_cli': True,
                    'chromium': True,
                    'tint2': True,
                    'lxterminal': True,
                    'cjk_fonts': True,
                    'apt_mirror': mirror_key,
                    'cloud_image_source': cloud_source,
                }
                if mirror_effective is not None:
                    mac_features['apt_mirror_effective'] = mirror_effective
                meta = artifacts.import_golden_template(
                    state_dir,
                    disk,
                    efi,
                    features=mac_features,
                )
                build_succeeded = True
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
                if build_policy is not None:
                    print(f'[debian_builder] Packet filter stats: {build_policy.snapshot()}', file=sys.stderr, flush=True)
        finally:
            if not build_succeeded:
                try:
                    _preserve_failure_logs(state_dir, work, gvm_out, job_id)
                except OSError:
                    pass
            if sock_dir is not None:
                shutil.rmtree(sock_dir, ignore_errors=True)
            shutil.rmtree(work, ignore_errors=True)
    except Exception as exc:
        err_code = getattr(exc, 'code', type(exc).__name__)
        msg = str(exc) if isinstance(exc, artifacts.DebianArtifactError) else f'母镜像构建失败：{type(exc).__name__}'
        terminal_phase = 'cancelled' if err_code == 'golden_build_cancelled' else 'failed'
        diag.record_download_event(
            component='golden_build',
            stage='cancelled' if terminal_phase == 'cancelled' else 'error',
            state_dir=state_dir,
            mirror_key=mirror_key,
            proxy_configured=proxy_port is not None,
            proxy_port=proxy_port,
            error_code=err_code.lower() if isinstance(err_code, str) else 'build_failed',
            exc=exc,
        )
        report(terminal_phase, 0, msg, error=err_code)
        raise
    finally:
        if cancel_file is not None and cancel_file.exists():
            try:
                cancel_file.unlink()
            except OSError:
                pass
        if build_lock_fd is not None:
            try:
                os.close(build_lock_fd)
            except OSError:
                pass
        if installed_signals:
            signal.signal(signal.SIGTERM, prev_sigterm)
            signal.signal(signal.SIGINT, prev_sigint)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--state-dir', type=Path, default=registry.STATE_DIR)
    ap.add_argument('--source-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--debian-tar-xz', type=Path, default=None)
    ap.add_argument('--debian-image', type=Path, default=None)
    ap.add_argument('--disk-gib', type=int, default=16)
    ap.add_argument('--proxy-port', type=int, default=None)
    ap.add_argument('--mirror', choices=tuple(artifacts.DEBIAN_MIRRORS), default='official')
    ap.add_argument('--build-timeout', type=int, default=None)
    ap.add_argument('--status-file', type=Path, default=None)
    ap.add_argument('--cancel-file', type=Path, default=None)
    ap.add_argument('--job-id', default='cli-build')
    args = ap.parse_args(argv)
    if args.build_timeout is not None and not (MIN_BUILD_TIMEOUT_SECONDS <= args.build_timeout <= MAX_BUILD_TIMEOUT_SECONDS):
        print(
            f'[debian_builder] Invalid --build-timeout {args.build_timeout}: must be between '
            f'{MIN_BUILD_TIMEOUT_SECONDS} and {MAX_BUILD_TIMEOUT_SECONDS}',
            file=sys.stderr,
            flush=True,
        )
        return 2
    diag.configure_sink(args.state_dir)
    try:
        meta = build_golden_template(
            args.state_dir,
            args.source_dir,
            staged_tar=args.debian_image or args.debian_tar_xz,
            disk_gib=args.disk_gib,
            proxy_port=args.proxy_port,
            mirror=args.mirror,
            status_file=args.status_file,
            cancel_file=args.cancel_file,
            job_id=args.job_id,
            build_timeout_seconds=args.build_timeout,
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
