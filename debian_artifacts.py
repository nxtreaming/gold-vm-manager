"""Pinned artifact verification, Swift helper build, verified gvproxy staging,
and generational atomic golden template management for the native Debian 13 ARM64 VZ engine.

No import side effects; Python 3.9+ stdlib + repo host_tools/host_artifacts only.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import errno
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import MappingProxyType
import urllib.error
import urllib.parse
import urllib.request
import uuid

_HEX_RE = re.compile(r'^[0-9a-f]+$')
USER_AGENT = 'GoldVMManager/1.7.20'

DEFAULT_WORK_DISK_PEAK_BYTES = 5 * 1024 ** 3
IMPORT_COPY_NON_COW_BYTES = 5 * 1024 ** 3
IMPORT_CLONE_OVERHEAD_BYTES = 512 * 1024 ** 2
SAFETY_HEADROOM_BYTES = 2 * 1024 ** 3
DOWNLOAD_HEADROOM_BYTES = 512 * 1024 ** 2
RESUME_CHECKPOINT_BYTES = 16 * 1024 * 1024
RESUME_MIN_KEEP_BYTES = 64 * 1024

_RANGE_HEADER_ALLOWLIST = frozenset({'Range', 'If-Range'})
_CONTENT_RANGE_RE = re.compile(r'^bytes\s+(\d+)-(\d+)/(\d+)$')
_IMPORTANT_BYTES_OUT_RE = re.compile(r'^\s*(\d{1,20})\s*$')
_CACHE_PART_PATTERNS = (
    re.compile(r'^\.debian13-(?:arm64|amd64)-[a-z0-9_-]+\.(?:tar\.xz|qcow2)\.part(?:\.json)?$'),
    re.compile(r'^\.debian13-[a-z0-9_]{6,16}\.(?:tar\.xz|qcow2)\.part$'),
    re.compile(r'^\.(?:mihomo|gvproxy)-[a-z0-9._-]+\.part(?:\.json)?$'),
    re.compile(r'^\._meta-[A-Za-z0-9._-]+\.tmp$'),
)
_SAFE_SOURCE_KEY_RE = re.compile(r'^[a-z0-9_-]{1,32}$')

import diagnostics as diag
import managed_registry as registry
import platform_compat as pcompat
if not pcompat.IS_WINDOWS:
    import host_artifacts
    import host_tools
    import quarantine_policy
else:
    host_artifacts = None  # type: ignore[assignment]
    host_tools = None  # type: ignore[assignment]
    quarantine_policy = None  # type: ignore[assignment]


class DebianArtifactError(ValueError):
    """Sanitized public error with a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class GoldenRollbackError(DebianArtifactError):
    """HTTP 409 `rollback_target_invalid` with a fixed machine-readable `reason` sub-code."""

    status = 409

    def __init__(self, reason: str, message: str = '上一代母镜像未通过完整性校验，已拒绝回退（未修改当前母镜像）') -> None:
        super().__init__('rollback_target_invalid', message)
        self.reason = reason


@dataclass(frozen=True)
class PinnedArtifact:
    key: str
    version: str
    url: str
    size_bytes: int
    sha256: str
    filename: str
    allowed_hosts: tuple[str, ...]
    hash_algo: str = 'sha256'

    def __post_init__(self) -> None:
        if self.hash_algo not in ('sha256', 'sha512'):
            raise ValueError(f'Unsupported hash_algo for {self.key}: {self.hash_algo!r}')
        expected_len = 128 if self.hash_algo == 'sha512' else 64
        if len(self.sha256) != expected_len or not _HEX_RE.fullmatch(self.sha256):
            raise ValueError(f'Digest length/format mismatch for {self.key} ({self.hash_algo})')

    @property
    def digest(self) -> str:
        return self.sha256


DEBIAN_13_IMAGE = PinnedArtifact(
    key='debian-13-genericcloud-arm64',
    version='13-trixie-20261130-2678',
    url='https://cloud.debian.org/images/cloud/trixie/20261130-2678/debian-13-genericcloud-arm64-20261130-2678.tar.xz',
    size_bytes=219750512,
    sha256='456dce80d4fa7e45479f5a5ea6a9abeeded45bdfb12fefdeb1bc1aa8c9b76926',
    filename='debian-13-genericcloud-arm64-20261130-2678.tar.xz',
    allowed_hosts=('cloud.debian.org', 'cdimage.debian.org', 'deb.debian.org', 'ftp.acc.umu.se', '.ftp.acc.umu.se'),
)
DEBIAN_13_IMAGE_ARM64 = DEBIAN_13_IMAGE

DEBIAN_13_IMAGE_AMD64 = PinnedArtifact(
    key='debian-13-genericcloud-amd64',
    version='13-trixie-20261130-2678',
    url='https://cloud.debian.org/images/cloud/trixie/20261130-2678/debian-13-genericcloud-amd64-20261130-2678.qcow2',
    size_bytes=343998464,
    sha256='f5bb8e84eb2b99de53f38b2cfaad68364bdcebace3007235c367678f03b628d18b09fc20ee214c25c85a6f3e6eb4cdb68fce9978337e8939ca1f35d76ecf8407',
    filename='debian-13-genericcloud-amd64-20261130-2678.qcow2',
    allowed_hosts=('cloud.debian.org', 'cdimage.debian.org', 'deb.debian.org', 'ftp.acc.umu.se', '.ftp.acc.umu.se'),
    hash_algo='sha512',
)

MIHOMO_LINUX_ARM64 = PinnedArtifact(
    key='mihomo-linux-arm64',
    version='v1.19.34',
    url='https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-arm64-v1.19.34.gz',
    size_bytes=20684679,
    sha256='daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f',
    filename='mihomo-linux-arm64-v1.19.34.gz',
    allowed_hosts=('github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'),
)

MIHOMO_LINUX_AMD64 = PinnedArtifact(
    key='mihomo-linux-amd64',
    version='v1.19.34',
    url='https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-v1.19.34.gz',
    size_bytes=22731319,
    sha256='223fab877e5795ce780ba39902e5f0b1113c1256ae244a7160f1165e017e9ccc',
    filename='mihomo-linux-amd64-v1.19.34.gz',
    allowed_hosts=('github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'),
)

GVPROXY_WINDOWS_AMD64 = PinnedArtifact(
    key='gvproxy-windows-amd64',
    version='v0.9.1',
    url='https://github.com/containers/gvisor-tap-vsock/releases/download/v0.9.1/gvproxy-windows.exe',
    size_bytes=13983232,
    sha256='67d39fd25bb883814c4d0e6d914d717e3795719a08818c516391f032a2d171dc',
    filename='gvproxy-windows.exe',
    allowed_hosts=('github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'),
)


def active_engine_name() -> str:
    return 'debian-qemu' if pcompat.IS_WINDOWS else 'debian-vz'


def active_guest_arch() -> str:
    return 'amd64' if pcompat.IS_WINDOWS else 'arm64'


def active_guest_os() -> str:
    return f'debian-13-{active_guest_arch()}'


def active_disk_format() -> str:
    return 'qcow2' if pcompat.IS_WINDOWS else 'raw'


def active_disk_filename(disk_format: str | None = None) -> str:
    fmt = disk_format or active_disk_format()
    return 'disk.qcow2' if fmt == 'qcow2' else 'disk.raw'


def select_debian_image(arch: str | None = None) -> PinnedArtifact:
    target = arch or active_guest_arch()
    if target == 'amd64':
        return DEBIAN_13_IMAGE_AMD64
    return DEBIAN_13_IMAGE


def select_mihomo_linux(arch: str | None = None) -> PinnedArtifact:
    target = arch or active_guest_arch()
    if target == 'amd64':
        return MIHOMO_LINUX_AMD64
    return MIHOMO_LINUX_ARM64

ANTHROPIC_APT_GPG_FPR = '31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE'
PINYIN_PACKAGES = ('fcitx5', 'fcitx5-pinyin', 'fcitx5-frontend-gtk3', 'fcitx5-frontend-gtk4')
HELPER_NAME = 'GoldDebianVM'
HELPER_SOURCE = 'GoldDebianVM.swift'
HELPER_ENTITLEMENTS = 'CleanVMInstaller.entitlements.plist'
GEN_ID_RE = re.compile(r'^[0-9a-f]{32}$')
# Golden generation metadata contract (PLAN_011 §2.2). Pre-v2 template.json files lack
# template_schema / min_launcher_compat / disk_size and are treated as schema 0 (N1).
CURRENT_TEMPLATE_SCHEMA = 1
CURRENT_LAUNCHER_COMPAT = 1
ROLLBACK_MIN_RAW_BYTES = 512 * 1024 * 1024
MAX_QUARANTINED_GENERATIONS = 32
# Mirrors debian_registry.REGISTRY_FILENAME (importing debian_registry here would be circular).
_DEBIAN_REGISTRY_FILENAME = 'debian-registry.json'
_MIRROR_HOST_RE = re.compile(r'^[a-z0-9][a-z0-9.-]{0,126}[a-z0-9]$')
_CLOUD_IMAGE_MIRROR_PREFIX = '/debian-cdimage/cloud/trixie/20261130-2678'


@dataclass(frozen=True)
class DebianMirrorSpec:
    key: str
    label: str
    apt_host: str
    cloud_mirror_key: str | None = None
    cloud_host: str | None = None
    cloud_path_prefix: str | None = None
    cloud_redirect_hosts: tuple[str, ...] = ()


DEBIAN_MIRRORS: MappingProxyType[str, DebianMirrorSpec] = MappingProxyType({
    'official': DebianMirrorSpec(
        key='official',
        label='官方源（deb.debian.org）',
        apt_host='deb.debian.org',
        cloud_mirror_key=None,
        cloud_host=None,
        cloud_path_prefix=None,
    ),
    'ustc': DebianMirrorSpec(
        key='ustc',
        label='中科大镜像（USTC）',
        apt_host='mirrors.ustc.edu.cn',
        cloud_mirror_key='ustc',
        cloud_host='mirrors.ustc.edu.cn',
        cloud_path_prefix=_CLOUD_IMAGE_MIRROR_PREFIX,
    ),
    'nju': DebianMirrorSpec(
        key='nju',
        label='南京大学镜像（NJU）',
        apt_host='mirrors.nju.edu.cn',
        cloud_mirror_key='nju',
        cloud_host='mirrors.nju.edu.cn',
        cloud_path_prefix=_CLOUD_IMAGE_MIRROR_PREFIX,
    ),
    'sjtu': DebianMirrorSpec(
        key='sjtu',
        label='上海交大镜像（SJTU）',
        apt_host='mirror.sjtu.edu.cn',
        cloud_mirror_key='sjtu',
        cloud_host='mirror.sjtu.edu.cn',
        cloud_path_prefix=_CLOUD_IMAGE_MIRROR_PREFIX,
        cloud_redirect_hosts=('s3.jcloud.sjtu.edu.cn',),
    ),
    'tuna': DebianMirrorSpec(
        key='tuna',
        label='清华大学镜像（TUNA）',
        apt_host='mirrors.tuna.tsinghua.edu.cn',
        cloud_mirror_key='ustc',
        cloud_host=None,
        cloud_path_prefix=None,
    ),
    'aliyun': DebianMirrorSpec(
        key='aliyun',
        label='阿里云镜像（Aliyun）',
        apt_host='mirrors.aliyun.com',
        cloud_mirror_key='ustc',
        cloud_host=None,
        cloud_path_prefix=None,
    ),
})


def _assert_mirror_catalog_invariants() -> None:
    for key, spec in DEBIAN_MIRRORS.items():
        if key != spec.key or not _MIRROR_HOST_RE.fullmatch(spec.apt_host):
            raise RuntimeError(f'invalid apt_host for {key}')
        if spec.cloud_host is not None:
            if not _MIRROR_HOST_RE.fullmatch(spec.cloud_host):
                raise RuntimeError(f'invalid cloud_host for {key}')
            if spec.cloud_path_prefix != _CLOUD_IMAGE_MIRROR_PREFIX:
                raise RuntimeError(f'invalid cloud_path_prefix for {key}')
        for rhost in spec.cloud_redirect_hosts:
            if not _MIRROR_HOST_RE.fullmatch(rhost):
                raise RuntimeError(f'invalid cloud_redirect_host for {key}: {rhost}')
        if spec.cloud_mirror_key is not None:
            target = DEBIAN_MIRRORS[spec.cloud_mirror_key]
            if target.cloud_host is None or target.cloud_path_prefix != _CLOUD_IMAGE_MIRROR_PREFIX:
                raise RuntimeError(f'invalid cloud_mirror_key target for {key}')


_assert_mirror_catalog_invariants()


def validate_debian_mirror(raw: object) -> str:
    """Strictly validate mirror selection key; never strips, lowercases, or accepts arbitrary URLs."""
    if raw is None:
        return 'official'
    if type(raw) is not str or raw not in DEBIAN_MIRRORS:
        raise DebianArtifactError('invalid_mirror', '软件源镜像选项无效')
    return raw


def debian_cloud_image_candidates(
    mirror_key: str = 'official',
    *,
    arch: str = 'arm64',
) -> tuple[tuple[str, PinnedArtifact], ...]:
    """Return ordered (source_key, PinnedArtifact) download candidates, always ending with official."""
    if arch not in ('arm64', 'amd64'):
        raise DebianArtifactError('invalid_arch', f'不支持的 Debian 镜像架构：{arch}')
    base_artifact = DEBIAN_13_IMAGE_AMD64 if arch == 'amd64' else DEBIAN_13_IMAGE
    key = validate_debian_mirror(mirror_key)
    spec = DEBIAN_MIRRORS[key]
    if spec.cloud_mirror_key is None:
        return (('official', base_artifact),)
    cloud_spec = DEBIAN_MIRRORS[spec.cloud_mirror_key]
    if cloud_spec.cloud_host is None or cloud_spec.cloud_path_prefix is None:
        raise RuntimeError(f'missing cloud mirror config for {cloud_spec.key}')
    mirror_artifact = replace(
        base_artifact,
        url=f'https://{cloud_spec.cloud_host}{cloud_spec.cloud_path_prefix}/{base_artifact.filename}',
        allowed_hosts=(cloud_spec.cloud_host, *cloud_spec.cloud_redirect_hosts),
    )
    return ((cloud_spec.key, mirror_artifact), ('official', base_artifact))


def _host_allowed(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    normalized = (host or '').lower().rstrip('.')
    if not normalized:
        return False
    for entry in allowed_hosts:
        rule = entry.lower()
        if rule.startswith('.'):
            if normalized.endswith(rule) and len(normalized) > len(rule):
                return True
        elif normalized == rule:
            return True
    return False


class _PinnedHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed HTTPS redirect handler restricted to explicit allowlisted hosts."""

    def __init__(self, allowed_hosts: tuple[str, ...]) -> None:
        super().__init__()
        self._allowed = tuple(h.lower() for h in allowed_hosts)
        self.redirect_count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlsplit(target)
        host = (parsed.hostname or '').lower()
        if parsed.scheme != 'https' or not _host_allowed(host, self._allowed):
            raise DebianArtifactError('disallowed_redirect', '下载重定向到未授权地址，已拒绝')
        self.redirect_count += 1
        new_req = super().redirect_request(req, fp, code, msg, headers, target)
        if new_req is not None:
            for hdr_name in _RANGE_HEADER_ALLOWLIST:
                val = req.get_header(hdr_name)
                if val is not None and not new_req.has_header(hdr_name):
                    new_req.add_unredirected_header(hdr_name, val)
        return new_req


class _WindowsAutoRootHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPS handler that triggers Windows Schannel Auto-Root Update on fresh Win10/11 installs.

    Fresh Windows installations populate Root CAs lazily via Schannel/CryptoAPI, whereas
    Python's OpenSSL reads the Windows ROOT store without triggering Auto-Root Update.
    On SSLCertVerificationError for an allowlisted origin, we perform a single redirect-free
    Schannel HEAD probe via built-in System32\\curl.exe so Windows downloads the official
    Microsoft-trusted Root CA, then reload a fresh strict SSLContext and retry once.
    """

    def __init__(self, allowed_hosts: tuple[str, ...], *, proxy_port: int | None = None, cancel_check=None) -> None:
        super().__init__(context=ssl.create_default_context())
        self._allowed = tuple(h.lower() for h in allowed_hosts)
        self._proxy_port = proxy_port
        self._cancel_check = cancel_check
        self._retried_urls: set[str] = set()

    def _warm_windows_root_store(self, host: str) -> None:
        if not pcompat.IS_WINDOWS or not _host_allowed(host, self._allowed):
            return
        if not _MIRROR_HOST_RE.fullmatch(host):
            return
        if callable(self._cancel_check) and self._cancel_check():
            raise DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
        sysroot = os.environ.get('SYSTEMROOT', r'C:\Windows')
        curl_exe = Path(sysroot) / 'System32' / 'curl.exe'
        if not curl_exe.is_file():
            return
        cmd = [str(curl_exe), '-sI', '--max-redirs', '0', '--max-time', '15']
        if self._proxy_port is not None:
            cmd.extend(['--proxy', f'http://127.0.0.1:{self._proxy_port}'])
        else:
            cmd.extend(['--noproxy', '*'])
        cmd.append(f'https://{host}/')
        try:
            subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=20,
                check=False,
                env=pcompat.clean_subprocess_env(),
                **pcompat.popen_hidden_kwargs(),
            )
        except (OSError, subprocess.TimeoutExpired):
            pass

    def https_open(self, req):
        try:
            return super().https_open(req)
        except urllib.error.URLError as exc:
            if pcompat.IS_WINDOWS and isinstance(exc.reason, ssl.SSLCertVerificationError):
                parsed = urllib.parse.urlsplit(req.full_url)
                host = (parsed.hostname or '').lower()
                if (parsed.scheme == 'https'
                        and _host_allowed(host, self._allowed)
                        and req.full_url not in self._retried_urls):
                    self._retried_urls.add(req.full_url)
                    diag.record_download_event(
                        component='debian_image',
                        stage='tls_warm_retry',
                        url_host=host,
                        url_route='custom',
                        proxy_configured=self._proxy_port is not None,
                        proxy_port=self._proxy_port,
                        error_code='ssl_cert_verify_failed',
                        exc=exc.reason,
                    )
                    self._warm_windows_root_store(host)
                    if callable(self._cancel_check) and self._cancel_check():
                        raise DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                    self._context = ssl.create_default_context()
                    return super().https_open(req)
            raise


def pinned_urlopen(
    artifact: PinnedArtifact,
    *,
    timeout: int = 180,
    proxy_port: int | None = None,
    cancel_check=None,
    extra_headers: dict[str, str] | None = None,
    suppress_diag_http_statuses: tuple[int, ...] = (),
):
    parsed = urllib.parse.urlsplit(artifact.url)
    if parsed.scheme != 'https' or not _host_allowed(parsed.hostname or '', artifact.allowed_hosts):
        raise DebianArtifactError('disallowed_url', '下载地址不在受信任白名单内')
    proxies = {}
    if proxy_port is not None:
        if type(proxy_port) is not int or not 1024 <= proxy_port <= 65535:
            raise DebianArtifactError('invalid_proxy_port', '本机回环代理端口无效')
        proxies = {'https': f'http://127.0.0.1:{proxy_port}', 'http': f'http://127.0.0.1:{proxy_port}'}
    redirect_handler = _PinnedHTTPSRedirectHandler(artifact.allowed_hosts)
    handlers = [
        urllib.request.ProxyHandler(proxies),
        redirect_handler,
    ]
    if pcompat.IS_WINDOWS:
        handlers.append(_WindowsAutoRootHTTPSHandler(artifact.allowed_hosts, proxy_port=proxy_port, cancel_check=cancel_check))
    opener = urllib.request.build_opener(*handlers)
    req_headers: dict[str, str] = {'User-Agent': USER_AGENT}
    if extra_headers is not None:
        for k, v in extra_headers.items():
            if k not in _RANGE_HEADER_ALLOWLIST or not isinstance(v, str) or any(c in v for c in ('\r', '\n')):
                raise ValueError(f'Disallowed header: {k!r}')
            req_headers[k] = v
    req = urllib.request.Request(artifact.url, headers=req_headers)
    try:
        resp = opener.open(req, timeout=timeout)
        try:
            setattr(resp, '_gvm_redirect_count', redirect_handler.redirect_count)
        except Exception:  # noqa: BLE001
            pass
        return resp
    except Exception as exc:
        http_code = exc.code if isinstance(exc, urllib.error.HTTPError) else None
        if isinstance(http_code, int) and http_code in suppress_diag_http_statuses:
            raise
        comp = 'mihomo' if artifact.key.startswith('mihomo') else ('gvproxy' if artifact.key.startswith('gvproxy') else 'debian_image')
        route = 'github_release' if 'github.com' in artifact.allowed_hosts else 'debian_cloud_image'
        err_code = exc.code if isinstance(exc, DebianArtifactError) else (f'http_{http_code}' if isinstance(http_code, int) else 'connect_failed')
        diag.record_download_event(
            component=comp,
            stage='cancelled' if err_code == 'golden_build_cancelled' else 'error',
            artifact_key=artifact.key,
            url=artifact.url,
            url_route=route,
            proxy_configured=proxy_port is not None,
            proxy_port=proxy_port,
            http_status=http_code if isinstance(http_code, int) else None,
            redirect_count=redirect_handler.redirect_count,
            error_code=err_code,
            exc=exc,
        )
        raise


def hash_file(path: Path, algo: str = 'sha256') -> str:
    if algo not in ('sha256', 'sha512'):
        raise ValueError(f'Unsupported hash algorithm: {algo}')
    h = hashlib.new(algo)
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def _existing_ancestor(path: Path) -> Path:
    cur = Path(path)
    for _ in range(32):
        if cur.exists():
            if pcompat.is_reparse_or_symlink(cur):
                raise DebianArtifactError('unsafe_path', '目标存储路径包含不安全符号链接')
            return cur.resolve(strict=True)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return Path.home().resolve(strict=True)


def _helper_important_free_bytes(state_dir: Path | None, target_dir: Path) -> int | None:
    if sys.platform != 'darwin' or state_dir is None:
        return None
    helper = debian_root(state_dir) / 'bin' / 'GoldDebianVM'
    if not helper.is_file() or pcompat.is_reparse_or_symlink(helper):
        return None
    if not os.access(helper, os.X_OK):
        return None
    try:
        res = subprocess.run(
            [str(helper), '--volume-important-bytes', str(target_dir)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=1.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    m = _IMPORTANT_BYTES_OUT_RE.fullmatch(res.stdout or '')
    if not m:
        return None
    val = int(m.group(1))
    return val if val >= 0 else None


def check_disk_space(
    target_dir: Path,
    required_bytes: int,
    *,
    state_dir: Path | None = None,
    purpose: str = 'download',
    allow_macos_important_usage: bool = False,
) -> dict:
    """Verify sufficient free bytes on target volume, optionally checking macOS purgeable space."""
    req = max(0, int(required_bytes))
    ancestor = _existing_ancestor(target_dir)
    if hasattr(os, 'statvfs') and not pcompat.IS_WINDOWS:
        st = os.statvfs(str(ancestor))
        strict_free = int(st.f_bavail) * int(st.f_frsize)
    else:
        du = shutil.disk_usage(str(ancestor))
        strict_free = int(du.free)
    if strict_free >= req:
        return {
            'ok': True,
            'warning': False,
            'purpose': purpose,
            'available_bytes': strict_free,
            'strict_available_bytes': strict_free,
            'required_bytes': req,
        }
    if allow_macos_important_usage and sys.platform == 'darwin':
        important_free = _helper_important_free_bytes(state_dir, ancestor)
        if important_free is not None and important_free >= req:
            return {
                'ok': True,
                'warning': True,
                'purpose': purpose,
                'available_bytes': important_free,
                'strict_available_bytes': strict_free,
                'required_bytes': req,
            }
    avail_mib = strict_free // (1024 * 1024)
    req_mib = (req + 1024 * 1024 - 1) // (1024 * 1024)
    raise DebianArtifactError(
        'insufficient_disk_space',
        f'磁盘可用空间不足（剩余约 {avail_mib} MiB，需要约 {req_mib} MiB），请释放磁盘空间或清理下载缓存后重试',
    )


def part_paths_for_debian_image(cdir: Path, *, arch: str, source_key: str) -> tuple[Path, Path]:
    if arch not in ('arm64', 'amd64') or not _SAFE_SOURCE_KEY_RE.fullmatch(source_key):
        raise ValueError('Invalid Debian partial artifact specification')
    ext = 'qcow2' if arch == 'amd64' else 'tar.xz'
    part = cdir / f'.debian13-{arch}-{source_key}.{ext}.part'
    meta = cdir / f'{part.name}.json'
    return part, meta


def part_paths_for_pinned(cdir: Path, artifact: PinnedArtifact) -> tuple[Path, Path]:
    if artifact.key.startswith('mihomo-'):
        name = f'.mihomo-{artifact.version}-{artifact.key}.gz.part'
    elif artifact.key.startswith('gvproxy-'):
        name = f'.gvproxy-{artifact.version}-{artifact.key}.part'
    else:
        name = f'.{artifact.key}.part'
    part = cdir / name
    meta = cdir / f'{part.name}.json'
    return part, meta


def _strong_etag(raw_etag: str | None) -> str | None:
    if not isinstance(raw_etag, str):
        return None
    et = raw_etag.strip()
    if not et or et.startswith('W/') or et.startswith('w/'):
        return None
    return et


def _is_owned_single_link_regular(path: Path) -> os.stat_result | None:
    if pcompat.is_reparse_or_symlink(path):
        return None
    try:
        info = path.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return None
    if pcompat.IS_WINDOWS:
        if not pcompat.verify_windows_owner(path, is_dir=False):
            return None
    elif info.st_uid != os.getuid():
        return None
    return info


def _read_part_meta(meta_path: Path, *, artifact: PinnedArtifact, source_key: str) -> dict | None:
    if pcompat.is_reparse_or_symlink(meta_path):
        return None
    try:
        mfd = pcompat.open_nofollow(meta_path, os.O_RDONLY)
    except OSError:
        return None
    try:
        info = os.fstat(mfd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 65536:
            return None
        if pcompat.IS_WINDOWS:
            if not pcompat.verify_windows_owner(meta_path, is_dir=False):
                return None
        elif info.st_uid != os.getuid():
            return None
        with os.fdopen(mfd, 'rb', closefd=False) as f:
            raw = f.read(65537)
        if len(raw) != info.st_size or len(raw) > 65536:
            return None
        doc = json.loads(raw.decode('utf-8'))
    except (OSError, UnicodeError, ValueError):
        return None
    finally:
        try:
            os.close(mfd)
        except OSError:
            pass
    if not isinstance(doc, dict):
        return None
    if doc.get('version') != 1:
        return None
    if doc.get('artifact_key') != artifact.key or doc.get('source_key') != source_key:
        return None
    if doc.get('expected_digest') != artifact.digest or doc.get('hash_algo') != artifact.hash_algo:
        return None
    if doc.get('expected_size') != artifact.size_bytes:
        return None
    dl = doc.get('downloaded_bytes')
    if type(dl) is not int or dl < 0 or dl > artifact.size_bytes:
        return None
    return doc


def _write_part_meta_atomic(
    meta_path: Path,
    *,
    artifact: PinnedArtifact,
    source_key: str,
    etag: str | None,
    last_modified: str | None,
    downloaded_bytes: int,
) -> None:
    payload = {
        'version': 1,
        'artifact_key': artifact.key,
        'source_key': source_key,
        'expected_digest': artifact.digest,
        'hash_algo': artifact.hash_algo,
        'expected_size': artifact.size_bytes,
        'etag': etag,
        'last_modified': last_modified,
        'downloaded_bytes': downloaded_bytes,
        'updated_at': datetime.now(timezone.utc).isoformat(),
    }
    fd, tmp_name = tempfile.mkstemp(prefix='._meta-', suffix='.tmp', dir=str(meta_path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(json.dumps(payload, sort_keys=True, separators=(',', ':')))
            f.flush()
            os.fsync(f.fileno())
        pcompat.harden_private_path(tmp, is_dir=False)
        os.replace(str(tmp), str(meta_path))
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _unlink_part_pair(part_path: Path, meta_path: Path) -> None:
    for p in (part_path, meta_path):
        if pcompat.is_reparse_or_symlink(p):
            continue
        try:
            p.unlink()
        except OSError:
            pass


def valid_partial_bytes(part_path: Path, meta_path: Path, *, artifact: PinnedArtifact, source_key: str) -> int:
    info = _is_owned_single_link_regular(part_path)
    if info is None or info.st_size <= 0 or info.st_size > artifact.size_bytes:
        return 0
    meta = _read_part_meta(meta_path, artifact=artifact, source_key=source_key)
    if meta is None:
        return 0
    checkpoint = int(meta['downloaded_bytes'])
    if info.st_size < checkpoint:
        return 0
    return checkpoint


def prioritize_resumable_candidates(
    cdir: Path,
    candidates: tuple[tuple[str, PinnedArtifact], ...],
    *,
    arch: str,
) -> list[tuple[str, PinnedArtifact]]:
    """Prefer source matching an existing valid .part file so resume avoids mixing mirror bytes."""
    scored: list[tuple[int, int, tuple[str, PinnedArtifact]]] = []
    for idx, pair in enumerate(candidates):
        source_key, cand = pair
        part_p, meta_p = part_paths_for_debian_image(cdir, arch=arch, source_key=source_key)
        pbytes = valid_partial_bytes(part_p, meta_p, artifact=cand, source_key=source_key)
        scored.append((-pbytes, idx, pair))
    scored.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in scored]


def estimate_golden_build_required_bytes(
    state_dir: Path,
    *,
    arch: str,
    mirror: str = 'official',
    staged_file: Path | None = None,
) -> int:
    """Compute required disk bytes for golden build (single-volume APFS clone vs non-CoW copy)."""
    artifact = select_debian_image(arch)
    cdir = cache_dir(state_dir)
    target = cdir / artifact.filename
    dl_remaining = 0
    if staged_file is None:
        if not (target.is_file() and not pcompat.is_reparse_or_symlink(target) and verify_digest(artifact, target)):
            best_part = 0
            for source_key, cand in debian_cloud_image_candidates(validate_debian_mirror(mirror), arch=arch):
                pp, mp = part_paths_for_debian_image(cdir, arch=arch, source_key=source_key)
                best_part = max(best_part, valid_partial_bytes(pp, mp, artifact=cand, source_key=source_key))
            dl_remaining = max(0, artifact.size_bytes - best_part)
    import_peak = IMPORT_CLONE_OVERHEAD_BYTES if sys.platform == 'darwin' else IMPORT_COPY_NON_COW_BYTES
    return dl_remaining + DEFAULT_WORK_DISK_PEAK_BYTES + import_peak + SAFETY_HEADROOM_BYTES


def cleanup_sibling_debian_parts(cdir: Path, *, arch: str) -> None:
    if not cdir.is_dir() or pcompat.is_reparse_or_symlink(cdir):
        return
    ext = 'qcow2' if arch == 'amd64' else 'tar.xz'
    prefix = f'.debian13-{arch}-'
    legacy_pat = re.compile(rf'^\.debian13-[a-z0-9_]{{6,16}}\.{re.escape(ext)}\.part$')
    for entry in sorted(cdir.iterdir()):
        nm = entry.name
        if (nm.startswith(prefix) and (nm.endswith(f'.{ext}.part') or nm.endswith(f'.{ext}.part.json'))) or legacy_pat.fullmatch(nm):
            if _is_owned_single_link_regular(entry) is not None:
                try:
                    entry.unlink()
                except OSError:
                    pass


def _parse_strict_content_range(headers, *, expected_offset: int, expected_size: int) -> bool:
    if headers is None or not callable(getattr(headers, 'get', None)):
        return False
    ct = str(headers.get('Content-Type') or '').lower()
    if 'multipart/byteranges' in ct:
        return False
    cr_raw = headers.get('Content-Range')
    if cr_raw is None:
        return False
    m = _CONTENT_RANGE_RE.fullmatch(str(cr_raw).strip())
    if not m:
        return False
    start, end, total = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if total != expected_size or start != expected_offset or end != expected_size - 1 or end < start:
        return False
    cl_raw = headers.get('Content-Length')
    if cl_raw is not None:
        try:
            cl_val = int(str(cl_raw).strip())
        except ValueError:
            return False
        if cl_val != expected_size - expected_offset:
            return False
    return True


def _bounded_dir_size_nosymlink(root: Path, *, max_depth: int = 32, max_entries: int = 20000) -> int:
    total = 0
    seen_entries = 0
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth or pcompat.is_reparse_or_symlink(cur):
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    seen_entries += 1
                    if seen_entries > max_entries:
                        return total
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append((Path(entry.path), depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def inspect_or_clear_download_cache(state_dir: Path, *, dry_run: bool = False) -> dict:
    """Count or safely remove only unverified .part/.part.json files and unlocked stale builder workdirs."""
    cdir = cache_dir(state_dir)
    bin_dir = debian_root(state_dir) / 'bin'
    part_files_count = 0
    part_bytes = 0
    for scan_dir in (cdir, bin_dir):
        if scan_dir.is_dir() and not pcompat.is_reparse_or_symlink(scan_dir):
            for entry in sorted(scan_dir.iterdir()):
                if not any(pat.fullmatch(entry.name) for pat in _CACHE_PART_PATTERNS):
                    continue
                info = _is_owned_single_link_regular(entry)
                if info is None:
                    continue
                part_files_count += 1
                part_bytes += info.st_size
                if not dry_run:
                    try:
                        entry.unlink()
                    except OSError:
                        part_files_count -= 1
                        part_bytes -= info.st_size

    tdir = debian_root(state_dir) / 'tmp'
    stale_dirs_count = 0
    stale_dirs_bytes = 0
    if tdir.is_dir() and not pcompat.is_reparse_or_symlink(tdir):
        uid = None if pcompat.IS_WINDOWS else os.getuid()
        for entry in sorted(tdir.glob('gold-deb-builder-*')):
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
            dbytes = _bounded_dir_size_nosymlink(entry)
            stale_dirs_count += 1
            stale_dirs_bytes += dbytes
            if not dry_run:
                shutil.rmtree(entry, ignore_errors=True)

    total_bytes = part_bytes + stale_dirs_bytes
    return {
        'ok': True,
        'dry_run': bool(dry_run),
        'part_files_count': part_files_count,
        'part_bytes': part_bytes,
        'stale_dirs_count': stale_dirs_count,
        'stale_dirs_bytes': stale_dirs_bytes,
        'total_reclaimable_bytes': total_bytes,
        'cleared_bytes': 0 if dry_run else total_bytes,
    }


def download_artifact_resumable(
    artifact: PinnedArtifact,
    *,
    state_dir: Path,
    cdir: Path,
    part_path: Path,
    meta_path: Path,
    target_path: Path,
    source_key: str,
    timeout: int = 180,
    proxy_port: int | None = None,
    cancel_check=None,
    slow_window_seconds: float | None = None,
    min_rate_bytes: int | None = None,
    progress_cb=None,
    diag_component: str = 'debian_image',
    diag_url_route: str = 'debian_cloud_image',
    skip_disk_check: bool = False,
) -> tuple[Path, int, int]:
    """Download with source-isolated HTTP Range/If-Range resume, 16MiB fsync checkpoints, and strict retain/delete rules.

    Returns `(final_target_path, http_status, redirect_count)`.
    """
    registry.private_dir(cdir)
    for p in (part_path, meta_path):
        if pcompat.is_reparse_or_symlink(p):
            raise DebianArtifactError('unsafe_staged_file', '本地下载缓存路径不安全')

    if not skip_disk_check:
        existing_part = valid_partial_bytes(part_path, meta_path, artifact=artifact, source_key=source_key)
        check_disk_space(
            cdir,
            max(0, artifact.size_bytes - existing_part) + DOWNLOAD_HEADROOM_BYTES,
            state_dir=state_dir,
            purpose=diag_component,
            allow_macos_important_usage=True,
        )

    def _write_all(target_fd: int, data_bytes: bytes) -> None:
        view = memoryview(data_bytes)
        written = 0
        while written < len(view):
            try:
                n = os.write(target_fd, view[written:])
            except OSError as exc:
                raise DebianArtifactError('debian_disk_write_failed', f'写入本地缓存盘失败（{exc.errno or type(exc).__name__}）') from None
            if n <= 0:
                raise DebianArtifactError('debian_disk_write_failed', '写入本地缓存盘返回空字节数')
            written += n

    def _open_verified_part_fd() -> tuple[int, int, str | None, str | None, bool]:
        fd = pcompat.open_nofollow(part_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise DebianArtifactError('unsafe_staged_file', '临时下载文件类型或链接数不安全')
            if pcompat.IS_WINDOWS:
                pcompat.harden_private_path(part_path, is_dir=False)
                if not pcompat.verify_windows_owner(part_path, is_dir=False):
                    raise DebianArtifactError('unsafe_staged_file', '临时下载文件权限或归属不安全')
            elif st.st_uid != os.getuid():
                raise DebianArtifactError('unsafe_staged_file', '临时下载文件权限或归属不安全')

            meta = _read_part_meta(meta_path, artifact=artifact, source_key=source_key)
            if meta is None or st.st_size <= 0 or st.st_size > artifact.size_bytes:
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                return fd, 0, None, None, False
            checkpoint = int(meta['downloaded_bytes'])
            if st.st_size < checkpoint:
                _unlink_part_pair(Path('/nonexistent'), meta_path)
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                return fd, 0, None, None, False
            if st.st_size > checkpoint:
                os.ftruncate(fd, checkpoint)
            os.lseek(fd, checkpoint, os.SEEK_SET)
            return fd, checkpoint, meta.get('etag'), meta.get('last_modified'), True
        except Exception:
            os.close(fd)
            raise

    fd, offset, meta_etag, meta_lm, meta_valid = _open_verified_part_fd()
    fd_open = True
    retain_part = bool(meta_valid and offset >= RESUME_MIN_KEEP_BYTES)
    checkpoint_bytes = offset
    resp_status: int | None = None
    redir_count = 0
    try:
        # Already complete in .part (e.g., interrupted right after full transfer): verify directly first!
        if offset == artifact.size_bytes:
            os.close(fd)
            fd_open = False
            if verify_digest(artifact, part_path):
                pcompat.harden_private_path(part_path, is_dir=False)
                os.replace(str(part_path), str(target_path))
                if pcompat.IS_WINDOWS:
                    pcompat.harden_private_path(target_path, is_dir=False)
                _unlink_part_pair(Path('/nonexistent'), meta_path)
                retain_part = True
                return target_path, 200, 0
            retain_part = False
            _unlink_part_pair(part_path, meta_path)
            fd, offset, meta_etag, meta_lm, meta_valid = _open_verified_part_fd()
            fd_open = True
            checkpoint_bytes = 0

        for attempt_fresh in (False, True):
            extra_headers: dict[str, str] | None = None
            if 0 < offset < artifact.size_bytes:
                extra_headers = {'Range': f'bytes={offset}-'}
                if meta_etag:
                    extra_headers['If-Range'] = meta_etag
                elif meta_lm:
                    extra_headers['If-Range'] = meta_lm
            try:
                resp = pinned_urlopen(
                    artifact,
                    timeout=timeout,
                    proxy_port=proxy_port,
                    cancel_check=cancel_check,
                    extra_headers=extra_headers,
                    suppress_diag_http_statuses=(416,) if extra_headers is not None else (),
                )
            except urllib.error.HTTPError as exc:
                if exc.code == 416 and extra_headers is not None:
                    os.close(fd)
                    fd_open = False
                    if offset == artifact.size_bytes and verify_digest(artifact, part_path):
                        pcompat.harden_private_path(part_path, is_dir=False)
                        os.replace(str(part_path), str(target_path))
                        if pcompat.IS_WINDOWS:
                            pcompat.harden_private_path(target_path, is_dir=False)
                        _unlink_part_pair(Path('/nonexistent'), meta_path)
                        retain_part = True
                        return target_path, 416, 0
                    retain_part = False
                    _unlink_part_pair(part_path, meta_path)
                    if attempt_fresh:
                        raise
                    fd, offset, meta_etag, meta_lm, meta_valid = _open_verified_part_fd()
                    fd_open = True
                    checkpoint_bytes = 0
                    continue
                raise

            with resp:
                if callable(cancel_check) and cancel_check():
                    raise DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                status = getattr(resp, 'status', 200)
                resp_status = status if isinstance(status, int) else 200
                redir_count = getattr(resp, '_gvm_redirect_count', 0)
                final_url = resp.geturl() if callable(getattr(resp, 'geturl', None)) else None
                if isinstance(final_url, str) and final_url:
                    pf = urllib.parse.urlparse(final_url)
                    if pf.scheme != 'https' or not _host_allowed(pf.hostname or '', artifact.allowed_hosts):
                        retain_part = False
                        raise DebianArtifactError('disallowed_redirect', '下载重定向到未授权地址，已拒绝')

                headers = getattr(resp, 'headers', None)
                if extra_headers is not None and resp_status == 206:
                    if not _parse_strict_content_range(headers, expected_offset=offset, expected_size=artifact.size_bytes):
                        retain_part = False
                        _unlink_part_pair(part_path, meta_path)
                        raise DebianArtifactError('debian_bad_response', '镜像返回的 Content-Range 无效')
                elif resp_status == 200:
                    cl_raw = headers.get('Content-Length') if headers is not None and callable(getattr(headers, 'get', None)) else None
                    if cl_raw is not None:
                        try:
                            cl_val = int(str(cl_raw).strip())
                        except ValueError:
                            retain_part = False
                            raise DebianArtifactError('debian_bad_response', '镜像返回的 Content-Length 无效') from None
                        if cl_val != artifact.size_bytes:
                            retain_part = False
                            raise DebianArtifactError('debian_bad_response', '镜像返回的体积与预期不一致')
                    if offset > 0:
                        os.lseek(fd, 0, os.SEEK_SET)
                        os.ftruncate(fd, 0)
                        offset = 0
                        checkpoint_bytes = 0
                        retain_part = False
                else:
                    raise DebianArtifactError('debian_bad_response', f'镜像返回状态码 {resp_status}')

                resp_etag = _strong_etag(headers.get('ETag')) if headers is not None and callable(getattr(headers, 'get', None)) else None
                resp_lm = str(headers.get('Last-Modified')).strip() if (headers is not None and callable(getattr(headers, 'get', None)) and headers.get('Last-Modified')) else None
                read_fn = getattr(resp, 'read1', None)
                if not callable(read_fn):
                    read_fn = resp.read

                total = offset
                last_checkpoint = checkpoint_bytes
                now_init = time.monotonic()
                slow_since: float | None = None
                slow_bytes = 0

                def _flush_checkpoint(cur_total: int) -> None:
                    nonlocal last_checkpoint, checkpoint_bytes
                    try:
                        os.fsync(fd)
                    except OSError as exc:
                        raise DebianArtifactError('debian_disk_write_failed', f'刷盘保存本地缓存失败（{exc.errno or type(exc).__name__}）') from None
                    _write_part_meta_atomic(
                        meta_path,
                        artifact=artifact,
                        source_key=source_key,
                        etag=resp_etag or meta_etag,
                        last_modified=resp_lm or meta_lm,
                        downloaded_bytes=cur_total,
                    )
                    last_checkpoint = cur_total
                    checkpoint_bytes = cur_total

                try:
                    while True:
                        if callable(cancel_check) and cancel_check():
                            raise DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消')
                        chunk = read_fn(64 * 1024)
                        if not chunk:
                            break
                        if total + len(chunk) > artifact.size_bytes:
                            retain_part = False
                            raise DebianArtifactError('debian_size_exceeded', '下载体积超出预期')
                        _write_all(fd, chunk)
                        total += len(chunk)
                        if (total - last_checkpoint) >= RESUME_CHECKPOINT_BYTES:
                            _flush_checkpoint(total)
                            retain_part = True
                        now = time.monotonic()
                        if slow_window_seconds is not None and min_rate_bytes is not None:
                            if slow_since is None:
                                slow_since = now_init
                            slow_bytes += len(chunk)
                            elapsed_slow = now - slow_since
                            if elapsed_slow >= slow_window_seconds:
                                if slow_bytes / elapsed_slow < min_rate_bytes:
                                    raise DebianArtifactError('debian_mirror_slow', '下载速率过低，切换回退源')
                                slow_since = now
                                slow_bytes = 0
                        if callable(progress_cb):
                            progress_cb(total, artifact.size_bytes, now)
                except (OSError, http.client.HTTPException) as exc:
                    if total >= RESUME_MIN_KEEP_BYTES:
                        try:
                            _flush_checkpoint(total)
                            retain_part = True
                        except DebianArtifactError:
                            retain_part = False
                    raise
                except DebianArtifactError as exc:
                    if exc.code in ('golden_build_cancelled', 'debian_mirror_slow') and total >= RESUME_MIN_KEEP_BYTES:
                        try:
                            _flush_checkpoint(total)
                            retain_part = True
                        except DebianArtifactError:
                            retain_part = False
                    raise

                try:
                    os.fsync(fd)
                except OSError as exc:
                    raise DebianArtifactError('debian_disk_write_failed', f'刷盘保存本地缓存失败（{exc.errno or type(exc).__name__}）') from None
                os.close(fd)
                fd_open = False
                if total < artifact.size_bytes:
                    if total >= RESUME_MIN_KEEP_BYTES:
                        _write_part_meta_atomic(
                            meta_path,
                            artifact=artifact,
                            source_key=source_key,
                            etag=resp_etag or meta_etag,
                            last_modified=resp_lm or meta_lm,
                            downloaded_bytes=total,
                        )
                        retain_part = True
                    else:
                        retain_part = False
                    raise DebianArtifactError('debian_short_read', '下载不完整（连接提前中断）')
                if not verify_digest(artifact, part_path):
                    retain_part = False
                    raise DebianArtifactError('debian_digest_mismatch', '下载文件校验和不匹配，已拒绝使用')
                try:
                    pcompat.harden_private_path(part_path, is_dir=False)
                    os.replace(str(part_path), str(target_path))
                    if pcompat.IS_WINDOWS:
                        pcompat.harden_private_path(target_path, is_dir=False)
                except OSError as exc:
                    raise DebianArtifactError('debian_disk_write_failed', f'保存本地缓存失败（{exc.errno or type(exc).__name__}）') from None
                _unlink_part_pair(Path('/nonexistent'), meta_path)
                retain_part = True
                return target_path, resp_status, redir_count
        raise DebianArtifactError('debian_download_failed', '下载失败')
    finally:
        if fd_open:
            try:
                os.close(fd)
            except OSError:
                pass
        if not retain_part:
            _unlink_part_pair(part_path, meta_path)


def verify_digest(artifact: PinnedArtifact, path: Path) -> bool:
    """Verify file exact byte size and pinned digest (sha256 or sha512)."""
    try:
        if path.stat().st_size != artifact.size_bytes:
            return False
        return hash_file(path, artifact.hash_algo) == artifact.digest
    except OSError:
        return False


def sha256_file(path: Path) -> str:
    return hash_file(path, 'sha256')


def copy_staged_verified(staged_src: Path, dst_dir: Path, expected: PinnedArtifact) -> Path:
    """Copy a local staged archive into a private temp file FIRST, then verify exact bytes."""
    src = registry.safe_path(Path(staged_src), must_exist=True)
    info = src.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise DebianArtifactError('unsafe_staged_file', '本地制品文件类型不安全')
    registry.private_dir(dst_dir)
    fd, tmp_name = tempfile.mkstemp(prefix='.staged-', dir=str(dst_dir))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        h = hashlib.new(expected.hash_algo)
        total = 0
        with src.open('rb') as fin, tmp.open('wb') as fout:
            while True:
                chunk = fin.read(512 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > expected.size_bytes + 1024:
                    raise DebianArtifactError(f'{expected.key}_size_exceeded', '本地制品体积超出预期')
                h.update(chunk)
                fout.write(chunk)
            fout.flush()
            os.fsync(fout.fileno())
        if total != expected.size_bytes or h.hexdigest() != expected.sha256:
            raise DebianArtifactError(f'{expected.key}_digest_mismatch', '本地制品校验和不匹配，已拒绝使用')
        pcompat.harden_private_path(tmp, is_dir=False)
        final_path = dst_dir / expected.filename
        os.replace(str(tmp), str(final_path))
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(final_path, is_dir=False)
        registry.sync_directory(dst_dir)
        return final_path
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _verify_regular_owned(path: Path, *, executable: bool = False) -> os.stat_result:
    registry.safe_path(path, must_exist=True)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise DebianArtifactError('unsafe_file', '文件权限或归属不符合安全要求')
    if pcompat.IS_WINDOWS:
        if not pcompat.verify_windows_owner(path, is_dir=False):
            raise DebianArtifactError('unsafe_file', '文件权限或归属不符合安全要求')
    else:
        if info.st_uid != os.getuid():
            raise DebianArtifactError('unsafe_file', '文件权限或归属不符合安全要求')
        if executable and not (info.st_mode & stat.S_IXUSR):
            raise DebianArtifactError('not_executable', '目标可执行文件缺少运行权限')
    return info


def debian_root(state_dir: Path) -> Path:
    return Path(state_dir) / 'debian'


def golden_dir(state_dir: Path) -> Path:
    return debian_root(state_dir) / 'golden'


def cache_dir(state_dir: Path) -> Path:
    return debian_root(state_dir) / 'cache'


def tmp_root(state_dir: Path) -> Path:
    root = debian_root(state_dir) / 'tmp'
    registry.private_dir(debian_root(state_dir))
    registry.private_dir(root)
    return root.resolve(strict=True)


def short_socket_dir(prefix: str = 'g-') -> Path:
    """Create a short private 0700 directory for AF_UNIX sockets.

    macOS Darwin sun_path is capped at 104 bytes; ~/Library/Application Support/...
    paths easily exceed 104 bytes and fail AF_UNIX bind() with 'path too long'.
    Only ephemeral Unix domain sockets live here; disks/seeds stay under STATE_DIR.
    """
    base = Path('/private/tmp') if sys.platform == 'darwin' else Path(tempfile.gettempdir()).resolve(strict=True)
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=str(base))).resolve(strict=True)
    os.chmod(path, 0o700)
    return path


def helper_receipt_path(build_dir: Path) -> Path:
    return build_dir / (HELPER_NAME + '.receipt.json')


_HELPER_COMPILE_FLAGS = ('-swift-version', '5', '-O', '-target', 'arm64-apple-macos14.0', '-framework', 'Foundation', '-framework', 'Virtualization')
_HELPER_COMPILE_ARGS_SHA256 = hashlib.sha256(' '.join(_HELPER_COMPILE_FLAGS).encode('utf-8')).hexdigest()


def resolve_disk_cache_override(state_dir: Path | None = None) -> str | None:
    """Optional emergency rollback switch via GVM_DEBIAN_DISK_CACHE or STATE_DIR/debian/disk-cache.mode.

    Supports both env var (CLI / launchctl setenv) and a regular non-symlink file
    `STATE_DIR/debian/disk-cache.mode` (for Finder / Login Item GUI launches where
    shell env vars are not inherited). Allowed values: `cached` | `automatic`.
    """
    raw = os.environ.get('GVM_DEBIAN_DISK_CACHE', '').strip().lower()
    source_label = 'GVM_DEBIAN_DISK_CACHE'
    if not raw and state_dir is not None:
        mode_file = debian_root(state_dir) / 'disk-cache.mode'
        if mode_file.exists() and not pcompat.is_reparse_or_symlink(mode_file) and mode_file.is_file():
            try:
                raw = mode_file.read_text(encoding='utf-8').strip().lower()
                source_label = str(mode_file.name)
            except OSError:
                raw = ''
    if not raw:
        return None
    if raw in ('cached', 'automatic'):
        return raw
    raise DebianArtifactError('invalid_disk_cache_mode', f'无效的磁盘缓存配置（{source_label}={raw}；仅支持 cached 或 automatic）')


def ensure_helper_binary(
    source_dir: Path,
    build_dir: Path,
    *,
    allow_stale_fallback: bool = False,
    fallback_notice: list[str] | None = None,
) -> Path:
    """Compile and ad-hoc sign GoldDebianVM.swift with Virtualization entitlement.

    Uses a build directory file lock + atomic os.replace so concurrent VM launches
    compile only once and never overwrite an in-use signed binary in place.
    When `allow_stale_fallback=True` (existing VM start), a compile failure caused
    by missing/broken Xcode CLT falls back to an intact previously-verified binary
    with an explicit warning; golden image builds keep fail-closed (`False`).
    """
    source_dir = registry.safe_path(Path(source_dir), must_exist=True)
    build_dir = Path(build_dir)
    registry.private_dir(build_dir.parent)
    registry.private_dir(build_dir)

    src = registry.safe_path(source_dir / HELPER_SOURCE, must_exist=True)
    ent = registry.safe_path(source_dir / HELPER_ENTITLEMENTS, must_exist=True)
    src_sha = sha256_file(src)
    ent_sha = sha256_file(ent)

    binary = build_dir / HELPER_NAME
    receipt_file = helper_receipt_path(build_dir)

    def _valid_existing(*, require_current: bool) -> bool:
        if not (binary.is_file() and not binary.is_symlink() and receipt_file.is_file()):
            return False
        try:
            receipt = registry.read_private(receipt_file)
            if not isinstance(receipt, dict):
                return False
            if receipt.get('entitlements_sha256') != ent_sha:
                return False
            if receipt.get('binary_sha256') != sha256_file(binary):
                return False
            if require_current:
                if receipt.get('source_sha256') != src_sha:
                    return False
                if receipt.get('compile_args_sha256') != _HELPER_COMPILE_ARGS_SHA256:
                    return False
            _verify_regular_owned(binary, executable=True)
            return True
        except (ValueError, OSError, DebianArtifactError):
            return False

    if _valid_existing(require_current=True):
        return binary

    lock_path = build_dir / f'.{HELPER_NAME}.build.lock'
    with pcompat.file_lock(lock_path, blocking=True):
        if _valid_existing(require_current=True):
            return binary

        fd, tmp_name = tempfile.mkstemp(prefix='.GoldDebianVM-', dir=str(build_dir))
        os.close(fd)
        tmp_bin = Path(tmp_name)
        try:
            try:
                compile_res = subprocess.run(
                    ['/usr/bin/swiftc', *_HELPER_COMPILE_FLAGS, str(src), '-o', str(tmp_bin)],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180, check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                compile_res = None
                compile_err = type(exc).__name__
            else:
                compile_err = f'exit={compile_res.returncode}' if compile_res.returncode != 0 else ''

            if compile_res is None or compile_res.returncode != 0:
                if allow_stale_fallback and _valid_existing(require_current=False):
                    msg = f'stale_helper_binary_fallback: swiftc 不可用或失败（{compile_err}），已回退使用上一版已验签 GoldDebianVM 启动存量虚拟机；请运行 xcode-select --install 恢复自动更新'
                    print(f'[debian_artifacts] WARNING: {msg}', file=sys.stderr, flush=True)
                    if fallback_notice is not None:
                        fallback_notice.append(msg)
                    return binary
                raise DebianArtifactError(
                    'swift_compile_failed',
                    '无法编译原生 Debian 虚拟化引擎 GoldDebianVM；若刚升级 macOS，请先在终端运行 xcode-select --install 后重试',
                )

            try:
                sign_res = subprocess.run(
                    ['/usr/bin/codesign', '--force', '--sign', '-', '--entitlements', str(ent), str(tmp_bin)],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                sign_res = None
            if sign_res is None or sign_res.returncode != 0:
                if allow_stale_fallback and _valid_existing(require_current=False):
                    msg = 'stale_helper_binary_fallback: codesign 失败，已回退使用上一版已验签 GoldDebianVM 启动存量虚拟机'
                    print(f'[debian_artifacts] WARNING: {msg}', file=sys.stderr, flush=True)
                    if fallback_notice is not None:
                        fallback_notice.append(msg)
                    return binary
                raise DebianArtifactError('codesign_failed', '无法为 GoldDebianVM 签署 Virtualization 权限')

            os.chmod(tmp_bin, 0o700)
            os.replace(str(tmp_bin), str(binary))
            registry.sync_directory(build_dir)
            receipt_data = {
                'version': 2,
                'helper': HELPER_NAME,
                'source_sha256': src_sha,
                'entitlements_sha256': ent_sha,
                'compile_args_sha256': _HELPER_COMPILE_ARGS_SHA256,
                'binary_sha256': sha256_file(binary),
            }
            registry.write_private(receipt_file, receipt_data)
            return binary
        finally:
            if tmp_bin.exists():
                try:
                    tmp_bin.unlink()
                except OSError:
                    pass


_GVPROXY_VERIFY_CACHE_LOCK = threading.Lock()
_GVPROXY_VERIFY_CACHE: dict[tuple[str, int, int, int, int, int], bool] = {}
_GVPROXY_CACHE_MAX = 64


def _gvproxy_matches_pin(path: Path, *, full_verify: bool = False) -> bool:
    """Verify candidate matches pinned host_tools.GVPROXY_SHA256 & Red Hat notarization."""
    if pcompat.IS_WINDOWS or host_tools is None:
        return False
    _exc_types = (ValueError, OSError, DebianArtifactError, host_tools.HostToolError)
    try:
        info = _verify_regular_owned(path, executable=False)
        if info.st_size != host_tools.GVPROXY_SIZE:
            return False
        if full_verify:
            host_tools.verify_gvproxy(path)
            return True
        cache_key = (
            str(path),
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
        with _GVPROXY_VERIFY_CACHE_LOCK:
            cached = _GVPROXY_VERIFY_CACHE.get(cache_key)
        if cached is not None:
            return cached
        matched = sha256_file(path) == host_tools.GVPROXY_SHA256
        with _GVPROXY_VERIFY_CACHE_LOCK:
            if len(_GVPROXY_VERIFY_CACHE) >= _GVPROXY_CACHE_MAX:
                _GVPROXY_VERIFY_CACHE.clear()
            _GVPROXY_VERIFY_CACHE[cache_key] = matched
        return matched
    except _exc_types:
        return False


def locate_gvproxy(state_dir: Path, *, full_verify: bool = False, require_executable: bool = True) -> Path | None:
    """Locate a pinned, Red Hat signed gvproxy binary under state_dir.

    Never executes arbitrary files by filename: every candidate MUST match
    host_tools.GVPROXY_SIZE and host_tools.GVPROXY_SHA256 (and full codesign +
    spctl notarization when full_verify=True). Recognizes both Debian's staged
    copy, host_tools' canonical `tools/gvproxy-tool-*/gvproxy`, and existing
    verified `environments/*/gvproxy-darwin`.
    """
    state_dir = Path(state_dir)
    if not state_dir.is_dir():
        return None

    candidates: list[Path] = []
    staged = debian_root(state_dir) / 'bin' / 'gvproxy'
    if staged.is_file() and not staged.is_symlink():
        candidates.append(staged)

    tools_dir = state_dir / 'tools'
    if tools_dir.is_dir() and not tools_dir.is_symlink():
        for entry in sorted(tools_dir.glob('gvproxy-tool-*/gvproxy')):
            candidates.append(entry)

    envs_dir = state_dir / 'environments'
    if envs_dir.is_dir() and not envs_dir.is_symlink():
        for entry in sorted(envs_dir.glob('*/gvproxy-darwin')):
            candidates.append(entry)

    for candidate in candidates:
        if require_executable:
            try:
                if not (candidate.lstat().st_mode & stat.S_IXUSR):
                    continue
            except OSError:
                continue
        if _gvproxy_matches_pin(candidate, full_verify=full_verify):
            return candidate
    return None


def _windows_bundle_roots(source_dir: Path | None, state_dir: Path) -> list[Path]:
    """Return trusted directories for bundled or Program Files Windows tools.

    Never scans `source_dir.parent` (which could be a user-writable directory like Downloads).
    """
    roots: list[Path] = []
    if source_dir is not None:
        src = Path(source_dir).resolve()
        roots.append(src / 'bin')
        # Packaged layout: <install_root>/app/manager.py -> <install_root>/bin ONLY when app/ sits next to GoldVMManager.exe
        if src.name.lower() == 'app' and (src.parent / 'GoldVMManager.exe').is_file():
            roots.append(src.parent / 'bin')
    roots.append(debian_root(state_dir) / 'bin')
    if pcompat.IS_WINDOWS:
        pf = Path(os.environ.get('ProgramFiles', r'C:\Program Files'))
        roots.extend([pf / 'qemu', pf / 'TigerVNC'])
    return roots


def locate_qemu_binary(state_dir: Path, *, source_dir: Path | None = None) -> Path | None:
    """Locate qemu-system-x86_64.exe from bundled app/state dirs or Program Files."""
    names = ('qemu-system-x86_64.exe',) if pcompat.IS_WINDOWS else ('qemu-system-x86_64',)
    for root in _windows_bundle_roots(source_dir, state_dir):
        for sub in (root, root / 'qemu'):
            for name in names:
                cand = sub / name
                if cand.is_file() and not pcompat.is_reparse_or_symlink(cand):
                    return cand.resolve()
    return None


def locate_qemu_img_binary(state_dir: Path, *, source_dir: Path | None = None) -> Path | None:
    """Locate qemu-img.exe alongside qemu-system-x86_64.exe."""
    qemu = locate_qemu_binary(state_dir, source_dir=source_dir)
    name = 'qemu-img.exe' if pcompat.IS_WINDOWS else 'qemu-img'
    if qemu is not None:
        sibling = qemu.parent / name
        if sibling.is_file() and not pcompat.is_reparse_or_symlink(sibling):
            return sibling
    for root in _windows_bundle_roots(source_dir, state_dir):
        for sub in (root, root / 'qemu'):
            cand = sub / name
            if cand.is_file() and not pcompat.is_reparse_or_symlink(cand):
                return cand.resolve()
    return None


def locate_ovmf_firmware(state_dir: Path, *, source_dir: Path | None = None) -> tuple[Path, Path] | None:
    """Locate (OVMF_CODE, OVMF_VARS_template) firmware pair shipped with QEMU."""
    search_dirs: list[Path] = []
    qemu = locate_qemu_binary(state_dir, source_dir=source_dir)
    if qemu is not None:
        search_dirs.extend([
            qemu.parent / 'share',
            qemu.parent / 'share' / 'qemu',
            qemu.parent.parent / 'share' / 'qemu',
            qemu.parent / 'ovmf',
        ])
    for root in _windows_bundle_roots(source_dir, state_dir):
        search_dirs.extend([root / 'ovmf', root / 'qemu' / 'share'])

    pairs = (
        ('edk2-x86_64-code.fd', 'edk2-i386-vars.fd'),
        ('OVMF_CODE.fd', 'OVMF_VARS.fd'),
    )
    for d in search_dirs:
        if not d.is_dir():
            continue
        for code_name, vars_name in pairs:
            code = d / code_name
            vtmp = d / vars_name
            if (code.is_file() and not pcompat.is_reparse_or_symlink(code)
                    and vtmp.is_file() and not pcompat.is_reparse_or_symlink(vtmp)):
                return code.resolve(), vtmp.resolve()
    return None


def locate_tigervnc_windows(state_dir: Path, *, source_dir: Path | None = None) -> Path | None:
    """Locate Windows TigerVNC vncviewer.exe from bundled app/state dirs or Program Files."""
    for root in _windows_bundle_roots(source_dir, state_dir):
        for sub in (root, root / 'tigervnc'):
            cand = sub / 'vncviewer.exe'
            if cand.is_file() and not pcompat.is_reparse_or_symlink(cand):
                return cand.resolve()
    return None


def _windows_gvproxy_matches_pin(path: Path, *, require_private_owner: bool = False) -> bool:
    try:
        if require_private_owner:
            info = _verify_regular_owned(path, executable=False)
        else:
            registry.safe_path(path, must_exist=True)
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                return False
        if info.st_size != GVPROXY_WINDOWS_AMD64.size_bytes:
            return False
        return sha256_file(path) == GVPROXY_WINDOWS_AMD64.sha256
    except (ValueError, OSError, DebianArtifactError):
        return False


def locate_gvproxy_windows(state_dir: Path, *, source_dir: Path | None = None) -> Path | None:
    """Locate a SHA-256-pinned official gvproxy-windows.exe binary."""
    candidates: list[Path] = []
    for root in _windows_bundle_roots(source_dir, state_dir):
        for name in ('gvproxy-windows.exe', 'gvproxy.exe'):
            cand = root / name
            if cand.is_file() and not pcompat.is_reparse_or_symlink(cand):
                candidates.append(cand.resolve())
    for cand in candidates:
        if _windows_gvproxy_matches_pin(cand, require_private_owner=False):
            return cand
    return None


def ensure_windows_gvproxy(
    state_dir: Path,
    *,
    source_dir: Path | None = None,
    allow_download: bool = False,
    proxy_port: int | None = None,
    cancel_check=None,
    skip_disk_check: bool = False,
) -> Path:
    """Ensure a SHA-256-verified official gvproxy-windows.exe exists under state_dir/debian/bin/."""
    bin_dir = debian_root(state_dir) / 'bin'
    registry.private_dir(debian_root(state_dir))
    registry.private_dir(bin_dir)
    target = bin_dir / GVPROXY_WINDOWS_AMD64.filename

    if (target.is_file() and not pcompat.is_reparse_or_symlink(target)
            and _windows_gvproxy_matches_pin(target, require_private_owner=True)):
        diag.record_download_event(
            component='gvproxy', stage='cache_hit', state_dir=state_dir,
            artifact_key=GVPROXY_WINDOWS_AMD64.key, url_host='github.com', url_route='github_release',
            proxy_configured=proxy_port is not None, proxy_port=proxy_port,
            expected_bytes=GVPROXY_WINDOWS_AMD64.size_bytes, sha256_matched=True,
        )
        return target

    bundled = locate_gvproxy_windows(state_dir, source_dir=source_dir)
    if bundled is not None:
        return copy_staged_verified(bundled, bin_dir, GVPROXY_WINDOWS_AMD64)

    if not allow_download:
        raise DebianArtifactError('gvproxy_missing', '缺少经过 SHA-256 校验的官方 Windows gvproxy 后端')

    part_p, meta_p = part_paths_for_pinned(bin_dir, GVPROXY_WINDOWS_AMD64)
    t0 = time.monotonic()
    diag.record_download_event(
        component='gvproxy', stage='start', state_dir=state_dir,
        artifact_key=GVPROXY_WINDOWS_AMD64.key, url=GVPROXY_WINDOWS_AMD64.url, url_route='github_release',
        proxy_configured=proxy_port is not None, proxy_port=proxy_port,
        expected_bytes=GVPROXY_WINDOWS_AMD64.size_bytes,
    )
    try:
        _, resp_status, redir_count = download_artifact_resumable(
            GVPROXY_WINDOWS_AMD64,
            state_dir=state_dir,
            cdir=bin_dir,
            part_path=part_p,
            meta_path=meta_p,
            target_path=target,
            source_key='github_release',
            timeout=180,
            proxy_port=proxy_port,
            cancel_check=cancel_check,
            diag_component='gvproxy',
            diag_url_route='github_release',
            skip_disk_check=skip_disk_check,
        )
        registry.sync_directory(bin_dir)
        registry.write_private(bin_dir / 'gvproxy-windows.receipt.json', {
            'version': GVPROXY_WINDOWS_AMD64.version,
            'sha256': GVPROXY_WINDOWS_AMD64.sha256,
            'size_bytes': GVPROXY_WINDOWS_AMD64.size_bytes,
        })
        diag.record_download_event(
            component='gvproxy', stage='success', state_dir=state_dir,
            artifact_key=GVPROXY_WINDOWS_AMD64.key, url=GVPROXY_WINDOWS_AMD64.url, url_route='github_release',
            proxy_configured=proxy_port is not None, proxy_port=proxy_port,
            http_status=resp_status, redirect_count=redir_count,
            bytes_downloaded=GVPROXY_WINDOWS_AMD64.size_bytes, expected_bytes=GVPROXY_WINDOWS_AMD64.size_bytes,
            duration_ms=int((time.monotonic() - t0) * 1000), sha256_matched=True,
        )
        return target
    except Exception as exc:
        if isinstance(exc, DebianArtifactError):
            if exc.code == 'debian_size_exceeded':
                exc = DebianArtifactError('gvproxy_size_exceeded', 'gvproxy 下载体积超出预期')
            elif exc.code == 'debian_digest_mismatch':
                exc = DebianArtifactError('gvproxy_digest_mismatch', 'gvproxy 下载校验和不匹配，已拒绝使用')
        err_code = exc.code if isinstance(exc, DebianArtifactError) else 'download_failed'
        diag.record_download_event(
            component='gvproxy',
            stage='cancelled' if err_code == 'golden_build_cancelled' else 'error',
            state_dir=state_dir,
            artifact_key=GVPROXY_WINDOWS_AMD64.key, url=GVPROXY_WINDOWS_AMD64.url, url_route='github_release',
            proxy_configured=proxy_port is not None, proxy_port=proxy_port,
            error_code=err_code, exc=exc,
            expected_bytes=GVPROXY_WINDOWS_AMD64.size_bytes,
            duration_ms=int((time.monotonic() - t0) * 1000),
            sha256_matched=False if err_code == 'gvproxy_digest_mismatch' else None,
        )
        raise exc from None


def ensure_debian_gvproxy(
    state_dir: Path,
    *,
    allow_download: bool = False,
    source_dir: Path | None = None,
    proxy_port: int | None = None,
    cancel_check=None,
    deadline_seconds: int = 1800,
    skip_disk_check: bool = False,
) -> Path:
    """Ensure a verified gvproxy binary exists for the current host OS."""
    if pcompat.IS_WINDOWS:
        return ensure_windows_gvproxy(
            state_dir, source_dir=source_dir, allow_download=allow_download,
            proxy_port=proxy_port, cancel_check=cancel_check,
            skip_disk_check=skip_disk_check,
        )
    state_dir = Path(state_dir)
    bin_dir = debian_root(state_dir) / 'bin'
    registry.private_dir(debian_root(state_dir))
    registry.private_dir(bin_dir)
    target = bin_dir / 'gvproxy'

    if target.is_file() and not target.is_symlink() and _gvproxy_matches_pin(target, full_verify=True):
        if not (target.lstat().st_mode & stat.S_IXUSR):
            os.chmod(target, 0o700)
        return target

    source = locate_gvproxy(state_dir, full_verify=True, require_executable=False)
    if source is None:
        if not allow_download:
            raise DebianArtifactError('gvproxy_missing', '缺少经过 Red Hat 签名与公证核验的 gvproxy 后端')
        if proxy_port is not None and (type(proxy_port) is not int or not 1024 <= proxy_port <= 65535):
            raise DebianArtifactError('invalid_proxy_port', '下载代理端口必须在 1024..65535 之间')
        if type(deadline_seconds) is not int or not 0 < deadline_seconds <= host_artifacts.MAX_DEADLINE_SECONDS:
            raise DebianArtifactError('invalid_deadline', '下载超时上限参数无效')
        if not skip_disk_check:
            check_disk_space(
                bin_dir,
                64 * 1024 * 1024 + DOWNLOAD_HEADROOM_BYTES,
                state_dir=state_dir,
                purpose='gvproxy',
                allow_macos_important_usage=True,
            )
        loopback_proxy = f'http://127.0.0.1:{proxy_port}' if proxy_port is not None else None
        try:
            package = host_artifacts.acquire(
                'podman-installer',
                state_dir / 'host-materials',
                loopback_proxy=loopback_proxy,
                cancelled=cancel_check,
                deadline_seconds=deadline_seconds,
            )
            receipt = host_tools.ensure_gvproxy(state_dir / 'tools', artifact_receipt=package)
            source = Path(receipt.executable_path)
        except (host_artifacts.ArtifactError, host_tools.HostToolError) as exc:
            if getattr(exc, 'code', None) == 'cancelled':
                raise DebianArtifactError('golden_build_cancelled', 'Debian 13 母镜像构建已取消') from None
            raise DebianArtifactError('gvproxy_acquire_failed', f'无法获取或验签官方 gvproxy（{exc.code}）') from None

    # Copy verified bytes into private debian/bin/gvproxy (preserving quarantine if present).
    # Use stream copy instead of shutil.copyfile because Python on macOS uses _fcopyfile,
    # which lets XNU attach a rewritten com.apple.quarantine value (0283;...;;) that fails
    # quarantine_policy.propagate's exact-match check.
    fd, tmp_name = tempfile.mkstemp(prefix='.gvproxy-', dir=str(bin_dir))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        with source.open('rb') as src_f, tmp.open('wb') as dst_f:
            shutil.copyfileobj(src_f, dst_f, length=1024 * 1024)
            dst_f.flush()
            os.fsync(dst_f.fileno())
        if sys.platform == 'darwin':
            has_quarantine = False
            try:
                quarantine_policy.read(source)
                has_quarantine = True
            except quarantine_policy.QuarantineError:
                has_quarantine = False
            if has_quarantine:
                try:
                    quarantine_policy.propagate(source, tmp)
                except (quarantine_policy.QuarantineError, OSError, ValueError):
                    raise DebianArtifactError('gvproxy_quarantine_failed', '无法保留官方 gvproxy 的隔离属性') from None
        os.chmod(tmp, 0o700)
        host_tools.verify_gvproxy(tmp)
        os.replace(str(tmp), str(target))
        registry.sync_directory(bin_dir)
        registry.write_private(bin_dir / 'gvproxy.receipt.json', {
            'version': 1,
            'sha256': host_tools.GVPROXY_SHA256,
            'team_id': host_tools.GVPROXY_TEAM,
            'notarized': True,
        })
        return target
    except host_tools.HostToolError as exc:
        raise DebianArtifactError('gvproxy_verify_failed', f'gvproxy 签名或公证核验未通过（{exc.code}）') from None
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def ensure_mihomo_linux(
    state_dir: Path,
    *,
    allow_download: bool = False,
    staged_gz: Path | None = None,
    proxy_port: int | None = None,
    cancel_check=None,
    arch: str | None = None,
    skip_disk_check: bool = False,
) -> Path:
    """Verify and unpack the pinned official Mihomo Linux binary for the target guest arch."""
    target_arch = arch or active_guest_arch()
    if target_arch not in ('arm64', 'amd64'):
        raise DebianArtifactError('invalid_arch', f'不支持的 Mihomo 架构：{target_arch}')
    artifact = select_mihomo_linux(target_arch)
    cdir = cache_dir(state_dir)
    registry.private_dir(debian_root(state_dir))
    registry.private_dir(cdir)
    target = cdir / artifact.key
    receipt_path = cdir / (artifact.key + '.json')

    if target.is_file() and not pcompat.is_reparse_or_symlink(target) and receipt_path.is_file():
        try:
            rec = registry.read_private(receipt_path)
            if (isinstance(rec, dict)
                    and rec.get('archive_sha256') == artifact.sha256
                    and rec.get('version') == artifact.version
                    and rec.get('arch', target_arch) == target_arch
                    and rec.get('binary_sha256') == sha256_file(target)):
                _verify_regular_owned(target, executable=not pcompat.IS_WINDOWS)
                return target
        except (ValueError, OSError, DebianArtifactError):
            pass

    archive = cdir / artifact.filename
    if staged_gz is not None:
        try:
            archive = copy_staged_verified(staged_gz, cdir, artifact)
        except DebianArtifactError as exc:
            raise DebianArtifactError('mihomo_digest_mismatch', str(exc)) from None
    elif not (archive.is_file() and not pcompat.is_reparse_or_symlink(archive)
              and archive.stat().st_size == artifact.size_bytes
              and sha256_file(archive) == artifact.sha256):
        if not allow_download:
            raise DebianArtifactError('mihomo_missing', f'缺少已校验的 Linux {target_arch} Mihomo 核心文件')
        part_p, meta_p = part_paths_for_pinned(cdir, artifact)
        t0 = time.monotonic()
        diag.record_download_event(
            component='mihomo', stage='start', state_dir=state_dir,
            artifact_key=artifact.key, url=artifact.url, url_route='github_release',
            proxy_configured=proxy_port is not None, proxy_port=proxy_port,
            expected_bytes=artifact.size_bytes,
        )
        try:
            _, resp_status, redir_count = download_artifact_resumable(
                artifact,
                state_dir=state_dir,
                cdir=cdir,
                part_path=part_p,
                meta_path=meta_p,
                target_path=archive,
                source_key='github_release',
                timeout=120,
                proxy_port=proxy_port,
                cancel_check=cancel_check,
                diag_component='mihomo',
                diag_url_route='github_release',
                skip_disk_check=skip_disk_check,
            )
            diag.record_download_event(
                component='mihomo', stage='success', state_dir=state_dir,
                artifact_key=artifact.key, url=artifact.url, url_route='github_release',
                proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                http_status=resp_status, redirect_count=redir_count,
                bytes_downloaded=artifact.size_bytes, expected_bytes=artifact.size_bytes,
                duration_ms=int((time.monotonic() - t0) * 1000), sha256_matched=True,
            )
        except Exception as exc:
            if isinstance(exc, DebianArtifactError):
                if exc.code == 'debian_size_exceeded':
                    exc = DebianArtifactError('mihomo_size_exceeded', 'Mihomo 下载体积超出预期')
                elif exc.code == 'debian_digest_mismatch':
                    exc = DebianArtifactError('mihomo_digest_mismatch', 'Mihomo 下载校验和不匹配，已拒绝使用')
            err_code = exc.code if isinstance(exc, DebianArtifactError) else 'download_failed'
            diag.record_download_event(
                component='mihomo',
                stage='cancelled' if err_code == 'golden_build_cancelled' else 'error',
                state_dir=state_dir,
                artifact_key=artifact.key, url=artifact.url, url_route='github_release',
                proxy_configured=proxy_port is not None, proxy_port=proxy_port,
                error_code=err_code, exc=exc,
                expected_bytes=artifact.size_bytes,
                duration_ms=int((time.monotonic() - t0) * 1000),
                sha256_matched=False if err_code == 'mihomo_digest_mismatch' else None,
            )
            raise exc from None

    fd, tmp_bin_name = tempfile.mkstemp(prefix='.mihomo-bin-', dir=str(cdir))
    os.close(fd)
    tmp_bin = Path(tmp_bin_name)
    try:
        with gzip.open(archive, 'rb') as gz, tmp_bin.open('wb') as out:
            shutil.copyfileobj(gz, out, length=512 * 1024)
            out.flush()
            os.fsync(out.fileno())
        if not pcompat.IS_WINDOWS:
            os.chmod(tmp_bin, 0o700)
        else:
            pcompat.harden_private_path(tmp_bin, is_dir=False)
        os.replace(str(tmp_bin), str(target))
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(target, is_dir=False)
        registry.sync_directory(cdir)
        registry.write_private(receipt_path, {
            'version': artifact.version,
            'arch': target_arch,
            'archive_sha256': artifact.sha256,
            'binary_sha256': sha256_file(target),
            'size_bytes': target.stat().st_size,
        })
        return target
    finally:
        if tmp_bin.exists():
            try:
                tmp_bin.unlink()
            except OSError:
                pass


def _sparse_copy_file(src: Path, dst: Path, chunk_size: int = 1024 * 1024) -> None:
    """Pure-Python sparse-aware file copy preserving holes without allocating zero blocks."""
    total_size = src.stat().st_size
    with src.open('rb') as fin, dst.open('wb') as fout:
        if hasattr(os, 'SEEK_DATA') and hasattr(os, 'SEEK_HOLE'):
            src_fd = fin.fileno()
            pos = 0
            while pos < total_size:
                try:
                    data_start = os.lseek(src_fd, pos, os.SEEK_DATA)
                except OSError as exc:
                    if exc.errno == errno.ENXIO:
                        break
                    data_start = pos
                try:
                    hole_start = os.lseek(src_fd, data_start, os.SEEK_HOLE)
                except OSError:
                    hole_start = total_size
                os.lseek(src_fd, data_start, os.SEEK_SET)
                fout.seek(data_start)
                remaining = hole_start - data_start
                while remaining > 0:
                    buf = os.read(src_fd, min(chunk_size, remaining))
                    if not buf:
                        break
                    fout.write(buf)
                    remaining -= len(buf)
                pos = hole_start
            fout.truncate(total_size)
            return

        zero_chunk = b'\x00' * chunk_size
        offset = 0
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            if (len(chunk) == chunk_size and chunk == zero_chunk) or not any(chunk):
                offset += len(chunk)
                continue
            fout.seek(offset)
            fout.write(chunk)
            offset += len(chunk)
        fout.truncate(total_size)


def apfs_clone_file(src: Path, dst: Path) -> None:
    """Copy a disk image using APFS copy-on-write (cp -c) on macOS, or sparse/reflink copy elsewhere."""
    src = registry.safe_path(src, must_exist=True)
    registry.safe_path(dst, must_exist=False)
    if sys.platform == 'darwin':
        try:
            res = subprocess.run(
                ['/bin/cp', '-c', str(src), str(dst)],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
            )
        except subprocess.TimeoutExpired:
            try:
                dst.unlink(missing_ok=True)
            except OSError:
                pass
            raise DebianArtifactError('clone_timeout', 'APFS 写时复制磁盘克隆超时') from None
        except OSError:
            raise DebianArtifactError('clone_failed', '无法执行 APFS 写时复制磁盘克隆') from None
        if res.returncode != 0:
            try:
                dst.unlink(missing_ok=True)
            except OSError:
                pass
            raise DebianArtifactError('clone_failed', 'APFS 写时复制磁盘克隆失败（请确认状态目录位于 APFS 卷且磁盘空间充足）')
        os.chmod(dst, 0o600)
        return

    if pcompat.IS_WINDOWS:
        shutil.copyfile(src, dst)
        pcompat.harden_private_path(dst, is_dir=False)
        return

    cp_bin = shutil.which('cp')
    copied = False
    if cp_bin:
        try:
            res = subprocess.run(
                [cp_bin, '--reflink=auto', '--sparse=always', str(src), str(dst)],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
            )
            if res.returncode == 0:
                copied = True
            else:
                try:
                    dst.unlink(missing_ok=True)
                except OSError:
                    pass
        except (OSError, subprocess.TimeoutExpired):
            try:
                dst.unlink(missing_ok=True)
            except OSError:
                pass
    if not copied:
        _sparse_copy_file(src, dst)
    os.chmod(dst, 0o600)


def verify_qcow2_standalone(qcow2_path: Path, *, qemu_img_bin: Path) -> dict:
    """Assert a qcow2 image has no backing-filename or external data-file (P1-4)."""
    qcow2_path = registry.safe_path(qcow2_path, must_exist=True)
    res = subprocess.run(
        [str(qemu_img_bin), 'info', '--output=json', str(qcow2_path)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False,
        env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
    )
    if res.returncode != 0:
        raise DebianArtifactError('invalid_qcow2', '无法校验 qcow2 镜像头信息')
    try:
        info = json.loads(res.stdout)
    except ValueError:
        raise DebianArtifactError('invalid_qcow2', 'qcow2 镜像头信息格式异常') from None
    if not isinstance(info, dict) or info.get('format') != 'qcow2':
        raise DebianArtifactError('invalid_qcow2', '镜像实际格式不是 qcow2')
    if info.get('backing-filename') or info.get('full-backing-filename'):
        raise DebianArtifactError('unsafe_qcow2_backing', '母镜像不允许包含 backing-filename 链')
    fmt_specific = info.get('format-specific') or {}
    data_section = fmt_specific.get('data') if isinstance(fmt_specific, dict) else None
    if info.get('data-file') or (isinstance(data_section, dict) and data_section.get('data-file')):
        raise DebianArtifactError('unsafe_qcow2_data_file', '母镜像不允许包含外部 data-file 引用')
    return info


def qcow2_create_overlay(
    backing_qcow2: Path,
    dst_qcow2: Path,
    *,
    qemu_img_bin: Path,
) -> None:
    """Create an instant copy-on-write qcow2 overlay backed by an immutable golden generation."""
    backing_qcow2 = registry.safe_path(backing_qcow2, must_exist=True)
    registry.safe_path(dst_qcow2, must_exist=False)
    res = subprocess.run(
        [str(qemu_img_bin), 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', str(backing_qcow2), str(dst_qcow2)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False,
        env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
    )
    if res.returncode != 0:
        raise DebianArtifactError('qcow2_clone_failed', '无法基于母镜像创建 qcow2 写时复制磁盘')
    pcompat.harden_private_path(dst_qcow2, is_dir=False)


def resolve_active_golden(state_dir: Path) -> tuple[Path, Path, dict] | None:
    """Return (disk_path, efi_path, meta) from a single immutable published generation."""
    gdir = golden_dir(state_dir)
    current_file = gdir / 'current.json'
    if current_file.is_file() and not pcompat.is_reparse_or_symlink(current_file):
        try:
            cur = registry.read_private(current_file)
            if isinstance(cur, dict) and cur.get('version') == 1 and GEN_ID_RE.fullmatch(str(cur.get('generation', ''))):
                gen_dir = gdir / 'releases' / cur['generation']
                meta = registry.read_private(gen_dir / 'template.json')
                if not isinstance(meta, dict):
                    return None
                disk_fmt = str(meta.get('disk_format') or 'raw')
                disk = gen_dir / active_disk_filename(disk_fmt)
                efi = gen_dir / 'efi-vars.bin'
                if disk.is_file() and efi.is_file():
                    return disk, efi, meta
        except (ValueError, OSError):
            return None

    # Backwards-compat read for pre-generational golden/disk.raw layout.
    disk = gdir / 'disk.raw'
    efi = gdir / 'efi-vars.bin'
    if disk.is_file() and not pcompat.is_reparse_or_symlink(disk) and efi.is_file() and not pcompat.is_reparse_or_symlink(efi):
        try:
            meta = registry.read_private(gdir / 'template.json')
        except (ValueError, OSError):
            meta = None
        if not isinstance(meta, dict):
            st = disk.stat()
            meta = {
                'version': 1,
                'os': 'debian-13-arm64',
                'disk_format': 'raw',
                'label': 'Debian 13 ARM64',
                'logical_gib': round(st.st_size / (1024 ** 3), 1),
                'allocated_mib': pcompat.allocated_disk_mib(disk),
                'features': {},
            }
        return disk, efi, meta
    return None


def import_golden_template(
    state_dir: Path,
    source_disk: Path,
    source_efi: Path,
    *,
    label: str | None = None,
    features: dict | None = None,
    disk_format: str | None = None,
    guest_os: str | None = None,
    logical_gib_override: float | None = None,
    qemu_img_bin: Path | None = None,
    build_lock_held: bool = False,
) -> dict:
    """Publish a golden template into a fresh immutable generation directory and atomically
    flip golden/current.json under state_lock. Previous generation stays intact on failure.

    The old pointer's generation becomes `previous_generation` (rollback target). Only when the
    caller holds debian/build.lock (`build_lock_held=True`) are unreferenced older generations
    pruned, inside the same state_lock section; prune failures never undo the publish.
    """
    src_disk = registry.safe_path(Path(source_disk), must_exist=True)
    src_efi = registry.safe_path(Path(source_efi), must_exist=True)
    fmt = disk_format or ('qcow2' if src_disk.suffix.lower() == '.qcow2' else 'raw')
    if fmt not in ('raw', 'qcow2'):
        raise DebianArtifactError('invalid_disk_format', '不支持的母镜像磁盘格式')
    min_disk_bytes = (64 * 1024 * 1024) if fmt == 'qcow2' else (512 * 1024 * 1024)
    if not src_disk.is_file() or src_disk.stat().st_size < min_disk_bytes:
        raise DebianArtifactError('invalid_golden_disk', '母镜像磁盘文件无效或过小')
    if fmt == 'qcow2':
        qimg = qemu_img_bin or locate_qemu_img_binary(state_dir)
        if qimg is None:
            raise DebianArtifactError('qemu_missing', '缺少 qemu-img，无法校验 qcow2 镜像安全性')
        verify_qcow2_standalone(src_disk, qemu_img_bin=qimg)
    if not src_efi.is_file() or src_efi.stat().st_size < 4096:
        raise DebianArtifactError('invalid_golden_efi', '母镜像 EFI 变量文件无效')

    target_os = guest_os or active_guest_os()
    if label is None:
        arch_label = 'AMD64' if target_os.endswith('amd64') else 'ARM64'
        label = f'Debian 13 {arch_label} + Claude Desktop + Chromium'

    gdir = golden_dir(state_dir)
    releases_dir = gdir / 'releases'
    registry.private_dir(debian_root(state_dir))
    registry.private_dir(gdir)
    registry.private_dir(releases_dir)

    build_number, app_version = _publisher_build_info()
    gen_id = uuid.uuid4().hex
    gen_dir = releases_dir / gen_id
    registry.private_dir(gen_dir)
    try:
        dst_disk = gen_dir / active_disk_filename(fmt)
        dst_efi = gen_dir / 'efi-vars.bin'
        apfs_clone_file(src_disk, dst_disk)
        shutil.copyfile(src_efi, dst_efi)
        pcompat.harden_private_path(dst_efi, is_dir=False)
        if fmt == 'qcow2':
            # Mark golden qcow2 backing image read-only so CoW overlays can never be corrupted.
            os.chmod(dst_disk, 0o400)
        registry.sync_directory(gen_dir)

        disk_stat = dst_disk.stat()
        allocated_mib = pcompat.allocated_disk_mib(dst_disk)
        logical_gib = (
            round(float(logical_gib_override), 1)
            if logical_gib_override is not None
            else round(disk_stat.st_size / (1024 ** 3), 1)
        )
        meta = {
            'version': 1,
            'generation': gen_id,
            'os': target_os,
            'disk_format': fmt,
            'label': str(label)[:120],
            'logical_gib': logical_gib,
            'allocated_mib': allocated_mib,
            'disk_size': int(disk_stat.st_size),
            'efi_sha256': sha256_file(dst_efi),
            'build_number': build_number,
            'app_version': app_version,
            'template_schema': CURRENT_TEMPLATE_SCHEMA,
            'min_launcher_compat': CURRENT_LAUNCHER_COMPAT,
            'previous_generation': None,
            'published_at': datetime.now(timezone.utc).isoformat(),
            'features': dict(features or {
                'claude_desktop': True,
                'claude_cli': True,
                'chromium': True,
                'tint2': True,
                'lxterminal': True,
                'cjk_fonts': True,
            }),
        }

        # Atomically switch active pointer under state_lock so concurrent clones see one generation.
        # The old pointer is re-read inside the lock so previous_generation is exactly what we replace.
        with registry.state_lock(state_dir):
            old_pointer = _read_current_pointer(gdir)
            prev_gen = None
            if old_pointer is not None and old_pointer['generation'] != gen_id:
                prev_gen = old_pointer['generation']
            meta['previous_generation'] = prev_gen
            registry.write_private(gen_dir / 'template.json', meta)
            registry.write_private(gdir / 'current.json', {
                'version': 1,
                'generation': gen_id,
                'previous_generation': prev_gen,
                'build_number': build_number,
                'app_version': app_version,
                'quarantined_generations': _clean_gen_list(
                    old_pointer.get('quarantined_generations') if old_pointer else None,
                ),
                'rolled_back_from': _clean_gen_id(old_pointer.get('rolled_back_from') if old_pointer else None),
                'published_at': meta['published_at'],
            })
            if build_lock_held:
                # B3: sole trigger point; caller holds build.lock and we hold state_lock here.
                try:
                    prune_golden_generations(state_dir)
                except Exception as exc:  # noqa: BLE001 — never break a successful publish
                    _log_prune_outcome(state_dir, {'ok': False, 'skipped_reason': 'prune_failed', 'removed': [],
                                                   'failed': [], 'kept': []}, exc=exc)
        return meta
    except Exception:
        # Never delete gen_dir if current.json already points to it (e.g. fsync failed post-replace).
        cur_points_here = False
        try:
            cur = registry.read_private(gdir / 'current.json')
            cur_points_here = isinstance(cur, dict) and cur.get('generation') == gen_id
        except (ValueError, OSError):
            cur_points_here = True  # Fail safe: don't delete if pointer state is uncertain.
        if not cur_points_here:
            shutil.rmtree(gen_dir, ignore_errors=True)
        raise


# ---------------------------------------------------------------------------
# G04: golden generation metadata, safe prune, upgrade preflight and rollback.
# ---------------------------------------------------------------------------

def _publisher_build_info() -> tuple[int, str]:
    """Return (BUILD_NUMBER, CONTROLLER_VERSION) of this App build; bootstrap.py is the single source."""
    import bootstrap  # local import: keeps this module's import-time graph unchanged

    return int(bootstrap.BUILD_NUMBER), str(bootstrap.CONTROLLER_VERSION)


def _clean_gen_id(value: object) -> str | None:
    return value if isinstance(value, str) and GEN_ID_RE.fullmatch(value) else None


def _clean_gen_list(values: object) -> list[str]:
    out: list[str] = []
    if isinstance(values, list):
        for raw in values:
            gen = _clean_gen_id(raw)
            if gen is not None and gen not in out:
                out.append(gen)
    return out[-MAX_QUARANTINED_GENERATIONS:]


def _read_current_pointer(gdir: Path) -> dict | None:
    """Read golden/current.json; None when missing, unsafe, unreadable or malformed.

    Pointers written by pre-v2 Apps only carry version/generation/published_at (N11);
    callers must treat every newer field as optional.
    """
    current_file = Path(gdir) / 'current.json'
    if pcompat.is_reparse_or_symlink(current_file) or not current_file.is_file():
        return None
    try:
        cur = registry.read_private(current_file)
    except (ValueError, OSError):
        return None
    if not isinstance(cur, dict) or cur.get('version') != 1 or _clean_gen_id(cur.get('generation')) is None:
        return None
    return cur


def _entry_backing_generation(entry: object) -> tuple[bool, str | None]:
    """Return (trusted, backing_generation) for a registry entry or a VM config.json document.

    Untrusted (fail-safe) when the document is malformed or a qcow2 VM has no
    `backing_generation` field: we cannot prove which golden generation it depends on.
    """
    if not isinstance(entry, dict):
        return False, None
    fmt = entry.get('disk_format')
    is_qcow2 = fmt == 'qcow2' or (fmt is None and entry.get('engine') == 'debian-qemu')
    if 'backing_generation' not in entry:
        return (not is_qcow2), None
    raw = entry['backing_generation']
    if raw is None:
        return True, None  # raw APFS clone or standalone qcow2: no golden dependency
    gen = _clean_gen_id(raw)
    if gen is None:
        return False, None
    return True, gen


def _collect_vm_backing_generations(state_dir: Path) -> tuple[set[str] | None, str | None]:
    """Union of backing generations from the registry AND every vms/*/config.json.

    Returns (None, fixed_skip_code) whenever any source is unreadable, a qcow2 VM lacks
    `backing_generation`, or a `.creating-*` staging directory exists (B3 fail-safe).
    """
    keep: set[str] = set()
    reg_path = Path(state_dir) / _DEBIAN_REGISTRY_FILENAME
    try:
        if pcompat.is_reparse_or_symlink(reg_path):
            return None, 'registry_unreadable'
        data = registry.read_private(reg_path, {'version': 1, 'vms': {}})
    except (ValueError, OSError):
        return None, 'registry_unreadable'
    if not isinstance(data, dict) or data.get('version') != 1 or not isinstance(data.get('vms'), dict):
        return None, 'registry_unreadable'
    for entry in data['vms'].values():
        trusted, gen = _entry_backing_generation(entry)
        if not trusted:
            return None, 'backing_generation_missing'
        if gen is not None:
            keep.add(gen)

    vroot = debian_root(state_dir) / 'vms'
    if pcompat.is_reparse_or_symlink(vroot):
        return None, 'vms_dir_unsafe'
    if not vroot.exists():
        return keep, None
    try:
        with os.scandir(vroot) as it:
            names = sorted(e.name for e in it)
    except OSError:
        return None, 'vms_dir_unreadable'
    if any(name.startswith('.creating-') for name in names):
        return None, 'prune_skipped_stale_staging'
    for name in names:
        if name.startswith('.'):
            continue  # .trash-* directories are being deleted; never a live backing reference
        child = vroot / name
        if pcompat.is_reparse_or_symlink(child):
            return None, 'vm_dir_unsafe'
        if not child.is_dir():
            continue
        cfg_path = child / 'config.json'
        if not os.path.lexists(cfg_path):
            # Leftover shell of a deleted VM is harmless only when it holds no disk at all.
            if any(os.path.lexists(child / disk_name) for disk_name in ('disk.qcow2', 'disk.raw')):
                return None, 'vm_config_unreadable'
            continue
        try:
            cfg = registry.read_private(cfg_path)
        except (ValueError, OSError):
            return None, 'vm_config_unreadable'
        trusted, gen = _entry_backing_generation(cfg)
        if not trusted:
            return None, 'backing_generation_missing' if isinstance(cfg, dict) else 'vm_config_unreadable'
        if gen is not None:
            keep.add(gen)
    return keep, None


def _make_rmtree_readonly_handler(root: Path):
    """rmtree error hook: clear read-only state (0o400 qcow2 bases on Windows) and retry once.

    Only retries unlink/rmdir; other failures (open/scandir/lstat) propagate unchanged.
    The parent directory is made owner-writable only when it lies inside `root`.
    """
    root_str = os.path.normcase(os.path.abspath(str(root)))
    retryable = {os.unlink, os.remove, os.rmdir}

    def _inside(path_str: str) -> bool:
        norm = os.path.normcase(os.path.abspath(path_str))
        return norm == root_str or norm.startswith(root_str + os.sep)

    def _handler(func, path, exc_info) -> None:
        exc = exc_info[1] if isinstance(exc_info, tuple) else exc_info
        if func not in retryable:
            raise exc
        p = os.fspath(path)
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                os.chmod(p, stat.S_IRWXU)
            elif not os.path.islink(p):
                os.chmod(p, stat.S_IREAD | stat.S_IWRITE)
        except OSError:
            pass
        parent = os.path.dirname(p)
        if parent and _inside(parent) and not os.path.islink(parent):
            try:
                os.chmod(parent, stat.S_IRWXU)
            except OSError:
                pass
        func(p)

    return _handler


def _rmtree_generation(path: Path) -> None:
    handler = _make_rmtree_readonly_handler(path)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=handler)
    else:
        shutil.rmtree(path, onerror=handler)


def _log_prune_outcome(state_dir: Path, result: dict, *, exc: BaseException | None = None) -> None:
    """Fixed-code diagnostics only (never paths or exception text)."""
    skipped = result.get('skipped_reason')
    failed = result.get('failed') or []
    code = skipped or ('golden_prune_partial' if failed else 'golden_prune')
    stage = 'error' if (exc is not None or failed) else ('preflight' if skipped else 'success')
    diag.record_download_event(component='golden_build', stage=stage, state_dir=state_dir, error_code=code, exc=exc)
    try:
        print(
            f'[debian_artifacts] golden generation prune: code={code} removed={len(result.get("removed") or [])} '
            f'failed={len(failed)} kept={len(result.get("kept") or [])}',
            file=sys.stderr,
            flush=True,
        )
    except Exception:  # noqa: BLE001
        pass


def prune_golden_generations(state_dir: Path) -> dict:
    """Delete unreferenced golden/releases/<gen> directories (B3).

    MUST only be called right after a successful publish while the caller holds BOTH
    debian/build.lock and registry.state_lock (configuration.lock); otherwise it skips.
    Keeps {current, previous} ∪ registry backing_generation ∪ vms/*/config.json
    backing_generation, and skips entirely (fail-safe) on any read failure, qcow2 VM
    without backing_generation, or `vms/.creating-*` staging. Never touches the legacy
    golden/disk.raw / golden/efi-vars.bin layout, symlinks/reparse points or non-GEN_ID names.
    """
    state_dir = Path(state_dir)
    result: dict = {'ok': True, 'skipped_reason': None, 'removed': [], 'failed': [], 'kept': []}

    def _skip(code: str) -> dict:
        result['skipped_reason'] = code
        _log_prune_outcome(state_dir, result)
        return result

    for lock_path in (debian_root(state_dir) / 'build.lock', state_dir / 'configuration.lock'):
        if (pcompat.is_reparse_or_symlink(lock_path) or not lock_path.is_file()
                or not pcompat.is_file_locked(lock_path)):
            return _skip('locks_not_held')

    gdir = golden_dir(state_dir)
    releases = gdir / 'releases'
    if (pcompat.is_reparse_or_symlink(gdir) or pcompat.is_reparse_or_symlink(releases)
            or not releases.is_dir()):
        return _skip('releases_unavailable')
    pointer = _read_current_pointer(gdir)
    if pointer is None:
        return _skip('current_unreadable')
    keep = {pointer['generation']}
    prev = _clean_gen_id(pointer.get('previous_generation'))
    if prev is not None:
        keep.add(prev)
    vm_keep, reason = _collect_vm_backing_generations(state_dir)
    if vm_keep is None:
        return _skip(reason or 'vm_scan_failed')
    keep |= vm_keep

    try:
        releases_real = releases.resolve(strict=True)
        children = sorted(releases.iterdir(), key=lambda p: p.name)
    except OSError:
        return _skip('releases_unavailable')
    for child in children:
        name = child.name
        if not GEN_ID_RE.fullmatch(name) or name in keep:
            continue
        if pcompat.is_reparse_or_symlink(child):
            continue
        try:
            info = child.lstat()
            if not stat.S_ISDIR(info.st_mode):
                continue
            if os.path.normcase(str(child.resolve(strict=True).parent)) != os.path.normcase(str(releases_real)):
                continue
            _rmtree_generation(child)
            result['removed'].append(name)
        except OSError:
            result['failed'].append(name)
    if result['removed']:
        try:
            registry.sync_directory(releases)
        except (ValueError, OSError):
            pass
    result['kept'] = sorted(g for g in keep if (releases / g).is_dir())
    _log_prune_outcome(state_dir, result)
    return result


def validate_rollback_target(
    state_dir: Path,
    pointer: dict | None = None,
    *,
    qemu_img_bin: Path | None = None,
    source_dir: Path | None = None,
) -> dict:
    """Hard-verify `previous_generation` of the active pointer; raise GoldenRollbackError (409).

    Shared by rollback_golden_template and debian_upgrade_preflight(can_rollback) so both
    use one rule set, including pre-v2 (N1) templates: missing template_schema /
    min_launcher_compat count as 0; a raw disk without `disk_size` must be a regular
    non-link file >= 512 MiB whose round(st_size / GiB, 1) equals `logical_gib`
    (reported as legacy_target=True).
    """
    state_dir = Path(state_dir)
    gdir = golden_dir(state_dir)
    if pointer is None:
        pointer = _read_current_pointer(gdir)
    if pointer is None or _clean_gen_id(pointer.get('generation')) is None:
        raise GoldenRollbackError('current_pointer_invalid')
    current_gen = pointer['generation']
    prev = _clean_gen_id(pointer.get('previous_generation'))
    if prev is None:
        raise GoldenRollbackError('no_previous_generation', '没有可回退的上一代母镜像')
    if (prev == current_gen or prev in _clean_gen_list(pointer.get('quarantined_generations'))
            or prev == pointer.get('rolled_back_from')):
        raise GoldenRollbackError('target_quarantined')

    releases = gdir / 'releases'
    gen_dir = releases / prev
    for path in (gdir, releases, gen_dir):
        if pcompat.is_reparse_or_symlink(path):
            raise GoldenRollbackError('target_unsafe_path')
    if not gen_dir.is_dir():
        raise GoldenRollbackError('target_missing')
    try:
        meta = registry.read_private(gen_dir / 'template.json')
    except (ValueError, OSError):
        raise GoldenRollbackError('template_unreadable') from None
    if not isinstance(meta, dict):
        raise GoldenRollbackError('template_unreadable')
    if meta.get('generation') != prev:
        raise GoldenRollbackError('template_generation_mismatch')
    if meta.get('os') != active_guest_os():
        raise GoldenRollbackError('template_os_mismatch')
    fmt = meta.get('disk_format') or 'raw'  # pre-qcow2 templates were raw-only (same default as resolve_active_golden)
    if fmt != active_disk_format():
        raise GoldenRollbackError('template_disk_format_mismatch')
    schema = meta.get('template_schema', 0)
    if type(schema) is not int or not 0 <= schema <= CURRENT_TEMPLATE_SCHEMA:
        raise GoldenRollbackError('template_schema_unsupported')
    compat = meta.get('min_launcher_compat', 0)
    if type(compat) is not int or not 0 <= compat <= CURRENT_LAUNCHER_COMPAT:
        raise GoldenRollbackError('launcher_compat_unsupported')

    efi = gen_dir / 'efi-vars.bin'
    expected_efi = meta.get('efi_sha256')
    if not (isinstance(expected_efi, str) and len(expected_efi) == 64 and _HEX_RE.fullmatch(expected_efi)):
        raise GoldenRollbackError('efi_digest_missing')
    if pcompat.is_reparse_or_symlink(efi):
        raise GoldenRollbackError('target_unsafe_path')
    try:
        efi_info = efi.lstat()
    except OSError:
        raise GoldenRollbackError('efi_missing') from None
    if not stat.S_ISREG(efi_info.st_mode):
        raise GoldenRollbackError('efi_missing')
    try:
        efi_digest = sha256_file(efi)
    except OSError:
        raise GoldenRollbackError('efi_digest_mismatch') from None
    if efi_digest != expected_efi:
        raise GoldenRollbackError('efi_digest_mismatch')

    disk = gen_dir / active_disk_filename(fmt)
    if pcompat.is_reparse_or_symlink(disk):
        raise GoldenRollbackError('target_unsafe_path')
    try:
        disk_info = disk.lstat()
    except OSError:
        raise GoldenRollbackError('disk_missing') from None
    if not stat.S_ISREG(disk_info.st_mode):
        raise GoldenRollbackError('disk_missing')
    legacy_target = 'disk_size' not in meta
    if not legacy_target:
        expected_size = meta.get('disk_size')
        if type(expected_size) is not int or expected_size != disk_info.st_size:
            raise GoldenRollbackError('disk_size_mismatch')
    if fmt == 'raw':
        if disk_info.st_size < ROLLBACK_MIN_RAW_BYTES:
            raise GoldenRollbackError('disk_too_small')
        if legacy_target:
            logical = meta.get('logical_gib')
            if (isinstance(logical, bool) or not isinstance(logical, (int, float))
                    or round(disk_info.st_size / (1024 ** 3), 1) != float(logical)):
                raise GoldenRollbackError('disk_size_mismatch')
    else:
        qimg = qemu_img_bin or locate_qemu_img_binary(state_dir, source_dir=source_dir)
        if qimg is None:
            raise GoldenRollbackError('qemu_missing')
        try:
            verify_qcow2_standalone(disk, qemu_img_bin=Path(qimg))
        except (DebianArtifactError, ValueError, OSError, subprocess.SubprocessError):
            raise GoldenRollbackError('qcow2_invalid') from None
    return {
        'generation': prev,
        'template': meta,
        'legacy_target': legacy_target,
        'template_schema': schema,
        'min_launcher_compat': compat,
    }


def rollback_golden_template(
    state_dir: Path,
    *,
    qemu_img_bin: Path | None = None,
    source_dir: Path | None = None,
) -> dict:
    """Point golden/current.json back to its verified previous generation (H6, N1, N6).

    Caller MUST already hold debian/build.lock (acquired non-blocking, never while holding the
    controller lock). Slow integrity checks run before registry.state_lock; the pointer is then
    re-read and atomically rewritten under state_lock. The faulty generation is recorded as
    `rolled_back_from` and added to `quarantined_generations`; `previous_generation` becomes the
    target's own predecessor, so a later rollback can never cycle back to the faulty build.
    Any failed check raises GoldenRollbackError (409 rollback_target_invalid) without writing.
    """
    state_dir = Path(state_dir)
    lock_path = debian_root(state_dir) / 'build.lock'
    if pcompat.is_reparse_or_symlink(lock_path) or not lock_path.is_file() or not pcompat.is_file_locked(lock_path):
        raise DebianArtifactError('build_lock_required', '回退母镜像前必须先取得 Debian 母镜像构建锁')
    gdir = golden_dir(state_dir)
    pointer = _read_current_pointer(gdir)
    target = validate_rollback_target(state_dir, pointer, qemu_img_bin=qemu_img_bin, source_dir=source_dir)
    target_gen = target['generation']
    target_meta = target['template']

    with registry.state_lock(state_dir):
        latest = _read_current_pointer(gdir)
        if (latest is None or pointer is None
                or latest.get('generation') != pointer.get('generation')
                or latest.get('previous_generation') != pointer.get('previous_generation')):
            raise GoldenRollbackError('current_pointer_changed')
        gen_dir = gdir / 'releases' / target_gen
        if pcompat.is_reparse_or_symlink(gen_dir) or not gen_dir.is_dir():
            raise GoldenRollbackError('target_missing')
        bad_gen = latest['generation']
        quarantined = _clean_gen_list(latest.get('quarantined_generations'))
        if bad_gen not in quarantined:
            quarantined.append(bad_gen)
        quarantined = quarantined[-MAX_QUARANTINED_GENERATIONS:]
        new_prev = _clean_gen_id(target_meta.get('previous_generation'))
        if new_prev is not None and (new_prev in quarantined or new_prev == target_gen):
            new_prev = None
        now = datetime.now(timezone.utc).isoformat()
        build_number, _app_version = _publisher_build_info()
        tgt_build = target_meta.get('build_number')
        tgt_app = target_meta.get('app_version')
        tgt_published = target_meta.get('published_at')
        registry.write_private(gdir / 'current.json', {
            'version': 1,
            'generation': target_gen,
            'previous_generation': new_prev,
            'build_number': tgt_build if type(tgt_build) is int else None,
            'app_version': tgt_app if isinstance(tgt_app, str) else None,
            'quarantined_generations': quarantined,
            'rolled_back_from': bad_gen,
            'rolled_back_at': now,
            'rolled_back_by_build': build_number,
            'published_at': tgt_published if isinstance(tgt_published, str) else now,
        })
    diag.record_download_event(component='golden_build', stage='success', state_dir=state_dir,
                               error_code='golden_rollback')
    return {
        'ok': True,
        'generation': target_gen,
        'rolled_back_from': bad_gen,
        'previous_generation': new_prev,
        'quarantined_generations': quarantined,
        'legacy_target': bool(target['legacy_target']),
        'template': target_meta,
    }


def _has_vm_staging_dirs(state_dir: Path) -> bool:
    vroot = debian_root(state_dir) / 'vms'
    if pcompat.is_reparse_or_symlink(vroot) or not vroot.is_dir():
        return False
    try:
        with os.scandir(vroot) as it:
            return any(e.name.startswith('.creating-') for e in it)
    except OSError:
        return False


def _int_field(meta: dict | None, key: str) -> int | None:
    if not isinstance(meta, dict):
        return None
    value = meta.get(key, 0)
    return value if type(value) is int and value >= 0 else None


def debian_upgrade_preflight(
    state_dir: Path,
    *,
    busy_vm_names=(),
    has_build_lock: bool = False,
    active_build: bool = False,
    source_dir: Path | None = None,
    qemu_img_bin: Path | None = None,
) -> dict:
    """Read-only upgrade/rebuild readiness summary (M5, N7, N11). Never raises, never deletes.

    `busy_vm_names`: VMs the controller reports as running/busy (hint only, never a hard block).
    `has_build_lock`: True when the caller itself holds debian/build.lock, so probing it would
    only observe our own lock; otherwise the lock is probed to report `build_in_progress`.
    """
    state_dir = Path(state_dir)
    build_number, app_version = _publisher_build_info()
    warnings: list[str] = []

    def _warn(code: str) -> None:
        if code not in warnings:
            warnings.append(code)

    gdir = golden_dir(state_dir)
    pointer = _read_current_pointer(gdir)
    try:
        active = resolve_active_golden(state_dir)
    except (ValueError, OSError):
        active = None
    current_meta = active[2] if active is not None else None
    legacy_layout = pointer is None and active is not None
    template_schema = _int_field(current_meta, 'template_schema')
    min_launcher_compat = _int_field(current_meta, 'min_launcher_compat')
    template_compatible = None
    if current_meta is None:
        _warn('golden_not_ready')
    else:
        template_compatible = bool(
            template_schema is not None and template_schema <= CURRENT_TEMPLATE_SCHEMA
            and min_launcher_compat is not None and min_launcher_compat <= CURRENT_LAUNCHER_COMPAT
        )
        if not template_compatible:
            _warn('template_incompatible')

    can_rollback = False
    rollback_blocker: str | None = None
    rollback_target: dict | None = None
    if pointer is None:
        rollback_blocker = 'no_previous_generation'
    else:
        try:
            target = validate_rollback_target(state_dir, pointer, qemu_img_bin=qemu_img_bin, source_dir=source_dir)
        except GoldenRollbackError as exc:
            rollback_blocker = exc.reason
        except Exception:  # noqa: BLE001 — preflight is advisory and must not fail
            rollback_blocker = 'rollback_check_failed'
        else:
            can_rollback = True
            tgt_build = target['template'].get('build_number')
            rollback_target = {
                'generation': target['generation'],
                'legacy_target': bool(target['legacy_target']),
                'template_schema': target['template_schema'],
                'build_number': tgt_build if type(tgt_build) is int else None,
            }

    retained_bytes = 0
    if active is not None:
        try:
            retained_bytes = int(pcompat.allocated_bytes(active[0])) + int(active[1].stat().st_size)
        except (OSError, ValueError, TypeError):
            retained_bytes = 0
    required_bytes: int | None = None
    disk: dict
    try:
        required_bytes = estimate_golden_build_required_bytes(
            state_dir, arch=active_guest_arch(), mirror='official',
        ) + retained_bytes
        chk = check_disk_space(
            debian_root(state_dir),
            required_bytes,
            state_dir=state_dir,
            purpose='upgrade_preflight',
            allow_macos_important_usage=True,
        )
        disk = {
            'ok': True,
            'warning': bool(chk.get('warning')),
            'required_bytes': required_bytes,
            'available_bytes': chk.get('available_bytes'),
            'retained_generation_bytes': retained_bytes,
            'error_code': None,
        }
        if chk.get('warning'):
            _warn('disk_space_tight')
    except DebianArtifactError as exc:
        code = exc.code if exc.code == 'insufficient_disk_space' else 'disk_check_failed'
        disk = {'ok': False, 'warning': True, 'required_bytes': required_bytes, 'available_bytes': None,
                'retained_generation_bytes': retained_bytes, 'error_code': code}
        _warn(code)
    except (OSError, ValueError):
        disk = {'ok': False, 'warning': True, 'required_bytes': required_bytes, 'available_bytes': None,
                'retained_generation_bytes': retained_bytes, 'error_code': 'disk_check_failed'}
        _warn('disk_check_failed')

    build_in_progress = bool(active_build)
    if not build_in_progress and not has_build_lock:
        lock_path = debian_root(state_dir) / 'build.lock'
        try:
            build_in_progress = bool(os.path.lexists(lock_path) and pcompat.is_file_locked(lock_path))
        except (OSError, ValueError):
            build_in_progress = True
    if build_in_progress:
        _warn('build_in_progress')

    stale_staging = _has_vm_staging_dirs(state_dir)
    if stale_staging:
        _warn('prune_skipped_stale_staging')

    running: list[str] = []
    for name in busy_vm_names or ():
        if isinstance(name, str) and 0 < len(name) <= 128 and name not in running:
            running.append(name)
    running = sorted(running)[:64]
    if running:
        _warn('vms_running')

    tools: dict = {'platform': 'windows' if pcompat.IS_WINDOWS else 'macos'}
    if pcompat.IS_WINDOWS:
        qimg = qemu_img_bin or locate_qemu_img_binary(state_dir, source_dir=source_dir)
        tools['qemu_img_ready'] = qimg is not None
        tools['helper_ready'] = None
        if qimg is None:
            _warn('qemu_img_missing')
    else:
        helper_bin = debian_root(state_dir) / 'bin' / HELPER_NAME
        helper_ok = bool(helper_bin.is_file() and not pcompat.is_reparse_or_symlink(helper_bin)
                         and os.access(helper_bin, os.X_OK))
        tools['helper_ready'] = helper_ok
        tools['qemu_img_ready'] = None
        if not helper_ok:
            _warn('helper_missing')

    return {
        'ok': True,
        'build_number': build_number,
        'app_version': app_version,
        'current_generation': pointer['generation'] if pointer is not None else None,
        'previous_generation': _clean_gen_id(pointer.get('previous_generation')) if pointer is not None else None,
        'legacy_layout': legacy_layout,
        'template_schema': template_schema,
        'min_launcher_compat': min_launcher_compat,
        'supported_template_schema': CURRENT_TEMPLATE_SCHEMA,
        'supported_launcher_compat': CURRENT_LAUNCHER_COMPAT,
        'template_compatible': template_compatible,
        'can_rollback': can_rollback,
        'rollback_blocker': rollback_blocker,
        'rollback_target': rollback_target,
        'disk': disk,
        'build_in_progress': build_in_progress,
        'stale_staging': stale_staging,
        'running_vms': running,
        'tools': tools,
        'warnings': warnings,
    }


def golden_status(state_dir: Path, *, source_dir: Path | None = None) -> dict:
    """Return read-only readiness summary for the Debian native engine (macOS VZ or Windows QEMU)."""
    active = resolve_active_golden(state_dir)
    template_meta = active[2] if active is not None else None

    mihomo_art = select_mihomo_linux()
    mihomo_path = cache_dir(state_dir) / mihomo_art.key
    mihomo_ready = False
    if mihomo_path.is_file() and not pcompat.is_reparse_or_symlink(mihomo_path):
        try:
            rec = registry.read_private(cache_dir(state_dir) / (mihomo_art.key + '.json'))
            mihomo_ready = bool(isinstance(rec, dict) and rec.get('version') == mihomo_art.version)
        except (ValueError, OSError):
            mihomo_ready = False

    if pcompat.IS_WINDOWS:
        qemu = locate_qemu_binary(state_dir, source_dir=source_dir)
        qemu_img = locate_qemu_img_binary(state_dir, source_dir=source_dir)
        ovmf = locate_ovmf_firmware(state_dir, source_dir=source_dir)
        whpx = pcompat.check_whpx_available()
        tcg_dev = pcompat.windows_tcg_dev_enabled()
        gvproxy = locate_gvproxy_windows(state_dir, source_dir=source_dir)
        viewer = locate_tigervnc_windows(state_dir, source_dir=source_dir)
        helper_ready = bool(
            qemu is not None and qemu_img is not None and ovmf is not None
            and (whpx or tcg_dev) and gvproxy is not None
        )
        return {
            'engine': 'debian-qemu',
            'platform': 'windows',
            'guest_arch': active_guest_arch(),
            'golden_ready': bool(template_meta is not None),
            'template': template_meta,
            'helper_ready': helper_ready,
            'helper_source_present': helper_ready,
            'qemu_ready': qemu is not None and qemu_img is not None,
            'ovmf_ready': ovmf is not None,
            'whpx_available': whpx,
            'accel_mode': 'tcg-dev' if tcg_dev else 'whpx',
            'viewer_ready': viewer is not None,
            'gvproxy_ready': gvproxy is not None,
            'mihomo_ready': mihomo_ready,
            'mihomo_version': mihomo_art.version,
            'debian_version': select_debian_image().version,
            'tart_required': False,
        }

    helper_bin = debian_root(state_dir) / 'bin' / HELPER_NAME
    helper_ready = helper_bin.is_file() and not helper_bin.is_symlink() and os.access(helper_bin, os.X_OK)
    gvproxy = locate_gvproxy(state_dir, full_verify=False, require_executable=False)

    return {
        'engine': 'debian-vz',
        'platform': 'macos',
        'guest_arch': 'arm64',
        'golden_ready': bool(template_meta is not None),
        'template': template_meta,
        'helper_ready': helper_ready,
        'helper_source_present': bool(source_dir and (Path(source_dir) / HELPER_SOURCE).is_file()),
        'gvproxy_ready': gvproxy is not None,
        'mihomo_ready': mihomo_ready,
        'mihomo_version': mihomo_art.version,
        'debian_version': DEBIAN_13_IMAGE.version,
        'tart_required': False,
    }
