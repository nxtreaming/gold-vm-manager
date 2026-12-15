"""Optional open-source extension bridge for verified local add-on installation.

Strict security & isolation boundaries:
  - Knows ONLY the public HTTPS storefront API, dual Ed25519 release public keys,
    single-parser safe tar extraction, and the single protocol-1 entrypoint path
    `<INSTALL_ROOT>/current/installer/entry.py`.
  - Never embeds private keys, license minting, or add-on implementation logic.
  - Never executes remote shell scripts and never invokes any guest-execution channel.
  - Never returns `access_token` to WebView JS or writes it to disk or logs.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unicodedata
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import diagnostics as diag
import platform_compat as pcompat

API_BASE = 'https://goldvmmanager.com'
RELEASE_PRINCIPAL = 'goldvmmanager-release'
RELEASE_NAMESPACE = 'goldvmmanager-mailbox-release-v1'
RELEASE_PUBKEY_ACTIVE = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMsIfC/savhvBazVYLdyw7BUESjDysVawLXjDJQnrrYZ'
RELEASE_PUBKEY_STANDBY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDAGupp45lHKyU/MembbtXbzJ+0hbA8GHvN4eQuJX6bj'
REVOKED_RELEASE_PUBKEYS = ()
MIN_RELEASE_VERSION = '1.0.1'
MIN_RELEASE_VERSION_WINDOWS = '1.0.9'

INSTALL_ROOT_REL = Path('Library/Application Support/GoldVMManager-Mailbox')
INSTALLED_ENTRY_REL = INSTALL_ROOT_REL / 'current/installer/entry.py'
WIN_POINTER_FILENAME = 'current-release.txt'
WIN_RELEASE_DIR_RE = re.compile(r'v[0-9]+\.[0-9]+\.[0-9]+(?:\.[A-Za-z0-9_]{6,16})?', re.ASCII)
WIN_CAPABILITY_POINTER = 'win_pointer_v1'
MAX_WIN_POINTER_BYTES = 64
MAX_WIN_FULL_PATH_LEN = 240

# Fixed non-sensitive Ed25519 Known-Answer self-test vector for validating ssh-keygen -Y verify.
_KAT_PRINCIPAL = 'selftest'
_KAT_NAMESPACE = 'gvm-selftest-v1'
_KAT_PUBKEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAvVelCSo78hmPoqOpHFL22JyoSfV7+Y1AY1ZZ99rFw+'
_KAT_PAYLOAD_VALID = b'gold-vm-manager-ssh-keygen-selftest-v1\n'
_KAT_PAYLOAD_TAMPERED = b'gold-vm-manager-ssh-keygen-selftest-v2\n'
_KAT_SIG = (
    '-----BEGIN SSH SIGNATURE-----\n'
    'U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgC9V6UJKjvyGY+io6kcUvbYnKhJ\n'
    '9Xv5jUBjVln32sXD4AAAAPZ3ZtLXNlbGZ0ZXN0LXYxAAAAAAAAAAZzaGE1MTIAAABTAAAA\n'
    'C3NzaC1lZDI1NTE5AAAAQK6Dm2Lxqxx4pxXkaGlLB7mgrw5TLGKm3BYlJ/ZrCG+JysfsT6\n'
    'ldiaG5sselbWY/e2u/CUvrUiyAax730TDGKAg=\n'
    '-----END SSH SIGNATURE-----\n'
)
_KAT_CACHE_LOCK = threading.Lock()
_KAT_VERIFIED_BINS = {}

MAX_TAR_BYTES = 20 * 1024 * 1024
MAX_MEMBERS = 2000
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_PATH_DEPTH = 16
MAX_PATH_LEN = 256
MAX_LICENSE_BYTES = 32 * 1024
MAX_ENTRY_STDOUT_BYTES = 512 * 1024
DOWNLOAD_TOTAL_TIMEOUT = 300.0
STATUS_CACHE_TTL_SECONDS = 5.0
PICK_TOKEN_TTL_SECONDS = 300.0
CONFLICT_TOKEN_TTL_SECONDS = 300.0

ORDER_ID_RE = re.compile(r'^GVM(?:US|CN)\d{13}[0-9A-F]{8}$')
EMAIL_RE = re.compile(r'^[^\x00-\x20\x7f@]+@[^\x00-\x20\x7f@]+\.[^\x00-\x20\x7f@]{2,}$')
ACCESS_TOKEN_RE = re.compile(r'^[A-Za-z0-9._~+/=-]{16,512}$')
CHECKOUT_PATH_RE = re.compile(r'^/checkout/[A-Za-z0-9_]+/[A-Za-z0-9_]+$')
DOWNLOAD_PATH_RE = re.compile(r'\A/api/files/[0-9]+\.[0-9]+\.[0-9]+/(?:tarball|sig)\Z')
DOWNLOAD_QUERY_SAFE_RE = re.compile(r'\A[A-Za-z0-9._~%&=/+-]*\Z')
TOP_DIR_RE = re.compile(r'\Agoldvmmanager-mailbox-v([0-9]+\.[0-9]+\.[0-9]+)\Z')
SEMVER_RE = re.compile(r'\A([0-9]+)\.([0-9]+)\.([0-9]+)\Z')
HWM_STATE_FILE = 'addon_install_hwm.json'
_HWM_ALLOWED_KEYS = frozenset(('schema', 'min_installed_version', 'updated_at'))
_BIND_FORBIDDEN_HOME_ROOTS = frozenset((
    'appdata',
    'library',
    'applications',
    'desktop',
    'documents',
    'downloads',
    'pictures',
    'movies',
    'music',
    'videos',
    'public',
    'favorites',
    'links',
    'contacts',
    'searches',
    'saved games',
    '3d objects',
))
SAFE_ALIAS_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$')
SAFE_ERROR_CODE_RE = re.compile(r'^[a-z0-9_]{1,64}$')
SAFE_HOST_RE = re.compile(r'^[a-z0-9_-]{1,32}$')
SAFE_CAPABILITY_RE = re.compile(r'^[a-z0-9_-]{1,32}$')

POLICY_409_CODES = frozenset((
    'guest_limit_exceeded',
    'guest_lock_timeout',
    'guest_alias_case_conflict',
    'duplicate_mailbox',
    'guest_has_uncollected',
    'guest_has_inflight',
    'guest_still_occupied',
))

POLICY_409_MESSAGES = {
    'guest_has_uncollected': '该客机仍有未收卷的信箱任务结果；请先收卷，或确认二次强制停用（未收卷结果仍保留在宿主机，之后仍可收卷）',
    'guest_has_inflight': '该客机当前有正在执行的信箱任务；请等待完成，或确认二次强制停用（进行中任务将被移至旁路目录保留）',
    'guest_still_occupied': '该孤立客机仍有未完成或未收卷任务占用槽位；可确认强制停用释放槽位（未收卷结果仍保留在宿主机）',
    'guest_lock_timeout': '信箱扩展状态锁忙，请稍后重试',
    'guest_alias_case_conflict': '信箱客机别名存在大小写冲突，请检查已占用列表或更换虚拟机名称',
    'duplicate_mailbox': '信箱目录与扩展已有客机重复，请先解除旧占用或更换别名后重试',
}

FLOW_TTL_SECONDS = 30 * 60
FAST_POLL_WINDOW_SECONDS = 120
FAST_POLL_INTERVAL = 3.0
SLOW_POLL_INTERVAL = 10.0
MAX_BACKOFF_INTERVAL = 60.0


class AddonError(Exception):
    """Fixed, credential-free error suitable for local HTTP responses."""

    def __init__(self, code, message, status=400, details=None):
        super().__init__(message)
        self.code = code
        self.status = status
        self.details = details or {}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _sanitize_error_code(raw, fallback):
    if isinstance(raw, str) and SAFE_ERROR_CODE_RE.fullmatch(raw):
        return raw
    return fallback


def parse_semver(ver):
    if type(ver) is not str:
        raise AddonError('invalid_version', '版本号格式无效', 400)
    m = SEMVER_RE.fullmatch(ver)
    if not m:
        raise AddonError('invalid_version', '版本号格式无效', 400)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def validate_order_id(order_id):
    if type(order_id) is not str or not ORDER_ID_RE.fullmatch(order_id):
        raise AddonError('invalid_order_id', '订单号格式无效', 400)
    return order_id


def _has_forbidden_url_chars(raw_url):
    return any(ch.isspace() or ch == '\\' or ord(ch) < 32 or ord(ch) == 127 for ch in raw_url)


def validate_checkout_url(raw_url):
    """Strictly validate Creem production checkout URL (single host + exact path shape)."""
    if type(raw_url) is not str or not raw_url or len(raw_url) > 512:
        raise AddonError('invalid_checkout_url', '收银台地址无效', 502)
    if _has_forbidden_url_chars(raw_url) or any(ch in raw_url for ch in (';', '?', '#', '%')):
        raise AddonError('invalid_checkout_url', '收银台地址包含非法字符', 502)
    p = urlsplit(raw_url)
    try:
        port = p.port
    except ValueError:
        raise AddonError('invalid_checkout_url', '收银台端口无效', 502) from None
    host = (p.hostname or '').lower()
    if (p.scheme != 'https'
            or p.username is not None
            or p.password is not None
            or host != 'www.creem.io'
            or port not in (None, 443)
            or not CHECKOUT_PATH_RE.fullmatch(p.path or '')
            or p.query
            or p.fragment):
        raise AddonError('invalid_checkout_url', '收银台地址不在官方允许白名单内', 502)
    return raw_url


def validate_download_url(raw_url, api_base=API_BASE):
    if type(raw_url) is not str or not raw_url or len(raw_url) > 1024:
        raise AddonError('invalid_download_url', '下载地址无效', 502)
    if _has_forbidden_url_chars(raw_url) or '..' in raw_url:
        raise AddonError('invalid_download_url', '下载地址包含非法字符', 502)
    p = urlsplit(raw_url)
    b = urlsplit(api_base)
    try:
        p_port = p.port
        b_port = b.port
    except ValueError:
        raise AddonError('invalid_download_url', '下载地址端口无效', 502) from None
    if (p.scheme not in ('https', 'http')
            or (b.scheme == 'https' and p.scheme != 'https')
            or p.username is not None
            or p.password is not None
            or (p.hostname or '').lower() != (b.hostname or '').lower()
            or p_port != b_port
            or not DOWNLOAD_PATH_RE.fullmatch(p.path or '')
            or (p.query and not DOWNLOAD_QUERY_SAFE_RE.fullmatch(p.query))
            or p.fragment):
        raise AddonError('invalid_download_url', '拒绝不受信任的下载地址', 502)
    return raw_url


def _rmtree_safe(path):
    """Cross-platform rmtree clearing Windows read-only bits, compatible with Python 3.9 and 3.12+."""
    def _clear_ro(func, p, _exc):
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_clear_ro)
    else:
        shutil.rmtree(path, onerror=_clear_ro)


def minimal_env(home=None, tmpdir=None):
    if pcompat.IS_WINDOWS:
        sysroot = os.environ.get('SYSTEMROOT') or os.environ.get('WINDIR') or r'C:\Windows'
        home_str = str(home or Path.home())
        tmp_str = str(tmpdir or tempfile.gettempdir())
        env = {
            'SYSTEMROOT': sysroot,
            'WINDIR': sysroot,
            'COMSPEC': os.environ.get('COMSPEC') or os.path.join(sysroot, 'System32', 'cmd.exe'),
            'PATH': os.pathsep.join([
                os.path.join(sysroot, 'System32'),
                sysroot,
                os.path.join(sysroot, 'System32', 'OpenSSH'),
            ]),
            'USERPROFILE': home_str,
            'HOME': home_str,
            'TEMP': tmp_str,
            'TMP': tmp_str,
            'PYTHONUTF8': '1',
            'PYTHONIOENCODING': 'utf-8',
            'NoDefaultCurrentDirectoryInExePath': '1',
        }
        for key in ('LOCALAPPDATA', 'APPDATA', 'HOMEDRIVE', 'HOMEPATH', 'PROGRAMDATA'):
            val = os.environ.get(key)
            if val:
                env[key] = val
        return env
    return {
        'PATH': '/usr/bin:/bin:/usr/sbin:/sbin',
        'HOME': str(home or Path.home()),
        'TMPDIR': str(tmpdir or tempfile.gettempdir()),
        'LANG': 'C',
        'LC_ALL': 'C',
    }


def _verify_ssh_keygen_kat(exe_path):
    """Run positive + negative Known-Answer self-test on ssh-keygen -Y verify (defeats 7.7p1 & always-0 stubs)."""
    key = os.path.normcase(str(exe_path)) if pcompat.IS_WINDOWS else str(exe_path)
    with _KAT_CACHE_LOCK:
        cached = _KAT_VERIFIED_BINS.get(key)
    if cached is not None:
        return cached
    tmp = tempfile.mkdtemp(prefix='gvm-addon-kat-')
    ok = False
    try:
        pcompat.harden_private_path(Path(tmp), is_dir=True)
        signers = os.path.join(tmp, 'allowed_signers')
        sig_file = os.path.join(tmp, 'kat.sig')
        with open(signers, 'w', encoding='ascii', newline='\n') as sf:
            sf.write('%s namespaces="%s" %s\n' % (_KAT_PRINCIPAL, _KAT_NAMESPACE, _KAT_PUBKEY))
        with open(sig_file, 'w', encoding='ascii', newline='\n') as sgf:
            sgf.write(_KAT_SIG)
        cmd = [
            str(exe_path), '-Y', 'verify', '-f', signers,
            '-I', _KAT_PRINCIPAL, '-n', _KAT_NAMESPACE, '-s', sig_file,
        ]
        env = minimal_env(home=tmp, tmpdir=tmp)
        kw = pcompat.popen_hidden_kwargs() if pcompat.IS_WINDOWS else {}
        r_ok = subprocess.run(
            cmd, input=_KAT_PAYLOAD_VALID,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, timeout=15, **kw,
        )
        r_bad = subprocess.run(
            cmd, input=_KAT_PAYLOAD_TAMPERED,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, timeout=15, **kw,
        )
        ok = (r_ok.returncode == 0 and r_bad.returncode != 0)
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    finally:
        _rmtree_safe(tmp)
    # L-7: Only cache positive KAT results so transient AV scan timeouts don't permanently brick the process.
    if ok:
        with _KAT_CACHE_LOCK:
            _KAT_VERIFIED_BINS[key] = True
    return ok


def _find_trusted_ssh_keygen():
    """Locate a trusted ssh-keygen supporting -Y verify (never trusts user PATH on Windows)."""
    if not pcompat.IS_WINDOWS:
        return '/usr/bin/ssh-keygen'
    candidates = []
    try:
        candidates.append(pcompat.known_folder_path('System') / 'OpenSSH' / 'ssh-keygen.exe')
    except OSError:
        pass
    try:
        candidates.append(pcompat.known_folder_path('ProgramFiles') / 'Git' / 'usr' / 'bin' / 'ssh-keygen.exe')
    except OSError:
        pass
    for cand in candidates:
        if not cand.is_file() or pcompat.is_reparse_or_symlink(cand):
            continue
        if not pcompat.check_system_binary_acl(cand):
            continue
        if _verify_ssh_keygen_kat(cand):
            return str(cand)
    raise AddonError(
        'ssh_keygen_untrusted',
        '未找到受信任且支持 Ed25519 验签（OpenSSH >= 8.1）的 ssh-keygen.exe；请启用 Windows OpenSSH 客户端更新或安装系统级 Git for Windows',
        502,
    )


def validate_license_object(doc):
    """Validate minimal structural shape of a license envelope without assuming internal semantics."""
    if not isinstance(doc, dict):
        raise AddonError('invalid_license_file', '许可证格式无效', 400)
    payload = doc.get('payload')
    signature = doc.get('signature')
    if (type(payload) is not str or not payload.strip()
            or type(signature) is not str or 'BEGIN SSH SIGNATURE' not in signature):
        raise AddonError('invalid_license_file', '许可证格式无效', 400)
    try:
        meta = json.loads(payload)
    except (ValueError, RecursionError):
        raise AddonError('invalid_license_file', '许可证格式无效', 400) from None
    if not isinstance(meta, dict):
        raise AddonError('invalid_license_file', '许可证格式无效', 400)
    return {'payload': payload, 'signature': signature}


def read_regular_license_file(path_str):
    """Read a user-selected .gvmlic file safely with component-wise nofollow + O_BINARY + fstat.

    Note: user-picked `.gvmlic` files typically reside in `~/Downloads` (whose default NTFS ACL
    inherits Administrators alongside the current user), so Windows validates local drive + zero
    intermediate reparse points + safe component names + nlink==1 rather than SE_DACL_PROTECTED;
    authenticity is enforced cryptographically via Ed25519 SSHSIG verification.
    """
    if type(path_str) is not str or not path_str.strip():
        raise AddonError('invalid_license_file', '无法读取有效的 .gvmlic 许可证文件', 400)
    if not pcompat.is_local_drive_path(path_str):
        raise AddonError('invalid_license_file', '拒绝网络或非本地磁盘许可证路径', 400)
    p = Path(path_str)
    if not p.is_absolute() or p.suffix.lower() != '.gvmlic':
        raise AddonError('invalid_license_file', '无法读取有效的 .gvmlic 许可证文件', 400)
    # L-6: Check every path component from drive/root downward BEFORE touching the leaf to prevent
    # intermediate directory symlinks from triggering SMB/NTLM auth or reaching reserved device names.
    if pcompat.IS_WINDOWS:
        parts = p.parts
        if len(parts) < 2:
            raise AddonError('invalid_license_file', '无法读取有效的 .gvmlic 许可证文件', 400)
        cur = Path(parts[0])
        for seg in parts[1:]:
            if not pcompat.is_safe_windows_component(seg):
                raise AddonError('invalid_license_file', '许可证路径包含不安全的 Windows 文件名', 400)
            cur = cur / seg
            if pcompat.is_reparse_or_symlink(cur):
                raise AddonError('invalid_license_file', '拒绝包含符号链接或重解析点的许可证路径', 400)
    elif pcompat.is_reparse_or_symlink(p):
        raise AddonError('invalid_license_file', '无法读取有效的 .gvmlic 许可证文件', 400)
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = pcompat.open_nofollow(p, flags)
    except (OSError, ValueError):
        raise AddonError('invalid_license_file', '无法读取有效的 .gvmlic 许可证文件', 400) from None
    try:
        st = os.fstat(fd)
        bad_owner = (not pcompat.IS_WINDOWS and st.st_uid != os.getuid())
        if (not stat.S_ISREG(st.st_mode)
                or bad_owner
                or st.st_nlink != 1
                or st.st_size <= 0
                or st.st_size > MAX_LICENSE_BYTES):
            raise AddonError('invalid_license_file', '无法读取有效的 .gvmlic 许可证文件', 400)
        with os.fdopen(fd, 'rb') as f:
            fd = -1
            raw = f.read(MAX_LICENSE_BYTES + 1)
    except AddonError:
        raise
    except OSError:
        raise AddonError('invalid_license_file', '无法读取有效的 .gvmlic 许可证文件', 400) from None
    finally:
        if fd != -1:
            os.close(fd)
    if len(raw) > MAX_LICENSE_BYTES:
        raise AddonError('invalid_license_file', '无法读取有效的 .gvmlic 许可证文件', 400)
    try:
        doc = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise AddonError('invalid_license_file', '无法读取有效的 .gvmlic 许可证文件', 400) from None
    return raw, validate_license_object(doc)


def verify_release_signature(
    tarball_path,
    sig_path,
    pubkeys=None,
    revoked_keys=REVOKED_RELEASE_PUBKEYS,
    ssh_keygen=None,
):
    """Verify tarball with dual official Ed25519 release public keys via ssh-keygen -Y verify."""
    keys = (RELEASE_PUBKEY_ACTIVE, RELEASE_PUBKEY_STANDBY) if pubkeys is None else tuple(pubkeys)
    if not keys:
        raise AddonError('signature_verify_failed', '缺少有效的发布验签公钥', 502)
    kg_bin = _find_trusted_ssh_keygen() if ssh_keygen is None else str(ssh_keygen)
    tmp = tempfile.mkdtemp(prefix='gvm-addon-sig-')
    try:
        pcompat.harden_private_path(Path(tmp), is_dir=True)
        signers = os.path.join(tmp, 'allowed_signers')
        with open(signers, 'w', encoding='ascii', newline='\n') as f:
            for key in keys:
                f.write('%s namespaces="%s" %s\n' % (RELEASE_PRINCIPAL, RELEASE_NAMESPACE, key))
        if not pcompat.IS_WINDOWS:
            os.chmod(signers, 0o400)
        cmd = [
            kg_bin, '-Y', 'verify', '-f', signers,
            '-I', RELEASE_PRINCIPAL, '-n', RELEASE_NAMESPACE, '-s', str(sig_path),
        ]
        if revoked_keys:
            rev_path = os.path.join(tmp, 'revoked_keys')
            with open(rev_path, 'w', encoding='ascii', newline='\n') as rf:
                for rk in revoked_keys:
                    rf.write(str(rk).strip() + '\n')
            if not pcompat.IS_WINDOWS:
                os.chmod(rev_path, 0o400)
            cmd.extend(['-r', rev_path])
        kw = pcompat.popen_hidden_kwargs() if pcompat.IS_WINDOWS else {}
        tfd = pcompat.open_nofollow(Path(tarball_path), os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0))
        with os.fdopen(tfd, 'rb') as tf:
            proc = subprocess.run(
                cmd,
                stdin=tf,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=minimal_env(home=tmp, tmpdir=tmp),
                timeout=30,
                **kw,
            )
        if proc.returncode != 0:
            raise AddonError('signature_verify_failed', '发布包 Ed25519 签名校验失败，已中止安装', 502)
    except AddonError:
        raise
    except (OSError, subprocess.TimeoutExpired):
        raise AddonError('signature_verify_failed', '签名校验工具不可用或超时，已中止安装', 502) from None
    finally:
        _rmtree_safe(tmp)


def safe_extract_and_check(
    tarball_path,
    dest_dir,
    min_version=MIN_RELEASE_VERSION,
    strict_greater=False,
    strict_greater_than=None,
    expected_version=None,
):
    """Single-parser streaming safe tar.gz extraction & pre-exec anti-rollback gate."""
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0)
    try:
        tar_fd = pcompat.open_nofollow(Path(tarball_path), flags)
    except (OSError, ValueError):
        raise AddonError('invalid_archive', '无法安全读取发布包', 502) from None
    try:
        st = os.fstat(tar_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > MAX_TAR_BYTES:
            os.close(tar_fd)
            raise AddonError('invalid_archive', '发布包大小超出安全上限', 502)
        tar_fileobj = os.fdopen(tar_fd, 'rb')
        tar_fd = -1
    except Exception:
        if tar_fd != -1:
            os.close(tar_fd)
        raise

    dest_real = os.path.realpath(dest_dir)
    if os.path.exists(dest_real) and os.listdir(dest_real):
        tar_fileobj.close()
        raise AddonError('invalid_archive', '解压目标目录非空', 502)
    os.makedirs(dest_real, mode=0o700, exist_ok=True)
    pcompat.harden_private_path(Path(dest_real), is_dir=True)
    eff_min_ver = min_version
    if pcompat.IS_WINDOWS and parse_semver(eff_min_ver) < parse_semver(MIN_RELEASE_VERSION_WINDOWS):
        eff_min_ver = MIN_RELEASE_VERSION_WINDOWS
    min_sv = parse_semver(eff_min_ver)
    strict_gt_sv = parse_semver(strict_greater_than) if strict_greater_than is not None else None
    expected_sv = parse_semver(expected_version) if expected_version is not None else None

    top = None
    top_ver = None
    seen = set()
    member_count = 0
    total = 0

    try:
        with tar_fileobj:
            with tarfile.open(fileobj=tar_fileobj, mode='r:gz') as tf:
                for m in tf:
                    member_count += 1
                    if member_count > MAX_MEMBERS:
                        raise AddonError('invalid_archive', '归档文件成员数量异常', 502)
                    if not (m.isreg() or m.isdir()):
                        raise AddonError('unsafe_archive', '归档包含禁止的非常规成员类型', 502)
                    if m.mode & 0o7000:
                        raise AddonError('unsafe_archive', '归档包含禁止的特殊权限位', 502)
                    if (not m.name or len(m.name) > MAX_PATH_LEN or m.name.startswith('/')
                            or '\\' in m.name or any(ord(c) < 32 or ord(c) == 127 for c in m.name)):
                        raise AddonError('unsafe_archive', '归档包含非法路径字符', 502)
                    parts = [p for p in m.name.split('/') if p != '']
                    if (not parts or len(parts) > MAX_PATH_DEPTH
                            or any(not pcompat.is_safe_windows_component(p) for p in parts)):
                        raise AddonError('unsafe_archive', '归档包含路径穿越、非法保留名或过深路径', 502)
                    norm_key = unicodedata.normalize('NFC', '/'.join(parts)).casefold()
                    if norm_key in seen:
                        raise AddonError('unsafe_archive', '归档包含重复成员路径', 502)
                    seen.add(norm_key)

                    if top is None:
                        top = parts[0]
                        tm = TOP_DIR_RE.fullmatch(top)
                        if not tm:
                            raise AddonError('unsafe_archive', '归档顶层目录命名不合法', 502)
                        top_ver = tm.group(1)
                        top_sv = parse_semver(top_ver)
                        if expected_sv is not None and top_sv != expected_sv:
                            raise AddonError('update_version_mismatch', '下载的扩展版本与确认升级目标不一致，请重新检查更新', 409)
                        if (strict_greater and top_sv <= min_sv) or (not strict_greater and top_sv < min_sv):
                            if pcompat.IS_WINDOWS and top_sv < parse_semver(MIN_RELEASE_VERSION_WINDOWS):
                                raise AddonError('windows_min_version_required', f'Windows 端需要 v{MIN_RELEASE_VERSION_WINDOWS} 及以上版本的扩展包', 409)
                            raise AddonError('rollback_rejected', '拒绝安装低于最低允许版本的历史包', 409)
                        if strict_gt_sv is not None and top_sv <= strict_gt_sv:
                            raise AddonError('rollback_rejected', '升级包版本必须严格高于当前已安装版本', 409)
                    elif parts[0] != top:
                        raise AddonError('unsafe_archive', '归档顶层目录结构不合法', 502)

                    out = os.path.join(dest_real, *parts)
                    if pcompat.IS_WINDOWS and len(out) >= MAX_WIN_FULL_PATH_LEN:
                        raise AddonError('unsafe_archive', '归档解压路径超出 Windows 长度安全上限', 502)
                    if not (out == dest_real or out.startswith(dest_real + os.sep)):
                        raise AddonError('unsafe_archive', '解压路径越界', 502)

                    if m.isdir():
                        os.makedirs(out, mode=0o755, exist_ok=True)
                        if not pcompat.IS_WINDOWS:
                            os.chmod(out, 0o755)
                    else:
                        if m.size < 0 or m.size > MAX_MEMBER_BYTES:
                            raise AddonError('unsafe_archive', '归档单个成员超出大小上限', 502)
                        total += m.size
                        if total > MAX_TOTAL_BYTES:
                            raise AddonError('unsafe_archive', '归档总解压体积超出 64 MiB 上限', 502)
                        os.makedirs(os.path.dirname(out), mode=0o755, exist_ok=True)
                        src = tf.extractfile(m)
                        if src is None:
                            raise AddonError('unsafe_archive', '无法读取归档成员数据', 502)
                        mode = 0o755 if (m.mode & 0o100) else 0o644
                        fd = pcompat.open_nofollow(
                            Path(out),
                            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_CLOEXEC', 0),
                            mode,
                        )
                        written = 0
                        try:
                            while True:
                                chunk = src.read(65536)
                                if not chunk:
                                    break
                                written += len(chunk)
                                if written > MAX_MEMBER_BYTES:
                                    raise AddonError('unsafe_archive', '成员流超过单文件大小上限', 502)
                                os.write(fd, chunk)
                        finally:
                            os.close(fd)
                            src.close()
                        if not pcompat.IS_WINDOWS:
                            os.chmod(out, mode)
    except AddonError:
        raise
    except (tarfile.TarError, OSError, EOFError, ValueError):
        raise AddonError('invalid_archive', '归档文件损坏或无法安全解压', 502) from None

    if not top or member_count == 0:
        raise AddonError('invalid_archive', '归档文件为空', 502)

    root_dir = os.path.join(dest_real, top)
    rel_json = os.path.join(root_dir, 'release.json')
    if not os.path.isfile(rel_json) or pcompat.is_reparse_or_symlink(Path(rel_json)):
        raise AddonError('invalid_archive', '归档缺少 release.json', 502)
    try:
        with open(rel_json, 'r', encoding='utf-8') as f:
            meta = json.load(f)
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        raise AddonError('invalid_archive', '归档 release.json 无效', 502) from None
    if not isinstance(meta, dict):
        raise AddonError('invalid_archive', '归档 release.json 格式无效', 502)
    rel_ver = meta.get('version')
    rel_sv = parse_semver(rel_ver)
    if expected_sv is not None and rel_sv != expected_sv:
        raise AddonError('update_version_mismatch', '归档元数据版本与确认升级目标不一致，请重新检查更新', 409)
    if rel_ver != top_ver or (strict_greater and rel_sv <= min_sv) or (not strict_greater and rel_sv < min_sv):
        raise AddonError('rollback_rejected', '归档版本校验不通过或为降级包', 409)
    entry_py = os.path.join(root_dir, 'installer', 'entry.py')
    if not os.path.isfile(entry_py) or pcompat.is_reparse_or_symlink(Path(entry_py)):
        raise AddonError('unsupported_archive', '发布包缺少协议 v1 统一安装入口', 502)
    # H-1: Harden extracted root_dir, installer/, and entry.py with protected DACL on Windows
    # so _run_entry(entry_path=entry_py, stop_at=root_dir) passes SE_DACL_PROTECTED cleanly.
    if pcompat.IS_WINDOWS:
        pcompat.harden_private_path(Path(root_dir), is_dir=True)
        pcompat.harden_private_path(Path(root_dir) / 'installer', is_dir=True)
        pcompat.harden_private_path(Path(entry_py), is_dir=False)
    return root_dir, rel_ver


def _norm_path_parts(path_str):
    real = os.path.realpath(str(path_str or ''))
    nfc = unicodedata.normalize('NFC', real)
    parts = tuple(p.casefold() for p in Path(nfc).parts if p)
    return real, parts


def _paths_overlap(parts_a, parts_b):
    if not parts_a or not parts_b:
        return False
    n = min(len(parts_a), len(parts_b))
    return parts_a[:n] == parts_b[:n]


def _shares_snapshot_digest(shares):
    canonical = []
    for item in (shares or []):
        if not isinstance(item, dict):
            canonical.append(None)
        else:
            canonical.append({
                'id': item.get('id'),
                'name': item.get('name'),
                'path': item.get('path'),
                'read_only': item.get('read_only'),
                'enabled': item.get('enabled'),
                'invalid': item.get('invalid'),
            })
    raw = json.dumps(canonical, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(raw).hexdigest()


def evaluate_share_binding(existing_shares, in_dir, out_dir, resolution=None):
    """Decision table for binding agent-in (RO) & agent-out (RW) with overlap checks.

    Returns (action, merged_shares, conflict_details) where action is one of:
      - 'already_bound'
      - 'save'
      - 'conflict'
    """
    in_norm = os.path.normpath(str(in_dir))
    out_norm = os.path.normpath(str(out_dir))
    _in_real, in_parts = _norm_path_parts(in_norm)
    _out_real, out_parts = _norm_path_parts(out_norm)

    existing_in = None
    existing_out = None
    other_shares = []

    for item in (existing_shares or []):
        if not isinstance(item, dict):
            return 'conflict', None, {'reason': 'existing_shares_invalid'}
        if item.get('invalid'):
            return 'conflict', None, {'reason': 'existing_shares_invalid'}
        name = str(item.get('name') or '')
        path_norm = os.path.normpath(str(item.get('path') or ''))
        _p_real, p_parts = _norm_path_parts(path_norm)
        name_low = name.casefold()

        if name_low == 'agent-in':
            existing_in = item
        elif name_low == 'agent-out':
            existing_out = item
        else:
            if p_parts in (in_parts, out_parts):
                return 'conflict', None, {
                    'reason': 'path_used_by_other_share',
                    'share_name': name,
                    'path': path_norm,
                }
            if _paths_overlap(p_parts, in_parts) and item.get('enabled') is True and item.get('read_only') is False:
                return 'conflict', None, {
                    'reason': 'path_overlaps_agent_in',
                    'share_name': name,
                    'path': path_norm,
                }
            other_shares.append(item)

    if existing_in is not None and existing_out is not None:
        ein_path = os.path.normpath(str(existing_in.get('path') or ''))
        eout_path = os.path.normpath(str(existing_out.get('path') or ''))
        _, ein_parts = _norm_path_parts(ein_path)
        _, eout_parts = _norm_path_parts(eout_path)
        if ein_parts == in_parts and eout_parts == out_parts:
            if existing_in.get('read_only') is not True:
                if resolution not in ('fix_ro', 'replace'):
                    return 'conflict', None, {
                        'reason': 'agent_in_not_read_only',
                        'existing_in_path': ein_path,
                    }
            elif (existing_in.get('enabled') is True
                    and existing_out.get('read_only') is False
                    and existing_out.get('enabled') is True):
                return 'already_bound', list(existing_shares), {}
            elif resolution not in ('reenable', 'replace'):
                return 'conflict', None, {
                    'reason': 'needs_reenable',
                    'existing_in_path': ein_path,
                    'existing_out_path': eout_path,
                }
        else:
            if resolution != 'replace':
                return 'conflict', None, {
                    'reason': 'different_mailbox_path',
                    'existing_in_path': ein_path,
                    'existing_out_path': eout_path,
                    'target_in_path': in_norm,
                    'target_out_path': out_norm,
                }
    elif existing_in is not None or existing_out is not None:
        ein_path = os.path.normpath(str(existing_in.get('path') or '')) if existing_in else ''
        eout_path = os.path.normpath(str(existing_out.get('path') or '')) if existing_out else ''
        _, ein_parts = _norm_path_parts(ein_path) if existing_in else ('', ())
        same_in = existing_in is not None and ein_parts == in_parts
        if existing_in is not None and existing_in.get('read_only') is not True and same_in:
            if resolution not in ('fix_ro', 'replace'):
                return 'conflict', None, {
                    'reason': 'agent_in_not_read_only',
                    'existing_in_path': ein_path,
                }
        elif resolution != 'replace':
            return 'conflict', None, {
                'reason': 'partial_mailbox_binding',
                'existing_in_path': ein_path,
                'existing_out_path': eout_path,
                'target_in_path': in_norm,
                'target_out_path': out_norm,
            }

    # Build normalized list preserving all user shares untouched
    merged = []
    for item in other_shares:
        row = {
            'name': item['name'],
            'path': item['path'],
            'read_only': bool(item['read_only']),
            'enabled': bool(item['enabled']),
        }
        if item.get('id'):
            row['id'] = item['id']
        merged.append(row)

    in_row = {'name': 'agent-in', 'path': in_norm, 'read_only': True, 'enabled': True}
    out_row = {'name': 'agent-out', 'path': out_norm, 'read_only': False, 'enabled': True}
    if existing_in and existing_in.get('id'):
        in_row['id'] = existing_in['id']
    if existing_out and existing_out.get('id'):
        out_row['id'] = existing_out['id']
    merged.extend([in_row, out_row])
    return 'save', merged, {}


def _http_json(method, url, body_obj=None, headers=None, timeout=15, max_bytes=65536):
    hdrs = {'Accept': 'application/json', 'User-Agent': 'Gold-VM-Manager-AddonBridge/1.0'}
    if headers:
        hdrs.update(headers)
    data = None
    if body_obj is not None:
        data = json.dumps(body_obj).encode('utf-8')
        hdrs['Content-Type'] = 'application/json'
    req = Request(url, data=data, headers=hdrs, method=method)
    t0 = time.monotonic()
    try:
        with build_opener(_NoRedirect()).open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise AddonError('response_too_large', '服务端响应过大', 502)
            parsed = json.loads(raw.decode('utf-8')) if raw else {}
            if not isinstance(parsed, dict):
                raise AddonError('invalid_response', '服务端响应格式无效', 502)
            return resp.status, parsed
    except HTTPError as err:
        code = err.code
        meta = {}
        ra = err.headers.get('Retry-After') if err.headers else None
        if ra and ra.strip().isdigit():
            meta['retry_after'] = int(ra.strip())
        err.close()
        if code >= 500:
            _dh, _dr = diag.sanitize_url_host_route(url, default_route='addon_api')
            diag.record_download_event(
                component='addon_bridge', stage='error', url_host=_dh, url_route=_dr,
                http_status=code, error_code=f'http_{code}', duration_ms=int((time.monotonic() - t0) * 1000),
            )
        return code, meta
    except AddonError as exc:
        _dh, _dr = diag.sanitize_url_host_route(url, default_route='addon_api')
        diag.record_download_event(
            component='addon_bridge', stage='error', url_host=_dh, url_route=_dr,
            error_code=exc.code, exc=exc, duration_ms=int((time.monotonic() - t0) * 1000),
        )
        raise
    except (URLError, OSError, ValueError, UnicodeError, http.client.HTTPException, RecursionError) as exc:
        _dh, _dr = diag.sanitize_url_host_route(url, default_route='addon_api')
        diag.record_download_event(
            component='addon_bridge', stage='error', url_host=_dh, url_route=_dr,
            error_code='network_error', exc=exc, duration_ms=int((time.monotonic() - t0) * 1000),
        )
        raise AddonError('network_error', '暂时无法连接官方服务，请检查网络后重试', 503) from None


def _http_download_file(
    url,
    dest_path,
    max_bytes=MAX_TAR_BYTES,
    timeout=60,
    total_timeout=DOWNLOAD_TOTAL_TIMEOUT,
    cancel_ev=None,
    clock=time.monotonic,
):
    req = Request(url, headers={'User-Agent': 'Gold-VM-Manager-AddonBridge/1.0'}, method='GET')
    t0 = clock()
    deadline = t0 + total_timeout
    written = 0
    http_code = None
    try:
        with build_opener(_NoRedirect()).open(req, timeout=timeout) as resp:
            http_code = getattr(resp, 'status', None)
            if resp.status != 200:
                raise AddonError('download_failed', '下载安装包失败', 502)
            cl = resp.headers.get('Content-Length')
            if cl and cl.isdigit() and int(cl) > max_bytes:
                raise AddonError('archive_too_large', '下载文件超出大小上限', 502)
            with open(dest_path, 'wb') as out:
                while True:
                    if cancel_ev is not None and cancel_ev.is_set():
                        raise AddonError('install_cancelled', '已取消本次下载', 499)
                    if clock() > deadline:
                        raise AddonError('download_timeout', '下载安装包超时，请检查网络后重试', 504)
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise AddonError('archive_too_large', '下载文件超出大小上限', 502)
                    out.write(chunk)
        _dh, _dr = diag.sanitize_url_host_route(url, default_route='addon_download')
        diag.record_download_event(
            component='addon_bridge', stage='success', url_host=_dh, url_route=_dr,
            http_status=200, bytes_downloaded=written, duration_ms=int((clock() - t0) * 1000),
        )
    except AddonError as exc:
        _dh, _dr = diag.sanitize_url_host_route(url, default_route='addon_download')
        diag.record_download_event(
            component='addon_bridge',
            stage='cancelled' if exc.code == 'install_cancelled' else 'error',
            url_host=_dh, url_route=_dr,
            http_status=http_code if isinstance(http_code, int) else None,
            error_code=exc.code, exc=exc, bytes_downloaded=written,
            duration_ms=int((clock() - t0) * 1000),
        )
        raise
    except (HTTPError, URLError, OSError, http.client.HTTPException) as exc:
        code = exc.code if isinstance(exc, HTTPError) else http_code
        _dh, _dr = diag.sanitize_url_host_route(url, default_route='addon_download')
        diag.record_download_event(
            component='addon_bridge', stage='error', url_host=_dh, url_route=_dr,
            http_status=code if isinstance(code, int) else None,
            error_code='download_failed', exc=exc, bytes_downloaded=written,
            duration_ms=int((clock() - t0) * 1000),
        )
        raise AddonError('download_failed', '下载安装包时网络中断', 503) from None


def _check_owned_non_writable(path_obj, stop_at=None):
    """Verify target file and parent dirs up to stop_at are owned by current user and non-writable by others."""
    cur = Path(path_obj)
    stop_real = Path(os.path.realpath(stop_at)) if stop_at else None
    seen = set()
    if pcompat.IS_WINDOWS:
        stop_norm = os.path.normcase(str(stop_real)) if stop_real else None
        while True:
            key = os.path.normcase(str(cur))
            if key in seen:
                break
            seen.add(key)
            if pcompat.is_reparse_or_symlink(cur):
                return False
            try:
                st = os.lstat(cur)
            except OSError:
                return False
            is_dir = stat.S_ISDIR(st.st_mode)
            cur_real_norm = os.path.normcase(os.path.realpath(cur))
            is_root = bool(stop_norm and cur_real_norm == stop_norm)
            if not pcompat.verify_windows_owner(cur, is_dir=is_dir, require_protected=is_root):
                return False
            if is_root:
                break
            parent = cur.parent
            if parent == cur:
                break
            cur = parent
        return True
    uid = os.getuid()
    while True:
        key = str(cur)
        if key in seen:
            break
        seen.add(key)
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if not stat.S_ISLNK(st.st_mode):
            if st.st_uid != uid:
                return False
            if st.st_mode & 0o022:
                return False
        if stop_real and Path(os.path.realpath(cur)) == stop_real:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return True


def _read_windows_release_pointer(install_root):
    """Read and validate <install_root>\\current-release.txt per Protocol 1 Windows Appendix."""
    root = Path(install_root)
    ptr = root / WIN_POINTER_FILENAME
    if not ptr.exists() or pcompat.is_reparse_or_symlink(root) or pcompat.is_reparse_or_symlink(ptr):
        return None
    if pcompat.IS_WINDOWS:
        if not pcompat.verify_windows_owner(root, is_dir=True, require_protected=True):
            return None
        if not pcompat.verify_windows_owner(ptr, is_dir=False, require_protected=False):
            return None
    try:
        fd = pcompat.open_nofollow(ptr, os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0))
    except (OSError, ValueError):
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size <= 0 or st.st_size > MAX_WIN_POINTER_BYTES:
            return None
        with os.fdopen(fd, 'rb') as f:
            fd = -1
            raw = f.read(MAX_WIN_POINTER_BYTES + 1)
    except OSError:
        return None
    finally:
        if fd != -1:
            os.close(fd)
    if len(raw) > MAX_WIN_POINTER_BYTES or raw.startswith(b'\xef\xbb\xbf'):
        return None
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError:
        return None
    if text.endswith('\r\n'):
        text = text[:-2]
    elif text.endswith('\n'):
        text = text[:-1]
    if not WIN_RELEASE_DIR_RE.fullmatch(text):
        return None
    rel_dir = root / 'releases' / text
    ep = rel_dir / 'installer' / 'entry.py'
    if any(pcompat.is_reparse_or_symlink(seg) for seg in (root / 'releases', rel_dir, rel_dir / 'installer', ep)):
        return None
    return ep


def _sanitize_status_payload(doc):
    """Whitelist & strictly type-check fields returned from entry.py status."""
    lic_raw = doc.get('license')
    lic_pub = None
    if isinstance(lic_raw, dict):
        lic_pub = {
            'valid': bool(lic_raw.get('valid')),
            'license_id': str(lic_raw.get('license_id') or '')[:64],
            'updates_until': str(lic_raw.get('updates_until') or '')[:32],
        }
    skills_pub = []
    for item in (doc.get('skills') if isinstance(doc.get('skills'), list) else []):
        if isinstance(item, dict) and isinstance(item.get('host'), str):
            skills_pub.append({
                'host': item['host'][:32],
                'label': str(item.get('label') or item['host'])[:64],
                'detected': bool(item.get('detected')),
                'installed': bool(item.get('installed')),
            })
    guests_pub = []
    for item in (doc.get('guests') if isinstance(doc.get('guests'), list) else []):
        if isinstance(item, dict) and isinstance(item.get('name'), str):
            guests_pub.append({
                'name': item['name'][:64],
                'os': str(item.get('os') or '')[:16],
                'enabled': bool(item.get('enabled', True)),
            })
    checklist_pub = []
    for item in (doc.get('checklist') if isinstance(doc.get('checklist'), list) else []):
        if isinstance(item, dict):
            checklist_pub.append({
                'label': str(item.get('label') or '')[:160],
                'done': bool(item.get('done')),
            })
    caps_pub = []
    if isinstance(doc.get('capabilities'), list):
        for cap in doc['capabilities']:
            if type(cap) is str and SAFE_CAPABILITY_RE.fullmatch(cap):
                caps_pub.append(cap)
                if len(caps_pub) >= 32:
                    break
    raw_ver = doc.get('version')
    clean_ver = raw_ver if (type(raw_ver) is str and SEMVER_RE.fullmatch(raw_ver)) else ''
    return {
        'version': clean_ver,
        'build_date': str(doc.get('build_date') or '')[:32],
        'cli_path': str(doc.get('cli_path') or '')[:256],
        'license': lic_pub,
        'skills': skills_pub,
        'guests': guests_pub,
        'checklist': checklist_pub,
        'capabilities': caps_pub,
    }


def _validate_guest_release_result(res, alias):
    if (not isinstance(res, dict)
            or res.get('ok') is not True
            or type(res.get('protocol')) is not int
            or res.get('protocol') != 1
            or res.get('guest') != alias
            or res.get('action') not in ('disabled', 'already_disabled', 'removed', 'not_registered')
            or type(res.get('still_occupies_slot')) is not bool
            or type(res.get('occupied_count')) is not int
            or not (0 <= res['occupied_count'] <= 1024)
            or type(res.get('max_enabled_guests')) is not int
            or not (1 <= res['max_enabled_guests'] <= 64)):
        raise AddonError('guest_release_failed', '扩展释放客机槽位返回格式异常', 502)
    return {
        'ok': True,
        'protocol': 1,
        'guest': alias,
        'action': res['action'],
        'still_occupies_slot': res['still_occupies_slot'],
        'occupied_count': res['occupied_count'],
        'max_enabled_guests': res['max_enabled_guests'],
    }


def _validate_guest_command(cmd):
    if type(cmd) is not str:
        return ''
    if len(cmd) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in cmd):
        raise AddonError('invalid_bind_response', '客机初始化命令格式异常', 502)
    return cmd


class AddonUpgradeService:
    """In-app checkout, self-driven polling, verified install, and VM share binding service."""

    def __init__(
        self,
        read_json_fn,
        write_json_fn,
        delete_file_fn,
        *,
        home_dir=None,
        api_base=API_BASE,
        http_json=_http_json,
        http_download=_http_download_file,
        checkout_url_validator=validate_checkout_url,
        verify_sig=verify_release_signature,
        clock=time.monotonic,
        fast_poll_interval=FAST_POLL_INTERVAL,
        slow_poll_interval=SLOW_POLL_INTERVAL,
        allow_insecure_api=False,
    ):
        if not allow_insecure_api and not str(api_base).startswith('https://'):
            raise ValueError('api_base must use https://')
        self._read_json = read_json_fn
        self._write_json = write_json_fn
        self._delete_file = delete_file_fn
        self._custom_home = home_dir is not None
        self.home_dir = Path(home_dir) if home_dir else Path.home()
        self.api_base = api_base.rstrip('/')
        self._http_json = http_json
        self._http_download = http_download
        self._validate_checkout_url = checkout_url_validator
        self._verify_sig = verify_sig
        self._clock = clock
        self._fast_poll_interval = float(fast_poll_interval)
        self._slow_poll_interval = float(slow_poll_interval)

        self.lock = threading.RLock()
        self._install_lock = threading.Lock()
        self._alias_ops = set()
        self._alias_cond = threading.Condition(self.lock)
        self._status_fetch_lock = threading.Lock()
        self._hwm_lock = threading.Lock()
        self._status_cache = None
        self._status_cache_at = 0.0
        self._checkout_in_flight = False
        self._flow = None
        self._poll_stop = threading.Event()
        self._install_cancel = threading.Event()
        self._picked_licenses = {}
        self._conflict_tokens = {}
        self._last_update_check = None

    def _install_root(self):
        if pcompat.IS_WINDOWS:
            if self._custom_home:
                return self.home_dir / 'AppData' / 'Local' / 'GoldVMManager-Mailbox'
            kf_base = pcompat.known_folder_path('LocalAppData')
            env_base = os.environ.get('LOCALAPPDATA')
            if env_base:
                try:
                    if os.path.normcase(os.path.realpath(env_base)) != os.path.normcase(os.path.realpath(kf_base)):
                        raise AddonError('unsafe_install_root', 'LOCALAPPDATA 与系统已知目录不一致，已拒绝执行', 500)
                except OSError:
                    raise AddonError('unsafe_install_root', '无法校验 LOCALAPPDATA 目录一致性', 500) from None
            return kf_base / 'GoldVMManager-Mailbox'
        return self.home_dir / INSTALL_ROOT_REL

    def _entry_path(self):
        if pcompat.IS_WINDOWS:
            resolved = _read_windows_release_pointer(self._install_root())
            if resolved is not None:
                return resolved
            return self._install_root() / 'releases' / '__missing__' / 'installer' / 'entry.py'
        return self.home_dir / INSTALLED_ENTRY_REL

    def _invalidate_status_cache(self):
        with self.lock:
            self._status_cache = None
            self._status_cache_at = 0.0

    def _read_visibility(self):
        try:
            doc = self._read_json('addon_visibility.json', {})
            if isinstance(doc, dict) and 'hidden' in doc:
                return bool(doc.get('hidden', False))
        except Exception:
            pass
        return False

    def _read_aliases(self):
        """Read security-critical VM alias map fail-closed (never swallow corruption)."""
        try:
            doc = self._read_json('addon_aliases.json', {})
        except Exception:
            raise AddonError('aliases_unreadable', '信箱别名记录损坏或权限异常，已拒绝覆盖', 500) from None
        if not isinstance(doc, dict):
            raise AddonError('aliases_unreadable', '信箱别名记录格式无效，已拒绝覆盖', 500)
        aliases = doc.get('aliases', {})
        if not isinstance(aliases, dict):
            raise AddonError('aliases_unreadable', '信箱别名表格式无效，已拒绝覆盖', 500)
        out = {}
        for k, v in aliases.items():
            if not isinstance(k, str) or not isinstance(v, str) or not SAFE_ALIAS_RE.fullmatch(v):
                raise AddonError('aliases_unreadable', '信箱别名表包含非法条目，已拒绝覆盖', 500)
            out[k] = v
        return out

    def _save_aliases(self, aliases):
        self._write_json('addon_aliases.json', {'version': 1, 'aliases': dict(aliases)})

    def _pending_order(self):
        try:
            doc = self._read_json('addon_pending.json', {})
            if isinstance(doc, dict) and doc.get('order_id') and doc.get('email'):
                return {
                    'order_id': str(doc['order_id']),
                    'email': str(doc['email']),
                    'created_at': str(doc.get('created_at') or ''),
                }
        except Exception:
            pass
        return None

    def _clear_pending_order(self, expected_order_id=None):
        with self.lock:
            if expected_order_id is not None:
                cur = self._pending_order()
                if not cur or cur.get('order_id') != expected_order_id:
                    return
            try:
                self._delete_file('addon_pending.json')
            except Exception:
                pass

    def _run_entry(self, args, entry_path=None, timeout=45):
        custom = entry_path is not None
        ep = Path(entry_path) if custom else self._entry_path()
        if pcompat.is_reparse_or_symlink(ep):
            raise AddonError('unsafe_entry_permissions', '扩展入口文件权限或属主不安全，已拒绝执行', 500)
        if not ep.is_file():
            raise AddonError('addon_not_installed', '尚未安装信箱扩展', 404)
        stop_dir = ep.parent.parent if custom else self._install_root()
        if not _check_owned_non_writable(ep, stop_at=stop_dir):
            raise AddonError('unsafe_entry_permissions', '扩展入口文件权限或属主不安全，已拒绝执行', 500)
        env = minimal_env(home=self.home_dir)
        if pcompat.IS_WINDOWS:
            cmd = [sys.executable, '-I', '-X', 'utf8', '-B', str(ep)] + list(args)
            job = None
            try:
                job = pcompat.WindowsJobObject()
                proc_obj = pcompat.popen_in_job(
                    cmd,
                    job,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=env,
                    **pcompat.popen_hidden_kwargs(),
                )
                try:
                    raw_out, _ = proc_obj.communicate(timeout=timeout)
                except subprocess.TimeoutExpired:
                    job.terminate_all()
                    try:
                        proc_obj.communicate(timeout=3)
                    except Exception:
                        pass
                    raise AddonError('entry_timeout', '扩展命令执行超时', 504) from None
                rc = proc_obj.returncode
            except AddonError:
                raise
            except OSError:
                raise AddonError('entry_exec_failed', '无法启动扩展入口程序', 500) from None
            finally:
                if job is not None:
                    job.close()
        else:
            try:
                proc = subprocess.run(
                    ['/usr/bin/python3', '-I', str(ep)] + list(args),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=env,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                raise AddonError('entry_timeout', '扩展命令执行超时', 504) from None
            except OSError:
                raise AddonError('entry_exec_failed', '无法启动扩展入口程序', 500) from None
            raw_out = proc.stdout or b''
            rc = proc.returncode

        raw_out = raw_out or b''
        if len(raw_out) > MAX_ENTRY_STDOUT_BYTES:
            raise AddonError('entry_output_too_large', '扩展返回内容超出安全上限', 502)
        text_out = raw_out.decode('utf-8', errors='replace').strip()
        try:
            parsed = json.loads(text_out) if text_out else {}
        except (ValueError, RecursionError):
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {}
        return rc, parsed

    def _public_flow(self):
        if not self._flow:
            return None
        return {
            'flow_id': self._flow['flow_id'],
            'status': self._flow['status'],
            'order_id': self._flow.get('order_id'),
            'email': self._flow.get('email'),
            'step': self._flow.get('step', ''),
            'error_code': self._flow.get('error_code'),
            'warnings': list(self._flow.get('warnings') or []),
            'version': self._flow.get('version'),
        }

    def _read_hwm_unlocked(self):
        try:
            doc = self._read_json(HWM_STATE_FILE, None)
        except Exception:
            raise AddonError('hwm_corrupted', '本地扩展版本高水位状态文件异常或不可信', 500) from None
        if doc is None:
            return None
        if (not isinstance(doc, dict)
                or not set(doc.keys()).issubset(_HWM_ALLOWED_KEYS)
                or doc.get('schema') != 1):
            raise AddonError('hwm_corrupted', '本地扩展版本高水位状态格式无效', 500)
        ver = doc.get('min_installed_version')
        try:
            parse_semver(ver)
        except AddonError:
            raise AddonError('hwm_corrupted', '本地扩展版本高水位版本号无效', 500) from None
        return ver

    def _read_hwm(self):
        with self._hwm_lock:
            return self._read_hwm_unlocked()

    def _seed_hwm(self, ver):
        """Monotonically advance the local installed-version high-water mark without breaking callers."""
        try:
            new_sv = parse_semver(ver)
        except AddonError:
            return
        with self._hwm_lock:
            try:
                cur_ver = self._read_hwm_unlocked()
            except AddonError:
                return
            if cur_ver is not None and parse_semver(cur_ver) >= new_sv:
                return
            try:
                self._write_json(HWM_STATE_FILE, {
                    'schema': 1,
                    'min_installed_version': ver,
                    'updated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                })
            except Exception as exc:
                diag.record_download_event(component='addon_bridge', stage='error', error_code='hwm_write_failed', exc=exc)

    def _has_existing_install_marker(self):
        ep = self._entry_path()
        if ep.is_file() or os.path.lexists(str(ep)):
            return True
        if pcompat.IS_WINDOWS:
            ptr = self._install_root() / WIN_POINTER_FILENAME
            if os.path.lexists(str(ptr)):
                return True
        return False

    def _probe_entry_status_strict(self):
        """Fresh 12s status probe that never swallows errors or reads cached negative status."""
        try:
            rc, doc = self._run_entry(['status', '--protocol', '1', '--json'], timeout=12)
        except AddonError as exc:
            if exc.code in ('addon_not_installed', 'unsafe_entry_permissions', 'entry_timeout'):
                raise
            raise AddonError('addon_status_unavailable', '扩展状态探针不可用，已拒绝操作', 502) from None
        if rc != 0 or not isinstance(doc, dict) or doc.get('ok') is not True:
            raise AddonError('addon_status_unavailable', '扩展状态探针返回异常，已拒绝操作', 502)
        entry_info = _sanitize_status_payload(doc)
        if pcompat.IS_WINDOWS and WIN_CAPABILITY_POINTER not in entry_info.get('capabilities', []):
            raise AddonError('windows_protocol_unsupported', '已安装扩展不支持 Windows Protocol 1 指针协议，请升级扩展', 502)
        if entry_info.get('version'):
            self._seed_hwm(entry_info['version'])
        with self.lock:
            self._status_cache = (True, entry_info)
            self._status_cache_at = self._clock()
        return entry_info

    def _get_entry_status(self, force=False):
        now = self._clock()
        with self.lock:
            if not force and self._status_cache is not None and (now - self._status_cache_at) < STATUS_CACHE_TTL_SECONDS:
                return self._status_cache
        with self._status_fetch_lock:
            now = self._clock()
            with self.lock:
                if not force and self._status_cache is not None and (now - self._status_cache_at) < STATUS_CACHE_TTL_SECONDS:
                    return self._status_cache
            installed = False
            entry_info = {}
            ep = self._entry_path()
            if ep.is_file() and not pcompat.is_reparse_or_symlink(ep):
                try:
                    rc, doc = self._run_entry(['status', '--protocol', '1', '--json'], timeout=5)
                    if rc == 0 and doc.get('ok'):
                        cand_info = _sanitize_status_payload(doc)
                        if pcompat.IS_WINDOWS and WIN_CAPABILITY_POINTER not in cand_info.get('capabilities', []):
                            entry_info = {'error_code': 'windows_protocol_unsupported'}
                        else:
                            installed = True
                            entry_info = cand_info
                            if cand_info.get('version'):
                                self._seed_hwm(cand_info['version'])
                except Exception:
                    installed = False
            result = (installed, entry_info)
            with self.lock:
                self._status_cache = result
                self._status_cache_at = self._clock()
            return result

    def _installed_version(self):
        installed, info = self._get_entry_status(force=True)
        if installed and info.get('version'):
            try:
                parse_semver(info['version'])
                self._seed_hwm(info['version'])
                return info['version']
            except AddonError:
                return None
        return None

    def status(self):
        installed, entry_info = self._get_entry_status(force=False)
        with self.lock:
            if (self._flow and self._flow['status'] == 'awaiting_payment'
                    and self._clock() >= self._flow['expires_at']):
                self._flow['status'] = 'expired_recoverable'
                self._flow['error_code'] = 'poll_timeout'
                self._flow['access_token'] = None
                self._flow['checkout_url'] = None
                self._poll_stop.set()
            flow_pub = self._public_flow()
        out = {
            'ok': True,
            'supported': True,
            'platform': 'windows' if pcompat.IS_WINDOWS else 'macos',
            'installed': installed,
            'version': entry_info.get('version', ''),
            'build_date': entry_info.get('build_date', ''),
            'cli_path': entry_info.get('cli_path', ''),
            'license': entry_info.get('license'),
            'skills': entry_info.get('skills', []),
            'guests': entry_info.get('guests', []),
            'checklist': entry_info.get('checklist', []),
            'capabilities': entry_info.get('capabilities', []),
            'hidden': self._read_visibility(),
            'pending_order': self._pending_order(),
            'flow': flow_pub,
            'privacy_url': self.api_base + '/privacy.html',
            'site_url': self.api_base,
        }
        if entry_info.get('error_code'):
            out['error_code'] = entry_info['error_code']
        return out

    def set_hidden(self, hidden):
        with self.lock:
            self._write_json('addon_visibility.json', {'hidden': bool(hidden)})
        return {'ok': True, 'hidden': bool(hidden)}

    def dismiss_pending(self):
        self._clear_pending_order()
        return {'ok': True}

    def register_picked_license(self, path_str):
        """Register a file path selected by the native macOS panel and return an opaque one-time pick_id."""
        read_regular_license_file(path_str)
        now = self._clock()
        pick_id = secrets.token_urlsafe(24)
        with self.lock:
            self._picked_licenses = {
                k: v for k, v in self._picked_licenses.items()
                if v['expires_at'] > now
            }
            if len(self._picked_licenses) >= 16:
                oldest = min(self._picked_licenses, key=lambda k: self._picked_licenses[k]['expires_at'])
                self._picked_licenses.pop(oldest, None)
            self._picked_licenses[pick_id] = {
                'path': str(path_str),
                'expires_at': now + PICK_TOKEN_TTL_SECONDS,
            }
        return {'ok': True, 'pick_id': pick_id}

    def _consume_picked_license(self, pick_id):
        if type(pick_id) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{16,128}', pick_id):
            raise AddonError('invalid_pick_id', '许可证选择标识无效或已过期，请重新选择', 400)
        now = self._clock()
        with self.lock:
            entry = self._picked_licenses.pop(pick_id, None)
        if not entry or entry['expires_at'] <= now:
            raise AddonError('invalid_pick_id', '许可证选择标识已过期，请重新选择', 400)
        return entry['path']

    def start_checkout(self, email):
        if type(email) is not str:
            raise AddonError('invalid_email', '请输入有效的电子邮箱（用于接收与找回许可证）', 400)
        em = email.strip().lower()
        if not em or len(em) > 254 or not EMAIL_RE.fullmatch(em):
            raise AddonError('invalid_email', '请输入有效的电子邮箱（用于接收与找回许可证）', 400)

        with self.lock:
            if self._flow and self._flow['status'] in ('awaiting_payment', 'installing'):
                return {'ok': True, 'flow': self._public_flow(), 'reused': True}
            if self._checkout_in_flight:
                raise AddonError('checkout_in_progress', '正在创建支付订单，请稍候', 409)
            self._checkout_in_flight = True

        try:
            status_code, data = self._http_json(
                'POST',
                self.api_base + '/api/checkout/creem',
                body_obj={'email': em, 'client': 'app'},
            )
            if status_code != 200:
                raise AddonError('checkout_unavailable', '暂时无法创建支付订单，请稍后重试或前往官网购买', 503)

            order_id = validate_order_id(data.get('order_id', ''))
            access_token = data.get('access_token')
            if type(access_token) is not str or not ACCESS_TOKEN_RE.fullmatch(access_token):
                raise AddonError('invalid_checkout_response', '订单凭证响应异常', 502)
            checkout_url = self._validate_checkout_url(data.get('checkout_url', ''))

            flow_id = secrets.token_urlsafe(24)
            now = self._clock()
            with self.lock:
                if self._flow and self._flow['status'] in ('awaiting_payment', 'installing'):
                    return {'ok': True, 'flow': self._public_flow(), 'reused': True}
                # Write pending order BEFORE committing _flow so storage failure leaves clean state
                self._write_json('addon_pending.json', {
                    'order_id': order_id,
                    'email': em,
                    'created_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                })
                self._poll_stop.set()
                self._poll_stop = threading.Event()
                stop_ev = self._poll_stop
                self._flow = {
                    'flow_id': flow_id,
                    'status': 'awaiting_payment',
                    'order_id': order_id,
                    'email': em,
                    'access_token': access_token,
                    'checkout_url': checkout_url,
                    'started_at': now,
                    'expires_at': now + FLOW_TTL_SECONDS,
                    'step': 'waiting_payment',
                    'error_code': None,
                    'warnings': [],
                    'version': None,
                }
                t = threading.Thread(
                    target=self._poll_loop,
                    args=(flow_id, stop_ev),
                    daemon=True,
                    name='addon-order-poll',
                )
                t.start()
                return {'ok': True, 'flow': self._public_flow(), 'reused': False}
        finally:
            with self.lock:
                self._checkout_in_flight = False

    def get_checkout_url(self, flow_id):
        """Return server-validated checkout URL for NativeApp.swift openExternalCheckout."""
        with self.lock:
            if (type(flow_id) is not str
                    or not self._flow
                    or self._flow['status'] != 'awaiting_payment'
                    or not secrets.compare_digest(flow_id, self._flow['flow_id'])):
                raise AddonError('flow_not_found', '支付会话不存在或已结束', 404)
            url = self._flow.get('checkout_url', '')
            if not url:
                raise AddonError('checkout_url_unavailable', '当前会话无有效收银台地址', 404)
            return {'ok': True, 'checkout_url': self._validate_checkout_url(url)}

    def _check_order_once(self, order_id, access_token):
        return self._http_json(
            'GET',
            '%s/api/order/%s' % (self.api_base, order_id),
            headers={'Authorization': 'Bearer ' + access_token},
        )

    def _transition_to_install(self, flow_id, license_obj):
        """Atomic CAS from awaiting_payment -> installing, then run verified install."""
        with self.lock:
            if not self._flow or not secrets.compare_digest(flow_id, self._flow['flow_id']):
                return False
            if self._flow['status'] != 'awaiting_payment':
                return False
            self._flow['status'] = 'installing'
            self._flow['step'] = 'downloading'
            self._flow['access_token'] = None
            self._flow['checkout_url'] = None
            self._install_cancel = threading.Event()
            cancel_ev = self._install_cancel
        self._execute_verified_install(flow_id, license_obj=license_obj, cancel_ev=cancel_ev)
        return True

    def _poll_loop(self, flow_id, stop_ev):
        backoff = max(self._slow_poll_interval, 0.0)
        try:
            while not stop_ev.is_set():
                with self.lock:
                    if not self._flow or not secrets.compare_digest(flow_id, self._flow['flow_id']):
                        return
                    if self._flow['status'] != 'awaiting_payment':
                        return
                    order_id = self._flow['order_id']
                    token = self._flow.get('access_token')
                    elapsed = self._clock() - self._flow['started_at']
                    expired = self._clock() >= self._flow['expires_at']

                if not token:
                    return

                try:
                    code, data = self._check_order_once(order_id, token)
                except AddonError:
                    code, data = 0, {}

                if code == 200:
                    backoff = max(self._slow_poll_interval, 0.0)
                    st = str(data.get('status') or '')
                    if st == 'paid':
                        lic = data.get('license')
                        if not isinstance(lic, dict) or not isinstance(lic.get('file_content'), dict):
                            self._finish_flow(flow_id, 'failed', error_code='paid_missing_license')
                            return
                        if lic.get('revoked') is True:
                            self._finish_flow(flow_id, 'refunded', error_code='license_revoked', clear_pending_order_id=order_id)
                            return
                        try:
                            clean_lic = validate_license_object(lic['file_content'])
                        except AddonError as exc:
                            self._finish_flow(flow_id, 'failed', error_code=exc.code)
                            return
                        self._transition_to_install(flow_id, clean_lic)
                        return
                    if st == 'refunded':
                        self._finish_flow(flow_id, 'refunded', error_code='order_refunded', clear_pending_order_id=order_id)
                        return
                    if st == 'closed':
                        self._finish_flow(flow_id, 'expired_recoverable', error_code='order_closed', clear_pending_order_id=order_id)
                        return
                elif code in (401, 403):
                    self._finish_flow(flow_id, 'expired_recoverable', error_code='order_auth_rejected')
                    return
                elif code == 404:
                    self._finish_flow(flow_id, 'expired_recoverable', error_code='order_not_found')
                    return
                elif code == 429:
                    if expired:
                        self._finish_flow(flow_id, 'expired_recoverable', error_code='poll_timeout')
                        return
                    ra = data.get('retry_after') if isinstance(data, dict) else None
                    wait_sec = min(float(ra), MAX_BACKOFF_INTERVAL) if isinstance(ra, int) and ra > 0 else backoff
                    backoff = min(max(backoff * 2.0, self._slow_poll_interval), MAX_BACKOFF_INTERVAL) if self._slow_poll_interval > 0 else 0.0
                    if stop_ev.wait(wait_sec):
                        return
                    continue

                if expired:
                    self._finish_flow(flow_id, 'expired_recoverable', error_code='poll_timeout')
                    return

                interval = self._fast_poll_interval if elapsed < FAST_POLL_WINDOW_SECONDS else self._slow_poll_interval
                if stop_ev.wait(interval):
                    return
        except Exception:
            self._finish_flow(flow_id, 'expired_recoverable', error_code='poll_internal_error')

    def _finish_flow(
        self,
        flow_id,
        status,
        error_code=None,
        warnings=None,
        version=None,
        clear_pending_order_id=None,
    ):
        with self.lock:
            if not self._flow or not secrets.compare_digest(flow_id, self._flow['flow_id']):
                return
            self._flow['status'] = status
            self._flow['access_token'] = None
            self._flow['checkout_url'] = None
            if error_code is not None:
                self._flow['error_code'] = _sanitize_error_code(error_code, 'internal_install_error')
            if warnings is not None:
                self._flow['warnings'] = list(warnings)
            if version is not None:
                self._flow['version'] = version
            if clear_pending_order_id is not None:
                self._clear_pending_order(expected_order_id=clear_pending_order_id)

    def cancel(self, flow_id):
        with self.lock:
            if (type(flow_id) is not str
                    or not self._flow
                    or not secrets.compare_digest(flow_id, self._flow['flow_id'])):
                raise AddonError('flow_not_found', '当前没有可取消的升级会话', 404)
            if self._flow['status'] == 'installing':
                if self._flow.get('step') in ('downloading', 'verifying'):
                    self._install_cancel.set()
                    self._finish_flow(flow_id, 'cancelled', error_code=None)
                    return {'ok': True, 'flow': self._public_flow()}
                raise AddonError('install_in_progress', '正在执行安装切换，无法中途取消', 409)
            if self._flow['status'] != 'awaiting_payment':
                return {'ok': True, 'flow': self._public_flow()}
            order_id = self._flow['order_id']
            token = self._flow.get('access_token')
            self._poll_stop.set()

        # Perform one final terminal check before cancelling; keep pending order for late webhook recovery
        if token:
            try:
                code, data = self._check_order_once(order_id, token)
                if code == 200 and data.get('status') == 'paid':
                    lic = data.get('license')
                    if isinstance(lic, dict) and isinstance(lic.get('file_content'), dict) and not lic.get('revoked'):
                        clean_lic = validate_license_object(lic['file_content'])
                        t = threading.Thread(
                            target=self._transition_to_install,
                            args=(flow_id, clean_lic),
                            daemon=True,
                        )
                        t.start()
                        return {'ok': True, 'flow': self._public_flow(), 'detected_paid': True}
            except Exception:
                pass

        self._finish_flow(flow_id, 'cancelled', error_code=None)
        return {'ok': True, 'flow': self._public_flow()}

    def start_local_install(self, pick_id=None, order_id=None, email=None):
        with self.lock:
            if self._flow and self._flow['status'] in ('awaiting_payment', 'installing'):
                raise AddonError('install_in_progress', '当前有进行中的支付或安装流程，请先完成或取消', 409)

        if pick_id is not None and (order_id is not None or email is not None):
            raise AddonError('ambiguous_license_source', '请只选择一种许可证来源', 400)

        clean_oid = None
        if pick_id is not None:
            chosen_path = self._consume_picked_license(pick_id)
            _raw, lic_doc = read_regular_license_file(chosen_path)
        elif order_id is not None or email is not None:
            if type(order_id) is not str or type(email) is not str:
                raise AddonError('invalid_recover_input', '请填写有效的订单号和购买邮箱', 400)
            clean_oid = validate_order_id(order_id.strip())
            em = email.strip().lower()
            if not em or len(em) > 254 or not EMAIL_RE.fullmatch(em):
                raise AddonError('invalid_recover_input', '请填写有效的订单号和购买邮箱', 400)
            code, data = self._http_json(
                'POST',
                self.api_base + '/api/license/recover',
                body_obj={'order_id': clean_oid, 'email': em},
            )
            if code != 200 or not isinstance(data.get('file_content'), dict):
                raise AddonError('recover_failed', '未能找回有效许可证（请核对订单号与邮箱，或确认未退款）', 403 if code == 403 else 404)
            lic_doc = validate_license_object(data['file_content'])
        else:
            raise AddonError('missing_license_source', '请提供本地 .gvmlic 文件或订单号与邮箱', 400)

        flow_id = secrets.token_urlsafe(24)
        with self.lock:
            if self._flow and self._flow['status'] in ('awaiting_payment', 'installing'):
                raise AddonError('install_in_progress', '当前有进行中的支付或安装流程，请先完成或取消', 409)
            self._poll_stop.set()
            self._install_cancel = threading.Event()
            cancel_ev = self._install_cancel
            self._flow = {
                'flow_id': flow_id,
                'status': 'installing',
                'order_id': clean_oid,
                'email': None,
                'access_token': None,
                'checkout_url': None,
                'started_at': self._clock(),
                'expires_at': self._clock() + FLOW_TTL_SECONDS,
                'step': 'downloading',
                'error_code': None,
                'warnings': [],
                'version': None,
            }
        t = threading.Thread(
            target=self._execute_verified_install,
            kwargs={'flow_id': flow_id, 'license_obj': lic_doc, 'cancel_ev': cancel_ev},
            daemon=True,
        )
        t.start()
        return {'ok': True, 'flow': self._public_flow()}

    def _execute_verified_install(
        self,
        flow_id,
        *,
        license_obj=None,
        use_existing_license=False,
        prepared_download=None,
        strict_greater_than=None,
        expected_version=None,
        cancel_ev=None,
    ):
        if not self._install_lock.acquire(blocking=False):
            self._finish_flow(flow_id, 'failed', error_code='install_in_progress')
            return
        tmp = None
        try:
            tmp = tempfile.mkdtemp(prefix='gvm-addon-inst-')
            pcompat.harden_private_path(Path(tmp), is_dir=True)
            lic_tmp = None
            if not use_existing_license:
                lic_tmp = os.path.join(tmp, 'staged.gvmlic')
                fd = pcompat.open_nofollow(
                    Path(lic_tmp),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_CLOEXEC', 0),
                    0o600,
                )
                try:
                    os.write(fd, json.dumps(license_obj, ensure_ascii=False, indent=2).encode('utf-8'))
                finally:
                    os.close(fd)
                pcompat.harden_private_path(Path(lic_tmp), is_dir=False)

            # Dynamic anti-rollback lower bound = max(platform min_version, installed_version, monotonic HWM)
            min_ver = MIN_RELEASE_VERSION_WINDOWS if pcompat.IS_WINDOWS else MIN_RELEASE_VERSION
            hwm_ver = self._read_hwm()
            has_existing = self._has_existing_install_marker()
            installed_ver = self._installed_version()
            if has_existing and not installed_ver:
                try:
                    strict_info = self._probe_entry_status_strict()
                    cand_ver = strict_info.get('version') or ''
                    if cand_ver:
                        parse_semver(cand_ver)
                        installed_ver = cand_ver
                except AddonError:
                    installed_ver = None
                if not installed_ver and not hwm_ver:
                    raise AddonError(
                        'installed_version_unknown',
                        '检测到已安装信箱扩展但状态探针不可用，已按抗回滚策略中止',
                        409,
                    )
            if installed_ver and parse_semver(installed_ver) > parse_semver(min_ver):
                min_ver = installed_ver
            if hwm_ver and parse_semver(hwm_ver) > parse_semver(min_ver):
                min_ver = hwm_ver

            if prepared_download is not None:
                dl = prepared_download
            else:
                dl_body = {'license': license_obj}
                if pcompat.IS_WINDOWS:
                    dl_body['platform'] = 'windows'
                code, dl = self._http_json(
                    'POST',
                    self.api_base + '/api/download',
                    body_obj=dl_body,
                )
                if code != 200:
                    err_c = _sanitize_error_code(dl.get('error_code') if isinstance(dl, dict) else None, 'download_auth_failed_%d' % code)
                    self._finish_flow(flow_id, 'failed', error_code=err_c)
                    return

            tar_url = validate_download_url(dl.get('download_url', ''), self.api_base)
            sig_url = validate_download_url(dl.get('signature_url', ''), self.api_base)

            tar_path = os.path.join(tmp, 'release.tar.gz')
            sig_path = os.path.join(tmp, 'release.tar.gz.sig')
            self._http_download(tar_url, tar_path, max_bytes=MAX_TAR_BYTES, cancel_ev=cancel_ev)
            self._http_download(sig_url, sig_path, max_bytes=65536, cancel_ev=cancel_ev)

            if cancel_ev is not None and cancel_ev.is_set():
                self._finish_flow(flow_id, 'cancelled', error_code=None)
                return

            with self.lock:
                if self._flow and secrets.compare_digest(flow_id, self._flow['flow_id']):
                    self._flow['step'] = 'verifying'
            self._verify_sig(tar_path, sig_path)

            if cancel_ev is not None and cancel_ev.is_set():
                self._finish_flow(flow_id, 'cancelled', error_code=None)
                return

            extract_dir = os.path.join(tmp, 'extracted')
            root_dir, extracted_ver = safe_extract_and_check(
                tar_path,
                extract_dir,
                min_version=min_ver,
                strict_greater_than=strict_greater_than,
                expected_version=expected_version,
            )

            with self.lock:
                if not self._flow or not secrets.compare_digest(flow_id, self._flow['flow_id']):
                    return
                if self._flow['status'] == 'cancelled':
                    return
                self._flow['step'] = 'installing'

            entry_py = os.path.join(root_dir, 'installer', 'entry.py')
            install_args = ['install', '--protocol', '1', '--no-integrate', '--min-version', extracted_ver, '--json']
            if use_existing_license:
                install_args.append('--use-existing-license')
            else:
                install_args.extend(['--license-file', lic_tmp])

            rc, res = self._run_entry(install_args, entry_path=entry_py, timeout=60)
            if rc != 0 or not res.get('ok'):
                self._finish_flow(
                    flow_id, 'failed',
                    error_code=_sanitize_error_code(res.get('error_code'), 'entry_install_failed'),
                )
                return
            if pcompat.IS_WINDOWS:
                res_caps = res.get('capabilities') if isinstance(res.get('capabilities'), list) else []
                if WIN_CAPABILITY_POINTER not in res_caps:
                    self._finish_flow(flow_id, 'failed', error_code='windows_protocol_unsupported')
                    return
                re_ep = self._entry_path()
                if not re_ep.is_file() or not _check_owned_non_writable(re_ep, stop_at=self._install_root()):
                    self._finish_flow(flow_id, 'failed', error_code='entry_pointer_invalid')
                    return

            self._seed_hwm(extracted_ver)
            self._invalidate_status_cache()
            with self.lock:
                cur_oid = self._flow.get('order_id') if self._flow else None
                if expected_version is not None:
                    self._last_update_check = None
            final_status = 'installed_with_warnings' if res.get('warnings') else 'installed'
            self._finish_flow(
                flow_id,
                final_status,
                error_code=None,
                warnings=res.get('warnings') or [],
                version=res.get('version'),
                clear_pending_order_id=cur_oid,
            )
            if cur_oid is None:
                self._clear_pending_order()
        except AddonError as exc:
            if exc.code == 'update_version_mismatch':
                with self.lock:
                    self._last_update_check = None
            if exc.code == 'install_cancelled':
                self._finish_flow(flow_id, 'cancelled', error_code=None)
            else:
                self._finish_flow(flow_id, 'failed', error_code=exc.code)
        except Exception:
            self._finish_flow(flow_id, 'failed', error_code='internal_install_error')
        finally:
            if tmp:
                _rmtree_safe(tmp)
            self._install_lock.release()

    def configure_hosts(self, hosts):
        if (not isinstance(hosts, list) or not hosts
                or not all(type(h) is str and SAFE_HOST_RE.fullmatch(h) for h in hosts)):
            raise AddonError('invalid_hosts', '请选择有效的 AI 总控名称', 400)
        rc, doc = self._run_entry(['integrate', '--protocol', '1', '--hosts', ','.join(hosts), '--json'])
        if rc != 0 or not doc.get('ok'):
            raise AddonError(_sanitize_error_code(doc.get('error_code'), 'integrate_failed'), '写入 AI 总控 Skill 失败', 500)
        self._invalidate_status_cache()
        return doc

    def check_update(self):
        with self.lock:
            self._last_update_check = None
        rc, doc = self._run_entry(['check-update', '--protocol', '1', '--json'], timeout=20)
        if rc != 0 or not doc.get('ok'):
            raise AddonError(_sanitize_error_code(doc.get('error_code'), 'check_update_failed'), '检查更新失败', 503)
        if doc.get('update_available') and doc.get('within_update_window') and doc.get('latest_version'):
            latest_ver = doc.get('latest_version')
            if type(latest_ver) is str and SEMVER_RE.fullmatch(latest_ver):
                with self.lock:
                    self._last_update_check = {
                        'installed_version': str(doc.get('installed_version') or ''),
                        'latest_version': latest_ver,
                        'checked_at': self._clock(),
                    }
        return doc

    def apply_update(self, target_version):
        """Apply a user-confirmed upgrade via protocol-1 prepare-update + install --use-existing-license."""
        if type(target_version) is not str:
            raise AddonError('update_confirmation_required', '请先检查更新并确认要升级的目标版本', 400)
        target_sv = parse_semver(target_version)
        with self.lock:
            last_chk = dict(self._last_update_check) if self._last_update_check else None
        if (not last_chk
                or (self._clock() - float(last_chk.get('checked_at', 0.0))) > FLOW_TTL_SECONDS):
            raise AddonError('update_confirmation_required', '更新检查结果已过期，请先重新检查更新', 409)
        try:
            checked_sv = parse_semver(last_chk.get('latest_version'))
        except AddonError:
            raise AddonError('update_confirmation_required', '请先重新检查更新', 409) from None
        if target_sv != checked_sv:
            raise AddonError('update_confirmation_required', '确认升级的目标版本与最新检查结果不一致，请重新检查更新', 409)
        installed_ver = self._installed_version()
        if not installed_ver:
            raise AddonError('addon_not_installed', '尚未安装信箱扩展', 404)
        if target_sv <= parse_semver(installed_ver):
            raise AddonError('rollback_rejected', '目标版本必须高于当前已安装版本', 409)

        with self.lock:
            if self._flow and self._flow['status'] in ('awaiting_payment', 'installing'):
                raise AddonError('install_in_progress', '当前有进行中的升级或安装流程', 409)

        rc, prep = self._run_entry(['prepare-update', '--protocol', '1', '--json'], timeout=25)
        if rc != 0 or not prep.get('ok'):
            raise AddonError(_sanitize_error_code(prep.get('error_code'), 'update_prepare_failed'), '获取更新包下载地址失败', 503)

        flow_id = secrets.token_urlsafe(24)
        with self.lock:
            if self._flow and self._flow['status'] in ('awaiting_payment', 'installing'):
                raise AddonError('install_in_progress', '当前有进行中的升级或安装流程', 409)
            self._poll_stop.set()
            self._install_cancel = threading.Event()
            cancel_ev = self._install_cancel
            self._flow = {
                'flow_id': flow_id,
                'status': 'installing',
                'order_id': None,
                'email': None,
                'access_token': None,
                'checkout_url': None,
                'started_at': self._clock(),
                'expires_at': self._clock() + FLOW_TTL_SECONDS,
                'step': 'downloading',
                'error_code': None,
                'warnings': [],
                'version': None,
            }
        t = threading.Thread(
            target=self._execute_verified_install,
            kwargs={
                'flow_id': flow_id,
                'use_existing_license': True,
                'prepared_download': prep,
                'strict_greater_than': installed_ver,
                'expected_version': target_version,
                'cancel_ev': cancel_ev,
            },
            daemon=True,
        )
        t.start()
        return {'ok': True, 'flow': self._public_flow()}

    def remove_vm_alias(self, vm_key, *, wait_timeout=20.0):
        """Wait boundedly for concurrent alias ops, release extension slot with --force, and always remove local alias."""
        bounded_wait = max(0.0, min(float(wait_timeout), 20.0))
        deadline = time.monotonic() + bounded_wait
        with self.lock:
            while vm_key in self._alias_ops or self._install_lock.locked():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return {'removed': False, 'alias': None, 'addon_warning_code': 'alias_cleanup_deferred'}
                self._alias_cond.wait(timeout=min(remaining, 0.25))
            try:
                aliases = self._read_aliases()
            except AddonError as exc:
                return {'removed': False, 'alias': None, 'addon_warning_code': exc.code}
            alias = aliases.get(vm_key)
            if alias is None:
                return {'removed': False, 'alias': None, 'addon_warning_code': None}
            self._alias_ops.add(vm_key)

        warning_code = None
        removed = False
        try:
            try:
                entry_info = self._probe_entry_status_strict()
                if 'guest_release_v1' in (entry_info.get('capabilities') or ()):
                    rc, doc = self._run_entry(
                        ['guest-release', '--protocol', '1', '--guest', alias, '--reason', 'delete', '--force', '--json'],
                        timeout=15,
                    )
                    if rc != 0 or not isinstance(doc, dict) or doc.get('ok') is not True:
                        raw_code = doc.get('error_code') if isinstance(doc, dict) else None
                        warning_code = _sanitize_error_code(raw_code, 'guest_release_failed')
                    else:
                        validated = _validate_guest_release_result(doc, alias)
                        if validated['still_occupies_slot']:
                            warning_code = 'slot_still_occupied'
                else:
                    warning_code = 'legacy_extension_manual_slot_release'
            except AddonError as exc:
                warning_code = exc.code
            except OSError:
                warning_code = 'guest_release_failed'
            finally:
                self._invalidate_status_cache()
        finally:
            with self.lock:
                try:
                    aliases = self._read_aliases()
                    if vm_key in aliases:
                        aliases.pop(vm_key, None)
                        self._save_aliases(aliases)
                        removed = True
                except AddonError as exc:
                    if warning_code is None:
                        warning_code = exc.code
                finally:
                    self._alias_ops.discard(vm_key)
                    self._alias_cond.notify_all()
        return {'removed': removed, 'alias': alias, 'addon_warning_code': warning_code}

    def _rebuild_limit_details(self, doc):
        def _safe_alias_list(raw):
            if not isinstance(raw, list):
                return []
            out = []
            for item in raw:
                if type(item) is str and SAFE_ALIAS_RE.fullmatch(item):
                    out.append(item)
                    if len(out) >= 16:
                        break
            return out

        def _safe_bounded_int(val, lo, hi):
            return val if (type(val) is int and lo <= val <= hi) else None

        enabled_guests = _safe_alias_list(doc.get('enabled_guests'))
        occupied_guests = _safe_alias_list(doc.get('occupied_guests'))
        enabled_count = _safe_bounded_int(doc.get('enabled_count'), 0, 1024)
        occupied_count = _safe_bounded_int(doc.get('occupied_count'), 0, 1024)
        max_enabled_guests = _safe_bounded_int(doc.get('max_enabled_guests'), 1, 64)

        with self.lock:
            aliases = self._read_aliases()
        local_alias_set_cf = {v.casefold() for v in aliases.values()}
        orphaned_guests = [g for g in occupied_guests if g.casefold() not in local_alias_set_cf]

        details = {
            'enabled_guests': enabled_guests,
            'occupied_guests': occupied_guests,
            'orphaned_guests': orphaned_guests,
        }
        if enabled_count is not None:
            details['enabled_count'] = enabled_count
        if occupied_count is not None:
            details['occupied_count'] = occupied_count
        if max_enabled_guests is not None:
            details['max_enabled_guests'] = max_enabled_guests
        return details, occupied_count, max_enabled_guests

    def _raise_extension_error(self, doc, *, default_code, default_msg):
        raw_code = doc.get('error_code') if isinstance(doc, dict) else None
        code = _sanitize_error_code(raw_code, default_code)
        if code in POLICY_409_CODES:
            if code == 'guest_limit_exceeded':
                details, occ, max_g = self._rebuild_limit_details(doc if isinstance(doc, dict) else {})
                if occ is not None and max_g is not None:
                    msg = f'信箱扩展已占用槽位达上限（{occ}/{max_g}），请先释放已解绑或不再使用的客机槽位'
                else:
                    msg = '信箱扩展已占用槽位达上限，请先释放不再使用的客机槽位后重试'
                raise AddonError('guest_limit_exceeded', msg, 409, details)
            raise AddonError(code, POLICY_409_MESSAGES[code], 409)
        raise AddonError(default_code, default_msg, 502)

    def unbind_vm_alias(self, vm_type, vm_name, vm_id, *, force=False):
        if vm_type not in ('debian', 'macos'):
            raise AddonError('invalid_vm_type', '虚拟机类型必须是 debian 或 macos', 400)
        if type(force) is not bool:
            raise AddonError('invalid_request', 'force 参数必须是布尔值', 400)
        vm_key = '%s:%s' % (vm_type, vm_id or vm_name)
        with self.lock:
            if self._install_lock.locked() or vm_key in self._alias_ops:
                raise AddonError('alias_operation_in_progress', '该虚拟机正在执行信箱绑定或解绑操作，请稍后重试', 409)
            aliases = self._read_aliases()
            alias = aliases.get(vm_key)
            if alias is None:
                return {'ok': True, 'unbound': False, 'alias': None}
            self._alias_ops.add(vm_key)

        try:
            try:
                entry_info = self._probe_entry_status_strict()
            except AddonError as probe_err:
                if probe_err.code == 'addon_not_installed':
                    with self.lock:
                        aliases = self._read_aliases()
                        removed = aliases.pop(vm_key, None)
                        if removed is not None:
                            self._save_aliases(aliases)
                    return {
                        'ok': True,
                        'unbound': removed is not None,
                        'alias': removed,
                        'warning_code': 'addon_not_installed',
                    }
                raise

            if 'guest_release_v1' not in (entry_info.get('capabilities') or ()):
                with self.lock:
                    aliases = self._read_aliases()
                    removed = aliases.pop(vm_key, None)
                    if removed is not None:
                        self._save_aliases(aliases)
                return {
                    'ok': True,
                    'unbound': removed is not None,
                    'alias': removed,
                    'warning_code': 'legacy_extension_manual_slot_release',
                }

            argv = ['guest-release', '--protocol', '1', '--guest', alias, '--reason', 'unbind']
            if force:
                argv.append('--force')
            argv.append('--json')
            try:
                rc, doc = self._run_entry(argv, timeout=15)
            finally:
                self._invalidate_status_cache()
            if rc != 0 or not isinstance(doc, dict) or doc.get('ok') is not True:
                self._raise_extension_error(doc, default_code='guest_release_failed', default_msg='扩展释放客机槽位失败')
            validated = _validate_guest_release_result(doc, alias)

            with self.lock:
                aliases = self._read_aliases()
                removed = aliases.pop(vm_key, None)
                if removed is not None:
                    self._save_aliases(aliases)

            out = {
                'ok': True,
                'unbound': removed is not None,
                'alias': removed if removed is not None else alias,
                'action': validated['action'],
                'still_occupies_slot': validated['still_occupies_slot'],
                'occupied_count': validated['occupied_count'],
                'max_enabled_guests': validated['max_enabled_guests'],
            }
            if validated['still_occupies_slot']:
                out['warning_code'] = 'slot_still_occupied'
            return out
        finally:
            with self.lock:
                self._alias_ops.discard(vm_key)
                self._alias_cond.notify_all()

    def release_orphan_guest(self, alias, *, force=False):
        if type(alias) is not str or not SAFE_ALIAS_RE.fullmatch(alias):
            raise AddonError('invalid_alias', '客机别名格式无效', 400)
        if type(force) is not bool:
            raise AddonError('invalid_request', 'force 参数必须是布尔值', 400)
        guard_key = 'orphan:' + alias.casefold()
        with self.lock:
            if self._install_lock.locked() or guard_key in self._alias_ops:
                raise AddonError('alias_operation_in_progress', '该客机槽位正在执行释放操作，请稍后重试', 409)
            aliases = self._read_aliases()
            if any(v.casefold() == alias.casefold() for v in aliases.values()):
                raise AddonError('alias_is_bound', '该别名仍绑定于本机虚拟机，请直接在上方选择该虚拟机后解绑', 409)
            self._alias_ops.add(guard_key)

        try:
            entry_info = self._probe_entry_status_strict()
            if 'guest_release_v1' not in (entry_info.get('capabilities') or ()):
                raise AddonError(
                    'legacy_extension_manual_slot_release',
                    '当前已安装的信箱扩展版本不支持自动释放孤立槽位，请升级扩展或手动停用该客机',
                    409,
                )
            argv = ['guest-release', '--protocol', '1', '--guest', alias, '--reason', 'orphan']
            if force:
                argv.append('--force')
            argv.append('--json')
            try:
                rc, doc = self._run_entry(argv, timeout=15)
            finally:
                self._invalidate_status_cache()
            if rc != 0 or not isinstance(doc, dict) or doc.get('ok') is not True:
                self._raise_extension_error(doc, default_code='guest_release_failed', default_msg='释放孤立客机槽位失败')
            validated = _validate_guest_release_result(doc, alias)
            out = {
                'ok': True,
                'alias': alias,
                'action': validated['action'],
                'still_occupies_slot': validated['still_occupies_slot'],
                'occupied_count': validated['occupied_count'],
                'max_enabled_guests': validated['max_enabled_guests'],
            }
            if validated['still_occupies_slot']:
                out['warning_code'] = 'slot_still_occupied'
            return out
        finally:
            with self.lock:
                self._alias_ops.discard(guard_key)
                self._alias_cond.notify_all()

    def _compute_alias_candidate(self, vm_type, vm_name, vm_id, known_guests=()):
        """Compute alias in memory without writing to disk; verify uniqueness fail-closed."""
        vm_key = '%s:%s' % (vm_type, vm_id or vm_name)
        aliases = self._read_aliases()

        if vm_key in aliases:
            cand = aliases[vm_key]
        elif SAFE_ALIAS_RE.fullmatch(vm_name) and (not pcompat.IS_WINDOWS or pcompat.is_safe_windows_component(vm_name)):
            cand = vm_name
        else:
            digest = hashlib.sha256(vm_key.encode('utf-8')).hexdigest()[:10]
            cand = 'vm-' + digest

        cand_low = cand.casefold()
        for other_key, other_alias in aliases.items():
            if other_key != vm_key and other_alias.casefold() == cand_low:
                raise AddonError(
                    'alias_conflict',
                    '信箱别名已被另一台虚拟机占用，请先解绑或更换名称',
                    409,
                    {'alias': cand, 'owner': other_key},
                )
        # If this VM does not already own this alias, also check extension's registered guest list
        if vm_key not in aliases:
            for g in (known_guests or ()):
                gname = str(g.get('name') or '') if isinstance(g, dict) else ''
                if gname and gname.casefold() == cand_low:
                    # Auto-disambiguate with stable VM-key hash instead of colliding with an existing guest!
                    digest = hashlib.sha256(vm_key.encode('utf-8')).hexdigest()[:8]
                    cand = ('%s-%s' % (cand[:23], digest)) if SAFE_ALIAS_RE.fullmatch(cand) else ('vm-' + digest)
                    cand_low = cand.casefold()
                    for other_key, other_alias in aliases.items():
                        if other_key != vm_key and other_alias.casefold() == cand_low:
                            raise AddonError('alias_conflict', '信箱别名已被占用，请先解绑或更换名称', 409)
                    break
        return vm_key, cand

    def _check_lexical_ancestors_no_reparse(self, path_obj, *, require_exists=False):
        """Walk every lexical component from home_dir down to path_obj refusing any symlink/reparse or dot-segment."""
        raw_str = str(path_obj)
        raw_segs = [s for s in re.split(r'[\\/]+', raw_str) if s]
        if any(seg in ('.', '..') for seg in raw_segs):
            raise AddonError('invalid_bind_response', '信箱目录路径不可包含相对跳级段', 502)
        home_abs = Path(os.path.abspath(str(self.home_dir)))
        target_abs = Path(os.path.abspath(raw_str))
        try:
            rel_parts = target_abs.relative_to(home_abs).parts
        except ValueError:
            home_real = Path(os.path.realpath(str(self.home_dir)))
            try:
                rel_parts = target_abs.relative_to(home_real).parts
                home_abs = home_real
            except ValueError:
                raise AddonError('invalid_bind_response', '信箱目录必须位于当前用户主目录内', 502) from None
        cur = home_abs
        for part in rel_parts:
            cur = cur / part
            exists = os.path.lexists(str(cur))
            if require_exists and not exists:
                raise AddonError('invalid_bind_response', '信箱目录或其祖先目录尚未实际创建', 502)
            if exists and pcompat.is_reparse_or_symlink(cur):
                raise AddonError('invalid_bind_response', '信箱目录或祖先路径不能为符号链接或重解析点', 502)

    def _validate_bind_dirs(self, dry, live=None):
        in_dir = dry.get('in_dir')
        out_dir = dry.get('out_dir')
        if type(in_dir) is not str or type(out_dir) is not str or not in_dir or not out_dir:
            raise AddonError('invalid_bind_response', '扩展未返回有效的信箱目录', 502)
        in_p = Path(in_dir)
        out_p = Path(out_dir)
        if not in_p.is_absolute() or not out_p.is_absolute():
            raise AddonError('invalid_bind_response', '扩展返回的信箱目录不是绝对路径', 502)
        if pcompat.IS_WINDOWS and (not pcompat.is_local_drive_path(in_dir) or not pcompat.is_local_drive_path(out_dir)):
            raise AddonError('invalid_bind_response', 'Windows 信箱目录必须位于本地磁盘驱动器', 502)
        self._check_lexical_ancestors_no_reparse(in_p)
        self._check_lexical_ancestors_no_reparse(out_p)
        home_real, home_parts = _norm_path_parts(self.home_dir)
        _, in_parts = _norm_path_parts(in_dir)
        _, out_parts = _norm_path_parts(out_dir)
        if in_parts == out_parts or _paths_overlap(in_parts, out_parts):
            raise AddonError('invalid_bind_response', 'agent-in 与 agent-out 目录不可重合或互为父子', 502)
        if len(in_parts) < len(home_parts) + 3 or in_parts[:len(home_parts)] != home_parts:
            raise AddonError('invalid_bind_response', '信箱目录必须位于当前用户主目录下的独立信箱子目录内', 502)
        if len(out_parts) < len(home_parts) + 3 or out_parts[:len(home_parts)] != home_parts:
            raise AddonError('invalid_bind_response', '信箱目录必须位于当前用户主目录下的独立信箱子目录内', 502)
        if in_parts[-1] != 'in' or out_parts[-1] != 'out' or in_parts[:-1] != out_parts[:-1]:
            raise AddonError('invalid_bind_response', '信箱目录必须为同级 in / out 兄弟目录结构', 502)
        first_seg = in_parts[len(home_parts)]
        if (first_seg.startswith('.')
                or first_seg.startswith('onedrive')
                or first_seg in _BIND_FORBIDDEN_HOME_ROOTS):
            raise AddonError('invalid_bind_response', '拒绝将系统敏感目录或云同步目录作为信箱目录', 502)
        if live is not None:
            l_in = live.get('in_dir')
            l_out = live.get('out_dir')
            if l_in != in_dir or l_out != out_dir:
                raise AddonError('invalid_bind_response', '信箱预检与初始化目录不一致', 502)
            self._check_lexical_ancestors_no_reparse(Path(l_in), require_exists=True)
            self._check_lexical_ancestors_no_reparse(Path(l_out), require_exists=True)
            if not os.path.isdir(l_in) or not os.path.isdir(l_out):
                raise AddonError('invalid_bind_response', '初始化后信箱目录未就绪', 502)
        return os.path.normpath(in_dir), os.path.normpath(out_dir)

    def _mint_conflict_token(self, vm_key, snapshot_digest, reason):
        now = self._clock()
        tok = secrets.token_urlsafe(18)
        with self.lock:
            self._conflict_tokens = {
                k: v for k, v in self._conflict_tokens.items() if v['expires_at'] > now
            }
            self._conflict_tokens[tok] = {
                'vm_key': vm_key,
                'snapshot_digest': snapshot_digest,
                'reason': reason,
                'expires_at': now + CONFLICT_TOKEN_TTL_SECONDS,
            }
        return tok

    def _consume_conflict_token(self, token, vm_key, snapshot_digest):
        if type(token) is not str or not token:
            raise AddonError('conflict_token_required', '冲突确认凭证缺失，请重新检测后再确认', 409)
        now = self._clock()
        with self.lock:
            entry = self._conflict_tokens.pop(token, None)
        if (not entry or entry['expires_at'] <= now
                or entry['vm_key'] != vm_key
                or entry['snapshot_digest'] != snapshot_digest):
            raise AddonError('conflict_token_invalid', '虚拟机或共享目录已变更，请重新检测冲突', 409)

    def bind_vm(
        self,
        *,
        vm_type,
        vm_name,
        vm_id,
        vm_running,
        existing_shares,
        save_shares_fn,
        acknowledge_write,
        resolution=None,
        conflict_token=None,
        other_vms_shares=None,
        read_current_shares_fn=None,
    ):
        """Dry-run -> cross-VM & 6-row conflict check -> live bind-prepare -> CAS save -> persist alias."""
        if vm_type not in ('debian', 'macos'):
            raise AddonError('invalid_vm_type', '虚拟机类型必须是 debian 或 macos', 400)
        if acknowledge_write is not True:
            raise AddonError('write_ack_required', '请先勾选确认允许虚拟机读取 agent-in 并写入 agent-out', 400)
        if resolution is not None and resolution not in ('fix_ro', 'replace', 'reenable'):
            raise AddonError('invalid_resolution', '冲突处理方式无效', 400)

        entry_info = self._probe_entry_status_strict()
        known_guests = entry_info.get('guests') or ()
        snapshot_digest = _shares_snapshot_digest(existing_shares)
        vm_key = '%s:%s' % (vm_type, vm_id or vm_name)
        with self.lock:
            if self._install_lock.locked() or vm_key in self._alias_ops:
                raise AddonError('alias_operation_in_progress', '该虚拟机正在执行信箱绑定或解绑操作，请稍后重试', 409)
            aliases_before = self._read_aliases()
            had_alias_before = vm_key in aliases_before
            vm_key, alias = self._compute_alias_candidate(vm_type, vm_name, vm_id, known_guests=known_guests)
            if resolution is not None:
                self._consume_conflict_token(conflict_token, vm_key, snapshot_digest)
            self._alias_ops.add(vm_key)

        try:
            # 1. Dry-run FIRST: learn target host dirs without touching disk or alias table
            rc_dry, dry = self._run_entry([
                'bind-prepare', '--protocol', '1',
                '--guest', alias, '--os', vm_type, '--dry-run', '--json',
            ])
            if rc_dry != 0 or not isinstance(dry, dict) or dry.get('ok') is not True:
                self._raise_extension_error(dry, default_code='bind_prepare_failed', default_msg='信箱路径预检失败')

            in_dir, out_dir = self._validate_bind_dirs(dry)
            guest_cmd = _validate_guest_command(dry.get('guest_install_command', ''))
            _, in_parts = _norm_path_parts(in_dir)
            _, out_parts = _norm_path_parts(out_dir)

            # 2. Cross-VM ground-truth uniqueness check across ALL other Debian & macOS VMs
            for other_key, other_shares in (other_vms_shares or {}).items():
                if other_key == vm_key:
                    continue
                for sh in (other_shares or ()):
                    if not isinstance(sh, dict) or not sh.get('path'):
                        continue
                    _, sp = _norm_path_parts(sh['path'])
                    if _paths_overlap(sp, in_parts) or _paths_overlap(sp, out_parts):
                        raise AddonError(
                            'mailbox_used_by_other_vm',
                            '目标信箱目录已被另一台虚拟机挂载，已拒绝共用信箱目录',
                            409,
                            {'owner': other_key, 'path': str(sh.get('path'))},
                        )

            # 3. Evaluate conflict decision table BEFORE touching disk
            action, merged_shares, details = evaluate_share_binding(existing_shares, in_dir, out_dir, resolution=resolution)
            if action == 'conflict':
                ctok = self._mint_conflict_token(vm_key, snapshot_digest, details.get('reason', ''))
                details['conflict_token'] = ctok
                raise AddonError('share_conflict', '检测到已有同名或冲突的共享目录配置，请选择处理方式', 409, details)

            # 4. Pre-save CAS check before live bind-prepare so we don't create dirs on stale state
            if read_current_shares_fn is not None:
                fresh_shares = read_current_shares_fn()
                if _shares_snapshot_digest(fresh_shares) != snapshot_digest:
                    raise AddonError('shares_changed_concurrently', '虚拟机共享目录刚被其他操作修改，请刷新后重试', 409)

            # 5. Conflict-free -> live bind-prepare (creates in/out/private + atomic guest staging)
            rc_live, live = self._run_entry([
                'bind-prepare', '--protocol', '1',
                '--guest', alias, '--os', vm_type, '--json',
            ])
            if rc_live != 0 or not isinstance(live, dict) or live.get('ok') is not True:
                self._raise_extension_error(live, default_code='bind_prepare_failed', default_msg='初始化信箱目录失败')

            try:
                self._validate_bind_dirs(dry, live)
                final_cmd = _validate_guest_command(live.get('guest_install_command') or guest_cmd)

                if action == 'already_bound':
                    with self.lock:
                        aliases = self._read_aliases()
                        for other_key, other_alias in aliases.items():
                            if other_key != vm_key and other_alias.casefold() == alias.casefold():
                                raise AddonError('alias_conflict', '信箱别名已被另一台虚拟机占用，请先解绑或更换名称', 409)
                        aliases[vm_key] = alias
                        self._save_aliases(aliases)
                    self._invalidate_status_cache()
                    return {
                        'ok': True,
                        'status': 'already_bound',
                        'alias': alias,
                        'in_dir': in_dir,
                        'out_dir': out_dir,
                        'guest_install_command': final_cmd,
                        'restart_required': False,
                    }

                # 6. Final CAS + non-agent-out write-escalation guard right before real save_shares_fn
                if read_current_shares_fn is not None:
                    fresh_shares = read_current_shares_fn()
                    if _shares_snapshot_digest(fresh_shares) != snapshot_digest:
                        raise AddonError('shares_changed_concurrently', '虚拟机共享目录刚被其他操作修改，请刷新后重试', 409)
                    old_rw_others = {
                        (s.get('name'), s.get('path'))
                        for s in (fresh_shares or ())
                        if isinstance(s, dict) and str(s.get('name') or '').casefold() not in ('agent-in', 'agent-out')
                        and s.get('enabled') is True and s.get('read_only') is False
                    }
                    new_rw_others = {
                        (s.get('name'), s.get('path'))
                        for s in merged_shares
                        if str(s.get('name') or '').casefold() not in ('agent-in', 'agent-out')
                        and s.get('enabled') is True and s.get('read_only') is False
                    }
                    if new_rw_others - old_rw_others:
                        raise AddonError('unexpected_write_escalation', '检测到非信箱目录写权限变化，已中止保存', 409)

                # 7. Persist shares via real controller save_shares_fn; only persist alias AFTER save succeeds!
                save_res = save_shares_fn({'shares': merged_shares, 'acknowledge_write': True})
                with self.lock:
                    aliases = self._read_aliases()
                    for other_key, other_alias in aliases.items():
                        if other_key != vm_key and other_alias.casefold() == alias.casefold():
                            raise AddonError('alias_conflict', '信箱别名已被另一台虚拟机占用，请先解绑或更换名称', 409)
                    aliases[vm_key] = alias
                    self._save_aliases(aliases)
                self._invalidate_status_cache()
            except Exception as exc:
                if not had_alias_before:
                    rollback_warn = None
                    try:
                        rb_rc, rb_doc = self._run_entry(
                            ['guest-release', '--protocol', '1', '--guest', alias, '--reason', 'bind_rollback', '--json'],
                            timeout=15,
                        )
                        if rb_rc != 0 or not isinstance(rb_doc, dict) or rb_doc.get('ok') is not True:
                            raw_rb = rb_doc.get('error_code') if isinstance(rb_doc, dict) else None
                            rollback_warn = _sanitize_error_code(raw_rb, 'bind_rollback_failed')
                        else:
                            rb_val = _validate_guest_release_result(rb_doc, alias)
                            if rb_val['still_occupies_slot']:
                                rollback_warn = 'slot_still_occupied'
                    except AddonError as rb_err:
                        rollback_warn = rb_err.code
                    except OSError:
                        rollback_warn = 'bind_rollback_failed'
                    finally:
                        self._invalidate_status_cache()
                    if rollback_warn and hasattr(exc, 'details'):
                        if exc.details is None:
                            exc.details = {}
                        if isinstance(exc.details, dict):
                            exc.details['rollback_warning_code'] = rollback_warn
                raise

            restart_req = bool(save_res.get('pending_share_changes')) if isinstance(save_res, dict) and 'pending_share_changes' in save_res else bool(vm_running)
            return {
                'ok': True,
                'status': 'bound_pending_restart' if restart_req else 'bound',
                'alias': alias,
                'in_dir': in_dir,
                'out_dir': out_dir,
                'guest_install_command': final_cmd,
                'restart_required': restart_req,
            }
        finally:
            with self.lock:
                self._alias_ops.discard(vm_key)
                self._alias_cond.notify_all()
