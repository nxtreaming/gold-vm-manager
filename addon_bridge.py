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
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

API_BASE = 'https://goldvmmanager.com'
RELEASE_PRINCIPAL = 'goldvmmanager-release'
RELEASE_NAMESPACE = 'goldvmmanager-mailbox-release-v1'
RELEASE_PUBKEY_ACTIVE = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMsIfC/savhvBazVYLdyw7BUESjDysVawLXjDJQnrrYZ'
RELEASE_PUBKEY_STANDBY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDAGupp45lHKyU/MembbtXbzJ+0hbA8GHvN4eQuJX6bj'
MIN_RELEASE_VERSION = '1.0.1'

INSTALL_ROOT_REL = Path('Library/Application Support/GoldVMManager-Mailbox')
INSTALLED_ENTRY_REL = INSTALL_ROOT_REL / 'current/installer/entry.py'

MAX_TAR_BYTES = 20 * 1024 * 1024
MAX_MEMBERS = 2000
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_LICENSE_BYTES = 32 * 1024

ORDER_ID_RE = re.compile(r'^GVM(?:US|CN)\d{13}[0-9A-F]{8}$')
EMAIL_RE = re.compile(r'^[^\s@]+@[^\s@]+\.[^\s@]{2,}$')
CHECKOUT_PATH_RE = re.compile(r'^/checkout/[A-Za-z0-9_]+/[A-Za-z0-9_]+$')
TOP_DIR_RE = re.compile(r'^goldvmmanager-mailbox-v([0-9]+\.[0-9]+\.[0-9]+)$')
SEMVER_RE = re.compile(r'^([0-9]+)\.([0-9]+)\.([0-9]+)$')
SAFE_ALIAS_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$')

FLOW_TTL_SECONDS = 30 * 60
FAST_POLL_WINDOW_SECONDS = 120
FAST_POLL_INTERVAL = 3.0
SLOW_POLL_INTERVAL = 10.0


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


def parse_semver(ver):
    m = SEMVER_RE.match(str(ver or ''))
    if not m:
        raise AddonError('invalid_version', '版本号格式无效', 400)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def validate_order_id(order_id):
    if not isinstance(order_id, str) or not ORDER_ID_RE.fullmatch(order_id):
        raise AddonError('invalid_order_id', '订单号格式无效', 400)
    return order_id


def validate_checkout_url(raw_url):
    """Strictly validate Creem production checkout URL (single host + exact path shape)."""
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > 512:
        raise AddonError('invalid_checkout_url', '收银台地址无效', 502)
    if any(ch.isspace() or ch == '\\' or ord(ch) < 32 or ord(ch) == 127 for ch in raw_url):
        raise AddonError('invalid_checkout_url', '收银台地址包含非法字符', 502)
    p = urlparse(raw_url)
    host = (p.hostname or '').lower()
    if (p.scheme != 'https'
            or p.username is not None
            or p.password is not None
            or host != 'www.creem.io'
            or p.port not in (None, 443)
            or not CHECKOUT_PATH_RE.fullmatch(p.path or '')
            or p.query
            or p.fragment):
        raise AddonError('invalid_checkout_url', '收银台地址不在官方允许白名单内', 502)
    return raw_url


def validate_download_url(raw_url, api_base=API_BASE):
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > 1024:
        raise AddonError('invalid_download_url', '下载地址无效', 502)
    p = urlparse(raw_url)
    b = urlparse(api_base)
    if (p.scheme not in ('https', 'http')
            or (b.scheme == 'https' and p.scheme != 'https')
            or p.username is not None
            or p.password is not None
            or (p.hostname or '').lower() != (b.hostname or '').lower()
            or p.port != b.port
            or not (p.path or '').startswith('/api/files/')):
        raise AddonError('invalid_download_url', '拒绝不受信任的下载地址', 502)
    return raw_url


def minimal_env(home=None, tmpdir=None):
    return {
        'PATH': '/usr/bin:/bin:/usr/sbin:/sbin',
        'HOME': str(home or Path.home()),
        'TMPDIR': str(tmpdir or tempfile.gettempdir()),
        'LANG': 'C',
        'LC_ALL': 'C',
    }


def read_regular_license_file(path_str):
    """Read a user-selected .gvmlic file safely with O_NOFOLLOW + fstat + size/shape checks."""
    if not isinstance(path_str, str) or not path_str.strip():
        raise AddonError('invalid_license_path', '请选择有效的 .gvmlic 文件', 400)
    p = Path(path_str)
    if not p.is_absolute() or p.suffix.lower() != '.gvmlic':
        raise AddonError('invalid_license_path', '许可证文件必须是以 .gvmlic 结尾的绝对路径', 400)
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(str(p), flags)
    except OSError:
        raise AddonError('license_unreadable', '无法安全读取所选许可证文件（拒绝符号链接）', 400) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise AddonError('invalid_license_file', '许可证必须是当前用户拥有的普通文件', 400)
        if st.st_size <= 0 or st.st_size > MAX_LICENSE_BYTES:
            raise AddonError('invalid_license_size', '许可证文件大小异常（超过 32 KiB）', 400)
        with os.fdopen(fd, 'rb') as f:
            fd = -1
            raw = f.read(MAX_LICENSE_BYTES + 1)
    finally:
        if fd != -1:
            os.close(fd)
    if len(raw) > MAX_LICENSE_BYTES:
        raise AddonError('invalid_license_size', '许可证文件超过 32 KiB', 400)
    try:
        doc = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise AddonError('invalid_license_json', '许可证文件内容不是有效 JSON', 400) from None
    if (not isinstance(doc, dict)
            or not isinstance(doc.get('payload'), str) or not doc['payload'].strip()
            or not isinstance(doc.get('signature'), str) or 'BEGIN SSH SIGNATURE' not in doc['signature']):
        raise AddonError('invalid_license_format', '许可证缺少 payload 或 Ed25519 签名头', 400)
    return raw, doc


def verify_release_signature(tarball_path, sig_path, pubkeys=None, ssh_keygen='/usr/bin/ssh-keygen'):
    """Verify tarball with dual official Ed25519 release public keys via ssh-keygen -Y verify."""
    keys = pubkeys or (RELEASE_PUBKEY_ACTIVE, RELEASE_PUBKEY_STANDBY)
    tmp = tempfile.mkdtemp(prefix='gvm-addon-sig-')
    try:
        os.chmod(tmp, 0o700)
        signers = os.path.join(tmp, 'allowed_signers')
        with open(signers, 'w', encoding='utf-8') as f:
            for key in keys:
                f.write('%s namespaces="%s" %s\n' % (RELEASE_PRINCIPAL, RELEASE_NAMESPACE, key))
        os.chmod(signers, 0o400)
        with open(tarball_path, 'rb') as tf:
            proc = subprocess.run(
                [ssh_keygen, '-Y', 'verify', '-f', signers, '-I', RELEASE_PRINCIPAL,
                 '-n', RELEASE_NAMESPACE, '-s', str(sig_path)],
                stdin=tf,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=minimal_env(home=tmp, tmpdir=tmp),
                timeout=30,
            )
        if proc.returncode != 0:
            raise AddonError('signature_verify_failed', '发布包 Ed25519 签名校验失败，已中止安装', 502)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def safe_extract_and_check(tarball_path, dest_dir, min_version=MIN_RELEASE_VERSION):
    """Single-parser safe tar.gz extraction & pre-exec anti-rollback gate."""
    st = os.lstat(tarball_path)
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_TAR_BYTES:
        raise AddonError('invalid_archive', '发布包大小超出安全上限', 502)
    dest_real = os.path.realpath(dest_dir)
    os.makedirs(dest_real, mode=0o700, exist_ok=True)
    os.chmod(dest_real, 0o700)
    has_df = hasattr(tarfile, 'data_filter')
    min_sv = parse_semver(min_version)

    with tarfile.open(tarball_path, 'r:gz') as tf:
        members = tf.getmembers()
        if not members or len(members) > MAX_MEMBERS:
            raise AddonError('invalid_archive', '归档文件成员数量异常', 502)
        seen, roots, total, validated = set(), set(), 0, []
        for m in members:
            if not (m.isreg() or m.isdir()):
                raise AddonError('unsafe_archive', '归档包含禁止的非常规成员类型', 502)
            if (not m.name or m.name.startswith('/') or '\\' in m.name
                    or any(ord(c) < 32 or ord(c) == 127 for c in m.name)):
                raise AddonError('unsafe_archive', '归档包含非法路径字符', 502)
            parts = [p for p in m.name.split('/') if p != '']
            if not parts or any(p in ('.', '..') for p in parts):
                raise AddonError('unsafe_archive', '归档包含路径穿越片段', 502)
            norm = '/'.join(parts)
            if norm in seen:
                raise AddonError('unsafe_archive', '归档包含重复成员路径', 502)
            seen.add(norm)
            roots.add(parts[0])
            if m.isreg():
                if m.size < 0 or m.size > MAX_MEMBER_BYTES:
                    raise AddonError('unsafe_archive', '归档单个成员超出大小上限', 502)
                total += m.size
                if total > MAX_TOTAL_BYTES:
                    raise AddonError('unsafe_archive', '归档总解压体积超出 64 MiB 上限', 502)
            if has_df:
                try:
                    tarfile.data_filter(m, dest_real)
                except Exception:
                    raise AddonError('unsafe_archive', '归档未通过安全过滤器检查', 502) from None
            validated.append((m, parts))

        if len(roots) != 1:
            raise AddonError('unsafe_archive', '归档顶层目录结构不合法', 502)
        top = next(iter(roots))
        tm = TOP_DIR_RE.match(top)
        if not tm:
            raise AddonError('unsafe_archive', '归档顶层目录命名不合法', 502)
        top_ver = tm.group(1)
        if parse_semver(top_ver) < min_sv:
            raise AddonError('rollback_rejected', '拒绝安装低于最低允许版本的历史包', 409)

        for m, parts in validated:
            out = os.path.join(dest_real, *parts)
            if not (out == dest_real or out.startswith(dest_real + os.sep)):
                raise AddonError('unsafe_archive', '解压路径越界', 502)
            if m.isdir():
                os.makedirs(out, mode=0o755, exist_ok=True)
                os.chmod(out, 0o755)
            else:
                os.makedirs(os.path.dirname(out), mode=0o755, exist_ok=True)
                src = tf.extractfile(m)
                if src is None:
                    raise AddonError('unsafe_archive', '无法读取归档成员数据', 502)
                mode = 0o755 if (m.mode & 0o100) else 0o644
                fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), mode)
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
                os.chmod(out, mode)

    root_dir = os.path.join(dest_real, top)
    rel_json = os.path.join(root_dir, 'release.json')
    if not os.path.isfile(rel_json) or os.path.islink(rel_json):
        raise AddonError('invalid_archive', '归档缺少 release.json', 502)
    with open(rel_json, 'r', encoding='utf-8') as f:
        meta = json.load(f)
    rel_ver = str(meta.get('version') or '')
    if rel_ver != top_ver or parse_semver(rel_ver) < min_sv:
        raise AddonError('rollback_rejected', '归档版本校验不通过或为降级包', 409)
    entry_py = os.path.join(root_dir, 'installer', 'entry.py')
    if not os.path.isfile(entry_py) or os.path.islink(entry_py):
        raise AddonError('unsupported_archive', '发布包缺少协议 v1 统一安装入口', 502)
    return root_dir, rel_ver


def evaluate_share_binding(existing_shares, in_dir, out_dir, resolution=None):
    """Pure 6-row conflict decision table for binding agent-in (RO) & agent-out (RW).

    Returns (action, merged_shares, conflict_details) where action is one of:
      - 'already_bound'
      - 'save'
      - 'conflict'
    """
    in_norm = os.path.normpath(str(in_dir))
    out_norm = os.path.normpath(str(out_dir))
    in_fold = in_norm.casefold()
    out_fold = out_norm.casefold()

    existing_in = None
    existing_out = None
    other_shares = []

    for item in (existing_shares or []):
        if not isinstance(item, dict):
            return 'conflict', None, {'reason': 'invalid_existing_shares'}
        if item.get('invalid'):
            return 'conflict', None, {'reason': 'existing_shares_invalid'}
        name = str(item.get('name') or '')
        path_norm = os.path.normpath(str(item.get('path') or ''))
        path_fold = path_norm.casefold()
        name_low = name.casefold()

        if name_low == 'agent-in':
            existing_in = item
        elif name_low == 'agent-out':
            existing_out = item
        else:
            if path_fold in (in_fold, out_fold):
                return 'conflict', None, {
                    'reason': 'path_used_by_other_share',
                    'share_name': name,
                    'path': path_norm,
                }
            other_shares.append(item)

    if existing_in is not None and existing_out is not None:
        ein_path = os.path.normpath(str(existing_in.get('path') or ''))
        eout_path = os.path.normpath(str(existing_out.get('path') or ''))
        if ein_path.casefold() == in_fold and eout_path.casefold() == out_fold:
            if existing_in.get('read_only') is not True:
                if resolution != 'fix_ro':
                    return 'conflict', None, {
                        'reason': 'agent_in_not_read_only',
                        'existing_in_path': ein_path,
                    }
            elif existing_in.get('enabled') is True and existing_out.get('read_only') is False and existing_out.get('enabled') is True:
                return 'already_bound', list(existing_shares), {}
        else:
            if resolution != 'replace':
                # Extract probable existing alias from .../GoldMailboxes/<alias>/in
                existing_alias = None
                p_in = Path(ein_path)
                if p_in.name == 'in' and p_in.parent.name and SAFE_ALIAS_RE.fullmatch(p_in.parent.name):
                    existing_alias = p_in.parent.name
                return 'conflict', None, {
                    'reason': 'different_mailbox_path',
                    'existing_in_path': ein_path,
                    'existing_out_path': eout_path,
                    'target_in_path': in_norm,
                    'target_out_path': out_norm,
                    'existing_alias': existing_alias,
                }
    elif existing_in is not None or existing_out is not None:
        if resolution != 'replace':
            ein_path = os.path.normpath(str(existing_in.get('path') or '')) if existing_in else ''
            eout_path = os.path.normpath(str(existing_out.get('path') or '')) if existing_out else ''
            if existing_in is not None and existing_in.get('read_only') is not True:
                return 'conflict', None, {'reason': 'agent_in_not_read_only', 'existing_in_path': ein_path}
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
    if existing_in and existing_in.get('id') and resolution != 'replace':
        in_row['id'] = existing_in['id']
    if existing_out and existing_out.get('id') and resolution != 'replace':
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
        err.close()
        return code, {}
    except (URLError, OSError, ValueError, UnicodeError):
        raise AddonError('network_error', '暂时无法连接官方服务，请检查网络后重试', 503) from None


def _http_download_file(url, dest_path, max_bytes=MAX_TAR_BYTES, timeout=60):
    req = Request(url, headers={'User-Agent': 'Gold-VM-Manager-AddonBridge/1.0'}, method='GET')
    try:
        with build_opener(_NoRedirect()).open(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise AddonError('download_failed', '下载安装包失败', 502)
            cl = resp.headers.get('Content-Length')
            if cl and cl.isdigit() and int(cl) > max_bytes:
                raise AddonError('archive_too_large', '下载文件超出大小上限', 502)
            written = 0
            with open(dest_path, 'wb') as out:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise AddonError('archive_too_large', '下载文件超出大小上限', 502)
                    out.write(chunk)
    except AddonError:
        raise
    except (HTTPError, URLError, OSError):
        raise AddonError('download_failed', '下载安装包时网络中断', 503) from None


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
        sleep_fn=time.sleep,
    ):
        self._read_json = read_json_fn
        self._write_json = write_json_fn
        self._delete_file = delete_file_fn
        self.home_dir = Path(home_dir) if home_dir else Path.home()
        self.api_base = api_base.rstrip('/')
        self._http_json = http_json
        self._http_download = http_download
        self._validate_checkout_url = checkout_url_validator
        self._verify_sig = verify_sig
        self._clock = clock
        self._sleep = sleep_fn

        self.lock = threading.RLock()
        self._flow = None
        self._poll_stop = threading.Event()

    def _entry_path(self):
        return self.home_dir / INSTALLED_ENTRY_REL

    def _install_root(self):
        return self.home_dir / INSTALL_ROOT_REL

    def _prefs(self):
        try:
            doc = self._read_json('addon_prefs.json', {})
            if isinstance(doc, dict):
                return doc
        except Exception:
            pass
        return {}

    def _save_prefs(self, doc):
        self._write_json('addon_prefs.json', doc)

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

    def _clear_pending_order(self):
        try:
            self._delete_file('addon_pending.json')
        except Exception:
            pass

    def _run_entry(self, args, entry_path=None, timeout=45):
        ep = str(entry_path or self._entry_path())
        if not os.path.isfile(ep) or os.path.islink(ep):
            raise AddonError('addon_not_installed', '尚未安装信箱扩展', 404)
        proc = subprocess.run(
            ['/usr/bin/python3', '-I', ep] + list(args),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=minimal_env(home=self.home_dir),
            timeout=timeout,
            text=True,
        )
        try:
            parsed = json.loads(proc.stdout) if proc.stdout.strip() else {}
        except ValueError:
            parsed = {}
        return proc.returncode, parsed

    def _public_flow(self):
        if not self._flow:
            return None
        # NEVER expose access_token or checkout_url to WebView status!
        return {
            'flow_id': self._flow['flow_id'],
            'status': self._flow['status'],
            'order_id': self._flow.get('order_id'),
            'step': self._flow.get('step', ''),
            'error_code': self._flow.get('error_code'),
            'warnings': list(self._flow.get('warnings') or []),
            'version': self._flow.get('version'),
        }

    def status(self):
        prefs = self._prefs()
        installed = False
        entry_info = {}
        ep = self._entry_path()
        if ep.is_file() and not ep.is_symlink():
            try:
                rc, doc = self._run_entry(['status', '--protocol', '1', '--json'])
                if rc == 0 and doc.get('ok'):
                    installed = True
                    entry_info = doc
            except Exception:
                installed = False
        with self.lock:
            flow_pub = self._public_flow()
        return {
            'ok': True,
            'installed': installed,
            'version': entry_info.get('version', ''),
            'build_date': entry_info.get('build_date', ''),
            'cli_path': entry_info.get('cli_path', ''),
            'license': entry_info.get('license'),
            'skills': entry_info.get('skills', []),
            'guests': entry_info.get('guests', []),
            'checklist': entry_info.get('checklist', []),
            'hidden': bool(prefs.get('hidden', False)),
            'pending_order': self._pending_order(),
            'flow': flow_pub,
            'privacy_url': self.api_base + '/privacy.html',
            'site_url': self.api_base,
        }

    def set_hidden(self, hidden):
        with self.lock:
            prefs = self._prefs()
            prefs['hidden'] = bool(hidden)
            self._save_prefs(prefs)
        return {'ok': True, 'hidden': bool(hidden)}

    def dismiss_pending(self):
        with self.lock:
            self._clear_pending_order()
        return {'ok': True}

    def start_checkout(self, email):
        em = str(email or '').strip().lower()
        if not em or len(em) > 254 or not EMAIL_RE.fullmatch(em):
            raise AddonError('invalid_email', '请输入有效的电子邮箱（用于接收与找回许可证）', 400)

        with self.lock:
            if self._flow and self._flow['status'] in ('awaiting_payment', 'installing'):
                return {'ok': True, 'flow': self._public_flow(), 'reused': True}

        status_code, data = self._http_json(
            'POST',
            self.api_base + '/api/checkout/creem',
            body_obj={'email': em, 'client': 'app'},
        )
        if status_code != 200:
            raise AddonError('checkout_unavailable', '暂时无法创建支付订单，请稍后重试或前往官网购买', 503)

        order_id = validate_order_id(data.get('order_id', ''))
        access_token = data.get('access_token')
        if not isinstance(access_token, str) or len(access_token) < 16:
            raise AddonError('invalid_checkout_response', '订单凭证响应异常', 502)
        checkout_url = self._validate_checkout_url(data.get('checkout_url', ''))

        flow_id = secrets.token_urlsafe(24)
        now = self._clock()
        with self.lock:
            self._poll_stop.set()
            self._poll_stop = threading.Event()
            stop_ev = self._poll_stop
            self._flow = {
                'flow_id': flow_id,
                'status': 'awaiting_payment',
                'order_id': order_id,
                'access_token': access_token,
                'checkout_url': checkout_url,
                'started_at': now,
                'expires_at': now + FLOW_TTL_SECONDS,
                'step': 'waiting_payment',
                'error_code': None,
                'warnings': [],
                'version': None,
            }
            # Persist order_id + email (NO access_token!) for crash/restart recovery (M1)
            self._write_json('addon_pending.json', {
                'order_id': order_id,
                'email': em,
                'created_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            })
            t = threading.Thread(
                target=self._poll_loop,
                args=(flow_id, stop_ev),
                daemon=True,
                name='addon-order-poll',
            )
            t.start()
            return {'ok': True, 'flow': self._public_flow(), 'reused': False}

    def get_checkout_url(self, flow_id):
        """Return server-validated checkout URL strictly for NativeApp.swift openExternalCheckout (C4)."""
        with self.lock:
            if (not isinstance(flow_id, str)
                    or not self._flow
                    or not secrets.compare_digest(flow_id, self._flow['flow_id'])):
                raise AddonError('flow_not_found', '支付会话不存在或已结束', 404)
            url = self._flow.get('checkout_url', '')
            if not url:
                raise AddonError('checkout_url_unavailable', '当前会话无有效收银台地址', 404)
            return {'ok': True, 'checkout_url': self._validate_checkout_url(url)}

    def _check_order_once(self, order_id, access_token):
        code, data = self._http_json(
            'GET',
            '%s/api/order/%s' % (self.api_base, order_id),
            headers={'Authorization': 'Bearer ' + access_token},
        )
        return code, data

    def _transition_to_install(self, flow_id, license_obj):
        """Atomic CAS from awaiting_payment -> installing, then run verified install."""
        with self.lock:
            if not self._flow or not secrets.compare_digest(flow_id, self._flow['flow_id']):
                return False
            if self._flow['status'] != 'awaiting_payment':
                return False
            self._flow['status'] = 'installing'
            self._flow['step'] = 'downloading'
            # Drop access_token reference once license payload is obtained (L3)
            self._flow['access_token'] = None
        self._execute_verified_install(flow_id, license_obj)
        return True

    def _poll_loop(self, flow_id, stop_ev):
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
                st = str(data.get('status') or '')
                if st == 'paid':
                    lic = data.get('license')
                    if not isinstance(lic, dict) or not isinstance(lic.get('file_content'), dict):
                        self._finish_flow(flow_id, 'failed', error_code='paid_missing_license')
                        return
                    if lic.get('revoked') is True:
                        self._finish_flow(flow_id, 'refunded', error_code='license_revoked')
                        self._clear_pending_order()
                        return
                    try:
                        payload_meta = json.loads(lic['file_content'].get('payload', '{}'))
                    except ValueError:
                        payload_meta = {}
                    if payload_meta.get('edition') != 'mailbox':
                        self._finish_flow(flow_id, 'failed', error_code='license_test_edition')
                        return
                    self._transition_to_install(flow_id, lic['file_content'])
                    return
                if st == 'refunded':
                    self._finish_flow(flow_id, 'refunded', error_code='order_refunded')
                    self._clear_pending_order()
                    return
                if st == 'closed':
                    self._finish_flow(flow_id, 'expired_recoverable', error_code='order_closed')
                    return
            elif code == 429:
                # Rate limit -> backoff and keep polling (C5)
                self._sleep(SLOW_POLL_INTERVAL)
                continue
            elif code == 404:
                self._finish_flow(flow_id, 'expired_recoverable', error_code='order_not_found')
                return

            if expired:
                self._finish_flow(flow_id, 'expired_recoverable', error_code='poll_timeout')
                return

            interval = FAST_POLL_INTERVAL if elapsed < FAST_POLL_WINDOW_SECONDS else SLOW_POLL_INTERVAL
            if stop_ev.wait(interval):
                return

    def _finish_flow(self, flow_id, status, error_code=None, warnings=None, version=None):
        with self.lock:
            if not self._flow or not secrets.compare_digest(flow_id, self._flow['flow_id']):
                return
            self._flow['status'] = status
            self._flow['access_token'] = None
            self._flow['checkout_url'] = None
            if error_code is not None:
                self._flow['error_code'] = error_code
            if warnings is not None:
                self._flow['warnings'] = list(warnings)
            if version is not None:
                self._flow['version'] = version

    def cancel(self, flow_id):
        with self.lock:
            if (not isinstance(flow_id, str)
                    or not self._flow
                    or not secrets.compare_digest(flow_id, self._flow['flow_id'])):
                raise AddonError('flow_not_found', '当前没有可取消的升级会话', 404)
            if self._flow['status'] == 'installing':
                raise AddonError('install_in_progress', '正在执行安装切换，无法中途取消', 409)
            if self._flow['status'] != 'awaiting_payment':
                return {'ok': True, 'flow': self._public_flow()}
            order_id = self._flow['order_id']
            token = self._flow.get('access_token')
            self._poll_stop.set()

        # Perform one final terminal check before cancelling (M1)
        if token:
            try:
                code, data = self._check_order_once(order_id, token)
                if code == 200 and data.get('status') == 'paid':
                    lic = data.get('license')
                    if isinstance(lic, dict) and isinstance(lic.get('file_content'), dict) and not lic.get('revoked'):
                        t = threading.Thread(
                            target=self._transition_to_install,
                            args=(flow_id, lic['file_content']),
                            daemon=True,
                        )
                        t.start()
                        return {'ok': True, 'flow': self._public_flow(), 'detected_paid': True}
            except AddonError:
                pass

        self._finish_flow(flow_id, 'cancelled', error_code=None)
        self._clear_pending_order()
        return {'ok': True, 'flow': self._public_flow()}

    def start_local_install(self, license_path=None, order_id=None, email=None):
        with self.lock:
            if self._flow and self._flow['status'] == 'installing':
                raise AddonError('install_in_progress', '已有安装任务正在运行', 409)

        if license_path:
            _raw, lic_doc = read_regular_license_file(license_path)
        elif order_id and email:
            oid = str(order_id).strip()
            em = str(email).strip().lower()
            if not oid or not EMAIL_RE.fullmatch(em):
                raise AddonError('invalid_recover_input', '请填写有效的订单号和购买邮箱', 400)
            code, data = self._http_json(
                'POST',
                self.api_base + '/api/license/recover',
                body_obj={'order_id': oid, 'email': em},
            )
            if code != 200 or not isinstance(data.get('file_content'), dict):
                raise AddonError('recover_failed', '未能找回有效许可证（请核对订单号与邮箱，或确认未退款）', 403 if code == 403 else 404)
            lic_doc = data['file_content']
        else:
            raise AddonError('missing_license_source', '请提供本地 .gvmlic 文件或订单号与邮箱', 400)

        flow_id = secrets.token_urlsafe(24)
        with self.lock:
            self._poll_stop.set()
            self._flow = {
                'flow_id': flow_id,
                'status': 'installing',
                'order_id': order_id,
                'access_token': None,
                'checkout_url': None,
                'started_at': self._clock(),
                'expires_at': self._clock() + FLOW_TTL_SECONDS,
                'step': 'downloading',
                'error_code': None,
                'warnings': [],
                'version': None,
            }
        t = threading.Thread(target=self._execute_verified_install, args=(flow_id, lic_doc), daemon=True)
        t.start()
        return {'ok': True, 'flow': self._public_flow()}

    def _execute_verified_install(self, flow_id, license_obj):
        tmp = tempfile.mkdtemp(prefix='gvm-addon-inst-')
        try:
            os.chmod(tmp, 0o700)
            lic_tmp = os.path.join(tmp, 'license.gvmlic')
            fd = os.open(lic_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            try:
                os.write(fd, json.dumps(license_obj, ensure_ascii=False, indent=2).encode('utf-8'))
            finally:
                os.close(fd)

            code, dl = self._http_json(
                'POST',
                self.api_base + '/api/download',
                body_obj={'license': license_obj},
            )
            if code != 200:
                self._finish_flow(flow_id, 'failed', error_code='download_auth_failed_%d' % code)
                return

            tar_url = validate_download_url(dl.get('download_url', ''), self.api_base)
            sig_url = validate_download_url(dl.get('signature_url', ''), self.api_base)

            tar_path = os.path.join(tmp, 'release.tar.gz')
            sig_path = os.path.join(tmp, 'release.tar.gz.sig')
            self._http_download(tar_url, tar_path, max_bytes=MAX_TAR_BYTES)
            self._http_download(sig_url, sig_path, max_bytes=65536)

            with self.lock:
                if self._flow and secrets.compare_digest(flow_id, self._flow['flow_id']):
                    self._flow['step'] = 'verifying'
            self._verify_sig(tar_path, sig_path)

            extract_dir = os.path.join(tmp, 'extracted')
            root_dir, _ver = safe_extract_and_check(tar_path, extract_dir, min_version=MIN_RELEASE_VERSION)

            with self.lock:
                if self._flow and secrets.compare_digest(flow_id, self._flow['flow_id']):
                    self._flow['step'] = 'installing'

            entry_py = os.path.join(root_dir, 'installer', 'entry.py')
            rc, res = self._run_entry(
                [
                    'install',
                    '--protocol', '1',
                    '--license-file', lic_tmp,
                    '--no-integrate',
                    '--min-version', MIN_RELEASE_VERSION,
                    '--json',
                ],
                entry_path=entry_py,
                timeout=60,
            )
            if rc != 0 or not res.get('ok'):
                self._finish_flow(flow_id, 'failed', error_code=str(res.get('error_code') or 'entry_install_failed'))
                return

            self._clear_pending_order()
            final_status = 'installed_with_warnings' if res.get('warnings') else 'installed'
            self._finish_flow(
                flow_id,
                final_status,
                error_code=None,
                warnings=res.get('warnings') or [],
                version=res.get('version'),
            )
        except AddonError as exc:
            self._finish_flow(flow_id, 'failed', error_code=exc.code)
        except Exception:
            self._finish_flow(flow_id, 'failed', error_code='internal_install_error')
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def configure_hosts(self, hosts):
        if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and re.fullmatch(r'[a-z0-9_-]{1,32}', h) for h in hosts):
            raise AddonError('invalid_hosts', '请选择有效的 AI 总控名称', 400)
        rc, doc = self._run_entry(['integrate', '--protocol', '1', '--hosts', ','.join(hosts), '--json'])
        if rc != 0 or not doc.get('ok'):
            raise AddonError(str(doc.get('error_code') or 'integrate_failed'), '写入 AI 总控 Skill 失败', 500)
        return doc

    def check_update(self):
        rc, doc = self._run_entry(['check-update', '--protocol', '1', '--json'], timeout=20)
        if rc != 0 or not doc.get('ok'):
            raise AddonError(str(doc.get('error_code') or 'check_update_failed'), '检查更新失败', 503)
        return doc

    def apply_update(self):
        lic_path = self._install_root() / 'license.gvmlic'
        return self.start_local_install(license_path=str(lic_path))

    def resolve_alias(self, vm_type, vm_name, vm_id, override_alias=None):
        """Map VM registry ID to a stable, case-insensitively unique mailbox alias (C6-3)."""
        vm_key = '%s:%s' % (vm_type, vm_id or vm_name)
        with self.lock:
            prefs = self._prefs()
            aliases = dict(prefs.get('aliases') or {})

            if override_alias:
                if not SAFE_ALIAS_RE.fullmatch(override_alias):
                    raise AddonError('invalid_alias', '客机别名格式无效', 400)
                cand = override_alias
            elif vm_key in aliases:
                cand = aliases[vm_key]
            elif SAFE_ALIAS_RE.fullmatch(vm_name):
                cand = vm_name
            else:
                digest = hashlib.sha256(vm_key.encode('utf-8')).hexdigest()[:10]
                cand = 'vm-' + digest

            # Enforce case-insensitive uniqueness across ALL Debian & Tart VMs (APFS safe!)
            cand_low = cand.casefold()
            for other_key, other_alias in aliases.items():
                if other_key != vm_key and str(other_alias).casefold() == cand_low:
                    raise AddonError(
                        'alias_conflict',
                        '信箱别名已被另一台虚拟机占用，请先解绑或更换名称',
                        409,
                        {'alias': cand, 'owner': other_key},
                    )
            aliases[vm_key] = cand
            prefs['aliases'] = aliases
            self._save_prefs(prefs)
            return cand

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
        existing_alias=None,
    ):
        """Dry-run -> 6-row conflict check -> live bind-prepare -> real save_shares (C6-1/C6-2/M9)."""
        if vm_type not in ('debian', 'macos'):
            raise AddonError('invalid_vm_type', '虚拟机类型必须是 debian 或 macos', 400)
        if acknowledge_write is not True:
            raise AddonError('write_ack_required', '请先勾选确认允许虚拟机读取 agent-in 并写入 agent-out', 400)

        alias_override = existing_alias if (resolution == 'reuse' and existing_alias) else None
        alias = self.resolve_alias(vm_type, vm_name, vm_id, override_alias=alias_override)

        # 1. Dry-run FIRST: learn target host dirs without touching disk or registry (C6-1)
        rc_dry, dry = self._run_entry([
            'bind-prepare', '--protocol', '1',
            '--guest', alias, '--os', vm_type, '--dry-run', '--json',
        ])
        if rc_dry != 0 or not dry.get('ok'):
            raise AddonError(str(dry.get('error_code') or 'bind_prepare_failed'), '信箱路径预检失败', 500)

        in_dir = dry['in_dir']
        out_dir = dry['out_dir']
        guest_cmd = dry.get('guest_install_command', '')

        # 2. Evaluate 6-row conflict decision table BEFORE writing anything!
        effective_res = 'replace' if resolution == 'replace' else ('fix_ro' if resolution == 'fix_ro' else None)
        action, merged_shares, details = evaluate_share_binding(existing_shares, in_dir, out_dir, resolution=effective_res)
        if action == 'conflict':
            raise AddonError('share_conflict', '检测到已有同名或冲突的共享目录配置，请选择处理方式', 409, details)

        # 3. Conflict-free -> live bind-prepare (creates in/out/private + atomic guest staging)
        rc_live, live = self._run_entry([
            'bind-prepare', '--protocol', '1',
            '--guest', alias, '--os', vm_type, '--json',
        ])
        if rc_live != 0 or not live.get('ok'):
            raise AddonError(str(live.get('error_code') or 'bind_prepare_failed'), '初始化信箱目录失败', 500)

        if action == 'already_bound':
            return {
                'ok': True,
                'status': 'already_bound',
                'alias': alias,
                'in_dir': in_dir,
                'out_dir': out_dir,
                'guest_install_command': live.get('guest_install_command') or guest_cmd,
                'restart_required': False,
            }

        # 4. Persist shares via the real controller save_shares_fn (never bypass validation/locks!)
        save_shares_fn({'shares': merged_shares, 'acknowledge_write': True})
        return {
            'ok': True,
            'status': 'bound_pending_restart' if vm_running else 'bound',
            'alias': alias,
            'in_dir': in_dir,
            'out_dir': out_dir,
            'guest_install_command': live.get('guest_install_command') or guest_cmd,
            'restart_required': bool(vm_running),
        }
