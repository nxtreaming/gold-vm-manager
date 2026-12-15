"""Cross-platform structured download diagnostics and redacted bundle exporter.

Dependency invariant: imports ONLY Python standard library and `platform_compat`.
Never imports manager, debian_engine, debian_artifacts, debian_builder, or host_artifacts.
"""
from __future__ import annotations

from datetime import datetime, timezone
import getpass
import hashlib
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import stat
import sys
import threading
import time
import urllib.parse
import urllib.request
import zipfile

import platform_compat as pcompat

SCHEMA_VERSION = 1
DOWNLOAD_LOG_NAME = 'download-diagnostics.jsonl'
DOWNLOAD_LOG_ROTATED = 'download-diagnostics.jsonl.1'
DOWNLOAD_LOG_LOCK = '.download-diagnostics.lock'
DOWNLOAD_LOG_MAX_BYTES = 1024 * 1024  # 1 MiB per file (max 2 files = 2 MiB)

BUNDLE_MAX_UNCOMPRESSED_BYTES = 3 * 1024 * 1024  # 3 MiB total uncompressed cap
BUNDLE_READ_BUDGET_SECONDS = 10.0
SINGLE_LINE_MAX_CHARS = 4096
MAX_PRIVATE_EXPORTS = 5

ALLOWED_COMPONENTS = frozenset((
    'debian_image',
    'mihomo',
    'gvproxy',
    'podman_installer',
    'ipsw',
    'tart',
    'tart_guest_agent',
    'guest_app',
    'addon_bridge',
    'golden_build',
    'win_share_server',
))

ALLOWED_STAGES = frozenset((
    'preflight',
    'start',
    'cache_hit',
    'mirror_try',
    'mirror_fallback',
    'tls_warm_retry',
    'success',
    'cancelled',
    'warning',
    'error',
))

ALLOWED_URL_ROUTES = frozenset((
    'debian_cloud_image',
    'github_release',
    'apple_cdn',
    'addon_download',
    'addon_api',
    'guest_app_download',
    'custom',
))

_ERROR_CODE_RE = re.compile(r'^[a-z0-9_-]{1,64}$')
_EXC_TYPE_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_.]{0,63}$')
_MIRROR_KEY_RE = re.compile(r'^[a-z0-9_-]{1,32}$')
_ARTIFACT_KEY_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
_HOST_RE = re.compile(r'^[A-Za-z0-9.-]{1,253}$')

_BUILD_LOG_TAGGED_RE = re.compile(r'^debian-golden-([0-9A-Za-z_-]{1,24})-(build|serial|gvproxy|kernel)\.log$')
_BUILD_LOG_STDERR_RE = re.compile(r'^debian-golden-([0-9a-f]{8})-[0-9a-f]{6}\.log$')
_RUNTIME_LOG_RE = re.compile(r'^debian-[0-9a-f]{8}-\d{8}-\d{6}-[0-9a-f]{6}\.log$')
_EXPORT_ZIP_NAME_RE = re.compile(r'^GoldVMManager-Diagnostics-\d{8}-\d{6}-[0-9a-f]{4}\.zip$')

_ANSI_ESCAPE_RE = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)')
_CTRL_CHARS_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')

_PEM_BEGIN_RE = re.compile(r'-----BEGIN (?:(?:[A-Z0-9]+ )*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)|SSH SIGNATURE)-----')
_PEM_END_RE = re.compile(r'-----END (?:(?:[A-Z0-9]+ )*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)|SSH SIGNATURE)-----')
_BASE64_BODY_LINE_RE = re.compile(r'^[A-Za-z0-9+/=_-]{4,256}$')

_WIN_USER_PATH_RE = re.compile(
    r'''(?i)(?:file:///)?(?:[A-Z]:(?:\\\\|\\|/)|(?:\\\\\\\\|\\\\)[^\\/\s"'<>|*?]+(?:\\\\|\\)[^\\/\s"'<>|*?]+(?:\\\\|\\))(?:Users|Documents and Settings)(?:\\\\|\\|/)[^\\/\r\n"'`,;}\]:*?<>|]+'''
)
_POSIX_USER_PATH_RE = re.compile(r'''/(?:Users|home)/[^/\r\n"'`,;}\]:*?<>|]+''')
_MACOS_VOLUME_RE = re.compile(r'''/Volumes/[^/\r\n"'`,;}\]:*?<>|]+''')

_PROXY_URI_RE = re.compile(
    r'''(?i)\b(?:ss|ssr|vmess|vless|trojan|hysteria2?|hy2|tuic|wireguard|socks5h?|anytls)://[^\s"'<>\]}]+'''
)
_URL_USERINFO_RE = re.compile(r'://[^/\s@"\']+?@')
_URL_SUB_PATH_RE = re.compile(r'''(?i)(https?://[^\s"'<>?#]+/(?:sub|link|subscribe|api/order)/)[^\s"'<>/?#]+''')
_URL_QUERY_RE = re.compile(r'''(https?://[^\s"'<>?#]+)[?#][^\s"'<>]+''')

_BEARER_RE = re.compile(r'(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]{8,}')
_HEADER_SECRET_RE = re.compile(r'(?i)\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie)[ \t]*:[ \t]*[^\r\n]+')

# Anchored strictly-bounded linear-time credential key=value / JSON / YAML matcher.
# Short terms `auth`, `sig`, `pwd`, `pass` are boundary-guarded so `author:`, `design:`, `signal=`, `SIGTERM:`, `passed:` are preserved.
_YAML_LINE_SECRET_RE = re.compile(
    r'''(?i)^([ \t]*(?:-[ \t]+)?(?:password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key|pre[_-]?shared[_-]?key|psk)[ \t]*:[ \t]+)(?![\w.-]{1,48}:(?:[ \t]|$))[^"'\r\n]+$'''
)
_CRED_KV_RE = re.compile(
    r'''(?i)(?<![\w.-])(\\{0,2}["']?(?:'''
    r'''[\w.-]{0,48}(?:token|secret|passw(?:or)?d|passwd|passphrase|api[_-]?key|private[_-]?key|pre[_-]?shared[_-]?key|psk|uuid|signature|hmac|cookie|credential)[\w.-]{0,48}'''
    r'''|(?:[\w.-]{0,48}[_-])?(?:auth(?:[_-]?str)?|sig|pwd|pass)(?:[_-][\w.-]{0,48})?'''
    r''')\\{0,2}["']?[ \t]*[:=][ \t]*)(?:\\"(?:[^"\\]|\\.)*\\"(?![ \t]*[:=])|"(?:[^"\\]|\\.)*"(?![ \t]*[:=])|'(?:[^'\\]|\\.)*'(?![ \t]*[:=])|(?![\w.-]{1,48}:(?:[ \t]|$))[^\s"'`]+)'''
)

_CLI_FLAG_SECRET_RE = re.compile(
    r'''(?i)(?<![\w-])(--[\w-]{0,32}(?:password|passwd|passphrase|pass|pwd|token|secret|api[_-]?key|key|psk)[\w-]{0,16}[ \t]+)(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s"'`]+)'''
)
_CURL_USER_FLAG_RE = re.compile(r'''(?i)(?<![\w-])(-u[ \t]+)[^\s:]+:[^\s"'`]+''')

_ORDER_ID_RE = re.compile(r'GVM(?:US|CN)\d{13}[0-9A-Fa-f]{8,}', re.IGNORECASE)
_LICENSE_ID_RE = re.compile(r'GVM-MB-[0-9A-Fa-f]{16,}', re.IGNORECASE)
_KNOWN_SECRET_PREFIX_RE = re.compile(
    r'\b(?:sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|AIza[0-9A-Za-z_-]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,})\b'
)
_EMAIL_RE = re.compile(r'\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b')
# Exclude `/` from general high-entropy charset so APT mirror URLs and filesystem paths stay readable;
# allow unbounded length (`{36,}`) so bare JWT payloads/signatures (>128 chars) are fully redacted.
_HIGH_ENTROPY_RE = re.compile(r'(?<![A-Za-z0-9_+-])[A-Za-z0-9_+-]{36,}={0,2}(?![A-Za-z0-9_+=-])')
_BASE64_PADDED_KEY_RE = re.compile(r'(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{38,}={1,2}(?![A-Za-z0-9_+/=-])')
_PURE_HEX_64_RE = re.compile(r'^[0-9a-fA-F]{64}$')
_UUID_LIKE_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_ISO_TS_RE = re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.+-Z]{5,30}$')
_ACTION_RE = re.compile(r'^[A-Za-z0-9_.:-]{1,64}$')
_COUNTER_KEY_RE = re.compile(r'^[a-z0-9_.]{1,64}$')
_ALLOWED_EVENT_LEVELS = frozenset(('debug', 'info', 'warn', 'warning', 'error'))
_ALLOWED_MIRROR_EFFECTIVE = frozenset(('official', 'active', 'inactive', 'fallback'))

_USERNAME_STOPWORDS = frozenset((
    'root', 'admin', 'administrator', 'user', 'users', 'home', 'local', 'gold', 'golduser',
    'debian', 'claude', 'test', 'guest', 'system', 'default', 'public', 'desktop', 'logs',
    'status', 'error', 'debug', 'info', 'warn', 'http', 'https', 'proxy', 'mirror', 'build',
    'start', 'stop', 'true', 'false', 'null', 'none', 'apple', 'macos', 'windows', 'linux',
))

_SINK_LOCK = threading.Lock()
_SINK_STATE_DIR: Path | None = None


def configure_sink(state_dir: Path | str | None) -> None:
    """Configure the process-wide diagnostics sink directory (None disables writing)."""
    global _SINK_STATE_DIR
    with _SINK_LOCK:
        _SINK_STATE_DIR = Path(state_dir) if state_dir is not None else None


def get_sink() -> Path | None:
    with _SINK_LOCK:
        return _SINK_STATE_DIR


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def sanitize_url_host_route(raw_url: str | None, *, default_route: str = 'custom') -> tuple[str | None, str]:
    """Extract only lowercase hostname and a controlled route tag; never returns query/userinfo/paths."""
    route = default_route if default_route in ALLOWED_URL_ROUTES else 'custom'
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None, route
    try:
        parsed = urllib.parse.urlsplit(raw_url.strip())
    except ValueError:
        return None, route
    if parsed.scheme.lower() not in ('http', 'https'):
        return None, route
    host = (parsed.hostname or '').strip().lower().rstrip('.')
    if not host or not _HOST_RE.fullmatch(host):
        return None, route
    return host, route


def _clean_code(value: str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str) and _ERROR_CODE_RE.fullmatch(value):
        return value
    return 'invalid'


def _clean_exc_type(value: str | BaseException | None) -> str | None:
    if value is None:
        return None
    name = type(value).__name__ if isinstance(value, BaseException) else str(value)
    if _EXC_TYPE_RE.fullmatch(name):
        return name
    return 'invalid'


def _clean_int(value: object, *, min_val: int | None = None, max_val: int | None = None) -> int | None:
    if type(value) is not int:
        return None
    if min_val is not None and value < min_val:
        return None
    if max_val is not None and value > max_val:
        return None
    return value


def extract_proxy_port(proxy_value: object) -> int | None:
    """Parse an integer loopback proxy port from int or http://127.0.0.1:PORT / [::1]:PORT string."""
    if type(proxy_value) is int:
        return proxy_value if 1024 <= proxy_value <= 65535 else None
    if isinstance(proxy_value, str) and proxy_value.strip():
        try:
            parsed = urllib.parse.urlsplit(proxy_value.strip())
            if parsed.port is not None and 1024 <= parsed.port <= 65535:
                return int(parsed.port)
        except ValueError:
            return None
    return None


def _safe_exc_attr(obj: BaseException, attr: str) -> object:
    try:
        return getattr(obj, attr, None)
    except Exception:  # noqa: BLE001 — e.g. urllib.error.HTTPError(fp=None).__getattr__
        return None


def extract_ssl_verify_code(exc: BaseException | None) -> int | None:
    """Walk exception cause/reason chain to find SSLCertVerificationError.verify_code if present."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        code = _safe_exc_attr(cur, 'verify_code')
        if type(code) is int:
            return code
        reason = _safe_exc_attr(cur, 'reason')
        if isinstance(reason, BaseException):
            cur = reason
            continue
        cur = cur.__cause__ or cur.__context__
    return None


def extract_errno(exc: BaseException | None) -> int | None:
    """Walk exception cause/reason chain to find integer errno if present."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        err = _safe_exc_attr(cur, 'errno')
        if type(err) is int:
            return err
        reason = _safe_exc_attr(cur, 'reason')
        if isinstance(reason, BaseException):
            cur = reason
            continue
        cur = cur.__cause__ or cur.__context__
    return None


def record_download_event(
    *,
    component: str,
    stage: str,
    state_dir: Path | None = None,
    mirror_key: str | None = None,
    artifact_key: str | None = None,
    url: str | None = None,
    url_host: str | None = None,
    url_route: str = 'custom',
    proxy_configured: bool | None = None,
    proxy_port: int | None = None,
    http_status: int | None = None,
    redirect_count: int | None = None,
    error_code: str | None = None,
    exc: BaseException | None = None,
    exc_type: str | None = None,
    errno_val: int | None = None,
    ssl_verify_code: int | None = None,
    bytes_downloaded: int | None = None,
    expected_bytes: int | None = None,
    duration_ms: int | None = None,
    sha256_matched: bool | None = None,
) -> bool:
    """Append a strictly structured download diagnostic record. Fail-safe: never raises."""
    try:
        target_state = Path(state_dir) if state_dir is not None else get_sink()
        if target_state is None:
            return False
        if component not in ALLOWED_COMPONENTS or stage not in ALLOWED_STAGES:
            return False

        host = None
        route = url_route if url_route in ALLOWED_URL_ROUTES else 'custom'
        if url_host is not None:
            h_clean = str(url_host).strip().lower().rstrip('.')
            if _HOST_RE.fullmatch(h_clean):
                host = h_clean
        elif url is not None:
            host, route = sanitize_url_host_route(url, default_route=route)

        clean_mirror = mirror_key if (isinstance(mirror_key, str) and _MIRROR_KEY_RE.fullmatch(mirror_key)) else None
        clean_artifact = artifact_key if (isinstance(artifact_key, str) and _ARTIFACT_KEY_RE.fullmatch(artifact_key)) else None
        clean_port = _clean_int(proxy_port, min_val=1024, max_val=65535)
        proxy_flag = bool(proxy_configured) if proxy_configured is not None else (clean_port is not None)

        ev = {
            'schema': SCHEMA_VERSION,
            'ts': _now_utc_iso(),
            'component': component,
            'stage': stage,
            'mirror_key': clean_mirror,
            'artifact_key': clean_artifact,
            'url_host': host,
            'url_route': route,
            'proxy_configured': proxy_flag,
            'proxy_port': clean_port,
            'http_status': _clean_int(http_status, min_val=100, max_val=599),
            'redirect_count': _clean_int(redirect_count, min_val=0, max_val=32),
            'error_code': _clean_code(error_code),
            'exc_type': _clean_exc_type(exc if exc is not None else exc_type),
            'errno': _clean_int(errno_val if errno_val is not None else extract_errno(exc)),
            'ssl_verify_code': _clean_int(ssl_verify_code if ssl_verify_code is not None else extract_ssl_verify_code(exc)),
            'bytes_downloaded': _clean_int(bytes_downloaded, min_val=0),
            'expected_bytes': _clean_int(expected_bytes, min_val=0),
            'duration_ms': _clean_int(duration_ms, min_val=0),
            'sha256_matched': sha256_matched if type(sha256_matched) is bool else None,
        }
        payload = (json.dumps(ev, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')

        if pcompat.is_reparse_or_symlink(target_state):
            return False
        logs_dir = target_state / 'logs'
        if pcompat.is_reparse_or_symlink(logs_dir):
            return False
        logs_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(logs_dir, is_dir=True)
        if pcompat.is_reparse_or_symlink(logs_dir):
            return False

        lock_path = logs_dir / DOWNLOAD_LOG_LOCK
        log_path = logs_dir / DOWNLOAD_LOG_NAME
        rot_path = logs_dir / DOWNLOAD_LOG_ROTATED

        for attempt in range(3):
            try:
                with pcompat.file_lock(lock_path, blocking=False):
                    if pcompat.is_reparse_or_symlink(log_path) or pcompat.is_reparse_or_symlink(rot_path):
                        return False
                    if log_path.exists():
                        st = os.lstat(log_path)
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                            return False
                        if st.st_size + len(payload) > DOWNLOAD_LOG_MAX_BYTES:
                            pcompat.safe_replace(log_path, rot_path)
                    fd = pcompat.open_nofollow(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                    try:
                        if not pcompat.IS_WINDOWS:
                            os.fchmod(fd, 0o600)
                        os.write(fd, payload)
                    finally:
                        os.close(fd)
                    if pcompat.IS_WINDOWS:
                        pcompat.harden_private_path(log_path, is_dir=False)
                    return True
            except BlockingIOError:
                if attempt < 2:
                    time.sleep(0.01)
                else:
                    return False
        return False
    except Exception as exc_log:  # noqa: BLE001 — fail-safe by design
        try:
            print(f'[gold-vm-manager] diagnostics record skipped: {type(exc_log).__name__}', file=sys.stderr, flush=True)
        except Exception:  # noqa: BLE001
            pass
        return False


def _replace_high_entropy(match: re.Match[str]) -> str:
    tok = match.group(0)
    if _PURE_HEX_64_RE.fullmatch(tok) or _UUID_LIKE_RE.fullmatch(tok):
        return tok
    has_alpha = any(c.isalpha() for c in tok)
    has_digit = any(c.isdigit() for c in tok)
    has_upper = any(c.isupper() for c in tok)
    has_lower = any(c.islower() for c in tok)
    has_sym = any(c in '+/=_-' for c in tok)
    # Only redact tokens that genuinely look like random secrets/keys (avoid long English identifiers/words)
    if has_alpha and has_digit and (has_upper and has_lower or has_sym):
        return '[REDACTED_HIGH_ENTROPY]'
    if len(tok) == 44 and tok.endswith('=') and has_alpha and has_digit:
        return '[REDACTED_HIGH_ENTROPY]'
    return tok


def _strip_pem_and_sshsig_lines(lines: list[str]) -> list[str]:
    """Linear-time line-by-line state machine wiping complete, head-only, and tail-only PEM/SSHSIG blocks."""
    out: list[str] = []
    in_block = False
    for line in lines:
        if in_block:
            if _PEM_END_RE.search(line):
                in_block = False
            continue
        if _PEM_BEGIN_RE.search(line):
            out.append('[REDACTED_PRIVATE_KEY_BLOCK]')
            if not _PEM_END_RE.search(line):
                in_block = True
            continue
        if _PEM_END_RE.search(line):
            # Tail-only truncated block: wipe contiguous base64 lines immediately preceding END marker
            while out and _BASE64_BODY_LINE_RE.fullmatch(out[-1].strip()):
                out.pop()
            out.append('[REDACTED_PRIVATE_KEY_BLOCK]')
            continue
        out.append(line)
    return out


def _home_literal_variants(home_dir: Path) -> list[str]:
    variants: list[str] = []
    raw_paths = [str(home_dir)]
    try:
        resolved = str(home_dir.resolve())
        if resolved not in raw_paths:
            raw_paths.append(resolved)
    except OSError:
        pass
    for raw in raw_paths:
        if not raw or raw in ('/', '\\'):
            continue
        for candidate in (
            raw,
            raw.replace('\\', '/'),
            raw.replace('\\', '\\\\'),
            urllib.parse.quote(raw.replace('\\', '/'), safe='/:'),
        ):
            if candidate and len(candidate) >= 4 and candidate not in variants:
                variants.append(candidate)
    # Longest first so subpaths never partially match before full path
    variants.sort(key=len, reverse=True)
    return variants


def redact_text(
    text: str,
    *,
    home_dir: Path | None = None,
    username: str | None = None,
    deadline: float | None = None,
) -> str:
    """Multi-stage linear-time redactor for diagnostic logs and structured text."""
    if not text:
        return ''
    # 1. Normalize line endings (treat bare \r from curl/apt progress bars as line breaks) and strip ANSI/control chars
    cleaned = text.replace('\r\n', '\n').replace('\r', '\n')
    cleaned = _ANSI_ESCAPE_RE.sub('', cleaned)
    cleaned = _CTRL_CHARS_RE.sub('', cleaned)

    # 2. Line-by-line PEM / SSHSIG / PGP state machine (handles complete, head-only, and tail-only blocks in O(N))
    raw_lines = cleaned.split('\n')
    lines = _strip_pem_and_sshsig_lines(raw_lines)

    # Prepare literal home & username replacements
    h_dir = Path.home() if home_dir is None else Path(home_dir)
    home_variants = _home_literal_variants(h_dir)
    if username is None:
        try:
            username = getpass.getuser()
        except Exception:  # noqa: BLE001
            username = ''
    user_re: re.Pattern[str] | None = None
    if isinstance(username, str) and len(username) >= 3 and username.lower() not in _USERNAME_STOPWORDS:
        user_re = re.compile(r'(?<![A-Za-z0-9_])' + re.escape(username) + r'(?![A-Za-z0-9_])')

    redacted_lines: list[str] = []
    for idx, line in enumerate(lines):
        if deadline is not None and (idx & 63) == 0 and time.monotonic() > deadline:
            redacted_lines.append('[TRUNCATED_TIME_BUDGET]')
            break
        # 3. Hard cap single line BEFORE regex passes to prevent ReDoS / binary bloat
        if len(line) > SINGLE_LINE_MAX_CHARS:
            line = line[:SINGLE_LINE_MAX_CHARS] + ' [TRUNCATED_LINE]'

        # 4. Path & username redaction
        for hv in home_variants:
            if hv in line:
                line = line.replace(hv, '~')
        line = _WIN_USER_PATH_RE.sub('~', line)
        line = _POSIX_USER_PATH_RE.sub('~', line)
        line = _MACOS_VOLUME_RE.sub('/Volumes/[REDACTED_VOLUME]', line)
        if user_re is not None:
            line = user_re.sub('[USER]', line)

        # 5. Proxy URIs & URL credentials/queries/tokens
        line = _PROXY_URI_RE.sub('[REDACTED_PROXY_URI]', line)
        line = _URL_USERINFO_RE.sub('://[REDACTED]@', line)
        line = _URL_SUB_PATH_RE.sub(r'\1[REDACTED_PATH_TOKEN]', line)
        line = _URL_QUERY_RE.sub(r'\1?[REDACTED_QUERY]', line)

        # 6. Headers, Bearer, standalone YAML secret line, KV credentials, CLI flags, Order/License IDs, Known keys, Emails, High-entropy fallback
        line = _HEADER_SECRET_RE.sub(r'\1: [REDACTED]', line)
        line = _BEARER_RE.sub('Bearer [REDACTED]', line)
        if '=' not in line:
            line = _YAML_LINE_SECRET_RE.sub(r'\1[REDACTED]', line)
        line = _CRED_KV_RE.sub(r'\1[REDACTED]', line)
        line = _CLI_FLAG_SECRET_RE.sub(r'\1[REDACTED]', line)
        line = _CURL_USER_FLAG_RE.sub(r'\1[REDACTED]', line)
        line = _ORDER_ID_RE.sub('[REDACTED_ORDER_ID]', line)
        line = _LICENSE_ID_RE.sub('[REDACTED_LICENSE_ID]', line)
        line = _KNOWN_SECRET_PREFIX_RE.sub('[REDACTED_SECRET]', line)
        line = _EMAIL_RE.sub('[EMAIL_REDACTED]', line)
        line = _BASE64_PADDED_KEY_RE.sub(_replace_high_entropy, line)
        line = _HIGH_ENTROPY_RE.sub(_replace_high_entropy, line)

        redacted_lines.append(line)

    return '\n'.join(redacted_lines)


def _open_verified_regular_fd(path: Path) -> tuple[int, os.stat_result] | None:
    """Safely open a local regular file refusing symlinks, reparse points, FIFOs, and hard links."""
    if pcompat.is_reparse_or_symlink(path):
        return None
    flags = os.O_RDONLY
    if not pcompat.IS_WINDOWS and hasattr(os, 'O_NONBLOCK'):
        flags |= os.O_NONBLOCK
    try:
        fd = pcompat.open_nofollow(path, flags, 0o600)
    except (OSError, ValueError):
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            os.close(fd)
            return None
        if not pcompat.IS_WINDOWS and st.st_uid != os.getuid():
            os.close(fd)
            return None
        return fd, st
    except OSError:
        os.close(fd)
        return None


def _read_fd_exact(fd: int, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        buf = os.read(fd, min(65536, remaining))
        if not buf:
            break
        chunks.append(buf)
        remaining -= len(buf)
    return b''.join(chunks)


def _read_safe_raw_tail(path: Path, max_bytes: int) -> tuple[str, bool] | None:
    """Read raw UTF-8 tail of a verified regular file, dropping partial first line on truncation."""
    opened = _open_verified_regular_fd(path)
    if opened is None:
        return None
    fd, st = opened
    try:
        truncated = st.st_size > max_bytes
        if truncated:
            os.lseek(fd, st.st_size - max_bytes, os.SEEK_SET)
            raw = _read_fd_exact(fd, max_bytes)
        else:
            raw = _read_fd_exact(fd, st.st_size)
    finally:
        os.close(fd)

    text = raw.decode('utf-8', errors='replace')
    if truncated:
        nl = text.find('\n')
        text = text[nl + 1:] if nl != -1 else ''
    return text, truncated


def _read_safe_tail(
    path: Path,
    max_bytes: int,
    *,
    home_dir: Path | None = None,
    username: str | None = None,
) -> tuple[str, bool] | None:
    """Read tail of a verified regular file, drop partial first line on truncation, and redact BEFORE capping."""
    res = _read_safe_raw_tail(path, max_bytes)
    if res is None:
        return None
    text, truncated = res
    redacted = redact_text(text, home_dir=home_dir, username=username)
    encoded = redacted.encode('utf-8')
    if len(encoded) > max_bytes:
        # Cap AFTER redaction (keeping newest lines)
        trimmed = encoded[-max_bytes:].decode('utf-8', errors='ignore')
        nl = trimmed.find('\n')
        redacted = trimmed[nl + 1:] if nl != -1 else trimmed
        truncated = True
    return redacted, truncated


def _read_safe_head_tail(
    path: Path,
    head_bytes: int,
    tail_bytes: int,
    *,
    home_dir: Path | None = None,
    username: str | None = None,
) -> tuple[str, bool] | None:
    """Read head + tail of a build log, dropping boundary partial lines and redacting both halves."""
    opened = _open_verified_regular_fd(path)
    if opened is None:
        return None
    fd, st = opened
    total_cap = head_bytes + tail_bytes
    try:
        if st.st_size <= total_cap:
            raw = _read_fd_exact(fd, st.st_size)
            truncated = False
            head_raw, tail_raw, omitted = raw, b'', 0
        else:
            head_raw = _read_fd_exact(fd, head_bytes)
            os.lseek(fd, st.st_size - tail_bytes, os.SEEK_SET)
            tail_raw = _read_fd_exact(fd, tail_bytes)
            omitted = max(0, st.st_size - head_bytes - tail_bytes)
            truncated = True
    finally:
        os.close(fd)

    if not truncated:
        text = redact_text(head_raw.decode('utf-8', errors='replace'), home_dir=home_dir, username=username)
        return text, False

    head_text = head_raw.decode('utf-8', errors='replace')
    last_nl = head_text.rfind('\n')
    head_text = head_text[:last_nl] if last_nl != -1 else ''

    tail_text = tail_raw.decode('utf-8', errors='replace')
    first_nl = tail_text.find('\n')
    tail_text = tail_text[first_nl + 1:] if first_nl != -1 else ''

    head_redacted = redact_text(head_text, home_dir=home_dir, username=username)
    tail_redacted = redact_text(tail_text, home_dir=home_dir, username=username)
    marker = f'\n[... 中间省略 {omitted} 字节 / omitted {omitted} bytes ...]\n'
    combined = head_redacted + marker + tail_redacted
    return combined, True


def _check_system_proxy_configured() -> bool:
    try:
        proxies = urllib.request.getproxies()
        return bool(proxies)
    except Exception:  # noqa: BLE001
        return False


def _is_public_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    # Fake-IP range (198.18.0.0/15) is non-global in Python's ipaddress module (is_global == False)
    return bool(addr.is_global and not addr.is_private and not addr.is_loopback and not addr.is_link_local and not addr.is_multicast)


def _check_dns_fake_ip_suspected(host: str = 'deb.debian.org', timeout: float = 1.5) -> bool | None:
    """Timed DNS probe for a fixed public host; returns True if Fake-IP/non-public IPv4 is observed, None on timeout/error."""
    result: dict[str, bool | None] = {'suspected': None}

    def _probe() -> None:
        try:
            infos = socket.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
            ips = [info[4][0] for info in infos if info and info[4]]
            if not ips:
                return
            result['suspected'] = any(not _is_public_ipv4(ip) for ip in ips)
        except OSError:
            result['suspected'] = None

    t = threading.Thread(target=_probe, daemon=True)
    t.start()
    t.join(timeout=timeout)
    return result['suspected']


def _anonymize_vm_name(name: object) -> str | None:
    if not isinstance(name, str) or not name:
        return None
    if name in ('system', 'debian', 'host', 'controller'):
        return name
    digest = hashlib.sha256(name.encode('utf-8', errors='replace')).hexdigest()[:8]
    return f'vm_{digest}'


def _collect_events_jsonl(
    state_dir: Path,
    *,
    max_lines: int = 300,
    max_bytes: int = 256 * 1024,
    home_dir: Path | None = None,
    username: str | None = None,
) -> tuple[str, bool] | None:
    path = state_dir / 'events.jsonl'
    res = _read_safe_raw_tail(path, max_bytes * 2)
    if res is None:
        return None
    raw_text, was_truncated = res
    out_lines: list[str] = []
    parsed_lines = [ln for ln in raw_text.splitlines() if ln.strip()]
    if len(parsed_lines) > max_lines:
        parsed_lines = parsed_lines[-max_lines:]
        was_truncated = True
    for ln in parsed_lines:
        try:
            obj = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        raw_time = obj.get('time') or obj.get('ts')
        clean_time = raw_time if (isinstance(raw_time, str) and _ISO_TS_RE.fullmatch(raw_time)) else ''
        raw_action = obj.get('action')
        clean_action = raw_action if (isinstance(raw_action, str) and _ACTION_RE.fullmatch(raw_action)) else 'unknown'
        raw_level = str(obj.get('level') or 'info').lower()
        clean_level = raw_level if raw_level in _ALLOWED_EVENT_LEVELS else 'info'
        raw_msg = str(obj.get('message') or '')
        # Redact BEFORE truncating so tokens spanning char 512 cannot leave an unredacted prefix (P2-4)
        clean_msg = redact_text(raw_msg, home_dir=home_dir, username=username)[:512]
        clean_ev = {
            'time': clean_time,
            'vm': _anonymize_vm_name(obj.get('vm')),
            'action': clean_action,
            'level': clean_level,
            'message': clean_msg,
        }
        out_lines.append(json.dumps(clean_ev, ensure_ascii=False, separators=(',', ':')))
    text = '\n'.join(out_lines) + ('\n' if out_lines else '')
    if len(text.encode('utf-8')) > max_bytes:
        trimmed = text.encode('utf-8')[-max_bytes:].decode('utf-8', errors='ignore')
        nl = trimmed.find('\n')
        text = trimmed[nl + 1:] if nl != -1 else trimmed
        was_truncated = True
    return text, was_truncated


def _collect_download_diagnostics(
    state_dir: Path,
    *,
    max_bytes: int = 512 * 1024,
    home_dir: Path | None = None,
    username: str | None = None,
) -> tuple[str, list[dict], bool]:
    """Read rotated + current download-diagnostics.jsonl, parse-filter-redact every line, and return recent errors."""
    logs_dir = state_dir / 'logs'
    combined_entries: list[dict] = []
    truncated = False
    for fname in (DOWNLOAD_LOG_ROTATED, DOWNLOAD_LOG_NAME):
        res = _read_safe_raw_tail(logs_dir / fname, max_bytes)
        if res is None:
            continue
        chunk, was_trunc = res
        truncated = truncated or was_trunc
        for ln in chunk.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                ev = json.loads(ln)
            except ValueError:
                continue
            if not isinstance(ev, dict):
                continue
            if ev.get('component') not in ALLOWED_COMPONENTS or ev.get('stage') not in ALLOWED_STAGES:
                continue
            raw_ts = ev.get('ts')
            clean_ev = {
                'schema': SCHEMA_VERSION,
                'ts': raw_ts if (isinstance(raw_ts, str) and _ISO_TS_RE.fullmatch(raw_ts)) else '',
                'component': ev['component'],
                'stage': ev['stage'],
                'mirror_key': ev.get('mirror_key') if isinstance(ev.get('mirror_key'), str) and _MIRROR_KEY_RE.fullmatch(ev['mirror_key']) else None,
                'artifact_key': ev.get('artifact_key') if isinstance(ev.get('artifact_key'), str) and _ARTIFACT_KEY_RE.fullmatch(ev['artifact_key']) else None,
                'url_host': ev.get('url_host') if isinstance(ev.get('url_host'), str) and _HOST_RE.fullmatch(ev['url_host']) else None,
                'url_route': ev.get('url_route') if ev.get('url_route') in ALLOWED_URL_ROUTES else 'custom',
                'proxy_configured': bool(ev.get('proxy_configured')),
                'proxy_port': _clean_int(ev.get('proxy_port'), min_val=1024, max_val=65535),
                'http_status': _clean_int(ev.get('http_status'), min_val=100, max_val=599),
                'redirect_count': _clean_int(ev.get('redirect_count'), min_val=0, max_val=32),
                'error_code': _clean_code(ev.get('error_code')) if ev.get('error_code') is not None else None,
                'exc_type': _clean_exc_type(ev.get('exc_type')) if ev.get('exc_type') is not None else None,
                'errno': _clean_int(ev.get('errno')),
                'ssl_verify_code': _clean_int(ev.get('ssl_verify_code')),
                'bytes_downloaded': _clean_int(ev.get('bytes_downloaded'), min_val=0),
                'expected_bytes': _clean_int(ev.get('expected_bytes'), min_val=0),
                'duration_ms': _clean_int(ev.get('duration_ms'), min_val=0),
                'sha256_matched': ev.get('sha256_matched') if type(ev.get('sha256_matched')) is bool else None,
            }
            combined_entries.append(clean_ev)

    recent_errors = [
        ev for ev in combined_entries
        if ev['stage'] in ('error', 'mirror_fallback', 'preflight')
    ][-10:]

    serialized = '\n'.join(json.dumps(ev, ensure_ascii=False, separators=(',', ':')) for ev in combined_entries)
    if serialized:
        serialized += '\n'
    if len(serialized.encode('utf-8')) > max_bytes:
        trimmed = serialized.encode('utf-8')[-max_bytes:].decode('utf-8', errors='ignore')
        nl = trimmed.find('\n')
        serialized = trimmed[nl + 1:] if nl != -1 else trimmed
        truncated = True
    return serialized, recent_errors, truncated


def _read_golden_build_summary(state_dir: Path) -> tuple[dict | None, str | None]:
    """Read structured non-free-text fields from debian/golden-build.json (no free-text message)."""
    path = state_dir / 'debian' / 'golden-build.json'
    opened = _open_verified_regular_fd(path)
    if opened is None:
        return None, None
    fd, st = opened
    try:
        if st.st_size > 256 * 1024:
            return None, None
        raw = _read_fd_exact(fd, st.st_size)
    finally:
        os.close(fd)
    try:
        data = json.loads(raw.decode('utf-8', errors='replace'))
    except ValueError:
        return None, None
    if not isinstance(data, dict):
        return None, None

    raw_job = data.get('job_id')
    job_prefix = raw_job[:24] if isinstance(raw_job, str) and re.fullmatch(r'[0-9A-Za-z_-]{8,64}', raw_job) else None

    counters_clean: dict[str, int] = {}
    pstats = data.get('packet_stats')
    if isinstance(pstats, dict) and isinstance(pstats.get('counters'), dict):
        for k, v in pstats['counters'].items():
            if isinstance(k, str) and _COUNTER_KEY_RE.fullmatch(k) and type(v) is int:
                counters_clean[k] = v

    raw_err = data.get('error')
    err_clean = _clean_code(raw_err) if raw_err is not None else None
    raw_phase = data.get('phase')
    phase_clean = raw_phase if (isinstance(raw_phase, str) and _ERROR_CODE_RE.fullmatch(raw_phase)) else None
    raw_mirror = data.get('apt_mirror')
    mirror_clean = raw_mirror if (isinstance(raw_mirror, str) and _MIRROR_KEY_RE.fullmatch(raw_mirror)) else None
    raw_mirror_eff = data.get('apt_mirror_effective')
    mirror_eff_clean = raw_mirror_eff if (isinstance(raw_mirror_eff, str) and raw_mirror_eff in _ALLOWED_MIRROR_EFFECTIVE) else None

    summary = {
        'job_id_prefix': job_prefix[:8] if job_prefix else None,
        'phase': phase_clean,
        'error': err_clean,
        'progress': data.get('progress') if isinstance(data.get('progress'), (int, float)) else None,
        'apt_mirror': mirror_clean,
        'apt_mirror_effective': mirror_eff_clean,
        'proxy_port_configured': data.get('proxy_port_configured') if type(data.get('proxy_port_configured')) is bool else None,
        'packet_stats_counters': counters_clean,
    }
    return summary, job_prefix


def _select_log_files(
    state_dir: Path,
    *,
    latest_job_prefix: str | None,
    include_runtime_logs: bool,
) -> tuple[list[tuple[str, Path, str]], str | None, bool]:
    """Select whitelisted build logs (matching latest job_id first, then latest build mtime) and optional runtime logs."""
    logs_dir = state_dir / 'logs'
    if not logs_dir.is_dir() or pcompat.is_reparse_or_symlink(logs_dir):
        return [], None, False

    tagged_by_job: dict[str, dict[str, tuple[float, Path]]] = {}
    stderr_by_prefix8: dict[str, tuple[float, Path]] = {}
    runtime_logs: list[tuple[float, str, Path]] = []

    try:
        entries = list(logs_dir.iterdir())
    except OSError:
        return [], None, False

    for entry in entries:
        name = entry.name
        if '/' in name or '\\' in name or '..' in name:
            continue
        if pcompat.is_reparse_or_symlink(entry):
            continue
        try:
            st = os.lstat(entry)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            continue

        m_tag = _BUILD_LOG_TAGGED_RE.fullmatch(name)
        if m_tag:
            jkey, kind = m_tag.group(1), m_tag.group(2)
            tagged_by_job.setdefault(jkey, {})[kind] = (st.st_mtime, entry)
            continue

        m_err = _BUILD_LOG_STDERR_RE.fullmatch(name)
        if m_err:
            p8 = m_err.group(1)
            prev = stderr_by_prefix8.get(p8)
            if prev is None or st.st_mtime > prev[0]:
                stderr_by_prefix8[p8] = (st.st_mtime, entry)
            continue

        if include_runtime_logs and _RUNTIME_LOG_RE.fullmatch(name):
            runtime_logs.append((st.st_mtime, name, entry))

    selected: list[tuple[str, Path, str]] = []
    chosen_job: str | None = None
    matches_latest = False

    # Prefer logs belonging to latest_job_prefix (from golden-build.json)
    if latest_job_prefix and (latest_job_prefix in tagged_by_job or latest_job_prefix[:8] in stderr_by_prefix8):
        chosen_job = latest_job_prefix
        matches_latest = True
    else:
        # Pick most recently modified build job
        best_mtime = -1.0
        for jkey, kinds in tagged_by_job.items():
            m = max(v[0] for v in kinds.values())
            if m > best_mtime:
                best_mtime = m
                chosen_job = jkey
        for p8, (m, _) in stderr_by_prefix8.items():
            if m > best_mtime:
                best_mtime = m
                chosen_job = p8

    if chosen_job is not None:
        tagged_group = tagged_by_job.get(chosen_job)
        if tagged_group is None:
            # P2-6: When fallback chose an 8-char stderr prefix, match corresponding full job tag by prefix
            prefix8 = chosen_job[:8]
            best_group_mtime = -1.0
            for jkey, kinds in tagged_by_job.items():
                if jkey.startswith(prefix8):
                    gm = max(v[0] for v in kinds.values())
                    if gm > best_group_mtime:
                        best_group_mtime = gm
                        tagged_group = kinds
        if tagged_group:
            for kind in ('build', 'kernel', 'serial', 'gvproxy'):
                item = tagged_group.get(kind)
                if item is not None:
                    selected.append((f'logs/{item[1].name}', item[1], 'build'))
        err_item = stderr_by_prefix8.get(chosen_job[:8])
        if err_item is not None:
            selected.append((f'logs/{err_item[1].name}', err_item[1], 'build'))

    if include_runtime_logs:
        runtime_logs.sort(key=lambda x: x[0], reverse=True)
        for _, name, p in runtime_logs[:2]:
            selected.append((f'logs/{name}', p, 'runtime'))

    return selected, (chosen_job[:8] if chosen_job else None), matches_latest


def _build_readme_text(saved_location: str) -> str:
    return (
        'Gold VM Manager 脱敏诊断包 / Redacted Diagnostics Bundle\n'
        '========================================================\n\n'
        '1. 本压缩包包含的文件 / Included files:\n'
        '   - summary.json: 系统版本、架构、磁盘空间、代理布尔态、母镜像构建摘要与最近下载失败记录\n'
        '   - download-diagnostics.jsonl: 结构化下载/预检/镜像回退事件（仅域名与错误码，无敏感原文）\n'
        '   - events.jsonl: 最近操作事件（已脱敏，VM 名称已匿名化）\n'
        '   - controller.log: 本地控制器日志尾部（已脱敏）\n'
        '   - logs/debian-golden-*.log: 最近一次母镜像构建日志首尾片段（已脱敏）\n\n'
        '2. 已自动排除 / Explicitly excluded:\n'
        '   - 访问令牌 (server.json)、代理与 Clash 节点配置 (vpn/*.yaml)、共享目录配置 (config.json)\n'
        '   - 许可证文件 (*.gvmlic)、虚拟机磁盘镜像、共享文件夹内容、本机主机名\n\n'
        '3. 隐私与发送提示 / Privacy notice:\n'
        '   - 本文件由程序尽力自动脱敏常见密码、令牌与用户目录名，发送前仍请自行打开复查。\n'
        '   - 已知未脱敏项：日志中可能残留公开域名或节点主机名，以及非标准格式的自定义自由文本。\n'
        '   - 导出过程执行了一次针对 deb.debian.org 的只读 DNS 解析以检测 Fake-IP 状态。\n'
        '   - 请只发送这一个 ZIP 文件，不要发送整个文件夹。\n'
        '   - 若保存于桌面且已开启 iCloud / OneDrive 桌面同步，该文件可能会同步至您的云盘；\n'
        '     发送完成后可直接删除该 ZIP 文件。\n'
        f'   - 本次保存位置类型 / Saved location: {saved_location}\n'
    )


def _prune_private_diagnostics_dir(diag_dir: Path, *, keep: int = MAX_PRIVATE_EXPORTS) -> None:
    """Safely prune old exported ZIPs in the isolated private diagnostics dir (regex-matched regular files only)."""
    if not diag_dir.is_dir() or pcompat.is_reparse_or_symlink(diag_dir):
        return
    candidates: list[tuple[float, Path]] = []
    try:
        for entry in diag_dir.iterdir():
            if not _EXPORT_ZIP_NAME_RE.fullmatch(entry.name):
                continue
            if pcompat.is_reparse_or_symlink(entry):
                continue
            try:
                st = os.lstat(entry)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                continue
            candidates.append((st.st_mtime, entry))
    except OSError:
        return
    candidates.sort(key=lambda item: item[0], reverse=True)
    for _, old_path in candidates[keep:]:
        try:
            if not pcompat.is_reparse_or_symlink(old_path):
                old_path.unlink()
        except OSError:
            pass


def _resolve_desktop_dir(home_dir: Path) -> tuple[Path | None, str | None]:
    """Validate Desktop directory across macOS & Windows (never requiring SE_DACL_PROTECTED on Windows)."""
    if pcompat.IS_WINDOWS:
        desktop = pcompat.windows_desktop_dir(home_dir)
        if desktop is None:
            return None, 'desktop_unavailable'
        # Check parent chain for unsafe symlinks/junctions (allowing OneDrive KFM cloud placeholders)
        cur = desktop
        for _ in range(16):
            if pcompat.is_unsafe_reparse_or_symlink(cur, allow_cloud_reparse=True):
                return None, 'desktop_unsafe_reparse'
            if cur.parent == cur:
                break
            cur = cur.parent
        if not desktop.is_dir():
            return None, 'desktop_missing'
        if not pcompat.verify_windows_owner_sid_only(desktop, is_dir=True, allow_cloud_reparse=True):
            return None, 'desktop_owner_mismatch'
        return desktop, None

    desktop = home_dir / 'Desktop'
    if pcompat.is_reparse_or_symlink(desktop):
        return None, 'desktop_symlink'
    if not desktop.is_dir():
        return None, 'desktop_missing'
    try:
        st = os.lstat(desktop)
    except OSError:
        return None, 'desktop_stat_failed'
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        return None, 'desktop_owner_mismatch'
    return desktop, None


def _ensure_private_diagnostics_dir(home_dir: Path, private_dir_override: Path | None = None) -> Path:
    diag_dir = private_dir_override if private_dir_override is not None else pcompat.default_diagnostics_dir(home_dir)
    if pcompat.is_reparse_or_symlink(diag_dir):
        raise OSError('unsafe diagnostics directory')
    diag_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    if pcompat.IS_WINDOWS:
        pcompat.harden_private_path(diag_dir, is_dir=True)
    else:
        os.chmod(diag_dir, 0o700)
    if pcompat.is_reparse_or_symlink(diag_dir):
        raise OSError('unsafe diagnostics directory')
    return diag_dir


def _write_exclusive_zip(target_dir: Path, zip_bytes: bytes, *, is_private_dir: bool) -> tuple[Path, os.stat_result]:
    """Write pre-built in-memory ZIP exclusively with O_EXCL + retries; unlink verified identity on failure."""
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    last_exc: OSError | None = None
    for _ in range(5):
        name = f'GoldVMManager-Diagnostics-{stamp}-{secrets.token_hex(2)}.zip'
        dst = target_dir / name
        if pcompat.is_reparse_or_symlink(dst):
            continue
        try:
            fd = pcompat.open_nofollow(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            last_exc = exc
            continue
        st_created: os.stat_result | None = None
        try:
            st_created = os.fstat(fd)
            if not pcompat.IS_WINDOWS:
                os.fchmod(fd, 0o600)
            view = memoryview(zip_bytes)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError('short write while exporting diagnostics zip')
                written += n
            os.fsync(fd)
            st_final = os.fstat(fd)
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            # Remove partial file only if identity matches what we created
            if st_created is not None:
                try:
                    cur_st = os.lstat(dst)
                    if cur_st.st_dev == st_created.st_dev and cur_st.st_ino == st_created.st_ino:
                        dst.unlink()
                except OSError:
                    pass
            raise
        else:
            os.close(fd)
        # Harden ONLY inside private directory; never alter inherited Desktop ACL on Windows!
        if is_private_dir and pcompat.IS_WINDOWS:
            pcompat.harden_private_path(dst, is_dir=False)
        return dst, st_final
    raise last_exc or OSError('failed to allocate unique diagnostics filename')


def _zip_writestr_fixed(zf: zipfile.ZipFile, arcname: str, data: str | bytes) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=(2026, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3  # Unix permissions metadata
    zi.external_attr = 0o600 << 16
    raw = data.encode('utf-8') if isinstance(data, str) else data
    zf.writestr(zi, raw)


_SUMMARY_ERROR_LABELS: dict[str, str] = {
    'connect_failed': '网络连接失败',
    'timeout': '连接超时',
    'http_403': 'HTTP 403 拒绝访问',
    'http_404': 'HTTP 404 资源不存在',
    'http_416': 'HTTP 416 续传区间不匹配',
    'http_429': 'HTTP 429 请求限流',
    'http_500': 'HTTP 500 服务端错误',
    'http_502': 'HTTP 502 网关错误',
    'http_503': 'HTTP 503 服务不可用',
    'ssl_verify_failed': 'TLS 证书校验失败',
    'insufficient_disk_space': '磁盘可用空间不足',
    'golden_build_cancelled': '用户取消构建',
    'golden_build_timeout': '构建超时',
    'sha256_mismatch': '文件哈希校验失败',
    'digest_mismatch': '文件摘要校验失败',
}


def _collect_summary_readiness(debian_readiness: dict | None) -> dict[str, bool]:
    clean: dict[str, bool] = {}
    if isinstance(debian_readiness, dict):
        for k in ('engine_ready', 'golden_ready', 'mihomo_ready', 'gvproxy_ready', 'qemu_ready', 'ovmf_ready', 'whpx_available'):
            if k in debian_readiness and type(debian_readiness[k]) is bool:
                clean[k] = debian_readiness[k]
    return clean


def current_build_number() -> int | None:
    """Release build number (G04) from bootstrap.BUILD_NUMBER; None when unavailable or malformed."""
    try:
        import bootstrap  # deferred: metadata only, keeps this module free of import side effects
    except Exception:  # noqa: BLE001
        return None
    value = getattr(bootstrap, 'BUILD_NUMBER', None)
    return value if type(value) is int and 0 < value < 10 ** 9 else None


def _clean_build_number(value: object) -> int | None:
    if value is None:
        return current_build_number()
    return value if type(value) is int and 0 < value < 10 ** 9 else None


def _build_summary_obj(
    state_dir: Path,
    *,
    app_version: str,
    debian_readiness: dict | None,
    recent_dl_errors: list[dict],
    entries_truncated: dict[str, bool] | None,
    budget_exhausted: bool | None,
    golden_summary: dict | None,
    include_runtime_logs: bool,
    home_dir: Path | None = None,
    dns_probe: bool = False,
    deadline: float | None = None,
    build_number: int | None = None,
) -> dict:
    """Build sanitized diagnostics summary dictionary from static state and optional DNS probe."""
    h_dir = Path.home() if home_dir is None else Path(home_dir)
    try:
        du = shutil.disk_usage(str(state_dir if state_dir.exists() else h_dir))
        disk_free_gib: float | None = round(du.free / (1024 ** 3), 1)
    except OSError:
        disk_free_gib = None

    os_version = platform.mac_ver()[0] if sys.platform == 'darwin' else platform.version()
    clean_readiness = _collect_summary_readiness(debian_readiness)
    host_platform = 'windows' if pcompat.IS_WINDOWS else 'macos'
    should_probe = bool(dns_probe and (deadline is None or time.monotonic() < deadline))
    return {
        'schema_version': SCHEMA_VERSION,
        'app_version': str(app_version),
        'build_number': _clean_build_number(build_number),
        'exported_at_utc': _now_utc_iso(),
        'platform': host_platform,
        'os_version': str(os_version or ''),
        'arch': pcompat.host_arch(),
        'python_version': platform.python_version(),
        'disk_free_gib': disk_free_gib,
        'cpu_count': os.cpu_count(),
        'memory_gib': pcompat.host_memory_gib(),
        'system_proxy_configured': _check_system_proxy_configured(),
        'dns_fake_ip_suspected': _check_dns_fake_ip_suspected() if should_probe else None,
        'debian_readiness': clean_readiness,
        'golden_build': golden_summary,
        'include_runtime_logs': bool(include_runtime_logs),
        'recent_download_errors': recent_dl_errors,
        'entries_truncated': entries_truncated,
        'budget_exhausted': budget_exhausted,
    }


def _extract_redacted_error_codes(recent_dl_errors: list[dict], golden_summary: dict | None) -> list[str]:
    codes: list[str] = []
    seen: set[str] = set()
    for err in recent_dl_errors:
        if not isinstance(err, dict):
            continue
        c = _clean_code(err.get('error_code'))
        if c and c not in seen:
            seen.add(c)
            codes.append(c)
    if isinstance(golden_summary, dict):
        gc = _clean_code(golden_summary.get('error'))
        if gc and gc not in seen:
            seen.add(gc)
            codes.append(gc)
    return codes[:8]


def _format_summary_copy_text(
    summary_obj: dict,
    *,
    error_codes: list[str],
    vm_counts: dict[str, int] | None = None,
) -> str:
    """Format compact redacted multi-line fault summary without OS minor build, proxy port, or paths."""
    plat_name = 'macOS' if summary_obj.get('platform') == 'macos' else 'Windows'
    arch = _clean_code(str(summary_obj.get('arch') or '')) or 'unknown'
    app_ver = re.sub(r'[^0-9A-Za-z._-]', '', str(summary_obj.get('app_version') or ''))[:24] or 'unknown'
    disk_val = summary_obj.get('disk_free_gib')
    disk_str = f'{disk_val} GiB' if isinstance(disk_val, (int, float)) else 'unknown'
    readiness = summary_obj.get('debian_readiness') or {}
    ready_flags = [
        f"{k}={'Y' if readiness.get(k) else 'N'}"
        for k in ('engine_ready', 'golden_ready', 'mihomo_ready', 'gvproxy_ready')
        if k in readiness
    ]
    build_no = summary_obj.get('build_number')
    build_str = f' build {build_no}' if type(build_no) is int else ''
    lines = [
        f'GoldVM v{app_ver}{build_str} ({plat_name} {arch}) | disk_free={disk_str} | sys_proxy={bool(summary_obj.get("system_proxy_configured"))}',
    ]
    if ready_flags:
        lines.append('Debian: ' + ' '.join(ready_flags))
    if isinstance(vm_counts, dict):
        total = _clean_int(vm_counts.get('total'), min_val=0, max_val=999)
        running = _clean_int(vm_counts.get('running'), min_val=0, max_val=999)
        if total is not None and running is not None:
            lines.append(f'VMs: running={running}/{total}')
    golden = summary_obj.get('golden_build')
    if isinstance(golden, dict):
        g_phase = _clean_code(golden.get('phase')) or 'none'
        g_mir = _clean_code(golden.get('apt_mirror')) or 'default'
        lines.append(f'GoldenBuild: phase={g_phase} mirror={g_mir}')
    if error_codes:
        formatted_codes = [
            f'{c}({_SUMMARY_ERROR_LABELS[c]})' if c in _SUMMARY_ERROR_LABELS else c
            for c in error_codes
        ]
        lines.append('RecentErrors: ' + ', '.join(formatted_codes))
    else:
        lines.append('RecentErrors: none')
    return '\n'.join(lines)


def collect_redacted_summary_only(
    state_dir: Path,
    *,
    app_version: str,
    debian_readiness: dict | None = None,
    home_dir: Path | None = None,
    vm_counts: dict[str, int] | None = None,
    build_number: int | None = None,
) -> dict:
    """Collect lightweight redacted fault summary without DNS probing, Desktop checks, or disk writes."""
    state_dir = Path(state_dir)
    h_dir = Path.home() if home_dir is None else Path(home_dir)
    try:
        uname = getpass.getuser()
    except Exception:  # noqa: BLE001
        uname = ''

    _dl_text, recent_dl_errors, _dl_trunc = _collect_download_diagnostics(
        state_dir, max_bytes=128 * 1024, home_dir=h_dir, username=uname,
    )
    golden_summary, _ = _read_golden_build_summary(state_dir)
    summary_obj = _build_summary_obj(
        state_dir,
        app_version=app_version,
        debian_readiness=debian_readiness,
        recent_dl_errors=recent_dl_errors,
        entries_truncated=None,
        budget_exhausted=None,
        golden_summary=golden_summary,
        include_runtime_logs=False,
        home_dir=h_dir,
        dns_probe=False,
        deadline=None,
        build_number=build_number,
    )
    error_codes = _extract_redacted_error_codes(recent_dl_errors, golden_summary)
    copy_text = _format_summary_copy_text(summary_obj, error_codes=error_codes, vm_counts=vm_counts)
    return {
        'ok': True,
        'schema_version': SCHEMA_VERSION,
        'app_version': summary_obj['app_version'],
        'build_number': summary_obj['build_number'],
        'platform': summary_obj['platform'],
        'arch': summary_obj['arch'],
        'disk_free_gib': summary_obj['disk_free_gib'],
        'system_proxy_configured': summary_obj['system_proxy_configured'],
        'dns_fake_ip_suspected': None,
        'debian_readiness': summary_obj['debian_readiness'],
        'golden_build': {
            k: (
                v if k != 'progress'
                else (v if (isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)) else None)
            )
            for k, v in golden_summary.items()
            if k in ('phase', 'progress', 'apt_mirror', 'apt_mirror_effective', 'error')
        } if isinstance(golden_summary, dict) else None,
        'vm_counts': dict(vm_counts) if isinstance(vm_counts, dict) else None,
        'recent_error_codes': error_codes,
        'copy_text': copy_text,
    }


def export_diagnostics_bundle(
    state_dir: Path,
    *,
    app_version: str,
    destination: str = 'desktop',
    include_runtime_logs: bool = False,
    debian_readiness: dict | None = None,
    home_dir: Path | None = None,
    private_dir_override: Path | None = None,
    dns_probe: bool = True,
    build_number: int | None = None,
) -> tuple[dict, dict]:
    """Assemble redacted diagnostic ZIP in memory and write safely to Desktop or isolated private dir.

    Returns `(public_response_fields, internal_export_record)`.
    """
    if destination not in ('desktop', 'private'):
        raise ValueError('无效的导出目标位置')
    state_dir = Path(state_dir)
    h_dir = Path.home() if home_dir is None else Path(home_dir)
    try:
        uname = getpass.getuser()
    except Exception:  # noqa: BLE001
        uname = ''

    deadline = time.monotonic() + BUNDLE_READ_BUDGET_SECONDS
    entries: list[tuple[str, bytes]] = []
    entries_truncated: dict[str, bool] = {}
    used_bytes = 0
    budget_exhausted = False

    def _add_entry(arcname: str, text: str, was_trunc: bool) -> None:
        nonlocal used_bytes, budget_exhausted
        raw = text.encode('utf-8')
        remaining = BUNDLE_MAX_UNCOMPRESSED_BYTES - used_bytes
        if remaining <= 0:
            entries_truncated[arcname] = True
            budget_exhausted = True
            return
        if len(raw) > remaining:
            trimmed = raw[-remaining:].decode('utf-8', errors='ignore')
            nl = trimmed.find('\n')
            trimmed = trimmed[nl + 1:] if nl != -1 else trimmed
            raw = trimmed.encode('utf-8')
            was_trunc = True
            budget_exhausted = True
        entries.append((arcname, raw))
        entries_truncated[arcname] = bool(was_trunc)
        used_bytes += len(raw)

    # 1. Structured download diagnostics
    dl_text, recent_dl_errors, dl_trunc = _collect_download_diagnostics(
        state_dir, max_bytes=512 * 1024, home_dir=h_dir, username=uname,
    )
    if dl_text:
        _add_entry('download-diagnostics.jsonl', dl_text, dl_trunc)

    # 2. Golden build summary & selected logs
    golden_summary, latest_job_prefix = _read_golden_build_summary(state_dir)
    selected_logs, chosen_build_job, build_logs_match_latest = _select_log_files(
        state_dir, latest_job_prefix=latest_job_prefix, include_runtime_logs=include_runtime_logs,
    )
    if golden_summary is not None:
        golden_summary['build_logs_job_id'] = chosen_build_job
        golden_summary['build_logs_match_latest'] = build_logs_match_latest

    # 3. Build & optional runtime logs
    for arcname, log_path, kind in selected_logs:
        if time.monotonic() >= deadline:
            budget_exhausted = True
            entries_truncated[arcname] = True
            break
        if kind == 'build':
            res = _read_safe_head_tail(log_path, 16 * 1024, 240 * 1024, home_dir=h_dir, username=uname)
        else:
            res = _read_safe_tail(log_path, 128 * 1024, home_dir=h_dir, username=uname)
        if res is not None:
            _add_entry(arcname, res[0], res[1])

    # 4. events.jsonl
    if time.monotonic() < deadline:
        ev_res = _collect_events_jsonl(state_dir, max_lines=300, max_bytes=256 * 1024, home_dir=h_dir, username=uname)
        if ev_res is not None:
            _add_entry('events.jsonl', ev_res[0], ev_res[1])
    else:
        budget_exhausted = True

    # 5. controller.log
    if time.monotonic() < deadline:
        ctrl_res = _read_safe_tail(state_dir / 'controller.log', 256 * 1024, home_dir=h_dir, username=uname)
        if ctrl_res is not None:
            _add_entry('controller.log', ctrl_res[0], ctrl_res[1])
    else:
        budget_exhausted = True

    # 6. Build sanitized summary.json via single shared builder (strictly NO hostname / platform.node)
    summary_obj = _build_summary_obj(
        state_dir,
        app_version=app_version,
        debian_readiness=debian_readiness,
        recent_dl_errors=recent_dl_errors,
        entries_truncated=entries_truncated,
        budget_exhausted=budget_exhausted,
        golden_summary=golden_summary,
        include_runtime_logs=include_runtime_logs,
        home_dir=h_dir,
        dns_probe=dns_probe,
        deadline=deadline,
        build_number=build_number,
    )
    host_platform = summary_obj['platform']

    # 7. Resolve target destination (Desktop -> isolated private dir fallback on ANY check/write failure)
    saved_location = 'private'
    fallback_reason: str | None = None
    target_dir: Path | None = None

    if destination == 'desktop':
        desktop_dir, fail_reason = _resolve_desktop_dir(h_dir)
        if desktop_dir is not None:
            saved_location = 'desktop'
            target_dir = desktop_dir
        else:
            fallback_reason = fail_reason

    def _assemble_zip(loc_label: str) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, mode='w', compression=zipfile.ZIP_DEFLATED) as zf:
            _zip_writestr_fixed(zf, 'README.txt', _build_readme_text(loc_label))
            _zip_writestr_fixed(zf, 'summary.json', json.dumps(summary_obj, ensure_ascii=False, indent=2) + '\n')
            for arcname, raw in entries:
                _zip_writestr_fixed(zf, arcname, raw)
        return buf.getvalue()

    zip_path: Path | None = None
    st_final: os.stat_result | None = None

    # Disk write intentionally runs outside the 10s read budget (macOS Desktop TCC prompt may pause briefly)
    if saved_location == 'desktop' and target_dir is not None:
        zip_bytes = _assemble_zip('desktop')
        try:
            zip_path, st_final = _write_exclusive_zip(target_dir, zip_bytes, is_private_dir=False)
        except (OSError, ValueError) as exc:
            saved_location = 'private'
            err_no = getattr(exc, 'errno', None)
            fallback_reason = f'desktop_write_errno_{err_no}' if err_no else 'desktop_write_failed'

    if zip_path is None:
        priv_dir = _ensure_private_diagnostics_dir(h_dir, private_dir_override=private_dir_override)
        zip_bytes = _assemble_zip('private')
        zip_path, st_final = _write_exclusive_zip(priv_dir, zip_bytes, is_private_dir=True)
        _prune_private_diagnostics_dir(priv_dir, keep=MAX_PRIVATE_EXPORTS)

    assert st_final is not None
    if saved_location == 'desktop':
        display_path = f'~/Desktop/{zip_path.name}'
    else:
        rel_parent = 'GoldVMManager-Diagnostics'
        display_path = (
            f'%LOCALAPPDATA%\\{rel_parent}\\{zip_path.name}'
            if pcompat.IS_WINDOWS
            else f'~/Library/Application Support/{rel_parent}/{zip_path.name}'
        )

    export_id = secrets.token_hex(16)
    public_info = {
        'ok': True,
        'export_id': export_id,
        'filename': zip_path.name,
        'saved_location': saved_location,
        'fallback_reason': fallback_reason,
        'display_path': display_path,
        'platform': host_platform,
        'size_bytes': st_final.st_size,
        'entry_count': 2 + len(entries),
        'truncated': budget_exhausted or any(entries_truncated.values()),
        'entries_truncated': entries_truncated,
        'redacted': True,
        'recent_error_count': len(recent_dl_errors),
    }
    internal_record = {
        'export_id': export_id,
        'path': str(zip_path),
        'st_dev': st_final.st_dev,
        'st_ino': st_final.st_ino,
        'st_size': st_final.st_size,
        'created_at': time.monotonic(),
    }
    return public_info, internal_record


def verify_and_reveal_export(record: dict | None) -> bool:
    """Verify recorded (st_dev, st_ino, st_size) identity and reveal file in Finder/Explorer."""
    if not isinstance(record, dict):
        return False
    raw_path = record.get('path')
    if not isinstance(raw_path, str) or not raw_path:
        return False
    p = Path(raw_path)
    if pcompat.is_reparse_or_symlink(p):
        return False
    try:
        st = os.lstat(p)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        return False
    if (st.st_dev, st.st_ino, st.st_size) != (record.get('st_dev'), record.get('st_ino'), record.get('st_size')):
        return False
    return pcompat.reveal_file_in_file_manager(p)
