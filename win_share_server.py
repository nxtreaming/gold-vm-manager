"""Host-side loopback WebDAV share server for Windows QEMU Debian VMs.

Provides zero-driver, zero-admin shared folder mounting inside Debian guests via
`davfs2` over `gvproxy`'s host IP (`192.168.127.254:<ephemeral_port>`), while
keeping host-enforced security guarantees:
- Bound strictly to `127.0.0.1:0` (loopback only).
- Constant-time HTTP Basic Auth against a per-boot 256-bit random token.
- Strict per-share canonical path jail (rejects `..`, symlinks/reparse points,
  and any resolved target outside the configured share root).
- Host-enforced `read_only=True` rejecting all mutating WebDAV/HTTP methods
  (`PUT`, `DELETE`, `MKCOL`, `MOVE`, `COPY`, `PROPPATCH`, `LOCK`, `UNLOCK`)
  with HTTP 403 regardless of guest behavior.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from email.utils import formatdate
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import urllib.parse
import xml.etree.ElementTree as ET

import diagnostics as diag
import platform_compat as pcompat

MAX_UPLOAD_BYTES = 256 * 1024 * 1024
MAX_PROPFIND_ENTRIES = 10000
MAX_PROPFIND_SCAN_FACTOR = 4
DAV_NS = 'DAV:'
_SHARE_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$')
_DANGEROUS_WRITE_NAMES = frozenset({'desktop.ini', 'autorun.inf', 'thumbs.db'})
_DANGEROUS_WRITE_EXTS = frozenset({
    '.lnk', '.url', '.scf', '.library-ms', '.search-ms',
    '.searchconnector-ms', '.settingcontent-ms', '.website',
})
_CLSID_DIR_RE = re.compile(
    r'\.\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}[. ]*\Z'
)


def _is_safe_component(part: str) -> bool:
    return pcompat.is_safe_windows_component(part, reject_gvm_put=True)


def _format_etag(st: os.stat_result) -> str:
    """Deterministic strong ETag using inode/FileId + nanosecond mtime + size."""
    return f'"{st.st_ino:x}-{st.st_mtime_ns:x}-{st.st_size:x}"'


def _etag_list_matches(header_val: str | None, current_etag: str | None, *, strong: bool = False) -> bool:
    """Return True if an If-Match (strong=True) / If-None-Match (strong=False) header matches current_etag."""
    if not header_val:
        return False
    raw = header_val.strip()
    if raw == '*':
        return current_etag is not None
    if current_etag is None:
        return False
    if strong and current_etag.startswith('W/'):
        return False
    for token in raw.split(','):
        t = token.strip()
        if t.startswith('W/'):
            if strong:
                continue
            t = t[2:].strip()
        if t == current_etag:
            return True
    return False


def _is_dangerous_write_name(name: str) -> bool:
    low = name.lower()
    if low in _DANGEROUS_WRITE_NAMES:
        return True
    if _CLSID_DIR_RE.search(name):
        return True
    return any(low.endswith(ext) for ext in _DANGEROUS_WRITE_EXTS)


def _apply_motw(target: Path) -> None:
    """Apply Windows Mark-of-the-Web (ZoneId=3) to guest-written files on NTFS (best-effort)."""
    if not pcompat.IS_WINDOWS:
        return
    try:
        st_before = target.lstat()
    except OSError:
        st_before = None
    try:
        with open(f'{target}:Zone.Identifier', 'wb') as zf:
            zf.write(b'[ZoneTransfer]\r\nZoneId=3\r\n')
        if st_before is not None:
            try:
                os.utime(target, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
            except OSError:
                pass
    except OSError:
        pass


def _safe_rmtree_nofollow(target: Path, root: Path) -> None:
    """Recursively remove a directory tree while refusing any symlink/junction at every level."""
    if pcompat.is_reparse_or_symlink(target):
        raise PermissionError('Refusing to remove symlink or reparse point')
    resolved_root = root.resolve(strict=True)
    resolved_target = target.resolve(strict=True)
    if resolved_target == resolved_root or resolved_root not in resolved_target.parents:
        raise PermissionError('Refusing to remove path outside share root')
    with os.scandir(target) as it:
        entries = list(it)
    for entry in entries:
        child = Path(entry.path)
        if pcompat.is_reparse_or_symlink(child):
            raise PermissionError('Refusing to traverse symlink or reparse point')
        st = child.lstat()
        if stat.S_ISDIR(st.st_mode):
            _safe_rmtree_nofollow(child, root)
        else:
            child.unlink()
    target.rmdir()


@dataclass(frozen=True)
class ShareMountSpec:
    name: str
    root: Path
    read_only: bool


def _resolve_jailed(root: Path, rel_parts: list[str], *, must_exist: bool) -> Path | None:
    """Resolve `rel_parts` strictly inside `root`, refusing symlinks, ADS, reserved names, and escapes."""
    cur = root
    for part in rel_parts:
        if not _is_safe_component(part):
            return None
        nxt = cur / part
        if pcompat.is_reparse_or_symlink(nxt):
            return None
        cur = nxt

    if must_exist and not cur.exists():
        return None
    if pcompat.is_reparse_or_symlink(cur):
        return None
    try:
        resolved_root = root.resolve(strict=True)
        resolved_target = cur.resolve(strict=must_exist)
    except OSError:
        return None
    if resolved_target != resolved_root and resolved_root not in resolved_target.parents:
        return None
    return resolved_target


def _xml_propfind_response(href: str, target: Path) -> ET.Element:
    resp = ET.Element(f'{{{DAV_NS}}}response')
    ET.SubElement(resp, f'{{{DAV_NS}}}href').text = href
    propstat = ET.SubElement(resp, f'{{{DAV_NS}}}propstat')
    prop = ET.SubElement(propstat, f'{{{DAV_NS}}}prop')
    st = target.stat()
    res_type = ET.SubElement(prop, f'{{{DAV_NS}}}resourcetype')
    if stat.S_ISDIR(st.st_mode):
        ET.SubElement(res_type, f'{{{DAV_NS}}}collection')
    else:
        ET.SubElement(prop, f'{{{DAV_NS}}}getcontentlength').text = str(st.st_size)
        ET.SubElement(prop, f'{{{DAV_NS}}}getetag').text = _format_etag(st)
    ET.SubElement(prop, f'{{{DAV_NS}}}getlastmodified').text = formatdate(st.st_mtime, usegmt=True)
    ET.SubElement(propstat, f'{{{DAV_NS}}}status').text = 'HTTP/1.1 200 OK'
    return resp


class _ShareWebDAVServer(ThreadingHTTPServer):
    allow_reuse_address = not pcompat.IS_WINDOWS
    daemon_threads = True

    def __init__(self, shares: list[ShareMountSpec], username: str, password: str) -> None:
        self.shares_by_name: dict[str, ShareMountSpec] = {s.name: s for s in shares}
        expected_raw = f'{username}:{password}'.encode('utf-8')
        self.expected_auth = 'Basic ' + base64.b64encode(expected_raw).decode('ascii')
        super().__init__(('127.0.0.1', 0), _ShareWebDAVHandler)

    def server_bind(self) -> None:
        if pcompat.IS_WINDOWS:
            pcompat.exclusive_socket_options(self.socket)
        super().server_bind()


class _ShareWebDAVHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 30

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_empty(self, status: int, extra_headers: dict[str, str] | None = None) -> None:
        if status >= 400:
            self.close_connection = True
        self.send_response(status)
        self.send_header('Content-Length', '0')
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def _authorized(self) -> bool:
        got = self.headers.get('Authorization', '')
        return hmac.compare_digest(
            got.encode('latin-1', errors='replace'),
            self.server.expected_auth.encode('ascii'),
        )

    def _parse_target(self, raw_path: str | None = None) -> tuple[ShareMountSpec | None, list[str], str]:
        path_str = urllib.parse.urlsplit(raw_path if raw_path is not None else self.path).path
        parts = [urllib.parse.unquote(p) for p in path_str.split('/') if p]
        if not parts:
            return None, [], '/'
        spec = self.server.shares_by_name.get(parts[0])
        if spec is None:
            return None, [], path_str
        return spec, parts[1:], path_str

    def _require_auth(self) -> bool:
        if not self._authorized():
            self._send_empty(401, {'WWW-Authenticate': 'Basic realm="GoldVMShares"'})
            return False
        return True

    def _require_writable(self, spec: ShareMountSpec | None) -> bool:
        if spec is None:
            self._send_empty(404)
            return False
        if spec.read_only:
            self._send_empty(403)
            return False
        return True

    def do_OPTIONS(self) -> None:
        if not self._require_auth():
            return
        spec, _, _ = self._parse_target()
        if spec is not None and spec.read_only:
            allow = 'OPTIONS, GET, HEAD, PROPFIND'
        else:
            allow = 'OPTIONS, GET, HEAD, PROPFIND, PUT, DELETE, MKCOL, MOVE'
        self._send_empty(200, {'DAV': '1', 'Allow': allow})

    def do_PROPFIND(self) -> None:
        if not self._require_auth():
            return
        # Drain optional XML body cleanly.
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            self._send_empty(400)
            return
        if length < 0 or length > 65536:
            self.close_connection = True
            self._send_empty(413)
            return
        if length:
            self.rfile.read(length)

        depth = (self.headers.get('Depth') or '1').strip().lower()
        if depth not in ('0', '1'):
            self._send_empty(403)
            return

        spec, rel_parts, _ = self._parse_target()
        if spec is None:
            self._send_empty(404)
            return
        target = _resolve_jailed(spec.root, rel_parts, must_exist=True)
        if target is None:
            self._send_empty(404)
            return

        ET.register_namespace('D', DAV_NS)
        multistatus = ET.Element(f'{{{DAV_NS}}}multistatus')
        base_href = '/' + '/'.join(urllib.parse.quote(p) for p in [spec.name, *rel_parts])
        if target.is_dir() and not base_href.endswith('/'):
            base_href += '/'
        multistatus.append(_xml_propfind_response(base_href, target))

        if depth == '1' and target.is_dir():
            valid_entries: list[tuple[str, Path, os.stat_result]] = []
            max_scan = MAX_PROPFIND_ENTRIES * MAX_PROPFIND_SCAN_FACTOR
            scanned = 0
            truncated = False
            try:
                with os.scandir(target) as it:
                    for dent in it:
                        scanned += 1
                        if scanned > max_scan:
                            truncated = True
                            break
                        child = Path(dent.path)
                        if pcompat.is_reparse_or_symlink(child):
                            continue
                        try:
                            cst = child.lstat()
                            if stat.S_ISLNK(cst.st_mode):
                                continue
                        except OSError:
                            continue
                        if len(valid_entries) >= MAX_PROPFIND_ENTRIES:
                            truncated = True
                            break
                        valid_entries.append((dent.name, child, cst))
            except OSError:
                valid_entries = []
            if truncated:
                diag.record_download_event(component='win_share_server', stage='warning', error_code='propfind_truncated')
            valid_entries.sort(key=lambda item: (os.path.normcase(item[0]), item[0]))
            for name, child, cst in valid_entries:
                try:
                    child_href = base_href + urllib.parse.quote(name)
                    if stat.S_ISDIR(cst.st_mode):
                        child_href += '/'
                    multistatus.append(_xml_propfind_response(child_href, child))
                except OSError:
                    continue

        xml_body = b'<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(multistatus, encoding='utf-8')
        self._send_bytes(207, 'application/xml; charset=utf-8', xml_body)

    def _check_write_preconditions(self, target: Path) -> bool:
        """Enforce RFC 9110 If-Match (strong) / If-None-Match (weak) on mutating requests (412 on mismatch)."""
        if_match = self.headers.get('If-Match')
        if_none_match = self.headers.get('If-None-Match')
        if not if_match and not if_none_match:
            return True
        cur_etag: str | None = None
        if target.exists() and not target.is_dir():
            try:
                cur_etag = _format_etag(target.stat())
            except OSError:
                cur_etag = None
        if if_match and not _etag_list_matches(if_match, cur_etag, strong=True):
            self._send_empty(412)
            return False
        if if_none_match and _etag_list_matches(if_none_match, cur_etag, strong=False):
            self._send_empty(412)
            return False
        return True

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        if not self._require_auth():
            return
        spec, rel_parts, _ = self._parse_target()
        if spec is None:
            self._send_empty(404)
            return
        target = _resolve_jailed(spec.root, rel_parts, must_exist=True)
        if target is None or not target.is_file():
            self._send_empty(404)
            return
        try:
            with target.open('rb') as fin:
                st = os.fstat(fin.fileno())
                etag = _format_etag(st)
                if _etag_list_matches(self.headers.get('If-None-Match'), etag, strong=False):
                    # RFC 9110 §15.4.5: 304 must not send misleading Content-Length: 0.
                    self.send_response(304)
                    self.send_header('ETag', etag)
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Length', str(st.st_size))
                self.send_header('Last-Modified', formatdate(st.st_mtime, usegmt=True))
                self.send_header('ETag', etag)
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                if self.command != 'HEAD':
                    while True:
                        chunk = fin.read(65536)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
        except OSError:
            self.close_connection = True
            self._send_empty(500)

    def _read_chunked_into(self, fout) -> bool:
        """Read HTTP/1.1 chunked transfer body into `fout`, enforcing MAX_UPLOAD_BYTES."""
        total = 0
        while True:
            size_line = self.rfile.readline(128)
            if not size_line:
                return False
            size_token = size_line.split(b';', 1)[0].strip()
            try:
                chunk_size = int(size_token, 16)
            except ValueError:
                return False
            if chunk_size < 0 or total + chunk_size > MAX_UPLOAD_BYTES:
                return False
            if chunk_size == 0:
                # Consume trailing headers up to blank line.
                while True:
                    trailer = self.rfile.readline(1024)
                    if trailer in (b'', b'\r\n', b'\n'):
                        break
                return True
            remaining = chunk_size
            while remaining > 0:
                buf = self.rfile.read(min(65536, remaining))
                if not buf:
                    return False
                fout.write(buf)
                remaining -= len(buf)
                total += len(buf)
            crlf = self.rfile.read(2)
            if crlf != b'\r\n':
                return False

    def do_PUT(self) -> None:
        if not self._require_auth():
            self.close_connection = True
            return
        spec, rel_parts, _ = self._parse_target()
        if not self._require_writable(spec):
            self.close_connection = True
            return
        assert spec is not None
        if not rel_parts or _is_dangerous_write_name(rel_parts[-1]):
            self.close_connection = True
            self._send_empty(403)
            return
        te = (self.headers.get('Transfer-Encoding') or '').strip().lower()
        is_chunked = te == 'chunked'
        if te and not is_chunked:
            self.close_connection = True
            self._send_empty(501)
            return
        length = 0
        if not is_chunked:
            try:
                length = int(self.headers.get('Content-Length', '0'))
            except ValueError:
                self.close_connection = True
                self._send_empty(400)
                return
            if length < 0 or length > MAX_UPLOAD_BYTES:
                self.close_connection = True
                self._send_empty(413)
                return
        parent = _resolve_jailed(spec.root, rel_parts[:-1], must_exist=True)
        if parent is None or not parent.is_dir():
            self.close_connection = True
            self._send_empty(409)
            return
        target = _resolve_jailed(spec.root, rel_parts, must_exist=False)
        if target is None or target.is_dir():
            self.close_connection = True
            self._send_empty(403)
            return
        if not self._check_write_preconditions(target):
            self.close_connection = True
            return
        existed = target.exists()
        tmp_path = parent / f'.gvm-put-{secrets.token_hex(8)}.tmp'
        try:
            with tmp_path.open('wb') as fout:
                if is_chunked:
                    if not self._read_chunked_into(fout):
                        self._send_empty(400)
                        return
                else:
                    remaining = length
                    while remaining > 0:
                        chunk = self.rfile.read(min(65536, remaining))
                        if not chunk:
                            self._send_empty(400)
                            return
                        fout.write(chunk)
                        remaining -= len(chunk)
                fout.flush()
                os.fsync(fout.fileno())
            if pcompat.is_reparse_or_symlink(target):
                self._send_empty(403)
                return
            pcompat.safe_replace(tmp_path, target)
            _apply_motw(target)
            extra = {}
            try:
                extra['ETag'] = _format_etag(target.stat())
            except OSError:
                pass
            self._send_empty(204 if existed else 201, extra or None)
        except OSError:
            self._send_empty(500)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def do_MKCOL(self) -> None:
        if not self._require_auth():
            return
        spec, rel_parts, _ = self._parse_target()
        if not self._require_writable(spec):
            return
        assert spec is not None
        if not rel_parts:
            self._send_empty(405)
            return
        if _is_dangerous_write_name(rel_parts[-1]):
            self._send_empty(403)
            return
        parent = _resolve_jailed(spec.root, rel_parts[:-1], must_exist=True)
        if parent is None or not parent.is_dir():
            self._send_empty(409)
            return
        target = _resolve_jailed(spec.root, rel_parts, must_exist=False)
        if target is None or target.exists():
            self._send_empty(405)
            return
        try:
            target.mkdir()
            self._send_empty(201)
        except OSError:
            self._send_empty(500)

    def do_DELETE(self) -> None:
        if not self._require_auth():
            return
        spec, rel_parts, _ = self._parse_target()
        if not self._require_writable(spec):
            return
        assert spec is not None
        if not rel_parts:
            self._send_empty(403)
            return
        target = _resolve_jailed(spec.root, rel_parts, must_exist=True)
        if target is None:
            self._send_empty(404)
            return
        if not self._check_write_preconditions(target):
            return
        try:
            if pcompat.is_reparse_or_symlink(target):
                self._send_empty(403)
                return
            st = target.lstat()
            if stat.S_ISDIR(st.st_mode):
                _safe_rmtree_nofollow(target, spec.root)
            else:
                target.unlink()
            self._send_empty(204)
        except PermissionError:
            self._send_empty(403)
        except OSError:
            self._send_empty(500)

    def do_MOVE(self) -> None:
        if not self._require_auth():
            return
        spec, rel_parts, _ = self._parse_target()
        if not self._require_writable(spec):
            return
        assert spec is not None
        dest_hdr = self.headers.get('Destination', '')
        if not dest_hdr or not rel_parts:
            self._send_empty(400)
            return
        dest_parsed = urllib.parse.urlsplit(dest_hdr)
        if dest_parsed.scheme:
            if dest_parsed.scheme != 'http' or dest_parsed.hostname not in ('127.0.0.1', '192.168.127.254'):
                self._send_empty(403)
                return
        dest_spec, dest_rel, _ = self._parse_target(dest_hdr)
        if dest_spec is None or dest_spec.name != spec.name or not dest_rel or _is_dangerous_write_name(dest_rel[-1]):
            self._send_empty(403)
            return
        src = _resolve_jailed(spec.root, rel_parts, must_exist=True)
        dst_parent = _resolve_jailed(spec.root, dest_rel[:-1], must_exist=True)
        dst = _resolve_jailed(spec.root, dest_rel, must_exist=False)
        if src is None or dst_parent is None or not dst_parent.is_dir() or dst is None:
            self._send_empty(404)
            return
        if src == dst or src in dst.parents:
            self._send_empty(409)
            return
        overwrite = (self.headers.get('Overwrite') or 'T').strip().upper()
        if overwrite == 'F' and dst.exists():
            self._send_empty(412)
            return
        if pcompat.is_reparse_or_symlink(src) or pcompat.is_reparse_or_symlink(dst):
            self._send_empty(403)
            return
        # RFC 4918/9110: preconditions apply to Request-URI (src).
        if not self._check_write_preconditions(src):
            return
        try:
            pcompat.safe_replace(src, dst)
            try:
                if not pcompat.is_reparse_or_symlink(dst) and dst.is_file():
                    _apply_motw(dst)
            except OSError:
                pass
            self._send_empty(204)
        except OSError:
            self._send_empty(500)

    def do_LOCK(self) -> None:
        if not self._require_auth():
            return
        spec, _, _ = self._parse_target()
        if not self._require_writable(spec):
            return
        self._send_empty(405)

    def do_UNLOCK(self) -> None:
        if not self._require_auth():
            return
        spec, _, _ = self._parse_target()
        if not self._require_writable(spec):
            return
        self._send_empty(405)

    def do_PROPPATCH(self) -> None:
        if not self._require_auth():
            return
        spec, _, _ = self._parse_target()
        if not self._require_writable(spec):
            return
        self._send_empty(403)

    def do_COPY(self) -> None:
        if not self._require_auth():
            return
        self._send_empty(403)


class LoopbackShareServer:
    """Lifecycle wrapper running `_ShareWebDAVServer` on a daemon thread."""

    def __init__(self, shares: list[dict]) -> None:
        specs: list[ShareMountSpec] = []
        seen_names: set[str] = set()
        for item in shares:
            name = str(item['name'])
            if not _SHARE_NAME_RE.fullmatch(name) or name.lower() in seen_names:
                raise ValueError(f'Invalid or duplicate share name: {name!r}')
            seen_names.add(name.lower())
            raw_root = Path(item['path'])
            if pcompat.is_reparse_or_symlink(raw_root):
                raise ValueError(f'Unsafe share root (symlink/reparse): {raw_root}')
            for ancestor in raw_root.parents:
                if pcompat.is_reparse_or_symlink(ancestor):
                    raise ValueError(f'Unsafe share root ancestor (symlink/reparse): {ancestor}')
            root = raw_root.resolve(strict=True)
            if pcompat.is_reparse_or_symlink(root) or not root.is_dir():
                raise ValueError(f'Unsafe share root: {root}')
            specs.append(ShareMountSpec(
                name=name,
                root=root,
                read_only=bool(item.get('read_only', True)),
            ))
        self.username = 'goldshare'
        self.password = secrets.token_hex(32)
        self._httpd = _ShareWebDAVServer(specs, self.username, self.password)
        self.port: int = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
