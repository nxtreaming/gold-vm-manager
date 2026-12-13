"""Private tickets for explicit VPN submissions; never discovers host VPN profiles.

Only opaque IDs and fixed summaries are public. Unclaimed tickets expire;
claimed tickets can only be retrieved for the job that claimed them. A ticket
can also be issued again for a configuration kept with one of the manager's
own VMs (store_saved); that is still the person's explicit choice.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Optional
import time
import unicodedata
import uuid

import platform_compat as pcompat
if not pcompat.IS_WINDOWS:
    import fcntl
from vpn_config import (MAX_INPUT_BYTES, SUPPORTED_TYPES, VPNConfigurationError,
                        _CHAIN_PLAINTEXT_HOP_WARNING, _CHAIN_WARNING, _hostname,
                        _INSECURE_TLS_WARNING, _NAME_WARNING, _PIN_WARNING, _POLICY_WARNING,
                        _public_ipv4, _WARNINGS, inspect_submission as _inspect_config,
                        parse_submission)

MAX_AGE_SECONDS = 3600
MAX_CONFIG_BYTES = MAX_INPUT_BYTES
# Space beyond the parser's input limit for generated policy, fence and metadata.
_MAX_RECORD_BYTES = MAX_CONFIG_BYTES + 16 * 1024
_MAX_YAML_PATH_BYTES = 4096
_ID = re.compile(r'[0-9a-f]{32}\Z')
_HEX256 = re.compile(r'[0-9a-f]{64}\Z')
_DIR_FLAGS = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0)
_VERSION = 2
_CONSENT = 'explicit_user_submission'
_RECORD_KEYS = {'version', 'configuration_id', 'created_unix', 'consent',
                'private_config', 'endpoints', 'summary', 'digest', 'bound_job', 'record_digest'}
_SUMMARY_KEYS = {'node_count', 'endpoint_count', 'protocols', 'warnings', 'normalization_required'}
_SAFE_WARNINGS = frozenset((
    *_WARNINGS.values(), _NAME_WARNING, _PIN_WARNING, _POLICY_WARNING,
    _CHAIN_WARNING, _CHAIN_PLAINTEXT_HOP_WARNING, _INSECURE_TLS_WARNING,
))
_DEFAULT_RESOLVER = object()

_INVALID_RECORD = '网络配置记录无效；请重新校验上传'
_INTEGRITY = '网络配置完整性不匹配；请重新校验上传'
_UNSAFE_DIR = 'VPN 存储目录必须为当前用户的私有目录'
_UNSAFE_FILE = 'VPN 存储文件的身份、权限或大小无效'
_MISSING = '未找到网络配置；请重新校验上传'
_IO_ERROR = '无法访问私有网络配置存储'
_TIME = '网络配置时间无效'
_EXPIRY = '网络配置确认已过期，请重新校验上传'
_BINDING = '网络配置已用于另一任务，请重新确认上传'
_DNS_ERROR = 'VPN 服务器 DNS 查询失败；未连接任何节点'
_COLLISION = '网络配置编号冲突；未覆盖原文件'
_YAML_PATH = '请指定规范的本地 YAML 绝对路径（.yaml 或 .yml）'
_UNSAFE_YAML = '无法安全读取指定的 YAML 文件；请检查文件类型、身份、权限、大小和编码'

_RESOLVE = r'''
import json,socket,sys
try:
 host=json.loads(sys.stdin.read(1024))
 answers=sorted({row[4][0] for row in socket.getaddrinfo(host+'.',None,socket.AF_INET,socket.SOCK_STREAM)})
 if not answers or len(answers)>16:raise ValueError()
 sys.stdout.write(json.dumps(answers))
except BaseException:
 sys.exit(2)
'''


class VPNStoreError(ValueError):
    """Errors suitable for display: messages never include inputs or paths."""

    def __init__(self, message: str, *, code: str = 'vpn_validation_failed', details: dict | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


_MESSAGE_DEFAULT_CODES = {
    _YAML_PATH: 'yaml_path_invalid',
    _UNSAFE_YAML: 'yaml_file_unsafe',
    _DNS_ERROR: 'dns_failed',
    _IO_ERROR: 'store_io_failed',
}


def _need(value, message, *, code=None):
    if not value:
        resolved_code = code or _MESSAGE_DEFAULT_CODES.get(message, 'vpn_validation_failed')
        raise VPNStoreError(message, code=resolved_code) from None


@contextmanager
def _private_io():
    try:
        yield
    except (VPNStoreError, VPNConfigurationError):
        raise
    except FileNotFoundError:
        raise VPNStoreError(_MISSING, code='store_io_failed') from None
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        raise VPNStoreError(_IO_ERROR, code='store_io_failed') from None


def resolve_public_hostname(host):
    """Opt-in DNS only; query a fully qualified hostname in a bounded helper."""
    _need(_hostname(host), 'VPN 服务器域名无效', code='dns_failed')
    try:
        if pcompat.IS_WINDOWS:
            result = subprocess.run(
                [sys.executable, '-I', '-B', '-c', _RESOLVE],
                input=json.dumps(host.lower()).encode('ascii'), stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=12,
                env=pcompat.clean_subprocess_env(),
                **pcompat.popen_hidden_kwargs(),
            )
        else:
            result = subprocess.run(
                ['/usr/bin/python3', '-I', '-B', '-c', _RESOLVE],
                input=json.dumps(host.lower()).encode('ascii'), stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=12, cwd='/',
                env={'PATH': '/usr/bin:/bin', 'PYTHONNOUSERSITE': '1', 'PYTHONDONTWRITEBYTECODE': '1'},
            )
        _need(result.returncode == 0 and len(result.stdout) <= 4096, _DNS_ERROR, code='dns_failed')
        answers = json.loads(result.stdout)
        _need(type(answers) is list and 1 <= len(answers) <= 16, _DNS_ERROR, code='dns_failed')
        return tuple(_public_ipv4(answer) for answer in answers)
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        raise VPNStoreError(_DNS_ERROR, code='dns_failed') from None


@dataclass(frozen=True, repr=False)
class StoredVPN:
    configuration_id: str
    private_config: dict = field(repr=False)
    endpoints: tuple[tuple[str, str, int], ...] = field(repr=False)
    summary: dict
    digest: str = field(repr=False)
    bound_job: Optional[str] = None

    def __repr__(self):
        return 'StoredVPN(<private configuration>)'


def _opaque_id(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _ticket_name(configuration_id):
    _need(_opaque_id(configuration_id), '网络配置编号无效')
    return configuration_id + '.json'


def _job_id(job_id):
    _need(_opaque_id(job_id), '创建任务编号无效')


def _timestamp(value):
    # Excludes booleans, nonfinite numbers and integers outside exact JSON range.
    _need(type(value) in (int, float) and 0 <= value <= (1 << 53) - 1, _TIME)
    return value


def _clock(now):
    return _timestamp(time.time() if now is None else now)


def _private_directory(info):
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
          and stat.S_IMODE(info.st_mode) == 0o700, _UNSAFE_DIR)


def _private_file(info):
    _need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
          and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
          and 0 <= info.st_size <= _MAX_RECORD_BYTES, _UNSAFE_FILE)


def _inode(info):
    return info.st_dev, info.st_ino


def _snapshot(info):
    return (_inode(info), info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _open_root(state, *, create=False):
    # Pin the directory chain using openat, not a check-then-follow path lookup.
    fd = os.open('/', _DIR_FLAGS)
    try:
        for component in state.parts[1:]:
            child = os.open(component, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        _private_directory(os.fstat(fd))
        if create:
            try:
                os.mkdir('vpn-inputs', 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            else:
                os.fsync(fd)
        root = os.open('vpn-inputs', _DIR_FLAGS, dir_fd=fd)
        try:
            _private_directory(os.fstat(root))
        except BaseException:
            os.close(root)
            raise
        return root
    finally:
        os.close(fd)


def _same_root(state, fd):
    if pcompat.IS_WINDOWS:
        return
    current = _open_root(state)
    try:
        _need(_inode(os.fstat(current)) == _inode(os.fstat(fd)), _UNSAFE_DIR)
    finally:
        os.close(current)


@contextmanager
def _locked_root(state_dir, *, create=False, exclusive=False):
    state = Path(state_dir)
    if pcompat.IS_WINDOWS:
        _need(state.is_absolute() and state.name and '..' not in state.parts and not str(state).startswith('\\\\'), _UNSAFE_DIR)
        for parent in reversed((state,) + tuple(state.parents)):
            _need(not pcompat.is_reparse_or_symlink(parent), _UNSAFE_DIR)
        root = state / 'vpn-inputs'
        if create:
            state.mkdir(parents=True, exist_ok=True)
            pcompat.harden_private_path(state, is_dir=True)
            root.mkdir(parents=True, exist_ok=True)
            pcompat.harden_private_path(root, is_dir=True)
        else:
            _need(root.is_dir() and not pcompat.is_reparse_or_symlink(root), _MISSING)
        _need(pcompat.verify_windows_owner(state, is_dir=True)
              and pcompat.verify_windows_owner(root, is_dir=True), _UNSAFE_DIR)
        with pcompat.file_lock(root / '.store.lock', blocking=True):
            yield state, root
        return
    _need(state.anchor == '/' and state.name and '..' not in state.parts, _UNSAFE_DIR)
    fd = _open_root(state, create=create)
    try:
        # Lock the store itself: no writable lock pathname or second lock inode.
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        _same_root(state, fd)
        yield state, fd
    finally:
        os.close(fd)


def _json_bytes(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False,
                      sort_keys=True, separators=(',', ':')).encode('utf-8')


def _digest(config, endpoints):
    return hashlib.sha256(_json_bytes({'config': config, 'endpoints': endpoints})).hexdigest()


def _record_digest(record):
    # A corruption check, not authentication against another same-UID writer.
    return hashlib.sha256(_json_bytes({k: v for k, v in record.items() if k != 'record_digest'})).hexdigest()


def _strict_pairs(items):
    value = {}
    for key, child in items:
        _need(key not in value, _INVALID_RECORD)
        value[key] = child
    return value


def _parse_int(value):
    _need(len(value) <= 20, _INVALID_RECORD)
    return int(value)


def _parse_float(value):
    _need(len(value) <= 64, _INVALID_RECORD)
    result = float(value)
    _need(math.isfinite(result), _INVALID_RECORD)
    return result


def _invalid_constant(_):
    raise VPNStoreError(_INVALID_RECORD) from None


def _entry(fd, name):
    return os.stat(name, dir_fd=fd, follow_symlinks=False)


def _yaml_path_parts(path):
    _need(type(path) is str and path.startswith('/') and len(path) <= _MAX_YAML_PATH_BYTES, _YAML_PATH)
    _need(not any(unicodedata.category(c) in {'Cc', 'Cf', 'Cs', 'Zl', 'Zp'} for c in path)
          and len(path.encode('utf-8')) <= _MAX_YAML_PATH_BYTES, _YAML_PATH)
    # Split without normalization: duplicate or trailing slashes and dot
    # components must not silently change the user's specified path.
    parts = path[1:].split('/')
    _need(all(part not in {'', '.', '..'} for part in parts)
          and Path(parts[-1]).suffix.lower() in {'.yaml', '.yml'}, _YAML_PATH)
    return parts


@contextmanager
def _yaml_parent(parts):
    fd = os.open('/', _DIR_FLAGS)
    try:
        ancestry = [_inode(os.fstat(fd))]
        for component in parts[:-1]:
            child = os.open(component, _DIR_FLAGS, dir_fd=fd)
            previous, fd = fd, child
            os.close(previous)
            ancestry.append(_inode(os.fstat(fd)))
        yield fd, ancestry
    finally:
        os.close(fd)


def _same_yaml_path(parts, ancestry, expected):
    with _yaml_parent(parts) as (parent, current_ancestry):
        _need(current_ancestry == ancestry and _snapshot(_entry(parent, parts[-1])) == expected,
              _UNSAFE_YAML)


def _read_yaml_path_windows_with_meta(path):
    _need(type(path) is str and len(path) <= _MAX_YAML_PATH_BYTES, _YAML_PATH, code='yaml_path_invalid')
    _need(not any(unicodedata.category(c) in {'Cc', 'Cf', 'Cs', 'Zl', 'Zp'} for c in path)
          and len(path.encode('utf-8')) <= _MAX_YAML_PATH_BYTES, _YAML_PATH, code='yaml_path_invalid')
    _need(not path.startswith('\\\\') and not path.startswith('//')
          and len(path) >= 4 and path[0].isalpha() and path[1] == ':' and path[2] in ('\\', '/'), _YAML_PATH, code='yaml_path_invalid')
    # Reject Alternate Data Streams (':' beyond drive letter) and trailing dot/space components.
    _need(':' not in path[2:], _UNSAFE_YAML, code='yaml_file_unsafe')
    p = Path(path)
    _need('..' not in p.parts and not pcompat.has_windows_short_name(p)
          and not any(part.endswith(('.', ' ')) for part in p.parts[1:])
          and p.suffix.lower() in {'.yaml', '.yml'}, _YAML_PATH, code='yaml_path_invalid')
    try:
        for parent in reversed((p,) + tuple(p.parents)):
            _need(not pcompat.is_reparse_or_symlink(parent), _UNSAFE_YAML, code='yaml_file_unsafe')
        resolved = p.resolve(strict=True)
        _need(os.path.normcase(str(resolved)) == os.path.normcase(str(p)), _UNSAFE_YAML, code='yaml_file_unsafe')
        fd = pcompat.open_nofollow(resolved, os.O_RDONLY)
        try:
            st = os.fstat(fd)
            _need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 <= st.st_size <= MAX_INPUT_BYTES, _UNSAFE_YAML, code='yaml_file_unsafe')
            before_id = pcompat.windows_file_identity(fd)
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                raw = stream.read(MAX_INPUT_BYTES + 1)
            _need(len(raw) == st.st_size and len(raw) <= MAX_INPUT_BYTES, _UNSAFE_YAML, code='yaml_file_unsafe')
            # Re-open path without following reparse points and confirm identical (volume, file_index).
            fd2 = pcompat.open_nofollow(resolved, os.O_RDONLY)
            try:
                after_id = pcompat.windows_file_identity(fd2)
            finally:
                os.close(fd2)
            _need(before_id is not None and before_id == after_id, _UNSAFE_YAML, code='yaml_file_unsafe')
            file_meta = {
                'volume_serial': int(before_id[0]),
                'file_index': int(before_id[1]),
                'st_size': int(st.st_size),
                'st_mtime_ns': int(st.st_mtime_ns),
                'content_sha256': hashlib.sha256(raw).hexdigest(),
            }
        finally:
            os.close(fd)
        return raw.decode('utf-8'), file_meta
    except VPNStoreError:
        raise
    except (OSError, UnicodeError, ValueError):
        raise VPNStoreError(_UNSAFE_YAML, code='yaml_file_unsafe') from None


def _read_yaml_path_with_meta(path):
    if pcompat.IS_WINDOWS:
        return _read_yaml_path_windows_with_meta(path)
    parts = _yaml_path_parts(path)
    name = parts[-1]
    try:
        with _yaml_parent(parts) as (parent, ancestry):
            initial = _entry(parent, name)
            _need(stat.S_ISREG(initial.st_mode) and initial.st_uid == os.getuid()
                  and initial.st_nlink == 1 and not initial.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                  and 0 <= initial.st_size <= MAX_INPUT_BYTES, _UNSAFE_YAML, code='yaml_file_unsafe')
            expected = _snapshot(initial)
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            try:
                f_st = os.fstat(fd)
                _need(_snapshot(f_st) == expected, _UNSAFE_YAML, code='yaml_file_unsafe')
                # Rewalk from / to detect a renamed or replaced ancestor; the
                # pinned parent alone could still refer to the old path.
                _same_yaml_path(parts, ancestry, expected)
                raw = os.pread(fd, initial.st_size, 0)
                f_st_after = os.fstat(fd)
                _need(len(raw) == initial.st_size and _snapshot(f_st_after) == expected, _UNSAFE_YAML, code='yaml_file_unsafe')
                _same_yaml_path(parts, ancestry, expected)
                file_meta = {
                    'st_dev': int(f_st_after.st_dev),
                    'st_ino': int(f_st_after.st_ino),
                    'st_size': int(f_st_after.st_size),
                    'st_mtime_ns': int(f_st_after.st_mtime_ns),
                    'content_sha256': hashlib.sha256(raw).hexdigest(),
                }
            finally:
                os.close(fd)
        return raw.decode('utf-8'), file_meta
    except (OSError, UnicodeError):
        raise VPNStoreError(_UNSAFE_YAML, code='yaml_file_unsafe') from None


def _read_yaml_path(path):
    text, _meta = _read_yaml_path_with_meta(path)
    return text


def _read_record(fd, name):
    if pcompat.IS_WINDOWS:
        target = Path(fd) / name
        _need(not pcompat.is_reparse_or_symlink(target), _UNSAFE_FILE)
        _need(pcompat.verify_windows_owner(target, is_dir=False), _UNSAFE_FILE)
        rfd = pcompat.open_nofollow(target, os.O_RDONLY)
        try:
            initial = os.fstat(rfd)
            win_id = pcompat.windows_file_identity(rfd)
            _need(win_id is not None and stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1
                  and 0 <= initial.st_size <= _MAX_RECORD_BYTES, _UNSAFE_FILE)
            with os.fdopen(rfd, 'rb', closefd=False) as stream:
                raw = stream.read(_MAX_RECORD_BYTES + 1)
            _need(len(raw) == initial.st_size and pcompat.windows_file_identity(rfd) == win_id, _UNSAFE_FILE)
        finally:
            os.close(rfd)
        try:
            record = json.loads(raw.decode('utf-8'), object_pairs_hook=_strict_pairs,
                                parse_int=_parse_int, parse_float=_parse_float, parse_constant=_invalid_constant)
        except (ValueError, RecursionError):
            raise VPNStoreError(_INVALID_RECORD) from None
        return record, (initial, win_id)
    initial = _entry(fd, name)
    _private_file(initial)
    current = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        _need(_snapshot(os.fstat(current)) == _snapshot(initial), _UNSAFE_FILE)
        raw = os.pread(current, _MAX_RECORD_BYTES + 1, 0)
        _need(len(raw) == initial.st_size and _snapshot(os.fstat(current)) == _snapshot(initial)
              and _snapshot(_entry(fd, name)) == _snapshot(initial), _UNSAFE_FILE)
    finally:
        os.close(current)
    try:
        record = json.loads(raw.decode('utf-8'), object_pairs_hook=_strict_pairs,
                            parse_int=_parse_int, parse_float=_parse_float, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        raise VPNStoreError(_INVALID_RECORD) from None
    return record, initial


def _check_digest(value, expected):
    _need(type(value) is str and _HEX256.fullmatch(value) and hmac.compare_digest(value, expected), _INTEGRITY)


def _check_summary(summary, normalized):
    _need(type(summary) is dict and set(summary) == _SUMMARY_KEYS, _INVALID_RECORD)
    for key in ('node_count', 'endpoint_count'):
        _need(type(summary[key]) is int and summary[key] == normalized[key], _INVALID_RECORD)
    protocols = summary['protocols']
    _need(type(protocols) is list and protocols == normalized['protocols']
          and all(type(p) is str and p in SUPPORTED_TYPES for p in protocols), _INVALID_RECORD)
    warnings = summary['warnings']
    _need(type(warnings) is list and len(warnings) <= len(_SAFE_WARNINGS)
          and all(type(w) is str and w in _SAFE_WARNINGS for w in warnings)
          and warnings == sorted(set(warnings)), _INVALID_RECORD)
    _need(summary['normalization_required'] is bool(warnings), _INVALID_RECORD)
    # PLAN_009 consistency check (both directions): the summary carries the
    # disabled-certificate-verification warning exactly when replaying the
    # pinned nodes produces it. Like _record_digest, this catches corruption or
    # a mismatched record; it is not authentication against a same-UID writer.
    _need((_INSECURE_TLS_WARNING in warnings) is (_INSECURE_TLS_WARNING in normalized['warnings']),
          _INVALID_RECORD)


def insecure_tls_required(stored):
    """True when this ticket disables TLS certificate verification for any node.

    Callers must then require the separate acknowledge_insecure_tls consent.
    Reads the replay-checked summary and, as defense in depth, the nodes.
    """
    summary = getattr(stored, 'summary', None)
    config = getattr(stored, 'private_config', None)
    proxies = config.get('proxies') if type(config) is dict else None
    return bool((type(summary) is dict and _INSECURE_TLS_WARNING in (summary.get('warnings') or ()))
                or (type(proxies) is list and any(type(node) is dict and node.get('skip-cert-verify') is True
                                                  for node in proxies)))


def _check_policy(config, endpoints):
    _need(type(config) is dict and type(endpoints) in (list, tuple), _INVALID_RECORD)
    # Reparse pinned nodes without DNS. Compare exact JSON (bool != int) so a
    # changed record cannot alter guest policy or widen the endpoint set.
    normalized = parse_submission({'input_mode': 'fields', 'nodes': config.get('proxies')})
    _need(_json_bytes(config) == _json_bytes(normalized.private_config)
          and _json_bytes(endpoints) == _json_bytes(normalized.endpoints), _INVALID_RECORD)
    return normalized


def _decode_ticket(record, configuration_id, now):
    _need(type(record) is dict and set(record) == _RECORD_KEYS, _INVALID_RECORD)
    _need(type(record['version']) is int and record['version'] == _VERSION
          and record['configuration_id'] == configuration_id and record['consent'] == _CONSENT,
          _INVALID_RECORD)
    bound = record['bound_job']
    _need(bound is None or _opaque_id(bound), _INVALID_RECORD)
    age = _clock(now) - _timestamp(record['created_unix'])
    _need(age >= 0, _TIME)
    _check_digest(record['record_digest'], _record_digest(record))
    if bound is None:
        _need(age <= MAX_AGE_SECONDS, _EXPIRY)
    config, endpoints = record['private_config'], record['endpoints']
    _check_digest(record['digest'], _digest(config, endpoints))
    try:
        normalized = _check_policy(config, endpoints)
    except VPNConfigurationError:
        raise VPNStoreError(_INVALID_RECORD) from None
    _check_summary(record['summary'], normalized.summary)
    return StoredVPN(configuration_id, config, normalized.endpoints, record['summary'], record['digest'], bound)


def _publish_record(state, fd, name, record, *, previous=None):
    record['record_digest'] = _record_digest(record)
    raw = _json_bytes(record) + b'\n'
    _need(len(raw) <= _MAX_RECORD_BYTES, '网络配置过大')
    if pcompat.IS_WINDOWS:
        root = Path(fd)
        target = root / name
        _need(not pcompat.is_reparse_or_symlink(target), _UNSAFE_FILE)
        tmp = root / ('.ticket-' + uuid.uuid4().hex + '.tmp')
        stage = pcompat.open_nofollow(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(stage, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            pcompat.harden_private_path(tmp, is_dir=False)
            if previous is None:
                try:
                    os.link(str(tmp), str(target))
                except FileExistsError:
                    raise VPNStoreError(_COLLISION) from None
                try:
                    tmp.unlink()
                except OSError:
                    pass
            else:
                pcompat.safe_replace(tmp, target)
            pcompat.harden_private_path(target, is_dir=False)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return
    temp_id = uuid.uuid4().hex
    _need(_opaque_id(temp_id), _UNSAFE_FILE)
    temporary = '.ticket-' + temp_id + '.tmp'
    stage = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    try:
        identity = _inode(os.fstat(stage))
        links = 1
        try:
            os.fchmod(stage, 0o600)
            _private_file(os.fstat(stage))
            with os.fdopen(stage, 'wb', closefd=False) as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stage)
            _same_root(state, fd)
            staged = _entry(fd, temporary)
            _private_file(staged)
            _need(_snapshot(staged) == _snapshot(os.fstat(stage)), _UNSAFE_FILE)
            if previous is None:
                # Exclusive publication: unlike replace, this cannot clobber a
                # collision, including a dangling symlink at the final name.
                try:
                    os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                except FileExistsError:
                    raise VPNStoreError(_COLLISION) from None
                links = 2
            else:
                _need(_snapshot(_entry(fd, name)) == _snapshot(previous), _UNSAFE_FILE)
                os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
                links = 0  # Renamed, so there is no temporary entry to remove.
        finally:
            if links:
                # Resolve the directory and verify the exact owned temp inode
                # again just before unlink. Never delete a ticket or unknown file.
                _same_root(state, fd)
                entry = _entry(fd, temporary)
                _need(stat.S_ISREG(entry.st_mode) and entry.st_uid == os.getuid()
                      and _inode(entry) == identity and entry.st_nlink == links, _UNSAFE_FILE)
                os.unlink(temporary, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(stage)


def inspect_submission(state_dir, payload, *, selected_indices=None):
    """Inspect yaml_path / yaml / fields without resolving DNS or mutating private storage."""
    if type(payload) is dict and type(payload.get('input_mode')) is str and payload['input_mode'] == 'yaml_path':
        _need(set(payload) == {'input_mode', 'path'}, _YAML_PATH, code='yaml_path_invalid')
        yaml_text, file_meta = _read_yaml_path_with_meta(payload['path'])
        report = _inspect_config({'input_mode': 'yaml', 'yaml_text': yaml_text}, resolver=None, selected_indices=selected_indices)
        return report, file_meta
    report = _inspect_config(payload, resolver=None, selected_indices=selected_indices)
    return report, None


def store_submission(
    state_dir,
    payload,
    *,
    allow_resolve=False,
    resolver=_DEFAULT_RESOLVER,
    now=None,
    selected_indices=None,
    expected_file_meta=None,
):
    """Store only after authenticated user submission; no DNS unless opted in."""
    _need(type(allow_resolve) is bool, '域名解析确认无效')
    if now is not None:
        _timestamp(now)
    selected = (resolve_public_hostname if resolver is _DEFAULT_RESOLVER else resolver) if allow_resolve else None
    _need(selected is None or callable(selected), '域名解析器无效')
    if type(payload) is dict and type(payload.get('input_mode')) is str and payload['input_mode'] == 'yaml_path':
        _need(set(payload) == {'input_mode', 'path'}, _YAML_PATH, code='yaml_path_invalid')
        yaml_text, actual_meta = _read_yaml_path_with_meta(payload['path'])
        if expected_file_meta is not None and actual_meta != expected_file_meta:
            raise VPNStoreError('指定的 YAML 文件自上次检查后已发生变化，请重新检查', code='yaml_file_changed')
        payload = {'input_mode': 'yaml', 'yaml_text': yaml_text}
    elif expected_file_meta is not None:
        raise VPNStoreError('检查令牌与提交模式不匹配', code='yaml_file_changed')
    # The parser applies structural and byte limits before DNS or storage.
    parsed = parse_submission(payload, resolver=selected, selected_indices=selected_indices)
    with _private_io():
        # Generated defaults can grow near-limit input. Replay the same check
        # that the offline seed and runtime validators apply before publishing.
        normalized = _check_policy(parsed.private_config, parsed.endpoints)
        _check_summary(parsed.summary, normalized.summary)
    return _issue(state_dir, parsed.private_config, parsed.endpoints, parsed.summary, now)


def store_saved(state_dir, private_config, endpoints, *, now=None):
    """Issue a ticket for a configuration this manager validated earlier and kept with one of its own VMs.

    The person asks for it by VM name; the caller reads it from that VM's
    private environment. Nothing is read from the host here and no name is
    resolved. It is accepted only if reparsing it without DNS changes nothing,
    so the ticket carries exactly the nodes and endpoints already in use. With
    nothing replaced, warnings (including chain and plaintext-hop notices
    previously acknowledged when the source VM was configured) are intentionally
    cleared so there is no redundant normalization consent prompt. The one
    exception (PLAN_009) is the disabled-certificate-verification warning: it is
    kept, so normalization_required stays true and the new VM needs both the
    normalization and the separate insecure-TLS consent again.
    """
    if now is not None:
        _timestamp(now)
    with _private_io():
        normalized = _check_policy(private_config, endpoints)
        kept = [w for w in normalized.summary['warnings'] if w == _INSECURE_TLS_WARNING]
        summary = dict(normalized.summary, warnings=kept, normalization_required=bool(kept))
        _check_summary(summary, normalized.summary)
    return _issue(state_dir, normalized.private_config, normalized.endpoints, summary, now)


def _unlink_verified(state, fd, name, expected_info):
    _same_root(state, fd)
    if pcompat.IS_WINDOWS:
        target = Path(fd) / name
        _need(not pcompat.is_reparse_or_symlink(target), _UNSAFE_FILE)
        _need(pcompat.verify_windows_owner(target, is_dir=False), _UNSAFE_FILE)
        exp_stat, exp_win_id = expected_info
        cfd = pcompat.open_nofollow(target, os.O_RDONLY)
        try:
            cur_stat = os.fstat(cfd)
            cur_win_id = pcompat.windows_file_identity(cfd)
            _need(cur_win_id is not None and cur_win_id == exp_win_id, _UNSAFE_FILE)
            _need(stat.S_ISREG(cur_stat.st_mode) and cur_stat.st_nlink == 1
                  and 0 <= cur_stat.st_size <= _MAX_RECORD_BYTES, _UNSAFE_FILE)
            _need(cur_stat.st_size == exp_stat.st_size and cur_stat.st_mtime_ns == exp_stat.st_mtime_ns, _UNSAFE_FILE)
        finally:
            os.close(cfd)
        target.unlink()
        return
    entry = _entry(fd, name)
    _private_file(entry)
    _need(_snapshot(entry) == _snapshot(expected_info), _UNSAFE_FILE)
    os.unlink(name, dir_fd=fd)


def _purge_locked(state, fd, *, expired_unbound=True, target_bindings=frozenset(), now_ts=None):
    if now_ts is None:
        now_ts = _clock(None)
    removed = 0
    for name in sorted(os.listdir(fd)):
        if not name.endswith('.json'):
            continue
        config_id = name[:-5]
        if not _opaque_id(config_id):
            continue
        try:
            record, initial = _read_record(fd, name)
        except (VPNStoreError, OSError):
            continue
        if (type(record) is not dict or set(record) != _RECORD_KEYS
                or type(record.get('version')) is not int or record['version'] != _VERSION
                or record.get('configuration_id') != config_id
                or record.get('consent') != _CONSENT):
            continue
        try:
            _check_digest(record['record_digest'], _record_digest(record))
            created = _timestamp(record['created_unix'])
        except VPNStoreError:
            continue
        bound = record['bound_job']
        should_remove = False
        if bound is None:
            if expired_unbound and (now_ts - created) > MAX_AGE_SECONDS:
                should_remove = True
        elif _opaque_id(bound) and bound in target_bindings:
            should_remove = True
        if should_remove:
            _unlink_verified(state, fd, name, initial)
            removed += 1
    if removed and not pcompat.IS_WINDOWS:
        os.fsync(fd)
    return removed


def _issue(state_dir, private_config, endpoints, summary, now):
    with _private_io(), _locked_root(state_dir, create=True, exclusive=True) as (state, fd):
        ident = uuid.uuid4().hex
        record = {'version': _VERSION, 'configuration_id': ident, 'created_unix': _clock(now),
                  'consent': _CONSENT, 'private_config': private_config, 'endpoints': endpoints,
                  'summary': summary, 'digest': _digest(private_config, endpoints), 'bound_job': None}
        _publish_record(state, fd, _ticket_name(ident), record)
    return {'configuration_id': ident, 'summary': summary, 'expires_in_seconds': MAX_AGE_SECONDS,
            'configuration_stored_privately': True, 'vpn_connected': False}


def load_configuration(state_dir, configuration_id, *, job_id=None, now=None):
    """Read an unclaimed ticket, or an already-claimed ticket for this job."""
    name = _ticket_name(configuration_id)
    if job_id is not None:
        _job_id(job_id)
    with _private_io(), _locked_root(state_dir) as (state, fd):
        record, _ = _read_record(fd, name)
        value = _decode_ticket(record, configuration_id, now)
        _need(value.bound_job == job_id, _BINDING if value.bound_job else '网络配置尚未绑定任务')
        _same_root(state, fd)
        return value


def claim_configuration(state_dir, configuration_id, job_id, *, now=None):
    """Bind a valid ticket once, before any restoration or guest writes."""
    name = _ticket_name(configuration_id)
    _job_id(job_id)
    with _private_io(), _locked_root(state_dir, exclusive=True) as (state, fd):
        record, previous = _read_record(fd, name)
        value = _decode_ticket(record, configuration_id, now)
        _need(value.bound_job in (None, job_id), _BINDING)
        if value.bound_job == job_id:
            _same_root(state, fd)
            return value
        record['bound_job'] = job_id
        _publish_record(state, fd, name, record, previous=previous)
        return replace(value, bound_job=job_id)


def release_configuration(state_dir, ticket_id, job_id, *, now=None):
    """Release and delete a ticket only when currently bound to job_id."""
    name = _ticket_name(ticket_id)
    _job_id(job_id)
    with _private_io(), _locked_root(state_dir, exclusive=True) as (state, fd):
        record, previous = _read_record(fd, name)
        value = _decode_ticket(record, ticket_id, now)
        _need(value.bound_job == job_id, _BINDING if value.bound_job else '网络配置尚未绑定任务')
        _unlink_verified(state, fd, name, previous)
        if not pcompat.IS_WINDOWS:
            os.fsync(fd)
        return True


def purge(state_dir, *, expired_unbound=True, vm_ids=(), terminal_jobs=(), now=None):
    """Safely purge expired unbound tickets and tickets bound to explicitly supplied deleted vm_ids/terminal_jobs.

    Never deletes active/unlisted bound tickets. Strictly checks root lock and inode identity.
    """
    _need(type(expired_unbound) is bool, _INVALID_RECORD)
    target_bindings = set()
    for group in (vm_ids, terminal_jobs):
        for ident in group:
            _need(_opaque_id(ident), '创建任务编号无效')
            target_bindings.add(ident)
    now_ts = _clock(now)
    with _private_io():
        state = Path(state_dir)
        if pcompat.IS_WINDOWS:
            _need(state.is_absolute() and state.name and '..' not in state.parts and not str(state).startswith('\\\\'), _UNSAFE_DIR)
        else:
            _need(state.anchor == '/' and state.name and '..' not in state.parts, _UNSAFE_DIR)
        try:
            with _locked_root(state_dir, create=False, exclusive=True) as (checked_state, fd):
                return _purge_locked(
                    checked_state, fd,
                    expired_unbound=expired_unbound,
                    target_bindings=frozenset(target_bindings),
                    now_ts=now_ts,
                )
        except FileNotFoundError:
            # Store directory has not been created yet; nothing to purge.
            if not os.path.lexists(str(state / 'vpn-inputs')):
                return 0
            raise
