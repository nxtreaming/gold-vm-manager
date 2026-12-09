"""Private registry for user-named, protected VMs; no import side effects."""
import json
from contextlib import contextmanager
import os
from pathlib import Path
import re
import stat
import tempfile
import unicodedata

import platform_compat as pcompat

HOME = Path.home()
STATE_DIR = pcompat.default_state_dir(HOME)
REGISTRY_PATH = STATE_DIR / 'registry.json'
LEGACY_NAMES = ('gold', 'gold-backup', 'gold-fresh')


def validate_name(value):
    if (type(value) is not str or not 1 <= len(value) <= 64 or value != value.strip()
            or value.startswith(('.', '-')) or value.endswith('.')
            or any(not (c.isalnum() or c in ' _-') for c in value)
            or unicodedata.normalize('NFC', value) != value):
        raise ValueError('名称须为1–64个字母、数字、中文、空格、短横线或下划线，不能以点或短横线开头')
    return value


class SymlinkPathError(ValueError):
    """Raised when a path or any ancestor is a symlink/reparse point."""


def safe_path(path, must_exist=True):
    path = Path(path)
    raw = str(path)
    if not path.is_absolute() or '..' in path.parts or raw.startswith('//') or raw.startswith('\\\\'):
        raise ValueError('路径必须是规范绝对路径')
    if pcompat.IS_WINDOWS and pcompat.has_windows_short_name(path):
        raise ValueError('不接受 Windows 8.3 短文件名路径')
    for parent in reversed((path,) + tuple(path.parents)):
        if pcompat.is_reparse_or_symlink(parent):
            raise SymlinkPathError('不接受符号链接路径')
    resolved = path.resolve(strict=must_exist)
    if pcompat.IS_WINDOWS:
        if os.path.normcase(str(resolved)) != os.path.normcase(str(path)):
            raise ValueError('路径身份不匹配')
    elif resolved != path:
        raise ValueError('路径身份不匹配')
    return path


def private_dir(path):
    path = Path(path)
    safe_path(path, False)
    missing = []
    cursor = path
    while not cursor.exists():
        missing.append(cursor)
        cursor = cursor.parent
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    for created in reversed(missing):
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(created, is_dir=True)
        sync_directory(created)
        sync_directory(created.parent)
    s = path.stat()
    if not pcompat.is_owned_private_stat(s, is_dir=True, path=path):
        raise ValueError('状态目录必须为当前用户的私有目录')


def read_private(path, default=None):
    path = Path(path)
    safe_path(path, False)
    if not path.exists():
        return default
    fd = pcompat.open_nofollow(path, os.O_RDONLY)
    try:
        s = os.fstat(fd)
        if not pcompat.is_owned_private_stat(s, is_dir=False, path=path) or s.st_size > 1048576:
            raise ValueError('私有配置权限或大小不正确')
        with os.fdopen(fd, 'r', encoding='utf-8', closefd=False) as f:
            def pairs(items):
                result = {}
                for k, v in items:
                    if k in result: raise ValueError('配置存在重复字段')
                    result[k] = v
                return result
            return json.load(f, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('配置数值无效')))
    finally:
        os.close(fd)


def sync_directory(path):
    safe_path(path)
    pcompat.sync_directory(Path(path))


def write_private(path, data):
    path = Path(path)
    private_dir(path.parent)
    safe_path(path, False)
    fd, filename = tempfile.mkstemp(prefix='.' + path.name + '-', dir=str(path.parent))
    tmp = Path(filename)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, allow_nan=False, indent=2)
            f.write('\n'); f.flush(); os.fsync(f.fileno())
        pcompat.harden_private_path(tmp, is_dir=False)
        expected = path.parent.resolve() / tmp.name
        resolved_tmp = tmp.resolve(strict=True)
        mismatch = (
            os.path.normcase(str(resolved_tmp)) != os.path.normcase(str(expected))
            if pcompat.IS_WINDOWS else resolved_tmp != expected
        )
        if mismatch or pcompat.is_reparse_or_symlink(path):
            raise ValueError('配置写入路径发生变化')
        pcompat.safe_replace(tmp, path)
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(path, is_dir=False)
        sync_directory(path.parent)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


@contextmanager
def state_lock(directory=None):
    directory = Path(directory) if directory is not None else STATE_DIR
    private_dir(directory)
    path = safe_path(directory / 'configuration.lock', False)
    with pcompat.file_lock(path, blocking=True):
        yield


def load_registry(path=None):
    data = read_private(path or REGISTRY_PATH, {'version': 1, 'vms': {}, 'retired': []})
    return validate_registry(data)


def validate_registry(data):
    if type(data) is not dict or set(data) != {'version', 'vms', 'retired'} or type(data['version']) is not int or data['version'] != 1 or type(data['vms']) is not dict or type(data['retired']) is not list:
        raise ValueError('虚拟机注册表格式无效')
    for name, entry in data['vms'].items():
        validate_name(name)
        if type(entry) is not dict or set(entry) != {'environment_id'} or type(entry['environment_id']) is not str or not re.fullmatch('[0-9a-f]{32}', entry['environment_id']):
            raise ValueError('虚拟机注册项无效')
    for name in data['retired']: validate_name(name)
    if len(data['vms']) > 128 or len(data['retired']) > 1024 or set(data['vms']) & set(data['retired']):
        raise ValueError('虚拟机注册表冲突或过大')
    return data


def allowed_vm_ids():
    d = load_registry()
    return (set(LEGACY_NAMES) | set(d['vms'])) - set(d['retired'])


def registered_bases(legacy, *, state_dir=None):
    state = STATE_DIR if state_dir is None else Path(state_dir)
    d = load_registry(None if state_dir is None else state / 'registry.json')
    result = {name: base for name, base in legacy.items() if name not in d['retired']}
    result.update({name: state / 'environments' / entry['environment_id'] for name, entry in d['vms'].items()})
    return result
