"""High-level controller facade for the native Debian 13 ARM64 VZ engine.

Enforces fail-closed live state detection (run.lock + launcher PID + GoldDebianVM PID),
safe orphaned process detection & recovery, pre-spawn status reservations, zero-argv
pure-Python VNC opening + clipboard copy via pbcopy stdin + on-demand password reveal,
and strict gvproxy verification. No import side effects.
"""
from __future__ import annotations

from datetime import datetime, timezone
import errno
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import bootstrap
import clipboard_guard
import debian_artifacts as artifacts
import debian_builder
import debian_launcher
import debian_registry as dreg
import debian_upgrade_tx as utx
import diagnostics as diag
import managed_registry as registry
import platform_compat as pcompat
import process_identity
import vnc_auth


# Trust boundary (H3): the only clipboard boundary a guest cannot bypass is the argv of
# the host TigerVNC viewer that THIS app launches. Guest-side Xvnc flags are defence in
# depth only. Third-party VNC clients ignore every mode below.
_VIEWER_CLIP_ARGS: dict[str, tuple[str, ...]] = {
    'off': ('-AcceptClipboard=0', '-SendClipboard=0'),
    'host_to_guest': ('-AcceptClipboard=0', '-SendClipboard=1', '-MaxCutText=1048576'),
    'bidirectional': ('-AcceptClipboard=1', '-SendClipboard=1', '-MaxCutText=1048576'),
}
# Clipboard mode -> value reported by _parse_tigervnc_clipboard_mode3 for a matching viewer.
_VIEWER_MODE_BY_CLIPBOARD = {'off': 'disabled', 'host_to_guest': 'host_to_guest', 'bidirectional': 'enabled'}

THIRD_PARTY_VNC_WARNING = (
    '第三方 VNC 客户端不受单向剪贴板保护：其他 VNC 软件不会遵守本 App 的剪贴板模式，'
    '请只用本 App 的「打开桌面」连接这台电脑。'
)
RICH_CLIPBOARD_WARNING_TEXT = (
    '当前瞬时快照提示：宿主机剪贴板里有表格、富文本、设计稿或图片等格式内容。'
    '双向模式下，客机里的复制操作可能覆盖这些内容；改用「仅宿主→客机」可防止客机回写宿主机。'
    '注意：只要桌面窗口连着，宿主机复制的文本在两种模式下都会同步进客机；不希望客机看到时请选「关闭」。'
)

EXPORT_DIR_NAME = 'GoldVM-Exports'
EXPORT_MAX_FILES = 20
EXPORT_MAX_BYTES = 1024 * 1024
EXPORT_SERIAL_TAIL_BYTES = 64 * 1024
EXPORT_MAX_SHARES = 64
MAX_STAT_ENTRIES = 10000
_EXPORT_NAME_RE = re.compile(r'^GoldVM-UserData-[0-9a-f]{8}-\d{8}-\d{6}-[0-9a-f]{4}\.json$')
_GEN_RE = re.compile(r'^[0-9a-f]{32}$')

PREFLIGHT_DISK_WARN_BYTES = 4 * 1024 ** 3
PREFLIGHT_DISK_FAIL_BYTES = 1 * 1024 ** 3

# Static copy for read-only preflight results (G02). Never interpolate exception text,
# host paths, node addresses or secrets into these.
PREFLIGHT_MESSAGES: dict[str, str] = {
    'vm_stopped': '电脑已关机，可以启动',
    'vm_running': '电脑正在运行（只读检查，不影响运行）',
    'vm_transition': '电脑正在启动或关机中',
    'vm_orphaned': '检测到残留进程，请先强制停止残留进程',
    'vm_unknown': '电脑状态异常，请先核查进程',
    'disk_space_ok': '磁盘可用空间充足',
    'disk_space_low': '磁盘可用空间偏低（少于 4 GiB），运行中写入可能失败',
    'disk_space_critical': '磁盘可用空间严重不足（少于 1 GiB），请先释放空间',
    'disk_check_failed': '无法读取磁盘可用空间',
    'vm_disk_ok': '虚拟磁盘文件完好',
    'vm_disk_missing': '找不到这台电脑的虚拟磁盘文件',
    'vm_disk_unsafe': '虚拟磁盘路径异常（链接或非常规文件），已拒绝使用',
    'qcow2_ok': '磁盘镜像格式校验通过',
    'qcow2_unreadable': '磁盘镜像格式校验未通过',
    'qemu_img_missing': '缺少 qemu-img，无法校验磁盘镜像',
    'backing_ok': '这台电脑依赖的系统模板代际仍然存在',
    'backing_missing': '这台电脑依赖的系统模板代际已不存在',
    'efi_ok': '启动变量文件完好',
    'efi_missing': '缺少启动变量文件或路径异常',
    'helper_ok': '虚拟机引擎就绪',
    'helper_missing': '虚拟机引擎未就绪，请点「高级 → 检查运行环境」',
    'helper_signature_ok': '虚拟机引擎签名校验通过',
    'helper_signature_invalid': '虚拟机引擎签名校验未通过，请点「高级 → 检查运行环境」重新准备',
    'codesign_unavailable': '本机无法执行签名校验，已跳过',
    'engine_status_failed': '无法读取运行环境状态',
    'gvproxy_ok': '网络组件就绪',
    'gvproxy_missing': '缺少网络组件，请点「高级 → 检查运行环境」',
    'mihomo_ok': '代理组件就绪',
    'mihomo_missing': '缺少代理组件，经代理启动会失败',
    'vpn_not_configured': '还没设置代理节点，只能离线启动',
    'viewer_ok': '桌面查看器（TigerVNC）就绪',
    'viewer_missing': '没找到桌面查看器（TigerVNC），启动后无法打开桌面',
    'shares_none': '没有配置共享文件夹',
    'shares_ok': '共享文件夹都可用',
    'share_missing': '有共享文件夹在宿主机上已不存在或不可用',
    'shares_unreadable': '共享文件夹配置不可读',
    'port_free': '桌面端口空闲',
    'port_in_use': '桌面端口被其他程序占用',
    'skipped_busy': '电脑正在运行或执行操作，已跳过端口占用探测',
    'run_lock_free': '运行锁空闲',
    'run_lock_held': '运行锁被占用，可能有残留进程',
    'clipboard_off': '剪贴板已关闭',
    'clipboard_host_to_guest': '剪贴板为仅宿主→客机',
    'clipboard_bidirectional': '剪贴板为双向',
    'rich_clipboard_detected': '宿主机剪贴板当前有富格式内容；双向模式下客机可能覆盖宿主机剪贴板，改用「仅宿主→客机」可防回写（若也不希望同步进客机请选「关闭」）',
    'launcher_ok': '内置启动器支持当前剪贴板模式',
    'launcher_outdated': '内置启动器版本过旧，不支持「仅宿主→客机」剪贴板模式，启动会被拒绝',
    'golden_ok': '系统模板就绪',
    'golden_missing': '系统模板没准备好（不影响已有电脑启动，但不能新建）',
}


def _clipboard_rank(mode: object) -> int:
    """Strictness rank: lower is stricter. Unknown values count as strictest ('off')."""
    return dreg.CLIPBOARD_MODES.index(mode) if mode in dreg.CLIPBOARD_MODES else 0


def _launcher_supports_capability(launcher_source: str, capability: str) -> bool:
    """Cheap version-skew gate: does the bundled launcher declare `capability`?"""
    if not isinstance(launcher_source, str) or not launcher_source:
        return False
    pattern = r"^LAUNCHER_CAPABILITIES\s*=\s*\([^)]*'" + re.escape(capability) + r"'"
    return re.search(pattern, launcher_source, re.M) is not None


def _rich_clipboard_warning() -> dict | None:
    """On-demand host clipboard snapshot (format names only). Never raises, never blocks a caller."""
    try:
        res = clipboard_guard.inspect_host_clipboard()
    except Exception:  # noqa: BLE001 - advisory only
        return None
    if not isinstance(res, dict) or res.get('protected_rich') is not True:
        return None
    categories = [c for c in (res.get('categories') or []) if c in clipboard_guard.CATEGORIES]
    return {
        'code': 'rich_clipboard_detected',
        'snapshot': True,
        'categories': categories,
        'recommended_mode': 'host_to_guest',
        'message': RICH_CLIPBOARD_WARNING_TEXT,
    }


def default_export_dir() -> Path:
    """User-visible export location (never inside the private state directory)."""
    return Path.home() / 'Downloads' / EXPORT_DIR_NAME


def _vnc_des_obfuscate(password: str) -> bytes:
    return vnc_auth.obfuscate_vnc_password(password, strict=False)


def _reap_process(proc: object) -> None:
    """Reap a detached child process on a daemon thread so it never becomes a zombie."""
    wait = getattr(proc, 'wait', None)
    if callable(wait):
        threading.Thread(target=wait, daemon=True).start()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _gvproxy_config_arg(argv: list[str]) -> str | None:
    for idx, arg in enumerate(argv):
        if arg == '--config' and idx + 1 < len(argv):
            return argv[idx + 1]
        if arg.startswith('--config='):
            return arg[len('--config='):]
    return None


def _tigervnc_viewer(state_dir: Path | None = None, source_dir: Path | None = None) -> Path | None:
    if pcompat.IS_WINDOWS:
        return artifacts.locate_tigervnc_windows(
            state_dir or registry.STATE_DIR, source_dir=source_dir
        )
    for apps in (Path('/Applications'), Path.home() / 'Applications'):
        viewer = apps / 'TigerVNC.app/Contents/MacOS/vncviewer'
        if viewer.is_file() and os.access(viewer, os.X_OK):
            return viewer
    return None


def _effective_clipboard(status: dict, is_active: bool) -> bool | None:
    if not is_active:
        return None
    val = status.get('clipboard_enabled')
    if type(val) is bool:
        return val
    val2 = status.get('clipboard_effective')
    return val2 if type(val2) is bool else None


def _effective_clipboard_mode(status: dict | None, entry: dict | None, is_active: bool, headless_eff: bool) -> str | None:
    """Runtime clipboard mode of the current boot (None when stopped, headless or unknown).

    A launcher that reports ``clipboard_mode`` is taken at its word. Older launchers only
    report on/off, so "on" is combined with the configured mode and the stricter one wins.
    """
    if not is_active or headless_eff:
        return None
    st = status if isinstance(status, dict) else {}
    raw = st.get('clipboard_mode')
    if raw in dreg.CLIPBOARD_MODES:
        return raw
    eff = _effective_clipboard(st, True)
    if eff is None:
        return None
    if eff is False:
        return 'off'
    return 'bidirectional'


def _viewer_target_mode(status: dict | None, entry: dict | None) -> str:
    """Viewer mode for open-vnc: min_strictness(runtime_mode, config_mode) (H3).

    Tightening the configured mode therefore takes effect on the next desktop window
    even before the guest is restarted.
    """
    config_mode = dreg.resolve_clipboard_mode(entry)
    runtime_mode = _effective_clipboard_mode(status, entry, True, False)
    if runtime_mode is None:
        return config_mode
    return dreg.stricter_clipboard_mode(runtime_mode, config_mode)


def _is_status_headless(status: dict | None, is_active: bool, operation: dict | None = None) -> bool:
    if not is_active:
        if isinstance(operation, dict) and type(operation.get('headless')) is bool:
            return bool(operation['headless'])
        return False
    if isinstance(status, dict):
        if status.get('maintenance_mode') == 'upgrade-claude':
            return True
        raw = status.get('headless')
        if type(raw) is bool:
            return raw
    if isinstance(operation, dict) and type(operation.get('headless')) is bool:
        return bool(operation['headless'])
    return False


def _active_maintenance_mode(status: dict | None, is_active: bool, operation: dict | None = None) -> str | None:
    if is_active and isinstance(status, dict) and status.get('maintenance_mode') == 'upgrade-claude':
        return 'upgrade-claude'
    if isinstance(operation, dict) and operation.get('maintenance_mode') == 'upgrade-claude':
        return 'upgrade-claude'
    return None


def _compute_can_force_stop(
    status: dict | None,
    vm_state: str,
    pid: int | None,
    maintenance_mode: str | None,
) -> bool:
    if vm_state not in ('starting', 'running', 'stopping') or pid is None:
        return False
    if maintenance_mode == 'upgrade-claude':
        if not isinstance(status, dict):
            return False
        if status.get('can_force_stop') is not True:
            return False
        if status.get('upgrade_phase') in ('preparing_backup', 'rolling_back', 'cleanup_pending', 'recovery_required'):
            return False
        return True
    return True


def _wipe_vnc_pass_file(path: Path) -> None:
    try:
        if path.is_file() and not pcompat.is_reparse_or_symlink(path):
            with path.open('r+b') as f:
                f.write(b'\x00' * 8)
                f.flush()
    except OSError:
        pass
    try:
        path.unlink()
    except OSError:
        pass


_PS_ETIME_RE = re.compile(r'^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)$')

_FOCUS_AND_VERIFY_SCRIPT = r"""
import ctypes, os, sys, time
from ctypes import c_bool, c_char_p, c_int32, c_long, c_uint32, c_ulong, c_void_p

if len(sys.argv) != 3:
    sys.exit(2)
try:
    pid = int(sys.argv[1])
except ValueError:
    sys.exit(2)
if pid <= 1:
    sys.exit(2)
expected_paths = {sys.argv[2], os.path.realpath(sys.argv[2])}

objc = ctypes.CDLL('/usr/lib/libobjc.A.dylib')
ctypes.CDLL('/System/Library/Frameworks/AppKit.framework/AppKit')
cg = ctypes.CDLL('/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics')
cf = ctypes.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')

objc.objc_getClass.argtypes = [c_char_p]
objc.objc_getClass.restype = c_void_p
objc.sel_registerName.argtypes = [c_char_p]
objc.sel_registerName.restype = c_void_p

msg_addr = ctypes.cast(objc.objc_msgSend, c_void_p).value
msg_ptr_0 = ctypes.CFUNCTYPE(c_void_p, c_void_p, c_void_p)(msg_addr)
msg_void_0 = ctypes.CFUNCTYPE(None, c_void_p, c_void_p)(msg_addr)
msg_ptr_i32 = ctypes.CFUNCTYPE(c_void_p, c_void_p, c_void_p, c_int32)(msg_addr)
msg_bool_0 = ctypes.CFUNCTYPE(c_bool, c_void_p, c_void_p)(msg_addr)
msg_bool_ulong = ctypes.CFUNCTYPE(c_bool, c_void_p, c_void_p, c_ulong)(msg_addr)
msg_i32_0 = ctypes.CFUNCTYPE(c_int32, c_void_p, c_void_p)(msg_addr)
msg_cstr_0 = ctypes.CFUNCTYPE(c_char_p, c_void_p, c_void_p)(msg_addr)

def sel(name: bytes):
    s = objc.sel_registerName(name)
    if not s:
        sys.exit(3)
    return s

cls_pool = objc.objc_getClass(b'NSAutoreleasePool')
cls_app = objc.objc_getClass(b'NSRunningApplication')
cls_ws = objc.objc_getClass(b'NSWorkspace')
if not cls_app or not cls_ws:
    sys.exit(3)
pool = None
if cls_pool:
    pool_alloc = msg_ptr_0(cls_pool, sel(b'alloc'))
    if pool_alloc:
        pool = msg_ptr_0(pool_alloc, sel(b'init'))

try:
    app = msg_ptr_i32(cls_app, sel(b'runningApplicationWithProcessIdentifier:'), pid)
    if not app:
        sys.exit(4)

    exe_url = msg_ptr_0(app, sel(b'executableURL'))
    if not exe_url:
        sys.exit(4)
    exe_path_ns = msg_ptr_0(exe_url, sel(b'path'))
    if not exe_path_ns:
        sys.exit(4)
    exe_bytes = msg_cstr_0(exe_path_ns, sel(b'UTF8String'))
    if not exe_bytes:
        sys.exit(4)
    exe_path = exe_bytes.decode('utf-8', 'strict')
    if exe_path not in expected_paths and os.path.realpath(exe_path) not in expected_paths:
        sys.exit(5)

    msg_bool_0(app, sel(b'unhide'))
    # NSApplicationActivateAllWindows (1) | NSApplicationActivateIgnoringOtherApps (2) = 3
    msg_bool_ulong(app, sel(b'activateWithOptions:'), 3)

    ws = msg_ptr_0(cls_ws, sel(b'sharedWorkspace'))
    if not ws:
        sys.exit(6)

    cg.CGWindowListCopyWindowInfo.argtypes = [c_uint32, c_uint32]
    cg.CGWindowListCopyWindowInfo.restype = c_void_p
    cf.CFArrayGetCount.argtypes = [c_void_p]
    cf.CFArrayGetCount.restype = c_long
    cf.CFArrayGetValueAtIndex.argtypes = [c_void_p, c_long]
    cf.CFArrayGetValueAtIndex.restype = c_void_p
    cf.CFDictionaryGetValue.argtypes = [c_void_p, c_void_p]
    cf.CFDictionaryGetValue.restype = c_void_p
    cf.CFNumberGetValue.argtypes = [c_void_p, c_long, c_void_p]
    cf.CFNumberGetValue.restype = c_bool
    cf.CFRelease.argtypes = [c_void_p]
    cf.CFRelease.restype = None

    k_owner = c_void_p.in_dll(cg, 'kCGWindowOwnerPID')
    k_layer = c_void_p.in_dll(cg, 'kCGWindowLayer')
    if not k_owner.value or not k_layer.value:
        sys.exit(8)

    last_rc = 7
    for _ in range(3):
        time.sleep(0.15)
        front = msg_ptr_0(ws, sel(b'frontmostApplication'))
        if not front:
            last_rc = 6
            continue
        front_pid = msg_i32_0(front, sel(b'processIdentifier'))
        if front_pid != pid:
            last_rc = 7
            continue
        # kCGWindowListOptionOnScreenOnly = 1
        arr = cg.CGWindowListCopyWindowInfo(1, 0)
        if not arr:
            last_rc = 8
            continue
        found_onscreen = False
        try:
            count = cf.CFArrayGetCount(arr)
            for i in range(count):
                d = cf.CFArrayGetValueAtIndex(arr, i)
                if not d:
                    continue
                p_num = cf.CFDictionaryGetValue(d, k_owner)
                l_num = cf.CFDictionaryGetValue(d, k_layer)
                if not p_num or not l_num:
                    continue
                owner_v = c_int32(0)
                layer_v = c_int32(-1)
                # kCFNumberSInt32Type = 3
                if cf.CFNumberGetValue(p_num, 3, ctypes.byref(owner_v)) and cf.CFNumberGetValue(l_num, 3, ctypes.byref(layer_v)):
                    if owner_v.value == pid and layer_v.value == 0:
                        found_onscreen = True
                        break
        finally:
            cf.CFRelease(arr)
        if found_onscreen:
            print('OK')
            sys.exit(0)
        last_rc = 9
    sys.exit(last_rc)
finally:
    if pool:
        msg_void_0(pool, sel(b'drain'))
"""


def _ps_clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop('COLUMNS', None)
    return env


def _isolated_python_env() -> dict[str, str]:
    return {
        k: v for k, v in os.environ.items()
        if not k.startswith('PYTHON') and not k.startswith('DYLD_')
    }


def _expected_viewer_paths(viewer: Path) -> set[str]:
    raw = str(viewer)
    paths = {raw}
    try:
        resolved = os.path.realpath(raw)
        if resolved:
            paths.add(resolved)
    except OSError:
        pass
    return paths


def _parse_etime_seconds(etime: str) -> int | None:
    m = _PS_ETIME_RE.match(etime.strip())
    if not m:
        return None
    days_s, hours_s, mins_s, secs_s = m.groups()
    days = int(days_s) if days_s is not None else 0
    hours = int(hours_s) if hours_s is not None else 0
    mins = int(mins_s)
    secs = int(secs_s)
    if secs >= 60 or mins >= 60:
        return None
    if days_s is not None and hours >= 24:
        return None
    return ((days * 24 + hours) * 60 + mins) * 60 + secs


def _parse_tigervnc_clipboard_mode(args: list[str]) -> str:
    """Return 'enabled', 'disabled', or 'unknown' for TigerVNC viewer argv tokens."""
    accept: str | None = None
    send: str | None = None
    skip_next = False
    for tok in args:
        if skip_next:
            skip_next = False
            continue
        if tok in ('-PasswordFile', '--PasswordFile'):
            skip_next = True
            continue
        if tok in ('-AcceptClipboard=0', '-AcceptClipboard=1'):
            if accept is not None:
                return 'unknown'
            accept = tok[-1]
        elif tok in ('-SendClipboard=0', '-SendClipboard=1'):
            if send is not None:
                return 'unknown'
            send = tok[-1]
        elif 'clipboard' in tok.lower():
            return 'unknown'
    if skip_next:
        return 'unknown'
    if accept is None and send is None:
        return 'enabled'
    if accept == '1' and send == '1':
        return 'enabled'
    if accept == '0' and send == '0':
        return 'disabled'
    return 'unknown'


def _parse_tigervnc_clipboard_mode3(args: list[str]) -> str:
    """Return 'enabled', 'host_to_guest', 'disabled' or 'unknown' for TigerVNC viewer argv tokens.

    Like _parse_tigervnc_clipboard_mode (kept unchanged for its existing contract), but also
    recognises the one-way pair ``-AcceptClipboard=0 -SendClipboard=1`` and a single numeric
    ``-MaxCutText=<n>``. Any other clipboard/cut-text token, duplicates or malformed values
    yield 'unknown' so callers replace the viewer instead of trusting it.
    """
    accept: str | None = None
    send: str | None = None
    max_cut: str | None = None
    skip_next = False
    for tok in args:
        if skip_next:
            skip_next = False
            continue
        if tok in ('-PasswordFile', '--PasswordFile'):
            skip_next = True
            continue
        if tok in ('-AcceptClipboard=0', '-AcceptClipboard=1'):
            if accept is not None:
                return 'unknown'
            accept = tok[-1]
        elif tok in ('-SendClipboard=0', '-SendClipboard=1'):
            if send is not None:
                return 'unknown'
            send = tok[-1]
        elif tok.startswith('-MaxCutText='):
            value = tok[len('-MaxCutText='):]
            if max_cut is not None or not (1 <= len(value) <= 10 and value.isascii() and value.isdigit()):
                return 'unknown'
            max_cut = value
        elif 'clipboard' in tok.lower() or 'cuttext' in tok.lower():
            return 'unknown'
    if skip_next:
        return 'unknown'
    if accept is None and send is None:
        return 'enabled'
    if accept == '1' and send == '1':
        return 'enabled'
    if accept == '0' and send == '0':
        return 'disabled'
    if accept == '0' and send == '1':
        return 'host_to_guest'
    return 'unknown'


def _strip_viewer_command_prefix(command: str, prefixes: list[str]) -> str | None:
    for prefix in prefixes:
        if not prefix:
            continue
        if command == prefix:
            return ''
        if command.startswith(prefix) and command[len(prefix):len(prefix) + 1].isspace():
            return command[len(prefix):].strip()
    return None


def _match_comm_path(comm: str, expected_paths: set[str]) -> bool:
    if comm in expected_paths:
        return True
    try:
        return os.path.realpath(comm) in expected_paths
    except OSError:
        return False


def _pid_is_esrch(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return False
    except OSError as exc:
        return exc.errno == errno.ESRCH


def _find_tigervnc_viewers(viewer: Path, vnc_port: int) -> list[dict] | None:
    """Find live non-zombie TigerVNC viewers owned by current user targeting 127.0.0.1::<vnc_port>.

    Returns None on probe failure (ps error/timeout or unreadable live candidate) so callers fail closed.
    """
    expected_paths = _expected_viewer_paths(viewer)
    target = f'127.0.0.1::{vnc_port}'
    env = _ps_clean_env()
    try:
        res = subprocess.run(
            ['/bin/ps', '-ww', '-u', str(os.getuid()), '-o', 'pid=,stat=,comm='],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3, env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None

    candidates: list[tuple[int, str]] = []
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) != 3:
            continue
        pid_s, stat_s, comm = parts
        if not pid_s.isdigit() or not stat_s or stat_s.startswith('Z'):
            continue
        pid = int(pid_s)
        if pid <= 1:
            continue
        comm_clean = comm.strip()
        if _match_comm_path(comm_clean, expected_paths):
            candidates.append((pid, comm_clean))

    matches: list[dict] = []
    sorted_expected = sorted(expected_paths, key=len, reverse=True)
    for pid, comm_clean in candidates:
        try:
            detail = subprocess.run(
                ['/bin/ps', '-ww', '-o', 'pid=,stat=,etime=,command=', '-p', str(pid)],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3, env=env,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if detail.returncode != 0:
            if _pid_is_esrch(pid):
                continue
            return None
        lines = [ln.strip() for ln in detail.stdout.splitlines() if ln.strip()]
        if not lines:
            if _pid_is_esrch(pid):
                continue
            return None
        parts = lines[0].split(None, 3)
        if len(parts) != 4:
            return None
        d_pid, d_stat, d_etime, command = parts
        if d_pid != str(pid) or not d_stat or d_stat.startswith('Z'):
            continue
        prefixes = [comm_clean] + [p for p in sorted_expected if p != comm_clean]
        rest = _strip_viewer_command_prefix(command, prefixes)
        if not rest:
            continue
        tokens = rest.split()
        if not tokens or tokens[-1] != target:
            continue
        matches.append({
            'pid': pid,
            'comm': comm_clean,
            'etime_sec': _parse_etime_seconds(d_etime),
            'args': tokens[:-1],
            'clipboard_mode': _parse_tigervnc_clipboard_mode3(tokens[:-1]),
        })
    return matches


def _verify_tigervnc_pid_for_signal(pid: int, viewer: Path, vnc_port: int) -> str:
    """Re-verify pid before SIGTERM. Returns 'match', 'dead', 'other', or 'uncertain'."""
    expected_paths = _expected_viewer_paths(viewer)
    target = f'127.0.0.1::{vnc_port}'
    env = _ps_clean_env()
    try:
        comm_res = subprocess.run(
            ['/bin/ps', '-ww', '-o', 'pid=,uid=,stat=,comm=', '-p', str(pid)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3, env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 'uncertain'
    if comm_res.returncode != 0:
        return 'dead' if _pid_is_esrch(pid) else 'uncertain'
    comm_lines = [ln.strip() for ln in comm_res.stdout.splitlines() if ln.strip()]
    if not comm_lines:
        return 'dead' if _pid_is_esrch(pid) else 'uncertain'
    c_parts = comm_lines[0].split(None, 3)
    if len(c_parts) != 4 or c_parts[0] != str(pid):
        return 'uncertain'
    if c_parts[1] != str(os.getuid()):
        return 'other'
    if not c_parts[2] or c_parts[2].startswith('Z'):
        return 'dead'
    comm_clean = c_parts[3].strip()
    if not _match_comm_path(comm_clean, expected_paths):
        return 'other'

    try:
        cmd_res = subprocess.run(
            ['/bin/ps', '-ww', '-o', 'pid=,stat=,command=', '-p', str(pid)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3, env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 'uncertain'
    if cmd_res.returncode != 0:
        return 'dead' if _pid_is_esrch(pid) else 'uncertain'
    cmd_lines = [ln.strip() for ln in cmd_res.stdout.splitlines() if ln.strip()]
    if not cmd_lines:
        return 'dead' if _pid_is_esrch(pid) else 'uncertain'
    d_parts = cmd_lines[0].split(None, 2)
    if len(d_parts) != 3 or d_parts[0] != str(pid):
        return 'uncertain'
    if not d_parts[1] or d_parts[1].startswith('Z'):
        return 'dead'
    sorted_expected = sorted(expected_paths, key=len, reverse=True)
    prefixes = [comm_clean] + [p for p in sorted_expected if p != comm_clean]
    rest = _strip_viewer_command_prefix(d_parts[2], prefixes)
    if not rest:
        return 'other'
    tokens = rest.split()
    return 'match' if (tokens and tokens[-1] == target) else 'other'


def _tigervnc_has_established_connection(pid: int, vnc_port: int) -> bool:
    """Return True iff pid currently holds an ESTABLISHED TCP socket to 127.0.0.1:<vnc_port>."""
    try:
        res = subprocess.run(
            ['/usr/sbin/lsof', '-nP', '-a', '-p', str(pid),
             f'-iTCP@127.0.0.1:{vnc_port}', '-sTCP:ESTABLISHED', '-Fn'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if res.returncode != 0:
        return False
    lines = res.stdout.splitlines()
    suffix = f'->127.0.0.1:{vnc_port}'
    return f'p{pid}' in lines and any(ln.startswith('n') and ln.endswith(suffix) for ln in lines)


def _is_process_alive(
    pid: int,
    tracked: dict[int, object] | None = None,
    tracked_lock: threading.Lock | None = None,
) -> bool:
    """Zombie-safe liveness probe: returns False for exited or zombie ('Z*') processes."""
    if type(pid) is not int or pid <= 1:
        return False
    if tracked is not None:
        if tracked_lock is not None:
            with tracked_lock:
                proc = tracked.get(pid)
        else:
            proc = tracked.get(pid)
        if proc is not None:
            poll = getattr(proc, 'poll', None)
            if callable(poll) and poll() is not None:
                if tracked_lock is not None:
                    with tracked_lock:
                        if tracked.get(pid) is proc:
                            tracked.pop(pid, None)
                elif tracked.get(pid) is proc:
                    tracked.pop(pid, None)
                # Fall through to ps so a reused live PID is never treated as dead.
    try:
        res = subprocess.run(
            ['/bin/ps', '-ww', '-o', 'stat=', '-p', str(pid)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=2, env=_ps_clean_env(),
        )
    except (OSError, subprocess.TimeoutExpired):
        try:
            os.kill(pid, 0)
            return True
        except OSError as exc:
            return exc.errno != errno.ESRCH
    if res.returncode != 0:
        return not _pid_is_esrch(pid)
    stat_s = res.stdout.strip()
    if not stat_s:
        return not _pid_is_esrch(pid)
    if stat_s.startswith('Z'):
        if tracked is not None:
            if tracked_lock is not None:
                with tracked_lock:
                    tracked.pop(pid, None)
            else:
                tracked.pop(pid, None)
        return False
    return True


def _focus_and_verify_tigervnc(pid: int, viewer: Path) -> bool:
    """Bring pid to front and verify frontmost + on-screen layer-0 window in an isolated subprocess."""
    if type(pid) is not int or pid <= 1 or not sys.executable:
        return False
    real_viewer = os.path.realpath(str(viewer))
    try:
        res = subprocess.run(
            [sys.executable, '-I', '-S', '-B', '-c', _FOCUS_AND_VERIFY_SCRIPT, str(pid), real_viewer],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, env=_isolated_python_env(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return res.returncode == 0 and res.stdout.strip() == 'OK'


def _terminate_verified_viewers(
    pids: list[int],
    viewer: Path,
    vnc_port: int,
    tracked: dict[int, object] | None = None,
    timeout_s: float = 1.5,
    tracked_lock: threading.Lock | None = None,
) -> bool:
    """Re-verify and SIGTERM each matching viewer PID; return True iff all exited within timeout_s."""
    seen: set[int] = set()
    watch_pids: list[int] = []
    uncertain = False
    for pid in pids:
        if pid in seen or type(pid) is not int or pid <= 1:
            continue
        seen.add(pid)
        if not _is_process_alive(pid, tracked, tracked_lock):
            continue
        state = _verify_tigervnc_pid_for_signal(pid, viewer, vnc_port)
        if state in ('dead', 'other'):
            continue
        if state != 'match':
            uncertain = True
            continue
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            continue
        except PermissionError:
            watch_pids.append(pid)
            continue
        watch_pids.append(pid)

    deadline = time.monotonic() + max(0.0, timeout_s)
    while watch_pids and time.monotonic() < deadline:
        watch_pids = [p for p in watch_pids if _is_process_alive(p, tracked, tracked_lock)]
        if not watch_pids:
            break
        time.sleep(0.05)
    still_alive = [p for p in watch_pids if _is_process_alive(p, tracked, tracked_lock)]
    return (not uncertain) and (not still_alive)


def _viewer_clipboard_args(clipboard_enabled: bool = True, clipboard_mode: str | None = None) -> list[str]:
    """Map the requested viewer clipboard mode to TigerVNC argv (raises ValueError on conflict).

    `clipboard_enabled` keeps its historical default (True); an explicit `clipboard_enabled=False`
    combined with a mode that lets clipboard data through is a conflict, as is an unknown mode.
    """
    if clipboard_mode is None:
        return list(_VIEWER_CLIP_ARGS['bidirectional' if clipboard_enabled else 'off'])
    if clipboard_mode not in _VIEWER_CLIP_ARGS:
        raise ValueError('unsupported viewer clipboard mode')
    if type(clipboard_enabled) is not bool:
        raise ValueError('clipboard_enabled must be a bool')
    if clipboard_enabled is False and clipboard_mode != 'off':
        raise ValueError('clipboard_enabled conflicts with clipboard_mode')
    return list(_VIEWER_CLIP_ARGS[clipboard_mode])


def _open_tigervnc(
    viewer: Path,
    port: int,
    password: str,
    *,
    clipboard_enabled: bool = True,
    clipboard_mode: str | None = None,
    state_dir: Path | None = None,
) -> subprocess.Popen:
    # TigerVNC's PasswordFile format is one obfuscated eight-byte DES block.
    # Never pass the password via argv or clipboard.
    # Validated before the try block so a conflicting request raises ValueError to the caller.
    clip_args = _viewer_clipboard_args(clipboard_enabled, clipboard_mode)
    try:
        block = vnc_auth.obfuscate_vnc_password(password)
        if pcompat.IS_WINDOWS:
            # Windows vncviewer does not support /dev/stdin; use a private user-ACL temp file
            # inside already-hardened tmp_root, clean any stale files, overwrite and unlink.
            tmp_base = artifacts.tmp_root(state_dir or registry.STATE_DIR)
            for stale in tmp_base.glob('.vncpass-*'):
                try:
                    if time.time() - stale.stat().st_mtime > 30:
                        _wipe_vnc_pass_file(stale)
                except OSError:
                    pass
            fd, tmp_name = tempfile.mkstemp(prefix='.vncpass-', dir=str(tmp_base))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, 'wb') as fout:
                    fout.write(block)
                    fout.flush()
                pcompat.harden_private_path(tmp_path, is_dir=False)
                proc = subprocess.Popen(
                    [str(viewer), '-Shared', *clip_args, '-PasswordFile', str(tmp_path), f'127.0.0.1::{port}'],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    **pcompat.popen_detached_kwargs(hide_window=False),
                )
            except Exception:
                _wipe_vnc_pass_file(tmp_path)
                raise

            def _cleanup() -> None:
                for delay in (2.0, 2.0, 3.0, 4.0, 4.0):
                    time.sleep(delay)
                    _wipe_vnc_pass_file(tmp_path)
                    if not tmp_path.exists():
                        break
                proc.wait()
                _wipe_vnc_pass_file(tmp_path)

            threading.Thread(target=_cleanup, daemon=True).start()
            return proc

        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, 'rb') as reader:
            with os.fdopen(write_fd, 'wb') as writer:
                writer.write(block)
            proc = subprocess.Popen(
                [str(viewer), '-Shared', *clip_args, '-PasswordFile', '/dev/stdin', f'127.0.0.1::{port}'],
                stdin=reader, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        _reap_process(proc)
        return proc
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise DebianControllerError('无法启动 TigerVNC 桌面连接', 'open_vnc_failed', 500) from exc


class DebianControllerError(ValueError):
    def __init__(self, message: str, code: str = 'debian_error', status: int = 400, details: dict | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.details = details


def _preflight_item(check_id: str, status: str, code: str, **extra) -> dict:
    item = {'id': check_id, 'status': status, 'code': code, 'message': PREFLIGHT_MESSAGES.get(code, '')}
    item.update(extra)
    return item


def _safe_build_marker(value: object) -> int | str | None:
    return value if dreg._valid_build_marker(value) else None


def _probe_loopback_port_free(port: int) -> bool:
    """True when 127.0.0.1:<port> can be bound right now (socket closed immediately)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if pcompat.IS_WINDOWS and hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(('127.0.0.1', int(port)))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _share_inventory(share: dict) -> dict:
    """Read-only, content-free inventory of one registered share (H5).

    Lists only direct children with os.scandir (never follows links, never opens files);
    the host path itself is never returned.
    """
    raw_name = share.get('name') if isinstance(share, dict) else None
    item = {
        'name': raw_name[:64] if isinstance(raw_name, str) else '',
        'mode': 'rw' if isinstance(share, dict) and share.get('read_only') is False else 'ro',
        'enabled': bool(share.get('enabled', True)) if isinstance(share, dict) else False,
        'exists': False,
        'status': 'ok',
        'regular_files': 0,
        'total_bytes': 0,
        'truncated': False,
    }
    if not isinstance(share, dict) or share.get('invalid'):
        item['status'] = 'invalid_config'
        return item
    raw_path = share.get('path')
    if not isinstance(raw_path, str) or not raw_path or not Path(raw_path).is_absolute():
        item['status'] = 'invalid_config'
        return item
    path = Path(raw_path)
    try:
        if pcompat.is_reparse_or_symlink(path):
            item['exists'] = True
            item['status'] = 'symlink_rejected'
            return item
        info = os.lstat(path)
    except FileNotFoundError:
        item['status'] = 'missing'
        return item
    except (OSError, ValueError):
        item['status'] = 'unreadable'
        return item
    item['exists'] = True
    if not stat.S_ISDIR(info.st_mode):
        item['status'] = 'not_directory'
        return item
    count = 0
    total = 0
    scanned = 0
    try:
        def _count_entries(entries, *, dir_fd: int | None = None) -> None:
            nonlocal count, total, scanned
            for dent in entries:
                scanned += 1
                if scanned > MAX_STAT_ENTRIES:
                    item['truncated'] = True
                    break
                try:
                    if dent.is_symlink() or not dent.is_file(follow_symlinks=False):
                        continue
                    dstat = dent.stat(follow_symlinks=False)
                    if not stat.S_ISREG(dstat.st_mode):
                        continue
                    if pcompat.IS_WINDOWS and pcompat.is_reparse_or_symlink(Path(dent.path)):
                        continue
                    if dir_fd is not None and os.access in os.supports_dir_fd:
                        if not os.access(dent.name, os.R_OK, dir_fd=dir_fd):
                            continue
                    elif not os.access(dent.path if isinstance(dent.path, str) else str(path / dent.name), os.R_OK):
                        continue
                except (OSError, ValueError):
                    continue
                count += 1
                total += int(dstat.st_size)

        if pcompat.IS_WINDOWS:
            with os.scandir(path) as entries:
                _count_entries(entries)
        else:
            flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0)
            fd = os.open(path, flags)
            try:
                fst = os.fstat(fd)
                if fst.st_dev != info.st_dev or fst.st_ino != info.st_ino or not stat.S_ISDIR(fst.st_mode):
                    item['status'] = 'symlink_rejected'
                    return item
                with os.scandir(fd) as entries:
                    _count_entries(entries, dir_fd=fd)
            finally:
                os.close(fd)
    except (OSError, ValueError):
        item['status'] = 'unreadable'
    item['regular_files'] = count
    item['total_bytes'] = total
    return item


def _rotate_export_dir(target_dir: Path, keep: int = EXPORT_MAX_FILES) -> int:
    """Keep the newest `keep` manifests (name-matched regular files only); return removed count."""
    candidates: list[tuple[float, str]] = []
    try:
        with os.scandir(target_dir) as entries:
            for dent in entries:
                if not _EXPORT_NAME_RE.fullmatch(dent.name):
                    continue
                try:
                    if dent.is_symlink():
                        continue
                    info = dent.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    continue
                candidates.append((info.st_mtime, dent.name))
    except OSError:
        return 0
    candidates.sort(reverse=True)
    removed = 0
    for _mtime, fname in candidates[max(0, keep):]:
        old = target_dir / fname
        try:
            if not pcompat.is_reparse_or_symlink(old):
                old.unlink()
                removed += 1
        except OSError:
            continue
    return removed


class DebianController:
    """Thread-safe controller managing native Debian 13 VMs under state_dir/debian/."""

    def __init__(self, state_dir: Path, source_dir: Path, *, event_cb=None) -> None:
        self.state_dir = Path(state_dir)
        self.source_dir = Path(source_dir)
        self._event_cb = event_cb
        self.lock = threading.RLock()
        self.operations: dict[str, dict] = {}
        self.errors: dict[str, str] = {}
        # Viewer processes launched by this controller: pid -> Popen, plus pid -> (vm_name, mode)
        # kept under the same lock and evicted together (N5: one registry, not two).
        self._viewer_procs: dict[int, object] = {}
        self._viewer_meta: dict[int, tuple[str | None, str | None]] = {}
        self._viewer_procs_lock = threading.Lock()

    def _record_viewer_proc(self, proc: object, vm_name: str | None = None, viewer_mode: str | None = None) -> None:
        if proc is None:
            return
        pid = getattr(proc, 'pid', None)
        with self._viewer_procs_lock:
            for old_pid in list(self._viewer_procs):
                old_proc = self._viewer_procs.get(old_pid)
                poll = getattr(old_proc, 'poll', None)
                if callable(poll) and poll() is not None:
                    self._viewer_procs.pop(old_pid, None)
            for old_pid in list(self._viewer_meta):
                if old_pid not in self._viewer_procs:
                    self._viewer_meta.pop(old_pid, None)
            if type(pid) is int and pid > 1:
                self._viewer_procs[pid] = proc
                self._viewer_meta[pid] = (
                    vm_name if isinstance(vm_name, str) else None,
                    viewer_mode if viewer_mode in dreg.CLIPBOARD_MODES else None,
                )

    def _terminate_tracked_viewers(self, name: str, *, keep=None, wait: bool = True, timeout_s: float = 2.0) -> int:
        """Windows only (H3/N5): close viewers this controller launched for VM `name`.

        `keep(mode)` returning True spares a viewer; viewers with an unknown mode are never
        spared. Popen handles are used directly, so a recycled PID is never signalled;
        `proc.terminate()` issues TerminateProcess on Windows.
        Returns the number of viewers asked to close.
        """
        if not pcompat.IS_WINDOWS:
            return 0
        targets: list[tuple[int, object]] = []
        with self._viewer_procs_lock:
            for pid, proc in list(self._viewer_procs.items()):
                vm_name, mode = self._viewer_meta.get(pid, (None, None))
                if vm_name != name:
                    continue
                if keep is not None and mode is not None and keep(mode):
                    continue
                targets.append((pid, proc))
        closed = 0
        live: list[tuple[int, object]] = []
        for pid, proc in targets:
            poll = getattr(proc, 'poll', None)
            try:
                if callable(poll) and poll() is not None:
                    continue
                proc.terminate()
            except OSError:
                continue
            closed += 1
            live.append((pid, proc))
        if wait:
            deadline = time.monotonic() + max(0.0, timeout_s)
            for _pid, proc in live:
                remaining = max(0.0, deadline - time.monotonic())
                try:
                    proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                except OSError:
                    pass
        with self._viewer_procs_lock:
            for pid, proc in targets:
                if self._viewer_procs.get(pid) is proc:
                    self._viewer_procs.pop(pid, None)
                    self._viewer_meta.pop(pid, None)
        return closed

    def _tracked_viewer_vms(self) -> set[str]:
        with self._viewer_procs_lock:
            return {vm for pid, (vm, _mode) in self._viewer_meta.items() if vm and pid in self._viewer_procs}

    def _emit(self, vm: str, action: str, message: str, level: str = 'info') -> None:
        if callable(self._event_cb):
            self._event_cb(vm, action, message, level)

    def _status_file(self, vm_id: str) -> tuple[dict | None, bool]:
        """Return (status_dict_or_None, corrupt_flag)."""
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        path = vdir / 'status.json'
        if not path.exists() and not path.is_symlink():
            return {}, False
        try:
            data = registry.read_private(path)
            if isinstance(data, dict):
                return data, False
            return None, True
        except (ValueError, OSError):
            return None, True

    def _pid_probe(self, pid: object, predicate) -> tuple[str, int | None]:
        """Return ('match', pid), ('dead', None), ('other', None), or ('uncertain', None).

        If a PID is alive yet its argv cannot be read, return ('uncertain', None)
        so callers fail closed to 'unknown' instead of 'stopped'.
        """
        if type(pid) is not int or pid <= 1:
            return 'dead', None
        liveness = pcompat.is_pid_alive(pid)
        if liveness == 'dead':
            return 'dead', None
        if liveness == 'uncertain':
            return 'uncertain', None
        try:
            argv = process_identity.arguments(pid)
        except (OSError, ValueError):
            return 'uncertain', None
        if not argv:
            return 'uncertain', None
        return ('match', pid) if predicate(argv) else ('other', None)

    def _pid_matches(self, pid: object, predicate) -> int | None:
        kind, matched = self._pid_probe(pid, predicate)
        return matched if kind == 'match' else None

    def _launcher_probe(self, vm_id: str, status: dict) -> tuple[str, int | None]:
        return self._pid_probe(
            status.get('launcher_pid'),
            lambda argv: (
                any(Path(a).name == 'debian_launcher.py' for a in argv)
                and any(argv[i:i + 2] == ['--vm-id', vm_id] for i in range(len(argv) - 1))
            ),
        )

    def _vm_child_probe(self, vm_id: str, status: dict) -> tuple[str, int | None]:
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        expected_raw = str(vdir / 'disk.raw')
        expected_qcow2 = str(vdir / 'disk.qcow2')

        def _matches(argv: list[str]) -> bool:
            if any(Path(a).name == artifacts.HELPER_NAME for a in argv):
                return any(argv[i:i + 2] == ['--disk', expected_raw] for i in range(len(argv) - 1))
            if any(Path(a).name.lower() in ('qemu-system-x86_64.exe', 'qemu-system-x86_64') for a in argv):
                norm_qcow2 = os.path.normcase(expected_qcow2)
                norm_raw = os.path.normcase(expected_raw)
                for i in range(len(argv) - 1):
                    if argv[i] == '-drive':
                        for part in argv[i + 1].split(','):
                            if part.startswith('file='):
                                target = os.path.normcase(part[5:])
                                if target in (norm_qcow2, norm_raw):
                                    return True
            return False

        return self._pid_probe(status.get('vm_pid'), _matches)

    def _gvproxy_alive(self, vm_id: str, status: dict) -> int | None:
        expected_cfg = status.get('gvproxy_config')
        run_prefix = f'run-{vm_id[:8]}-'

        def _matches(argv: list[str]) -> bool:
            if not any(
                Path(a).name.lower() in ('gvproxy', 'gvproxy-darwin', 'gvproxy-windows.exe', 'gvproxy.exe')
                for a in argv
            ):
                return False
            cfg = _gvproxy_config_arg(argv)
            if not cfg:
                return False
            if isinstance(expected_cfg, str) and expected_cfg:
                if pcompat.IS_WINDOWS:
                    return os.path.normcase(cfg) == os.path.normcase(expected_cfg)
                return cfg == expected_cfg
            return any(part.startswith(run_prefix) for part in Path(cfg).parts)

        return self._pid_matches(status.get('gvproxy_pid'), _matches)

    def _live_state(self, vm_id: str) -> tuple[str, dict, int | None]:
        """Fail-closed live state inspection: never treat uncertain/locked state as stopped."""
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        status, corrupt = self._status_file(vm_id)
        locked = dreg.is_vm_run_locked(vdir)
        if corrupt or status is None:
            return 'unknown', {}, None

        l_kind, launcher_pid = self._launcher_probe(vm_id, status)
        v_kind, vm_pid = self._vm_child_probe(vm_id, status)

        if v_kind == 'uncertain' or l_kind == 'uncertain':
            return 'unknown', status, None

        if l_kind == 'match' and launcher_pid is not None:
            st = status.get('state')
            if st == 'stopping':
                return 'stopping', status, launcher_pid
            if st == 'starting':
                return 'starting', status, launcher_pid
            return 'running', status, launcher_pid

        # Only when positively verified that launcher is dead/other AND GoldDebianVM --disk matches this VM!
        if l_kind in ('dead', 'other') and v_kind == 'match' and vm_pid is not None:
            return 'orphaned', status, vm_pid

        # Fail closed whenever run.lock is held by an unknown holder!
        if locked:
            return 'unknown', status, None

        # Pre-spawn reservation still within grace window (5s) -> starting!
        if status.get('state') == 'starting':
            started = status.get('started_unix')
            if isinstance(started, (int, float)) and time.time() - started < 5.0:
                return 'starting', status, None

        if status.get('state') in ('failed', 'failed-closed'):
            return 'stopped', status, None
        return 'stopped', status, None

    def state(self) -> dict:
        with self.lock:
            gstatus = artifacts.golden_status(self.state_dir, source_dir=self.source_dir)
            try:
                reg = dreg.load_debian_registry(self.state_dir)
            except (dreg.DebianRegistryError, ValueError, OSError) as exc:
                raise DebianControllerError(str(exc), 'invalid_debian_registry', 500) from None

            vms = []
            stopped_names: list[str] = []
            for name, entry in sorted(reg['vms'].items()):
                vm_id = entry['vm_id']
                read_err: str | None = None
                try:
                    vm_state, status, _ = self._live_state(vm_id)
                    logical_gib, allocated_mib = dreg.disk_usage_mib(self.state_dir, vm_id, entry)
                    shares = dreg.read_debian_shares_for_ui(self.state_dir, vm_id)
                    vpn_summary = dreg.read_vpn_summary(self.state_dir, vm_id)
                except (dreg.DebianRegistryError, ValueError, OSError) as exc:
                    vm_state = 'unknown'
                    status = {}
                    logical_gib = entry.get('disk_gib', 16.0)
                    allocated_mib = 0.0
                    shares = []
                    vpn_summary = None
                    read_err = f'虚拟机状态或配置文件异常：{str(exc)[:120]}'
                is_active = vm_state in ('starting', 'running', 'stopping')
                active_shares = status.get('active_shares', []) if is_active else []
                pkt = status.get('packet_stats') if isinstance(status.get('packet_stats'), dict) else {}
                last_err = read_err or self.errors.get(name)
                if not last_err and status.get('state') in ('failed', 'failed-closed'):
                    last_err = f'上次启动或运行异常退出（{status.get("error_type") or "unknown"}）'
                elif not last_err and vm_state == 'orphaned':
                    last_err = '检测到启动器已退出但虚拟化引擎仍在运行（孤儿进程），请先安全回收再启动'
                elif not last_err and vm_state == 'unknown':
                    last_err = '虚拟机运行锁或进程状态异常，已锁定删除与修改操作，请先核查进程'

                op = self.operations.get(name)
                maint_mode = _active_maintenance_mode(status, is_active, op)
                headless_eff = _is_status_headless(status, is_active, op)
                clipboard_applicable = not headless_eff
                clip_mode_cfg = dreg.resolve_clipboard_mode(entry)
                clip_mode_eff = _effective_clipboard_mode(status, entry, is_active, headless_eff)
                clip_cfg = clip_mode_cfg != 'off'
                clip_eff = _effective_clipboard(status, is_active) if clipboard_applicable else None
                if vm_state == 'stopped':
                    stopped_names.append(name)
                raw_enforced = status.get('clipboard_guest_enforced')
                clip_guest_enforced = (
                    raw_enforced if (is_active and clipboard_applicable and type(raw_enforced) is bool) else None
                )
                vdir = dreg.vm_dir(self.state_dir, vm_id)
                tx_exists, tx_doc, tx_corrupt = utx.inspect_transaction(vdir, expected_vm_id=vm_id)
                upgrade_recovery_req = bool((not is_active) and (maint_mode is None) and (tx_exists or tx_corrupt))
                upgrade_recovery_mode = utx.recovery_mode_for_tx(tx_doc, tx_corrupt) if upgrade_recovery_req else None
                _, _, live_pid = (vm_state, status, status.get('launcher_pid')) if is_active else (vm_state, status, None)
                if type(live_pid) is not int or live_pid <= 1:
                    live_pid = None
                can_force_stop = _compute_can_force_stop(status, vm_state, live_pid, maint_mode)

                claude_upgrade: dict | None = None
                if maint_mode == 'upgrade-claude':
                    phase = status.get('upgrade_phase')
                    if type(phase) is not str or phase not in utx.ALL_PHASES:
                        phase = 'preparing_backup'
                    tgt = status.get('upgrade_target')
                    if type(tgt) is not str or tgt not in utx.VALID_TARGETS:
                        tgt = (op.get('upgrade_target') if isinstance(op, dict) else None) or 'all'
                    claude_upgrade = {
                        'active': True,
                        'result_id': None,
                        'target': tgt,
                        'phase': phase,
                        'overall_status': None,
                        'disk_outcome': None,
                        'desktop': None,
                        'cli': None,
                        'error_code': None,
                        'backup_created': bool(tx_doc and tx_doc.get('state') not in ('preparing_backup',)),
                        'rolled_back': False,
                        'started_at': (tx_doc.get('started_at') if tx_doc else None) or (op.get('started_at') if isinstance(op, dict) else None),
                        'finished_at': None,
                    }
                elif upgrade_recovery_req:
                    is_committed_rec = upgrade_recovery_mode in ('cleanup_commit', 'manual_inspection_commit')
                    claude_upgrade = {
                        'active': False,
                        'result_id': tx_doc.get('result_id') if tx_doc else None,
                        'target': tx_doc.get('target') if tx_doc else 'all',
                        'phase': 'cleanup_pending' if upgrade_recovery_mode in ('cleanup_commit', 'cleanup_rollback') else 'recovery_required',
                        'overall_status': (
                            ((tx_doc.get('pending_summary') or {}).get('overall_status') if tx_doc else 'ok')
                            if is_committed_rec else 'failed'
                        ),
                        'disk_outcome': (
                            'committed' if is_committed_rec
                            else ('rolled_back' if upgrade_recovery_mode == 'cleanup_rollback' else 'recovery_required')
                        ),
                        'desktop': (tx_doc.get('pending_summary') or {}).get('desktop') if tx_doc else None,
                        'cli': (tx_doc.get('pending_summary') or {}).get('cli') if tx_doc else None,
                        'error_code': (tx_doc.get('last_error') if tx_doc else None) or 'recovery_required',
                        'backup_created': bool(tx_doc and (tx_doc.get('backup_inode') is not None or tx_doc.get('snapshot_id') is not None)),
                        'rolled_back': upgrade_recovery_mode == 'cleanup_rollback',
                        'started_at': tx_doc.get('started_at') if tx_doc else None,
                        'finished_at': tx_doc.get('updated_at') if tx_doc else None,
                    }
                else:
                    last_sum = utx.read_last_summary(vdir)
                    if last_sum is not None:
                        claude_upgrade = {
                            'active': False,
                            'result_id': last_sum['result_id'],
                            'target': last_sum['target'],
                            'phase': 'done' if last_sum['overall_status'] in ('ok', 'already_latest', 'partial') else 'failed',
                            'overall_status': last_sum['overall_status'],
                            'disk_outcome': last_sum['disk_outcome'],
                            'desktop': last_sum['desktop'],
                            'cli': last_sum['cli'],
                            'error_code': last_sum['error_code'],
                            'backup_created': last_sum['backup_created'],
                            'rolled_back': last_sum['rolled_back'],
                            'started_at': last_sum['started_at'],
                            'finished_at': last_sum['finished_at'],
                        }

                vms.append({
                    'id': name,
                    'vm_id': vm_id,
                    'name': name,
                    'engine': entry.get('engine', artifacts.active_engine_name()),
                    'os': entry.get('os', artifacts.active_guest_os()),
                    'state': vm_state,
                    'maintenance_mode': maint_mode,
                    'upgrade_recovery_required': upgrade_recovery_req,
                    'upgrade_recovery_mode': upgrade_recovery_mode,
                    'can_force_stop': can_force_stop,
                    'claude_upgrade': claude_upgrade,
                    'headless_effective': headless_eff,
                    'headless_ready': bool(vm_state == 'running' and headless_eff and status.get('headless_ready')),
                    'cpu': entry['cpus'],
                    'memory_gib': entry['memory_gib'],
                    'disk_gib': logical_gib or entry.get('disk_gib', 16.0),
                    'allocated_mib': allocated_mib,
                    'vnc_port': None if headless_eff else entry['vnc_port'],
                    'vnc_ready': False if headless_eff else bool(vm_state == 'running' and status.get('vnc_ready')),
                    'vpn_configured': bool(entry.get('vpn_configured')),
                    'vpn_summary': vpn_summary,
                    'clipboard_mode': clip_mode_cfg,
                    'clipboard_mode_effective': clip_mode_eff,
                    'clipboard_enabled': clip_cfg,
                    'clipboard_applicable': clipboard_applicable,
                    'clipboard_effective': clip_eff,
                    'clipboard_guest_enforced': clip_guest_enforced,
                    'clipboard_locked': False,
                    'clipboard_locked_reason': None,
                    'stale_helper_binary': bool(is_active and status.get('stale_helper_binary')),
                    'network': {
                        'runtime_mode': status.get('network_mode') if is_active else None,
                        'mode': status.get('network_mode', 'protected' if entry.get('vpn_configured') else 'offline'),
                        'protected': True,
                        'packet_counters': pkt.get('counters', {}),
                        'active_flows': pkt.get('flows', 0),
                    },
                    'shares': shares,
                    'active_shares': active_shares,
                    'busy': name in self.operations or vm_state in ('starting', 'stopping'),
                    'operation': self.operations.get(name),
                    'last_error': last_err,
                    'created_at': entry.get('created_at'),
                })

            golden_op_raw = (self.operations.get('__golden__') or {}).get('action')
            golden_op = golden_op_raw if golden_op_raw in ('prepare-ensure-tools', 'prepare-import', 'build-golden') else None
            result = {
                'ok': True,
                'engine': gstatus,
                'golden_operation': golden_op,
                'golden_rollback_active': golden_op_raw == 'golden-rollback',
                'golden_build': self.golden_build_status(),
                'vms': vms,
            }
        # Windows: a VM that has stopped must not keep a tracked viewer window (N5). Signals are
        # sent outside self.lock and without waiting.
        if pcompat.IS_WINDOWS and stopped_names:
            tracked = self._tracked_viewer_vms()
            for stopped in stopped_names:
                if stopped in tracked:
                    self._terminate_tracked_viewers(stopped, wait=False)
        return result

    def _golden_build_path(self) -> Path:
        return artifacts.debian_root(self.state_dir) / 'golden-build.json'

    def _builder_pid(self, job: dict) -> int | None:
        pid = job.get('pid')
        jid = job.get('job_id')
        if type(pid) is not int or pid <= 1 or type(jid) is not str:
            return None
        return self._pid_matches(
            pid,
            lambda argv: (
                any(Path(a).name == 'debian_builder.py' for a in argv)
                and any(argv[i:i + 2] == ['--job-id', jid] for i in range(len(argv) - 1))
            ),
        )

    def _builder_alive(self, job: dict) -> bool:
        return self._builder_pid(job) is not None

    def golden_build_status(self) -> dict | None:
        path = self._golden_build_path()
        try:
            job = registry.read_private(path)
        except (ValueError, OSError):
            return None
        if not isinstance(job, dict):
            return None
        phase = job.get('phase')
        active_phases = ('queued', 'preparing_tools', 'downloading_debian', 'compiling_engine', 'extracting_disk',
                         'installing_desktop_claude', 'importing_golden')
        if phase in active_phases and not self._builder_alive(job):
            # Bounded 15s grace window for pre-spawn queued state (pid=None); never stays stuck forever!
            if phase == 'queued' and job.get('pid') is None:
                started_at = job.get('started_at')
                try:
                    age = (datetime.now(timezone.utc) - datetime.fromisoformat(str(started_at))).total_seconds()
                except ValueError:
                    age = 999.0
                if 0 <= age < 15.0:
                    return {**job, 'active': True}
            return {
                **job,
                'phase': 'interrupted',
                'active': False,
                'message': '母镜像构建进程已退出，未完成构建；可重新发起构建。',
            }
        return {
            **job,
            'active': phase in active_phases,
        }

    def start_golden_build(self, payload: dict) -> dict:
        allowed = {'disk_gib', 'proxy_port', 'staged_tar', 'staged_image', 'mirror', 'build_timeout_seconds'}
        if type(payload) is not dict or set(payload) - allowed:
            raise DebianControllerError('构建母镜像请求格式错误')
        disk_gib = payload.get('disk_gib', 16)
        if type(disk_gib) is not int or not 12 <= disk_gib <= 64:
            raise DebianControllerError('母镜像磁盘容量必须是 12 到 64 GiB 之间的整数')
        proxy_port = payload.get('proxy_port')
        if proxy_port is not None and (type(proxy_port) is not int or not 1024 <= proxy_port <= 65535):
            raise DebianControllerError('本机回环代理端口必须是 1024 到 65535 之间的整数')
        build_timeout_seconds = payload.get('build_timeout_seconds')
        if 'build_timeout_seconds' in payload:
            if type(build_timeout_seconds) is not int or not 300 <= build_timeout_seconds <= 7200:
                raise DebianControllerError('构建超时上限必须是 300 到 7200 秒之间的整数')
        try:
            mirror = artifacts.validate_debian_mirror(payload.get('mirror'))
        except artifacts.DebianArtifactError as exc:
            raise DebianControllerError(str(exc), exc.code, 400) from None
        staged_image = payload.get('staged_image') if 'staged_image' in payload else payload.get('staged_tar')
        if staged_image is not None:
            if type(staged_image) is not str:
                raise DebianControllerError('本地 Debian 镜像路径格式无效')
            try:
                registry.safe_path(Path(staged_image), must_exist=True)
            except ValueError as exc:
                raise DebianControllerError(str(exc), 'invalid_staged_tar', 400) from None

        with self.lock:
            if '__golden__' in self.operations:
                raise DebianControllerError('已有母镜像准备或构建任务正在进行中，请稍候', 'busy', 409)
            current = self.golden_build_status()
            if current and current.get('active'):
                raise DebianControllerError('已有 Debian 13 母镜像正在构建中，请等待当前任务完成', 'busy', 409)
            self.operations['__golden__'] = {'action': 'build-golden', 'started_at': _now_iso()}

        try:
            job_id = uuid.uuid4().hex
            status_path = self._golden_build_path()
            deb_root = artifacts.debian_root(self.state_dir)
            registry.private_dir(deb_root)
            cancel_file = deb_root / f'cancel-{job_id}.request'
            try:
                cancel_file.unlink()
            except FileNotFoundError:
                pass
            logs_dir = self.state_dir / 'logs'
            registry.private_dir(logs_dir)
            logfile = logs_dir / f'debian-golden-{job_id[:8]}-{uuid.uuid4().hex[:6]}.log'
            if pcompat.is_reparse_or_symlink(logfile):
                raise DebianControllerError('构建日志路径异常', 'unsafe_log', 500)

            builder = registry.safe_path(self.source_dir / 'debian_builder.py', must_exist=True)
            argv = [
                sys.executable, '-B', str(builder),
                '--state-dir', str(self.state_dir),
                '--source-dir', str(self.source_dir),
                '--disk-gib', str(disk_gib),
                '--status-file', str(status_path),
                '--cancel-file', str(cancel_file),
                '--job-id', job_id,
            ]
            if proxy_port is not None:
                argv.extend(['--proxy-port', str(proxy_port)])
            if build_timeout_seconds is not None:
                argv.extend(['--build-timeout', str(build_timeout_seconds)])
            if mirror != 'official':
                argv.extend(['--mirror', mirror])
            if staged_image is not None:
                argv.extend(['--debian-image' if pcompat.IS_WINDOWS else '--debian-tar-xz', staged_image])

            env = pcompat.clean_subprocess_env()
            timeout_override = os.environ.get('GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS', '').strip()
            if timeout_override.isdigit() and 1 <= len(timeout_override) <= 5:
                env['GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS'] = timeout_override
            if build_timeout_seconds is not None:
                effective_timeout = build_timeout_seconds
            elif timeout_override.isdigit() and 1 <= len(timeout_override) <= 5:
                effective_timeout = max(300, min(7200, int(timeout_override)))
            else:
                effective_timeout = 3600 if pcompat.windows_tcg_dev_enabled() else 1800

            # Prepare log file BEFORE writing queued record and spawning worker.
            now_iso = _now_iso()
            job = {
                'version': 1,
                'job_id': job_id,
                'pid': None,
                'phase': 'queued',
                'progress': 2,
                'message': '已启动 Debian 13 母镜像构建任务，正在准备官方镜像…',
                'started_at': now_iso,
                'updated_at': now_iso,
                'timeout_seconds': effective_timeout,
                'error': None,
            }
            try:
                with logfile.open('x', encoding='utf-8') as log:
                    pcompat.harden_private_path(logfile, is_dir=False)
                    # Write queued record BEFORE spawning worker so parent NEVER overwrites worker's terminal failure!
                    registry.write_private(status_path, job)
                    proc = subprocess.Popen(
                        argv,
                        stdin=subprocess.DEVNULL,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        env=env,
                        cwd=str(self.source_dir),
                        **pcompat.popen_detached_kwargs(),
                    )
                _reap_process(proc)
            except OSError as exc:
                try:
                    registry.write_private(status_path, {
                        **job,
                        'phase': 'failed',
                        'progress': 0,
                        'message': '无法启动母镜像构建进程',
                        'updated_at': _now_iso(),
                        'error': type(exc).__name__,
                    })
                except (ValueError, OSError):
                    pass
                raise DebianControllerError('无法启动母镜像构建进程', 'build_spawn_failed', 500) from None
        finally:
            with self.lock:
                self.operations.pop('__golden__', None)

        self._emit('debian-golden', 'build', '已启动从零构建 Debian 13 + Claude Desktop 母镜像任务')
        return {'ok': True, 'job': {**job, 'pid': proc.pid, 'active': True}}

    def cancel_golden_build(self, payload: dict | None = None) -> dict:
        if payload is not None and (type(payload) is not dict or payload != {}):
            raise DebianControllerError('取消母镜像构建请求格式错误')
        with self.lock:
            job = self.golden_build_status()
            if not job or not job.get('active'):
                raise DebianControllerError('当前没有正在运行的 Debian 母镜像构建任务', 'wrong_state', 409)
            pid = self._builder_pid(job)
            if pid is None:
                raise DebianControllerError('母镜像构建进程尚未就绪或已退出，无法取消', 'wrong_state', 409)
            job_id = str(job.get('job_id') or '')
            if pcompat.IS_WINDOWS:
                if not job_id or not all(c in '0123456789abcdef' for c in job_id):
                    raise DebianControllerError('母镜像构建任务标识无效，无法取消', 'cancel_failed', 500)
                cancel_file = artifacts.debian_root(self.state_dir) / f'cancel-{job_id}.request'
                registry.write_private(cancel_file, {'job_id': job_id, 'requested_at': time.time()})
                # Give cooperative cancel loop a full 30s cleanup window asynchronously
                # so the HTTP call returns promptly while builder finishes QEMU/job cleanup (P2-3).
                def _escalate_cancel(target_job: dict, target_pid: int) -> None:
                    deadline = time.monotonic() + 30.0
                    while time.monotonic() < deadline and self._builder_pid(target_job) == target_pid:
                        time.sleep(0.5)
                    if self._builder_pid(target_job) == target_pid:
                        try:
                            pcompat.terminate_pid(target_pid)
                        except OSError:
                            pass

                threading.Thread(target=_escalate_cancel, args=(dict(job), pid), daemon=True).start()
            else:
                try:
                    pgid = os.getpgid(pid)
                    if pgid <= 1 or pgid == os.getpgrp():
                        os.kill(pid, signal.SIGTERM)
                    else:
                        os.killpg(pgid, signal.SIGTERM)
                except ProcessLookupError:
                    raise DebianControllerError('母镜像构建进程已退出', 'wrong_state', 409) from None
                except PermissionError:
                    raise DebianControllerError('无权终止母镜像构建进程', 'cancel_failed', 500) from None

        self._emit('debian-golden', 'cancel', '已请求取消 Debian 13 母镜像构建任务')
        return {'ok': True, 'job_id': job_id, 'message': '已发送取消信号，正在停止母镜像构建任务'}

    def prepare_golden(self, payload: dict) -> dict:
        if type(payload) is not dict:
            raise DebianControllerError('母镜像准备请求格式错误')
        mode = payload.get('mode')
        if mode == 'import':
            if set(payload) - {'mode', 'disk_path', 'efi_path', 'label'}:
                raise DebianControllerError('导入母镜像参数无效')
            disk_path = payload.get('disk_path')
            efi_path = payload.get('efi_path')
            if type(disk_path) is not str or type(efi_path) is not str:
                raise DebianControllerError('请提供规范的母镜像 disk.raw 和 efi-vars.bin 绝对路径')
            try:
                src_disk = registry.safe_path(Path(disk_path), must_exist=True)
                src_efi = registry.safe_path(Path(efi_path), must_exist=True)
            except ValueError as exc:
                raise DebianControllerError(str(exc), 'invalid_import_source', 400) from None
            deb_root = artifacts.debian_root(self.state_dir).resolve(strict=False)
            for candidate in (src_disk, src_efi):
                if candidate == deb_root or deb_root in candidate.parents:
                    raise DebianControllerError('不能从应用私有 Debian 目录内部导入母镜像文件', 'invalid_import_source', 400)

            with self.lock:
                if '__golden__' in self.operations:
                    raise DebianControllerError('已有母镜像准备或构建任务正在进行中，请稍候', 'busy', 409)
                current = self.golden_build_status()
                if current and current.get('active'):
                    raise DebianControllerError('已有 Debian 13 母镜像正在构建中，请等待当前任务完成', 'busy', 409)
                self.operations['__golden__'] = {'action': 'prepare-import', 'started_at': _now_iso()}

            build_lock_fd: int | None = None
            try:
                try:
                    build_lock_fd = debian_builder.acquire_build_lock(self.state_dir)
                    meta = artifacts.import_golden_template(
                        self.state_dir,
                        src_disk,
                        src_efi,
                        label=str(payload['label']) if payload.get('label') else None,
                        qemu_img_bin=artifacts.locate_qemu_img_binary(self.state_dir, source_dir=self.source_dir) if pcompat.IS_WINDOWS else None,
                        build_lock_held=True,
                    )
                    if not pcompat.IS_WINDOWS:
                        artifacts.ensure_helper_binary(self.source_dir, artifacts.debian_root(self.state_dir) / 'bin')
                except (artifacts.DebianArtifactError, ValueError, OSError) as exc:
                    code = getattr(exc, 'code', 'golden_import_failed')
                    status = 409 if code == 'build_in_progress' else 400
                    raise DebianControllerError(str(exc), code, status) from None
            finally:
                debian_builder.release_build_lock(build_lock_fd)
                with self.lock:
                    self.operations.pop('__golden__', None)

            self._emit('debian-golden', 'prepare', '已通过写时复制发布新代际 Debian 13 母镜像')
            return {'ok': True, 'template': meta, 'engine': artifacts.golden_status(self.state_dir, source_dir=self.source_dir)}

        if mode == 'ensure-tools':
            if set(payload) - {'mode', 'download_mihomo', 'download_gvproxy', 'staged_mihomo_gz', 'proxy_port'}:
                raise DebianControllerError('工具准备参数无效')
            allow_dl_mihomo = payload.get('download_mihomo') is True
            allow_dl_gvproxy = payload.get('download_gvproxy', allow_dl_mihomo) is True
            proxy_port = payload.get('proxy_port')
            if proxy_port is not None and (type(proxy_port) is not int or not 1024 <= proxy_port <= 65535):
                raise DebianControllerError('代理端口无效')
            staged = Path(payload['staged_mihomo_gz']) if isinstance(payload.get('staged_mihomo_gz'), str) else None

            with self.lock:
                if '__golden__' in self.operations:
                    raise DebianControllerError('已有母镜像准备或构建任务正在进行中，请稍候', 'busy', 409)
                current = self.golden_build_status()
                if current and current.get('active'):
                    raise DebianControllerError('已有 Debian 13 母镜像正在构建中，请等待当前任务完成', 'busy', 409)
                self.operations['__golden__'] = {'action': 'prepare-ensure-tools', 'started_at': _now_iso()}

            build_lock_fd: int | None = None
            try:
                try:
                    build_lock_fd = debian_builder.acquire_build_lock(self.state_dir)
                    if pcompat.IS_WINDOWS:
                        if not pcompat.windows_tcg_dev_enabled() and not pcompat.check_whpx_available():
                            raise artifacts.DebianArtifactError(
                                'whpx_unavailable',
                                'Windows 虚拟机监控程序平台（WHPX）未启用；请在 Windows 功能中开启后重启电脑',
                            )
                        if (artifacts.locate_qemu_binary(self.state_dir, source_dir=self.source_dir) is None
                                or artifacts.locate_qemu_img_binary(self.state_dir, source_dir=self.source_dir) is None
                                or artifacts.locate_ovmf_firmware(self.state_dir, source_dir=self.source_dir) is None):
                            raise artifacts.DebianArtifactError('qemu_missing', '缺少 QEMU、qemu-img 或 OVMF UEFI 固件组件')
                        artifacts.ensure_debian_gvproxy(
                            self.state_dir,
                            allow_download=allow_dl_gvproxy,
                            source_dir=self.source_dir,
                            proxy_port=proxy_port,
                        )
                    else:
                        artifacts.ensure_helper_binary(self.source_dir, artifacts.debian_root(self.state_dir) / 'bin')
                        artifacts.ensure_debian_gvproxy(
                            self.state_dir,
                            allow_download=allow_dl_gvproxy,
                            proxy_port=proxy_port,
                        )
                    if allow_dl_mihomo or staged is not None:
                        artifacts.ensure_mihomo_linux(
                            self.state_dir,
                            allow_download=allow_dl_mihomo,
                            staged_gz=staged,
                            proxy_port=proxy_port,
                        )
                except (artifacts.DebianArtifactError, ValueError, OSError) as exc:
                    code = getattr(exc, 'code', 'tools_prepare_failed')
                    raise DebianControllerError(str(exc), code, 409) from None
            finally:
                debian_builder.release_build_lock(build_lock_fd)
                with self.lock:
                    self.operations.pop('__golden__', None)

            done_msg = (
                '已校验 QEMU/OVMF/WHPX、官方 Windows gvproxy 与 Mihomo AMD64'
                if pcompat.IS_WINDOWS
                else '已编译签名 GoldDebianVM、验签 Red Hat gvproxy 并校验 Mihomo'
            )
            self._emit('debian-golden', 'prepare', done_msg)
            return {'ok': True, 'engine': artifacts.golden_status(self.state_dir, source_dir=self.source_dir)}

        raise DebianControllerError('不支持的母镜像准备模式（仅支持 import 或 ensure-tools）')

    def get_download_cache(self) -> dict:
        with self.lock:
            busy = bool(self.operations or (self.golden_build_status() or {}).get('active'))
        res = artifacts.inspect_or_clear_download_cache(self.state_dir, dry_run=True)
        res['busy'] = busy
        return res

    def clear_download_cache(self, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) - {'dry_run'}:
            raise DebianControllerError('清理下载缓存请求格式无效')
        dry_run = payload.get('dry_run', False)
        if type(dry_run) is not bool:
            raise DebianControllerError('dry_run 参数必须是布尔值')
        if dry_run:
            return self.get_download_cache()

        with self.lock:
            if '__golden__' in self.operations or self.operations:
                raise DebianControllerError('已有母镜像准备或虚拟机操作正在进行中，无法清理下载缓存', 'busy', 409)
            current = self.golden_build_status()
            if current and current.get('active'):
                raise DebianControllerError('已有 Debian 13 母镜像正在构建中，无法清理下载缓存', 'build_in_progress', 409)
            self.operations['__golden__'] = {'action': 'clear-cache', 'started_at': _now_iso()}

        build_lock_fd: int | None = None
        try:
            try:
                build_lock_fd = debian_builder.acquire_build_lock(self.state_dir)
                res = artifacts.inspect_or_clear_download_cache(self.state_dir, dry_run=False)
            except (artifacts.DebianArtifactError, ValueError, OSError) as exc:
                code = getattr(exc, 'code', 'cache_clear_failed')
                status = 409 if code == 'build_in_progress' else 500
                raise DebianControllerError(str(exc), code, status) from None
        finally:
            debian_builder.release_build_lock(build_lock_fd)
            with self.lock:
                self.operations.pop('__golden__', None)

        self._emit(
            'debian-golden',
            'cache-clear',
            f'已清理未完成下载分片 {res["part_files_count"]} 项及失效构建目录 {res["stale_dirs_count"]} 项',
        )
        return res

    def create_vm(self, payload: dict, *, existing_other_names: set[str] | None = None) -> dict:
        allowed = {'name', 'cpus', 'memory_gib', 'vpn_configuration_id', 'acknowledge_normalization',
                   'acknowledge_insecure_tls'}
        if type(payload) is not dict or set(payload) - allowed:
            raise DebianControllerError('新建 Debian VM 请求格式错误')
        name = payload.get('name')
        cpus = payload.get('cpus', 4)
        memory_gib = payload.get('memory_gib', 4)
        vpn_id = payload.get('vpn_configuration_id')
        ack_norm = payload.get('acknowledge_normalization', False)
        ack_insecure = payload.get('acknowledge_insecure_tls', False)
        if vpn_id is not None and type(vpn_id) is not str:
            raise DebianControllerError('VPN 配置票据格式无效')
        if type(ack_norm) is not bool:
            raise DebianControllerError('规范化确认参数格式无效')
        if type(ack_insecure) is not bool:
            raise DebianControllerError('关闭证书校验的确认参数格式无效')
        try:
            registry.validate_name(name)
        except ValueError as exc:
            raise DebianControllerError(str(exc), 'invalid_name', 400) from None

        with self.lock:
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作', 'busy', 409)
            self.operations[name] = {'action': 'create', 'started_at': _now_iso()}

        try:
            try:
                created = dreg.create_debian_vm(
                    self.state_dir,
                    name=name,
                    cpus=cpus,
                    memory_gib=memory_gib,
                    vpn_configuration_id=vpn_id,
                    acknowledge_normalization=ack_norm,
                    acknowledge_insecure_tls=ack_insecure,
                    existing_other_names=existing_other_names,
                    source_dir=self.source_dir,
                )
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            except artifacts.DebianArtifactError as exc:
                raise DebianControllerError(str(exc), exc.code, 409) from None
        finally:
            with self.lock:
                self.operations.pop(name, None)
        self._emit(name, 'create', f'已秒级克隆新建 Debian 13 虚拟机（{cpus} vCPU / {memory_gib} GiB）')
        return {'ok': True, 'vm': created}

    def _guard_maintenance_and_recovery(
        self,
        vm_id: str,
        vm_state: str,
        status: dict | None,
        pid: int | None,
        op: dict | None,
        *,
        route: str,
    ) -> None:
        """Unified maintenance & transaction recovery gate across ALL mutating routes (PLAN_013 §5.1).

        Fixed precedence:
        1. Active maintenance / maintenance reservation
        2. No active instance + unresolved claude-upgrade-transaction.json
        3. Caller continues with normal state & capability gates
        """
        is_active = vm_state in ('starting', 'running', 'stopping')
        maint_mode = _active_maintenance_mode(status, is_active, op)
        if maint_mode == 'upgrade-claude':
            if route in ('start', 'upgrade-claude'):
                raise DebianControllerError('此虚拟机正在升级 Claude，请等待完成', 'upgrade_in_progress', 409)
            if route == 'force-stop':
                if not _compute_can_force_stop(status, vm_state, pid, maint_mode):
                    raise DebianControllerError('当前阶段暂不可强制停止，请稍候', 'force_stop_unavailable', 409)
                return
            raise DebianControllerError('此虚拟机正在执行 Claude 原地升级，暂不可执行此操作', 'maintenance_mode_active', 409)

        if not is_active:
            vdir = dreg.vm_dir(self.state_dir, vm_id)
            tx_exists, _tx_doc, tx_corrupt = utx.inspect_transaction(vdir)
            if tx_exists or tx_corrupt:
                if route in ('recover-upgrade',) or (route == 'recover' and vm_state == 'orphaned'):
                    return
                raise DebianControllerError(
                    '检测到上次 Claude 升级未完成，请先执行恢复操作',
                    'recovery_required',
                    409,
                )

    def bind_vpn(self, name: str, payload: dict) -> dict:
        if (type(payload) is not dict
                or not {'vpn_configuration_id'} <= set(payload) <= {'vpn_configuration_id', 'acknowledge_normalization',
                                                                    'acknowledge_insecure_tls'}
                or type(payload['vpn_configuration_id']) is not str
                or type(payload.get('acknowledge_normalization', False)) is not bool
                or type(payload.get('acknowledge_insecure_tls', False)) is not bool):
            raise DebianControllerError('绑定 VPN 节点请求格式错误')
        ack_norm = payload.get('acknowledge_normalization', False) is True
        ack_insecure = payload.get('acknowledge_insecure_tls', False) is True

        with self.lock:
            entry = self._require_entry(name)
            vm_id = entry['vm_id']
            cur_op = self.operations.get(name)
            vm_state, status, pid = self._live_state(vm_id)
            self._guard_maintenance_and_recovery(vm_id, vm_state, status, pid, cur_op, route='bind-vpn')
            if cur_op is not None:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再绑定 VPN', 'busy', 409)
            if vm_state != 'stopped':
                raise DebianControllerError('修改独立 VPN 节点前请先确保虚拟机已完全关机', 'wrong_state', 409)
            self.operations[name] = {'action': 'bind-vpn', 'started_at': _now_iso()}

        try:
            vdir = dreg.vm_dir(self.state_dir, vm_id)
            try:
                with pcompat.control_lock(vdir, timeout=3.0):
                    cur_state, cur_st, cur_pid = self._live_state(vm_id)
                    self._guard_maintenance_and_recovery(vm_id, cur_state, cur_st, cur_pid, None, route='bind-vpn')
                    if cur_state != 'stopped' or dreg.is_vm_run_locked(vdir):
                        raise DebianControllerError('修改独立 VPN 节点前请先确保虚拟机已完全关机', 'wrong_state', 409)
                    res = dreg.bind_debian_vpn(
                        self.state_dir,
                        name,
                        payload['vpn_configuration_id'],
                        acknowledge_normalization=ack_norm,
                        acknowledge_insecure_tls=ack_insecure,
                    )
            except TimeoutError:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再绑定 VPN', 'busy', 409) from None
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
        finally:
            with self.lock:
                self.operations.pop(name, None)

        self._emit(name, 'vpn', '已原子绑定独立 VPN 节点与数据包硬锁策略（下次启动生效）')
        return res

    def save_shares(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) - {'shares', 'acknowledge_write'}:
            raise DebianControllerError('共享目录请求格式错误')
        with self.lock:
            entry = self._require_entry(name)
            vm_id = entry['vm_id']
            cur_op = self.operations.get(name)
            vm_state, status, pid = self._live_state(vm_id)
            self._guard_maintenance_and_recovery(vm_id, vm_state, status, pid, cur_op, route='save-shares')
            if cur_op is not None:
                raise DebianControllerError('此 VM 正在执行操作，请稍后保存', 'busy', 409)
            self.operations[name] = {'action': 'save-shares', 'started_at': _now_iso()}

        try:
            vdir = dreg.vm_dir(self.state_dir, vm_id)
            try:
                with pcompat.control_lock(vdir, timeout=3.0):
                    cur_state, cur_st, cur_pid = self._live_state(vm_id)
                    self._guard_maintenance_and_recovery(vm_id, cur_state, cur_st, cur_pid, None, route='save-shares')
                    shares = dreg.save_debian_shares(
                        self.state_dir,
                        name,
                        payload.get('shares'),
                        acknowledge_write=payload.get('acknowledge_write') is True,
                    )
            except TimeoutError:
                raise DebianControllerError('此 VM 正在执行操作，请稍后保存', 'busy', 409) from None
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            vm_state, _, _ = self._live_state(vm_id)
        finally:
            with self.lock:
                self.operations.pop(name, None)

        share_via = '隔离共享通道' if pcompat.IS_WINDOWS else 'VirtioFS'
        msg = '共享配置已保存；关机后下次启动生效' if vm_state != 'stopped' else f'共享配置已保存，下次启动时通过 {share_via} 挂载'
        self._emit(name, 'shares', '已更新 Debian VM 共享目录配置')
        return {'ok': True, 'shares': shares, 'message': msg}

    def set_clipboard(self, name: str, payload: dict) -> dict:
        """Persist a VM's clipboard mode: {enabled}, {mode} or a consistent {enabled, mode} (H1/H2)."""
        bad_request = DebianControllerError(
            '剪贴板设置请求格式错误：enabled 须为布尔值，mode 须为 off / host_to_guest / bidirectional，且二者须一致',
            'invalid_clipboard_setting', 400,
        )
        if type(payload) is not dict or not payload or set(payload) - {'enabled', 'mode'}:
            raise bad_request
        enabled = payload.get('enabled') if 'enabled' in payload else None
        mode = payload.get('mode') if 'mode' in payload else None
        if 'enabled' in payload and type(enabled) is not bool:
            raise bad_request
        if 'mode' in payload and (type(mode) is not str or mode not in dreg.CLIPBOARD_MODES):
            raise bad_request
        if enabled is not None and mode is not None and enabled != (mode != 'off'):
            raise bad_request
        with self.lock:
            entry = self._require_entry(name)
            vm_id = entry['vm_id']
            cur_op = self.operations.get(name)
            vm_state, status, pid = self._live_state(vm_id)
            self._guard_maintenance_and_recovery(vm_id, vm_state, status, pid, cur_op, route='set-clipboard')
            if cur_op is not None:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再修改剪贴板设置', 'busy', 409)
            self.operations[name] = {'action': 'clipboard', 'started_at': _now_iso()}
        previous_mode = dreg.resolve_clipboard_mode(entry)
        try:
            kwargs: dict = {}
            if enabled is not None:
                kwargs['enabled'] = enabled
            if mode is not None:
                kwargs['mode'] = mode
            vdir = dreg.vm_dir(self.state_dir, vm_id)
            try:
                with pcompat.control_lock(vdir, timeout=3.0):
                    cur_state, cur_st, cur_pid = self._live_state(vm_id)
                    self._guard_maintenance_and_recovery(vm_id, cur_state, cur_st, cur_pid, None, route='set-clipboard')
                    updated = dreg.set_debian_clipboard(self.state_dir, name, **kwargs)
            except TimeoutError:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再修改剪贴板设置', 'busy', 409) from None
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            vm_state, status, _ = self._live_state(entry['vm_id'])
        finally:
            with self.lock:
                self.operations.pop(name, None)
        new_mode = dreg.resolve_clipboard_mode(updated)
        is_active = vm_state in ('starting', 'running', 'stopping')
        headless_eff = _is_status_headless(status, is_active)
        restart_required = is_active
        clip_eff = _effective_clipboard(status, is_active) if not headless_eff else None
        clip_mode_eff = _effective_clipboard_mode(status, updated, is_active, headless_eff)
        tightened = _clipboard_rank(new_mode) < _clipboard_rank(previous_mode)

        viewers_closed = 0
        mac_close_failed = False
        if tightened:
            limit = _clipboard_rank(new_mode)
            # Windows tracks viewers started by this controller process; restart-prior windows require manual close.
            viewers_closed = self._terminate_tracked_viewers(name, keep=lambda m: _clipboard_rank(m) <= limit)
            if not pcompat.IS_WINDOWS and is_active and type(entry.get('vnc_port')) is int:
                viewer = _tigervnc_viewer(self.state_dir, self.source_dir)
                if viewer is not None:
                    existing = _find_tigervnc_viewers(viewer, entry['vnc_port'])
                    if existing:
                        conflict_pids = []
                        for v in existing:
                            raw_m = v.get('clipboard_mode')
                            v_mode = 'off' if raw_m == 'disabled' else raw_m
                            if v_mode not in dreg.CLIPBOARD_MODES or _clipboard_rank(v_mode) > limit:
                                conflict_pids.append(v['pid'])
                        if conflict_pids:
                            if _terminate_verified_viewers(
                                conflict_pids, viewer, entry['vnc_port'],
                                tracked=self._viewer_procs, tracked_lock=self._viewer_procs_lock,
                            ):
                                viewers_closed += len(conflict_pids)
                            else:
                                mac_close_failed = True

        label = {
            'off': '剪贴板已关闭',
            'host_to_guest': '剪贴板已设为仅宿主→客机（宿主机复制的文本仍会同步进客机，客机内容不会回写宿主机）',
            'bidirectional': '剪贴板已设为双向（客机可读写宿主机剪贴板）',
        }[new_mode]
        if restart_required and tightened:
            msg = label + '；重新打开桌面窗口时宿主机查看器立即按新模式连接，客机侧需重启后生效'
        elif restart_required:
            msg = label + '；当前运行中的电脑需重启后生效'
        else:
            msg = label + '，下次启动自动生效'
        if viewers_closed:
            msg += f'（已自动关闭 {viewers_closed} 个按旧模式连接的桌面窗口）'
        elif mac_close_failed:
            msg += '（未能自动关闭按旧模式连接的桌面窗口，请先手动关闭旧窗口再重新打开）'
        self._emit(name, 'clipboard', msg)
        result = {
            'ok': True,
            'clipboard_mode': new_mode,
            'clipboard_mode_effective': clip_mode_eff,
            'clipboard_enabled': new_mode != 'off',
            'clipboard_effective': clip_eff,
            'restart_required': restart_required,
            'viewers_closed': viewers_closed,
            'message': msg,
        }
        if new_mode == 'bidirectional' and previous_mode != 'bidirectional':
            # Outside self.lock; a slow or failing probe never blocks the change (M7).
            warning = _rich_clipboard_warning()
            if warning is not None:
                result['rich_clipboard_warning'] = warning
                self._emit(name, 'clipboard_rich_warning', '切换为双向剪贴板时宿主机剪贴板含富格式内容（瞬时快照提示）', 'warn')
        return result

    def delete_vm(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) != {'confirm_name', 'acknowledge_erase'}:
            raise DebianControllerError('删除请求格式错误')
        with self.lock:
            entry = self._require_entry(name)
            vm_id = entry['vm_id']
            cur_op = self.operations.get(name)
            vm_state, status, pid = self._live_state(vm_id)
            self._guard_maintenance_and_recovery(vm_id, vm_state, status, pid, cur_op, route='delete')
            if cur_op is not None:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再删除', 'busy', 409)
            if vm_state != 'stopped':
                raise DebianControllerError(
                    '删除前请先正常关机；运行中、关机中、孤儿或状态异常的 VM 禁止删除',
                    'wrong_state',
                    409,
                )
            self.operations[name] = {'action': 'delete', 'started_at': _now_iso()}

        try:
            vdir = dreg.vm_dir(self.state_dir, vm_id)
            try:
                def _pre_delete_check(check_vdir: Path, _entry: dict) -> None:
                    # Executed while holding control.lock -> state_lock -> run.lock right before final delete/rename (CR-H07).
                    try:
                        utx.check_no_live_disk_tool(check_vdir)
                    except utx.UpgradeTxError as exc:
                        raise DebianControllerError(str(exc), exc.code, exc.status) from None
                    tx_exists, _tx_doc, tx_corrupt = utx.inspect_transaction(check_vdir)
                    if tx_exists or tx_corrupt:
                        raise DebianControllerError(
                            '检测到上次 Claude 升级未完成，请先执行恢复操作',
                            'recovery_required',
                            409,
                        )
                    st_now, st_corrupt = self._status_file(vm_id)
                    if st_corrupt:
                        raise DebianControllerError('虚拟机状态异常，已禁止删除', 'wrong_state', 409)
                    if isinstance(st_now, dict) and st_now.get('state') in ('starting', 'running', 'stopping'):
                        started_ts = st_now.get('started_unix')
                        within_grace = not isinstance(started_ts, (int, float)) or (time.time() - float(started_ts)) < 30.0
                        if st_now.get('maintenance_mode') == 'upgrade-claude' and within_grace:
                            raise DebianControllerError(
                                '此虚拟机正在执行 Claude 原地升级，暂不可执行此操作',
                                'maintenance_mode_active',
                                409,
                            )
                        if st_now.get('state') == 'starting' and st_now.get('run_instance_id') and within_grace:
                            raise DebianControllerError(
                                '删除前请先正常关机；运行中、关机中、孤儿或状态异常的 VM 禁止删除',
                                'wrong_state',
                                409,
                            )

                with pcompat.control_lock(vdir, timeout=3.0):
                    cur_state, cur_st, cur_pid = self._live_state(vm_id)
                    self._guard_maintenance_and_recovery(vm_id, cur_state, cur_st, cur_pid, None, route='delete')
                    if cur_state != 'stopped' or dreg.is_vm_run_locked(vdir):
                        raise DebianControllerError(
                            '删除前请先正常关机；运行中、关机中、孤儿或状态异常的 VM 禁止删除',
                            'wrong_state',
                            409,
                        )
                    res = dreg.delete_debian_vm(
                        self.state_dir,
                        name,
                        confirm_name=payload['confirm_name'],
                        acknowledge_erase=payload['acknowledge_erase'],
                        pre_delete_check=_pre_delete_check,
                        defer_win_rmdir=pcompat.IS_WINDOWS,
                    )
                if pcompat.IS_WINDOWS and vdir.exists():
                    shutil.rmtree(vdir, ignore_errors=True)
            except TimeoutError:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再删除', 'busy', 409) from None
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            with self.lock:
                self.errors.pop(name, None)
        finally:
            with self.lock:
                self.operations.pop(name, None)

        self._emit(name, 'delete', '已永久删除 Debian 虚拟机及其虚拟磁盘')
        return res

    # ---------- G04: upgrade preflight / golden rollback / read-only manifest export ----------

    def _active_vm_names(self) -> list[str]:
        """VMs that are busy or not positively stopped (hint only; probes run outside self.lock)."""
        with self.lock:
            names = {n for n in self.operations if n != '__golden__'}
        try:
            reg = dreg.load_debian_registry(self.state_dir)
        except (dreg.DebianRegistryError, ValueError, OSError):
            return sorted(names)
        for vm_name, entry in reg['vms'].items():
            try:
                vm_state, _status, _pid = self._live_state(entry['vm_id'])
            except (dreg.DebianRegistryError, ValueError, OSError):
                vm_state = 'unknown'
            if vm_state != 'stopped':
                names.add(vm_name)
        return sorted(names)

    def upgrade_preflight(self) -> dict:
        """Read-only upgrade/rebuild readiness (M5, N7, N11). Never acquires build.lock blocking."""
        with self.lock:
            golden_busy = '__golden__' in self.operations
        active_build = bool((self.golden_build_status() or {}).get('active'))
        active = self._active_vm_names()
        try:
            res = artifacts.debian_upgrade_preflight(
                self.state_dir, busy_vm_names=active, active_build=active_build, source_dir=self.source_dir,
            )
        except Exception:  # noqa: BLE001 - advisory endpoint, fixed error only
            raise DebianControllerError('升级预检暂时不可用，请稍后重试', 'upgrade_preflight_failed', 500) from None
        res = dict(res)
        res['golden_operation_busy'] = golden_busy
        return res

    def rollback_golden_template(self, payload: dict | None = None) -> dict:
        """Point the golden template back to its verified previous generation (H6, N1, N6).

        Lock order: self.lock (short; check + claim '__golden__') -> release -> non-blocking
        build.lock -> registry.state_lock (inside artifacts). self.lock is never held while
        build.lock is acquired, and the '__golden__' claim is always cleared in finally.
        """
        if payload is not None and (type(payload) is not dict or payload):
            raise DebianControllerError('回退母镜像请求格式错误', 'invalid_request', 400)
        with self.lock:
            if '__golden__' in self.operations:
                raise DebianControllerError('已有母镜像准备、构建或回退任务正在进行中，请稍候', 'busy', 409)
            current = self.golden_build_status()
            if current and current.get('active'):
                raise DebianControllerError('已有 Debian 13 母镜像正在构建中，请等待当前任务完成', 'build_in_progress', 409)
            self.operations['__golden__'] = {'action': 'golden-rollback', 'started_at': _now_iso()}
        build_lock_fd: int | None = None
        try:
            try:
                build_lock_fd = debian_builder.acquire_build_lock(self.state_dir)
            except artifacts.DebianArtifactError as exc:
                status = 409 if exc.code == 'build_in_progress' else 500
                raise DebianControllerError(str(exc), exc.code, status) from None
            except (ValueError, OSError):
                raise DebianControllerError('无法取得母镜像构建锁', 'build_lock_failed', 500) from None
            try:
                res = artifacts.rollback_golden_template(self.state_dir, source_dir=self.source_dir)
            except artifacts.GoldenRollbackError as exc:
                raise DebianControllerError(str(exc), exc.code, 409, details={'reason': exc.reason}) from None
            except artifacts.DebianArtifactError as exc:
                raise DebianControllerError(str(exc), exc.code, 409) from None
            except (ValueError, OSError, subprocess.SubprocessError):
                raise DebianControllerError('回退未完成，当前母镜像未被修改', 'rollback_failed', 500) from None
        finally:
            debian_builder.release_build_lock(build_lock_fd)
            with self.lock:
                self.operations.pop('__golden__', None)
        running = self._active_vm_names()
        self._emit('debian-golden', 'golden_rollback', '已回退到上一代 Debian 13 母镜像；之后新建的电脑使用回退后的模板')
        msg = '已回退到上一代系统模板；之后新建的电脑使用回退后的模板'
        if running:
            msg += '。正在运行的电脑不受影响（各自独立的磁盘），重启后仍使用自己的磁盘'
        return {
            'ok': True,
            'generation': res.get('generation'),
            'rolled_back_from': res.get('rolled_back_from'),
            'previous_generation': res.get('previous_generation'),
            'quarantined_generations': list(res.get('quarantined_generations') or []),
            'legacy_target': bool(res.get('legacy_target')),
            'running_vms': running,
            'message': msg,
        }

    def _prepare_export_dir(self, export_dir: Path | str | None) -> Path:
        target = Path(export_dir) if export_dir is not None else default_export_dir()
        if not target.is_absolute():
            raise DebianControllerError('导出目录必须是绝对路径', 'invalid_export_dir', 400)
        norm = os.path.normcase
        state_real = norm(os.path.realpath(str(self.state_dir)))
        target_real = norm(os.path.realpath(str(target)))
        if target_real == state_real or target_real.startswith(state_real.rstrip(os.sep) + os.sep):
            raise DebianControllerError('导出目录不能位于应用私有状态目录内', 'invalid_export_dir', 400)
        for candidate in (target, target.parent):
            if os.path.lexists(candidate) and pcompat.is_reparse_or_symlink(candidate):
                raise DebianControllerError('导出目录不能是符号链接', 'invalid_export_dir', 400)
        try:
            target.mkdir(parents=True, mode=0o700, exist_ok=True)
        except OSError:
            raise DebianControllerError('无法创建导出目录，请检查下载文件夹权限', 'export_failed', 500) from None
        if pcompat.is_reparse_or_symlink(target) or not target.is_dir():
            raise DebianControllerError('导出目录路径异常', 'invalid_export_dir', 400)
        try:
            if pcompat.IS_WINDOWS:
                pcompat.harden_private_path(target, is_dir=True)
            elif os.lstat(target).st_uid == os.getuid():
                os.chmod(target, 0o700)
        except OSError:
            pass
        return target

    def _build_export_manifest(self, name: str, entry: dict, vdir: Path) -> dict:
        """Metadata + share inventory + redacted serial tail. No secrets, no file contents (H5)."""
        vm_id = entry['vm_id']
        created_at = entry.get('created_at')
        meta = {
            'vm_name': name,
            'os': entry.get('os') if isinstance(entry.get('os'), str) else artifacts.active_guest_os(),
            'engine': entry.get('engine') if entry.get('engine') in ('debian-vz', 'debian-qemu') else None,
            'network_mode': 'protected' if entry.get('vpn_configured') else 'offline',
            'clipboard_mode': dreg.resolve_clipboard_mode(entry),
            'created_build_number': _safe_build_marker(entry.get('created_build_number')),
            'last_started_build_number': _safe_build_marker(entry.get('last_started_build_number')),
            'created_at': created_at if isinstance(created_at, str) and len(created_at) <= 64 else None,
            'cpus': entry.get('cpus') if type(entry.get('cpus')) is int else None,
            'memory_gib': entry.get('memory_gib') if type(entry.get('memory_gib')) in (int, float) else None,
            'disk_gib': entry.get('disk_gib') if type(entry.get('disk_gib')) in (int, float) else None,
            'disk_format': entry.get('disk_format') if entry.get('disk_format') in ('raw', 'qcow2') else None,
        }
        shares_status = 'ok'
        share_items: list[dict] = []
        try:
            shares = dreg.read_debian_shares_for_ui(self.state_dir, vm_id)
        except dreg.DebianRegistryError:
            shares = []
            shares_status = 'unreadable'
        for share in shares[:EXPORT_MAX_SHARES]:
            share_items.append(_share_inventory(share))

        tail = {'available': False, 'truncated': False, 'max_bytes': EXPORT_SERIAL_TAIL_BYTES, 'text': ''}
        serial = vdir / 'serial.log'
        if os.path.lexists(serial):
            try:
                read = diag._read_safe_tail(serial, EXPORT_SERIAL_TAIL_BYTES)
            except (OSError, ValueError):
                read = None
            if read is None:
                tail['status'] = 'unreadable'
            else:
                text, truncated = read
                text = diag.redact_text(text) if text else ''
                try:
                    vnc_password = dreg.read_vnc_password(self.state_dir, vm_id)
                except (dreg.DebianRegistryError, ValueError, OSError):
                    vnc_password = ''
                if vnc_password and vnc_password in text:
                    text = text.replace(vnc_password, '[REDACTED]')
                tail.update({'available': True, 'truncated': bool(truncated), 'text': text})
        return {
            'schema': 'gold-vm-user-data-manifest',
            'version': 1,
            'exported_at': _now_iso(),
            'exported_by_build': _safe_build_marker(bootstrap.BUILD_NUMBER),
            'app_version': getattr(bootstrap, 'CONTROLLER_VERSION', None),
            'content_policy': 'metadata_and_counts_only',
            'vm': meta,
            'shares_status': shares_status,
            'shares': share_items,
            'serial_log_tail': tail,
        }

    @staticmethod
    def _encode_manifest(doc: dict) -> bytes:
        raw = json.dumps(doc, ensure_ascii=False, indent=2).encode('utf-8')
        if len(raw) <= EXPORT_MAX_BYTES:
            return raw
        tail = doc.get('serial_log_tail') or {}
        text = str(tail.get('text') or '').encode('utf-8')
        over = len(raw) - EXPORT_MAX_BYTES + 4096
        tail['text'] = text[min(len(text), over):].decode('utf-8', errors='ignore')
        tail['truncated'] = True
        raw = json.dumps(doc, ensure_ascii=False, indent=2).encode('utf-8')
        if len(raw) > EXPORT_MAX_BYTES:
            tail['text'] = ''
            doc['shares'] = list(doc.get('shares') or [])[:16]
            raw = json.dumps(doc, ensure_ascii=False, indent=2).encode('utf-8')
        return raw

    def _write_export_manifest(self, target_dir: Path, vm_id: str, doc: dict) -> tuple[Path, int]:
        raw = self._encode_manifest(doc)
        stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
        for _ in range(5):
            dst = target_dir / f'GoldVM-UserData-{vm_id[:8]}-{stamp}-{secrets.token_hex(2)}.json'
            if os.path.lexists(dst):
                continue
            try:
                fd = pcompat.open_nofollow(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                continue
            except (OSError, ValueError):
                raise DebianControllerError('无法创建导出文件', 'export_failed', 500) from None
            try:
                if not pcompat.IS_WINDOWS:
                    os.fchmod(fd, 0o600)
                view = memoryview(raw)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError('short write')
                    written += n
                os.fsync(fd)
            except OSError:
                os.close(fd)
                try:
                    dst.unlink()
                except OSError:
                    pass
                raise DebianControllerError('写入导出文件失败，请检查磁盘空间', 'export_failed', 500) from None
            os.close(fd)
            if pcompat.IS_WINDOWS:
                try:
                    pcompat.harden_private_path(dst, is_dir=False)
                except OSError:
                    pass
            return dst, len(raw)
        raise DebianControllerError('无法分配导出文件名，请稍后重试', 'export_failed', 500)

    def export_vm_user_data(self, name: str, payload: dict | None = None, *, export_dir: Path | str | None = None) -> dict:
        """Write a read-only, content-free fault manifest for a stopped VM (H5, N8, L3).

        Contents: redacted metadata, share inventory (names/status/counts via
        os.scandir(follow_symlinks=False) — no file bytes, no links followed) and the last
        64 KiB of serial.log through diagnostics redaction. Output goes to the user's
        Downloads/GoldVM-Exports (or an explicit export_dir), never inside state_dir, with
        at most 20 manifests kept (oldest by mtime removed).
        """
        if payload is None:
            payload = {}
        if type(payload) is not dict or set(payload) - {'reveal'}:
            raise DebianControllerError('导出故障清单请求格式错误')
        reveal = payload.get('reveal', False)
        if type(reveal) is not bool:
            raise DebianControllerError('reveal 参数必须是布尔值')
        with self.lock:
            entry = self._require_entry(name)
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再导出', 'busy', 409)
            vm_state, _status, _pid = self._live_state(entry['vm_id'])
            if vm_state != 'stopped':
                raise DebianControllerError(
                    '导出故障清单前请先正常关机；运行中、启动/关机中、残留进程或状态异常的电脑禁止导出',
                    'wrong_state', 409,
                )
            self.operations[name] = {'action': 'export', 'started_at': _now_iso()}
        try:
            target_dir = self._prepare_export_dir(export_dir)
            vdir = dreg.vm_dir(self.state_dir, entry['vm_id'])
            try:
                # Held for the whole export so a concurrent start cannot race the snapshot.
                with dreg.try_vm_run_lock(vdir):
                    doc = self._build_export_manifest(name, entry, vdir)
                    path, size = self._write_export_manifest(target_dir, entry['vm_id'], doc)
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            _rotate_export_dir(target_dir, EXPORT_MAX_FILES)
        finally:
            with self.lock:
                self.operations.pop(name, None)
        revealed = False
        if reveal:
            try:
                revealed = bool(pcompat.reveal_file_in_file_manager(path))
            except Exception:  # noqa: BLE001 - reveal is a convenience only
                revealed = False
        self._emit(name, 'export', f'已导出只读故障清单：{path.name}')
        return {
            'ok': True,
            'filename': path.name,
            'bytes': size,
            'location': 'downloads' if export_dir is None else 'custom',
            'revealed': revealed,
            'shares_listed': len(doc['shares']),
            'serial_tail_included': bool(doc['serial_log_tail']['available']),
            'message': f'已导出只读故障清单 {path.name}（仅元数据、共享目录计数与脱敏串口日志尾部）',
        }

    # ---------- G02: read-only preflight ----------

    def preflight_vm(self, name: str) -> dict:
        """Read-only per-item checks for one Debian VM (G02, M4).

        Only the config snapshot and live state are taken under self.lock; disk, codesign,
        qemu-img info -U and clipboard probes run after the lock is released. The port bind
        probe is skipped (warn/skipped_busy) while the VM is busy or running.
        """
        with self.lock:
            entry = dict(self._require_entry(name))
            op = self.operations.get(name)
            busy = op is not None
            if busy:
                status, corrupt = self._status_file(entry['vm_id'])
                status = {} if (corrupt or not isinstance(status, dict)) else dict(status)
                st = status.get('state') if isinstance(status.get('state'), str) else ''
                if st in ('starting', 'stopping', 'running'):
                    vm_state = st
                elif isinstance(op, dict) and op.get('action') in ('stop', 'restart'):
                    vm_state = 'stopping'
                else:
                    vm_state = 'starting'
            else:
                vm_state, status, _pid = self._live_state(entry['vm_id'])
                status = dict(status) if isinstance(status, dict) else {}
        # ---- self.lock released: everything below is slow, read-only I/O ----
        vm_id = entry['vm_id']
        active = vm_state in ('starting', 'running', 'stopping')
        checks: list[dict] = []

        if vm_state == 'stopped':
            checks.append(_preflight_item('vm_state', 'ok', 'vm_stopped'))
        elif vm_state == 'running':
            checks.append(_preflight_item('vm_state', 'ok', 'vm_running'))
        elif active:
            checks.append(_preflight_item('vm_state', 'warn', 'vm_transition'))
        elif vm_state == 'orphaned':
            checks.append(_preflight_item('vm_state', 'fail', 'vm_orphaned'))
        else:
            checks.append(_preflight_item('vm_state', 'fail', 'vm_unknown'))

        try:
            root = artifacts.debian_root(self.state_dir)
            free = shutil.disk_usage(str(root if root.is_dir() else self.state_dir)).free
            if free < PREFLIGHT_DISK_FAIL_BYTES:
                checks.append(_preflight_item('disk_space', 'fail', 'disk_space_critical'))
            elif free < PREFLIGHT_DISK_WARN_BYTES:
                checks.append(_preflight_item('disk_space', 'warn', 'disk_space_low'))
            else:
                checks.append(_preflight_item('disk_space', 'ok', 'disk_space_ok'))
        except (OSError, ValueError):
            checks.append(_preflight_item('disk_space', 'warn', 'disk_check_failed'))

        vdir = dreg.vm_dir(self.state_dir, vm_id)
        disk = dreg.vm_disk_path(self.state_dir, vm_id, entry)
        disk_ok = False
        try:
            if not os.path.lexists(disk):
                checks.append(_preflight_item('vm_disk', 'fail', 'vm_disk_missing'))
            elif pcompat.is_reparse_or_symlink(disk) or not stat.S_ISREG(os.lstat(disk).st_mode):
                checks.append(_preflight_item('vm_disk', 'fail', 'vm_disk_unsafe'))
            else:
                disk_ok = True
                checks.append(_preflight_item('vm_disk', 'ok', 'vm_disk_ok'))
        except (OSError, ValueError):
            checks.append(_preflight_item('vm_disk', 'fail', 'vm_disk_unsafe'))

        if disk_ok and disk.suffix.lower() == '.qcow2':
            qimg = artifacts.locate_qemu_img_binary(self.state_dir, source_dir=self.source_dir)
            if qimg is None:
                checks.append(_preflight_item('disk_image', 'warn', 'qemu_img_missing'))
            else:
                ok = False
                try:
                    # -U (force share): read-only info that never contends with a running VM's lock.
                    res = subprocess.run(
                        [str(qimg), 'info', '-U', '--output=json', str(disk)],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
                        env=pcompat.clean_subprocess_env(), **pcompat.popen_hidden_kwargs(),
                    )
                    if res.returncode == 0 and len(res.stdout or '') < 1024 * 1024:
                        info = json.loads(res.stdout or 'null')
                        ok = isinstance(info, dict) and info.get('format') == 'qcow2'
                except (OSError, ValueError, subprocess.SubprocessError):
                    ok = False
                checks.append(_preflight_item('disk_image', 'ok' if ok else 'fail', 'qcow2_ok' if ok else 'qcow2_unreadable'))
            backing = entry.get('backing_generation')
            if isinstance(backing, str) and _GEN_RE.fullmatch(backing):
                bdisk = artifacts.golden_dir(self.state_dir) / 'releases' / backing / 'disk.qcow2'
                present = bdisk.is_file() and not pcompat.is_reparse_or_symlink(bdisk)
                checks.append(_preflight_item('backing', 'ok' if present else 'fail', 'backing_ok' if present else 'backing_missing'))

        efi = vdir / 'efi-vars.bin'
        try:
            efi_ok = (os.path.lexists(efi) and not pcompat.is_reparse_or_symlink(efi)
                      and stat.S_ISREG(os.lstat(efi).st_mode))
        except (OSError, ValueError):
            efi_ok = False
        checks.append(_preflight_item('efi_vars', 'ok' if efi_ok else 'fail', 'efi_ok' if efi_ok else 'efi_missing'))

        try:
            gstatus = artifacts.golden_status(self.state_dir, source_dir=self.source_dir)
        except Exception:  # noqa: BLE001 - static code only
            gstatus = None
        if not isinstance(gstatus, dict):
            checks.append(_preflight_item('engine', 'warn', 'engine_status_failed'))
            gstatus = {}
        else:
            checks.append(_preflight_item('engine', 'ok' if gstatus.get('helper_ready') else 'fail',
                                          'helper_ok' if gstatus.get('helper_ready') else 'helper_missing'))
            checks.append(_preflight_item('gvproxy', 'ok' if gstatus.get('gvproxy_ready') else 'fail',
                                          'gvproxy_ok' if gstatus.get('gvproxy_ready') else 'gvproxy_missing'))
            checks.append(_preflight_item('golden', 'ok' if gstatus.get('golden_ready') else 'warn',
                                          'golden_ok' if gstatus.get('golden_ready') else 'golden_missing'))
        if not pcompat.IS_WINDOWS and gstatus.get('helper_ready'):
            helper_bin = artifacts.debian_root(self.state_dir) / 'bin' / artifacts.HELPER_NAME
            codesign = Path('/usr/bin/codesign')
            if not codesign.is_file():
                checks.append(_preflight_item('helper_signature', 'warn', 'codesign_unavailable'))
            else:
                try:
                    res = subprocess.run(
                        [str(codesign), '--verify', '--strict', str(helper_bin)],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
                        env=pcompat.clean_subprocess_env(),
                    )
                    signed = res.returncode == 0
                except (OSError, subprocess.SubprocessError):
                    signed = None
                if signed is None:
                    checks.append(_preflight_item('helper_signature', 'warn', 'codesign_unavailable'))
                else:
                    checks.append(_preflight_item('helper_signature', 'ok' if signed else 'fail',
                                                  'helper_signature_ok' if signed else 'helper_signature_invalid'))

        if entry.get('vpn_configured'):
            ready = bool(gstatus.get('mihomo_ready'))
            checks.append(_preflight_item('vpn', 'ok' if ready else 'fail', 'mihomo_ok' if ready else 'mihomo_missing'))
        else:
            checks.append(_preflight_item('vpn', 'warn', 'vpn_not_configured'))

        if pcompat.IS_WINDOWS:
            viewer_ready = bool(gstatus.get('viewer_ready'))
        else:
            try:
                viewer_ready = _tigervnc_viewer(self.state_dir, self.source_dir) is not None
            except OSError:
                viewer_ready = False
        checks.append(_preflight_item('viewer', 'ok' if viewer_ready else 'warn', 'viewer_ok' if viewer_ready else 'viewer_missing'))

        share_states: list[dict] = []
        try:
            shares = dreg.read_debian_shares_for_ui(self.state_dir, vm_id)
        except dreg.DebianRegistryError:
            shares = None
        if shares is None:
            checks.append(_preflight_item('shares', 'warn', 'shares_unreadable'))
        else:
            missing = False
            for share in shares[:EXPORT_MAX_SHARES]:
                if share.get('enabled') is False:
                    share_states.append({'name': str(share.get('name', ''))[:64], 'status': 'disabled'})
                    continue
                if share.get('invalid'):
                    code = 'invalid_config'
                else:
                    sp = Path(str(share.get('path', '')))
                    try:
                        if not sp.is_absolute():
                            code = 'invalid_config'
                        elif pcompat.is_reparse_or_symlink(sp):
                            code = 'symlink_rejected'
                        elif not sp.is_dir():
                            code = 'missing'
                        else:
                            code = 'ok'
                    except (OSError, ValueError):
                        code = 'unreadable'
                missing = missing or code != 'ok'
                share_states.append({'name': str(share.get('name', ''))[:64], 'status': code})
            if not shares:
                checks.append(_preflight_item('shares', 'ok', 'shares_none'))
            else:
                checks.append(_preflight_item('shares', 'warn' if missing else 'ok', 'share_missing' if missing else 'shares_ok'))

        if busy or active:
            checks.append(_preflight_item('run_lock', 'warn', 'skipped_busy'))
            checks.append(_preflight_item('vnc_port', 'warn', 'skipped_busy'))
        else:
            locked = dreg.is_vm_run_locked(vdir)
            port = entry.get('vnc_port')
            free_port = type(port) is int and _probe_loopback_port_free(port)
            # Re-check under self.lock so a concurrent start/stop never surfaces stale failures as blockers (M3).
            now_busy = False
            with self.lock:
                if name in self.operations:
                    now_busy = True
                else:
                    st_now, corrupt_now = self._status_file(vm_id)
                    if not corrupt_now and isinstance(st_now, dict) and st_now.get('state') in ('starting', 'running', 'stopping'):
                        now_busy = True
            if now_busy:
                checks.append(_preflight_item('run_lock', 'warn', 'skipped_busy'))
                checks.append(_preflight_item('vnc_port', 'warn', 'skipped_busy'))
            else:
                checks.append(_preflight_item('run_lock', 'fail' if locked else 'ok', 'run_lock_held' if locked else 'run_lock_free'))
                checks.append(_preflight_item('vnc_port', 'ok' if free_port else 'fail', 'port_free' if free_port else 'port_in_use'))

        clip_mode = dreg.resolve_clipboard_mode(entry)
        if clip_mode == 'host_to_guest':
            try:
                src = (self.source_dir / 'debian_launcher.py').read_text(encoding='utf-8', errors='ignore')
            except OSError:
                src = ''
            supported = _launcher_supports_capability(src, 'clipboard-mode')
            checks.append(_preflight_item('launcher', 'ok' if supported else 'fail', 'launcher_ok' if supported else 'launcher_outdated'))
            checks.append(_preflight_item('clipboard', 'ok', 'clipboard_host_to_guest'))
        elif clip_mode == 'bidirectional':
            warning = _rich_clipboard_warning()
            if warning is not None:
                checks.append(_preflight_item('clipboard', 'warn', 'rich_clipboard_detected', recommended_mode='host_to_guest'))
            else:
                checks.append(_preflight_item('clipboard', 'ok', 'clipboard_bidirectional'))
        else:
            checks.append(_preflight_item('clipboard', 'ok', 'clipboard_off'))

        statuses = {c['status'] for c in checks}
        overall = 'fail' if 'fail' in statuses else ('warn' if 'warn' in statuses else 'ok')
        return {
            'ok': True,
            'vm': name,
            'engine': artifacts.active_engine_name(),
            'state': vm_state,
            'busy': busy,
            'overall': overall,
            'checks': checks,
            'shares': share_states,
            'build_number': _safe_build_marker(bootstrap.BUILD_NUMBER),
            'checked_at': _now_iso(),
        }

    def _require_entry(self, name: str) -> dict:
        try:
            reg = dreg.load_debian_registry(self.state_dir)
        except dreg.DebianRegistryError as exc:
            raise DebianControllerError(str(exc), exc.code, exc.status) from None
        except (ValueError, OSError):
            raise DebianControllerError('Debian 虚拟机注册表不可读或已损坏', 'invalid_debian_registry', 500) from None
        entry = reg['vms'].get(name)
        if entry is None:
            raise DebianControllerError('未知 Debian 虚拟机', 'unknown_vm', 404)
        return entry

    def _verify_gvproxy_listening(self, vm_id: str, status: dict, vnc_port: int) -> None:
        gv_pid = self._gvproxy_alive(vm_id, status)
        if gv_pid is None:
            raise DebianControllerError('当前 VM 的 gvproxy 网络进程未就绪，已拒绝连接本地端口', 'vnc_unverified', 409)
        # Connecting just to check a port opens an incomplete VNC handshake.
        # Check the listener's owner without sending traffic to the guest.
        if not pcompat.verify_loopback_listener_pid(gv_pid, vnc_port):
            raise DebianControllerError('桌面端口尚未就绪，请稍后再打开桌面', 'vnc_not_ready', 409)

    def _cleanup_vm_run_dirs(self, vm_id: str) -> None:
        tmp_dir = artifacts.debian_root(self.state_dir) / 'tmp'
        if not tmp_dir.is_dir() or pcompat.is_reparse_or_symlink(tmp_dir):
            return
        tmp_resolved = tmp_dir.resolve(strict=True)
        for entry in tmp_dir.glob(f'run-{vm_id[:8]}-*'):
            try:
                if pcompat.is_reparse_or_symlink(entry) or not entry.is_dir():
                    continue
                if pcompat.IS_WINDOWS:
                    if not pcompat.verify_windows_owner(entry, is_dir=True):
                        continue
                    if os.path.normcase(str(entry.resolve(strict=True).parent)) != os.path.normcase(str(tmp_resolved)):
                        continue
                else:
                    info = entry.lstat()
                    if info.st_uid != os.getuid():
                        continue
                    if entry.resolve(strict=True).parent != tmp_resolved:
                        continue
                shutil.rmtree(entry, ignore_errors=True)
            except OSError:
                continue

    def _recover_orphaned(self, vm_id: str, status: dict) -> dict:
        """Safely terminate verified orphaned VM engine + gvproxy processes and clean run dirs."""
        l_kind, _ = self._launcher_probe(vm_id, status)
        if l_kind not in ('dead', 'other'):
            raise DebianControllerError('启动器进程仍在运行或状态不确定，已取消孤儿回收', 'wrong_state', 409)

        v_kind, vm_pid = self._vm_child_probe(vm_id, status)
        if v_kind != 'match' or vm_pid is None:
            raise DebianControllerError('未核实到属于此虚拟机的孤儿引擎进程，已取消回收', 'wrong_state', 409)

        if pcompat.IS_WINDOWS:
            try:
                pcompat.terminate_pid(vm_pid)
            except OSError:
                raise DebianControllerError('无权终止孤儿引擎进程', 'recover_failed', 500) from None
            gv_pid = self._gvproxy_alive(vm_id, status)
            if gv_pid is not None:
                try:
                    pcompat.terminate_pid(gv_pid)
                except OSError:
                    pass
        else:
            launcher_pid = status.get('launcher_pid')
            if type(launcher_pid) is int and launcher_pid > 1:
                try:
                    helper_pgid = os.getpgid(vm_pid)
                except ProcessLookupError:
                    helper_pgid = None
                except OSError:
                    raise DebianControllerError('无法核验孤儿引擎进程组，已拒绝发送信号', 'wrong_state', 409) from None
                if helper_pgid is not None and helper_pgid != launcher_pid:
                    raise DebianControllerError('孤儿引擎进程组与启动器记录不一致，已拒绝发送信号', 'wrong_state', 409)

            # Send graceful SIGUSR2 first, wait briefly, then escalate to SIGTERM if still alive.
            try:
                os.kill(vm_pid, signal.SIGUSR2)
            except ProcessLookupError:
                pass
            except PermissionError:
                raise DebianControllerError('无权终止孤儿引擎进程', 'recover_failed', 500) from None

            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline:
                kind, _ = self._vm_child_probe(vm_id, status)
                if kind in ('dead', 'other'):
                    break
                time.sleep(0.1)

            kind, still_pid = self._vm_child_probe(vm_id, status)
            if kind == 'match' and still_pid == vm_pid:
                try:
                    os.kill(vm_pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    raise DebianControllerError('无权终止孤儿引擎进程', 'recover_failed', 500) from None
                term_deadline = time.monotonic() + 1.5
                while time.monotonic() < term_deadline:
                    kind2, _ = self._vm_child_probe(vm_id, status)
                    if kind2 in ('dead', 'other'):
                        break
                    time.sleep(0.1)

            # Terminate gvproxy ONLY if positively verified via --config matching this VM.
            gv_pid = self._gvproxy_alive(vm_id, status)
            if gv_pid is not None:
                try:
                    os.kill(gv_pid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    pass

        self._cleanup_vm_run_dirs(vm_id)

        vdir = dreg.vm_dir(self.state_dir, vm_id)
        if not dreg.is_vm_run_locked(vdir) and self._vm_child_probe(vm_id, status)[0] in ('dead', 'other'):
            try:
                updated = dict(status)
                updated['state'] = 'stopped'
                updated['ended_unix'] = time.time()
                registry.write_private(vdir / 'status.json', updated)
            except (ValueError, OSError):
                pass

        tx_exists, _tx_doc, tx_corrupt = utx.inspect_transaction(vdir)
        if tx_exists or tx_corrupt:
            return {
                'ok': True,
                'upgrade_recovery_required': True,
                'message': '已安全回收孤儿虚拟机进程；检测到未完成的 Claude 升级事务，请点击「恢复升级前磁盘」或清理备份',
            }
        return {'ok': True, 'message': '已安全回收孤儿虚拟机进程并清理临时运行目录'}

    def action(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) - {
            'action', 'confirm_name', 'network_mode', 'headless', 'check_rich_clipboard', 'target',
        }:
            raise DebianControllerError('操作请求格式错误')
        act = payload.get('action')
        if act not in (
            'start', 'shutdown', 'force-stop', 'recover',
            'open-vnc', 'copy-vnc-password', 'reveal-vnc-password',
            'upgrade-claude', 'recover-upgrade',
        ):
            raise DebianControllerError('不支持此 Debian VM 操作')
        if act == 'upgrade-claude':
            if set(payload) - {'action', 'target'}:
                raise DebianControllerError('升级 Claude 请求仅允许传入 action 与可选 target 参数')
            if 'target' in payload:
                req_target = payload.get('target')
                if type(req_target) is not str or req_target not in utx.VALID_TARGETS:
                    raise DebianControllerError('target 参数必须为 all、desktop 或 cli')
            else:
                req_target = 'all'
        else:
            if 'target' in payload:
                raise DebianControllerError('仅 upgrade-claude 操作支持 target 参数')
            req_target = 'all'
        if act == 'recover-upgrade' and set(payload) != {'action'}:
            raise DebianControllerError('recover-upgrade 请求不接受额外参数')
        if 'headless' in payload:
            if act != 'start':
                raise DebianControllerError('仅启动操作支持 headless 参数')
            if type(payload.get('headless')) is not bool:
                raise DebianControllerError('headless 参数必须是布尔值')
        if 'check_rich_clipboard' in payload:
            if act != 'open-vnc':
                raise DebianControllerError('仅打开桌面操作支持 check_rich_clipboard 参数')
            if type(payload.get('check_rich_clipboard')) is not bool:
                raise DebianControllerError('check_rich_clipboard 参数必须是布尔值')
        # Opt-in so API callers that never asked for it never trigger a host clipboard probe.
        check_rich_clipboard = payload.get('check_rich_clipboard') is True
        requested_headless = bool(payload.get('headless', False))
        if act == 'force-stop' and payload.get('confirm_name') != name:
            raise DebianControllerError('请在确认对话框中确认强制停止该虚拟机', 'confirmation_required', 400)
        if act == 'recover' and 'confirm_name' in payload and payload.get('confirm_name') != name:
            raise DebianControllerError('请在确认对话框中确认回收该虚拟机', 'confirmation_required', 400)

        emit_args: tuple[str, str, str] | None = None
        result: dict | None = None
        run_instance_id = secrets.token_hex(8)

        with self.lock:
            entry = self._require_entry(name)
            vm_id = entry['vm_id']
            cur_op = self.operations.get(name)
            vm_state, status, pid = self._live_state(vm_id)
            if cur_op is not None:
                if cur_op.get('maintenance_mode') == 'upgrade-claude':
                    if act in ('start', 'upgrade-claude'):
                        raise DebianControllerError('此虚拟机正在升级 Claude，请等待完成', 'upgrade_in_progress', 409)
                    if act == 'force-stop':
                        raise DebianControllerError('当前阶段暂不可强制停止，请稍候', 'force_stop_unavailable', 409)
                    raise DebianControllerError('此虚拟机正在执行 Claude 原地升级，暂不可执行此操作', 'maintenance_mode_active', 409)
                if act in ('open-vnc', 'copy-vnc-password', 'reveal-vnc-password') and cur_op.get('headless'):
                    raise DebianControllerError('此虚拟机当前以无桌面后台模式运行，未启动图形桌面', 'headless_mode_no_desktop', 409)
                if act == 'open-vnc' and cur_op.get('action') == 'open-vnc':
                    return {'ok': True, 'viewer': 'tigervnc', 'reused': True, 'message': '桌面窗口正在打开，请稍候'}
                raise DebianControllerError('此 VM 正在执行操作', 'busy', 409)

            self._guard_maintenance_and_recovery(vm_id, vm_state, status, pid, cur_op, route=act)

            if act == 'start':
                if vm_state in ('starting', 'running', 'stopping'):
                    return {'ok': True, 'message': '此 Debian VM 已在运行或过渡状态中'}
                if vm_state == 'orphaned':
                    raise DebianControllerError('检测到残留孤儿引擎进程，请先执行安全回收再启动', 'orphaned_state', 409)
                if vm_state == 'unknown':
                    raise DebianControllerError('虚拟机状态异常或存在未释放运行锁，已拒绝重复启动', 'unknown_state', 409)
                requested_mode = payload.get('network_mode')
                if requested_mode is None:
                    mode = 'protected' if entry.get('vpn_configured') else 'offline'
                elif requested_mode in ('protected', 'offline'):
                    mode = requested_mode
                else:
                    raise DebianControllerError('不支持的网络模式（仅支持 protected 或 offline）')
                if mode == 'protected' and not entry.get('vpn_configured'):
                    raise DebianControllerError('请先为此虚拟机绑定独立 VPN 节点，或选择离线沙箱模式启动', 'vpn_required', 409)
                self.operations[name] = {
                    'action': 'start',
                    'headless': requested_headless,
                    'run_instance_id': run_instance_id,
                    'started_at': _now_iso(),
                }
                start_mode = mode
                start_headless = requested_headless
                vnc_port = int(entry['vnc_port'])
            elif act == 'upgrade-claude':
                if vm_state == 'orphaned':
                    raise DebianControllerError('检测到残留孤儿引擎进程，请先执行安全回收再升级', 'orphaned_state', 409)
                if vm_state == 'unknown':
                    raise DebianControllerError('虚拟机状态异常或存在未释放运行锁，暂不可升级', 'unknown_state', 409)
                if vm_state != 'stopped':
                    raise DebianControllerError('升级 Claude 前请先关闭此虚拟机', 'wrong_state', 409)
                if not entry.get('vpn_configured'):
                    raise DebianControllerError('请先为此虚拟机绑定代理节点，再执行原地升级', 'vpn_required', 409)
                self.operations[name] = {
                    'action': 'upgrade-claude',
                    'maintenance_mode': 'upgrade-claude',
                    'headless': True,
                    'upgrade_target': req_target,
                    'run_instance_id': run_instance_id,
                    'started_at': _now_iso(),
                }
                vnc_port = int(entry['vnc_port'])
            elif act == 'recover-upgrade':
                if vm_state != 'stopped':
                    raise DebianControllerError('恢复升级事务前请先确认虚拟机未在运行', 'wrong_state', 409)
                vdir = dreg.vm_dir(self.state_dir, vm_id)
                tx_exists, _tx_doc, tx_corrupt = utx.inspect_transaction(vdir)
                if not tx_exists and not tx_corrupt:
                    raise DebianControllerError('当前虚拟机没有待恢复的升级事务', 'wrong_state', 409)
                self.operations[name] = {'action': 'recover-upgrade', 'started_at': _now_iso()}
            elif act == 'recover' or (act == 'force-stop' and vm_state == 'orphaned'):
                if vm_state != 'orphaned':
                    raise DebianControllerError('当前 VM 未处于可安全回收的孤儿进程状态', 'wrong_state', 409)
                self.operations[name] = {'action': 'recover', 'started_at': _now_iso()}
            elif act == 'shutdown':
                if vm_state not in ('running', 'stopping') or pid is None:
                    raise DebianControllerError('此 VM 未在运行中', 'wrong_state', 409)
                if pcompat.IS_WINDOWS:
                    registry.write_private(
                        dreg.vm_dir(self.state_dir, vm_id) / 'shutdown.request',
                        {
                            'vm_id': vm_id,
                            'run_instance_id': status.get('run_instance_id'),
                            'action': 'shutdown',
                            'requested_at': time.time(),
                        },
                    )
                else:
                    try:
                        os.kill(pid, signal.SIGUSR2)
                    except ProcessLookupError:
                        raise DebianControllerError('此 VM 进程已退出', 'wrong_state', 409) from None
                emit_args = (name, 'shutdown', '已发送 ACPI 正常关机请求（不会自动强停）')
                result = {'ok': True, 'message': '已请求 Debian 正常关机；如长时间未响应请手动选择强制停止'}
            elif act == 'force-stop':
                if pcompat.IS_WINDOWS and vm_state == 'unknown':
                    v_kind, orphan_vm_pid = self._vm_child_probe(vm_id, status)
                    if v_kind == 'match' and orphan_vm_pid is not None:
                        try:
                            pcompat.terminate_pid(orphan_vm_pid)
                        except OSError as exc:
                            raise DebianControllerError('无法强制终止残留的 Debian 虚拟机进程', 'force_stop_failed', 500) from exc
                        emit_args = (name, 'force-stop', '已强制终止孤儿 QEMU 虚拟机进程（用户明确确认）')
                        result = {'ok': True, 'message': '已强制终止残留的 Debian 虚拟机进程'}
                if result is None:
                    if vm_state not in ('starting', 'running', 'stopping') or pid is None:
                        raise DebianControllerError('此 VM 未在运行中', 'wrong_state', 409)
                    if pcompat.IS_WINDOWS:
                        registry.write_private(
                            dreg.vm_dir(self.state_dir, vm_id) / 'forcestop.request',
                            {
                                'vm_id': vm_id,
                                'run_instance_id': status.get('run_instance_id'),
                                'action': 'forcestop',
                                'requested_at': time.time(),
                                'launcher_pid': pid,
                            },
                        )
                    else:
                        try:
                            os.kill(pid, signal.SIGTERM)
                        except ProcessLookupError:
                            raise DebianControllerError('此 VM 进程已退出', 'wrong_state', 409) from None
                    emit_args = (name, 'force-stop', '已发送强制停止信号（用户明确确认）')
                    result = {'ok': True, 'message': '正在强制停止 Debian 虚拟机'}
            elif act == 'open-vnc':
                if _is_status_headless(status, vm_state in ('starting', 'running', 'stopping')):
                    raise DebianControllerError('此虚拟机当前以无桌面后台模式运行，未启动图形桌面', 'headless_mode_no_desktop', 409)
                if vm_state != 'running':
                    raise DebianControllerError('请先启动虚拟机再打开桌面窗口', 'wrong_state', 409)
                vnc_port = int(entry['vnc_port'])
                self.operations[name] = {'action': 'open-vnc', 'started_at': _now_iso()}
            elif act == 'copy-vnc-password':
                if _is_status_headless(status, vm_state in ('starting', 'running', 'stopping')):
                    raise DebianControllerError('此虚拟机当前以无桌面后台模式运行，未启动图形桌面', 'headless_mode_no_desktop', 409)
                if vm_state in ('unknown', 'orphaned'):
                    raise DebianControllerError('虚拟机状态异常，暂时无法复制桌面密码', 'wrong_state', 409)
                self.operations[name] = {'action': 'copy-vnc-password', 'started_at': _now_iso()}
            elif act == 'reveal-vnc-password':
                if _is_status_headless(status, vm_state in ('starting', 'running', 'stopping')):
                    raise DebianControllerError('此虚拟机当前以无桌面后台模式运行，未启动图形桌面', 'headless_mode_no_desktop', 409)
                if vm_state in ('unknown', 'orphaned'):
                    raise DebianControllerError('虚拟机状态异常，暂时无法查看桌面密码', 'wrong_state', 409)
                try:
                    password = dreg.read_vnc_password(self.state_dir, vm_id)
                except dreg.DebianRegistryError as exc:
                    raise DebianControllerError(str(exc), exc.code, exc.status) from None
                reveal_result = {'ok': True, 'password': password}
                reveal_mode = (
                    _viewer_target_mode(status, entry) if vm_state in ('starting', 'running', 'stopping')
                    else dreg.resolve_clipboard_mode(entry)
                )
                if reveal_mode != 'bidirectional':
                    reveal_result['third_party_client_warning'] = THIRD_PARTY_VNC_WARNING
                return reveal_result

        if result is not None:
            if emit_args is not None:
                self._emit(*emit_args)
            if act in ('shutdown', 'force-stop'):
                # Windows: viewers of a stopping VM are closed by us, not left dangling (N5).
                self._terminate_tracked_viewers(name)
            return result

        # Execute blocking actions outside self.lock, always clearing self.operations in finally.
        try:
            if act == 'start':
                gstatus = artifacts.golden_status(self.state_dir, source_dir=self.source_dir)
                if not gstatus['gvproxy_ready']:
                    raise DebianControllerError('缺少经 Red Hat 签名的 gvproxy 网络后端，请先点击「准备引擎与 Mihomo」', 'gvproxy_missing', 409)
                if start_mode == 'protected' and not gstatus['mihomo_ready']:
                    raise DebianControllerError('缺少已校验的 Linux ARM64 Mihomo 核心，请先在准备工具中下载校验', 'mihomo_missing', 409)

                clip_mode = dreg.resolve_clipboard_mode(entry)
                self._spawn_launcher(
                    name,
                    vm_id,
                    start_mode,
                    vnc_port,
                    clipboard_enabled=clip_mode != 'off',
                    clipboard_mode=clip_mode,
                    headless=start_headless,
                    run_instance_id=run_instance_id,
                )
                if start_headless:
                    msg = ('正在以无桌面后台模式启动 Debian 13 虚拟机（独立 Mihomo + 零入站端口）'
                           if start_mode == 'protected'
                           else '正在以离线无桌面后台模式启动 Debian 13 虚拟机（无外网出口 · 零入站端口）')
                else:
                    msg = ('正在启动受保护 Debian 13 虚拟机（独立 Mihomo + DebianPacketPolicy 硬锁出口）'
                           if start_mode == 'protected'
                           else '正在以纯离线沙箱模式启动 Debian 13 虚拟机（无外网出口）')
                emit_args = (name, 'start', msg)
                result = {'ok': True, 'message': msg, 'network_mode': start_mode, 'headless': start_headless}
            elif act == 'upgrade-claude':
                gstatus = artifacts.golden_status(self.state_dir, source_dir=self.source_dir)
                if pcompat.IS_WINDOWS:
                    if not pcompat.windows_tcg_dev_enabled() and not gstatus.get('whpx_available'):
                        raise DebianControllerError('Windows 虚拟机监控程序平台（WHPX）未启用，无法启动升级', 'whpx_unavailable', 409)
                    if not gstatus.get('qemu_ready'):
                        raise DebianControllerError('缺少 QEMU / qemu-img 组件，请先检查运行环境', 'qemu_missing', 409)
                if not gstatus.get('gvproxy_ready'):
                    raise DebianControllerError('缺少经 Red Hat 签名的 gvproxy 网络后端，请先点击「准备引擎与 Mihomo」', 'gvproxy_missing', 409)
                if not gstatus.get('mihomo_ready'):
                    raise DebianControllerError('缺少已校验的 Linux Mihomo 核心，请先在准备工具中下载校验', 'mihomo_missing', 409)

                self._spawn_launcher(
                    name,
                    vm_id,
                    'protected',
                    vnc_port,
                    clipboard_enabled=False,
                    clipboard_mode='off',
                    headless=True,
                    upgrade_claude_target=req_target,
                    run_instance_id=run_instance_id,
                )
                msg = '已开始原地升级此虚拟机的 Claude，完成后会自动关机'
                emit_args = (name, 'upgrade-claude', f'已启动受控维护模式原地升级 Claude（目标：{req_target}）')
                result = {'ok': True, 'maintenance_mode': 'upgrade-claude', 'target': req_target, 'message': msg}
            elif act == 'recover-upgrade':
                vdir = dreg.vm_dir(self.state_dir, vm_id)
                try:
                    with pcompat.control_lock(vdir, timeout=3.0):
                        cur_state, cur_st, cur_pid = self._live_state(vm_id)
                        if cur_state != 'stopped':
                            raise DebianControllerError('虚拟机仍在运行或过渡中，暂不可恢复升级事务', 'wrong_state', 409)
                        run_lock_fd = debian_launcher._acquire_run_lock(vdir / 'run.lock', max_attempts=3, retry_delay=0.05)
                        if run_lock_fd is None:
                            raise DebianControllerError('虚拟机运行锁被占用，暂不可恢复升级事务', 'busy', 409)
                        try:
                            cfg = registry.read_private(vdir / 'config.json')
                            if not isinstance(cfg, dict) or cfg.get('vm_id') != vm_id:
                                raise DebianControllerError('虚拟机配置异常，无法恢复升级事务', 'recovery_required', 409)
                            disk_path = dreg.vm_disk_path(self.state_dir, vm_id, cfg)
                            qimg_bin = (
                                artifacts.locate_qemu_img_binary(self.state_dir, source_dir=self.source_dir)
                                if pcompat.IS_WINDOWS else None
                            )
                            backing_gen = str(cfg['backing_generation']) if cfg.get('backing_generation') else None

                            def _verify_chain_rec() -> object:
                                assert qimg_bin is not None
                                return debian_launcher._verify_vm_qcow2_backing_chain(
                                    disk_path,
                                    qemu_img_bin=qimg_bin,
                                    state_dir=self.state_dir,
                                    expected_backing_generation=backing_gen,
                                )

                            result = utx.recover_transaction(
                                vdir=vdir,
                                disk_path=disk_path,
                                expected_vm_id=vm_id,
                                expected_disk_format=('qcow2' if disk_path.suffix.lower() == '.qcow2' else 'raw'),
                                expected_backing_generation=backing_gen,
                                check_backing_generation=bool(pcompat.IS_WINDOWS and backing_gen),
                                qemu_img_bin=qimg_bin,
                                verify_backing_chain_fn=_verify_chain_rec if (pcompat.IS_WINDOWS and qimg_bin is not None) else None,
                                is_windows=pcompat.IS_WINDOWS,
                            )
                        finally:
                            try:
                                pcompat.unlock_fd(run_lock_fd)
                            except OSError:
                                pass
                            os.close(run_lock_fd)
                except TimeoutError:
                    raise DebianControllerError('获取虚拟机控制锁超时，请稍后重试', 'busy', 409) from None
                except utx.UpgradeTxError as exc:
                    raise DebianControllerError(str(exc), exc.code, exc.status) from None
                emit_args = (name, 'recover-upgrade', result.get('message', '已完成 Claude 升级事务恢复'))
            elif act == 'recover' or (act == 'force-stop' and vm_state == 'orphaned'):
                result = self._recover_orphaned(vm_id, status)
                self._terminate_tracked_viewers(name)
                emit_args = (name, 'recover', '已安全回收孤儿虚拟机进程并清理临时目录')
            elif act == 'open-vnc':
                self._verify_gvproxy_listening(vm_id, status, vnc_port)
                if not status.get('vnc_ready'):
                    raise DebianControllerError('桌面服务仍在启动，请稍后再试', 'vnc_not_ready', 409)
                viewer = _tigervnc_viewer(self.state_dir, self.source_dir)
                if viewer is None:
                    hint = (
                        '打开桌面需要 TigerVNC（vncviewer.exe）。请检查安装包是否完整或安装 TigerVNC 后再点「打开桌面」。'
                        if pcompat.IS_WINDOWS
                        else '打开桌面需要 TigerVNC。请安装 TigerVNC.app 到“应用程序”，然后再点「打开桌面」。'
                    )
                    raise DebianControllerError(hint, 'viewer_missing', 409)
                try:
                    password = dreg.read_vnc_password(self.state_dir, vm_id)
                except dreg.DebianRegistryError as exc:
                    raise DebianControllerError(str(exc), exc.code, exc.status) from None
                # Viewer argv is the trust boundary: min_strictness(runtime, config) (H3, B1).
                target_mode = _viewer_target_mode(status, entry)
                if pcompat.IS_WINDOWS:
                    # Different-mode viewers this controller launched for the VM are closed first (N5).
                    self._terminate_tracked_viewers(name, keep=lambda m: m == target_mode)
                    proc = _open_tigervnc(
                        viewer, vnc_port, password,
                        clipboard_enabled=target_mode != 'off', clipboard_mode=target_mode,
                        state_dir=self.state_dir,
                    )
                    self._record_viewer_proc(proc, name, target_mode)
                    emit_args = (name, 'open-vnc', '已启动 TigerVNC 桌面连接')
                    result = {'ok': True, 'viewer': 'tigervnc', 'reused': False, 'message': '已启动 TigerVNC，正在连接桌面'}
                else:
                    expected_clip_mode = _VIEWER_MODE_BY_CLIPBOARD[target_mode]
                    existing_viewers = _find_tigervnc_viewers(viewer, vnc_port)
                    if existing_viewers is None:
                        raise DebianControllerError(
                            '无法确认已有桌面窗口状态，请稍后重试',
                            'vnc_viewer_probe_failed', 503,
                        )
                    clip_conflicts = [v for v in existing_viewers if v['clipboard_mode'] != expected_clip_mode]

                    if (len(existing_viewers) == 1 and not clip_conflicts
                            and existing_viewers[0]['etime_sec'] is not None
                            and existing_viewers[0]['etime_sec'] < 5):
                        emit_args = (name, 'open-vnc', '桌面窗口正在打开，已复用当前 TigerVNC 连接')
                        result = {'ok': True, 'viewer': 'tigervnc', 'reused': True, 'message': '桌面窗口正在打开，请稍候'}
                    else:
                        reused_result: dict | None = None
                        if existing_viewers and not clip_conflicts:
                            connected = [
                                v for v in existing_viewers
                                if _tigervnc_has_established_connection(v['pid'], vnc_port)
                            ]
                            connected.sort(key=lambda v: (v['etime_sec'] is None, v['etime_sec'] or 0))
                            for cand in connected:
                                if _focus_and_verify_tigervnc(cand['pid'], viewer):
                                    extra_pids = [v['pid'] for v in existing_viewers if v['pid'] != cand['pid']]
                                    if extra_pids and not _terminate_verified_viewers(
                                        extra_pids, viewer, vnc_port,
                                        tracked=self._viewer_procs, tracked_lock=self._viewer_procs_lock,
                                    ):
                                        raise DebianControllerError(
                                            '旧的桌面窗口未能自动关闭，请先手动关闭旧的 TigerVNC 窗口后重试',
                                            'vnc_viewer_busy', 409,
                                        )
                                    emit_args = (name, 'open-vnc', '已复用并置前现有 TigerVNC 桌面窗口')
                                    reused_result = {
                                        'ok': True, 'viewer': 'tigervnc', 'reused': True,
                                        'message': '桌面窗口已打开，已为您置前显示',
                                    }
                                    break

                        if reused_result is not None:
                            result = reused_result
                        else:
                            if existing_viewers:
                                all_pids = [v['pid'] for v in existing_viewers]
                                if not _terminate_verified_viewers(
                                    all_pids, viewer, vnc_port,
                                    tracked=self._viewer_procs, tracked_lock=self._viewer_procs_lock,
                                ):
                                    raise DebianControllerError(
                                        '旧的桌面窗口未能自动关闭，请先手动关闭旧的 TigerVNC 窗口后重试',
                                        'vnc_viewer_busy', 409,
                                    )
                            if target_mode == 'bidirectional':
                                proc = _open_tigervnc(viewer, vnc_port, password)
                            elif target_mode == 'off':
                                proc = _open_tigervnc(viewer, vnc_port, password, clipboard_enabled=False)
                            else:
                                proc = _open_tigervnc(viewer, vnc_port, password, clipboard_mode='host_to_guest')
                            self._record_viewer_proc(proc, name, target_mode)
                            emit_args = (name, 'open-vnc', '已启动 TigerVNC 桌面连接')
                            result = {'ok': True, 'viewer': 'tigervnc', 'reused': False, 'message': '已启动 TigerVNC，正在连接桌面'}
                if result is not None:
                    result['clipboard_mode'] = target_mode
                    if target_mode != 'bidirectional':
                        result['third_party_client_warning'] = THIRD_PARTY_VNC_WARNING
                    if check_rich_clipboard and target_mode == 'bidirectional':
                        # Outside self.lock; never blocks or fails the desktop launch (M7).
                        warning = _rich_clipboard_warning()
                        if warning is not None:
                            result['rich_clipboard_warning'] = warning
            elif act == 'copy-vnc-password':
                try:
                    password = dreg.read_vnc_password(self.state_dir, vm_id)
                except dreg.DebianRegistryError as exc:
                    raise DebianControllerError(str(exc), exc.code, exc.status) from None
                try:
                    pcompat.copy_to_clipboard(password)
                except OSError:
                    raise DebianControllerError('无法写入系统剪贴板', 'clipboard_failed', 500) from None
                shortcut = 'Ctrl+V' if pcompat.IS_WINDOWS else '⌘V'
                result = {'ok': True, 'message': f'已将此虚拟机的 VNC 密码复制到剪贴板，在桌面连接窗口按 {shortcut} 粘贴即可'}
                copy_mode = (
                    _viewer_target_mode(status, entry) if vm_state in ('starting', 'running', 'stopping')
                    else dreg.resolve_clipboard_mode(entry)
                )
                if copy_mode != 'bidirectional':
                    result['third_party_client_warning'] = THIRD_PARTY_VNC_WARNING
        finally:
            with self.lock:
                self.operations.pop(name, None)

        if emit_args is not None:
            self._emit(*emit_args)
        if result is not None:
            return result
        raise DebianControllerError('未知操作')

    def _spawn_launcher(
        self,
        name: str,
        vm_id: str,
        network_mode: str,
        vnc_port: int,
        *,
        clipboard_enabled: bool = True,
        clipboard_mode: str | None = None,
        headless: bool = False,
        upgrade_claude_target: str | None = None,
        run_instance_id: str | None = None,
    ) -> None:
        is_upgrade = upgrade_claude_target is not None
        if is_upgrade:
            if upgrade_claude_target not in utx.VALID_TARGETS:
                raise DebianControllerError('target 参数必须为 all、desktop 或 cli', 'invalid_target', 400)
            if network_mode != 'protected':
                raise DebianControllerError('升级维护模式仅支持 protected 代理网络', 'vpn_required', 409)
            headless = True
            desired_mode = 'off'
            clipboard_enabled = False
        elif clipboard_mode is None:
            desired_mode = 'bidirectional' if clipboard_enabled else 'off'
        elif clipboard_mode in dreg.CLIPBOARD_MODES:
            desired_mode = clipboard_mode
        else:
            raise DebianControllerError('剪贴板模式无效', 'invalid_clipboard_setting', 400)
        clipboard_enabled = desired_mode != 'off'
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        # Validate launcher and prepare log file BEFORE acquiring control.lock or writing reservation!
        launcher = registry.safe_path(self.source_dir / 'debian_launcher.py', must_exist=True)
        logs_dir = self.state_dir / 'logs'
        registry.private_dir(logs_dir)
        logfile = logs_dir / f'debian-{vm_id[:8]}-{datetime.now().strftime("%Y%m%d-%H%M%S")}-{uuid.uuid4().hex[:6]}.log'
        if logfile.is_symlink():
            raise DebianControllerError('启动日志路径异常', 'unsafe_log', 500)
        env = pcompat.clean_subprocess_env()
        try:
            launcher_source = launcher.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            launcher_source = ''
        if is_upgrade and not _launcher_supports_capability(launcher_source, 'upgrade-claude'):
            raise DebianControllerError('当前内置启动器版本过旧，不支持旧机原地升级 Claude，请重启或更新应用后再试', 'launcher_outdated', 409)
        if headless and not is_upgrade and not _launcher_supports_capability(launcher_source, 'headless'):
            raise DebianControllerError('当前内置启动器版本不支持无桌面后台运行模式', 'launcher_outdated', 409)
        supports_mode_flag = _launcher_supports_capability(launcher_source, 'clipboard-mode')
        supports_no_clip_flag = '--no-clipboard' in launcher_source
        supports_run_id = '--run-instance-id' in launcher_source
        # Independent argument builder for maintenance mode; desktop/headless keep N2 argument table.
        clip_args: list[str] = []
        reserved_mode: str | None
        reserved_enabled: bool | None
        if is_upgrade:
            reserved_mode = None
            reserved_enabled = None
        elif headless:
            if not clipboard_enabled and supports_no_clip_flag:
                clip_args = ['--no-clipboard']
            reserved_mode = None
            reserved_enabled = None
        elif supports_mode_flag:
            clip_args = ['--clipboard-mode', desired_mode]
            if desired_mode == 'off' and supports_no_clip_flag:
                # Consistent with --clipboard-mode off; kept for parsers that only know the legacy flag.
                clip_args.append('--no-clipboard')
            reserved_mode = desired_mode
            reserved_enabled = clipboard_enabled
        elif desired_mode == 'host_to_guest':
            # Fail closed: an older launcher would silently run the guest bidirectional.
            raise DebianControllerError(
                '当前内置启动器版本不支持「仅宿主→客机」剪贴板模式，已拒绝启动（不会退化为双向）；请升级或重新安装应用组件',
                'launcher_outdated', 409,
            )
        elif desired_mode == 'off':
            if supports_no_clip_flag:
                clip_args = ['--no-clipboard']
                reserved_mode = 'off'
                reserved_enabled = False
            else:
                reserved_mode = None
                reserved_enabled = None
        else:
            # Default-on omits the flag for backward compatibility with older launcher copies.
            reserved_mode = 'bidirectional'
            reserved_enabled = True

        rid = run_instance_id or secrets.token_hex(8)
        status_reservation = {
            'version': 1,
            'vm_id': vm_id,
            'state': 'starting',
            'network_mode': network_mode,
            'network_protected': True,
            'headless': bool(headless),
            'maintenance_mode': 'upgrade-claude' if is_upgrade else None,
            'upgrade_target': upgrade_claude_target,
            'upgrade_phase': 'preparing_backup' if is_upgrade else None,
            'can_force_stop': False,
            'run_instance_id': rid,
            'clipboard_mode': reserved_mode,
            'clipboard_enabled': reserved_enabled,
            'launcher_pid': None,
            'vm_pid': None,
            'gvproxy_pid': None,
            'vnc_port': None if headless else vnc_port,
            'vnc_ready': False,
            'headless_ready': False,
            'started_unix': time.time(),
            'active_shares': [],
            'packet_stats': {},
        }
        argv = [
            sys.executable, '-B', str(launcher),
            '--state-dir', str(self.state_dir),
            '--source-dir', str(self.source_dir),
            '--vm-id', vm_id,
            '--network-mode', network_mode,
        ]
        if is_upgrade:
            assert upgrade_claude_target is not None
            argv.extend(['--upgrade-claude', upgrade_claude_target, '--headless', '--clipboard-mode', 'off'])
        else:
            if headless:
                argv.append('--headless')
            argv.extend(clip_args)
        if supports_run_id:
            argv.extend(['--run-instance-id', rid])

        # Hold cross-process control.lock across re-check + status_reservation write + Popen (P1-11 / T-23).
        try:
            with pcompat.control_lock(vdir, timeout=3.0):
                if dreg.is_vm_run_locked(vdir):
                    raise DebianControllerError('此 VM 已在运行中', 'busy', 409)
                try:
                    utx.check_no_live_disk_tool(vdir)
                except utx.UpgradeTxError as exc:
                    raise DebianControllerError(str(exc), exc.code, exc.status) from None
                tx_exists, _tx_doc, tx_corrupt = utx.inspect_transaction(vdir)
                if tx_exists or tx_corrupt:
                    raise DebianControllerError('检测到上次 Claude 升级未完成，请先执行恢复操作', 'recovery_required', 409)
                cur_st, _ = self._status_file(vm_id)
                if isinstance(cur_st, dict) and cur_st.get('state') == 'starting':
                    started_ts = cur_st.get('started_unix')
                    cur_rid = cur_st.get('run_instance_id')
                    within_grace = isinstance(started_ts, (int, float)) and (time.time() - started_ts) < 5.0
                    is_maint_res = cur_st.get('maintenance_mode') == 'upgrade-claude'
                    if within_grace and (is_maint_res or (run_instance_id is not None and cur_rid and cur_rid != rid)):
                        raise DebianControllerError('此 VM 正在由其他控制器实例启动，请稍候', 'busy', 409)
                try:
                    with logfile.open('x', encoding='utf-8') as log:
                        pcompat.harden_private_path(logfile, is_dir=False)
                        registry.write_private(vdir / 'status.json', status_reservation)
                        proc = subprocess.Popen(
                            argv,
                            stdin=subprocess.DEVNULL,
                            stdout=log,
                            stderr=subprocess.STDOUT,
                            env=env,
                            cwd=str(self.source_dir),
                            **pcompat.popen_detached_kwargs(),
                        )
                    _reap_process(proc)
                except OSError as exc:
                    try:
                        # Only write failure status if reservation still belongs to our run_instance_id!
                        latest_st, _ = self._status_file(vm_id)
                        if not isinstance(latest_st, dict) or latest_st.get('run_instance_id') == rid:
                            registry.write_private(vdir / 'status.json', {
                                **status_reservation,
                                'state': 'failed',
                                'error_type': type(exc).__name__,
                                'ended_unix': time.time(),
                            })
                    except (ValueError, OSError):
                        pass
                    raise DebianControllerError('无法启动 Debian 虚拟机进程', 'spawn_failed', 500) from None
        except TimeoutError:
            raise DebianControllerError('获取虚拟机控制锁超时，请稍后重试', 'busy', 409) from None
        # Metadata only (H5 export / G04): which build last started this VM. Never blocks a launch.
        try:
            dreg.record_debian_started_build(self.state_dir, name, bootstrap.BUILD_NUMBER)
        except Exception:  # noqa: BLE001 - best effort
            pass
