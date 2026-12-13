"""High-level controller facade for the native Debian 13 ARM64 VZ engine.

Enforces fail-closed live state detection (run.lock + launcher PID + GoldDebianVM PID),
safe orphaned process detection & recovery, pre-spawn status reservations, zero-argv
pure-Python VNC opening + clipboard copy via pbcopy stdin + on-demand password reveal,
and strict gvproxy verification. No import side effects.
"""
from __future__ import annotations

from datetime import datetime, timezone
import errno
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import debian_artifacts as artifacts
import debian_builder
import debian_registry as dreg
import managed_registry as registry
import platform_compat as pcompat
import process_identity
import vnc_auth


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


def _is_status_headless(status: dict | None, is_active: bool, operation: dict | None = None) -> bool:
    if not is_active:
        return False
    if isinstance(status, dict):
        raw = status.get('headless')
        if type(raw) is bool:
            return raw
    if isinstance(operation, dict) and type(operation.get('headless')) is bool:
        return bool(operation['headless'])
    return False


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
            'clipboard_mode': _parse_tigervnc_clipboard_mode(tokens[:-1]),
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


def _open_tigervnc(
    viewer: Path,
    port: int,
    password: str,
    *,
    clipboard_enabled: bool = True,
    state_dir: Path | None = None,
) -> subprocess.Popen:
    # TigerVNC's PasswordFile format is one obfuscated eight-byte DES block.
    # Never pass the password via argv or clipboard.
    clip_flag = '1' if clipboard_enabled else '0'
    clip_args = [f'-AcceptClipboard={clip_flag}', f'-SendClipboard={clip_flag}']
    if clipboard_enabled:
        clip_args.append('-MaxCutText=1048576')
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
    def __init__(self, message: str, code: str = 'debian_error', status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


class DebianController:
    """Thread-safe controller managing native Debian 13 VMs under state_dir/debian/."""

    def __init__(self, state_dir: Path, source_dir: Path, *, event_cb=None) -> None:
        self.state_dir = Path(state_dir)
        self.source_dir = Path(source_dir)
        self._event_cb = event_cb
        self.lock = threading.RLock()
        self.operations: dict[str, dict] = {}
        self.errors: dict[str, str] = {}
        self._viewer_procs: dict[int, object] = {}
        self._viewer_procs_lock = threading.Lock()

    def _record_viewer_proc(self, proc: object) -> None:
        if proc is None:
            return
        pid = getattr(proc, 'pid', None)
        with self._viewer_procs_lock:
            for old_pid in list(self._viewer_procs):
                old_proc = self._viewer_procs.get(old_pid)
                poll = getattr(old_proc, 'poll', None)
                if callable(poll) and poll() is not None:
                    self._viewer_procs.pop(old_pid, None)
            if type(pid) is int and pid > 1:
                self._viewer_procs[pid] = proc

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
                headless_eff = _is_status_headless(status, is_active, op)
                clipboard_applicable = not headless_eff
                clip_cfg = entry.get('clipboard_enabled', True) is not False
                clip_eff = _effective_clipboard(status, is_active) if clipboard_applicable else None
                raw_enforced = status.get('clipboard_guest_enforced')
                clip_guest_enforced = (
                    raw_enforced if (is_active and clipboard_applicable and type(raw_enforced) is bool) else None
                )
                vms.append({
                    'id': name,
                    'vm_id': vm_id,
                    'name': name,
                    'engine': entry.get('engine', artifacts.active_engine_name()),
                    'os': entry.get('os', artifacts.active_guest_os()),
                    'state': vm_state,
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
            return {
                'ok': True,
                'engine': gstatus,
                'golden_operation': golden_op,
                'golden_build': self.golden_build_status(),
                'vms': vms,
            }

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
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再绑定 VPN', 'busy', 409)
            vm_state, _, _ = self._live_state(entry['vm_id'])
            if vm_state != 'stopped':
                raise DebianControllerError('修改独立 VPN 节点前请先确保虚拟机已完全关机', 'wrong_state', 409)
            self.operations[name] = {'action': 'bind-vpn', 'started_at': _now_iso()}

        try:
            try:
                res = dreg.bind_debian_vpn(
                    self.state_dir,
                    name,
                    payload['vpn_configuration_id'],
                    acknowledge_normalization=ack_norm,
                    acknowledge_insecure_tls=ack_insecure,
                )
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
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作，请稍后保存', 'busy', 409)
            self.operations[name] = {'action': 'save-shares', 'started_at': _now_iso()}

        try:
            try:
                shares = dreg.save_debian_shares(
                    self.state_dir,
                    name,
                    payload.get('shares'),
                    acknowledge_write=payload.get('acknowledge_write') is True,
                )
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            vm_state, _, _ = self._live_state(entry['vm_id'])
        finally:
            with self.lock:
                self.operations.pop(name, None)

        share_via = '隔离共享通道' if pcompat.IS_WINDOWS else 'VirtioFS'
        msg = '共享配置已保存；关机后下次启动生效' if vm_state != 'stopped' else f'共享配置已保存，下次启动时通过 {share_via} 挂载'
        self._emit(name, 'shares', '已更新 Debian VM 共享目录配置')
        return {'ok': True, 'shares': shares, 'message': msg}

    def set_clipboard(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) != {'enabled'} or type(payload.get('enabled')) is not bool:
            raise DebianControllerError('剪贴板设置请求格式错误')
        enabled = payload['enabled']
        with self.lock:
            entry = self._require_entry(name)
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再修改剪贴板设置', 'busy', 409)
            self.operations[name] = {'action': 'clipboard', 'started_at': _now_iso()}
        try:
            try:
                updated = dreg.set_debian_clipboard(self.state_dir, name, enabled)
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            vm_state, status, _ = self._live_state(entry['vm_id'])
        finally:
            with self.lock:
                self.operations.pop(name, None)
        is_active = vm_state in ('starting', 'running', 'stopping')
        headless_eff = _is_status_headless(status, is_active)
        restart_required = is_active
        clip_eff = _effective_clipboard(status, is_active) if not headless_eff else None
        msg = (
            '双向剪贴板已设为开机默认开启；当前运行中的虚拟机需重启后生效' if (enabled and restart_required)
            else '双向剪贴板已设为开机默认开启，下次启动自动生效' if enabled
            else '双向剪贴板已设为关闭；当前运行中的虚拟机需重启后生效' if restart_required
            else '双向剪贴板已关闭，下次启动不再与宿主机同步剪贴板'
        )
        self._emit(name, 'clipboard', msg)
        return {
            'ok': True,
            'clipboard_enabled': updated.get('clipboard_enabled', True) is not False,
            'clipboard_effective': clip_eff,
            'restart_required': restart_required,
            'message': msg,
        }

    def delete_vm(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) != {'confirm_name', 'acknowledge_erase'}:
            raise DebianControllerError('删除请求格式错误')
        with self.lock:
            entry = self._require_entry(name)
            if name in self.operations:
                raise DebianControllerError('此 VM 正在执行操作，请稍后再删除', 'busy', 409)
            vm_state, _, _ = self._live_state(entry['vm_id'])
            if vm_state != 'stopped':
                raise DebianControllerError(
                    '删除前请先正常关机；运行中、关机中、孤儿或状态异常的 VM 禁止删除',
                    'wrong_state',
                    409,
                )
            self.operations[name] = {'action': 'delete', 'started_at': _now_iso()}

        try:
            try:
                res = dreg.delete_debian_vm(
                    self.state_dir,
                    name,
                    confirm_name=payload['confirm_name'],
                    acknowledge_erase=payload['acknowledge_erase'],
                )
            except dreg.DebianRegistryError as exc:
                raise DebianControllerError(str(exc), exc.code, exc.status) from None
            with self.lock:
                self.errors.pop(name, None)
        finally:
            with self.lock:
                self.operations.pop(name, None)

        self._emit(name, 'delete', '已永久删除 Debian 虚拟机及其虚拟磁盘')
        return res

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

        return {'ok': True, 'message': '已安全回收孤儿虚拟机进程并清理临时运行目录'}

    def action(self, name: str, payload: dict) -> dict:
        if type(payload) is not dict or set(payload) - {'action', 'confirm_name', 'network_mode', 'headless'}:
            raise DebianControllerError('操作请求格式错误')
        act = payload.get('action')
        if act not in ('start', 'shutdown', 'force-stop', 'recover', 'open-vnc', 'copy-vnc-password', 'reveal-vnc-password'):
            raise DebianControllerError('不支持此 Debian VM 操作')
        if 'headless' in payload:
            if act != 'start':
                raise DebianControllerError('仅启动操作支持 headless 参数')
            if type(payload.get('headless')) is not bool:
                raise DebianControllerError('headless 参数必须是布尔值')
        requested_headless = bool(payload.get('headless', False))
        if act == 'force-stop' and payload.get('confirm_name') != name:
            raise DebianControllerError('请在确认对话框中确认强制停止该虚拟机', 'confirmation_required', 400)
        if act == 'recover' and 'confirm_name' in payload and payload.get('confirm_name') != name:
            raise DebianControllerError('请在确认对话框中确认回收该虚拟机', 'confirmation_required', 400)

        emit_args: tuple[str, str, str] | None = None
        result: dict | None = None

        with self.lock:
            entry = self._require_entry(name)
            vm_id = entry['vm_id']
            cur_op = self.operations.get(name)
            if cur_op is not None:
                if act in ('open-vnc', 'copy-vnc-password', 'reveal-vnc-password') and cur_op.get('headless'):
                    raise DebianControllerError('此虚拟机当前以无桌面后台模式运行，未启动图形桌面', 'headless_mode_no_desktop', 409)
                if act == 'open-vnc' and cur_op.get('action') == 'open-vnc':
                    return {'ok': True, 'viewer': 'tigervnc', 'reused': True, 'message': '桌面窗口正在打开，请稍候'}
                raise DebianControllerError('此 VM 正在执行操作', 'busy', 409)
            vm_state, status, pid = self._live_state(vm_id)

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
                self.operations[name] = {'action': 'start', 'headless': requested_headless, 'started_at': _now_iso()}
                start_mode = mode
                start_headless = requested_headless
                vnc_port = int(entry['vnc_port'])
            elif act == 'recover' or (act == 'force-stop' and vm_state == 'orphaned'):
                if vm_state != 'orphaned':
                    raise DebianControllerError('当前 VM 未处于可安全回收的孤儿进程状态', 'wrong_state', 409)
                self.operations[name] = {'action': 'recover', 'started_at': _now_iso()}
            elif act == 'shutdown':
                if vm_state not in ('running', 'stopping') or pid is None:
                    raise DebianControllerError('此 VM 未在运行中', 'wrong_state', 409)
                if pcompat.IS_WINDOWS:
                    registry.write_private(dreg.vm_dir(self.state_dir, vm_id) / 'shutdown.request', {'requested_at': time.time()})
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
                        registry.write_private(dreg.vm_dir(self.state_dir, vm_id) / 'forcestop.request', {'requested_at': time.time(), 'launcher_pid': pid})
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
                return {'ok': True, 'password': password}

        if result is not None:
            if emit_args is not None:
                self._emit(*emit_args)
            return result

        # Execute blocking actions outside self.lock, always clearing self.operations in finally.
        try:
            if act == 'start':
                gstatus = artifacts.golden_status(self.state_dir, source_dir=self.source_dir)
                if not gstatus['gvproxy_ready']:
                    raise DebianControllerError('缺少经 Red Hat 签名的 gvproxy 网络后端，请先点击「准备引擎与 Mihomo」', 'gvproxy_missing', 409)
                if start_mode == 'protected' and not gstatus['mihomo_ready']:
                    raise DebianControllerError('缺少已校验的 Linux ARM64 Mihomo 核心，请先在准备工具中下载校验', 'mihomo_missing', 409)

                clip_enabled = entry.get('clipboard_enabled', True) is not False
                self._spawn_launcher(
                    name,
                    vm_id,
                    start_mode,
                    vnc_port,
                    clipboard_enabled=clip_enabled,
                    headless=start_headless,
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
            elif act == 'recover' or (act == 'force-stop' and vm_state == 'orphaned'):
                result = self._recover_orphaned(vm_id, status)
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
                clip_eff = _effective_clipboard(status, True)
                eff_clip = clip_eff if clip_eff is not None else (entry.get('clipboard_enabled', True) is not False)
                if pcompat.IS_WINDOWS:
                    proc = _open_tigervnc(viewer, vnc_port, password, clipboard_enabled=eff_clip, state_dir=self.state_dir)
                    self._record_viewer_proc(proc)
                    emit_args = (name, 'open-vnc', '已启动 TigerVNC 桌面连接')
                    result = {'ok': True, 'viewer': 'tigervnc', 'reused': False, 'message': '已启动 TigerVNC，正在连接桌面'}
                else:
                    expected_clip_mode = 'enabled' if eff_clip else 'disabled'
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
                            if eff_clip:
                                proc = _open_tigervnc(viewer, vnc_port, password)
                            else:
                                proc = _open_tigervnc(viewer, vnc_port, password, clipboard_enabled=False)
                            self._record_viewer_proc(proc)
                            emit_args = (name, 'open-vnc', '已启动 TigerVNC 桌面连接')
                            result = {'ok': True, 'viewer': 'tigervnc', 'reused': False, 'message': '已启动 TigerVNC，正在连接桌面'}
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
        headless: bool = False,
    ) -> None:
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        # Validate launcher and prepare log file BEFORE writing starting reservation!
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
        if headless and not re.search(r"^LAUNCHER_CAPABILITIES\s*=\s*\([^)]*'headless'", launcher_source, re.M):
            raise DebianControllerError('当前内置启动器版本不支持无桌面后台运行模式', 'launcher_outdated', 409)
        launcher_supports_no_clip = (not clipboard_enabled) and ('--no-clipboard' in launcher_source)
        status_reservation = {
            'version': 1,
            'vm_id': vm_id,
            'state': 'starting',
            'network_mode': network_mode,
            'network_protected': True,
            'headless': bool(headless),
            'clipboard_enabled': (None if headless else (bool(clipboard_enabled) if (clipboard_enabled or launcher_supports_no_clip) else None)),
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
        if headless:
            argv.append('--headless')
        # Default-on omits flag for backward compatibility with older launcher copies; only explicit off passes --no-clipboard if supported.
        if not clipboard_enabled and launcher_supports_no_clip:
            argv.append('--no-clipboard')
        try:
            with logfile.open('x', encoding='utf-8') as log:
                pcompat.harden_private_path(logfile, is_dir=False)
                # Write starting reservation right before Popen so _live_state never reports stopped during startup window!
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
                registry.write_private(vdir / 'status.json', {
                    **status_reservation,
                    'state': 'failed',
                    'error_type': type(exc).__name__,
                    'ended_unix': time.time(),
                })
            except (ValueError, OSError):
                pass
            raise DebianControllerError('无法启动 Debian 虚拟机进程', 'spawn_failed', 500) from None
