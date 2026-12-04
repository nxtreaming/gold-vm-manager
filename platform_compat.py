"""Cross-platform host OS primitives for macOS (Darwin) and Windows.

Centralizes platform-specific locking, private path hardening (POSIX 0700/0600
vs. Windows user-only DACL), process liveness/termination, loopback TCP owner
PID verification, clipboard delivery, WHPX detection, and detached subprocess
spawning. Keeps all macOS behavior identical while enabling fail-closed Windows
execution with Python 3.9+ stdlib only.
"""
from __future__ import annotations

from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import errno
import os
from pathlib import Path
import platform
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile

IS_WINDOWS = sys.platform == 'win32'
IS_MACOS = sys.platform == 'darwin'


def host_arch() -> str:
    """Return normalized guest-compatible CPU architecture: 'amd64' or 'arm64'."""
    machine = (platform.machine() or '').strip().lower()
    if machine in ('arm64', 'aarch64'):
        return 'arm64'
    return 'amd64'


def default_state_dir(home: Path | None = None) -> Path:
    """Return the per-user private application state directory for this OS."""
    h = Path.home() if home is None else Path(home)
    if IS_WINDOWS:
        local_app_data = os.environ.get('LOCALAPPDATA')
        if local_app_data:
            base = Path(local_app_data)
            if base.is_absolute():
                return base / 'GoldVMManager'
        return h / 'AppData' / 'Local' / 'GoldVMManager'
    return h / 'Library' / 'Application Support' / 'GoldVMManager'


def current_user_sid_windows() -> str:
    """Return the current Windows user's SID string (e.g. 'S-1-5-21-...')."""
    if not IS_WINDOWS:
        raise RuntimeError('current_user_sid_windows is only valid on Windows')
    advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

    TOKEN_QUERY = 0x0008
    TokenUser = 1

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [('Sid', ctypes.c_void_p), ('Attributes', wintypes.DWORD)]

    class TOKEN_USER(ctypes.Structure):
        _fields_ = [('User', SID_AND_ATTRIBUTES)]

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            raise ctypes.WinError(ctypes.get_last_error())
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, TokenUser, buf, needed.value, ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        tu = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
        sid_str_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_str_ptr)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return str(sid_str_ptr.value)
        finally:
            kernel32.LocalFree(sid_str_ptr)
    finally:
        kernel32.CloseHandle(token)


def harden_private_path(path: Path, *, is_dir: bool = False) -> None:
    """Restrict a file or directory to the current user (0700/0600 or Windows DACL)."""
    path = Path(path)
    if not IS_WINDOWS:
        os.chmod(path, 0o700 if is_dir else 0o600)
        return

    sid = current_user_sid_windows()
    # Protected DACL granting Full Control ONLY to the current user SID.
    # For directories, include Object Inherit + Container Inherit (OICI).
    ace_flags = 'OICI' if is_dir else ''
    sddl = f'D:P(A;{ace_flags};FA;;;{sid})'

    advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

    SDDL_REVISION_1 = 1
    SE_FILE_OBJECT = 1
    DACL_SECURITY_INFORMATION = 0x00000004
    PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000

    sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        ctypes.c_wchar_p(sddl),
        wintypes.DWORD(SDDL_REVISION_1),
        ctypes.byref(sd),
        None,
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        dacl_present = wintypes.BOOL()
        dacl = ctypes.c_void_p()
        dacl_defaulted = wintypes.BOOL()
        if not advapi32.GetSecurityDescriptorDacl(
            sd,
            ctypes.byref(dacl_present),
            ctypes.byref(dacl),
            ctypes.byref(dacl_defaulted),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        rc = advapi32.SetNamedSecurityInfoW(
            ctypes.c_wchar_p(str(path)),
            wintypes.DWORD(SE_FILE_OBJECT),
            wintypes.DWORD(DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION),
            None,
            None,
            dacl,
            None,
        )
        if rc != 0:
            raise ctypes.WinError(rc)
    finally:
        kernel32.LocalFree(sd)


def is_owned_private_stat(info: os.stat_result, *, is_dir: bool = False) -> bool:
    """Validate ownership/privacy of a stat_result cross-platform."""
    if is_dir:
        if not stat.S_ISDIR(info.st_mode):
            return False
    else:
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return False
    if IS_WINDOWS:
        # On Windows, st_uid is 0 and POSIX mode bits do not reflect ACLs.
        # Real owner/DACL checks are enforced via harden_private_path + verify_windows_owner.
        return True
    return info.st_uid == os.getuid() and not (info.st_mode & 0o077)


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink or Windows NTFS reparse point (junction)."""
    try:
        if path.is_symlink():
            return True
        if IS_WINDOWS:
            st = os.lstat(path)
            attrs = getattr(st, 'st_file_attributes', 0)
            FILE_ATTRIBUTE_REPARSE_POINT = 0x400
            return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return False
    return False


def open_nofollow(path: Path, flags: int, mode: int = 0o600) -> int:
    """Open path refusing symlinks/reparse points cross-platform."""
    if is_reparse_or_symlink(path):
        raise ValueError('不接受符号链接路径')
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    return os.open(str(path), flags | nofollow, mode)


def sync_directory(path: Path) -> None:
    """Flush directory metadata on POSIX; best-effort no-op on Windows (NTFS journals renames)."""
    if IS_WINDOWS:
        return
    fd = open_nofollow(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _win_lock_fd(fd: int, *, blocking: bool) -> None:
    import msvcrt

    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

    class OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ('Internal', ctypes.c_void_p),
            ('InternalHigh', ctypes.c_void_p),
            ('Offset', wintypes.DWORD),
            ('OffsetHigh', wintypes.DWORD),
            ('hEvent', wintypes.HANDLE),
        ]

    LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
    LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
    ERROR_LOCK_VIOLATION = 33

    flags = LOCKFILE_EXCLUSIVE_LOCK if blocking else (LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)
    handle = msvcrt.get_osfhandle(fd)
    ov = OVERLAPPED()
    ok = kernel32.LockFileEx(
        wintypes.HANDLE(handle),
        wintypes.DWORD(flags),
        wintypes.DWORD(0),
        wintypes.DWORD(1),
        wintypes.DWORD(0),
        ctypes.byref(ov),
    )
    if not ok:
        err = ctypes.get_last_error()
        if not blocking and err == ERROR_LOCK_VIOLATION:
            raise BlockingIOError(errno.EAGAIN, 'File is locked')
        raise ctypes.WinError(err)


def _win_unlock_fd(fd: int) -> None:
    import msvcrt

    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

    class OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ('Internal', ctypes.c_void_p),
            ('InternalHigh', ctypes.c_void_p),
            ('Offset', wintypes.DWORD),
            ('OffsetHigh', wintypes.DWORD),
            ('hEvent', wintypes.HANDLE),
        ]

    handle = msvcrt.get_osfhandle(fd)
    ov = OVERLAPPED()
    kernel32.UnlockFileEx(
        wintypes.HANDLE(handle),
        wintypes.DWORD(0),
        wintypes.DWORD(1),
        wintypes.DWORD(0),
        ctypes.byref(ov),
    )


def lock_fd_exclusive(fd: int, *, blocking: bool = True) -> None:
    """Acquire an OS-level exclusive lock on fd (kernel-released on crash)."""
    if IS_WINDOWS:
        _win_lock_fd(fd, blocking=blocking)
        return
    import fcntl
    op = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
    fcntl.flock(fd, op)


def unlock_fd(fd: int) -> None:
    """Release an OS-level lock on fd."""
    if IS_WINDOWS:
        _win_unlock_fd(fd)
        return
    import fcntl
    fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def file_lock(path: Path, *, blocking: bool = True):
    """Acquire an exclusive lock on path and release/close on exit."""
    if is_reparse_or_symlink(path):
        raise ValueError('运行锁路径异常')
    fd = open_nofollow(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if IS_WINDOWS:
            try:
                harden_private_path(path, is_dir=False)
            except OSError:
                pass
        lock_fd_exclusive(fd, blocking=blocking)
        yield fd
    finally:
        try:
            unlock_fd(fd)
        except OSError:
            pass
        os.close(fd)


def is_file_locked(path: Path) -> bool:
    """Return True if another process currently holds an exclusive lock on path."""
    if not path.exists():
        return False
    if is_reparse_or_symlink(path):
        return True  # Fail closed!
    try:
        fd = open_nofollow(path, os.O_RDWR)
    except OSError:
        return True  # Fail closed if unreadable/locked!
    try:
        try:
            lock_fd_exclusive(fd, blocking=False)
        except BlockingIOError:
            return True
        unlock_fd(fd)
        return False
    finally:
        os.close(fd)


def is_pid_alive(pid: int) -> str:
    """Return 'alive', 'dead', or 'uncertain' for a process ID."""
    if type(pid) is not int or pid <= 1:
        return 'dead'
    if not IS_WINDOWS:
        try:
            os.kill(pid, 0)
            return 'alive'
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return 'dead'
            return 'uncertain'

    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    ERROR_INVALID_PARAMETER = 87
    ERROR_ACCESS_DENIED = 5

    handle = kernel32.OpenProcess(wintypes.DWORD(PROCESS_QUERY_LIMITED_INFORMATION), False, wintypes.DWORD(pid))
    if not handle:
        err = ctypes.get_last_error()
        if err == ERROR_INVALID_PARAMETER:
            return 'dead'
        if err == ERROR_ACCESS_DENIED:
            return 'uncertain'
        return 'dead'
    try:
        exit_code = wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return 'uncertain'
        return 'alive' if exit_code.value == STILL_ACTIVE else 'dead'
    finally:
        kernel32.CloseHandle(handle)


def terminate_pid(pid: int) -> None:
    """Forcefully terminate a process by PID cross-platform."""
    if type(pid) is not int or pid <= 1:
        return
    if not IS_WINDOWS:
        import signal
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        return

    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    PROCESS_TERMINATE = 0x0001
    handle = kernel32.OpenProcess(wintypes.DWORD(PROCESS_TERMINATE), False, wintypes.DWORD(pid))
    if not handle:
        return
    try:
        kernel32.TerminateProcess(handle, wintypes.UINT(1))
    finally:
        kernel32.CloseHandle(handle)


def _iter_windows_tcp_rows() -> list[tuple[int, str, int, str, int, int]]:
    """Return list of (state, local_ip, local_port, remote_ip, remote_port, pid) via GetExtendedTcpTable."""
    if not IS_WINDOWS:
        return []
    iphlpapi = ctypes.WinDLL('iphlpapi', use_last_error=True)
    AF_INET = 2
    TCP_TABLE_OWNER_PID_ALL = 5
    ERROR_INSUFFICIENT_BUFFER = 122

    class MIB_TCPROW_OWNER_PID(ctypes.Structure):
        _fields_ = [
            ('dwState', wintypes.DWORD),
            ('dwLocalAddr', wintypes.DWORD),
            ('dwLocalPort', wintypes.DWORD),
            ('dwRemoteAddr', wintypes.DWORD),
            ('dwRemotePort', wintypes.DWORD),
            ('dwOwningPid', wintypes.DWORD),
        ]

    size = wintypes.DWORD(0)
    rc = iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
    if rc != ERROR_INSUFFICIENT_BUFFER or size.value < 4:
        return []
    buf = ctypes.create_string_buffer(size.value)
    rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
    if rc != 0:
        return []

    num_entries = struct.unpack_from('<I', buf.raw, 0)[0]
    row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
    rows: list[tuple[int, str, int, str, int, int]] = []
    offset = 4
    for _ in range(num_entries):
        if offset + row_size > size.value:
            break
        row = MIB_TCPROW_OWNER_PID.from_buffer_copy(buf.raw, offset)
        offset += row_size
        local_ip = socket.inet_ntoa(struct.pack('<I', row.dwLocalAddr))
        remote_ip = socket.inet_ntoa(struct.pack('<I', row.dwRemoteAddr))
        local_port = socket.ntohs(row.dwLocalPort & 0xFFFF)
        remote_port = socket.ntohs(row.dwRemotePort & 0xFFFF)
        rows.append((int(row.dwState), local_ip, int(local_port), remote_ip, int(remote_port), int(row.dwOwningPid)))
    return rows


def verify_loopback_listener_pid(pid: int, port: int) -> bool:
    """Verify that process `pid` is actively listening on 127.0.0.1:`port`."""
    if type(pid) is not int or pid <= 1 or type(port) is not int or not 1 <= port <= 65535:
        return False
    if IS_WINDOWS:
        MIB_TCP_STATE_LISTEN = 2
        for state, local_ip, local_port, _rip, _rport, owner_pid in _iter_windows_tcp_rows():
            if state == MIB_TCP_STATE_LISTEN and owner_pid == pid and local_port == port and local_ip in ('127.0.0.1', '0.0.0.0'):
                return True
        return False
    try:
        listener = subprocess.run(
            ['/usr/sbin/lsof', '-nP', '-a', '-p', str(pid),
             f'-iTCP@127.0.0.1:{port}', '-sTCP:LISTEN', '-Fn'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return listener.returncode == 0 and f'n127.0.0.1:{port}' in listener.stdout.splitlines()


def lookup_loopback_peer_pid(local_port: int, peer_port: int) -> int | None:
    """On Windows, find the PID of the loopback TCP client connected from 127.0.0.1:peer_port to 127.0.0.1:local_port."""
    if not IS_WINDOWS:
        return None
    MIB_TCP_STATE_ESTAB = 5
    for state, local_ip, lport, remote_ip, rport, owner_pid in _iter_windows_tcp_rows():
        if (state == MIB_TCP_STATE_ESTAB
                and local_ip == '127.0.0.1' and lport == peer_port
                and remote_ip == '127.0.0.1' and rport == local_port):
            return owner_pid
    return None


def copy_to_clipboard(text: str) -> None:
    """Write text to the OS clipboard without passing secrets through argv."""
    if type(text) is not str:
        raise ValueError('Clipboard text must be str')
    if not IS_WINDOWS:
        res = subprocess.run(
            ['/usr/bin/pbcopy'],
            input=text.encode('utf-8'),
            capture_output=True, timeout=5, check=False,
        )
        if res.returncode != 0:
            raise OSError('pbcopy failed')
        return

    user32 = ctypes.WinDLL('user32', use_last_error=True)
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002

    data = (text + '\0').encode('utf-16-le')
    hmem = kernel32.GlobalAlloc(wintypes.UINT(GMEM_MOVEABLE), ctypes.c_size_t(len(data)))
    if not hmem:
        raise ctypes.WinError(ctypes.get_last_error())
    ptr = kernel32.GlobalLock(hmem)
    if not ptr:
        kernel32.GlobalFree(hmem)
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        ctypes.memmove(ptr, data, len(data))
    finally:
        kernel32.GlobalUnlock(hmem)

    if not user32.OpenClipboard(None):
        kernel32.GlobalFree(hmem)
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        user32.EmptyClipboard()
        if not user32.SetClipboardData(wintypes.UINT(CF_UNICODETEXT), hmem):
            kernel32.GlobalFree(hmem)
            raise ctypes.WinError(ctypes.get_last_error())
        # Ownership of hmem transfers to the OS clipboard on success.
    finally:
        user32.CloseClipboard()


def check_whpx_available() -> bool:
    """Return True if Windows Hypervisor Platform (WHPX) is installed and enabled."""
    if not IS_WINDOWS:
        return False
    try:
        whv = ctypes.WinDLL('WinHvPlatform')
    except OSError:
        return False
    # WHvCapabilityCodeHypervisorPresent = 0x00000000
    present = wintypes.BOOL(False)
    written = wintypes.UINT(0)
    hr = whv.WHvGetCapability(
        wintypes.UINT(0),
        ctypes.byref(present),
        wintypes.UINT(ctypes.sizeof(present)),
        ctypes.byref(written),
    )
    return hr == 0 and bool(present.value)


def host_memory_gib() -> int | None:
    """Return total physical host RAM in whole GiB."""
    if IS_WINDOWS:
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ('dwLength', wintypes.DWORD),
                ('dwMemoryLoad', wintypes.DWORD),
                ('ullTotalPhys', ctypes.c_uint64),
                ('ullAvailPhys', ctypes.c_uint64),
                ('ullTotalPageFile', ctypes.c_uint64),
                ('ullAvailPageFile', ctypes.c_uint64),
                ('ullTotalVirtual', ctypes.c_uint64),
                ('ullAvailVirtual', ctypes.c_uint64),
                ('ullAvailExtendedVirtual', ctypes.c_uint64),
            ]
        stat_ex = MEMORYSTATUSEX()
        stat_ex.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        if kernel32.GlobalMemoryStatusEx(ctypes.byref(stat_ex)):
            return int(round(stat_ex.ullTotalPhys / (1024 ** 3)))
        return None
    try:
        res = subprocess.run(
            ['/usr/sbin/sysctl', '-n', 'hw.memsize'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, check=False,
        )
        if res.returncode == 0 and res.stdout.strip().isdigit():
            return int(round(int(res.stdout.strip()) / (1024 ** 3)))
    except OSError:
        pass
    return None


def popen_detached_kwargs(*, hide_window: bool = True) -> dict:
    """Return platform-appropriate subprocess.Popen kwargs for detached background workers."""
    if IS_WINDOWS:
        flags = (
            getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0x00000200)
            | getattr(subprocess, 'DETACHED_PROCESS', 0x00000008)
        )
        if hide_window:
            flags |= getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
        return {'creationflags': flags, 'close_fds': True}
    return {'start_new_session': True, 'close_fds': True}


def popen_hidden_kwargs() -> dict:
    """Return subprocess.Popen kwargs that suppress console window flash on Windows."""
    if IS_WINDOWS:
        return {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000), 'close_fds': True}
    return {'close_fds': True}


def clean_subprocess_env(*, extra_path_entries: list[str] | None = None) -> dict[str, str]:
    """Return a clean, minimal environment for spawning managed workers."""
    if IS_WINDOWS:
        env: dict[str, str] = {}
        for key in ('SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT', 'USERPROFILE',
                    'HOMEDRIVE', 'HOMEPATH', 'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP',
                    'PROGRAMFILES', 'PROGRAMFILES(X86)', 'NUMBER_OF_PROCESSORS',
                    'PROCESSOR_ARCHITECTURE'):
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
        sysroot = env.get('SYSTEMROOT', r'C:\Windows')
        path_parts = [*(extra_path_entries or []), rf'{sysroot}\System32', sysroot]
        env['PATH'] = os.pathsep.join(p for p in path_parts if p)
        env['PYTHONNOUSERSITE'] = '1'
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        env['PYTHONUTF8'] = '1'
        return env

    path_parts = [*(extra_path_entries or []), '/usr/bin', '/bin', '/usr/sbin', '/sbin', '/opt/homebrew/bin']
    return {
        'HOME': str(Path.home()),
        'PATH': ':'.join(p for p in path_parts if p),
        'LANG': 'en_US.UTF-8',
        'PYTHONNOUSERSITE': '1',
        'PYTHONDONTWRITEBYTECODE': '1',
    }


def pick_windows_directory(prompt: str = '选择要共享给虚拟机的目录') -> str | None:
    """Open a native Windows folder browser dialog without shell interpolation."""
    if not IS_WINDOWS:
        return None
    ps_script = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$d = New-Object System.Windows.Forms.FolderBrowserDialog; "
        "$d.Description = $env:GVM_PICKER_PROMPT; "
        "$d.UseDescriptionForTitle = $true; "
        "$d.ShowNewFolderButton = $false; "
        "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { "
        "  [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "  [Console]::Write($d.SelectedPath) "
        "}"
    )
    env = clean_subprocess_env()
    env['GVM_PICKER_PROMPT'] = prompt[:120]
    res = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-STA', '-Command', ps_script],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding='utf-8',
        timeout=180, env=env, **popen_hidden_kwargs(),
    )
    if res.returncode != 0:
        return None
    selected = res.stdout.strip()
    return selected or None


def pick_windows_file(prompt: str = '选择文件', filter_spec: str = 'YAML 文件 (*.yaml;*.yml)|*.yaml;*.yml|所有文件 (*.*)|*.*') -> str | None:
    """Open a native Windows OpenFileDialog without shell interpolation."""
    if not IS_WINDOWS:
        return None
    ps_script = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$d = New-Object System.Windows.Forms.OpenFileDialog; "
        "$d.Title = $env:GVM_PICKER_PROMPT; "
        "$d.Filter = $env:GVM_PICKER_FILTER; "
        "$d.Multiselect = $false; "
        "$d.CheckFileExists = $true; "
        "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { "
        "  [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "  [Console]::Write($d.FileName) "
        "}"
    )
    env = clean_subprocess_env()
    env['GVM_PICKER_PROMPT'] = prompt[:120]
    env['GVM_PICKER_FILTER'] = filter_spec[:200]
    res = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-STA', '-Command', ps_script],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding='utf-8',
        timeout=180, env=env, **popen_hidden_kwargs(),
    )
    if res.returncode != 0:
        return None
    selected = res.stdout.strip()
    return selected or None


def allocated_disk_mib(path: Path) -> float:
    """Return actual on-disk allocated MiB (using st_blocks on POSIX, file size on Windows)."""
    st = Path(path).stat()
    blocks = getattr(st, 'st_blocks', None)
    if blocks is not None and not IS_WINDOWS:
        return round((blocks * 512) / (1024 * 1024), 1)
    return round(st.st_size / (1024 * 1024), 1)
