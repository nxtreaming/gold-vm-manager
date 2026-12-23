"""Cross-platform host OS primitives for macOS (Darwin) and Windows.

Centralizes platform-specific locking, private path hardening (POSIX 0700/0600
vs. Windows Owner + Protected DACL verification via GetSecurityInfo/SetSecurityInfo),
reparse-point-safe file opens, Win32 Job Objects, process liveness/termination,
loopback TCP owner/peer PID verification, Win+V-excluded clipboard delivery,
WHPX detection, and detached subprocess spawning.

All Win32 ctypes functions have explicit argtypes/restype declarations to prevent
64-bit HANDLE/pointer truncation on win64. Python 3.9+ stdlib only.
"""
from __future__ import annotations

from contextlib import contextmanager
import ctypes
import errno
import json
import os
from pathlib import Path
import platform
import re
import socket
import stat
import struct
import subprocess
import sys
import time
import uuid

IS_WINDOWS = sys.platform == 'win32'
IS_MACOS = sys.platform == 'darwin'

_SHORT_NAME_RE = re.compile(r'~[0-9]+(?:\.|$)')
_WINDOWS_RESERVED_NAMES = frozenset({
    'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$', 'CLOCK$',
    *(f'COM{i}' for i in range(1, 10)),
    *(f'LPT{i}' for i in range(1, 10)),
    'COM¹', 'COM²', 'COM³', 'LPT¹', 'LPT²', 'LPT³',
})
_FORBIDDEN_WIN_COMPONENT_CHARS = frozenset(':*?"<>|/\\\x00')


def is_safe_windows_component(part: str, *, reject_gvm_put: bool = False) -> bool:
    """Validate a single path segment against Windows device/reserved/8.3/ADS hazards."""
    if not part or part in ('.', '..'):
        return False
    if reject_gvm_put and part.startswith('.gvm-put-'):
        return False
    if part[-1] in (' ', '.'):
        return False
    if any(ord(c) < 32 or ord(c) == 127 or c in _FORBIDDEN_WIN_COMPONENT_CHARS for c in part):
        return False
    stem = part.split('.', 1)[0].rstrip(' .').upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        return False
    if _SHORT_NAME_RE.search(part):
        return False
    return True


if IS_WINDOWS:
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    _advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    _user32 = ctypes.WinDLL('user32', use_last_error=True)
    _iphlpapi = ctypes.WinDLL('iphlpapi', use_last_error=True)
    _shell32 = ctypes.WinDLL('shell32', use_last_error=True)
    _ole32 = ctypes.WinDLL('ole32', use_last_error=True)

    class _GUID(ctypes.Structure):
        _fields_ = [
            ('Data1', wintypes.DWORD),
            ('Data2', wintypes.WORD),
            ('Data3', wintypes.WORD),
            ('Data4', ctypes.c_ubyte * 8),
        ]

    _shell32.SHGetKnownFolderPath.argtypes = [
        ctypes.POINTER(_GUID), wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(wintypes.LPWSTR),
    ]
    _shell32.SHGetKnownFolderPath.restype = ctypes.c_long

    _ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    _ole32.CoTaskMemFree.restype = None

    _kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetDriveTypeW.restype = wintypes.UINT

    # --- kernel32 ---
    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p

    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE

    _kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD

    _kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateProcess.restype = wintypes.BOOL

    _kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    _kernel32.GlobalAlloc.restype = wintypes.HGLOBAL

    _kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    _kernel32.GlobalLock.restype = ctypes.c_void_p

    _kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    _kernel32.GlobalUnlock.restype = wintypes.BOOL

    _kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    _kernel32.GlobalFree.restype = wintypes.HGLOBAL

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE

    class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ('dwFileAttributes', wintypes.DWORD),
            ('ftCreationTime', wintypes.FILETIME),
            ('ftLastAccessTime', wintypes.FILETIME),
            ('ftLastWriteTime', wintypes.FILETIME),
            ('dwVolumeSerialNumber', wintypes.DWORD),
            ('nFileSizeHigh', wintypes.DWORD),
            ('nFileSizeLow', wintypes.DWORD),
            ('nNumberOfLinks', wintypes.DWORD),
            ('nFileIndexHigh', wintypes.DWORD),
            ('nFileIndexLow', wintypes.DWORD),
        ]

    _kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL

    _kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    _kernel32.FlushFileBuffers.restype = wintypes.BOOL

    _kernel32.WriteFile.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]
    _kernel32.WriteFile.restype = wintypes.BOOL

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ('Internal', ctypes.c_void_p),
            ('InternalHigh', ctypes.c_void_p),
            ('Offset', wintypes.DWORD),
            ('OffsetHigh', wintypes.DWORD),
            ('hEvent', wintypes.HANDLE),
        ]

    _kernel32.LockFileEx.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
        wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.LockFileEx.restype = wintypes.BOOL

    _kernel32.UnlockFileEx.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
        wintypes.DWORD, ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.UnlockFileEx.restype = wintypes.BOOL

    class _MEMORYSTATUSEX(ctypes.Structure):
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

    _kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(_MEMORYSTATUSEX)]
    _kernel32.GlobalMemoryStatusEx.restype = wintypes.BOOL

    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE

    _kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
    ]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL

    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL

    _kernel32.GetCompressedFileSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.GetCompressedFileSizeW.restype = wintypes.DWORD

    _kernel32.SetEndOfFile.argtypes = [wintypes.HANDLE]
    _kernel32.SetEndOfFile.restype = wintypes.BOOL

    # --- advapi32 ---
    _advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL

    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL

    _advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    _advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL

    _advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _advapi32.EqualSid.restype = wintypes.BOOL

    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    _advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL),
    ]
    _advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL

    _advapi32.GetSecurityDescriptorOwner.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL),
    ]
    _advapi32.GetSecurityDescriptorOwner.restype = wintypes.BOOL

    _advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL

    _advapi32.SetSecurityInfo.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]
    _advapi32.SetSecurityInfo.restype = wintypes.DWORD

    _advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetSecurityInfo.restype = wintypes.DWORD

    class _ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ('AceCount', wintypes.DWORD),
            ('AclBytesInUse', wintypes.DWORD),
            ('AclBytesFree', wintypes.DWORD),
        ]

    class _ACE_HEADER(ctypes.Structure):
        _fields_ = [
            ('AceType', ctypes.c_ubyte),
            ('AceFlags', ctypes.c_ubyte),
            ('AceSize', wintypes.WORD),
        ]

    class _ACCESS_ALLOWED_ACE(ctypes.Structure):
        _fields_ = [
            ('Header', _ACE_HEADER),
            ('Mask', wintypes.DWORD),
            ('SidStart', wintypes.DWORD),
        ]

    _advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_int]
    _advapi32.GetAclInformation.restype = wintypes.BOOL

    _advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.GetAce.restype = wintypes.BOOL

    # --- user32 ---
    _user32.OpenClipboard.argtypes = [wintypes.HWND]
    _user32.OpenClipboard.restype = wintypes.BOOL

    _user32.CloseClipboard.argtypes = []
    _user32.CloseClipboard.restype = wintypes.BOOL

    _user32.EmptyClipboard.argtypes = []
    _user32.EmptyClipboard.restype = wintypes.BOOL

    _user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    _user32.SetClipboardData.restype = wintypes.HANDLE

    _user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    _user32.RegisterClipboardFormatW.restype = wintypes.UINT

    # --- iphlpapi ---
    _iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
        wintypes.ULONG, ctypes.c_int, wintypes.ULONG,
    ]
    _iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def host_arch() -> str:
    """Return normalized guest-compatible CPU architecture: 'amd64' or 'arm64'."""
    machine = (platform.machine() or '').strip().lower()
    if machine in ('arm64', 'aarch64'):
        return 'arm64'
    if machine in ('amd64', 'x86_64', 'x64'):
        return 'amd64'
    raise ValueError(f'Unsupported host architecture: {machine!r}')


def default_state_dir(home: Path | None = None) -> Path:
    """Return the per-user private application state directory for this OS."""
    h = Path.home() if home is None else Path(home)
    if IS_WINDOWS:
        local_app_data = os.environ.get('LOCALAPPDATA')
        if local_app_data:
            base = Path(local_app_data)
            if base.is_absolute():
                if base.exists():
                    base = base.resolve()
                return base / 'GoldVMManager'
        if h.exists():
            h = h.resolve()
        return h / 'AppData' / 'Local' / 'GoldVMManager'
    return h / 'Library' / 'Application Support' / 'GoldVMManager'


def has_windows_short_name(path: Path) -> bool:
    """Return True if any path component looks like a Windows 8.3 short name (e.g. PROGRA~1)."""
    return any(_SHORT_NAME_RE.search(part) for part in Path(path).parts[1:])


def _process_token_sid_str(process_handle) -> str:
    TOKEN_QUERY = 0x0008
    TokenUser = 1

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [('Sid', ctypes.c_void_p), ('Attributes', wintypes.DWORD)]

    class TOKEN_USER(ctypes.Structure):
        _fields_ = [('User', SID_AND_ATTRIBUTES)]

    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(process_handle, TOKEN_QUERY, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        needed = wintypes.DWORD(0)
        _advapi32.GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            raise ctypes.WinError(ctypes.get_last_error())
        buf = ctypes.create_string_buffer(needed.value)
        if not _advapi32.GetTokenInformation(token, TokenUser, buf, needed.value, ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        tu = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
        sid_str_ptr = wintypes.LPWSTR()
        if not _advapi32.ConvertSidToStringSidW(ctypes.c_void_p(tu.User.Sid), ctypes.byref(sid_str_ptr)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return str(sid_str_ptr.value)
        finally:
            _kernel32.LocalFree(sid_str_ptr)
    finally:
        _kernel32.CloseHandle(token)


def current_user_sid_windows() -> str:
    """Return the current Windows user's SID string (e.g. 'S-1-5-21-...')."""
    if not IS_WINDOWS:
        raise RuntimeError('current_user_sid_windows is only valid on Windows')
    return _process_token_sid_str(_kernel32.GetCurrentProcess())


def is_pid_owned_by_current_user(pid: int) -> bool:
    """On Windows, verify process `pid` runs under the current user's SID."""
    if not IS_WINDOWS:
        return True
    if type(pid) is not int or pid <= 4:
        return False
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return False
    try:
        return _process_token_sid_str(handle) == current_user_sid_windows()
    except OSError:
        return False
    finally:
        _kernel32.CloseHandle(handle)


def _open_windows_handle_nofollow(path: Path, desired_access: int, *, is_dir: bool = False):
    """Open a Win32 handle refusing reparse points/symlinks without following them."""
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    FILE_SHARE_DELETE = 0x00000004
    OPEN_EXISTING = 3
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400

    flags = FILE_FLAG_OPEN_REPARSE_POINT | (FILE_FLAG_BACKUP_SEMANTICS if is_dir else 0)
    handle = _kernel32.CreateFileW(
        str(path),
        desired_access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        flags,
        None,
    )
    if not handle or handle == _INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    info = _BY_HANDLE_FILE_INFORMATION()
    if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
        err = ctypes.get_last_error()
        _kernel32.CloseHandle(handle)
        raise ctypes.WinError(err)
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
        _kernel32.CloseHandle(handle)
        raise ValueError('不接受符号链接或重解析点路径')
    return handle, info


def verify_windows_owner(path: Path, *, is_dir: bool = False, require_protected: bool = True) -> bool:
    """Verify Owner SID == current user and DACL grants only current user/SYSTEM.

    When `require_protected=True` (default), also requires SE_DACL_PROTECTED on the object.
    For legitimate NTFS-inherited children under an already-protected parent, callers may pass
    `require_protected=False` while still enforcing Owner == current user, ACEs strictly in
    {current user, SYSTEM}, nlink == 1 for files, and zero reparse points.
    """
    if not IS_WINDOWS:
        return True
    READ_CONTROL = 0x00020000
    SE_FILE_OBJECT = 1
    OWNER_SECURITY_INFORMATION = 0x00000001
    DACL_SECURITY_INFORMATION = 0x00000004
    SE_DACL_PROTECTED = 0x1000
    AclSizeInformation = 2
    ACCESS_ALLOWED_ACE_TYPE = 0

    try:
        handle, info = _open_windows_handle_nofollow(Path(path), READ_CONTROL, is_dir=is_dir)
    except (OSError, ValueError):
        return False
    try:
        FILE_ATTRIBUTE_DIRECTORY = 0x10
        actual_is_dir = bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        if actual_is_dir != is_dir:
            return False
        if not is_dir and info.nNumberOfLinks != 1:
            return False

        owner_sid = ctypes.c_void_p()
        dacl = ctypes.c_void_p()
        sd = ctypes.c_void_p()
        rc = _advapi32.GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_sid),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(sd),
        )
        if rc != 0 or not sd.value or not owner_sid.value or not dacl.value:
            return False
        try:
            ctrl = wintypes.WORD(0)
            rev = wintypes.DWORD(0)
            if not _advapi32.GetSecurityDescriptorControl(sd, ctypes.byref(ctrl), ctypes.byref(rev)):
                return False
            if require_protected and not (ctrl.value & SE_DACL_PROTECTED):
                return False

            my_sid_str = current_user_sid_windows()
            allowed_sids = []
            for sid_txt in (my_sid_str, 'S-1-5-18'):  # Current user + SYSTEM
                ptr = ctypes.c_void_p()
                if not _advapi32.ConvertStringSidToSidW(sid_txt, ctypes.byref(ptr)):
                    return False
                allowed_sids.append(ptr)
            try:
                # Owner MUST be the current user.
                if not _advapi32.EqualSid(owner_sid, allowed_sids[0]):
                    return False

                acl_size = _ACL_SIZE_INFORMATION()
                if not _advapi32.GetAclInformation(
                    dacl, ctypes.byref(acl_size), ctypes.sizeof(acl_size), AclSizeInformation
                ):
                    return False
                if acl_size.AceCount == 0:
                    return False

                sid_offset = _ACCESS_ALLOWED_ACE.SidStart.offset
                for idx in range(acl_size.AceCount):
                    ace_ptr = ctypes.c_void_p()
                    if not _advapi32.GetAce(dacl, idx, ctypes.byref(ace_ptr)):
                        return False
                    hdr = _ACE_HEADER.from_address(ace_ptr.value)
                    if hdr.AceType != ACCESS_ALLOWED_ACE_TYPE:
                        return False
                    ace_sid = ctypes.c_void_p(ace_ptr.value + sid_offset)
                    if not any(_advapi32.EqualSid(ace_sid, ok_sid) for ok_sid in allowed_sids):
                        return False
                return True
            finally:
                for ptr in allowed_sids:
                    _kernel32.LocalFree(ptr)
        finally:
            _kernel32.LocalFree(sd)
    except OSError:
        return False
    finally:
        _kernel32.CloseHandle(handle)


def harden_private_path(path: Path, *, is_dir: bool = False) -> None:
    """Restrict a file or directory to the current user (0700/0600 or Windows Owner + Protected DACL)."""
    path = Path(path)
    if not IS_WINDOWS:
        os.chmod(path, 0o700 if is_dir else 0o600)
        return

    sid = current_user_sid_windows()
    ace_flags = 'OICI' if is_dir else ''
    sddl = f'O:{sid}D:P(A;{ace_flags};FA;;;{sid})'

    SDDL_REVISION_1 = 1
    SE_FILE_OBJECT = 1
    OWNER_SECURITY_INFORMATION = 0x00000001
    DACL_SECURITY_INFORMATION = 0x00000004
    PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
    READ_CONTROL = 0x00020000
    WRITE_DAC = 0x00040000
    WRITE_OWNER = 0x00080000

    sd = ctypes.c_void_p()
    if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, ctypes.byref(sd), None,
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        dacl_present = wintypes.BOOL()
        dacl = ctypes.c_void_p()
        dacl_defaulted = wintypes.BOOL()
        if not _advapi32.GetSecurityDescriptorDacl(
            sd, ctypes.byref(dacl_present), ctypes.byref(dacl), ctypes.byref(dacl_defaulted),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        owner_sid = ctypes.c_void_p()
        owner_defaulted = wintypes.BOOL()
        if not _advapi32.GetSecurityDescriptorOwner(
            sd, ctypes.byref(owner_sid), ctypes.byref(owner_defaulted),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        # Operate on a handle opened with FILE_FLAG_OPEN_REPARSE_POINT (never follows junctions!).
        # Include READ_CONTROL: Windows 11 26H2 requires READ_CONTROL on handles passed to
        # SetSecurityInfo(..., PROTECTED_DACL_SECURITY_INFORMATION, ...).
        try:
            handle, _ = _open_windows_handle_nofollow(
                path, READ_CONTROL | WRITE_DAC | WRITE_OWNER, is_dir=is_dir
            )
            sec_flags = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        except OSError:
            # Non-elevated users cannot request WRITE_OWNER if already owned; fallback to READ_CONTROL | WRITE_DAC.
            handle, _ = _open_windows_handle_nofollow(path, READ_CONTROL | WRITE_DAC, is_dir=is_dir)
            sec_flags = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            owner_sid = None
        try:
            rc = _advapi32.SetSecurityInfo(handle, SE_FILE_OBJECT, sec_flags, owner_sid, None, dacl, None)
            if rc != 0 and (sec_flags & OWNER_SECURITY_INFORMATION):
                # Standard (non-elevated) Windows users already own newly created paths; retry DACL-only.
                rc = _advapi32.SetSecurityInfo(
                    handle,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    dacl,
                    None,
                )
            if rc != 0:
                raise ctypes.WinError(rc)
        finally:
            _kernel32.CloseHandle(handle)
    finally:
        _kernel32.LocalFree(sd)


def known_folder_path(folder_name: str) -> Path:
    """Resolve a Windows Known Folder via SHGetKnownFolderPath (independent of env vars)."""
    if not IS_WINDOWS:
        raise RuntimeError('known_folder_path is only valid on Windows')
    import uuid
    folder_guids = {
        'LocalAppData': 'F1B32785-6FBA-4FCF-9D55-7B8E7F157091',
        'System': '1AC14E77-02E7-4E5D-B744-2EB1AE5198B7',
        'ProgramFiles': '905E63B6-C1BF-494E-B29C-65B732D3D21A',
    }
    raw_guid = folder_guids.get(folder_name)
    if not raw_guid:
        raise ValueError(f'Unknown Windows known folder: {folder_name!r}')
    u = uuid.UUID(raw_guid)
    d1, d2, d3 = u.fields[0], u.fields[1], u.fields[2]
    tail = u.bytes[8:]
    guid = _GUID(d1, d2, d3, (ctypes.c_ubyte * 8)(*tail))
    out_ptr = wintypes.LPWSTR()
    hr = _shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out_ptr))
    try:
        if hr != 0 or not out_ptr.value:
            raise OSError(f'SHGetKnownFolderPath({folder_name}) failed: 0x{hr & 0xFFFFFFFF:08x}')
        return Path(str(out_ptr.value))
    finally:
        if out_ptr.value:
            _ole32.CoTaskMemFree(out_ptr)


def check_system_binary_acl(path: Path) -> bool:
    """Verify a Windows system binary is owned by TrustedInstaller/SYSTEM/Administrators
    and its DACL grants no write/modify permissions to non-privileged principals.
    """
    if not IS_WINDOWS:
        return True
    READ_CONTROL = 0x00020000
    SE_FILE_OBJECT = 1
    OWNER_SECURITY_INFORMATION = 0x00000001
    DACL_SECURITY_INFORMATION = 0x00000004
    AclSizeInformation = 2
    ACCESS_ALLOWED_ACE_TYPE = 0
    # Any write/append/modify/take-ownership/write-DAC/generic-write/generic-all bit
    WRITE_BITS = (
        0x00000002  # FILE_WRITE_DATA
        | 0x00000004  # FILE_APPEND_DATA
        | 0x00000010  # FILE_WRITE_EA
        | 0x00000100  # FILE_WRITE_ATTRIBUTES
        | 0x00010000  # DELETE
        | 0x00040000  # WRITE_DAC
        | 0x00080000  # WRITE_OWNER
        | 0x10000000  # GENERIC_ALL
        | 0x40000000  # GENERIC_WRITE
    )
    TRUSTED_SIDS = (
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',  # NT SERVICE\TrustedInstaller
        'S-1-5-18',     # SYSTEM
        'S-1-5-32-544',  # BUILTIN\Administrators
    )
    try:
        handle, info = _open_windows_handle_nofollow(Path(path), READ_CONTROL, is_dir=False)
    except (OSError, ValueError):
        return False
    try:
        FILE_ATTRIBUTE_DIRECTORY = 0x10
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY:
            return False
        # Do NOT require nNumberOfLinks == 1 for Windows system binaries:
        # Windows WinSxS hard-links System32 binaries (cmd.exe, OpenSSH\ssh-keygen.exe, etc.)
        # so nNumberOfLinks is legitimately >= 2. Creating a hard link on NTFS requires
        # FILE_WRITE_ATTRIBUTES on the target, which non-privileged principals lack once
        # Owner + DACL below are verified.
        owner_sid = ctypes.c_void_p()
        dacl = ctypes.c_void_p()
        sd = ctypes.c_void_p()
        rc = _advapi32.GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_sid),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(sd),
        )
        if rc != 0 or not sd.value or not owner_sid.value or not dacl.value:
            return False
        try:
            trusted_ptrs = []
            for sid_txt in TRUSTED_SIDS:
                ptr = ctypes.c_void_p()
                if not _advapi32.ConvertStringSidToSidW(sid_txt, ctypes.byref(ptr)):
                    return False
                trusted_ptrs.append(ptr)
            try:
                if not any(_advapi32.EqualSid(owner_sid, tp) for tp in trusted_ptrs):
                    return False
                acl_size = _ACL_SIZE_INFORMATION()
                if not _advapi32.GetAclInformation(
                    dacl, ctypes.byref(acl_size), ctypes.sizeof(acl_size), AclSizeInformation,
                ):
                    return False
                if acl_size.AceCount == 0:
                    return False
                sid_offset = _ACCESS_ALLOWED_ACE.SidStart.offset
                # Only explicit DENY / AUDIT / ALARM / MANDATORY_LABEL ACE types are non-granting.
                NON_GRANT_ACE_TYPES = frozenset({1, 2, 3, 6, 7, 8, 10, 12, 14, 16, 17, 18, 19, 20})
                for idx in range(acl_size.AceCount):
                    ace_ptr = ctypes.c_void_p()
                    if not _advapi32.GetAce(dacl, idx, ctypes.byref(ace_ptr)):
                        return False
                    hdr = _ACE_HEADER.from_address(ace_ptr.value)
                    if hdr.AceType in NON_GRANT_ACE_TYPES:
                        continue
                    # Fail-closed on any non-standard granting ACE (e.g. OBJECT=5, CALLBACK=9, CALLBACK_OBJECT=11).
                    if hdr.AceType != ACCESS_ALLOWED_ACE_TYPE:
                        return False
                    ace = _ACCESS_ALLOWED_ACE.from_address(ace_ptr.value)
                    if not (ace.Mask & WRITE_BITS):
                        continue
                    ace_sid = ctypes.c_void_p(ace_ptr.value + sid_offset)
                    if not any(_advapi32.EqualSid(ace_sid, tp) for tp in trusted_ptrs):
                        return False
                return True
            finally:
                for ptr in trusted_ptrs:
                    _kernel32.LocalFree(ptr)
        finally:
            _kernel32.LocalFree(sd)
    except OSError:
        return False
    finally:
        _kernel32.CloseHandle(handle)


def is_local_drive_path(path_str: str) -> bool:
    """Reject UNC (\\\\server\\share), device (\\\\?\\ / \\\\.\\), and network drives before touching filesystem."""
    if not isinstance(path_str, str) or not path_str.strip():
        return False
    s = path_str.strip()
    if s.startswith('\\\\') or s.startswith('//'):
        return False
    if IS_WINDOWS:
        if len(s) < 3 or not s[0].isalpha() or s[1] != ':' or s[2] not in ('\\', '/'):
            return False
        drive_root = f'{s[0].upper()}:\\'
        DRIVE_REMOVABLE = 2
        DRIVE_FIXED = 3
        dtype = int(_kernel32.GetDriveTypeW(drive_root))
        return dtype in (DRIVE_FIXED, DRIVE_REMOVABLE)
    return s.startswith('/')


def is_owned_private_stat(info: os.stat_result, *, is_dir: bool = False, path: Path | None = None) -> bool:
    """Validate ownership/privacy of a file or directory cross-platform."""
    if is_dir:
        if not stat.S_ISDIR(info.st_mode):
            return False
    else:
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return False
    if IS_WINDOWS:
        if path is None:
            return False  # Fail closed: Windows requires path/ACL verification!
        return verify_windows_owner(path, is_dir=is_dir)
    return info.st_uid == os.getuid() and not (info.st_mode & 0o077)


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink/NTFS reparse point, or fail closed on unexpected OSError."""
    path = Path(path)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True  # Fail closed!
    if stat.S_ISLNK(st.st_mode):
        return True
    if IS_WINDOWS:
        attrs = getattr(st, 'st_file_attributes', 0)
        FILE_ATTRIBUTE_REPARSE_POINT = 0x400
        return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
    return False


def open_nofollow(path: Path, flags: int, mode: int = 0o600) -> int:
    """Open path refusing symlinks/reparse points cross-platform (binary mode on Windows)."""
    path = Path(path)
    if is_reparse_or_symlink(path):
        raise ValueError('不接受符号链接路径')
    if IS_WINDOWS:
        import msvcrt
        # Open via CreateFileW with FILE_FLAG_OPEN_REPARSE_POINT to avoid TOCTOU!
        GENERIC_READ = 0x80000000
        GENERIC_WRITE = 0x40000000
        FILE_SHARE_READ = 0x1
        FILE_SHARE_WRITE = 0x2
        FILE_SHARE_DELETE = 0x4
        FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
        FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400

        acc_mode = flags & 3
        if acc_mode == os.O_RDONLY:
            access = GENERIC_READ
            crt_flags = os.O_RDONLY | os.O_BINARY
        elif acc_mode == os.O_WRONLY:
            access = GENERIC_WRITE
            crt_flags = os.O_WRONLY | os.O_BINARY
        else:
            access = GENERIC_READ | GENERIC_WRITE
            crt_flags = os.O_RDWR | os.O_BINARY

        if flags & os.O_APPEND:
            crt_flags |= os.O_APPEND

        if (flags & os.O_CREAT) and (flags & os.O_EXCL):
            disp = 1  # CREATE_NEW
        elif flags & os.O_CREAT:
            disp = 4  # OPEN_ALWAYS
        else:
            disp = 3  # OPEN_EXISTING

        handle = _kernel32.CreateFileW(
            str(path),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            disp,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if not handle or handle == _INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            if err == 2:
                raise FileNotFoundError(errno.ENOENT, 'No such file', str(path))
            if err in (80, 183):
                raise FileExistsError(errno.EEXIST, 'File exists', str(path))
            raise ctypes.WinError(err)

        info = _BY_HANDLE_FILE_INFORMATION()
        if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            err = ctypes.get_last_error()
            _kernel32.CloseHandle(handle)
            raise ctypes.WinError(err)
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            _kernel32.CloseHandle(handle)
            raise ValueError('不接受符号链接或重解析点路径')
        if flags & os.O_TRUNC:
            if not _kernel32.SetEndOfFile(handle):
                err = ctypes.get_last_error()
                _kernel32.CloseHandle(handle)
                raise ctypes.WinError(err)
        try:
            return msvcrt.open_osfhandle(handle, crt_flags)
        except Exception:
            _kernel32.CloseHandle(handle)
            raise

    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    return os.open(str(path), flags | nofollow, mode)


def safe_replace(src: Path, dst: Path, *, retries: int = 5) -> None:
    """Atomically replace `dst` with `src`, retrying briefly on transient Windows AV locks."""
    src_s, dst_s = str(src), str(dst)
    if not IS_WINDOWS:
        os.replace(src_s, dst_s)
        return
    delay = 0.03
    for attempt in range(retries):
        try:
            os.replace(src_s, dst_s)
            return
        except PermissionError:
            if attempt == retries - 1:
                raise
            time.sleep(delay)
            delay *= 2


def sync_directory(path: Path) -> None:
    """Flush directory metadata on POSIX; no-op on Windows (NTFS journals renames)."""
    if IS_WINDOWS:
        return
    fd = open_nofollow(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def get_windows_file_id(path: Path) -> list[int] | None:
    """Return stable Windows file identity [volume_serial, index_high, index_low] via GetFileInformationByHandle."""
    if not IS_WINDOWS:
        return None
    path = Path(path)
    if is_reparse_or_symlink(path):
        raise ValueError('不接受符号链接或重解析点路径')
    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x1
    FILE_SHARE_WRITE = 0x2
    FILE_SHARE_DELETE = 0x4
    OPEN_EXISTING = 3
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    handle = _kernel32.CreateFileW(
        str(path),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == INVALID_HANDLE_VALUE or handle is None:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = _BY_HANDLE_FILE_INFORMATION()
        ok = _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info))
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError('不接受符号链接或重解析点路径')
        return [int(info.dwVolumeSerialNumber), int(info.nFileIndexHigh), int(info.nFileIndexLow)]
    finally:
        _kernel32.CloseHandle(handle)


def flush_windows_directory(path: Path) -> None:
    """Flush directory metadata on Windows via CreateFileW(FILE_FLAG_BACKUP_SEMANTICS) + FlushFileBuffers.

    Raises OSError on any flush failure (zero silent downgrade for transaction durability).
    """
    if not IS_WINDOWS:
        sync_directory(path)
        return
    path = Path(path)
    if is_reparse_or_symlink(path):
        raise ValueError('不接受符号链接目录')
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x1
    FILE_SHARE_WRITE = 0x2
    FILE_SHARE_DELETE = 0x4
    OPEN_EXISTING = 3
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    handle = _kernel32.CreateFileW(
        str(path),
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == INVALID_HANDLE_VALUE or handle is None:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not _kernel32.FlushFileBuffers(handle):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        _kernel32.CloseHandle(handle)


def write_durable_json(path: Path, payload: object) -> None:
    """Persist private JSON durably cross-platform (POSIX fsync+dir sync; Windows WRITE_THROUGH+FlushFileBuffers)."""
    path = Path(path)
    if is_reparse_or_symlink(path) or is_reparse_or_symlink(path.parent):
        raise ValueError('不接受符号链接路径')
    encoded = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + '\n').encode('utf-8')
    if not IS_WINDOWS:
        tmp = path.parent / f'.{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}'
        fd = open_nofollow(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(encoded)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
            sync_directory(path.parent)
        except BaseException:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    CREATE_NEW = 1
    FILE_FLAG_WRITE_THROUGH = 0x80000000
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    tmp = path.parent / f'.{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}'
    handle = _kernel32.CreateFileW(
        str(tmp),
        GENERIC_READ | GENERIC_WRITE,
        0,
        None,
        CREATE_NEW,
        FILE_FLAG_WRITE_THROUGH | FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == INVALID_HANDLE_VALUE or handle is None:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        written = ctypes.c_uint32(0)
        view = memoryview(encoded)
        offset = 0
        while offset < len(encoded):
            chunk = bytes(view[offset:])
            ok = _kernel32.WriteFile(handle, chunk, len(chunk), ctypes.byref(written), None)
            if not ok or written.value == 0:
                raise ctypes.WinError(ctypes.get_last_error())
            offset += written.value
        if not _kernel32.FlushFileBuffers(handle):
            raise ctypes.WinError(ctypes.get_last_error())
    except BaseException:
        _kernel32.CloseHandle(handle)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    _kernel32.CloseHandle(handle)
    try:
        harden_private_path(tmp, is_dir=False)
        safe_replace(tmp, path)
        flush_windows_directory(path.parent)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def prepare_private_serial_log(path: Path) -> dict[str, Any]:
    """Create/truncate a private serial log with strict no-symlink, nlink==1, and Protected DACL / 0600 checks."""
    path = Path(path)
    if is_reparse_or_symlink(path):
        raise ValueError('串口日志路径不接受符号链接或重解析点')
    fd = open_nofollow(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError('串口日志不是普通文件或硬链接计数异常')
        if not IS_WINDOWS:
            if st.st_uid != os.geteuid():
                raise ValueError('串口日志属主异常')
            os.fchmod(fd, 0o600)
            return {'dev': int(st.st_dev), 'ino': int(st.st_ino)}
        harden_private_path(path, is_dir=False)
        if not verify_windows_owner(path, is_dir=False, require_protected=True):
            raise ValueError('串口日志未通过文件级 Protected DACL 与属主校验')
        fid = get_windows_file_id(path)
        if not fid:
            raise ValueError('无法读取串口日志 FileID')
        return {'file_id': list(fid), 'dev': int(st.st_dev), 'ino': int(st.st_ino)}
    finally:
        os.close(fd)


def verify_private_serial_log(path: Path, expected_id: dict[str, Any] | None = None) -> bool:
    """Verify serial log remains a private regular file with intact identity and Protected DACL / 0600."""
    path = Path(path)
    try:
        if is_reparse_or_symlink(path):
            return False
        fd = open_nofollow(path, os.O_RDONLY)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                return False
            if not IS_WINDOWS:
                if st.st_uid != os.geteuid():
                    return False
                if (st.st_mode & 0o077) != 0:
                    return False
                if isinstance(expected_id, dict):
                    if expected_id.get('dev') is not None and int(st.st_dev) != int(expected_id['dev']):
                        return False
                    if expected_id.get('ino') is not None and int(st.st_ino) != int(expected_id['ino']):
                        return False
                return True
            if not verify_windows_owner(path, is_dir=False, require_protected=True):
                return False
            fid = get_windows_file_id(path)
            if not fid:
                return False
            if isinstance(expected_id, dict) and expected_id.get('file_id') is not None:
                if list(fid) != list(expected_id['file_id']):
                    return False
            return True
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return False


@contextmanager
def control_lock(vdir: Path, *, timeout: float = 3.0):
    """Short cross-process exclusive lock (`control.lock`) serializing reservations and config writes."""
    lock_path = Path(vdir) / 'control.lock'
    if is_reparse_or_symlink(lock_path):
        raise ValueError('控制锁路径异常')
    fd = open_nofollow(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    locked = False
    try:
        if IS_WINDOWS:
            harden_private_path(lock_path, is_dir=False)
            if not verify_windows_owner(lock_path, is_dir=False):
                raise ValueError('控制锁权限异常')
        deadline = time.monotonic() + max(0.05, float(timeout))
        while True:
            try:
                lock_fd_exclusive(fd, blocking=False)
                locked = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError('获取虚拟机控制锁超时') from None
                time.sleep(0.02)
        yield fd
    finally:
        if locked:
            try:
                unlock_fd(fd)
            except OSError:
                pass
        os.close(fd)


def _win_lock_fd(fd: int, *, blocking: bool) -> None:
    import msvcrt

    LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
    LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
    ERROR_LOCK_VIOLATION = 33

    flags = LOCKFILE_EXCLUSIVE_LOCK if blocking else (LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)
    handle = msvcrt.get_osfhandle(fd)
    ov = _OVERLAPPED()
    ok = _kernel32.LockFileEx(handle, flags, 0, 1, 0, ctypes.byref(ov))
    if not ok:
        err = ctypes.get_last_error()
        if not blocking and err == ERROR_LOCK_VIOLATION:
            raise BlockingIOError(errno.EAGAIN, 'File is locked')
        raise ctypes.WinError(err)


def _win_unlock_fd(fd: int) -> None:
    import msvcrt

    handle = msvcrt.get_osfhandle(fd)
    ov = _OVERLAPPED()
    _kernel32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(ov))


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
    path = Path(path)
    if is_reparse_or_symlink(path):
        raise ValueError('运行锁路径异常')
    fd = open_nofollow(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if IS_WINDOWS:
            harden_private_path(path, is_dir=False)
            if not verify_windows_owner(path, is_dir=False):
                raise PermissionError('运行锁文件权限或归属异常')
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
    path = Path(path)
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

    SYNCHRONIZE = 0x00100000
    WAIT_OBJECT_0 = 0x00000000
    WAIT_TIMEOUT = 0x00000102
    ERROR_INVALID_PARAMETER = 87

    handle = _kernel32.OpenProcess(SYNCHRONIZE, False, pid)
    if not handle:
        err = ctypes.get_last_error()
        if err == ERROR_INVALID_PARAMETER:
            return 'dead'
        return 'uncertain'
    try:
        wait_res = _kernel32.WaitForSingleObject(handle, 0)
        if wait_res == WAIT_TIMEOUT:
            return 'alive'
        if wait_res == WAIT_OBJECT_0:
            return 'dead'
        return 'uncertain'
    finally:
        _kernel32.CloseHandle(handle)


def terminate_pid(pid: int) -> None:
    """Forcefully terminate an owned process by PID cross-platform."""
    if type(pid) is not int or pid <= 4:
        return
    if not IS_WINDOWS:
        import signal
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        return

    if not is_pid_owned_by_current_user(pid):
        raise PermissionError('Refusing to terminate process not owned by current user')
    PROCESS_TERMINATE = 0x0001
    handle = _kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not handle:
        err = ctypes.get_last_error()
        if err == 87:
            return
        raise ctypes.WinError(err)
    try:
        if not _kernel32.TerminateProcess(handle, 1):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        _kernel32.CloseHandle(handle)


class WindowsJobObject:
    """Win32 Job Object with KILL_ON_JOB_CLOSE so child VMs die if launcher crashes."""

    def __init__(self) -> None:
        self._handle = None
        if not IS_WINDOWS:
            return
        JobObjectExtendedLimitInformation = 9
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ('PerProcessUserTimeLimit', ctypes.c_int64),
                ('PerJobUserTimeLimit', ctypes.c_int64),
                ('LimitFlags', wintypes.DWORD),
                ('MinimumWorkingSetSize', ctypes.c_size_t),
                ('MaximumWorkingSetSize', ctypes.c_size_t),
                ('ActiveProcessLimit', wintypes.DWORD),
                ('Affinity', ctypes.c_size_t),
                ('PriorityClass', wintypes.DWORD),
                ('SchedulingClass', wintypes.DWORD),
            ]

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [(name, ctypes.c_uint64) for name in (
                'ReadOperationCount', 'WriteOperationCount', 'OtherOperationCount',
                'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount',
            )]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ('BasicLimitInformation', JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ('IoInfo', IO_COUNTERS),
                ('ProcessMemoryLimit', ctypes.c_size_t),
                ('JobMemoryLimit', ctypes.c_size_t),
                ('PeakProcessMemoryUsed', ctypes.c_size_t),
                ('PeakJobMemoryUsed', ctypes.c_size_t),
            ]

        job = _kernel32.CreateJobObjectW(None, None)
        if not job:
            raise ctypes.WinError(ctypes.get_last_error())
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not _kernel32.SetInformationJobObject(
            job, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)
        ):
            err = ctypes.get_last_error()
            _kernel32.CloseHandle(job)
            raise ctypes.WinError(err)
        self._handle = job

    def assign(self, pid: int) -> None:
        if not IS_WINDOWS or not self._handle:
            return
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001
        proc_h = _kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid)
        if not proc_h:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not _kernel32.AssignProcessToJobObject(self._handle, proc_h):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            _kernel32.CloseHandle(proc_h)

    def terminate_all(self) -> None:
        if IS_WINDOWS and self._handle:
            _kernel32.TerminateJobObject(self._handle, 1)

    def close(self) -> None:
        if IS_WINDOWS and self._handle:
            _kernel32.CloseHandle(self._handle)
            self._handle = None


def exclusive_socket_options(sock: socket.socket) -> None:
    """Prevent port hijacking on Windows by setting SO_EXCLUSIVEADDRUSE (no SO_REUSEADDR)."""
    if IS_WINDOWS:
        opt = getattr(socket, 'SO_EXCLUSIVEADDRUSE', -5)
        sock.setsockopt(socket.SOL_SOCKET, opt, 1)
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)


def _iter_windows_tcp_rows() -> list[tuple[int, str, int, str, int, int]]:
    """Return list of (state, local_ip, local_port, remote_ip, remote_port, pid) via GetExtendedTcpTable."""
    if not IS_WINDOWS:
        return []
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
    buf = None
    for _ in range(3):
        rc = _iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if rc != ERROR_INSUFFICIENT_BUFFER or size.value < 4:
            return []
        buf = ctypes.create_string_buffer(size.value + 4096)
        buf_size = wintypes.DWORD(len(buf))
        rc = _iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(buf_size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if rc == 0:
            size = buf_size
            break
        if rc != ERROR_INSUFFICIENT_BUFFER:
            return []
        buf = None
    if buf is None:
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
    """Verify that process `pid` is actively listening strictly on 127.0.0.1:`port`."""
    if type(pid) is not int or pid <= 1 or type(port) is not int or not 1 <= port <= 65535:
        return False
    if IS_WINDOWS:
        MIB_TCP_STATE_LISTEN = 2
        for state, local_ip, local_port, _rip, _rport, owner_pid in _iter_windows_tcp_rows():
            if state == MIB_TCP_STATE_LISTEN and owner_pid == pid and local_port == port and local_ip == '127.0.0.1':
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
    """On Windows, find and verify the current-user PID of a loopback TCP peer."""
    if not IS_WINDOWS:
        return None
    MIB_TCP_STATE_ESTAB = 5
    for state, local_ip, lport, remote_ip, rport, owner_pid in _iter_windows_tcp_rows():
        if (state == MIB_TCP_STATE_ESTAB
                and local_ip == '127.0.0.1' and lport == peer_port
                and remote_ip == '127.0.0.1' and rport == local_port):
            if owner_pid <= 4 or not is_pid_owned_by_current_user(owner_pid):
                return None
            return owner_pid
    return None


def _win_set_clipboard_bytes(fmt: int, data: bytes) -> None:
    GMEM_MOVEABLE = 0x0002
    hmem = _kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
    if not hmem:
        raise ctypes.WinError(ctypes.get_last_error())
    ptr = _kernel32.GlobalLock(hmem)
    if not ptr:
        _kernel32.GlobalFree(hmem)
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        ctypes.memmove(ptr, data, len(data))
    finally:
        _kernel32.GlobalUnlock(hmem)
    if not _user32.SetClipboardData(fmt, hmem):
        _kernel32.GlobalFree(hmem)
        raise ctypes.WinError(ctypes.get_last_error())


def copy_to_clipboard(text: str) -> None:
    """Write text to the OS clipboard without argv exposure or Windows Win+V history leakage."""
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

    CF_UNICODETEXT = 13
    opened = False
    for _ in range(5):
        if _user32.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.05)
    if not opened:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not _user32.EmptyClipboard():
            raise ctypes.WinError(ctypes.get_last_error())
        _win_set_clipboard_bytes(CF_UNICODETEXT, (text + '\0').encode('utf-16-le'))
        # Exclude VNC secrets from Win+V clipboard history and cloud sync (fail-closed: P2-5).
        for fmt_name, payload in (
            ('ExcludeClipboardContentFromMonitorProcessing', b'\x00\x00\x00\x00'),
            ('CanIncludeInClipboardHistory', b'\x00\x00\x00\x00'),
            ('CanUploadToCloudClipboard', b'\x00\x00\x00\x00'),
        ):
            fmt_id = _user32.RegisterClipboardFormatW(fmt_name)
            if not fmt_id:
                _user32.EmptyClipboard()
                raise OSError(f'RegisterClipboardFormatW failed for {fmt_name}')
            try:
                _win_set_clipboard_bytes(fmt_id, payload)
            except OSError:
                _user32.EmptyClipboard()
                raise
    finally:
        _user32.CloseClipboard()


def check_whpx_available() -> bool:
    """Return True if Windows Hypervisor Platform (WHPX) is installed and enabled."""
    if not IS_WINDOWS:
        return False
    try:
        whv = ctypes.WinDLL('WinHvPlatform')
    except OSError:
        return False
    whv.WHvGetCapability.argtypes = [
        wintypes.UINT, ctypes.c_void_p, wintypes.UINT, ctypes.POINTER(wintypes.UINT),
    ]
    whv.WHvGetCapability.restype = ctypes.c_long  # HRESULT
    present = wintypes.BOOL(False)
    written = wintypes.UINT(0)
    hr = whv.WHvGetCapability(0, ctypes.byref(present), ctypes.sizeof(present), ctypes.byref(written))
    return hr == 0 and bool(present.value)


def windows_tcg_dev_enabled() -> bool:
    """Return True ONLY when the explicit dev opt-in GVM_WINDOWS_ACCEL=tcg is set."""
    return os.environ.get('GVM_WINDOWS_ACCEL', '').strip().lower() == 'tcg'


def windows_qemu_accel() -> str:
    """Return QEMU -machine accel=... value (WHPX by default; TCG only with explicit dev opt-in)."""
    if windows_tcg_dev_enabled():
        return 'tcg'
    return 'whpx,kernel-irqchip=off'


def windows_qemu_cpu() -> str:
    """Return QEMU -cpu model (`max` for both WHPX and TCG so AVX2/SSE4.2 binaries like Claude CLI work)."""
    return 'max'


def host_memory_gib() -> int | None:
    """Return total physical host RAM in whole GiB (floored)."""
    if IS_WINDOWS:
        stat_ex = _MEMORYSTATUSEX()
        stat_ex.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if _kernel32.GlobalMemoryStatusEx(ctypes.byref(stat_ex)):
            return int(stat_ex.ullTotalPhys // (1024 ** 3))
        return None
    try:
        res = subprocess.run(
            ['/usr/sbin/sysctl', '-n', 'hw.memsize'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, check=False,
        )
        if res.returncode == 0 and res.stdout.strip().isdigit():
            return int(int(res.stdout.strip()) // (1024 ** 3))
    except OSError:
        pass
    return None


def popen_detached_kwargs(*, hide_window: bool = True) -> dict:
    """Return platform-appropriate subprocess.Popen kwargs for detached background workers."""
    if IS_WINDOWS:
        flags = getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0x00000200)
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
        for key in ('SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC', 'PATHEXT', 'USERPROFILE',
                    'HOMEDRIVE', 'HOMEPATH', 'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP',
                    'PROGRAMFILES', 'PROGRAMFILES(X86)', 'NUMBER_OF_PROCESSORS',
                    'PROCESSOR_ARCHITECTURE'):
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
        sysroot = env.get('SYSTEMROOT', r'C:\Windows')
        path_parts = [rf'{sysroot}\System32', sysroot, *(extra_path_entries or [])]
        env['PATH'] = os.pathsep.join(p for p in path_parts if p)
        env['PYTHONNOUSERSITE'] = '1'
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        env['PYTHONUTF8'] = '1'
        if windows_tcg_dev_enabled():
            env['GVM_WINDOWS_ACCEL'] = 'tcg'
        return env

    path_parts = ['/usr/bin', '/bin', '/usr/sbin', '/sbin', '/opt/homebrew/bin', *(extra_path_entries or [])]
    mac_env = {
        'HOME': str(Path.home()),
        'PATH': ':'.join(p for p in path_parts if p),
        'LANG': 'en_US.UTF-8',
        'PYTHONNOUSERSITE': '1',
        'PYTHONDONTWRITEBYTECODE': '1',
    }
    disk_cache = os.environ.get('GVM_DEBIAN_DISK_CACHE', '').strip().lower()
    if disk_cache in ('cached', 'automatic'):
        mac_env['GVM_DEBIAN_DISK_CACHE'] = disk_cache
    return mac_env


def _windows_powershell_exe() -> str:
    sysroot = os.environ.get('SYSTEMROOT', r'C:\Windows')
    return str(Path(sysroot) / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe')


def pick_windows_directory(prompt: str = '选择要共享给虚拟机的目录') -> str | None:
    """Open a native Windows folder browser dialog using absolute PowerShell 5.1 path."""
    if not IS_WINDOWS:
        return None
    ps_script = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$d = New-Object System.Windows.Forms.FolderBrowserDialog; "
        "$d.Description = $env:GVM_PICKER_PROMPT; "
        "$d.ShowNewFolderButton = $false; "
        "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { "
        "  [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "  [Console]::Write($d.SelectedPath) "
        "}"
    )
    env = clean_subprocess_env()
    env['GVM_PICKER_PROMPT'] = prompt[:120]
    res = subprocess.run(
        [_windows_powershell_exe(), '-NoProfile', '-NonInteractive', '-STA', '-Command', ps_script],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding='utf-8',
        timeout=180, env=env, **popen_hidden_kwargs(),
    )
    if res.returncode != 0:
        return None
    selected = res.stdout.strip()
    if not selected or selected.startswith('\\\\') or is_reparse_or_symlink(Path(selected)):
        return None
    return selected


def pick_windows_file(prompt: str = '选择文件', filter_spec: str = 'YAML 文件 (*.yaml;*.yml)|*.yaml;*.yml|所有文件 (*.*)|*.*') -> str | None:
    """Open a native Windows OpenFileDialog using absolute PowerShell 5.1 path."""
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
        [_windows_powershell_exe(), '-NoProfile', '-NonInteractive', '-STA', '-Command', ps_script],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding='utf-8',
        timeout=180, env=env, **popen_hidden_kwargs(),
    )
    if res.returncode != 0:
        return None
    selected = res.stdout.strip()
    if not selected or selected.startswith('\\\\') or is_reparse_or_symlink(Path(selected)):
        return None
    return selected


def allocated_bytes(path: Path) -> int:
    """Return actual on-disk allocated bytes (st_blocks*512 on POSIX, GetCompressedFileSizeW on Windows)."""
    p = Path(path)
    if IS_WINDOWS:
        high = wintypes.DWORD(0)
        ctypes.set_last_error(0)
        low = _kernel32.GetCompressedFileSizeW(str(p), ctypes.byref(high))
        if low != 0xFFFFFFFF or ctypes.get_last_error() == 0:
            return (int(high.value) << 32) | int(low)
    st = p.stat()
    blocks = getattr(st, 'st_blocks', None)
    if blocks is not None and not IS_WINDOWS:
        return int(blocks) * 512
    return int(st.st_size)


def allocated_disk_mib(path: Path) -> float:
    """Return actual on-disk allocated MiB (st_blocks on POSIX, GetCompressedFileSizeW on Windows)."""
    return round(allocated_bytes(path) / (1024 * 1024), 1)


def windows_file_identity(fd: int) -> tuple[int, int, int] | None:
    """Return stable (volume_serial, file_index_high, file_index_low) for an open fd."""
    if not IS_WINDOWS:
        st = os.fstat(fd)
        return (int(st.st_dev), int(st.st_ino), 0)
    import msvcrt

    handle = msvcrt.get_osfhandle(fd)
    info = _BY_HANDLE_FILE_INFORMATION()
    if not _kernel32.GetFileInformationByHandle(wintypes.HANDLE(handle), ctypes.byref(info)):
        return None
    if info.dwFileAttributes & 0x0400:  # FILE_ATTRIBUTE_REPARSE_POINT
        return None
    return (int(info.dwVolumeSerialNumber), int(info.nFileIndexHigh), int(info.nFileIndexLow))


def popen_in_job(cmd, job_obj: WindowsJobObject | None, **kwargs) -> subprocess.Popen:
    """Spawn a child process assigned to `job_obj` before executing any guest/child code on Windows.

    Uses CREATE_SUSPENDED -> AssignProcessToJobObject -> NtResumeProcess on Windows to
    eliminate any race window where a parent crash leaves an orphan QEMU/gvproxy process.
    """
    if not IS_WINDOWS or job_obj is None:
        return subprocess.Popen(cmd, **kwargs)
    CREATE_SUSPENDED = 0x00000004
    flags = int(kwargs.get('creationflags') or 0) | CREATE_SUSPENDED
    kwargs = dict(kwargs, creationflags=flags)
    proc = subprocess.Popen(cmd, **kwargs)
    try:
        job_obj.assign(proc.pid)
        ntdll = ctypes.WinDLL('ntdll', use_last_error=True)
        ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
        ntdll.NtResumeProcess.restype = ctypes.c_long
        status = ntdll.NtResumeProcess(wintypes.HANDLE(int(proc._handle)))
        if status != 0:
            raise OSError(f'NtResumeProcess failed with NTSTATUS 0x{status & 0xFFFFFFFF:08x}')
        return proc
    except Exception:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:
            pass
        raise


def _parse_netsh_excluded_ports(output: str) -> tuple[tuple[int, int], ...]:
    """Parse `netsh int ipv4 show excludedportrange protocol=tcp` output into (start, end) pairs."""
    ranges: list[tuple[int, int]] = []
    for line in output.splitlines():
        m = re.match(r'^\s*(\d{1,5})\s+(\d{1,5})\b', line)
        if not m:
            continue
        lo, hi = int(m.group(1)), int(m.group(2))
        if 1 <= lo <= hi <= 65535:
            ranges.append((lo, hi))
    return tuple(ranges)


def windows_excluded_tcp_ports() -> tuple[tuple[int, int], ...]:
    """Return Hyper-V / WinNAT excluded IPv4 TCP port ranges on Windows, or () elsewhere."""
    if not IS_WINDOWS:
        return ()
    sysroot = os.environ.get('SystemRoot') or os.environ.get('WINDIR') or r'C:\Windows'
    netsh = Path(sysroot) / 'System32' / 'netsh.exe'
    if not netsh.is_file():
        return ()
    try:
        res = subprocess.run(
            [str(netsh), 'int', 'ipv4', 'show', 'excludedportrange', 'protocol=tcp'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding='utf-8', errors='replace', timeout=5,
            env=clean_subprocess_env(), **popen_hidden_kwargs(),
        )
        if res.returncode != 0:
            return ()
        return _parse_netsh_excluded_ports(res.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return ()


def is_port_in_excluded_ranges(port: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(lo <= port <= hi for lo, hi in ranges)


# Subset of official CLDR windowsZones.xml mapping Windows TimeZone IDs to canonical IANA zones.
_WINDOWS_TZ_TO_IANA: dict[str, str] = {
    'UTC': 'Etc/UTC',
    'GMT Standard Time': 'Europe/London',
    'Greenwich Standard Time': 'Atlantic/Reykjavik',
    'W. Europe Standard Time': 'Europe/Berlin',
    'Romance Standard Time': 'Europe/Paris',
    'Central European Standard Time': 'Europe/Warsaw',
    'Central Europe Standard Time': 'Europe/Budapest',
    'GTB Standard Time': 'Europe/Bucharest',
    'FLE Standard Time': 'Europe/Kyiv',
    'Russian Standard Time': 'Europe/Moscow',
    'Turkey Standard Time': 'Europe/Istanbul',
    'Israel Standard Time': 'Asia/Jerusalem',
    'Arabian Standard Time': 'Asia/Dubai',
    'India Standard Time': 'Asia/Kolkata',
    'SE Asia Standard Time': 'Asia/Bangkok',
    'Singapore Standard Time': 'Asia/Singapore',
    'China Standard Time': 'Asia/Shanghai',
    'Taipei Standard Time': 'Asia/Taipei',
    'Tokyo Standard Time': 'Asia/Tokyo',
    'Korea Standard Time': 'Asia/Seoul',
    'AUS Eastern Standard Time': 'Australia/Sydney',
    'W. Australia Standard Time': 'Australia/Perth',
    'New Zealand Standard Time': 'Pacific/Auckland',
    'Hawaiian Standard Time': 'Pacific/Honolulu',
    'Alaskan Standard Time': 'America/Anchorage',
    'Pacific Standard Time': 'America/Los_Angeles',
    'Mountain Standard Time': 'America/Denver',
    'US Mountain Standard Time': 'America/Phoenix',
    'Central Standard Time': 'America/Chicago',
    'Eastern Standard Time': 'America/New_York',
    'Atlantic Standard Time': 'America/Halifax',
    'E. South America Standard Time': 'America/Sao_Paulo',
    'Argentina Standard Time': 'America/Argentina/Buenos_Aires',
}


def map_windows_tz_to_iana(win_tz: str) -> str | None:
    key = (win_tz or '').strip()
    if key.endswith('_dstoff'):
        key = key[:-7]
    return _WINDOWS_TZ_TO_IANA.get(key)


def windows_iana_timezone() -> str | None:
    """Resolve current Windows host timezone ID to a canonical IANA zone via fixed CLDR table."""
    if not IS_WINDOWS:
        return None
    sysroot = os.environ.get('SystemRoot') or os.environ.get('WINDIR') or r'C:\Windows'
    tzutil = Path(sysroot) / 'System32' / 'tzutil.exe'
    if not tzutil.is_file():
        return None
    try:
        res = subprocess.run(
            [str(tzutil), '/g'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding='utf-8', errors='replace', timeout=5,
            env=clean_subprocess_env(), **popen_hidden_kwargs(),
        )
        if res.returncode != 0:
            return None
        return map_windows_tz_to_iana(res.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def default_diagnostics_dir(home: Path | None = None) -> Path:
    """Return an isolated per-user fallback directory for exported diagnostics OUTSIDE STATE_DIR."""
    h = Path.home() if home is None else Path(home)
    if IS_WINDOWS:
        local_app_data = os.environ.get('LOCALAPPDATA')
        if local_app_data:
            base = Path(local_app_data)
            if base.is_absolute():
                if base.exists():
                    base = base.resolve()
                return base / 'GoldVMManager-Diagnostics'
        if h.exists():
            h = h.resolve()
        return h / 'AppData' / 'Local' / 'GoldVMManager-Diagnostics'
    return h / 'Library' / 'Application Support' / 'GoldVMManager-Diagnostics'


def is_windows_cloud_only_reparse(path: Path) -> bool:
    """Return True ONLY when path is a Windows Cloud Files placeholder (OneDrive KFM), never symlink/mount."""
    if not IS_WINDOWS:
        return False
    try:
        st = os.lstat(Path(path))
    except OSError:
        return False
    attrs = getattr(st, 'st_file_attributes', 0)
    FILE_ATTRIBUTE_REPARSE_POINT = 0x400
    if not (attrs & FILE_ATTRIBUTE_REPARSE_POINT):
        return False
    tag = getattr(st, 'st_reparse_tag', 0)
    # Explicitly reject symlink (0xA000000C) and mount point / junction (0xA0000003).
    if tag in (0xA000000C, 0xA0000003, 0):
        return False
    # Microsoft IO_REPARSE_TAG_CLOUD_* family: 0x9000001A .. 0x9000F01A
    return (tag & 0xFFFF0FFF) == 0x9000001A


def is_unsafe_reparse_or_symlink(path: Path, *, allow_cloud_reparse: bool = False) -> bool:
    """Return True if path is a symlink/junction/reparse point (optionally allowing OneDrive cloud dirs)."""
    if not is_reparse_or_symlink(path):
        return False
    if allow_cloud_reparse and IS_WINDOWS and is_windows_cloud_only_reparse(path):
        return False
    return True


def windows_desktop_dir(home: Path | None = None) -> Path | None:
    """Resolve real Windows Desktop via SHGetKnownFolderPath(FOLDERID_Desktop), supporting OneDrive KFM."""
    if not IS_WINDOWS:
        h = Path.home() if home is None else Path(home)
        return h / 'Desktop'
    try:
        class _GUID(ctypes.Structure):
            _fields_ = [
                ('Data1', wintypes.DWORD),
                ('Data2', wintypes.WORD),
                ('Data3', wintypes.WORD),
                ('Data4', ctypes.c_ubyte * 8),
            ]

        # FOLDERID_Desktop = {B4BFCC3A-DB2C-424C-B029-7FE99A87C641}
        folder_id = _GUID(
            0xB4BFCC3A, 0xDB2C, 0x424C,
            (ctypes.c_ubyte * 8)(0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41),
        )
        shell32 = ctypes.WinDLL('shell32', use_last_error=True)
        ole32 = ctypes.WinDLL('ole32', use_last_error=True)
        shell32.SHGetKnownFolderPath.argtypes = [
            ctypes.POINTER(_GUID), wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)
        ]
        shell32.SHGetKnownFolderPath.restype = ctypes.c_long
        ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        ole32.CoTaskMemFree.restype = None

        raw_ptr = ctypes.c_void_p()
        hr = shell32.SHGetKnownFolderPath(ctypes.byref(folder_id), 0, None, ctypes.byref(raw_ptr))
        if hr == 0 and raw_ptr.value:
            try:
                desktop_str = ctypes.wstring_at(raw_ptr.value)
                if desktop_str:
                    return Path(desktop_str)
            finally:
                ole32.CoTaskMemFree(raw_ptr)
    except (OSError, AttributeError, ValueError):
        pass
    h = Path.home() if home is None else Path(home)
    return h / 'Desktop'


def verify_windows_owner_sid_only(path: Path, *, is_dir: bool = False, allow_cloud_reparse: bool = False) -> bool:
    """Verify Owner SID on Windows without requiring SE_DACL_PROTECTED (suitable for inherited Desktop dirs)."""
    if not IS_WINDOWS:
        return True
    p = Path(path)
    if is_unsafe_reparse_or_symlink(p, allow_cloud_reparse=allow_cloud_reparse):
        return False
    READ_CONTROL = 0x00020000
    SE_FILE_OBJECT = 1
    OWNER_SECURITY_INFORMATION = 0x00000001
    FILE_ATTRIBUTE_DIRECTORY = 0x10
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    OPEN_EXISTING = 3
    FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    flags = FILE_FLAG_OPEN_REPARSE_POINT | (FILE_FLAG_BACKUP_SEMANTICS if is_dir else 0)
    handle = _kernel32.CreateFileW(str(p), READ_CONTROL, FILE_SHARE_ALL, None, OPEN_EXISTING, flags, None)
    if not handle or handle == INVALID_HANDLE_VALUE:
        return False
    try:
        info = _BY_HANDLE_FILE_INFORMATION()
        if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            return False
        actual_is_dir = bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        if actual_is_dir != is_dir:
            return False
        if not is_dir and info.nNumberOfLinks != 1:
            return False

        owner_sid = ctypes.c_void_p()
        sd = ctypes.c_void_p()
        rc = _advapi32.GetSecurityInfo(
            handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
            ctypes.byref(owner_sid), None, None, None, ctypes.byref(sd),
        )
        if rc != 0 or not sd.value or not owner_sid.value:
            return False
        try:
            my_sid_str = current_user_sid_windows()
            # Allow current user or BUILTIN\Administrators (elevated-created standard profile dirs)
            allowed_sids = []
            for sid_txt in (my_sid_str, 'S-1-5-32-544'):
                ptr = ctypes.c_void_p()
                if _advapi32.ConvertStringSidToSidW(sid_txt, ctypes.byref(ptr)):
                    allowed_sids.append(ptr)
            try:
                return any(_advapi32.EqualSid(owner_sid, ok_sid) for ok_sid in allowed_sids)
            finally:
                for ptr in allowed_sids:
                    _kernel32.LocalFree(ptr)
        finally:
            _kernel32.LocalFree(sd)
    except (OSError, ValueError):
        return False
    finally:
        _kernel32.CloseHandle(handle)


def reveal_file_in_file_manager(path: Path) -> bool:
    """Reveal an existing regular file in Finder (macOS) or Explorer (Windows via Shell API)."""
    p = Path(path)
    if not p.is_absolute() or is_reparse_or_symlink(p) or not p.is_file():
        return False
    if not IS_WINDOWS:
        try:
            res = subprocess.run(
                ['/usr/bin/open', '-R', str(p)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=10, env=clean_subprocess_env(),
            )
            return res.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    # Windows: prefer shell32 SHParseDisplayName + SHOpenFolderAndSelectItems (handles spaces/commas/Unicode)
    try:
        ole32 = ctypes.WinDLL('ole32', use_last_error=True)
        shell32 = ctypes.WinDLL('shell32', use_last_error=True)

        ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        ole32.CoInitializeEx.restype = ctypes.c_long
        ole32.CoUninitialize.argtypes = []
        ole32.CoUninitialize.restype = None

        shell32.SHParseDisplayName.argtypes = [
            wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
            wintypes.ULONG, ctypes.POINTER(wintypes.ULONG),
        ]
        shell32.SHParseDisplayName.restype = ctypes.c_long
        shell32.SHOpenFolderAndSelectItems.argtypes = [
            ctypes.c_void_p, wintypes.UINT, ctypes.c_void_p, wintypes.DWORD,
        ]
        shell32.SHOpenFolderAndSelectItems.restype = ctypes.c_long
        shell32.ILFree.argtypes = [ctypes.c_void_p]
        shell32.ILFree.restype = None

        COINIT_APARTMENTTHREADED = 0x2
        hr_init = ole32.CoInitializeEx(None, COINIT_APARTMENTTHREADED)
        # S_OK (0) or S_FALSE (1) require matching CoUninitialize; RPC_E_CHANGED_MODE (-2147417850) must NOT uninit
        need_uninit = hr_init in (0, 1)
        try:
            pidl = ctypes.c_void_p()
            sfgao_out = wintypes.ULONG(0)
            hr_parse = shell32.SHParseDisplayName(str(p), None, ctypes.byref(pidl), 0, ctypes.byref(sfgao_out))
            if hr_parse == 0 and pidl.value:
                try:
                    hr_open = shell32.SHOpenFolderAndSelectItems(pidl, 0, None, 0)
                    if hr_open == 0:
                        return True
                finally:
                    shell32.ILFree(pidl)
        finally:
            if need_uninit:
                ole32.CoUninitialize()
    except (OSError, AttributeError, ValueError):
        pass

    # Fallback: GetWindowsDirectoryW + explorer.exe (strictly reject commas/quotes/control chars)
    s = str(p)
    if any(ch in s for ch in (',', '"', '\r', '\n', '\x00')):
        return False
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = _kernel32.GetWindowsDirectoryW(buf, len(buf))
        if not n or n >= len(buf):
            return False
        explorer = Path(buf.value) / 'explorer.exe'
        if not explorer.is_file() or is_reparse_or_symlink(explorer):
            return False
        subprocess.Popen(
            [str(explorer), f'/select,{s}'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=clean_subprocess_env(),
        )
        return True
    except OSError:
        return False
