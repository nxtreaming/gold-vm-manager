"""Read an owned macOS or Windows process argv without ambiguous ps whitespace splitting."""
import ctypes
from ctypes import wintypes
import shlex
import struct
import sys


def _windows_command_line(pid):
    """Read a Windows process command line via NtQueryInformationProcess + ReadProcessMemory."""
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    ntdll = ctypes.WinDLL('ntdll', use_last_error=True)
    shell32 = ctypes.WinDLL('shell32', use_last_error=True)

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010

    class PROCESS_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ('Reserved1', ctypes.c_void_p),
            ('PebBaseAddress', ctypes.c_void_p),
            ('Reserved2', ctypes.c_void_p * 2),
            ('UniqueProcessId', ctypes.c_void_p),
            ('Reserved3', ctypes.c_void_p),
        ]

    class UNICODE_STRING(ctypes.Structure):
        _fields_ = [
            ('Length', wintypes.USHORT),
            ('MaximumLength', wintypes.USHORT),
            ('Buffer', ctypes.c_void_p),
        ]

    handle = kernel32.OpenProcess(
        wintypes.DWORD(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ),
        False,
        wintypes.DWORD(pid),
    )
    if not handle:
        return []
    try:
        pbi = PROCESS_BASIC_INFORMATION()
        ret_len = wintypes.ULONG(0)
        status = ntdll.NtQueryInformationProcess(
            handle, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret_len)
        )
        if status != 0 or not pbi.PebBaseAddress:
            return []

        ptr_size = ctypes.sizeof(ctypes.c_void_p)
        # ProcessParameters offset in PEB: 0x20 on 64-bit, 0x10 on 32-bit.
        params_offset = 0x20 if ptr_size == 8 else 0x10
        # CommandLine UNICODE_STRING offset in RTL_USER_PROCESS_PARAMETERS: 0x70 on 64-bit, 0x40 on 32-bit.
        cmdline_offset = 0x70 if ptr_size == 8 else 0x40

        params_ptr = ctypes.c_void_p()
        read = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(
            handle,
            ctypes.c_void_p(pbi.PebBaseAddress + params_offset),
            ctypes.byref(params_ptr),
            ptr_size,
            ctypes.byref(read),
        ) or not params_ptr.value:
            return []

        ustr = UNICODE_STRING()
        if not kernel32.ReadProcessMemory(
            handle,
            ctypes.c_void_p(params_ptr.value + cmdline_offset),
            ctypes.byref(ustr),
            ctypes.sizeof(ustr),
            ctypes.byref(read),
        ):
            return []
        if ustr.Length == 0 or ustr.Length > 65536 or not ustr.Buffer:
            return []

        buf = ctypes.create_string_buffer(ustr.Length)
        if not kernel32.ReadProcessMemory(
            handle,
            ctypes.c_void_p(ustr.Buffer),
            buf,
            ustr.Length,
            ctypes.byref(read),
        ):
            return []
        cmdline = buf.raw[:read.value].decode('utf-16-le', errors='strict')
        if not cmdline.strip():
            return []

        shell32.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
        shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
        argc = ctypes.c_int(0)
        argv_ptr = shell32.CommandLineToArgvW(cmdline, ctypes.byref(argc))
        if not argv_ptr:
            return shlex.split(cmdline, posix=False)
        try:
            return [str(argv_ptr[i]) for i in range(argc.value)]
        finally:
            kernel32.LocalFree(argv_ptr)
    except (OSError, UnicodeError, ValueError):
        return []
    finally:
        kernel32.CloseHandle(handle)


def arguments(pid):
    if type(pid) is not int or pid <= 1:
        return []
    if sys.platform == 'win32':
        return _windows_command_line(pid)
    if sys.platform != 'darwin':
        return []
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.sysctl
    call.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                     ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    call.restype = ctypes.c_int
    mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
    size = ctypes.c_size_t()
    if call(mib, 3, None, ctypes.byref(size), None, 0) or not 8 <= size.value <= 1024 * 1024:
        return []
    buf = ctypes.create_string_buffer(size.value)
    if call(mib, 3, buf, ctypes.byref(size), None, 0):
        return []
    return decode_arguments(buf.raw[:size.value])


def decode_arguments(data):
    if len(data) < 8: return []
    argc = struct.unpack_from('=i', data)[0]
    if not 1 <= argc <= 4096: return []
    end = data.find(b'\0', 4)
    if end < 0: return []
    pos = end + 1
    while pos < len(data) and data[pos] == 0: pos += 1
    items = data[pos:].split(b'\0', argc)
    if len(items) < argc + 1: return []
    try: return [x.decode('utf-8', errors='strict') for x in items[:argc]]
    except UnicodeError: return []
