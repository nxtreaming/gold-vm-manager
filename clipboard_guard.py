"""Read-only host clipboard format probe (G05 rich-clipboard protection).

Zero-content principle:
- Only the list of clipboard *format/type names* is enumerated; clipboard
  contents are never read (no text/data/object read APIs on any platform).
- Raw format names never leave this module: callers only ever see closed-set
  category identifiers, a boolean and a recommended mode. Nothing here logs.

Platform notes:
- macOS: AppKit is never initialised inside the controller process. A short
  ``/usr/bin/osascript -l JavaScript`` child process (2 s timeout, clean env)
  reads the general pasteboard ``types`` list and ``changeCount`` only.
- Windows: reuses ``platform_compat._user32``; ``OpenClipboard`` is retried
  5 x 50 ms, formats are enumerated with ``EnumClipboardFormats`` and named via
  a fixed standard-format table or ``GetClipboardFormatNameW``; the clipboard
  is always closed in ``finally``.
- Any failure degrades to ``probe_status='unavailable', protected_rich=False``.

Probing is on demand only (never polled) and cached for 1 s per user under a
module lock. No import side effects.
"""
from __future__ import annotations

import ctypes
import itertools
import json
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Iterable

import platform_compat as pcompat


MAX_PROBE_FORMATS = 256
MAX_FORMAT_NAME_CHARS = 128
CACHE_TTL_SECONDS = 1.0
OSASCRIPT_BIN = '/usr/bin/osascript'
OSASCRIPT_TIMEOUT_SECONDS = 2.0
_MAX_PROBE_OUTPUT_CHARS = 256 * 1024
_WIN_OPEN_ATTEMPTS = 5
_WIN_OPEN_RETRY_DELAY = 0.05

PROBE_OK = 'ok'
PROBE_UNAVAILABLE = 'unavailable'
PROBE_UNSUPPORTED = 'unsupported'

RECOMMEND_HOST_TO_GUEST = 'host_to_guest'
RECOMMEND_OK = 'ok'

CATEGORY_EMPTY = 'empty'

# Closed-set classification table, evaluated in priority order. Each rule is
# (category, prefixes); a normalised name matches when it equals a prefix or
# starts with it. Entries are lower-case already (casefolded comparison).
_CATEGORY_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ('excel_spreadsheet', (
        'com.microsoft.excel',
        'com.microsoft.ole',
        'xml spreadsheet',
        'biff8',
        'biff12',
    )),
    ('wps_office', (
        'com.kingsoft.',
        'kingsoft',
        'wps ',
        'wps.',
        'et.',
        'wpp.',
    )),
    ('web_design_rich', (
        'org.chromium.web-custom-data',
        'chromium web custom data',
        'com.figma.',
        'public.svg-image',
        'image/svg+xml',
    )),
    ('rich_document', (
        'public.rtf',
        'public.html',
        'html format',
        'rich text format',
        'next rich text format',
        'com.adobe.pdf',
        'com.apple.iwork.',
        'public.file-url',
        'cf_hdrop',
    )),
    ('image_binary', (
        'public.png',
        'public.jpeg',
        'public.tiff',
        'png',
        'jfif',
        'cf_dib',
        'cf_dibv5',
        'cf_bitmap',
        'cf_enhmetafile',
    )),
    ('plain_text', (
        'public.utf8-plain-text',
        'public.utf16-external-plain-text',
        'cf_unicodetext',
        'cf_text',
        'cf_oemtext',
    )),
)

CATEGORIES: tuple[str, ...] = tuple(cat for cat, _ in _CATEGORY_RULES) + (CATEGORY_EMPTY,)
PROTECTED_CATEGORIES = frozenset({
    'excel_spreadsheet',
    'wps_office',
    'web_design_rich',
    'rich_document',
    'image_binary',
})

# Standard Windows clipboard format IDs (predefined, never registered names).
WIN_STANDARD_FORMATS = {
    1: 'CF_TEXT',
    2: 'CF_BITMAP',
    7: 'CF_OEMTEXT',
    8: 'CF_DIB',
    13: 'CF_UNICODETEXT',
    14: 'CF_ENHMETAFILE',
    15: 'CF_HDROP',
    17: 'CF_DIBV5',
}

# JXA program: reads ONLY pasteboard type names and changeCount (never contents).
_JXA_TYPES_SCRIPT = (
    "ObjC.import('AppKit');"
    "var pb=$.NSPasteboard.generalPasteboard;"
    "var t=pb.types;var out=[];"
    "if(t){var n=Math.min(Number(t.count),%d);"
    "for(var i=0;i<n;i++){var s=ObjC.unwrap(t.objectAtIndex(i));"
    "if(typeof s==='string'){out.push(s.slice(0,%d));}}}"
    "JSON.stringify({changeCount:Number(pb.changeCount),types:out});"
) % (MAX_PROBE_FORMATS, MAX_FORMAT_NAME_CHARS)

_CACHE_LOCK = threading.Lock()
_CACHE: dict = {}


def _now() -> float:
    return time.monotonic()


def _normalise(name: object) -> str | None:
    if not isinstance(name, str):
        return None
    norm = name[:MAX_FORMAT_NAME_CHARS].strip().casefold()
    return norm or None


def _categorise_one(norm: str) -> str | None:
    for category, prefixes in _CATEGORY_RULES:
        for prefix in prefixes:
            if norm == prefix or norm.startswith(prefix):
                return category
    return None


def classify_clipboard_types(type_names: Iterable[object] | None) -> dict:
    """Classify clipboard format names into closed-set categories.

    Returns ``{'categories': [...], 'protected_rich': bool, 'recommended_mode': ...}``.
    Only category identifiers from :data:`CATEGORIES` are ever returned; the
    input names themselves are never echoed back.
    """
    if type_names is None or isinstance(type_names, (str, bytes, bytearray)):
        items: list[object] = []
    else:
        try:
            items = list(itertools.islice(iter(type_names), MAX_PROBE_FORMATS))
        except TypeError:
            items = []
    found: set[str] = set()
    seen_any = False
    for raw in items:
        norm = _normalise(raw)
        if norm is None:
            continue
        seen_any = True
        category = _categorise_one(norm)
        if category is not None:
            found.add(category)
    if not seen_any:
        categories = [CATEGORY_EMPTY]
    else:
        categories = [cat for cat, _ in _CATEGORY_RULES if cat in found]
    protected = any(cat in PROTECTED_CATEGORIES for cat in categories)
    return {
        'categories': categories,
        'protected_rich': protected,
        'recommended_mode': RECOMMEND_HOST_TO_GUEST if protected else RECOMMEND_OK,
    }


def _degraded(status: str = PROBE_UNAVAILABLE) -> dict:
    return {
        'protected_rich': False,
        'categories': [],
        'recommended_mode': RECOMMEND_OK,
        'probe_status': status,
    }


def _helper_available() -> bool:
    return Path(OSASCRIPT_BIN).is_file()


def _macos_type_names() -> list[str]:
    """Return pasteboard type names via a short-lived osascript child (raises on failure)."""
    if not _helper_available():
        raise OSError('probe helper missing')
    res = subprocess.run(
        [OSASCRIPT_BIN, '-l', 'JavaScript', '-e', _JXA_TYPES_SCRIPT],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=OSASCRIPT_TIMEOUT_SECONDS,
        check=False,
        env=pcompat.clean_subprocess_env(),
    )
    if res.returncode != 0:
        raise OSError('probe helper failed')
    out = res.stdout or ''
    if len(out) > _MAX_PROBE_OUTPUT_CHARS:
        raise ValueError('probe output too large')
    doc = json.loads(out.strip() or 'null')
    if not isinstance(doc, dict) or not isinstance(doc.get('types'), list):
        raise ValueError('probe output malformed')
    return [t for t in doc['types'][:MAX_PROBE_FORMATS] if isinstance(t, str)]


def _ensure_win_prototypes(user32) -> None:
    from ctypes import wintypes  # Windows-only branch; deferred so import stays portable.

    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.EnumClipboardFormats.argtypes = [wintypes.UINT]
    user32.EnumClipboardFormats.restype = wintypes.UINT
    user32.GetClipboardFormatNameW.argtypes = [wintypes.UINT, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClipboardFormatNameW.restype = ctypes.c_int


def _windows_type_names(user32=None) -> list[str]:
    """Enumerate clipboard format names only (raises on failure). Never reads clipboard data."""
    u32 = user32 if user32 is not None else getattr(pcompat, '_user32', None)
    if u32 is None:
        raise OSError('user32 unavailable')
    if user32 is None:
        _ensure_win_prototypes(u32)
    opened = False
    for attempt in range(_WIN_OPEN_ATTEMPTS):
        if u32.OpenClipboard(None):
            opened = True
            break
        if attempt + 1 < _WIN_OPEN_ATTEMPTS:
            time.sleep(_WIN_OPEN_RETRY_DELAY)
    if not opened:
        raise OSError('clipboard busy')
    names: list[str] = []
    try:
        fmt = 0
        for _ in range(MAX_PROBE_FORMATS):
            fmt = int(u32.EnumClipboardFormats(fmt) or 0)
            if fmt == 0:
                break
            std = WIN_STANDARD_FORMATS.get(fmt)
            if std is not None:
                names.append(std)
                continue
            buf = ctypes.create_unicode_buffer(MAX_FORMAT_NAME_CHARS + 1)
            length = int(u32.GetClipboardFormatNameW(fmt, buf, MAX_FORMAT_NAME_CHARS + 1) or 0)
            if length > 0:
                names.append(buf.value[:MAX_FORMAT_NAME_CHARS])
    finally:
        u32.CloseClipboard()
    return names


def _probe_uncached() -> dict:
    if pcompat.IS_MACOS:
        reader = _macos_type_names
    elif pcompat.IS_WINDOWS:
        reader = _windows_type_names
    else:
        return _degraded(PROBE_UNSUPPORTED)
    try:
        names = reader()
    except Exception:
        # Never surface exception text: it could echo a format name or path.
        return _degraded(PROBE_UNAVAILABLE)
    result = classify_clipboard_types(names)
    result['probe_status'] = PROBE_OK
    return result


def _cache_key() -> object:
    getuid = getattr(os, 'getuid', None)
    if callable(getuid):
        try:
            return getuid()
        except OSError:
            return None
    return 'windows-user'


def _copy_result(result: dict) -> dict:
    return {
        'protected_rich': bool(result.get('protected_rich')),
        'categories': list(result.get('categories') or []),
        'recommended_mode': result.get('recommended_mode', RECOMMEND_OK),
        'probe_status': result.get('probe_status', PROBE_UNAVAILABLE),
    }


def inspect_host_clipboard() -> dict:
    """On-demand, read-only host clipboard probe with a 1 s per-user TTL cache.

    Returns ``{'protected_rich', 'categories', 'recommended_mode', 'probe_status'}``.
    """
    key = _cache_key()
    # Keep the probe inside _CACHE_LOCK intentionally so concurrent requests share one probe and avoid stampedes.
    with _CACHE_LOCK:
        now = _now()
        cached = _CACHE.get('entry')
        if cached is not None:
            c_key, c_ts, c_result = cached
            if c_key == key and 0.0 <= now - c_ts < CACHE_TTL_SECONDS:
                return _copy_result(c_result)
        try:
            result = _probe_uncached()
        except Exception:
            result = _degraded(PROBE_UNAVAILABLE)
        _CACHE['entry'] = (key, _now(), _copy_result(result))
        return _copy_result(result)


def clear_cache() -> None:
    """Drop the cached probe result (tests and explicit user refresh)."""
    with _CACHE_LOCK:
        _CACHE.clear()
