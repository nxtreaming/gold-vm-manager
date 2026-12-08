"""Pure-Python ISO-9660 + Joliet (UCS-2BE) read-only image builder.

Eliminates the macOS-only `/usr/bin/hdiutil makehybrid` dependency so cloud-init
NoCloud `cidata` seed ISOs and private `GVMSECRETS` credential ISOs build
identically on Windows and macOS using Python stdlib only.

Supports root-level flat files (arbitrary binary or UTF-8 payloads up to ~100 MiB)
with exact case-sensitive long filenames (up to 64 chars) via Joliet Level 3,
plus valid ISO-9660 primary volume descriptors for maximum kernel compatibility.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import struct
import tempfile

import platform_compat as pcompat

SECTOR_SIZE = 2048
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_FILENAME_LEN = 64
_SAFE_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
_VOLUME_ID_RE = re.compile(r'^[A-Za-z0-9_-]{1,32}$')


def _both16(value: int) -> bytes:
    return struct.pack('<H', value) + struct.pack('>H', value)


def _both32(value: int) -> bytes:
    return struct.pack('<I', value) + struct.pack('>I', value)


def _ceil_sectors(size: int) -> int:
    return (size + SECTOR_SIZE - 1) // SECTOR_SIZE


def _pad_sector(data: bytes) -> bytes:
    rem = len(data) % SECTOR_SIZE
    if rem == 0:
        return data
    return data + b'\x00' * (SECTOR_SIZE - rem)


def _iso9660_ident(name: str, idx: int, used: set[bytes] | None = None) -> bytes:
    """Return a guaranteed-unique ISO-9660 uppercase filename + ';1'."""
    cleaned = re.sub(r'[^A-Z0-9_.]', '_', name.upper())
    parts = cleaned.split('.', 1)
    stem = (parts[0] or f'F{idx}')[:12]
    ext = (parts[1].replace('.', '_')[:6] if len(parts) > 1 else '')
    ident = (f'{stem}.{ext};1' if ext else f'{stem};1').encode('ascii')
    if used is not None:
        attempt = idx
        while ident in used:
            short_stem = f'{stem[:7]}_{attempt:04d}'
            ident = (f'{short_stem}.{ext};1' if ext else f'{short_stem};1').encode('ascii')
            attempt += 1
            if attempt > idx + 9999:
                raise ValueError('ISO-9660 filename collision limit exceeded')
        used.add(ident)
    return ident


def _joliet_ident(name: str) -> bytes:
    return (name + ';1').encode('utf-16-be')


def _dir_record(
    extent_lba: int,
    data_len: int,
    flags: int,
    ident: bytes,
) -> bytes:
    """Encode a single ECMA-119 directory record."""
    # Fixed deterministic timestamp: 2026-01-01 00:00:00 UTC (reproducible images).
    rec_date = bytes([126, 1, 1, 0, 0, 0, 0])
    ident_len = len(ident)
    pad = b'\x00' if (ident_len % 2 == 0) else b''
    rec_len = 33 + ident_len + len(pad)
    if rec_len > 255:
        raise ValueError('ISO-9660 directory record exceeds 255 bytes')
    return (
        bytes([rec_len, 0])
        + _both32(extent_lba)
        + _both32(data_len)
        + rec_date
        + bytes([flags, 0, 0])
        + _both16(1)
        + bytes([ident_len])
        + ident
        + pad
    )


def _build_directory_sectors(
    self_lba: int,
    entries: list[tuple[bytes, int, int]],
) -> bytes:
    """Pack root directory records into sector-aligned bytes without crossing sector boundaries."""
    # Two-pass so '.' and '..' carry the exact final directory byte length.
    def _pack(dir_byte_len: int) -> bytes:
        records = [
            _dir_record(self_lba, dir_byte_len, 0x02, b'\x00'),
            _dir_record(self_lba, dir_byte_len, 0x02, b'\x01'),
        ]
        for ident, lba, size in entries:
            records.append(_dir_record(lba, size, 0x00, ident))
        out = bytearray()
        for rec in records:
            used_in_sector = len(out) % SECTOR_SIZE
            if used_in_sector and used_in_sector + len(rec) > SECTOR_SIZE:
                out.extend(b'\x00' * (SECTOR_SIZE - used_in_sector))
            out.extend(rec)
        return _pad_sector(bytes(out))

    pass1 = _pack(SECTOR_SIZE)
    if len(pass1) == SECTOR_SIZE:
        return pass1
    return _pack(len(pass1))


def _path_table(root_lba: int, *, big_endian: bool) -> bytes:
    endian = '>' if big_endian else '<'
    # Root directory entry: len=1, ext=0, lba, parent=1, ident='\x00', pad='\x00'
    return struct.pack(f'{endian}BBIHBB', 1, 0, root_lba, 1, 0, 0)


def _volume_descriptor(
    *,
    vd_type: int,
    volume_id_bytes: bytes,
    volume_space_sectors: int,
    path_table_size: int,
    l_path_lba: int,
    m_path_lba: int,
    root_record: bytes,
    escape_sequences: bytes = b'',
) -> bytes:
    buf = bytearray(SECTOR_SIZE)
    buf[0] = vd_type
    buf[1:6] = b'CD001'
    buf[6] = 1  # Version
    buf[7] = 0
    # System identifier (32 bytes)
    sys_id = b'GOLDVM'.ljust(32, b' ') if vd_type == 1 else 'GOLDVM'.encode('utf-16-be').ljust(32, b'\x00')
    buf[8:40] = sys_id[:32]
    # Volume identifier (32 bytes)
    buf[40:72] = volume_id_bytes[:32]
    buf[80:88] = _both32(volume_space_sectors)
    if escape_sequences:
        buf[88:88 + len(escape_sequences)] = escape_sequences
    buf[120:124] = _both16(1)  # Volume set size
    buf[124:128] = _both16(1)  # Volume sequence number
    buf[128:132] = _both16(SECTOR_SIZE)
    buf[132:140] = _both32(path_table_size)
    buf[140:144] = struct.pack('<I', l_path_lba)
    buf[148:152] = struct.pack('>I', m_path_lba)
    buf[156:156 + len(root_record)] = root_record
    # Standard ASCII/space-padded identifier fields (offsets 190..813)
    if vd_type == 1:
        buf[190:813] = b' ' * (813 - 190)
    else:
        # Joliet UCS-2BE space fill for offsets 190..812 (even length = 622 bytes).
        buf[190:812] = b'\x00 ' * ((812 - 190) // 2)
    # Timestamps (17 bytes each)
    ts = b'2026010100000000\x00'
    buf[813:830] = ts
    buf[830:847] = ts
    buf[847:864] = b'0' * 16 + b'\x00'
    buf[864:881] = b'0' * 16 + b'\x00'
    buf[881] = 1  # File structure version
    return bytes(buf)


def build_iso_bytes(volume_id: str, files: dict[str, bytes]) -> bytes:
    """Build a deterministic ISO-9660 + Joliet image in memory.

    `files` maps root-level filenames (e.g. 'meta-data', 'user-data', 'vnc-pass')
    to raw file bytes.
    """
    if not isinstance(volume_id, str) or not _VOLUME_ID_RE.fullmatch(volume_id):
        raise ValueError('Invalid ISO-9660 volume_id')
    if not isinstance(files, dict) or not files:
        raise ValueError('ISO image must contain at least one file')

    ordered: list[tuple[str, bytes]] = []
    total_bytes = 0
    seen_lower: set[str] = set()
    for name in sorted(files.keys()):
        if not isinstance(name, str) or len(name) > MAX_FILENAME_LEN or not _SAFE_NAME_RE.fullmatch(name):
            raise ValueError(f'Unsafe ISO filename: {name!r}')
        if name.lower() in seen_lower:
            raise ValueError(f'Duplicate case-insensitive ISO filename: {name!r}')
        seen_lower.add(name.lower())
        payload = files[name]
        if not isinstance(payload, (bytes, bytearray)):
            raise ValueError(f'ISO payload for {name!r} must be bytes')
        payload_b = bytes(payload)
        total_bytes += len(payload_b)
        if total_bytes > MAX_TOTAL_BYTES:
            raise ValueError('ISO image payload exceeds safety size limit')
        ordered.append((name, payload_b))

    # Sector layout:
    # 0..15: System area (32 KiB zeros)
    # 16: Primary Volume Descriptor (ISO-9660)
    # 17: Supplementary Volume Descriptor (Joliet UCS-2BE Level 3)
    # 18: Volume Descriptor Set Terminator
    # 19: ISO-9660 L-path table
    # 20: ISO-9660 M-path table
    # 21: Joliet L-path table
    # 22: Joliet M-path table
    # 23..: ISO-9660 root directory
    # next..: Joliet root directory
    # next..: File extents
    iso_l_lba = 19
    iso_m_lba = 20
    jol_l_lba = 21
    jol_m_lba = 22
    iso_root_lba = 23

    # Pre-compute directory sector sizes using dummy file LBAs (LBA field is fixed 8 bytes).
    iso_idents: list[bytes] = []
    used_iso: set[bytes] = set()
    for i, (name, _data) in enumerate(ordered):
        iso_idents.append(_iso9660_ident(name, i, used_iso))
    dummy_iso_entries = [(iso_idents[i], 0, len(data)) for i, (_name, data) in enumerate(ordered)]
    dummy_jol_entries = [(_joliet_ident(name), 0, len(data)) for name, data in ordered]
    iso_dir_sectors = _ceil_sectors(len(_build_directory_sectors(iso_root_lba, dummy_iso_entries)))
    jol_root_lba = iso_root_lba + iso_dir_sectors
    jol_dir_sectors = _ceil_sectors(len(_build_directory_sectors(jol_root_lba, dummy_jol_entries)))

    next_lba = jol_root_lba + jol_dir_sectors
    # Allocate small files (e.g. vnc-pass, config.yaml, dav-secret) in the earliest
    # data sectors before large binaries (e.g. mihomo), while keeping directory entries
    # sorted by filename per ECMA-119.
    alloc_order = sorted(range(len(ordered)), key=lambda idx: (len(ordered[idx][1]) > 65536, idx))
    lba_by_idx: dict[int, int] = {}
    file_sectors: list[bytes] = []
    for idx in alloc_order:
        _name, data = ordered[idx]
        size = len(data)
        if size > 0:
            lba_by_idx[idx] = next_lba
            padded = _pad_sector(data)
            file_sectors.append(padded)
            next_lba += len(padded) // SECTOR_SIZE
        else:
            lba_by_idx[idx] = 0

    iso_entries: list[tuple[bytes, int, int]] = []
    jol_entries: list[tuple[bytes, int, int]] = []
    for i, (name, data) in enumerate(ordered):
        size = len(data)
        lba = lba_by_idx[i]
        iso_entries.append((iso_idents[i], lba, size))
        jol_entries.append((_joliet_ident(name), lba, size))

    iso_root_bytes = _build_directory_sectors(iso_root_lba, iso_entries)
    jol_root_bytes = _build_directory_sectors(jol_root_lba, jol_entries)
    if len(iso_root_bytes) != iso_dir_sectors * SECTOR_SIZE or len(jol_root_bytes) != jol_dir_sectors * SECTOR_SIZE:
        raise ValueError('ISO-9660 root directory sector count mismatch')

    total_sectors = next_lba
    iso_l_pt = _path_table(iso_root_lba, big_endian=False)
    iso_m_pt = _path_table(iso_root_lba, big_endian=True)
    jol_l_pt = _path_table(jol_root_lba, big_endian=False)
    jol_m_pt = _path_table(jol_root_lba, big_endian=True)

    pvd = _volume_descriptor(
        vd_type=1,
        volume_id_bytes=volume_id.encode('ascii').ljust(32, b' '),
        volume_space_sectors=total_sectors,
        path_table_size=len(iso_l_pt),
        l_path_lba=iso_l_lba,
        m_path_lba=iso_m_lba,
        root_record=_dir_record(iso_root_lba, len(iso_root_bytes), 0x02, b'\x00'),
    )
    svd = _volume_descriptor(
        vd_type=2,
        volume_id_bytes=volume_id.encode('utf-16-be').ljust(32, b'\x00'),
        volume_space_sectors=total_sectors,
        path_table_size=len(jol_l_pt),
        l_path_lba=jol_l_lba,
        m_path_lba=jol_m_lba,
        root_record=_dir_record(jol_root_lba, len(jol_root_bytes), 0x02, b'\x00'),
        escape_sequences=b'%/E',  # Joliet UCS-2 Level 3
    )
    term = bytearray(SECTOR_SIZE)
    term[0] = 255
    term[1:6] = b'CD001'
    term[6] = 1

    chunks = [
        b'\x00' * (16 * SECTOR_SIZE),
        pvd,
        svd,
        bytes(term),
        _pad_sector(iso_l_pt),
        _pad_sector(iso_m_pt),
        _pad_sector(jol_l_pt),
        _pad_sector(jol_m_pt),
        iso_root_bytes,
        jol_root_bytes,
        *file_sectors,
    ]
    return b''.join(chunks)


def write_iso_file(output_path: Path, volume_id: str, files: dict[str, bytes]) -> Path:
    """Atomically write an ISO-9660 + Joliet image with private user-only permissions."""
    import managed_registry as registry
    output_path = Path(output_path)
    registry.private_dir(output_path.parent)
    image = build_iso_bytes(volume_id, files)
    fd, tmp_name = tempfile.mkstemp(prefix='.iso-', suffix='.tmp', dir=str(output_path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as fout:
            fout.write(image)
            fout.flush()
            os.fsync(fout.fileno())
        pcompat.harden_private_path(tmp, is_dir=False)
        pcompat.safe_replace(tmp, output_path)
        pcompat.harden_private_path(output_path, is_dir=False)
        return output_path
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
