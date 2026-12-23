"""Transactional backup, rollback, recovery, summary validation, and serial parsing for
in-place Debian Claude upgrades (PLAN_013 v1.5).

All disk mutations occur strictly under the VM's exclusive `run.lock` while no VM or
`qemu-img` child process is alive. Transaction state (`claude-upgrade-transaction.json`)
is completely separate from runtime `status.json` and historical `last-claude-upgrade.json`.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import time
from typing import Callable

import managed_registry as registry
import platform_compat as pcompat

TX_FILENAME = 'claude-upgrade-transaction.json'
SUMMARY_FILENAME = 'last-claude-upgrade.json'

VALID_TARGETS = ('all', 'desktop', 'cli')
GUEST_PHASES = (
    'starting_proxy',
    'checking',
    'upgrading_desktop',
    'upgrading_cli',
    'verifying',
    'finishing',
)
ALL_PHASES = (
    'preparing_backup',
    'booting',
    *GUEST_PHASES,
    'rolling_back',
    'cleanup_pending',
    'recovery_required',
    'done',
    'failed',
)
VALID_OVERALL = ('ok', 'already_latest', 'partial', 'failed')
VALID_COMP_STATUS = ('updated', 'already_latest', 'skipped', 'failed')
VALID_HEALTH = ('ok', 'not_applicable', 'dirty_preexisting', 'broken')
VALID_DISK_OUTCOME = (
    'unchanged',
    'committed',
    'rolled_back',
    'rollback_failed',
    'recovery_required',
)
VALID_TX_STATES = (
    'preparing_backup',
    'backup_verified',
    'guest_running',
    'commit_pending',
    'rollback_pending',
    'cleanup_pending',
    'recovery_required',
)
VALID_ERROR_CODES = frozenset({
    'wrong_state',
    'vpn_required',
    'launcher_outdated',
    'maintenance_mode_active',
    'upgrade_in_progress',
    'force_stop_unavailable',
    'backup_failed',
    'host_disk_full',
    'unsupported_disk_format',
    'recovery_required',
    'rollback_failed',
    'backup_cleanup_failed',
    'mihomo_failed',
    'guest_disk_full',
    'rootfs_readonly',
    'guest_prerequisite_missing',
    'dpkg_preexisting_dirty',
    'gpg_fingerprint_mismatch',
    'apt_source_conflict',
    'apt_signature_failed',
    'desktop_upgrade_failed',
    'dpkg_broken',
    'cli_upgrade_failed',
    'serial_protocol_error',
    'serial_truncated',
    'upgrade_timeout',
    'shutdown_timeout',
    'upgrade_interrupted',
})

VERSION_RE = re.compile(r'^[A-Za-z0-9._:+~-]{1,64}$')
RESULT_ID_RE = re.compile(r'^[0-9a-f]{12}$')
TX_ID_RE = re.compile(r'^[0-9a-f]{16}$')
BACKUP_ID_RE = re.compile(r'^(?:disk\.raw\.upgrade-[0-9a-f]{16}|gvm-upg-[0-9a-f]{16})$')

HOST_MIN_FREE_BYTES = 1024 * 1024 * 1024  # 1 GiB
MAX_SUMMARY_BYTES = 65536
MAX_TX_BYTES = 65536
MAX_SERIAL_LINE_BYTES = 4096
MACOS_SERIAL_CAP_BYTES = 8 * 1024 * 1024
MACOS_SERIAL_CAP_MARGIN = 4096
WINDOWS_SERIAL_CAP_BYTES = 64 * 1024 * 1024
MACOS_CAP_NOTICE = '[GoldDebianVM] serial.log reached 8 MiB cap'

BACKUP_TIMEOUT_SECONDS = 60.0
ROLLBACK_TIMEOUT_SECONDS = 120.0

_TX_KEYS = frozenset({
    'version',
    'transaction_id',
    'result_id',
    'vm_id',
    'target',
    'disk_path_name',
    'disk_format',
    'disk_size_bytes',
    'orig_disk_inode',
    'orig_disk_file_id',
    'backing_generation',
    'backup_kind',
    'backup_id',
    'backup_inode',
    'snapshot_id',
    'state',
    'outcome_decision',
    'recovery_from_state',
    'pending_summary',
    'started_at',
    'updated_at',
    'last_error',
})

_SUMMARY_KEYS = frozenset({
    'version',
    'result_id',
    'target',
    'overall_status',
    'disk_outcome',
    'desktop',
    'cli',
    'error_code',
    'backup_created',
    'rolled_back',
    'started_at',
    'finished_at',
})

_COMP_KEYS = frozenset({'status', 'before', 'after'})


class UpgradeTxError(RuntimeError):
    """Fail-closed transaction error with machine-readable code and HTTP status."""

    def __init__(self, code: str, message: str, status: int = 409) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _parse_iso_utc(raw: object) -> datetime | None:
    if type(raw) is not str or not raw:
        return None
    text = raw[:-1] + '+00:00' if raw.endswith('Z') else raw
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _is_strict_int(val: object) -> bool:
    return type(val) is int


def _read_bounded_private_json(path: Path, *, max_bytes: int) -> tuple[object | None, bool]:
    """Read a bounded regular non-symlink JSON file. Returns (doc, corrupt_or_unsafe).

    Returns (None, False) if the file does not exist.
    Returns (None, True) if symlink/reparse, oversized, unreadable, or invalid JSON.
    """
    path = Path(path)
    if pcompat.is_reparse_or_symlink(path):
        return None, True
    try:
        fd = pcompat.open_nofollow(path, os.O_RDONLY)
    except FileNotFoundError:
        return None, False
    except (OSError, ValueError):
        return None, True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > max_bytes:
            return None, True
        if pcompat.IS_WINDOWS and not pcompat.verify_windows_owner(path, is_dir=False):
            return None, True
        if not pcompat.IS_WINDOWS and (st.st_uid != os.getuid() or (st.st_mode & 0o077)):
            return None, True
        data = bytearray()
        while len(data) <= max_bytes:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > max_bytes:
            return None, True
        text = data.decode('utf-8', errors='strict')
        doc = json.loads(text)
        return doc, False
    except (OSError, UnicodeDecodeError, ValueError):
        return None, True
    finally:
        os.close(fd)


def _validate_component(comp: object) -> dict | None:
    if type(comp) is not dict or set(comp) != _COMP_KEYS:
        return None
    st = comp.get('status')
    before = comp.get('before')
    after = comp.get('after')
    if type(st) is not str or st not in VALID_COMP_STATUS:
        return None
    for v in (before, after):
        if v is not None and (type(v) is not str or not VERSION_RE.fullmatch(v)):
            return None
    return {'status': st, 'before': before, 'after': after}


def validate_summary(doc: object) -> dict | None:
    """Strictly validate last-claude-upgrade.json per PLAN_013 §5.3 cross-field rules."""
    if type(doc) is not dict or set(doc) != _SUMMARY_KEYS:
        return None
    if not _is_strict_int(doc.get('version')) or doc['version'] != 1:
        return None
    result_id = doc.get('result_id')
    if type(result_id) is not str or not RESULT_ID_RE.fullmatch(result_id):
        return None
    target = doc.get('target')
    if type(target) is not str or target not in VALID_TARGETS:
        return None
    overall = doc.get('overall_status')
    if type(overall) is not str or overall not in VALID_OVERALL:
        return None
    disk_outcome = doc.get('disk_outcome')
    if type(disk_outcome) is not str or disk_outcome not in VALID_DISK_OUTCOME:
        return None
    desktop = _validate_component(doc.get('desktop'))
    cli = _validate_component(doc.get('cli'))
    if desktop is None or cli is None:
        return None
    error_code = doc.get('error_code')
    if error_code is not None and (type(error_code) is not str or error_code not in VALID_ERROR_CODES):
        return None
    backup_created = doc.get('backup_created')
    rolled_back = doc.get('rolled_back')
    if type(backup_created) is not bool or type(rolled_back) is not bool:
        return None
    started_at = doc.get('started_at')
    finished_at = doc.get('finished_at')
    dt_start = _parse_iso_utc(started_at)
    dt_finish = _parse_iso_utc(finished_at)
    if dt_start is None or dt_finish is None or dt_start > dt_finish:
        return None

    # Cross-field target vs skipped rules.
    d_st, c_st = desktop['status'], cli['status']
    if target == 'desktop' and c_st != 'skipped':
        return None
    if target == 'cli' and d_st != 'skipped':
        return None

    # Cross-field overall_status, component status, error_code, and disk_outcome rules.
    if rolled_back != (disk_outcome == 'rolled_back'):
        return None
    if rolled_back and not backup_created:
        return None

    if overall == 'ok':
        if disk_outcome != 'committed' or error_code is not None:
            return None
        if target == 'all' and (d_st == 'skipped' or c_st == 'skipped'):
            return None
        if target == 'desktop' and d_st == 'skipped':
            return None
        if target == 'cli' and c_st == 'skipped':
            return None
        if d_st == 'failed' or c_st == 'failed':
            return None
        if d_st != 'updated' and c_st != 'updated':
            return None
    elif overall == 'already_latest':
        if disk_outcome != 'committed' or error_code is not None:
            return None
        if target == 'all' and (d_st != 'already_latest' or c_st != 'already_latest'):
            return None
        if target == 'desktop' and d_st != 'already_latest':
            return None
        if target == 'cli' and c_st != 'already_latest':
            return None
    elif overall == 'partial':
        if disk_outcome != 'committed':
            return None
        if target != 'all':
            return None
        if d_st not in ('updated', 'already_latest') or c_st != 'failed':
            return None
        if error_code != 'cli_upgrade_failed':
            return None
    elif overall == 'failed':
        if error_code is None:
            return None
        if disk_outcome == 'committed':
            return None

    return {
        'version': 1,
        'result_id': result_id,
        'target': target,
        'overall_status': overall,
        'disk_outcome': disk_outcome,
        'desktop': desktop,
        'cli': cli,
        'error_code': error_code,
        'backup_created': backup_created,
        'rolled_back': rolled_back,
        'started_at': started_at,
        'finished_at': finished_at,
    }


def validate_transaction(doc: object) -> dict | None:
    """Validate claude-upgrade-transaction.json strictly."""
    if type(doc) is not dict or set(doc) != _TX_KEYS:
        return None
    if not _is_strict_int(doc.get('version')) or doc['version'] != 1:
        return None
    tx_id = doc.get('transaction_id')
    if type(tx_id) is not str or not TX_ID_RE.fullmatch(tx_id):
        return None
    result_id = doc.get('result_id')
    if type(result_id) is not str or not RESULT_ID_RE.fullmatch(result_id):
        return None
    vm_id = doc.get('vm_id')
    if type(vm_id) is not str or not vm_id or len(vm_id) > 128:
        return None
    target = doc.get('target')
    if type(target) is not str or target not in VALID_TARGETS:
        return None
    disk_path_name = doc.get('disk_path_name')
    if type(disk_path_name) is not str or disk_path_name not in ('disk.raw', 'disk.qcow2'):
        return None
    disk_format = doc.get('disk_format')
    if type(disk_format) is not str or disk_format not in ('raw', 'qcow2'):
        return None
    if not _is_strict_int(doc.get('disk_size_bytes')) or doc['disk_size_bytes'] <= 0:
        return None
    orig_inode = doc.get('orig_disk_inode')
    if orig_inode is not None and (not _is_strict_int(orig_inode) or orig_inode < 0):
        return None
    orig_file_id = doc.get('orig_disk_file_id')
    if orig_file_id is not None:
        if (
            type(orig_file_id) is not list
            or len(orig_file_id) != 3
            or not all(_is_strict_int(x) and x >= 0 for x in orig_file_id)
        ):
            return None
    backing_gen = doc.get('backing_generation')
    if backing_gen is not None and (type(backing_gen) is not str or not backing_gen or len(backing_gen) > 128):
        return None
    backup_kind = doc.get('backup_kind')
    if type(backup_kind) is not str or backup_kind not in ('apfs_cow', 'qcow2_internal'):
        return None
    backup_id = doc.get('backup_id')
    if type(backup_id) is not str or not BACKUP_ID_RE.fullmatch(backup_id):
        return None
    backup_inode = doc.get('backup_inode')
    if backup_inode is not None and (not _is_strict_int(backup_inode) or backup_inode < 0):
        return None
    snapshot_id = doc.get('snapshot_id')
    if snapshot_id is not None and (type(snapshot_id) is not str or not snapshot_id or len(snapshot_id) > 64):
        return None
    state = doc.get('state')
    if type(state) is not str or state not in VALID_TX_STATES:
        return None
    outcome_decision = doc.get('outcome_decision')
    if outcome_decision is not None and outcome_decision not in ('commit', 'rollback'):
        return None
    recovery_from = doc.get('recovery_from_state')
    if recovery_from is not None and recovery_from not in VALID_TX_STATES:
        return None
    pending_summary = doc.get('pending_summary')
    if pending_summary is not None:
        pending_summary = validate_summary(pending_summary)
        if pending_summary is None:
            return None
    if _parse_iso_utc(doc.get('started_at')) is None or _parse_iso_utc(doc.get('updated_at')) is None:
        return None
    last_error = doc.get('last_error')
    if last_error is not None and (type(last_error) is not str or last_error not in VALID_ERROR_CODES):
        return None
    validated = dict(doc)
    validated['pending_summary'] = pending_summary
    return validated


def tx_path(vdir: Path) -> Path:
    return Path(vdir) / TX_FILENAME


def summary_path(vdir: Path) -> Path:
    return Path(vdir) / SUMMARY_FILENAME


def inspect_transaction(vdir: Path) -> tuple[bool, dict | None, bool]:
    """Return (exists, validated_tx, corrupt). Never raises on corrupt/missing file."""
    path = tx_path(vdir)
    if pcompat.is_reparse_or_symlink(path):
        return True, None, True
    if not os.path.lexists(path):
        return False, None, False
    raw, bad = _read_bounded_private_json(path, max_bytes=MAX_TX_BYTES)
    if bad or raw is None:
        return True, None, True
    tx = validate_transaction(raw)
    if tx is None:
        return True, None, True
    return True, tx, False


def write_transaction(vdir: Path, tx: dict) -> None:
    validated = validate_transaction(tx)
    if validated is None:
        raise UpgradeTxError('recovery_required', '升级事务数据格式校验失败', 500)
    pcompat.write_durable_json(tx_path(vdir), validated)


def delete_transaction(vdir: Path) -> None:
    path = tx_path(vdir)
    if pcompat.is_reparse_or_symlink(path):
        raise UpgradeTxError('recovery_required', '升级事务路径异常（拒绝符号链接）', 500)
    try:
        path.unlink()
    except FileNotFoundError:
        return
    pcompat.flush_windows_directory(Path(vdir))


def read_last_summary(vdir: Path) -> dict | None:
    """Read and validate last-claude-upgrade.json; returns None on missing or corrupt."""
    raw, bad = _read_bounded_private_json(summary_path(vdir), max_bytes=MAX_SUMMARY_BYTES)
    if bad or raw is None:
        return None
    return validate_summary(raw)


def write_last_summary(vdir: Path, summary: dict) -> None:
    validated = validate_summary(summary)
    if validated is None:
        raise ValueError('Invalid Claude upgrade summary payload')
    pcompat.write_durable_json(summary_path(vdir), validated)


def recovery_mode_for_tx(tx: dict | None, corrupt: bool) -> str:
    """Derive UI recovery mode from transaction state & outcome_decision (P2-02)."""
    if corrupt or tx is None:
        return 'rollback_or_recover'
    state = tx.get('state')
    decision = tx.get('outcome_decision')
    if state in ('commit_pending', 'cleanup_pending') and decision == 'commit':
        return 'cleanup_commit'
    if state == 'cleanup_pending' and decision == 'rollback':
        return 'cleanup_rollback'
    return 'rollback_or_recover'


# ---------------------------------------------------------------------------
# Bounded streaming serial parser (PLAN_013 §2.5, closing P0-03 & P1-04)
# ---------------------------------------------------------------------------

def _is_clean_ascii_line(line: str) -> bool:
    for ch in line:
        o = ord(ch)
        if o < 0x20 or o > 0x7E:
            return False
    return True


def _validate_guest_result_semantics(target: str, parsed: dict) -> bool:
    overall = parsed['overall']
    d_st = parsed['desktop_status']
    c_st = parsed['cli_status']
    health = parsed['health_status']
    err = parsed['error_code']

    if target == 'desktop':
        if c_st != 'skipped':
            return False
        if health not in ('ok', 'dirty_preexisting', 'broken'):
            return False
    elif target == 'cli':
        if d_st != 'skipped':
            return False
        if health != 'not_applicable':
            return False
    else:  # 'all'
        if health not in ('ok', 'dirty_preexisting', 'broken'):
            return False

    if overall == 'ok':
        if err is not None:
            return False
        if d_st == 'failed' or c_st == 'failed':
            return False
        if target == 'all' and (d_st == 'skipped' or c_st == 'skipped'):
            return False
        if target == 'desktop' and d_st != 'updated':
            return False
        if target == 'cli' and c_st != 'updated':
            return False
        if d_st != 'updated' and c_st != 'updated':
            return False
        expected_health = 'not_applicable' if target == 'cli' else 'ok'
        if health != expected_health:
            return False
    elif overall == 'already_latest':
        if err is not None:
            return False
        if target == 'all' and (d_st != 'already_latest' or c_st != 'already_latest'):
            return False
        if target == 'desktop' and d_st != 'already_latest':
            return False
        if target == 'cli' and c_st != 'already_latest':
            return False
        expected_health = 'not_applicable' if target == 'cli' else 'ok'
        if health != expected_health:
            return False
    elif overall == 'partial':
        if target != 'all':
            return False
        if d_st not in ('updated', 'already_latest') or c_st != 'failed':
            return False
        if health != 'ok' or err != 'cli_upgrade_failed':
            return False
    elif overall == 'failed':
        if err is None:
            return False
    else:
        return False
    return True


class UpgradeSerialParser:
    """Bounded streaming line parser for `|`-delimited GVM_UPGRADE_PHASE / GVM_UPGRADE_RESULT."""

    def __init__(
        self,
        upgrade_nonce: str,
        target: str,
        *,
        is_windows: bool | None = None,
    ) -> None:
        if target not in VALID_TARGETS:
            raise ValueError(f'Unsupported upgrade target: {target!r}')
        self.upgrade_nonce = upgrade_nonce
        self.target = target
        self.is_windows = pcompat.IS_WINDOWS if is_windows is None else bool(is_windows)
        self.offset: int = 0
        self.inode: int | None = None
        self.residual: bytearray = bytearray()
        self.discarding_overlong: bool = False
        self.current_phase: str | None = None
        self._phase_index: int = -1
        self.saw_any_protocol_line: bool = False
        self.result: dict | None = None
        self.protocol_error: str | None = None
        self.truncated: bool = False

    def _set_error(self, code: str) -> None:
        if code == 'serial_truncated':
            self.truncated = True
        if self.protocol_error is None:
            self.protocol_error = code

    def _process_line(self, raw_line: bytes) -> None:
        if raw_line.endswith(b'\r'):
            raw_line = raw_line[:-1]
        if not raw_line:
            return
        try:
            text = raw_line.decode('ascii', errors='strict')
        except UnicodeDecodeError:
            # Non-ASCII kernel/systemd output is ignored unless it claims our protocol prefix.
            if raw_line.startswith((b'GVM_UPGRADE_PHASE|', b'GVM_UPGRADE_RESULT|')):
                self._set_error('serial_protocol_error')
            return

        if not self.is_windows and MACOS_CAP_NOTICE in text:
            self._set_error('serial_truncated')
            return

        if text.startswith('GVM_UPGRADE_PHASE|'):
            if not _is_clean_ascii_line(text):
                self._set_error('serial_protocol_error')
                return
            parts = text.split('|')
            if len(parts) != 3:
                self._set_error('serial_protocol_error')
                return
            _, nonce, phase = parts
            if nonce != self.upgrade_nonce:
                return
            if phase not in GUEST_PHASES:
                self._set_error('serial_protocol_error')
                return
            idx = GUEST_PHASES.index(phase)
            if idx < self._phase_index or self.result is not None:
                self._set_error('serial_protocol_error')
                return
            self._phase_index = idx
            self.current_phase = phase
            self.saw_any_protocol_line = True
            return

        if text.startswith('GVM_UPGRADE_RESULT|'):
            if not _is_clean_ascii_line(text):
                self._set_error('serial_protocol_error')
                return
            parts = text.split('|')
            if len(parts) != 11:
                self._set_error('serial_protocol_error')
                return
            (
                _,
                nonce,
                overall,
                d_st,
                d_before,
                d_after,
                c_st,
                c_before,
                c_after,
                health,
                err_raw,
            ) = parts
            if nonce != self.upgrade_nonce:
                return
            self.saw_any_protocol_line = True
            if self.result is not None:
                # Duplicate or conflicting result line always vetoes commit.
                self._set_error('serial_protocol_error')
                return
            if (
                overall not in VALID_OVERALL
                or d_st not in VALID_COMP_STATUS
                or c_st not in VALID_COMP_STATUS
                or health not in VALID_HEALTH
            ):
                self._set_error('serial_protocol_error')
                return
            for ver_tok in (d_before, d_after, c_before, c_after):
                if not VERSION_RE.fullmatch(ver_tok):
                    self._set_error('serial_protocol_error')
                    return
            err_code = None if err_raw == 'none' else err_raw
            if err_code is not None and err_code not in VALID_ERROR_CODES:
                self._set_error('serial_protocol_error')
                return
            parsed = {
                'overall': overall,
                'desktop_status': d_st,
                'desktop_before': None if d_before == 'none' else d_before,
                'desktop_after': None if d_after == 'none' else d_after,
                'cli_status': c_st,
                'cli_before': None if c_before == 'none' else c_before,
                'cli_after': None if c_after == 'none' else c_after,
                'health_status': health,
                'error_code': err_code,
            }
            if not _validate_guest_result_semantics(self.target, parsed):
                self._set_error('serial_protocol_error')
                return
            self.result = parsed

    def feed_bytes(self, data: bytes) -> None:
        if not data:
            return
        pos = 0
        n = len(data)
        while pos < n:
            nl = data.find(b'\n', pos)
            if self.discarding_overlong:
                if nl < 0:
                    return
                self.discarding_overlong = False
                pos = nl + 1
                continue
            if nl < 0:
                rem = data[pos:]
                if len(self.residual) + len(rem) > MAX_SERIAL_LINE_BYTES:
                    prefix = bytes(self.residual[:32] + rem[:32])
                    if prefix.startswith((b'GVM_UPGRADE_PHASE|', b'GVM_UPGRADE_RESULT|')):
                        self._set_error('serial_protocol_error')
                    self.residual.clear()
                    self.discarding_overlong = True
                else:
                    self.residual.extend(rem)
                return
            seg = data[pos:nl]
            if len(self.residual) + len(seg) > MAX_SERIAL_LINE_BYTES:
                prefix = bytes(self.residual[:32] + seg[:32])
                if prefix.startswith((b'GVM_UPGRADE_PHASE|', b'GVM_UPGRADE_RESULT|')):
                    self._set_error('serial_protocol_error')
                self.residual.clear()
            else:
                if self.residual:
                    self.residual.extend(seg)
                    line = bytes(self.residual)
                    self.residual.clear()
                else:
                    line = seg
                self._process_line(line)
            pos = nl + 1

    def poll_file(self, serial_log: Path) -> bool:
        """Incrementally read serial_log; return True if phase or result changed."""
        prev_phase = self.current_phase
        prev_result = self.result
        prev_err = self.protocol_error
        try:
            flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0)
            fd = pcompat.open_nofollow(serial_log, flags)
        except FileNotFoundError:
            return False
        except (OSError, ValueError):
            self._set_error('serial_protocol_error')
            return self.protocol_error != prev_err
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                self._set_error('serial_protocol_error')
                return self.protocol_error != prev_err
            if self.inode is None:
                self.inode = st.st_ino
            elif st.st_ino != self.inode:
                self._set_error('serial_protocol_error')
                return self.protocol_error != prev_err
            if st.st_size < self.offset:
                self._set_error('serial_truncated')
                return self.protocol_error != prev_err
            if self.is_windows:
                if st.st_size > WINDOWS_SERIAL_CAP_BYTES:
                    self._set_error('serial_truncated')
            else:
                if st.st_size >= MACOS_SERIAL_CAP_BYTES - MACOS_SERIAL_CAP_MARGIN:
                    self._set_error('serial_truncated')
            if st.st_size > self.offset:
                os.lseek(fd, self.offset, os.SEEK_SET)
                remaining = st.st_size - self.offset
                # Drain up to 1 MiB per poll to guarantee catching up on exit drain.
                to_read = min(remaining, 1024 * 1024)
                read_so_far = 0
                while read_so_far < to_read:
                    chunk = os.read(fd, min(65536, to_read - read_so_far))
                    if not chunk:
                        break
                    self.offset += len(chunk)
                    read_so_far += len(chunk)
                    self.feed_bytes(chunk)
        finally:
            os.close(fd)
        return (
            self.current_phase != prev_phase
            or self.result is not prev_result
            or self.protocol_error != prev_err
        )


# ---------------------------------------------------------------------------
# Subprocess helper with guaranteed termination & reaping (INV-C / T-24)
# ---------------------------------------------------------------------------

def _run_tool_bounded(
    argv: list[str],
    *,
    timeout: float,
    error_code: str = 'backup_failed',
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=pcompat.clean_subprocess_env(),
        **pcompat.popen_hidden_kwargs(),
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.communicate(timeout=10.0)
        except subprocess.TimeoutExpired:
            pass
        if proc.poll() is None:
            raise UpgradeTxError('recovery_required', '磁盘工具进程超时且无法确认退出，已锁定磁盘操作', 500) from None
        raise UpgradeTxError(error_code, f'磁盘备份/快照工具执行超时（{int(timeout)}s）', 500) from None


def _list_qcow2_snapshots(qemu_img_bin: Path, disk_path: Path) -> list[dict]:
    """Return snapshots from `qemu-img info --output=json` (strict JSON, no -U)."""
    res = _run_tool_bounded(
        [str(qemu_img_bin), 'info', '--output=json', str(disk_path)],
        timeout=30.0,
        error_code='backup_failed',
    )
    if res.returncode != 0:
        raise UpgradeTxError('backup_failed', '无法读取 qcow2 快照信息', 500)
    try:
        info = json.loads(res.stdout or 'null')
    except ValueError as exc:
        raise UpgradeTxError('backup_failed', 'qcow2 信息 JSON 解析失败', 500) from exc
    if not isinstance(info, dict) or info.get('format') != 'qcow2':
        raise UpgradeTxError('unsupported_disk_format', '目标镜像不是有效的 qcow2 格式', 409)
    snaps = info.get('snapshots')
    if not isinstance(snaps, list):
        return []
    out: list[dict] = []
    for item in snaps:
        if isinstance(item, dict) and isinstance(item.get('name'), str) and isinstance(item.get('id'), str):
            out.append({'id': item['id'], 'name': item['name']})
    return out


def _verify_regular_disk(disk_path: Path) -> os.stat_result:
    if pcompat.is_reparse_or_symlink(disk_path):
        raise UpgradeTxError('backup_failed', '虚拟机磁盘路径为符号链接或重解析点，已拒绝升级', 409)
    try:
        st = os.lstat(disk_path)
    except OSError as exc:
        raise UpgradeTxError('backup_failed', '无法读取虚拟机磁盘状态', 409) from exc
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size <= 0:
        raise UpgradeTxError('backup_failed', '虚拟机磁盘文件类型或硬链接数异常，已拒绝升级', 409)
    return st


# ---------------------------------------------------------------------------
# Write-ahead backup creation (PLAN_013 §3.3, INV-A)
# ---------------------------------------------------------------------------

def create_verified_backup(
    *,
    vdir: Path,
    vm_id: str,
    disk_path: Path,
    disk_format: str,
    target: str,
    backing_generation: str | None = None,
    qemu_img_bin: Path | None = None,
    verify_backing_chain_fn: Callable[[], object] | None = None,
    is_windows: bool | None = None,
) -> dict:
    """Create and verify a platform recovery point under exclusive run.lock.

    Always writes `preparing_backup` BEFORE invoking cp -c / qemu-img snapshot -c,
    then verifies the backup and advances to `backup_verified`. Fails closed on any error.
    """
    use_win = pcompat.IS_WINDOWS if is_windows is None else bool(is_windows)
    exists, existing_tx, corrupt = inspect_transaction(vdir)
    if exists or corrupt or existing_tx is not None:
        raise UpgradeTxError('recovery_required', '检测到上次 Claude 升级未完成，请先执行恢复操作', 409)

    try:
        free_bytes = shutil.disk_usage(str(vdir)).free
    except OSError as exc:
        raise UpgradeTxError('host_disk_full', '无法检测宿主机磁盘剩余空间', 500) from exc
    if free_bytes < HOST_MIN_FREE_BYTES:
        raise UpgradeTxError('host_disk_full', '宿主机磁盘剩余空间不足（至少需要 1 GiB），已安全中止升级', 409)

    disk_st = _verify_regular_disk(disk_path)
    if use_win:
        if disk_format != 'qcow2':
            raise UpgradeTxError('unsupported_disk_format', '当前 Windows 磁盘格式不是 qcow2，不支持安全快照原地升级', 409)
        if qemu_img_bin is None:
            raise UpgradeTxError('backup_failed', '缺少 qemu-img，无法创建升级前快照', 409)
        if verify_backing_chain_fn is not None:
            verify_backing_chain_fn()
        orig_file_id = pcompat.get_windows_file_id(disk_path)
        orig_inode = None
    else:
        if disk_format != 'raw':
            raise UpgradeTxError('unsupported_disk_format', '当前磁盘格式不支持 APFS 写时复制备份', 409)
        orig_inode = int(disk_st.st_ino)
        orig_file_id = None

    tx_id = secrets.token_hex(8)
    result_id = secrets.token_hex(6)
    backup_kind = 'qcow2_internal' if use_win else 'apfs_cow'
    backup_id = f'gvm-upg-{tx_id}' if use_win else f'disk.raw.upgrade-{tx_id}'
    started = now_iso()

    tx: dict = {
        'version': 1,
        'transaction_id': tx_id,
        'result_id': result_id,
        'vm_id': vm_id,
        'target': target,
        'disk_path_name': disk_path.name,
        'disk_format': disk_format,
        'disk_size_bytes': int(disk_st.st_size),
        'orig_disk_inode': orig_inode,
        'orig_disk_file_id': orig_file_id,
        'backing_generation': backing_generation,
        'backup_kind': backup_kind,
        'backup_id': backup_id,
        'backup_inode': None,
        'snapshot_id': None,
        'state': 'preparing_backup',
        'outcome_decision': None,
        'recovery_from_state': None,
        'pending_summary': None,
        'started_at': started,
        'updated_at': started,
        'last_error': None,
    }
    # Write-ahead BEFORE any disk/snapshot mutation!
    write_transaction(vdir, tx)

    if not use_win:
        backup_path = vdir / backup_id
        if os.path.lexists(backup_path) or pcompat.is_reparse_or_symlink(backup_path):
            delete_transaction(vdir)
            raise UpgradeTxError('backup_failed', '升级备份目标路径已存在或异常', 500)
        try:
            res = _run_tool_bounded(
                ['/bin/cp', '-c', str(disk_path), str(backup_path)],
                timeout=BACKUP_TIMEOUT_SECONDS,
                error_code='backup_failed',
            )
            if res.returncode != 0:
                raise UpgradeTxError('backup_failed', 'APFS 写时复制磁盘备份失败，已中止升级', 500)
            bst = _verify_regular_disk(backup_path)
            if bst.st_size != disk_st.st_size or int(bst.st_ino) == orig_inode:
                raise UpgradeTxError('backup_failed', '升级前磁盘备份校验未通过，已中止升级', 500)
            os.chmod(backup_path, 0o600)
            bfd = pcompat.open_nofollow(backup_path, os.O_RDONLY)
            try:
                os.fsync(bfd)
            finally:
                os.close(bfd)
            pcompat.sync_directory(vdir)
            tx['backup_inode'] = int(bst.st_ino)
            tx['state'] = 'backup_verified'
            tx['updated_at'] = now_iso()
            write_transaction(vdir, tx)
            return tx
        except BaseException:
            try:
                if os.path.lexists(backup_path) and not pcompat.is_reparse_or_symlink(backup_path):
                    backup_path.unlink(missing_ok=True)
                    pcompat.sync_directory(vdir)
            except OSError:
                pass
            try:
                delete_transaction(vdir)
            except Exception:
                pass
            raise

    # Windows qcow2 internal snapshot path
    assert qemu_img_bin is not None
    existing_snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path)
    if any(s['name'] == backup_id for s in existing_snaps):
        delete_transaction(vdir)
        raise UpgradeTxError('backup_failed', '镜像中已存在同名快照，已安全中止升级', 409)

    snapshot_started = False
    try:
        snapshot_started = True
        res = _run_tool_bounded(
            [str(qemu_img_bin), 'snapshot', '-c', backup_id, str(disk_path)],
            timeout=BACKUP_TIMEOUT_SECONDS,
            error_code='backup_failed',
        )
        if res.returncode != 0:
            # Verify whether snapshot was actually created before deciding cleanup vs recovery_required.
            after_snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path)
            if any(s['name'] == backup_id for s in after_snaps):
                tx['state'] = 'recovery_required'
                tx['recovery_from_state'] = 'preparing_backup'
                tx['last_error'] = 'backup_failed'
                tx['updated_at'] = now_iso()
                write_transaction(vdir, tx)
                raise UpgradeTxError('recovery_required', '创建快照异常但镜像中残留未验证快照，已锁定等待恢复', 500)
            delete_transaction(vdir)
            raise UpgradeTxError('backup_failed', '创建 qcow2 升级前快照失败，已中止升级', 500)

        after_snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path)
        matched = [s for s in after_snaps if s['name'] == backup_id]
        if len(matched) != 1:
            tx['state'] = 'recovery_required'
            tx['recovery_from_state'] = 'preparing_backup'
            tx['last_error'] = 'backup_failed'
            tx['updated_at'] = now_iso()
            write_transaction(vdir, tx)
            raise UpgradeTxError('recovery_required', '创建快照后枚举校验失败，已保留事务等待恢复', 500)

        if verify_backing_chain_fn is not None:
            verify_backing_chain_fn()

        tx['snapshot_id'] = matched[0]['id']
        tx['state'] = 'backup_verified'
        tx['updated_at'] = now_iso()
        write_transaction(vdir, tx)
        return tx
    except UpgradeTxError:
        raise
    except BaseException:
        if snapshot_started:
            try:
                tx['state'] = 'recovery_required'
                tx['recovery_from_state'] = 'preparing_backup'
                tx['last_error'] = 'backup_failed'
                tx['updated_at'] = now_iso()
                write_transaction(vdir, tx)
            except Exception:
                pass
        raise


def mark_guest_running(vdir: Path, tx: dict) -> dict:
    updated = dict(tx)
    updated['state'] = 'guest_running'
    updated['updated_at'] = now_iso()
    write_transaction(vdir, updated)
    return updated


# ---------------------------------------------------------------------------
# Identity checks & platform commit/rollback primitives
# ---------------------------------------------------------------------------

def _verify_windows_disk_and_snapshot(
    tx: dict,
    disk_path: Path,
    qemu_img_bin: Path,
    verify_backing_chain_fn: Callable[[], object] | None,
) -> tuple[bool, str | None]:
    """Verify Windows disk FileID, backing chain, and exact snapshot_id match."""
    if tx.get('orig_disk_file_id') is not None:
        try:
            cur_id = pcompat.get_windows_file_id(disk_path)
        except (OSError, ValueError):
            return False, 'disk_identity_unreadable'
        if cur_id != tx['orig_disk_file_id']:
            return False, 'disk_identity_mismatch'
    if verify_backing_chain_fn is not None:
        try:
            verify_backing_chain_fn()
        except Exception:
            return False, 'backing_chain_invalid'
    expected_snap_id = tx.get('snapshot_id')
    if not expected_snap_id:
        return False, 'snapshot_id_missing'
    try:
        snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path)
    except UpgradeTxError:
        return False, 'snapshot_list_failed'
    matched = [s for s in snaps if s['name'] == tx['backup_id'] and s['id'] == expected_snap_id]
    if len(matched) != 1:
        return False, 'snapshot_mismatch'
    return True, None


def _cleanup_backup_for_commit(
    vdir: Path,
    tx: dict,
    disk_path: Path,
    *,
    qemu_img_bin: Path | None,
    verify_backing_chain_fn: Callable[[], object] | None,
    is_windows: bool,
) -> tuple[bool, str | None]:
    """Delete verified backup after commit decision is persisted. Returns (ok, err_code)."""
    if not is_windows:
        backup_path = vdir / tx['backup_id']
        if not os.path.lexists(backup_path):
            return True, None
        if pcompat.is_reparse_or_symlink(backup_path):
            return False, 'recovery_required'
        try:
            bst = os.lstat(backup_path)
            if not stat.S_ISREG(bst.st_mode) or bst.st_nlink != 1:
                return False, 'recovery_required'
            if tx.get('backup_inode') is not None and int(bst.st_ino) != tx['backup_inode']:
                return False, 'recovery_required'
            backup_path.unlink()
            pcompat.sync_directory(vdir)
            return True, None
        except OSError:
            return False, 'backup_cleanup_failed'

    if qemu_img_bin is None:
        return False, 'backup_cleanup_failed'
    # Check if snapshot already deleted (idempotent replay) after verifying disk identity.
    if tx.get('orig_disk_file_id') is not None:
        try:
            if pcompat.get_windows_file_id(disk_path) != tx['orig_disk_file_id']:
                return False, 'recovery_required'
        except (OSError, ValueError):
            return False, 'recovery_required'
    try:
        snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path)
    except UpgradeTxError:
        return False, 'backup_cleanup_failed'
    same_name = [s for s in snaps if s['name'] == tx['backup_id']]
    if not same_name:
        return True, None
    ok_id, _reason = _verify_windows_disk_and_snapshot(tx, disk_path, qemu_img_bin, verify_backing_chain_fn)
    if not ok_id:
        return False, 'recovery_required'
    try:
        res = _run_tool_bounded(
            [str(qemu_img_bin), 'snapshot', '-d', tx['backup_id'], str(disk_path)],
            timeout=BACKUP_TIMEOUT_SECONDS,
            error_code='backup_cleanup_failed',
        )
        if res.returncode != 0:
            return False, 'backup_cleanup_failed'
        if verify_backing_chain_fn is not None:
            verify_backing_chain_fn()
        return True, None
    except UpgradeTxError as exc:
        return False, exc.code


def _execute_disk_rollback(
    vdir: Path,
    tx: dict,
    disk_path: Path,
    *,
    qemu_img_bin: Path | None,
    verify_backing_chain_fn: Callable[[], object] | None,
    is_windows: bool,
) -> tuple[str, str | None]:
    """Execute idempotent disk rollback.

    Returns (outcome, err_code) where outcome is:
      - 'rolled_back': disk restored AND backup/snapshot cleaned up
      - 'cleanup_pending': disk restored (Windows -a ok) but snapshot -d failed
      - 'rollback_failed': rollback failed or identity mismatch; recovery point preserved
    """
    if not is_windows:
        backup_path = vdir / tx['backup_id']
        expected_bak_ino = tx.get('backup_inode')
        expected_orig_ino = tx.get('orig_disk_inode')
        expected_size = tx['disk_size_bytes']
        if expected_bak_ino is None:
            return 'rollback_failed', 'rollback_failed'

        if os.path.lexists(backup_path):
            if pcompat.is_reparse_or_symlink(backup_path) or pcompat.is_reparse_or_symlink(disk_path):
                return 'rollback_failed', 'rollback_failed'
            try:
                bst = os.lstat(backup_path)
                dst = os.lstat(disk_path)
            except OSError:
                return 'rollback_failed', 'rollback_failed'
            if (
                not stat.S_ISREG(bst.st_mode)
                or bst.st_nlink != 1
                or int(bst.st_ino) != expected_bak_ino
                or bst.st_size != expected_size
                or not stat.S_ISREG(dst.st_mode)
                or dst.st_nlink != 1
                or (expected_orig_ino is not None and int(dst.st_ino) != expected_orig_ino)
            ):
                return 'rollback_failed', 'rollback_failed'
            try:
                os.replace(backup_path, disk_path)
                pcompat.sync_directory(vdir)
                return 'rolled_back', None
            except OSError:
                return 'rollback_failed', 'rollback_failed'

        # Backup missing: check macOS backup_inode idempotent replay proof (T-17)!
        if pcompat.is_reparse_or_symlink(disk_path):
            return 'rollback_failed', 'rollback_failed'
        try:
            dst = os.lstat(disk_path)
        except OSError:
            return 'rollback_failed', 'rollback_failed'
        if (
            stat.S_ISREG(dst.st_mode)
            and dst.st_nlink == 1
            and int(dst.st_ino) == expected_bak_ino
            and dst.st_size == expected_size
        ):
            try:
                pcompat.sync_directory(vdir)
            except OSError:
                return 'rollback_failed', 'rollback_failed'
            return 'rolled_back', None
        return 'rollback_failed', 'rollback_failed'

    # Windows qcow2 internal snapshot rollback
    if qemu_img_bin is None:
        return 'rollback_failed', 'rollback_failed'
    ok_id, _reason = _verify_windows_disk_and_snapshot(tx, disk_path, qemu_img_bin, verify_backing_chain_fn)
    if not ok_id:
        return 'rollback_failed', 'rollback_failed'
    try:
        res = _run_tool_bounded(
            [str(qemu_img_bin), 'snapshot', '-a', tx['backup_id'], str(disk_path)],
            timeout=ROLLBACK_TIMEOUT_SECONDS,
            error_code='rollback_failed',
        )
        if res.returncode != 0:
            return 'rollback_failed', 'rollback_failed'
        ok_after, _ = _verify_windows_disk_and_snapshot(tx, disk_path, qemu_img_bin, verify_backing_chain_fn)
        if not ok_after:
            return 'rollback_failed', 'rollback_failed'
    except UpgradeTxError:
        return 'rollback_failed', 'rollback_failed'

    # Persist cleanup_pending BEFORE deleting snapshot (T-26).
    tx_clean = dict(tx)
    tx_clean['state'] = 'cleanup_pending'
    tx_clean['outcome_decision'] = 'rollback'
    tx_clean['updated_at'] = now_iso()
    try:
        write_transaction(vdir, tx_clean)
    except Exception:
        return 'cleanup_pending', 'backup_cleanup_failed'

    ok_del, del_err = _cleanup_backup_for_commit(
        vdir,
        tx_clean,
        disk_path,
        qemu_img_bin=qemu_img_bin,
        verify_backing_chain_fn=verify_backing_chain_fn,
        is_windows=True,
    )
    if not ok_del:
        return 'cleanup_pending', del_err or 'backup_cleanup_failed'
    return 'rolled_back', None


# ---------------------------------------------------------------------------
# Commit / rollback decision engine (PLAN_013 §3.4 & §3.5)
# ---------------------------------------------------------------------------

def _build_summary_doc(
    tx: dict,
    *,
    overall_status: str,
    disk_outcome: str,
    desktop: dict,
    cli: dict,
    error_code: str | None,
    backup_created: bool = True,
) -> dict:
    return {
        'version': 1,
        'result_id': tx['result_id'],
        'target': tx['target'],
        'overall_status': overall_status,
        'disk_outcome': disk_outcome,
        'desktop': desktop,
        'cli': cli,
        'error_code': error_code,
        'backup_created': backup_created,
        'rolled_back': (disk_outcome == 'rolled_back'),
        'started_at': tx['started_at'],
        'finished_at': now_iso(),
    }


def _default_failed_components(target: str, parsed: dict | None) -> tuple[dict, dict]:
    if parsed is not None:
        d = {
            'status': parsed['desktop_status'],
            'before': parsed['desktop_before'],
            'after': parsed['desktop_after'],
        }
        c = {
            'status': parsed['cli_status'],
            'before': parsed['cli_before'],
            'after': parsed['cli_after'],
        }
        return d, c
    d = {'status': 'skipped' if target == 'cli' else 'failed', 'before': None, 'after': None}
    c = {'status': 'skipped' if target == 'desktop' else 'failed', 'before': None, 'after': None}
    return d, c


def evaluate_commit_decision(
    *,
    target: str,
    parsed_result: dict | None,
    child_exit_code: int | None,
    clean_shutdown_confirmed: bool,
    serial_drain_completed: bool,
    force_stop: bool,
    upgrade_timeout: bool,
    boot_timeout: bool,
    shutdown_timeout: bool,
    backend_error: str | None,
    serial_error: str | None,
) -> tuple[str, str, str | None]:
    """Return (decision, overall_status, error_code) where decision is 'commit' or 'rollback'.

    Strictly enforces the unified commit_allowed predicate and priority rules P1..P4.
    """
    any_timeout = bool(upgrade_timeout or boot_timeout or shutdown_timeout)
    valid_unique = parsed_result is not None and serial_error is None
    semantically_consistent = valid_unique and _validate_guest_result_semantics(target, parsed_result)
    expected_health = 'not_applicable' if target == 'cli' else 'ok'
    required_health_passed = bool(
        semantically_consistent and parsed_result is not None and parsed_result['health_status'] == expected_health
    )

    commit_allowed = (
        valid_unique
        and semantically_consistent
        and required_health_passed
        and child_exit_code == 0
        and bool(clean_shutdown_confirmed)
        and bool(serial_drain_completed)
        and not force_stop
        and not any_timeout
        and not backend_error
        and not serial_error
    )

    if not commit_allowed:
        if force_stop:
            err = 'upgrade_interrupted'
        elif shutdown_timeout:
            err = 'shutdown_timeout'
        elif upgrade_timeout or boot_timeout:
            err = 'upgrade_timeout'
        elif serial_error:
            err = serial_error
        elif parsed_result is not None and parsed_result.get('health_status') == 'broken':
            err = 'dpkg_broken'
        elif parsed_result is not None and parsed_result.get('error_code'):
            err = parsed_result['error_code']
        else:
            err = 'upgrade_interrupted'
        return 'rollback', 'failed', err

    assert parsed_result is not None
    overall = parsed_result['overall']
    if overall in ('ok', 'already_latest'):
        return 'commit', overall, None
    if (
        target == 'all'
        and overall == 'partial'
        and parsed_result['desktop_status'] in ('updated', 'already_latest')
        and parsed_result['cli_status'] == 'failed'
        and parsed_result['health_status'] == 'ok'
        and parsed_result['error_code'] == 'cli_upgrade_failed'
    ):
        return 'commit', 'partial', 'cli_upgrade_failed'
    return 'rollback', 'failed', parsed_result.get('error_code') or 'desktop_upgrade_failed'


def finalize_upgrade_transaction(
    *,
    vdir: Path,
    tx: dict,
    disk_path: Path,
    child_exited: bool,
    parsed_result: dict | None,
    child_exit_code: int | None,
    clean_shutdown_confirmed: bool,
    serial_drain_completed: bool,
    force_stop: bool,
    upgrade_timeout: bool,
    boot_timeout: bool,
    shutdown_timeout: bool,
    backend_error: str | None,
    serial_error: str | None,
    qemu_img_bin: Path | None = None,
    verify_backing_chain_fn: Callable[[], object] | None = None,
    is_windows: bool | None = None,
) -> tuple[dict, bool]:
    """Commit or roll back an upgrade transaction after VM exit.

    Returns (summary_doc, tx_fully_cleared).
    NEVER mutates disk if child_exited is False (INV-C).
    """
    use_win = pcompat.IS_WINDOWS if is_windows is None else bool(is_windows)
    target = tx['target']

    if not child_exited:
        d_comp, c_comp = _default_failed_components(target, parsed_result)
        summary = _build_summary_doc(
            tx,
            overall_status='failed',
            disk_outcome='recovery_required',
            desktop=d_comp,
            cli=c_comp,
            error_code='recovery_required',
        )
        tx_rec = dict(tx)
        tx_rec['state'] = 'recovery_required'
        tx_rec['recovery_from_state'] = tx.get('state', 'guest_running')
        tx_rec['outcome_decision'] = 'rollback'
        tx_rec['pending_summary'] = summary
        tx_rec['last_error'] = 'recovery_required'
        tx_rec['updated_at'] = now_iso()
        write_transaction(vdir, tx_rec)
        try:
            write_last_summary(vdir, summary)
        except Exception:
            pass
        return summary, False

    decision, overall_status, err_code = evaluate_commit_decision(
        target=target,
        parsed_result=parsed_result,
        child_exit_code=child_exit_code,
        clean_shutdown_confirmed=clean_shutdown_confirmed,
        serial_drain_completed=serial_drain_completed,
        force_stop=force_stop,
        upgrade_timeout=upgrade_timeout,
        boot_timeout=boot_timeout,
        shutdown_timeout=shutdown_timeout,
        backend_error=backend_error,
        serial_error=serial_error,
    )
    d_comp, c_comp = _default_failed_components(target, parsed_result)

    if decision == 'commit':
        summary = _build_summary_doc(
            tx,
            overall_status=overall_status,
            disk_outcome='committed',
            desktop=d_comp,
            cli=c_comp,
            error_code=err_code,
        )
        tx_commit = dict(tx)
        tx_commit['state'] = 'commit_pending'
        tx_commit['outcome_decision'] = 'commit'
        tx_commit['pending_summary'] = summary
        tx_commit['last_error'] = None
        tx_commit['updated_at'] = now_iso()
        write_transaction(vdir, tx_commit)

        ok_clean, clean_err = _cleanup_backup_for_commit(
            vdir,
            tx_commit,
            disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=use_win,
        )
        if not ok_clean:
            tx_pend = dict(tx_commit)
            tx_pend['state'] = 'recovery_required' if clean_err == 'recovery_required' else 'cleanup_pending'
            tx_pend['recovery_from_state'] = 'commit_pending'
            tx_pend['last_error'] = clean_err or 'backup_cleanup_failed'
            tx_pend['updated_at'] = now_iso()
            write_transaction(vdir, tx_pend)
            return summary, False

        try:
            write_last_summary(vdir, summary)
        except Exception:
            tx_pend = dict(tx_commit)
            tx_pend['state'] = 'cleanup_pending'
            tx_pend['last_error'] = 'backup_cleanup_failed'
            tx_pend['updated_at'] = now_iso()
            write_transaction(vdir, tx_pend)
            return summary, False

        delete_transaction(vdir)
        return summary, True

    # Rollback path
    summary_rb = _build_summary_doc(
        tx,
        overall_status='failed',
        disk_outcome='rolled_back',
        desktop=d_comp,
        cli=c_comp,
        error_code=err_code or 'upgrade_interrupted',
    )
    tx_rb = dict(tx)
    tx_rb['state'] = 'rollback_pending'
    tx_rb['outcome_decision'] = 'rollback'
    tx_rb['pending_summary'] = summary_rb
    tx_rb['last_error'] = err_code or 'upgrade_interrupted'
    tx_rb['updated_at'] = now_iso()
    write_transaction(vdir, tx_rb)

    rb_outcome, rb_err = _execute_disk_rollback(
        vdir,
        tx_rb,
        disk_path,
        qemu_img_bin=qemu_img_bin,
        verify_backing_chain_fn=verify_backing_chain_fn,
        is_windows=use_win,
    )
    if rb_outcome == 'rolled_back':
        try:
            write_last_summary(vdir, summary_rb)
        except Exception:
            tx_pend = dict(tx_rb)
            tx_pend['state'] = 'cleanup_pending'
            tx_pend['outcome_decision'] = 'rollback'
            tx_pend['last_error'] = 'backup_cleanup_failed'
            tx_pend['updated_at'] = now_iso()
            write_transaction(vdir, tx_pend)
            return summary_rb, False
        delete_transaction(vdir)
        return summary_rb, True

    if rb_outcome == 'cleanup_pending':
        tx_pend = dict(tx_rb)
        tx_pend['state'] = 'cleanup_pending'
        tx_pend['outcome_decision'] = 'rollback'
        tx_pend['last_error'] = rb_err or 'backup_cleanup_failed'
        tx_pend['updated_at'] = now_iso()
        write_transaction(vdir, tx_pend)
        return summary_rb, False

    # Rollback failed -> preserve recovery point and lock into recovery_required!
    summary_fail = _build_summary_doc(
        tx,
        overall_status='failed',
        disk_outcome='rollback_failed',
        desktop=d_comp,
        cli=c_comp,
        error_code='rollback_failed',
    )
    tx_rec = dict(tx_rb)
    tx_rec['state'] = 'recovery_required'
    tx_rec['recovery_from_state'] = 'rollback_pending'
    tx_rec['pending_summary'] = summary_fail
    tx_rec['last_error'] = 'rollback_failed'
    tx_rec['updated_at'] = now_iso()
    write_transaction(vdir, tx_rec)
    try:
        write_last_summary(vdir, summary_fail)
    except Exception:
        pass
    return summary_fail, False


def recover_transaction(
    *,
    vdir: Path,
    disk_path: Path,
    qemu_img_bin: Path | None = None,
    verify_backing_chain_fn: Callable[[], object] | None = None,
    is_windows: bool | None = None,
) -> dict:
    """Idempotently recover an unresolved upgrade transaction under control.lock + run.lock."""
    use_win = pcompat.IS_WINDOWS if is_windows is None else bool(is_windows)
    exists, tx, corrupt = inspect_transaction(vdir)
    if not exists:
        raise UpgradeTxError('wrong_state', '当前虚拟机没有待恢复的升级事务', 409)
    if corrupt or tx is None:
        raise UpgradeTxError(
            'recovery_required',
            '升级事务记录文件已损坏，无法自动验证恢复点归属；已保留原盘与备份以防误删',
            409,
        )

    eff_state = tx['state']
    if eff_state == 'recovery_required':
        eff_state = tx.get('recovery_from_state') or 'rollback_pending'
    decision = tx.get('outcome_decision')

    # Case 1: preparing_backup interrupted before backup verification completed.
    if eff_state == 'preparing_backup':
        if not use_win:
            backup_path = vdir / tx['backup_id']
            try:
                dst = os.lstat(disk_path)
            except OSError as exc:
                raise UpgradeTxError('recovery_required', '无法核验原盘身份，已拒绝自动清理', 409) from exc
            if tx.get('orig_disk_inode') is not None and int(dst.st_ino) != tx['orig_disk_inode']:
                raise UpgradeTxError('recovery_required', '原盘身份与事务记录不匹配，已保留现场', 409)
            if os.path.lexists(backup_path):
                if pcompat.is_reparse_or_symlink(backup_path):
                    raise UpgradeTxError('recovery_required', '备份路径为符号链接，已拒绝清理', 409)
                backup_path.unlink()
                pcompat.sync_directory(vdir)
            delete_transaction(vdir)
            return {'ok': True, 'mode': 'cleanup_preparing', 'message': '已安全清理未完成的升级备份'}

        # Windows preparing_backup: NEVER auto-delete same-named snapshot if snapshot_id is None!
        if qemu_img_bin is None:
            raise UpgradeTxError('recovery_required', '缺少 qemu-img，无法核验快照状态', 409)
        if tx.get('orig_disk_file_id') is not None:
            try:
                if pcompat.get_windows_file_id(disk_path) != tx['orig_disk_file_id']:
                    raise UpgradeTxError('recovery_required', '原盘身份与事务记录不匹配，已保留现场', 409)
            except (OSError, ValueError) as exc:
                raise UpgradeTxError('recovery_required', '无法读取原盘身份，已保留现场', 409) from exc
        if verify_backing_chain_fn is not None:
            verify_backing_chain_fn()
        snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path)
        same_name = [s for s in snaps if s['name'] == tx['backup_id']]
        if not same_name:
            delete_transaction(vdir)
            return {'ok': True, 'mode': 'cleanup_preparing', 'message': '已确认无残留快照并清除中断事务'}
        if not tx.get('snapshot_id'):
            raise UpgradeTxError(
                'recovery_required',
                '镜像中存在未记录可信 ID 的同名快照，为防误删已保持锁定，请人工核查后处理',
                409,
            )
        ok_del, _ = _cleanup_backup_for_commit(
            vdir,
            tx,
            disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=True,
        )
        if not ok_del:
            raise UpgradeTxError('recovery_required', '无法安全清理残留快照，已保持锁定', 409)
        delete_transaction(vdir)
        return {'ok': True, 'mode': 'cleanup_preparing', 'message': '已清理已核验的未完成快照'}

    # Case 2: commit_pending or cleanup_pending(commit) -> ONLY finish cleanup & summary, NEVER rollback!
    if eff_state == 'commit_pending' or (eff_state == 'cleanup_pending' and decision == 'commit'):
        ok_clean, clean_err = _cleanup_backup_for_commit(
            vdir,
            tx,
            disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=use_win,
        )
        if not ok_clean:
            raise UpgradeTxError(
                clean_err or 'backup_cleanup_failed',
                '临时备份清理失败，已保留已提交的新版磁盘，请稍后重试清理',
                409,
            )
        summary = tx.get('pending_summary')
        if summary is not None:
            write_last_summary(vdir, summary)
        delete_transaction(vdir)
        return {'ok': True, 'mode': 'cleanup_commit', 'message': '已清理升级临时备份，现在可以正常启动虚拟机'}

    # Case 3: cleanup_pending(rollback) -> disk already rolled back, only clean snapshot & write summary!
    if eff_state == 'cleanup_pending' and decision == 'rollback':
        ok_clean, clean_err = _cleanup_backup_for_commit(
            vdir,
            tx,
            disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=use_win,
        )
        if not ok_clean:
            raise UpgradeTxError(
                clean_err or 'backup_cleanup_failed',
                '残留回滚快照清理失败，磁盘已处于恢复状态，请稍后重试清理',
                409,
            )
        summary = tx.get('pending_summary')
        if summary is not None:
            write_last_summary(vdir, summary)
        delete_transaction(vdir)
        return {'ok': True, 'mode': 'cleanup_rollback', 'message': '已清理残留备份，虚拟机已恢复至升级前状态'}

    # Case 4: backup_verified / guest_running / rollback_pending -> execute idempotent disk rollback!
    d_comp, c_comp = _default_failed_components(tx['target'], None)
    summary_rb = tx.get('pending_summary')
    if summary_rb is None or summary_rb.get('disk_outcome') != 'rolled_back':
        summary_rb = _build_summary_doc(
            tx,
            overall_status='failed',
            disk_outcome='rolled_back',
            desktop=d_comp,
            cli=c_comp,
            error_code=tx.get('last_error') or 'upgrade_interrupted',
        )
    tx_rb = dict(tx)
    tx_rb['state'] = 'rollback_pending'
    tx_rb['outcome_decision'] = 'rollback'
    tx_rb['pending_summary'] = summary_rb
    tx_rb['updated_at'] = now_iso()
    write_transaction(vdir, tx_rb)

    rb_outcome, rb_err = _execute_disk_rollback(
        vdir,
        tx_rb,
        disk_path,
        qemu_img_bin=qemu_img_bin,
        verify_backing_chain_fn=verify_backing_chain_fn,
        is_windows=use_win,
    )
    if rb_outcome == 'rolled_back':
        write_last_summary(vdir, summary_rb)
        delete_transaction(vdir)
        return {'ok': True, 'mode': 'rolled_back', 'message': '已成功将虚拟机磁盘恢复至升级前状态'}
    if rb_outcome == 'cleanup_pending':
        tx_pend = dict(tx_rb)
        tx_pend['state'] = 'cleanup_pending'
        tx_pend['outcome_decision'] = 'rollback'
        tx_pend['last_error'] = rb_err or 'backup_cleanup_failed'
        tx_pend['updated_at'] = now_iso()
        write_transaction(vdir, tx_pend)
        raise UpgradeTxError(
            'backup_cleanup_failed',
            '磁盘已恢复至升级前状态，但残留快照清理失败，请点击「清理残留备份」重试',
            409,
        )

    tx_rec = dict(tx_rb)
    tx_rec['state'] = 'recovery_required'
    tx_rec['recovery_from_state'] = 'rollback_pending'
    tx_rec['last_error'] = 'rollback_failed'
    tx_rec['updated_at'] = now_iso()
    write_transaction(vdir, tx_rec)
    raise UpgradeTxError(
        'rollback_failed',
        '自动回滚磁盘失败或备份身份不匹配，已保留原始恢复点并锁定启动',
        409,
    )
