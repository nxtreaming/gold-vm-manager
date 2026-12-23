"""Transactional backup, rollback, recovery, summary validation, and serial parsing for
in-place Debian Claude upgrades (PLAN_013 v1.5 + Code Review Round 1 hardening).

All disk mutations occur strictly under the VM's exclusive `run.lock` while no VM or
`qemu-img` / `cp -c` child process is alive. Transaction state
(`claude-upgrade-transaction.json`) is completely separate from runtime `status.json`
and historical `last-claude-upgrade.json`.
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

import platform_compat as pcompat

TX_FILENAME = 'claude-upgrade-transaction.json'
SUMMARY_FILENAME = 'last-claude-upgrade.json'
DISK_TOOL_FILENAME = 'disk-tool.json'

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
VALID_RECOVERY_FROM_STATES = (
    'preparing_backup',
    'backup_verified',
    'guest_running',
    'commit_pending',
    'rollback_pending',
    'cleanup_pending',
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


def _lstat_or_none(path: Path) -> os.stat_result | None:
    """Return os.lstat(path), returning None ONLY on FileNotFoundError (CR-M08 fail-closed)."""
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _expected_backup_id(tx_id: str, backup_kind: str) -> str:
    return f'gvm-upg-{tx_id}' if backup_kind == 'qcow2_internal' else f'disk.raw.upgrade-{tx_id}'


def _read_bounded_private_json(path: Path, *, max_bytes: int) -> tuple[object | None, bool]:
    """Read a bounded regular non-symlink JSON file. Returns (doc, corrupt_or_unsafe).

    Returns (None, False) ONLY if the file definitively does not exist (FileNotFoundError).
    Returns (None, True) on symlink/reparse, permission/stat error, oversized, or invalid JSON.
    """
    path = Path(path)
    try:
        if pcompat.is_reparse_or_symlink(path):
            return None, True
        st_pre = _lstat_or_none(path)
    except OSError:
        return None, True
    if st_pre is None:
        return None, False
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
    """Strictly validate last-claude-upgrade.json per PLAN_013 §5.3 + CR-L01 cross-field rules."""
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

    # Cross-field target vs skipped rules (CR-L01: targeted component can NEVER be skipped).
    d_st, c_st = desktop['status'], cli['status']
    if target == 'desktop' and (c_st != 'skipped' or d_st == 'skipped'):
        return None
    if target == 'cli' and (d_st != 'skipped' or c_st == 'skipped'):
        return None
    if target == 'all' and d_st == 'skipped' and c_st == 'skipped':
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


def _is_valid_windows_file_id(fid: object) -> bool:
    return (
        type(fid) is list
        and len(fid) == 3
        and all(_is_strict_int(x) and x >= 0 for x in fid)
        and (fid[1] > 0 or fid[2] > 0)
    )


def validate_transaction(
    doc: object,
    *,
    expected_vm_id: str | None = None,
    expected_disk_name: str | None = None,
    expected_disk_format: str | None = None,
    expected_backup_kind: str | None = None,
    expected_backing_generation: str | None = None,
    check_backing_generation: bool = False,
) -> dict | None:
    """Validate claude-upgrade-transaction.json with full cross-field invariants (CR-H04)."""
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
    if orig_inode is not None and (not _is_strict_int(orig_inode) or orig_inode <= 0):
        return None
    orig_file_id = doc.get('orig_disk_file_id')
    if orig_file_id is not None and not _is_valid_windows_file_id(orig_file_id):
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
    # Deterministic backup_id binding to tx_id + backup_kind (CR-H04).
    if backup_id != _expected_backup_id(tx_id, backup_kind):
        return None

    # Platform / strategy / disk identity cross-checks (CR-H04).
    if backup_kind == 'apfs_cow':
        if disk_format != 'raw' or disk_path_name != 'disk.raw':
            return None
        if orig_inode is None or orig_file_id is not None:
            return None
        if doc.get('snapshot_id') is not None:
            return None
    else:  # qcow2_internal
        if disk_format != 'qcow2' or disk_path_name != 'disk.qcow2':
            return None
        if orig_file_id is None or orig_inode is not None:
            return None
        if doc.get('backup_inode') is not None:
            return None

    backup_inode = doc.get('backup_inode')
    if backup_inode is not None and (not _is_strict_int(backup_inode) or backup_inode <= 0):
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
    if state == 'recovery_required':
        if type(recovery_from) is not str or recovery_from not in VALID_RECOVERY_FROM_STATES:
            return None
    else:
        if recovery_from is not None:
            return None

    pending_summary = doc.get('pending_summary')
    if pending_summary is not None:
        pending_summary = validate_summary(pending_summary)
        if pending_summary is None:
            return None
        if (
            pending_summary['result_id'] != result_id
            or pending_summary['target'] != target
            or pending_summary['started_at'] != doc.get('started_at')
        ):
            return None

    dt_started = _parse_iso_utc(doc.get('started_at'))
    dt_updated = _parse_iso_utc(doc.get('updated_at'))
    if dt_started is None or dt_updated is None or dt_started > dt_updated:
        return None
    last_error = doc.get('last_error')
    if last_error is not None and (type(last_error) is not str or last_error not in VALID_ERROR_CODES):
        return None

    # State-machine cross-field matrix (CR-H04).
    eff_state = recovery_from if state == 'recovery_required' else state
    has_backup_identity = (
        (backup_inode is not None and backup_inode != orig_inode)
        if backup_kind == 'apfs_cow'
        else (snapshot_id is not None)
    )

    if eff_state == 'preparing_backup':
        if outcome_decision is not None or pending_summary is not None:
            return None
    elif eff_state in ('backup_verified', 'guest_running'):
        if not has_backup_identity:
            return None
        if state != 'recovery_required':
            if outcome_decision is not None or pending_summary is not None:
                return None
        else:
            if outcome_decision not in (None, 'rollback'):
                return None
            if pending_summary is not None and pending_summary['disk_outcome'] not in ('recovery_required', 'rollback_failed'):
                return None
    elif eff_state == 'commit_pending':
        if not has_backup_identity:
            return None
        if outcome_decision != 'commit':
            return None
        if pending_summary is None or pending_summary['disk_outcome'] != 'committed':
            return None
    elif eff_state == 'rollback_pending':
        if not has_backup_identity:
            return None
        if outcome_decision != 'rollback':
            return None
        if pending_summary is None or pending_summary['disk_outcome'] not in ('rolled_back', 'rollback_failed', 'recovery_required'):
            return None
    elif eff_state == 'cleanup_pending':
        if not has_backup_identity:
            return None
        if outcome_decision not in ('commit', 'rollback'):
            return None
        expected_disk_outcome = 'committed' if outcome_decision == 'commit' else 'rolled_back'
        if pending_summary is None or pending_summary['disk_outcome'] != expected_disk_outcome:
            return None
    else:
        return None

    # Optional runtime VM / disk / platform binding checks (CR-H04).
    if expected_vm_id is not None and vm_id != expected_vm_id:
        return None
    if expected_disk_name is not None and disk_path_name != expected_disk_name:
        return None
    if expected_disk_format is not None and disk_format != expected_disk_format:
        return None
    if expected_backup_kind is not None and backup_kind != expected_backup_kind:
        return None
    if check_backing_generation and backing_gen != expected_backing_generation:
        return None

    validated = dict(doc)
    validated['pending_summary'] = pending_summary
    return validated


def tx_path(vdir: Path) -> Path:
    return Path(vdir) / TX_FILENAME


def summary_path(vdir: Path) -> Path:
    return Path(vdir) / SUMMARY_FILENAME


def disk_tool_path(vdir: Path) -> Path:
    return Path(vdir) / DISK_TOOL_FILENAME


def inspect_transaction(
    vdir: Path,
    *,
    expected_vm_id: str | None = None,
    expected_disk_name: str | None = None,
    expected_disk_format: str | None = None,
    expected_backup_kind: str | None = None,
    expected_backing_generation: str | None = None,
    check_backing_generation: bool = False,
) -> tuple[bool, dict | None, bool]:
    """Return (exists, validated_tx, corrupt). Fail-closed on any stat/permission/schema error (CR-M08)."""
    path = tx_path(vdir)
    try:
        if pcompat.is_reparse_or_symlink(path):
            return True, None, True
        st = _lstat_or_none(path)
    except OSError:
        return True, None, True
    if st is None:
        return False, None, False
    raw, bad = _read_bounded_private_json(path, max_bytes=MAX_TX_BYTES)
    if bad or raw is None:
        return True, None, True
    tx = validate_transaction(
        raw,
        expected_vm_id=expected_vm_id,
        expected_disk_name=expected_disk_name,
        expected_disk_format=expected_disk_format,
        expected_backup_kind=expected_backup_kind,
        expected_backing_generation=expected_backing_generation,
        check_backing_generation=check_backing_generation,
    )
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


def effective_tx_state(tx: dict) -> tuple[str, str | None]:
    """Unified effective state calculation shared by recovery mode derivation and executor (CR-M03)."""
    state = str(tx.get('state') or '')
    if state == 'recovery_required':
        eff = str(tx.get('recovery_from_state') or '')
    else:
        eff = state
    decision = tx.get('outcome_decision')
    return eff, (str(decision) if isinstance(decision, str) else None)


def recovery_mode_for_tx(tx: dict | None, corrupt: bool) -> str:
    """Derive UI recovery mode from validated transaction state & outcome_decision (CR-M03)."""
    if corrupt or tx is None:
        return 'manual_inspection'
    eff_state, decision = effective_tx_state(tx)
    state = tx.get('state')
    if eff_state == 'commit_pending' or (eff_state == 'cleanup_pending' and decision == 'commit'):
        if state == 'recovery_required' and tx.get('last_error') == 'recovery_required':
            return 'manual_inspection_commit'
        return 'cleanup_commit'
    if eff_state == 'cleanup_pending' and decision == 'rollback':
        return 'cleanup_rollback'
    if (
        eff_state == 'preparing_backup'
        and tx.get('backup_kind') == 'qcow2_internal'
        and not tx.get('snapshot_id')
        and state == 'recovery_required'
    ):
        return 'manual_inspection'
    return 'rollback_or_recover'


# ---------------------------------------------------------------------------
# Bounded streaming serial parser (PLAN_013 §2.5, closing P0-03, P1-04 & CR-H02)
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
        if c_st != 'skipped' or d_st == 'skipped':
            return False
        if health not in ('ok', 'dirty_preexisting', 'broken'):
            return False
    elif target == 'cli':
        if d_st != 'skipped' or c_st == 'skipped':
            return False
        if health != 'not_applicable':
            return False
    else:  # 'all'
        if d_st == 'skipped' and c_st == 'skipped':
            return False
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
        expected_file_id: dict | None = None,
    ) -> None:
        if target not in VALID_TARGETS:
            raise ValueError(f'Unsupported upgrade target: {target!r}')
        self.upgrade_nonce = upgrade_nonce
        self.target = target
        self.is_windows = pcompat.IS_WINDOWS if is_windows is None else bool(is_windows)
        self.expected_file_id: dict | None = dict(expected_file_id) if isinstance(expected_file_id, dict) else None
        self.offset: int = 0
        self.dev: int | None = None
        self.inode: int | None = None
        self.win_file_id: list[int] | None = (
            list(expected_file_id['file_id'])
            if isinstance(expected_file_id, dict) and expected_file_id.get('file_id')
            else None
        )
        self.residual: bytearray = bytearray()
        self.discarding_overlong: bool = False
        self.current_phase: str | None = None
        self._phase_index: int = -1
        self.saw_any_protocol_line: bool = False
        self.secrets_consumed: bool = False
        self.result: dict | None = None
        self.protocol_error: str | None = None
        self.truncated: bool = False
        self.drain_finished: bool = False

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
            if raw_line.startswith((b'GVM_UPGRADE_PHASE|', b'GVM_UPGRADE_RESULT|', b'GVM_SECRETS_CONSUMED|')):
                self._set_error('serial_protocol_error')
            return

        if not self.is_windows and MACOS_CAP_NOTICE in text:
            self._set_error('serial_truncated')
            return

        if text.startswith('GVM_SECRETS_CONSUMED|'):
            if not _is_clean_ascii_line(text):
                return
            parts = text.split('|')
            if len(parts) == 2 and parts[1] == self.upgrade_nonce:
                self.secrets_consumed = True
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

    def _verify_fd_identity_and_size(self, fd: int, serial_log: Path) -> int | None:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            self._set_error('serial_protocol_error')
            return None
        if st.st_nlink != 1:
            self._set_error('serial_protocol_error')
            return None
        if self.expected_file_id is not None and not self.is_windows:
            exp_dev = self.expected_file_id.get('dev')
            exp_ino = self.expected_file_id.get('ino')
            if exp_dev is not None and int(st.st_dev) != int(exp_dev):
                self._set_error('serial_protocol_error')
                return None
            if exp_ino is not None and int(st.st_ino) != int(exp_ino):
                self._set_error('serial_protocol_error')
                return None
        if self.inode is None:
            self.dev = int(st.st_dev)
            self.inode = int(st.st_ino)
        elif int(st.st_ino) != self.inode or (self.dev is not None and int(st.st_dev) != self.dev):
            self._set_error('serial_protocol_error')
            return None
        if self.is_windows and pcompat.IS_WINDOWS:
            try:
                cur_fid = pcompat.get_windows_file_id(serial_log)
            except (OSError, ValueError):
                self._set_error('serial_protocol_error')
                return None
            if self.win_file_id is None:
                self.win_file_id = list(cur_fid) if cur_fid else None
            elif cur_fid != self.win_file_id:
                self._set_error('serial_protocol_error')
                return None
        if st.st_size < self.offset:
            self._set_error('serial_truncated')
            return None
        if self.is_windows:
            if st.st_size > WINDOWS_SERIAL_CAP_BYTES:
                self._set_error('serial_truncated')
        else:
            if st.st_size >= MACOS_SERIAL_CAP_BYTES - MACOS_SERIAL_CAP_MARGIN:
                self._set_error('serial_truncated')
        return int(st.st_size)

    def poll_file(self, serial_log: Path) -> bool:
        """Incrementally read serial_log; return True if phase, result, or error changed."""
        prev_phase = self.current_phase
        prev_result = self.result
        prev_err = self.protocol_error
        try:
            flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0)
            fd = pcompat.open_nofollow(serial_log, flags)
        except FileNotFoundError:
            # If the serial log vanished AFTER we already observed it, veto commit (CR-H02).
            if self.inode is not None or self.offset > 0 or self.saw_any_protocol_line:
                self._set_error('serial_protocol_error')
                return self.protocol_error != prev_err
            return False
        except (OSError, ValueError):
            self._set_error('serial_protocol_error')
            return self.protocol_error != prev_err
        try:
            st_size = self._verify_fd_identity_and_size(fd, serial_log)
            if st_size is None:
                return self.protocol_error != prev_err
            if st_size > self.offset:
                os.lseek(fd, self.offset, os.SEEK_SET)
                remaining = st_size - self.offset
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

    def drain_to_eof(self, serial_log: Path) -> bool:
        """Deterministically drain serial_log all the way to EOF after child exit (CR-H02).

        Returns True ONLY when the file exists, preserves identity, fits under platform cap,
        is fully consumed to `offset == st_size`, and has no trailing incomplete protocol line.
        """
        cap_bytes = WINDOWS_SERIAL_CAP_BYTES if self.is_windows else MACOS_SERIAL_CAP_BYTES
        try:
            flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0)
            fd = pcompat.open_nofollow(serial_log, flags)
        except FileNotFoundError:
            self._set_error('serial_protocol_error')
            return False
        except (OSError, ValueError):
            self._set_error('serial_protocol_error')
            return False
        try:
            st_size = self._verify_fd_identity_and_size(fd, serial_log)
            if st_size is None:
                return False
            if self.truncated or st_size > cap_bytes:
                self._set_error('serial_truncated')
                return False
            os.lseek(fd, self.offset, os.SEEK_SET)
            while self.offset < st_size:
                to_read = min(65536, st_size - self.offset)
                chunk = os.read(fd, to_read)
                if not chunk:
                    # Unexpected EOF before st_size -> fail closed!
                    self._set_error('serial_truncated')
                    return False
                self.offset += len(chunk)
                self.feed_bytes(chunk)
            # Re-check file size after reaching EOF to ensure no concurrent growth or shrink.
            st_after = os.fstat(fd)
            if int(st_after.st_size) != self.offset or int(st_after.st_ino) != self.inode:
                self._set_error('serial_truncated')
                return False
        finally:
            os.close(fd)

        # Finalize any trailing non-newline fragment at EOF (CR-H02).
        if self.discarding_overlong:
            self.discarding_overlong = False
        if self.residual:
            tail = bytes(self.residual)
            self.residual.clear()
            if tail.startswith((b'GVM_UPGRADE_PHASE|', b'GVM_UPGRADE_RESULT|', b'GVM_SECRETS_CONSUMED|')):
                # Unterminated protocol line at EOF is a truncation/protocol error.
                self._set_error('serial_protocol_error')
            elif tail.startswith((b'GVM_UPGRADE', b'GVM_SECRETS')):
                self._set_error('serial_protocol_error')
            elif not self.is_windows and MACOS_CAP_NOTICE.encode('ascii') in tail:
                self._set_error('serial_truncated')

        if self.truncated or self.protocol_error is not None:
            return False
        self.drain_finished = True
        return True


# ---------------------------------------------------------------------------
# Subprocess helper with guaranteed termination, reaping & lease (INV-C / CR-M06)
# ---------------------------------------------------------------------------

def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pcompat.IS_WINDOWS:
        try:
            return pcompat.is_pid_alive(pid) != 'dead'
        except Exception:
            return True  # fail-closed
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True


def check_no_live_disk_tool(vdir: Path) -> None:
    """Verify no orphaned disk tool (cp -c / qemu-img) is still active for this VM (CR-M06)."""
    lease = disk_tool_path(vdir)
    try:
        st = _lstat_or_none(lease)
    except OSError as exc:
        raise UpgradeTxError('recovery_required', '无法检查磁盘工具运行状态，已锁定磁盘操作', 409) from exc
    if st is None:
        return
    raw, bad = _read_bounded_private_json(lease, max_bytes=8192)
    if bad or not isinstance(raw, dict):
        raise UpgradeTxError('recovery_required', '磁盘工具状态文件损坏，无法确认磁盘工具已退出', 409)
    pid = raw.get('pid')
    if not _is_strict_int(pid) or pid <= 0:
        raise UpgradeTxError('recovery_required', '磁盘工具状态记录异常，无法确认已退出', 409)
    if _pid_is_alive(pid):
        raise UpgradeTxError('recovery_required', '磁盘备份/快照工具进程仍在运行，已锁定磁盘操作', 409)
    try:
        lease.unlink(missing_ok=True)
        pcompat.flush_windows_directory(Path(vdir))
    except OSError:
        pass


def _run_tool_bounded(
    argv: list[str],
    *,
    timeout: float,
    error_code: str = 'backup_failed',
    vdir: Path | None = None,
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
    lease = disk_tool_path(vdir) if vdir is not None else None
    if lease is not None:
        try:
            pcompat.write_durable_json(lease, {
                'pid': int(proc.pid),
                'exe': Path(argv[0]).name if argv else '',
                'started_at': now_iso(),
            })
        except Exception:
            pass
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        res = subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
        if lease is not None and proc.poll() is not None:
            try:
                lease.unlink(missing_ok=True)
                pcompat.flush_windows_directory(Path(vdir))
            except OSError:
                pass
        return res
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.communicate(timeout=10.0)
        except Exception:
            pass
        if proc.poll() is None:
            raise UpgradeTxError('recovery_required', '磁盘工具进程超时且无法确认退出，已锁定磁盘操作', 500) from None
        if lease is not None:
            try:
                lease.unlink(missing_ok=True)
                pcompat.flush_windows_directory(Path(vdir))
            except OSError:
                pass
        raise UpgradeTxError(error_code, f'磁盘备份/快照工具执行超时（{int(timeout)}s）', 500) from None
    except BaseException:
        # CR-M06: ANY exception during communicate() MUST kill and reap child before propagating!
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.communicate(timeout=10.0)
            except Exception:
                pass
        if proc.poll() is None:
            raise UpgradeTxError('recovery_required', '磁盘工具异常中断且无法确认退出，已锁定磁盘操作', 500) from None
        if lease is not None:
            try:
                lease.unlink(missing_ok=True)
                pcompat.flush_windows_directory(Path(vdir))
            except OSError:
                pass
        raise


def _list_qcow2_snapshots(qemu_img_bin: Path, disk_path: Path, *, vdir: Path | None = None) -> list[dict]:
    """Return snapshots from `qemu-img info --output=json` strictly failing closed on malformed entries (CR-H06)."""
    res = _run_tool_bounded(
        [str(qemu_img_bin), 'info', '--output=json', str(disk_path)],
        timeout=30.0,
        error_code='backup_failed',
        vdir=vdir,
    )
    if res.returncode != 0:
        raise UpgradeTxError('recovery_required', '无法读取 qcow2 快照信息', 500)
    try:
        info = json.loads(res.stdout or 'null')
    except ValueError as exc:
        raise UpgradeTxError('recovery_required', 'qcow2 信息 JSON 解析失败', 500) from exc
    if not isinstance(info, dict) or info.get('format') != 'qcow2':
        raise UpgradeTxError('unsupported_disk_format', '目标镜像不是有效的 qcow2 格式', 409)
    if 'snapshots' not in info or info['snapshots'] is None:
        return []
    snaps = info['snapshots']
    if not isinstance(snaps, list):
        raise UpgradeTxError('recovery_required', 'qcow2 快照列表格式异常，已拒绝自动操作', 500)
    out: list[dict] = []
    for item in snaps:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get('name'), str)
            or not item['name']
            or not isinstance(item.get('id'), str)
            or not item['id']
        ):
            raise UpgradeTxError('recovery_required', 'qcow2 快照条目字段缺失或损坏，已拒绝自动操作', 500)
        out.append({'id': item['id'], 'name': item['name']})
    return out


def _check_qcow2_integrity(qemu_img_bin: Path, disk_path: Path, *, vdir: Path | None = None) -> bool:
    """Run read-only `qemu-img check --output=json` to confirm image integrity after failed snapshot creation."""
    try:
        res = _run_tool_bounded(
            [str(qemu_img_bin), 'check', '--output=json', str(disk_path)],
            timeout=BACKUP_TIMEOUT_SECONDS,
            error_code='recovery_required',
            vdir=vdir,
        )
    except UpgradeTxError:
        return False
    if res.returncode != 0:
        return False
    try:
        doc = json.loads(res.stdout or '{}')
    except ValueError:
        return False
    if not isinstance(doc, dict):
        return False
    if int(doc.get('corruptions', 0) or 0) != 0:
        return False
    return True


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


def _require_windows_chain_check(
    verify_backing_chain_fn: Callable[[], object] | None,
    *,
    expected_backing_generation: str | None = None,
) -> tuple[bool, str | None]:
    """Enforce mandatory Windows backing chain verification (CR-H05)."""
    if verify_backing_chain_fn is None:
        return False, 'backing_chain_verifier_missing'
    try:
        res = verify_backing_chain_fn()
    except Exception:
        return False, 'backing_chain_invalid'
    if (
        expected_backing_generation is not None
        and isinstance(res, str)
        and res
        and res != expected_backing_generation
    ):
        return False, 'backing_generation_mismatch'
    return True, None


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
    check_no_live_disk_tool(vdir)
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
        if disk_format != 'qcow2' or disk_path.name != 'disk.qcow2':
            raise UpgradeTxError('unsupported_disk_format', '当前 Windows 磁盘格式不是 qcow2，不支持安全快照原地升级', 409)
        if qemu_img_bin is None:
            raise UpgradeTxError('backup_failed', '缺少 qemu-img，无法创建升级前快照', 409)
        ok_chain, chain_err = _require_windows_chain_check(
            verify_backing_chain_fn,
            expected_backing_generation=backing_generation,
        )
        if not ok_chain:
            raise UpgradeTxError('backup_failed', f'Windows 磁盘 backing chain 校验未通过（{chain_err}）', 409)
        orig_file_id = pcompat.get_windows_file_id(disk_path)
        if not _is_valid_windows_file_id(orig_file_id):
            raise UpgradeTxError('backup_failed', '无法获取稳定的 Windows 磁盘 FileID', 500)
        orig_inode = None
    else:
        if disk_format != 'raw' or disk_path.name != 'disk.raw':
            raise UpgradeTxError('unsupported_disk_format', '当前磁盘格式不支持 APFS 写时复制备份', 409)
        orig_inode = int(disk_st.st_ino)
        if orig_inode <= 0:
            raise UpgradeTxError('backup_failed', '无法获取有效的磁盘 inode', 500)
        orig_file_id = None

    tx_id = secrets.token_hex(8)
    result_id = secrets.token_hex(6)
    backup_kind = 'qcow2_internal' if use_win else 'apfs_cow'
    backup_id = _expected_backup_id(tx_id, backup_kind)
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
        try:
            pre_bak = _lstat_or_none(backup_path)
        except OSError as exc:
            delete_transaction(vdir)
            raise UpgradeTxError('backup_failed', '无法检查备份目标路径状态', 500) from exc
        if pre_bak is not None or pcompat.is_reparse_or_symlink(backup_path):
            delete_transaction(vdir)
            raise UpgradeTxError('backup_failed', '升级备份目标路径已存在或异常', 500)
        try:
            res = _run_tool_bounded(
                ['/bin/cp', '-c', str(disk_path), str(backup_path)],
                timeout=BACKUP_TIMEOUT_SECONDS,
                error_code='backup_failed',
                vdir=vdir,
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
        except BaseException as exc:
            # CR-M06: If tool exit could NOT be confirmed (recovery_required), keep tx & backup locked!
            if isinstance(exc, UpgradeTxError) and exc.code == 'recovery_required':
                try:
                    tx['state'] = 'recovery_required'
                    tx['recovery_from_state'] = 'preparing_backup'
                    tx['last_error'] = 'recovery_required'
                    tx['updated_at'] = now_iso()
                    write_transaction(vdir, tx)
                except Exception:
                    pass
                raise
            # Otherwise tool is confirmed exited; verify disk intact before cleaning partial clone & tx.
            try:
                dst_now = _lstat_or_none(disk_path)
                bak_now = _lstat_or_none(backup_path)
                if (
                    dst_now is not None
                    and stat.S_ISREG(dst_now.st_mode)
                    and int(dst_now.st_ino) == orig_inode
                ):
                    if bak_now is not None and not pcompat.is_reparse_or_symlink(backup_path):
                        if stat.S_ISREG(bak_now.st_mode) and int(bak_now.st_ino) != orig_inode:
                            backup_path.unlink(missing_ok=True)
                            pcompat.sync_directory(vdir)
                    delete_transaction(vdir)
            except Exception:
                pass
            raise

    # Windows qcow2 internal snapshot path
    assert qemu_img_bin is not None
    try:
        existing_snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path, vdir=vdir)
    except UpgradeTxError:
        # Before snapshot creation has started, lock if image unreadable or malformed?
        # Keep safe: delete_transaction only if disk hasn't been touched yet.
        delete_transaction(vdir)
        raise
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
            vdir=vdir,
        )
        if res.returncode != 0:
            # CR-H06: Strictly re-enumerate snapshots, verify FileID, backing chain, and image integrity!
            try:
                after_snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path, vdir=vdir)
            except UpgradeTxError:
                tx['state'] = 'recovery_required'
                tx['recovery_from_state'] = 'preparing_backup'
                tx['last_error'] = 'recovery_required'
                tx['updated_at'] = now_iso()
                write_transaction(vdir, tx)
                raise UpgradeTxError('recovery_required', '创建快照失败且无法枚举镜像快照，已锁定等待恢复', 500) from None
            if any(s['name'] == backup_id for s in after_snaps):
                tx['state'] = 'recovery_required'
                tx['recovery_from_state'] = 'preparing_backup'
                tx['last_error'] = 'backup_failed'
                tx['updated_at'] = now_iso()
                write_transaction(vdir, tx)
                raise UpgradeTxError('recovery_required', '创建快照异常但镜像中残留未验证快照，已锁定等待恢复', 500)
            cur_fid = pcompat.get_windows_file_id(disk_path)
            ok_chain, _ = _require_windows_chain_check(
                verify_backing_chain_fn,
                expected_backing_generation=backing_generation,
            )
            ok_img = _check_qcow2_integrity(qemu_img_bin, disk_path, vdir=vdir)
            if cur_fid != orig_file_id or not ok_chain or not ok_img:
                tx['state'] = 'recovery_required'
                tx['recovery_from_state'] = 'preparing_backup'
                tx['last_error'] = 'recovery_required'
                tx['updated_at'] = now_iso()
                write_transaction(vdir, tx)
                raise UpgradeTxError('recovery_required', '创建快照失败后镜像完整性复核未通过，已保留事务等待恢复', 500)
            delete_transaction(vdir)
            raise UpgradeTxError('backup_failed', '创建 qcow2 升级前快照失败，已中止升级', 500)

        after_snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path, vdir=vdir)
        matched = [s for s in after_snaps if s['name'] == backup_id]
        if len(matched) != 1:
            tx['state'] = 'recovery_required'
            tx['recovery_from_state'] = 'preparing_backup'
            tx['last_error'] = 'backup_failed'
            tx['updated_at'] = now_iso()
            write_transaction(vdir, tx)
            raise UpgradeTxError('recovery_required', '创建快照后枚举校验失败，已保留事务等待恢复', 500)

        snap_id = matched[0]['id']
        if len([s for s in after_snaps if s['id'] == snap_id]) != 1:
            tx['state'] = 'recovery_required'
            tx['recovery_from_state'] = 'preparing_backup'
            tx['last_error'] = 'backup_failed'
            tx['updated_at'] = now_iso()
            write_transaction(vdir, tx)
            raise UpgradeTxError('recovery_required', '创建快照后 ID 唯一性校验失败，已保留事务等待恢复', 500)

        ok_chain, _ = _require_windows_chain_check(
            verify_backing_chain_fn,
            expected_backing_generation=backing_generation,
        )
        if not ok_chain:
            tx['state'] = 'recovery_required'
            tx['recovery_from_state'] = 'preparing_backup'
            tx['last_error'] = 'recovery_required'
            tx['updated_at'] = now_iso()
            write_transaction(vdir, tx)
            raise UpgradeTxError('recovery_required', '创建快照后 backing chain 校验未通过，已保留事务等待恢复', 500)

        tx['snapshot_id'] = snap_id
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
    *,
    vdir: Path | None = None,
) -> tuple[bool, str | None]:
    """Verify Windows disk FileID (mandatory), backing chain (mandatory), and unique name+id snapshot match."""
    expected_fid = tx.get('orig_disk_file_id')
    if not _is_valid_windows_file_id(expected_fid):
        return False, 'disk_identity_missing'
    try:
        cur_id = pcompat.get_windows_file_id(disk_path)
    except (OSError, ValueError):
        return False, 'disk_identity_unreadable'
    if cur_id != expected_fid:
        return False, 'disk_identity_mismatch'

    ok_chain, chain_err = _require_windows_chain_check(
        verify_backing_chain_fn,
        expected_backing_generation=tx.get('backing_generation'),
    )
    if not ok_chain:
        return False, chain_err or 'backing_chain_invalid'

    expected_snap_id = tx.get('snapshot_id')
    if not isinstance(expected_snap_id, str) or not expected_snap_id:
        return False, 'snapshot_id_missing'
    try:
        snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path, vdir=vdir)
    except UpgradeTxError:
        return False, 'snapshot_list_failed'

    # CR-H06: Require BOTH unique name AND unique id, and exact 1:1 identity!
    same_name = [s for s in snaps if s['name'] == tx['backup_id']]
    same_id = [s for s in snaps if s['id'] == expected_snap_id]
    if len(same_name) != 1 or len(same_id) != 1 or same_name[0] != same_id[0]:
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
        expected_bak_ino = tx.get('backup_inode')
        expected_orig_ino = tx.get('orig_disk_inode')
        if not _is_strict_int(expected_bak_ino) or expected_bak_ino <= 0:
            return False, 'recovery_required'
        if not _is_strict_int(expected_orig_ino) or expected_orig_ino <= 0:
            return False, 'recovery_required'
        try:
            dst = _lstat_or_none(disk_path)
        except OSError:
            return False, 'recovery_required'
        if dst is None or not stat.S_ISREG(dst.st_mode) or dst.st_nlink != 1 or int(dst.st_ino) != expected_orig_ino:
            return False, 'recovery_required'
        backup_path = vdir / tx['backup_id']
        try:
            if pcompat.is_reparse_or_symlink(backup_path):
                return False, 'recovery_required'
            bst = _lstat_or_none(backup_path)
        except OSError:
            return False, 'recovery_required'
        if bst is None:
            return True, None
        if not stat.S_ISREG(bst.st_mode) or bst.st_nlink != 1 or int(bst.st_ino) != expected_bak_ino:
            return False, 'recovery_required'
        try:
            backup_path.unlink()
            pcompat.sync_directory(vdir)
            return True, None
        except OSError:
            return False, 'backup_cleanup_failed'

    # Windows qcow2 internal snapshot cleanup (CR-H05 & CR-H06)
    if qemu_img_bin is None:
        return False, 'backup_cleanup_failed'
    expected_fid = tx.get('orig_disk_file_id')
    if not _is_valid_windows_file_id(expected_fid):
        return False, 'recovery_required'
    try:
        if pcompat.get_windows_file_id(disk_path) != expected_fid:
            return False, 'recovery_required'
    except (OSError, ValueError):
        return False, 'recovery_required'
    ok_chain, _ = _require_windows_chain_check(
        verify_backing_chain_fn,
        expected_backing_generation=tx.get('backing_generation'),
    )
    if not ok_chain:
        return False, 'recovery_required'
    try:
        snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path, vdir=vdir)
    except UpgradeTxError as exc:
        return False, exc.code
    same_name = [s for s in snaps if s['name'] == tx['backup_id']]
    if not same_name:
        # CR-H05: FileID + backing chain ALREADY verified above before allowing idempotent success!
        return True, None
    ok_id, _reason = _verify_windows_disk_and_snapshot(tx, disk_path, qemu_img_bin, verify_backing_chain_fn, vdir=vdir)
    if not ok_id:
        return False, 'recovery_required'
    try:
        res = _run_tool_bounded(
            [str(qemu_img_bin), 'snapshot', '-d', tx['backup_id'], str(disk_path)],
            timeout=BACKUP_TIMEOUT_SECONDS,
            error_code='backup_cleanup_failed',
            vdir=vdir,
        )
        if res.returncode != 0:
            return False, 'backup_cleanup_failed'
        # CR-H05: Re-verify snapshot is truly gone AND backing chain remains intact!
        after_snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path, vdir=vdir)
        if any(s['name'] == tx['backup_id'] for s in after_snaps):
            return False, 'backup_cleanup_failed'
        ok_chain_after, _ = _require_windows_chain_check(
            verify_backing_chain_fn,
            expected_backing_generation=tx.get('backing_generation'),
        )
        if not ok_chain_after:
            return False, 'recovery_required'
        return True, None
    except UpgradeTxError as exc:
        return False, exc.code


def _verify_and_cleanup_after_rollback(
    vdir: Path,
    tx: dict,
    disk_path: Path,
    *,
    qemu_img_bin: Path | None,
    verify_backing_chain_fn: Callable[[], object] | None,
    is_windows: bool,
) -> tuple[bool, str | None]:
    """Verify rolled-back disk identity and finish snapshot cleanup on cleanup_pending(rollback) (CR-M07)."""
    if not is_windows:
        expected_bak_ino = tx.get('backup_inode')
        expected_size = tx['disk_size_bytes']
        if not _is_strict_int(expected_bak_ino) or expected_bak_ino <= 0:
            return False, 'recovery_required'
        backup_path = vdir / tx['backup_id']
        try:
            if pcompat.is_reparse_or_symlink(backup_path) or pcompat.is_reparse_or_symlink(disk_path):
                return False, 'recovery_required'
            bak_st = _lstat_or_none(backup_path)
            dst = _lstat_or_none(disk_path)
        except OSError:
            return False, 'recovery_required'
        # After macOS os.replace(backup, disk.raw), backup path must be gone AND disk.raw must have backup_inode!
        if bak_st is not None or dst is None:
            return False, 'recovery_required'
        if (
            not stat.S_ISREG(dst.st_mode)
            or dst.st_nlink != 1
            or int(dst.st_ino) != expected_bak_ino
            or dst.st_size != expected_size
        ):
            return False, 'recovery_required'
        try:
            pcompat.sync_directory(vdir)
        except OSError:
            return False, 'backup_cleanup_failed'
        return True, None

    # Windows: disk already rolled back via `snapshot -a`; verify FileID + chain + delete snapshot + re-verify!
    return _cleanup_backup_for_commit(
        vdir,
        tx,
        disk_path,
        qemu_img_bin=qemu_img_bin,
        verify_backing_chain_fn=verify_backing_chain_fn,
        is_windows=True,
    )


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
        if not _is_strict_int(expected_bak_ino) or expected_bak_ino <= 0:
            return 'rollback_failed', 'rollback_failed'
        if not _is_strict_int(expected_orig_ino) or expected_orig_ino <= 0:
            return 'rollback_failed', 'rollback_failed'

        try:
            if pcompat.is_reparse_or_symlink(backup_path) or pcompat.is_reparse_or_symlink(disk_path):
                return 'rollback_failed', 'rollback_failed'
            bst = _lstat_or_none(backup_path)
            dst = _lstat_or_none(disk_path)
        except OSError:
            return 'rollback_failed', 'rollback_failed'

        if bst is not None:
            if dst is None:
                return 'rollback_failed', 'rollback_failed'
            if (
                not stat.S_ISREG(bst.st_mode)
                or bst.st_nlink != 1
                or int(bst.st_ino) != expected_bak_ino
                or bst.st_size != expected_size
                or not stat.S_ISREG(dst.st_mode)
                or dst.st_nlink != 1
                or int(dst.st_ino) != expected_orig_ino
            ):
                return 'rollback_failed', 'rollback_failed'
            try:
                os.replace(backup_path, disk_path)
                pcompat.sync_directory(vdir)
                return 'rolled_back', None
            except OSError:
                return 'rollback_failed', 'rollback_failed'

        # Backup missing: check macOS backup_inode idempotent replay proof (T-17)!
        if dst is None:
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
    ok_id, _reason = _verify_windows_disk_and_snapshot(tx, disk_path, qemu_img_bin, verify_backing_chain_fn, vdir=vdir)
    if not ok_id:
        return 'rollback_failed', 'rollback_failed'
    try:
        res = _run_tool_bounded(
            [str(qemu_img_bin), 'snapshot', '-a', tx['backup_id'], str(disk_path)],
            timeout=ROLLBACK_TIMEOUT_SECONDS,
            error_code='rollback_failed',
            vdir=vdir,
        )
        if res.returncode != 0:
            return 'rollback_failed', 'rollback_failed'
        ok_after, _ = _verify_windows_disk_and_snapshot(tx, disk_path, qemu_img_bin, verify_backing_chain_fn, vdir=vdir)
        if not ok_after:
            return 'rollback_failed', 'rollback_failed'
    except UpgradeTxError:
        return 'rollback_failed', 'rollback_failed'

    # Persist cleanup_pending BEFORE deleting snapshot (T-26).
    tx_clean = dict(tx)
    tx_clean['state'] = 'cleanup_pending'
    tx_clean['outcome_decision'] = 'rollback'
    tx_clean['recovery_from_state'] = None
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
# Commit / rollback decision engine (PLAN_013 §3.4 & §3.5 + CR-H01 / CR-H12)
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
        # CR-L01: Ensure targeted component is never 'skipped' in failure summaries.
        if target == 'desktop' and d['status'] == 'skipped':
            d['status'] = 'failed'
        if target == 'cli' and c['status'] == 'skipped':
            c['status'] = 'failed'
        if target == 'all' and d['status'] == 'skipped' and c['status'] == 'skipped':
            d['status'] = 'failed'
            c['status'] = 'failed'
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
    guest_timed_out = bool(parsed_result is not None and parsed_result.get('error_code') == 'upgrade_timeout')
    any_timeout = bool(upgrade_timeout or boot_timeout or shutdown_timeout or guest_timed_out)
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
        elif upgrade_timeout or boot_timeout or guest_timed_out:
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


def _complete_commit_after_persist(
    *,
    vdir: Path,
    tx_commit: dict,
    disk_path: Path,
    qemu_img_bin: Path | None,
    verify_backing_chain_fn: Callable[[], object] | None,
    is_windows: bool,
) -> tuple[dict, bool]:
    """Irreversible post-commit cleanup & summary write (CR-H01). Never rolls back!"""
    summary = tx_commit['pending_summary']
    assert summary is not None
    try:
        ok_clean, clean_err = _cleanup_backup_for_commit(
            vdir,
            tx_commit,
            disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=is_windows,
        )
    except Exception:
        ok_clean, clean_err = False, 'backup_cleanup_failed'

    if not ok_clean:
        tx_pend = dict(tx_commit)
        if clean_err == 'recovery_required':
            tx_pend['state'] = 'recovery_required'
            tx_pend['recovery_from_state'] = 'commit_pending'
            tx_pend['last_error'] = 'recovery_required'
        else:
            tx_pend['state'] = 'cleanup_pending'
            tx_pend['recovery_from_state'] = None
            tx_pend['last_error'] = clean_err or 'backup_cleanup_failed'
        tx_pend['outcome_decision'] = 'commit'
        tx_pend['updated_at'] = now_iso()
        try:
            write_transaction(vdir, tx_pend)
        except Exception:
            pass
        return summary, False

    try:
        write_last_summary(vdir, summary)
    except Exception:
        tx_pend = dict(tx_commit)
        tx_pend['state'] = 'cleanup_pending'
        tx_pend['recovery_from_state'] = None
        tx_pend['outcome_decision'] = 'commit'
        tx_pend['last_error'] = 'backup_cleanup_failed'
        tx_pend['updated_at'] = now_iso()
        try:
            write_transaction(vdir, tx_pend)
        except Exception:
            pass
        return summary, False

    try:
        delete_transaction(vdir)
    except Exception:
        tx_pend = dict(tx_commit)
        tx_pend['state'] = 'cleanup_pending'
        tx_pend['recovery_from_state'] = None
        tx_pend['outcome_decision'] = 'commit'
        tx_pend['last_error'] = 'backup_cleanup_failed'
        tx_pend['updated_at'] = now_iso()
        try:
            write_transaction(vdir, tx_pend)
        except Exception:
            pass
        return summary, False
    return summary, True


def _complete_rollback_after_persist(
    *,
    vdir: Path,
    tx_rb: dict,
    disk_path: Path,
    qemu_img_bin: Path | None,
    verify_backing_chain_fn: Callable[[], object] | None,
    is_windows: bool,
    on_phase_change: Callable[[str], None] | None = None,
) -> tuple[dict, bool]:
    """Execute disk rollback after rollback_pending is persisted."""
    summary_rb = tx_rb['pending_summary']
    assert summary_rb is not None
    if on_phase_change is not None:
        try:
            on_phase_change('rolling_back')
        except Exception:
            pass
    rb_outcome, rb_err = _execute_disk_rollback(
        vdir,
        tx_rb,
        disk_path,
        qemu_img_bin=qemu_img_bin,
        verify_backing_chain_fn=verify_backing_chain_fn,
        is_windows=is_windows,
    )
    if rb_outcome == 'rolled_back':
        try:
            write_last_summary(vdir, summary_rb)
        except Exception:
            tx_pend = dict(tx_rb)
            tx_pend['state'] = 'cleanup_pending'
            tx_pend['recovery_from_state'] = None
            tx_pend['outcome_decision'] = 'rollback'
            tx_pend['last_error'] = 'backup_cleanup_failed'
            tx_pend['updated_at'] = now_iso()
            try:
                write_transaction(vdir, tx_pend)
            except Exception:
                pass
            return summary_rb, False
        try:
            delete_transaction(vdir)
        except Exception:
            tx_pend = dict(tx_rb)
            tx_pend['state'] = 'cleanup_pending'
            tx_pend['recovery_from_state'] = None
            tx_pend['outcome_decision'] = 'rollback'
            tx_pend['last_error'] = 'backup_cleanup_failed'
            tx_pend['updated_at'] = now_iso()
            try:
                write_transaction(vdir, tx_pend)
            except Exception:
                pass
            return summary_rb, False
        return summary_rb, True

    if rb_outcome == 'cleanup_pending':
        tx_pend = dict(tx_rb)
        tx_pend['state'] = 'cleanup_pending'
        tx_pend['recovery_from_state'] = None
        tx_pend['outcome_decision'] = 'rollback'
        tx_pend['last_error'] = rb_err or 'backup_cleanup_failed'
        tx_pend['updated_at'] = now_iso()
        try:
            write_transaction(vdir, tx_pend)
        except Exception:
            pass
        return summary_rb, False

    summary_fail = _build_summary_doc(
        tx_rb,
        overall_status='failed',
        disk_outcome='rollback_failed',
        desktop=summary_rb['desktop'],
        cli=summary_rb['cli'],
        error_code='rollback_failed',
    )
    tx_rec = dict(tx_rb)
    tx_rec['state'] = 'recovery_required'
    tx_rec['recovery_from_state'] = 'rollback_pending'
    tx_rec['outcome_decision'] = 'rollback'
    tx_rec['pending_summary'] = summary_fail
    tx_rec['last_error'] = 'rollback_failed'
    tx_rec['updated_at'] = now_iso()
    try:
        write_transaction(vdir, tx_rec)
    except Exception:
        pass
    try:
        write_last_summary(vdir, summary_fail)
    except Exception:
        pass
    return summary_fail, False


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
    on_phase_change: Callable[[str], None] | None = None,
) -> tuple[dict, bool]:
    """Commit or roll back an upgrade transaction after VM exit.

    Returns (summary_doc, tx_fully_cleared).
    - NEVER mutates disk if child_exited is False (INV-C).
    - CR-H01: Always re-reads on-disk transaction first; once `commit_pending` or
      `cleanup_pending(commit)` is persisted, NEVER overwrites it with `rollback_pending`!
    """
    use_win = pcompat.IS_WINDOWS if is_windows is None else bool(is_windows)
    expected_kind = 'qcow2_internal' if use_win else 'apfs_cow'
    exists, disk_tx, corrupt = inspect_transaction(
        vdir,
        expected_vm_id=tx.get('vm_id'),
        expected_disk_name=disk_path.name,
        expected_backup_kind=expected_kind,
    )
    if corrupt:
        raise UpgradeTxError('recovery_required', '升级事务记录损坏，已保留现场并禁止磁盘操作', 500)
    if not exists or disk_tx is None:
        # Transaction already completed & deleted cleanly; return last summary if available.
        last = read_last_summary(vdir)
        if last is not None:
            return last, True
        raise UpgradeTxError('recovery_required', '升级事务文件意外缺失，已保留现场', 500)

    # Use authoritative persisted tx state rather than potentially stale caller memory (CR-H01)!
    tx = disk_tx
    eff_state, eff_decision = effective_tx_state(tx)
    if eff_state == 'commit_pending' or (eff_state == 'cleanup_pending' and eff_decision == 'commit'):
        if tx['state'] == 'recovery_required':
            return tx['pending_summary'], False
        return _complete_commit_after_persist(
            vdir=vdir,
            tx_commit=tx,
            disk_path=disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=use_win,
        )
    if eff_state == 'cleanup_pending' and eff_decision == 'rollback':
        ok_clean, _ = _verify_and_cleanup_after_rollback(
            vdir,
            tx,
            disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=use_win,
        )
        summary = tx['pending_summary']
        if not ok_clean:
            return summary, False
        try:
            write_last_summary(vdir, summary)
            delete_transaction(vdir)
            return summary, True
        except Exception:
            return summary, False
    if eff_state == 'rollback_pending':
        if tx['state'] == 'recovery_required' or not child_exited:
            return tx['pending_summary'], False
        return _complete_rollback_after_persist(
            vdir=vdir,
            tx_rb=tx,
            disk_path=disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=use_win,
            on_phase_change=on_phase_change,
        )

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
        tx_rec['recovery_from_state'] = eff_state if eff_state in VALID_RECOVERY_FROM_STATES else 'guest_running'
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
        tx_commit['recovery_from_state'] = None
        tx_commit['outcome_decision'] = 'commit'
        tx_commit['pending_summary'] = summary
        tx_commit['last_error'] = None
        tx_commit['updated_at'] = now_iso()
        write_transaction(vdir, tx_commit)
        return _complete_commit_after_persist(
            vdir=vdir,
            tx_commit=tx_commit,
            disk_path=disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=use_win,
        )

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
    tx_rb['recovery_from_state'] = None
    tx_rb['outcome_decision'] = 'rollback'
    tx_rb['pending_summary'] = summary_rb
    tx_rb['last_error'] = err_code or 'upgrade_interrupted'
    tx_rb['updated_at'] = now_iso()
    write_transaction(vdir, tx_rb)
    return _complete_rollback_after_persist(
        vdir=vdir,
        tx_rb=tx_rb,
        disk_path=disk_path,
        qemu_img_bin=qemu_img_bin,
        verify_backing_chain_fn=verify_backing_chain_fn,
        is_windows=use_win,
        on_phase_change=on_phase_change,
    )


def finalize_after_exception(
    *,
    vdir: Path,
    vm_id: str,
    disk_path: Path,
    child_exited: bool,
    qemu_img_bin: Path | None = None,
    verify_backing_chain_fn: Callable[[], object] | None = None,
    is_windows: bool | None = None,
    on_phase_change: Callable[[str], None] | None = None,
) -> tuple[dict | None, bool]:
    """Safe exception-path finalizer (CR-H01).

    Re-reads on-disk transaction and NEVER reverses a persisted commit decision into rollback!
    """
    use_win = pcompat.IS_WINDOWS if is_windows is None else bool(is_windows)
    expected_kind = 'qcow2_internal' if use_win else 'apfs_cow'
    exists, disk_tx, corrupt = inspect_transaction(
        vdir,
        expected_vm_id=vm_id,
        expected_disk_name=disk_path.name,
        expected_backup_kind=expected_kind,
    )
    if not exists:
        return read_last_summary(vdir), True
    if corrupt or disk_tx is None:
        return None, False
    eff_state, eff_decision = effective_tx_state(disk_tx)
    if eff_state == 'preparing_backup':
        # Leave intact for explicit recovery / fail-closed verification.
        return None, False
    if eff_state == 'commit_pending' or (eff_state == 'cleanup_pending' and eff_decision == 'commit'):
        if disk_tx['state'] == 'recovery_required':
            return disk_tx.get('pending_summary'), False
        return _complete_commit_after_persist(
            vdir=vdir,
            tx_commit=disk_tx,
            disk_path=disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=use_win,
        )
    if eff_state == 'cleanup_pending' and eff_decision == 'rollback':
        ok_clean, _ = _verify_and_cleanup_after_rollback(
            vdir,
            disk_tx,
            disk_path,
            qemu_img_bin=qemu_img_bin,
            verify_backing_chain_fn=verify_backing_chain_fn,
            is_windows=use_win,
        )
        summary = disk_tx.get('pending_summary')
        if not ok_clean:
            return summary, False
        try:
            if summary is not None:
                write_last_summary(vdir, summary)
            delete_transaction(vdir)
            return summary, True
        except Exception:
            return summary, False
    return finalize_upgrade_transaction(
        vdir=vdir,
        tx=disk_tx,
        disk_path=disk_path,
        child_exited=child_exited,
        parsed_result=None,
        child_exit_code=None,
        clean_shutdown_confirmed=False,
        serial_drain_completed=False,
        force_stop=True,
        upgrade_timeout=False,
        boot_timeout=False,
        shutdown_timeout=False,
        backend_error='launcher_exception',
        serial_error=None,
        qemu_img_bin=qemu_img_bin,
        verify_backing_chain_fn=verify_backing_chain_fn,
        is_windows=use_win,
        on_phase_change=on_phase_change,
    )


def recover_transaction(
    *,
    vdir: Path,
    disk_path: Path,
    expected_vm_id: str | None = None,
    expected_disk_format: str | None = None,
    expected_backing_generation: str | None = None,
    check_backing_generation: bool = False,
    qemu_img_bin: Path | None = None,
    verify_backing_chain_fn: Callable[[], object] | None = None,
    is_windows: bool | None = None,
) -> dict:
    """Idempotently recover an unresolved upgrade transaction under control.lock + run.lock."""
    use_win = pcompat.IS_WINDOWS if is_windows is None else bool(is_windows)
    expected_kind = 'qcow2_internal' if use_win else 'apfs_cow'
    check_no_live_disk_tool(vdir)
    exists, tx, corrupt = inspect_transaction(
        vdir,
        expected_vm_id=expected_vm_id,
        expected_disk_name=disk_path.name,
        expected_disk_format=expected_disk_format,
        expected_backup_kind=expected_kind,
        expected_backing_generation=expected_backing_generation,
        check_backing_generation=check_backing_generation,
    )
    if not exists:
        raise UpgradeTxError('wrong_state', '当前虚拟机没有待恢复的升级事务', 409)
    if corrupt or tx is None:
        raise UpgradeTxError(
            'recovery_required',
            '升级事务记录文件已损坏或与当前虚拟机不匹配，无法自动验证恢复点归属；已保留原盘与备份以防误删',
            409,
        )

    eff_state, decision = effective_tx_state(tx)

    # Case 1: preparing_backup interrupted before backup verification completed.
    if eff_state == 'preparing_backup':
        if not use_win:
            backup_path = vdir / tx['backup_id']
            try:
                dst = _lstat_or_none(disk_path)
                bak = _lstat_or_none(backup_path)
            except OSError as exc:
                raise UpgradeTxError('recovery_required', '无法核验原盘身份，已拒绝自动清理', 409) from exc
            if dst is None or not stat.S_ISREG(dst.st_mode) or int(dst.st_ino) != tx['orig_disk_inode']:
                raise UpgradeTxError('recovery_required', '原盘身份与事务记录不匹配，已保留现场', 409)
            if bak is not None:
                if pcompat.is_reparse_or_symlink(backup_path) or not stat.S_ISREG(bak.st_mode):
                    raise UpgradeTxError('recovery_required', '备份路径异常，已拒绝清理', 409)
                if int(bak.st_ino) == tx['orig_disk_inode']:
                    raise UpgradeTxError('recovery_required', '备份文件与原盘 inode 相同，已拒绝清理', 409)
                backup_path.unlink()
                pcompat.sync_directory(vdir)
            delete_transaction(vdir)
            return {'ok': True, 'mode': 'cleanup_preparing', 'message': '已安全清理未完成的升级备份'}

        # Windows preparing_backup: NEVER auto-delete same-named snapshot if snapshot_id is None!
        if qemu_img_bin is None:
            raise UpgradeTxError('recovery_required', '缺少 qemu-img，无法核验快照状态', 409)
        try:
            if pcompat.get_windows_file_id(disk_path) != tx['orig_disk_file_id']:
                raise UpgradeTxError('recovery_required', '原盘身份与事务记录不匹配，已保留现场', 409)
        except (OSError, ValueError) as exc:
            raise UpgradeTxError('recovery_required', '无法读取原盘身份，已保留现场', 409) from exc
        ok_chain, _ = _require_windows_chain_check(
            verify_backing_chain_fn,
            expected_backing_generation=tx.get('backing_generation'),
        )
        if not ok_chain:
            raise UpgradeTxError('recovery_required', 'backing chain 校验未通过，已保持锁定', 409)
        snaps = _list_qcow2_snapshots(qemu_img_bin, disk_path, vdir=vdir)
        same_name = [s for s in snaps if s['name'] == tx['backup_id']]
        if not same_name:
            if not _check_qcow2_integrity(qemu_img_bin, disk_path, vdir=vdir):
                raise UpgradeTxError('recovery_required', '镜像完整性核验未通过，已保持锁定', 409)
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
                '临时备份校验或清理失败，已保留已提交的新版磁盘（绝不回滚），请核查后重试',
                409,
            )
        summary = tx['pending_summary']
        write_last_summary(vdir, summary)
        delete_transaction(vdir)
        return {'ok': True, 'mode': 'cleanup_commit', 'message': '已清理升级临时备份，现在可以正常启动虚拟机'}

    # Case 3: cleanup_pending(rollback) -> re-verify rolled-back disk identity & clean snapshot (CR-M07)!
    if eff_state == 'cleanup_pending' and decision == 'rollback':
        ok_clean, clean_err = _verify_and_cleanup_after_rollback(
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
                '回滚后磁盘身份核验或残留快照清理失败，已保持锁定等待核查',
                409,
            )
        summary = tx['pending_summary']
        write_last_summary(vdir, summary)
        delete_transaction(vdir)
        return {'ok': True, 'mode': 'cleanup_rollback', 'message': '已核验回滚磁盘并清理残留备份，虚拟机已恢复至升级前状态'}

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
    tx_rb['recovery_from_state'] = None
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
        tx_pend['recovery_from_state'] = None
        tx_pend['outcome_decision'] = 'rollback'
        tx_pend['last_error'] = rb_err or 'backup_cleanup_failed'
        tx_pend['updated_at'] = now_iso()
        write_transaction(vdir, tx_pend)
        raise UpgradeTxError(
            'backup_cleanup_failed',
            '磁盘已恢复至升级前状态，但残留快照清理失败，请点击「清理残留备份」重试',
            409,
        )

    summary_fail = _build_summary_doc(
        tx_rb,
        overall_status='failed',
        disk_outcome='rollback_failed',
        desktop=summary_rb['desktop'],
        cli=summary_rb['cli'],
        error_code='rollback_failed',
    )
    tx_rec = dict(tx_rb)
    tx_rec['state'] = 'recovery_required'
    tx_rec['recovery_from_state'] = 'rollback_pending'
    tx_rec['outcome_decision'] = 'rollback'
    tx_rec['pending_summary'] = summary_fail
    tx_rec['last_error'] = 'rollback_failed'
    tx_rec['updated_at'] = now_iso()
    write_transaction(vdir, tx_rec)
    raise UpgradeTxError(
        'rollback_failed',
        '自动回滚磁盘失败或备份身份不匹配，已保留原始恢复点并锁定启动',
        409,
    )
