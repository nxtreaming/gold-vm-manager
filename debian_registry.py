"""Private registry and lifecycle storage for native Debian 13 ARM64 VMs.

Completely separate from Tart's ~/.tart/vms and registry.json so existing
macOS VMs are never touched or collided with. Enforces pre-write 64-VM caps,
atomic VPN bundle storage, generational golden cloning, and run.lock exclusion
before delete/rebind. No import side effects.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import uuid

import debian_artifacts as artifacts
import managed_registry as registry
import platform_compat as pcompat
import runtime_shares as shares_lib
import vpn_store


REGISTRY_FILENAME = 'debian-registry.json'
MAX_DEBIAN_VMS = 64
VNC_PORT_MIN = 5910
VNC_PORT_MAX = 5999
CPU_MIN, CPU_MAX_FALLBACK = 2, 16
MEM_GIB_MIN, MEM_GIB_MAX = 2, 64
VM_ID_RE = re.compile(r'^[0-9a-f]{32}$')
MAC_RE = re.compile(r'^52:54:00:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$')


class DebianRegistryError(ValueError):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def registry_path(state_dir: Path) -> Path:
    return Path(state_dir) / REGISTRY_FILENAME


def vms_root(state_dir: Path) -> Path:
    return artifacts.debian_root(state_dir) / 'vms'


def vm_dir(state_dir: Path, vm_id: str) -> Path:
    if not isinstance(vm_id, str) or not VM_ID_RE.fullmatch(vm_id):
        raise DebianRegistryError('invalid_vm_id', 'Debian VM 标识无效', 400)
    return vms_root(state_dir) / vm_id


def _validate_registry(data: dict) -> dict:
    if (type(data) is not dict or set(data) != {'version', 'vms'}
            or data['version'] != 1 or type(data['vms']) is not dict):
        raise DebianRegistryError('invalid_debian_registry', 'Debian 虚拟机注册表格式无效', 500)
    if len(data['vms']) > MAX_DEBIAN_VMS:
        raise DebianRegistryError('registry_limit', f'Debian 虚拟机数量不能超过 {MAX_DEBIAN_VMS} 台', 409)
    for name, entry in data['vms'].items():
        registry.validate_name(name)
        if (type(entry) is not dict
                or not VM_ID_RE.fullmatch(str(entry.get('vm_id', '')))
                or not MAC_RE.fullmatch(str(entry.get('mac', '')))
                or type(entry.get('vnc_port')) is not int
                or not VNC_PORT_MIN <= entry['vnc_port'] <= VNC_PORT_MAX
                or entry.get('engine') not in ('debian-vz', 'debian-qemu')):
            raise DebianRegistryError('invalid_debian_entry', 'Debian 虚拟机注册项无效', 500)
    return data


def load_debian_registry(state_dir: Path) -> dict:
    data = registry.read_private(registry_path(state_dir), {'version': 1, 'vms': {}})
    return _validate_registry(data)


@contextmanager
def try_vm_run_lock(vdir: Path):
    """Acquire non-blocking exclusive run.lock on vdir, or raise 409 if active/locked."""
    registry.safe_path(vdir, must_exist=True)
    lock_path = vdir / 'run.lock'
    if pcompat.is_reparse_or_symlink(lock_path):
        raise DebianRegistryError('unsafe_lock', '虚拟机运行锁路径异常', 500)
    fd = pcompat.open_nofollow(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if pcompat.IS_WINDOWS:
            pcompat.harden_private_path(lock_path, is_dir=False)
            if not pcompat.verify_windows_owner(lock_path, is_dir=False):
                raise DebianRegistryError('unsafe_lock', '虚拟机运行锁权限异常', 500)
        try:
            pcompat.lock_fd_exclusive(fd, blocking=False)
        except BlockingIOError:
            raise DebianRegistryError('vm_running_or_locked', '虚拟机正在运行或启动/关机中，已拒绝操作', 409) from None
        yield fd
    finally:
        try:
            pcompat.unlock_fd(fd)
        except OSError:
            pass
        os.close(fd)


def is_vm_run_locked(vdir: Path) -> bool:
    """Return True if another process currently holds vdir/run.lock."""
    return pcompat.is_file_locked(vdir / 'run.lock')


def _allocate_mac(existing: dict) -> str:
    used = {entry['mac'] for entry in existing.values()}
    for _ in range(128):
        octets = secrets.token_bytes(3)
        mac = f'52:54:00:{octets[0]:02x}:{octets[1]:02x}:{octets[2]:02x}'
        if mac not in used:
            return mac
    raise DebianRegistryError('mac_exhausted', '无法分配唯一的虚拟机 MAC 地址', 500)


def _allocate_vnc_port(existing: dict) -> int:
    used = {entry['vnc_port'] for entry in existing.values()}
    for port in range(VNC_PORT_MIN, VNC_PORT_MAX + 1):
        if port not in used:
            return port
    raise DebianRegistryError('port_exhausted', '本地 VNC 端口池已满', 409)


def _debian_mihomo_config(private_config: dict) -> dict:
    """Adapt vpn_config's normalized policy for Debian guest VNC + TUN coexistence."""
    cfg = copy.deepcopy(private_config)
    tun = cfg.get('tun')
    if isinstance(tun, dict):
        tun['route-exclude-address'] = ['192.168.127.0/24']
    return cfg


def _write_vpn_bundle(vdir: Path, stored: vpn_store.StoredVPN) -> dict:
    """Atomically write Mihomo config + pinned endpoints + summary in a single file."""
    bundle = {
        'version': 1,
        'mihomo_config': _debian_mihomo_config(stored.private_config),
        'endpoints': [list(ep) for ep in stored.endpoints],
        'summary': stored.summary,
        'digest': stored.digest,
        'updated_at': _now_iso(),
    }
    registry.write_private(vdir / 'vpn-bundle.json', bundle)
    return bundle


def read_vpn_bundle(state_dir: Path, vm_id: str) -> dict | None:
    """Read atomic vpn-bundle.json (with fallback to legacy vpn-policy + mihomo-config)."""
    vdir = vm_dir(state_dir, vm_id)
    bundle = registry.read_private(vdir / 'vpn-bundle.json')
    if isinstance(bundle, dict) and bundle.get('version') == 1:
        if (isinstance(bundle.get('mihomo_config'), dict)
                and isinstance(bundle.get('endpoints'), list)
                and bundle['endpoints']):
            return bundle
        return None
    # Legacy fallback for VMs created before atomic vpn-bundle.json.
    pol = registry.read_private(vdir / 'vpn-policy.json')
    cfg = registry.read_private(vdir / 'mihomo-config.json')
    if isinstance(pol, dict) and isinstance(cfg, dict) and isinstance(pol.get('endpoints'), list) and pol['endpoints']:
        return {
            'version': 1,
            'mihomo_config': cfg,
            'endpoints': pol['endpoints'],
            'summary': pol.get('summary'),
            'digest': pol.get('digest'),
        }
    return None


def create_debian_vm(
    state_dir: Path,
    *,
    name: str,
    cpus: int = 4,
    memory_gib: int = 4,
    vpn_configuration_id: str | None = None,
    existing_other_names: set[str] | None = None,
    source_dir: Path | None = None,
) -> dict:
    """Create a new Debian 13 VM by instant CoW cloning from active golden generation."""
    try:
        registry.validate_name(name)
    except ValueError as exc:
        raise DebianRegistryError('invalid_name', str(exc), 400) from None

    host_cpus = max(CPU_MIN, os.cpu_count() or CPU_MAX_FALLBACK)
    if type(cpus) is not int or not CPU_MIN <= cpus <= host_cpus:
        raise DebianRegistryError('invalid_cpu', f'CPU 核心数必须是 {CPU_MIN} 到 {host_cpus} 之间的整数', 400)
    if type(memory_gib) is not int or not MEM_GIB_MIN <= memory_gib <= MEM_GIB_MAX:
        raise DebianRegistryError('invalid_memory', f'内存大小必须是 {MEM_GIB_MIN} 到 {MEM_GIB_MAX} GiB 的整数', 400)

    with registry.state_lock(state_dir):
        active_golden = artifacts.resolve_active_golden(state_dir)
        if active_golden is None:
            raise DebianRegistryError('golden_not_ready', 'Debian 13 母镜像尚未准备就绪，请先准备或导入母镜像', 409)
        golden_disk, golden_efi, golden_meta = active_golden
        disk_format = str(golden_meta.get('disk_format') or ('qcow2' if golden_disk.suffix.lower() == '.qcow2' else 'raw'))
        disk_name = artifacts.active_disk_filename(disk_format)
        engine_name = artifacts.active_engine_name()
        guest_os = str(golden_meta.get('os') or artifacts.active_guest_os())

        data = load_debian_registry(state_dir)
        # Pre-write 64-VM limit check BEFORE claiming VPN ticket or cloning disk!
        if len(data['vms']) >= MAX_DEBIAN_VMS:
            raise DebianRegistryError('registry_limit', f'Debian 虚拟机数量已达上限（{MAX_DEBIAN_VMS} 台）', 409)

        all_names = set(data['vms']) | set(existing_other_names or ())
        if any(existing.casefold() == name.casefold() for existing in all_names):
            raise DebianRegistryError('name_exists', '此虚拟机名称已存在；不会覆盖已有 VM', 409)

        vm_id = uuid.uuid4().hex
        mac = _allocate_mac(data['vms'])
        vnc_port = _allocate_vnc_port(data['vms'])
        vnc_secret = secrets.token_hex(4)

        vdir = vm_dir(state_dir, vm_id)
        registry.private_dir(artifacts.debian_root(state_dir))
        registry.private_dir(vms_root(state_dir))
        registry.private_dir(vdir)
        try:
            # Clone disk & EFI BEFORE claiming one-shot VPN ticket so disk failure never burns ticket!
            dst_disk = vdir / disk_name
            backing_gen = str(golden_meta.get('generation') or '') or None
            if disk_format == 'qcow2':
                qemu_img = artifacts.locate_qemu_img_binary(state_dir, source_dir=source_dir)
                if qemu_img is None:
                    raise DebianRegistryError('qemu_missing', '缺少 qemu-img，无法创建 qcow2 写时复制磁盘', 409)
                artifacts.qcow2_create_overlay(golden_disk, dst_disk, qemu_img_bin=qemu_img)
            else:
                artifacts.apfs_clone_file(golden_disk, dst_disk)
            shutil.copyfile(golden_efi, vdir / 'efi-vars.bin')
            pcompat.harden_private_path(vdir / 'efi-vars.bin', is_dir=False)

            claimed_vpn: vpn_store.StoredVPN | None = None
            vpn_summary = None
            if vpn_configuration_id is not None:
                try:
                    claimed_vpn = vpn_store.claim_configuration(state_dir, vpn_configuration_id, vm_id)
                except vpn_store.VPNStoreError as exc:
                    raise DebianRegistryError('invalid_vpn_ticket', str(exc), 400) from None
                bundle = _write_vpn_bundle(vdir, claimed_vpn)
                vpn_summary = bundle['summary']

            disk_bytes = dst_disk.stat().st_size
            logical_gib = (
                round(float(golden_meta['logical_gib']), 1)
                if disk_format == 'qcow2' and isinstance(golden_meta.get('logical_gib'), (int, float))
                else round(disk_bytes / (1024 ** 3), 1)
            )
            registry.write_private(vdir / 'vnc-secret.json', {'version': 1, 'password': vnc_secret})
            registry.write_private(vdir / 'shares.json', {'version': 1, 'shares': []})

            entry = {
                'vm_id': vm_id,
                'name': name,
                'engine': engine_name,
                'os': guest_os,
                'disk_format': disk_format,
                'backing_generation': backing_gen if disk_format == 'qcow2' else None,
                'cpus': cpus,
                'memory_gib': memory_gib,
                'disk_gib': logical_gib,
                'mac': mac,
                'vnc_port': vnc_port,
                'vpn_configured': claimed_vpn is not None,
                'created_at': _now_iso(),
            }
            data['vms'][name] = entry
            _validate_registry(data)
            registry.write_private(vdir / 'config.json', entry)
            registry.write_private(registry_path(state_dir), data)
            return {
                **entry,
                'vpn_summary': vpn_summary,
                'shares': [],
            }
        except Exception:
            shutil.rmtree(vdir, ignore_errors=True)
            raise


def bind_debian_vpn(state_dir: Path, name: str, vpn_configuration_id: str) -> dict:
    """Bind or replace a stopped Debian VM's atomic VPN bundle while holding run.lock."""
    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        entry = data['vms'].get(name)
        if entry is None:
            raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
        vdir = vm_dir(state_dir, entry['vm_id'])
        with try_vm_run_lock(vdir):
            # Use deterministic vm_id so retrying the same ticket bind is idempotent!
            try:
                claimed = vpn_store.claim_configuration(state_dir, vpn_configuration_id, entry['vm_id'])
            except vpn_store.VPNStoreError as exc:
                raise DebianRegistryError('invalid_vpn_ticket', str(exc), 400) from None
            bundle = _write_vpn_bundle(vdir, claimed)
            entry['vpn_configured'] = True
            _validate_registry(data)
            registry.write_private(vdir / 'config.json', entry)
            registry.write_private(registry_path(state_dir), data)
            return {'ok': True, 'name': name, 'vpn_configured': True, 'vpn_summary': bundle['summary']}


def _raw_shares_list(state_dir: Path, vm_id: str) -> list:
    vdir = vm_dir(state_dir, vm_id)
    raw = registry.read_private(vdir / 'shares.json', {'version': 1, 'shares': []})
    if type(raw) is not dict or set(raw) != {'version', 'shares'} or raw['version'] != 1 or type(raw['shares']) is not list:
        raise DebianRegistryError('invalid_shares', 'Debian 共享目录配置格式无效', 500)
    return raw['shares']


def read_debian_shares(state_dir: Path, vm_id: str) -> list[dict]:
    """Strict validation used at launch time (fail-closed if any enabled share is invalid)."""
    items = _raw_shares_list(state_dir, vm_id)
    try:
        return shares_lib.validate_shares(items, allow_missing_ids=False)
    except (ValueError, RuntimeError, OSError) as exc:
        raise DebianRegistryError('invalid_shares', str(exc), 400) from None


def read_debian_shares_for_ui(state_dir: Path, vm_id: str) -> list[dict]:
    """Lenient read for UI display so broken/moved host paths stay visible and removable."""
    try:
        items = _raw_shares_list(state_dir, vm_id)
    except DebianRegistryError:
        return []
    result: list[dict] = []
    for item in items:
        if type(item) is not dict:
            continue
        try:
            valid = shares_lib.validate_shares([item], allow_missing_ids=True)[0]
            result.append({**valid, 'invalid': False})
        except (ValueError, RuntimeError, OSError) as exc:
            result.append({
                'id': str(item.get('id', '')),
                'name': str(item.get('name', '无效目录')),
                'path': str(item.get('path', '')),
                'read_only': bool(item.get('read_only', True)),
                'enabled': bool(item.get('enabled', True)),
                'invalid': True,
                'invalid_reason': str(exc)[:120],
            })
    return result


def save_debian_shares(
    state_dir: Path,
    name: str,
    shares_payload: list,
    *,
    acknowledge_write: bool = False,
) -> list[dict]:
    try:
        validated = shares_lib.validate_shares(shares_payload)
    except (ValueError, RuntimeError, OSError) as exc:
        raise DebianRegistryError('invalid_shares', str(exc), 400) from None

    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        entry = data['vms'].get(name)
        if entry is None:
            raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
        vdir = vm_dir(state_dir, entry['vm_id'])
        # Inspect previous RW pairs leniently so removing dead/deleted host directories always succeeds!
        try:
            old_items = _raw_shares_list(state_dir, entry['vm_id'])
        except DebianRegistryError:
            old_items = []
        old_rw = {
            (str(x.get('path', '')), str(x.get('name', '')))
            for x in old_items
            if isinstance(x, dict) and x.get('enabled', True) and x.get('read_only') is False
        }
        new_rw = {(x['path'], x['name']) for x in validated if x.get('enabled', True) and x.get('read_only') is False}
        if new_rw - old_rw and acknowledge_write is not True:
            raise DebianRegistryError('write_ack_required', '启用读写会允许 VM 修改或删除宿主原目录中的文件，请明确确认', 400)
        registry.write_private(vdir / 'shares.json', {'version': 1, 'shares': validated})
        return validated


def read_vpn_summary(state_dir: Path, vm_id: str) -> dict | None:
    bundle = read_vpn_bundle(state_dir, vm_id)
    if not isinstance(bundle, dict):
        return None
    summary = bundle.get('summary')
    return summary if isinstance(summary, dict) else None


def read_vnc_password(state_dir: Path, vm_id: str) -> str:
    vdir = vm_dir(state_dir, vm_id)
    secret = registry.read_private(vdir / 'vnc-secret.json')
    if not isinstance(secret, dict) or not isinstance(secret.get('password'), str) or not secret['password']:
        raise DebianRegistryError('missing_vnc_secret', '虚拟机 VNC 凭证不可读', 500)
    return secret['password']


def delete_debian_vm(state_dir: Path, name: str, *, confirm_name: str, acknowledge_erase: bool) -> dict:
    if confirm_name != name or acknowledge_erase is not True:
        raise DebianRegistryError('confirmation_required', '永久删除需要完全输入虚拟机名称并勾选确认', 400)
    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        entry = data['vms'].get(name)
        if entry is None:
            raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
        vdir = vm_dir(state_dir, entry['vm_id'])
        root_resolved = vms_root(state_dir).resolve(strict=False)
        if vdir.exists():
            registry.safe_path(vdir, must_exist=True)
            info = vdir.lstat()
            parent_match = (
                os.path.normcase(str(vdir.resolve(strict=True).parent)) == os.path.normcase(str(root_resolved))
                if pcompat.IS_WINDOWS else vdir.resolve(strict=True).parent == root_resolved
            )
            owner_ok = (
                pcompat.verify_windows_owner(vdir, is_dir=True)
                if pcompat.IS_WINDOWS else info.st_uid == os.getuid()
            )
            if not stat.S_ISDIR(info.st_mode) or not owner_ok or not parent_match:
                raise DebianRegistryError('unsafe_delete_target', '虚拟机目录身份未通过安全核对，已取消删除', 500)
            # Hold exclusive run.lock while deleting so a concurrently starting/running VM can never be wiped!
            with try_vm_run_lock(vdir):
                if pcompat.IS_WINDOWS:
                    # Commit registry removal while holding both state_lock and run.lock so
                    # a subsequent rmtree failure never leaves a half-deleted ghost VM in UI!
                    del data['vms'][name]
                    registry.write_private(registry_path(state_dir), data)
                    for child in list(vdir.iterdir()):
                        if child.name == 'run.lock':
                            continue
                        if child.is_dir() and not pcompat.is_reparse_or_symlink(child):
                            shutil.rmtree(child, ignore_errors=True)
                        else:
                            try:
                                child.unlink()
                            except OSError:
                                pass
                else:
                    shutil.rmtree(vdir)
            if pcompat.IS_WINDOWS:
                shutil.rmtree(vdir, ignore_errors=True)
                return {'ok': True, 'deleted': name}
        del data['vms'][name]
        registry.write_private(registry_path(state_dir), data)
        return {'ok': True, 'deleted': name}


def vm_disk_path(state_dir: Path, vm_id: str, entry: dict | None = None) -> Path:
    vdir = vm_dir(state_dir, vm_id)
    fmt = str(entry.get('disk_format')) if isinstance(entry, dict) and entry.get('disk_format') else None
    if fmt == 'qcow2' or (fmt is None and (vdir / 'disk.qcow2').is_file()):
        return vdir / 'disk.qcow2'
    return vdir / 'disk.raw'


def disk_usage_mib(state_dir: Path, vm_id: str, entry: dict | None = None) -> tuple[float, float]:
    disk = vm_disk_path(state_dir, vm_id, entry)
    if not disk.is_file():
        return 0.0, 0.0
    st = disk.stat()
    allocated = pcompat.allocated_disk_mib(disk)
    if disk.suffix.lower() == '.qcow2' and isinstance(entry, dict) and isinstance(entry.get('disk_gib'), (int, float)):
        return round(float(entry['disk_gib']), 1), allocated
    return round(st.st_size / (1024 ** 3), 1), allocated
