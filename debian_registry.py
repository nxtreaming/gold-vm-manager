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
import socket
import stat
import tempfile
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
VNC_PASSWORD_ALPHABET = ''.join(chr(c) for c in range(33, 127))  # 94 printable non-whitespace ASCII chars

# Clipboard modes ordered strictest -> most permissive. resolve_clipboard_mode()
# is the single source of truth; callers must not derive behaviour from
# clipboard_enabled directly.
CLIPBOARD_MODES = ('off', 'host_to_guest', 'bidirectional')
CLIPBOARD_ON_MODES = ('host_to_guest', 'bidirectional')
DEFAULT_CLIPBOARD_ON_MODE = 'bidirectional'
_BUILD_MARKER_RE = re.compile(r'^(?:[0-9]{1,9}|[0-9]{1,3}(?:\.[0-9]{1,3}){2})$')


def _generate_vnc_password() -> str:
    """Generate an 8-character random printable non-whitespace ASCII VNC password (~52-bit entropy)."""
    return ''.join(secrets.choice(VNC_PASSWORD_ALPHABET) for _ in range(8))


class DebianRegistryError(ValueError):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def resolve_clipboard_mode(entry: dict | None) -> str:
    """Single source of truth for a VM's configured clipboard mode.

    1. ``clipboard_enabled is False`` or ``clipboard_mode == 'off'`` -> ``'off'``
       (a stale ``clipboard_mode`` left behind by a newer build never reopens a
       clipboard that an older build switched off).
    2. ``clipboard_mode`` in ``('host_to_guest', 'bidirectional')`` -> that mode.
    3. Legacy entries without ``clipboard_mode`` whose ``clipboard_enabled`` is
       ``True`` or absent -> ``'bidirectional'``.
    Anything malformed (non-dict entry, non-bool flag, unknown mode) resolves to
    the strictest mode, ``'off'``.
    """
    if not isinstance(entry, dict):
        return 'off'
    enabled = entry.get('clipboard_enabled', True)
    mode = entry.get('clipboard_mode')
    if enabled is False or mode == 'off':
        return 'off'
    if enabled is not True:
        return 'off'
    if mode in CLIPBOARD_ON_MODES:
        return mode
    if mode is not None:
        return 'off'
    return DEFAULT_CLIPBOARD_ON_MODE


def stricter_clipboard_mode(*modes: str | None) -> str:
    """Return the strictest of the given modes (unknown values count as 'off')."""
    best = CLIPBOARD_MODES[-1]
    for mode in modes:
        rank = CLIPBOARD_MODES.index(mode) if mode in CLIPBOARD_MODES else 0
        if rank < CLIPBOARD_MODES.index(best):
            best = CLIPBOARD_MODES[rank]
    return best


def _valid_build_marker(value: object) -> bool:
    if type(value) is int:
        return 0 < value < 10 ** 9
    return isinstance(value, str) and _BUILD_MARKER_RE.fullmatch(value) is not None


def current_build_number() -> int | str | None:
    """Best-effort build marker: ``bootstrap.BUILD_NUMBER`` when valid, else the controller version."""
    try:
        import bootstrap  # deferred: optional metadata only, never required for registry operations
    except Exception:
        return None
    build = getattr(bootstrap, 'BUILD_NUMBER', None)
    if type(build) is int and _valid_build_marker(build):
        return build
    if isinstance(build, str) and build.isdigit() and _valid_build_marker(build):
        return int(build)
    version = getattr(bootstrap, 'CONTROLLER_VERSION', None)
    if isinstance(version, str) and _valid_build_marker(version):
        return version
    return None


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
                or entry.get('engine') not in ('debian-vz', 'debian-qemu')
                or ('clipboard_enabled' in entry and type(entry.get('clipboard_enabled')) is not bool)
                or ('clipboard_mode' in entry and entry['clipboard_mode'] not in CLIPBOARD_MODES)):
            raise DebianRegistryError('invalid_debian_entry', 'Debian 虚拟机注册项无效', 500)
    return data


def load_debian_registry(state_dir: Path) -> dict:
    try:
        data = registry.read_private(registry_path(state_dir), {'version': 1, 'vms': {}})
    except registry.SymlinkPathError:
        canon = os.path.realpath(str(state_dir))
        raise DebianRegistryError(
            'symlink_home_unsupported',
            f'路径包含符号链接（主目录、状态目录或工具路径），出于安全限制已拒绝访问；请从真实规范路径运行（参考：{canon}）',
            409,
        ) from None
    except (ValueError, OSError):
        raise DebianRegistryError('invalid_debian_registry', 'Debian 虚拟机注册表不可读或已损坏', 500) from None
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


def _port_available(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if pcompat.IS_WINDOWS:
            pcompat.exclusive_socket_options(sock)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        sock.bind(('127.0.0.1', port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _allocate_vnc_port(existing: dict) -> int:
    used = {entry['vnc_port'] for entry in existing.values()}
    excluded = pcompat.windows_excluded_tcp_ports() if pcompat.IS_WINDOWS else ()
    for port in range(VNC_PORT_MIN, VNC_PORT_MAX + 1):
        if port not in used and not pcompat.is_port_in_excluded_ranges(port, excluded) and _port_available(port):
            return port
    hint = '（部分端口可能被 Windows Hyper-V 保留，请查看 netsh int ipv4 show excludedportrange）' if pcompat.IS_WINDOWS else ''
    raise DebianRegistryError('port_exhausted', f'本地 VNC 端口池已满或均被占用{hint}', 409)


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
    try:
        bundle = registry.read_private(vdir / 'vpn-bundle.json')
    except (ValueError, OSError):
        raise DebianRegistryError('invalid_vpn_bundle', '虚拟机 VPN 配置记录不可读或已损坏', 500) from None
    if isinstance(bundle, dict) and bundle.get('version') == 1:
        if (isinstance(bundle.get('mihomo_config'), dict)
                and isinstance(bundle.get('endpoints'), list)
                and bundle['endpoints']):
            return bundle
        return None
    # Legacy fallback for VMs created before atomic vpn-bundle.json.
    try:
        pol = registry.read_private(vdir / 'vpn-policy.json')
        cfg = registry.read_private(vdir / 'mihomo-config.json')
    except (ValueError, OSError):
        raise DebianRegistryError('invalid_vpn_bundle', '虚拟机 VPN 配置记录不可读或已损坏', 500) from None
    if isinstance(pol, dict) and isinstance(cfg, dict) and isinstance(pol.get('endpoints'), list) and pol['endpoints']:
        return {
            'version': 1,
            'mihomo_config': cfg,
            'endpoints': pol['endpoints'],
            'summary': pol.get('summary'),
            'digest': pol.get('digest'),
        }
    return None


def _load_ticket_for_vm(state_dir: Path, configuration_id: str, vm_id: str) -> vpn_store.StoredVPN:
    try:
        return vpn_store.load_configuration(state_dir, configuration_id, job_id=None)
    except vpn_store.VPNStoreError:
        return vpn_store.load_configuration(state_dir, configuration_id, job_id=vm_id)


def _check_vpn_normalization(
    state_dir: Path,
    configuration_id: str,
    vm_id: str,
    acknowledge_normalization: bool,
    acknowledge_insecure_tls: bool = False,
) -> None:
    try:
        stored = _load_ticket_for_vm(state_dir, configuration_id, vm_id)
    except vpn_store.VPNStoreError as exc:
        raise DebianRegistryError('invalid_vpn_ticket', str(exc), 400) from None
    # PLAN_009: a ticket that disables TLS certificate verification needs its own
    # literal consent; the generic normalization consent never covers it.
    if vpn_store.insecure_tls_required(stored) and acknowledge_insecure_tls is not True:
        raise DebianRegistryError(
            'insecure_tls_ack_required',
            '该 VPN 配置关闭了证书校验（skip-cert-verify: true），链路中间人可冒充节点、'
            '看到并篡改你的流量；请先阅读风险说明并单独勾选确认后再绑定',
            409,
        )
    if isinstance(stored.summary, dict) and stored.summary.get('normalization_required') and not acknowledge_normalization:
        raise DebianRegistryError(
            'normalization_ack_required',
            '该 VPN 配置需要规范化（如替换规则/DNS/TUN、节点名称、固定域名解析或关闭证书校验等），'
            '请先查看并勾选确认列出的变更后再绑定',
            409,
        )


def create_debian_vm(
    state_dir: Path,
    *,
    name: str,
    cpus: int = 4,
    memory_gib: int = 4,
    vpn_configuration_id: str | None = None,
    acknowledge_normalization: bool = False,
    acknowledge_insecure_tls: bool = False,
    existing_other_names: set[str] | None = None,
    source_dir: Path | None = None,
) -> dict:
    """Create a new Debian 13 VM by CoW cloning outside state_lock, then atomic publish."""
    try:
        registry.validate_name(name)
    except ValueError as exc:
        raise DebianRegistryError('invalid_name', str(exc), 400) from None

    host_cpus = max(CPU_MIN, os.cpu_count() or CPU_MAX_FALLBACK)
    if type(cpus) is not int or not CPU_MIN <= cpus <= host_cpus:
        raise DebianRegistryError('invalid_cpu', f'CPU 核心数必须是 {CPU_MIN} 到 {host_cpus} 之间的整数', 400)
    if type(memory_gib) is not int or not MEM_GIB_MIN <= memory_gib <= MEM_GIB_MAX:
        raise DebianRegistryError('invalid_memory', f'内存大小必须是 {MEM_GIB_MIN} 到 {MEM_GIB_MAX} GiB 的整数', 400)

    # Phase 1: pre-check golden template, 64-VM cap, and name collisions under state_lock.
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
        if vpn_configuration_id is not None:
            _check_vpn_normalization(state_dir, vpn_configuration_id, vm_id, acknowledge_normalization,
                                     acknowledge_insecure_tls)

        registry.private_dir(artifacts.debian_root(state_dir))
        registry.private_dir(vms_root(state_dir))
        stage_dir = Path(tempfile.mkdtemp(prefix='.creating-', dir=str(vms_root(state_dir)))).resolve(strict=True)
        pcompat.harden_private_path(stage_dir, is_dir=True)
        backing_gen = str(golden_meta.get('generation') or '') or None

    vdir = vm_dir(state_dir, vm_id)
    published = False
    try:
        # Phase 2: perform potentially slow disk/EFI cloning OUTSIDE global state_lock!
        dst_disk = stage_dir / disk_name
        if disk_format == 'qcow2':
            qemu_img = artifacts.locate_qemu_img_binary(state_dir, source_dir=source_dir)
            if qemu_img is None:
                raise DebianRegistryError('qemu_missing', '缺少 qemu-img，无法创建 qcow2 写时复制磁盘', 409)
            artifacts.qcow2_create_overlay(golden_disk, dst_disk, qemu_img_bin=qemu_img)
        else:
            artifacts.apfs_clone_file(golden_disk, dst_disk)
        shutil.copyfile(golden_efi, stage_dir / 'efi-vars.bin')
        pcompat.harden_private_path(stage_dir / 'efi-vars.bin', is_dir=False)
        disk_bytes = dst_disk.stat().st_size
        logical_gib = (
            round(float(golden_meta['logical_gib']), 1)
            if disk_format == 'qcow2' and isinstance(golden_meta.get('logical_gib'), (int, float))
            else round(disk_bytes / (1024 ** 3), 1)
        )

        # Phase 3: re-acquire state_lock, re-verify limits/names, claim VPN ticket, and atomically publish!
        with registry.state_lock(state_dir):
            data = load_debian_registry(state_dir)
            if len(data['vms']) >= MAX_DEBIAN_VMS:
                raise DebianRegistryError('registry_limit', f'Debian 虚拟机数量已达上限（{MAX_DEBIAN_VMS} 台）', 409)

            all_names = set(data['vms']) | set(existing_other_names or ())
            if any(existing.casefold() == name.casefold() for existing in all_names):
                raise DebianRegistryError('name_exists', '此虚拟机名称已存在；不会覆盖已有 VM', 409)

            mac = _allocate_mac(data['vms'])
            vnc_port = _allocate_vnc_port(data['vms'])
            vnc_secret = _generate_vnc_password()

            claimed_vpn: vpn_store.StoredVPN | None = None
            vpn_summary = None
            if vpn_configuration_id is not None:
                _check_vpn_normalization(state_dir, vpn_configuration_id, vm_id, acknowledge_normalization,
                                         acknowledge_insecure_tls)
                try:
                    claimed_vpn = vpn_store.claim_configuration(state_dir, vpn_configuration_id, vm_id)
                except vpn_store.VPNStoreError as exc:
                    raise DebianRegistryError('invalid_vpn_ticket', str(exc), 400) from None
                bundle = _write_vpn_bundle(stage_dir, claimed_vpn)
                vpn_summary = bundle['summary']

            # B3: re-verify the pinned qcow2 base generation still exists right before publishing
            # and has not been quarantined by a concurrent rollback (L6).
            if disk_format == 'qcow2':
                base_ok = False
                if backing_gen and artifacts.GEN_ID_RE.fullmatch(backing_gen):
                    gdir = artifacts.golden_dir(state_dir)
                    base_disk = gdir / 'releases' / backing_gen / 'disk.qcow2'
                    cur = artifacts._read_current_pointer(gdir)
                    quarantined = artifacts._clean_gen_list(cur.get('quarantined_generations')) if cur is not None else []
                    base_ok = (
                        backing_gen not in quarantined
                        and base_disk.is_file()
                        and not pcompat.is_reparse_or_symlink(base_disk)
                    )
                if not base_ok:
                    raise DebianRegistryError(
                        'golden_generation_missing',
                        'Debian 母镜像代际在创建过程中已不可用，请重新创建虚拟机',
                        409,
                    )

            registry.write_private(stage_dir / 'vnc-secret.json', {'version': 1, 'password': vnc_secret})
            registry.write_private(stage_dir / 'shares.json', {'version': 1, 'shares': []})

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
            build_marker = current_build_number()
            if _valid_build_marker(build_marker):
                entry['created_build_number'] = build_marker
            data['vms'][name] = entry
            _validate_registry(data)
            registry.write_private(stage_dir / 'config.json', entry)
            registry.sync_directory(stage_dir)
            os.rename(str(stage_dir), str(vdir))
            registry.sync_directory(vms_root(state_dir))
            published = True
            registry.write_private(registry_path(state_dir), data)
            return {
                **entry,
                'vpn_summary': vpn_summary,
                'shares': [],
            }
    except Exception:
        if published:
            shutil.rmtree(vdir, ignore_errors=True)
        else:
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def bind_debian_vpn(
    state_dir: Path,
    name: str,
    vpn_configuration_id: str,
    *,
    acknowledge_normalization: bool = False,
    acknowledge_insecure_tls: bool = False,
) -> dict:
    """Bind or replace a stopped Debian VM's atomic VPN bundle while holding run.lock."""
    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        entry = data['vms'].get(name)
        if entry is None:
            raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
        vdir = vm_dir(state_dir, entry['vm_id'])
        with try_vm_run_lock(vdir):
            _check_vpn_normalization(state_dir, vpn_configuration_id, entry['vm_id'], acknowledge_normalization,
                                     acknowledge_insecure_tls)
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


def _clipboard_request(enabled: object, mode: object) -> tuple[bool | None, str | None]:
    """Normalise and cross-check a clipboard request; raise 400 on bad or conflicting input."""
    def _bad() -> DebianRegistryError:
        return DebianRegistryError(
            'invalid_clipboard_setting',
            '剪贴板设置无效：enabled 必须是布尔值，mode 必须是 off / host_to_guest / bidirectional，且二者须一致',
            400,
        )

    # Positional compatibility: the third argument may carry the legacy bool or a mode string.
    if isinstance(enabled, str):
        if mode is not None or enabled not in CLIPBOARD_MODES:
            raise _bad()
        enabled, mode = None, enabled
    if enabled is not None and type(enabled) is not bool:
        raise _bad()
    if mode is not None and (type(mode) is not str or mode not in CLIPBOARD_MODES):
        raise _bad()
    if enabled is None and mode is None:
        raise _bad()
    if enabled is not None and mode is not None and enabled != (mode != 'off'):
        raise _bad()
    return enabled, mode


def set_debian_clipboard(
    state_dir: Path,
    name: str,
    enabled: bool | str | None = None,
    *,
    mode: str | None = None,
) -> dict:
    """Persist a VM's clipboard mode (takes effect on next boot).

    Accepts the legacy positional ``enabled`` bool (``set_debian_clipboard(sd, name, True)``),
    ``enabled=`` / ``mode=`` keywords, or both when consistent. ``enabled=True`` alone
    never widens an existing ``host_to_guest`` to bidirectional; it only restores
    ``clipboard_last_on_mode`` (default bidirectional) when the VM is currently off.
    ``clipboard_mode``, ``clipboard_enabled`` and ``clipboard_last_on_mode`` are written
    together in one config/registry update.
    """
    req_enabled, req_mode = _clipboard_request(enabled, mode)
    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        entry = data['vms'].get(name)
        if entry is None:
            raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
        vdir = vm_dir(state_dir, entry['vm_id'])
        current = resolve_clipboard_mode(entry)
        last_on = entry.get('clipboard_last_on_mode')
        if last_on not in CLIPBOARD_ON_MODES:
            last_on = None
        if req_mode is not None:
            target = req_mode
        elif req_enabled:
            target = current if current != 'off' else (last_on or DEFAULT_CLIPBOARD_ON_MODE)
        else:
            target = 'off'
        if target == 'off':
            new_last_on = current if current in CLIPBOARD_ON_MODES else (last_on or DEFAULT_CLIPBOARD_ON_MODE)
        else:
            new_last_on = target
        updated = dict(entry)
        updated['clipboard_mode'] = target
        updated['clipboard_enabled'] = target != 'off'
        updated['clipboard_last_on_mode'] = new_last_on
        data['vms'][name] = updated
        _validate_registry(data)
        registry.write_private(vdir / 'config.json', updated)
        registry.write_private(registry_path(state_dir), data)
        return dict(updated)


def record_debian_started_build(state_dir: Path, name: str, build_number: int | str | None = None) -> dict:
    """Record the build marker that last started this VM (metadata only, never secrets)."""
    marker = current_build_number() if build_number is None else build_number
    if not _valid_build_marker(marker):
        raise DebianRegistryError('invalid_build_number', '构建号无效', 400)
    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        entry = data['vms'].get(name)
        if entry is None:
            raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
        vdir = vm_dir(state_dir, entry['vm_id'])
        if entry.get('last_started_build_number') == marker:
            return dict(entry)
        updated = dict(entry)
        updated['last_started_build_number'] = marker
        data['vms'][name] = updated
        _validate_registry(data)
        registry.write_private(vdir / 'config.json', updated)
        registry.write_private(registry_path(state_dir), data)
        return dict(updated)


def _raw_shares_list(state_dir: Path, vm_id: str) -> list:
    vdir = vm_dir(state_dir, vm_id)
    try:
        raw = registry.read_private(vdir / 'shares.json', {'version': 1, 'shares': []})
    except (ValueError, OSError):
        raise DebianRegistryError('invalid_shares', 'Debian 共享目录配置不可读或已损坏', 500) from None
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
        raise
    except (ValueError, OSError):
        raise DebianRegistryError('invalid_shares', 'Debian 共享目录配置不可读或已损坏', 500) from None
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

    try:
        with registry.state_lock(state_dir):
            data = load_debian_registry(state_dir)
            entry = data['vms'].get(name)
            if entry is None:
                raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
            vdir = vm_dir(state_dir, entry['vm_id'])
            # Inspect previous RW pairs leniently so removing dead/deleted host directories always succeeds!
            try:
                old_items = _raw_shares_list(state_dir, entry['vm_id'])
            except (DebianRegistryError, ValueError, OSError):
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
    except DebianRegistryError:
        raise
    except (ValueError, OSError):
        raise DebianRegistryError('shares_save_failed', '无法保存 Debian 共享目录配置', 500) from None


def insecure_tls_vm_names(state_dir: Path) -> list[str]:
    """Read-only (PLAN_009 rollback aid): Debian VMs whose stored VPN config disables certificate checks.

    Looks only at each registered VM's private bundle (or legacy config) and
    returns names, never node data. Unreadable bundles are listed too, since
    they cannot be shown to be safe.
    """
    names = []
    for name, entry in sorted(load_debian_registry(state_dir)['vms'].items()):
        if not isinstance(entry, dict) or not entry.get('vpn_configured'):
            continue
        try:
            bundle = read_vpn_bundle(state_dir, entry['vm_id'])
        except DebianRegistryError:
            names.append(name)
            continue
        if not isinstance(bundle, dict):
            names.append(name)
            continue
        proxies = bundle.get('mihomo_config', {}).get('proxies')
        if isinstance(proxies, list) and any(
                isinstance(node, dict) and node.get('skip-cert-verify') is True for node in proxies):
            names.append(name)
    return names


def read_vpn_summary(state_dir: Path, vm_id: str) -> dict | None:
    try:
        bundle = read_vpn_bundle(state_dir, vm_id)
    except DebianRegistryError:
        raise
    except (ValueError, OSError):
        raise DebianRegistryError('invalid_vpn_bundle', '虚拟机 VPN 配置记录不可读或已损坏', 500) from None
    if not isinstance(bundle, dict):
        return None
    summary = bundle.get('summary')
    return summary if isinstance(summary, dict) else None


def read_vnc_password(state_dir: Path, vm_id: str) -> str:
    try:
        vdir = vm_dir(state_dir, vm_id)
        secret = registry.read_private(vdir / 'vnc-secret.json')
    except DebianRegistryError:
        raise
    except (ValueError, OSError):
        raise DebianRegistryError('missing_vnc_secret', '虚拟机 VNC 凭证不可读', 500) from None
    if not isinstance(secret, dict) or not isinstance(secret.get('password'), str) or not secret['password']:
        raise DebianRegistryError('missing_vnc_secret', '虚拟机 VNC 凭证不可读', 500)
    return secret['password']


def _purge_vpn_tickets(state_dir: Path, vm_id: str) -> None:
    purge_fn = getattr(vpn_store, 'purge', None)
    if not callable(purge_fn):
        return
    try:
        purge_fn(state_dir, vm_ids=(vm_id,))
    except TypeError:
        try:
            purge_fn(state_dir, vm_id)
        except Exception:
            pass
    except Exception:
        pass


def delete_debian_vm(
    state_dir: Path,
    name: str,
    *,
    confirm_name: str,
    acknowledge_erase: bool,
    pre_delete_check=None,
    defer_win_rmdir: bool = False,
) -> dict:
    if confirm_name != name or acknowledge_erase is not True:
        raise DebianRegistryError('confirmation_required', '请在确认对话框中确认删除该虚拟机', 400)
    trash_dir: Path | None = None
    vm_id: str | None = None
    with registry.state_lock(state_dir):
        data = load_debian_registry(state_dir)
        entry = data['vms'].get(name)
        if entry is None:
            raise DebianRegistryError('unknown_vm', '未知 Debian 虚拟机', 404)
        vm_id = entry['vm_id']
        vdir = vm_dir(state_dir, vm_id)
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
            # Hold exclusive run.lock while atomically renaming vdir into sibling .trash-<uuid>.
            with try_vm_run_lock(vdir):
                if pre_delete_check is not None:
                    pre_delete_check(vdir, entry)
                if pcompat.IS_WINDOWS:
                    # Commit registry removal while holding control.lock (caller), state_lock, and run.lock
                    # so a subsequent rmtree failure never leaves a half-deleted ghost VM in UI!
                    del data['vms'][name]
                    registry.write_private(registry_path(state_dir), data)
                    for child in list(vdir.iterdir()):
                        if child.name in ('run.lock', 'control.lock'):
                            continue
                        if child.is_dir() and not pcompat.is_reparse_or_symlink(child):
                            shutil.rmtree(child, ignore_errors=True)
                        else:
                            try:
                                child.unlink()
                            except OSError:
                                pass
                else:
                    candidate = root_resolved / f'.trash-{uuid.uuid4().hex}'
                    os.rename(str(vdir), str(candidate))
                    registry.sync_directory(root_resolved)
                    trash_dir = candidate
            if pcompat.IS_WINDOWS:
                if not defer_win_rmdir:
                    shutil.rmtree(vdir, ignore_errors=True)
                if vm_id is not None:
                    _purge_vpn_tickets(state_dir, vm_id)
                return {'ok': True, 'deleted': name, 'vm_id': vm_id, 'vdir': str(vdir)}
        else:
            if pre_delete_check is not None:
                pre_delete_check(vdir, entry)
        try:
            del data['vms'][name]
            registry.write_private(registry_path(state_dir), data)
        except Exception:
            if trash_dir is not None and trash_dir.exists() and not vdir.exists():
                try:
                    os.rename(str(trash_dir), str(vdir))
                    registry.sync_directory(root_resolved)
                except OSError:
                    pass
            raise
    if trash_dir is not None and trash_dir.exists():
        shutil.rmtree(trash_dir, ignore_errors=True)
    if vm_id is not None:
        _purge_vpn_tickets(state_dir, vm_id)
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
