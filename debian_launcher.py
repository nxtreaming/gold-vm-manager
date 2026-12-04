#!/usr/bin/env python3
"""Per-VM protected launcher for native Debian 13 ARM64 VMs.

Runs Red Hat verified gvproxy + DebianPacketPolicy (atop unmodified packet_policy.py)
+ GoldDebianVM (Apple Virtualization.framework) with zero Tart dependency.
Never writes VNC secrets into 0755 scripts or guest login passwords, never auto-kills
on graceful SIGUSR2 shutdown, and never falls back to host networking.
"""
from __future__ import annotations

import argparse
import base64
import errno
import json
import os
from pathlib import Path
import secrets
import selectors
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

import debian_artifacts as artifacts
import debian_policy
import debian_registry as dreg
import iso9660_builder
import managed_registry as registry
import platform_compat as pcompat
import qemu_net_relay
import win_share_server

GUEST_IP = '192.168.127.2'
GATEWAY_IP = '192.168.127.1'
HOST_IP = '192.168.127.254'
GATEWAY_MAC = '5a:94:ef:e4:0c:dd'
GUEST_VNC_PORT = 5901
GUEST_MIHOMO_PORT = 7890


def _probe_rfb(port: int, timeout: float = 0.8) -> str | None:
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = sock.recv(32)
            if banner.startswith(b'RFB '):
                return banner.decode('ascii', errors='replace').strip()
    except OSError:
        return None
    return None


def _build_guest_boot_script(
    *,
    network_mode: str,
    share_mounts: list[tuple[str, str, bool]],
    share_transport: str = 'virtiofs',
    share_port: int | None = None,
    secrets_nonce: str = '',
) -> str:
    """Return a secret-free bash boot script injected via cloud-init seed ISO.

    VNC credentials are NEVER embedded here and golduser's login password is NEVER set.
    - On macOS VZ (`virtiofs`): VNC/VPN secrets arrive via private 0700/0600 read-only
      VirtioFS shares (`gvm-vnc`, `gvm-vpn`) and are unmounted immediately.
    - On Windows QEMU (`qemu-iso-davfs`): VNC/VPN/share secrets arrive via a separate
      private read-only ISO (`LABEL=GVMSECRETS`), consumed, unmounted immediately,
      and ejected via QMP once VNC is ready.
    """
    if share_transport == 'virtiofs':
        mount_lines = ['mkdir -p /mnt/shared']
        for tag, name, read_only in share_mounts:
            safe_dest = '/mnt/shared/' + name.replace('/', '_')
            opts = 'ro' if read_only else 'rw'
            q_dest = shlex.quote(safe_dest)
            q_tag = shlex.quote(tag)
            mount_lines.append(
                f'mkdir -p {q_dest} && mount -t virtiofs -o {opts} {q_tag} {q_dest} 2>/dev/null || true'
            )
        mount_block = '\n'.join(mount_lines)
        secret_preamble = ''
        vpn_source_block = """# Start per-VM Mihomo core from read-only VirtioFS share gvm-vpn
mkdir -p /run/gold-vpn /etc/mihomo
chmod 0700 /run/gold-vpn /etc/mihomo
mount -t virtiofs -o ro gvm-vpn /run/gold-vpn 2>/dev/null || true
if [ -x /run/gold-vpn/mihomo ] && [ -f /run/gold-vpn/config.yaml ]; then
  install -m 0755 /run/gold-vpn/mihomo /usr/local/bin/mihomo
  install -m 0600 /run/gold-vpn/config.yaml /etc/mihomo/config.yaml
  umount /run/gold-vpn 2>/dev/null || true
  modprobe tun 2>/dev/null || true
  pkill -x mihomo 2>/dev/null || true
  nohup /usr/local/bin/mihomo -d /etc/mihomo -f /etc/mihomo/config.yaml >/var/log/mihomo-gold.log 2>&1 &
  sleep 1
fi"""
        vnc_secret_block = """# Provision VNC-only secret from private 0700 VirtioFS share gvm-vnc and unmount immediately.
mkdir -p /run/gold-vnc /home/golduser/.vnc /home/golduser/.config/openbox
chmod 0700 /run/gold-vnc /home/golduser/.vnc
mount -t virtiofs -o ro gvm-vnc /run/gold-vnc 2>/dev/null || true
if [ -f /run/gold-vnc/vnc-pass ]; then
  vncpasswd -f < /run/gold-vnc/vnc-pass > /home/golduser/.vnc/passwd
  chown -R golduser:golduser /home/golduser/.vnc /home/golduser/.config
  chmod 0600 /home/golduser/.vnc/passwd
fi
umount /run/gold-vnc 2>/dev/null || true
rmdir /run/gold-vnc 2>/dev/null || true"""
        secret_cleanup = ''
    elif share_transport == 'qemu-iso-davfs':
        secret_preamble = """# Mount private read-only GVMSECRETS ISO once, consume secrets, then unmount.
mkdir -p /run/gold-secrets /etc/mihomo /home/golduser/.vnc /home/golduser/.config/openbox
chmod 0700 /run/gold-secrets /etc/mihomo /home/golduser/.vnc
mount -t iso9660 -o ro LABEL=GVMSECRETS /run/gold-secrets 2>/dev/null || true"""
        mount_lines = ['mkdir -p /mnt/shared']
        if share_mounts and share_port is not None:
            mount_lines.append(
                'if [ -f /run/gold-secrets/dav-secret ] && command -v mount.davfs >/dev/null; then\n'
                '  mkdir -p /etc/davfs2\n'
                '  chmod 0700 /etc/davfs2\n'
                '  touch /etc/davfs2/davfs2.conf\n'
                '  grep -qxF "use_locks 0" /etc/davfs2/davfs2.conf || echo "use_locks 0" >> /etc/davfs2/davfs2.conf\n'
                '  DAV_PASS="$(tr -d "\\r\\n" < /run/gold-secrets/dav-secret)"\n'
                '  : > /etc/davfs2/secrets\n'
                '  chmod 0600 /etc/davfs2/secrets'
            )
            for _tag, name, read_only in share_mounts:
                safe_name = name.replace('/', '_')
                safe_dest = '/mnt/shared/' + safe_name
                opts = 'ro' if read_only else 'rw'
                q_dest = shlex.quote(safe_dest)
                q_url = shlex.quote(f'http://{HOST_IP}:{share_port}/{safe_name}/')
                mount_lines.append(
                    f'  printf "%s goldshare %s\\n" {q_dest} "$DAV_PASS" >> /etc/davfs2/secrets\n'
                    f'  mkdir -p {q_dest} && (mount -t davfs -o {opts},uid=golduser,gid=golduser,file_mode=0644,dir_mode=0755 {q_url} {q_dest} '
                    f'&& ([ -w /dev/ttyS0 ] && echo "gold-share-mounted: {safe_name}" > /dev/ttyS0 || true) '
                    f'|| ([ -w /dev/ttyS0 ] && echo "gold-share-mount-failed: {safe_name}" > /dev/ttyS0 || true))'
                )
            mount_lines.append('  unset DAV_PASS\nfi')
        mount_block = '\n'.join(mount_lines)
        vpn_source_block = """# Start per-VM Mihomo core from private GVMSECRETS ISO
if [ -f /run/gold-secrets/mihomo ] && [ -f /run/gold-secrets/config.yaml ]; then
  install -m 0755 /run/gold-secrets/mihomo /usr/local/bin/mihomo
  install -m 0600 /run/gold-secrets/config.yaml /etc/mihomo/config.yaml
  modprobe tun 2>/dev/null || true
  pkill -x mihomo 2>/dev/null || true
  nohup /usr/local/bin/mihomo -d /etc/mihomo -f /etc/mihomo/config.yaml >/var/log/mihomo-gold.log 2>&1 &
  sleep 1
fi"""
        vnc_secret_block = """# Provision VNC-only secret from private GVMSECRETS ISO
if [ -f /run/gold-secrets/vnc-pass ]; then
  vncpasswd -f < /run/gold-secrets/vnc-pass > /home/golduser/.vnc/passwd
  chown -R golduser:golduser /home/golduser/.vnc /home/golduser/.config
  chmod 0600 /home/golduser/.vnc/passwd
fi"""
        nonce_line = (
            f'([ -w /dev/ttyS0 ] && echo "GVM_SECRETS_CONSUMED={secrets_nonce}" > /dev/ttyS0) || true\n'
            if secrets_nonce else ''
        )
        secret_cleanup = (
            'umount /run/gold-secrets 2>/dev/null || true\n'
            'rmdir /run/gold-secrets 2>/dev/null || true\n'
            + nonce_line
        )
    else:
        raise ValueError(f'Unsupported share_transport: {share_transport}')

    if network_mode == 'protected':
        vpn_block = f"""
{vpn_source_block}
export http_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"
export https_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"
export HTTP_PROXY="$http_proxy"
export HTTPS_PROXY="$https_proxy"
export ALL_PROXY="socks5h://127.0.0.1:{GUEST_MIHOMO_PORT}"
# Older templates acquire the desktop input method through the guest proxy.
ime_packages=({' '.join(artifacts.PINYIN_PACKAGES)})
if ! dpkg-query -W -f='${{db:Status-Status}}\\n' "${{ime_packages[@]}}" 2>/dev/null | grep -xc installed | grep -qx "${{#ime_packages[@]}}"; then
  touch /run/gold-ime-preparing
  (
    trap 'rm -f /run/gold-ime-preparing' EXIT
    export DEBIAN_FRONTEND=noninteractive
    apt_opts=(-o "Acquire::http::Proxy=$http_proxy" -o "Acquire::https::Proxy=$https_proxy"
              -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o DPkg::Lock::Timeout=60)
    apt-get "${{apt_opts[@]}}" update && apt-get "${{apt_opts[@]}}" install -y --no-install-recommends "${{ime_packages[@]}}"
  ) >/var/log/gold-ime-install.log 2>&1 &
fi
# Detect the public exit through the same explicit proxy the desktop uses.
# Start independently so a slow geolocation service cannot delay VNC.
(
  log_console() {{
    if [ -w /dev/hvc0 ]; then echo "$1" > /dev/hvc0
    elif [ -w /dev/ttyS0 ]; then echo "$1" > /dev/ttyS0
    fi
  }}
  lookup() {{
    curl --disable --fail --silent --show-error --noproxy '' --proxy "$https_proxy" \\
      --connect-timeout 5 --max-time 12 --max-filesize 4096 "$1"
  }}
  for delay in 0 5 30 120; do
    sleep "$delay"
    zone=$(lookup https://ipapi.co/timezone/) || zone=''
    if ! [[ "$zone" =~ ^[A-Za-z0-9_+/-]+$ ]]; then
      zone=$(lookup 'https://ipwho.is/?fields=success,timezone.id' | \\
        python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["timezone"]["id"] if d["success"] else "")') || continue
    fi
    [[ "$zone" =~ ^[A-Za-z0-9_+/-]+$ ]] || continue
    timedatectl list-timezones | grep -Fx -- "$zone" >/dev/null || continue
    timedatectl set-timezone "$zone" || continue
    actual=$(timedatectl show --property=Timezone --value)
    if [[ "$actual" == "$zone" ]]; then
      log_console "gold-vpn-timezone: applied $actual"
      exit 0
    fi
  done
  log_console "gold-vpn-timezone: could not synchronize via proxy"
) </dev/null >/var/log/gold-vpn-timezone.log 2>&1 &
cat <<'WRAP' > /usr/local/bin/gold-browser
#!/usr/bin/env bash
exec /usr/bin/chromium --no-sandbox --disable-gpu --password-store=basic --no-first-run --no-default-browser-check --proxy-server="http://127.0.0.1:{GUEST_MIHOMO_PORT}" "$@"
WRAP
chmod 0755 /usr/local/bin/gold-browser
"""
        proxy_exports = (
            f'  export http_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export https_proxy="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export HTTP_PROXY="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export HTTPS_PROXY="http://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
            f'  export ALL_PROXY="socks5h://127.0.0.1:{GUEST_MIHOMO_PORT}"\n'
        )
    else:
        vpn_block = """
# Offline sandbox mode: no external egress and no host proxy forwarding.
pkill -x mihomo 2>/dev/null || true
cat <<'WRAP' > /usr/local/bin/gold-browser
#!/usr/bin/env bash
exec /usr/bin/chromium --no-sandbox --disable-gpu --password-store=basic --no-first-run --no-default-browser-check "$@"
WRAP
chmod 0755 /usr/local/bin/gold-browser
"""
        proxy_exports = ''

    return f"""#!/usr/bin/env bash
set -u
{secret_preamble}
{mount_block}
{vpn_block}

{vnc_secret_block}
{secret_cleanup}

pkill -f Xtigervnc 2>/dev/null || true
su - golduser -c '
  cat <<'"'"'OBMENU'"'"' > "$HOME/.config/openbox/menu.xml"
<?xml version="1.0" encoding="UTF-8"?>
<openbox_menu xmlns="http://openbox.org/3.4/menu">
  <menu id="root-menu" label="Gold Debian">
    <menu id="client-list-combined-menu" />
    <separator />
    <item label="启动 Claude Desktop">
      <action name="Execute"><command>claude-desktop --no-sandbox --disable-gpu --password-store=basic</command></action>
    </item>
    <item label="打开 Chromium 浏览器">
      <action name="Execute"><command>/usr/local/bin/gold-browser</command></action>
    </item>
    <item label="切换中英文输入（Ctrl + ;）">
      <action name="Execute"><command>fcitx5-remote -t</command></action>
    </item>
    <item label="打开终端 (lxterminal)">
      <action name="Execute"><command>lxterminal</command></action>
    </item>
  </menu>
</openbox_menu>
OBMENU
  export DISPLAY=:1
  export XMODIFIERS=@im=fcitx GTK_IM_MODULE=fcitx QT_IM_MODULE=fcitx
  export LC_CTYPE=C.UTF-8
  ime_dir="$HOME/.config/fcitx5"
  mkdir -p "$ime_dir"
  if [ ! -e "$ime_dir/profile" ]; then
    cat > "$ime_dir/profile" <<PROFILE
[Groups/0]
Name=Default
Default Layout=us
DefaultIM=pinyin

[Groups/0/Items/0]
Name=keyboard-us

[Groups/0/Items/1]
Name=pinyin

[GroupOrder]
0=Default
PROFILE
  fi
  if [ ! -e "$ime_dir/config" ]; then
    cat > "$ime_dir/config" <<CONFIG
[Behavior]
ActiveByDefault=True

[Hotkey/TriggerKeys]
0=Control+space
1=Control+semicolon
CONFIG
  fi
{proxy_exports}  export BROWSER=/usr/local/bin/gold-browser
  Xtigervnc :1 -SecurityTypes VncAuth -PasswordFile "$HOME/.vnc/passwd" -localhost no -geometry 1440x900 -dpi 96 >/tmp/vnc.log 2>&1 &
  sleep 1.2
  eval "$(dbus-launch --sh-syntax)"
  xdg-mime default gold-browser.desktop x-scheme-handler/http x-scheme-handler/https 2>/dev/null || true
  xsetroot -solid "#1c1c1e" 2>/dev/null || true
  openbox >/tmp/openbox.log 2>&1 &
  sleep 0.8
  tint2 >/tmp/tint2.log 2>&1 &
  while [ -e /run/gold-ime-preparing ]; do sleep 1; done
  if command -v fcitx5 >/dev/null; then
    fcitx5 -d >/tmp/gold-ime-session.log 2>&1
  fi
  claude-desktop --no-sandbox --disable-gpu --password-store=basic >/tmp/claude-desk.log 2>&1 &
' >/dev/null 2>&1 &
"""


def build_seed_iso(
    seed_iso: Path,
    *,
    work_root: Path,
    instance_id: str,
    hostname: str,
    boot_script: str,
) -> None:
    meta_data = f'instance-id: {instance_id}\nlocal-hostname: {hostname}\n'
    b64 = base64.b64encode(boot_script.encode('utf-8')).decode('ascii')
    user_data = (
        '#cloud-config\n'
        'write_files:\n'
        '  - path: /usr/local/bin/gold-start-gui.sh\n'
        "    permissions: '0755'\n"
        '    encoding: b64\n'
        f'    content: {b64}\n'
        'runcmd:\n'
        '  - [bash, /usr/local/bin/gold-start-gui.sh]\n'
    )
    if pcompat.IS_WINDOWS or not Path('/usr/bin/hdiutil').is_file():
        iso9660_builder.write_iso_file(
            seed_iso,
            'cidata',
            {
                'meta-data': meta_data.encode('utf-8'),
                'user-data': user_data.encode('utf-8'),
            },
        )
        return

    tmp = Path(tempfile.mkdtemp(prefix='seed-', dir=str(work_root)))
    os.chmod(tmp, 0o700)
    try:
        (tmp / 'meta-data').write_text(meta_data, encoding='utf-8')
        (tmp / 'user-data').write_text(user_data, encoding='utf-8')
        res = subprocess.run(
            ['/usr/bin/hdiutil', 'makehybrid', '-iso', '-joliet',
             '-default-volume-name', 'cidata', '-o', str(seed_iso), str(tmp)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False,
        )
        if res.returncode != 0:
            raise RuntimeError('Failed to build cloud-init seed ISO')
        os.chmod(seed_iso, 0o600)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def build_qemu_vm_command(
    *,
    qemu_bin: Path,
    ovmf_code: Path,
    efi_vars: Path,
    disk_path: Path,
    disk_format: str,
    seed_iso: Path,
    secrets_iso: Path,
    mac: str,
    cpus: int,
    memory_mib: int,
    relay_port: int,
    qmp_socket: Path | None = None,
    qmp_port: int | None = None,
    serial_log: Path,
    accel: str | None = None,
    cpu: str | None = None,
    start_paused: bool = True,
) -> list[str]:
    """Construct the hardened QEMU command line for a Windows Debian 13 AMD64 VM.

    Uses either a reverse-connect loopback QMP client (`qmp_port`, accepted exclusively from
    the spawned QEMU PID via `QmpReverseServer` — never an unauthenticated QEMU server port)
    or a private AF_UNIX QMP socket (`qmp_socket`), disables HMP monitor (`-monitor none`),
    disables user config (`-no-user-config`), and starts paused (`-S`) until QMP connects and
    issues `cont`.
    """
    if qmp_port is not None:
        qmp_chardev = f'socket,id=qmp0,host=127.0.0.1,port={int(qmp_port)}'
    elif qmp_socket is not None:
        qmp_chardev = f'socket,id=qmp0,path={qmp_socket},server=on,wait=off'
    else:
        raise ValueError('Either qmp_port or qmp_socket is required')
    eff_accel = pcompat.windows_qemu_accel() if accel is None else accel
    eff_cpu = pcompat.windows_qemu_cpu() if cpu is None else cpu
    cmd = [
        str(qemu_bin),
        '-no-user-config',
        '-machine', f'q35,accel={eff_accel}',
        '-cpu', eff_cpu,
        '-smp', str(cpus),
        '-m', str(memory_mib),
        '-nodefaults',
        '-display', 'none',
        '-monitor', 'none',
        '-drive', f'if=pflash,format=raw,readonly=on,file={ovmf_code}',
        '-drive', f'if=pflash,format=raw,file={efi_vars}',
        '-drive', f'if=virtio,format={disk_format},file={disk_path}',
        '-drive', f'id=cd-seed,if=none,media=cdrom,readonly=on,format=raw,file={seed_iso}',
        '-device', 'ide-cd,bus=ide.0,id=dev-seed,drive=cd-seed',
        '-drive', f'id=cd-secrets,if=none,media=cdrom,readonly=on,format=raw,file={secrets_iso}',
        '-device', 'ide-cd,bus=ide.1,id=dev-secrets,drive=cd-secrets',
        '-netdev', f'socket,id=net0,connect=127.0.0.1:{relay_port}',
        '-device', f'virtio-net-pci,netdev=net0,mac={mac}',
        '-device', 'virtio-rng-pci',
        '-chardev', qmp_chardev,
        '-mon', 'chardev=qmp0,mode=control',
        '-serial', f'file:{serial_log}',
    ]
    if start_paused:
        cmd.append('-S')
    return cmd


def _offline_policy(guest_mac: str, *, host_share_port: int | None = None) -> debian_policy.DebianPacketPolicy:
    """First-class zero-egress Debian policy constructed with no external endpoints."""
    return debian_policy.DebianPacketPolicy(
        guest_mac,
        (),
        vnc_port=GUEST_VNC_PORT,
        offline=True,
        guest_ip=GUEST_IP,
        gateway_ip=GATEWAY_IP,
        gateway_mac=GATEWAY_MAC,
        host_ip=HOST_IP,
        host_share_port=host_share_port,
    )


def _write_status(vdir: Path, payload: dict) -> None:
    registry.write_private(vdir / 'status.json', payload)


def _stop_proc(proc: subprocess.Popen | None, signum: int = signal.SIGTERM, timeout: float = 12.0) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        if pcompat.IS_WINDOWS:
            proc.terminate()
        else:
            proc.send_signal(signum)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    except (ProcessLookupError, OSError):
        pass


def _run_vm_windows_qemu(
    *,
    state_dir: Path,
    source_dir: Path,
    vm_id: str,
    network_mode: str,
    self_test: bool = False,
) -> int:
    vdir = dreg.vm_dir(state_dir, vm_id)
    registry.safe_path(vdir, must_exist=True)

    lock_path = vdir / 'run.lock'
    if pcompat.is_reparse_or_symlink(lock_path):
        raise RuntimeError('Refusing symlinked run.lock')
    lock_fd = pcompat.open_nofollow(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        pcompat.lock_fd_exclusive(lock_fd, blocking=False)
    except BlockingIOError:
        os.close(lock_fd)
        print('Debian VM is already running', file=sys.stderr, flush=True)
        return 3

    shutdown_req = vdir / 'shutdown.request'
    forcestop_req = vdir / 'forcestop.request'
    for ctrl in (shutdown_req, forcestop_req):
        try:
            ctrl.unlink()
        except FileNotFoundError:
            pass

    status: dict = {
        'version': 1,
        'vm_id': vm_id,
        'state': 'starting',
        'network_mode': network_mode,
        'network_protected': True,
        'launcher_pid': os.getpid(),
        'vm_pid': None,
        'gvproxy_pid': None,
        'vnc_port': None,
        'vnc_ready': False,
        'started_unix': time.time(),
        'active_shares': [],
        'packet_stats': {},
        'exit_code': None,
    }
    _write_status(vdir, status)

    policy: debian_policy.DebianPacketPolicy | None = None
    backend: subprocess.Popen | None = None
    child: subprocess.Popen | None = None
    job_obj = pcompat.WindowsJobObject()
    relay: qemu_net_relay.QemuPacketRelay | None = None
    qmp_srv: qemu_net_relay.QmpReverseServer | None = None
    qmp: qemu_net_relay.QmpClient | None = None
    share_server: win_share_server.LoopbackShareServer | None = None
    backend_log = None
    run_dir: Path | None = None
    secrets_iso: Path | None = None
    probe_stop = threading.Event()
    force_stop = False
    graceful_requested = False

    try:
        config = registry.read_private(vdir / 'config.json')
        if not isinstance(config, dict) or config.get('vm_id') != vm_id:
            raise RuntimeError('Invalid Debian VM config.json')

        tcg_dev = pcompat.windows_tcg_dev_enabled()
        if pcompat.IS_WINDOWS and not tcg_dev and not pcompat.check_whpx_available():
            raise RuntimeError('Windows Hypervisor Platform (WHPX) is not enabled')

        qemu_bin = artifacts.locate_qemu_binary(state_dir, source_dir=source_dir)
        ovmf = artifacts.locate_ovmf_firmware(state_dir, source_dir=source_dir)
        if qemu_bin is None or ovmf is None:
            raise RuntimeError('QEMU or OVMF UEFI firmware missing')
        ovmf_code, _ovmf_vars_tpl = ovmf
        gvproxy_bin = artifacts.ensure_debian_gvproxy(state_dir, allow_download=False, source_dir=source_dir)

        mac = str(config['mac'])
        vnc_port = int(config['vnc_port'])
        cpus = int(config['cpus'])
        memory_mib = int(config['memory_gib']) * 1024
        disk_path = dreg.vm_disk_path(state_dir, vm_id, config)
        disk_format = 'qcow2' if disk_path.suffix.lower() == '.qcow2' else 'raw'
        status['vnc_port'] = vnc_port
        vnc_password = dreg.read_vnc_password(state_dir, vm_id)

        configured_shares = dreg.read_debian_shares(state_dir, vm_id)
        enabled_shares = [s for s in configured_shares if s.get('enabled', True)]
        share_port: int | None = None
        if enabled_shares:
            share_server = win_share_server.LoopbackShareServer(enabled_shares)
            share_server.start()
            share_port = share_server.port

        if network_mode == 'protected':
            bundle = dreg.read_vpn_bundle(state_dir, vm_id)
            if bundle is None:
                raise RuntimeError('Protected mode requires validated atomic vpn-bundle.json')
            endpoints = [tuple(ep) for ep in bundle['endpoints']]
            mihomo_cfg = bundle['mihomo_config']
            policy = debian_policy.DebianPacketPolicy(
                mac,
                endpoints,
                vnc_port=GUEST_VNC_PORT,
                offline=False,
                guest_ip=GUEST_IP,
                gateway_ip=GATEWAY_IP,
                gateway_mac=GATEWAY_MAC,
                host_ip=HOST_IP,
                host_share_port=share_port,
            )
            mihomo_bin = artifacts.ensure_mihomo_linux(state_dir, allow_download=False, arch='amd64')
        elif network_mode == 'offline':
            mihomo_cfg = None
            mihomo_bin = None
            policy = _offline_policy(mac, host_share_port=share_port)
        else:
            raise RuntimeError('Unsupported network mode: ' + network_mode)

        work_base = artifacts.tmp_root(state_dir)
        # Clean up any stale run directories left behind by prior crashed runs of this VM.
        for stale in work_base.glob(f'run-{vm_id[:8]}-*'):
            if stale.is_dir() and not pcompat.is_reparse_or_symlink(stale):
                shutil.rmtree(stale, ignore_errors=True)
        run_dir = Path(tempfile.mkdtemp(prefix=f'run-{vm_id[:8]}-', dir=str(work_base))).resolve(strict=True)
        pcompat.harden_private_path(run_dir, is_dir=True)

        status['active_shares'] = enabled_shares
        status['packet_stats'] = policy.snapshot()
        _write_status(vdir, status)

        guest_mounts = [(f'gvm-s{idx}', sh['name'], bool(sh['read_only'])) for idx, sh in enumerate(enabled_shares)]
        secret_files: dict[str, bytes] = {
            'vnc-pass': (vnc_password + '\n').encode('utf-8'),
        }
        if network_mode == 'protected':
            assert mihomo_bin is not None and mihomo_cfg is not None
            secret_files['mihomo'] = mihomo_bin.read_bytes()
            secret_files['config.yaml'] = (
                json.dumps(mihomo_cfg, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n'
            ).encode('utf-8')
        if share_server is not None:
            secret_files['dav-secret'] = (share_server.password + '\n').encode('utf-8')

        secrets_nonce = secrets.token_hex(16)
        secrets_iso = run_dir / 'secrets.iso'
        iso9660_builder.write_iso_file(secrets_iso, 'GVMSECRETS', secret_files)

        seed_iso = run_dir / 'seed.iso'
        boot_script = _build_guest_boot_script(
            network_mode=network_mode,
            share_mounts=guest_mounts,
            share_transport='qemu-iso-davfs',
            share_port=share_port,
            secrets_nonce=secrets_nonce,
        )
        build_seed_iso(
            seed_iso,
            work_root=run_dir,
            instance_id=f'gold-deb-{vm_id[:8]}-{int(time.time())}',
            hostname=f'gold-{vm_id[:8]}',
            boot_script=boot_script,
        )

        gv_port = qemu_net_relay.reserve_loopback_port()
        qmp_srv = qemu_net_relay.QmpReverseServer(
            timeout=5.0,
            peer_pid_lookup_fn=pcompat.lookup_loopback_peer_pid if pcompat.IS_WINDOWS else None,
        )
        serial_log = vdir / 'serial.log'

        gv_cfg = run_dir / 'gv.yaml'
        gv_cfg.write_text(
            'stack:\n'
            '  subnet: "192.168.127.0/24"\n'
            f'  gatewayIP: "{GATEWAY_IP}"\n'
            f'  deviceIP: "{GUEST_IP}"\n'
            f'  hostIP: "{HOST_IP}"\n'
            f'  gatewayMacAddress: "{GATEWAY_MAC}"\n'
            '  dhcpStaticLeases:\n'
            f'    "{GUEST_IP}": "{mac}"\n'
            '  forwards:\n'
            f'    "127.0.0.1:{vnc_port}": "{GUEST_IP}:{GUEST_VNC_PORT}"\n',
            encoding='utf-8',
        )

        # Note: Do NOT expose gvproxy `--services` on loopback TCP (prevents dynamic port-forward abuse).
        backend_log = (run_dir / 'gvproxy.log').open('wb')
        backend = subprocess.Popen(
            [str(gvproxy_bin), '--config', str(gv_cfg),
             '--listen-qemu', f'tcp://127.0.0.1:{gv_port}',
             '--mtu', '1500'],
            stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT,
            **pcompat.popen_hidden_kwargs(),
        )
        job_obj.assign(backend.pid)

        relay = qemu_net_relay.QemuPacketRelay(
            gvproxy_port=gv_port,
            policy=policy,
            expected_peer_pid_fn=lambda: child.pid if child is not None else None,
            peer_pid_lookup_fn=pcompat.lookup_loopback_peer_pid if pcompat.IS_WINDOWS else None,
        )
        relay.connect_backend(timeout=15.0, expected_backend_pid=backend.pid)

        cmd = build_qemu_vm_command(
            qemu_bin=qemu_bin,
            ovmf_code=ovmf_code,
            efi_vars=vdir / 'efi-vars.bin',
            disk_path=disk_path,
            disk_format=disk_format,
            seed_iso=seed_iso,
            secrets_iso=secrets_iso,
            mac=mac,
            cpus=cpus,
            memory_mib=memory_mib,
            relay_port=relay.listen_port,
            qmp_port=qmp_srv.listen_port,
            serial_log=serial_log,
            accel=pcompat.windows_qemu_accel(),
            cpu=pcompat.windows_qemu_cpu(),
            start_paused=True,
        )
        child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, cwd=str(qemu_bin.parent), **pcompat.popen_hidden_kwargs())
        job_obj.assign(child.pid)
        status.update(state='starting', vm_pid=child.pid, gvproxy_pid=backend.pid)
        _write_status(vdir, status)

        qmp = qmp_srv.accept_client(expected_pid=child.pid, deadline_seconds=15.0)
        qmp.cont()
        status['state'] = 'running'
        _write_status(vdir, status)

        vnc_banner: list[str] = []

        def _probe_loop() -> None:
            while not probe_stop.is_set() and not vnc_banner:
                banner = _probe_rfb(vnc_port, timeout=0.8)
                if banner:
                    vnc_banner.append(banner)
                    return
                probe_stop.wait(0.8)

        threading.Thread(target=_probe_loop, daemon=True).start()

        last_status_flush = time.monotonic()
        t_start = last_status_flush
        sent_acpi = False
        ejected_secrets = False
        secrets_marker = f'GVM_SECRETS_CONSUMED={secrets_nonce}'

        def _eject_and_wipe_secrets() -> None:
            nonlocal ejected_secrets
            if ejected_secrets:
                return
            ejected_secrets = True
            try:
                assert qmp is not None
                qmp.eject_device('dev-secrets', force=True)
            except Exception:
                pass
            if secrets_iso is not None and secrets_iso.exists():
                try:
                    secrets_iso.unlink()
                except OSError:
                    pass

        while child.poll() is None and not force_stop:
            now = time.monotonic()

            if forcestop_req.exists():
                force_stop = True
                break

            if not graceful_requested and shutdown_req.exists():
                graceful_requested = True

            if graceful_requested and not sent_acpi:
                sent_acpi = True
                try:
                    qmp.system_powerdown()
                except Exception:
                    pass
                status['state'] = 'stopping'
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now

            if not ejected_secrets and serial_log.is_file():
                try:
                    if secrets_marker in serial_log.read_text(encoding='utf-8', errors='replace'):
                        _eject_and_wipe_secrets()
                except OSError:
                    pass

            if not status['vnc_ready'] and vnc_banner:
                status['vnc_ready'] = True
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now
                _eject_and_wipe_secrets()
                if self_test and not sent_acpi:
                    graceful_requested = True

            if self_test and not status['vnc_ready'] and now - t_start > 90.0:
                raise RuntimeError('Self-test timeout waiting for VNC RFB banner')
            if self_test and sent_acpi and now - t_start > 130.0:
                raise RuntimeError('Self-test timeout waiting for graceful ACPI poweroff')

            if now - last_status_flush >= 3.0:
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now

            relay.step(timeout=0.05)

            if (
                relay.vm_closed
                and not graceful_requested
                and relay.vm_closed_at is not None
                and (time.monotonic() - relay.vm_closed_at) > 15.0
                and child.poll() is None
            ):
                raise RuntimeError('VM network peer closed unexpectedly while VM is still running')

        if force_stop and child.poll() is None:
            try:
                if qmp is not None:
                    qmp.quit()
            except Exception:
                pass
            _stop_proc(child, timeout=8.0)

        rc = child.poll()
        status['exit_code'] = rc
        if not force_stop and rc not in (0, None):
            status['state'] = 'failed'
            status['error_type'] = f'vm_exit_{rc}'
            return 1
        status['state'] = 'stopped'
        return 0
    except Exception as exc:
        status['state'] = 'failed-closed'
        status['error_type'] = type(exc).__name__
        print(f'[debian_launcher] Failed closed ({type(exc).__name__}): {exc}', file=sys.stderr, flush=True)
        return 1
    finally:
        probe_stop.set()
        if qmp is not None:
            qmp.close()
        if qmp_srv is not None:
            qmp_srv.close()
        if relay is not None:
            relay.close()
        if child is not None and child.poll() is None:
            _stop_proc(child, timeout=10.0)
        _stop_proc(backend, timeout=5.0)
        job_obj.terminate_all()
        job_obj.close()
        if share_server is not None:
            try:
                share_server.stop()
            except Exception:
                pass
        if backend_log is not None:
            backend_log.close()
        for ctrl in (shutdown_req, forcestop_req):
            try:
                ctrl.unlink()
            except FileNotFoundError:
                pass
        if run_dir is not None:
            shutil.rmtree(run_dir, ignore_errors=True)
        status['ended_unix'] = time.time()
        if policy is not None:
            status['packet_stats'] = policy.snapshot()
        try:
            _write_status(vdir, status)
        finally:
            try:
                pcompat.unlock_fd(lock_fd)
            except OSError:
                pass
            os.close(lock_fd)


def run_vm(
    *,
    state_dir: Path,
    source_dir: Path,
    vm_id: str,
    network_mode: str,
    self_test: bool = False,
) -> int:
    if pcompat.IS_WINDOWS:
        return _run_vm_windows_qemu(
            state_dir=state_dir,
            source_dir=source_dir,
            vm_id=vm_id,
            network_mode=network_mode,
            self_test=self_test,
        )
    os.umask(0o077)
    vdir = dreg.vm_dir(state_dir, vm_id)
    registry.safe_path(vdir, must_exist=True)

    # Acquire exclusive run lock IMMEDIATELY before any compile/validation work.
    lock_path = vdir / 'run.lock'
    if lock_path.is_symlink():
        raise RuntimeError('Refusing symlinked run.lock')
    lock_fd = pcompat.open_nofollow(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        pcompat.lock_fd_exclusive(lock_fd, blocking=False)
    except BlockingIOError:
        os.close(lock_fd)
        print('Debian VM is already running', file=sys.stderr, flush=True)
        return 3

    status: dict = {
        'version': 1,
        'vm_id': vm_id,
        'state': 'starting',
        'network_mode': network_mode,
        'network_protected': True,
        'launcher_pid': os.getpid(),
        'vm_pid': None,
        'gvproxy_pid': None,
        'vnc_port': None,
        'vnc_ready': False,
        'started_unix': time.time(),
        'active_shares': [],
        'packet_stats': {},
        'exit_code': None,
    }
    _write_status(vdir, status)

    policy: debian_policy.DebianPacketPolicy | None = None
    backend: subprocess.Popen | None = None
    child: subprocess.Popen | None = None
    host_sock = vm_sock = backend_sock = None
    backend_log = None
    run_dir: Path | None = None
    sock_dir: Path | None = None
    sel = selectors.DefaultSelector()
    probe_stop = threading.Event()
    force_stop = False
    graceful_requested = False

    try:
        config = registry.read_private(vdir / 'config.json')
        if not isinstance(config, dict) or config.get('vm_id') != vm_id:
            raise RuntimeError('Invalid Debian VM config.json')

        mac = str(config['mac'])
        vnc_port = int(config['vnc_port'])
        cpus = int(config['cpus'])
        memory_mib = int(config['memory_gib']) * 1024
        status['vnc_port'] = vnc_port
        vnc_password = dreg.read_vnc_password(state_dir, vm_id)

        helper_bin = artifacts.ensure_helper_binary(source_dir, artifacts.debian_root(state_dir) / 'bin')
        gvproxy_bin = artifacts.ensure_debian_gvproxy(state_dir, allow_download=False)

        if network_mode == 'protected':
            bundle = dreg.read_vpn_bundle(state_dir, vm_id)
            if bundle is None:
                raise RuntimeError('Protected mode requires validated atomic vpn-bundle.json')
            endpoints = [tuple(ep) for ep in bundle['endpoints']]
            mihomo_cfg = bundle['mihomo_config']
            policy = debian_policy.DebianPacketPolicy(
                mac,
                endpoints,
                vnc_port=GUEST_VNC_PORT,
                offline=False,
                guest_ip=GUEST_IP,
                gateway_ip=GATEWAY_IP,
                gateway_mac=GATEWAY_MAC,
            )
            mihomo_bin = artifacts.ensure_mihomo_linux(state_dir, allow_download=False)
        elif network_mode == 'offline':
            mihomo_cfg = None
            mihomo_bin = None
            policy = _offline_policy(mac)
        else:
            raise RuntimeError('Unsupported network mode: ' + network_mode)

        configured_shares = dreg.read_debian_shares(state_dir, vm_id)
        enabled_shares = [s for s in configured_shares if s.get('enabled', True)]

        work_base = artifacts.tmp_root(state_dir)
        run_dir = Path(tempfile.mkdtemp(prefix=f'run-{vm_id[:8]}-', dir=str(work_base))).resolve(strict=True)
        os.chmod(run_dir, 0o700)

        status['active_shares'] = enabled_shares
        status['packet_stats'] = policy.snapshot()
        _write_status(vdir, status)

        def _on_signal(signum: int, _frame: object) -> None:
            nonlocal force_stop, graceful_requested
            if signum == signal.SIGUSR2:
                graceful_requested = True
            else:
                force_stop = True

        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGUSR2, _on_signal)

        share_args: list[str] = []
        guest_mounts: list[tuple[str, str, bool]] = []

        # Dedicated private 0700 read-only share for VNC password (never in 0755 script!).
        vnc_stage = run_dir / 'vnc-stage'
        vnc_stage.mkdir(mode=0o700)
        vnc_pass_file = vnc_stage / 'vnc-pass'
        vnc_pass_file.write_text(vnc_password + '\n', encoding='utf-8')
        os.chmod(vnc_pass_file, 0o600)
        share_args.extend(['--share', f'gvm-vnc:{vnc_stage}:ro'])

        if network_mode == 'protected':
            assert mihomo_bin is not None and mihomo_cfg is not None
            vpn_stage = run_dir / 'vpn-stage'
            vpn_stage.mkdir(mode=0o700)
            shutil.copyfile(mihomo_bin, vpn_stage / 'mihomo')
            os.chmod(vpn_stage / 'mihomo', 0o755)
            (vpn_stage / 'config.yaml').write_text(
                json.dumps(mihomo_cfg, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n',
                encoding='utf-8',
            )
            os.chmod(vpn_stage / 'config.yaml', 0o600)
            share_args.extend(['--share', f'gvm-vpn:{vpn_stage}:ro'])

        for idx, sh in enumerate(enabled_shares):
            tag = f'gvm-s{idx}'
            mode = 'ro' if sh['read_only'] else 'rw'
            share_args.extend(['--share', f'{tag}:{sh["path"]}:{mode}'])
            guest_mounts.append((tag, sh['name'], bool(sh['read_only'])))

        seed_iso = run_dir / 'seed.iso'
        boot_script = _build_guest_boot_script(
            network_mode=network_mode,
            share_mounts=guest_mounts,
        )
        build_seed_iso(
            seed_iso,
            work_root=run_dir,
            instance_id=f'gold-deb-{vm_id[:8]}-{int(time.time())}',
            hostname=f'gold-{vm_id[:8]}',
            boot_script=boot_script,
        )

        # Use short /private/tmp dir for AF_UNIX sockets so sun_path stays << 104 bytes on Darwin!
        sock_dir = artifacts.short_socket_dir('gl-')
        gv_sock = sock_dir / 'gv.sock'
        api_sock = sock_dir / 'api.sock'
        client_sock = sock_dir / 'f.sock'
        gv_cfg = run_dir / 'gv.yaml'
        gv_cfg.write_text(
            'stack:\n'
            '  subnet: "192.168.127.0/24"\n'
            f'  gatewayIP: "{GATEWAY_IP}"\n'
            f'  deviceIP: "{GUEST_IP}"\n'
            f'  hostIP: "{HOST_IP}"\n'
            f'  gatewayMacAddress: "{GATEWAY_MAC}"\n'
            '  dhcpStaticLeases:\n'
            f'    "{GUEST_IP}": "{mac}"\n'
            '  forwards:\n'
            f'    "127.0.0.1:{vnc_port}": "{GUEST_IP}:{GUEST_VNC_PORT}"\n',
            encoding='utf-8',
        )

        backend_log = (run_dir / 'gvproxy.log').open('wb')
        backend = subprocess.Popen(
            [str(gvproxy_bin), '--config', str(gv_cfg), '--listen-vfkit', f'unixgram://{gv_sock}',
             '--services', f'unix://{api_sock}', '--mtu', '1500'],
            stdin=subprocess.DEVNULL, stdout=backend_log, stderr=subprocess.STDOUT, close_fds=True,
        )

        deadline = time.monotonic() + 15.0
        while not gv_sock.exists():
            if backend.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('gvproxy backend failed to start')
            time.sleep(0.05)

        backend_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        backend_sock.bind(str(client_sock))
        backend_sock.connect(str(gv_sock))
        host_sock, vm_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        for sock in (backend_sock, host_sock, vm_sock):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        backend_sock.send(b'VFKT')
        backend_sock.setblocking(False)
        host_sock.setblocking(False)

        vm_fd = vm_sock.fileno()
        os.set_inheritable(vm_fd, True)
        # Inherit lock_fd into GoldDebianVM so the kernel holds run.lock as long as
        # the VZ helper lives, even if debian_launcher.py is killed abruptly (closes P0-3!).
        os.set_inheritable(lock_fd, True)

        ready_file = run_dir / 'vm.ready'
        serial_log = vdir / 'serial.log'
        cmd = [
            str(helper_bin),
            '--disk', str(vdir / 'disk.raw'),
            '--seed-iso', str(seed_iso),
            '--efi-vars', str(vdir / 'efi-vars.bin'),
            '--machine-id', str(vdir / 'machine-id.bin'),
            '--ready-file', str(ready_file),
            '--mac', mac,
            '--cpus', str(cpus),
            '--memory-mib', str(memory_mib),
            '--net-fd', str(vm_fd),
            '--serial-log', str(serial_log),
            *share_args,
        ]
        child = subprocess.Popen(cmd, pass_fds=(vm_fd, lock_fd), stdin=subprocess.DEVNULL, close_fds=True)
        vm_sock.close()
        vm_sock = None

        # Stay in 'starting' until GoldDebianVM writes vm.ready (confirming vm.start + SIGUSR2 handler ready!).
        status.update(state='starting', vm_pid=child.pid, gvproxy_pid=backend.pid)
        _write_status(vdir, status)

        sel.register(host_sock, selectors.EVENT_READ, 'from_vm')
        sel.register(backend_sock, selectors.EVENT_READ, 'from_gv')

        vnc_banner: list[str] = []

        def _probe_loop() -> None:
            while not probe_stop.is_set() and not vnc_banner:
                banner = _probe_rfb(vnc_port, timeout=0.8)
                if banner:
                    vnc_banner.append(banner)
                    return
                probe_stop.wait(0.8)

        threading.Thread(target=_probe_loop, daemon=True).start()

        last_status_flush = time.monotonic()
        t_start = last_status_flush
        vm_ready = False
        sent_acpi = False

        while child.poll() is None and not force_stop:
            now = time.monotonic()

            if not vm_ready and ready_file.is_file():
                vm_ready = True
                if status['state'] == 'starting':
                    status['state'] = 'running'
                    _write_status(vdir, status)
                    last_status_flush = now

            # On graceful SIGUSR2: wait until vm_ready (SIGUSR2 handler armed), then send ACPI request once!
            if graceful_requested and vm_ready and not sent_acpi:
                sent_acpi = True
                try:
                    child.send_signal(signal.SIGUSR2)
                except ProcessLookupError:
                    pass
                status['state'] = 'stopping'
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now

            if not status['vnc_ready'] and vnc_banner:
                status['vnc_ready'] = True
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now
                if self_test and not sent_acpi:
                    graceful_requested = True

            if self_test and not status['vnc_ready'] and now - t_start > 45.0:
                raise RuntimeError('Self-test timeout waiting for VNC RFB banner')
            if self_test and sent_acpi and now - t_start > 75.0:
                raise RuntimeError('Self-test timeout waiting for graceful ACPI poweroff')

            if now - last_status_flush >= 3.0:
                status['packet_stats'] = policy.snapshot()
                _write_status(vdir, status)
                last_status_flush = now

            for key, _ in sel.select(timeout=0.05):
                sock = key.fileobj
                try:
                    data, _, flags, _ = sock.recvmsg(4096)
                except BlockingIOError:
                    continue
                if not data or (flags & socket.MSG_TRUNC):
                    continue
                if key.data == 'from_vm':
                    if policy.allow_outbound(data):
                        try:
                            backend_sock.send(data)
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                raise
                else:
                    if policy.allow_inbound(data):
                        try:
                            host_sock.send(data)
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                                raise

        if force_stop and child.poll() is None:
            _stop_proc(child, signum=signal.SIGTERM, timeout=10.0)

        rc = child.poll()
        status['exit_code'] = rc
        if not force_stop and rc not in (0, None):
            status['state'] = 'failed'
            status['error_type'] = f'vm_exit_{rc}'
            return 1
        status['state'] = 'stopped'
        return 0
    except Exception as exc:
        status['state'] = 'failed-closed'
        status['error_type'] = type(exc).__name__
        print(f'[debian_launcher] Failed closed ({type(exc).__name__}): {exc}', file=sys.stderr, flush=True)
        return 1
    finally:
        probe_stop.set()
        sel.close()
        if child is not None and child.poll() is None:
            _stop_proc(child, signum=signal.SIGTERM, timeout=10.0)
        for sock in (host_sock, vm_sock, backend_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        _stop_proc(backend, signum=signal.SIGTERM, timeout=5.0)
        if backend_log is not None:
            backend_log.close()
        if run_dir is not None:
            shutil.rmtree(run_dir, ignore_errors=True)
        if sock_dir is not None:
            shutil.rmtree(sock_dir, ignore_errors=True)
        status['ended_unix'] = time.time()
        if policy is not None:
            status['packet_stats'] = policy.snapshot()
        try:
            _write_status(vdir, status)
        finally:
            os.close(lock_fd)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description='Protected launcher for Gold Debian 13 ARM64 VMs')
    ap.add_argument('--state-dir', type=Path, default=registry.STATE_DIR)
    ap.add_argument('--source-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--vm-id', required=True)
    ap.add_argument('--network-mode', choices=('protected', 'offline'), default='protected')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args(argv)
    return run_vm(
        state_dir=args.state_dir,
        source_dir=args.source_dir,
        vm_id=args.vm_id,
        network_mode=args.network_mode,
        self_test=args.self_test,
    )


if __name__ == '__main__':
    raise SystemExit(main())
