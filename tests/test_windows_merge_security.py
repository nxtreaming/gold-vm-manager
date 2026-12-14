"""Comprehensive security & compatibility regression tests for PLAN_001 (Windows Debian merge)."""
from __future__ import annotations

import hashlib
import http.client
import inspect
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'windows'))

import bootstrap
import build_windows_bundle
import debian_artifacts as artifacts
import debian_builder
import debian_engine
import debian_launcher
import debian_policy
import debian_registry
import manager
import packet_policy
import platform_compat as pcompat
import qemu_net_relay
import safe_yaml
import vnc_auth
import vpn_store

EXPECTED_PACKET_POLICY_SHA256 = '3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a'


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _eth_ipv4_tcp(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    *,
    flags: int = packet_policy.SYN,
    seq: int = 1000,
    ack: int = 0,
) -> bytes:
    sm = bytes.fromhex(src_mac.replace(':', ''))
    dm = bytes.fromhex(dst_mac.replace(':', ''))
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed
    tcp_no_csum = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 0x50, flags, 65535, 0, 0)
    pseudo = struct.pack('!4s4sBBH', src_b, dst_b, 0, 6, len(tcp_no_csum))
    tcp_csum = _checksum(pseudo + tcp_no_csum)
    tcp_hdr = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 0x50, flags, 65535, tcp_csum, 0)
    ip_no_csum = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp_hdr), 1, 0, 64, 6, 0, src_b, dst_b)
    ip_csum = _checksum(ip_no_csum)
    ip_hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp_hdr), 1, 0, 64, 6, ip_csum, src_b, dst_b)
    return dm + sm + struct.pack('!H', 0x0800) + ip_hdr + tcp_hdr


def _eth_ipv4_udp(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b'hello',
) -> bytes:
    sm = bytes.fromhex(src_mac.replace(':', ''))
    dm = bytes.fromhex(dst_mac.replace(':', ''))
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack('!HHHH', sport, dport, udp_len, 0) + payload
    ip_no_csum = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp_hdr), 1, 0, 64, 17, 0, src_b, dst_b)
    ip_csum = _checksum(ip_no_csum)
    ip_hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp_hdr), 1, 0, 64, 17, ip_csum, src_b, dst_b)
    return dm + sm + struct.pack('!H', 0x0800) + ip_hdr + udp_hdr


class PolicyBaselineAndInvariantsTests(unittest.TestCase):
    """Matrix #1 & #2: packet_policy baseline, single version truth, AST bans, JS sink check."""

    def test_packet_policy_sha256_immutable(self):
        digest = hashlib.sha256((ROOT / 'packet_policy.py').read_bytes()).hexdigest()
        self.assertEqual(digest, EXPECTED_PACKET_POLICY_SHA256)

    def test_version_and_policy_invariants(self):
        info = build_windows_bundle.verify_version_and_policy_invariants(ROOT)
        expected = bootstrap.CONTROLLER_VERSION
        self.assertEqual(info['version'], expected)
        self.assertEqual(info['packet_policy_sha256'], EXPECTED_PACKET_POLICY_SHA256)
        self.assertEqual(set(info['versions'].values()), {expected})
        self.assertGreaterEqual(len(info['versions']), 6)

    def test_build_number_four_way_consistency(self):
        # PLAN_011 §2.1 / M1: bootstrap == install_app CFBundleVersion == installer.iss == csproj FileVersion.
        info = build_windows_bundle.verify_version_and_policy_invariants(ROOT)
        self.assertEqual(bootstrap.BUILD_NUMBER, 36)
        self.assertIs(type(bootstrap.BUILD_NUMBER), int)
        self.assertGreater(bootstrap.BUILD_NUMBER, 35)
        self.assertEqual(info['build_number'], bootstrap.BUILD_NUMBER)
        self.assertEqual(len(info['build_numbers']), 4)
        self.assertEqual(set(info['build_numbers'].values()), {str(bootstrap.BUILD_NUMBER)})
        self.assertFalse(hasattr(bootstrap, 'BUILD_CHANNEL'))

        iss = (ROOT / 'windows' / 'installer.iss').read_text(encoding='utf-8')
        self.assertRegex(iss, r'(?m)^#ifndef MyAppBuildNumber$')
        self.assertIn(f'#define MyAppBuildNumber "{bootstrap.BUILD_NUMBER}"', iss)
        self.assertIn('VersionInfoVersion={#MyAppVersion}.{#MyAppBuildNumber}', iss)
        self.assertIn('OutputBaseFilename=Gold-VM-Manager-{#MyAppVersion}-win64-setup', iss)
        csproj = (ROOT / 'windows' / 'GoldVMManager' / 'GoldVMManager.csproj').read_text(encoding='utf-8')
        self.assertIn(f'<FileVersion>{bootstrap.CONTROLLER_VERSION}.{bootstrap.BUILD_NUMBER}</FileVersion>', csproj)
        workflow = (ROOT / '.github' / 'workflows' / 'build-windows.yml').read_text(encoding='utf-8')
        self.assertIn('/DMyAppBuildNumber=$build', workflow)
        self.assertIn('print(bootstrap.BUILD_NUMBER)', workflow)

    def test_build_number_drift_is_rejected(self):
        orig_read_text = Path.read_text
        drifts = {
            'windows/installer.iss': ('#define MyAppBuildNumber "36"', '#define MyAppBuildNumber "37"'),
            'windows/GoldVMManager/GoldVMManager.csproj': ('<FileVersion>1.7.20.36</FileVersion>',
                                                           '<FileVersion>1.7.20.34</FileVersion>'),
            'install_app.py': ("'CFBundleVersion':'36'", "'CFBundleVersion':'35'"),
            'bootstrap.py': ('BUILD_NUMBER = 36', 'BUILD_NUMBER = 35'),
        }
        for rel, (old, new) in drifts.items():
            fname = Path(rel).name

            def fake_read_text(self_path, *args, _f=fname, _o=old, _n=new, **kwargs):
                text = orig_read_text(self_path, *args, **kwargs)
                return text.replace(_o, _n) if self_path.name == _f else text
            with self.subTest(file=rel):
                self.assertIn(old, orig_read_text(ROOT / rel, encoding='utf-8'))
                with mock.patch.object(Path, 'read_text', fake_read_text):
                    with self.assertRaises(RuntimeError):
                        build_windows_bundle.verify_build_number_invariants(ROOT)

        # VersionInfoVersion must be stamped with the build number.
        def no_version_info(self_path, *args, **kwargs):
            text = orig_read_text(self_path, *args, **kwargs)
            if self_path.name == 'installer.iss':
                return text.replace('VersionInfoVersion={#MyAppVersion}.{#MyAppBuildNumber}\n', '')
            return text
        with mock.patch.object(Path, 'read_text', no_version_info):
            with self.assertRaises(RuntimeError):
                build_windows_bundle.verify_build_number_invariants(ROOT)

    def test_bundle_manifest_records_build_number(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td).resolve() / 'bundle'
            manifest = build_windows_bundle.build_bundle(out)
            self.assertEqual(manifest['build_number'], bootstrap.BUILD_NUMBER)
            on_disk = json.loads((out / 'bundle-manifest.json').read_text(encoding='utf-8'))
            self.assertEqual(on_disk['build_number'], bootstrap.BUILD_NUMBER)
            self.assertEqual(on_disk['version'], bootstrap.CONTROLLER_VERSION)

    def test_dynamic_import_ast_ban_catches_importlib_and_dunder_import(self):
        # Verify Windows bundle closure scanner rejects importlib & __import__
        orig_read_bytes = Path.read_bytes
        for bad_code in (b'import importlib\nimportlib.import_module("os")\n', b'x = __import__("fcntl")\n'):
            def fake_read(self_path, _bad=bad_code):
                if self_path.name == 'vnc_auth.py':
                    return _bad
                return orig_read_bytes(self_path)
            with mock.patch.object(Path, 'read_bytes', fake_read):
                with self.assertRaises(RuntimeError):
                    build_windows_bundle.verify_windows_closure(ROOT)

        # Verify macOS install_app.py AST ban contains __import__ / import_module / importlib guard
        src = (ROOT / 'install_app.py').read_text(encoding='utf-8')
        self.assertIn('forbidden-dynamic-import', src)
        self.assertIn('import_module', src)
        self.assertIn('__import__', src)

    def test_static_debian_js_has_no_unsafe_sinks(self):
        js = (ROOT / 'static' / 'debian.js').read_text(encoding='utf-8')
        for forbidden in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write(', 'eval(', 'new Function('):
            self.assertNotIn(forbidden, js, f'Forbidden DOM/JS sink found: {forbidden}')


class BuilderScriptDualArchTests(unittest.TestCase):
    """Matrix #3: arm64 & amd64 builder scripts pass bash -n and platform invariants."""

    def test_arm64_and_amd64_builder_scripts_invariants_and_syntax(self):
        nonce = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
        mac_script = debian_builder._build_builder_script(
            proxy_port=7890,
            mirror='ustc',
            guest_arch='arm64',
            use_serial_markers=False,
        )
        win_script = debian_builder._build_builder_script(
            proxy_port=7890,
            mirror='ustc',
            guest_arch='amd64',
            use_serial_markers=True,
            build_nonce=nonce,
        )

        # macOS arm64 script invariants
        self.assertIn('Architectures: arm64', mac_script)
        self.assertIn('virtiofs', mac_script)
        self.assertIn('/dev/hvc0', mac_script)
        self.assertIn('https://mirrors.ustc.edu.cn/debian', mac_script)

        # Windows amd64 script invariants (P0-1 / P2-7)
        self.assertIn('Architectures: amd64', win_script)
        self.assertNotIn('virtiofs', win_script)
        self.assertNotIn('/dev/hvc0', win_script)
        self.assertIn('/dev/ttyS0', win_script)
        self.assertIn('davfs2', win_script)
        self.assertIn('command -v mount.davfs', win_script)
        self.assertIn('mirrors.ustc.edu.cn/debian', win_script)
        self.assertIn('exit 1', win_script)
        # Runtime-computed BUILD_OK token must NOT appear verbatim in the script!
        expected_tok = debian_builder._build_ok_token(nonce)
        self.assertNotEqual(expected_tok, nonce)
        self.assertNotIn(expected_tok, win_script)
        self.assertIn('sha256sum', win_script)
        self.assertIn('poweroff -ff', win_script)

        # Syntax check with bash -n when bash is available
        bash_bin = shutil.which('bash')
        if bash_bin:
            with tempfile.TemporaryDirectory() as td:
                for name, body in (('mac.sh', mac_script), ('win.sh', win_script)):
                    fp = Path(td) / name
                    fp.write_bytes(body.encode('utf-8'))
                    res = subprocess.run([bash_bin, '-n', str(fp)], capture_output=True, text=True, timeout=10)
                    self.assertEqual(res.returncode, 0, f'{name} bash -n failed: {res.stderr}')

    def test_parse_serial_markers_rejects_raw_script_echo_and_accepts_computed_token(self):
        nonce = 'deadbeef0123456789abcdef01234567'
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / 'serial.log'
            # Simulate raw script echo containing the raw nonce literal
            log.write_text(
                f'echo "GVM_BUILD_OK={nonce}"\n'
                f'GVM_BUILD_OK={nonce}\n'
                'GVM_STEP=claude\n',
                encoding='utf-8',
            )
            step, _, failed, ok = debian_builder._parse_serial_markers(log, nonce)
            self.assertEqual(step, 'STEP=claude')
            self.assertIsNone(failed)
            self.assertFalse(ok)

            # Now append the runtime-computed SHA-256(nonce:BUILD_OK) marker even if preceded by kernel noise (P2-10)
            tok = debian_builder._build_ok_token(nonce)
            log.write_text(log.read_text(encoding='utf-8') + f'[   12.345] ttyS0 noise GVM_BUILD_OK={tok}\n', encoding='utf-8')
            _, _, _, ok2 = debian_builder._parse_serial_markers(log, nonce)
            self.assertTrue(ok2)


class WindowsBuildFailClosedTests(unittest.TestCase):
    """Matrix #4: Windows build QEMU argv, DebianBuildPacketPolicy, QemuPacketRelay enforcement."""

    def test_build_windows_qemu_cmd_enforces_nodefaults_and_single_socket_netdev(self):
        cmd = debian_builder._build_windows_qemu_cmd(
            qemu_bin=Path(r'C:\Gold\bin\qemu-system-x86_64.exe'),
            ovmf_code=Path(r'C:\Gold\bin\OVMF_CODE.fd'),
            efi=Path(r'C:\State\efi.bin'),
            disk=Path(r'C:\State\disk.qcow2'),
            seed_iso=Path(r'C:\State\seed.iso'),
            relay_port=54321,
            serial_log=Path(r'C:\State\serial.log'),
        )
        self.assertIn('-nodefaults', cmd)
        self.assertNotIn('-no-shutdown', cmd)
        netdevs = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == '-netdev' and i + 1 < len(cmd)]
        self.assertEqual(len(netdevs), 1)
        self.assertTrue(netdevs[0].startswith('socket,'), netdevs[0])
        self.assertIn('connect=127.0.0.1:54321', netdevs[0])
        for bad in ('user', 'tap', 'hubport'):
            self.assertNotIn(bad, netdevs[0])

        # Verify comma escaping in QEMU -drive paths (Finding #12)
        comma_cmd = debian_builder._build_windows_qemu_cmd(
            qemu_bin=Path(r'C:\Gold\bin\qemu-system-x86_64.exe'),
            ovmf_code=Path(r'C:\Users\Alice, Bob\OVMF_CODE.fd'),
            efi=Path(r'C:\Users\Alice, Bob\efi.bin'),
            disk=Path(r'C:\Users\Alice, Bob\disk.qcow2'),
            seed_iso=Path(r'C:\Users\Alice, Bob\seed.iso'),
            relay_port=54321,
            serial_log=Path(r'C:\Users\Alice, Bob\serial.log'),
        )
        self.assertTrue(any('Alice,, Bob' in arg for arg in comma_cmd))

    def test_qmp_reverse_server_fails_closed_when_expected_pid_missing(self):
        srv = qemu_net_relay.QmpReverseServer(
            timeout=2.0,
            peer_pid_lookup_fn=lambda _lp, _pp: 1234,
        )
        cli_holder: list[socket.socket] = []

        def _connect():
            try:
                cli_holder.append(socket.create_connection(('127.0.0.1', srv.listen_port), timeout=2))
            except OSError:
                pass

        t = threading.Thread(target=_connect, daemon=True)
        t.start()
        try:
            with self.assertRaises(RuntimeError):
                srv.accept_client(expected_pid=None, deadline_seconds=3.0)
        finally:
            t.join(timeout=2)
            for c in cli_holder:
                c.close()
            srv.close()

    def test_debian_build_packet_policy_has_no_host_share_port(self):
        sig = inspect.signature(debian_policy.DebianBuildPacketPolicy.__init__)
        self.assertNotIn('host_share_port', sig.parameters)
        with self.assertRaises(TypeError):
            debian_policy.DebianBuildPacketPolicy(proxy_port=7890, guest_mac=debian_builder.GUEST_MAC, host_share_port=45000)

    def test_debian_packet_policy_rejects_port_53_and_vnc_range_host_share(self):
        for bad_port in (53, 18765, 5910, 5950, 5999):
            with self.assertRaises(ValueError):
                debian_policy.DebianPacketPolicy(
                    '52:54:00:aa:bb:cc', (), offline=True, host_share_port=bad_port
                )

    def test_preflight_proxy_port_rejects_reserved_controller_and_vnc_ports(self):
        for bad_port in (18765, 5910, 5999, 80, 70000):
            with self.assertRaises(artifacts.DebianArtifactError):
                debian_builder._preflight_proxy_port(bad_port)

    def test_qemu_packet_relay_with_debian_build_policy_allows_and_blocks(self):
        mac = debian_builder.GUEST_MAC
        gw_mac = '5a:94:ef:e4:0c:dd'
        pol = debian_policy.DebianBuildPacketPolicy(proxy_port=7890, guest_mac=mac)

        # Policy unit checks:
        # 1. Allowed: DHCP (UDP 67), DNS to gateway (192.168.127.1:53), public IP, authorized proxy
        mac_bytes = bytes.fromhex(mac.replace(':', ''))
        dhcp_payload = bytearray(240)
        dhcp_payload[0:4] = bytes([1, 1, 6, 0])  # BOOTREQUEST, eth, hlen=6
        dhcp_payload[4:8] = b'\x12\x34\x56\x78'  # xid
        dhcp_payload[28:34] = mac_bytes
        dhcp_payload[236:240] = b'\x63\x82\x53\x63'  # DHCP magic cookie
        dhcp_payload += bytes([53, 1, 1, 255])  # DHCPDISCOVER + END
        dhcp_req = _eth_ipv4_udp(mac, 'ff:ff:ff:ff:ff:ff', '0.0.0.0', '255.255.255.255', 68, 67, bytes(dhcp_payload))
        dns_gw = _eth_ipv4_udp(mac, gw_mac, '192.168.127.2', '192.168.127.1', 42000, 53, b'dns')
        pub_https = _eth_ipv4_tcp(mac, gw_mac, '192.168.127.2', '1.1.1.1', 42001, 443)
        auth_proxy = _eth_ipv4_tcp(mac, gw_mac, '192.168.127.2', '192.168.127.254', 42002, 7890)
        self.assertTrue(pol.allow_outbound(dhcp_req))
        self.assertTrue(pol.allow_outbound(dns_gw))
        self.assertTrue(pol.allow_outbound(pub_https))
        self.assertTrue(pol.allow_outbound(auth_proxy))

        # 2. Blocked: Fake-IP 198.18.x.x, RFC1918, unauthorized host ports (18765, 53)
        fake_ip = _eth_ipv4_tcp(mac, gw_mac, '192.168.127.2', '198.18.0.1', 42003, 443)
        rfc1918 = _eth_ipv4_tcp(mac, gw_mac, '192.168.127.2', '10.0.0.5', 42004, 443)
        host_ctrl = _eth_ipv4_tcp(mac, gw_mac, '192.168.127.2', '192.168.127.254', 42005, 18765)
        host_dns = _eth_ipv4_tcp(mac, gw_mac, '192.168.127.2', '192.168.127.254', 42006, 53)
        self.assertFalse(pol.allow_outbound(fake_ip))
        self.assertFalse(pol.allow_outbound(rfc1918))
        self.assertFalse(pol.allow_outbound(host_ctrl))
        self.assertFalse(pol.allow_outbound(host_dns))

        # 3. Inbound enforcement: unsolicited external or host SYN blocked
        unsolicited_in = _eth_ipv4_tcp(gw_mac, mac, '1.1.1.1', '192.168.127.2', 443, 49999)
        self.assertFalse(pol.allow_inbound(unsolicited_in))

        # 4. Oversized frame (>1514) raises ProtocolError in QemuStreamDecoder
        self.assertEqual(qemu_net_relay.MAX_ETH_FRAME_LEN, 1514)
        with self.assertRaises(qemu_net_relay.ProtocolError):
            qemu_net_relay.QemuStreamDecoder().feed(struct.pack('>I', 1515) + b'\x00' * 1515)

        # 5. Live loopback relay test: outbound + inbound filtering + oversized frame closes cleanly
        gv_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        gv_srv.bind(('127.0.0.1', 0))
        gv_srv.listen(1)
        gv_port = gv_srv.getsockname()[1]
        gv_received: list[bytes] = []
        gv_conn_holder: list[socket.socket] = []

        def _gv_side():
            conn, _ = gv_srv.accept()
            gv_conn_holder.append(conn)
            conn.settimeout(3.0)
            # Send an unsolicited inbound frame that MUST be dropped by allow_inbound
            conn.sendall(qemu_net_relay.encode_qemu_frame(unsolicited_in))
            dec = qemu_net_relay.QemuStreamDecoder()
            try:
                data = conn.recv(4096)
                if data:
                    gv_received.extend(dec.feed(data))
            except OSError:
                pass

        t = threading.Thread(target=_gv_side, daemon=True)
        t.start()
        relay = qemu_net_relay.QemuPacketRelay(
            gvproxy_port=gv_port,
            policy=pol,
            expected_peer_pid_fn=lambda: 5555,
            peer_pid_lookup_fn=lambda _lp, _pp: 5555,
        )
        try:
            relay.connect_backend(timeout=5.0)
            vm_sock = socket.create_connection(('127.0.0.1', relay.listen_port), timeout=2.0)
            vm_sock.settimeout(0.2)
            try:
                vm_sock.sendall(
                    qemu_net_relay.encode_qemu_frame(fake_ip)
                    + qemu_net_relay.encode_qemu_frame(host_ctrl)
                    + qemu_net_relay.encode_qemu_frame(auth_proxy)
                )
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not gv_received:
                    relay.step(timeout=0.05)
                # Ensure unsolicited inbound frame was NOT forwarded to VM
                with self.assertRaises(socket.timeout):
                    vm_sock.recv(1024)
            finally:
                vm_sock.close()
            t.join(timeout=2.0)
            self.assertEqual(gv_received, [auth_proxy])
        finally:
            relay.close()
            for c in gv_conn_holder:
                c.close()
            gv_srv.close()


class SafeYamlDifferentialTests(unittest.TestCase):
    """Matrix #7: >= 50-case differential corpus comparing safe_yaml.py vs Ruby/Psych."""

    def _ruby_parse_json(self, doc: str):
        script = (
            "require 'yaml'; require 'json'; "
            "obj = YAML.safe_load(STDIN.read, permitted_classes: [], aliases: false); "
            "STDOUT.write(JSON.generate(obj))"
        )
        res = subprocess.run(
            ['/usr/bin/ruby', '-e', script],
            input=doc.encode('utf-8'),
            capture_output=True,
            timeout=5,
            check=False,
        )
        if res.returncode != 0:
            return None, False
        return json.loads(res.stdout.decode('utf-8')), True

    def test_differential_corpus_ge_50_cases(self):
        has_ruby = Path('/usr/bin/ruby').is_file()
        valid_cases = [
            'port: 7890\n',
            'allow-lan: false\nmode: rule\n',
            'flag: true\nempty: null\n',
            'empty_tilde: ~\n',
            'zero: 0\nneg: -42\npos: 65535\n',
            'str_quoted: "hello: world"\n',
            "single_quoted: 'can''t stop'\n",
            'escaped: "line1\\nline2\\t\\"q\\"\\\\"\n',
            'unicode: "中文节点-香港01"\n',
            'unicode_esc: "\\u4e2d\\u6587"\n',
            'empty_map: {}\nempty_list: []\n',
            'flow_list: [a, b, 1, true, false, null]\n',
            'flow_map: {name: n1, port: 443, udp: true}\n',
            'nested_flow: {a: [1, {b: "x:y"}]}\n',
            'list_of_maps:\n  - name: a\n    port: 443\n  - name: b\n    port: 8443\n',
            'trojan:\n  type: trojan\n  server: 8.8.8.8\n  port: 443\n  password: "s3cr3t"\n  sni: example.com\n',
            'vless:\n  type: vless\n  server: 1.1.1.1\n  port: 443\n  uuid: 11111111-2222-3333-4444-555555555555\n  tls: true\n  network: ws\n  ws-opts:\n    path: /ws\n    headers:\n      Host: cdn.example.com\n',
            'vmess:\n  type: vmess\n  server: 9.9.9.9\n  port: 443\n  alterId: 0\n  cipher: auto\n',
            'ss:\n  type: ss\n  server: 1.0.0.1\n  port: 8388\n  cipher: aes-256-gcm\n  password: "p:w#1"\n',
            'hysteria2:\n  type: hysteria2\n  server: 8.8.4.4\n  port: 443\n  password: "pw"\n  sni: hy.example.com\n',
            'tuic:\n  type: tuic\n  server: 208.67.222.222\n  port: 443\n  uuid: abc\n  password: def\n',
            'ipv6_quoted:\n  server: "2606:4700:4700::1111"\n  port: 443\n',
            'quoted_yes: "yes"\nquoted_no: "no"\nquoted_oct: "0443"\nquoted_time: "1:20"\n',
            'comment_inline: hello # trailing comment\n',
            'hash_in_word: foo#bar\n',
            'colon_in_url: https://example.com/path\n',
            'nested_list:\n  - item1\n  - item2\n  - item3\n',
            'dns_cfg:\n  enable: true\n  ipv6: false\n  nameserver:\n    - 1.1.1.1\n    - 8.8.8.8\n',
            'mixed_flow:\n  - {name: "a", server: "8.8.8.8", port: 443, udp: true}\n',
            'rules:\n  - DOMAIN-SUFFIX,anthropic.com,PROXY\n  - MATCH,PROXY\n',
        ]
        rejected_cases = [
            'block_literal: |\n  line1\n  line2\n',
            'block_literal_strip: |-\n  line1\n  line2\n',
            'block_folded: >-\n  hello\n  world\n',
            'a: yes\n',
            'a: no\n',
            'a: on\n',
            'a: off\n',
            'a: y\n',
            'a: n\n',
            'a: YES\n',
            'a: NO\n',
            'a: On\n',
            'a: Off\n',
            'a: 0443\n',
            'a: 0o755\n',
            'a: 0x10\n',
            'a: 1:20\n',
            'a: 12:34:56\n',
            'a: 2026-12-07\n',
            'a: 1.5\n',
            'a: .inf\n',
            'a: .nan\n',
            'a: &anc SECRET_VAL\nb: *anc\n',
            'a: !!str SECRET_VAL\n',
            'a: !!python/object/apply:os.system ["id"]\n',
            '<<: {a: 1}\n',
            'dup: 1\ndup: 2\n',
            'x: {dup: 1, dup: 2}\n',
            '---\na: 1\n---\nb: 2\n',
            'a: 1\n...\nb: 2\n',
            'a: \x07SECRET_VAL\n',
            'a: [x: 1]\n',
            'a: 1_000\n',
        ]
        self.assertGreaterEqual(len(valid_cases) + len(rejected_cases), 55)

        for idx, doc in enumerate(valid_cases):
            with self.subTest(kind='valid', idx=idx):
                got = safe_yaml.safe_load_yaml(doc)
                if has_ruby:
                    rb_val, rb_ok = self._ruby_parse_json(doc)
                    self.assertTrue(rb_ok, f'Ruby failed on valid case {idx}')
                    self.assertEqual(got, rb_val, f'Mismatch on case {idx}: {doc!r}')

        for idx, doc in enumerate(rejected_cases):
            secret_doc = doc.replace('SECRET_VAL', 'SUPER_SECRET_TOKEN_999')
            with self.subTest(kind='rejected', idx=idx):
                with self.assertRaises(safe_yaml.SafeYAMLError) as ctx:
                    safe_yaml.safe_load_yaml(secret_doc)
                self.assertNotIn('SUPER_SECRET_TOKEN_999', str(ctx.exception))


class DualArchMirrorQcow2RollbackTests(unittest.TestCase):
    """Matrix #8: Dual-arch mirrors, SJTU 307 redirect, digest validation, Auto-Root, qcow2, v1.7.7 rollback."""

    def test_debian_cloud_image_candidates_dual_arch_and_invalid_arch(self):
        arm = artifacts.debian_cloud_image_candidates('ustc', arch='arm64')
        amd = artifacts.debian_cloud_image_candidates('ustc', arch='amd64')
        self.assertTrue(arm[0][1].url.endswith('.tar.xz'))
        self.assertIn('arm64', arm[0][1].url)
        self.assertTrue(amd[0][1].url.endswith('.qcow2'))
        self.assertIn('amd64', amd[0][1].url)
        self.assertEqual(arm[0][1].sha256, artifacts.DEBIAN_13_IMAGE_ARM64.sha256)
        self.assertEqual(amd[0][1].sha256, artifacts.DEBIAN_13_IMAGE_AMD64.sha256)

        with self.assertRaises(artifacts.DebianArtifactError):
            artifacts.debian_cloud_image_candidates('official', arch='riscv64')

    def test_sjtu_redirect_allowed_and_third_party_rejected(self):
        for arch in ('arm64', 'amd64'):
            cands = artifacts.debian_cloud_image_candidates('sjtu', arch=arch)
            sjtu_art = cands[0][1]
            self.assertIn('s3.jcloud.sjtu.edu.cn', sjtu_art.allowed_hosts)
            handler = artifacts._PinnedHTTPSRedirectHandler(sjtu_art.allowed_hosts)
            req = urllib.request.Request(sjtu_art.url)
            # Allowed 307 redirect to s3.jcloud.sjtu.edu.cn
            redir = handler.redirect_request(
                req, None, 307, 'Temporary Redirect', {},
                'https://s3.jcloud.sjtu.edu.cn/mirror/debian-cdimage/test.qcow2',
            )
            self.assertEqual(redir.full_url, 'https://s3.jcloud.sjtu.edu.cn/mirror/debian-cdimage/test.qcow2')
            # Blocked third-party redirect
            with self.assertRaises(artifacts.DebianArtifactError):
                handler.redirect_request(
                    req, None, 307, 'Temporary Redirect', {},
                    'https://evil.example.com/debian.qcow2',
                )
            # Blocked HTTP downgrade
            with self.assertRaises(artifacts.DebianArtifactError):
                handler.redirect_request(
                    req, None, 307, 'Temporary Redirect', {},
                    'http://s3.jcloud.sjtu.edu.cn/mirror/debian.qcow2',
                )

    def test_pinned_artifact_digest_length_validation_and_verify_digest(self):
        with self.assertRaises(ValueError):
            artifacts.PinnedArtifact(
                key='bad', version='1', url='https://example.com/a', size_bytes=10,
                sha256='abcd', filename='a', allowed_hosts=('example.com',), hash_algo='sha256',
            )
        with self.assertRaises(ValueError):
            artifacts.PinnedArtifact(
                key='bad512', version='1', url='https://example.com/a', size_bytes=10,
                sha256='0' * 64, filename='a', allowed_hosts=('example.com',), hash_algo='sha512',
            )

        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / 'blob.bin'
            raw = b'gold-vm-manager-digest-test'
            fp.write_bytes(raw)
            h512 = hashlib.sha512(raw).hexdigest()
            art = artifacts.PinnedArtifact(
                key='ok512', version='1', url='https://example.com/a', size_bytes=len(raw),
                sha256=h512, filename='blob.bin', allowed_hosts=('example.com',), hash_algo='sha512',
            )
            self.assertEqual(art.digest, h512)
            self.assertTrue(artifacts.verify_digest(art, fp))

    def test_windows_auto_root_handler_constraints_and_macos_zero_call(self):
        # On macOS, pinned_urlopen must NEVER install _WindowsAutoRootHTTPSHandler
        if not pcompat.IS_WINDOWS:
            built_handlers = []
            real_build = urllib.request.build_opener

            def spy_build(*handlers):
                built_handlers.extend(handlers)
                return real_build(*handlers)

            with mock.patch('urllib.request.build_opener', side_effect=spy_build):
                with mock.patch('urllib.request.OpenerDirector.open', side_effect=OSError('stop')):
                    with self.assertRaises(OSError):
                        artifacts.pinned_urlopen(artifacts.DEBIAN_13_IMAGE_ARM64, timeout=1)
            self.assertFalse(any(isinstance(h, artifacts._WindowsAutoRootHTTPSHandler) for h in built_handlers))

        # Handler itself enforces allowlist, max 1 retry per URL, and cancel_check
        handler = artifacts._WindowsAutoRootHTTPSHandler(
            allowed_hosts=('mirrors.ustc.edu.cn',),
            cancel_check=lambda: False,
        )
        req_evil = urllib.request.Request('https://evil.example.com/file')
        ssl_err = urllib.error.URLError(artifacts.ssl.SSLCertVerificationError('untrusted'))
        with mock.patch.object(urllib.request.HTTPSHandler, 'https_open', side_effect=ssl_err):
            with mock.patch('subprocess.run') as run_mock:
                with self.assertRaises(urllib.error.URLError):
                    handler.https_open(req_evil)
                run_mock.assert_not_called()

        # Allowed host retries at most once (not infinite loop) when running on Windows
        req_ok = urllib.request.Request('https://mirrors.ustc.edu.cn/debian-cdimage/test')
        with mock.patch.object(pcompat, 'IS_WINDOWS', True):
            with mock.patch.object(Path, 'is_file', return_value=True):
                with mock.patch.object(urllib.request.HTTPSHandler, 'https_open', side_effect=ssl_err) as open_mock:
                    with mock.patch('subprocess.run') as run_mock:
                        with self.assertRaises(urllib.error.URLError):
                            handler.https_open(req_ok)
                        self.assertEqual(run_mock.call_count, 1)
                        self.assertEqual(open_mock.call_count, 2)

    def test_verify_qcow2_standalone_rejects_backing_and_data_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            img = root / 'disk.qcow2'
            img.write_bytes(b'QFI\xfb' + b'\x00' * 128)
            fake_qimg = root / 'qemu-img'
            fake_qimg.write_text('', encoding='utf-8')

            def _mock_run(payload: dict, rc: int = 0):
                return subprocess.CompletedProcess(
                    ['qemu-img'], rc, stdout=json.dumps(payload), stderr=''
                )

            # Valid standalone qcow2
            with mock.patch('subprocess.run', return_value=_mock_run({'format': 'qcow2', 'virtual-size': 1024})):
                info = artifacts.verify_qcow2_standalone(img, qemu_img_bin=fake_qimg)
                self.assertEqual(info['format'], 'qcow2')

            # Reject backing-filename, full-backing-filename, data-file, and wrong format
            bad_payloads = [
                {'format': 'qcow2', 'backing-filename': '/etc/passwd'},
                {'format': 'qcow2', 'full-backing-filename': '/etc/shadow'},
                {'format': 'qcow2', 'format-specific': {'type': 'qcow2', 'data': {'data-file': '/tmp/x'}}},
                {'format': 'raw', 'virtual-size': 1024},
            ]
            for payload in bad_payloads:
                with self.subTest(payload=payload):
                    with mock.patch('subprocess.run', return_value=_mock_run(payload)):
                        with self.assertRaises(artifacts.DebianArtifactError):
                            artifacts.verify_qcow2_standalone(img, qemu_img_bin=fake_qimg)

            # Fail closed when qemu-img is missing for qcow2 import (Finding #5)
            efi = root / 'efi.bin'
            efi.write_bytes(b'\x00' * 8192)
            big_qcow2 = root / 'big.qcow2'
            with big_qcow2.open('wb') as fout:
                fout.truncate(65 * 1024 * 1024)
            with mock.patch.object(artifacts, 'locate_qemu_img_binary', return_value=None):
                with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                    artifacts.import_golden_template(root / 'state', big_qcow2, efi, disk_format='qcow2')
                self.assertEqual(ctx.exception.code, 'qemu_missing')

    def test_frozen_v177_registry_validator_accepts_new_registry_entries(self):
        """R-10 / P2-11 rollback test: call real create_debian_vm() and feed output to frozen v1.7.7 validator."""
        def frozen_v177_validate_registry(data: dict) -> dict:
            if (type(data) is not dict or set(data) != {'version', 'vms'}
                    or data['version'] != 1 or type(data['vms']) is not dict):
                raise ValueError('corrupt')
            for name, entry in data['vms'].items():
                if (type(entry) is not dict
                        or not debian_registry.VM_ID_RE.fullmatch(str(entry.get('vm_id', '')))
                        or not debian_registry.MAC_RE.fullmatch(str(entry.get('mac', '')))
                        or type(entry.get('vnc_port')) is not int
                        or not debian_registry.VNC_PORT_MIN <= entry['vnc_port'] <= debian_registry.VNC_PORT_MAX
                        or entry.get('engine') not in ('debian-vz', 'debian-qemu')):
                    raise ValueError('corrupt')
            return data

        import managed_registry as mreg
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            state_dir = root / 'state'
            mreg.private_dir(state_dir)
            mreg.private_dir(artifacts.debian_root(state_dir))
            gen_dir = artifacts.golden_dir(state_dir) / 'releases' / ('a' * 32)
            mreg.private_dir(gen_dir)
            disk_name = artifacts.active_disk_filename()
            (gen_dir / disk_name).write_bytes(b'\x00' * 4096)
            (gen_dir / 'efi-vars.bin').write_bytes(b'\x00' * 4096)
            golden_disk = gen_dir / disk_name
            golden_efi = gen_dir / 'efi-vars.bin'
            golden_meta = {
                'generation': 'a' * 32,
                'disk_format': artifacts.active_disk_format(),
                'logical_gib': 20,
                'os': artifacts.active_guest_os(),
            }
            with mock.patch.object(artifacts, 'resolve_active_golden', return_value=(golden_disk, golden_efi, golden_meta)), \
                    mock.patch.object(artifacts, 'locate_qemu_img_binary', return_value=root / 'qemu-img'), \
                    mock.patch.object(artifacts, 'qcow2_create_overlay', side_effect=lambda src, dst, **kw: dst.write_bytes(src.read_bytes())), \
                    mock.patch.object(artifacts, 'apfs_clone_file', side_effect=lambda src, dst: dst.write_bytes(src.read_bytes())), \
                    mock.patch.object(debian_registry, '_port_available', return_value=True):
                created = debian_registry.create_debian_vm(state_dir, name='rollback-test', cpus=2, memory_gib=2)
            self.assertEqual(created['name'], 'rollback-test')
            reg = debian_registry.load_debian_registry(state_dir)
            self.assertEqual(frozen_v177_validate_registry(reg), reg)


class WindowsCancelPortListenerTimezoneAndApiTests(unittest.TestCase):
    """Matrix #6 & #9: Hyper-V excluded ports, TZ mapping, listener bind check, secure unlink, API 501/wire limits."""

    def test_parse_netsh_excluded_ports_and_skip_in_vnc_allocation(self):
        sample_en = (
            'Protocol tcp Port Exclusion Ranges\n\n'
            'Start Port    End Port\n'
            '----------    --------\n'
            '      5910        5912\n'
            '     50000       50050     *\n'
        )
        sample_zh = (
            '协议 tcp 端口排除范围\n\n'
            '开始端口    结束端口\n'
            '----------    --------\n'
            '      5910        5911\n'
        )
        self.assertEqual(pcompat._parse_netsh_excluded_ports(sample_en), ((5910, 5912), (50000, 50050)))
        self.assertEqual(pcompat._parse_netsh_excluded_ports(sample_zh), ((5910, 5911),))
        self.assertTrue(pcompat.is_port_in_excluded_ranges(5911, [(5910, 5912)]))
        self.assertFalse(pcompat.is_port_in_excluded_ranges(5913, [(5910, 5912)]))

        # Verify _allocate_vnc_port skips Hyper-V excluded ports
        with mock.patch.object(pcompat, 'IS_WINDOWS', True):
            with mock.patch.object(pcompat, 'windows_excluded_tcp_ports', return_value=[(5910, 5912)]):
                with mock.patch('socket.socket') as sock_cls:
                    sock_cls.return_value.__enter__.return_value.bind.return_value = None
                    port = debian_registry._allocate_vnc_port({})
                    self.assertEqual(port, 5913)

            # When all 5910..5999 are excluded, raise explicit DebianRegistryError
            with mock.patch.object(pcompat, 'windows_excluded_tcp_ports', return_value=[(5900, 6000)]):
                with self.assertRaises(debian_registry.DebianRegistryError) as ctx:
                    debian_registry._allocate_vnc_port({})
                self.assertIn('Hyper-V', str(ctx.exception))

    def test_map_windows_tz_to_iana(self):
        self.assertEqual(pcompat.map_windows_tz_to_iana('China Standard Time'), 'Asia/Shanghai')
        self.assertEqual(pcompat.map_windows_tz_to_iana('Pacific Standard Time'), 'America/Los_Angeles')
        self.assertEqual(pcompat.map_windows_tz_to_iana('Tokyo Standard Time'), 'Asia/Tokyo')
        self.assertEqual(pcompat.map_windows_tz_to_iana('UTC'), 'Etc/UTC')
        self.assertIsNone(pcompat.map_windows_tz_to_iana('NonExistent Zone'))

    def test_check_gvproxy_vnc_listener_rejects_wildcard_on_windows(self):
        with mock.patch.object(pcompat, 'IS_WINDOWS', True):
            # 0.0.0.0 even owned by gvproxy_pid MUST be rejected (loopback only!)
            with mock.patch.object(pcompat, '_iter_windows_tcp_rows', return_value=[(2, '0.0.0.0', 5910, '0.0.0.0', 0, 1234)]):
                self.assertEqual(debian_launcher._check_gvproxy_vnc_listener(1234, 5910), 'in_use_by_other')
            # 127.0.0.1 owned by different PID rejected
            with mock.patch.object(pcompat, '_iter_windows_tcp_rows', return_value=[(2, '127.0.0.1', 5910, '0.0.0.0', 0, 9999)]):
                self.assertEqual(debian_launcher._check_gvproxy_vnc_listener(1234, 5910), 'in_use_by_other')
            # 127.0.0.1 owned by gvproxy_pid accepted
            with mock.patch.object(pcompat, '_iter_windows_tcp_rows', return_value=[(2, '127.0.0.1', 5910, '0.0.0.0', 0, 1234)]):
                self.assertEqual(debian_launcher._check_gvproxy_vnc_listener(1234, 5910), 'owned')

    def test_secure_unlink_retries_on_transient_error_and_reports_failure(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / 'secret.iso'
            fp.write_bytes(b'SUPER_SECRET_BYTES')
            # Transient PermissionError on first unlink, succeeds on second
            real_unlink = Path.unlink
            calls = [0]

            def flaky_unlink(self_path, *args, **kwargs):
                calls[0] += 1
                if calls[0] == 1:
                    raise PermissionError('handle still open')
                return real_unlink(self_path, *args, **kwargs)

            with mock.patch.object(Path, 'unlink', flaky_unlink):
                with mock.patch('time.sleep'):
                    ok = debian_launcher._secure_unlink(fp, retries=3)
            self.assertTrue(ok)
            self.assertFalse(fp.exists())

            # Persistent PermissionError returns False (non-silent)
            fp2 = Path(td) / 'stuck.iso'
            fp2.write_bytes(b'SECRET')
            with mock.patch.object(Path, 'unlink', side_effect=PermissionError('locked')):
                with mock.patch('time.sleep'):
                    ok2 = debian_launcher._secure_unlink(fp2, retries=2)
            self.assertFalse(ok2)

    def test_opus_p2_security_hardening_invariants(self):
        """Verify Opus 5.5 P2-1, P2-2, P2-4, P2-6, P2-9, N-2, N-3 fixes."""
        import base64
        import iso9660_builder
        import win_share_server

        # P2-1: Windows guest boot script must NEVER chmod 0666 /dev/ttyS0
        win_boot = debian_launcher._build_guest_boot_script(
            network_mode='protected',
            share_mounts=[],
            clipboard_enabled=False,
            share_transport='qemu-iso-davfs',
            secrets_nonce='abcdef0123456789',
        )
        self.assertNotIn('chmod 0666 /dev/ttyS0', win_boot)
        self.assertIn('GOLD_CLIPBOARD_ENFORCED', win_boot)

        # P2-2: Small secrets allocated BEFORE large mihomo binary inside ISO-9660
        iso_bytes = iso9660_builder.build_iso_bytes('GVMSECRETS', {
            'mihomo': b'M' * (256 * 1024),
            'vnc-pass': b'SUPER_VNC_SECRET_MARKER',
        })
        self.assertLess(iso_bytes.index(b'SUPER_VNC_SECRET_MARKER'), iso_bytes.index(b'M' * 4096))

        # P2-4 + N-2 + N-3: WebDAV rejects desktop.ini/.lnk/.url, 8.3 short names, and non-ASCII Authorization
        with tempfile.TemporaryDirectory() as td:
            rw = Path(td).resolve(strict=True) / 'rw'
            rw.mkdir()
            srv = win_share_server.LoopbackShareServer([{'name': 'rw', 'path': str(rw), 'read_only': False}])
            srv.start()
            try:
                auth_hdr = 'Basic ' + base64.b64encode(f'{srv.username}:{srv.password}'.encode()).decode('ascii')
                for bad_name in ('desktop.ini', 'Desktop.INI', 'evil.lnk', 'evil.url', 'x.scf', 'a.library-ms', 'PROGRA~1', 'CONIN$'):
                    conn = http.client.HTTPConnection('127.0.0.1', srv.port, timeout=5)
                    try:
                        conn.request('PUT', f'/rw/{bad_name}', body=b'payload', headers={'Authorization': auth_hdr})
                        resp = conn.getresponse()
                        resp.read()
                        self.assertEqual(resp.status, 403, bad_name)
                    finally:
                        conn.close()
                # N-2: Non-ASCII Authorization returns clean 401 instead of TypeError
                conn = http.client.HTTPConnection('127.0.0.1', srv.port, timeout=5)
                try:
                    conn.request('GET', '/rw/', headers={'Authorization': 'Basic \xe9\xe8'})
                    resp = conn.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, 401)
                finally:
                    conn.close()
            finally:
                srv.stop()

        # P2-6: _verify_vm_qcow2_backing_chain rejects tampered backing path & accepts exact pinned base
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            state_dir = root / 'state'
            gen = 'b' * 32
            base_qcow2 = artifacts.golden_dir(state_dir) / 'releases' / gen / 'disk.qcow2'
            base_qcow2.parent.mkdir(parents=True)
            base_qcow2.write_bytes(b'QFI\xfb' + b'\x00' * 128)
            vm_qcow2 = root / 'vm.qcow2'
            vm_qcow2.write_bytes(b'QFI\xfb' + b'\x00' * 128)
            evil_target = root / 'secret.raw'
            evil_target.write_bytes(b'HOST_SECRET')
            fake_qimg = root / 'qemu-img'
            fake_qimg.write_text('', encoding='utf-8')

            good_chain = [
                {'format': 'qcow2', 'backing-filename-format': 'qcow2', 'full-backing-filename': str(base_qcow2)},
                {'format': 'qcow2'},
            ]
            with mock.patch('subprocess.run', return_value=subprocess.CompletedProcess(['qemu-img'], 0, stdout=json.dumps(good_chain), stderr='')):
                res_chain = debian_launcher._verify_vm_qcow2_backing_chain(
                    vm_qcow2, qemu_img_bin=fake_qimg, state_dir=state_dir, expected_backing_generation=gen
                )
                self.assertEqual(len(res_chain), 2)

            bad_chain = [
                {'format': 'qcow2', 'backing-filename-format': 'qcow2', 'full-backing-filename': str(evil_target)},
                {'format': 'qcow2'},
            ]
            with mock.patch('subprocess.run', return_value=subprocess.CompletedProcess(['qemu-img'], 0, stdout=json.dumps(bad_chain), stderr='')):
                with self.assertRaises(debian_launcher.LauncherError) as lctx:
                    debian_launcher._verify_vm_qcow2_backing_chain(
                        vm_qcow2, qemu_img_bin=fake_qimg, state_dir=state_dir, expected_backing_generation=gen
                    )
                self.assertEqual(lctx.exception.error_type, 'unsafe_backing_chain')

        # P2-9: Program.cs no longer offers default browser #token= fallback
        cs = (ROOT / 'windows' / 'GoldVMManager' / 'Program.cs').read_text(encoding='utf-8')
        self.assertNotIn('LaunchInDefaultBrowser', cs)
        self.assertNotIn('改用默认浏览器打开', cs)

    def test_vnc_auth_rfb_known_vector_and_single_implementation(self):
        # Fixed RFB 3.8 DES-ECB test vector for 'deadbeef' with reversed key 0xe84ad660c4721ae0
        self.assertEqual(vnc_auth.obfuscate_vnc_password('deadbeef').hex(), '946310210182ebc5')
        # Ensure debian_engine delegates to vnc_auth instead of duplicating DES/OpenSSL
        src = (ROOT / 'debian_engine.py').read_text(encoding='utf-8')
        self.assertIn('vnc_auth.obfuscate_vnc_password', src)
        self.assertNotIn('des-ecb', src)

    def test_manager_windows_501_404_vpn_wire_limit_and_guard(self):
        token = 'test-token-123456'

        class DummyController:
            def debian_vpn(self, vm, payload):
                return {'ok': True, 'vm': vm, 'seen_len': len(json.dumps(payload))}

            def debian_pick_directory(self, payload):
                return {'ok': True, 'cancelled': True}

            def debian_pick_file(self, payload):
                return {'ok': True, 'cancelled': True}

        srv = manager.AppServer(('127.0.0.1', 0), DummyController(), token, 'inst-test')
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            origin = f'http://127.0.0.1:{port}'
            auth_headers = {
                'Authorization': f'Bearer {token}',
                'Origin': origin,
                'Content-Type': 'application/json',
            }

            def _req(method: str, path: str, body: bytes | None = None, headers: dict | None = None):
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                try:
                    conn.request(method, path, body=body, headers=headers or {})
                    resp = conn.getresponse()
                    raw = resp.read()
                    return resp.status, json.loads(raw.decode('utf-8')) if raw else {}
                finally:
                    conn.close()

            with mock.patch.object(pcompat, 'IS_WINDOWS', True):
                # 1. macOS-only routes return 501 unsupported_platform
                for gpath in ('/api/preinstall/capabilities', '/api/preinstall/examples'):
                    st, data = _req('GET', gpath, headers={'Authorization': f'Bearer {token}'})
                    self.assertEqual(st, 501, gpath)
                    self.assertEqual(data.get('code'), 'unsupported_platform')

                for mpath in ('/api/build', '/api/preinstall/create', '/api/vms/gold/action'):
                    st, data = _req('POST', mpath, body=b'{}', headers=auth_headers)
                    self.assertEqual(st, 501, mpath)
                    self.assertEqual(data.get('code'), 'unsupported_platform')

                # validate_vpn input_mode='vm' also returns 501 on Windows (Finding #11)
                ctrl = manager.Controller.__new__(manager.Controller)
                with self.assertRaises(manager.AppError) as vm_ctx:
                    ctrl.validate_vpn({'submission': {'input_mode': 'vm', 'vm': 'gold'}, 'allow_resolve': False})
                self.assertEqual(vm_ctx.exception.status, 501)
                self.assertEqual(vm_ctx.exception.code, 'unsupported_platform')

                # 2. Unknown route still returns 404 (not 501)
                st, data = _req('POST', '/api/nonexistent/route', body=b'{}', headers=auth_headers)
                self.assertEqual(st, 404)
                self.assertEqual(data.get('code'), 'not_found')

                # 3. /api/debian/pick-* require Bearer + Origin (_guard mutation=True)
                st, _ = _req('POST', '/api/debian/pick-directory', body=b'{}', headers={'Origin': origin, 'Content-Type': 'application/json'})
                self.assertEqual(st, 401)
                st, _ = _req('POST', '/api/debian/pick-file', body=b'{}', headers={'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'})
                self.assertEqual(st, 403)
                st, data = _req('POST', '/api/debian/pick-directory', body=b'{}', headers=auth_headers)
                self.assertEqual(st, 200)
                self.assertTrue(data.get('cancelled'))

                # 4. /api/debian/vms/<name>/vpn allows up to VPN_VALIDATE_MAX_WIRE and rejects +1 with 413
                max_wire = manager.VPN_VALIDATE_MAX_WIRE
                prefix = b'{"yaml_text":"'
                suffix = b'"}'
                exact_pad = max_wire - len(prefix) - len(suffix)
                exact_body = prefix + (b'a' * exact_pad) + suffix
                self.assertEqual(len(exact_body), max_wire)
                st, data = _req('POST', '/api/debian/vms/testbox/vpn', body=exact_body, headers=auth_headers)
                self.assertEqual(st, 200)
                self.assertTrue(data.get('ok'))

                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                try:
                    conn.putrequest('POST', '/api/debian/vms/testbox/vpn')
                    for hk, hv in auth_headers.items():
                        conn.putheader(hk, hv)
                    conn.putheader('Content-Length', str(max_wire + 1))
                    conn.endheaders()
                    resp = conn.getresponse()
                    data = json.loads(resp.read().decode('utf-8'))
                    self.assertEqual(resp.status, 413)
                    self.assertEqual(data.get('code'), 'invalid_length')
                finally:
                    conn.close()
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)


@unittest.skipUnless(sys.platform == 'win32', 'Live Windows security primitives tests run on Windows')
class WindowsLiveSecurityTests(unittest.TestCase):
    """Matrix #5 & #6 (Windows CI): DACL, junction, ADS, file identity, LockFileEx, JobObject, SO_REUSEADDR."""

    def test_app_server_has_reuse_addr_disabled_on_windows(self):
        self.assertFalse(manager.AppServer.allow_reuse_address)
        srv = manager.AppServer(('127.0.0.1', 0), object(), 'tok', 'inst')
        try:
            self.assertEqual(srv.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR), 0)
        finally:
            srv.server_close()

    def test_windows_file_identity_and_vpn_store_ads_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            f1 = root / 'a.yaml'
            f2 = root / 'b.yaml'
            f1.write_text('proxies: []\n', encoding='utf-8')
            f2.write_text('proxies: []\n', encoding='utf-8')

            fd1 = pcompat.open_nofollow(f1, os.O_RDONLY)
            fd2 = pcompat.open_nofollow(f2, os.O_RDONLY)
            try:
                id1 = pcompat.windows_file_identity(fd1)
                id2 = pcompat.windows_file_identity(fd2)
                self.assertIsNotNone(id1)
                self.assertIsNotNone(id2)
                self.assertNotEqual(id1, id2)
            finally:
                os.close(fd1)
                os.close(fd2)

            # ADS and trailing dot/space rejected by vpn_store
            for bad in (f'{f1}:hidden', f'{f1}.', f'{f1} '):
                with self.assertRaises(Exception):
                    vpn_store._read_yaml_path_windows(bad)

    def test_windows_junction_rejected_by_is_reparse_or_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            real_dir = root / 'real'
            real_dir.mkdir()
            junc = root / 'junc'
            res = subprocess.run(
                ['cmd', '/c', 'mklink', '/J', str(junc), str(real_dir)],
                capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(pcompat.is_reparse_or_symlink(junc))

    def test_windows_lockfile_two_process_mutual_exclusion(self):
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td).resolve() / 'shared.lock'
            with pcompat.file_lock(lock_path, blocking=True):
                probe_script = (
                    f"import sys\n"
                    f"sys.path.insert(0, {str(ROOT)!r})\n"
                    f"import platform_compat as p\n"
                    f"from pathlib import Path\n"
                    f"fd = p.open_nofollow(Path({str(lock_path)!r}), 2)\n"
                    f"try:\n"
                    f"    p.lock_fd_exclusive(fd, blocking=False)\n"
                    f"    sys.exit(0)\n"
                    f"except BlockingIOError:\n"
                    f"    sys.exit(42)\n"
                )
                probe = subprocess.run(
                    [sys.executable, '-B', '-c', probe_script],
                    capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(probe.returncode, 42, f'Expected lock contention 42, got {probe.returncode}: {probe.stderr}')

    def test_windows_open_nofollow_trunc_and_vpn_store_lifecycle(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            # Verify O_TRUNC actually truncates on Windows (Finding #4)
            fp = root / 'trunc.txt'
            fp.write_bytes(b'0123456789ABCDEF')
            fd = pcompat.open_nofollow(fp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
            try:
                os.write(fd, b'HI')
            finally:
                os.close(fd)
            self.assertEqual(fp.read_bytes(), b'HI')

            # Verify vpn_store store + claim + release + purge work end-to-end on Windows (Finding #3)
            state_dir = root / 'state'
            pcompat.harden_private_path(root, is_dir=True)
            sample_yaml = (
                'proxies:\n'
                '  - name: n1\n'
                '    type: trojan\n'
                '    server: 8.8.8.8\n'
                '    port: 443\n'
                '    password: secret\n'
                '    sni: example.com\n'
            )
            res = vpn_store.store_submission(state_dir, {'input_mode': 'yaml', 'yaml_text': sample_yaml}, allow_resolve=False)
            cid = res['configuration_id']
            job_id = 'a' * 32
            vpn_store.claim_configuration(state_dir, cid, job_id)
            self.assertTrue(vpn_store.release_configuration(state_dir, cid, job_id))

            res2 = vpn_store.store_submission(state_dir, {'input_mode': 'yaml', 'yaml_text': sample_yaml}, allow_resolve=False)
            cid2 = res2['configuration_id']
            vm_id = 'b' * 32
            vpn_store.claim_configuration(state_dir, cid2, vm_id)
            removed = vpn_store.purge(state_dir, expired_unbound=False, vm_ids=(vm_id,))
            self.assertEqual(removed, 1)

    def test_windows_popen_in_job_terminates_child_on_job_close(self):
        job = pcompat.WindowsJobObject()
        proc = pcompat.popen_in_job(
            [sys.executable, '-B', '-c', 'import time; time.sleep(60)'],
            job_obj=job,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            self.assertIsNone(proc.poll())
            job.close()
            proc.wait(timeout=5)
            self.assertIsNotNone(proc.poll())
        finally:
            job.close()
            if proc.poll() is None:
                proc.kill()


if __name__ == '__main__':
    unittest.main()
