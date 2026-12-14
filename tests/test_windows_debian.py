"""Cross-platform and Windows Debian QEMU + WebView2 unit & security tests."""
from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
from pathlib import Path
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
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'windows'))

import build_windows_bundle
import debian_artifacts as artifacts
import debian_builder
import debian_launcher
import debian_policy
import iso9660_builder
import platform_compat as pcompat
import packet_policy
import qemu_net_relay
import safe_yaml
import vnc_auth
import vpn_config
import win_share_server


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


class VncAuthTests(unittest.TestCase):
    def test_pure_python_des_matches_openssl_and_handles_edge_lengths(self):
        samples = ['a', 'deadbeef', '12345678', 'P@ss!_9z']
        ruby = Path('/usr/bin/ruby')
        for pw in samples:
            got = vnc_auth.obfuscate_vnc_password(pw)
            self.assertEqual(len(got), 8)
            if ruby.is_file():
                encoder = (
                    "c = OpenSSL::Cipher.new('des-ecb'); c.encrypt; c.padding = 0; "
                    "c.key = ['e84ad660c4721ae0'].pack('H*'); "
                    "STDOUT.binmode.write(c.update(STDIN.binmode.read) + c.final)"
                )
                expected = subprocess.run(
                    [str(ruby), '-ropenssl', '-e', encoder],
                    input=pw.encode('ascii')[:8].ljust(8, b'\0'),
                    capture_output=True, timeout=5, check=True,
                ).stdout
                self.assertEqual(got, expected, f'DES mismatch for {pw!r}')

    def test_rejects_empty_oversized_nul_or_non_ascii_password(self):
        for bad in ('', '密码', '123456789', 'abc\x00def'):
            with self.assertRaises(ValueError):
                vnc_auth.obfuscate_vnc_password(bad)


class Iso9660BuilderTests(unittest.TestCase):
    def test_builds_valid_cidata_and_secrets_iso_and_extracts_exact_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            iso_path = Path(td).resolve() / 'private' / 'secrets.iso'
            payloads = {
                'meta-data': b'instance-id: test-1\nlocal-hostname: gold-win\n',
                'user-data': b'#cloud-config\nruncmd:\n  - [echo, ok]\n',
                'vnc-pass': b'cafebabe\n',
                'config.yaml': b'{"mode":"rule"}\n',
                'mihomo': b'M' * 40960 + b'END',
            }
            iso9660_builder.write_iso_file(iso_path, 'GVMSECRETS', payloads)
            raw = iso_path.read_bytes()
            self.assertEqual(len(raw) % 2048, 0)
            # Sector 16: Primary Volume Descriptor
            pvd = raw[16 * 2048:17 * 2048]
            self.assertEqual(pvd[0], 1)
            self.assertEqual(pvd[1:6], b'CD001')
            self.assertEqual(pvd[40:50], b'GVMSECRETS')
            # Sector 17: Joliet Supplementary Volume Descriptor
            svd = raw[17 * 2048:18 * 2048]
            self.assertEqual(svd[0], 2)
            self.assertEqual(svd[1:6], b'CD001')
            self.assertEqual(svd[88:91], b'%/E')
            # Verify real archive extraction via bsdtar when available (macOS/Linux/Win10+ tar).
            tar_bin = shutil.which('bsdtar') or shutil.which('tar')
            if tar_bin and sys.platform == 'darwin':
                extract_dir = Path(td) / 'out'
                extract_dir.mkdir()
                res = subprocess.run(
                    [tar_bin, '-xf', str(iso_path), '-C', str(extract_dir)],
                    capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                for name, expected_bytes in payloads.items():
                    extracted = extract_dir / name
                    self.assertTrue(extracted.is_file(), f'Missing extracted file {name}')
                    self.assertEqual(extracted.read_bytes(), expected_bytes)

    def test_rejects_traversal_and_bad_volume_ids(self):
        with self.assertRaises(ValueError):
            iso9660_builder.build_iso_bytes('BAD VOLUME!', {'a': b'1'})
        with self.assertRaises(ValueError):
            iso9660_builder.build_iso_bytes('cidata', {'../evil': b'1'})
        with self.assertRaises(ValueError):
            iso9660_builder.build_iso_bytes('cidata', {'a.txt': b'1', 'A.TXT': b'2'})


class SafeYamlTests(unittest.TestCase):
    def test_parses_clash_profiles_including_flow_and_block_syntax(self):
        sample = """
# Clash example
port: 7890
allow-lan: false
mode: rule
proxies:
  - name: "node-1"
    type: trojan
    server: 8.8.8.8
    port: 443
    password: 'secret''pass'
    sni: example.com
    udp: true
  - {name: node-2, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-256-gcm, password: "p:w"}
proxy-groups:
  - name: PROXY
    type: select
    proxies: [node-1, node-2]
rules:
  - MATCH,PROXY
"""
        parsed = safe_yaml.safe_load_yaml(sample)
        self.assertEqual(parsed['port'], 7890)
        self.assertIs(parsed['allow-lan'], False)
        self.assertEqual(len(parsed['proxies']), 2)
        self.assertEqual(parsed['proxies'][0]['password'], "secret'pass")
        self.assertEqual(parsed['proxies'][1]['password'], 'p:w')
        self.assertEqual(parsed['proxy-groups'][0]['proxies'], ['node-1', 'node-2'])

        # End-to-end compatibility with vpn_config.parse_submission!
        cfg = vpn_config.parse_submission({'input_mode': 'yaml', 'yaml_text': sample})
        self.assertEqual(cfg.summary['node_count'], 2)
        self.assertIn(('tcp', '8.8.8.8', 443), cfg.endpoints)
        self.assertIn(('tcp', '1.1.1.1', 8388), cfg.endpoints)

    def test_parses_chained_proxy_yaml_and_rejects_relay_groups(self):
        sample = """
proxies:
  - name: "美国 落地"
    type: socks5
    server: 1.1.1.2
    port: 1080
    username: "home-user"
    password: "home-pass"
    dialer-proxy: "香港 中转"
  - name: "香港 中转"
    type: vless
    server: 8.8.8.8
    port: 443
    uuid: "11111111-2222-4333-8444-555555555555"
    network: tcp
    tls: true
    servername: entry.example.com
"""
        parsed = safe_yaml.safe_load_yaml(sample)
        self.assertEqual(parsed['proxies'][0]['dialer-proxy'], '香港 中转')
        with mock.patch.object(vpn_config.sys, 'platform', 'win32'):
            cfg = vpn_config.parse_submission({'input_mode': 'yaml', 'yaml_text': sample})
        self.assertEqual(cfg.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertEqual(cfg.private_config['proxies'][0]['dialer-proxy'], 'proxy-2')
        self.assertEqual(cfg.private_config['proxy-groups'][0]['proxies'], ['proxy-1'])
        self.assertEqual(cfg.private_config['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])

        relay_yaml = sample + "\nproxy-groups:\n  - name: Chain\n    type: relay\n    proxies: [\"香港 中转\", \"美国 落地\"]\n"
        with mock.patch.object(vpn_config.sys, 'platform', 'win32'):
            with self.assertRaises(vpn_config.VPNConfigurationError):
                vpn_config.parse_submission({'input_mode': 'yaml', 'yaml_text': relay_yaml})

        debian_js = (ROOT / 'static' / 'debian.js').read_text(encoding='utf-8')
        self.assertIn(vpn_config._CHAIN_WARNING, debian_js)
        self.assertIn(vpn_config._CHAIN_PLAINTEXT_HOP_WARNING, debian_js)

    def test_rejects_adversarial_yaml_constructs(self):
        bad_docs = [
            'a: &anc foo\nb: *anc\n',               # anchor + alias
            'a: !!python/object/apply:os.system ["id"]\n',  # tag
            'a: 1\na: 2\n',                         # duplicate block key
            'x: {a: 1, a: 2}\n',                    # duplicate flow key
            '<<: {a: 1}\n',                         # merge key
            'true: 1\n',                            # non-string boolean key
            '123: foo\n',                           # non-string int key
            'null: bar\n',                          # non-string null key
            'a: 1.5\n',                             # float rejected
            'a: 2026-01-01\n',                      # unquoted date rejected
            '---\na: 1\n---\nb: 2\n',               # multi-doc rejected
            'a: 1\n...\nb: 2\n',                    # content after doc end
            ''.join(f'{"  " * i}k{i}:\n' for i in range(22)) + '  ' * 22 + 'leaf: 1\n',  # excessive nesting
            'a: ' + '[' * 25 + ']' * 25 + '\n',     # flow depth limit
            'a: \x07bell\n',                        # control character
            'items:\n' + '  - 1\n' * 9000,          # node count bomb (> 8192)
            'a: yes\n',                             # ambiguous YAML 1.1 bool
            'a: 0755\n',                            # ambiguous leading-zero int
            'a: 1_000\n',                           # underscored int
            'a: [x: 1]\n',                          # ambiguous flow mapping syntax
            'a: "\\uD800"\n',                       # Unicode surrogate rejected
            'a: "\\xZZ"\n',                         # invalid hex escape
        ]
        for doc in bad_docs:
            with self.subTest(doc=doc[:40]):
                with self.assertRaises(safe_yaml.SafeYAMLError):
                    safe_yaml.safe_load_yaml(doc)


class QemuNetRelayAndPolicyTests(unittest.TestCase):
    def test_stream_decoder_handles_chunking_and_rejects_invalid_lengths(self):
        dec = qemu_net_relay.QemuStreamDecoder()
        f1 = b'\xaa' * 60
        f2 = b'\xbb' * 128
        wire = qemu_net_relay.encode_qemu_frame(f1) + qemu_net_relay.encode_qemu_frame(f2)
        out = []
        for i in range(0, len(wire), 7):
            out.extend(dec.feed(wire[i:i + 7]))
        self.assertEqual(out, [f1, f2])

        with self.assertRaises(qemu_net_relay.ProtocolError):
            qemu_net_relay.QemuStreamDecoder().feed(struct.pack('>I', 5) + b'12345')
        with self.assertRaises(qemu_net_relay.ProtocolError):
            qemu_net_relay.QemuStreamDecoder().feed(struct.pack('>I', 99999))

    def test_debian_policy_allows_only_pinned_host_share_port(self):
        mac = '52:54:00:aa:bb:cc'
        pol = debian_policy.DebianPacketPolicy(
            mac,
            (),
            vnc_port=5901,
            offline=True,
            host_ip='192.168.127.254',
            host_share_port=45123,
        )
        # Allowed: guest -> host share server port
        syn_share = _eth_ipv4_tcp(mac, '5a:94:ef:e4:0c:dd', '192.168.127.2', '192.168.127.254', 41000, 45123)
        self.assertTrue(pol.allow_outbound(syn_share))
        # Blocked: guest -> host Clash proxy port (7890)
        syn_proxy = _eth_ipv4_tcp(mac, '5a:94:ef:e4:0c:dd', '192.168.127.2', '192.168.127.254', 41001, 7890)
        self.assertFalse(pol.allow_outbound(syn_proxy))
        # Blocked: guest -> host controller port (18765)
        syn_ctrl = _eth_ipv4_tcp(mac, '5a:94:ef:e4:0c:dd', '192.168.127.2', '192.168.127.254', 41002, 18765)
        self.assertFalse(pol.allow_outbound(syn_ctrl))
        # Blocked: guest -> external public IP (offline=True)
        syn_ext = _eth_ipv4_tcp(mac, '5a:94:ef:e4:0c:dd', '192.168.127.2', '1.1.1.1', 41003, 443)
        self.assertFalse(pol.allow_outbound(syn_ext))
        # Blocked: inbound SYN from host share server -> guest (must be guest-initiated!)
        in_share_syn = _eth_ipv4_tcp('5a:94:ef:e4:0c:dd', mac, '192.168.127.254', '192.168.127.2', 45123, 41009)
        self.assertFalse(pol.allow_inbound(in_share_syn))
        # Cannot configure controller port 18765 or vnc_port 5901 as share port
        with self.assertRaises(ValueError):
            debian_policy.DebianPacketPolicy(mac, (), offline=True, host_share_port=18765)
        with self.assertRaises(ValueError):
            debian_policy.DebianPacketPolicy(mac, (), offline=True, vnc_port=5901, host_share_port=5901)

    def test_debian_policy_allows_host_ip_arp_only_when_share_port_enabled(self):
        mac = '52:54:00:aa:bb:cc'
        gw_mac = '5a:94:ef:e4:0c:dd'
        sm = bytes.fromhex(mac.replace(':', ''))
        gm = bytes.fromhex(gw_mac.replace(':', ''))
        bcast = b'\xff' * 6
        zero = b'\x00' * 6
        guest_ip = ipaddress.IPv4Address('192.168.127.2').packed
        host_ip = ipaddress.IPv4Address('192.168.127.254').packed
        other_ip = ipaddress.IPv4Address('192.168.127.99').packed

        def _arp(eth_dst, eth_src, op, sha, spa, tha, tpa):
            return eth_dst + eth_src + struct.pack('!HHHBBH', 0x0806, 1, 0x0800, 6, 4, op) + sha + spa + tha + tpa

        arp_req_host = _arp(bcast, sm, 1, sm, guest_ip, zero, host_ip)
        arp_rep_host = _arp(sm, gm, 2, gm, host_ip, sm, guest_ip)
        arp_req_other = _arp(bcast, sm, 1, sm, guest_ip, zero, other_ip)

        pol_with_share = debian_policy.DebianPacketPolicy(mac, (), offline=True, host_share_port=45123)
        self.assertTrue(pol_with_share.allow_outbound(arp_req_host))
        self.assertTrue(pol_with_share.allow_inbound(arp_rep_host))
        self.assertFalse(pol_with_share.allow_outbound(arp_req_other))

        pol_no_share = debian_policy.DebianPacketPolicy(mac, (), offline=True, host_share_port=None)
        self.assertFalse(pol_no_share.allow_outbound(arp_req_host))
        self.assertFalse(pol_no_share.allow_inbound(arp_rep_host))

    def test_loopback_relay_filters_frames_and_enforces_peer_pid(self):
        mac = '52:54:00:11:22:33'
        pol = debian_policy.DebianPacketPolicy(
            mac, [('tcp', '8.8.8.8', 443)], vnc_port=5901, offline=False
        )
        # Mock gvproxy TCP listener
        gv_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        gv_srv.bind(('127.0.0.1', 0))
        gv_srv.listen(1)
        gv_port = gv_srv.getsockname()[1]

        received_at_gv: list[bytes] = []

        def _gv_accept():
            conn, _ = gv_srv.accept()
            conn.settimeout(3.0)
            try:
                dec = qemu_net_relay.QemuStreamDecoder()
                data = conn.recv(4096)
                received_at_gv.extend(dec.feed(data))
            finally:
                conn.close()

        t = threading.Thread(target=_gv_accept, daemon=True)
        t.start()

        relay = qemu_net_relay.QemuPacketRelay(
            gvproxy_port=gv_port,
            policy=pol,
            expected_peer_pid_fn=lambda: 4242,
            peer_pid_lookup_fn=lambda _lp, _pp: 4242,
        )
        try:
            relay.connect_backend(timeout=5.0)
            vm_client = socket.create_connection(('127.0.0.1', relay.listen_port), timeout=2.0)
            try:
                blocked_frame = _eth_ipv4_tcp(mac, '5a:94:ef:e4:0c:dd', '192.168.127.2', '192.168.127.254', 50000, 7890)
                allowed_frame = _eth_ipv4_tcp(mac, '5a:94:ef:e4:0c:dd', '192.168.127.2', '8.8.8.8', 50001, 443)
                vm_client.sendall(
                    qemu_net_relay.encode_qemu_frame(blocked_frame)
                    + qemu_net_relay.encode_qemu_frame(allowed_frame)
                )
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not received_at_gv:
                    try:
                        relay.step(timeout=0.05)
                    except ConnectionResetError:
                        break
            finally:
                vm_client.close()
            t.join(timeout=2.0)
            self.assertEqual(received_at_gv, [allowed_frame])
        finally:
            relay.close()
            gv_srv.close()

    def test_loopback_relay_rejects_mismatched_peer_pid(self):
        gv_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        gv_srv.bind(('127.0.0.1', 0))
        gv_srv.listen(1)
        gv_port = gv_srv.getsockname()[1]
        gv_holder: list[socket.socket] = []
        accepted = threading.Event()

        def _hold_gv():
            conn, _ = gv_srv.accept()
            gv_holder.append(conn)
            accepted.set()

        threading.Thread(target=_hold_gv, daemon=True).start()

        relay = qemu_net_relay.QemuPacketRelay(
            gvproxy_port=gv_port,
            policy=None,
            expected_peer_pid_fn=lambda: 9999,
            peer_pid_lookup_fn=lambda _lp, _pp: 1234,  # rogue process!
        )
        try:
            relay.connect_backend(timeout=5.0)
            accepted.wait(timeout=2.0)
            rogue = socket.create_connection(('127.0.0.1', relay.listen_port), timeout=2.0)
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    relay.step(timeout=0.5)
                self.assertIn('unauthorized QEMU netdev peer PID', str(ctx.exception))
            finally:
                rogue.close()
        finally:
            relay.close()
            for c in gv_holder:
                c.close()
            gv_srv.close()

    def test_loopback_relay_handles_clean_vm_close_and_reset_without_crashing(self):
        gv_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        gv_srv.bind(('127.0.0.1', 0))
        gv_srv.listen(1)
        gv_port = gv_srv.getsockname()[1]
        gv_holder: list[socket.socket] = []
        accepted = threading.Event()

        def _hold_gv():
            conn, _ = gv_srv.accept()
            gv_holder.append(conn)
            accepted.set()

        threading.Thread(target=_hold_gv, daemon=True).start()

        relay = qemu_net_relay.QemuPacketRelay(
            gvproxy_port=gv_port,
            policy=None,
            expected_peer_pid_fn=lambda: 7777,
            peer_pid_lookup_fn=lambda _lp, _pp: 7777,
        )
        try:
            relay.connect_backend(timeout=5.0)
            accepted.wait(timeout=2.0)
            vm_sock = socket.create_connection(('127.0.0.1', relay.listen_port), timeout=2.0)
            try:
                # Accept VM peer
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not relay.connected:
                    relay.step(timeout=0.02)
                self.assertTrue(relay.connected)
                self.assertFalse(relay.vm_closed)

                # Simulate QEMU TCP RST on shutdown (WinError 10054 on Windows) via SO_LINGER(1, 0)
                linger_fmt = 'HH' if sys.platform == 'win32' else 'ii'
                vm_sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(linger_fmt, 1, 0))
            finally:
                vm_sock.close()

            # Stepping must record vm_closed without raising ConnectionResetError
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not relay.vm_closed:
                relay.step(timeout=0.02)
            self.assertTrue(relay.vm_closed)
            self.assertIsNotNone(relay.vm_closed_at)

            # Closing gvproxy AFTER vm_closed must also not crash, and empty selector must stay safe
            for c in gv_holder:
                c.close()
            gv_holder.clear()
            for _ in range(5):
                relay.step(timeout=0.01)
        finally:
            relay.close()
            for c in gv_holder:
                c.close()
            gv_srv.close()

    def test_loopback_relay_fails_closed_if_gvproxy_dies_while_vm_running(self):
        gv_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        gv_srv.bind(('127.0.0.1', 0))
        gv_srv.listen(1)
        gv_port = gv_srv.getsockname()[1]
        gv_holder: list[socket.socket] = []
        accepted = threading.Event()

        def _hold_gv():
            conn, _ = gv_srv.accept()
            gv_holder.append(conn)
            accepted.set()

        threading.Thread(target=_hold_gv, daemon=True).start()

        relay = qemu_net_relay.QemuPacketRelay(
            gvproxy_port=gv_port,
            policy=None,
            expected_peer_pid_fn=lambda: 8888,
            peer_pid_lookup_fn=lambda _lp, _pp: 8888,
        )
        try:
            relay.connect_backend(timeout=5.0)
            accepted.wait(timeout=2.0)
            vm_sock = socket.create_connection(('127.0.0.1', relay.listen_port), timeout=2.0)
            try:
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not relay.connected:
                    relay.step(timeout=0.02)
                self.assertTrue(relay.connected)

                # gvproxy dies while VM is still alive -> MUST raise ConnectionResetError!
                for c in gv_holder:
                    c.close()
                gv_holder.clear()
                with self.assertRaises(ConnectionResetError):
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline:
                        relay.step(timeout=0.02)
            finally:
                vm_sock.close()
        finally:
            relay.close()
            for c in gv_holder:
                c.close()
            gv_srv.close()

    def test_qmp_client_negotiates_powerdown_and_eject(self):
        commands: list[dict] = []
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(('127.0.0.1', 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _qmp_server():
            conn, _ = srv.accept()
            try:
                conn.sendall(b'{"QMP":{"version":{"qemu":{"major":9}}}}\r\n')
                f = conn.makefile('rb')
                for line in f:
                    cmd = json.loads(line.decode('utf-8'))
                    commands.append(cmd)
                    # Emit an async event before replying to verify skipping.
                    conn.sendall(b'{"event":"RTC_CHANGE"}\r\n{"return":{}}\r\n')
                    if cmd.get('execute') == 'quit':
                        break
            finally:
                conn.close()

        t = threading.Thread(target=_qmp_server, daemon=True)
        t.start()
        qmp = qemu_net_relay.QmpClient(port, timeout=3.0)
        try:
            qmp.connect(deadline_seconds=3.0)
            qmp.eject_device('cd-secrets', force=True)
            qmp.system_powerdown()
            qmp.quit()
        finally:
            qmp.close()
            srv.close()
            t.join(timeout=2.0)

        self.assertEqual([c['execute'] for c in commands], ['qmp_capabilities', 'eject', 'system_powerdown', 'quit'])
        self.assertEqual(commands[1]['arguments'], {'id': 'cd-secrets', 'force': True})

    def test_qmp_reverse_server_enforces_peer_pid_and_handshakes(self):
        seen_cmds: list[dict] = []
        allowed_port = [0]
        srv = qemu_net_relay.QmpReverseServer(
            timeout=3.0,
            peer_pid_lookup_fn=lambda lport, pport: 4242 if pport == allowed_port[0] else 9999,
        )

        def fake_qemu_clients():
            bad = socket.create_connection(('127.0.0.1', srv.listen_port), timeout=3)
            time.sleep(0.1)
            bad.close()
            good = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            good.bind(('127.0.0.1', 0))
            allowed_port[0] = int(good.getsockname()[1])
            good.connect(('127.0.0.1', srv.listen_port))
            try:
                good.sendall(b'{"QMP":{"version":{"qemu":{"major":11}}}}\r\n')
                for _ in range(3):
                    line = b''
                    while not line.endswith(b'\n'):
                        ch = good.recv(1)
                        if not ch:
                            return
                        line += ch
                    seen_cmds.append(json.loads(line.decode('utf-8')))
                    good.sendall(b'{"return":{}}\r\n')
            finally:
                good.close()

        t = threading.Thread(target=fake_qemu_clients, daemon=True)
        t.start()
        try:
            qmp = srv.accept_client(expected_pid=4242, deadline_seconds=5.0)
            qmp.cont()
            qmp.eject_device('dev-secrets', force=True)
            qmp.close()
            t.join(timeout=3)
            self.assertEqual([c['execute'] for c in seen_cmds], ['qmp_capabilities', 'cont', 'eject'])
            self.assertIsNone(srv._listener)
        finally:
            srv.close()


class WinShareServerTests(unittest.TestCase):
    def test_webdav_auth_readonly_jail_and_symlink_blocking(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            ro_dir = root / 'ro_proj'
            rw_dir = root / 'rw_proj'
            outside = root / 'secret.txt'
            ro_dir.mkdir()
            rw_dir.mkdir()
            (ro_dir / 'hello.txt').write_text('hello-ro', encoding='utf-8')
            outside.write_text('TOP_SECRET', encoding='utf-8')
            (ro_dir / 'escape-link').symlink_to(outside)

            srv = win_share_server.LoopbackShareServer([
                {'name': 'ro_proj', 'path': str(ro_dir), 'read_only': True},
                {'name': 'rw_proj', 'path': str(rw_dir), 'read_only': False},
            ])
            srv.start()
            try:
                auth_hdr = 'Basic ' + base64.b64encode(f'{srv.username}:{srv.password}'.encode()).decode('ascii')

                def _req(method: str, path: str, body: bytes = b'', headers: dict | None = None):
                    conn = http.client.HTTPConnection('127.0.0.1', srv.port, timeout=5)
                    try:
                        hdrs = dict(headers or {})
                        conn.request(method, path, body=body, headers=hdrs)
                        resp = conn.getresponse()
                        return resp.status, resp.read()
                    finally:
                        conn.close()

                # Unauthenticated rejected
                st, _ = _req('GET', '/ro_proj/hello.txt')
                self.assertEqual(st, 401)
                # Wrong token rejected
                st, _ = _req('GET', '/ro_proj/hello.txt', headers={'Authorization': 'Basic d3Jvbmc6d3Jvbmc='})
                self.assertEqual(st, 401)
                # Authenticated GET succeeds
                st, data = _req('GET', '/ro_proj/hello.txt', headers={'Authorization': auth_hdr})
                self.assertEqual((st, data), (200, b'hello-ro'))
                # PROPFIND hides symlink escape
                st, xml_bytes = _req('PROPFIND', '/ro_proj/', headers={'Authorization': auth_hdr, 'Depth': '1'})
                self.assertEqual(st, 207)
                tree = ET.fromstring(xml_bytes)
                hrefs = [n.text for n in tree.iter('{DAV:}href')]
                self.assertIn('/ro_proj/hello.txt', hrefs)
                self.assertFalse(any('escape-link' in (h or '') for h in hrefs))
                # Direct GET to symlink or path traversal blocked
                st, _ = _req('GET', '/ro_proj/escape-link', headers={'Authorization': auth_hdr})
                self.assertEqual(st, 404)
                st, _ = _req('GET', '/ro_proj/../secret.txt', headers={'Authorization': auth_hdr})
                self.assertEqual(st, 404)
                # Host-enforced read_only rejects mutations
                for method in ('PUT', 'DELETE', 'MKCOL', 'PROPPATCH', 'LOCK'):
                    st, _ = _req(method, '/ro_proj/hello.txt', body=b'hack', headers={'Authorization': auth_hdr})
                    self.assertEqual(st, 403, f'{method} should be 403 on read-only share')
                self.assertEqual((ro_dir / 'hello.txt').read_text(encoding='utf-8'), 'hello-ro')

                # Writable share supports MKCOL + PUT + chunked PUT + GET + DELETE inside jail
                st, _ = _req('MKCOL', '/rw_proj/sub', headers={'Authorization': auth_hdr})
                self.assertEqual(st, 201)
                st, _ = _req('PUT', '/rw_proj/sub/new.txt', body=b'created-ok', headers={'Authorization': auth_hdr})
                self.assertEqual(st, 201)
                self.assertEqual((rw_dir / 'sub' / 'new.txt').read_bytes(), b'created-ok')
                # Chunked transfer-encoding PUT (used by davfs2 for streaming writes)
                chunked_body = b'5\r\nhello\r\n6\r\n-chunk\r\n0\r\n\r\n'
                st, _ = _req(
                    'PUT',
                    '/rw_proj/sub/chunked.txt',
                    body=chunked_body,
                    headers={'Authorization': auth_hdr, 'Transfer-Encoding': 'chunked'},
                )
                self.assertEqual(st, 201)
                self.assertEqual((rw_dir / 'sub' / 'chunked.txt').read_bytes(), b'hello-chunk')
                # Reject Windows reserved device names, ADS (:), trailing dots/spaces, and temp names
                for bad_path in ('/rw_proj/CON', '/rw_proj/nul.txt', '/rw_proj/a.txt:evil', '/rw_proj/.gvm-put-123'):
                    st, _ = _req('PUT', bad_path, body=b'x', headers={'Authorization': auth_hdr})
                    self.assertIn(st, (403, 404), f'Should block unsafe path {bad_path}')
                # LOCK returns 405 (DAV class 1 only)
                st, _ = _req('LOCK', '/rw_proj/sub', headers={'Authorization': auth_hdr})
                self.assertEqual(st, 405)
                # MOVE respects Overwrite: F (412) and blocks ancestor->descendant moves (409)
                st, _ = _req('PUT', '/rw_proj/sub/a.txt', body=b'A', headers={'Authorization': auth_hdr})
                self.assertEqual(st, 201)
                st, _ = _req('PUT', '/rw_proj/sub/b.txt', body=b'B', headers={'Authorization': auth_hdr})
                self.assertEqual(st, 201)
                st, _ = _req(
                    'MOVE', '/rw_proj/sub/a.txt',
                    headers={'Authorization': auth_hdr, 'Destination': '/rw_proj/sub/b.txt', 'Overwrite': 'F'},
                )
                self.assertEqual(st, 412)
                st, _ = _req(
                    'MOVE', '/rw_proj/sub',
                    headers={'Authorization': auth_hdr, 'Destination': '/rw_proj/sub/nested'},
                )
                self.assertEqual(st, 409)
                st, _ = _req('DELETE', '/rw_proj/sub/new.txt', headers={'Authorization': auth_hdr})
                self.assertEqual(st, 204)
                self.assertFalse((rw_dir / 'sub' / 'new.txt').exists())
            finally:
                srv.stop()


class WindowsQemuCommandBuilderAndClosureTests(unittest.TestCase):
    def test_qemu_command_and_boot_script_keep_secrets_out_of_seed_and_argv(self):
        cmd = debian_launcher.build_qemu_vm_command(
            qemu_bin=Path(r'C:\Gold\bin\qemu-system-x86_64.exe'),
            ovmf_code=Path(r'C:\Gold\bin\edk2-x86_64-code.fd'),
            efi_vars=Path(r'C:\State\efi-vars.bin'),
            disk_path=Path(r'C:\State\disk.qcow2'),
            disk_format='qcow2',
            seed_iso=Path(r'C:\State\seed.iso'),
            secrets_iso=Path(r'C:\State\secrets.iso'),
            mac='52:54:00:aa:bb:cc',
            cpus=4,
            memory_mib=4096,
            relay_port=51000,
            qmp_port=51001,
            serial_log=Path(r'C:\State\serial.log'),
        )
        joined = ' '.join(cmd)
        self.assertIn('q35,accel=whpx,kernel-irqchip=off', joined)
        self.assertIn('-monitor none', joined)
        self.assertIn('-no-user-config', joined)
        self.assertIn('-S', cmd)
        self.assertIn('bus=ide.0,id=dev-seed,drive=cd-seed', joined)
        self.assertIn('bus=ide.1,id=dev-secrets,drive=cd-secrets', joined)
        self.assertIn('connect=127.0.0.1:51000', joined)
        self.assertIn('socket,id=qmp0,host=127.0.0.1,port=51001', joined)
        self.assertNotIn('server=on', joined)
        self.assertNotIn('-nographic', cmd)
        self.assertNotIn('-qmp', cmd)

        script = debian_launcher._build_guest_boot_script(
            network_mode='protected',
            share_mounts=[('gvm-s0', 'proj', True)],
            share_transport='qemu-iso-davfs',
            share_port=45678,
            secrets_nonce='nonce123',
        )
        self.assertIn('LABEL=GVMSECRETS', script)
        self.assertIn('mount -t davfs -o ro,', script)
        self.assertIn('/mnt/shared/proj', script)
        self.assertIn('GVM_SECRETS_CONSUMED=nonce123', script)
        self.assertIn('umount /run/gold-secrets', script)
        self.assertNotIn('chpasswd', script)

    def test_builder_serial_markers_require_exact_nonce(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / 'serial.log'
            log.write_text(
                'booting...\n'
                'GVM_STEP=gui_deps\n'
                'GVM_APT=gui_deps dlstatus 50.0\n'
                'GVM_FAILED=wrong_nonce gui_deps 1\n'
                'GVM_BUILD_OK=wrong_nonce\n',
                encoding='utf-8',
            )
            step, apt, failed, ok = debian_builder._parse_serial_markers(log, 'real_nonce_123')
            self.assertEqual(step, 'STEP=gui_deps')
            self.assertEqual(apt, 'gui_deps dlstatus 50.0')
            self.assertIsNone(failed)
            self.assertFalse(ok)

            # Raw nonce echo MUST NOT be accepted as completion (runtime SHA-256 token required).
            log.write_text(log.read_text(encoding='utf-8') + 'GVM_BUILD_OK=real_nonce_123\n', encoding='utf-8')
            _, _, _, ok_raw = debian_builder._parse_serial_markers(log, 'real_nonce_123')
            self.assertFalse(ok_raw)

            tok = debian_builder._build_ok_token('real_nonce_123')
            log.write_text(log.read_text(encoding='utf-8') + f'GVM_BUILD_OK={tok}\n', encoding='utf-8')
            _, _, _, ok2 = debian_builder._parse_serial_markers(log, 'real_nonce_123')
            self.assertTrue(ok2)

    def test_pinned_amd64_and_windows_artifacts_are_immutable(self):
        self.assertEqual(artifacts.DEBIAN_13_IMAGE_AMD64.hash_algo, 'sha512')
        self.assertEqual(len(artifacts.DEBIAN_13_IMAGE_AMD64.sha256), 128)
        self.assertEqual(len(artifacts.MIHOMO_LINUX_AMD64.sha256), 64)
        self.assertEqual(len(artifacts.GVPROXY_WINDOWS_AMD64.sha256), 64)
        self.assertNotIn('/latest/', artifacts.DEBIAN_13_IMAGE_AMD64.url)

    def test_windows_bundle_closure_and_no_unguarded_posix_imports(self):
        snap = build_windows_bundle.verify_windows_closure(ROOT)
        self.assertIn('manager.py', snap)
        self.assertIn('platform_compat.py', snap)
        self.assertIn('qemu_net_relay.py', snap)
        self.assertIn('win_share_server.py', snap)
        self.assertIn('safe_yaml.py', snap)
        self.assertIn('static/debian.js', snap)

    def test_webview2_shell_sources_present(self):
        cs = (ROOT / 'windows' / 'GoldVMManager' / 'Program.cs').read_text(encoding='utf-8')
        self.assertIn('--no-proxy-server', cs)
        self.assertNotIn('<-loopback>', cs)
        self.assertIn('psi.Environment.Clear()', cs)
        self.assertIn('ReadToEndAsync()', cs)
        self.assertIn('PermissionRequested', cs)
        self.assertIn('DownloadStarting', cs)
        self.assertIn('WebView2RuntimeNotFoundException', cs)
        self.assertIn('IsLocalControllerUrl', cs)
        self.assertIn('IsAllowedExternalUrl', cs)
        self.assertIn('GVM_WINDOWS_ACCEL', cs)

    def test_windows_tcg_accel_opt_in_is_explicit_only(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('GVM_WINDOWS_ACCEL', None)
            self.assertFalse(pcompat.windows_tcg_dev_enabled())
            self.assertEqual(pcompat.windows_qemu_accel(), 'whpx,kernel-irqchip=off')
            self.assertEqual(pcompat.windows_qemu_cpu(), 'max')

        with mock.patch.dict(os.environ, {'GVM_WINDOWS_ACCEL': 'kvm'}, clear=False):
            self.assertFalse(pcompat.windows_tcg_dev_enabled())
            self.assertEqual(pcompat.windows_qemu_accel(), 'whpx,kernel-irqchip=off')

        with mock.patch.dict(os.environ, {'GVM_WINDOWS_ACCEL': 'tcg'}, clear=False):
            self.assertTrue(pcompat.windows_tcg_dev_enabled())
            self.assertEqual(pcompat.windows_qemu_accel(), 'tcg')
            self.assertEqual(pcompat.windows_qemu_cpu(), 'max')
            cmd = debian_launcher.build_qemu_vm_command(
                qemu_bin=Path(r'C:\QEMU\qemu-system-x86_64.exe'),
                ovmf_code=Path(r'C:\QEMU\OVMF_CODE.fd'),
                efi_vars=Path(r'C:\State\efi-vars.bin'),
                disk_path=Path(r'C:\State\disk.qcow2'),
                disk_format='qcow2',
                seed_iso=Path(r'C:\State\seed.iso'),
                secrets_iso=Path(r'C:\State\secrets.iso'),
                mac='52:54:00:12:34:56',
                cpus=2,
                memory_mib=2048,
                relay_port=51001,
                qmp_socket=Path(r'C:\State\qmp.sock'),
                serial_log=Path(r'C:\State\serial.log'),
            )
            joined = ' '.join(cmd)
            self.assertIn('q35,accel=tcg', joined)
            self.assertIn('-cpu max', joined)

    @unittest.skipUnless(sys.platform == 'win32', 'Live Win32 API smoke test runs on Windows')
    def test_windows_win32_primitives_live(self):
        import bootstrap
        import managed_registry as registry
        import manager
        import process_identity

        self.assertTrue(hasattr(manager, 'Controller'))
        self.assertTrue(hasattr(bootstrap, 'main'))

        sid = pcompat.current_user_sid_windows()
        self.assertTrue(sid.startswith('S-1-'), f'Unexpected SID: {sid!r}')
        self.assertTrue(pcompat.is_pid_alive(os.getpid()))
        self.assertTrue(pcompat.is_pid_owned_by_current_user(os.getpid()))
        argv = process_identity.arguments(os.getpid())
        self.assertIsNotNone(argv)
        self.assertGreaterEqual(len(argv), 1)
        mem = pcompat.host_memory_gib()
        self.assertIsInstance(mem, int)
        self.assertGreater(mem, 0)

        with tempfile.TemporaryDirectory() as td:
            priv = Path(td).resolve() / 'priv-dir'
            registry.private_dir(priv)
            self.assertTrue(pcompat.verify_windows_owner(priv, is_dir=True))

            cfg_path = priv / 'state.json'
            registry.write_private(cfg_path, {'hello': 'windows', 'n': 42})
            self.assertTrue(pcompat.verify_windows_owner(cfg_path, is_dir=False))
            self.assertEqual(registry.read_private(cfg_path), {'hello': 'windows', 'n': 42})

            # Verify binary O_BINARY open_nofollow round-trip (must not translate LF <-> CRLF).
            bin_path = priv / 'raw.bin'
            raw_bytes = b'line1\nline2\r\n\x00\x1a\xff'
            fd = pcompat.open_nofollow(bin_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
            try:
                os.write(fd, raw_bytes)
            finally:
                os.close(fd)
            pcompat.harden_private_path(bin_path, is_dir=False)
            self.assertEqual(bin_path.read_bytes(), raw_bytes)
            self.assertGreaterEqual(pcompat.allocated_disk_mib(bin_path), 0.0)

            # Verify exclusive file lock + is_file_locked detection.
            lock_path = priv / 'test.lock'
            with pcompat.file_lock(lock_path, blocking=True):
                self.assertTrue(pcompat.is_file_locked(lock_path))
            self.assertFalse(pcompat.is_file_locked(lock_path))

        # Verify Windows Job Object lifecycle (close without crashing).
        job = pcompat.WindowsJobObject()
        job.close()

        # Verify Win32 clipboard API succeeds cleanly.
        pcompat.copy_to_clipboard('gold-vm-manager-smoke-123')

        # Verify clean_subprocess_env propagates GVM_WINDOWS_ACCEL only when set to 'tcg'.
        with mock.patch.dict(os.environ, {'GVM_WINDOWS_ACCEL': 'tcg'}, clear=False):
            self.assertEqual(pcompat.clean_subprocess_env().get('GVM_WINDOWS_ACCEL'), 'tcg')
        with mock.patch.dict(os.environ, {'GVM_WINDOWS_ACCEL': 'other'}, clear=False):
            self.assertNotIn('GVM_WINDOWS_ACCEL', pcompat.clean_subprocess_env())

        # Verify exclusive_socket_options + loopback bind work on Windows.
        sock = socket.socket()
        try:
            pcompat.exclusive_socket_options(sock)
            sock.bind(('127.0.0.1', 0))
        finally:
            sock.close()

    @unittest.skipUnless(sys.platform == 'win32', 'Live bootstrap->manager test runs on Windows')
    def test_windows_bootstrap_starts_manager_live(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            local_app = Path(td).resolve() / 'localapp'
            local_app.mkdir()
            env = pcompat.clean_subprocess_env()
            env['LOCALAPPDATA'] = str(local_app)
            env['GVM_WINDOWS_ACCEL'] = 'tcg'
            res = subprocess.run(
                [sys.executable, '-E', '-s', '-B', str(ROOT / 'bootstrap.py'), '--emit-url'],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=25,
                check=False,
            )
            state_dir = local_app / 'GoldVMManager'
            server_json = state_dir / 'server.json'
            try:
                log_txt = ''
                if (state_dir / 'controller.log').is_file():
                    log_txt = (state_dir / 'controller.log').read_text(encoding='utf-8', errors='replace')
                self.assertEqual(res.returncode, 0, f'stderr={res.stderr!r}\ncontroller.log={log_txt!r}')
                url = res.stdout.strip()
                self.assertTrue(url.startswith('http://127.0.0.1:18765/#token='), url)
                token = url.split('#token=', 1)[1]
                conn = http.client.HTTPConnection('127.0.0.1', 18765, timeout=5)
                try:
                    conn.request('GET', '/api/state', headers={
                        'Authorization': f'Bearer {token}',
                        'Origin': 'http://127.0.0.1:18765',
                    })
                    resp = conn.getresponse()
                    body = json.loads(resp.read().decode('utf-8'))
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(body.get('ok'))
                    self.assertTrue(body.get('capabilities', {}).get('debian_qemu'))
                    self.assertFalse(body.get('capabilities', {}).get('debian_vz'))
                finally:
                    conn.close()
            finally:
                if server_json.is_file():
                    try:
                        info = json.loads(server_json.read_text(encoding='utf-8'))
                        pid = info.get('pid')
                        if isinstance(pid, int) and pid > 4:
                            pcompat.terminate_pid(pid)
                            deadline = time.monotonic() + 2.0
                            while time.monotonic() < deadline and pcompat.pid_alive(pid):
                                time.sleep(0.05)
                    except Exception:
                        pass


if __name__ == '__main__':
    unittest.main()
