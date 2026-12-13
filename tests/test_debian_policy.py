"""Tests for G07 DebianPacketPolicy headless mode (vnc_port=None) and packet_policy integrity."""

import hashlib
import struct
import unittest
from pathlib import Path

import debian_policy


def _ipv4_bytes(dotted: str) -> bytes:
    return bytes(int(p) for p in dotted.split('.'))


def _inet_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _tcp_syn_frame(src_mac: str, dst_mac: str, src_ip: str, dst_ip: str, sport: int, dport: int) -> bytes:
    eth = bytes.fromhex(dst_mac.replace(':', '')) + bytes.fromhex(src_mac.replace(':', '')) + b'\x08\x00'
    total_len = 40
    src_b = _ipv4_bytes(src_ip)
    dst_b = _ipv4_bytes(dst_ip)
    ip_hdr_no_csum = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, 1, 0, 64, 6, 0, src_b, dst_b)
    ip_csum = _inet_checksum(ip_hdr_no_csum)
    ip_hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, 1, 0, 64, 6, ip_csum, src_b, dst_b)
    tcp_no_csum = struct.pack('!HHIIHHHH', sport, dport, 1, 0, 0x5002, 65535, 0, 0)
    pseudo = src_b + dst_b + struct.pack('!BBH', 0, 6, len(tcp_no_csum))
    tcp_csum = _inet_checksum(pseudo + tcp_no_csum)
    tcp_hdr = struct.pack('!HHIIHHHH', sport, dport, 1, 0, 0x5002, 65535, tcp_csum, 0)
    return eth + ip_hdr + tcp_hdr


class TestDebianPolicyHeadless(unittest.TestCase):
    GUEST_MAC = '52:54:00:12:34:56'
    GATEWAY_MAC = '5a:94:ef:e4:0c:dd'

    def test_protected_and_offline_headless_rejects_gateway_vnc_syn(self):
        syn_to_5901 = _tcp_syn_frame(
            self.GATEWAY_MAC, self.GUEST_MAC,
            '192.168.127.1', '192.168.127.2',
            45000, 5901,
        )
        # Protected + desktop allows gateway -> 5901
        pol_desk = debian_policy.DebianPacketPolicy(
            self.GUEST_MAC,
            [('tcp', '1.2.3.4', 443)],
            vnc_port=5901,
            offline=False,
        )
        self.assertTrue(pol_desk.allow_inbound(syn_to_5901))

        # Protected + headless (vnc_port=None) drops gateway -> 5901 SYN
        pol_prot_hl = debian_policy.DebianPacketPolicy(
            self.GUEST_MAC,
            [('tcp', '1.2.3.4', 443)],
            vnc_port=None,
            offline=False,
        )
        self.assertFalse(pol_prot_hl.allow_inbound(syn_to_5901))

        # Offline + headless (vnc_port=None) drops gateway -> 5901 SYN
        pol_off_hl = debian_policy.DebianPacketPolicy(
            self.GUEST_MAC,
            (),
            vnc_port=None,
            offline=True,
        )
        self.assertFalse(pol_off_hl.allow_inbound(syn_to_5901))

    def test_headless_with_host_share_port_still_allows_share_and_rejects_vnc_port_53(self):
        pol = debian_policy.DebianPacketPolicy(
            self.GUEST_MAC,
            (),
            vnc_port=None,
            offline=True,
            host_share_port=12345,
        )
        syn_to_5901 = _tcp_syn_frame(
            self.GATEWAY_MAC, self.GUEST_MAC,
            '192.168.127.1', '192.168.127.2',
            45000, 5901,
        )
        syn_to_share = _tcp_syn_frame(
            self.GUEST_MAC, self.GATEWAY_MAC,
            '192.168.127.2', '192.168.127.254',
            45001, 12345,
        )
        self.assertFalse(pol.allow_inbound(syn_to_5901))
        self.assertTrue(pol.allow_outbound(syn_to_share))

        with self.assertRaises(ValueError):
            debian_policy.DebianPacketPolicy(self.GUEST_MAC, (), vnc_port=53, offline=True)


if __name__ == '__main__':
    unittest.main()
