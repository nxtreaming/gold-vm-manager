"""Fixture-only tests: no real resolver, host profiles, VM, disk or app actions.

The only unmocked executable is system Ruby on explicit dummy YAML strings.
No temporary directory is created or destructively cleaned up.
"""
import base64
import copy
from dataclasses import FrozenInstanceError
import json
import os
from pathlib import Path
import socket
import subprocess
import unittest
from unittest.mock import Mock, patch

import vpn_config as vpn

DUMMY_UUID = '11111111-2222-4333-8444-555555555555'
DUMMY_PASSWORD = 'dummy-test-secret-not-a-real-credential'
DUMMY_KEY = base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip('=')


def node(kind='trojan', **overrides):
    value = {'type': kind, 'server': '8.8.8.8', 'port': 443}
    if kind in ('anytls', 'tuic', 'trojan', 'hysteria2'):
        value.update(password=DUMMY_PASSWORD, sni='vpn.example.com')
    if kind in ('tuic', 'vless'):
        value['uuid'] = DUMMY_UUID
    if kind == 'vless':
        value.update(tls=True, network='tcp', servername='vpn.example.com')
    if kind == 'ss':
        value.update(cipher='aes-128-gcm', password=DUMMY_PASSWORD)
    value.update(overrides)
    return value


def fields(*nodes, resolver=None):
    return vpn.parse_submission({'input_mode': 'fields', 'nodes': list(nodes)}, resolver=resolver)


def imported(profile, resolver=None):
    result = subprocess.CompletedProcess([], 0, json.dumps(profile).encode(), None)
    with patch.object(vpn.subprocess, 'run', return_value=result):
        return vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': '# explicit dummy YAML'}, resolver=resolver)


class FieldContractTests(unittest.TestCase):
    def assertInvalid(self, raw, text=None):
        with self.assertRaises(vpn.VPNConfigurationError) as caught:
            fields(raw)
        if text:
            self.assertIn(text, str(caught.exception))
        self.assertNotIn(DUMMY_PASSWORD, str(caught.exception))
        return caught.exception

    def test_all_supported_protocols_and_transports(self):
        config = fields(*(node(kind) for kind in vpn.ENCRYPTED_TYPES))
        self.assertEqual(config.summary['node_count'], 6)
        self.assertEqual(config.summary['protocols'], list(vpn.ENCRYPTED_TYPES))
        self.assertEqual(config.endpoints, (('tcp', '8.8.8.8', 443), ('udp', '8.8.8.8', 443)))
        self.assertEqual(config.summary['endpoint_count'], 2)
        self.assertEqual(len(config.private_config['proxies']), 6)
        self.assertEqual(set(vpn.SUPPORTED_TYPES), set(vpn.ENCRYPTED_TYPES) | set(vpn.CHAIN_ONLY_TYPES))

    def test_fields_never_launch_ruby_read_files_or_resolve_implicitly(self):
        with patch.object(vpn.subprocess, 'run', side_effect=AssertionError('no executable')) as run, \
                patch('builtins.open', side_effect=AssertionError('no files')) as opened, \
                patch.object(socket, 'getaddrinfo', side_effect=AssertionError('no DNS')) as dns:
            self.assertEqual(fields(node()).summary['node_count'], 1)
            self.assertInvalid(node(server='vpn.example.com'), 'caller-supplied resolver')
        run.assert_not_called()
        opened.assert_not_called()
        dns.assert_not_called()

    def test_result_frozen_and_repr_redacted(self):
        result = fields(node(name='secret-user-node'))
        self.assertEqual(repr(result), 'VPNConfiguration(<redacted>)')
        self.assertEqual(str(result), 'VPNConfiguration(<redacted>)')
        with self.assertRaises(FrozenInstanceError):
            result.private_config = {}
        with self.assertRaises(FrozenInstanceError):
            result.endpoints = ()
        summary = json.dumps(result.summary)
        for secret in ('secret-user-node', DUMMY_PASSWORD, '8.8.8.8', 'vpn.example.com', DUMMY_UUID):
            self.assertNotIn(secret, summary)
        self.assertEqual(set(result.summary), {'node_count', 'endpoint_count', 'protocols', 'warnings', 'normalization_required'})

    def test_canonical_private_json_and_determinism(self):
        result = fields(node('tuic'))
        self.assertEqual(json.loads(result.private_json), result.private_config)
        self.assertEqual(result.private_json, fields(node('tuic')).private_json)
        self.assertEqual(result.private_json, json.dumps(result.private_config, sort_keys=True, separators=(',', ':'), ensure_ascii=True))
        self.assertIn(DUMMY_PASSWORD, result.private_json)

    def test_owned_policy_has_no_direct_route_or_controller(self):
        result = fields(node())
        config = result.private_config
        self.assertEqual(config['external-controller'], '')
        self.assertNotIn('secret', config)
        self.assertFalse(config['allow-lan'])
        self.assertFalse(config['ipv6'])
        self.assertEqual(config['bind-address'], '127.0.0.1')
        self.assertEqual(config['log-level'], 'silent')
        self.assertEqual(config['rules'], ['MATCH,PROXY'])
        self.assertEqual(config['proxy-groups'], [{'name': 'PROXY', 'type': 'select', 'proxies': ['proxy-1']}])
        self.assertTrue(config['tun']['enable'])
        self.assertTrue(config['tun']['strict-route'])
        self.assertEqual(config['tun']['dns-hijack'], ['any:53', 'tcp://any:53'])
        self.assertEqual(config['profile'], {'store-selected': False, 'store-fake-ip': False})
        dns = config['dns']
        self.assertFalse(dns['use-hosts'])
        self.assertFalse(dns['use-system-hosts'])
        self.assertFalse(dns['ipv6'])
        for key in ('nameserver', 'default-nameserver', 'proxy-server-nameserver'):
            self.assertEqual(dns[key], ['https://1.1.1.1/dns-query#PROXY'])
        self.assertEqual(dns['fallback'], [])
        self.assertEqual(dns['direct-nameserver'], [])

    def test_input_is_not_mutated_or_referenced(self):
        raw = node('vless', **{'reality-opts': {'public-key': DUMMY_KEY, 'short-id': 'Ab01'}, 'alpn': ['h2']})
        original = copy.deepcopy(raw)
        result = fields(raw)
        self.assertEqual(raw, original)
        raw['alpn'].append('http/1.1')
        raw['reality-opts']['short-id'] = 'ff'
        self.assertEqual(result.private_config['proxies'][0]['alpn'], ['h2'])
        self.assertEqual(result.private_config['proxies'][0]['reality-opts']['short-id'], 'ab01')

    def test_payload_shape_and_mode_are_strict(self):
        payloads = [None, [], {}, {'input_mode': []}, {'input_mode': 'url'},
                    {'input_mode': 'fields', 'nodes': [node()], 'secret': 'dummy'},
                    {'input_mode': 'fields'}, {'input_mode': 'yaml'},
                    {'input_mode': 'yaml', 'yaml_text': 'dummy', 'path': '/dummy'},
                    {'input_mode': 'fields', 'nodes': node()}]
        for payload in payloads:
            with self.subTest(payload_type=type(payload).__name__), self.assertRaises(vpn.VPNConfigurationError):
                vpn.parse_submission(payload)

    def test_one_to_sixteen_nodes(self):
        for count in (0, 17):
            with self.subTest(count=count), self.assertRaises(vpn.VPNConfigurationError):
                fields(*(node() for _ in range(count)))
        self.assertEqual(fields(*(node() for _ in range(16))).summary['node_count'], 16)

    def test_protocol_names_are_explicit(self):
        for kind in ('vmess', 'hysteria', 'ssr', 'socks5', 'wireguard', 'TUIC', '', None, [], 1):
            with self.subTest(kind=kind):
                self.assertInvalid(node(type=kind))

    def test_names_rewritten_and_warning_contains_no_name(self):
        result = fields(node(name='private-name'))
        self.assertEqual(result.private_config['proxies'][0]['name'], 'proxy-1')
        self.assertTrue(result.summary['normalization_required'])
        self.assertNotIn('private-name', json.dumps(result.summary))
        self.assertFalse(fields(node()).summary['normalization_required'])

    def test_unknown_node_options_rejected(self):
        for option in ('plugin', 'ws-opts', 'grpc-opts', 'interface-name', 'routing-mark', 'fingerprint', 'ports'):
            with self.subTest(option=option):
                self.assertInvalid(node(**{option: 'dummy'}))

    def test_ports_must_be_typed_non_dns_ports(self):
        for port in (None, '443', True, 0, -1, 53, 65536, 1.5):
            with self.subTest(port=port):
                self.assertInvalid(node(port=port))
        for port in (1, 65535):
            self.assertEqual(fields(node(port=port)).endpoints[0][2], port)

    def test_private_special_and_non_ipv4_endpoints_rejected(self):
        addresses = ['0.0.0.0', '0.1.2.3', '10.0.0.1', '127.0.0.1', '169.254.169.254',
                     '172.16.0.1', '192.168.1.1', '100.64.1.1', '192.0.0.9', '192.88.99.1',
                     '192.0.2.1', '198.18.0.1', '198.51.100.1', '203.0.113.1', '224.0.0.1',
                     '240.0.0.1', '255.255.255.255', '::1', '2001:4860:4860::8888',
                     '::ffff:8.8.8.8', '008.008.008.008', '8.8.8.999', '134744072', '0x08080808']
        for address in addresses:
            with self.subTest(address=address):
                self.assertInvalid(node(server=address))

    def test_boolean_options_are_not_truthy_strings_or_numbers(self):
        for key in ('udp', 'skip-cert-verify'):
            for value in ('false', 'true', 0, 1, None):
                with self.subTest(key=key, value=value):
                    self.assertInvalid(node(**{key: value}))
        for value in (1, 'false', None):
            self.assertInvalid(node('tuic', **{'reduce-rtt': value}))
            self.assertInvalid(node('tuic', **{'disable-sni': value}))

    def test_insecure_tls_requires_warning_and_disabled_sni_stays_rejected(self):
        # PLAN_009 (old -> new expectation, see plan §6.1): skip-cert-verify: true used to be
        # rejected; it is now kept as submitted and always carries the fixed risk warning.
        for kind in ('tuic', 'trojan', 'vless', 'hysteria2', 'anytls'):
            with self.subTest(kind=kind):
                insecure = fields(node(kind, **{'skip-cert-verify': True}))
                self.assertIs(insecure.private_config['proxies'][0]['skip-cert-verify'], True)
                self.assertIn(vpn._INSECURE_TLS_WARNING, insecure.summary['warnings'])
                self.assertIs(insecure.summary['normalization_required'], True)
                self.assertFalse(fields(node(kind)).private_config['proxies'][0]['skip-cert-verify'])
        self.assertInvalid(node('tuic', **{'disable-sni': True}), 'Insecure TLS')

    def test_tls_required_and_only_tcp_for_vless_trojan(self):
        for kind in ('vless', 'trojan'):
            for value in (False, 'true', 1, None):
                with self.subTest(kind=kind, tls=value):
                    self.assertInvalid(node(kind, tls=value))
            for transport in ('ws', 'grpc', 'h2', 'udp', None, 1):
                self.assertInvalid(node(kind, network=transport), 'Only TCP')
        raw = node('vless')
        del raw['tls']
        self.assertInvalid(raw, 'TLS is required')

    def test_uuid_validation(self):
        for kind in ('tuic', 'vless'):
            for value in ('', 'placeholder', DUMMY_UUID.replace('-', ''), '{' + DUMMY_UUID + '}',
                          '00000000-0000-0000-0000-000000000000', 12, None):
                with self.subTest(kind=kind, value=value):
                    self.assertInvalid(node(kind, uuid=value))
        raw = node('vless', uuid=DUMMY_UUID.upper())
        self.assertEqual(fields(raw).private_config['proxies'][0]['uuid'], DUMMY_UUID)

    def test_passwords_require_nonempty_plain_text(self):
        for kind in ('tuic', 'trojan', 'ss', 'hysteria2', 'anytls'):
            for value in ('', None, 123, False, ['dummy'], 'bad\nline', 'bad\x00', 'x' * 4097):
                with self.subTest(kind=kind, value_type=type(value).__name__):
                    self.assertInvalid(node(kind, password=value))
        self.assertEqual(fields(node(password='dummy Unicode 密码')).summary['node_count'], 1)

    def test_alpn_and_browser_fingerprints_are_typed(self):
        for kind in ('vless', 'trojan', 'anytls'):
            with self.subTest(kind=kind):
                raw = node(kind, alpn=['h2', 'http/1.1'], **{'client-fingerprint': 'chrome'})
                proxy = fields(raw).private_config['proxies'][0]
                self.assertEqual(proxy['alpn'], ['h2', 'http/1.1'])
                self.assertEqual(proxy['client-fingerprint'], 'chrome')
                for alpn in ('h2', [], [1], [''], ['h2'] * 9, ['a b'], ['x' * 33]):
                    self.assertInvalid(node(kind, alpn=alpn))
                for value in ('random', 'unknown', 1, None, []):
                    self.assertInvalid(node(kind, **{'client-fingerprint': value}))

    def test_tls_names_are_safe_names_or_public_ipv4(self):
        for value in ('localhost', 'x.local', 'bad name.example.com', 'https://example.com',
                      'example.com/path', '*.example.com', '127.0.0.1', '::1', '', None):
            with self.subTest(value=value):
                self.assertInvalid(node(sni=value))
        raw = node()
        del raw['sni']
        self.assertEqual(fields(raw).private_config['proxies'][0]['sni'], '8.8.8.8')

    def test_tuic_typed_options(self):
        raw = node('tuic', **{'congestion-controller': 'bbr', 'udp-relay-mode': 'native',
                             'reduce-rtt': False, 'request-timeout': 8000,
                             'heartbeat-interval': 10000, 'max-udp-relay-packet-size': 1500})
        self.assertEqual(fields(raw).endpoints, (('udp', '8.8.8.8', 443),))
        for key, value in (('congestion-controller', 'invalid'), ('udp-relay-mode', 'invalid'),
                           ('request-timeout', '8000'), ('request-timeout', 999),
                           ('heartbeat-interval', 120001), ('max-udp-relay-packet-size', 65508)):
            self.assertInvalid(node('tuic', **{key: value}))

    def test_vless_reality_strict_key_short_id_and_defaults(self):
        for short_id in ('', '00', 'abcdef0123456789'):
            raw = node('vless', **{'reality-opts': {'public-key': DUMMY_KEY, 'short-id': short_id}})
            config = fields(raw).private_config['proxies'][0]
            self.assertEqual(config['client-fingerprint'], 'chrome')
            self.assertEqual(config['reality-opts']['short-id'], short_id)
        invalid = [None, {}, {'public-key': DUMMY_KEY},
                   {'public-key': DUMMY_KEY, 'short-id': '0'},
                   {'public-key': DUMMY_KEY, 'short-id': 'gg'},
                   {'public-key': DUMMY_KEY, 'short-id': 'ab' * 9},
                   {'public-key': DUMMY_KEY, 'short-id': 12},
                   {'public-key': DUMMY_KEY + '=', 'short-id': ''},
                   {'public-key': 'A' * 43, 'short-id': ''},
                   {'public-key': DUMMY_KEY, 'short-id': '', 'extra': 'dummy'}]
        for reality in invalid:
            with self.subTest(reality_type=type(reality).__name__):
                self.assertInvalid(node('vless', **{'reality-opts': reality}))

    def test_vless_flow_and_packet_encoding(self):
        raw = node('vless', flow='xtls-rprx-vision', **{'packet-encoding': 'xudp'})
        self.assertEqual(fields(raw).private_config['proxies'][0]['flow'], 'xtls-rprx-vision')
        self.assertInvalid(node('vless', flow='xtls-rprx-direct'))
        self.assertInvalid(node('vless', **{'packet-encoding': 'packetaddr'}))

    def test_shadowsocks_only_reviewed_aead_and_explicit_udp_fence(self):
        for cipher in vpn.SUPPORTED_SS_CIPHERS:
            self.assertEqual(len(fields(node('ss', cipher=cipher)).endpoints), 2)
        self.assertEqual(fields(node('ss', udp=False)).endpoints, (('tcp', '8.8.8.8', 443),))
        for cipher in ('none', 'rc4-md5', 'aes-256-cfb', '2022-blake3-aes-128-gcm', '', None):
            self.assertInvalid(node('ss', cipher=cipher))

    def test_hysteria2_obfs_and_bandwidth(self):
        raw = node('hysteria2', up=100, down=200, obfs='salamander', **{'obfs-password': 'dummy-obfs'})
        self.assertEqual(fields(raw).endpoints, (('udp', '8.8.8.8', 443),))
        for options in ({'up': '100 Mbps'}, {'down': True}, {'up': 0}, {'down': 100001},
                        {'obfs': 'salamander'}, {'obfs-password': 'dummy'},
                        {'obfs': 'unknown', 'obfs-password': 'dummy'}):
            self.assertInvalid(node('hysteria2', **options))

    def test_plain_json_only_and_bounded_structure(self):
        for extra in (1.5, float('nan'), b'dummy', set(), object(), 2 ** 64):
            self.assertInvalid(node(password=extra))
        cyclical = []
        cyclical.append(cyclical)
        with self.assertRaises(vpn.VPNConfigurationError):
            vpn.parse_submission({'input_mode': 'fields', 'nodes': cyclical})
        shared = node()
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(shared, shared)
        deep = {}
        for _ in range(20):
            deep = {'nested': deep}
        self.assertInvalid(node(extra=deep))
        self.assertInvalid(node(extra=[None] * 8193))
        huge = {str(i): 'x' * 4096 for i in range(70)}
        self.assertInvalid(node(extra=huge))
        self.assertInvalid(node(password='\ud800'))
        self.assertInvalid(node(**{'<<': 'dummy'}))
        with self.assertRaises(vpn.VPNConfigurationError):
            fields({1: 'dummy'})


class ResolverTests(unittest.TestCase):
    def test_domains_pin_deterministically_and_preserve_default_sni(self):
        resolve = Mock(return_value=['8.8.8.8', '1.1.1.1'])
        raw = node(server='VPN.Example.com')
        del raw['sni']
        result = fields(raw, resolver=resolve)
        resolve.assert_called_once_with('vpn.example.com')
        config = result.private_config['proxies'][0]
        self.assertEqual(config['server'], '1.1.1.1')
        self.assertEqual(config['sni'], 'vpn.example.com')
        self.assertEqual(result.endpoints, (('tcp', '1.1.1.1', 443),))
        self.assertTrue(result.summary['normalization_required'])
        self.assertNotIn('vpn.example.com', json.dumps(result.summary))

    def test_domains_preserve_explicit_sni_all_tls_types(self):
        for kind in ('tuic', 'vless', 'trojan', 'hysteria2'):
            with self.subTest(kind=kind):
                result = fields(node(kind, server='endpoint.example.com'), resolver=lambda _: ['1.1.1.1'])
                key = 'servername' if kind == 'vless' else 'sni'
                self.assertEqual(result.private_config['proxies'][0][key], 'vpn.example.com')

    def test_resolver_cached_per_submission_not_globally(self):
        resolve = Mock(return_value=['8.8.8.8'])
        fields(node(server='vpn.example.com'), node('tuic', server='VPN.example.com'), resolver=resolve)
        self.assertEqual(resolve.call_count, 1)
        fields(node(server='vpn.example.com'), resolver=resolve)
        self.assertEqual(resolve.call_count, 2)

    def test_literal_endpoint_never_calls_resolver(self):
        resolve = Mock(side_effect=AssertionError('unexpected'))
        fields(node(), resolver=resolve)
        resolve.assert_not_called()

    def test_mixed_private_invalid_and_unbounded_answers_rejected(self):
        answers = [['8.8.8.8', '10.0.0.1'], ['8.8.8.8', '::1'], ['8.8.8.8', '192.0.2.1'],
                   ['8.8.8.8', 134744072], ['vpn.example.com'], [], ['8.8.8.8'] * 17,
                   '8.8.8.8', None, {'8.8.8.8'}, iter(['8.8.8.8'])]
        for response in answers:
            with self.subTest(response_type=type(response).__name__), self.assertRaises(vpn.VPNConfigurationError):
                fields(node(server='vpn.example.com'), resolver=lambda _: response)

    def test_resolver_errors_are_constant_and_secret_free(self):
        resolve = Mock(side_effect=RuntimeError(DUMMY_PASSWORD))
        with self.assertRaises(vpn.VPNConfigurationError) as caught:
            fields(node(server='vpn.example.com'), resolver=resolve)
        self.assertEqual(str(caught.exception), 'Proxy hostname resolution failed')
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertIsNone(caught.exception.__cause__)

    def test_hostname_validation_precedes_resolver(self):
        for hostname in ('localhost', 'foo.local', 'foo.test', 'foo.invalid', 'foo.onion',
                         '-bad.example.com', 'bad-.example.com', 'bad..example.com',
                         'user@example.com', 'https://example.com', 'example.com.',
                         '☃.example.com', 'a' * 64 + '.example.com'):
            resolve = Mock(return_value=['8.8.8.8'])
            with self.subTest(hostname=hostname), self.assertRaises(vpn.VPNConfigurationError):
                fields(node(server=hostname), resolver=resolve)
            resolve.assert_not_called()


class YAMLAdapterTests(unittest.TestCase):
    def test_equivalence_of_fields_and_yaml_nodes(self):
        raw = node('tuic')
        self.assertEqual(fields(raw), imported({'proxies': [raw]}))

    def test_full_upload_is_normalized_with_fixed_warnings(self):
        profile = {'proxies': [node(name='do-not-disclose')],
                   'rules': ['MATCH,DIRECT'], 'dns': {'nameserver': ['8.8.4.4']},
                   'tun': {'enable': False}, 'external-controller': '0.0.0.0:9090',
                   'secret': DUMMY_PASSWORD, 'proxy-groups': [{'name': 'private-group', 'type': 'select', 'proxies': ['DIRECT']}],
                   'allow-lan': True, 'ipv6': True, 'log-level': 'debug',
                   'profile': {'store-selected': True}}
        original = copy.deepcopy(profile)
        result = imported(profile)
        self.assertEqual(profile, original)
        self.assertEqual(result.private_config, fields(node()).private_config)
        self.assertEqual(len(result.summary['warnings']), 7)
        self.assertTrue(result.summary['normalization_required'])
        for value in ('do-not-disclose', 'private-group', DUMMY_PASSWORD, '0.0.0.0', '8.8.4.4'):
            self.assertNotIn(value, json.dumps(result.summary))

    def test_each_owned_section_warns_even_when_empty(self):
        sections = {'rules': [], 'dns': {}, 'tun': {}, 'proxy-groups': [], 'external-controller': '', 'secret': ''}
        for key, value in sections.items():
            with self.subTest(section=key):
                result = imported({'proxies': [node()], key: value})
                self.assertEqual(len(result.summary['warnings']), 1)
                self.assertTrue(result.summary['normalization_required'])

    def test_unknown_root_and_wrong_ignored_types_rejected(self):
        for key, value in (('unknown', {}), ('dns', []), ('rules', {}), ('tun', 'false'),
                           ('allow-lan', 1), ('mixed-port', True), ('secret', 1)):
            with self.subTest(key=key), self.assertRaises(vpn.VPNConfigurationError):
                imported({'proxies': [node()], key: value})
        for profile in (None, [], {}, {'proxies': {}}, {'proxies': []}):
            with self.subTest(profile_type=type(profile).__name__), self.assertRaises(vpn.VPNConfigurationError):
                imported(profile)

    def test_dangerous_directives_fail_even_inside_discarded_settings(self):
        for key in ('script', 'proxy-providers', 'rule-providers', 'external-ui',
                    'external-controller-unix', 'external-controller-tls', 'secret-file',
                    'ca', 'certificate', 'private-key', 'url', 'listeners', 'authentication', 'geox-url'):
            for profile in ({'proxies': [node()], key: {}},
                            {'proxies': [node()], 'dns': {key: '/dummy-not-read'}}):
                with self.subTest(key=key), self.assertRaises(vpn.VPNConfigurationError) as caught:
                    imported(profile)
                self.assertIn('directives', str(caught.exception))
        with self.assertRaises(vpn.VPNConfigurationError):
            imported({'proxies': [node()], 'proxy-groups': [{'use': ['provider']} ]})

    def test_ruby_stdin_only_bounded_minimal_env_discarded_stderr(self):
        text = '# explicit dummy secret: ' + DUMMY_PASSWORD
        completed = subprocess.CompletedProcess([], 0, json.dumps({'proxies': [node()]}).encode())
        with patch.object(vpn.subprocess, 'run', return_value=completed) as run:
            vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': text})
        args, kwargs = run.call_args
        self.assertEqual(args[0][:3], ['/usr/bin/ruby', '--disable-gems', '-e'])
        self.assertEqual(args[0][3], vpn._RUBY_YAML)
        self.assertNotIn(DUMMY_PASSWORD, repr(args))
        self.assertEqual(kwargs['input'], text.encode())
        self.assertIs(kwargs['stderr'], subprocess.DEVNULL)
        self.assertIs(kwargs['stdout'], subprocess.PIPE)
        self.assertEqual(kwargs['timeout'], 5)
        self.assertEqual(kwargs['cwd'], '/')
        self.assertEqual(kwargs['env'], {'PATH': '/usr/bin:/bin', 'LANG': 'en_US.UTF-8'})
        self.assertNotIn('shell', kwargs)

    def test_subprocess_errors_do_not_expose_stderr_or_input(self):
        failures = [FileNotFoundError(DUMMY_PASSWORD), PermissionError(DUMMY_PASSWORD),
                    subprocess.TimeoutExpired(['dummy'], 5, output=DUMMY_PASSWORD, stderr=DUMMY_PASSWORD),
                    RuntimeError(DUMMY_PASSWORD)]
        for failure in failures:
            with patch.object(vpn.subprocess, 'run', side_effect=failure), self.assertRaises(vpn.VPNConfigurationError) as caught:
                vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': 'dummy'})
            self.assertNotIn(DUMMY_PASSWORD, str(caught.exception))
            self.assertTrue(caught.exception.__suppress_context__)
            if isinstance(failure, FileNotFoundError):
                self.assertIn('parameter form', str(caught.exception))

    def test_bad_bounded_parser_output_is_rejected(self):
        outputs = [(2, b'private-secret'), (0, b'not json'), (0, b'\xff'),
                   (0, b'x' * (vpn.MAX_OUTPUT_BYTES + 1)), (0, b'NaN')]
        for code, output in outputs:
            result = subprocess.CompletedProcess([], code, output, DUMMY_PASSWORD)
            with self.subTest(code=code, size=len(output)), patch.object(vpn.subprocess, 'run', return_value=result), self.assertRaises(vpn.VPNConfigurationError) as caught:
                vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': 'dummy'})
            self.assertNotIn('private-secret', str(caught.exception))
            self.assertNotIn(DUMMY_PASSWORD, str(caught.exception))

    def test_input_size_checked_before_subprocess_including_utf8(self):
        for text in ('', None, b'dummy', 'x' * (vpn.MAX_INPUT_BYTES + 1), '密' * 100000, '\ud800'):
            with patch.object(vpn.subprocess, 'run') as run, self.assertRaises(vpn.VPNConfigurationError):
                vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': text})
            run.assert_not_called()

    def test_size_limit_is_applied_after_parser(self):
        profile = {'proxies': [node()], 'rules': ['x' * 4096 for _ in range(65)]}
        with self.assertRaises(vpn.VPNConfigurationError):
            imported(profile)


@unittest.skipUnless(os.path.isfile('/usr/bin/ruby'), 'System Ruby is not available')
class NativeRubyDummyTests(unittest.TestCase):
    # Only these literal dummy inputs reach native Ruby. Never read a host YAML.
    def test_plain_dummy_yaml_and_json(self):
        self.assertEqual(vpn._safe_yaml('dummy: [one, two]\nenabled: false\nport: 443\n'),
                         {'dummy': ['one', 'two'], 'enabled': False, 'port': 443})
        self.assertEqual(vpn._safe_yaml('{"dummy": "only", "nested": {"n": 1}}'),
                         {'dummy': 'only', 'nested': {'n': 1}})

    def test_duplicate_keys_and_multidoc_rejected(self):
        for text in ('dummy: one\ndummy: two\n', '{"dummy": 1, "dummy": 2}',
                     'dummy: {nested: 1, nested: 2}', '---\ndummy: one\n---\ndummy: two\n',
                     '---\ndummy: one\n---\n', ''):
            with self.subTest(dummy_input=text), self.assertRaises(vpn.VPNConfigurationError):
                vpn._safe_yaml(text)

    def test_aliases_anchors_merges_tags_and_objects_rejected(self):
        inputs = ['dummy: &alias value\nother: *alias', 'dummy: &unused value',
                  'dummy: !!str value', 'dummy: !custom value',
                  'dummy: !ruby/object:Object {}', 'dummy: !!binary ZHVtbXk=',
                  'dummy: {<<: {key: value}}', '? [a, b]\n: dummy',
                  'dummy: 2020-01-01', 'true: dummy', '1: dummy', 'null: dummy',
                  'dummy: {yes: one, true: two}']
        for text in inputs:
            with self.subTest(dummy_input=text), self.assertRaises(vpn.VPNConfigurationError):
                vpn._safe_yaml(text)

    def test_depth_node_limits_and_non_json_types(self):
        inputs = ['dummy: ' + '[' * 24 + '0' + ']' * 24,
                  'dummy: [' + ','.join('0' for _ in range(8200)) + ']',
                  'dummy: .nan', 'dummy: 1.5', 'dummy: "unterminated']
        for text in inputs:
            with self.subTest(size=len(text)), self.assertRaises(vpn.VPNConfigurationError):
                vpn._safe_yaml(text)

    def test_dummy_end_to_end_does_not_connect(self):
        text = ('proxies:\n  - type: trojan\n    server: 8.8.8.8\n    port: 443\n'
                '    password: dummy-not-a-real-password\n    sni: vpn.example.com\n')
        with patch.object(socket, 'getaddrinfo', side_effect=AssertionError('no network')) as dns:
            result = vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': text})
        dns.assert_not_called()
        self.assertEqual(result.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertEqual(result.summary['protocols'], ['trojan'])


class TemplateTests(unittest.TestCase):
    @staticmethod
    def upload_template():
        return (Path(__file__).resolve().parents[1] / 'examples' / 'vpn' / 'clash.yaml').read_text(encoding='utf-8')

    @unittest.skipUnless(os.path.isfile('/usr/bin/ruby'), 'System Ruby is not available')
    def test_public_upload_template_has_no_enabled_nodes(self):
        text = self.upload_template()
        self.assertEqual(vpn._safe_yaml(text), {'proxies': []})
        resolver = Mock(side_effect=AssertionError('no DNS'))
        with self.assertRaises(vpn.VPNConfigurationError):
            vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': text}, resolver=resolver)
        resolver.assert_not_called()

    @unittest.skipUnless(os.path.isfile('/usr/bin/ruby'), 'System Ruby is not available')
    def test_filling_each_documented_node_block_is_accepted_by_the_upload_parser(self):
        template = self.upload_template()
        lines = template.splitlines()
        variants = []
        start = '#   - type: '
        for index, line in enumerate(lines):
            if not line.startswith(start):
                continue
            block = ['proxies:', line[2:]]  # Uncomment exactly as documented.
            for item in lines[index + 1:]:
                if not item.startswith('#     '):
                    break
                block.append(item[2:])
            variants.append((line[len(start):], '\n'.join(block) + '\n'))
        self.assertEqual([kind for kind, _ in variants], ['trojan', 'tuic', 'vless', 'vless', 'ss', 'hysteria2', 'anytls'])
        for kind, text in variants:
            with self.subTest(protocol=kind), patch.object(socket, 'getaddrinfo', side_effect=AssertionError('no DNS')):
                filled = (text.replace('192.0.2.10', '8.8.8.8')
                          .replace('00000000-0000-0000-0000-000000000000', DUMMY_UUID)
                          .replace('REPLACE_WITH_REALITY_PUBLIC_KEY', DUMMY_KEY)
                          .replace('REPLACE_WITH_REALITY_SHORT_ID', '0a'))
                for protocol in ('TROJAN', 'TUIC', 'SHADOWSOCKS', 'HYSTERIA2', 'ANYTLS'):
                    filled = filled.replace(f'REPLACE_WITH_{protocol}_PASSWORD', DUMMY_PASSWORD)
                result = vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': filled})
                self.assertEqual(result.summary['node_count'], 1)
                self.assertEqual(result.summary['protocols'], [kind])
                if kind == 'anytls':
                    self.assertEqual(result.endpoints, (('tcp', '8.8.8.8', 443),))

    @unittest.skipUnless(os.path.isfile('/usr/bin/ruby'), 'System Ruby is not available')
    def test_filling_documented_chain_block_is_accepted_by_the_upload_parser(self):
        template = self.upload_template()
        prefix = '# chain: '
        chain_lines = [line[len(prefix):] for line in template.splitlines() if line.startswith(prefix)]
        self.assertTrue(chain_lines)
        text = 'proxies:\n' + '\n'.join(chain_lines) + '\n'
        filled = (text.replace('192.0.2.10', '8.8.8.8')
                  .replace('198.51.100.20', '1.1.1.2')
                  .replace('00000000-0000-0000-0000-000000000000', DUMMY_UUID)
                  .replace('REPLACE_WITH_SOCKS5_USERNAME', 'exit-user')
                  .replace('REPLACE_WITH_SOCKS5_PASSWORD', DUMMY_PASSWORD))
        with patch.object(socket, 'getaddrinfo', side_effect=AssertionError('no DNS')):
            result = vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': filled})
        self.assertEqual(result.summary['node_count'], 2)
        self.assertEqual(result.summary['endpoint_count'], 1)
        self.assertEqual(result.summary['protocols'], ['socks5', 'vless'])
        self.assertEqual(result.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertEqual(result.private_config['proxy-groups'][0]['proxies'], ['proxy-2'])
        self.assertEqual(result.private_config['proxies'][1]['dialer-proxy'], 'proxy-1')
        self.assertEqual(result.private_config['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])

    def test_json_template_has_no_nodes(self):
        path = Path(__file__).resolve().parents[1] / 'examples' / 'vpn' / 'fields.json'
        # Only the committed template is read; no host/user configuration files.
        payload = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(payload, {'input_mode': 'fields', 'nodes': []})
        with self.assertRaises(vpn.VPNConfigurationError):
            vpn.parse_submission(payload)


class W3StoreAndMaterialsRegressionTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory(prefix='gold-w3-vpn-test-')
        self.root = Path(self.tmp.name).resolve(strict=True)
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700)

    def tearDown(self):
        self.tmp.cleanup()

    def _submit(self, now):
        import vpn_store
        return vpn_store.store_submission(
            self.state, {'input_mode': 'fields', 'nodes': [node('tuic')]}, now=now)['configuration_id']

    def test_vpn_store_purge_and_release_configuration(self):
        import vpn_store
        t0 = 1700000000.0
        # Clock rollback stays strictly fail-closed per existing StoreTests contract.
        tid_skew = self._submit(now=t0)
        with self.assertRaises(vpn_store.VPNStoreError):
            vpn_store.load_configuration(self.state, tid_skew, now=t0 - 1)

        # Create unbound tickets and bound tickets at t0, then advance past expiry to test purge().
        tid_expired = self._submit(now=t0)
        tid_active = self._submit(now=t0)
        tid_vm = self._submit(now=t0)
        tid_term = self._submit(now=t0)
        active_job = '1' * 32
        deleted_vm = '2' * 32
        terminal_job = '3' * 32
        vpn_store.claim_configuration(self.state, tid_active, active_job, now=t0)
        vpn_store.claim_configuration(self.state, tid_vm, deleted_vm, now=t0)
        vpn_store.claim_configuration(self.state, tid_term, terminal_job, now=t0)

        t_later = t0 + vpn_store.MAX_AGE_SECONDS + 10
        # purge() removes expired unbound (tid_skew + tid_expired) + listed vm_ids + terminal_jobs,
        # while NEVER deleting the unlisted active bound ticket!
        removed = vpn_store.purge(self.state, expired_unbound=True,
                                  vm_ids=(deleted_vm,), terminal_jobs=(terminal_job,), now=t_later)
        self.assertEqual(removed, 4)
        self.assertEqual(vpn_store.load_configuration(self.state, tid_active, job_id=active_job, now=t_later).bound_job, active_job)
        for gone in (tid_skew, tid_expired, tid_vm, tid_term):
            with self.assertRaises(vpn_store.VPNStoreError):
                vpn_store.load_configuration(self.state, gone, now=t_later)

        # release_configuration() refuses unbound or wrong job_id, deletes exact match.
        tid_fresh = self._submit(now=t_later)
        with self.assertRaises(vpn_store.VPNStoreError):
            vpn_store.release_configuration(self.state, tid_fresh, active_job, now=t_later)
        with self.assertRaises(vpn_store.VPNStoreError):
            vpn_store.release_configuration(self.state, tid_active, '4' * 32, now=t_later)
        self.assertTrue(vpn_store.release_configuration(self.state, tid_active, active_job, now=t_later))
        with self.assertRaises(vpn_store.VPNStoreError):
            vpn_store.load_configuration(self.state, tid_active, job_id=active_job, now=t_later)

        # Explicit purge() cleans expired unbound tickets without mutating during _issue().
        t_later2 = t_later + vpn_store.MAX_AGE_SECONDS + 5
        tid_new = self._submit(now=t_later2)
        self.assertTrue((self.state / 'vpn-inputs' / (tid_fresh + '.json')).exists())
        self.assertEqual(vpn_store.purge(self.state, expired_unbound=True, now=t_later2), 1)
        self.assertFalse((self.state / 'vpn-inputs' / (tid_fresh + '.json')).exists())
        self.assertTrue((self.state / 'vpn-inputs' / (tid_new + '.json')).exists())

    def test_preinstall_materials_prunes_overage_hmac_owned_attempts_only(self):
        import os
        import preinstall_materials as pm
        mat_root = self.root / 'materials'
        mat_root.mkdir(mode=0o700)
        mgr = pm.MaterialManager(mat_root)
        # Create an over-age HMAC-verified failed attempt owned by this store.
        old_failed_id = 'a' * 32
        old_failed = mat_root / 'attempts' / old_failed_id
        old_failed.mkdir(mode=0o700)
        mgr._record(old_failed / 'attempt.json', mgr._start(old_failed_id))
        mgr._record(old_failed / 'failure.json', dict(mgr._start(old_failed_id), status='failed-retained'))
        # Create an over-age foreign/unverified directory (invalid HMAC) that MUST NOT be deleted.
        foreign_id = 'b' * 32
        foreign_dir = mat_root / 'attempts' / foreign_id
        foreign_dir.mkdir(mode=0o700)
        (foreign_dir / 'attempt.json').write_text('{"data":{},"hmac_sha256":"' + '0' * 64 + '"}')
        (foreign_dir / 'attempt.json').chmod(0o600)
        # Age both beyond 7 days.
        ancient = 1000.0
        for p in (old_failed / 'attempt.json', old_failed / 'failure.json', foreign_dir / 'attempt.json'):
            os.utime(str(p), (ancient, ancient))
        removed = mgr.prune_stale_attempts(now=ancient + pm._MAX_RETAINED_ATTEMPT_AGE_SECONDS + 10)
        self.assertEqual(removed, 1)
        self.assertFalse(old_failed.exists())
        self.assertTrue(foreign_dir.exists())

    def test_github_star_api_version_and_unlocked_poll(self):
        import github_star as g
        import threading
        # API version header must be 2022-11-28.
        from unittest.mock import Mock
        resp = Mock(status=204)
        resp.read.return_value = b''
        resp.__enter__ = Mock(return_value=resp)
        resp.__exit__ = Mock(return_value=False)
        with patch.object(g, 'build_opener') as build:
            build.return_value.open.return_value = resp
            g.request_github('PUT', g.STAR_URL, access_token='ghu_' + 'A' * 32)
            req = build.return_value.open.call_args.args[0]
            self.assertEqual(req.get_header('X-github-api-version'), '2022-11-28')

        # poll() runs network request outside self.lock so concurrent cancel() does not block and prevents PUT.
        now = [10]
        calls = []
        service_ref = []
        def request(method, url, fields=None, access_token=None):
            calls.append((method, url))
            if url == g.DEVICE_URL:
                return 200, {'device_code': 'd' * 40, 'user_code': 'ABCD-EFGH',
                             'verification_uri': g.VERIFY_URL, 'expires_in': 900, 'interval': 5}
            if url == g.TOKEN_URL:
                # Acquire service.lock from another thread to prove poll() released it during I/O.
                acquired = []
                def probe():
                    if service_ref[0].lock.acquire(blocking=False):
                        acquired.append(True)
                        service_ref[0].lock.release()
                        service_ref[0].cancel(flow_id)
                t = threading.Thread(target=probe)
                t.start(); t.join(timeout=5)
                self.assertEqual(acquired, [True])
                return 200, {'access_token': 'ghu_' + 'B' * 32}
            raise AssertionError('cancelled flow must not issue PUT star')
        svc = g.StarService(lambda: {}, lambda _: None, client_id='Iv1.fixture', request=request, clock=lambda: now[0])
        service_ref.append(svc)
        flow_id = svc.start()['flow_id']
        now[0] += 5
        result = svc.poll(flow_id)
        self.assertEqual(result['status'], 'cancelled')
        self.assertEqual(calls, [('POST', g.DEVICE_URL), ('POST', g.TOKEN_URL)])


class ProxyChainTests(unittest.TestCase):
    @staticmethod
    def _socks5(dialer, server='1.1.1.2', port=1080, **overrides):
        value = {'type': 'socks5', 'server': server, 'port': port, 'dialer-proxy': dialer}
        value.update(overrides)
        return value

    @staticmethod
    def _http(dialer, server='1.1.1.3', port=8080, **overrides):
        value = {'type': 'http', 'server': server, 'port': port, 'dialer-proxy': dialer}
        value.update(overrides)
        return value

    def test_t01_two_hop_vless_entry_and_socks5_exit(self):
        entry = node('vless', name='HK-Entry', server='8.8.8.8', port=443)
        exit_auth = self._socks5('HK-Entry', name='US-Home', username='isp-user', password=DUMMY_PASSWORD)
        result = fields(entry, exit_auth)
        self.assertEqual(result.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertEqual(result.summary['node_count'], 2)
        self.assertEqual(result.summary['endpoint_count'], 1)
        self.assertEqual(result.summary['protocols'], ['socks5', 'vless'])
        self.assertIn(vpn._NAME_WARNING, result.summary['warnings'])
        self.assertIn(vpn._CHAIN_WARNING, result.summary['warnings'])
        self.assertIn(vpn._CHAIN_PLAINTEXT_HOP_WARNING, result.summary['warnings'])
        self.assertTrue(result.summary['normalization_required'])
        p1, p2 = result.private_config['proxies']
        self.assertEqual(p1['name'], 'proxy-1')
        self.assertNotIn('dialer-proxy', p1)
        self.assertEqual(p2['name'], 'proxy-2')
        self.assertEqual(p2['dialer-proxy'], 'proxy-1')
        self.assertIs(p2['udp'], False)
        self.assertIs(p2['tls'], False)
        self.assertNotIn('skip-cert-verify', p2)
        self.assertEqual(p2['username'], 'isp-user')
        self.assertEqual(p2['password'], DUMMY_PASSWORD)
        self.assertEqual(result.private_config['proxy-groups'], [{'name': 'PROXY', 'type': 'select', 'proxies': ['proxy-2']}])
        self.assertEqual(result.private_config['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])
        # Idempotent reparse without DNS.
        reparsed = fields(*result.private_config['proxies'])
        self.assertEqual(reparsed.private_json, result.private_json)
        self.assertEqual(reparsed.endpoints, result.endpoints)

        # Unauthenticated socks5 exit with explicit skip-cert-verify: False and udp: False.
        exit_noauth = self._socks5('HK-Entry', server='1.1.1.4', udp=False, **{'skip-cert-verify': False})
        noauth = fields(entry, exit_noauth)
        self.assertNotIn('username', noauth.private_config['proxies'][1])
        self.assertNotIn('password', noauth.private_config['proxies'][1])
        self.assertNotIn('skip-cert-verify', noauth.private_config['proxies'][1])
        self.assertEqual(fields(*noauth.private_config['proxies']).private_json, noauth.private_json)

    def test_t02_two_hop_trojan_entry_and_https_exit_with_tls(self):
        entry = node('trojan', name='SG-Transit', server='8.8.8.8', port=443)
        exit_https = self._http('SG-Transit', server='1.1.1.3', port=8443, tls=True, sni='exit.example.com',
                                username='u', password=DUMMY_PASSWORD)
        result = fields(entry, exit_https)
        self.assertEqual(result.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertIn(vpn._CHAIN_WARNING, result.summary['warnings'])
        self.assertNotIn(vpn._CHAIN_PLAINTEXT_HOP_WARNING, result.summary['warnings'])
        p2 = result.private_config['proxies'][1]
        self.assertIs(p2['tls'], True)
        self.assertIs(p2['udp'], False)
        self.assertIs(p2['skip-cert-verify'], False)
        self.assertEqual(p2['sni'], 'exit.example.com')
        self.assertEqual(p2['dialer-proxy'], 'proxy-1')
        self.assertEqual(result.private_config['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])
        self.assertEqual(fields(*result.private_config['proxies']).private_json, result.private_json)

        # Plaintext HTTP exit adds plaintext hop warning and omits skip-cert-verify.
        plain_http = fields(entry, self._http('SG-Transit', server='1.1.1.4', port=8080))
        self.assertIn(vpn._CHAIN_PLAINTEXT_HOP_WARNING, plain_http.summary['warnings'])
        self.assertNotIn('skip-cert-verify', plain_http.private_config['proxies'][1])

    def test_t03_encrypted_two_hop_chains(self):
        ss_entry = node('ss', name='SS-Entry', server='8.8.8.8', port=8388)
        vless_exit = node('vless', name='VLESS-Exit', server='1.1.1.2', port=443,
                          **{'dialer-proxy': 'SS-Entry', 'reality-opts': {'public-key': DUMMY_KEY, 'short-id': 'ab'}})
        res1 = fields(ss_entry, vless_exit)
        self.assertEqual(res1.endpoints, (('tcp', '8.8.8.8', 8388), ('udp', '8.8.8.8', 8388)))
        self.assertEqual(res1.private_config['proxy-groups'][0]['proxies'], ['proxy-2'])
        self.assertEqual(res1.private_config['rules'], ['MATCH,PROXY'])
        self.assertNotIn(vpn._CHAIN_PLAINTEXT_HOP_WARNING, res1.summary['warnings'])

        tuic_entry = node('tuic', name='TUIC-Entry', server='8.8.4.4', port=443)
        hy2_exit = node('hysteria2', name='HY2-Exit', server='9.9.9.9', port=443, **{'dialer-proxy': 'TUIC-Entry'})
        res2 = fields(tuic_entry, hy2_exit)
        self.assertEqual(res2.endpoints, (('udp', '8.8.4.4', 443),))
        self.assertEqual(res2.private_config['proxy-groups'][0]['proxies'], ['proxy-2'])
        self.assertEqual(res2.private_config['rules'], ['MATCH,PROXY'])

    def test_t04_three_and_four_node_chains_and_branching_tree(self):
        n1 = node('vless', name='A', server='8.8.8.1', port=443)
        n2 = node('trojan', name='B', server='8.8.8.2', port=443, **{'dialer-proxy': 'A'})
        n3 = node('ss', name='C', server='8.8.8.3', port=8388, **{'dialer-proxy': 'B'})
        n4 = self._socks5('C', name='D', server='8.8.8.4', port=1080)
        n5 = self._http('B', name='E', server='8.8.8.5', port=8080)
        result = fields(n1, n2, n3, n4, n5)
        self.assertEqual(result.endpoints, (('tcp', '8.8.8.1', 443),))
        self.assertEqual(result.private_config['proxy-groups'][0]['proxies'], ['proxy-4', 'proxy-5'])
        self.assertEqual([p.get('dialer-proxy') for p in result.private_config['proxies']],
                         [None, 'proxy-1', 'proxy-2', 'proxy-3', 'proxy-2'])
        self.assertEqual(fields(*result.private_config['proxies']).private_json, result.private_json)

    def test_t05_forward_reference_is_supported_and_idempotent(self):
        exit_node = self._socks5('Entry-Later', name='Exit-First', server='1.1.1.2', port=1080)
        entry_node = node('vless', name='Entry-Later', server='8.8.8.8', port=443)
        result = fields(exit_node, entry_node)
        self.assertEqual(result.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertEqual(result.private_config['proxies'][0]['dialer-proxy'], 'proxy-2')
        self.assertNotIn('dialer-proxy', result.private_config['proxies'][1])
        self.assertEqual(result.private_config['proxy-groups'][0]['proxies'], ['proxy-1'])
        reparsed = fields(*result.private_config['proxies'])
        self.assertEqual(reparsed.private_json, result.private_json)
        self.assertEqual(reparsed.endpoints, result.endpoints)

    def test_t06_and_t31_shared_entry_and_mixed_standalone_ordering(self):
        standalone = node('trojan', name='Direct-C', server='9.9.9.9', port=443)
        entry = node('vless', name='Shared-A', server='8.8.8.8', port=443)
        exit1 = self._socks5('Shared-A', name='Exit-B1', server='1.1.1.2', port=1080)
        exit2 = node('trojan', name='Exit-B2', server='1.1.1.3', port=443, **{'dialer-proxy': 'Shared-A'})
        result = fields(standalone, entry, exit1, exit2)
        self.assertEqual(result.endpoints, (('tcp', '8.8.8.8', 443), ('tcp', '9.9.9.9', 443)))
        # Chained exits come before standalone exits (P2-8 / T-31).
        self.assertEqual(result.private_config['proxy-groups'][0]['proxies'], ['proxy-3', 'proxy-4', 'proxy-1'])
        self.assertEqual(fields(*result.private_config['proxies']).private_json, result.private_json)

    def test_t07_domain_pinning_on_both_entry_and_exit(self):
        resolver = Mock(side_effect=lambda h: ['8.8.8.8', '8.8.4.4'] if h == 'entry.example.com' else ['1.1.1.2'])
        entry = node('vless', name='Entry', server='entry.example.com', port=443)
        del entry['servername']
        exit_node = self._http('Entry', server='exit.example.com', port=8443, tls=True)
        result = fields(entry, exit_node, resolver=resolver)
        self.assertEqual(result.endpoints, (('tcp', '8.8.4.4', 443),))
        self.assertEqual(result.private_config['proxies'][0]['server'], '8.8.4.4')
        self.assertEqual(result.private_config['proxies'][0]['servername'], 'entry.example.com')
        self.assertEqual(result.private_config['proxies'][1]['server'], '1.1.1.2')
        self.assertEqual(result.private_config['proxies'][1]['sni'], 'exit.example.com')
        self.assertIn(vpn._PIN_WARNING, result.summary['warnings'])

    def test_t08_t09_t34_t35_t36_reference_validation_and_reserved_names(self):
        entry = node('vless', name='Entry', server='8.8.8.8', port=443)
        # T-08: missing target / proxy-group name.
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(entry, self._socks5('NonExistent'))
        with self.assertRaises(vpn.VPNConfigurationError):
            imported({'proxies': [entry, self._socks5('MyGroup')],
                      'proxy-groups': [{'name': 'MyGroup', 'type': 'select', 'proxies': ['Entry']}]})
        # T-36: unnamed target cannot be referenced.
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(node('vless', server='8.8.8.8', port=443), self._socks5('proxy-1'))
        # T-09: reserved outbound names rejected even if a node uses that name.
        for reserved in ('DIRECT', 'direct', 'REJECT', 'reject-drop', 'PROXY', 'PASS', 'COMPATIBLE', 'GLOBAL', ' Global '):
            with self.subTest(reserved=reserved), self.assertRaises(vpn.VPNConfigurationError):
                fields(node('vless', name=reserved.strip(), server='8.8.8.8', port=443),
                       self._socks5(reserved))
        # T-35: empty, whitespace, None, non-string dialer-proxy rejected.
        for bad in ('', '   ', None, 123, [], True):
            with self.subTest(bad=bad), self.assertRaises(vpn.VPNConfigurationError):
                fields(entry, node('trojan', server='1.1.1.2', **{'dialer-proxy': bad}))
        # T-34: user names node 1 as 'proxy-2' and node 3 references 'proxy-2' -> resolves to 'proxy-1'.
        n1 = node('vless', name='proxy-2', server='8.8.8.1', port=443)
        n2 = node('vless', name='other', server='8.8.8.2', port=443)
        n3 = self._socks5('proxy-2', name='leaf', server='1.1.1.2', port=1080)
        res = fields(n1, n2, n3)
        self.assertEqual(res.private_config['proxies'][2]['dialer-proxy'], 'proxy-1')

    def test_t10_t11_t12_loops_depth_and_duplicate_targets(self):
        # T-10: self loop, 2-cycle, 3-cycle.
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(node('vless', name='A', server='8.8.8.1', **{'dialer-proxy': 'A'}))
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(node('vless', name='A', server='8.8.8.1', **{'dialer-proxy': 'B'}),
                   node('vless', name='B', server='8.8.8.2', **{'dialer-proxy': 'A'}))
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(node('vless', name='A', server='8.8.8.1', **{'dialer-proxy': 'C'}),
                   node('vless', name='B', server='8.8.8.2', **{'dialer-proxy': 'A'}),
                   node('vless', name='C', server='8.8.8.3', **{'dialer-proxy': 'B'}))
        # T-11: 5 nodes in a chain exceeds MAX_CHAIN_NODES (4).
        chain5 = [node('vless', name='N1', server='8.8.8.1')]
        for i in range(2, 6):
            chain5.append(node('vless', name=f'N{i}', server=f'8.8.8.{i}', **{'dialer-proxy': f'N{i - 1}'}))
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(*chain5)
        # T-12: duplicated target name rejected.
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(node('vless', name='Dup', server='8.8.8.1'),
                   node('vless', name='Dup', server='8.8.8.2'),
                   self._socks5('Dup', server='1.1.1.2'))

    def test_t13_t14_t15_t24_t29_chain_only_protocol_constraints(self):
        entry = node('vless', name='Entry', server='8.8.8.8', port=443)
        # T-13: standalone socks5/http rejected.
        for kind in vpn.CHAIN_ONLY_TYPES:
            with self.subTest(standalone=kind), self.assertRaises(vpn.VPNConfigurationError):
                fields({'type': kind, 'server': '1.1.1.2', 'port': 1080})
        # T-14: socks5/http cannot be used as upstream.
        for kind in vpn.CHAIN_ONLY_TYPES:
            with self.subTest(upstream=kind), self.assertRaises(vpn.VPNConfigurationError):
                fields(entry,
                       {'type': kind, 'name': 'Mid', 'server': '1.1.1.2', 'port': 1080, 'dialer-proxy': 'Entry'},
                       node('trojan', name='Leaf', server='1.1.1.3', **{'dialer-proxy': 'Mid'}))
        # T-15 & T-24: udp: True, skip-cert-verify: True, http sni without tls, socks5 tls with domain, half creds.
        bad_exits = [
            self._socks5('Entry', udp=True),
            self._socks5('Entry', tls=True, udp=True),
            self._http('Entry', udp=True),
            self._socks5('Entry', **{'skip-cert-verify': True}),
            # PLAN_009: socks5/http with tls: true and skip-cert-verify: true are now accepted
            # with the risk warning (asserted in PLAN009InsecureTLSTests); without TLS they stay rejected.
            self._http('Entry', **{'skip-cert-verify': True}),
            self._http('Entry', tls=False, sni='x.example.com'),
            self._socks5('Entry', tls=True, server='exit.example.com'),
            self._socks5('Entry', username='only-user'),
            self._socks5('Entry', password='only-pass'),
            self._http('Entry', username='only-user'),
            self._http('Entry', password='only-pass'),
            # T-29: RFC 1929 (256 UTF-8 bytes) and RFC 7617 (colon in HTTP username).
            self._socks5('Entry', username='a' * 256, password='ok'),
            self._socks5('Entry', username='ok', password='b' * 256),
            self._socks5('Entry', username='中' * 86, password='ok'),  # 258 UTF-8 bytes
            self._http('Entry', username='bad:user', password='ok'),
        ]
        resolver = Mock(return_value=['1.1.1.2'])
        for bad in bad_exits:
            with self.subTest(bad=bad), self.assertRaises(vpn.VPNConfigurationError):
                fields(entry, bad, resolver=resolver)
        # Positive boundary: HTTP password MAY contain ':'; ss(udp=True)->trojan(udp=True) and vless->ss(udp=False) allowed.
        ok_http_colon_pw = fields(entry, self._http('Entry', server='1.1.1.5', username='okuser', password='p:w'))
        self.assertEqual(ok_http_colon_pw.private_config['proxies'][1]['password'], 'p:w')
        ok_ss_over_trojan = fields(node('trojan', name='T', server='8.8.8.1', udp=True),
                                   node('ss', name='S', server='1.1.1.2', udp=True, **{'dialer-proxy': 'T'}))
        self.assertEqual(ok_ss_over_trojan.endpoints, (('tcp', '8.8.8.1', 443),))
        ok_vless_over_tcp_ss = fields(node('ss', name='S', server='8.8.8.1', udp=False),
                                      node('vless', name='V', server='1.1.1.2', **{'dialer-proxy': 'S'}))
        self.assertEqual(ok_vless_over_tcp_ss.endpoints, (('tcp', '8.8.8.1', 443),))

        # P2-1: chain-only static errors on later nodes must reject in Phase 1 BEFORE any earlier node invokes resolver.
        never = Mock(side_effect=AssertionError('resolver must not run before chain-only static validation'))
        domain_entry = node('vless', name='Entry', server='entry.example.com', port=443)
        static_bad_exits = [
            self._socks5('Entry', username='only-user'),
            self._socks5('Entry', username='a' * 256, password='ok'),
            self._http('Entry', username='bad:user', password='ok'),
            self._socks5('Entry', tls=True, server='exit.example.com'),
            self._socks5('Entry', **{'skip-cert-verify': True}),
            self._http('Entry', tls=False, sni='x.example.com'),
        ]
        for bad in static_bad_exits:
            with self.subTest(static_bad=bad), self.assertRaises(vpn.VPNConfigurationError):
                fields(domain_entry, bad, resolver=never)
        never.assert_not_called()

        # Positive boundary: 255 UTF-8 bytes (85 Chinese chars = 255 bytes) accepted for socks5.
        ok_255 = fields(entry, self._socks5('Entry', username='中' * 85, password='a' * 255))
        self.assertEqual(len(ok_255.private_config['proxies'][1]['username'].encode('utf-8')), 255)
        # Positive boundary: socks5 tls=True with literal public IPv4 accepted.
        ok_s5_tls = fields(entry, self._socks5('Entry', server='1.1.1.2', tls=True))
        self.assertIs(ok_s5_tls.private_config['proxies'][1]['tls'], True)
        self.assertIs(ok_s5_tls.private_config['proxies'][1]['skip-cert-verify'], False)
        self.assertNotIn(vpn._CHAIN_PLAINTEXT_HOP_WARNING, ok_s5_tls.summary['warnings'])

    def test_t16_and_t28_precise_udp_upstream_compatibility(self):
        # T-16: tuic/hysteria2 over udp=False direct upstream rejected.
        for exit_kind in ('tuic', 'hysteria2'):
            with self.subTest(exit_kind=exit_kind), self.assertRaises(vpn.VPNConfigurationError):
                fields(node('vless', name='NoUDP', server='8.8.8.1', udp=False),
                       node(exit_kind, name='Exit', server='1.1.1.2', **{'dialer-proxy': 'NoUDP'}))
        # T-28a: ss udp=True over ss udp=False rejected; ss udp=False over ss udp=False allowed.
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(node('ss', name='E', server='8.8.8.1', udp=False),
                   node('ss', name='X', server='1.1.1.2', udp=True, **{'dialer-proxy': 'E'}))
        ok_tcp_ss = fields(node('ss', name='E', server='8.8.8.1', udp=False),
                           node('ss', name='X', server='1.1.1.2', udp=False, **{'dialer-proxy': 'E'}))
        self.assertEqual(ok_tcp_ss.private_config['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])
        # T-28b: hysteria2 -> vless(udp=True) -> ss(udp=False) allowed (vless carries UoT over TCP).
        ok_uot = fields(node('ss', name='A', server='8.8.8.1', udp=False),
                        node('vless', name='B', server='8.8.8.2', udp=True, **{'dialer-proxy': 'A'}),
                        node('hysteria2', name='C', server='8.8.8.3', **{'dialer-proxy': 'B'}))
        self.assertEqual(ok_uot.endpoints, (('tcp', '8.8.8.1', 443),))
        # T-28c: hysteria2 -> ss(udp=True) -> ss(udp=False) rejected (recursive through ss).
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(node('ss', name='A', server='8.8.8.1', udp=False),
                   node('ss', name='B', server='8.8.8.2', udp=True, **{'dialer-proxy': 'A'}),
                   node('hysteria2', name='C', server='8.8.8.3', **{'dialer-proxy': 'B'}))

    def test_t17_t18_t22_t23_relay_ssrf_collision_and_resolver_order(self):
        entry = node('vless', name='Entry', server='8.8.8.8', port=443)
        # T-17: relay proxy-groups rejected (case-insensitive) and non-string type rejected.
        for bad_group in ({'name': 'Chain', 'type': 'relay', 'proxies': ['Entry']},
                          {'name': 'Chain', 'type': ' RELAY ', 'proxies': ['Entry']},
                          {'name': 'Bad', 'type': 123}):
            with self.subTest(bad_group=bad_group), self.assertRaises(vpn.VPNConfigurationError):
                imported({'proxies': [entry], 'proxy-groups': [bad_group]})
        # T-18: exit SSRF addresses and port 53 rejected.
        for bad_ip in ('127.0.0.1', '10.0.0.1', '169.254.169.254', '198.18.0.1', '::1'):
            with self.subTest(bad_ip=bad_ip), self.assertRaises(vpn.VPNConfigurationError):
                fields(entry, self._socks5('Entry', server=bad_ip, port=1080))
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(entry, self._socks5('Entry', server='1.1.1.2', port=53))
        # T-22: chained node sharing (ip, port) with any root entry rejected (even across protocols).
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(node('tuic', name='Entry', server='8.8.8.8', port=443),
                   self._socks5('Entry', server='8.8.8.8', port=443))
        # Different port on same IP is permitted because fence is (proto, ip, port).
        diff_port = fields(node('vless', name='Entry', server='8.8.8.8', port=443),
                           self._socks5('Entry', server='8.8.8.8', port=1080))
        self.assertEqual(diff_port.endpoints, (('tcp', '8.8.8.8', 443),))
        # T-23: graph errors never invoke resolver.
        never = Mock(side_effect=AssertionError('resolver must not be called on Phase 1 failure'))
        bad_graphs = [
            [node('vless', name='A', server='a.example.com', **{'dialer-proxy': 'A'})],
            [node('vless', name='A', server='a.example.com', **{'dialer-proxy': 'Missing'})],
            [node('vless', name='A', server='a.example.com'), self._socks5('A', name='B', server='b.example.com'),
             node('trojan', name='C', server='c.example.com', **{'dialer-proxy': 'B'})],
            [node('vless', name='N1', server='a.example.com'),
             node('vless', name='N2', server='b.example.com', **{'dialer-proxy': 'N1'}),
             node('vless', name='N3', server='c.example.com', **{'dialer-proxy': 'N2'}),
             node('vless', name='N4', server='d.example.com', **{'dialer-proxy': 'N3'}),
             node('vless', name='N5', server='e.example.com', **{'dialer-proxy': 'N4'})],
            [node('vless', name='DIRECT', server='a.example.com'), self._socks5('DIRECT', server='b.example.com')],
        ]
        for bad in bad_graphs:
            with self.assertRaises(vpn.VPNConfigurationError):
                fields(*bad, resolver=never)
        never.assert_not_called()

    def test_t25_t26_t27_t37_compat_golden_and_max_forest(self):
        # T-25 & T-26: standalone configs (including ss udp=False) preserve exact v1.7.11 rules and bytes.
        ss_no_udp = fields(node('ss', udp=False))
        self.assertEqual(ss_no_udp.private_config['rules'], ['MATCH,PROXY'])
        self.assertEqual(ss_no_udp.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertEqual(ss_no_udp.summary, {
            'node_count': 1, 'endpoint_count': 1, 'protocols': ['ss'],
            'warnings': [], 'normalization_required': False,
        })
        # T-27: non-chained duplicate names and non-dict proxy-groups stay compatible with v1.7.11.
        compat = imported({
            'proxies': [node('trojan', name='Same', server='8.8.8.1'), node('trojan', name='Same', server='8.8.8.2')],
            'proxy-groups': ['legacy-non-dict-placeholder', {'name': 'G', 'type': 'select', 'proxies': ['Same']}],
        })
        self.assertEqual(compat.summary['node_count'], 2)
        self.assertEqual(compat.private_config['proxy-groups'][0]['proxies'], ['proxy-1', 'proxy-2'])
        # T-37: 16-node forest (4 trees of depth 4).
        forest = []
        for tree in range(4):
            base = f'T{tree}'
            forest.append(node('vless', name=f'{base}-1', server=f'8.8.{tree + 1}.1', port=443))
            forest.append(node('trojan', name=f'{base}-2', server=f'8.8.{tree + 1}.2', port=443,
                               **{'dialer-proxy': f'{base}-1'}))
            forest.append(node('ss', name=f'{base}-3', server=f'8.8.{tree + 1}.3', port=8388,
                               **{'dialer-proxy': f'{base}-2'}))
            forest.append(self._socks5(f'{base}-3', name=f'{base}-4', server=f'8.8.{tree + 1}.4', port=1080))
        res = fields(*forest)
        self.assertEqual(res.summary['node_count'], 16)
        self.assertEqual(res.summary['endpoint_count'], 4)
        self.assertEqual(res.private_config['proxy-groups'][0]['proxies'],
                         ['proxy-4', 'proxy-8', 'proxy-12', 'proxy-16'])

    def test_t32_cross_platform_yaml_quoted_names_golden(self):
        import safe_yaml
        sample = (
            'proxies:\n'
            '  - name: "香港 中转: 01"\n'
            '    type: vless\n'
            '    server: 8.8.8.8\n'
            '    port: 443\n'
            f'    uuid: "{DUMMY_UUID}"\n'
            '    network: tcp\n'
            '    tls: true\n'
            '    servername: entry.example.com\n'
            '  - name: "美国 落地\'s"\n'
            '    type: socks5\n'
            '    server: 1.1.1.2\n'
            '    port: 1080\n'
            '    username: "user1"\n'
            f'    password: "{DUMMY_PASSWORD}"\n'
            '    dialer-proxy: "香港 中转: 01"\n'
        )
        expected_parsed = {
            'proxies': [
                {'name': '香港 中转: 01', 'type': 'vless', 'server': '8.8.8.8', 'port': 443,
                 'uuid': DUMMY_UUID, 'network': 'tcp', 'tls': True, 'servername': 'entry.example.com'},
                {'name': "美国 落地's", 'type': 'socks5', 'server': '1.1.1.2', 'port': 1080,
                 'username': 'user1', 'password': DUMMY_PASSWORD, 'dialer-proxy': '香港 中转: 01'},
            ]
        }
        self.assertEqual(safe_yaml.safe_load_yaml(sample), expected_parsed)
        if os.path.isfile('/usr/bin/ruby'):
            self.assertEqual(vpn._safe_yaml(sample), expected_parsed)
            cfg = vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': sample})
            self.assertEqual(cfg.endpoints, (('tcp', '8.8.8.8', 443),))
            self.assertEqual(cfg.private_config['proxies'][1]['dialer-proxy'], 'proxy-1')
        # Non-string dialer-proxy YAML scalars (123 / yes) fail closed on both parsers without leaking secrets.
        for bad_dp in ('123', 'yes'):
            bad_yaml = (
                'proxies:\n'
                '  - name: "entry"\n'
                '    type: trojan\n'
                '    server: 8.8.8.8\n'
                '    port: 443\n'
                f'    password: "{DUMMY_PASSWORD}"\n'
                '    sni: entry.example.com\n'
                '  - name: "exit"\n'
                '    type: socks5\n'
                '    server: 1.1.1.2\n'
                '    port: 1080\n'
                f'    dialer-proxy: {bad_dp}\n'
            )
            with self.subTest(bad_dp=bad_dp, parser='win32'), patch.object(vpn.sys, 'platform', 'win32'):
                with self.assertRaises(vpn.VPNConfigurationError) as err:
                    vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': bad_yaml})
                self.assertNotIn(DUMMY_PASSWORD, str(err.exception))
            if os.path.isfile('/usr/bin/ruby'):
                with self.subTest(bad_dp=bad_dp, parser='ruby'):
                    with self.assertRaises(vpn.VPNConfigurationError) as err:
                        vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': bad_yaml})
                    self.assertNotIn(DUMMY_PASSWORD, str(err.exception))

    def test_t33_optional_local_mihomo_validates_generated_chain_configs(self):
        candidates = [
            Path('/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'),
        ]
        mihomo = next((p for p in candidates if p.is_file() and os.access(p, os.X_OK)), None)
        if mihomo is None:
            self.skipTest('Local Mihomo binary is not installed')
        import tempfile
        configs = [
            fields(node('vless', name='A', server='8.8.8.8', port=443),
                   self._socks5('A', server='1.1.1.2', port=1080, username='u', password=DUMMY_PASSWORD)),
            fields(node('trojan', name='A', server='8.8.8.8', port=443),
                   self._http('A', server='1.1.1.3', port=8443, tls=True, sni='exit.example.com')),
            fields(node('tuic', name='A', server='8.8.4.4', port=443),
                   node('hysteria2', name='B', server='9.9.9.9', port=443, **{'dialer-proxy': 'A'})),
        ]
        for idx, cfg in enumerate(configs):
            with self.subTest(config=idx), tempfile.TemporaryDirectory(prefix='gold-mihomo-t-') as tmp:
                path = Path(tmp) / 'config.yaml'
                path.write_text(cfg.private_json, encoding='utf-8')
                proc = subprocess.run([str(mihomo), '-t', '-d', tmp, '-f', str(path)],
                                      capture_output=True, text=True, timeout=15)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class AnyTLSTests(unittest.TestCase):
    """PLAN_006 acceptance matrix: T-01..T-11, T-13, T-17, T-18."""

    def _socks5(self, dialer, **overrides):
        base = {'type': 'socks5', 'server': '1.1.1.2', 'port': 1080, 'dialer-proxy': dialer}
        base.update(overrides)
        return base

    def _http(self, dialer, **overrides):
        base = {'type': 'http', 'server': '1.1.1.3', 'port': 8080, 'dialer-proxy': dialer}
        base.update(overrides)
        return base

    def test_t01_minimal_anytls_defaults_and_idempotency(self):
        raw = {'type': 'anytls', 'server': '8.8.8.8', 'port': 443, 'password': DUMMY_PASSWORD}
        res = fields(raw)
        proxy = res.private_config['proxies'][0]
        self.assertEqual(proxy, {
            'name': 'proxy-1', 'type': 'anytls', 'server': '8.8.8.8', 'port': 443,
            'udp': True, 'sni': '8.8.8.8', 'skip-cert-verify': False, 'password': DUMMY_PASSWORD,
        })
        self.assertEqual(res.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertEqual(res.private_config['rules'], ['MATCH,PROXY'])
        self.assertEqual(res.summary, {
            'node_count': 1, 'endpoint_count': 1, 'protocols': ['anytls'],
            'warnings': [], 'normalization_required': False,
        })
        # Re-parsing normalized output without resolver is byte-for-byte idempotent.
        reparsed = fields(*res.private_config['proxies'])
        self.assertEqual(reparsed.private_json, res.private_json)
        self.assertEqual(reparsed.endpoints, res.endpoints)

    def test_t02_full_anytls_and_standalone_udp_false_reject_rule(self):
        raw = {
            'name': 'My AnyTLS Node', 'type': 'anytls', 'server': '8.8.8.8', 'port': 443,
            'password': DUMMY_PASSWORD, 'sni': 'any.example.com', 'skip-cert-verify': False,
            'alpn': ['h2', 'http/1.1'], 'client-fingerprint': 'chrome', 'udp': False,
            'idle-session-check-interval': 30, 'idle-session-timeout': 30, 'min-idle-session': 0,
        }
        res = fields(raw)
        proxy = res.private_config['proxies'][0]
        self.assertEqual(proxy['name'], 'proxy-1')
        self.assertEqual(proxy['sni'], 'any.example.com')
        self.assertEqual(proxy['alpn'], ['h2', 'http/1.1'])
        self.assertEqual(proxy['client-fingerprint'], 'chrome')
        self.assertEqual(proxy['idle-session-check-interval'], 30)
        self.assertEqual(proxy['idle-session-timeout'], 30)
        self.assertEqual(proxy['min-idle-session'], 0)
        self.assertFalse(proxy['udp'])
        self.assertEqual(res.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertEqual(res.private_config['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])
        self.assertIn(vpn._NAME_WARNING, res.summary['warnings'])
        self.assertNotIn('My AnyTLS Node', json.dumps(res.summary))
        # P1-1 / T-18: standalone anytls(udp=True) and standalone trojan(udp=False) keep single MATCH,PROXY.
        self.assertEqual(fields(node('anytls', udp=True)).private_config['rules'], ['MATCH,PROXY'])
        self.assertEqual(fields(node('trojan', udp=False)).private_config['rules'], ['MATCH,PROXY'])
        # Full normalized config reparses identically without resolver.
        reparsed = fields(*res.private_config['proxies'])
        self.assertEqual(reparsed.private_json, res.private_json)
        self.assertEqual(reparsed.endpoints, res.endpoints)

    def test_t03_session_pool_valid_bounds(self):
        for opts in (
            {'idle-session-check-interval': 6, 'idle-session-timeout': 6, 'min-idle-session': 0},
            {'idle-session-check-interval': 3600, 'idle-session-timeout': 3600, 'min-idle-session': 64},
        ):
            with self.subTest(opts=opts):
                proxy = fields(node('anytls', **opts)).private_config['proxies'][0]
                for key, value in opts.items():
                    self.assertEqual(proxy[key], value)

    def test_t04_t05_t06_phase1_static_rejections_trigger_zero_dns(self):
        never = Mock(side_effect=AssertionError('resolver must not run on invalid AnyTLS config'))
        cases = []
        # T-04: out-of-range or wrong-type session pool options (including <=5s rejected per Mihomo client.go:50-55).
        for key in ('idle-session-check-interval', 'idle-session-timeout'):
            for val in (0, 5, -1, 3601, '30', True, False, None):
                cases.append((node('anytls', server='edge.example.com', **{key: val}), 'Proxy integer option is invalid'))
            cases.append((node('anytls', server='edge.example.com', **{key: 1.5}), 'unsupported value types'))
        for val in (-1, 65, '0', True, False, None):
            cases.append((node('anytls', server='edge.example.com', **{'min-idle-session': val}), 'Proxy integer option is invalid'))
        cases.append((node('anytls', server='edge.example.com', **{'min-idle-session': 1.5}), 'unsupported value types'))
        # T-05: invalid TLS option types, invalid SNI, ALPN, client-fingerprint, missing/bad password.
        # PLAN_009: an explicit skip-cert-verify: true is no longer a phase-1 rejection; it is
        # accepted with the risk warning (PLAN009InsecureTLSTests). Wrong types still fail here.
        for val in ('false', 0):
            cases.append((node('anytls', server='edge.example.com', **{'skip-cert-verify': val}), 'Proxy boolean option has invalid type'))
        for val in (True, False):
            cases.append((node('anytls', server='edge.example.com', **{'disable-sni': val}), 'Unsupported proxy options'))
        for bad_sni in ('localhost', '127.0.0.1', '*.example.com', '', None):
            cases.append((node('anytls', server='edge.example.com', sni=bad_sni), 'globally routable unicast IPv4'))
        for bad_alpn in ('h2', [], ['a b']):
            cases.append((node('anytls', server='edge.example.com', alpn=bad_alpn), 'Proxy ALPN option is invalid'))
        for bad_fp in ('random', 1, None):
            cases.append((node('anytls', server='edge.example.com', **{'client-fingerprint': bad_fp}), 'Proxy TLS fingerprint is unsupported'))
        for bad_pw in ('', None, 123):
            cases.append((node('anytls', server='edge.example.com', password=bad_pw), 'Proxy text option is invalid'))
        # T-06: unreviewed / disallowed options, dangerous directives, and wrong protocol case (incl. N-4).
        for key, val in (
            ('tls', True), ('network', 'tcp'), ('fingerprint', 'deadbeef'),
            ('shadow-tls-opts', {'host': 'a.com'}), ('restls-opts', {}), ('jls-opts', {}),
            ('ech-opts', {'enable': True}), ('name-cert-verify', 'a.com'),
            ('client-metadata', 'x'), ('disable-reuse', True), ('smux', {'enabled': True}),
            ('tfo', True), ('mptcp', True), ('ip-version', 'ipv4'),
            ('interface-name', 'en0'), ('routing-mark', 1234),
            ('uuid', DUMMY_UUID), ('flow', 'xtls-rprx-vision'),
        ):
            cases.append((node('anytls', server='edge.example.com', **{key: val}), 'Unsupported proxy options'))
        cases.append((node('anytls', server='edge.example.com', ca='/etc/ssl/cert.pem'), 'Scripts, providers, downloads and file directives'))
        bad_case = node('anytls', server='edge.example.com')
        bad_case['type'] = 'AnyTLS'
        cases.append((bad_case, 'Unsupported proxy type'))

        for idx, (raw, expected_msg) in enumerate(cases):
            with self.subTest(case=idx, expected=expected_msg):
                never.reset_mock()
                with self.assertRaises(vpn.VPNConfigurationError) as err:
                    fields(raw, resolver=never)
                self.assertIn(expected_msg, str(err.exception))
                self.assertNotIn(DUMMY_PASSWORD, str(err.exception))
                never.assert_not_called()

    def test_t07_domain_pinning_preserves_sni(self):
        resolver = Mock(return_value=['9.9.9.9', '8.8.4.4'])
        # Implicit SNI preserves original domain.
        raw_default = {'type': 'anytls', 'server': 'Any.Example.COM', 'port': 443, 'password': DUMMY_PASSWORD}
        res = fields(raw_default, resolver=resolver)
        self.assertEqual(res.private_config['proxies'][0]['server'], '8.8.4.4')
        self.assertEqual(res.private_config['proxies'][0]['sni'], 'any.example.com')
        self.assertEqual(res.endpoints, (('tcp', '8.8.4.4', 443),))
        self.assertIn(vpn._PIN_WARNING, res.summary['warnings'])
        # Explicit SNI is retained.
        raw_explicit = {'type': 'anytls', 'server': 'entry.example.com', 'port': 443,
                        'password': DUMMY_PASSWORD, 'sni': 'cdn.example.com'}
        res2 = fields(raw_explicit, resolver=resolver)
        self.assertEqual(res2.private_config['proxies'][0]['server'], '8.8.4.4')
        self.assertEqual(res2.private_config['proxies'][0]['sni'], 'cdn.example.com')
        # Without resolver, domain server fails.
        with self.assertRaises(vpn.VPNConfigurationError):
            fields(raw_default)

    def test_t08_t09_chained_entry_transit_exit_and_mixed_rules(self):
        # T-08: AnyTLS as chain entry for socks5 / http(tls=True) / vless / ss(udp=False) / anytls.
        for exit_node, expect_reject in (
            (self._socks5('A', username='u', password=DUMMY_PASSWORD), True),
            (self._http('A', tls=True, sni='exit.example.com'), True),
            (node('vless', name='B', server='1.1.1.4', port=443, **{'dialer-proxy': 'A'}), False),
            (node('ss', name='B', server='1.1.1.5', port=8388, udp=False, **{'dialer-proxy': 'A'}), True),
            (node('anytls', name='B', server='1.1.1.7', port=443, **{'dialer-proxy': 'A'}), False),
        ):
            with self.subTest(exit_type=exit_node['type']):
                res = fields(node('anytls', name='A', server='8.8.8.8', port=443), exit_node)
                self.assertEqual(res.endpoints, (('tcp', '8.8.8.8', 443),))
                self.assertEqual(res.private_config['proxy-groups'][0]['proxies'], ['proxy-2'])
                self.assertEqual(res.private_config['proxies'][1]['dialer-proxy'], 'proxy-1')
                self.assertEqual(res.private_config['rules'],
                                 ['MATCH,PROXY', 'MATCH,REJECT'] if expect_reject else ['MATCH,PROXY'])
                reparsed = fields(*res.private_config['proxies'])
                self.assertEqual(reparsed.private_json, res.private_json)
                self.assertEqual(reparsed.endpoints, res.endpoints)
        # T-09: AnyTLS as chained exit behind trojan / ss(udp=False) / tuic.
        for entry_node, exit_udp, expect_reject in (
            (node('trojan', name='A', server='8.8.8.8', port=443), True, False),
            (node('ss', name='A', server='8.8.8.8', port=8388, udp=False), True, False),
            (node('trojan', name='A', server='8.8.8.8', port=443), False, True),
            (node('tuic', name='A', server='8.8.8.8', port=443), True, False),
        ):
            with self.subTest(entry=entry_node['type'], exit_udp=exit_udp):
                res = fields(entry_node, node('anytls', name='B', server='1.1.1.6', port=443,
                                              udp=exit_udp, **{'dialer-proxy': 'A'}))
                expected_proto = 'udp' if entry_node['type'] == 'tuic' else 'tcp'
                self.assertEqual(res.endpoints, ((expected_proto, '8.8.8.8', entry_node['port']),))
                self.assertEqual(res.private_config['proxy-groups'][0]['proxies'], ['proxy-2'])
                self.assertEqual(res.private_config['rules'],
                                 ['MATCH,PROXY', 'MATCH,REJECT'] if expect_reject else ['MATCH,PROXY'])
                reparsed = fields(*res.private_config['proxies'])
                self.assertEqual(reparsed.private_json, res.private_json)
                self.assertEqual(reparsed.endpoints, res.endpoints)
        # CR-L3: AnyTLS as intermediate transit node (trojan -> anytls -> socks5) + byte-for-byte idempotency.
        transit = fields(
            node('trojan', name='T1', server='8.8.8.8', port=443),
            node('anytls', name='T2', server='1.1.1.2', port=443, **{'dialer-proxy': 'T1'}),
            self._socks5('T2', name='T3', server='1.1.1.3', port=1080),
        )
        self.assertEqual(transit.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertEqual(transit.private_config['proxy-groups'][0]['proxies'], ['proxy-3'])
        self.assertEqual(transit.private_config['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])
        self.assertEqual(fields(*transit.private_config['proxies']).private_json, transit.private_json)
        # CR-L3: P1-1 mixed exits & transit anytls(udp=False) -> vless(udp=True).
        mixed = fields(node('anytls', server='8.8.8.8', udp=False), node('trojan', server='8.8.4.4', udp=True))
        self.assertEqual(mixed.private_config['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])
        transit_no_udp = fields(
            node('anytls', name='E', server='8.8.8.8', udp=False),
            node('vless', name='X', server='1.1.1.8', udp=True, **{'dialer-proxy': 'E'}),
        )
        self.assertEqual(transit_no_udp.private_config['rules'], ['MATCH,PROXY'])

    def test_t10_udp_dependent_downstream_rejects_anytls_upstream(self):
        # P1-2 / CR-L2 conservative v1 rule: UDP-dependent chained nodes cannot use AnyTLS to carry their UDP.
        bad_chains = [
            [node('anytls', name='A', server='8.8.8.8', udp=True),
             node('hysteria2', name='B', server='1.1.1.2', **{'dialer-proxy': 'A'})],
            [node('anytls', name='A', server='8.8.8.8', udp=True),
             node('tuic', name='B', server='1.1.1.2', **{'dialer-proxy': 'A'})],
            [node('anytls', name='A', server='8.8.8.8', udp=True),
             node('ss', name='B', server='1.1.1.2', udp=True, **{'dialer-proxy': 'A'})],
            # CR-L2: ss defaults to udp=True when omitted -> rejected behind anytls.
            [node('anytls', name='A', server='8.8.8.8', udp=True),
             node('ss', name='B', server='1.1.1.2', **{'dialer-proxy': 'A'})],
            [node('anytls', name='A', server='8.8.8.8', udp=False),
             node('hysteria2', name='B', server='1.1.1.2', **{'dialer-proxy': 'A'})],
            [node('vless', name='A', server='8.8.8.8', udp=True),
             node('anytls', name='B', server='1.1.1.2', udp=True, **{'dialer-proxy': 'A'}),
             node('hysteria2', name='C', server='1.1.1.3', **{'dialer-proxy': 'B'})],
        ]
        never = Mock(side_effect=AssertionError('no DNS'))
        for idx, chain in enumerate(bad_chains):
            with self.subTest(chain=idx):
                never.reset_mock()
                with self.assertRaises(vpn.VPNConfigurationError) as err:
                    fields(*chain, resolver=never)
                self.assertIn('AnyTLS as a dialer-proxy upstream', str(err.exception))
                never.assert_not_called()
        # CR-L2: separated by vless/trojan(udp=True) UoT hop -> anytls only carries TCP, so accepted.
        separated = fields(
            node('anytls', name='A', server='8.8.8.8', udp=True),
            node('vless', name='B', server='1.1.1.2', udp=True, **{'dialer-proxy': 'A'}),
            node('hysteria2', name='C', server='1.1.1.3', **{'dialer-proxy': 'B'}),
        )
        self.assertEqual(separated.endpoints, (('tcp', '8.8.8.8', 443),))
        self.assertEqual(separated.private_config['proxy-groups'][0]['proxies'], ['proxy-3'])

    def test_t11_same_address_fence_bypass_combinations(self):
        # 1. Chained anytls sharing (ip, port) with root tuic (UDP) -> rejected.
        with self.assertRaises(vpn.VPNConfigurationError) as err1:
            fields(
                node('tuic', name='R', server='8.8.8.8', port=443),
                node('anytls', name='E', server='8.8.8.8', port=443, **{'dialer-proxy': 'R'}),
            )
        self.assertIn('must not share an endpoint', str(err1.exception))
        # 2. Root anytls sharing (ip, port) with chained hysteria2 (via another root) -> rejected.
        with self.assertRaises(vpn.VPNConfigurationError) as err2:
            fields(
                node('anytls', name='R1', server='8.8.8.8', port=443),
                node('tuic', name='R2', server='8.8.4.4', port=443),
                node('hysteria2', name='E', server='8.8.8.8', port=443, **{'dialer-proxy': 'R2'}),
            )
        self.assertIn('must not share an endpoint', str(err2.exception))
        # 3. Two standalone roots (anytls + tuic) sharing (ip, port) -> accepted with both TCP & UDP endpoints.
        both = fields(
            node('anytls', server='8.8.8.8', port=443),
            node('tuic', server='8.8.8.8', port=443),
        )
        self.assertEqual(both.endpoints, (('tcp', '8.8.8.8', 443), ('udp', '8.8.8.8', 443)))

    def test_t13_cross_platform_yaml_decimal_and_noncanonical_integers(self):
        import safe_yaml
        sample = (
            'proxies:\n'
            '  - name: "新加坡 AnyTLS: 01"\n'
            '    type: anytls\n'
            '    server: 8.8.8.8\n'
            '    port: 443\n'
            f'    password: "{DUMMY_PASSWORD}"\n'
            '    sni: sg.example.com\n'
            '    skip-cert-verify: false\n'
            '    client-fingerprint: chrome\n'
            '    alpn:\n'
            '      - h2\n'
            '      - http/1.1\n'
            '    idle-session-check-interval: 30\n'
            '    idle-session-timeout: 60\n'
            '    min-idle-session: 2\n'
            '    udp: true\n'
        )
        win_parsed = safe_yaml.safe_load_yaml(sample)
        with patch.object(vpn.sys, 'platform', 'win32'):
            win_cfg = vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': sample})
        if os.path.isfile('/usr/bin/ruby'):
            self.assertEqual(vpn._safe_yaml(sample), win_parsed)
            mac_cfg = vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': sample})
            self.assertEqual(mac_cfg.private_json, win_cfg.private_json)
            self.assertEqual(mac_cfg.endpoints, win_cfg.endpoints)
        # P2-3 / CR-L4: non-canonical integer notations rejected on Windows safe_yaml.py;
        # macOS Ruby/Psych conversions are pinned so Ruby upgrades cannot shift behavior silently.
        for bad_int, mac_expected in (('030', 24), ('0x1E', 30), ('1_0', 10), ('1:30', None), ('0b11', None)):
            bad_yaml = (
                'proxies:\n'
                '  - type: anytls\n'
                '    server: 8.8.8.8\n'
                '    port: 443\n'
                f'    password: "{DUMMY_PASSWORD}"\n'
                '    sni: sg.example.com\n'
                f'    idle-session-timeout: {bad_int}\n'
            )
            with self.subTest(bad_int=bad_int, parser='win32'), patch.object(vpn.sys, 'platform', 'win32'):
                with self.assertRaises(vpn.VPNConfigurationError) as err:
                    vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': bad_yaml})
                self.assertNotIn(DUMMY_PASSWORD, str(err.exception))
            if os.path.isfile('/usr/bin/ruby'):
                with self.subTest(bad_int=bad_int, parser='ruby'):
                    if mac_expected is None:
                        with self.assertRaises(vpn.VPNConfigurationError):
                            vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': bad_yaml})
                    else:
                        parsed = vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': bad_yaml})
                        self.assertEqual(parsed.private_config['proxies'][0]['idle-session-timeout'], mac_expected)

    def test_t17_optional_local_mihomo_validates_anytls_configs(self):
        env_bin = os.environ.get('GOLD_MIHOMO_BIN')
        candidates = [Path(env_bin)] if env_bin else []
        candidates.extend([
            Path('/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'),
            Path('/usr/local/bin/mihomo'),
        ])
        mihomo = next((p for p in candidates if p.is_file() and os.access(p, os.X_OK)), None)
        if mihomo is None:
            self.skipTest('Local Mihomo binary is not installed')
        import tempfile
        configs = [
            fields({'type': 'anytls', 'server': '8.8.8.8', 'port': 443, 'password': DUMMY_PASSWORD}),
            fields(node('anytls', udp=False, alpn=['h2', 'http/1.1'],
                        **{'client-fingerprint': 'chrome', 'idle-session-check-interval': 30,
                           'idle-session-timeout': 60, 'min-idle-session': 2})),
            fields(node('anytls', name='A', server='8.8.8.8', port=443),
                   self._socks5('A', server='1.1.1.2', port=1080, username='u', password=DUMMY_PASSWORD)),
            fields(node('trojan', name='A', server='8.8.8.8', port=443),
                   node('anytls', name='B', server='1.1.1.3', port=443, udp=False, **{'dialer-proxy': 'A'})),
        ]
        for idx, cfg in enumerate(configs):
            with self.subTest(config=idx), tempfile.TemporaryDirectory(prefix='gold-mihomo-anytls-') as tmp:
                path = Path(tmp) / 'config.yaml'
                path.write_text(cfg.private_json, encoding='utf-8')
                proc = subprocess.run([str(mihomo), '-t', '-d', tmp, '-f', str(path)],
                                      capture_output=True, text=True, timeout=15)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_t18_legacy_protocols_and_chain_golden_compatibility(self):
        # CR-L6: locked SHA-256 of canonical private_json captured from v1.7.15 baseline (fabfbec).
        import hashlib
        golden = {
            'tuic': (
                [{'type': 'tuic', 'server': '8.8.8.8', 'port': 443, 'uuid': DUMMY_UUID,
                  'password': DUMMY_PASSWORD, 'sni': 'vpn.example.com', 'congestion-controller': 'bbr'}],
                '4be6106dda9db85dd76e026c25b0d1adbd45f8ace945341bd9f4b79054b6ab3a',
            ),
            'vless_reality': (
                [{'type': 'vless', 'server': '8.8.8.8', 'port': 443, 'uuid': DUMMY_UUID,
                  'network': 'tcp', 'tls': True, 'servername': 'vpn.example.com',
                  'flow': 'xtls-rprx-vision', 'reality-opts': {'public-key': DUMMY_KEY, 'short-id': '0a'}}],
                '8b3a5d7f017e8b52f7aa90a4c92bdf584fce1c9979e280a15bdd86bbea8ce794',
            ),
            'trojan_no_udp': (
                [{'type': 'trojan', 'server': '8.8.8.8', 'port': 443, 'password': DUMMY_PASSWORD,
                  'sni': 'vpn.example.com', 'udp': False}],
                '9d11e6b5b8e297f9fb46c1381421a8743983dada8ff845ae797c9ee0c895ee01',
            ),
            'ss_no_udp': (
                [{'type': 'ss', 'server': '8.8.8.8', 'port': 8388, 'cipher': 'aes-128-gcm',
                  'password': DUMMY_PASSWORD, 'udp': False}],
                'c94416f4f410e428e2300946ce46b2dc740c87766efa2a71ff6aa845ef17d45f',
            ),
            'hysteria2': (
                [{'type': 'hysteria2', 'server': '8.8.8.8', 'port': 443, 'password': DUMMY_PASSWORD,
                  'sni': 'vpn.example.com', 'up': 50, 'down': 100, 'obfs': 'salamander', 'obfs-password': 'obfs'}],
                'd90ff562829d0b235a6a2aee7401b7745cbb166413aa9ca670ee447faa04278d',
            ),
            'vless_to_socks5': (
                [{'name': 'entry', 'type': 'vless', 'server': '8.8.8.8', 'port': 443, 'uuid': DUMMY_UUID,
                  'network': 'tcp', 'tls': True, 'servername': 'vpn.example.com'},
                 {'name': 'exit', 'type': 'socks5', 'server': '1.1.1.2', 'port': 1080,
                  'username': 'u', 'password': DUMMY_PASSWORD, 'dialer-proxy': 'entry'}],
                'db7f326b5cd397782d1792aa7782c3d7c6540411cff619cf59d29d4175343275',
            ),
        }
        for label, (nodes, expected_sha) in golden.items():
            with self.subTest(golden=label):
                res = fields(*nodes)
                actual_sha = hashlib.sha256(res.private_json.encode('utf-8')).hexdigest()
                self.assertEqual(actual_sha, expected_sha)


class PLAN009InsecureTLSTests(unittest.TestCase):
    """PLAN_009: explicit skip-cert-verify: true needs a fixed warning; every other guard stays."""

    # sha256 of {private_json, endpoints, summary} computed with the unmodified
    # 89ac6e4 parser: default (absent/false) output must stay byte-identical.
    DEFAULT_OUTPUT_SHA256 = {
        'anytls-absent': '63b7dbd7826d9d8fc54f66618e8f6de446680255490e90d2891a67df2fc6a216',
        'anytls-false': '63b7dbd7826d9d8fc54f66618e8f6de446680255490e90d2891a67df2fc6a216',
        'http-tlsFalse-False': '435c26c612884ba4b700952b030f64b74048b8abe6cbbba4a59c9e685b808b0e',
        'http-tlsFalse-absent': '435c26c612884ba4b700952b030f64b74048b8abe6cbbba4a59c9e685b808b0e',
        'http-tlsTrue-False': '495359e0ce2156c2dd05f4b57bb5b2dd79a0b905dd34d597bd8c232a2d4deeb0',
        'http-tlsTrue-absent': '495359e0ce2156c2dd05f4b57bb5b2dd79a0b905dd34d597bd8c232a2d4deeb0',
        'hysteria2-absent': '374254990849491e3ee5e894df6aad3d266fe54a233fe078d70834b73ea59557',
        'hysteria2-false': '374254990849491e3ee5e894df6aad3d266fe54a233fe078d70834b73ea59557',
        'socks5-tlsFalse-False': 'c54e6eb3d9b40c5e3b3a7a2001b977e1c06a558c058460c4a87f475b7e3d4d25',
        'socks5-tlsFalse-absent': 'c54e6eb3d9b40c5e3b3a7a2001b977e1c06a558c058460c4a87f475b7e3d4d25',
        'socks5-tlsTrue-False': 'c2ac141a33b3d118be2545a1e80d1cbd1114d568a1957c365e43c16ad49b94e0',
        'socks5-tlsTrue-absent': 'c2ac141a33b3d118be2545a1e80d1cbd1114d568a1957c365e43c16ad49b94e0',
        'ss-absent': 'e05db94ab14c91593f6e47f7c9887b33a75758f579d7ff9ef8662f179f92bcfd',
        'trojan-absent': '64d8c87caf0a4187c0e75cd8336c4c98fe275ced1fd6d364d3cc5ca77ed0e1bd',
        'trojan-false': '64d8c87caf0a4187c0e75cd8336c4c98fe275ced1fd6d364d3cc5ca77ed0e1bd',
        'tuic-absent': '2be5bfd7750d44a1bb0056f41df111bac8da6c8c7d97caafd4acefe910fa2abe',
        'tuic-disable-sni-false': '2be5bfd7750d44a1bb0056f41df111bac8da6c8c7d97caafd4acefe910fa2abe',
        'tuic-false': '2be5bfd7750d44a1bb0056f41df111bac8da6c8c7d97caafd4acefe910fa2abe',
        'vless-absent': '57bf24ae8b0699c59f5ddd60e5661dd13d442eeb9d87ec93c8be883165dcf85a',
        'vless-false': '57bf24ae8b0699c59f5ddd60e5661dd13d442eeb9d87ec93c8be883165dcf85a',
        'vless-reality': 'f9abe0d56bc37a338d02f211ec2d00d9eab3d1f1479a00bc0c014e470c530663',
        'vless-reality-false': '3a55689fa8beb9a4004e197886dcb4c2174a8b477b02f92e67f79541f8ba82b7',
    }

    @staticmethod
    def _default_cases():
        cases = {}
        for kind in ('anytls', 'hysteria2', 'ss', 'trojan', 'tuic', 'vless'):
            cases[kind + '-absent'] = [node(kind)]
            if kind != 'ss':
                cases[kind + '-false'] = [node(kind, **{'skip-cert-verify': False})]
        cases['tuic-disable-sni-false'] = [node('tuic', **{'disable-sni': False, 'skip-cert-verify': False})]
        cases['vless-reality'] = [node('vless', flow='xtls-rprx-vision',
                                       **{'reality-opts': {'public-key': DUMMY_KEY, 'short-id': '0a'}})]
        cases['vless-reality-false'] = [node('vless', **{'skip-cert-verify': False,
                                                         'reality-opts': {'public-key': DUMMY_KEY, 'short-id': ''}})]
        entry = node('vless', name='E')
        for tls in (False, True):
            for skip in ('absent', False):
                extra = {} if skip == 'absent' else {'skip-cert-verify': False}
                cases[f'socks5-tls{tls}-{skip}'] = [entry, dict({'type': 'socks5', 'server': '1.1.1.2', 'port': 1080,
                                                                  'dialer-proxy': 'E', 'tls': tls}, **extra)]
                http = dict({'type': 'http', 'server': '1.1.1.3', 'port': 8080, 'dialer-proxy': 'E', 'tls': tls}, **extra)
                if tls:
                    http['sni'] = 'exit.example.com'
                cases[f'http-tls{tls}-{skip}'] = [entry, http]
        return cases

    def test_default_output_is_byte_identical_to_the_previous_release(self):
        import hashlib
        cases = self._default_cases()
        self.assertEqual(sorted(cases), sorted(self.DEFAULT_OUTPUT_SHA256))
        for name, nodes in cases.items():
            with self.subTest(case=name):
                result = fields(*nodes)
                blob = json.dumps({'private': result.private_json, 'endpoints': result.endpoints,
                                   'summary': result.summary}, sort_keys=True).encode()
                self.assertEqual(hashlib.sha256(blob).hexdigest(), self.DEFAULT_OUTPUT_SHA256[name])
                self.assertNotIn(vpn._INSECURE_TLS_WARNING, result.summary['warnings'])

    def test_warning_text_names_every_reviewed_risk(self):
        text = vpn._INSECURE_TLS_WARNING
        for phrase in ('skip-cert-verify: true', 'impersonate', "node's password/UUID", 'every destination (domain/IP)',
                       'read or modify all non-HTTPS traffic', 'exit IP', 'certificate fingerprint pinning'):
            self.assertIn(phrase, text)
        self.assertNotIn(text, vpn._WARNINGS.values())

    def test_explicit_true_is_kept_with_warning_and_same_endpoints(self):
        for kind in ('anytls', 'hysteria2', 'trojan', 'tuic', 'vless'):
            with self.subTest(kind=kind):
                safe = fields(node(kind, **{'skip-cert-verify': False}))
                insecure = fields(node(kind, **{'skip-cert-verify': True}))
                self.assertEqual(insecure.endpoints, safe.endpoints)
                self.assertEqual(insecure.summary['warnings'], [vpn._INSECURE_TLS_WARNING])
                self.assertIs(insecure.summary['normalization_required'], True)
                expected = copy.deepcopy(safe.private_config)
                expected['proxies'][0]['skip-cert-verify'] = True
                self.assertEqual(insecure.private_config, expected)
                # Replay of the stored output reproduces it and the warning (store consistency check).
                replay = fields(*insecure.private_config['proxies'])
                self.assertEqual(replay.private_json, insecure.private_json)
                self.assertIn(vpn._INSECURE_TLS_WARNING, replay.summary['warnings'])
        tuic = fields(node('tuic', **{'skip-cert-verify': True})).private_config['proxies'][0]
        self.assertIs(tuic['disable-sni'], False)

    def test_tls_chained_exits_keep_explicit_true_with_warning(self):
        entry = node('vless', name='E')
        socks = fields(entry, {'type': 'socks5', 'server': '1.1.1.2', 'port': 1080, 'dialer-proxy': 'E',
                               'tls': True, 'skip-cert-verify': True})
        http = fields(entry, {'type': 'http', 'server': '1.1.1.3', 'port': 8080, 'dialer-proxy': 'E',
                              'tls': True, 'sni': 'exit.example.com', 'skip-cert-verify': True})
        for result in (socks, http):
            exit_node = result.private_config['proxies'][1]
            self.assertIs(exit_node['tls'], True)
            self.assertIs(exit_node['skip-cert-verify'], True)
            self.assertIn(vpn._INSECURE_TLS_WARNING, result.summary['warnings'])
            self.assertEqual(result.endpoints, (('tcp', '8.8.8.8', 443),))
            self.assertEqual(fields(*result.private_config['proxies']).private_json, result.private_json)

    def test_other_guards_still_reject_even_with_explicit_consent_flag(self):
        never = Mock(side_effect=AssertionError('static rejections must not resolve'))
        entry = node('vless', name='E', server='entry.example.com')
        static_cases = [
            # No TLS on socks5/http: a skip-cert-verify: true would be silently meaningless (fail closed).
            [entry, {'type': 'socks5', 'server': '1.1.1.2', 'port': 1080, 'dialer-proxy': 'E', 'skip-cert-verify': True}],
            [entry, {'type': 'socks5', 'server': '1.1.1.2', 'port': 1080, 'dialer-proxy': 'E', 'tls': False,
                     'skip-cert-verify': True}],
            [entry, {'type': 'http', 'server': '1.1.1.3', 'port': 8080, 'dialer-proxy': 'E', 'skip-cert-verify': True}],
            [entry, {'type': 'http', 'server': '1.1.1.3', 'port': 8080, 'dialer-proxy': 'E', 'tls': False,
                     'skip-cert-verify': True}],
            # VLESS Reality: behaviour of skip-cert-verify under Reality is not reviewed.
            [node('vless', server='reality.example.com', **{'skip-cert-verify': True,
                  'reality-opts': {'public-key': DUMMY_KEY, 'short-id': ''}})],
        ]
        for nodes in static_cases:
            with self.subTest(nodes=nodes), self.assertRaises(vpn.VPNConfigurationError):
                fields(*nodes, resolver=never)
        never.assert_not_called()
        with self.assertRaisesRegex(vpn.VPNConfigurationError, 'Reality'):
            fields(node('vless', **{'skip-cert-verify': True, 'reality-opts': {'public-key': DUMMY_KEY, 'short-id': ''}}))
        rejected = [
            (node('tuic', **{'skip-cert-verify': True, 'disable-sni': True}), 'Insecure TLS or disabled SNI'),
            (node('trojan', server='10.0.0.1', **{'skip-cert-verify': True}), 'globally routable'),
            (node('trojan', server='192.168.1.1', **{'skip-cert-verify': True}), 'globally routable'),
            (node('trojan', server='100.64.1.1', **{'skip-cert-verify': True}), 'globally routable'),
            (node('trojan', port=53, **{'skip-cert-verify': True}), 'port 53'),
            (node('trojan', **{'skip-cert-verify': True, 'ca': 'x'}), 'Scripts, providers'),
            (node('trojan', **{'skip-cert-verify': True, 'fingerprint': 'aa'}), 'Unsupported proxy options'),
        ]
        for raw, message in rejected:
            with self.subTest(raw=raw), self.assertRaises(vpn.VPNConfigurationError) as caught:
                fields(raw)
            self.assertIn(message, str(caught.exception))
        for upload in ({'proxies': [node('trojan', **{'skip-cert-verify': True})], 'rule-providers': {}},
                       {'proxies': [node('trojan', **{'skip-cert-verify': True})], 'script': {'code': 'x'}}):
            with self.subTest(upload=sorted(upload)), self.assertRaises(vpn.VPNConfigurationError):
                imported(upload)

    def test_skip_cert_verify_must_be_a_real_boolean_everywhere(self):
        entry = node('vless', name='E')
        for value in ('true', 'yes', 'on', 1, 0, None, 'false'):
            for raw in [node(kind, **{'skip-cert-verify': value}) for kind in ('anytls', 'hysteria2', 'trojan', 'tuic', 'vless')]:
                with self.subTest(kind=raw['type'], value=value), self.assertRaisesRegex(
                        vpn.VPNConfigurationError, 'invalid type'):
                    fields(raw)
            for exit_node in ({'type': 'socks5', 'server': '1.1.1.2', 'port': 1080, 'dialer-proxy': 'E', 'tls': True},
                              {'type': 'http', 'server': '1.1.1.3', 'port': 8080, 'dialer-proxy': 'E', 'tls': True}):
                with self.subTest(kind=exit_node['type'], value=value), self.assertRaisesRegex(
                        vpn.VPNConfigurationError, 'invalid type'):
                    fields(entry, dict(exit_node, **{'skip-cert-verify': value}))
        for value in ('true', 1, None):
            with self.subTest(disable_sni=value), self.assertRaisesRegex(vpn.VPNConfigurationError, 'invalid type'):
                fields(node('tuic', **{'disable-sni': value}))

    def test_yaml_upload_keeps_other_warnings_and_adds_the_risk_warning(self):
        result = imported({'proxies': [node('hysteria2', name='self-signed', **{'skip-cert-verify': True})],
                           'rules': ['MATCH,DIRECT']})
        self.assertEqual(set(result.summary['warnings']), {vpn._INSECURE_TLS_WARNING, vpn._WARNINGS['rules'],
                                                           vpn._NAME_WARNING})
        self.assertEqual(result.summary['warnings'], sorted(result.summary['warnings']))
        self.assertIs(result.private_config['proxies'][0]['skip-cert-verify'], True)

    def test_g01_multi_issue_aggregation_preserves_phase1_no_dns_and_strips_raw_option_keys(self):
        import sys
        from unittest import mock
        resolver = mock.Mock(side_effect=AssertionError('DNS resolver must not run on static failure'))
        bad_yaml = (
            "proxies:\n"
            "  - name: domain-node\n"
            "    type: anytls\n"
            "    server: alpha.example.com\n"
            "    port: 443\n"
            "    password: pw1\n"
            "  - name: bad-port-and-secret\n"
            "    type: anytls\n"
            "    server: 1.2.3.4\n"
            "    port: '443'\n"
            "    password: ''\n"
            "  - name: bad-proto\n"
            "    type: shadowsocks\n"
            "    server: 1.2.3.5\n"
            "    port: 443\n"
            "    custom-secret-opt: oops\n"
        )
        rep = vpn.inspect_submission({'input_mode': 'yaml', 'yaml_text': bad_yaml}, resolver=resolver)
        resolver.assert_not_called()
        self.assertFalse(rep.ok)
        err_issues = [i for i in rep.issues if i.severity == 'error']
        codes = {(i.node_index, i.code, i.keypath) for i in err_issues}
        self.assertIn((2, 'invalid_port', 'port'), codes)
        self.assertIn((2, 'invalid_password', 'password'), codes)
        self.assertIn((3, 'unsupported_proxy_type', 'type'), codes)
        rep_no_res = vpn.inspect_submission({'input_mode': 'yaml', 'yaml_text': bad_yaml}, resolver=None)
        self.assertTrue(any(i.node_index == 1 and i.code == 'domain_requires_dns_consent' and i.severity == 'info' for i in rep_no_res.issues))
        if sys.platform != 'win32':
            self.assertEqual(rep.nodes[1].yaml_line, 7)
            self.assertEqual(rep.nodes[2].yaml_line, 12)
        details_text = json.dumps(rep.to_details_dict(), ensure_ascii=False)
        self.assertNotIn('custom-secret-opt', details_text)
        self.assertNotIn('bad-port-and-secret', details_text)
        self.assertNotIn('alpha.example.com', details_text)

        # Even unknown option keys on a supported node type have keypath=None (never raw option name).
        rep_opt = vpn.inspect_submission({'input_mode': 'fields', 'nodes': [node('anytls', **{'secret-custom-field': 'x'})]})
        self.assertFalse(rep_opt.ok)
        opt_iss = [i for i in rep_opt.issues if i.code == 'unsupported_proxy_options']
        self.assertEqual(len(opt_iss), 1)
        self.assertIsNone(opt_iss[0].keypath)

    def test_g01_gt16_subset_selection_and_chain_metadata(self):
        self.assertNotIn('shadowsocks', vpn.KNOWN_SUPPORTED_TYPES)
        self.assertNotIn('TUIC', vpn.KNOWN_SUPPORTED_TYPES)
        many = [node('anytls', name=f'n-{i}', server=f'1.2.3.{i}') for i in range(1, 20)]
        many.append({'name': 'exit-socks', 'type': 'socks5', 'server': '1.2.3.25', 'port': 1080, 'dialer-proxy': 'n-1'})
        many_yaml = vpn.json.dumps({'proxies': many})
        rep = vpn.inspect_submission({'input_mode': 'yaml', 'yaml_text': many_yaml})
        self.assertFalse(rep.ok)
        self.assertTrue(rep.requires_subset_selection)
        self.assertEqual(rep.total_nodes, 20)
        self.assertEqual(rep.max_selectable_nodes, 16)
        self.assertEqual(rep.issues[0].code, 'too_many_nodes')
        self.assertTrue(rep.nodes[19].chain_exit_only)
        self.assertEqual(rep.nodes[19].dialer_proxy_index, 1)

        # parse_submission fails with code=too_many_nodes without selected_indices
        with self.assertRaises(vpn.VPNConfigurationError) as ctx:
            vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': many_yaml})
        self.assertEqual(ctx.exception.code, 'too_many_nodes')
        self.assertTrue(ctx.exception.details['requires_subset_selection'])

        # Selecting subset including chain entry (1) and exit (20) passes cleanly!
        cfg = vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': many_yaml}, selected_indices=[1, 20])
        self.assertEqual(cfg.summary['node_count'], 2)

        # Omitting chain upstream (only selecting exit [20]) fails cleanly with dialer_proxy_unselected (R-M8!).
        with self.assertRaises(vpn.VPNConfigurationError) as ctx_miss:
            vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': many_yaml}, selected_indices=[20])
        err_iss = [i for i in ctx_miss.exception.details['issues'] if i['severity'] == 'error']
        self.assertEqual(err_iss[0]['code'], 'dialer_proxy_unselected')
        self.assertEqual(err_iss[0]['node_index'], 20)

    def test_g01_r_m8_global_duplicate_name_limits_and_full_node_list_under_subset(self):
        # R-M8 (1): Two HK nodes in full file + node 20 dialer-proxy=HK -> selecting only HK#1 and node 20 STILL rejects!
        nodes_dup = [node('anytls', name='HK', server='1.2.3.1'), node('anytls', name='HK', server='1.2.3.2')]
        nodes_dup.extend(node('anytls', name=f'u-{i}', server=f'1.2.3.{i}') for i in range(3, 18))
        nodes_dup.append({'name': 'exit-x', 'type': 'socks5', 'server': '1.2.3.20', 'port': 1080, 'dialer-proxy': 'HK'})
        yaml_dup = vpn.json.dumps({'proxies': nodes_dup})
        rep_dup = vpn.inspect_submission({'input_mode': 'yaml', 'yaml_text': yaml_dup}, selected_indices=[1, 18])
        self.assertFalse(rep_dup.ok)
        self.assertTrue(any(i.code == 'dialer_proxy_target_duplicate' and i.node_index == 18 for i in rep_dup.issues))
        with self.assertRaises(vpn.VPNConfigurationError) as ctx_dup:
            vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': yaml_dup}, selected_indices=[1, 18])
        self.assertEqual(ctx_dup.exception.code, 'dialer_proxy_target_duplicate')
        # M4: nodes list still preserves ALL 18 entries even when subset selected!
        self.assertEqual(len(rep_dup.nodes), 18)

        # R-M8 (2): Two unused duplicate nodes NOT targeted by dialer-proxy pass normally!
        nodes_unused_dup = [node('anytls', name='DupUnused', server='1.2.3.1'), node('anytls', name='DupUnused', server='1.2.3.2')]
        nodes_unused_dup.extend(node('anytls', name=f'u-{i}', server=f'1.2.3.{i}') for i in range(3, 19))
        cfg_ok = vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': vpn.json.dumps({'proxies': nodes_unused_dup})}, selected_indices=[1, 2, 3])
        self.assertEqual(cfg_ok.summary['node_count'], 3)

        # M4: domain info notice must go into info_codes, leaving error_codes/issue_codes empty.
        dom_yaml = "proxies:\n  - name: dom\n    type: anytls\n    server: hk.example.com\n    port: 443\n    password: pw\n"
        rep_dom = vpn.inspect_submission({'input_mode': 'yaml', 'yaml_text': dom_yaml})
        self.assertTrue(rep_dom.ok)
        nd_dict = rep_dom.nodes[0].to_dict()
        self.assertEqual(nd_dict['error_codes'], [])
        self.assertEqual(nd_dict['issue_codes'], [])
        self.assertEqual(nd_dict['info_codes'], ['domain_requires_dns_consent'])

        # M1: >128 nodes raises too_many_nodes_for_inspect.
        many_129 = [node('anytls', server=f'1.2.{(i // 200) + 1}.{(i % 200) + 1}') for i in range(129)]
        with self.assertRaises(vpn.VPNConfigurationError) as ctx_129:
            vpn.inspect_submission({'input_mode': 'yaml', 'yaml_text': vpn.json.dumps({'proxies': many_129})})
        self.assertEqual(ctx_129.exception.code, 'too_many_nodes_for_inspect')

        # L5: fields mode rejects selected_indices & unsorted selected_indices rejected with invalid_selection.
        with self.assertRaises(vpn.VPNConfigurationError) as ctx_fld:
            vpn.inspect_submission({'input_mode': 'fields', 'nodes': [node()]}, selected_indices=[1])
        self.assertEqual(ctx_fld.exception.code, 'invalid_selection')
        with self.assertRaises(vpn.VPNConfigurationError) as ctx_unsort:
            vpn.inspect_submission({'input_mode': 'yaml', 'yaml_text': yaml_dup}, selected_indices=[3, 1])
        self.assertEqual(ctx_unsort.exception.code, 'invalid_selection')

    def test_g01_ruby_yaml_error_codes_and_lines(self):
        import sys
        if sys.platform == 'win32':
            self.skipTest('Ruby Psych parser runs on macOS/POSIX')
        with self.assertRaises(vpn.VPNConfigurationError) as ctx_dup:
            vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': 'proxies:\n  - name: a\n    name: b\n'})
        self.assertEqual(ctx_dup.exception.code, 'yaml_duplicate_key')
        self.assertEqual(ctx_dup.exception.details['issues'][0]['yaml_line'], 3)

        with self.assertRaises(vpn.VPNConfigurationError) as ctx_cls:
            vpn.parse_submission({'input_mode': 'yaml', 'yaml_text': 'proxies:\n  - port: 2026-12-13\n'})
        self.assertEqual(ctx_cls.exception.code, 'yaml_disallowed_class')
        self.assertIsNone(ctx_cls.exception.details['issues'][0]['yaml_line'])


if __name__ == '__main__':
    unittest.main()
