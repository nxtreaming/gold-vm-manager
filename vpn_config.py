"""Pure, fail-closed normalization of user-submitted explicit Mihomo nodes.

Never reads host profiles, resolves names implicitly, installs anything, or calls
legacy provisioning. The caller owns consent, private storage and guest runtime.
Only YAML mode starts a bounded system Ruby/Psych parser, with input on stdin.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import base64
import ipaddress
import json
import re
import subprocess
import sys
import uuid

MAX_INPUT_BYTES = 256 * 1024
MAX_NODES = 16
MAX_CHAIN_NODES = 4
MAX_TREE_NODES = 8192
MAX_DEPTH = 16
MAX_OUTPUT_BYTES = MAX_INPUT_BYTES * 8
# Keep ENCRYPTED_TYPES strictly alphabetically sorted (tests assert exact list equality).
ENCRYPTED_TYPES = ('anytls', 'hysteria2', 'ss', 'trojan', 'tuic', 'vless')
CHAIN_ONLY_TYPES = ('http', 'socks5')
SUPPORTED_TYPES = tuple(sorted(ENCRYPTED_TYPES + CHAIN_ONLY_TYPES))
KNOWN_SUPPORTED_TYPES = frozenset(SUPPORTED_TYPES)
SUPPORTED_SS_CIPHERS = ('aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305')
_RESERVED_OUTBOUNDS = frozenset({'direct', 'reject', 'reject-drop', 'pass', 'compatible', 'proxy', 'global'})
_ISSUE_CODE_RE = re.compile(r'^[a-z0-9_]{1,48}$')
_RUBY_ERR_RE = re.compile(r'^E:([a-z0-9_]{1,40}):(0|[1-9]\d{0,5})$')

# This is the existing system Ruby/Psych safe_load pattern, with stricter
# preflight limits and no file argument. No exception or secret goes to stderr.
_RUBY_YAML = r'''
require 'yaml'; require 'json'
def emit_err(code, line)
  lno = line.is_a?(Integer) && line > 0 ? line : 0
  STDOUT.write("E:#{code}:#{lno}")
  exit 3
end
begin
  text = STDIN.read(262145)
  emit_err('yaml_empty', 0) if text.nil? || text.empty?
  emit_err('yaml_size_exceeded', 0) if text.bytesize > 262144
  tree = Psych.parse_stream(text)
  emit_err('yaml_multi_document', 0) unless tree.children.length == 1
  proxy_lines = []
  doc_root = tree.children[0].respond_to?(:root) ? tree.children[0].root : nil
  if doc_root.is_a?(Psych::Nodes::Mapping)
    doc_root.children.each_slice(2) do |rk, rv|
      if rk.is_a?(Psych::Nodes::Scalar) && rk.value == 'proxies' && rv.is_a?(Psych::Nodes::Sequence)
        proxy_lines = rv.children.map { |ch| ch.respond_to?(:start_line) && ch.start_line ? ch.start_line + 1 : 0 }
        break
      end
    end
  end
  todo = [[tree, 0]]; count = 0
  until todo.empty?
    n, depth = todo.pop
    count += 1
    ln = n.respond_to?(:start_line) && n.start_line ? n.start_line + 1 : 0
    emit_err('yaml_depth_limit', ln) if count > 8192 || depth > 18
    emit_err('yaml_anchor_alias', ln) if n.is_a?(Psych::Nodes::Alias)
    emit_err('yaml_anchor_alias', ln) if n.respond_to?(:anchor) && n.anchor
    emit_err('yaml_tag_disallowed', ln) if n.respond_to?(:tag) && n.tag
    if n.is_a?(Psych::Nodes::Mapping)
      seen_keys = {}
      n.children.each_slice(2) do |k, _v|
        kln = k.respond_to?(:start_line) && k.start_line ? k.start_line + 1 : ln
        emit_err('yaml_invalid_key', kln) unless k.is_a?(Psych::Nodes::Scalar)
        emit_err('yaml_merge_key', kln) if k.value == '<<'
        emit_err('yaml_invalid_key', kln) if k.value.bytesize > 256
        emit_err('yaml_duplicate_key', kln) if seen_keys.key?(k.value)
        seen_keys[k.value] = true
      end
    end
    (n.children || []).reverse_each { |child| todo << [child, depth + 1] }
  end
  obj = YAML.safe_load(text, permitted_classes: [], permitted_symbols: [], aliases: false)
  # JSON.generate would silently stringify boolean/numeric/null mapping keys.
  # Validate actual safe_load types before that lossy conversion.
  values = [obj]
  until values.empty?
    value = values.pop
    case value
    when Hash
      emit_err('yaml_invalid_key', 0) unless value.keys.all? { |key| key.is_a?(String) }
      values.concat(value.values.reverse)
    when Array
      values.concat(value.reverse)
    when String, Integer, TrueClass, FalseClass, NilClass
    when Float
      emit_err('yaml_float_disallowed', 0)
    else
      emit_err('yaml_syntax_error', 0)
    end
  end
  output = JSON.generate({ '__gvm_ast__' => 1, 'value' => obj, 'proxy_lines' => proxy_lines })
  emit_err('yaml_size_exceeded', 0) if output.bytesize > 2097152
  STDOUT.write(output)
rescue Psych::DisallowedClass
  emit_err('yaml_disallowed_class', 0)
rescue Psych::SyntaxError => e
  emit_err('yaml_syntax_error', e.line || 0)
rescue SystemExit
  raise
rescue Exception
  exit 2
end
'''


class VPNConfigurationError(ValueError):
    """Public errors have constant text; never interpolate submitted values."""

    def __init__(self, message: str, *, code: str = 'vpn_validation_failed', details: dict | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


@dataclass(frozen=True)
class VPNValidationIssue:
    severity: str
    code: str
    node_index: int | None
    keypath: str | None
    yaml_line: int | None
    message: str

    def to_dict(self) -> dict:
        return {
            'severity': self.severity,
            'code': self.code,
            'node_index': self.node_index,
            'keypath': self.keypath,
            'yaml_line': self.yaml_line,
            'message': self.message,
        }


@dataclass(frozen=True)
class VPNNodeReport:
    index: int
    display_label: str
    protocol: str | None
    dialer_proxy_index: int | None
    chain_exit_only: bool
    selectable: bool
    issues: tuple[VPNValidationIssue, ...]
    yaml_line: int | None = None

    def to_dict(self) -> dict:
        return {
            'index': self.index,
            'display_label': self.display_label,
            'protocol': self.protocol if self.protocol in KNOWN_SUPPORTED_TYPES else None,
            'dialer_proxy_index': self.dialer_proxy_index,
            'chain_exit_only': bool(self.chain_exit_only),
            'selectable': bool(self.selectable),
            'yaml_line': self.yaml_line,
            'issue_codes': [iss.code for iss in self.issues],
        }


@dataclass(frozen=True)
class VPNInspectionReport:
    ok: bool
    input_mode: str
    total_nodes: int
    max_selectable_nodes: int
    requires_subset_selection: bool
    selected_indices: tuple[int, ...] | None
    issues: tuple[VPNValidationIssue, ...]
    nodes: tuple[VPNNodeReport, ...]
    summary: dict | None = None

    def to_details_dict(self) -> dict:
        all_issues = [iss.to_dict() for iss in self.issues]
        capped = all_issues[:32]
        return {
            'ok': self.ok,
            'input_mode': self.input_mode,
            'total_nodes': self.total_nodes,
            'max_selectable_nodes': self.max_selectable_nodes,
            'requires_subset_selection': self.requires_subset_selection,
            'selected_indices': list(self.selected_indices) if self.selected_indices is not None else None,
            'issues_truncated': len(all_issues) > 32,
            'issues': capped,
            'nodes': [node.to_dict() for node in self.nodes],
        }


@dataclass(frozen=True, repr=False)
class VPNConfiguration:
    """Private fields are intentionally redacted from repr.

    Frozen attributes, JSON-compatible dictionaries. Nested dictionaries are not
    immutable: callers must not mutate them between validation and publication.
    Neither private_config nor endpoints may enter logs, public API or UI state.
    """
    private_config: dict = field(repr=False)
    endpoints: tuple[tuple[str, str, int], ...] = field(repr=False)
    summary: dict = field(repr=False)

    def __repr__(self):
        return 'VPNConfiguration(<redacted>)'

    @property
    def private_json(self):
        """Canonical private JSON (also valid YAML); contains credentials."""
        return json.dumps(self.private_config, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def _fail(message):
    raise VPNConfigurationError(message) from None


def _bounded_tree(value):
    """Accept only bounded plain JSON containers/scalars, without object hooks."""
    todo, seen, count, size = [(value, 0)], set(), 0, 0
    while todo:
        item, depth = todo.pop()
        count += 1
        if count > MAX_TREE_NODES or depth > MAX_DEPTH:
            _fail('VPN input exceeds structural safety limits')
        kind = type(item)
        if kind in (dict, list):
            if id(item) in seen:
                _fail('VPN input must not contain shared or recursive containers')
            seen.add(id(item))
            if len(item) > MAX_TREE_NODES:
                _fail('VPN input exceeds structural safety limits')
            if kind is dict:
                for key, child in item.items():
                    if type(key) is not str or not 1 <= len(key) <= 256 or key == '<<':
                        _fail('VPN mapping keys are invalid')
                    todo.append((key, depth + 1))
                    todo.append((child, depth + 1))
            else:
                todo.extend((child, depth + 1) for child in item)
        elif kind is str:
            if len(item) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in item):
                _fail('VPN text values are invalid')
            size += len(item.encode('utf-8'))
        elif kind is int:
            if not -(2 ** 63) <= item < 2 ** 63:
                _fail('VPN integer values are invalid')
        elif item is not None and kind is not bool:
            _fail('VPN input contains unsupported value types')
        if size > MAX_INPUT_BYTES:
            _fail('VPN input exceeds size limit')
    if len(json.dumps(value, ensure_ascii=False).encode('utf-8')) > MAX_INPUT_BYTES:
        _fail('VPN input exceeds size limit')


def _safe_yaml_with_meta(text):
    if type(text) is not str or not text or len(text) > MAX_INPUT_BYTES:
        _fail('Clash YAML is empty or exceeds size limit')
    data = text.encode('utf-8')
    if len(data) > MAX_INPUT_BYTES:
        _fail('Clash YAML is empty or exceeds size limit')
    total_lines = text.replace('\r\n', '\n').replace('\r', '\n').count('\n') + 1
    if sys.platform == 'win32':
        import safe_yaml
        try:
            value, meta = safe_yaml.safe_load_yaml_with_meta(text)
        except safe_yaml.SafeYAMLError as exc:
            err_line = exc.line if (type(exc.line) is int and 1 <= exc.line <= total_lines) else None
            err_code = exc.code if _ISSUE_CODE_RE.fullmatch(exc.code or '') else 'yaml_syntax_error'
            issue = VPNValidationIssue(
                severity='error', code=err_code, node_index=None, keypath='yaml_text',
                yaml_line=err_line, message='Clash YAML could not be safely parsed',
            )
            raise VPNConfigurationError(
                'Clash YAML could not be safely parsed',
                code=err_code,
                details={
                    'ok': False, 'input_mode': 'yaml', 'total_nodes': 0,
                    'max_selectable_nodes': MAX_NODES, 'requires_subset_selection': False,
                    'selected_indices': None, 'issues_truncated': False,
                    'issues': [issue.to_dict()], 'nodes': [],
                },
            ) from None
        except (ValueError, RecursionError):
            _fail('Clash YAML could not be safely parsed')
        _bounded_tree(value)
        return value, list(meta.get('proxy_lines') or [])
    try:
        result = subprocess.run(
            ['/usr/bin/ruby', '--disable-gems', '-e', _RUBY_YAML], input=data,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
            cwd='/', env={'PATH': '/usr/bin:/bin', 'LANG': 'en_US.UTF-8'},
        )
    except FileNotFoundError:
        _fail('System Ruby/Psych is required to import Clash YAML; use the parameter form or install the prerequisite')
    except Exception:
        _fail('Clash YAML could not be safely parsed')
    if result.returncode == 3:
        raw_err = bytes(result.stdout or b'')[:64].decode('ascii', errors='ignore').strip()
        m_err = _RUBY_ERR_RE.fullmatch(raw_err)
        err_code = m_err.group(1) if m_err else 'yaml_syntax_error'
        raw_ln = int(m_err.group(2)) if m_err else 0
        err_line = max(1, min(raw_ln, total_lines)) if raw_ln > 0 else None
        issue = VPNValidationIssue(
            severity='error', code=err_code, node_index=None, keypath='yaml_text',
            yaml_line=err_line, message='Clash YAML could not be safely parsed',
        )
        raise VPNConfigurationError(
            'Clash YAML could not be safely parsed',
            code=err_code,
            details={
                'ok': False, 'input_mode': 'yaml', 'total_nodes': 0,
                'max_selectable_nodes': MAX_NODES, 'requires_subset_selection': False,
                'selected_indices': None, 'issues_truncated': False,
                'issues': [issue.to_dict()], 'nodes': [],
            },
        )
    if result.returncode or len(result.stdout) > MAX_OUTPUT_BYTES:
        _fail('Clash YAML could not be safely parsed')
    try:
        parsed = json.loads(result.stdout)
    except Exception:
        _fail('Clash YAML could not be safely parsed')
    if isinstance(parsed, dict) and parsed.get('__gvm_ast__') == 1 and set(parsed) == {'__gvm_ast__', 'value', 'proxy_lines'}:
        value = parsed['value']
        raw_lines = parsed['proxy_lines']
        proxy_lines = [
            max(1, min(ln, total_lines)) if (type(ln) is int and ln > 0) else None
            for ln in raw_lines
        ] if isinstance(raw_lines, list) else []
    else:
        value = parsed
        proxy_lines = []
    _bounded_tree(value)
    return value, proxy_lines


def _safe_yaml(text):
    value, _ = _safe_yaml_with_meta(text)
    return value


# Full uploads may have these settings, but none are copied. Unknown root keys
# fail closed instead of trying to infer their semantics across Mihomo versions.
_IGNORED_TYPES = {
    'rules': list, 'dns': dict, 'tun': dict, 'proxy-groups': list,
    'external-controller': str, 'secret': str, 'profile': dict, 'hosts': dict,
    'mixed-port': int, 'port': int, 'socks-port': int, 'redir-port': int,
    'tproxy-port': int, 'allow-lan': bool, 'bind-address': str, 'mode': str,
    'log-level': str, 'ipv6': bool, 'sniffer': dict, 'tcp-concurrent': bool,
    'unified-delay': bool, 'find-process-mode': str,
}
_WARNINGS = {
    'rules': 'Uploaded routing rules were replaced by MATCH,PROXY.',
    'dns': 'Uploaded DNS settings were replaced by tunneled guest DNS.',
    'tun': 'Uploaded TUN settings were replaced by owned guest TUN settings.',
    'proxy-groups': 'Uploaded proxy groups were replaced by the owned PROXY selector.',
    'external-controller': 'Uploaded controller settings and credentials were not adopted.',
    'secret': 'Uploaded controller settings and credentials were not adopted.',
}
_POLICY_WARNING = 'Uploaded general settings were replaced by owned guest policy.'
_PIN_WARNING = 'Domain endpoints were pinned to validated public IPv4 addresses.'
_NAME_WARNING = 'Submitted node names were replaced by generated private identifiers.'
_CHAIN_WARNING = (
    'Chained proxy dependencies were preserved; only entry nodes are allowed '
    'through the guest fence, PROXY selects chained exits first, and UDP is '
    'rejected when a chained exit disables UDP.'
)
_CHAIN_PLAINTEXT_HOP_WARNING = (
    'Chained SOCKS5/HTTP exit nodes without TLS send credentials and target '
    'hosts unencrypted from the upstream proxy to the exit server.'
)
# PLAN_009: fixed risk notice for an explicit skip-cert-verify: true. The UI
# translation tables in static/preinstall.js and static/debian.js must use this
# exact text as their key (tests compare them); note the ASCII apostrophe.
_INSECURE_TLS_WARNING = (
    'TLS certificate verification is disabled (skip-cert-verify: true) for at '
    'least one node. Anyone on the network path to that node can impersonate '
    "it, capture the node's password/UUID, see every destination (domain/IP) "
    'you visit, read or modify all non-HTTPS traffic, and change your exit IP. '
    'Prefer a certificate that can be verified; certificate fingerprint '
    'pinning is safer than disabling verification.'
)
_DANGEROUS_KEYS = {
    'script', 'scripts', 'proxy-providers', 'rule-providers', 'providers',
    'use', 'url', 'path', 'file', 'external-ui', 'external-ui-url',
    'external-ui-name', 'external-controller-unix', 'external-controller-pipe',
    'external-controller-tls', 'certificate', 'private-key', 'ca', 'ca-str',
    'geox-url', 'geodata-loader', 'geodata-mode', 'geodata-auto-update',
    'geo-auto-update', 'geo-update-interval', 'authentication', 'listeners',
}


def _reject_directives(value):
    todo = [value]
    while todo:
        item = todo.pop()
        if type(item) is dict:
            for key, child in item.items():
                words = set(key.lower().replace('_', '-').split('-'))
                if (key.lower() in _DANGEROUS_KEYS or
                        words & {'script', 'scripts', 'provider', 'providers', 'path', 'file'}):
                    _fail('Scripts, providers, downloads and file directives are not supported')
                todo.append(child)
        elif type(item) is list:
            todo.extend(item)


def _text(value, maximum=4096):
    if type(value) is not str or not 1 <= len(value) <= maximum:
        _fail('Proxy text option is invalid')
    return value


def _boolean(raw, key, default):
    value = raw.get(key, default)
    if type(value) is not bool:
        _fail('Proxy boolean option has invalid type')
    return value


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        _fail('Proxy integer option is invalid')
    return value


def _hostname(value):
    if type(value) is not str or not 1 <= len(value) <= 253 or value.endswith('.'):
        return False
    labels = value.split('.')
    return (len(labels) >= 2 and not all(label.isdigit() for label in labels) and
            all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                for label in labels) and
            labels[-1].lower() not in ('local', 'localhost', 'internal', 'lan', 'home', 'onion', 'invalid', 'test'))


def _public_ipv4(value):
    if type(value) is not str:
        _fail('Proxy endpoints must be globally routable unicast IPv4')
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        _fail('Proxy endpoints must be globally routable unicast IPv4')
    # Explicit exclusions also guard older system Python ipaddress tables.
    blocked = ('0.0.0.0/8', '100.64.0.0/10', '192.0.0.0/24', '192.0.2.0/24',
               '192.88.99.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24')
    if (not address.is_global or address.is_multicast or address.is_reserved or
            address.is_loopback or address.is_link_local or address.is_unspecified or
            any(address in ipaddress.IPv4Network(network) for network in blocked)):
        _fail('Proxy endpoints must be globally routable unicast IPv4')
    return str(address)


def _endpoint(raw, resolver, cache, warnings):
    server = _text(raw.get('server'), 253)
    port = _integer(raw.get('port'), 1, 65535)
    if port == 53:
        _fail('Proxy endpoint port 53 is not allowed by the guest fence')
    try:
        ipaddress.IPv4Address(server)
    except ValueError:
        if not _hostname(server):
            _fail('Proxy server must be a public IPv4 address or a valid DNS hostname')
        if resolver is None:
            _fail('Domain endpoints require a caller-supplied resolver; enter a public IPv4 address and explicit TLS server name')
        domain = server.lower()
        if domain not in cache:
            try:
                answers = resolver(domain)
            except Exception:
                _fail('Proxy hostname resolution failed')
            if type(answers) not in (list, tuple) or not 1 <= len(answers) <= 16:
                _fail('Resolver must return one to sixteen public IPv4 strings')
            checked = [_public_ipv4(answer) for answer in answers]
            cache[domain] = min(checked, key=lambda ip: int(ipaddress.IPv4Address(ip)))
        warnings.add(_PIN_WARNING)
        return cache[domain], port, domain
    return _public_ipv4(server), port, server


_TLS_FINGERPRINTS = ('chrome', 'firefox', 'safari', 'ios', 'android', 'edge')


def _validate_alpn(alpn):
    if (type(alpn) is not list or not 1 <= len(alpn) <= 8 or
            any(type(v) is not str or not re.fullmatch(r'[A-Za-z0-9./_-]{1,32}', v) for v in alpn)):
        _fail('Proxy ALPN option is invalid')
    return list(alpn)


def _validate_fingerprint(value):
    if value not in _TLS_FINGERPRINTS:
        _fail('Proxy TLS fingerprint is unsupported')
    return value


def _tls(raw, node, key, default_name, warnings):
    # Each flag is type-checked on its own. disable-sni stays rejected; an
    # explicit skip-cert-verify: true is kept as submitted and always carries
    # the fixed risk warning, so it can never pass without explicit consent.
    insecure = _boolean(raw, 'skip-cert-verify', False)
    if _boolean(raw, 'disable-sni', False):
        _fail('Insecure TLS or disabled SNI is not supported')
    servername = raw.get(key, default_name)
    if not _hostname(servername):
        _public_ipv4(servername)
    node[key] = servername
    node['skip-cert-verify'] = insecure
    if insecure:
        warnings.add(_INSECURE_TLS_WARNING)
    if 'alpn' in raw:
        node['alpn'] = _validate_alpn(raw['alpn'])
    if 'client-fingerprint' in raw:
        node['client-fingerprint'] = _validate_fingerprint(raw['client-fingerprint'])


def _identity(value):
    if type(value) is not str or not re.fullmatch(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', value):
        _fail('Proxy UUID must be a canonical nonzero UUID')
    parsed = uuid.UUID(value)
    if not parsed.int:
        _fail('Proxy UUID must be a canonical nonzero UUID')
    return str(parsed)


_COMMON = {'name', 'type', 'server', 'port', 'udp', 'dialer-proxy'}
_TLS = {'skip-cert-verify', 'alpn', 'client-fingerprint'}
_OPTIONS = {
    'tuic': _COMMON | {'uuid', 'password', 'sni', 'disable-sni', 'reduce-rtt',
                       'congestion-controller', 'udp-relay-mode', 'request-timeout',
                       'heartbeat-interval', 'max-udp-relay-packet-size', 'alpn', 'skip-cert-verify'},
    'vless': _COMMON | _TLS | {'uuid', 'tls', 'network', 'servername', 'flow', 'reality-opts', 'packet-encoding'},
    'trojan': _COMMON | _TLS | {'password', 'sni', 'network', 'tls'},
    'ss': _COMMON | {'cipher', 'password'},
    'hysteria2': _COMMON | {'password', 'sni', 'skip-cert-verify', 'alpn', 'up', 'down', 'obfs', 'obfs-password'},
    'anytls': _COMMON | _TLS | {'password', 'sni', 'idle-session-check-interval',
                                'idle-session-timeout', 'min-idle-session'},
    'socks5': _COMMON | {'username', 'password', 'tls', 'skip-cert-verify'},
    'http': _COMMON | {'username', 'password', 'tls', 'sni', 'skip-cert-verify'},
}
ALLOWED_ISSUE_KEYPATH_OPTIONS = frozenset().union(*_OPTIONS.values()) | frozenset({'reality-opts.public-key', 'reality-opts.short-id'})
_ALLOWED_ISSUE_KEYPATHS = ALLOWED_ISSUE_KEYPATH_OPTIONS | frozenset({'root', 'proxies', 'proxies[i]', 'type', 'submission', 'yaml_text'})


def _chain_only_static(raw):
    """Static validation for exit-only SOCKS5/HTTP nodes (runs in Phase 1 before any DNS)."""
    kind = raw['type']
    tls_enabled = _boolean(raw, 'tls', False)
    insecure = _boolean(raw, 'skip-cert-verify', False)
    if insecure and not tls_enabled:
        # Fail closed: never silently drop a security option that has no effect.
        _fail('Insecure TLS or disabled SNI is not supported')
    has_user = 'username' in raw
    has_pass = 'password' in raw
    if has_user != has_pass:
        _fail('SOCKS5 and HTTP authentication requires both username and password')
    username = password = None
    if has_user:
        username = _text(raw['username'])
        password = _text(raw['password'])
        if kind == 'socks5':
            if len(username.encode('utf-8')) > 255 or len(password.encode('utf-8')) > 255:
                _fail('SOCKS5 username and password must be at most 255 UTF-8 bytes')
        elif ':' in username:
            _fail('HTTP proxy username must not contain a colon')
    if kind == 'http' and not tls_enabled and 'sni' in raw:
        _fail('HTTP proxy SNI requires TLS to be enabled')
    if kind == 'socks5' and tls_enabled:
        raw_server = _text(raw.get('server'), 253)
        try:
            ipaddress.IPv4Address(raw_server)
        except ValueError:
            _fail('SOCKS5 TLS requires a literal public IPv4 server address')
    return tls_enabled, username, password, insecure


def _anytls_static(raw):
    """Static validation for AnyTLS nodes (runs in Phase 1 before any DNS)."""
    password = _text(raw.get('password'))
    # Type check only; an explicit true is kept and warned about by _tls.
    _boolean(raw, 'skip-cert-verify', False)
    if 'sni' in raw:
        sni = raw['sni']
        if not _hostname(sni):
            _public_ipv4(sni)
    if 'alpn' in raw:
        _validate_alpn(raw['alpn'])
    if 'client-fingerprint' in raw:
        _validate_fingerprint(raw['client-fingerprint'])
    session_opts = {}
    for key in ('idle-session-check-interval', 'idle-session-timeout'):
        if key in raw:
            session_opts[key] = _integer(raw[key], 6, 3600)
    if 'min-idle-session' in raw:
        session_opts['min-idle-session'] = _integer(raw['min-idle-session'], 0, 64)
    return password, session_opts


def _plan_chain(raw_nodes, warnings):
    """Phase 1: validate node skeletons, chain-only/AnyTLS static options, and dialer-proxy DAG before any DNS lookup."""
    count = len(raw_nodes)
    types = {}
    udps = {}
    chain_only_specs = {}
    anytls_specs = {}
    name_counts = {}
    name_to_index = {}
    raw_dialers = {}
    for index, raw in enumerate(raw_nodes, 1):
        if type(raw) is not dict or type(raw.get('type')) is not str or raw['type'] not in SUPPORTED_TYPES:
            _fail('Unsupported proxy type; supported types are tuic, vless, trojan, ss, hysteria2, anytls, and chained socks5 or http')
        kind = raw['type']
        if set(raw) - _OPTIONS[kind]:
            _fail('Unsupported proxy options; no permissive fallback')
        if kind in CHAIN_ONLY_TYPES:
            udp = _boolean(raw, 'udp', False)
            if udp:
                _fail('UDP is not supported for chained SOCKS5 or HTTP exit nodes')
            chain_only_specs[index] = _chain_only_static(raw)
        else:
            udp = _boolean(raw, 'udp', True)
            if kind == 'anytls':
                anytls_specs[index] = _anytls_static(raw)
            if kind == 'vless' and 'reality-opts' in raw and _boolean(raw, 'skip-cert-verify', False):
                # Reality authenticates with its own public key; how Mihomo treats
                # skip-cert-verify there is not reviewed, so keep rejecting it.
                _fail('VLESS Reality does not support skip-cert-verify: true')
        types[index] = kind
        udps[index] = udp
        if 'name' in raw:
            orig_name = _text(raw['name'], 256)
            warnings.add(_NAME_WARNING)
            name_counts[orig_name] = name_counts.get(orig_name, 0) + 1
            name_to_index.setdefault(orig_name, index)
        if 'dialer-proxy' in raw:
            dp = raw['dialer-proxy']
            if type(dp) is not str or not 1 <= len(dp) <= 256 or not dp.strip():
                _fail('Proxy dialer-proxy must be a non-empty node name')
            if dp.strip().lower() in _RESERVED_OUTBOUNDS:
                _fail('Proxy dialer-proxy cannot reference built-in outbound names')
            raw_dialers[index] = dp

    upstream = {}
    for index in range(1, count + 1):
        if index not in raw_dialers:
            upstream[index] = None
            continue
        dp = raw_dialers[index]
        if dp not in name_counts:
            _fail('Proxy dialer-proxy must reference an explicit proxy node defined in proxies')
        if name_counts[dp] > 1:
            _fail('Proxy dialer-proxy target name is duplicated in proxies')
        upstream[index] = name_to_index[dp]

    for index in range(1, count + 1):
        kind = types[index]
        parent = upstream[index]
        if kind in CHAIN_ONLY_TYPES and parent is None:
            _fail('SOCKS5 and HTTP proxies must specify dialer-proxy and cannot be used as entry nodes')
        if parent is not None and (types[parent] in CHAIN_ONLY_TYPES or types[parent] not in ENCRYPTED_TYPES):
            _fail('SOCKS5 and HTTP proxies can only be used as exit nodes, not as dialer-proxy upstreams')
        seen = {index}
        curr = parent
        chain_len = 1
        while curr is not None:
            if curr in seen:
                _fail('Proxy dialer-proxy chain must not contain loops')
            seen.add(curr)
            chain_len += 1
            if chain_len > MAX_CHAIN_NODES:
                _fail('Proxy dialer-proxy chain exceeds maximum length of four nodes')
            curr = upstream[curr]
        needs_udp = kind in ('tuic', 'hysteria2') or (kind == 'ss' and udps[index])
        if needs_udp and parent is not None:
            curr = parent
            while curr is not None:
                if types[curr] == 'anytls':
                    _fail('UDP-dependent chained proxy cannot use AnyTLS as a dialer-proxy upstream')
                if not udps[curr]:
                    _fail('UDP-dependent chained proxy requires upstream nodes with UDP enabled')
                if types[curr] in ('vless', 'trojan'):
                    break
                curr = upstream[curr]

    roots = [i for i in range(1, count + 1) if upstream[i] is None]
    transits = {u for u in upstream.values() if u is not None}
    exits = [i for i in range(1, count + 1) if i not in transits]
    if not roots or not exits:  # Unreachable after DAG check; defense-in-depth against regressions.
        _fail('Proxy dialer-proxy chain must have at least one entry and one exit node')
    return upstream, udps, chain_only_specs, anytls_specs


def _node(raw, index, upstream_index, udp, chain_only_spec, anytls_spec, resolver, cache, warnings):
    kind = raw['type']
    server, port, default_name = _endpoint(raw, resolver, cache, warnings)
    node = {'name': 'proxy-' + str(index), 'type': kind, 'server': server,
            'port': port, 'udp': udp}
    transports = ['udp'] if kind in ('tuic', 'hysteria2') else ['tcp']
    if kind in CHAIN_ONLY_TYPES:
        tls_enabled, username, password, insecure = chain_only_spec
        node['tls'] = tls_enabled
        if username is not None:
            node['username'] = username
            node['password'] = password
        if tls_enabled:
            if kind == 'http':
                _tls(raw, node, 'sni', default_name, warnings)
            else:
                node['skip-cert-verify'] = insecure
                if insecure:
                    warnings.add(_INSECURE_TLS_WARNING)
        else:
            warnings.add(_CHAIN_PLAINTEXT_HOP_WARNING)
    elif kind == 'ss':
        if raw.get('cipher') not in SUPPORTED_SS_CIPHERS:
            _fail('Unsupported Shadowsocks cipher; only reviewed AEAD ciphers are supported')
        node.update(cipher=raw['cipher'], password=_text(raw.get('password')))
        if node['udp']:
            transports.append('udp')
    else:
        _tls(raw, node, 'servername' if kind == 'vless' else 'sni', default_name, warnings)
    if kind in ('tuic', 'vless'):
        node['uuid'] = _identity(raw.get('uuid'))
    if kind in ('tuic', 'trojan', 'hysteria2'):
        node['password'] = _text(raw.get('password'))
    if kind == 'tuic':
        node['disable-sni'] = False
        for key, choices in (('congestion-controller', ('cubic', 'new_reno', 'bbr')),
                             ('udp-relay-mode', ('native', 'quic'))):
            if key in raw:
                if raw[key] not in choices:
                    _fail('TUIC enumeration option is invalid')
                node[key] = raw[key]
        if 'reduce-rtt' in raw:
            node['reduce-rtt'] = _boolean(raw, 'reduce-rtt', False)
        for key in ('request-timeout', 'heartbeat-interval'):
            if key in raw:
                node[key] = _integer(raw[key], 1000, 120000)
        if 'max-udp-relay-packet-size' in raw:
            node['max-udp-relay-packet-size'] = _integer(raw['max-udp-relay-packet-size'], 1200, 65507)
    if kind in ('vless', 'trojan'):
        if raw.get('network', 'tcp') != 'tcp':
            _fail('Only TCP transport is supported for VLESS and Trojan')
        if not _boolean(raw, 'tls', kind == 'trojan'):
            _fail('TLS is required for VLESS and Trojan')
        node['network'] = 'tcp'
        if kind == 'vless':
            node['tls'] = True
            if raw.get('flow', '') not in ('', 'xtls-rprx-vision'):
                _fail('Unsupported VLESS flow')
            if 'flow' in raw:
                node['flow'] = raw['flow']
            if 'packet-encoding' in raw:
                if raw['packet-encoding'] != 'xudp':
                    _fail('Unsupported VLESS packet encoding')
                node['packet-encoding'] = 'xudp'
            if 'reality-opts' in raw:
                if node['skip-cert-verify'] is not False:  # Unreachable after _plan_chain; defense-in-depth.
                    _fail('VLESS Reality does not support skip-cert-verify: true')
                reality = raw['reality-opts']
                if type(reality) is not dict or set(reality) != {'public-key', 'short-id'}:
                    _fail('VLESS Reality requires an explicit public key and short ID')
                key, short_id = reality['public-key'], reality['short-id']
                if type(key) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{43}', key):
                    _fail('VLESS Reality public key is invalid')
                decoded = base64.urlsafe_b64decode(key + '=')
                if len(decoded) != 32 or not any(decoded) or base64.urlsafe_b64encode(decoded).decode().rstrip('=') != key:
                    _fail('VLESS Reality public key is invalid')
                if type(short_id) is not str or not re.fullmatch(r'(?:[0-9a-fA-F]{2}){0,8}', short_id):
                    _fail('VLESS Reality short ID is invalid')
                node['reality-opts'] = {'public-key': key, 'short-id': short_id.lower()}
                node.setdefault('client-fingerprint', 'chrome')
    if kind == 'hysteria2':
        for key in ('up', 'down'):
            if key in raw:
                node[key] = _integer(raw[key], 1, 100000)
        if 'obfs' in raw or 'obfs-password' in raw:
            if raw.get('obfs') != 'salamander':
                _fail('Hysteria2 obfuscation requires salamander and a password')
            node['obfs'] = 'salamander'
            node['obfs-password'] = _text(raw.get('obfs-password'))
    if kind == 'anytls':
        password, session_opts = anytls_spec
        node['password'] = password
        node.update(session_opts)
    if upstream_index is not None:
        node['dialer-proxy'] = 'proxy-' + str(upstream_index)
    return node, [(transport, server, port) for transport in transports], (server, port)


def _guest_policy(nodes):
    transit = {node['dialer-proxy'] for node in nodes if 'dialer-proxy' in node}
    chained_exits = [node for node in nodes if node['name'] not in transit and 'dialer-proxy' in node]
    direct_exits = [node for node in nodes if node['name'] not in transit and 'dialer-proxy' not in node]
    exit_nodes = chained_exits + direct_exits
    if not exit_nodes:  # Unreachable after DAG check; defense-in-depth against regressions.
        _fail('Proxy configuration must contain at least one exit node')
    reject_udp = any(
        (not node['udp']) and ('dialer-proxy' in node or node['type'] == 'anytls')
        for node in exit_nodes
    )
    rules = ['MATCH,PROXY', 'MATCH,REJECT'] if reject_udp else ['MATCH,PROXY']
    return {
        'mixed-port': 7890, 'allow-lan': False, 'bind-address': '127.0.0.1',
        'mode': 'rule', 'log-level': 'silent', 'ipv6': False,
        # An empty controller address disables the API; no controller secret.
        'external-controller': '',
        'profile': {'store-selected': False, 'store-fake-ip': False},
        'tun': {'enable': True, 'stack': 'gvisor', 'auto-route': True,
                'strict-route': True, 'auto-detect-interface': True,
                'dns-hijack': ['any:53', 'tcp://any:53'], 'mtu': 1500},
        'dns': {'enable': True, 'listen': '127.0.0.1:1053', 'ipv6': False,
                'enhanced-mode': 'fake-ip', 'fake-ip-range': '198.18.0.1/16',
                'fake-ip-filter': [], 'use-hosts': False, 'use-system-hosts': False,
                'respect-rules': True,
                'nameserver': ['https://1.1.1.1/dns-query#PROXY'],
                # Explicit IP-literal DoH bootstrap avoids core default resolvers.
                # Proxy servers are pinned, so bootstrap cannot recurse on them.
                'default-nameserver': ['https://1.1.1.1/dns-query#PROXY'],
                'proxy-server-nameserver': ['https://1.1.1.1/dns-query#PROXY'],
                'direct-nameserver': [], 'fallback': []},
        'proxies': nodes,
        'proxy-groups': [{'name': 'PROXY', 'type': 'select',
                          'proxies': [node['name'] for node in exit_nodes]}],
        'rules': rules,
    }


def _make_issue(
    severity: str,
    code: str,
    message: str,
    *,
    node_index: int | None = None,
    keypath: str | None = None,
    yaml_line: int | None = None,
) -> VPNValidationIssue:
    assert severity in ('error', 'warning', 'info')
    safe_kp = keypath if keypath in _ALLOWED_ISSUE_KEYPATHS else None
    safe_ln = yaml_line if (type(yaml_line) is int and yaml_line > 0) else None
    return VPNValidationIssue(
        severity=severity,
        code=code,
        node_index=node_index,
        keypath=safe_kp,
        yaml_line=safe_ln,
        message=message,
    )


def _node_has_dangerous_directive(value) -> bool:
    todo = [value]
    while todo:
        item = todo.pop()
        if type(item) is dict:
            for key, child in item.items():
                words = set(key.lower().replace('_', '-').split('-'))
                if (key.lower() in _DANGEROUS_KEYS or
                        words & {'script', 'scripts', 'provider', 'providers', 'path', 'file'}):
                    return True
                todo.append(child)
        elif type(item) is list:
            todo.extend(item)
    return False


def _validate_selected_indices(selected_indices, total_nodes: int) -> tuple[int, ...] | None:
    if selected_indices is None:
        return None
    if type(selected_indices) not in (list, tuple) or not 1 <= len(selected_indices) <= MAX_NODES:
        _fail('Selected proxy subset must contain one to sixteen indices')
    out: list[int] = []
    seen: set[int] = set()
    for item in selected_indices:
        if type(item) is not int or not 1 <= item <= total_nodes or item in seen:
            _fail('Selected proxy index is invalid or duplicated')
        seen.add(item)
        out.append(item)
    return tuple(out)


def _inspect_node_static(
    raw,
    orig_index: int,
    *,
    yaml_line: int | None,
    require_resolver: bool,
    resolver_present: bool,
    warnings: set[str],
    issues: list[VPNValidationIssue],
) -> dict | None:
    """Validate single node static structure and options; returns parsed metadata or None."""
    if type(raw) is not dict:
        issues.append(_make_issue(
            'error', 'invalid_node_type',
            'Proxy node entry must be a mapping',
            node_index=orig_index, keypath='proxies[i]', yaml_line=yaml_line,
        ))
        return None

    node_issues: list[VPNValidationIssue] = []

    def add_err(code: str, msg: str, keypath: str | None = None) -> None:
        iss = _make_issue('error', code, msg, node_index=orig_index, keypath=keypath, yaml_line=yaml_line)
        node_issues.append(iss)
        issues.append(iss)

    if _node_has_dangerous_directive(raw):
        add_err('unsupported_directive', 'Scripts, providers, downloads and file directives are not supported', None)

    raw_kind = raw.get('type')
    if type(raw_kind) is not str or raw_kind not in KNOWN_SUPPORTED_TYPES:
        add_err(
            'unsupported_proxy_type',
            'Unsupported proxy type; supported types are tuic, vless, trojan, ss, hysteria2, anytls, and chained socks5 or http',
            'type',
        )
        return None

    kind = raw_kind
    if set(raw) - _OPTIONS[kind]:
        add_err('unsupported_proxy_options', 'Unsupported proxy options; no permissive fallback', None)

    if kind in CHAIN_ONLY_TYPES:
        issues.append(_make_issue(
            'info', 'chain_only_proxy_type',
            'SOCKS5 and HTTP proxies can only be used as chained exit nodes with dialer-proxy',
            node_index=orig_index, keypath='type', yaml_line=yaml_line,
        ))

    # Endpoint static check (server format + port). Domain resolution runs in Phase 2 only.
    raw_server = raw.get('server')
    if type(raw_server) is not str or not 1 <= len(raw_server) <= 253:
        add_err('invalid_server', 'Proxy text option is invalid', 'server')
    else:
        try:
            ipaddress.IPv4Address(raw_server)
            try:
                _public_ipv4(raw_server)
            except VPNConfigurationError as exc:
                add_err('private_ip_forbidden', str(exc), 'server')
        except ValueError:
            if not _hostname(raw_server):
                add_err('invalid_server_syntax', 'Proxy server must be a public IPv4 address or a valid DNS hostname', 'server')
            elif require_resolver and not resolver_present:
                add_err(
                    'domain_resolver_required',
                    'Domain endpoints require a caller-supplied resolver; enter a public IPv4 address and explicit TLS server name',
                    'server',
                )
            elif not require_resolver and not resolver_present:
                issues.append(_make_issue(
                    'info', 'domain_requires_dns_consent',
                    'Domain endpoint requires explicit DNS resolution authorization when saving',
                    node_index=orig_index, keypath='server', yaml_line=yaml_line,
                ))

    raw_port = raw.get('port')
    if type(raw_port) is not int or not 1 <= raw_port <= 65535:
        add_err('invalid_port', 'Proxy integer option is invalid', 'port')
    elif raw_port == 53:
        add_err('port_53_forbidden', 'Proxy endpoint port 53 is not allowed by the guest fence', 'port')

    # UDP & protocol-specific static validations.
    udp = True
    if kind in CHAIN_ONLY_TYPES:
        raw_udp = raw.get('udp', False)
        if type(raw_udp) is not bool:
            add_err('invalid_boolean', 'Proxy boolean option has invalid type', 'udp')
        else:
            udp = raw_udp
            if udp:
                add_err('chain_only_udp_unsupported', 'UDP is not supported for chained SOCKS5 or HTTP exit nodes', 'udp')
        try:
            chain_only_spec = _chain_only_static(raw)
        except VPNConfigurationError as exc:
            msg = str(exc)
            kp = None
            code = 'chain_only_option_invalid'
            if 'skip-cert-verify' in msg or 'Insecure TLS' in msg:
                kp = 'skip-cert-verify'
                code = 'insecure_tls_without_tls'
            elif 'username' in msg or 'password' in msg:
                kp = 'username' if 'username' in msg else 'password'
                code = 'missing_credentials'
            elif 'SNI' in msg:
                kp = 'sni'
                code = 'http_sni_requires_tls'
            elif 'IPv4' in msg:
                kp = 'server'
                code = 'socks5_tls_requires_ipv4'
            add_err(code, msg, kp)
            chain_only_spec = None
        anytls_spec = None
    else:
        chain_only_spec = None
        raw_udp = raw.get('udp', True)
        if type(raw_udp) is not bool:
            add_err('invalid_boolean', 'Proxy boolean option has invalid type', 'udp')
        else:
            udp = raw_udp
        anytls_spec = None
        if kind == 'anytls':
            session_opts = {}
            for key in ('idle-session-check-interval', 'idle-session-timeout'):
                if key in raw:
                    v = raw[key]
                    if type(v) is not int or not 6 <= v <= 3600:
                        add_err('anytls_session_option_invalid', 'Proxy integer option is invalid', key)
                    else:
                        session_opts[key] = v
            if 'min-idle-session' in raw:
                v = raw['min-idle-session']
                if type(v) is not int or not 0 <= v <= 64:
                    add_err('anytls_session_option_invalid', 'Proxy integer option is invalid', 'min-idle-session')
                else:
                    session_opts['min-idle-session'] = v
            raw_pw = raw.get('password')
            if type(raw_pw) is not str or not 1 <= len(raw_pw) <= 4096:
                add_err('invalid_password', 'Proxy text option is invalid', 'password')
            else:
                anytls_spec = (raw_pw, session_opts)
        if kind == 'vless' and 'reality-opts' in raw:
            raw_scv = raw.get('skip-cert-verify', False)
            if type(raw_scv) is not bool:
                add_err('invalid_boolean', 'Proxy boolean option has invalid type', 'skip-cert-verify')
            elif raw_scv:
                add_err('vless_reality_insecure_tls', 'VLESS Reality does not support skip-cert-verify: true', 'skip-cert-verify')

    # TLS static checks (excluding DNS-dependent default_name check, which waits if server is hostname).
    def check_tls_opts(sni_key: str) -> None:
        raw_scv = raw.get('skip-cert-verify', False)
        if type(raw_scv) is not bool:
            add_err('invalid_boolean', 'Proxy boolean option has invalid type', 'skip-cert-verify')
        raw_dsni = raw.get('disable-sni', False)
        if type(raw_dsni) is not bool:
            add_err('invalid_boolean', 'Proxy boolean option has invalid type', 'disable-sni')
        elif raw_dsni:
            add_err('disable_sni_forbidden', 'Insecure TLS or disabled SNI is not supported', 'disable-sni')
        if sni_key in raw:
            sn = raw[sni_key]
            if not _hostname(sn):
                try:
                    _public_ipv4(sn)
                except VPNConfigurationError as exc:
                    add_err('invalid_sni', str(exc), sni_key)
        if 'alpn' in raw:
            try:
                _validate_alpn(raw['alpn'])
            except VPNConfigurationError as exc:
                add_err('invalid_alpn', str(exc), 'alpn')
        if 'client-fingerprint' in raw:
            try:
                _validate_fingerprint(raw['client-fingerprint'])
            except VPNConfigurationError as exc:
                add_err('invalid_fingerprint', str(exc), 'client-fingerprint')

    if kind in CHAIN_ONLY_TYPES:
        raw_tls = raw.get('tls', False)
        if raw_tls is True and kind == 'http':
            check_tls_opts('sni')
    elif kind == 'ss':
        if raw.get('cipher') not in SUPPORTED_SS_CIPHERS:
            add_err('unsupported_ss_cipher', 'Unsupported Shadowsocks cipher; only reviewed AEAD ciphers are supported', 'cipher')
        if type(raw.get('password')) is not str or not 1 <= len(raw['password']) <= 4096:
            add_err('invalid_password', 'Proxy text option is invalid', 'password')
    else:
        check_tls_opts('servername' if kind == 'vless' else 'sni')

    if kind in ('tuic', 'vless'):
        try:
            _identity(raw.get('uuid'))
        except VPNConfigurationError as exc:
            add_err('invalid_uuid', str(exc), 'uuid')
    if kind in ('tuic', 'trojan', 'hysteria2'):
        if type(raw.get('password')) is not str or not 1 <= len(raw['password']) <= 4096:
            add_err('invalid_password', 'Proxy text option is invalid', 'password')

    if kind == 'tuic':
        for key, choices in (('congestion-controller', ('cubic', 'new_reno', 'bbr')),
                             ('udp-relay-mode', ('native', 'quic'))):
            if key in raw and raw[key] not in choices:
                add_err('tuic_enum_invalid', 'TUIC enumeration option is invalid', key)
        if 'reduce-rtt' in raw and type(raw['reduce-rtt']) is not bool:
            add_err('invalid_boolean', 'Proxy boolean option has invalid type', 'reduce-rtt')
        for key in ('request-timeout', 'heartbeat-interval'):
            if key in raw:
                v = raw[key]
                if type(v) is not int or not 1000 <= v <= 120000:
                    add_err('tuic_integer_invalid', 'Proxy integer option is invalid', key)
        if 'max-udp-relay-packet-size' in raw:
            v = raw['max-udp-relay-packet-size']
            if type(v) is not int or not 1200 <= v <= 65507:
                add_err('tuic_integer_invalid', 'Proxy integer option is invalid', 'max-udp-relay-packet-size')

    if kind in ('vless', 'trojan'):
        if raw.get('network', 'tcp') != 'tcp':
            add_err('unsupported_network_transport', 'Only TCP transport is supported for VLESS and Trojan', 'network')
        raw_tls = raw.get('tls', kind == 'trojan')
        if type(raw_tls) is not bool:
            add_err('invalid_boolean', 'Proxy boolean option has invalid type', 'tls')
        elif not raw_tls:
            add_err('tls_required', 'TLS is required for VLESS and Trojan', 'tls')
        if kind == 'vless':
            if raw.get('flow', '') not in ('', 'xtls-rprx-vision'):
                add_err('unsupported_vless_flow', 'Unsupported VLESS flow', 'flow')
            if 'packet-encoding' in raw and raw['packet-encoding'] != 'xudp':
                add_err('unsupported_packet_encoding', 'Unsupported VLESS packet encoding', 'packet-encoding')
            if 'reality-opts' in raw:
                reality = raw['reality-opts']
                if type(reality) is not dict or set(reality) != {'public-key', 'short-id'}:
                    add_err('reality_opts_invalid', 'VLESS Reality requires an explicit public key and short ID', 'reality-opts')
                else:
                    rkey, short_id = reality['public-key'], reality['short-id']
                    if type(rkey) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{43}', rkey):
                        add_err('reality_public_key_invalid', 'VLESS Reality public key is invalid', 'reality-opts.public-key')
                    else:
                        decoded = base64.urlsafe_b64decode(rkey + '=')
                        if len(decoded) != 32 or not any(decoded) or base64.urlsafe_b64encode(decoded).decode().rstrip('=') != rkey:
                            add_err('reality_public_key_invalid', 'VLESS Reality public key is invalid', 'reality-opts.public-key')
                    if type(short_id) is not str or not re.fullmatch(r'(?:[0-9a-fA-F]{2}){0,8}', short_id):
                        add_err('reality_short_id_invalid', 'VLESS Reality short ID is invalid', 'reality-opts.short-id')

    if kind == 'hysteria2':
        for key in ('up', 'down'):
            if key in raw:
                v = raw[key]
                if type(v) is not int or not 1 <= v <= 100000:
                    add_err('hysteria2_bandwidth_invalid', 'Proxy integer option is invalid', key)
        if 'obfs' in raw or 'obfs-password' in raw:
            if raw.get('obfs') != 'salamander':
                add_err('hysteria2_obfs_invalid', 'Hysteria2 obfuscation requires salamander and a password', 'obfs')
            elif type(raw.get('obfs-password')) is not str or not 1 <= len(raw['obfs-password']) <= 4096:
                add_err('invalid_password', 'Proxy text option is invalid', 'obfs-password')

    orig_name = None
    if 'name' in raw:
        nm = raw['name']
        if type(nm) is not str or not 1 <= len(nm) <= 256:
            add_err('invalid_node_name', 'Proxy text option is invalid', 'name')
        else:
            warnings.add(_NAME_WARNING)
            orig_name = nm

    raw_dialer = None
    if 'dialer-proxy' in raw:
        dp = raw['dialer-proxy']
        if type(dp) is not str or not 1 <= len(dp) <= 256 or not dp.strip():
            add_err('dialer_proxy_invalid', 'Proxy dialer-proxy must be a non-empty node name', 'dialer-proxy')
        elif dp.strip().lower() in _RESERVED_OUTBOUNDS:
            add_err('dialer_proxy_reserved', 'Proxy dialer-proxy cannot reference built-in outbound names', 'dialer-proxy')
        else:
            raw_dialer = dp

    return {
        'orig_index': orig_index,
        'kind': kind,
        'udp': udp,
        'name': orig_name,
        'dialer': raw_dialer,
        'chain_only_spec': chain_only_spec,
        'anytls_spec': anytls_spec,
        'yaml_line': yaml_line,
    }


def _inspect_chain_subset(
    meta_by_sub: dict[int, dict],
    count: int,
    issues: list[VPNValidationIssue],
) -> dict[int, int | None]:
    """Validate dialer-proxy links, loops, max chain length, and UDP compatibility within a subset."""
    name_counts: dict[str, int] = {}
    name_to_sub: dict[str, int] = {}
    for sub_i in range(1, count + 1):
        meta = meta_by_sub.get(sub_i)
        if meta and meta['name'] is not None:
            nm = meta['name']
            name_counts[nm] = name_counts.get(nm, 0) + 1
            name_to_sub.setdefault(nm, sub_i)

    upstream: dict[int, int | None] = {}
    for sub_i in range(1, count + 1):
        meta = meta_by_sub.get(sub_i)
        if not meta or meta['dialer'] is None:
            upstream[sub_i] = None
            continue
        dp = meta['dialer']
        orig_i = meta['orig_index']
        ln = meta['yaml_line']
        if dp not in name_counts:
            issues.append(_make_issue(
                'error', 'dialer_proxy_target_missing',
                'Proxy dialer-proxy must reference an explicit proxy node defined in proxies',
                node_index=orig_i, keypath='dialer-proxy', yaml_line=ln,
            ))
            upstream[sub_i] = None
        elif name_counts[dp] > 1:
            issues.append(_make_issue(
                'error', 'dialer_proxy_target_duplicate',
                'Proxy dialer-proxy target name is duplicated in proxies',
                node_index=orig_i, keypath='dialer-proxy', yaml_line=ln,
            ))
            upstream[sub_i] = None
        else:
            upstream[sub_i] = name_to_sub[dp]

    for sub_i in range(1, count + 1):
        meta = meta_by_sub.get(sub_i)
        if not meta:
            continue
        kind = meta['kind']
        orig_i = meta['orig_index']
        ln = meta['yaml_line']
        parent = upstream.get(sub_i)
        if kind in CHAIN_ONLY_TYPES and parent is None and meta['dialer'] is None:
            issues.append(_make_issue(
                'error', 'chain_only_requires_dialer',
                'SOCKS5 and HTTP proxies must specify dialer-proxy and cannot be used as entry nodes',
                node_index=orig_i, keypath='dialer-proxy', yaml_line=ln,
            ))
        if parent is not None:
            p_meta = meta_by_sub.get(parent)
            if p_meta and (p_meta['kind'] in CHAIN_ONLY_TYPES or p_meta['kind'] not in ENCRYPTED_TYPES):
                issues.append(_make_issue(
                    'error', 'chain_only_cannot_be_upstream',
                    'SOCKS5 and HTTP proxies can only be used as exit nodes, not as dialer-proxy upstreams',
                    node_index=orig_i, keypath='dialer-proxy', yaml_line=ln,
                ))
        seen = {sub_i}
        curr = parent
        chain_len = 1
        while curr is not None:
            if curr in seen:
                issues.append(_make_issue(
                    'error', 'dialer_proxy_loop',
                    'Proxy dialer-proxy chain must not contain loops',
                    node_index=orig_i, keypath='dialer-proxy', yaml_line=ln,
                ))
                break
            seen.add(curr)
            chain_len += 1
            if chain_len > MAX_CHAIN_NODES:
                issues.append(_make_issue(
                    'error', 'dialer_proxy_depth_exceeded',
                    'Proxy dialer-proxy chain exceeds maximum length of four nodes',
                    node_index=orig_i, keypath='dialer-proxy', yaml_line=ln,
                ))
                break
            curr = upstream.get(curr)

        needs_udp = kind in ('tuic', 'hysteria2') or (kind == 'ss' and meta['udp'])
        if needs_udp and parent is not None:
            curr = parent
            visited = {sub_i}
            while curr is not None and curr not in visited:
                visited.add(curr)
                c_meta = meta_by_sub.get(curr)
                if not c_meta:
                    break
                if c_meta['kind'] == 'anytls':
                    issues.append(_make_issue(
                        'error', 'udp_upstream_incompatible',
                        'UDP-dependent chained proxy cannot use AnyTLS as a dialer-proxy upstream',
                        node_index=orig_i, keypath='dialer-proxy', yaml_line=ln,
                    ))
                    break
                if not c_meta['udp']:
                    issues.append(_make_issue(
                        'error', 'udp_upstream_incompatible',
                        'UDP-dependent chained proxy requires upstream nodes with UDP enabled',
                        node_index=orig_i, keypath='dialer-proxy', yaml_line=ln,
                    ))
                    break
                if c_meta['kind'] in ('vless', 'trojan'):
                    break
                curr = upstream.get(curr)
    return upstream


def _inspect_and_optionally_build(
    payload,
    *,
    resolver=None,
    selected_indices=None,
    build: bool = False,
) -> tuple[VPNInspectionReport, VPNConfiguration | None]:
    if type(payload) is not dict or type(payload.get('input_mode')) is not str:
        _fail('VPN submission must choose fields or yaml input mode')
    mode = payload['input_mode']
    warnings: set[str] = set()
    yaml_lines: list[int | None] = []
    if mode == 'fields':
        if set(payload) != {'input_mode', 'nodes'}:
            _fail('Fields submission must contain only input_mode and nodes')
        _bounded_tree(payload)
        raw_nodes = payload['nodes']
    elif mode == 'yaml':
        if set(payload) != {'input_mode', 'yaml_text'}:
            _fail('YAML submission must contain only input_mode and yaml_text')
        profile, yaml_lines = _safe_yaml_with_meta(payload['yaml_text'])
        if type(profile) is not dict:
            _fail('Clash YAML must contain an explicit proxies mapping')
        # Check root/top-level dangerous directives & ignored keys (raw_nodes checked per-node).
        for key, value in profile.items():
            if key == 'proxies':
                continue
            words = set(key.lower().replace('_', '-').split('-'))
            if (key.lower() in _DANGEROUS_KEYS or
                    words & {'script', 'scripts', 'provider', 'providers', 'path', 'file'} or
                    _node_has_dangerous_directive(value)):
                _fail('Scripts, providers, downloads and file directives are not supported')
        if set(profile) - {'proxies'} - set(_IGNORED_TYPES):
            _fail('Unsupported Clash top-level settings; submit explicit nodes only')
        for key, value in profile.items():
            if key != 'proxies':
                if type(value) is not _IGNORED_TYPES[key]:
                    _fail('Uploaded Clash settings have invalid types')
                if key == 'proxy-groups':
                    for group in value:
                        if type(group) is not dict:
                            continue
                        if 'type' in group:
                            gtype = group['type']
                            if type(gtype) is not str:
                                _fail('Uploaded Clash settings have invalid types')
                            if gtype.strip().lower() == 'relay':
                                _fail('Relay proxy-groups are not supported; use node-level dialer-proxy instead')
                warnings.add(_WARNINGS.get(key, _POLICY_WARNING))
        raw_nodes = profile.get('proxies')
    else:
        _fail('VPN submission must choose fields or yaml input mode')

    if type(raw_nodes) is not list or len(raw_nodes) < 1:
        _fail('VPN submission requires one to sixteen explicit proxy nodes')
    total_nodes = len(raw_nodes)
    norm_selected = _validate_selected_indices(selected_indices, total_nodes)

    all_issues: list[VPNValidationIssue] = []
    if total_nodes > MAX_NODES and norm_selected is None:
        # Preview-all mode: inspect every node statically without calling resolver, then ask user to pick <=16 nodes.
        preview_metas: dict[int, dict] = {}
        node_issues_map: dict[int, list[VPNValidationIssue]] = {i: [] for i in range(1, total_nodes + 1)}
        for orig_i, raw in enumerate(raw_nodes, 1):
            yl = yaml_lines[orig_i - 1] if orig_i - 1 < len(yaml_lines) else None
            local_issues: list[VPNValidationIssue] = []
            meta = _inspect_node_static(
                raw, orig_i, yaml_line=yl, require_resolver=False, resolver_present=False,
                warnings=warnings, issues=local_issues,
            )
            node_issues_map[orig_i].extend(local_issues)
            all_issues.extend(local_issues)
            if meta is not None:
                preview_metas[orig_i] = meta
        chain_issues: list[VPNValidationIssue] = []
        upstream_all = _inspect_chain_subset(preview_metas, total_nodes, chain_issues)
        for iss in chain_issues:
            all_issues.append(iss)
            if iss.node_index in node_issues_map:
                node_issues_map[iss.node_index].append(iss)
        all_issues.insert(0, _make_issue(
            'error', 'too_many_nodes',
            'VPN submission requires one to sixteen explicit proxy nodes',
            node_index=None, keypath='proxies', yaml_line=None,
        ))
        node_reports = []
        for orig_i in range(1, total_nodes + 1):
            meta = preview_metas.get(orig_i)
            up_sub = upstream_all.get(orig_i)
            n_iss = tuple(node_issues_map[orig_i])
            proto = meta['kind'] if meta else None
            node_reports.append(VPNNodeReport(
                index=orig_i,
                display_label=f'节点 {orig_i:02d}',
                protocol=proto,
                dialer_proxy_index=up_sub,
                chain_exit_only=bool(proto in CHAIN_ONLY_TYPES),
                selectable=proto in KNOWN_SUPPORTED_TYPES,
                issues=n_iss,
                yaml_line=yaml_lines[orig_i - 1] if orig_i - 1 < len(yaml_lines) else None,
            ))
        report = VPNInspectionReport(
            ok=False,
            input_mode=mode,
            total_nodes=total_nodes,
            max_selectable_nodes=MAX_NODES,
            requires_subset_selection=True,
            selected_indices=None,
            issues=tuple(all_issues),
            nodes=tuple(node_reports),
            summary=None,
        )
        return report, None

    effective_indices = norm_selected if norm_selected is not None else tuple(range(1, total_nodes + 1))
    effective_count = len(effective_indices)
    sub_metas: dict[int, dict] = {}
    node_issues_map = {orig_i: [] for orig_i in effective_indices}

    for sub_i, orig_i in enumerate(effective_indices, 1):
        raw = raw_nodes[orig_i - 1]
        yl = yaml_lines[orig_i - 1] if orig_i - 1 < len(yaml_lines) else None
        local_issues = []
        meta = _inspect_node_static(
            raw, orig_i,
            yaml_line=yl,
            require_resolver=build,
            resolver_present=(resolver is not None),
            warnings=warnings,
            issues=local_issues,
        )
        node_issues_map[orig_i].extend(local_issues)
        all_issues.extend(local_issues)
        if meta is not None:
            sub_metas[sub_i] = meta

    chain_issues = []
    upstream = _inspect_chain_subset(sub_metas, effective_count, chain_issues)
    roots = [i for i in range(1, effective_count + 1) if upstream.get(i) is None and i in sub_metas]
    transits = {u for u in upstream.values() if u is not None}
    exits = [i for i in range(1, effective_count + 1) if i not in transits and i in sub_metas]
    if sub_metas and not chain_issues and (not roots or not exits):
        chain_issues.append(_make_issue(
            'error', 'chain_empty_root_or_exit',
            'Proxy dialer-proxy chain must have at least one entry and one exit node',
            node_index=None, keypath='proxies',
        ))
    for iss in chain_issues:
        all_issues.append(iss)
        if iss.node_index in node_issues_map:
            node_issues_map[iss.node_index].append(iss)

    static_errors = [iss for iss in all_issues if iss.severity == 'error']
    if static_errors or not build:
        node_reports = []
        for sub_i, orig_i in enumerate(effective_indices, 1):
            meta = sub_metas.get(sub_i)
            up_sub = upstream.get(sub_i)
            up_orig = sub_metas[up_sub]['orig_index'] if (up_sub is not None and up_sub in sub_metas) else None
            proto = meta['kind'] if meta else None
            node_reports.append(VPNNodeReport(
                index=orig_i,
                display_label=f'节点 {orig_i:02d}',
                protocol=proto,
                dialer_proxy_index=up_orig,
                chain_exit_only=bool(proto in CHAIN_ONLY_TYPES),
                selectable=proto in KNOWN_SUPPORTED_TYPES,
                issues=tuple(node_issues_map[orig_i]),
                yaml_line=yaml_lines[orig_i - 1] if orig_i - 1 < len(yaml_lines) else None,
            ))
        ok_flag = not any(iss.severity == 'error' for iss in all_issues)
        report = VPNInspectionReport(
            ok=ok_flag,
            input_mode=mode,
            total_nodes=total_nodes,
            max_selectable_nodes=MAX_NODES,
            requires_subset_selection=total_nodes > MAX_NODES,
            selected_indices=norm_selected,
            issues=tuple(all_issues),
            nodes=tuple(node_reports),
            summary=None,
        )
        return report, None

    # Phase 2: all static checks passed and build=True -> resolve endpoints & assemble config.
    nodes, endpoints, cache = [], set(), {}
    root_addrs, chained_addrs = set(), set()
    has_chain = False
    phase2_errors: list[VPNValidationIssue] = []

    for sub_i, orig_i in enumerate(effective_indices, 1):
        raw = raw_nodes[orig_i - 1]
        meta = sub_metas[sub_i]
        up = upstream[sub_i]
        yl = yaml_lines[orig_i - 1] if orig_i - 1 < len(yaml_lines) else None
        try:
            node, node_endpoints, addr = _node(
                raw, sub_i, up, meta['udp'], meta['chain_only_spec'], meta['anytls_spec'], resolver, cache, warnings,
            )
            nodes.append(node)
            if up is None:
                endpoints.update(node_endpoints)
                root_addrs.add(addr)
            else:
                has_chain = True
                chained_addrs.add(addr)
        except VPNConfigurationError as exc:
            msg = str(exc)
            code = 'dns_resolution_failed' if ('resolution' in msg or 'Resolver' in msg or 'DNS' in msg or 'globally routable' in msg) else 'node_validation_failed'
            iss = _make_issue('error', code, msg, node_index=orig_i, keypath='server', yaml_line=yl)
            phase2_errors.append(iss)
            all_issues.append(iss)
            node_issues_map[orig_i].append(iss)

    if not phase2_errors and (root_addrs & chained_addrs):
        err_iss = _make_issue(
            'error', 'shared_root_and_chain_endpoint',
            'Chained proxy nodes must not share an endpoint address and port with an entry node',
            node_index=None, keypath='proxies',
        )
        phase2_errors.append(err_iss)
        all_issues.append(err_iss)

    if not phase2_errors and not endpoints:
        err_iss = _make_issue(
            'error', 'empty_entry_endpoints',
            'VPN submission requires at least one entry proxy node',
            node_index=None, keypath='proxies',
        )
        phase2_errors.append(err_iss)
        all_issues.append(err_iss)

    if phase2_errors:
        node_reports = []
        for sub_i, orig_i in enumerate(effective_indices, 1):
            meta = sub_metas[sub_i]
            up_sub = upstream.get(sub_i)
            up_orig = sub_metas[up_sub]['orig_index'] if (up_sub is not None and up_sub in sub_metas) else None
            node_reports.append(VPNNodeReport(
                index=orig_i,
                display_label=f'节点 {orig_i:02d}',
                protocol=meta['kind'],
                dialer_proxy_index=up_orig,
                chain_exit_only=bool(meta['kind'] in CHAIN_ONLY_TYPES),
                selectable=True,
                issues=tuple(node_issues_map[orig_i]),
                yaml_line=yaml_lines[orig_i - 1] if orig_i - 1 < len(yaml_lines) else None,
            ))
        report = VPNInspectionReport(
            ok=False,
            input_mode=mode,
            total_nodes=total_nodes,
            max_selectable_nodes=MAX_NODES,
            requires_subset_selection=total_nodes > MAX_NODES,
            selected_indices=norm_selected,
            issues=tuple(all_issues),
            nodes=tuple(node_reports),
            summary=None,
        )
        return report, None

    if has_chain:
        warnings.add(_CHAIN_WARNING)
    summary = {'node_count': len(nodes), 'endpoint_count': len(endpoints),
               'protocols': sorted({node['type'] for node in nodes}),
               'warnings': sorted(warnings),
               'normalization_required': bool(warnings)}
    cfg = VPNConfiguration(_guest_policy(nodes), tuple(sorted(endpoints)), summary)
    node_reports = []
    for sub_i, orig_i in enumerate(effective_indices, 1):
        meta = sub_metas[sub_i]
        up_sub = upstream.get(sub_i)
        up_orig = sub_metas[up_sub]['orig_index'] if (up_sub is not None and up_sub in sub_metas) else None
        node_reports.append(VPNNodeReport(
            index=orig_i,
            display_label=f'节点 {orig_i:02d}',
            protocol=meta['kind'],
            dialer_proxy_index=up_orig,
            chain_exit_only=bool(meta['kind'] in CHAIN_ONLY_TYPES),
            selectable=True,
            issues=tuple(node_issues_map[orig_i]),
            yaml_line=yaml_lines[orig_i - 1] if orig_i - 1 < len(yaml_lines) else None,
        ))
    report = VPNInspectionReport(
        ok=True,
        input_mode=mode,
        total_nodes=total_nodes,
        max_selectable_nodes=MAX_NODES,
        requires_subset_selection=total_nodes > MAX_NODES,
        selected_indices=norm_selected,
        issues=tuple(all_issues),
        nodes=tuple(node_reports),
        summary=summary,
    )
    return report, cfg


def inspect_submission(payload, *, resolver=None, selected_indices=None) -> VPNInspectionReport:
    """Validate and aggregate all node/schema diagnostics without resolving DNS unless resolver is supplied."""
    try:
        report, _ = _inspect_and_optionally_build(payload, resolver=resolver, selected_indices=selected_indices, build=False)
        return report
    except VPNConfigurationError:
        raise
    except Exception:
        _fail('VPN submission is invalid or could not be safely processed')


def parse_submission(payload, *, resolver=None, selected_indices=None):
    """Validate fields or Clash YAML and return a redacted frozen result.

    resolver, when supplied, is called with an ASCII lowercase hostname and must
    return a list/tuple of 1..16 global IPv4 strings. EVERY answer is validated;
    the smallest address is pinned, with the original/explicit TLS name retained.
    This module does not create a resolver or perform any network operations.
    All external exceptions are converted to constant sanitized public errors.
    """
    try:
        return _parse_submission(payload, resolver, selected_indices=selected_indices)
    except VPNConfigurationError:
        raise
    except Exception:
        _fail('VPN submission is invalid or could not be safely processed')


def _parse_submission(payload, resolver, *, selected_indices=None):
    report, cfg = _inspect_and_optionally_build(payload, resolver=resolver, selected_indices=selected_indices, build=True)
    if cfg is not None:
        return cfg
    first_err = next((iss for iss in report.issues if iss.severity == 'error'), None)
    msg = first_err.message if first_err is not None else 'VPN submission is invalid or could not be safely processed'
    code = first_err.code if first_err is not None else 'vpn_validation_failed'
    raise VPNConfigurationError(msg, code=code, details=report.to_details_dict()) from None
