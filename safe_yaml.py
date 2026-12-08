"""Strict, fail-closed pure-Python safe YAML parser for Clash/Mihomo profiles.

Enforces the exact same security invariants as `_RUBY_YAML` in `vpn_config.py`:
- UTF-8 input bounded to 256 KiB
- Single YAML document only
- Bounded node count (<= 8192) and nesting depth (<= 18)
- Rejects anchors (&), aliases (*), tags (!), merge keys (<<), duplicate keys,
  non-string mapping keys, floats, and unquoted ISO dates
- Supports block mappings/sequences, compact `- key: val` sequence items,
  inline flow mappings `{...}` / sequences `[...]`, quoted strings, and comments.
"""
from __future__ import annotations

import re

MAX_INPUT_BYTES = 256 * 1024
MAX_NODES = 8192
MAX_DEPTH = 18
MAX_KEY_BYTES = 256

_INT_RE = re.compile(r'^[+-]?(?:0|[1-9][0-9]*)$')
_LEADING_ZERO_INT_RE = re.compile(r'^[+-]?0[0-9_]+$')
_UNDERSCORE_INT_RE = re.compile(r'^[+-]?[0-9][0-9_]*_[0-9_]*$')
_AMBIGUOUS_YAML11_BOOLS = frozenset({'yes', 'no', 'on', 'off', 'y', 'n'})
_HEX2_RE = re.compile(r'^[0-9a-fA-F]{2}$')
_HEX4_RE = re.compile(r'^[0-9a-fA-F]{4}$')
_HEX8_RE = re.compile(r'^[0-9a-fA-F]{8}$')
_FLOAT_RE = re.compile(
    r'^[+-]?(?:[0-9]+\.[0-9]*(?:[eE][+-]?[0-9]+)?|\.[0-9]+(?:[eE][+-]?[0-9]+)?|[0-9]+[eE][+-]?[0-9]+)$'
)
_SPECIAL_FLOAT_RE = re.compile(r'^[+-]?\.(?:inf|Inf|INF|nan|NaN|NAN)$')
_DATE_RE = re.compile(r'^\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}:\d{2}.*)?$')
_OCT_HEX_RE = re.compile(r'^[+-]?(?:0x[0-9a-fA-F]+|0o[0-7]+)$')
_SEXAGESIMAL_RE = re.compile(r'^[+-]?[0-9]+(?::[0-5]?[0-9])+(?:\.[0-9]+)?$')


class SafeYAMLError(ValueError):
    """Raised on any malformed or disallowed YAML construct."""


class _Budget:
    def __init__(self) -> None:
        self.nodes = 0

    def bump(self, depth: int) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES or depth > MAX_DEPTH:
            raise SafeYAMLError('YAML structural limit exceeded')


def _strip_comment(line: str) -> str:
    """Strip an unquoted `# ...` comment from a line."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == '\\':
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == '#' and (i == 0 or line[i - 1] in (' ', '\t')):
                return line[:i].rstrip()
        i += 1
    if in_single or in_double:
        raise SafeYAMLError('Unterminated quoted string')
    return line.rstrip()


def _parse_double_quoted(text: str, pos: int) -> tuple[str, int]:
    assert text[pos] == '"'
    pos += 1
    out: list[str] = []
    n = len(text)
    escapes = {
        '"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f',
        'n': '\n', 'r': '\r', 't': '\t', '0': '\x00', ' ': ' ',
    }
    while pos < n:
        ch = text[pos]
        if ch == '"':
            return ''.join(out), pos + 1
        if ch == '\\':
            pos += 1
            if pos >= n:
                raise SafeYAMLError('Incomplete escape sequence')
            esc = text[pos]
            if esc in escapes:
                out.append(escapes[esc])
                pos += 1
            elif esc == 'x':
                hex_str = text[pos + 1:pos + 3]
                if not _HEX2_RE.fullmatch(hex_str):
                    raise SafeYAMLError('Invalid \\x hex escape')
                out.append(chr(int(hex_str, 16)))
                pos += 3
            elif esc == 'u':
                hex_str = text[pos + 1:pos + 5]
                if not _HEX4_RE.fullmatch(hex_str):
                    raise SafeYAMLError('Invalid \\u hex escape')
                cp = int(hex_str, 16)
                if 0xD800 <= cp <= 0xDFFF:
                    raise SafeYAMLError('Unicode surrogate code point rejected')
                out.append(chr(cp))
                pos += 5
            elif esc == 'U':
                hex_str = text[pos + 1:pos + 9]
                if not _HEX8_RE.fullmatch(hex_str):
                    raise SafeYAMLError('Invalid \\U hex escape')
                cp = int(hex_str, 16)
                if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                    raise SafeYAMLError('Unicode code point out of range or surrogate')
                out.append(chr(cp))
                pos += 9
            else:
                raise SafeYAMLError('Unsupported escape sequence')
        else:
            out.append(ch)
            pos += 1
    raise SafeYAMLError('Unterminated double-quoted string')


def _parse_single_quoted(text: str, pos: int) -> tuple[str, int]:
    assert text[pos] == "'"
    pos += 1
    out: list[str] = []
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == "'":
            if pos + 1 < n and text[pos + 1] == "'":
                out.append("'")
                pos += 2
                continue
            return ''.join(out), pos + 1
        out.append(ch)
        pos += 1
    raise SafeYAMLError('Unterminated single-quoted string')


def _reject_yaml_directives(token: str) -> None:
    if not token:
        return
    if token[0] in ('&', '*', '!', '%', '@', '`'):
        raise SafeYAMLError('Disallowed YAML anchor, alias, or tag')


def _parse_plain_scalar(raw: str, *, as_key: bool = False):
    s = raw.strip()
    if not s:
        if as_key:
            raise SafeYAMLError('Empty mapping key')
        return None
    _reject_yaml_directives(s)
    # Reject inline anchor/tag prefixes like `&a foo` or `!str foo`
    if re.search(r'(?:^|\s)[&*!]\S', s):
        raise SafeYAMLError('Disallowed YAML anchor, alias, or tag')
    low = s.lower()
    if low in ('null', '~'):
        if as_key:
            raise SafeYAMLError('Null mapping key rejected')
        return None
    if low in ('true', 'false'):
        if as_key:
            raise SafeYAMLError('Boolean mapping key rejected')
        return low == 'true'
    if low in _AMBIGUOUS_YAML11_BOOLS:
        raise SafeYAMLError('Ambiguous YAML 1.1 boolean scalar rejected; quote it or use true/false')
    if _INT_RE.fullmatch(s):
        if as_key:
            raise SafeYAMLError('Integer mapping key rejected')
        return int(s, 10)
    if _LEADING_ZERO_INT_RE.fullmatch(s) or _UNDERSCORE_INT_RE.fullmatch(s):
        raise SafeYAMLError('Ambiguous numeric literal rejected')
    if _OCT_HEX_RE.fullmatch(s):
        raise SafeYAMLError('Ambiguous non-decimal integer literal rejected')
    if _SEXAGESIMAL_RE.fullmatch(s):
        raise SafeYAMLError('Ambiguous YAML 1.1 sexagesimal literal rejected; quote it')
    if _FLOAT_RE.fullmatch(s) or _SPECIAL_FLOAT_RE.fullmatch(s):
        raise SafeYAMLError('Float values are not permitted')
    if _DATE_RE.fullmatch(s):
        raise SafeYAMLError('Unquoted date/timestamp values are not permitted')
    if as_key:
        if s == '<<' or len(s.encode('utf-8')) > MAX_KEY_BYTES:
            raise SafeYAMLError('Invalid mapping key')
    return s


def _parse_scalar(raw: str, *, as_key: bool = False):
    s = raw.strip()
    if not s:
        if as_key:
            raise SafeYAMLError('Empty mapping key')
        return None
    if s[0] == '"':
        val, end = _parse_double_quoted(s, 0)
        if s[end:].strip():
            raise SafeYAMLError('Trailing characters after double-quoted scalar')
        if as_key and (val == '<<' or len(val.encode('utf-8')) > MAX_KEY_BYTES):
            raise SafeYAMLError('Invalid mapping key')
        return val
    if s[0] == "'":
        val, end = _parse_single_quoted(s, 0)
        if s[end:].strip():
            raise SafeYAMLError('Trailing characters after single-quoted scalar')
        if as_key and (val == '<<' or len(val.encode('utf-8')) > MAX_KEY_BYTES):
            raise SafeYAMLError('Invalid mapping key')
        return val
    return _parse_plain_scalar(s, as_key=as_key)


def _find_mapping_colon(text: str) -> int:
    """Find the top-level `:` separating key and value in a block mapping line, or -1."""
    in_single = False
    in_double = False
    bracket_depth = 0
    brace_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == '\\':
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == '[':
                bracket_depth += 1
            elif ch == ']':
                bracket_depth -= 1
            elif ch == '{':
                brace_depth += 1
            elif ch == '}':
                brace_depth -= 1
            elif ch == ':' and bracket_depth == 0 and brace_depth == 0:
                if i + 1 == n or text[i + 1] in (' ', '\t'):
                    return i
        i += 1
    return -1


class _FlowParser:
    """Recursive-descent parser for YAML inline flow collections `[...]` and `{...}`."""

    def __init__(self, text: str, budget: _Budget, depth: int) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.budget = budget
        self.base_depth = depth

    def _skip_ws(self) -> None:
        while self.pos < self.n and self.text[self.pos] in (' ', '\t', '\r', '\n'):
            self.pos += 1

    def parse(self):
        self._skip_ws()
        val = self._parse_value(self.base_depth)
        self._skip_ws()
        if self.pos != self.n:
            raise SafeYAMLError('Trailing content in flow collection')
        return val

    def _parse_value(self, depth: int):
        self._skip_ws()
        if self.pos >= self.n:
            raise SafeYAMLError('Unexpected end of flow value')
        ch = self.text[self.pos]
        if ch == '{':
            return self._parse_mapping(depth)
        if ch == '[':
            return self._parse_sequence(depth)
        if ch == '"':
            self.budget.bump(depth)
            val, self.pos = _parse_double_quoted(self.text, self.pos)
            return val
        if ch == "'":
            self.budget.bump(depth)
            val, self.pos = _parse_single_quoted(self.text, self.pos)
            return val
        _reject_yaml_directives(ch)
        self.budget.bump(depth)
        start = self.pos
        while self.pos < self.n and self.text[self.pos] not in (',', ']', '}'):
            self.pos += 1
        raw_val = self.text[start:self.pos]
        if ': ' in raw_val or raw_val.rstrip().endswith(':'):
            raise SafeYAMLError('Ambiguous mapping syntax inside flow scalar rejected')
        return _parse_plain_scalar(raw_val, as_key=False)

    def _parse_key(self, depth: int) -> str:
        self._skip_ws()
        if self.pos >= self.n:
            raise SafeYAMLError('Unexpected end of flow mapping key')
        ch = self.text[self.pos]
        self.budget.bump(depth)
        if ch == '"':
            val, self.pos = _parse_double_quoted(self.text, self.pos)
            if val == '<<' or len(val.encode('utf-8')) > MAX_KEY_BYTES:
                raise SafeYAMLError('Invalid mapping key')
            return val
        if ch == "'":
            val, self.pos = _parse_single_quoted(self.text, self.pos)
            if val == '<<' or len(val.encode('utf-8')) > MAX_KEY_BYTES:
                raise SafeYAMLError('Invalid mapping key')
            return val
        _reject_yaml_directives(ch)
        start = self.pos
        while self.pos < self.n:
            c = self.text[self.pos]
            if c == ':' and (self.pos + 1 == self.n or self.text[self.pos + 1] in (' ', '\t', ',', '}', ']', '\n', '\r')):
                break
            if c in ('{', '}', '[', ']', ','):
                raise SafeYAMLError('Invalid character in flow mapping key')
            self.pos += 1
        key = _parse_plain_scalar(self.text[start:self.pos], as_key=True)
        if type(key) is not str:
            raise SafeYAMLError('Mapping key must be string')
        return key

    def _parse_mapping(self, depth: int) -> dict:
        self.budget.bump(depth)
        assert self.text[self.pos] == '{'
        self.pos += 1
        result: dict = {}
        self._skip_ws()
        if self.pos < self.n and self.text[self.pos] == '}':
            self.pos += 1
            return result
        while True:
            key = self._parse_key(depth + 1)
            self._skip_ws()
            if self.pos >= self.n or self.text[self.pos] != ':':
                raise SafeYAMLError('Expected ":" in flow mapping')
            self.pos += 1
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] in (',', '}'):
                self.budget.bump(depth + 1)
                val = None
            else:
                val = self._parse_value(depth + 1)
            if key in result:
                raise SafeYAMLError('Duplicate key in flow mapping')
            result[key] = val
            self._skip_ws()
            if self.pos >= self.n:
                raise SafeYAMLError('Unterminated flow mapping')
            if self.text[self.pos] == ',':
                self.pos += 1
                self._skip_ws()
                if self.pos < self.n and self.text[self.pos] == '}':
                    self.pos += 1
                    return result
                continue
            if self.text[self.pos] == '}':
                self.pos += 1
                return result
            raise SafeYAMLError('Expected "," or "}" in flow mapping')

    def _parse_sequence(self, depth: int) -> list:
        self.budget.bump(depth)
        assert self.text[self.pos] == '['
        self.pos += 1
        result: list = []
        self._skip_ws()
        if self.pos < self.n and self.text[self.pos] == ']':
            self.pos += 1
            return result
        while True:
            result.append(self._parse_value(depth + 1))
            self._skip_ws()
            if self.pos >= self.n:
                raise SafeYAMLError('Unterminated flow sequence')
            if self.text[self.pos] == ',':
                self.pos += 1
                self._skip_ws()
                if self.pos < self.n and self.text[self.pos] == ']':
                    self.pos += 1
                    return result
                continue
            if self.text[self.pos] == ']':
                self.pos += 1
                return result
            raise SafeYAMLError('Expected "," or "]" in flow sequence')


def _is_balanced_flow(text: str) -> bool:
    in_single = False
    in_double = False
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == '\\':
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch in ('{', '['):
                depth += 1
            elif ch in ('}', ']'):
                depth -= 1
                if depth < 0:
                    raise SafeYAMLError('Unbalanced closing bracket/brace')
        i += 1
    return not in_single and not in_double and depth == 0


class _BlockParser:
    def __init__(self, lines: list[tuple[int, str]], budget: _Budget) -> None:
        self.lines = lines
        self.n = len(lines)
        self.idx = 0
        self.budget = budget

    def _collect_flow(self, first_text: str) -> str:
        parts = [first_text]
        joined = first_text
        while not _is_balanced_flow(joined):
            if self.idx >= self.n:
                raise SafeYAMLError('Unterminated multi-line flow collection')
            _indent, nxt = self.lines[self.idx]
            self.idx += 1
            parts.append(nxt)
            joined = ' '.join(parts)
        return joined

    def _parse_inline_value(self, raw: str, depth: int):
        s = raw.strip()
        if not s:
            self.budget.bump(depth)
            return None
        if s[0] in ('{', '['):
            full = self._collect_flow(s)
            return _FlowParser(full, self.budget, depth).parse()
        if s[0] in ('|', '>'):
            raise SafeYAMLError('Block scalar indicators are not supported in strict Clash YAML')
        self.budget.bump(depth)
        return _parse_scalar(s, as_key=False)

    def parse_node(self, min_indent: int, depth: int):
        if self.idx >= self.n:
            return None
        indent, content = self.lines[self.idx]
        if indent < min_indent:
            return None
        if content == '-' or content.startswith('- '):
            return self._parse_sequence(indent, depth)
        if content[0] in ('{', '['):
            self.idx += 1
            full = self._collect_flow(content)
            return _FlowParser(full, self.budget, depth).parse()
        colon = _find_mapping_colon(content)
        if colon >= 0:
            return self._parse_mapping(indent, depth)
        self.idx += 1
        return self._parse_inline_value(content, depth)

    def _parse_mapping(self, map_indent: int, depth: int, initial_pairs: list[tuple[str, object]] | None = None) -> dict:
        self.budget.bump(depth)
        result: dict = {}
        if initial_pairs:
            for k, v in initial_pairs:
                if k in result:
                    raise SafeYAMLError('Duplicate mapping key')
                result[k] = v

        while self.idx < self.n:
            indent, content = self.lines[self.idx]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise SafeYAMLError('Unexpected indentation in mapping')
            if content == '-' or content.startswith('- '):
                break
            colon = _find_mapping_colon(content)
            if colon < 0:
                raise SafeYAMLError('Expected mapping entry "key: value"')
            key_raw = content[:colon]
            val_raw = content[colon + 1:].strip()
            key = _parse_scalar(key_raw, as_key=True)
            if type(key) is not str:
                raise SafeYAMLError('Mapping key must be string')
            if key in result:
                raise SafeYAMLError('Duplicate mapping key')
            self.budget.bump(depth + 1)
            self.idx += 1
            if val_raw:
                result[key] = self._parse_inline_value(val_raw, depth + 1)
            else:
                if self.idx < self.n:
                    nxt_indent, nxt_content = self.lines[self.idx]
                    if nxt_indent > map_indent or (
                        nxt_indent == map_indent and (nxt_content == '-' or nxt_content.startswith('- '))
                    ):
                        result[key] = self.parse_node(nxt_indent, depth + 1)
                    else:
                        self.budget.bump(depth + 1)
                        result[key] = None
                else:
                    self.budget.bump(depth + 1)
                    result[key] = None
        return result

    def _parse_sequence(self, seq_indent: int, depth: int) -> list:
        self.budget.bump(depth)
        items: list = []
        while self.idx < self.n:
            indent, content = self.lines[self.idx]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise SafeYAMLError('Unexpected indentation in sequence')
            if not (content == '-' or content.startswith('- ')):
                break
            after_dash = content[1:]
            stripped = after_dash.lstrip(' ')
            leading_spaces = len(after_dash) - len(stripped)
            self.idx += 1
            if not stripped:
                if self.idx < self.n and self.lines[self.idx][0] > seq_indent:
                    items.append(self.parse_node(self.lines[self.idx][0], depth + 1))
                else:
                    self.budget.bump(depth + 1)
                    items.append(None)
                continue

            item_indent = seq_indent + 1 + leading_spaces
            if stripped[0] in ('{', '['):
                full = self._collect_flow(stripped)
                items.append(_FlowParser(full, self.budget, depth + 1).parse())
                continue
            if stripped == '-' or stripped.startswith('- '):
                # Nested compact sequence `- - a`
                self.lines.insert(self.idx, (item_indent, stripped))
                self.n += 1
                items.append(self._parse_sequence(item_indent, depth + 1))
                continue

            colon = _find_mapping_colon(stripped)
            if colon >= 0:
                key_raw = stripped[:colon]
                val_raw = stripped[colon + 1:].strip()
                key = _parse_scalar(key_raw, as_key=True)
                if type(key) is not str:
                    raise SafeYAMLError('Mapping key must be string')
                self.budget.bump(depth + 2)
                if val_raw:
                    first_val = self._parse_inline_value(val_raw, depth + 2)
                elif self.idx < self.n and self.lines[self.idx][0] > item_indent:
                    first_val = self.parse_node(self.lines[self.idx][0], depth + 2)
                elif self.idx < self.n and self.lines[self.idx][0] == item_indent and (
                    self.lines[self.idx][1] == '-' or self.lines[self.idx][1].startswith('- ')
                ):
                    first_val = self.parse_node(item_indent, depth + 2)
                else:
                    self.budget.bump(depth + 2)
                    first_val = None
                items.append(self._parse_mapping(item_indent, depth + 1, initial_pairs=[(key, first_val)]))
            else:
                items.append(self._parse_inline_value(stripped, depth + 1))
        return items


def safe_load_yaml(text: str):
    """Parse a single YAML document into plain Python types under strict safety limits."""
    if type(text) is not str or not text:
        raise SafeYAMLError('YAML input is empty')
    raw_bytes = text.encode('utf-8')
    if len(raw_bytes) > MAX_INPUT_BYTES:
        raise SafeYAMLError('YAML input exceeds 256 KiB limit')
    if any((ord(c) < 32 and c not in ('\n', '\r', '\t')) or ord(c) == 127 for c in text):
        raise SafeYAMLError('YAML contains disallowed control characters')

    normalized = text.replace('\r\n', '\n').replace('\r', '\n')
    logical_lines: list[tuple[int, str]] = []
    seen_doc_start = False
    seen_doc_end = False

    for raw_line in normalized.split('\n'):
        if '\t' in raw_line[:len(raw_line) - len(raw_line.lstrip(' \t'))]:
            raise SafeYAMLError('Tab indentation is not allowed in YAML')
        stripped_full = _strip_comment(raw_line)
        if not stripped_full.strip():
            continue
        indent = len(stripped_full) - len(stripped_full.lstrip(' '))
        content = stripped_full[indent:]

        if indent == 0 and content.startswith('%'):
            raise SafeYAMLError('YAML directives are not allowed')
        if indent == 0 and (content == '---' or content.startswith('--- ')):
            if seen_doc_start or logical_lines or seen_doc_end:
                raise SafeYAMLError('Multiple YAML documents are not allowed')
            seen_doc_start = True
            rest = content[3:].strip()
            if rest:
                logical_lines.append((0, rest))
            continue
        if indent == 0 and (content == '...' or content.startswith('... ')):
            if seen_doc_end:
                raise SafeYAMLError('Multiple YAML document end markers')
            seen_doc_end = True
            continue
        if seen_doc_end:
            raise SafeYAMLError('Content after YAML document end marker is not allowed')

        logical_lines.append((indent, content))

    if not logical_lines:
        raise SafeYAMLError('YAML document is empty')

    budget = _Budget()
    parser = _BlockParser(logical_lines, budget)
    value = parser.parse_node(logical_lines[0][0], 0)
    if parser.idx != parser.n:
        raise SafeYAMLError('Unexpected trailing YAML content')
    return value
