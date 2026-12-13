"""Unit tests for G01 safe_yaml physical line tracking and closed error codes."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import safe_yaml


class SafeYamlLineTrackingTests(unittest.TestCase):
    def test_proxy_lines_skip_comments_and_blank_lines(self):
        yaml_text = (
            "# header comment\n"
            "\n"
            "proxies:\n"
            "  # node 1 comment\n"
            "  - name: n1\n"
            "    type: trojan\n"
            "    server: 1.2.3.4\n"
            "    port: 443\n"
            "    password: pw\n"
            "\n"
            "  - name: n2\n"
            "    type: anytls\n"
            "    server: 8.8.8.8\n"
            "    port: 443\n"
            "    password: pw2\n"
        )
        val, meta = safe_yaml.safe_load_yaml_with_meta(yaml_text)
        self.assertEqual(len(val['proxies']), 2)
        self.assertEqual(meta['proxy_lines'], [5, 11])
        self.assertEqual(safe_yaml.safe_load_yaml(yaml_text), val)

    def test_error_codes_and_exact_physical_lines(self):
        cases = [
            ('proxies:\n  - name: a\n    name: b\n', 'yaml_duplicate_key', 3),
            ('proxies:\n\t- name: a\n', 'yaml_tab_indentation', 2),
            ('%YAML 1.2\nproxies: []\n', 'yaml_directive_disallowed', 1),
            ('proxies:\n  - name: &anc a\n', 'yaml_anchor_alias', 2),
            ('proxies:\n  - name: !str a\n', 'yaml_tag_disallowed', 2),
            ('proxies:\n  - <<:\n      a: 1\n', 'yaml_merge_key', 2),
            ('proxies:\n  - udp: yes\n', 'yaml_ambiguous_boolean', 2),
            ('proxies:\n  - port: 443.5\n', 'yaml_float_disallowed', 2),
            ('proxies:\n  - dt: 2026-12-13\n', 'yaml_date_disallowed', 2),
            ('proxies:\n  - name: "unterminated\n', 'yaml_unterminated_quote', 2),
        ]
        for text, expected_code, expected_line in cases:
            with self.subTest(code=expected_code):
                with self.assertRaises(safe_yaml.SafeYAMLError) as ctx:
                    safe_yaml.safe_load_yaml_with_meta(text)
                self.assertEqual(ctx.exception.code, expected_code)
                self.assertEqual(ctx.exception.line, expected_line)

        with self.assertRaises(safe_yaml.SafeYAMLError) as ctx_empty:
            safe_yaml.safe_load_yaml_with_meta('# only comment\n\n')
        self.assertEqual(ctx_empty.exception.code, 'yaml_empty')
        self.assertIsNone(ctx_empty.exception.line)

    def test_clamp_line_bounds(self):
        self.assertIsNone(safe_yaml._clamp_line(None, 5))
        self.assertEqual(safe_yaml._clamp_line(0, 5), 1)
        self.assertEqual(safe_yaml._clamp_line(99, 5), 5)


if __name__ == '__main__':
    unittest.main()
