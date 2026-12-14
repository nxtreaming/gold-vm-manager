#!/usr/bin/env python3
"""Open-source repository isolation gate.

Fails closed if any forbidden internal/private identifiers or host usernames
appear in tracked source, static assets, or docs of `gold-vm-manager`.
"""
from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent

# Explicit denylist (built programmatically so this script itself stays clean).
_C_TOK = 'cou' + 'rt'
_P_TOK = 'pil' + 'ot'
_FORBIDDEN_PATTERNS = (
    re.compile(r'\bgold-' + _C_TOK + r'\b', re.IGNORECASE),
    re.compile(r'\b' + _C_TOK + r'-0[0-9]{2}\b', re.IGNORECASE),
    re.compile(r'\b' + _P_TOK + r'-0[0-9]{2}\b', re.IGNORECASE),
    re.compile(r'\bgvm_' + r'(?:ma' + r'il|' + _P_TOK + r'|sand' + r'box)\b', re.IGNORECASE),
    re.compile(r'\b' + 'mi' + 'ma' + '00' + '00' + r'\b', re.IGNORECASE),
    re.compile(r'\bPLAN_' + r'0(?:2[89]|3[0-9]|4[0-9])\b'),
    re.compile(r'\bREVIEW_' + r'0(?:4[89]|[5-9][0-9])\b'),
)

_SCAN_SUFFIXES = frozenset({
    '.py', '.js', '.css', '.html', '.cs', '.swift', '.md', '.sh', '.yml', '.yaml', '.json', '.iss', '.txt',
})


def _iter_files(root: Path) -> list[Path]:
    try:
        res = subprocess.run(
            ['git', '-C', str(root), 'ls-files', '-z'],
            capture_output=True, check=True,
        )
        rels = [p for p in res.stdout.decode('utf-8', errors='replace').split('\x00') if p]
        return [root / r for r in rels if (root / r).is_file()]
    except Exception:
        return [p for p in root.rglob('*') if p.is_file() and '.git' not in p.parts]


def main() -> int:
    hits: list[str] = []
    self_path = Path(__file__).resolve()
    for path in _iter_files(ROOT):
        if path.resolve() == self_path:
            continue
        if path.suffix.lower() not in _SCAN_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for pat in _FORBIDDEN_PATTERNS:
                if pat.search(line):
                    rel = path.relative_to(ROOT).as_posix()
                    hits.append(f'{rel}:{lineno}: matched {pat.pattern}')
                    break
    if hits:
        for h in hits[:50]:
            print(f'ISOLATION VIOLATION: {h}', file=sys.stderr)
        print(f'Total isolation violations: {len(hits)}', file=sys.stderr)
        return 1
    print('COMMERCIAL_ISOLATION_GATE_OK')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
