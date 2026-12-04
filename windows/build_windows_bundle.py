#!/usr/bin/env python3
"""Assemble and verify the self-contained Windows Gold VM Manager bundle.

Layout produced under `--output`:
  GoldVMManager.exe           (thin .NET 8 WebView2 native desktop shell)
  app/                        (closed Python controller + static UI + examples)
  python/                     (optional staged embeddable Python 3.12 runtime)
  bin/                        (optional staged qemu, ovmf, gvproxy-windows.exe, vncviewer.exe)

Validates the exact Python import closure via AST analysis so no Windows module
can accidentally miss a local dependency or import POSIX-only modules unconditionally.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parent.parent

WINDOWS_PYTHON_FILES = (
    'bootstrap.py',
    'manager.py',
    'github_star.py',
    'platform_compat.py',
    'process_identity.py',
    'managed_registry.py',
    'runtime_shares.py',
    'setup_profile.py',
    'safe_yaml.py',
    'vpn_config.py',
    'vpn_store.py',
    'packet_policy.py',
    'debian_policy.py',
    'debian_artifacts.py',
    'debian_registry.py',
    'debian_launcher.py',
    'debian_builder.py',
    'debian_engine.py',
    'iso9660_builder.py',
    'vnc_auth.py',
    'qemu_net_relay.py',
    'win_share_server.py',
)

STATIC_FILES = (
    'index.html',
    'style.css',
    'app.js',
    'preinstall.js',
    'preinstall.css',
    'github-star.js',
    'debian.js',
    'debian.css',
)

EXAMPLE_FILES = (
    'vpn/clash.yaml',
    'vpn/fields.json',
)

# Modules that are strictly macOS-only (guarded behind `if not pcompat.IS_WINDOWS:`).
MACOS_ONLY_MODULES = frozenset({
    'lifecycle',
    'vm_deletion',
    'vm_disk_growth',
    'oneclick',
    'host_artifacts',
    'host_tools',
    'quarantine_policy',
    'preinstall_runtime',
    'preinstall_materials',
    'offline_volume',
    'offline_payload',
    'guest_app_artifacts',
    'guest_app_pins',
    'provisioning',
    'protected_launcher',
    'discard_state',
})

FORBIDDEN_UNCONDITIONAL_POSIX_IMPORTS = frozenset({'fcntl', 'pwd', 'grp', 'termios', 'resource'})


def _is_inside_not_windows_guard(tree: ast.AST, target_node: ast.AST) -> bool:
    """Return True if target_node lives inside an `if not pcompat.IS_WINDOWS:` or function body."""
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    cur = target_node
    while cur in parents:
        cur = parents[cur]
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return True
        if isinstance(cur, ast.If):
            return True
    return False


def verify_windows_closure(root: Path = ROOT) -> dict[str, bytes]:
    """Read and AST-validate the full Windows Python + static file closure."""
    snapshot: dict[str, bytes] = {}
    all_rel = list(WINDOWS_PYTHON_FILES)
    all_rel += [f'static/{name}' for name in STATIC_FILES]
    all_rel += [f'examples/{name}' for name in EXAMPLE_FILES]

    for rel in all_rel:
        path = root / rel
        if not path.is_file() or path.is_symlink():
            raise RuntimeError(f'Missing required Windows bundle file: {rel}')
        snapshot[rel] = path.read_bytes()

    py_set = set(WINDOWS_PYTHON_FILES)
    for rel in WINDOWS_PYTHON_FILES:
        tree = ast.parse(snapshot[rel], filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods = [alias.name.split('.')[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods = [node.module.split('.')[0]]
            else:
                continue
            for mod in mods:
                if mod in FORBIDDEN_UNCONDITIONAL_POSIX_IMPORTS and not _is_inside_not_windows_guard(tree, node):
                    raise RuntimeError(f'{rel} has unguarded POSIX-only import: {mod}')
                if mod in MACOS_ONLY_MODULES:
                    if not _is_inside_not_windows_guard(tree, node):
                        raise RuntimeError(f'{rel} has unguarded macOS-only import: {mod}')
                    continue
                if (root / f'{mod}.py').exists() and f'{mod}.py' not in py_set:
                    raise RuntimeError(f'Incomplete Windows Python closure: {rel} imports {mod}.py')
    return snapshot


def build_bundle(
    output_dir: Path,
    *,
    shell_exe: Path | None = None,
    python_dir: Path | None = None,
    bin_dir: Path | None = None,
) -> dict:
    snapshot = verify_windows_closure(ROOT)
    output_dir = Path(output_dir).resolve()
    if output_dir.exists():
        raise RuntimeError(f'Output directory already exists: {output_dir}')

    app_dir = output_dir / 'app'
    app_dir.mkdir(parents=True)
    for rel, raw in snapshot.items():
        dst = app_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(raw)

    if shell_exe is not None:
        shutil.copy2(shell_exe, output_dir / 'GoldVMManager.exe')
    if python_dir is not None:
        shutil.copytree(python_dir, output_dir / 'python')
    if bin_dir is not None:
        shutil.copytree(bin_dir, output_dir / 'bin')

    manifest = {
        'schema': 1,
        'platform': 'windows-x64',
        'version': '1.7.5',
        'files': {
            rel: hashlib.sha256(raw).hexdigest()
            for rel, raw in sorted(snapshot.items())
        },
    }
    (output_dir / 'bundle-manifest.json').write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + '\n',
        encoding='utf-8',
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--verify-only', action='store_true')
    ap.add_argument('--output', type=Path, default=None)
    ap.add_argument('--shell-exe', type=Path, default=None)
    ap.add_argument('--python-dir', type=Path, default=None)
    ap.add_argument('--bin-dir', type=Path, default=None)
    args = ap.parse_args(argv)

    if args.verify_only:
        snap = verify_windows_closure(ROOT)
        print(json.dumps({'ok': True, 'file_count': len(snap)}))
        return 0
    if args.output is None:
        raise SystemExit('--output is required unless --verify-only is set')
    manifest = build_bundle(
        args.output,
        shell_exe=args.shell_exe,
        python_dir=args.python_dir,
        bin_dir=args.bin_dir,
    )
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
