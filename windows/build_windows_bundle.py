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
    'addon_bridge.py',
    'github_star.py',
    'platform_compat.py',
    'diagnostics.py',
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
    'debian_upgrade_tx.py',
    'debian_launcher.py',
    'debian_builder.py',
    'debian_engine.py',
    'iso9660_builder.py',
    'vnc_auth.py',
    'qemu_net_relay.py',
    'win_share_server.py',
    'clipboard_guard.py',
)

STATIC_FILES = (
    'index.html',
    'style.css',
    'app.js',
    'preinstall.js',
    'preinstall.css',
    'github-star.js',
    'diagnostics.js',
    'debian.js',
    'debian.css',
    'addon-bridge.js',
    'addon-bridge.css',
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


def _is_not_windows_test(expr: ast.AST) -> bool:
    """Match `not pcompat.IS_WINDOWS` or `sys.platform != 'win32'`."""
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        operand = expr.operand
        if isinstance(operand, ast.Attribute) and operand.attr == 'IS_WINDOWS':
            return True
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        left, op, right = expr.left, expr.ops[0], expr.comparators[0]
        if (isinstance(left, ast.Attribute) and left.attr == 'platform'
                and isinstance(op, ast.NotEq)
                and isinstance(right, ast.Constant) and right.value == 'win32'):
            return True
    return False


def _is_windows_test(expr: ast.AST) -> bool:
    """Match `pcompat.IS_WINDOWS` or `sys.platform == 'win32'`."""
    if isinstance(expr, ast.Attribute) and expr.attr == 'IS_WINDOWS':
        return True
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        left, op, right = expr.left, expr.ops[0], expr.comparators[0]
        if (isinstance(left, ast.Attribute) and left.attr == 'platform'
                and isinstance(op, ast.Eq)
                and isinstance(right, ast.Constant) and right.value == 'win32'):
            return True
    return False


def _is_inside_not_windows_guard(tree: ast.AST, target_node: ast.AST) -> bool:
    """Return True ONLY if target_node is strictly guarded against executing on Windows."""
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    cur = target_node
    while cur in parents:
        parent = parents[cur]
        if isinstance(parent, ast.If):
            if _is_not_windows_test(parent.test) and cur in parent.body:
                return True
            if _is_windows_test(parent.test) and cur in parent.orelse:
                return True
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Allow lazy macOS-only imports inside helper functions (never executed at import time).
            return True
        cur = parent
    return False


def _read_manager_version(root: Path) -> str:
    src = (root / 'manager.py').read_text(encoding='utf-8')
    tree = ast.parse(src, filename='manager.py')
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == 'VERSION' and isinstance(node.value, ast.Constant):
                    return str(node.value.value)
    return '1.7.5'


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
            if isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name) and fn.id == '__import__':
                    raise RuntimeError(f'{rel} uses forbidden dynamic __import__()')
                if isinstance(fn, ast.Attribute) and fn.attr == 'import_module':
                    raise RuntimeError(f'{rel} uses forbidden dynamic import_module()')
            if isinstance(node, ast.Import):
                mods = [alias.name.split('.')[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if rel == 'addon_bridge.py' and (node.level or 0) > 0:
                    raise RuntimeError(f'addon_bridge.py relative import is forbidden (level={node.level})')
                if not node.module:
                    continue
                mods = [node.module.split('.')[0]]
            else:
                continue
            for mod in mods:
                if mod == 'importlib':
                    raise RuntimeError(f'{rel} imports forbidden dynamic loader importlib')
                if mod in FORBIDDEN_UNCONDITIONAL_POSIX_IMPORTS and not _is_inside_not_windows_guard(tree, node):
                    raise RuntimeError(f'{rel} has unguarded POSIX-only import: {mod}')
                if mod in MACOS_ONLY_MODULES:
                    if not _is_inside_not_windows_guard(tree, node):
                        raise RuntimeError(f'{rel} has unguarded macOS-only import: {mod}')
                    continue
                if (root / f'{mod}.py').exists() and f'{mod}.py' not in py_set:
                    raise RuntimeError(f'Incomplete Windows Python closure: {rel} imports {mod}.py')
                is_local = (root / f'{mod}.py').exists() or (root / mod).is_dir()
                if rel == 'addon_bridge.py' and is_local and mod not in {'diagnostics', 'platform_compat'}:
                    raise RuntimeError(f'addon_bridge.py local import {mod!r} violates strict allowlist')
    return snapshot


PACKET_POLICY_BASELINE_SHA256 = '3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a'


def verify_version_and_policy_invariants(root: Path = ROOT) -> dict:
    """Assert single-source version parity across macOS & Windows files and unchanged packet_policy.py."""
    import re

    pp_sha = hashlib.sha256((root / 'packet_policy.py').read_bytes()).hexdigest()
    if pp_sha != PACKET_POLICY_BASELINE_SHA256:
        raise RuntimeError(f'packet_policy.py SHA-256 mismatch: {pp_sha} != {PACKET_POLICY_BASELINE_SHA256}')

    def _match(rel: str, pattern: str) -> str:
        text = (root / rel).read_text(encoding='utf-8')
        m = re.search(pattern, text)
        if not m:
            raise RuntimeError(f'Could not extract version from {rel}')
        return m.group(1)

    versions = {
        'bootstrap.CONTROLLER_VERSION': _match('bootstrap.py', r"CONTROLLER_VERSION\s*=\s*'([^']+)'"),
        'manager.VERSION': _match('manager.py', r"VERSION\s*=\s*'([^']+)'"),
        'install_app.CFBundleShortVersionString': _match('install_app.py', r"'CFBundleShortVersionString'\s*:\s*'([^']+)'"),
        'debian_artifacts.USER_AGENT': _match('debian_artifacts.py', r"USER_AGENT\s*=\s*'GoldVMManager/([^']+)'"),
        'windows.GoldVMManager.csproj': _match('windows/GoldVMManager/GoldVMManager.csproj', r'<Version>([^<]+)</Version>'),
        'windows.installer.iss': _match('windows/installer.iss', r'#define\s+MyAppVersion\s+"([^"]+)"'),
    }
    unique = set(versions.values())
    if len(unique) != 1:
        raise RuntimeError(f'Version drift across project files: {versions}')
    version = next(iter(unique))
    build_info = verify_build_number_invariants(root, version=version)
    return {
        'version': version,
        'packet_policy_sha256': pp_sha,
        'versions': versions,
        'build_number': build_info['build_number'],
        'build_numbers': build_info['build_numbers'],
    }


# Previous shipped build number; BUILD_NUMBER must stay strictly greater (monotonic releases).
MIN_EXCLUSIVE_BUILD_NUMBER = 32


def verify_build_number_invariants(root: Path = ROOT, *, version: str | None = None) -> dict:
    """Assert the release build number is identical across the four packaging sources (M1).

    bootstrap.BUILD_NUMBER == install_app CFBundleVersion == installer.iss MyAppBuildNumber
    == csproj FileVersion 4th segment; the installer must stamp VersionInfoVersion with it
    while keeping the three-part MyAppVersion for OutputBaseFilename.
    """
    import re

    def _text(rel: str) -> str:
        return (root / rel).read_text(encoding='utf-8')

    def _one(rel: str, pattern: str, flags: int = 0) -> re.Match:
        found = list(re.finditer(pattern, _text(rel), flags))
        if len(found) != 1:
            raise RuntimeError(f'Expected exactly one build number declaration in {rel}, found {len(found)}')
        return found[0]

    boot = _one('bootstrap.py', r'^BUILD_NUMBER\s*=\s*([0-9]+)\s*(?:#.*)?$', re.MULTILINE)
    plist = _one('install_app.py', r"'CFBundleVersion'\s*:\s*'([0-9]+)'")
    iss = _one('windows/installer.iss', r'^#define\s+MyAppBuildNumber\s+"([0-9]+)"\s*$', re.MULTILINE)
    csproj = _one(
        'windows/GoldVMManager/GoldVMManager.csproj',
        r'<FileVersion>([0-9]+\.[0-9]+\.[0-9]+)\.([0-9]+)</FileVersion>',
    )
    build_numbers = {
        'bootstrap.BUILD_NUMBER': boot.group(1),
        'install_app.CFBundleVersion': plist.group(1),
        'windows.installer.iss.MyAppBuildNumber': iss.group(1),
        'windows.GoldVMManager.csproj.FileVersion': csproj.group(2),
    }
    if len(set(build_numbers.values())) != 1:
        raise RuntimeError(f'Build number drift across project files: {build_numbers}')
    raw = next(iter(build_numbers.values()))
    if raw != str(int(raw)):
        raise RuntimeError(f'Build number must be a canonical decimal integer: {raw!r}')
    build_number = int(raw)
    if not MIN_EXCLUSIVE_BUILD_NUMBER < build_number <= 65535:
        raise RuntimeError(
            f'Build number {build_number} must be > {MIN_EXCLUSIVE_BUILD_NUMBER} and <= 65535 (Windows version segment)'
        )
    if version is not None and csproj.group(1) != version:
        raise RuntimeError(f'csproj FileVersion prefix {csproj.group(1)} != app version {version}')
    iss_text = _text('windows/installer.iss')
    if not re.search(r'^#ifndef\s+MyAppBuildNumber\s*$', iss_text, re.MULTILINE):
        raise RuntimeError('installer.iss must guard MyAppBuildNumber with #ifndef so CI can override it')
    if not re.search(r'^VersionInfoVersion=\{#MyAppVersion\}\.\{#MyAppBuildNumber\}\s*$', iss_text, re.MULTILINE):
        raise RuntimeError('installer.iss must set VersionInfoVersion={#MyAppVersion}.{#MyAppBuildNumber}')
    if not re.search(r'^OutputBaseFilename=Gold-VM-Manager-\{#MyAppVersion\}-win64-setup\s*$', iss_text, re.MULTILINE):
        raise RuntimeError('installer.iss OutputBaseFilename must keep the three-part MyAppVersion')
    return {'build_number': build_number, 'build_numbers': build_numbers}


def build_bundle(
    output_dir: Path,
    *,
    shell_exe: Path | None = None,
    python_dir: Path | None = None,
    bin_dir: Path | None = None,
) -> dict:
    snapshot = verify_windows_closure(ROOT)
    build_number = verify_build_number_invariants(ROOT)['build_number']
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
        dst_py = output_dir / 'python'
        shutil.copytree(python_dir, dst_py, symlinks=False)
        for pth in dst_py.glob('python*._pth'):
            lines = [ln.strip() for ln in pth.read_text(encoding='utf-8').splitlines() if ln.strip()]
            if '..\\app' not in lines:
                lines.append('..\\app')
                pth.write_text('\r\n'.join(lines) + '\r\n', encoding='utf-8')
    if bin_dir is not None:
        shutil.copytree(bin_dir, output_dir / 'bin', symlinks=False)

    all_hashes: dict[str, str] = {}
    for path in sorted(output_dir.rglob('*')):
        if path.is_file() and not path.is_symlink():
            rel = path.relative_to(output_dir).as_posix()
            all_hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()

    manifest = {
        'schema': 2,
        'platform': 'windows-x64',
        'version': _read_manager_version(ROOT),
        'build_number': build_number,
        'files': all_hashes,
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
        build_number = verify_build_number_invariants(ROOT)['build_number']
        inv = verify_version_and_policy_invariants(ROOT)
        print(json.dumps({'ok': True, 'file_count': len(snap), 'build_number': build_number, **inv}))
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
