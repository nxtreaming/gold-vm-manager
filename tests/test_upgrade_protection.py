"""PLAN_011 v2.1 Wave-1 subtask B (G04): build number 33, golden generation metadata,
safe prune (B3), upgrade preflight (M5/N7/N11) and rollback (H6/N1/N6)."""
from __future__ import annotations

from contextlib import contextmanager, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'windows'))

import bootstrap  # noqa: E402
import build_windows_bundle  # noqa: E402
import debian_artifacts as artifacts  # noqa: E402
import debian_builder  # noqa: E402
import debian_registry as dreg  # noqa: E402
import diagnostics as diag  # noqa: E402
import managed_registry as mreg  # noqa: E402
import platform_compat as pcompat  # noqa: E402

MIB = 1024 ** 2
GIB = 1024 ** 3


def _sparse(path: Path, size: int) -> None:
    with open(path, 'wb') as fout:
        fout.truncate(size)
    os.chmod(path, 0o600)


class _StateDirCase(unittest.TestCase):
    def setUp(self):
        base = '/private/tmp' if Path('/private/tmp').is_dir() else tempfile.gettempdir()
        self.root = Path(tempfile.mkdtemp(prefix='gvm-upg-', dir=base)).resolve(strict=True)
        self.root.chmod(0o700)
        self.addCleanup(self._cleanup)
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700)
        mreg.private_dir(artifacts.debian_root(self.state))
        self.gdir = artifacts.golden_dir(self.state)
        mreg.private_dir(self.gdir)
        self.releases = self.gdir / 'releases'
        mreg.private_dir(self.releases)
        # Keep prune/rollback diagnostics quiet on the test console.
        quiet = mock.patch.object(artifacts.sys, 'stderr', io.StringIO())
        quiet.start()
        self.addCleanup(quiet.stop)

    def _cleanup(self):
        for dirpath, dirnames, _files in os.walk(self.root):
            for name in dirnames:
                try:
                    os.chmod(os.path.join(dirpath, name), 0o700)
                except OSError:
                    pass
        shutil.rmtree(self.root, ignore_errors=True)

    # -- fixtures ---------------------------------------------------------
    def make_gen(self, gen=None, *, disk_size=600 * MIB, fmt=None, legacy=False, previous=None,
                 overrides=None, drop=()):
        gen = gen or uuid.uuid4().hex
        fmt = fmt or artifacts.active_disk_format()
        gen_dir = self.releases / gen
        mreg.private_dir(gen_dir)
        _sparse(gen_dir / artifacts.active_disk_filename(fmt), disk_size)
        efi_raw = gen.encode('ascii') * 256
        (gen_dir / 'efi-vars.bin').write_bytes(efi_raw)
        (gen_dir / 'efi-vars.bin').chmod(0o600)
        meta = {
            'version': 1,
            'generation': gen,
            'os': artifacts.active_guest_os(),
            'disk_format': fmt,
            'label': 'fixture',
            'logical_gib': round(disk_size / GIB, 1),
            'allocated_mib': 0.0,
            'efi_sha256': hashlib.sha256(efi_raw).hexdigest(),
            'published_at': '2026-12-01T00:00:00+00:00',
            'features': {},
        }
        if not legacy:
            meta.update({
                'disk_size': disk_size,
                'build_number': 33,
                'app_version': '1.7.17',
                'template_schema': 1,
                'min_launcher_compat': 1,
                'previous_generation': previous,
            })
        meta.update(overrides or {})
        for key in drop:
            meta.pop(key, None)
        mreg.write_private(gen_dir / 'template.json', meta)
        return gen

    def set_current(self, gen, **extra):
        mreg.private_dir(self.gdir)
        mreg.write_private(self.gdir / 'current.json', {
            'version': 1, 'generation': gen, 'published_at': '2026-12-01T00:00:00+00:00', **extra,
        })

    def current(self):
        return mreg.read_private(self.gdir / 'current.json')

    def write_registry(self, vms):
        mreg.write_private(self.state / dreg.REGISTRY_FILENAME, {'version': 1, 'vms': vms})

    def write_vm_config(self, vm_id, cfg):
        vdir = artifacts.debian_root(self.state) / 'vms' / vm_id
        mreg.private_dir(vdir)
        mreg.write_private(vdir / 'config.json', cfg)
        return vdir

    @contextmanager
    def locks(self, *, build=True, state=True):
        fd = debian_builder.acquire_build_lock(self.state) if build else None
        try:
            if state:
                with mreg.state_lock(self.state):
                    yield
            else:
                yield
        finally:
            debian_builder.release_build_lock(fd)

    def gen_dirs(self):
        if not self.releases.is_dir():
            return set()
        return {p.name for p in self.releases.iterdir()}

    def diag_log_text(self):
        log = self.state / 'logs' / diag.DOWNLOAD_LOG_NAME
        return log.read_text(encoding='utf-8') if log.exists() else ''


class _SourceGoldenMixin:
    def make_source(self):
        src = self.root / 'src-golden'
        src.mkdir(mode=0o700, exist_ok=True)
        disk = src / 'disk.raw'
        _sparse(disk, 600 * MIB)
        efi = src / 'efi-vars.bin'
        efi.write_bytes(b'\x00' * 131072)
        efi.chmod(0o600)
        return disk, efi

    def import_gen(self, **kwargs):
        disk, efi = self.make_source()
        return artifacts.import_golden_template(self.state, disk, efi, **kwargs)


# ---------------------------------------------------------------------------
# 1. BUILD_NUMBER = 33 alignment and controller handover (B2 Option A, M1, M2)
# ---------------------------------------------------------------------------

class BuildNumberAlignmentTests(unittest.TestCase):
    def test_build_number_constant_and_no_channel(self):
        self.assertIs(type(bootstrap.BUILD_NUMBER), int)
        self.assertGreaterEqual(bootstrap.BUILD_NUMBER, 35)
        self.assertFalse(hasattr(bootstrap, 'BUILD_CHANNEL'))

    def test_four_sources_agree(self):
        info = build_windows_bundle.verify_build_number_invariants(ROOT, version=bootstrap.CONTROLLER_VERSION)
        self.assertEqual(info['build_number'], bootstrap.BUILD_NUMBER)
        self.assertEqual(set(info['build_numbers'].values()), {str(bootstrap.BUILD_NUMBER)})
        full = build_windows_bundle.verify_version_and_policy_invariants(ROOT)
        self.assertEqual(full['build_number'], bootstrap.BUILD_NUMBER)
        self.assertEqual(set(full['versions'].values()), {bootstrap.CONTROLLER_VERSION})

    def test_verify_only_cli_reports_build_number(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = build_windows_bundle.main(['--verify-only'])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out['ok'])
        self.assertEqual(out['build_number'], bootstrap.BUILD_NUMBER)

    def test_clipboard_guard_packaged(self):
        # Wave 2 packages clipboard_guard.py into both macOS and Windows bundles.
        import install_app
        self.assertIn('clipboard_guard.py', install_app.FILES)
        self.assertIn('clipboard_guard.py', build_windows_bundle.WINDOWS_PYTHON_FILES)
        self.assertTrue(build_windows_bundle.verify_windows_closure(ROOT))


class _Resp:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode('utf-8')

    def read(self, *_a):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


class ControllerHandoverTests(_StateDirCase):
    def _server_json(self):
        mreg.write_private(self.state / 'server.json', {
            'version': 1, 'app': 'gold-vm-manager', 'pid': os.getpid(),
            'port': bootstrap.PORT, 'token': 'tok-1', 'instance': 'i1',
        })

    def _health(self, **extra):
        return {'ok': True, 'app': 'gold-vm-manager', 'version': bootstrap.CONTROLLER_VERSION,
                'instance': 'i1', 'capabilities': {'debian_vz': True}, **extra}

    def test_running_info_requires_matching_build_number(self):
        self._server_json()
        cases = (
            (self._health(), None),                         # build_number missing
            (self._health(build_number=32), None),          # same version, older hotfix build
            (self._health(build_number='33'), None),        # wrong type
            (self._health(build_number=True), None),        # bool is not an int build
            (self._health(build_number=bootstrap.BUILD_NUMBER), 'ok'),
        )
        for payload, expected in cases:
            with self.subTest(payload=payload.get('build_number', '<missing>')):
                with mock.patch.object(bootstrap, 'STATE', self.state), \
                        mock.patch.object(bootstrap.OPENER, 'open', return_value=_Resp(payload)):
                    info = bootstrap.running_info(required_version=bootstrap.CONTROLLER_VERSION,
                                                  required_debian=True, required_build=bootstrap.BUILD_NUMBER)
                if expected is None:
                    self.assertIsNone(info)
                else:
                    self.assertEqual(info['instance'], 'i1')
        # Callers that do not ask for a build keep the previous behaviour.
        with mock.patch.object(bootstrap, 'STATE', self.state), \
                mock.patch.object(bootstrap.OPENER, 'open', return_value=_Resp(self._health())):
            self.assertIsNotNone(bootstrap.running_info(required_version=bootstrap.CONTROLLER_VERSION))

    def test_same_version_other_build_reports_port_conflict_gvm(self):
        raw = json.dumps(self._health(build_number=32)).encode('utf-8')
        with mock.patch.object(bootstrap.OPENER, 'open', return_value=io.BytesIO(raw)):
            code, ver, msg = bootstrap._port_conflict_error()
        self.assertEqual((code, ver), ('port_conflict_gvm', bootstrap.CONTROLLER_VERSION))
        self.assertIn('older or mismatched Gold VM Manager', msg)
        self.assertIn('build 32', msg)
        self.assertIn(f'expected {bootstrap.CONTROLLER_VERSION} build {bootstrap.BUILD_NUMBER}', msg)
        hostile = json.dumps(self._health(build_number=10 ** 9)).encode('utf-8')
        with mock.patch.object(bootstrap.OPENER, 'open', return_value=io.BytesIO(hostile)):
            _code, _ver, msg2 = bootstrap._port_conflict_error()
        self.assertIn('build unknown', msg2)

    def test_main_always_requires_current_build(self):
        home = self.root / 'home'
        home.mkdir(mode=0o700)
        state = home / 'gvm-state'
        fake_sock = mock.MagicMock()
        with mock.patch.object(bootstrap, 'HOME', home), \
                mock.patch.object(bootstrap, 'STATE', state), \
                mock.patch.object(bootstrap, 'running_info', side_effect=[None, {'token': 'tok'}]) as ri, \
                mock.patch.object(bootstrap.socket, 'socket', return_value=fake_sock), \
                mock.patch.object(bootstrap.subprocess, 'Popen'), \
                mock.patch.object(bootstrap.time, 'monotonic', side_effect=[0.0, 1.0]), \
                mock.patch.object(bootstrap.sys, 'argv', ['bootstrap.py', '--emit-url']), \
                mock.patch.object(bootstrap.os, 'umask'), \
                redirect_stdout(io.StringIO()):
            bootstrap.main()
        self.assertEqual(ri.call_count, 2)
        for call in ri.call_args_list:
            self.assertEqual(call.kwargs.get('required_build'), bootstrap.BUILD_NUMBER)
            self.assertEqual(call.kwargs.get('required_version'), bootstrap.CONTROLLER_VERSION)


# ---------------------------------------------------------------------------
# 2. template.json / current.json generation metadata (M5, H6)
# ---------------------------------------------------------------------------

class GenerationMetadataTests(_SourceGoldenMixin, _StateDirCase):
    def test_constants(self):
        self.assertEqual(artifacts.CURRENT_TEMPLATE_SCHEMA, 1)
        self.assertEqual(artifacts.CURRENT_LAUNCHER_COMPAT, 1)
        self.assertEqual(artifacts._DEBIAN_REGISTRY_FILENAME, dreg.REGISTRY_FILENAME)

    def test_first_publish_records_metadata_and_null_previous(self):
        meta = self.import_gen()
        gen = meta['generation']
        tmpl = mreg.read_private(self.releases / gen / 'template.json')
        self.assertEqual(tmpl, meta)
        self.assertEqual(tmpl['build_number'], bootstrap.BUILD_NUMBER)
        self.assertEqual(tmpl['app_version'], bootstrap.CONTROLLER_VERSION)
        self.assertEqual(tmpl['template_schema'], artifacts.CURRENT_TEMPLATE_SCHEMA)
        self.assertEqual(tmpl['min_launcher_compat'], artifacts.CURRENT_LAUNCHER_COMPAT)
        disk = self.releases / gen / artifacts.active_disk_filename()
        self.assertEqual(tmpl['disk_size'], disk.stat().st_size)
        self.assertIsNone(tmpl['previous_generation'])
        cur = self.current()
        self.assertEqual(cur['version'], 1)
        self.assertEqual(cur['generation'], gen)
        self.assertIsNone(cur['previous_generation'])
        self.assertEqual(cur['build_number'], bootstrap.BUILD_NUMBER)
        self.assertEqual(cur['app_version'], bootstrap.CONTROLLER_VERSION)
        self.assertEqual(cur['quarantined_generations'], [])
        self.assertIsNone(cur['rolled_back_from'])
        self.assertEqual(artifacts.resolve_active_golden(self.state)[2]['generation'], gen)

    def test_second_publish_points_previous_and_preserves_quarantine_fields(self):
        gen1 = self.import_gen()['generation']
        bad = 'c' * 32
        cur = self.current()
        cur.update({'quarantined_generations': [bad, 'not-a-gen'], 'rolled_back_from': bad})
        mreg.write_private(self.gdir / 'current.json', cur)
        gen2 = self.import_gen()['generation']
        cur2 = self.current()
        self.assertEqual(cur2['generation'], gen2)
        self.assertEqual(cur2['previous_generation'], gen1)
        self.assertEqual(cur2['quarantined_generations'], [bad])
        self.assertEqual(cur2['rolled_back_from'], bad)
        self.assertEqual(mreg.read_private(self.releases / gen2 / 'template.json')['previous_generation'], gen1)

    def test_old_app_pointer_without_new_fields_becomes_previous(self):
        legacy_gen = self.make_gen(legacy=True)
        self.set_current(legacy_gen)  # pre-v2 pointer: version/generation/published_at only
        gen = self.import_gen()['generation']
        cur = self.current()
        self.assertEqual(cur['previous_generation'], legacy_gen)
        self.assertEqual(cur['quarantined_generations'], [])

    def test_import_without_build_lock_flag_never_prunes(self):
        with mock.patch.object(artifacts, 'prune_golden_generations') as prune:
            for _ in range(3):
                self.import_gen()
        prune.assert_not_called()
        self.assertEqual(len(self.gen_dirs()), 3)


# ---------------------------------------------------------------------------
# 3. prune_golden_generations (B3, N3: overlay kept, staging skip, corrupt registry, read-only)
# ---------------------------------------------------------------------------

class PruneGoldenGenerationsTests(_SourceGoldenMixin, _StateDirCase):
    def _layout(self):
        self.g_prev = self.make_gen(disk_size=4096)
        self.g_cur = self.make_gen(disk_size=4096, previous=self.g_prev)
        self.g_reg = self.make_gen(disk_size=4096)
        self.g_cfg = self.make_gen(disk_size=4096)
        self.g_old = self.make_gen(disk_size=4096)
        self.g_old2 = self.make_gen(disk_size=4096)
        self.set_current(self.g_cur, previous_generation=self.g_prev)
        self.write_registry({
            'win-a': {'vm_id': 'a' * 32, 'disk_format': 'qcow2', 'engine': 'debian-qemu',
                      'backing_generation': self.g_reg},
            'mac-b': {'vm_id': 'b' * 32, 'disk_format': 'raw', 'engine': 'debian-vz', 'backing_generation': None},
        })
        self.write_vm_config('a' * 32, {'vm_id': 'a' * 32, 'disk_format': 'qcow2', 'backing_generation': self.g_reg})
        self.write_vm_config('b' * 32, {'vm_id': 'b' * 32, 'disk_format': 'raw', 'backing_generation': None})
        # VM present on disk but missing from the registry still pins its backing generation.
        self.write_vm_config('d' * 32, {'vm_id': 'd' * 32, 'disk_format': 'qcow2', 'backing_generation': self.g_cfg})

    def test_keeps_current_previous_and_all_backing_generations(self):
        self._layout()
        # Legacy pre-generational files, odd names and a symlinked generation must survive.
        (self.gdir / 'disk.raw').write_bytes(b'legacy')
        (self.gdir / 'efi-vars.bin').write_bytes(b'legacy-efi')
        (self.releases / 'not-a-generation').mkdir(mode=0o700)
        outside = self.root / 'outside'
        outside.mkdir(mode=0o700)
        (outside / 'keep.txt').write_text('precious')
        link_gen = 'e' * 32
        (self.releases / link_gen).symlink_to(outside, target_is_directory=True)

        with self.locks():
            result = artifacts.prune_golden_generations(self.state)

        self.assertIsNone(result['skipped_reason'])
        self.assertEqual(sorted(result['removed']), sorted([self.g_old, self.g_old2]))
        self.assertEqual(result['failed'], [])
        self.assertEqual(set(result['kept']), {self.g_cur, self.g_prev, self.g_reg, self.g_cfg})
        remaining = self.gen_dirs()
        for gen in (self.g_cur, self.g_prev, self.g_reg, self.g_cfg, 'not-a-generation', link_gen):
            self.assertIn(gen, remaining)
        self.assertNotIn(self.g_old, remaining)
        self.assertTrue((self.gdir / 'disk.raw').is_file())
        self.assertTrue((self.gdir / 'efi-vars.bin').is_file())
        self.assertTrue((self.releases / link_gen).is_symlink())
        self.assertEqual((outside / 'keep.txt').read_text(), 'precious')
        self.assertIn('golden_prune', self.diag_log_text())

    def test_requires_both_locks(self):
        self._layout()
        before = self.gen_dirs()
        for build, state in ((False, False), (True, False), (False, True)):
            with self.subTest(build=build, state=state):
                with self.locks(build=build, state=state):
                    result = artifacts.prune_golden_generations(self.state)
                self.assertEqual(result['skipped_reason'], 'locks_not_held')
                self.assertEqual(self.gen_dirs(), before)

    def test_creating_staging_dir_skips_everything(self):
        self._layout()
        mreg.private_dir(artifacts.debian_root(self.state) / 'vms' / '.creating-abc123')
        before = self.gen_dirs()
        with self.locks():
            result = artifacts.prune_golden_generations(self.state)
        self.assertEqual(result['skipped_reason'], 'prune_skipped_stale_staging')
        self.assertEqual(result['removed'], [])
        self.assertEqual(self.gen_dirs(), before)
        self.assertTrue((artifacts.debian_root(self.state) / 'vms' / '.creating-abc123').is_dir())

    def test_corrupt_registry_skips_everything(self):
        self._layout()
        reg = self.state / dreg.REGISTRY_FILENAME
        reg.unlink()
        fd = os.open(str(reg), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, b'{not json')
        os.close(fd)
        before = self.gen_dirs()
        with self.locks():
            result = artifacts.prune_golden_generations(self.state)
        self.assertEqual(result['skipped_reason'], 'registry_unreadable')
        self.assertEqual(self.gen_dirs(), before)

    def test_corrupt_vm_config_skips_everything(self):
        self._layout()
        cfg = artifacts.debian_root(self.state) / 'vms' / ('a' * 32) / 'config.json'
        cfg.unlink()
        fd = os.open(str(cfg), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, b'[[[')
        os.close(fd)
        before = self.gen_dirs()
        with self.locks():
            result = artifacts.prune_golden_generations(self.state)
        self.assertEqual(result['skipped_reason'], 'vm_config_unreadable')
        self.assertEqual(self.gen_dirs(), before)

    def test_vm_dir_with_disk_but_no_config_skips(self):
        self._layout()
        vdir = artifacts.debian_root(self.state) / 'vms' / ('f' * 32)
        mreg.private_dir(vdir)
        (vdir / 'disk.qcow2').write_bytes(b'overlay')
        before = self.gen_dirs()
        with self.locks():
            result = artifacts.prune_golden_generations(self.state)
        self.assertEqual(result['skipped_reason'], 'vm_config_unreadable')
        self.assertEqual(self.gen_dirs(), before)

    def test_qcow2_without_backing_generation_field_skips(self):
        for where in ('registry', 'config'):
            with self.subTest(where=where):
                shutil.rmtree(artifacts.debian_root(self.state), ignore_errors=True)
                mreg.private_dir(artifacts.debian_root(self.state))
                mreg.private_dir(self.gdir)
                mreg.private_dir(self.releases)
                (self.state / dreg.REGISTRY_FILENAME).unlink(missing_ok=True)
                self._layout()
                bad = {'vm_id': 'c' * 32, 'disk_format': 'qcow2', 'engine': 'debian-qemu'}
                if where == 'registry':
                    reg = mreg.read_private(self.state / dreg.REGISTRY_FILENAME)
                    reg['vms']['legacy-win'] = bad
                    mreg.write_private(self.state / dreg.REGISTRY_FILENAME, reg)
                else:
                    self.write_vm_config('c' * 32, bad)
                before = self.gen_dirs()
                with self.locks():
                    result = artifacts.prune_golden_generations(self.state)
                self.assertEqual(result['skipped_reason'], 'backing_generation_missing')
                self.assertEqual(self.gen_dirs(), before)

    def test_invalid_current_pointer_skips(self):
        self._layout()
        mreg.write_private(self.gdir / 'current.json', {'version': 1, 'generation': '../etc'})
        before = self.gen_dirs()
        with self.locks():
            result = artifacts.prune_golden_generations(self.state)
        self.assertEqual(result['skipped_reason'], 'current_unreadable')
        self.assertEqual(self.gen_dirs(), before)

    def test_read_only_generation_files_are_removed(self):
        self._layout()
        ro_gen = self.make_gen(disk_size=4096)
        gen_dir = self.releases / ro_gen
        base = gen_dir / 'disk.qcow2'
        base.write_bytes(b'QFI\xfb')
        base.chmod(0o400)  # golden qcow2 backing images are published read-only
        sub = gen_dir / 'ro-sub'
        sub.mkdir(mode=0o700)
        (sub / 'locked.bin').write_bytes(b'x')
        (sub / 'locked.bin').chmod(0o400)
        sub.chmod(0o500)  # forces the rmtree error hook on POSIX as well
        with self.locks():
            result = artifacts.prune_golden_generations(self.state)
        self.assertIn(ro_gen, result['removed'])
        self.assertFalse(gen_dir.exists())

    def test_readonly_hook_clears_attribute_then_retries(self):
        target = self.root / 'ro-file'
        target.write_bytes(b'base')
        target.chmod(0o400)
        handler = artifacts._make_rmtree_readonly_handler(self.root)
        with mock.patch.object(artifacts.os, 'chmod', wraps=os.chmod) as chmod_spy:
            handler(os.unlink, str(target), PermissionError('read-only'))
        self.assertFalse(target.exists())
        chmod_spy.assert_any_call(str(target), stat.S_IREAD | stat.S_IWRITE)
        # Never retries non-delete operations (would leak descriptors); re-raises instead.
        with self.assertRaises(PermissionError):
            handler(os.open, str(self.root / 'x'), PermissionError('denied'))
        err = OSError('scan')
        with self.assertRaises(OSError):
            handler(os.scandir, str(self.root), (OSError, err, None))  # legacy onerror exc_info form

    def test_rmtree_uses_error_hook_for_running_python(self):
        with mock.patch.object(artifacts.shutil, 'rmtree') as rmtree:
            artifacts._rmtree_generation(self.root / 'whatever')
        kwargs = rmtree.call_args.kwargs
        self.assertIn('onexc' if sys.version_info >= (3, 12) else 'onerror', kwargs)
        self.assertTrue(callable(next(iter(kwargs.values()))))

    def test_publish_with_build_lock_prunes_to_two_generations(self):
        with self.locks(state=False):
            gen1 = self.import_gen(build_lock_held=True)['generation']
            gen2 = self.import_gen(build_lock_held=True)['generation']
            self.assertEqual(self.gen_dirs(), {gen1, gen2})
            gen3 = self.import_gen(build_lock_held=True)['generation']
        self.assertEqual(self.gen_dirs(), {gen2, gen3})
        cur = self.current()
        self.assertEqual((cur['generation'], cur['previous_generation']), (gen3, gen2))

    def test_publish_prune_runs_inside_state_lock(self):
        seen = {}

        def fake_prune(state_dir):
            seen['state_lock'] = pcompat.is_file_locked(Path(state_dir) / 'configuration.lock')
            seen['build_lock'] = pcompat.is_file_locked(artifacts.debian_root(state_dir) / 'build.lock')
            seen['pointer'] = mreg.read_private(artifacts.golden_dir(state_dir) / 'current.json')['generation']
            return {}

        with self.locks(state=False), mock.patch.object(artifacts, 'prune_golden_generations', side_effect=fake_prune):
            meta = self.import_gen(build_lock_held=True)
        self.assertEqual(seen, {'state_lock': True, 'build_lock': True, 'pointer': meta['generation']})

    def test_prune_failure_never_breaks_publish(self):
        with self.locks(state=False), \
                mock.patch.object(artifacts, 'prune_golden_generations', side_effect=RuntimeError('boom')):
            meta = self.import_gen(build_lock_held=True)
        self.assertEqual(self.current()['generation'], meta['generation'])
        self.assertTrue((self.releases / meta['generation']).is_dir())
        self.assertIn('prune_failed', self.diag_log_text())


# ---------------------------------------------------------------------------
# 4. rollback_golden_template (H6, N1, N6)
# ---------------------------------------------------------------------------

class RollbackGoldenTemplateTests(_SourceGoldenMixin, _StateDirCase):
    def _rollback(self, **kwargs):
        with self.locks(state=False):
            return artifacts.rollback_golden_template(self.state, **kwargs)

    def test_requires_build_lock(self):
        prev = self.make_gen()
        cur = self.make_gen(previous=prev)
        self.set_current(cur, previous_generation=prev)
        with self.assertRaises(artifacts.DebianArtifactError) as ctx:
            artifacts.rollback_golden_template(self.state)
        self.assertEqual(ctx.exception.code, 'build_lock_required')
        self.assertEqual(self.current()['generation'], cur)

    def test_rollback_after_real_publishes_quarantines_bad_generation(self):
        gen1 = self.import_gen()['generation']
        gen2 = self.import_gen()['generation']
        result = self._rollback()
        self.assertTrue(result['ok'])
        self.assertEqual(result['generation'], gen1)
        self.assertEqual(result['rolled_back_from'], gen2)
        self.assertFalse(result['legacy_target'])
        cur = self.current()
        self.assertEqual(cur['generation'], gen1)
        self.assertIsNone(cur['previous_generation'])  # gen1's own predecessor, never the bad gen2
        self.assertEqual(cur['rolled_back_from'], gen2)
        self.assertEqual(cur['quarantined_generations'], [gen2])
        self.assertEqual(cur['rolled_back_by_build'], bootstrap.BUILD_NUMBER)
        self.assertEqual(artifacts.resolve_active_golden(self.state)[2]['generation'], gen1)
        self.assertTrue((self.releases / gen2).is_dir())  # rollback never deletes
        self.assertIn('golden_rollback', self.diag_log_text())
        with self.assertRaises(artifacts.GoldenRollbackError) as ctx:
            self._rollback()
        self.assertEqual(ctx.exception.reason, 'no_previous_generation')

    def test_chain_rollback_and_republish(self):
        gen1 = self.import_gen()['generation']
        gen2 = self.import_gen()['generation']
        gen3 = self.import_gen()['generation']
        self._rollback()
        cur = self.current()
        self.assertEqual((cur['generation'], cur['previous_generation']), (gen2, gen1))
        self._rollback()
        cur = self.current()
        self.assertEqual(cur['generation'], gen1)
        self.assertEqual(cur['quarantined_generations'], [gen3, gen2])
        self.assertEqual(cur['rolled_back_from'], gen2)
        gen4 = self.import_gen()['generation']
        cur = self.current()
        self.assertEqual((cur['generation'], cur['previous_generation']), (gen4, gen1))
        self.assertEqual(cur['quarantined_generations'], [gen3, gen2])
        self.assertEqual(cur['rolled_back_from'], gen2)

    def test_target_predecessor_that_is_quarantined_is_dropped(self):
        bad = self.make_gen()
        target = self.make_gen(previous=bad)
        cur = self.make_gen(previous=target)
        self.set_current(cur, previous_generation=target, quarantined_generations=[bad])
        self._rollback()
        new = self.current()
        self.assertEqual(new['generation'], target)
        self.assertIsNone(new['previous_generation'])
        self.assertEqual(new['quarantined_generations'], [bad, cur])

    def test_legacy_raw_generation_from_old_app_can_be_rolled_back(self):
        # N1: template.json written by the previous App lacks disk_size/template_schema/min_launcher_compat.
        legacy = self.make_gen(legacy=True)
        cur = self.import_gen()
        self.assertNotIn('disk_size', mreg.read_private(self.releases / legacy / 'template.json'))
        self.set_current(cur['generation'], previous_generation=legacy)
        result = self._rollback()
        self.assertTrue(result['legacy_target'])
        self.assertEqual(result['generation'], legacy)
        new = self.current()
        self.assertEqual(new['generation'], legacy)
        self.assertIsNone(new['previous_generation'])
        self.assertIsNone(new['build_number'])
        self.assertEqual(new['rolled_back_from'], cur['generation'])

    def _assert_rejected(self, reason, prev, **pointer_extra):
        cur = self.make_gen(previous=prev)
        self.set_current(cur, previous_generation=prev, **pointer_extra)
        before = (self.gdir / 'current.json').read_bytes()
        with self.assertRaises(artifacts.GoldenRollbackError) as ctx:
            self._rollback()
        exc = ctx.exception
        self.assertIsInstance(exc, artifacts.DebianArtifactError)
        self.assertEqual(exc.code, 'rollback_target_invalid')
        self.assertEqual(exc.status, 409)
        self.assertEqual(exc.reason, reason)
        self.assertEqual((self.gdir / 'current.json').read_bytes(), before)

    def test_integrity_failures_raise_409_without_touching_pointer(self):
        cases = (
            ('efi_digest_mismatch', dict(overrides={'efi_sha256': '0' * 64})),
            ('efi_digest_missing', dict(drop=('efi_sha256',))),
            ('disk_too_small', dict(disk_size=256 * MIB)),
            ('disk_size_mismatch', dict(overrides={'disk_size': 600 * MIB + 1})),
            ('template_os_mismatch', dict(overrides={'os': 'debian-13-riscv64'})),
            ('template_disk_format_mismatch', dict(overrides={'disk_format': 'vhdx'})),
            ('template_schema_unsupported', dict(overrides={'template_schema': artifacts.CURRENT_TEMPLATE_SCHEMA + 1})),
            ('template_schema_unsupported', dict(overrides={'template_schema': '1'})),
            ('launcher_compat_unsupported', dict(overrides={'min_launcher_compat': artifacts.CURRENT_LAUNCHER_COMPAT + 1})),
            ('template_generation_mismatch', dict(overrides={'generation': 'f' * 32})),
            ('disk_size_mismatch', dict(legacy=True, overrides={'logical_gib': 16})),
            ('disk_too_small', dict(legacy=True, disk_size=100 * MIB)),
        )
        for reason, kwargs in cases:
            with self.subTest(reason=reason, kwargs=kwargs):
                self._assert_rejected(reason, self.make_gen(**kwargs))

    def test_unsafe_missing_or_quarantined_targets_are_rejected(self):
        prev = self.make_gen()
        disk = self.releases / prev / artifacts.active_disk_filename()
        real = self.root / 'elsewhere.raw'
        _sparse(real, 600 * MIB)
        disk.unlink()
        disk.symlink_to(real)
        self._assert_rejected('target_unsafe_path', prev)

        linked = 'a' * 32
        real_dir = self.root / 'real-gen'
        real_dir.mkdir(mode=0o700)
        (self.releases / linked).symlink_to(real_dir, target_is_directory=True)
        self._assert_rejected('target_unsafe_path', linked)

        self._assert_rejected('target_missing', 'b' * 32)

        q = self.make_gen()
        self._assert_rejected('target_quarantined', q, quarantined_generations=[q])

        cur = self.make_gen()
        self.set_current(cur)  # pointer written by an older App: no previous_generation (N11)
        with self.assertRaises(artifacts.GoldenRollbackError) as ctx:
            self._rollback()
        self.assertEqual(ctx.exception.reason, 'no_previous_generation')

    def test_pointer_change_during_validation_aborts(self):
        prev = self.make_gen()
        cur = self.make_gen(previous=prev)
        self.set_current(cur, previous_generation=prev)
        other = self.make_gen()
        real_validate = artifacts.validate_rollback_target

        def racing_validate(*args, **kwargs):
            res = real_validate(*args, **kwargs)
            self.set_current(other, previous_generation=prev)
            return res

        with mock.patch.object(artifacts, 'validate_rollback_target', side_effect=racing_validate):
            with self.assertRaises(artifacts.GoldenRollbackError) as ctx:
                self._rollback()
        self.assertEqual(ctx.exception.reason, 'current_pointer_changed')
        self.assertEqual(self.current()['generation'], other)

    def test_qcow2_target_requires_standalone_image(self):
        qimg = self.root / 'qemu-img'
        qimg.write_text('')

        def completed(payload):
            return subprocess.CompletedProcess(['qemu-img'], 0, stdout=json.dumps(payload), stderr='')

        with mock.patch.object(artifacts, 'active_disk_format', return_value='qcow2'):
            prev = self.make_gen(fmt='qcow2', disk_size=64 * MIB)
            cur = self.make_gen(fmt='qcow2', disk_size=64 * MIB, previous=prev)
            self.set_current(cur, previous_generation=prev)
            with mock.patch.object(artifacts.subprocess, 'run',
                                   return_value=completed({'format': 'qcow2', 'backing-filename': '/etc/passwd'})):
                with self.assertRaises(artifacts.GoldenRollbackError) as ctx:
                    self._rollback(qemu_img_bin=qimg)
            self.assertEqual(ctx.exception.reason, 'qcow2_invalid')
            with mock.patch.object(artifacts, 'locate_qemu_img_binary', return_value=None):
                with self.assertRaises(artifacts.GoldenRollbackError) as ctx:
                    self._rollback()
            self.assertEqual(ctx.exception.reason, 'qemu_missing')
            self.assertEqual(self.current()['generation'], cur)
            with mock.patch.object(artifacts.subprocess, 'run', return_value=completed({'format': 'qcow2'})) as run:
                result = self._rollback(qemu_img_bin=qimg)
            self.assertEqual(result['generation'], prev)
            self.assertIn(str(self.releases / prev / 'disk.qcow2'), run.call_args.args[0])
            self.assertEqual(self.current()['generation'], prev)


# ---------------------------------------------------------------------------
# 5. debian_upgrade_preflight (M5, N7, N11)
# ---------------------------------------------------------------------------

class UpgradePreflightTests(_StateDirCase):
    def setUp(self):
        super().setUp()
        p1 = mock.patch.object(artifacts, 'estimate_golden_build_required_bytes', return_value=1000)
        self.estimate = p1.start()
        self.addCleanup(p1.stop)
        p2 = mock.patch.object(artifacts, 'check_disk_space', side_effect=lambda _t, req, **_k: {
            'ok': True, 'warning': False, 'available_bytes': 10 ** 13, 'strict_available_bytes': 10 ** 13,
            'required_bytes': req,
        })
        self.disk_check = p2.start()
        self.addCleanup(p2.stop)

    def test_empty_state_never_raises(self):
        res = artifacts.debian_upgrade_preflight(self.state)
        self.assertTrue(res['ok'])
        self.assertEqual(res['build_number'], bootstrap.BUILD_NUMBER)
        self.assertFalse(res['can_rollback'])
        self.assertEqual(res['rollback_blocker'], 'no_previous_generation')
        self.assertIn('golden_not_ready', res['warnings'])
        self.assertEqual(res['disk']['required_bytes'], 1000)

    def test_old_app_pointer_reports_cannot_rollback(self):
        legacy = self.make_gen(legacy=True)
        self.set_current(legacy)
        res = artifacts.debian_upgrade_preflight(self.state)
        self.assertFalse(res['can_rollback'])
        self.assertEqual(res['rollback_blocker'], 'no_previous_generation')
        self.assertIsNone(res['previous_generation'])
        self.assertEqual(res['current_generation'], legacy)
        self.assertEqual(res['template_schema'], 0)  # missing => 0 (N1)
        self.assertEqual(res['min_launcher_compat'], 0)
        self.assertTrue(res['template_compatible'])

    def test_can_rollback_uses_same_rules_as_rollback(self):
        legacy = self.make_gen(legacy=True)
        cur = self.make_gen(previous=legacy)
        self.set_current(cur, previous_generation=legacy)
        res = artifacts.debian_upgrade_preflight(self.state)
        self.assertTrue(res['can_rollback'])
        self.assertEqual(res['rollback_target']['generation'], legacy)
        self.assertTrue(res['rollback_target']['legacy_target'])
        self.assertEqual(res['template_schema'], 1)

        bad = self.make_gen(overrides={'efi_sha256': '1' * 64})
        cur2 = self.make_gen(previous=bad)
        self.set_current(cur2, previous_generation=bad)
        res2 = artifacts.debian_upgrade_preflight(self.state)
        self.assertFalse(res2['can_rollback'])
        self.assertEqual(res2['rollback_blocker'], 'efi_digest_mismatch')

    def test_incompatible_current_template_is_flagged(self):
        cur = self.make_gen(overrides={'template_schema': 7})
        self.set_current(cur)
        res = artifacts.debian_upgrade_preflight(self.state)
        self.assertFalse(res['template_compatible'])
        self.assertIn('template_incompatible', res['warnings'])

    def test_disk_threshold_counts_one_extra_generation(self):
        cur = self.make_gen()
        self.set_current(cur)
        res = artifacts.debian_upgrade_preflight(self.state)
        retained = res['disk']['retained_generation_bytes']
        self.assertGreaterEqual(retained, (self.releases / cur / 'efi-vars.bin').stat().st_size)
        self.assertEqual(res['disk']['required_bytes'], 1000 + retained)
        self.assertEqual(self.disk_check.call_args.args[1], 1000 + retained)
        self.estimate.assert_called_once()
        self.assertTrue(res['disk']['ok'])

    def test_insufficient_disk_is_reported_not_raised(self):
        self.disk_check.side_effect = artifacts.DebianArtifactError('insufficient_disk_space', 'low')
        res = artifacts.debian_upgrade_preflight(self.state)
        self.assertFalse(res['disk']['ok'])
        self.assertEqual(res['disk']['error_code'], 'insufficient_disk_space')
        self.assertIn('insufficient_disk_space', res['warnings'])

    def test_stale_creating_dir_reported_but_not_deleted(self):
        staging = artifacts.debian_root(self.state) / 'vms' / '.creating-zz9'
        mreg.private_dir(staging)
        res = artifacts.debian_upgrade_preflight(self.state)
        self.assertTrue(res['stale_staging'])
        self.assertIn('prune_skipped_stale_staging', res['warnings'])
        self.assertTrue(staging.is_dir())

    def test_running_vms_are_hint_only(self):
        prev = self.make_gen()
        cur = self.make_gen(previous=prev)
        self.set_current(cur, previous_generation=prev)
        res = artifacts.debian_upgrade_preflight(self.state, busy_vm_names=('vm-b', 'vm-a', 'vm-a', 7))
        self.assertEqual(res['running_vms'], ['vm-a', 'vm-b'])
        self.assertIn('vms_running', res['warnings'])
        self.assertTrue(res['can_rollback'])

    def test_build_lock_busy_detection(self):
        fd = debian_builder.acquire_build_lock(self.state)
        try:
            busy = artifacts.debian_upgrade_preflight(self.state)
            own = artifacts.debian_upgrade_preflight(self.state, has_build_lock=True)
        finally:
            debian_builder.release_build_lock(fd)
        self.assertTrue(busy['build_in_progress'])
        self.assertIn('build_in_progress', busy['warnings'])
        self.assertFalse(own['build_in_progress'])
        self.assertFalse(artifacts.debian_upgrade_preflight(self.state)['build_in_progress'])

    def test_tool_readiness_reported(self):
        res = artifacts.debian_upgrade_preflight(self.state)
        tools = res['tools']
        if pcompat.IS_WINDOWS:
            self.assertIn('qemu_img_ready', tools)
        else:
            self.assertFalse(tools['helper_ready'])
            self.assertIn('helper_missing', res['warnings'])

    def test_l6_quarantined_backing_generation_rejected_at_publish(self):
        import debian_registry as dreg
        prev = self.make_gen(fmt='qcow2')
        bad = self.make_gen(previous=prev, fmt='qcow2')
        self.set_current(bad, previous_generation=prev)
        mreg.private_dir(dreg.vms_root(self.state))
        mreg.write_private(dreg.registry_path(self.state), {'version': 1, 'vms': {}})

        def rollback_during_clone(src, dst, **_kw):
            Path(dst).write_bytes(b'QFI\xfb' + b'\x00' * 128)
            self.set_current(prev, previous_generation=None, quarantined_generations=[bad])

        with mock.patch.object(artifacts, 'locate_qemu_img_binary', return_value=Path('/usr/bin/qemu-img')), \
                mock.patch.object(artifacts, 'qcow2_create_overlay', side_effect=rollback_during_clone):
            with self.assertRaises(dreg.DebianRegistryError) as ctx:
                dreg.create_debian_vm(self.state, name='l6-vm', source_dir=ROOT)
        self.assertEqual(ctx.exception.code, 'golden_generation_missing')


if __name__ == '__main__':
    unittest.main()
