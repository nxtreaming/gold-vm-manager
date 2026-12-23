"""G05 clipboard protection: host probe, single-source clipboard mode, host_to_guest launch chain, B3 re-check."""
from __future__ import annotations

import contextlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

import bootstrap
import clipboard_guard as cg
import debian_artifacts as artifacts
import debian_engine
import debian_launcher
import debian_registry as dreg
import managed_registry as mreg
import platform_compat as pcompat
import preinstall_runtime as runtime


ROOT = Path(__file__).resolve().parents[1]
VM_ID = 'a' * 32


def _base_entry(vm_id: str = VM_ID, name: str = 'deb1', **extra) -> dict:
    entry = {
        'vm_id': vm_id,
        'name': name,
        'engine': 'debian-vz',
        'mac': '52:54:00:11:22:33',
        'vnc_port': 5910,
        'cpus': 4,
        'memory_gib': 4,
        'disk_gib': 16,
        'vpn_configured': False,
    }
    entry.update(extra)
    return entry


def _write_registry(state_dir: Path, entry: dict) -> Path:
    vdir = dreg.vm_dir(state_dir, entry['vm_id'])
    vdir.mkdir(parents=True, mode=0o700, exist_ok=True)
    reg_path = dreg.registry_path(state_dir)
    reg_path.parent.mkdir(parents=True, exist_ok=True)
    mreg.write_private(vdir / 'config.json', entry)
    mreg.write_private(reg_path, {'version': 1, 'vms': {entry['name']: entry}})
    return vdir


# ---------------------------------------------------------------------------
# clipboard_guard: closed-set classification
# ---------------------------------------------------------------------------
class ClipboardClassificationTests(unittest.TestCase):
    def assertClassified(self, names, categories, protected):
        res = cg.classify_clipboard_types(names)
        self.assertEqual(set(res), {'categories', 'protected_rich', 'recommended_mode'})
        self.assertEqual(res['categories'], categories)
        self.assertIs(res['protected_rich'], protected)
        self.assertEqual(res['recommended_mode'], 'host_to_guest' if protected else 'ok')
        for cat in res['categories']:
            self.assertIn(cat, cg.CATEGORIES)
        return res

    def test_spreadsheet_formats_macos_and_windows(self):
        self.assertClassified(['com.microsoft.Excel.sheet.binary', 'public.utf8-plain-text'],
                              ['excel_spreadsheet', 'plain_text'], True)
        self.assertClassified(['Biff12', 'XML Spreadsheet', 'CF_UNICODETEXT'],
                              ['excel_spreadsheet', 'plain_text'], True)
        self.assertClassified(['com.microsoft.ole.source'], ['excel_spreadsheet'], True)
        self.assertClassified(['Biff8'], ['excel_spreadsheet'], True)

    def test_wps_office_formats(self):
        self.assertClassified(['com.kingsoft.wps.cell'], ['wps_office'], True)
        self.assertClassified(['Kingsoft Data Descriptor', 'CF_TEXT'], ['wps_office', 'plain_text'], True)
        self.assertClassified(['WPS Table Data'], ['wps_office'], True)
        self.assertClassified(['et.sheet.native'], ['wps_office'], True)
        self.assertClassified(['wpp.slide.native'], ['wps_office'], True)

    def test_web_design_rich_formats(self):
        self.assertClassified(['org.chromium.web-custom-data'], ['web_design_rich'], True)
        self.assertClassified(['Chromium Web Custom Data'], ['web_design_rich'], True)
        self.assertClassified(['com.figma.layers'], ['web_design_rich'], True)
        self.assertClassified(['public.svg-image'], ['web_design_rich'], True)
        self.assertClassified(['image/svg+xml'], ['web_design_rich'], True)

    def test_rich_document_formats(self):
        self.assertClassified(['public.rtf'], ['rich_document'], True)
        self.assertClassified(['public.html', 'public.utf8-plain-text'], ['rich_document', 'plain_text'], True)
        self.assertClassified(['Rich Text Format'], ['rich_document'], True)
        self.assertClassified(['HTML Format'], ['rich_document'], True)
        self.assertClassified(['NeXT Rich Text Format v1.0 pasteboard type'], ['rich_document'], True)

    def test_image_binary_formats(self):
        self.assertClassified(['public.png'], ['image_binary'], True)
        self.assertClassified(['public.jpeg'], ['image_binary'], True)
        self.assertClassified(['public.tiff'], ['image_binary'], True)
        self.assertClassified(['PNG', 'JFIF'], ['image_binary'], True)
        self.assertClassified(['CF_DIBV5'], ['image_binary'], True)
        self.assertClassified(['CF_DIB', 'CF_BITMAP'], ['image_binary'], True)
        self.assertClassified(['CF_ENHMETAFILE'], ['image_binary'], True)

    def test_additional_rich_document_formats(self):
        self.assertClassified(['com.adobe.pdf'], ['rich_document'], True)
        self.assertClassified(['com.apple.iwork.pages.pasteboard'], ['rich_document'], True)
        self.assertClassified(['public.file-url'], ['rich_document'], True)
        self.assertClassified(['CF_HDROP'], ['rich_document'], True)

    def test_plain_text_only_and_empty_are_not_protected(self):
        self.assertClassified(['public.utf8-plain-text'], ['plain_text'], False)
        self.assertClassified(['CF_UNICODETEXT', 'CF_TEXT', 'CF_OEMTEXT'], ['plain_text'], False)
        self.assertClassified([], ['empty'], False)
        self.assertClassified(None, ['empty'], False)
        # A bare string is not a list of formats.
        self.assertClassified('public.rtf', ['empty'], False)
        # Unknown-only formats: non-empty but no recognised category.
        self.assertClassified(['com.example.unknown'], [], False)

    def test_casefold_strip_truncation_and_limits(self):
        self.assertClassified(['  Public.RTF  '], ['rich_document'], True)
        # Names are truncated to 128 chars before matching: prefix survives, late suffix does not.
        self.assertClassified(['public.rtf' + 'x' * 500], ['rich_document'], True)
        self.assertClassified(['y' * 130 + 'public.rtf'], [], False)
        # At most 256 formats are considered.
        self.assertClassified(['zz'] * 255 + ['public.rtf'], ['rich_document'], True)
        self.assertClassified(['zz'] * 256 + ['public.rtf'], [], False)
        # Non-string entries are ignored; unbounded iterables stop at the cap.
        self.assertClassified([None, 42, b'public.rtf'], ['empty'], False)
        self.assertClassified(itertools.count(), ['empty'], False)

    def test_zero_format_name_leakage(self):
        secret_name = 'com.example.private-format-ZZQ9'
        res = cg.classify_clipboard_types([secret_name, 'public.rtf', 'CF_UNICODETEXT'])
        blob = json.dumps(res)
        self.assertNotIn('private-format', blob)
        self.assertNotIn('public.rtf', blob)
        self.assertNotIn('CF_UNICODETEXT', blob)


# ---------------------------------------------------------------------------
# clipboard_guard: read-only probes, timeout degradation, 1 s cache
# ---------------------------------------------------------------------------
class _FakeUser32:
    """Only exposes the format-enumeration surface; any other call (e.g. data reads) fails loudly."""

    def __init__(self, *, open_failures: int = 0, formats=(), names=None):
        self.open_failures = open_failures
        self.open_calls = 0
        self.close_calls = 0
        self.formats = list(formats)
        self.names = dict(names or {})

    def OpenClipboard(self, hwnd):
        self.open_calls += 1
        return 0 if self.open_calls <= self.open_failures else 1

    def CloseClipboard(self):
        self.close_calls += 1
        return 1

    def EnumClipboardFormats(self, fmt):
        if fmt == 0:
            return self.formats[0] if self.formats else 0
        idx = self.formats.index(fmt)
        return self.formats[idx + 1] if idx + 1 < len(self.formats) else 0

    def GetClipboardFormatNameW(self, fmt, buf, size):
        buf.value = self.names.get(fmt, '')[: size - 1]
        return len(buf.value)

    def __getattr__(self, name):
        raise AssertionError(f'unexpected user32 call: {name}')


class ClipboardProbeTests(unittest.TestCase):
    def setUp(self):
        cg.clear_cache()
        self.addCleanup(cg.clear_cache)

    def _mac(self):
        return mock.patch.multiple(pcompat, IS_MACOS=True, IS_WINDOWS=False)

    def _completed(self, stdout: str, rc: int = 0):
        return subprocess.CompletedProcess(args=['osascript'], returncode=rc, stdout=stdout, stderr='')

    def test_macos_probe_uses_osascript_subprocess_with_timeout_and_clean_env(self):
        fake_env = {'PATH': '/usr/bin:/bin'}
        out = json.dumps({'changeCount': 7, 'types': ['com.microsoft.Excel.sheet.binary', 'public.utf8-plain-text']})
        with self._mac(), \
                mock.patch.object(cg, '_helper_available', return_value=True), \
                mock.patch.object(pcompat, 'clean_subprocess_env', return_value=fake_env), \
                mock.patch.object(cg.subprocess, 'run', return_value=self._completed(out)) as run:
            res = cg.inspect_host_clipboard()
        self.assertEqual(res, {
            'protected_rich': True,
            'categories': ['excel_spreadsheet', 'plain_text'],
            'recommended_mode': 'host_to_guest',
            'probe_status': 'ok',
        })
        argv = run.call_args.args[0]
        kwargs = run.call_args.kwargs
        self.assertEqual(argv[:3], ['/usr/bin/osascript', '-l', 'JavaScript'])
        self.assertEqual(kwargs['timeout'], 2.0)
        self.assertIs(kwargs['env'], fake_env)
        self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
        script = argv[-1]
        self.assertIn('generalPasteboard', script)
        self.assertIn('.types', script)
        self.assertIn('changeCount', script)
        for forbidden in ('stringForType', 'dataForType', 'readObjectsForClasses', 'propertyListForType'):
            self.assertNotIn(forbidden, script)

    def test_macos_probe_timeout_and_failures_degrade_to_unavailable(self):
        degraded = {'protected_rich': False, 'categories': [], 'recommended_mode': 'ok', 'probe_status': 'unavailable'}
        cases = [
            {'side_effect': subprocess.TimeoutExpired(cmd='osascript', timeout=2.0)},
            {'side_effect': OSError('boom')},
            {'return_value': self._completed('', rc=1)},
            {'return_value': self._completed('not json')},
            {'return_value': self._completed(json.dumps({'types': 'public.rtf'}))},
            {'return_value': self._completed('x' * (cg._MAX_PROBE_OUTPUT_CHARS + 1))},
        ]
        for kw in cases:
            with self.subTest(kw=list(kw)):
                cg.clear_cache()
                with self._mac(), \
                        mock.patch.object(cg, '_helper_available', return_value=True), \
                        mock.patch.object(cg.subprocess, 'run', **kw):
                    self.assertEqual(cg.inspect_host_clipboard(), degraded)

        cg.clear_cache()
        with self._mac(), \
                mock.patch.object(cg, '_helper_available', return_value=False), \
                mock.patch.object(cg.subprocess, 'run') as run:
            self.assertEqual(cg.inspect_host_clipboard(), degraded)
        run.assert_not_called()

    def test_probe_results_and_errors_never_leak_format_names_or_paths(self):
        secret = 'com.example.private-format-ZZQ9'
        out = json.dumps({'changeCount': 1, 'types': [secret, 'public.rtf']})
        with self._mac(), \
                mock.patch.object(cg, '_helper_available', return_value=True), \
                mock.patch.object(cg.subprocess, 'run', return_value=self._completed(out)):
            res = cg.inspect_host_clipboard()
        self.assertEqual(res['categories'], ['rich_document'])
        self.assertNotIn('private-format', json.dumps(res))
        self.assertNotIn('public.rtf', json.dumps(res))

        cg.clear_cache()
        with self._mac(), \
                mock.patch.object(cg, '_helper_available', return_value=True), \
                mock.patch.object(cg.subprocess, 'run', side_effect=OSError(f'{secret} /opt/probe-leak-path')):
            res2 = cg.inspect_host_clipboard()
        self.assertEqual(res2['probe_status'], 'unavailable')
        self.assertNotIn('private-format', json.dumps(res2))
        self.assertNotIn('probe-leak-path', json.dumps(res2))

    def test_one_second_ttl_cache_and_defensive_copies(self):
        clock = [100.0]
        out = json.dumps({'changeCount': 3, 'types': ['public.png']})
        with self._mac(), \
                mock.patch.object(cg, '_now', side_effect=lambda: clock[0]), \
                mock.patch.object(cg, '_helper_available', return_value=True), \
                mock.patch.object(cg.subprocess, 'run', return_value=self._completed(out)) as run:
            first = cg.inspect_host_clipboard()
            first['categories'].append('tampered')
            clock[0] = 100.6
            second = cg.inspect_host_clipboard()
            self.assertEqual(run.call_count, 1)
            self.assertEqual(second['categories'], ['image_binary'])
            clock[0] = 101.7
            cg.inspect_host_clipboard()
            self.assertEqual(run.call_count, 2)
            # A different user key never reuses the cached snapshot.
            with mock.patch.object(cg, '_cache_key', return_value='someone-else'):
                cg.inspect_host_clipboard()
            self.assertEqual(run.call_count, 3)

    def test_unsupported_platform_reports_unsupported(self):
        with mock.patch.multiple(pcompat, IS_MACOS=False, IS_WINDOWS=False):
            res = cg.inspect_host_clipboard()
        self.assertEqual(res['probe_status'], 'unsupported')
        self.assertIs(res['protected_rich'], False)

    def test_windows_enumeration_retries_open_and_always_closes(self):
        fake = _FakeUser32(
            open_failures=2,
            formats=[13, 0xC00A, 0xC00B, 15],
            names={0xC00A: 'Biff12', 0xC00B: 'HTML Format'},
        )
        with mock.patch.object(cg.time, 'sleep') as sleep:
            names = cg._windows_type_names(fake)
        self.assertEqual(names, ['CF_UNICODETEXT', 'Biff12', 'HTML Format', 'CF_HDROP'])
        self.assertEqual(fake.open_calls, 3)
        self.assertEqual(fake.close_calls, 1)
        self.assertEqual([c.args for c in sleep.call_args_list], [(0.05,), (0.05,)])

        busy = _FakeUser32(open_failures=99, formats=[13])
        with mock.patch.object(cg.time, 'sleep'):
            with self.assertRaises(OSError):
                cg._windows_type_names(busy)
        self.assertEqual(busy.open_calls, 5)
        self.assertEqual(busy.close_calls, 0)

        many = _FakeUser32(formats=list(range(0xC000, 0xC000 + 300)), names={})
        self.assertEqual(cg._windows_type_names(many), [])
        self.assertEqual(many.close_calls, 1)

    def test_windows_probe_through_inspect_and_busy_degradation(self):
        fake = _FakeUser32(formats=[13, 0xC00A, 0xC00B], names={0xC00A: 'Biff12', 0xC00B: 'HTML Format'})
        with mock.patch.multiple(pcompat, IS_MACOS=False, IS_WINDOWS=True), \
                mock.patch.object(pcompat, '_user32', fake, create=True), \
                mock.patch.object(cg, '_ensure_win_prototypes'):
            res = cg.inspect_host_clipboard()
        self.assertEqual(res, {
            'protected_rich': True,
            'categories': ['excel_spreadsheet', 'rich_document', 'plain_text'],
            'recommended_mode': 'host_to_guest',
            'probe_status': 'ok',
        })
        self.assertEqual(fake.close_calls, 1)

        cg.clear_cache()
        busy = _FakeUser32(open_failures=99)
        with mock.patch.multiple(pcompat, IS_MACOS=False, IS_WINDOWS=True), \
                mock.patch.object(pcompat, '_user32', busy, create=True), \
                mock.patch.object(cg, '_ensure_win_prototypes'), \
                mock.patch.object(cg.time, 'sleep'):
            res2 = cg.inspect_host_clipboard()
        self.assertEqual(res2['probe_status'], 'unavailable')
        self.assertIs(res2['protected_rich'], False)

    def test_source_never_uses_content_read_apis_or_in_process_appkit(self):
        src = Path(cg.__file__).read_text(encoding='utf-8')
        for forbidden in ('GetClipboardData', 'stringForType', 'dataForType', 'readObjectsForClasses',
                          'LoadLibrary', 'cdll', 'find_library', 'ctypes.util'):
            self.assertNotIn(forbidden, src)
        self.assertIsNone(re.search(r'/(?:Users|home)/[A-Za-z]', src))
        self.assertNotIn('issues/', src)
        self.assertIsNone(re.search(r'#\d{3,}', src))


# ---------------------------------------------------------------------------
# debian_registry: single source of truth (H1), no silent widening (H2)
# ---------------------------------------------------------------------------
class ClipboardModeRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-clipmode-')).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _entry(self) -> dict:
        return dreg.load_debian_registry(self.tmp)['vms']['deb1']

    def _config(self) -> dict:
        return mreg.read_private(dreg.vm_dir(self.tmp, VM_ID) / 'config.json')

    def test_modes_tuple_and_resolution_truth_table(self):
        self.assertEqual(dreg.CLIPBOARD_MODES, ('off', 'host_to_guest', 'bidirectional'))
        f = dreg.resolve_clipboard_mode
        self.assertEqual(f({}), 'bidirectional')
        self.assertEqual(f({'clipboard_enabled': True}), 'bidirectional')
        self.assertEqual(f({'clipboard_enabled': False}), 'off')
        # H1: stale permissive mode + enabled=False written by an older build -> off.
        self.assertEqual(f({'clipboard_enabled': False, 'clipboard_mode': 'bidirectional'}), 'off')
        self.assertEqual(f({'clipboard_enabled': False, 'clipboard_mode': 'host_to_guest'}), 'off')
        self.assertEqual(f({'clipboard_enabled': True, 'clipboard_mode': 'off'}), 'off')
        self.assertEqual(f({'clipboard_mode': 'host_to_guest'}), 'host_to_guest')
        self.assertEqual(f({'clipboard_enabled': True, 'clipboard_mode': 'host_to_guest'}), 'host_to_guest')
        self.assertEqual(f({'clipboard_enabled': True, 'clipboard_mode': 'bidirectional'}), 'bidirectional')
        # Malformed input fails closed.
        self.assertEqual(f({'clipboard_mode': 'everything'}), 'off')
        self.assertEqual(f({'clipboard_enabled': 'yes'}), 'off')
        self.assertEqual(f(None), 'off')
        self.assertEqual(dreg.stricter_clipboard_mode('bidirectional', 'host_to_guest'), 'host_to_guest')
        self.assertEqual(dreg.stricter_clipboard_mode('host_to_guest', 'off'), 'off')
        self.assertEqual(dreg.stricter_clipboard_mode('bidirectional', 'junk'), 'off')

    def test_validate_registry_rejects_unknown_clipboard_mode(self):
        _write_registry(self.tmp, _base_entry(clipboard_mode='everything'))
        with self.assertRaises(dreg.DebianRegistryError) as ctx:
            dreg.load_debian_registry(self.tmp)
        self.assertEqual(ctx.exception.code, 'invalid_debian_entry')
        self.assertEqual(ctx.exception.status, 500)
        for ok_mode in dreg.CLIPBOARD_MODES:
            _write_registry(self.tmp, _base_entry(clipboard_mode=ok_mode))
            self.assertEqual(dreg.load_debian_registry(self.tmp)['vms']['deb1']['clipboard_mode'], ok_mode)

    def test_h1_residual_bidirectional_with_enabled_false_resolves_off_everywhere(self):
        _write_registry(self.tmp, _base_entry(clipboard_mode='bidirectional', clipboard_enabled=False))
        self.assertEqual(dreg.resolve_clipboard_mode(self._entry()), 'off')
        self.assertEqual(debian_launcher._resolve_launch_clipboard_mode(self._config(), None, None), 'off')

    def test_positional_and_keyword_calls_write_all_fields_atomically(self):
        _write_registry(self.tmp, _base_entry())
        # Legacy positional bool call (engine compatibility).
        res = dreg.set_debian_clipboard(self.tmp, 'deb1', False)
        for doc in (res, self._entry(), self._config()):
            self.assertEqual(doc['clipboard_mode'], 'off')
            self.assertIs(doc['clipboard_enabled'], False)
            self.assertEqual(doc['clipboard_last_on_mode'], 'bidirectional')
        dreg.set_debian_clipboard(self.tmp, 'deb1', True)
        self.assertEqual(self._entry()['clipboard_mode'], 'bidirectional')
        self.assertIs(self._entry()['clipboard_enabled'], True)

        # Keyword mode call.
        res2 = dreg.set_debian_clipboard(self.tmp, 'deb1', mode='host_to_guest')
        for doc in (res2, self._entry(), self._config()):
            self.assertEqual(doc['clipboard_mode'], 'host_to_guest')
            self.assertIs(doc['clipboard_enabled'], True)
            self.assertEqual(doc['clipboard_last_on_mode'], 'host_to_guest')

        # Consistent pair and keyword enabled.
        dreg.set_debian_clipboard(self.tmp, 'deb1', enabled=True, mode='bidirectional')
        self.assertEqual(self._entry()['clipboard_mode'], 'bidirectional')
        dreg.set_debian_clipboard(self.tmp, 'deb1', enabled=False, mode='off')
        self.assertEqual(self._entry()['clipboard_mode'], 'off')
        # Positional mode string (enabled_or_mode compatibility).
        dreg.set_debian_clipboard(self.tmp, 'deb1', 'host_to_guest')
        self.assertEqual(self._entry()['clipboard_mode'], 'host_to_guest')

    def test_h2_enabled_true_never_widens_host_to_guest(self):
        _write_registry(self.tmp, _base_entry())
        dreg.set_debian_clipboard(self.tmp, 'deb1', mode='host_to_guest')
        dreg.set_debian_clipboard(self.tmp, 'deb1', True)
        self.assertEqual(self._entry()['clipboard_mode'], 'host_to_guest')
        dreg.set_debian_clipboard(self.tmp, 'deb1', enabled=True)
        self.assertEqual(self._entry()['clipboard_mode'], 'host_to_guest')
        # Off then legacy on restores the last on-mode, not bidirectional.
        dreg.set_debian_clipboard(self.tmp, 'deb1', enabled=False)
        self.assertEqual(self._entry()['clipboard_mode'], 'off')
        self.assertEqual(self._entry()['clipboard_last_on_mode'], 'host_to_guest')
        dreg.set_debian_clipboard(self.tmp, 'deb1', True)
        self.assertEqual(self._entry()['clipboard_mode'], 'host_to_guest')
        self.assertEqual(dreg.resolve_clipboard_mode(self._config()), 'host_to_guest')

    def test_engine_legacy_enabled_toggle_keeps_host_to_guest(self):
        _write_registry(self.tmp, _base_entry(clipboard_mode='host_to_guest', clipboard_enabled=True,
                                              clipboard_last_on_mode='host_to_guest'))
        ctrl = debian_engine.DebianController(self.tmp, ROOT)
        with mock.patch.object(ctrl, '_live_state', return_value=('stopped', {}, None)):
            res = ctrl.set_clipboard('deb1', {'enabled': True})
        self.assertTrue(res['ok'])
        self.assertEqual(self._entry()['clipboard_mode'], 'host_to_guest')

    def test_invalid_and_conflicting_requests_are_rejected(self):
        _write_registry(self.tmp, _base_entry())
        bad_calls = [
            ((), {}),
            (('yes',), {}),
            ((1,), {}),
            ((), {'mode': 'everything'}),
            ((), {'mode': True}),
            ((), {'enabled': False, 'mode': 'bidirectional'}),
            ((), {'enabled': False, 'mode': 'host_to_guest'}),
            ((), {'enabled': True, 'mode': 'off'}),
            (('off',), {'mode': 'off'}),
        ]
        for args, kwargs in bad_calls:
            with self.subTest(args=args, kwargs=kwargs):
                with self.assertRaises(dreg.DebianRegistryError) as ctx:
                    dreg.set_debian_clipboard(self.tmp, 'deb1', *args, **kwargs)
                self.assertEqual(ctx.exception.code, 'invalid_clipboard_setting')
                self.assertEqual(ctx.exception.status, 400)
        self.assertNotIn('clipboard_mode', self._entry())
        with self.assertRaises(dreg.DebianRegistryError) as ctx:
            dreg.set_debian_clipboard(self.tmp, 'ghost', mode='off')
        self.assertEqual(ctx.exception.status, 404)

    def test_build_number_metadata_helpers(self):
        with mock.patch.object(bootstrap, 'BUILD_NUMBER', 33, create=True):
            self.assertEqual(dreg.current_build_number(), 33)
        with mock.patch.object(bootstrap, 'BUILD_NUMBER', None, create=True):
            self.assertEqual(dreg.current_build_number(), bootstrap.CONTROLLER_VERSION)

        _write_registry(self.tmp, _base_entry())
        res = dreg.record_debian_started_build(self.tmp, 'deb1', 33)
        self.assertEqual(res['last_started_build_number'], 33)
        self.assertEqual(self._entry()['last_started_build_number'], 33)
        self.assertEqual(self._config()['last_started_build_number'], 33)
        for bad in (0, -1, 'abc', 3.5, True):
            with self.subTest(bad=bad):
                with self.assertRaises(dreg.DebianRegistryError):
                    dreg.record_debian_started_build(self.tmp, 'deb1', bad)
        with self.assertRaises(dreg.DebianRegistryError) as ctx:
            dreg.record_debian_started_build(self.tmp, 'ghost', 33)
        self.assertEqual(ctx.exception.status, 404)


# ---------------------------------------------------------------------------
# B3: create_debian_vm phase-3 re-check of the pinned qcow2 generation
# ---------------------------------------------------------------------------
class CreateVmBackingGenerationTests(unittest.TestCase):
    GEN = 'b' * 32

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='gvm-b3-')).resolve(strict=True)
        self.addCleanup(shutil.rmtree, self.root, True)
        self.state_dir = self.root / 'state'
        mreg.private_dir(self.state_dir)
        mreg.private_dir(artifacts.debian_root(self.state_dir))
        self.gen_dir = artifacts.golden_dir(self.state_dir) / 'releases' / self.GEN
        mreg.private_dir(self.gen_dir)
        self.golden_disk = self.gen_dir / 'disk.qcow2'
        self.golden_efi = self.gen_dir / 'efi-vars.bin'
        self.golden_disk.write_bytes(b'QFI\xfb' + b'\x00' * 508)
        self.golden_efi.write_bytes(b'\x00' * 4096)

    def _create(self, meta: dict, overlay):
        with mock.patch.object(artifacts, 'resolve_active_golden',
                               return_value=(self.golden_disk, self.golden_efi, meta)), \
                mock.patch.object(artifacts, 'locate_qemu_img_binary', return_value=self.root / 'qemu-img'), \
                mock.patch.object(artifacts, 'qcow2_create_overlay', side_effect=overlay), \
                mock.patch.object(dreg, '_port_available', return_value=True):
            return dreg.create_debian_vm(self.state_dir, name='b3-vm', cpus=2, memory_gib=2)

    def _meta(self, **extra) -> dict:
        meta = {'disk_format': 'qcow2', 'logical_gib': 20, 'os': artifacts.active_guest_os()}
        meta.update(extra)
        return meta

    def _assert_nothing_published(self):
        root = dreg.vms_root(self.state_dir)
        leftovers = sorted(p.name for p in root.iterdir()) if root.exists() else []
        self.assertEqual(leftovers, [])
        self.assertEqual(dreg.load_debian_registry(self.state_dir)['vms'], {})

    def test_generation_removed_during_clone_is_rejected_with_409_and_staging_cleaned(self):
        def overlay_then_concurrent_prune(src, dst, **kw):
            dst.write_bytes(b'QFI\xfb')
            src.unlink()  # a concurrent generation cleanup removes the base while we clone

        with self.assertRaises(dreg.DebianRegistryError) as ctx:
            self._create(self._meta(generation=self.GEN), overlay_then_concurrent_prune)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, 'golden_generation_missing')
        self._assert_nothing_published()

    def test_missing_backing_generation_is_rejected(self):
        with self.assertRaises(dreg.DebianRegistryError) as ctx:
            self._create(self._meta(), lambda src, dst, **kw: dst.write_bytes(b'QFI\xfb'))
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, 'golden_generation_missing')
        self._assert_nothing_published()

    def test_intact_generation_publishes_with_build_metadata(self):
        created = self._create(self._meta(generation=self.GEN), lambda src, dst, **kw: dst.write_bytes(b'QFI\xfb'))
        self.assertEqual(created['backing_generation'], self.GEN)
        self.assertEqual(created['disk_format'], 'qcow2')
        self.assertIn('created_build_number', created)
        self.assertTrue(dreg._valid_build_marker(created['created_build_number']))
        entry = dreg.load_debian_registry(self.state_dir)['vms']['b3-vm']
        self.assertEqual(entry['created_build_number'], created['created_build_number'])
        self.assertEqual(dreg.resolve_clipboard_mode(entry), 'bidirectional')


# ---------------------------------------------------------------------------
# Launcher: CLI, status.json, guest boot script and serial receipts (B1, H4, M8)
# ---------------------------------------------------------------------------
class LauncherClipboardModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-h2g-')).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_capabilities_and_engine_headless_probe_still_match(self):
        self.assertEqual(debian_launcher.LAUNCHER_CAPABILITIES, ('headless', 'no-clipboard', 'clipboard-mode', 'upgrade-claude'))
        src = Path(debian_launcher.__file__).read_text(encoding='utf-8')
        self.assertIsNotNone(re.search(r"^LAUNCHER_CAPABILITIES\s*=\s*\([^)]*'headless'", src, re.M))
        self.assertIsNotNone(re.search(r"^LAUNCHER_CAPABILITIES\s*=\s*\([^)]*'clipboard-mode'", src, re.M))
        self.assertIn('--no-clipboard', src)

    def _main(self, *extra):
        with mock.patch.object(debian_launcher, 'run_vm', return_value=0) as run_vm, \
                mock.patch.object(debian_launcher.diag, 'configure_sink'):
            rc = debian_launcher.main(['--vm-id', VM_ID, *extra])
        return rc, run_vm

    def test_cli_clipboard_mode_parses_and_conflicts_exit(self):
        rc, run_vm = self._main('--clipboard-mode', 'host_to_guest')
        self.assertEqual(rc, 0)
        kwargs = run_vm.call_args.kwargs
        self.assertEqual(kwargs['clipboard_mode'], 'host_to_guest')
        self.assertIsNone(kwargs['clipboard_enabled'])

        rc, run_vm = self._main()
        self.assertIsNone(run_vm.call_args.kwargs['clipboard_mode'])
        self.assertIsNone(run_vm.call_args.kwargs['clipboard_enabled'])

        rc, run_vm = self._main('--no-clipboard', '--clipboard-mode', 'off')
        self.assertEqual(run_vm.call_args.kwargs['clipboard_mode'], 'off')

        for bad in (('--no-clipboard', '--clipboard-mode', 'bidirectional'),
                    ('--no-clipboard', '--clipboard-mode', 'host_to_guest'),
                    ('--clipboard', '--clipboard-mode', 'off'),
                    ('--clipboard-mode', 'everything')):
            with self.subTest(argv=bad):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as ctx:
                        self._main(*bad)
                self.assertEqual(ctx.exception.code, 2)

    def test_launch_mode_resolution_and_status_fields(self):
        r = debian_launcher._resolve_launch_clipboard_mode
        self.assertEqual(r({}, None, None), 'bidirectional')
        self.assertEqual(r({'clipboard_mode': 'host_to_guest'}, None, None), 'host_to_guest')
        self.assertEqual(r({'clipboard_enabled': False, 'clipboard_mode': 'bidirectional'}, None, None), 'off')
        self.assertEqual(r({'clipboard_mode': 'host_to_guest'}, False, None), 'off')
        self.assertEqual(r({'clipboard_mode': 'off'}, None, 'host_to_guest'), 'host_to_guest')
        self.assertEqual(r({}, True, 'host_to_guest'), 'host_to_guest')
        with self.assertRaises(debian_launcher.LauncherError):
            r({}, False, 'bidirectional')
        with self.assertRaises(debian_launcher.LauncherError):
            r({}, None, 'everything')

        expected = {
            'off': ('off', False, False, None),
            'host_to_guest': ('host_to_guest', True, True, None),
            'bidirectional': ('bidirectional', True, True, True),
        }
        for mode, (st_mode, enabled, effective, enforced) in expected.items():
            with self.subTest(mode=mode):
                st: dict = {}
                debian_launcher._apply_clipboard_status(st, mode, headless=False)
                self.assertEqual(st['clipboard_mode'], st_mode)
                self.assertIs(st['clipboard_enabled'], enabled)
                self.assertIs(st['clipboard_effective'], effective)
                self.assertIs(st['clipboard_guest_enforced'], enforced)
        st_h: dict = {}
        debian_launcher._apply_clipboard_status(st_h, 'host_to_guest', headless=True)
        self.assertIsNone(st_h['clipboard_mode'])
        self.assertIsNone(st_h['clipboard_effective'])
        self.assertIsNone(st_h['clipboard_guest_enforced'])

    def _prepare_vm(self, **cfg_extra) -> tuple[Path, Path]:
        state_dir = self.tmp / 'state'
        state_dir.mkdir(mode=0o700, exist_ok=True)
        vdir = dreg.vm_dir(state_dir, VM_ID)
        for d in (artifacts.debian_root(state_dir), dreg.vms_root(state_dir), vdir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            d.chmod(0o700)
        entry = _base_entry(name='h2g-vm', **cfg_extra)
        mreg.write_private(vdir / 'config.json', entry)
        mreg.write_private(dreg.registry_path(state_dir), {'version': 1, 'vms': {'h2g-vm': entry}})
        mreg.write_private(vdir / 'vnc-secret.json', {'version': 1, 'password': 'pw-test-1'})
        mreg.write_private(vdir / 'shares.json', {'version': 1, 'shares': []})
        return state_dir, vdir

    def _run_until_helper(self, state_dir: Path, **kw) -> dict:
        vdir = dreg.vm_dir(state_dir, VM_ID)
        with mock.patch.object(artifacts, 'ensure_helper_binary', side_effect=RuntimeError('stop-before-boot')), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = debian_launcher.run_vm(state_dir=state_dir, source_dir=ROOT, vm_id=VM_ID,
                                        network_mode='offline', **kw)
        self.assertEqual(rc, 1)
        return mreg.read_private(vdir / 'status.json')

    @unittest.skipIf(pcompat.IS_WINDOWS, 'exercises the macOS VZ launcher path')
    def test_run_vm_without_flags_resolves_registry_mode_into_status(self):
        state_dir, _ = self._prepare_vm(clipboard_mode='host_to_guest', clipboard_enabled=True)
        st = self._run_until_helper(state_dir)
        self.assertEqual(st['state'], 'failed-closed')
        self.assertEqual(st['clipboard_mode'], 'host_to_guest')
        self.assertIs(st['clipboard_enabled'], True)
        self.assertIs(st['clipboard_effective'], True)
        self.assertIsNone(st['clipboard_guest_enforced'])
        entry = dreg.load_debian_registry(state_dir)['vms']['h2g-vm']
        self.assertTrue(dreg._valid_build_marker(entry.get('last_started_build_number')))

    @unittest.skipIf(pcompat.IS_WINDOWS, 'exercises the macOS VZ launcher path')
    def test_run_vm_h1_residual_and_explicit_mode_and_headless(self):
        state_dir, _ = self._prepare_vm(clipboard_mode='bidirectional', clipboard_enabled=False)
        st = self._run_until_helper(state_dir)
        self.assertEqual(st['clipboard_mode'], 'off')
        self.assertIs(st['clipboard_enabled'], False)
        self.assertIsNone(st['clipboard_guest_enforced'])

        st2 = self._run_until_helper(state_dir, clipboard_mode='host_to_guest')
        self.assertEqual(st2['clipboard_mode'], 'host_to_guest')
        self.assertIsNone(st2['clipboard_guest_enforced'])

        st3 = self._run_until_helper(state_dir, clipboard_mode='host_to_guest', headless=True)
        self.assertIsNone(st3['clipboard_mode'])
        self.assertIsNone(st3['clipboard_effective'])

        st4 = self._run_until_helper(state_dir, clipboard_enabled=False, clipboard_mode='bidirectional')
        self.assertEqual(st4['error_type'], 'clipboard_mode_conflict')

    def test_boot_script_mode_arguments_and_validation(self):
        with self.assertRaises(ValueError):
            debian_launcher._build_guest_boot_script(network_mode='offline', share_mounts=[],
                                                     clipboard_enabled=False, clipboard_mode='bidirectional')
        with self.assertRaises(ValueError):
            debian_launcher._build_guest_boot_script(network_mode='offline', share_mounts=[], clipboard_mode='both')

        for transport, dev in (('virtiofs', '/dev/hvc0'), ('qemu-iso-davfs', '/dev/ttyS0')):
            with self.subTest(transport=transport):
                script = debian_launcher._build_guest_boot_script(
                    network_mode='protected', share_mounts=[], clipboard_mode='host_to_guest',
                    share_transport=transport, secrets_nonce='a' * 32,
                )
                self.assertIn('CLIP_MODE=host_to_guest', script)
                self.assertIn('CLIP_ENABLED=1', script)
                self.assertIn('CLIP_SEND=0', script)
                self.assertIn(f'echo "GOLD_CLIPBOARD_H2G_OK" > {dev}', script)
                self.assertIn(f'echo "GOLD_CLIPBOARD_H2G_UNENFORCED" > {dev}', script)
                self.assertIn('grep -q \'"mode":"host_to_guest"\'', script)
                self.assertNotIn('GOLD_CLIPBOARD_ENFORCED', script)
                su_start = script.index("su - golduser -c '")
                su_end = script.index('\n# Root-side one-shot clipboard state forwarder', su_start)
                self.assertNotIn(dev, script[su_start:su_end])
                proc = subprocess.run(['/bin/bash', '-n'], input=script, text=True, capture_output=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)

        bidi = debian_launcher._build_guest_boot_script(network_mode='offline', share_mounts=[],
                                                        clipboard_mode='bidirectional')
        self.assertIn('CLIP_SEND=1', bidi)
        self.assertNotIn('# Root-side one-shot clipboard state forwarder', bidi)
        off = debian_launcher._build_guest_boot_script(network_mode='offline', share_mounts=[], clipboard_mode='off')
        self.assertIn('GOLD_CLIPBOARD_ENFORCED', off)
        self.assertNotIn('GOLD_CLIPBOARD_H2G_OK', off)

    def _run_h2g_stub(self, *, xvnc_help: str, xvnc_reject_args: bool = False,
                      vncconfig_help: str = '', expect_vncconfig: bool = False,
                      stale_state: str | None = None) -> dict:
        """Execute the generated host_to_guest clipboard section + root forwarder with stub binaries."""
        script = debian_launcher._build_guest_boot_script(
            network_mode='offline', share_mounts=[], clipboard_mode='host_to_guest',
        )
        clip_start = script.index('CLIP_ENABLED=')
        clip_end = script.index('  tint2 ', clip_start)
        clip_section = script[clip_start:clip_end]
        self.assertNotIn("'", clip_section, 'Raw single quote inside the single-quoted su -c body')
        proc_syntax = subprocess.run(['/bin/bash', '-n'], input=script, text=True, capture_output=True)
        self.assertEqual(proc_syntax.returncode, 0, proc_syntax.stderr)

        tmp = Path(tempfile.mkdtemp(prefix='h2g-stub-', dir=str(self.tmp))).resolve()
        bin_dir = tmp / 'bin'
        bin_dir.mkdir(mode=0o700)
        home_dir = tmp / 'home'
        (home_dir / '.vnc').mkdir(mode=0o700, parents=True)
        (home_dir / '.vnc' / 'passwd').write_bytes(b'12345678')
        xdg_dir = tmp / 'xdg'
        xdg_dir.mkdir(mode=0o700)
        logs_dir = tmp / 'logs'
        logs_dir.mkdir(mode=0o700)
        xvnc_log = tmp / 'xvnc_calls.log'
        vncconfig_log = tmp / 'vncconfig_calls.log'
        hvc_log = tmp / 'hvc0.log'
        if stale_state is not None:
            (xdg_dir / 'gold-clipboard').mkdir(mode=0o700)
            (xdg_dir / 'gold-clipboard' / 'state.json').write_text(stale_state, encoding='utf-8')

        xvnc_stub = bin_dir / 'Xtigervnc'
        xvnc_stub.write_text(
            '#!/bin/bash\n'
            'if [ "$1" = "-help" ]; then\n'
            f'  cat <<\'HELP\'\n{xvnc_help}\nHELP\n'
            '  exit 0\n'
            'fi\n'
            f'printf "%s\\n" "$*" >> "{xvnc_log}"\n'
            + (
                'if printf "%s" "$*" | grep -qE "AcceptCutText|SendCutText|AllowOverride|SendPrimary"; then\n'
                '  exit 1\n'
                'fi\n'
                if xvnc_reject_args else ''
            )
            + 'trap "kill $SP 2>/dev/null || true; exit 0" TERM INT\n'
            + 'sleep 5 & SP=$!\nwait $SP\n',
            encoding='utf-8',
        )
        xvnc_stub.chmod(0o755)
        if vncconfig_help:
            vc_stub = bin_dir / 'vncconfig'
            vc_stub.write_text(
                '#!/bin/bash\n'
                'if [ "$1" = "-help" ]; then\n'
                f'  cat <<\'HELP\'\n{vncconfig_help}\nHELP\n'
                '  exit 0\n'
                'fi\n'
                f'printf "%s\\n" "$*" >> "{vncconfig_log}"\n'
                'sleep 0.2\n',
                encoding='utf-8',
            )
            vc_stub.chmod(0o755)
        for name, body in (
            ('pkill', '#!/bin/bash\nexit 0\n'),
            ('pgrep', '#!/bin/bash\nexit 1\n'),
            ('dbus-launch', '#!/bin/bash\necho "DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/fake"\n'),
            ('xdg-mime', '#!/bin/bash\nexit 0\n'),
            ('xsetroot', '#!/bin/bash\nexit 0\n'),
            ('openbox', '#!/bin/bash\nexit 0\n'),
            ('xset', '#!/bin/bash\nexit 0\n'),
        ):
            p = bin_dir / name
            p.write_text(body, encoding='utf-8')
            p.chmod(0o755)

        run_snippet = (
            clip_section
            .replace('/tmp/', f'{logs_dir}/')
            .replace('sleep 1.2', 'sleep 0.15')
            .replace('sleep 0.8', 'sleep 0.1')
            .replace('sleep 0.5', 'sleep 0.05')
            .replace('sleep 2', 'sleep 0.15')
        )
        fwd_start = script.index('# Root-side one-shot clipboard state forwarder')
        root_fwd = (
            script[fwd_start:]
            .replace('/dev/hvc0', str(hvc_log))
            .replace('/run/user/$_gid/gold-clipboard/state.json', f'{xdg_dir}/gold-clipboard/state.json')
            .replace('sleep 0.5', 'sleep 0.05')
        )
        wait_vc = f' && [ -f "{vncconfig_log}" ]' if expect_vncconfig else ''
        outer = (
            f"bash -c '\n{run_snippet}\n"
            f"for _t in $(seq 1 40); do [ -f \"$CLIP_DIR/state.json\" ]{wait_vc} && break; sleep 0.05; done\n"
            f"kill \"$XVNC_PID\" 2>/dev/null || true\n'\n"
            + root_fwd
            + f"\nfor _t in $(seq 1 40); do [ -s \"{hvc_log}\" ] && break; sleep 0.05; done\nwait\n"
        )
        env = {'PATH': f'{bin_dir}:/usr/bin:/bin', 'HOME': str(home_dir), 'XDG_RUNTIME_DIR': str(xdg_dir)}
        res = subprocess.run(['/bin/bash', '-c', outer], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(res.returncode, 0, res.stderr)
        state_file = xdg_dir / 'gold-clipboard' / 'state.json'
        self.assertTrue(state_file.is_file(), res.stderr)
        self.assertEqual(stat.S_IMODE((xdg_dir / 'gold-clipboard').stat().st_mode), 0o700)
        return {
            'state': json.loads(state_file.read_text(encoding='utf-8')),
            'xvnc_calls': xvnc_log.read_text(encoding='utf-8').splitlines() if xvnc_log.exists() else [],
            'vncconfig_calls': vncconfig_log.read_text(encoding='utf-8').splitlines() if vncconfig_log.exists() else [],
            'hvc0': hvc_log.read_text(encoding='utf-8') if hvc_log.exists() else '',
        }

    MODERN_HELP = (
        '  AcceptCutText  - Accept clipboard updates from clients (default=1)\n'
        '  SendCutText    - Send clipboard changes to clients (default=1)\n'
        '  MaxCutText     - Maximum permitted length of an incoming clipboard update\n'
        '  SetPrimary     - Set the PRIMARY as well as the CLIPBOARD selection\n'
        '  SendPrimary    - Send the primary selection to clients\n'
        '  AllowOverride  - Comma separated list of parameters that can be modified\n'
    )
    LEGACY_HELP = '  AcceptCutText  - Accept clipboard updates\n  SendCutText    - Send clipboard updates\n'
    LEGACY_LOCK_HELP = LEGACY_HELP + '  AllowOverride  - Parameters that can be modified\n'
    VNCCONFIG_HELP = '  SendPrimary  - Send primary selection\n  SetPrimary   - Set primary selection\n'

    def test_stub_h2g_branch1_modern_xvnc_enforced_and_serial_ok(self):
        out = self._run_h2g_stub(xvnc_help=self.MODERN_HELP, vncconfig_help=self.VNCCONFIG_HELP)
        self.assertEqual(out['state'], {'mode': 'host_to_guest', 'reason': '', 'daemon': 'server'})
        self.assertEqual(len(out['xvnc_calls']), 1)
        cmd = out['xvnc_calls'][0]
        self.assertIn('-AcceptCutText=1 -SendCutText=0', cmd)
        self.assertNotIn('-SendCutText=1', cmd)
        self.assertIn('-AllowOverride=desktop', cmd)
        self.assertEqual(out['vncconfig_calls'], [])
        self.assertIn('GOLD_CLIPBOARD_H2G_OK', out['hvc0'])
        self.assertNotIn('GOLD_CLIPBOARD_H2G_UNENFORCED', out['hvc0'])

    def test_stub_h2g_branch2_rejected_args_fallback_reports_unenforced(self):
        stale = '{"mode":"host_to_guest","reason":"","daemon":"server"}\n'
        out = self._run_h2g_stub(xvnc_help=self.MODERN_HELP, xvnc_reject_args=True, stale_state=stale)
        self.assertEqual(len(out['xvnc_calls']), 2)
        self.assertIn('-SendCutText=0', out['xvnc_calls'][0])
        self.assertNotIn('CutText', out['xvnc_calls'][1])
        self.assertEqual(out['state'], {'mode': 'host_to_guest_unenforced', 'reason': 'clipboard_args_rejected', 'daemon': 'none'})
        self.assertIn('GOLD_CLIPBOARD_H2G_UNENFORCED', out['hvc0'])
        self.assertNotIn('GOLD_CLIPBOARD_H2G_OK', out['hvc0'])

    def test_stub_h2g_branch3_legacy_xvnc_without_lock_is_degraded_and_skips_vncconfig(self):
        out = self._run_h2g_stub(xvnc_help=self.LEGACY_HELP, vncconfig_help=self.VNCCONFIG_HELP)
        self.assertEqual(out['state'], {'mode': 'host_to_guest_degraded', 'reason': 'clipboard_args_rejected', 'daemon': 'none'})
        self.assertIn('-AcceptCutText=1 -SendCutText=0', out['xvnc_calls'][0])
        self.assertNotIn('AllowOverride', out['xvnc_calls'][0])
        self.assertEqual(out['vncconfig_calls'], [])
        self.assertIn('GOLD_CLIPBOARD_H2G_UNENFORCED', out['hvc0'])
        self.assertNotIn('GOLD_CLIPBOARD_H2G_OK', out['hvc0'])

    def test_stub_h2g_legacy_xvnc_with_lock_supervises_vncconfig(self):
        out = self._run_h2g_stub(xvnc_help=self.LEGACY_LOCK_HELP, vncconfig_help=self.VNCCONFIG_HELP,
                                 expect_vncconfig=True)
        self.assertEqual(out['state'], {'mode': 'host_to_guest', 'reason': '', 'daemon': 'vncconfig'})
        self.assertIn('-AllowOverride=desktop', out['xvnc_calls'][0])
        self.assertIn('-nowin -SetPrimary=1 -SendPrimary=0', out['vncconfig_calls'][0])
        self.assertIn('GOLD_CLIPBOARD_H2G_OK', out['hvc0'])

    def test_stub_h2g_missing_send_cut_text_is_unenforced(self):
        no_send = '  AcceptCutText  - Accept\n  AllowOverride  - Lock\n  SendPrimary  - p\n'
        out = self._run_h2g_stub(xvnc_help=no_send)
        self.assertEqual(out['state'], {'mode': 'host_to_guest_unenforced', 'reason': 'clipboard_args_rejected', 'daemon': 'none'})
        self.assertNotIn('SendCutText', out['xvnc_calls'][0])
        self.assertIn('GOLD_CLIPBOARD_H2G_UNENFORCED', out['hvc0'])

    def test_serial_h2g_scanner_markers_do_not_collide(self):
        slog = self.tmp / 'serial.log'
        slog.write_text('booting...\n', encoding='utf-8')
        off, ok, un = debian_launcher._scan_serial_for_clipboard_h2g(slog, 0)
        self.assertEqual((ok, un), (False, False))
        self.assertGreater(off, 0)
        with slog.open('a', encoding='utf-8') as f:
            f.write('GOLD_CLIPBOARD_H2G_UNENFORCED\n')
        off2, ok2, un2 = debian_launcher._scan_serial_for_clipboard_h2g(slog, off)
        self.assertEqual((ok2, un2), (False, True))
        self.assertGreater(off2, off)
        # 'off'-mode scanners never fire on host_to_guest receipts.
        self.assertFalse(debian_launcher._scan_serial_for_clipboard_unenforced(slog, 0)[1])
        self.assertFalse(debian_launcher._scan_serial_for_clipboard_enforced(slog, 0)[1])

        slog2 = self.tmp / 'serial2.log'
        slog2.write_text('GOLD_CLIPBOARD_H2G_OK\n', encoding='utf-8')
        _, ok3, un3 = debian_launcher._scan_serial_for_clipboard_h2g(slog2, 0)
        self.assertEqual((ok3, un3), (True, False))
        self.assertFalse(debian_launcher._scan_serial_for_clipboard_enforced(slog2, 0)[1])


# ---------------------------------------------------------------------------
# preinstall_runtime: isolated-clipboard-locked gates unchanged + read-only mode helper
# ---------------------------------------------------------------------------
class PreinstallClipboardModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-tart-mode-')).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.base = self.tmp / 'env'
        self.base.mkdir(mode=0o700)

    def test_read_only_mode_helper_follows_policy_and_lock_gate_holds(self):
        self.assertEqual(runtime.clipboard_mode(self.base), 'off')
        runtime.set_clipboard_shared(self.base, True)
        self.assertEqual(runtime.clipboard_mode(self.base), 'bidirectional')
        self.assertEqual(runtime.clipboard_mode(self.base, recovery=True), 'off')
        self.assertEqual(runtime.clipboard_mode(self.base, isolated=True), 'off')
        with self.assertRaisesRegex(runtime.RuntimePreparationError, '^isolated-clipboard-locked$'):
            runtime.set_clipboard_shared(self.base, True, isolated=True)
        runtime.set_clipboard_shared(self.base, False)
        runtime.mark_isolated(self.base)
        self.assertEqual(runtime.clipboard_mode(self.base), 'off')
        with self.assertRaisesRegex(runtime.RuntimePreparationError, '^isolated-clipboard-locked$'):
            runtime.set_clipboard_shared(self.base, True)
        self.assertEqual(runtime.clipboard_mode(self.base), 'off')

    def test_h1_rich_clipboard_copy_accurate_and_tart_no_h2g(self):
        import debian_engine
        self.assertIn('防止客机回写宿主机', debian_engine.RICH_CLIPBOARD_WARNING_TEXT)
        self.assertIn('不希望客机看到时请选「关闭」', debian_engine.RICH_CLIPBOARD_WARNING_TEXT)
        self.assertNotIn('需要持续保护请使用', debian_engine.RICH_CLIPBOARD_WARNING_TEXT)
        self.assertNotIn('双向模式下客机可读取', debian_engine.PREFLIGHT_MESSAGES['rich_clipboard_detected'])


if __name__ == '__main__':
    unittest.main()
