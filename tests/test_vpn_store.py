"""Synthetic private ticket tests only: no network, native processes or host profiles."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import copy
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import threading
import traceback
from types import SimpleNamespace
import unittest
from unittest import mock

import vpn_store as store
from vpn_config import VPNConfigurationError


NOW = 1700000000.0
JOB = 'a' * 32
OTHER_JOB = 'b' * 32
SECRET = 'synthetic-password-do-not-expose'
PROFILE_SECRET = 'synthetic-unused-upload-secret'
NODE_NAME = 'synthetic uploaded name'
HOST = 'unresolved-input.example.com'
SNI = 'tls-name.example.com'
IP = '8.8.8.8'
USER_UUID = 'b51cbf07-921a-43b9-9b3f-2f4e06a0b9cb'
PREFIX = 'gold-vpn-store-tests-'


def payload(**overrides):
    return {'input_mode': 'fields', 'nodes': [dict(
        {'type': 'tuic', 'server': IP, 'port': 443, 'password': SECRET,
         'uuid': USER_UUID, 'name': NODE_NAME, 'sni': SNI}, **overrides)]}


def path_payload(path):
    return {'input_mode': 'yaml_path', 'path': str(path)}


class StoreTests(unittest.TestCase):
    def setUp(self):
        base = Path(tempfile.gettempdir()).resolve(strict=True)
        self.root = Path(tempfile.mkdtemp(prefix=PREFIX, dir=base))
        identity = self.root.lstat()
        self.addCleanup(self.cleanup_owned, base / self.root.name, identity)
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700)
        self.state.chmod(0o700)
        self.inputs = self.state / 'vpn-inputs'
        self.run = self.start_patch('subprocess.run', side_effect=AssertionError('no real process'))
        self.start_patch('subprocess.Popen', side_effect=AssertionError('no real process'))
        self.start_patch('socket.getaddrinfo', side_effect=AssertionError('no real DNS'))

    def cleanup_owned(self, expected, identity):
        info = self.root.lstat()
        if (self.root != expected or not expected.is_absolute() or not expected.name.startswith(PREFIX)
                or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or (info.st_dev, info.st_ino) != (identity.st_dev, identity.st_ino)
                or self.root.resolve(strict=True) != expected):
            raise AssertionError('Refusing unsafe fixture cleanup')
        shutil.rmtree(expected)

    def start_patch(self, target, **kwargs):
        patch = mock.patch(target, **kwargs)
        result = patch.start()
        self.addCleanup(patch.stop)
        return result

    def submit(self, submitted=None, **kwargs):
        result = store.store_submission(self.state, payload() if submitted is None else submitted, now=NOW, **kwargs)
        self.ident = result['configuration_id']
        self.path = self.inputs / (self.ident + '.json')
        return result

    def assert_redacted(self, *values):
        for value in values:
            for sensitive in (SECRET, PROFILE_SECRET, NODE_NAME, HOST, SNI, IP, USER_UUID, str(self.root)):
                self.assertNotIn(sensitive, value)

    def reject(self, fn, *args, error=store.VPNStoreError, **kwargs):
        try:
            fn(*args, **kwargs)
        except error as exc:
            self.assert_redacted(str(exc), repr(exc), ''.join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
            return str(exc)
        self.fail('Expected a sanitized rejection')

    def read(self, **kwargs):
        return store.load_configuration(self.state, self.ident, **kwargs)

    def claim(self, job=JOB, **kwargs):
        return store.claim_configuration(self.state, self.ident, job, **kwargs)

    def test_round_trip_exposes_only_fixed_public_metadata(self):
        parsed = store.parse_submission(payload())
        result = self.submit()
        saved = self.read(now=NOW)
        self.assertEqual(set(result), {'configuration_id', 'summary', 'expires_in_seconds',
                                       'configuration_stored_privately', 'vpn_connected'})
        self.assertRegex(self.ident, r'^[0-9a-f]{32}$')
        self.assertTrue(result['configuration_stored_privately'])
        self.assertFalse(result['vpn_connected'])
        self.assertEqual(result['expires_in_seconds'], store.MAX_AGE_SECONDS)
        self.assertEqual(saved.summary, parsed.summary)
        self.assertEqual(saved.summary, result['summary'])
        self.assertEqual(saved.summary, {'node_count': 1, 'endpoint_count': 1, 'protocols': ['tuic'],
                                        'warnings': ['Submitted node names were replaced by generated private identifiers.'],
                                        'normalization_required': True})
        self.assertEqual(saved.private_config, parsed.private_config)
        self.assertEqual(saved.endpoints, (('udp', IP, 443),))
        self.assertIsNone(saved.bound_job)
        self.assert_redacted(repr(parsed), repr(saved), str(saved), json.dumps(result))
        self.assertNotIn(saved.digest, repr(saved) + repr(result))
        self.assertNotIn(NODE_NAME, self.path.read_text())
        self.assertEqual(stat.S_IMODE(self.inputs.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(self.path.stat().st_nlink, 1)
        self.assertEqual(list(self.inputs.iterdir()), [self.path])
        self.run.assert_not_called()

    def test_saved_configuration_gets_its_own_ticket_with_nothing_to_normalize(self):
        first = self.submit()
        original = self.read(now=NOW)
        later = NOW + 2 * store.MAX_AGE_SECONDS  # The first ticket has long expired; its VM keeps the nodes.
        self.reject(self.read, now=later)
        with mock.patch('vpn_store.resolve_public_hostname', side_effect=AssertionError('no DNS for a copy')):
            result = store.store_saved(self.state, copy.deepcopy(original.private_config), list(original.endpoints), now=later)
        self.assertEqual(set(result), set(first))
        self.assertNotEqual(result['configuration_id'], first['configuration_id'])
        self.assertEqual(result['summary'], {'node_count': 1, 'endpoint_count': 1, 'protocols': ['tuic'],
                                             'warnings': [], 'normalization_required': False})
        self.assertEqual(result['expires_in_seconds'], store.MAX_AGE_SECONDS)
        copied = store.load_configuration(self.state, result['configuration_id'], now=later)
        self.assertEqual(copied.private_config, original.private_config)
        self.assertEqual(copied.endpoints, original.endpoints)
        self.assertEqual(copied.digest, original.digest)
        self.assertEqual(copied.summary, result['summary'])
        self.assertIsNone(copied.bound_job)
        claimed = store.claim_configuration(self.state, result['configuration_id'], OTHER_JOB, now=later)
        self.assertEqual(claimed.bound_job, OTHER_JOB)
        self.assertEqual(len(list(self.inputs.iterdir())), 2)
        self.assert_redacted(json.dumps(result), repr(copied))
        ticket = self.inputs / (result['configuration_id'] + '.json')
        self.assertEqual(stat.S_IMODE(ticket.stat().st_mode), 0o600)
        self.reject(store.load_configuration, self.state,
                    store.store_saved(self.state, original.private_config, original.endpoints, now=later)['configuration_id'],
                    now=later + store.MAX_AGE_SECONDS + 1)
        self.run.assert_not_called()

    def test_saved_configuration_is_refused_unless_reparsing_changes_nothing(self):
        self.submit()
        original = self.read(now=NOW)
        config, endpoints = original.private_config, list(original.endpoints)

        def changed(**node):
            value = copy.deepcopy(config)
            value['proxies'][0].update(node)
            return value
        errors = (store.VPNStoreError, VPNConfigurationError)
        for label, candidate, pinned in (
                ('not yet normalized', {'proxies': payload()['nodes']}, endpoints),
                ('only the nodes', {'proxies': config['proxies']}, endpoints),
                ('unsupported option', changed(extra=SECRET), endpoints),
                ('another server', changed(server='9.9.9.9'), endpoints),
                ('another endpoint set', config, [('udp', '9.9.9.9', 443)]),
                ('no endpoints', config, []),
                ('extra policy', dict(config, extra=SECRET), endpoints),
                ('no nodes', dict(config, proxies=None), endpoints),
                ('not a mapping', [config], endpoints),
                ('endpoints not a list', config, 'udp')):
            with self.subTest(label):
                self.reject(store.store_saved, self.state, candidate, pinned, now=NOW, error=errors)
        self.reject(store.store_saved, self.state, config, endpoints, now='soon')
        self.assertEqual(list(self.inputs.iterdir()), [self.path])
        self.run.assert_not_called()

    def test_unexpected_parser_summary_is_not_exposed_or_written(self):
        parsed = store.parse_submission(payload())
        for summary in (dict(parsed.summary, extra=SECRET), dict(parsed.summary, warnings=[SECRET])):
            with self.subTest(shape=set(summary)):
                untrusted = replace(parsed, summary=summary)
                with mock.patch('vpn_store.parse_submission', side_effect=[untrusted, parsed]):
                    self.reject(self.submit)
        self.assertFalse(self.inputs.exists())

    def test_unclaimed_expiry_and_clock_validation_do_not_mutate(self):
        self.submit()
        age_boundary = NOW + store.MAX_AGE_SECONDS
        self.assertIsNone(self.read(now=age_boundary).bound_job)
        before = self.path.read_bytes()
        for operation in (self.read, self.claim):
            self.assertIn('过期', self.reject(operation, now=age_boundary + .01))
            for bad in (NOW - .01, True, '1700000000', float('nan'), float('inf'), float('-inf'), 1 << 100):
                with self.subTest(operation=operation.__name__, clock=bad):
                    self.assertIn('时间', self.reject(operation, now=bad))
        self.assertEqual(self.path.read_bytes(), before)

    def test_claim_is_exact_and_idempotent_even_past_unclaimed_expiry(self):
        self.submit()
        before = self.read(now=NOW)
        self.reject(self.read, job_id=JOB, now=NOW)
        self.reject(self.claim, job=None, now=NOW)
        self.reject(self.claim, job=SECRET, now=NOW)
        self.assertIsNone(self.read(now=NOW).bound_job)
        claimed = self.claim(now=NOW + store.MAX_AGE_SECONDS)
        self.assertEqual(claimed.bound_job, JOB)
        self.assertEqual(claimed.digest, before.digest)
        ino = self.path.stat().st_ino
        later = NOW + store.MAX_AGE_SECONDS * 2
        self.assertEqual(self.claim(now=later), claimed)
        self.assertEqual(self.read(job_id=JOB, now=later), claimed)
        self.assertEqual(self.path.stat().st_ino, ino)
        self.reject(self.read, now=later)
        self.reject(self.read, job_id=OTHER_JOB, now=later)
        self.reject(self.claim, job=OTHER_JOB, now=later)
        self.assertEqual(list(self.inputs.iterdir()), [self.path])

    def test_concurrent_claims_choose_only_one_job(self):
        self.submit()
        barrier = threading.Barrier(2, timeout=5)

        def try_claim(job_id):
            barrier.wait()
            try:
                return self.claim(job=job_id, now=NOW).bound_job
            except store.VPNStoreError as exc:
                self.assertIn('另一任务', str(exc))
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = [pool.submit(try_claim, job) for job in (JOB, OTHER_JOB)]
            results = [future.result(timeout=10) for future in outcomes]
        self.assertEqual(results.count(None), 1)
        winner = next(job for job in results if job is not None)
        self.assertEqual(self.read(job_id=winner, now=NOW).bound_job, winner)

    def test_record_schema_even_if_checksums_match(self):
        self.submit()
        valid = json.loads(self.path.read_bytes())
        cases = [
            ('identity', {'configuration_id': OTHER_JOB}), ('version type', {'version': 2.0}),
            ('v1', {'version': 1}), ('consent', {'consent': SECRET}),
            ('binding', {'bound_job': {'job_id': JOB}}), ('timestamp type', {'created_unix': True}),
            ('negative timestamp', {'created_unix': -1}), ('extra root key', {SECRET: None}),
            ('missing private field', {'private_config': {}}), ('endpoint mismatch', {'endpoints': [['udp', IP, 444]]}),
            ('wrong endpoint shape', {'endpoints': [SECRET]}),
            ('duplicate fence', {'endpoints': valid['endpoints'] * 2}),
            ('changed policy', {'private_config': dict(valid['private_config'], **{'allow-lan': True})}),
            ('numeric boolean', {'private_config': dict(valid['private_config'], **{'allow-lan': 0})}),
        ]
        summary = valid['summary']
        for key, value in (('node_count', True), ('node_count', 2), ('endpoint_count', 0),
                           ('protocols', ['tuic', 'tuic']), ('protocols', [SECRET]), ('warnings', [SECRET]),
                           ('warnings', summary['warnings'] * 2), ('warnings', SECRET),
                           ('normalization_required', 1), ('normalization_required', False), ('extra', SECRET)):
            cases.append(('summary ' + key, {'summary': dict(summary, **{key: value})}))
        for label, changes in cases:
            with self.subTest(case=label):
                record = dict(copy.deepcopy(valid), **changes)
                record['digest'] = store._digest(record['private_config'], record['endpoints'])
                record['record_digest'] = store._record_digest(record)
                self.path.write_bytes(store._json_bytes(record))
                self.reject(self.read, now=NOW)
                self.reject(self.claim, now=NOW)

    def test_checksum_covers_valid_looking_changes_to_metadata(self):
        self.submit()
        valid = json.loads(self.path.read_bytes())
        for change in ({'created_unix': NOW - 1}, {'bound_job': JOB},
                       {'summary': dict(valid['summary'], warnings=[], normalization_required=False)}):
            with self.subTest(keys=sorted(change)):
                self.path.write_bytes(store._json_bytes(dict(valid, **change)))
                self.assertIn('完整性', self.reject(self.read, now=NOW))

    def test_malformed_json_does_not_echo_private_text(self):
        self.submit()
        valid = self.path.read_bytes()
        malformed = (b'{"version":2,' + valid[1:], b'{"bad":"' + SECRET.encode() + b'"',
                     b'\xff' + SECRET.encode(), b'{"created_unix":NaN}', b'{"created_unix":1e9999}',
                     b'{"created_unix":' + b'9' * 10000 + b'}', b'[' * 5000 + b']' * 5000)
        for index, raw in enumerate(malformed):
            with self.subTest(case=index):
                self.path.write_bytes(raw)
                self.reject(self.read, now=NOW)

    def test_invalid_ids_and_missing_reads_do_not_create_storage(self):
        for ident in ('../' + SECRET, 'A' * 32, 'a' * 32 + '\n', True, None):
            self.reject(store.load_configuration, self.state, ident, now=NOW)
            self.reject(store.claim_configuration, self.state, ident, JOB, now=NOW)
        self.reject(store.load_configuration, self.state, OTHER_JOB, now=NOW)
        self.reject(store.claim_configuration, self.state, OTHER_JOB, JOB, now=NOW)
        self.assertFalse(self.inputs.exists())

    def test_directory_symlinks_at_ancestor_state_or_store_are_rejected(self):
        state_link = self.root / 'state-alias'
        state_link.symlink_to(self.state, target_is_directory=True)
        self.reject(store.store_submission, state_link, payload(), now=NOW)
        parent_link = self.root / 'parent-alias'
        parent_link.symlink_to(self.root, target_is_directory=True)
        self.reject(store.store_submission, parent_link / 'state', payload(), now=NOW)
        outside = self.root / 'elsewhere'
        outside.mkdir(mode=0o700)
        self.inputs.symlink_to(outside, target_is_directory=True)
        self.reject(store.store_submission, self.state, payload(), now=NOW)
        self.reject(store.load_configuration, self.state, OTHER_JOB, now=NOW)
        self.assertEqual(list(outside.iterdir()), [])

    def test_file_symlinks_hard_links_fifos_and_collisions_are_not_touched(self):
        self.submit()
        content = self.path.read_bytes()
        cases = [('1' * 32, lambda p: p.symlink_to(self.path)),
                 ('2' * 32, lambda p: p.symlink_to(self.root / 'not-created')),
                 ('3' * 32, lambda p: os.link(self.path, p)),
                 ('4' * 32, lambda p: os.mkfifo(p, 0o600))]
        for ident, make in cases:
            with self.subTest(ident=ident):
                path = self.inputs / (ident + '.json')
                make(path)
                expected = path.lstat()
                self.reject(store.load_configuration, self.state, ident, now=NOW)
                self.reject(store.claim_configuration, self.state, ident, JOB, now=NOW)
                with mock.patch('vpn_store.uuid.uuid4', return_value=SimpleNamespace(hex=ident)):
                    self.reject(store.store_submission, self.state, payload(), now=NOW)
                self.assertEqual((path.lstat().st_ino, path.lstat().st_mode), (expected.st_ino, expected.st_mode))
        self.reject(self.read, now=NOW)  # its hard-link count is now two
        self.assertEqual(self.path.read_bytes(), content)
        self.assertEqual(len(list(self.inputs.iterdir())), len(cases) + 1)
        self.assertFalse((self.root / 'not-created').exists())

    def test_regular_collision_does_not_replace_the_original(self):
        self.submit()
        before = self.path.stat(), self.path.read_bytes()
        with mock.patch('vpn_store.uuid.uuid4', return_value=SimpleNamespace(hex=self.ident)):
            self.assertIn('冲突', self.reject(store.store_submission, self.state, payload(), now=NOW))
        self.assertEqual(self.path.stat().st_ino, before[0].st_ino)
        self.assertEqual(self.path.read_bytes(), before[1])
        self.assertEqual(list(self.inputs.iterdir()), [self.path])

    def test_unsafe_modes_rejected_without_chmod_or_write(self):
        self.state.chmod(0o750)
        self.reject(store.store_submission, self.state, payload(), now=NOW)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o750)
        self.assertFalse(self.inputs.exists())
        self.state.chmod(0o700)
        self.submit()
        for path, safe, unsafe in ((self.inputs, 0o700, (0o750, 0o755)), (self.path, 0o600, (0o640, 0o700))):
            for mode in unsafe:
                path.chmod(mode)
                self.reject(self.read, now=NOW)
                self.reject(self.claim, now=NOW)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
            path.chmod(safe)
        self.assertIsNone(self.read(now=NOW).bound_job)

    def test_record_growth_after_read_cannot_be_overwritten_by_claim(self):
        self.submit()
        real_publish = store._publish_record
        changed = self.path.read_bytes() + b' '

        def mutate_then_publish(*args, **kwargs):
            self.path.write_bytes(changed)
            return real_publish(*args, **kwargs)

        with mock.patch('vpn_store._publish_record', side_effect=mutate_then_publish):
            self.reject(self.claim, now=NOW)
        self.assertEqual(self.path.read_bytes(), changed)
        self.assertEqual(list(self.inputs.iterdir()), [self.path])

    def test_stage_write_failure_is_redacted_and_original_is_preserved(self):
        self.submit()
        before = self.path.read_bytes()
        with mock.patch('vpn_store.os.fsync', side_effect=OSError(5, SECRET, self.path)):
            self.reject(self.claim, now=NOW)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.inputs.iterdir()), [self.path])
        self.assertIsNone(self.read(now=NOW).bound_job)

    def test_oversized_record_rejected_before_reading(self):
        self.submit()
        with self.path.open('wb') as stream:
            stream.truncate(store._MAX_RECORD_BYTES + 1)
        with mock.patch('vpn_store.os.pread') as read:
            self.reject(self.read, now=NOW)
            read.assert_not_called()

    def test_submission_limits_before_storage_and_processes(self):
        invalid = [dict(input_mode='fields', nodes=[payload()['nodes'][0] for _ in range(17)]),
                   payload(password='x' * 4097), payload(password='\ud800'),
                   dict(input_mode='yaml', yaml_text='界' * (store.MAX_CONFIG_BYTES // 3 + 1))]
        for value in invalid:
            self.reject(store.store_submission, self.state, value, now=NOW, error=VPNConfigurationError)
        self.reject(store.store_submission, self.state, payload(), now=float('nan'))
        self.run.assert_not_called()
        self.assertFalse(self.inputs.exists())

    def test_generated_nodes_must_also_fit_parser_byte_limit(self):
        nodes = [{'type': 'hysteria2', 'server': IP, 'port': 443, 'password': 'p',
                  'obfs': 'salamander', 'obfs-password': 'o'} for _ in range(16)]
        value = dict(input_mode='fields', nodes=nodes)
        room = store.MAX_CONFIG_BYTES - len(json.dumps(value, ensure_ascii=False).encode())
        for node in nodes:
            for key in ('password', 'obfs-password'):
                repeat = min(room // 4, 4095)
                node[key] += '🍃' * repeat
                room -= repeat * 4
        nodes[-1]['password'] += 'x' * room
        self.assertEqual(store.parse_submission(value).summary['node_count'], 16)
        self.reject(store.store_submission, self.state, value, now=NOW, error=VPNConfigurationError)
        self.assertFalse(self.inputs.exists())

    def test_yaml_limit_is_raw_bytes_and_upload_is_not_preserved(self):
        head = '# ' + PROFILE_SECRET + '\n# '
        text = head + '\\' * (store.MAX_CONFIG_BYTES - len(head))
        normalized_input = {'proxies': payload()['nodes'], 'secret': PROFILE_SECRET}
        self.run.side_effect = None
        self.run.return_value = SimpleNamespace(returncode=0, stdout=json.dumps(normalized_input).encode())
        result = self.submit({'input_mode': 'yaml', 'yaml_text': text})
        self.assertEqual(self.run.call_args.kwargs['input'], text.encode())
        self.assertEqual(self.read(now=NOW).summary, result['summary'])
        self.assertTrue(result['summary']['normalization_required'])
        self.assertNotIn(PROFILE_SECRET, self.path.read_text())
        self.assertNotIn('yaml_text', self.path.read_text())
        self.assert_redacted(repr(result))

    def test_yaml_path_reads_only_explicit_source_and_does_not_preserve_it(self):
        profile = {'proxies': payload()['nodes'], 'secret': PROFILE_SECRET}
        header = (json.dumps(profile) + '\n# ').encode()
        raw = header + b'x' * (store.MAX_CONFIG_BYTES - len(header))
        self.run.side_effect = None
        self.run.return_value = SimpleNamespace(returncode=0, stdout=json.dumps(profile).encode())
        for suffix in ('.yaml', '.yml'):
            with self.subTest(suffix=suffix):
                source = self.root / ('合成配置 with spaces' + suffix)
                source.write_bytes(raw)
                source.chmod(0o644)
                before = store._snapshot(source.stat())
                result = self.submit(path_payload(source))
                self.assertEqual(self.run.call_args.kwargs['input'], raw)
                self.assertNotIn(str(source), ' '.join(self.run.call_args.args[0]))
                stored = self.read(now=NOW)
                self.assertEqual(stored.summary, result['summary'])
                self.assertEqual(stored.private_config, store.parse_submission(payload()).private_config)
                self.assert_redacted(repr(result), repr(stored))
                record_text = self.path.read_text()
                for private in (str(source), source.name, PROFILE_SECRET, 'yaml_path', 'yaml_text'):
                    for output in (repr(result), repr(stored), record_text):
                        self.assertNotIn(private, output)
                self.assertEqual(store._snapshot(source.stat()), before)
                self.assertEqual(source.read_bytes(), raw)
        self.assertEqual(self.run.call_count, 2)

    def test_yaml_path_requires_exact_shape_and_canonical_syntax_before_io(self):
        source = self.root / (SECRET + '.yaml')
        bad_paths = (None, 123, source, str(source.relative_to(self.root)), '~/' + source.name,
                     'file://' + str(source), 'https://example.com/' + source.name, '/' + str(source),
                     str(self.root) + '//' + source.name, str(self.root) + '/./' + source.name,
                     str(self.root) + '/sub/../' + source.name, str(source) + '/', str(source) + '.json',
                     str(source) + '\n.yml', str(source) + '\u0085.yml', str(source) + '\u202e.yml',
                     str(source) + '\x00.yml', str(source) + '\ud800.yml',
                     str(self.root) + '/' + '界' * store._MAX_YAML_PATH_BYTES + '.yml',
                     str(self.root) + '/' + '界' * (store._MAX_YAML_PATH_BYTES // 3) + '.yml')
        bad = [{'input_mode': 'yaml_path', 'path': value} for value in bad_paths]
        bad += [{'input_mode': 'yaml_path'}, dict(path_payload(source), yaml_text=PROFILE_SECRET)]
        with mock.patch('vpn_store.os.open', side_effect=AssertionError('must reject before opening')):
            for index, submitted in enumerate(bad):
                with self.subTest(case=index):
                    self.reject(self.submit, submitted)
        self.assertFalse(self.inputs.exists())
        self.run.assert_not_called()

    def test_yaml_path_rejects_unsafe_source_entries_before_read(self):
        target = self.root / 'source.yaml'
        target.write_text('# ' + PROFILE_SECRET)
        target.chmod(0o644)
        alias = self.root / 'alias.yaml'
        alias.symlink_to(target)
        dangling = self.root / 'dangling.yml'
        dangling.symlink_to(self.root / 'missing.yaml')
        parent_link = self.root / 'ancestor'
        parent_link.symlink_to(self.root, target_is_directory=True)
        fifo = self.root / 'fifo.yaml'
        os.mkfifo(fifo, 0o600)
        dir_source = self.root / 'dir.yaml'
        dir_source.mkdir()
        oversized = self.root / 'oversized.yaml'
        with oversized.open('wb') as stream:
            stream.truncate(store.MAX_CONFIG_BYTES + 1)
        writable = self.root / 'writable.yml'
        writable.write_bytes(target.read_bytes())
        hard = self.root / 'second-link.yml'
        os.link(target, hard)
        with mock.patch('vpn_store.os.pread') as read:
            for index, source in enumerate((alias, dangling, parent_link / target.name, fifo, dir_source,
                                            oversized, target, hard, self.root / 'missing.yaml')):
                with self.subTest(case=index):
                    self.reject(self.submit, path_payload(source))
            for mode in (0o664, 0o646, 0o666):
                writable.chmod(mode)
                self.reject(self.submit, path_payload(writable))
                self.assertEqual(stat.S_IMODE(writable.stat().st_mode), mode)
            writable.chmod(0o644)
            with mock.patch('vpn_store.os.getuid', return_value=os.getuid() + 1):
                self.reject(self.submit, path_payload(writable))
            read.assert_not_called()
        self.assertFalse(self.inputs.exists())
        self.run.assert_not_called()

    def test_yaml_path_read_and_decode_errors_are_sanitized(self):
        source = self.root / (SECRET + '.yaml')
        source.write_bytes(b'\xff' + PROFILE_SECRET.encode())
        self.reject(self.submit, path_payload(source))
        with mock.patch('vpn_store.os.pread', side_effect=OSError(5, PROFILE_SECRET, source)):
            self.reject(self.submit, path_payload(source))
        self.assertFalse(self.inputs.exists())
        self.run.assert_not_called()

    def test_yaml_path_rejects_changed_file_identity_before_read(self):
        source = self.root / 'source.yaml'
        alternate = self.root / 'alternate.yaml'
        for entry in (source, alternate):
            entry.write_text('# ' + PROFILE_SECRET)
        real_open = os.open

        def open_different_source(path, flags, *args, **kwargs):
            if path == source.name:
                self.assertTrue(flags & os.O_NOFOLLOW)
                self.assertTrue(flags & os.O_NONBLOCK)
                path = alternate.name
            return real_open(path, flags, *args, **kwargs)

        with mock.patch('vpn_store.os.open', side_effect=open_different_source), mock.patch('vpn_store.os.pread') as read:
            self.reject(self.submit, path_payload(source))
            read.assert_not_called()
        self.assertFalse(self.inputs.exists())
        self.run.assert_not_called()

    def test_yaml_path_rejects_file_and_ancestor_changes_during_read(self):
        original = b'# ' + PROFILE_SECRET.encode()
        for case in ('file', 'ancestor'):
            with self.subTest(case=case):
                parent = self.root / case
                parent.mkdir()
                source = parent / 'source.yaml'
                source.write_bytes(original)
                real_pread = os.pread

                def read_and_change(fd, count, offset):
                    result = real_pread(fd, count, offset)
                    self.assertEqual(count, len(original))
                    if case == 'file':
                        with source.open('ab') as stream:
                            stream.write(b'\n# changed')
                    else:
                        parent.rename(self.root / 'moved')
                        parent.mkdir()
                        source.write_bytes(original)
                    return result

                with mock.patch('vpn_store.os.pread', side_effect=read_and_change):
                    self.reject(self.submit, path_payload(source))
                self.assertFalse(self.inputs.exists())
        self.run.assert_not_called()

    def test_dns_off_by_default_even_with_supplied_resolver(self):
        resolver = mock.Mock(return_value=[IP])
        self.reject(store.store_submission, self.state, payload(server=HOST), now=NOW, resolver=resolver,
                    error=VPNConfigurationError)
        self.reject(store.store_submission, self.state, payload(server=HOST), now=NOW, allow_resolve=1,
                    resolver=resolver)
        self.reject(store.store_submission, self.state, payload(server=HOST), now=NOW, allow_resolve=True,
                    resolver=None, error=VPNConfigurationError)
        resolver.assert_not_called()
        self.run.assert_not_called()
        self.assertFalse(self.inputs.exists())

    def test_explicit_fake_resolver_pins_all_and_is_never_used_on_read(self):
        resolver = mock.Mock(return_value=['9.9.9.9', IP])
        submitted = payload(server=HOST.upper())
        del submitted['nodes'][0]['sni']
        result = self.submit(submitted, allow_resolve=True, resolver=resolver)
        resolver.assert_called_once_with(HOST)
        claim = self.claim(now=NOW)
        self.assertEqual(claim.endpoints, (('udp', IP, 443),))
        self.assertEqual(claim.private_config['proxies'][0]['sni'], HOST)
        self.assertEqual(claim.private_config['proxies'][0]['server'], IP)
        self.assertEqual(self.read(job_id=JOB, now=NOW).summary, result['summary'])
        self.assert_redacted(repr(result), repr(claim))
        resolver.assert_called_once()
        self.run.assert_not_called()

    def test_bad_resolver_answers_and_exceptions_do_not_leak(self):
        for resolver in (mock.Mock(side_effect=RuntimeError(SECRET)),
                         mock.Mock(return_value=[IP, '127.0.0.1']), mock.Mock(return_value=[IP, '224.0.0.1']),
                         mock.Mock(return_value=[IP] * 17), mock.Mock(return_value=[HOST])):
            self.reject(store.store_submission, self.state, payload(server=HOST), now=NOW, allow_resolve=True,
                        resolver=resolver, error=VPNConfigurationError)
            resolver.assert_called_once_with(HOST)
        self.run.assert_not_called()
        self.assertFalse(self.inputs.exists())

    def test_opt_in_system_resolver_contract_is_simulated(self):
        self.run.side_effect = None
        self.run.return_value = SimpleNamespace(returncode=0, stdout=json.dumps([IP]).encode())
        self.submit(payload(server=HOST), allow_resolve=True)
        args, kwargs = self.run.call_args
        self.assertNotIn(HOST, ' '.join(args[0]))
        self.assertNotIn(SECRET, ' '.join(args[0]))
        self.assertEqual(kwargs['input'], json.dumps(HOST).encode())
        self.assertEqual(kwargs['timeout'], 12)
        self.assertEqual(kwargs['stderr'], subprocess.DEVNULL)
        self.assertEqual(self.read(now=NOW).endpoints, (('udp', IP, 443),))
        self.run.assert_called_once()
        self.run.side_effect = subprocess.TimeoutExpired(SECRET, 12)
        self.reject(store.resolve_public_hostname, HOST)

    def test_t19_and_t30_chained_proxy_store_saved_and_tamper_detection(self):
        # Forward-referenced 2-hop chain: socks5 exit referencing vless entry.
        chained = {
            'input_mode': 'fields',
            'nodes': [
                {'name': 'US-Exit', 'type': 'socks5', 'server': '1.1.1.2', 'port': 1080,
                 'username': 'exit-user', 'password': SECRET, 'dialer-proxy': 'HK-Entry'},
                {'name': 'HK-Entry', 'type': 'vless', 'server': IP, 'port': 443,
                 'uuid': '11111111-2222-4333-8444-555555555555', 'network': 'tcp', 'tls': True,
                 'servername': HOST},
            ],
        }
        result = self.submit(chained)
        self.assertEqual(result['summary']['node_count'], 2)
        self.assertEqual(result['summary']['endpoint_count'], 1)
        self.assertEqual(result['summary']['protocols'], ['socks5', 'vless'])
        self.assertTrue(result['summary']['normalization_required'])
        self.assertIn(store._CHAIN_WARNING, result['summary']['warnings'])
        self.assertIn(store._CHAIN_PLAINTEXT_HOP_WARNING, result['summary']['warnings'])
        self.assert_redacted(json.dumps(result))

        loaded = self.read(now=NOW)
        self.assertEqual(loaded.endpoints, (('tcp', IP, 443),))
        self.assertEqual(loaded.private_config['proxies'][0]['dialer-proxy'], 'proxy-2')
        self.assertEqual(loaded.private_config['proxy-groups'][0]['proxies'], ['proxy-1'])
        self.assertEqual(loaded.private_config['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])

        claimed = self.claim(now=NOW)
        self.assertEqual(claimed.endpoints, (('tcp', IP, 443),))

        # store_saved round-trip reproduces chain without DNS and clears warnings.
        reissued = store.store_saved(self.state, claimed.private_config, claimed.endpoints, now=NOW + 10)
        self.assertEqual(reissued['summary']['node_count'], 2)
        self.assertEqual(reissued['summary']['endpoint_count'], 1)
        self.assertEqual(reissued['summary']['protocols'], ['socks5', 'vless'])
        self.assertFalse(reissued['summary']['normalization_required'])
        self.assertEqual(reissued['summary']['warnings'], [])
        reloaded = store.load_configuration(self.state, reissued['configuration_id'], now=NOW + 10)
        self.assertEqual(reloaded.private_config, claimed.private_config)
        self.assertEqual(reloaded.endpoints, claimed.endpoints)

        # T-19: tamper without recomputing digest -> integrity error.
        path = self.inputs / (reissued['configuration_id'] + '.json')
        original = json.loads(path.read_text(encoding='utf-8'))
        def write_record(rec):
            path.write_text(json.dumps(rec), encoding='utf-8')
            os.chmod(path, 0o600)

        bad_no_digest = copy.deepcopy(original)
        bad_no_digest['private_config']['proxies'][0]['dialer-proxy'] = 'DIRECT'
        write_record(bad_no_digest)
        with self.assertRaises(store.VPNStoreError) as caught:
            store.load_configuration(self.state, reissued['configuration_id'], now=NOW + 10)
        self.assertEqual(str(caught.exception), store._INTEGRITY)

        # T-30: tamper WITH recomputed unkeyed digests -> policy check rejects as _INVALID_RECORD.
        def mutate_and_resign(mutator):
            rec = copy.deepcopy(original)
            mutator(rec)
            rec['digest'] = store._digest(rec['private_config'], rec['endpoints'])
            rec['record_digest'] = store._record_digest(rec)
            write_record(rec)
            with self.assertRaises(store.VPNStoreError) as err:
                store.load_configuration(self.state, reissued['configuration_id'], now=NOW + 10)
            self.assertEqual(str(err.exception), store._INVALID_RECORD)

        mutate_and_resign(lambda r: r['private_config']['proxies'][0].__setitem__('dialer-proxy', 'DIRECT'))
        mutate_and_resign(lambda r: r['private_config']['proxies'][0].__setitem__('dialer-proxy', 'PROXY'))
        mutate_and_resign(lambda r: r['private_config']['proxies'][0].__setitem__('dialer-proxy', 'proxy-1'))
        mutate_and_resign(lambda r: r['private_config']['proxies'][0].__setitem__('dialer-proxy', 'proxy-9'))
        mutate_and_resign(lambda r: r['private_config']['proxies'][0].__setitem__('udp', True))
        mutate_and_resign(lambda r: r['private_config']['proxies'][0].__setitem__('tls', True))
        mutate_and_resign(lambda r: r['private_config']['proxies'][0].__setitem__('skip-cert-verify', True))
        mutate_and_resign(lambda r: r['private_config']['proxy-groups'][0]['proxies'].append('proxy-2'))
        mutate_and_resign(lambda r: r['private_config']['proxy-groups'][0].__setitem__('proxies', ['proxy-2']))
        mutate_and_resign(lambda r: r['private_config'].__setitem__('rules', ['MATCH,PROXY']))
        mutate_and_resign(lambda r: r['private_config']['proxies'].reverse())
        mutate_and_resign(lambda r: r['endpoints'].append(['tcp', '1.1.1.2', 1080]))
        mutate_and_resign(lambda r: r['private_config']['proxies'][0].pop('dialer-proxy'))

    def test_p2_5_and_p2_6_runtime_debian_fence_and_legacy_golden_bytes(self):
        import socket as sockmod
        import struct
        import debian_policy
        import debian_registry
        import packet_policy
        import preinstall_runtime

        # P2-6: frozen v1.7.11 multi-node non-chained golden JSON bytes remain byte-for-byte identical.
        golden_config = {
            'allow-lan': False, 'bind-address': '127.0.0.1',
            'dns': {
                'default-nameserver': ['https://1.1.1.1/dns-query#PROXY'],
                'direct-nameserver': [], 'enable': True, 'enhanced-mode': 'fake-ip',
                'fake-ip-filter': [], 'fake-ip-range': '198.18.0.1/16', 'fallback': [],
                'ipv6': False, 'listen': '127.0.0.1:1053',
                'nameserver': ['https://1.1.1.1/dns-query#PROXY'],
                'proxy-server-nameserver': ['https://1.1.1.1/dns-query#PROXY'],
                'respect-rules': True, 'use-hosts': False, 'use-system-hosts': False,
            },
            'external-controller': '', 'ipv6': False, 'log-level': 'silent',
            'mixed-port': 7890, 'mode': 'rule',
            'profile': {'store-fake-ip': False, 'store-selected': False},
            'proxies': [
                {'name': 'proxy-1', 'network': 'tcp', 'password': SECRET, 'port': 443,
                 'server': IP, 'skip-cert-verify': False, 'sni': HOST, 'type': 'trojan', 'udp': True},
                {'cipher': 'aes-256-gcm', 'name': 'proxy-2', 'password': SECRET, 'port': 8388,
                 'server': '1.1.1.1', 'type': 'ss', 'udp': False},
            ],
            'proxy-groups': [{'name': 'PROXY', 'proxies': ['proxy-1', 'proxy-2'], 'type': 'select'}],
            'rules': ['MATCH,PROXY'],
            'tun': {
                'auto-detect-interface': True, 'auto-route': True,
                'dns-hijack': ['any:53', 'tcp://any:53'], 'enable': True,
                'mtu': 1500, 'stack': 'gvisor', 'strict-route': True,
            },
        }
        golden_endpoints = (('tcp', '1.1.1.1', 8388), ('tcp', IP, 443))
        golden_bytes = json.dumps(golden_config, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
        checked_legacy = store.parse_submission({'input_mode': 'fields', 'nodes': golden_config['proxies']})
        self.assertEqual(checked_legacy.private_json.encode('ascii'), golden_bytes)
        self.assertEqual(checked_legacy.endpoints, golden_endpoints)

        # P2-5: preinstall_runtime._private_config, debian_registry._write_vpn_bundle, and L2/L3/L4 fence assertions.
        chained = store.parse_submission({
            'input_mode': 'fields',
            'nodes': [
                {'name': 'HK', 'type': 'vless', 'server': IP, 'port': 443,
                 'uuid': '11111111-2222-4333-8444-555555555555', 'network': 'tcp', 'tls': True,
                 'servername': HOST},
                {'name': 'US', 'type': 'socks5', 'server': '1.1.1.2', 'port': 1080,
                 'username': 'u', 'password': SECRET, 'dialer-proxy': 'HK'},
            ],
        })
        sha1 = preinstall_runtime._private_config(chained.private_config, chained.endpoints)
        sha2 = preinstall_runtime._private_config(chained.private_config, chained.endpoints)
        self.assertEqual(sha1, sha2)
        with self.assertRaises(preinstall_runtime.RuntimePreparationError) as err_ep:
            preinstall_runtime._private_config(chained.private_config, list(chained.endpoints) + [('tcp', '1.1.1.2', 1080)])
        self.assertEqual(str(err_ep.exception), 'endpoint-config-mismatch')
        bad_rule = copy.deepcopy(chained.private_config)
        bad_rule['rules'] = ['MATCH,PROXY']
        with self.assertRaises(preinstall_runtime.RuntimePreparationError) as err_cfg:
            preinstall_runtime._private_config(bad_rule, chained.endpoints)
        self.assertEqual(str(err_cfg.exception), 'private-config-changed')

        # debian_registry._write_vpn_bundle preserves dialer-proxy, MATCH,REJECT, and entry-only endpoints.
        ticket = self.submit({
            'input_mode': 'fields',
            'nodes': chained.private_config['proxies'],
        })
        stored = store.load_configuration(self.state, ticket['configuration_id'], now=NOW)
        vdir = self.root / 'debian-vm'
        vdir.mkdir(mode=0o700)
        bundle = debian_registry._write_vpn_bundle(vdir, stored)
        self.assertEqual(bundle['endpoints'], [['tcp', IP, 443]])
        self.assertEqual(bundle['mihomo_config']['proxies'][1]['dialer-proxy'], 'proxy-1')
        self.assertEqual(bundle['mihomo_config']['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])
        self.assertEqual(bundle['mihomo_config']['tun']['route-exclude-address'], ['192.168.127.0/24'])

        # Real PacketPolicy & DebianPacketPolicy allow entry (IP:443) and drop exit (1.1.1.2:1080).
        guest_mac = '02:00:00:00:00:02'
        gw_mac = '5a:94:ef:e4:0c:dd'

        def tcp_syn_frame(dst_ip, dst_port, src_port=40000):
            eth = bytes.fromhex(gw_mac.replace(':', '')) + bytes.fromhex(guest_mac.replace(':', '')) + struct.pack('!H', 0x0800)
            src_b = sockmod.inet_aton('192.168.127.2')
            dst_b = sockmod.inet_aton(dst_ip)
            ip_hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40, 1, 0, 64, 6, 0, src_b, dst_b)
            ip_hdr = ip_hdr[:10] + struct.pack('!H', packet_policy._checksum(ip_hdr)) + ip_hdr[12:]
            tcp_hdr = struct.pack('!HHIIBBHHH', src_port, dst_port, 1000, 0, 0x50, 0x02, 65535, 0, 0)
            pseudo = struct.pack('!4s4sBBH', src_b, dst_b, 0, 6, len(tcp_hdr))
            tcp_hdr = tcp_hdr[:16] + struct.pack('!H', packet_policy._checksum(pseudo + tcp_hdr)) + tcp_hdr[18:]
            return eth + ip_hdr + tcp_hdr

        for pol in (packet_policy.PacketPolicy(guest_mac, chained.endpoints),
                    debian_policy.DebianPacketPolicy(guest_mac, chained.endpoints)):
            self.assertTrue(pol.allow_outbound(tcp_syn_frame(IP, 443, 40001)))
            self.assertFalse(pol.allow_outbound(tcp_syn_frame('1.1.1.2', 1080, 40002)))

    def test_plan006_t12_anytls_store_reissue_and_tamper_detection(self):
        anytls_single = {
            'input_mode': 'fields',
            'nodes': [{
                'name': 'AnyTLS-Entry', 'type': 'anytls', 'server': IP, 'port': 443,
                'password': SECRET, 'sni': HOST, 'skip-cert-verify': False,
                'alpn': ['h2'], 'client-fingerprint': 'chrome', 'udp': False,
                'idle-session-check-interval': 30, 'idle-session-timeout': 60, 'min-idle-session': 2,
            }],
        }
        result = self.submit(anytls_single)
        self.assertEqual(result['summary']['node_count'], 1)
        self.assertEqual(result['summary']['endpoint_count'], 1)
        self.assertEqual(result['summary']['protocols'], ['anytls'])
        self.assert_redacted(json.dumps(result))

        loaded = self.read(now=NOW)
        self.assertEqual(loaded.endpoints, (('tcp', IP, 443),))
        self.assertEqual(loaded.private_config['rules'], ['MATCH,PROXY', 'MATCH,REJECT'])
        claimed = self.claim(now=NOW)
        self.assertEqual(claimed.private_config, loaded.private_config)

        reissued = store.store_saved(self.state, claimed.private_config, claimed.endpoints, now=NOW + 10)
        self.assertEqual(reissued['summary']['protocols'], ['anytls'])
        self.assertFalse(reissued['summary']['normalization_required'])
        reloaded = store.load_configuration(self.state, reissued['configuration_id'], now=NOW + 10)
        self.assertEqual(reloaded.private_config, claimed.private_config)
        self.assertEqual(reloaded.endpoints, claimed.endpoints)

        # Also verify chained anytls -> socks5 store_saved round-trip.
        chained = self.submit({
            'input_mode': 'fields',
            'nodes': [
                {'name': 'A', 'type': 'anytls', 'server': IP, 'port': 443, 'password': SECRET, 'sni': HOST},
                {'name': 'B', 'type': 'socks5', 'server': '1.1.1.2', 'port': 1080, 'dialer-proxy': 'A'},
            ],
        })
        self.assertEqual(chained['summary']['protocols'], ['anytls', 'socks5'])
        chained_claimed = store.claim_configuration(self.state, chained['configuration_id'], 'a' * 32, now=NOW)
        chained_re = store.store_saved(self.state, chained_claimed.private_config, chained_claimed.endpoints, now=NOW + 10)
        self.assertEqual(chained_re['summary']['protocols'], ['anytls', 'socks5'])
        self.assertEqual(chained_claimed.endpoints, (('tcp', IP, 443),))

        # Tamper detection on single AnyTLS record.
        path = self.inputs / (reissued['configuration_id'] + '.json')
        original = json.loads(path.read_text(encoding='utf-8'))

        def write_record(rec):
            path.write_text(json.dumps(rec), encoding='utf-8')
            os.chmod(path, 0o600)

        # 1. Tamper without recomputing digest -> _INTEGRITY.
        bad_no_digest = copy.deepcopy(original)
        bad_no_digest['private_config']['proxies'][0]['min-idle-session'] = 10
        write_record(bad_no_digest)
        with self.assertRaises(store.VPNStoreError) as caught:
            store.load_configuration(self.state, reissued['configuration_id'], now=NOW + 10)
        self.assertEqual(str(caught.exception), store._INTEGRITY)

        # 2. Tamper WITH recomputed unkeyed digests -> policy check rejects as _INVALID_RECORD.
        def mutate_and_resign(mutator):
            rec = copy.deepcopy(original)
            mutator(rec)
            rec['digest'] = store._digest(rec['private_config'], rec['endpoints'])
            rec['record_digest'] = store._record_digest(rec)
            write_record(rec)
            with self.assertRaises(store.VPNStoreError) as err:
                store.load_configuration(self.state, reissued['configuration_id'], now=NOW + 10)
            self.assertEqual(str(err.exception), store._INVALID_RECORD)

        mutate_and_resign(lambda r: r['endpoints'].append(['udp', IP, 443]))
        mutate_and_resign(lambda r: r['private_config']['proxies'][0].__setitem__('min-idle-session', 65))
        mutate_and_resign(lambda r: r['private_config']['proxies'][0].__setitem__('skip-cert-verify', True))
        mutate_and_resign(lambda r: r['private_config']['proxies'][0].__setitem__('tls', True))
        mutate_and_resign(lambda r: r['summary'].__setitem__('protocols', ['vmess']))
        mutate_and_resign(lambda r: r['private_config'].__setitem__('rules', ['MATCH,PROXY']))


def _js_string(literal):
    """Decode one single- or double-quoted JS string literal (only simple escapes are used)."""
    body = literal[1:-1]
    out, i = [], 0
    while i < len(body):
        if body[i] == '\\':
            nxt = body[i + 1]
            out.append({'n': '\n', 't': '\t'}.get(nxt, nxt))
            i += 2
        else:
            out.append(body[i])
            i += 1
    return ''.join(out)


def _js_warning_table(relative):
    """Extract the keys of `const WARNINGS = { ... };` and the INSECURE_TLS_WARNING constant."""
    import re
    source = (Path(__file__).resolve().parents[1] / relative).read_text(encoding='utf-8')
    start = source.index('const WARNINGS = {')
    end = source.index('\n  };', start)
    block = source[start + len('const WARNINGS = {'):end]
    literal = r"""('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")"""
    keys = [_js_string(m.group(1)) for m in re.finditer(r'^\s*' + literal + r'\s*:', block, re.M)]
    entries = [line for line in block.splitlines() if line.strip()]
    constant = re.search(r'const INSECURE_TLS_WARNING = ' + literal + ';', source)
    return keys, len(entries), _js_string(constant.group(1)) if constant else None


class PLAN009InsecureTLSStoreTests(unittest.TestCase):
    """PLAN_009: warning allowlist, two-way consistency, and re-consent when reusing a VM's nodes."""

    # Reuse the StoreTests fixture helpers without re-running its test methods.
    setUp = StoreTests.setUp
    cleanup_owned = StoreTests.cleanup_owned
    start_patch = StoreTests.start_patch
    submit = StoreTests.submit
    assert_redacted = StoreTests.assert_redacted
    reject = StoreTests.reject
    read = StoreTests.read
    claim = StoreTests.claim

    def insecure_payload(self, **overrides):
        return payload(**dict({'skip-cert-verify': True}, **overrides))

    def test_js_translation_keys_exactly_match_the_python_allowlist(self):
        from vpn_config import _INSECURE_TLS_WARNING
        for relative in ('static/preinstall.js', 'static/debian.js'):
            with self.subTest(file=relative):
                keys, entries, constant = _js_warning_table(relative)
                self.assertEqual(len(keys), entries, 'every WARNINGS line must be a parsable literal key')
                self.assertEqual(len(keys), len(set(keys)))
                self.assertEqual(set(keys), set(store._SAFE_WARNINGS))
                self.assertEqual(constant, _INSECURE_TLS_WARNING)
                self.assertIn("node's password/UUID", constant)

    def test_insecure_ticket_round_trips_with_its_warning(self):
        from vpn_config import _INSECURE_TLS_WARNING
        self.assertIn(_INSECURE_TLS_WARNING, store._SAFE_WARNINGS)
        result = self.submit(self.insecure_payload())
        self.assertIn(_INSECURE_TLS_WARNING, result['summary']['warnings'])
        self.assertIs(result['summary']['normalization_required'], True)
        saved = self.read(now=NOW)
        self.assertIs(saved.private_config['proxies'][0]['skip-cert-verify'], True)
        self.assertTrue(store.insecure_tls_required(saved))
        self.submit()
        self.assertFalse(store.insecure_tls_required(self.read(now=NOW)))

    def test_summary_warning_must_match_the_replay_in_both_directions(self):
        from vpn_config import _INSECURE_TLS_WARNING
        def resign(record):
            record['digest'] = store._digest(record['private_config'], record['endpoints'])
            record['record_digest'] = store._record_digest(record)
            self.path.write_bytes(store._json_bytes(record))
        # Direction 1: the nodes disable verification but the summary hides the warning.
        self.submit(self.insecure_payload())
        valid = json.loads(self.path.read_bytes())
        hidden = [w for w in valid['summary']['warnings'] if w != _INSECURE_TLS_WARNING]
        resign(dict(copy.deepcopy(valid), summary=dict(valid['summary'], warnings=hidden)))
        self.reject(self.read, now=NOW)
        self.reject(self.claim, now=NOW)
        # Direction 2: the summary claims the warning but no node disables verification.
        self.submit()
        valid = json.loads(self.path.read_bytes())
        claimed = sorted(set(valid['summary']['warnings']) | {_INSECURE_TLS_WARNING})
        resign(dict(copy.deepcopy(valid), summary=dict(valid['summary'], warnings=claimed, normalization_required=True)))
        self.reject(self.read, now=NOW)
        self.reject(self.claim, now=NOW)
        # Consistent same-user rewrite (nodes + summary changed together) still loads: this is a
        # consistency check, not authentication against a same-UID writer (see _record_digest).
        self.submit()
        valid = json.loads(self.path.read_bytes())
        record = copy.deepcopy(valid)
        record['private_config']['proxies'][0]['skip-cert-verify'] = True
        record['summary'] = dict(valid['summary'], warnings=sorted(set(valid['summary']['warnings']) | {_INSECURE_TLS_WARNING}),
                                 normalization_required=True)
        resign(record)
        self.assertTrue(store.insecure_tls_required(self.read(now=NOW)))

    def test_reusing_a_vms_insecure_nodes_requires_consent_again(self):
        from vpn_config import _INSECURE_TLS_WARNING
        self.submit(self.insecure_payload())
        original = self.read(now=NOW)
        later = NOW + 2 * store.MAX_AGE_SECONDS
        reissued = store.store_saved(self.state, copy.deepcopy(original.private_config), list(original.endpoints), now=later)
        # Name/pin/chain notices are cleared as before; the certificate risk is kept.
        self.assertEqual(reissued['summary']['warnings'], [_INSECURE_TLS_WARNING])
        self.assertIs(reissued['summary']['normalization_required'], True)
        copied = store.load_configuration(self.state, reissued['configuration_id'], now=later)
        self.assertTrue(store.insecure_tls_required(copied))
        self.assertEqual(copied.private_config, original.private_config)
        # A safe VM's nodes are still reissued with no warnings at all.
        self.submit()
        safe = self.read(now=NOW)
        plain = store.store_saved(self.state, safe.private_config, list(safe.endpoints), now=NOW)
        self.assertEqual(plain['summary']['warnings'], [])
        self.assertIs(plain['summary']['normalization_required'], False)

    def test_g01_inspect_submission_and_file_change_detection(self):
        with self.assertRaises(store.VPNStoreError) as ctx_bad_path:
            store.inspect_submission(self.state, {'input_mode': 'yaml_path', 'path': 'relative.yaml'})
        self.assertEqual(ctx_bad_path.exception.code, 'yaml_path_invalid')

        yfile = self.root / 'g01-sub.yaml'
        with self.assertRaises(store.VPNStoreError) as ctx_missing:
            store.inspect_submission(self.state, {'input_mode': 'yaml_path', 'path': str(yfile)})
        self.assertEqual(ctx_missing.exception.code, 'yaml_file_unsafe')

        nodes_list = [
            {'name': f'n{i}', 'type': 'anytls', 'server': f'1.2.3.{i}', 'port': 443, 'password': f'pw{i}'}
            for i in range(1, 19)
        ]
        nodes_yaml = "proxies:\n" + "".join(
            f"  - name: n{i}\n    type: anytls\n    server: 1.2.3.{i}\n    port: 443\n    password: pw{i}\n"
            for i in range(1, 19)
        )
        yfile.write_text(nodes_yaml, encoding='utf-8')
        os.chmod(yfile, 0o600)
        self.run.side_effect = None
        self.run.return_value = mock.Mock(returncode=0, stdout=json.dumps({'proxies': nodes_list}).encode())

        rep, meta = store.inspect_submission(self.state, {'input_mode': 'yaml_path', 'path': str(yfile)})
        self.assertFalse(rep.ok)
        self.assertTrue(rep.requires_subset_selection)
        self.assertIsInstance(meta, dict)
        self.assertFalse(self.inputs.exists())  # Zero ticket written on inspect!

        rep_sub, meta_sub = store.inspect_submission(
            self.state, {'input_mode': 'yaml_path', 'path': str(yfile)}, selected_indices=[1, 2],
        )
        self.assertTrue(rep_sub.ok)
        self.assertEqual(rep_sub.selected_indices, (1, 2))

        stored = store.store_submission(
            self.state, {'input_mode': 'yaml_path', 'path': str(yfile)},
            allow_resolve=False, now=NOW, selected_indices=[1, 2], expected_file_meta=meta_sub,
        )
        self.assertEqual(stored['summary']['node_count'], 2)

        # Mutate the YAML file between inspect and validate -> yaml_file_changed rejected!
        yfile.write_text(nodes_yaml + "# changed\n", encoding='utf-8')
        os.chmod(yfile, 0o600)
        with self.assertRaises(store.VPNStoreError) as ctx_changed:
            store.store_submission(
                self.state, {'input_mode': 'yaml_path', 'path': str(yfile)},
                allow_resolve=False, now=NOW, selected_indices=[1, 2], expected_file_meta=meta_sub,
            )
        self.assertEqual(ctx_changed.exception.code, 'yaml_file_changed')


if __name__ == '__main__':
    unittest.main()
