"""Unit, security, state-machine, and decision-table tests for addon_bridge.py."""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest

import addon_bridge
if sys.platform != 'win32':
    import install_app
else:
    install_app = None

SYNTH_CHECKOUT_URL = 'https://www.creem.io/checkout/prod_TESTSYNTHETIC001/ch_TESTSYNTHETIC001'
SYNTH_ORDER_ID = 'GVMUS000000000000100000001'


class TestAddonBridgeSecurityAndLogic(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-addon-test-')).resolve()
        self.state_dir = self.tmp / 'state'
        self.state_dir.mkdir(mode=0o700)
        self.home_dir = self.tmp / 'home'
        self.home_dir.mkdir(mode=0o700)
        self.store = {}
        self.now = [1000.0]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_service(self, **kwargs):
        def read_fn(name, default=None):
            if name in self.store:
                val = self.store[name]
                if isinstance(val, Exception):
                    raise val
                return json.loads(json.dumps(val))
            return default

        def write_fn(name, val):
            self.store[name] = json.loads(json.dumps(val))

        def del_fn(name):
            self.store.pop(name, None)

        defaults = dict(
            home_dir=self.home_dir,
            clock=lambda: self.now[0],
            fast_poll_interval=0.0,
            slow_poll_interval=0.0,
        )
        defaults.update(kwargs)
        return addon_bridge.AddonUpgradeService(read_fn, write_fn, del_fn, **defaults)

    def test_01_checkout_url_allowlist_full_malformed_matrix(self):
        self.assertEqual(addon_bridge.validate_checkout_url(SYNTH_CHECKOUT_URL), SYNTH_CHECKOUT_URL)

        bad_urls = [
            '',
            'http://www.creem.io/checkout/prod_1/ch_1',
            'https://checkout.creem.io/checkout/prod_1/ch_1',
            'https://creem.io/checkout/prod_1/ch_1',
            'https://www.creem.io./checkout/prod_1/ch_1',
            'https://www.creem.io@evil.example/checkout/prod_1/ch_1',
            'https://user:pass@www.creem.io/checkout/prod_1/ch_1',
            'https://www.creem.io.evil.example/checkout/prod_1/ch_1',
            'https://www.creem.io:8443/checkout/prod_1/ch_1',
            'https://www.creem.io:99999/checkout/prod_1/ch_1',
            'https://www.creem.io:abc/checkout/prod_1/ch_1',
            'https://www.creem.io/checkout/prod_1/ch_1;param=1',
            'https://www.creem.io/checkout/prod_1/ch_1?',
            'https://www.creem.io/checkout/prod_1/ch_1#',
            'https://www.creem.io/checkout/prod_1/ch%5F1',
            'https://www.creem%2Eio/checkout/prod_1/ch_1',
            'https://www.creem.io/checkout/../redirect',
            'https://www.creem.io/checkout/prod_1/ch_1?next=https://evil.example',
            'https://www.creem.io/checkout/prod_1/ch_1#frag',
            'https://www.creem.io/dashboard',
            'https://goldvmmanager.com/success',
            'javascript:alert(1)',
            'file:///etc/passwd',
            'https://www.creem.io/checkout/prod_1/ch_1\nX-Inject: 1',
            'https://www.creem.io/checkout/' + 'a' * 520 + '/ch_1',
        ]
        for bad in bad_urls:
            with self.assertRaises(addon_bridge.AddonError, msg='Should reject %r' % (bad,)):
                addon_bridge.validate_checkout_url(bad)

    def test_02_download_url_and_order_id_validation(self):
        good_dl = 'https://goldvmmanager.com/api/files/1.0.1/tarball?lid=GVM-MB-TEST0001&exp=1&sig=aa'
        self.assertEqual(addon_bridge.validate_download_url(good_dl), good_dl)
        for bad in (
            'http://goldvmmanager.com/api/files/1.0.1/tarball',
            'https://evil.example/api/files/1.0.1/tarball',
            'https://goldvmmanager.com/downloads/other.tar.gz',
            'https://goldvmmanager.com/api/files/1.0.1/../other',
            'https://goldvmmanager.com:99999/api/files/1.0.1/tarball',
            'https://goldvmmanager.com@evil.example/api/files/1.0.1/tarball',
            'https://goldvmmanager.com/api/files/1.0.1/tarball#frag',
        ):
            with self.assertRaises(addon_bridge.AddonError):
                addon_bridge.validate_download_url(bad)

        self.assertEqual(addon_bridge.validate_order_id(SYNTH_ORDER_ID), SYNTH_ORDER_ID)
        for bad_oid in ('', '../etc', 'GVMUS123', 'GVMXX000000000000100000001', 12345):
            with self.assertRaises(addon_bridge.AddonError):
                addon_bridge.validate_order_id(bad_oid)

    def test_03_polling_hygiene_429_expiry_401_and_exception_recovery(self):
        secret_tok = 'TEST_SYNTH_ACCESS_TOKEN_ABCDEF123456'
        done_ev = threading.Event()
        poll_count = [0]
        captured_headers = []

        def fake_http(method, url, body_obj=None, headers=None, **_kw):
            if url.endswith('/api/checkout/creem'):
                return 200, {'order_id': SYNTH_ORDER_ID, 'access_token': secret_tok, 'checkout_url': SYNTH_CHECKOUT_URL}
            if '/api/order/' in url:
                captured_headers.append((url, dict(headers or {})))
                poll_count[0] += 1
                if poll_count[0] == 1:
                    return 429, {'retry_after': 0}
                if poll_count[0] == 2:
                    return 200, {'status': 'pending'}
                done_ev.set()
                return 200, {'status': 'refunded'}
            return 404, {}

        svc = self._make_service(http_json=fake_http)
        res = svc.start_checkout('user@example.com')
        self.assertTrue(res['ok'])
        pub_json = json.dumps(res)
        self.assertNotIn(secret_tok, pub_json)
        self.assertNotIn(SYNTH_CHECKOUT_URL, pub_json)
        self.assertIn('addon_pending.json', self.store)
        self.assertNotIn(secret_tok, json.dumps(self.store['addon_pending.json']))

        self.assertTrue(done_ev.wait(2.0))
        # Wait briefly for _finish_flow
        for _ in range(50):
            st = svc.status()
            if st['flow'] and st['flow']['status'] == 'refunded':
                break
            threading.Event().wait(0.01)
        st = svc.status()
        self.assertEqual(st['flow']['status'], 'refunded')
        self.assertNotIn(secret_tok, json.dumps(st))
        self.assertNotIn('addon_pending.json', self.store)
        for u, h in captured_headers:
            self.assertEqual(h.get('Authorization'), 'Bearer ' + secret_tok)
            self.assertNotIn(secret_tok, u)

        # 429 must STILL obey TTL expiry (M-2)
        exp_ev = threading.Event()
        def http_429(method, url, **_kw):
            if url.endswith('/api/checkout/creem'):
                return 200, {'order_id': SYNTH_ORDER_ID, 'access_token': secret_tok, 'checkout_url': SYNTH_CHECKOUT_URL}
            self.now[0] += addon_bridge.FLOW_TTL_SECONDS + 10
            exp_ev.set()
            return 429, {}

        svc2 = self._make_service(http_json=http_429)
        svc2.start_checkout('user@example.com')
        self.assertTrue(exp_ev.wait(2.0))
        for _ in range(50):
            if svc2.status()['flow']['status'] == 'expired_recoverable':
                break
            threading.Event().wait(0.01)
        self.assertEqual(svc2.status()['flow']['status'], 'expired_recoverable')
        self.assertEqual(svc2.status()['flow']['error_code'], 'poll_timeout')

        # 401/403 terminates immediately (M-2)
        def http_403(method, url, **_kw):
            if url.endswith('/api/checkout/creem'):
                return 200, {'order_id': SYNTH_ORDER_ID, 'access_token': secret_tok, 'checkout_url': SYNTH_CHECKOUT_URL}
            return 403, {}

        svc3 = self._make_service(http_json=http_403)
        svc3.start_checkout('user@example.com')
        for _ in range(50):
            if svc3.status()['flow']['status'] == 'expired_recoverable':
                break
            threading.Event().wait(0.01)
        self.assertEqual(svc3.status()['flow']['error_code'], 'order_auth_rejected')

        # Unexpected exception inside poll loop transitions safely instead of hanging (M-1)
        def http_crash(method, url, **_kw):
            if url.endswith('/api/checkout/creem'):
                return 200, {'order_id': SYNTH_ORDER_ID, 'access_token': secret_tok, 'checkout_url': SYNTH_CHECKOUT_URL}
            raise RuntimeError('simulated unexpected crash')

        svc4 = self._make_service(http_json=http_crash)
        svc4.start_checkout('user@example.com')
        for _ in range(50):
            if svc4.status()['flow']['status'] == 'expired_recoverable':
                break
            threading.Event().wait(0.01)
        self.assertEqual(svc4.status()['flow']['error_code'], 'poll_internal_error')

    def test_04_cancel_preserves_pending_and_real_ssh_keygen_signature_verify(self):
        secret_tok = 'TEST_SYNTH_ACCESS_TOKEN_ABCDEF123456'
        def http_pending(method, url, **_kw):
            if url.endswith('/api/checkout/creem'):
                return 200, {'order_id': SYNTH_ORDER_ID, 'access_token': secret_tok, 'checkout_url': SYNTH_CHECKOUT_URL}
            return 200, {'status': 'pending'}

        svc = self._make_service(http_json=http_pending, fast_poll_interval=60.0)
        res = svc.start_checkout('user@example.com')
        fid = res['flow']['flow_id']
        svc.cancel(fid)
        self.assertEqual(svc.status()['flow']['status'], 'cancelled')
        # Pending order is preserved on cancel so late webhook can still be recovered (M-14)
        self.assertIn('addon_pending.json', self.store)

        # Real ssh-keygen -Y verify with ephemeral keypair + rogue key + revocation list
        ssh_kg = addon_bridge._find_trusted_ssh_keygen()
        k1 = self.tmp / 'k1'
        k2 = self.tmp / 'k2'
        subprocess.run([ssh_kg, '-t', 'ed25519', '-N', '', '-f', str(k1)], check=True, capture_output=True)
        subprocess.run([ssh_kg, '-t', 'ed25519', '-N', '', '-f', str(k2)], check=True, capture_output=True)
        pub1 = (self.tmp / 'k1.pub').read_text(encoding='utf-8').strip()
        pub2 = (self.tmp / 'k2.pub').read_text(encoding='utf-8').strip()
        payload_file = self.tmp / 'pkg.tar.gz'
        payload_file.write_bytes(b'test-signed-tarball-payload')
        subprocess.run(
            [ssh_kg, '-Y', 'sign', '-f', str(k1), '-n', addon_bridge.RELEASE_NAMESPACE, str(payload_file)],
            check=True, capture_output=True,
        )
        sig_file = Path(str(payload_file) + '.sig')
        addon_bridge.verify_release_signature(payload_file, sig_file, pubkeys=(pub1, pub2))
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.verify_release_signature(payload_file, sig_file, pubkeys=(pub2,))
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.verify_release_signature(payload_file, sig_file, pubkeys=())
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.verify_release_signature(payload_file, sig_file, pubkeys=(pub1,), revoked_keys=(pub1,))

    def test_05_safe_extract_positive_and_malicious_archive_vectors(self):
        def build_tar(name, fn):
            p = self.tmp / name
            with tarfile.open(p, 'w:gz') as tf:
                fn(tf)
            return p

        # Positive extraction + strict_greater enforcement
        def add_valid(tf, ver='1.0.10'):
            for rel, content in (
                (f'goldvmmanager-mailbox-v{ver}/release.json', json.dumps({'version': ver}).encode('utf-8')),
                (f'goldvmmanager-mailbox-v{ver}/installer/entry.py', b'print("ok")\n'),
            ):
                ti = tarfile.TarInfo(rel)
                ti.size = len(content)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(content))

        t_ok = build_tar('ok.tar.gz', lambda tf: add_valid(tf, '1.0.10'))
        root_dir, ver = addon_bridge.safe_extract_and_check(t_ok, self.tmp / 'ex_ok', min_version='1.0.9', strict_greater=True)
        self.assertEqual(ver, '1.0.10')
        self.assertTrue((Path(root_dir) / 'installer' / 'entry.py').is_file())
        with self.assertRaises(addon_bridge.AddonError) as ctx_eq:
            addon_bridge.safe_extract_and_check(t_ok, self.tmp / 'ex_eq', min_version='1.0.10', strict_greater=True)
        self.assertEqual(ctx_eq.exception.code, 'rollback_rejected')

        # Symlink, hardlink, setuid, traversal, case-insensitive duplicate, rollback
        t1 = build_tar('sym.tar.gz', lambda tf: tf.addfile(self._sym_info('goldvmmanager-mailbox-v1.0.1/l')))
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.safe_extract_and_check(t1, self.tmp / 'e1')

        def add_hardlink(tf):
            ti = tarfile.TarInfo('goldvmmanager-mailbox-v1.0.1/h')
            ti.type = tarfile.LNKTYPE
            ti.linkname = 'goldvmmanager-mailbox-v1.0.1/a'
            tf.addfile(ti)
        t_hl = build_tar('hl.tar.gz', add_hardlink)
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.safe_extract_and_check(t_hl, self.tmp / 'ehl')

        def add_suid(tf):
            ti = tarfile.TarInfo('goldvmmanager-mailbox-v1.0.1/bin')
            ti.mode = 0o4755
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b'x'))
        t_suid = build_tar('suid.tar.gz', add_suid)
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.safe_extract_and_check(t_suid, self.tmp / 'esuid')

        def add_dot(tf):
            ti = tarfile.TarInfo('goldvmmanager-mailbox-v1.0.1/../evil')
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b'x'))
        t2 = build_tar('dot.tar.gz', add_dot)
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.safe_extract_and_check(t2, self.tmp / 'e2')

        def add_case_dup(tf):
            for nm in ('goldvmmanager-mailbox-v1.0.1/Readme.txt', 'goldvmmanager-mailbox-v1.0.1/readme.txt'):
                ti = tarfile.TarInfo(nm)
                ti.size = 1
                tf.addfile(ti, io.BytesIO(b'x'))
        t3 = build_tar('dup.tar.gz', add_case_dup)
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.safe_extract_and_check(t3, self.tmp / 'e3')

    @staticmethod
    def _sym_info(name):
        ti = tarfile.TarInfo(name)
        ti.type = tarfile.SYMTYPE
        ti.linkname = '/etc/passwd'
        return ti

    def test_06_pick_id_boundary_and_regular_file_validation(self):
        real = self.tmp / 'good.gvmlic'
        real.write_text(json.dumps({'payload': '{"v":1}', 'signature': '-----BEGIN SSH SIGNATURE-----\n...'}), encoding='utf-8')
        svc = self._make_service()
        picked = svc.register_picked_license(str(real))
        self.assertTrue(picked['ok'])
        pid = picked['pick_id']
        # Consumed once -> second use rejected
        self.assertEqual(svc._consume_picked_license(pid), str(real))
        with self.assertRaises(addon_bridge.AddonError):
            svc._consume_picked_license(pid)

        # Symlink (when permitted), hardlink (nlink > 1), wrong ext, oversized all produce unified error code
        bad_list = []
        sym = self.tmp / 'link.gvmlic'
        try:
            sym.symlink_to(real)
            bad_list.append(sym)
        except OSError:
            pass
        hl = self.tmp / 'hard.gvmlic'
        os.link(real, hl)
        wrong_ext = self.tmp / 'notlic.json'
        wrong_ext.write_text(real.read_text(encoding='utf-8'), encoding='utf-8')
        big = self.tmp / 'big.gvmlic'
        big.write_bytes(b'x' * (40 * 1024))
        bad_list.extend([hl, wrong_ext, big])
        for bad in bad_list:
            with self.assertRaises(addon_bridge.AddonError) as ctx:
                addon_bridge.read_regular_license_file(str(bad))
            self.assertEqual(ctx.exception.code, 'invalid_license_file')

    def test_07_decision_table_overlap_partial_fixro_reenable_and_fail_closed_aliases(self):
        base = self.home_dir / 'mailboxes' / 'dev'
        in_p = str(base / 'in')
        out_p = str(base / 'out')
        user_share = {'id': 'u1', 'name': 'code', 'path': str(self.home_dir / 'code'), 'read_only': True, 'enabled': True}

        # Row 1: Clean append
        act, merged, _ = addon_bridge.evaluate_share_binding([user_share], in_p, out_p)
        self.assertEqual(act, 'save')
        self.assertEqual([x['name'] for x in merged], ['code', 'agent-in', 'agent-out'])

        # Row 2: Already bound identically
        act, _, _ = addon_bridge.evaluate_share_binding(merged, in_p, out_p)
        self.assertEqual(act, 'already_bound')

        # Row 3: Parent RW share overlapping agent-in MUST conflict (M-8)
        parent_rw = {'id': 'p1', 'name': 'all-mb', 'path': str(self.home_dir / 'mailboxes'), 'read_only': False, 'enabled': True}
        act, _, det = addon_bridge.evaluate_share_binding([parent_rw], in_p, out_p)
        self.assertEqual(act, 'conflict')
        self.assertEqual(det['reason'], 'path_overlaps_agent_in')

        # Row 4: Partial binding with agent-in RW on target path -> fix_ro resolves cleanly (no loop, M-9!)
        rw_only_in = {'id': 'i1', 'name': 'agent-in', 'path': in_p, 'read_only': False, 'enabled': True}
        act, _, det = addon_bridge.evaluate_share_binding([rw_only_in], in_p, out_p)
        self.assertEqual(act, 'conflict')
        self.assertEqual(det['reason'], 'agent_in_not_read_only')
        act_fix, merged_fix, _ = addon_bridge.evaluate_share_binding([rw_only_in], in_p, out_p, resolution='fix_ro')
        self.assertEqual(act_fix, 'save')
        self.assertTrue([x for x in merged_fix if x['name'] == 'agent-in'][0]['read_only'])
        self.assertEqual([x for x in merged_fix if x['name'] == 'agent-in'][0].get('id'), 'i1')

        # Row 5: Disabled agent-in -> needs_reenable (L-14), resolved by reenable
        dis_in = {'id': 'i1', 'name': 'agent-in', 'path': in_p, 'read_only': True, 'enabled': False}
        ok_out = {'id': 'o1', 'name': 'agent-out', 'path': out_p, 'read_only': False, 'enabled': True}
        act, _, det = addon_bridge.evaluate_share_binding([dis_in, ok_out], in_p, out_p)
        self.assertEqual(act, 'conflict')
        self.assertEqual(det['reason'], 'needs_reenable')
        act_re, merged_re, _ = addon_bridge.evaluate_share_binding([dis_in, ok_out], in_p, out_p, resolution='reenable')
        self.assertEqual(act_re, 'save')
        self.assertTrue([x for x in merged_re if x['name'] == 'agent-in'][0]['enabled'])

        # Row 6: Replace preserves original share IDs (L-14)
        other_in = {'id': 'i9', 'name': 'agent-in', 'path': str(self.home_dir / 'old/in'), 'read_only': True, 'enabled': True}
        other_out = {'id': 'o9', 'name': 'agent-out', 'path': str(self.home_dir / 'old/out'), 'read_only': False, 'enabled': True}
        act_rep, merged_rep, _ = addon_bridge.evaluate_share_binding([other_in, other_out], in_p, out_p, resolution='replace')
        self.assertEqual(act_rep, 'save')
        self.assertEqual({x['name']: x.get('id') for x in merged_rep}, {'agent-in': 'i9', 'agent-out': 'o9'})

        # H-1: Corrupt addon_aliases.json fails closed (NEVER swallowed or overwritten), and set_hidden uses separate file!
        svc = self._make_service()
        self.store['addon_aliases.json'] = RuntimeError('corrupt json')
        svc.set_hidden(True)
        self.assertIsInstance(self.store['addon_aliases.json'], RuntimeError)
        self.assertEqual(self.store['addon_visibility.json'], {'hidden': True})
        with self.assertRaises(addon_bridge.AddonError) as ctx_al:
            svc._read_aliases()
        self.assertEqual(ctx_al.exception.code, 'aliases_unreadable')

    def test_08_bundle_closure_and_no_forbidden_imports(self):
        src = (Path(__file__).resolve().parent.parent / 'addon_bridge.py').read_text(encoding='utf-8')
        for forbidden in ('/usr/bin/ssh ', 'sshpass', 'PRIVATE KEY', 'license.gvmlic', 'GoldMailboxes'):
            self.assertNotIn(forbidden, src)
        if install_app is not None:
            snap = install_app.source_snapshot()
            self.assertIn('addon_bridge.py', snap)
            self.assertIn('static/addon-bridge.js', snap)
            self.assertIn('static/addon-bridge.css', snap)

    def test_09_t005_1_aba_interleaving_and_bind_rollback(self):
        """T-005-1 (a) & (c): deterministic Event interleaving + bind_rollback on save_shares_fn failure."""
        import unittest.mock as mock

        in_dir = self.home_dir / 'mailboxes' / 'vm1' / 'in'
        out_dir = self.home_dir / 'mailboxes' / 'vm1' / 'out'
        in_dir.mkdir(parents=True, mode=0o700)
        out_dir.mkdir(parents=True, mode=0o700)
        self.store['addon_aliases.json'] = {'version': 1, 'aliases': {'debian:id1': 'vm1'}}

        entered_release = threading.Event()
        release_unblocked = threading.Event()
        calls = []

        def fake_run_entry(args, **_kw):
            calls.append(list(args))
            if args[0] == 'status':
                return 0, {'ok': True, 'version': '1.0.9', 'capabilities': ['guest_release_v1', 'win_pointer_v1'], 'guests': []}
            if args[0] == 'guest-release':
                if '--reason' in args and args[args.index('--reason') + 1] == 'unbind':
                    entered_release.set()
                    release_unblocked.wait(timeout=3.0)
                return 0, {
                    'ok': True,
                    'protocol': 1,
                    'guest': args[args.index('--guest') + 1],
                    'action': 'disabled',
                    'still_occupies_slot': False,
                    'occupied_count': 0,
                    'max_enabled_guests': 2,
                }
            if args[0] == 'bind-prepare':
                return 0, {
                    'ok': True,
                    'in_dir': str(in_dir),
                    'out_dir': str(out_dir),
                    'guest_install_command': 'bash /mnt/shared/agent-in/setup.sh',
                }
            return 1, {'ok': False}

        svc = self._make_service()
        with mock.patch.object(svc, '_run_entry', side_effect=fake_run_entry):
            unbind_result = {}
            t = threading.Thread(
                target=lambda: unbind_result.setdefault('res', svc.unbind_vm_alias('debian', 'vm1', 'id1')),
            )
            t.start()
            self.assertTrue(entered_release.wait(timeout=2.0))
            with self.assertRaises(addon_bridge.AddonError) as ctx_aba:
                svc.bind_vm(
                    vm_type='debian',
                    vm_name='vm1',
                    vm_id='id1',
                    vm_running=False,
                    existing_shares=[],
                    save_shares_fn=lambda _p: {'ok': True},
                    acknowledge_write=True,
                )
            self.assertEqual((ctx_aba.exception.code, ctx_aba.exception.status), ('alias_operation_in_progress', 409))
            release_unblocked.set()
            t.join(timeout=3.0)
            self.assertTrue(unbind_result['res']['unbound'])

            # (c) Bind failure inside save_shares_fn when VM wasn't previously aliased -> triggers bind_rollback
            calls.clear()
            self.store['addon_aliases.json'] = {'version': 1, 'aliases': {}}
            def failing_save(_p):
                raise RuntimeError('disk full')

            with self.assertRaises(RuntimeError):
                svc.bind_vm(
                    vm_type='debian',
                    vm_name='vm2',
                    vm_id='id2',
                    vm_running=False,
                    existing_shares=[],
                    save_shares_fn=failing_save,
                    acknowledge_write=True,
                )
            rb_calls = [c for c in calls if c[0] == 'guest-release']
            self.assertEqual(len(rb_calls), 1)
            self.assertEqual(rb_calls[0][rb_calls[0].index('--reason') + 1], 'bind_rollback')
            self.assertEqual(rb_calls[0][rb_calls[0].index('--guest') + 1], 'vm2')

    def test_10_t005_1_capabilities_probe_failures_and_field_validation(self):
        """T-005-1 (b) & (f): capability gate, strict probe failure, rc=2 fail-closed, 7-field validation, still_occupies_slot."""
        import unittest.mock as mock

        svc = self._make_service()
        self.store['addon_aliases.json'] = {'version': 1, 'aliases': {'debian:id1': 'vm1'}}

        # 1. Missing entry file (addon_not_installed)
        res_missing = svc.unbind_vm_alias('debian', 'vm1', 'id1')
        self.assertTrue(res_missing['unbound'])
        self.assertEqual(res_missing['warning_code'], 'addon_not_installed')
        self.assertEqual(self.store['addon_aliases.json']['aliases'], {})
        with self.assertRaises(addon_bridge.AddonError) as ctx_orph_missing:
            svc.release_orphan_guest('Orphan-1')
        self.assertEqual((ctx_orph_missing.exception.code, ctx_orph_missing.exception.status), ('addon_not_installed', 404))

        # 2. Entry exists + probe timeout -> fail-closed 504 (keep alias!)
        self.store['addon_aliases.json'] = {'version': 1, 'aliases': {'debian:id1': 'vm1'}}
        with mock.patch.object(svc, '_run_entry', side_effect=addon_bridge.AddonError('entry_timeout', 'timeout', 504)):
            with self.assertRaises(addon_bridge.AddonError) as ctx_to:
                svc.unbind_vm_alias('debian', 'vm1', 'id1')
            self.assertEqual((ctx_to.exception.code, ctx_to.exception.status), ('entry_timeout', 504))
            self.assertIn('debian:id1', self.store['addon_aliases.json']['aliases'])
            with self.assertRaises(addon_bridge.AddonError) as ctx_orph_to:
                svc.release_orphan_guest('Orphan-1')
            self.assertEqual((ctx_orph_to.exception.code, ctx_orph_to.exception.status), ('entry_timeout', 504))
            with self.assertRaises(addon_bridge.AddonError) as ctx_bind_to:
                svc.bind_vm(
                    vm_type='debian', vm_name='vm1', vm_id='id1', vm_running=False,
                    existing_shares=[], save_shares_fn=lambda _p: {}, acknowledge_write=True,
                )
            self.assertEqual((ctx_bind_to.exception.code, ctx_bind_to.exception.status), ('entry_timeout', 504))

        # 3. Entry exists + probe non-zero / malformed -> 502 addon_status_unavailable (keep alias!)
        with mock.patch.object(svc, '_run_entry', return_value=(1, {'ok': False})):
            with self.assertRaises(addon_bridge.AddonError) as ctx_unavail:
                svc.unbind_vm_alias('debian', 'vm1', 'id1')
            self.assertEqual((ctx_unavail.exception.code, ctx_unavail.exception.status), ('addon_status_unavailable', 502))
            self.assertIn('debian:id1', self.store['addon_aliases.json']['aliases'])

        # 4. Legacy extension (status ok, guest_release_v1 absent)
        legacy_caps = ['win_pointer_v1'] if sys.platform == 'win32' else []
        with mock.patch.object(svc, '_run_entry', return_value=(0, {'ok': True, 'version': '1.0.4', 'capabilities': legacy_caps})):
            with self.assertRaises(addon_bridge.AddonError) as ctx_leg_orph:
                svc.release_orphan_guest('Orphan-1')
            self.assertEqual((ctx_leg_orph.exception.code, ctx_leg_orph.exception.status), ('legacy_extension_manual_slot_release', 409))
            res_leg = svc.unbind_vm_alias('debian', 'vm1', 'id1')
            self.assertTrue(res_leg['unbound'])
            self.assertEqual(res_leg['warning_code'], 'legacy_extension_manual_slot_release')

        # 5. guest_release_v1 present + rc=2 bad flag -> 502 fail-closed & alias kept
        self.store['addon_aliases.json'] = {'version': 1, 'aliases': {'debian:id1': 'vm1'}}
        def run_rc2(args, **_kw):
            if args[0] == 'status':
                return 0, {'ok': True, 'capabilities': ['guest_release_v1', 'win_pointer_v1', 'bad cap!']}
            return 2, {}
        with mock.patch.object(svc, '_run_entry', side_effect=run_rc2):
            with self.assertRaises(addon_bridge.AddonError) as ctx_rc2:
                svc.unbind_vm_alias('debian', 'vm1', 'id1')
            self.assertEqual((ctx_rc2.exception.code, ctx_rc2.exception.status), ('guest_release_failed', 502))
            self.assertIn('debian:id1', self.store['addon_aliases.json']['aliases'])

        # 6. Mandatory 7 fields validation + still_occupies_slot=True -> warning_code='slot_still_occupied'
        def run_missing_field(args, **_kw):
            if args[0] == 'status':
                return 0, {'ok': True, 'capabilities': ['guest_release_v1', 'win_pointer_v1']}
            return 0, {'ok': True, 'protocol': 1, 'guest': 'vm1', 'action': 'disabled'}  # missing counts & bool
        with mock.patch.object(svc, '_run_entry', side_effect=run_missing_field):
            with self.assertRaises(addon_bridge.AddonError) as ctx_bad7:
                svc.unbind_vm_alias('debian', 'vm1', 'id1')
            self.assertEqual((ctx_bad7.exception.code, ctx_bad7.exception.status), ('guest_release_failed', 502))
            self.assertIn('debian:id1', self.store['addon_aliases.json']['aliases'])

        def run_still_occupied(args, **_kw):
            if args[0] == 'status':
                return 0, {'ok': True, 'capabilities': ['guest_release_v1', 'win_pointer_v1']}
            return 0, {
                'ok': True, 'protocol': 1, 'guest': 'vm1', 'action': 'disabled',
                'still_occupies_slot': True, 'occupied_count': 1, 'max_enabled_guests': 2,
                'peer_protected': True,  # extra field must be ignored
            }
        with mock.patch.object(svc, '_run_entry', side_effect=run_still_occupied):
            res_occ = svc.unbind_vm_alias('debian', 'vm1', 'id1')
            self.assertTrue(res_occ['unbound'])
            self.assertTrue(res_occ['still_occupies_slot'])
            self.assertEqual(res_occ['warning_code'], 'slot_still_occupied')
            self.assertNotIn('peer_protected', res_occ)

    def test_11_t005_1_limit_exceeded_orphans_and_delete_cleanup(self):
        """T-005-1 (d) & (e): guest_limit_exceeded orphaned_guests, case-preserving orphan release, and delete path."""
        import unittest.mock as mock

        svc = self._make_service()
        self.store['addon_aliases.json'] = {'version': 1, 'aliases': {'debian:id1': 'vm-kept'}}

        # (d) guest_limit_exceeded rebuilds sanitized details + orphaned_guests
        def run_limit(args, **_kw):
            if args[0] == 'status':
                return 0, {'ok': True, 'capabilities': ['guest_release_v1', 'win_pointer_v1'], 'guests': []}
            if args[0] == 'bind-prepare':
                return 1, {
                    'ok': False,
                    'error_code': 'guest_limit_exceeded',
                    'enabled_guests': ['vm-kept', '../evil'],
                    'occupied_guests': ['VM-Kept', 'OldGuest_A', 'bad alias!'],
                    'enabled_count': 2,
                    'occupied_count': 2,
                    'max_enabled_guests': 2,
                    'raw_secret_path': '/should/never/forward',
                }
            return 1, {}

        with mock.patch.object(svc, '_run_entry', side_effect=run_limit):
            with self.assertRaises(addon_bridge.AddonError) as ctx_lim:
                svc.bind_vm(
                    vm_type='debian', vm_name='vm-new', vm_id='id2', vm_running=False,
                    existing_shares=[], save_shares_fn=lambda _p: {}, acknowledge_write=True,
                )
        self.assertEqual((ctx_lim.exception.code, ctx_lim.exception.status), ('guest_limit_exceeded', 409))
        self.assertEqual(ctx_lim.exception.details['orphaned_guests'], ['OldGuest_A'])
        self.assertEqual(ctx_lim.exception.details['enabled_guests'], ['vm-kept'])
        self.assertNotIn('raw_secret_path', ctx_lim.exception.details)

        # Casefold locally bound check + case-preserving orphan release
        with self.assertRaises(addon_bridge.AddonError) as ctx_bound:
            svc.release_orphan_guest('VM-Kept')
        self.assertEqual((ctx_bound.exception.code, ctx_bound.exception.status), ('alias_is_bound', 409))

        orphan_calls = []
        def run_orphan(args, **_kw):
            orphan_calls.append(list(args))
            if args[0] == 'status':
                return 0, {'ok': True, 'capabilities': ['guest_release_v1', 'win_pointer_v1']}
            return 0, {
                'ok': True, 'protocol': 1, 'guest': 'OldGuest_A', 'action': 'disabled',
                'still_occupies_slot': False, 'occupied_count': 1, 'max_enabled_guests': 2,
            }
        with mock.patch.object(svc, '_run_entry', side_effect=run_orphan):
            res_orph = svc.release_orphan_guest('OldGuest_A', force=True)
        self.assertTrue(res_orph['ok'])
        self.assertEqual(res_orph['alias'], 'OldGuest_A')
        rel_cmd = [c for c in orphan_calls if c[0] == 'guest-release'][0]
        self.assertEqual(rel_cmd[rel_cmd.index('--guest') + 1], 'OldGuest_A')
        self.assertIn('--force', rel_cmd)

        # (e) Delete sends --reason delete --force, catches entry_timeout, removes local alias
        delete_calls = []
        def run_del_timeout(args, **_kw):
            delete_calls.append(list(args))
            if args[0] == 'status':
                return 0, {'ok': True, 'capabilities': ['guest_release_v1', 'win_pointer_v1']}
            raise addon_bridge.AddonError('entry_timeout', 'timed out', 504)

        with mock.patch.object(svc, '_run_entry', side_effect=run_del_timeout):
            del_res = svc.remove_vm_alias('debian:id1')
        self.assertEqual(del_res['addon_warning_code'], 'entry_timeout')
        self.assertTrue(del_res['removed'])
        self.assertEqual(self.store['addon_aliases.json']['aliases'], {})
        del_cmd = [c for c in delete_calls if c[0] == 'guest-release'][0]
        self.assertEqual(del_cmd[del_cmd.index('--reason') + 1], 'delete')
        self.assertIn('--force', del_cmd)

        # (e) Delete bounded wait while concurrent bind holds _alias_ops -> alias_cleanup_deferred
        self.store['addon_aliases.json'] = {'version': 1, 'aliases': {'debian:id3': 'vm3'}}
        with svc.lock:
            svc._alias_ops.add('debian:id3')
        try:
            def_res = svc.remove_vm_alias('debian:id3', wait_timeout=0.05)
        finally:
            with svc.lock:
                svc._alias_ops.discard('debian:id3')
                svc._alias_cond.notify_all()
        self.assertEqual(def_res['addon_warning_code'], 'alias_cleanup_deferred')
        self.assertFalse(def_res['removed'])

    def test_12_t005_1_manager_http_unbind_and_release_orphan_validation(self):
        """T-005-1 (d), (e), (f): Controller.addon_action validation for unbind-alias & release-orphan + debian_delete."""
        import unittest.mock as mock
        import manager

        with mock.patch.object(manager, 'STATE_DIR', self.state_dir), \
             mock.patch.object(manager, 'CONFIG_PATH', self.state_dir / 'config.json'):
            ctrl = manager.Controller()
            # Reject non-bool force on unbind-alias and release-orphan
            for bad_force in (0, 1, 'true', None):
                with self.assertRaises(manager.AppError):
                    ctrl.addon_action('unbind-alias', {'vm_type': 'debian', 'vm_name': 'x', 'force': bad_force})
                with self.assertRaises(manager.AppError):
                    ctrl.addon_action('release-orphan', {'alias': 'Orphan1', 'force': bad_force})

            # debian_delete propagates addon_warning_code cleanly
            ctrl.addon._write_json('addon_aliases.json', {'version': 1, 'aliases': {'debian:' + ('c' * 32): 'cvm'}})
            with mock.patch.object(manager.dreg, 'load_debian_registry', return_value={'version': 1, 'vms': {'cvm': {'vm_id': 'c' * 32}}}), \
                 mock.patch.object(ctrl.debian, 'delete_vm', return_value={'ok': True, 'deleted': 'cvm'}), \
                 mock.patch.object(ctrl.addon, 'remove_vm_alias', return_value={'removed': True, 'alias': 'cvm', 'addon_warning_code': 'slot_still_occupied'}):
                dres = ctrl.debian_delete('cvm', {'confirm_name': 'cvm', 'acknowledge_erase': True})
            self.assertTrue(dres['ok'])
            self.assertEqual(dres['addon_warning_code'], 'slot_still_occupied')


if __name__ == '__main__':
    unittest.main()
