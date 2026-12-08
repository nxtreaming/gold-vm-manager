"""Unit, security, and state-machine tests for addon_bridge.py."""
import io
import json
import os
from pathlib import Path
import shutil
import tarfile
import tempfile
import time
import unittest

import addon_bridge
import install_app


class TestAddonBridgeSecurityAndLogic(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-addon-test-')).resolve()
        self.state_dir = self.tmp / 'state'
        self.state_dir.mkdir(mode=0o700)
        self.home_dir = self.tmp / 'home'
        self.home_dir.mkdir(mode=0o700)
        self.store = {}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_service(self, **kwargs):
        def read_fn(name, default=None):
            return json.loads(json.dumps(self.store[name])) if name in self.store else default

        def write_fn(name, val):
            self.store[name] = json.loads(json.dumps(val))

        def del_fn(name):
            self.store.pop(name, None)

        return addon_bridge.AddonUpgradeService(
            read_fn, write_fn, del_fn,
            home_dir=self.home_dir,
            sleep_fn=lambda _s: None,
            **kwargs,
        )

    def test_01_checkout_url_allowlist_full_malformed_matrix(self):
        good = 'https://www.creem.io/checkout/prod_TOHGRpHOtQ4jkm33XpQtB/ch_4o6y4g0BIUiEqtW2PrEJWc'
        self.assertEqual(addon_bridge.validate_checkout_url(good), good)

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
        self.assertEqual(
            addon_bridge.validate_download_url('https://goldvmmanager.com/api/files/1.0.1/tarball?lid=1'),
            'https://goldvmmanager.com/api/files/1.0.1/tarball?lid=1',
        )
        for bad in (
            'http://goldvmmanager.com/api/files/1.0.1/tarball',
            'https://evil.example/api/files/1.0.1/tarball',
            'https://goldvmmanager.com/downloads/other.tar.gz',
            'https://goldvmmanager.com@evil.example/api/files/1.0.1/tarball',
        ):
            with self.assertRaises(addon_bridge.AddonError):
                addon_bridge.validate_download_url(bad)

        self.assertEqual(addon_bridge.validate_order_id('GVMUS179665630748594000D44'), 'GVMUS179665630748594000D44')
        for bad_oid in ('', '../etc', 'GVMUS123', 'GVMXX179665630748594000D44'):
            with self.assertRaises(addon_bridge.AddonError):
                addon_bridge.validate_order_id(bad_oid)

    def test_03_checkout_polling_access_token_hygiene_and_429_backoff(self):
        calls = []
        secret_tok = 'SUPER_SECRET_ACCESS_TOKEN_ABCDEF123456'
        oid = 'GVMUS179665630748594000D44'
        co_url = 'https://www.creem.io/checkout/prod_TOHGRpHOtQ4jkm33XpQtB/ch_4o6y4g0BIUiEqtW2PrEJWc'
        poll_count = [0]

        def fake_http(method, url, body_obj=None, headers=None, **_kw):
            calls.append((method, url, body_obj, headers))
            if url.endswith('/api/checkout/creem'):
                assert body_obj == {'email': 'user@example.com', 'client': 'app'}
                return 200, {'order_id': oid, 'access_token': secret_tok, 'checkout_url': co_url}
            if '/api/order/' in url:
                # Must send Bearer header, NOT query token!
                assert headers and headers.get('Authorization') == 'Bearer ' + secret_tok
                assert secret_tok not in url
                poll_count[0] += 1
                if poll_count[0] == 1:
                    return 429, {}  # Backoff must continue polling!
                if poll_count[0] == 2:
                    return 200, {'status': 'pending'}
                return 200, {'status': 'refunded'}
            return 404, {}

        svc = self._make_service(http_json=fake_http)
        res = svc.start_checkout('user@example.com')
        self.assertTrue(res['ok'])
        # Public status & checkout response MUST NEVER expose access_token or checkout_url
        pub_json = json.dumps(res)
        self.assertNotIn(secret_tok, pub_json)
        self.assertNotIn(co_url, pub_json)
        # Pending order saved WITHOUT access_token
        self.assertIn('addon_pending.json', self.store)
        self.assertNotIn(secret_tok, json.dumps(self.store['addon_pending.json']))
        # Native bridge fetches checkout_url by flow_id only
        cu = svc.get_checkout_url(res['flow']['flow_id'])
        self.assertEqual(cu['checkout_url'], co_url)

        # Wait briefly for background poll thread to hit 429 -> pending -> refunded
        deadline = time.time() + 5.0
        while time.time() < deadline:
            st = svc.status()
            if st['flow'] and st['flow']['status'] == 'refunded':
                break
            time.sleep(0.05)
        st = svc.status()
        self.assertEqual(st['flow']['status'], 'refunded')
        self.assertNotIn(secret_tok, json.dumps(st))
        self.assertNotIn('addon_pending.json', self.store)

    def test_04_safe_extract_malicious_archive_vectors(self):
        def build_tar(name, fn):
            p = self.tmp / name
            with tarfile.open(p, 'w:gz') as tf:
                fn(tf)
            return p

        # Symlink member
        t1 = build_tar('sym.tar.gz', lambda tf: tf.addfile(self._sym_info('goldvmmanager-mailbox-v1.0.1/l')))
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.safe_extract_and_check(t1, self.tmp / 'e1')

        # Traversal ..
        def add_dot(tf):
            ti = tarfile.TarInfo('goldvmmanager-mailbox-v1.0.1/../evil')
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b'x'))
        t2 = build_tar('dot.tar.gz', add_dot)
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.safe_extract_and_check(t2, self.tmp / 'e2')

        # Duplicate member
        def add_dup(tf):
            for _ in range(2):
                ti = tarfile.TarInfo('goldvmmanager-mailbox-v1.0.1/a.txt')
                ti.size = 1
                tf.addfile(ti, io.BytesIO(b'x'))
        t3 = build_tar('dup.tar.gz', add_dup)
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.safe_extract_and_check(t3, self.tmp / 'e3')

        # Anti-rollback version < 1.0.1
        def add_old(tf):
            raw = b'{"version":"1.0.0"}'
            ti = tarfile.TarInfo('goldvmmanager-mailbox-v1.0.0/release.json')
            ti.size = len(raw)
            tf.addfile(ti, io.BytesIO(raw))
        t4 = build_tar('old.tar.gz', add_old)
        with self.assertRaises(addon_bridge.AddonError) as ctx:
            addon_bridge.safe_extract_and_check(t4, self.tmp / 'e4', min_version='1.0.1')
        self.assertEqual(ctx.exception.code, 'rollback_rejected')

    @staticmethod
    def _sym_info(name):
        ti = tarfile.TarInfo(name)
        ti.type = tarfile.SYMTYPE
        ti.linkname = '/etc/passwd'
        return ti

    def test_05_read_regular_license_rejects_symlink_ext_and_oversized(self):
        real = self.tmp / 'good.gvmlic'
        real.write_text(json.dumps({'payload': '{}', 'signature': '-----BEGIN SSH SIGNATURE-----\n...'}), encoding='utf-8')
        raw, doc = addon_bridge.read_regular_license_file(str(real))
        self.assertGreater(len(raw), 10)
        self.assertEqual(doc['payload'], '{}')

        sym = self.tmp / 'link.gvmlic'
        sym.symlink_to(real)
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.read_regular_license_file(str(sym))

        wrong_ext = self.tmp / 'notlic.json'
        wrong_ext.write_text(real.read_text(encoding='utf-8'), encoding='utf-8')
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.read_regular_license_file(str(wrong_ext))

        big = self.tmp / 'big.gvmlic'
        big.write_bytes(b'x' * (40 * 1024))
        with self.assertRaises(addon_bridge.AddonError):
            addon_bridge.read_regular_license_file(str(big))

    def test_06_bind_share_six_row_decision_table_and_alias_uniqueness(self):
        in_p = '/Users/demo/GoldMailboxes/dev/in'
        out_p = '/Users/demo/GoldMailboxes/dev/out'
        user_share = {'id': 'u1', 'name': 'code', 'path': '/Users/demo/code', 'read_only': True, 'enabled': True}

        # Row 1: No agent-in / agent-out -> append preserving existing shares
        act, merged, _ = addon_bridge.evaluate_share_binding([user_share], in_p, out_p)
        self.assertEqual(act, 'save')
        self.assertEqual([x['name'] for x in merged], ['code', 'agent-in', 'agent-out'])
        self.assertTrue(merged[1]['read_only'])
        self.assertFalse(merged[2]['read_only'])

        # Row 2: Already bound identically -> already_bound
        act, _, _ = addon_bridge.evaluate_share_binding(merged, in_p, out_p)
        self.assertEqual(act, 'already_bound')

        # Row 3: Same share name but different host path -> conflict with existing_alias (unless replace)
        old_in = {'id': 'i1', 'name': 'agent-in', 'path': '/Users/demo/GoldMailboxes/legacy/in', 'read_only': True, 'enabled': True}
        old_out = {'id': 'o1', 'name': 'agent-out', 'path': '/Users/demo/GoldMailboxes/legacy/out', 'read_only': False, 'enabled': True}
        act, _, det = addon_bridge.evaluate_share_binding([user_share, old_in, old_out], in_p, out_p)
        self.assertEqual(act, 'conflict')
        self.assertEqual(det['reason'], 'different_mailbox_path')
        self.assertEqual(det['existing_alias'], 'legacy')
        act_rep, merged_rep, _ = addon_bridge.evaluate_share_binding([user_share, old_in, old_out], in_p, out_p, resolution='replace')
        self.assertEqual(act_rep, 'save')
        self.assertEqual({x['name']: x['path'] for x in merged_rep}['agent-in'], in_p)

        # Row 4: agent-in exists with read_only=False -> conflict (requires fix_ro)
        rw_in = {'id': 'i1', 'name': 'agent-in', 'path': in_p, 'read_only': False, 'enabled': True}
        ok_out = {'id': 'o1', 'name': 'agent-out', 'path': out_p, 'read_only': False, 'enabled': True}
        act, _, det = addon_bridge.evaluate_share_binding([rw_in, ok_out], in_p, out_p)
        self.assertEqual(act, 'conflict')
        self.assertEqual(det['reason'], 'agent_in_not_read_only')
        act_fix, merged_fix, _ = addon_bridge.evaluate_share_binding([rw_in, ok_out], in_p, out_p, resolution='fix_ro')
        self.assertEqual(act_fix, 'save')
        self.assertTrue([x for x in merged_fix if x['name'] == 'agent-in'][0]['read_only'])

        # Row 5: Target path already shared under another name -> conflict
        other_name = {'id': 'x1', 'name': 'my-in', 'path': in_p, 'read_only': True, 'enabled': True}
        act, _, det = addon_bridge.evaluate_share_binding([other_name], in_p, out_p)
        self.assertEqual(act, 'conflict')
        self.assertEqual(det['reason'], 'path_used_by_other_share')

        # Row 6: Existing invalid share entry -> conflict (refuse to silently discard)
        bad_row = {'id': 'b1', 'name': 'broken', 'path': '/bad', 'read_only': True, 'enabled': True, 'invalid': True}
        act, _, det = addon_bridge.evaluate_share_binding([bad_row], in_p, out_p)
        self.assertEqual(act, 'conflict')
        self.assertEqual(det['reason'], 'existing_shares_invalid')

        # Alias mapping: non-ASCII VM name maps deterministically by vm_id; case-insensitive collision blocked
        svc = self._make_service()
        a_zh = svc.resolve_alias('debian', '我的测试机', 'id-zh-1')
        self.assertTrue(addon_bridge.SAFE_ALIAS_RE.fullmatch(a_zh))
        self.assertEqual(svc.resolve_alias('debian', '改名后的机器', 'id-zh-1'), a_zh)

        self.assertEqual(svc.resolve_alias('debian', 'DevBox', 'id-1'), 'DevBox')
        with self.assertRaises(addon_bridge.AddonError) as ctx:
            svc.resolve_alias('macos', 'devbox', 'id-2')
        self.assertEqual(ctx.exception.code, 'alias_conflict')

    def test_07_source_snapshot_closure_and_no_guest_exec_channels(self):
        # install_app.source_snapshot() must include addon_bridge.py & static/addon-bridge.* cleanly
        snap = install_app.source_snapshot()
        self.assertIn('addon_bridge.py', snap)
        self.assertIn('static/addon-bridge.js', snap)
        self.assertIn('static/addon-bridge.css', snap)

        # Bridge must NEVER import or reference guest execution channels
        src = Path(addon_bridge.__file__).read_text(encoding='utf-8')
        for forbidden in ('tart exec', '/usr/bin/ssh ', 'pbcopy', 'clipboard', 'paramiko'):
            self.assertNotIn(forbidden, src.lower())


if __name__ == '__main__':
    unittest.main()
