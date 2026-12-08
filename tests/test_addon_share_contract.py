"""Non-mock contract tests for Debian & Tart share save/readback.

Verifies the real Controller.debian_shares, Controller.save_shares,
and runtime_shares.validate_shares implementations without mocking them.
"""
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

import debian_registry as dreg
import manager
import runtime_shares as shares_lib


class TestRealShareSaveContracts(unittest.TestCase):
    def setUp(self):
        # Resolve macOS /var -> /private/var symlink so strict no-symlink guards accept test dirs
        self.tmp = Path(tempfile.mkdtemp(prefix='gvm-share-contract-')).resolve()
        self.state_dir = self.tmp / 'state'
        self.state_dir.mkdir(mode=0o700)
        self.mb_dir = self.tmp / 'mailboxes' / 'dev-vm'
        self.in_dir = self.mb_dir / 'in'
        self.out_dir = self.mb_dir / 'out'
        self.in_dir.mkdir(parents=True, mode=0o700)
        self.out_dir.mkdir(parents=True, mode=0o700)
        self.existing_dir = self.tmp / 'projects' / 'repo-a'
        self.existing_dir.mkdir(parents=True, mode=0o700)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _patch_state_paths(self):
        return mock.patch.multiple(
            shares_lib,
            HOST_HOME=self.tmp,
            STATE_DIR=self.state_dir,
            CONFIG_PATH=self.state_dir / 'config.json',
        )

    def test_debian_save_shares_real_roundtrip(self):
        with self._patch_state_paths(), \
             mock.patch.object(manager, 'STATE_DIR', self.state_dir), \
             mock.patch.object(manager, 'CONFIG_PATH', self.state_dir / 'config.json'):
            ctrl = manager.Controller()
            vm_id = 'a' * 32
            vdir = dreg.vm_dir(self.state_dir, vm_id)
            vdir.mkdir(parents=True, mode=0o700)
            reg_doc = {
                'version': 1,
                'vms': {
                    'dev-vm': {
                        'vm_id': vm_id,
                        'name': 'dev-vm',
                        'engine': 'debian-vz',
                        'mac': '52:54:00:11:22:33',
                        'vnc_port': 5910,
                        'cpus': 2,
                        'memory_gib': 4,
                        'disk_gib': 16,
                        'created_at': '2026-12-07T00:00:00Z',
                    }
                },
            }
            reg_path = dreg.registry_path(self.state_dir)
            reg_path.write_text(json.dumps(reg_doc), encoding='utf-8')
            os.chmod(reg_path, 0o600)

            payload = {
                'shares': [
                    {'name': 'project-a', 'path': str(self.existing_dir), 'read_only': True, 'enabled': True},
                    {'name': 'agent-in', 'path': str(self.in_dir), 'read_only': True, 'enabled': True},
                    {'name': 'agent-out', 'path': str(self.out_dir), 'read_only': False, 'enabled': True},
                ],
                'acknowledge_write': False,
            }
            with self.assertRaises(manager.AppError) as ctx:
                ctrl.debian_shares('dev-vm', payload)
            self.assertEqual(ctx.exception.code, 'write_ack_required')

            payload['acknowledge_write'] = True
            res = ctrl.debian_shares('dev-vm', payload)
            self.assertTrue(res.get('ok'))
            saved = dreg.read_debian_shares_for_ui(self.state_dir, vm_id)
            by_name = {s['name']: s for s in saved}
            self.assertEqual(set(by_name), {'project-a', 'agent-in', 'agent-out'})
            self.assertEqual(by_name['agent-in']['path'], str(self.in_dir))
            self.assertTrue(by_name['agent-in']['read_only'])
            self.assertTrue(by_name['agent-in']['enabled'])
            self.assertEqual(by_name['agent-out']['path'], str(self.out_dir))
            self.assertFalse(by_name['agent-out']['read_only'])
            self.assertTrue(by_name['agent-out']['enabled'])

    def test_tart_save_shares_real_roundtrip(self):
        with self._patch_state_paths(), \
             mock.patch.object(manager, 'STATE_DIR', self.state_dir), \
             mock.patch.object(manager, 'CONFIG_PATH', self.state_dir / 'config.json'):
            ctrl = manager.Controller()
            payload = {
                'shares': [
                    {'name': 'agent-in', 'path': str(self.in_dir), 'read_only': True, 'enabled': True},
                    {'name': 'agent-out', 'path': str(self.out_dir), 'read_only': False, 'enabled': True},
                ],
                'acknowledge_write': False,
            }
            with mock.patch.object(ctrl, '_vm', return_value='gold'):
                with self.assertRaises(manager.AppError) as ctx:
                    ctrl.save_shares('gold', payload)
                self.assertEqual(ctx.exception.code, 'write_ack_required')

                payload['acknowledge_write'] = True
                res = ctrl.save_shares('gold', payload)
                self.assertTrue(res.get('ok'))
                cfg = json.loads((self.state_dir / 'config.json').read_text(encoding='utf-8'))
                saved = cfg['vms']['gold']['shares']
                by_name = {s['name']: s for s in saved}
                self.assertEqual(set(by_name), {'agent-in', 'agent-out'})
                self.assertEqual(by_name['agent-in']['path'], str(self.in_dir))
                self.assertTrue(by_name['agent-in']['read_only'])
                self.assertEqual(by_name['agent-out']['path'], str(self.out_dir))
                self.assertFalse(by_name['agent-out']['read_only'])


if __name__ == '__main__':
    unittest.main()
