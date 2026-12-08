"""End-to-end & non-mock share contract tests for addon_action('bind-vm').

Verifies the real Controller.debian_shares, Controller.save_shares,
runtime_shares.validate_shares, and addon_bridge.bind_vm orchestration order:
  dry-run -> cross-VM uniqueness -> conflict table -> live prepare -> CAS save -> persist alias.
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

    def _seed_debian_vm(self, name='dev-vm', vm_id='a' * 32):
        vdir = dreg.vm_dir(self.state_dir, vm_id)
        vdir.mkdir(parents=True, mode=0o700, exist_ok=True)
        reg_path = dreg.registry_path(self.state_dir)
        reg_doc = json.loads(reg_path.read_text(encoding='utf-8')) if reg_path.exists() else {'version': 1, 'vms': {}}
        reg_doc['vms'][name] = {
            'vm_id': vm_id,
            'name': name,
            'engine': 'debian-vz',
            'mac': '52:54:00:11:22:33',
            'vnc_port': 5910,
            'cpus': 2,
            'memory_gib': 4,
            'disk_gib': 16,
            'created_at': '2026-12-07T00:00:00Z',
        }
        reg_path.write_text(json.dumps(reg_doc), encoding='utf-8')
        os.chmod(reg_path, 0o600)
        return vm_id

    def test_debian_save_shares_real_roundtrip(self):
        with self._patch_state_paths(), \
             mock.patch.object(manager, 'STATE_DIR', self.state_dir), \
             mock.patch.object(manager, 'CONFIG_PATH', self.state_dir / 'config.json'):
            ctrl = manager.Controller()
            vm_id = self._seed_debian_vm('dev-vm', 'a' * 32)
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

    def test_bind_vm_e2e_order_conflict_abort_and_cross_vm_uniqueness(self):
        """Full addon_action('bind-vm') orchestration test replacing ONLY _run_entry."""
        with self._patch_state_paths(), \
             mock.patch.object(manager, 'STATE_DIR', self.state_dir), \
             mock.patch.object(manager, 'CONFIG_PATH', self.state_dir / 'config.json'):
            ctrl = manager.Controller()
            ctrl.addon.home_dir = self.tmp
            vm1_id = self._seed_debian_vm('dev-vm', 'a' * 32)
            self._seed_debian_vm('other-vm', 'b' * 32)

            # Pre-seed dev-vm with an existing RW agent-in conflict on target path
            dreg.save_debian_shares(
                self.state_dir, 'dev-vm',
                [{'name': 'agent-in', 'path': str(self.in_dir), 'read_only': False, 'enabled': True}],
                acknowledge_write=True,
            )

            entry_calls = []
            def fake_run_entry(args, **_kw):
                entry_calls.append(list(args))
                if args[0] == 'status':
                    return 0, {'ok': True, 'version': '1.0.1', 'guests': []}
                if args[0] == 'bind-prepare':
                    return 0, {
                        'ok': True,
                        'in_dir': str(self.in_dir),
                        'out_dir': str(self.out_dir),
                        'guest_install_command': 'bash /mnt/shared/agent-in/setup.sh',
                    }
                return 1, {'ok': False}

            with mock.patch.object(ctrl.addon, '_run_entry', side_effect=fake_run_entry), \
                 mock.patch.object(ctrl, 'bases', return_value={}):
                # 1. Initial bind hits conflict -> MUST abort after dry-run (NO live call, NO alias persisted!)
                with self.assertRaises(manager.AppError) as ctx:
                    ctrl.addon_action('bind-vm', {
                        'vm_type': 'debian',
                        'vm_name': 'dev-vm',
                        'acknowledge_write': True,
                    })
                self.assertEqual(ctx.exception.code, 'share_conflict')
                self.assertEqual(ctx.exception.details['reason'], 'agent_in_not_read_only')
                ctok = ctx.exception.details['conflict_token']
                bind_calls = [c for c in entry_calls if c[0] == 'bind-prepare']
                self.assertEqual(len(bind_calls), 1)
                self.assertIn('--dry-run', bind_calls[0])
                self.assertFalse((self.state_dir / 'addon_aliases.json').exists())

                # 2. Confirm fix_ro with conflict_token -> dry-run -> live -> real save -> alias persisted
                entry_calls.clear()
                res = ctrl.addon_action('bind-vm', {
                    'vm_type': 'debian',
                    'vm_name': 'dev-vm',
                    'acknowledge_write': True,
                    'resolution': 'fix_ro',
                    'conflict_token': ctok,
                })
                self.assertTrue(res['ok'])
                self.assertEqual(res['alias'], 'dev-vm')
                bind_calls = [c for c in entry_calls if c[0] == 'bind-prepare']
                self.assertEqual(len(bind_calls), 2)
                self.assertIn('--dry-run', bind_calls[0])
                self.assertNotIn('--dry-run', bind_calls[1])
                saved = {s['name']: s for s in dreg.read_debian_shares_for_ui(self.state_dir, vm1_id)}
                self.assertTrue(saved['agent-in']['read_only'])
                self.assertFalse(saved['agent-out']['read_only'])
                self.assertTrue((self.state_dir / 'addon_aliases.json').exists())

                # 3. Another VM trying to bind the SAME in_dir/out_dir MUST be blocked by cross-VM uniqueness (H-1)
                with self.assertRaises(manager.AppError) as ctx2:
                    ctrl.addon_action('bind-vm', {
                        'vm_type': 'debian',
                        'vm_name': 'other-vm',
                        'acknowledge_write': True,
                    })
                self.assertEqual(ctx2.exception.code, 'mailbox_used_by_other_vm')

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


if __name__ == '__main__':
    unittest.main()
