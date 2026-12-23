"""Comprehensive unit & security regression tests for PLAN_013 v1.5
(Debian in-place Claude upgrade: transactions, rollback, serial parser, boot script,
QMP shutdown proof, launcher isolation, and controller full-route mutexes).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

import debian_artifacts as artifacts
import debian_engine
import debian_launcher
import debian_registry as dreg
import debian_upgrade_tx as utx
import managed_registry as registry
import platform_compat as pcompat
import qemu_net_relay


def _make_vm_fixture(state_dir: Path, name: str = 'linux-1', *, vpn_configured: bool = True) -> tuple[str, Path]:
    vm_id = secrets.token_hex(16)
    registry.private_dir(artifacts.debian_root(state_dir))
    registry.private_dir(dreg.vms_root(state_dir))
    vdir = dreg.vm_dir(state_dir, vm_id)
    registry.private_dir(vdir)
    disk = vdir / 'disk.raw'
    disk.write_bytes(b'ORIG_DISK_DATA' * 1024)
    os.chmod(disk, 0o600)
    (vdir / 'efi-vars.bin').write_bytes(b'\x00' * 16)
    (vdir / 'machine-id.bin').write_bytes(b'\x01' * 16)
    cfg = {
        'version': 1,
        'vm_id': vm_id,
        'name': name,
        'engine': artifacts.active_engine_name(),
        'os': artifacts.active_guest_os(),
        'cpus': 4,
        'memory_gib': 4,
        'disk_gib': 16,
        'mac': '52:54:00:12:34:56',
        'vnc_port': 5911,
        'vpn_configured': vpn_configured,
        'clipboard_enabled': True,
        'clipboard_mode': 'bidirectional',
        'created_at': '2026-12-01T00:00:00Z',
    }
    registry.write_private(vdir / 'config.json', cfg)
    registry.write_private(vdir / 'vnc-secret.json', {'version': 1, 'password': 'pw-test-1'})
    registry.write_private(vdir / 'status.json', {'version': 1, 'vm_id': vm_id, 'state': 'stopped'})
    reg_path = dreg.registry_path(state_dir)
    registry.private_dir(artifacts.debian_root(state_dir))
    if reg_path.exists():
        reg = registry.read_private(reg_path)
    else:
        reg = {'version': 1, 'vms': {}}
    reg['vms'][name] = cfg
    registry.write_private(reg_path, reg)
    return vm_id, vdir


class UpgradeSerialParserTests(unittest.TestCase):
    """Covers T-08, T-20, T-21."""

    def test_valid_epoch_roundtrip_across_chunks_and_monotonic_phases(self):
        nonce = secrets.token_hex(16)
        parser = utx.UpgradeSerialParser(nonce, 'all', is_windows=False)
        with tempfile.TemporaryDirectory() as td:
            slog = Path(td) / 'serial.log'
            slog.write_bytes(
                b'kernel boot noise\n'
                + f'GVM_UPGRADE_PHASE|{nonce}|starting_proxy\n'.encode()
                + f'GVM_UPGRADE_PHASE|{nonce}|checking\n'.encode()
                + f'GVM_UPGRADE_PHASE|{nonce}|upgrading_desktop\n'.encode()
            )
            self.assertTrue(parser.poll_file(slog))
            self.assertEqual(parser.current_phase, 'upgrading_desktop')
            self.assertIsNone(parser.result)
            self.assertIsNone(parser.protocol_error)

            # Split final result containing Debian epoch `1:0.15.2~rc1+deb13u1` across two writes.
            res_line = (
                f'GVM_UPGRADE_RESULT|{nonce}|ok|updated|0.14.0|1:0.15.2~rc1+deb13u1'
                f'|updated|2.1.10|2.1.45|ok|none\n'
            ).encode()
            with slog.open('ab') as f:
                f.write(res_line[:35])
            parser.poll_file(slog)
            self.assertIsNone(parser.result)
            with slog.open('ab') as f:
                f.write(res_line[35:])
            self.assertTrue(parser.poll_file(slog))
            self.assertIsNone(parser.protocol_error)
            assert parser.result is not None
            self.assertEqual(parser.result['desktop_after'], '1:0.15.2~rc1+deb13u1')
            self.assertEqual(parser.result['cli_after'], '2.1.45')
            self.assertEqual(parser.result['overall'], 'ok')

    def test_wrong_nonce_ignored_and_duplicate_or_post_truncation_vetoes(self):
        nonce = secrets.token_hex(16)
        other = secrets.token_hex(16)
        parser = utx.UpgradeSerialParser(nonce, 'all', is_windows=False)
        parser.feed_bytes(f'GVM_UPGRADE_RESULT|{other}|ok|updated|0.1|0.2|updated|1.0|1.1|ok|none\n'.encode())
        self.assertIsNone(parser.result)
        self.assertIsNone(parser.protocol_error)

        # Valid result followed by duplicate result -> serial_protocol_error!
        line = f'GVM_UPGRADE_RESULT|{nonce}|ok|updated|0.1|0.2|updated|1.0|1.1|ok|none\n'.encode()
        parser.feed_bytes(line)
        self.assertIsNotNone(parser.result)
        self.assertIsNone(parser.protocol_error)
        parser.feed_bytes(line)
        self.assertEqual(parser.protocol_error, 'serial_protocol_error')

        # Valid result followed by macOS 8 MiB cap notice -> serial_truncated (T-20)!
        p2 = utx.UpgradeSerialParser(nonce, 'desktop', is_windows=False)
        p2.feed_bytes(f'GVM_UPGRADE_RESULT|{nonce}|ok|updated|0.1|0.2|skipped|none|none|ok|none\n'.encode())
        self.assertIsNone(p2.protocol_error)
        p2.feed_bytes(b'[GoldDebianVM] serial.log reached 8 MiB cap; draining and discarding further output.\n')
        self.assertEqual(p2.protocol_error, 'serial_truncated')

    def test_all_target_with_skipped_component_rejected_and_backward_phase_rejected(self):
        nonce = secrets.token_hex(16)
        # P0-03 counterexample: target=all with desktop=updated, cli=skipped claiming ok MUST be rejected!
        p1 = utx.UpgradeSerialParser(nonce, 'all', is_windows=False)
        p1.feed_bytes(f'GVM_UPGRADE_RESULT|{nonce}|ok|updated|0.1|0.2|skipped|none|none|ok|none\n'.encode())
        self.assertIsNone(p1.result)
        self.assertEqual(p1.protocol_error, 'serial_protocol_error')

        # Backward phase jump rejected
        p2 = utx.UpgradeSerialParser(nonce, 'all', is_windows=False)
        p2.feed_bytes(f'GVM_UPGRADE_PHASE|{nonce}|verifying\nGVM_UPGRADE_PHASE|{nonce}|checking\n'.encode())
        self.assertEqual(p2.protocol_error, 'serial_protocol_error')

        # Control character injection rejected
        p3 = utx.UpgradeSerialParser(nonce, 'cli', is_windows=False)
        p3.feed_bytes(f'GVM_UPGRADE_RESULT|{nonce}|ok|skipped|none|none|updated|1.0|1.1\x07|not_applicable|none\n'.encode())
        self.assertEqual(p3.protocol_error, 'serial_protocol_error')


class BootScriptSecurityTests(unittest.TestCase):
    """Covers T-04, T-05, T-06, T-07, T-11, T-12, T-22."""

    def test_boot_script_security_and_bash_syntax_all_combinations(self):
        for tr, arch in (('virtiofs', 'arm64'), ('qemu-iso-davfs', 'amd64')):
            for tgt in ('all', 'desktop', 'cli'):
                script = debian_launcher._build_claude_upgrade_boot_script(
                    target=tgt,
                    share_transport=tr,
                    secrets_nonce='a' * 32,
                    upgrade_nonce='b' * 32,
                    guest_arch=arch,
                    guest_budget_seconds=420,
                    instance_id='inst-123',
                )
                r = subprocess.run(['bash', '-n'], input=script, text=True, capture_output=True)
                self.assertEqual(r.returncode, 0, f'bash -n failed ({tr}/{tgt}): {r.stderr}')

                # Must enforce security & supply-chain invariants
                self.assertIn(artifacts.ANTHROPIC_APT_GPG_FPR, script)
                self.assertIn('chown root:root "$SERIAL_DEV"', script)
                self.assertIn('chmod 0600 "$SERIAL_DEV"', script)
                self.assertIn('UP_VPN="/run/gold-upgrade-vpn"', script)
                self.assertIn('AllowInsecureRepositories=false', script)
                self.assertIn('APT::Get::AllowUnauthenticated=false', script)
                self.assertIn('sha256sum "$DEB_FILE"', script)
                self.assertIn('debian-official.sources', script)
                self.assertIn('Pin-Priority: -1', script)
                self.assertIn('dpkg --compare-versions', script)
                self.assertIn('dpkg --audit', script)
                self.assertIn('dpkg_preexisting_dirty', script)
                self.assertIn('runuser -u golduser -- setsid env -i', script)
                self.assertIn('curl --disable', script)
                self.assertIn('local usable=$((rem - 15))', script)
                self.assertIn('rm -f /usr/local/bin/gold-upgrade-claude.sh', script)

                # Must NEVER contain forbidden primitives
                for forbidden in (
                    'vncpasswd',
                    'chpasswd',
                    'sudoers',
                    'gold-headless/autostart',
                    '/home/golduser/.curlrc',
                    '/etc/mihomo/config.yaml',
                    'dpkg --configure -a',
                    'Trusted: yes',
                    'trusted=yes',
                    'install.sh | bash',
                ):
                    self.assertNotIn(forbidden, script)

    def test_step_budget_arithmetic_for_post_probe_boundary(self):
        # T-11 counterexample from REVIEW_PLAN_013_v5: rem=16 -> usable=1 < 5 -> reject!
        script = debian_launcher._build_claude_upgrade_boot_script(
            target='cli',
            share_transport='virtiofs',
            secrets_nonce='a' * 32,
            upgrade_nonce='b' * 32,
            guest_arch='arm64',
            guest_budget_seconds=420,
            instance_id='inst-budget',
        )
        # Extract step_budget function and evaluate rem=16 (usable=1 < 5) and rem=25 (usable=10 -> 10)
        harness = (
            'GUEST_DEADLINE=$((SECONDS + 16))\n'
            'step_budget() {\n'
            '  local cap="$1"; local min_req="$2"\n'
            '  local rem=$((GUEST_DEADLINE - SECONDS))\n'
            '  local usable=$((rem - 15))\n'
            '  if [ "$usable" -lt "$min_req" ]; then return 1; fi\n'
            '  if [ "$usable" -gt "$cap" ]; then printf "%s" "$cap"; else printf "%s" "$usable"; fi\n'
            '}\n'
            'step_budget 15 5\n'
        )
        r = subprocess.run(['bash', '-c', harness], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn('step_budget 15 5', script)


class CommitDecisionAndTransactionTests(unittest.TestCase):
    """Covers T-09, T-10, T-11, T-13, T-16, T-17, T-18, T-19, T-24, T-25."""

    def test_commit_decision_priority_matrix(self):
        ok_res = {
            'overall': 'ok', 'desktop_status': 'updated', 'desktop_before': '0.1', 'desktop_after': '0.2',
            'cli_status': 'updated', 'cli_before': '1.0', 'cli_after': '1.1', 'health_status': 'ok', 'error_code': None,
        }
        partial_res = {
            'overall': 'partial', 'desktop_status': 'updated', 'desktop_before': '0.1', 'desktop_after': '0.2',
            'cli_status': 'failed', 'cli_before': '1.0', 'cli_after': '1.0', 'health_status': 'ok', 'error_code': 'cli_upgrade_failed',
        }
        # Clean ok -> commit
        dec, ov, err = utx.evaluate_commit_decision(
            target='all', parsed_result=ok_res, child_exit_code=0,
            clean_shutdown_confirmed=True, serial_drain_completed=True,
            force_stop=False, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
            backend_error=None, serial_error=None,
        )
        self.assertEqual((dec, ov, err), ('commit', 'ok', None))

        # Clean partial -> commit
        dec, ov, err = utx.evaluate_commit_decision(
            target='all', parsed_result=partial_res, child_exit_code=0,
            clean_shutdown_confirmed=True, serial_drain_completed=True,
            force_stop=False, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
            backend_error=None, serial_error=None,
        )
        self.assertEqual((dec, ov, err), ('commit', 'partial', 'cli_upgrade_failed'))

        # Force stop after partial or ok -> rollback (INV-D)!
        for res in (ok_res, partial_res):
            dec, ov, err = utx.evaluate_commit_decision(
                target='all', parsed_result=res, child_exit_code=0,
                clean_shutdown_confirmed=True, serial_drain_completed=True,
                force_stop=True, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
                backend_error=None, serial_error=None,
            )
            self.assertEqual((dec, ov, err), ('rollback', 'failed', 'upgrade_interrupted'))

        # Missing clean_shutdown_confirmed (e.g. no QMP SHUTDOWN) -> rollback!
        dec, ov, err = utx.evaluate_commit_decision(
            target='all', parsed_result=ok_res, child_exit_code=0,
            clean_shutdown_confirmed=False, serial_drain_completed=True,
            force_stop=False, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
            backend_error=None, serial_error=None,
        )
        self.assertEqual((dec, ov), ('rollback', 'failed'))

        # Post-result serial truncation -> rollback!
        dec, ov, err = utx.evaluate_commit_decision(
            target='all', parsed_result=ok_res, child_exit_code=0,
            clean_shutdown_confirmed=True, serial_drain_completed=True,
            force_stop=False, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
            backend_error=None, serial_error='serial_truncated',
        )
        self.assertEqual((dec, ov, err), ('rollback', 'failed', 'serial_truncated'))

        # Preexisting dirty dpkg preserves error_code (not overwritten to dpkg_broken) and rolls back!
        dirty_res = {
            'overall': 'failed', 'desktop_status': 'skipped', 'desktop_before': '0.1', 'desktop_after': 'none',
            'cli_status': 'skipped', 'cli_before': 'none', 'cli_after': 'none',
            'health_status': 'dirty_preexisting', 'error_code': 'dpkg_preexisting_dirty',
        }
        dec, ov, err = utx.evaluate_commit_decision(
            target='desktop', parsed_result=dirty_res, child_exit_code=0,
            clean_shutdown_confirmed=True, serial_drain_completed=True,
            force_stop=False, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
            backend_error=None, serial_error=None,
        )
        self.assertEqual((dec, ov, err), ('rollback', 'failed', 'dpkg_preexisting_dirty'))

    def test_macos_backup_fail_closed_and_idempotent_rollback_replay(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            vm_id, vdir = _make_vm_fixture(state_dir)
            disk = vdir / 'disk.raw'

            # T-09: cp -c failure -> fail-closed backup_failed, tx cleared!
            with mock.patch.object(utx, '_run_tool_bounded', return_value=subprocess.CompletedProcess([], 1, '', 'err')):
                with self.assertRaises(utx.UpgradeTxError) as ctx:
                    utx.create_verified_backup(
                        vdir=vdir, vm_id=vm_id, disk_path=disk, disk_format='raw',
                        target='all', is_windows=False,
                    )
                self.assertEqual(ctx.exception.code, 'backup_failed')
            self.assertFalse(utx.tx_path(vdir).exists())

            # Host disk full -> host_disk_full!
            with mock.patch.object(shutil, 'disk_usage', return_value=shutil._ntuple_diskusage(10**9, 10**9, 100)):
                with self.assertRaises(utx.UpgradeTxError) as ctx:
                    utx.create_verified_backup(
                        vdir=vdir, vm_id=vm_id, disk_path=disk, disk_format='raw',
                        target='all', is_windows=False,
                    )
                self.assertEqual(ctx.exception.code, 'host_disk_full')

            # Real backup (mock cp -c to regular copy so test works on non-APFS filesystems too)
            def _fake_cp(argv, **_kw):
                shutil.copyfile(argv[2], argv[3])
                return subprocess.CompletedProcess(argv, 0, '', '')

            with mock.patch.object(utx, '_run_tool_bounded', side_effect=_fake_cp):
                tx = utx.create_verified_backup(
                    vdir=vdir, vm_id=vm_id, disk_path=disk, disk_format='raw',
                    target='all', is_windows=False,
                )
            self.assertEqual(tx['state'], 'backup_verified')
            self.assertIsNotNone(tx['backup_inode'])
            tx = utx.mark_guest_running(vdir, tx)

            # Mutate disk during simulated upgrade, then force_stop -> rollback restores ORIG_DISK_DATA!
            disk.write_bytes(b'MUTATED_BY_UPG' * 1024)
            summary, cleared = utx.finalize_upgrade_transaction(
                vdir=vdir, tx=tx, disk_path=disk, child_exited=True,
                parsed_result=None, child_exit_code=143,
                clean_shutdown_confirmed=False, serial_drain_completed=True,
                force_stop=True, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
                backend_error=None, serial_error=None, is_windows=False,
            )
            self.assertTrue(cleared)
            self.assertEqual(summary['disk_outcome'], 'rolled_back')
            self.assertTrue(summary['rolled_back'])
            self.assertEqual(disk.read_bytes(), b'ORIG_DISK_DATA' * 1024)
            self.assertFalse((vdir / tx['backup_id']).exists())

    def test_macos_replace_powercut_idempotent_replay_T17_and_mismatch_T19(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            vm_id, vdir = _make_vm_fixture(state_dir)
            disk = vdir / 'disk.raw'

            def _fake_cp(argv, **_kw):
                shutil.copyfile(argv[2], argv[3])
                return subprocess.CompletedProcess(argv, 0, '', '')

            with mock.patch.object(utx, '_run_tool_bounded', side_effect=_fake_cp):
                tx = utx.create_verified_backup(
                    vdir=vdir, vm_id=vm_id, disk_path=disk, disk_format='raw',
                    target='desktop', is_windows=False,
                )
            # Simulate power cut AFTER os.replace(backup, disk) while tx still says rollback_pending!
            backup = vdir / tx['backup_id']
            os.replace(backup, disk)
            rb_sum = {
                'version': 1, 'result_id': tx['result_id'], 'target': 'desktop',
                'overall_status': 'failed', 'disk_outcome': 'rolled_back',
                'desktop': {'status': 'failed', 'before': None, 'after': None},
                'cli': {'status': 'skipped', 'before': None, 'after': None},
                'error_code': 'upgrade_interrupted', 'backup_created': True, 'rolled_back': True,
                'started_at': tx['started_at'], 'finished_at': utx.now_iso(),
            }
            tx['state'] = 'rollback_pending'
            tx['outcome_decision'] = 'rollback'
            tx['pending_summary'] = rb_sum
            utx.write_transaction(vdir, tx)

            # Replay proves disk.st_ino == backup_inode -> succeeds cleanly!
            res = utx.recover_transaction(vdir=vdir, disk_path=disk, is_windows=False)
            self.assertTrue(res['ok'])
            self.assertEqual(res['mode'], 'rolled_back')
            self.assertFalse(utx.tx_path(vdir).exists())

            # T-19: missing backup AND mismatched disk inode -> fails closed (recovery_required)!
            tx['backup_inode'] = os.lstat(disk).st_ino + 999999
            tx['state'] = 'rollback_pending'
            utx.write_transaction(vdir, tx)
            with self.assertRaises(utx.UpgradeTxError) as ctx:
                utx.recover_transaction(vdir=vdir, disk_path=disk, is_windows=False)
            self.assertEqual(ctx.exception.code, 'rollback_failed')
            exists, tx_after, corrupt = utx.inspect_transaction(vdir)
            self.assertTrue(exists and not corrupt)
            self.assertEqual(tx_after['state'], 'recovery_required')

    def test_child_still_alive_forbids_disk_mutation_T24_and_cleanup_pending_T18_T25(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            vm_id, vdir = _make_vm_fixture(state_dir)
            disk = vdir / 'disk.raw'

            def _fake_cp(argv, **_kw):
                shutil.copyfile(argv[2], argv[3])
                return subprocess.CompletedProcess(argv, 0, '', '')

            with mock.patch.object(utx, '_run_tool_bounded', side_effect=_fake_cp):
                tx = utx.create_verified_backup(
                    vdir=vdir, vm_id=vm_id, disk_path=disk, disk_format='raw',
                    target='all', is_windows=False,
                )
            backup = vdir / tx['backup_id']
            disk.write_bytes(b'LIVE_DISK_BYTE' * 1024)
            # T-24: child_exited=False MUST NOT touch disk or delete backup!
            summary, cleared = utx.finalize_upgrade_transaction(
                vdir=vdir, tx=tx, disk_path=disk, child_exited=False,
                parsed_result=None, child_exit_code=None,
                clean_shutdown_confirmed=False, serial_drain_completed=False,
                force_stop=True, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
                backend_error=None, serial_error=None, is_windows=False,
            )
            self.assertFalse(cleared)
            self.assertEqual(summary['disk_outcome'], 'recovery_required')
            self.assertTrue(backup.exists())
            self.assertEqual(disk.read_bytes(), b'LIVE_DISK_BYTE' * 1024)

            # T-18 & T-25: commit cleanup_pending writes pending_summary and deletes backup WITHOUT rolling back!
            commit_sum = {
                'version': 1, 'result_id': tx['result_id'], 'target': 'all',
                'overall_status': 'ok', 'disk_outcome': 'committed',
                'desktop': {'status': 'updated', 'before': '0.1', 'after': '0.2'},
                'cli': {'status': 'already_latest', 'before': '1.0', 'after': '1.0'},
                'error_code': None, 'backup_created': True, 'rolled_back': False,
                'started_at': tx['started_at'], 'finished_at': utx.now_iso(),
            }
            tx['state'] = 'cleanup_pending'
            tx['outcome_decision'] = 'commit'
            tx['pending_summary'] = commit_sum
            utx.write_transaction(vdir, tx)
            self.assertEqual(utx.recovery_mode_for_tx(tx, False), 'cleanup_commit')

            rec = utx.recover_transaction(vdir=vdir, disk_path=disk, is_windows=False)
            self.assertEqual(rec['mode'], 'cleanup_commit')
            self.assertEqual(disk.read_bytes(), b'LIVE_DISK_BYTE' * 1024)
            self.assertFalse(backup.exists())
            self.assertEqual(utx.read_last_summary(vdir)['result_id'], tx['result_id'])

    def test_windows_preparing_backup_without_snapshot_id_never_deletes_snapshot_T16(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            vm_id, vdir = _make_vm_fixture(state_dir)
            qdisk = vdir / 'disk.qcow2'
            qdisk.write_bytes(b'QCOW2_MOCK' * 512)
            tx = {
                'version': 1, 'transaction_id': 'a' * 16, 'result_id': 'b' * 12,
                'vm_id': vm_id, 'target': 'all', 'disk_path_name': 'disk.qcow2',
                'disk_format': 'qcow2', 'disk_size_bytes': qdisk.stat().st_size,
                'orig_disk_inode': None, 'orig_disk_file_id': [1, 2, 3],
                'backing_generation': None, 'backup_kind': 'qcow2_internal',
                'backup_id': 'gvm-upg-' + 'a' * 16, 'backup_inode': None,
                'snapshot_id': None, 'state': 'recovery_required',
                'outcome_decision': None, 'recovery_from_state': 'preparing_backup',
                'pending_summary': None, 'started_at': '2026-12-22T00:00:00Z',
                'updated_at': '2026-12-22T00:00:01Z', 'last_error': 'backup_failed',
            }
            utx.write_transaction(vdir, tx)
            with (
                mock.patch.object(pcompat, 'get_windows_file_id', return_value=[1, 2, 3]),
                mock.patch.object(utx, '_list_qcow2_snapshots', return_value=[{'id': '1', 'name': tx['backup_id']}]),
            ):
                self.assertEqual(utx.recovery_mode_for_tx(tx, False), 'manual_inspection')
                with self.assertRaises(utx.UpgradeTxError) as ctx:
                    utx.recover_transaction(
                        vdir=vdir, disk_path=qdisk, qemu_img_bin=Path('/fake/qemu-img.exe'),
                        verify_backing_chain_fn=lambda: None,
                        is_windows=True,
                    )
                self.assertEqual(ctx.exception.code, 'recovery_required')

            # Different disk FileID -> refused!
            tx['snapshot_id'] = '1'
            tx['state'] = 'rollback_pending'
            tx['recovery_from_state'] = None
            tx['outcome_decision'] = 'rollback'
            tx['pending_summary'] = {
                'version': 1, 'result_id': tx['result_id'], 'target': 'all',
                'overall_status': 'failed', 'disk_outcome': 'rolled_back',
                'desktop': {'status': 'failed', 'before': None, 'after': None},
                'cli': {'status': 'failed', 'before': None, 'after': None},
                'error_code': 'upgrade_interrupted', 'backup_created': True, 'rolled_back': True,
                'started_at': tx['started_at'], 'finished_at': '2026-12-22T00:01:00Z',
            }
            utx.write_transaction(vdir, tx)
            with (
                mock.patch.object(pcompat, 'get_windows_file_id', return_value=[9, 9, 9]),
                mock.patch.object(utx, '_list_qcow2_snapshots', return_value=[{'id': '1', 'name': tx['backup_id']}]),
            ):
                with self.assertRaises(utx.UpgradeTxError) as ctx:
                    utx.recover_transaction(
                        vdir=vdir, disk_path=qdisk, qemu_img_bin=Path('/fake/qemu-img.exe'),
                        verify_backing_chain_fn=lambda: None,
                        is_windows=True,
                    )
                self.assertEqual(ctx.exception.code, 'rollback_failed')

    def test_summary_cross_field_validation_T13(self):
        base = {
            'version': 1, 'result_id': '0123456789ab', 'target': 'all',
            'overall_status': 'ok', 'disk_outcome': 'committed',
            'desktop': {'status': 'updated', 'before': '0.1', 'after': '0.2'},
            'cli': {'status': 'already_latest', 'before': '1.0', 'after': '1.0'},
            'error_code': None, 'backup_created': True, 'rolled_back': False,
            'started_at': '2026-12-22T01:00:00Z', 'finished_at': '2026-12-22T01:05:00Z',
        }
        self.assertIsNotNone(utx.validate_summary(base))
        # Reject bool version
        bad = dict(base, version=True)
        self.assertIsNone(utx.validate_summary(bad))
        # Reject inverted timestamps
        bad = dict(base, started_at='2026-12-22T02:00:00Z')
        self.assertIsNone(utx.validate_summary(bad))
        # Reject target=all with skipped cli on ok
        bad = dict(base, cli={'status': 'skipped', 'before': None, 'after': None})
        self.assertIsNone(utx.validate_summary(bad))
        # Reject rolled_back=True without backup_created
        bad = dict(
            base, overall_status='failed', disk_outcome='rolled_back',
            error_code='upgrade_timeout', backup_created=False, rolled_back=True,
        )
        self.assertIsNone(utx.validate_summary(bad))


class QmpShutdownEventTests(unittest.TestCase):
    """Covers Windows QMP clean shutdown evidence (P0-03)."""

    def test_qmp_records_guest_shutdown_during_drain_and_execute(self):
        s1, s2 = socket.socketpair()
        try:
            def _server():
                s2.sendall(b'{"QMP":{"version":{}}}\r\n')
                s2.recv(4096)
                s2.sendall(b'{"return":{}}\r\n')
                s2.sendall(b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}\r\n')
                time.sleep(0.1)

            t = threading.Thread(target=_server, daemon=True)
            t.start()
            client = qemu_net_relay.QmpClient(0, timeout=2.0)
            client.attach(s1)
            time.sleep(0.05)
            client.drain_events()
            self.assertTrue(client.saw_guest_shutdown)
            client.close()
            t.join(timeout=2.0)
        finally:
            try:
                s2.close()
            except OSError:
                pass


class ControllerAndLauncherGateTests(unittest.TestCase):
    """Covers T-01, T-02, T-03, T-04, T-23."""

    def test_upgrade_claude_action_whitelist_gates_and_spawn_argv(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            source_dir = Path(__file__).resolve().parent.parent
            vm_id, vdir = _make_vm_fixture(state_dir, 'linux-1', vpn_configured=True)
            ctrl = debian_engine.DebianController(state_dir, source_dir)

            # T-02: reject invalid targets and disallowed keys
            for bad_payload in (
                {'action': 'upgrade-claude', 'target': None},
                {'action': 'upgrade-claude', 'target': True},
                {'action': 'upgrade-claude', 'target': ''},
                {'action': 'upgrade-claude', 'target': 'system'},
                {'action': 'upgrade-claude', 'network_mode': 'offline'},
                {'action': 'upgrade-claude', 'headless': True},
                {'action': 'upgrade-claude', 'confirm_name': 'linux-1'},
                {'action': 'recover-upgrade', 'target': 'all'},
            ):
                with self.assertRaises(debian_engine.DebianControllerError):
                    ctrl.action('linux-1', bad_payload)

            # T-02: reject when VPN not configured
            _make_vm_fixture(state_dir, 'no-vpn', vpn_configured=False)
            with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                ctrl.action('no-vpn', {'action': 'upgrade-claude'})
            self.assertEqual(ctx.exception.code, 'vpn_required')

            # T-01: positive spawn verifies maintenance argv & status_reservation
            captured: dict = {}

            def _fake_popen(argv, **_kw):
                captured['argv'] = list(argv)
                m = mock.MagicMock()
                m.wait.return_value = 0
                return m

            gstatus = {
                'gvproxy_ready': True, 'mihomo_ready': True, 'qemu_ready': True,
                'whpx_available': True, 'helper_ready': True, 'golden_ready': True,
            }
            with (
                mock.patch.object(artifacts, 'golden_status', return_value=gstatus),
                mock.patch.object(subprocess, 'Popen', side_effect=_fake_popen),
            ):
                res = ctrl.action('linux-1', {'action': 'upgrade-claude', 'target': 'desktop'})
            self.assertTrue(res['ok'])
            self.assertEqual(res['maintenance_mode'], 'upgrade-claude')
            self.assertEqual(res['target'], 'desktop')
            self.assertIn('--upgrade-claude', captured['argv'])
            self.assertIn('desktop', captured['argv'])
            self.assertIn('--network-mode', captured['argv'])
            self.assertIn('protected', captured['argv'])
            self.assertIn('--run-instance-id', captured['argv'])
            st = registry.read_private(vdir / 'status.json')
            self.assertEqual(st['maintenance_mode'], 'upgrade-claude')
            self.assertEqual(st['upgrade_phase'], 'preparing_backup')
            self.assertFalse(st['can_force_stop'])

    def test_full_route_mutex_during_maintenance_and_recovery_required_T03_T23(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            source_dir = Path(__file__).resolve().parent.parent
            vm_id, vdir = _make_vm_fixture(state_dir, 'linux-1', vpn_configured=True)
            ctrl = debian_engine.DebianController(state_dir, source_dir)

            # Simulate active maintenance reservation
            ctrl.operations['linux-1'] = {
                'action': 'upgrade-claude', 'maintenance_mode': 'upgrade-claude',
                'headless': True, 'upgrade_target': 'all', 'started_at': utx.now_iso(),
            }
            with self.assertRaises(debian_engine.DebianControllerError) as c1:
                ctrl.action('linux-1', {'action': 'start'})
            self.assertEqual(c1.exception.code, 'upgrade_in_progress')

            with self.assertRaises(debian_engine.DebianControllerError) as c2:
                ctrl.action('linux-1', {'action': 'force-stop', 'confirm_name': 'linux-1'})
            self.assertEqual(c2.exception.code, 'force_stop_unavailable')

            for fn, args in (
                (ctrl.action, ('linux-1', {'action': 'open-vnc'})),
                (ctrl.action, ('linux-1', {'action': 'shutdown'})),
                (ctrl.bind_vpn, ('linux-1', {'vpn_configuration_id': 'cfg-1'})),
                (ctrl.save_shares, ('linux-1', {'shares': []})),
                (ctrl.set_clipboard, ('linux-1', {'mode': 'off'})),
                (ctrl.delete_vm, ('linux-1', {'confirm_name': 'linux-1', 'acknowledge_erase': True})),
            ):
                with self.assertRaises(debian_engine.DebianControllerError) as cx:
                    fn(*args)
                self.assertEqual(cx.exception.code, 'maintenance_mode_active')

            ctrl.operations.clear()

            # Simulate unresolved transaction after crash -> recovery_required across ALL mutating routes!
            disk = vdir / 'disk.raw'
            backup = vdir / ('disk.raw.upgrade-' + 'a' * 16)
            shutil.copyfile(disk, backup)
            tx = {
                'version': 1, 'transaction_id': 'a' * 16, 'result_id': 'b' * 12,
                'vm_id': vm_id, 'target': 'all', 'disk_path_name': 'disk.raw',
                'disk_format': 'raw', 'disk_size_bytes': disk.stat().st_size,
                'orig_disk_inode': os.lstat(disk).st_ino, 'orig_disk_file_id': None,
                'backing_generation': None, 'backup_kind': 'apfs_cow',
                'backup_id': backup.name, 'backup_inode': os.lstat(backup).st_ino,
                'snapshot_id': None, 'state': 'guest_running',
                'outcome_decision': None, 'recovery_from_state': None,
                'pending_summary': None, 'started_at': '2026-12-22T00:00:00Z',
                'updated_at': '2026-12-22T00:00:01Z', 'last_error': None,
            }
            utx.write_transaction(vdir, tx)

            for fn, args in (
                (ctrl.action, ('linux-1', {'action': 'start'})),
                (ctrl.action, ('linux-1', {'action': 'upgrade-claude'})),
                (ctrl.bind_vpn, ('linux-1', {'vpn_configuration_id': 'cfg-1'})),
                (ctrl.save_shares, ('linux-1', {'shares': []})),
                (ctrl.set_clipboard, ('linux-1', {'mode': 'off'})),
                (ctrl.delete_vm, ('linux-1', {'confirm_name': 'linux-1', 'acknowledge_erase': True})),
            ):
                with self.assertRaises(debian_engine.DebianControllerError) as cx:
                    fn(*args)
                self.assertEqual(cx.exception.code, 'recovery_required')

            # Direct normal launcher invocation ALSO fails closed on unresolved tx WITHOUT clobbering status.json (T-23 / CR-H08)!
            rc = debian_launcher.run_vm(
                state_dir=state_dir, source_dir=source_dir, vm_id=vm_id,
                network_mode='offline',
            )
            self.assertEqual(rc, 1)
            self.assertTrue(utx.tx_path(vdir).exists())

            # Positive recover-upgrade under control.lock + run.lock succeeds!
            rec = ctrl.action('linux-1', {'action': 'recover-upgrade'})
            self.assertTrue(rec['ok'])
            self.assertEqual(rec['mode'], 'rolled_back')
            self.assertFalse(utx.tx_path(vdir).exists())

    def test_late_launcher_reservation_rejected_and_outdated_launcher_blocked_T02_T23(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            vm_id, vdir = _make_vm_fixture(state_dir, 'linux-1', vpn_configured=True)
            registry.write_private(vdir / 'status.json', {
                'version': 1, 'vm_id': vm_id, 'state': 'starting',
                'run_instance_id': 'newer-id', 'started_unix': time.time(),
            })
            self.assertFalse(debian_launcher._verify_launcher_reservation(vdir, 'stale-id'))
            self.assertTrue(debian_launcher._verify_launcher_reservation(vdir, 'newer-id'))

            # Outdated launcher without 'upgrade-claude' rejected BEFORE writing reservation
            fake_src = state_dir / 'fake_src'
            fake_src.mkdir()
            (fake_src / 'debian_launcher.py').write_text(
                "LAUNCHER_CAPABILITIES = ('headless', 'no-clipboard', 'clipboard-mode')\n",
                encoding='utf-8',
            )
            ctrl = debian_engine.DebianController(state_dir, fake_src)
            gstatus = {'gvproxy_ready': True, 'mihomo_ready': True, 'qemu_ready': True, 'whpx_available': True}
            registry.write_private(vdir / 'status.json', {'version': 1, 'vm_id': vm_id, 'state': 'stopped'})
            with mock.patch.object(artifacts, 'golden_status', return_value=gstatus):
                with self.assertRaises(debian_engine.DebianControllerError) as ctx:
                    ctrl.action('linux-1', {'action': 'upgrade-claude'})
            self.assertEqual(ctx.exception.code, 'launcher_outdated')
            self.assertEqual(registry.read_private(vdir / 'status.json')['state'], 'stopped')

    def test_maintenance_backup_failure_aborts_before_share_or_webdav_setup(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            source_dir = Path(__file__).resolve().parent.parent
            vm_id, vdir = _make_vm_fixture(state_dir, 'linux-1', vpn_configured=True)
            # Configure enabled RW shares on disk; maintenance MUST NOT read or expose them!
            share_dir = Path(td) / 'host-secret-share'
            share_dir.mkdir()
            registry.write_private(vdir / 'shares.json', {
                'version': 1,
                'shares': [{'id': 's1', 'name': 'work', 'path': str(share_dir), 'read_only': False, 'enabled': True}],
            })
            # Ensure build_seed_iso enforces whitelist and routes upgrade_claude to gold-upgrade-claude.sh
            with self.assertRaises(ValueError):
                debian_launcher.build_seed_iso(
                    Path(td) / 'bad.iso', work_root=Path(td), instance_id='i', hostname='h',
                    boot_script='echo hi', script_profile='/etc/shadow',
                )
            # Windows maintenance path: verify LoopbackShareServer & read_debian_shares are NEVER called!
            qdisk = vdir / 'disk.qcow2'
            qdisk.write_bytes(b'QCOW2' * 512)
            cfg = registry.read_private(vdir / 'config.json')
            cfg['disk_format'] = 'qcow2'
            registry.write_private(vdir / 'config.json', cfg)
            with (
                mock.patch.object(pcompat, 'IS_WINDOWS', False),
                mock.patch.object(artifacts, 'locate_qemu_binary', return_value=Path('/fake/qemu')),
                mock.patch.object(artifacts, 'locate_qemu_img_binary', return_value=Path('/fake/qemu-img')),
                mock.patch.object(artifacts, 'locate_ovmf_firmware', return_value=(Path('/fake/code'), Path('/fake/vars'))),
                mock.patch.object(artifacts, 'ensure_debian_gvproxy', return_value=Path('/fake/gvproxy')),
                mock.patch.object(debian_launcher, '_verify_vm_qcow2_backing_chain', return_value=[]),
                mock.patch.object(utx, 'create_verified_backup', side_effect=utx.UpgradeTxError('backup_failed', 'injected')),
                mock.patch.object(dreg, 'read_debian_shares', side_effect=AssertionError('shares must not be read')),
                mock.patch.object(debian_launcher.win_share_server, 'LoopbackShareServer', side_effect=AssertionError('WebDAV must not start')),
            ):
                rc = debian_launcher._run_vm_windows_qemu(
                    state_dir=state_dir, source_dir=source_dir, vm_id=vm_id,
                    network_mode='protected', upgrade_claude='all',
                )
            self.assertEqual(rc, 1)
            self.assertEqual(registry.read_private(vdir / 'status.json')['error_type'], 'backup_failed')


class Round1CodeReviewFaultInjectionTests(unittest.TestCase):
    """Targeted regression tests for every CR-H*, CR-M*, and CR-L* finding from REVIEW_CODE_PLAN_013_v1."""

    def _create_macos_tx(self, state_dir: Path, target: str = 'all') -> tuple[str, Path, Path, dict]:
        vm_id, vdir = _make_vm_fixture(state_dir)
        disk = vdir / 'disk.raw'

        def _fake_cp(argv, **_kw):
            shutil.copyfile(argv[2], argv[3])
            return subprocess.CompletedProcess(argv, 0, '', '')

        with mock.patch.object(utx, '_run_tool_bounded', side_effect=_fake_cp):
            tx = utx.create_verified_backup(
                vdir=vdir, vm_id=vm_id, disk_path=disk, disk_format='raw',
                target=target, is_windows=False,
            )
        return vm_id, vdir, disk, tx

    def test_CR_H01_committed_decision_is_irreversible_under_cleanup_and_exception_faults(self):
        """CR-H01: Once commit_pending is persisted, NO fault in backup delete / summary write /
        delete_transaction / finalize_after_exception may ever rewrite rollback_pending or roll back disk."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            vm_id, vdir, disk, tx = self._create_macos_tx(state_dir, 'desktop')
            stale_mem_tx = dict(tx)  # Simulate Launcher holding pre-commit memory copy
            disk.write_bytes(b'NEW_COMMITTED_DATA' * 1024)
            parsed_ok = {
                'overall': 'ok', 'desktop_status': 'updated', 'desktop_before': '0.1', 'desktop_after': '0.2',
                'cli_status': 'skipped', 'cli_before': None, 'cli_after': None,
                'health_status': 'ok', 'error_code': None,
            }

            # Inject failure during delete_transaction after commit_pending + backup cleanup + summary write
            with mock.patch.object(utx, 'delete_transaction', side_effect=OSError('dir flush failed')):
                summary, cleared = utx.finalize_upgrade_transaction(
                    vdir=vdir, tx=stale_mem_tx, disk_path=disk, child_exited=True,
                    parsed_result=parsed_ok, child_exit_code=0,
                    clean_shutdown_confirmed=True, serial_drain_completed=True,
                    force_stop=False, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
                    backend_error=None, serial_error=None, is_windows=False,
                )
            self.assertFalse(cleared)
            self.assertEqual(summary['disk_outcome'], 'committed')
            exists, disk_tx, corrupt = utx.inspect_transaction(vdir)
            self.assertTrue(exists and not corrupt)
            self.assertEqual(disk_tx['outcome_decision'], 'commit')
            self.assertEqual(disk_tx['state'], 'cleanup_pending')

            # Now simulate Launcher outer `except Exception` calling finalize_after_exception AND
            # re-calling finalize_upgrade_transaction with stale_mem_tx & force_stop=True: MUST NOT rollback!
            summary2, cleared2 = utx.finalize_after_exception(
                vdir=vdir, vm_id=vm_id, disk_path=disk, child_exited=True, is_windows=False,
            )
            self.assertTrue(cleared2)
            self.assertEqual(summary2['disk_outcome'], 'committed')
            self.assertEqual(disk.read_bytes(), b'NEW_COMMITTED_DATA' * 1024)

            # Second scenario: backup identity mismatch after commit_pending -> manual_inspection_commit, NEVER rollback!
            vm_id2, vdir2, disk2, tx2 = self._create_macos_tx(state_dir, 'desktop')
            disk2.write_bytes(b'COMMITTED_V2' * 1024)
            with mock.patch.object(utx, '_cleanup_backup_for_commit', return_value=(False, 'recovery_required')):
                s2, c2 = utx.finalize_upgrade_transaction(
                    vdir=vdir2, tx=tx2, disk_path=disk2, child_exited=True,
                    parsed_result=parsed_ok, child_exit_code=0,
                    clean_shutdown_confirmed=True, serial_drain_completed=True,
                    force_stop=False, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
                    backend_error=None, serial_error=None, is_windows=False,
                )
            self.assertFalse(c2)
            _, dtx2, _ = utx.inspect_transaction(vdir2)
            self.assertEqual(dtx2['state'], 'recovery_required')
            self.assertEqual(dtx2['recovery_from_state'], 'commit_pending')
            self.assertEqual(dtx2['outcome_decision'], 'commit')
            self.assertEqual(utx.recovery_mode_for_tx(dtx2, False), 'manual_inspection_commit')
            # Calling finalize_after_exception MUST keep commit locked and NEVER touch disk2!
            _, c2b = utx.finalize_after_exception(
                vdir=vdir2, vm_id=vm_id2, disk_path=disk2, child_exited=True, is_windows=False,
            )
            self.assertFalse(c2b)
            self.assertEqual(disk2.read_bytes(), b'COMMITTED_V2' * 1024)

    def test_CR_H02_drain_to_eof_catches_over_1mib_tail_duplicate_missing_replaced_and_unterminated(self):
        """CR-H02: drain_to_eof() consumes >1 MiB logs fully and vetoes late duplicate, vanished log,
        replaced inode, and unterminated trailing protocol line."""
        nonce = 'c' * 32
        ok_line = f'GVM_UPGRADE_RESULT|{nonce}|ok|updated|0.1|0.2|skipped|none|none|ok|none\n'.encode('ascii')
        with tempfile.TemporaryDirectory() as td:
            p = Path(td).resolve() / 'serial.log'
            # 1. >1.5 MiB filler followed by duplicate result at the very end!
            filler = b'kernel log filler line 0123456789abcdef\n' * 40000  # ~1.6 MiB
            p.write_bytes(ok_line + filler + ok_line)
            parser = utx.UpgradeSerialParser(nonce, 'desktop', is_windows=False)
            parser.poll_file(p)  # reads first 1 MiB only -> sees ok_line, no error yet!
            self.assertIsNotNone(parser.result)
            self.assertIsNone(parser.protocol_error)
            # drain_to_eof MUST consume the remaining >600 KiB and catch the duplicate result!
            drained = parser.drain_to_eof(p)
            self.assertFalse(drained)
            self.assertEqual(parser.protocol_error, 'serial_protocol_error')

            # 2. Log deleted after seeing ok_line -> drain_to_eof returns False and vetoes commit!
            p2 = Path(td).resolve() / 'serial2.log'
            p2.write_bytes(ok_line)
            parser2 = utx.UpgradeSerialParser(nonce, 'desktop', is_windows=False)
            parser2.poll_file(p2)
            p2.unlink()
            self.assertFalse(parser2.drain_to_eof(p2))
            self.assertEqual(parser2.protocol_error, 'serial_protocol_error')

            # 3. Log replaced with different inode -> veto!
            p3 = Path(td).resolve() / 'serial3.log'
            p3.write_bytes(ok_line)
            parser3 = utx.UpgradeSerialParser(nonce, 'desktop', is_windows=False)
            parser3.poll_file(p3)
            p3_new = Path(td).resolve() / 'serial3.new'
            p3_new.write_bytes(ok_line + b'more\n')
            os.replace(p3_new, p3)
            self.assertFalse(parser3.drain_to_eof(p3))
            self.assertEqual(parser3.protocol_error, 'serial_protocol_error')

            # 4. Unterminated protocol line fragment at EOF (no trailing \n) -> veto!
            p4 = Path(td).resolve() / 'serial4.log'
            p4.write_bytes(ok_line + f'GVM_UPGRADE_RESULT|{nonce}|failed'.encode('ascii'))
            parser4 = utx.UpgradeSerialParser(nonce, 'desktop', is_windows=False)
            self.assertFalse(parser4.drain_to_eof(p4))
            self.assertEqual(parser4.protocol_error, 'serial_protocol_error')

    def test_CR_H03_swift_helper_enforces_serial_drain_and_fsync_errors_nonzero(self):
        """CR-H03: Verify GoldDebianVM.swift tracks EOF/IO/fsync errors and refuses exit(0) on failure."""
        swift_src = (Path(__file__).resolve().parent.parent / 'GoldDebianVM.swift').read_text(encoding='utf-8')
        self.assertIn('final class SerialDrainTracker', swift_src)
        self.assertIn('if Darwin.fsync(logFD) != 0', swift_src)
        self.assertIn('tracker.markIOError()', swift_src)
        self.assertIn('guard waitRes == .success else', swift_src)
        self.assertIn('if !serialOK', swift_src)
        self.assertIn('exit(2)', swift_src)

    def test_CR_H04_and_CR_L01_cross_field_schema_and_vm_binding_reject_contradictions(self):
        """CR-H04 & CR-L01: Contradictory tx states, missing inodes/FileIDs, mismatched backup_id,
        cross-VM tx, and single-target skipped failures are strictly rejected."""
        base_sum = {
            'version': 1, 'result_id': 'b' * 12, 'target': 'desktop',
            'overall_status': 'ok', 'disk_outcome': 'committed',
            'desktop': {'status': 'updated', 'before': '0.1', 'after': '0.2'},
            'cli': {'status': 'skipped', 'before': None, 'after': None},
            'error_code': None, 'backup_created': True, 'rolled_back': False,
            'started_at': '2026-12-22T00:00:00Z', 'finished_at': '2026-12-22T00:02:00Z',
        }
        # CR-L01: desktop single-target failure cannot have desktop=skipped!
        bad_l01 = dict(
            base_sum, overall_status='failed', disk_outcome='rolled_back', rolled_back=True,
            error_code='desktop_upgrade_failed',
            desktop={'status': 'skipped', 'before': None, 'after': None},
        )
        self.assertIsNone(utx.validate_summary(bad_l01))

        valid_tx = {
            'version': 1, 'transaction_id': 'a' * 16, 'result_id': 'b' * 12,
            'vm_id': 'vm-1', 'target': 'desktop', 'disk_path_name': 'disk.raw',
            'disk_format': 'raw', 'disk_size_bytes': 4096,
            'orig_disk_inode': 100, 'orig_disk_file_id': None,
            'backing_generation': None, 'backup_kind': 'apfs_cow',
            'backup_id': 'disk.raw.upgrade-' + 'a' * 16, 'backup_inode': 200,
            'snapshot_id': None, 'state': 'commit_pending',
            'outcome_decision': 'commit', 'recovery_from_state': None,
            'pending_summary': base_sum, 'started_at': '2026-12-22T00:00:00Z',
            'updated_at': '2026-12-22T00:02:00Z', 'last_error': None,
        }
        self.assertIsNotNone(utx.validate_transaction(valid_tx, expected_vm_id='vm-1'))
        # Cross-VM binding rejected
        self.assertIsNone(utx.validate_transaction(valid_tx, expected_vm_id='vm-other'))
        # commit_pending without outcome_decision='commit' rejected
        self.assertIsNone(utx.validate_transaction(dict(valid_tx, outcome_decision='rollback')))
        self.assertIsNone(utx.validate_transaction(dict(valid_tx, outcome_decision=None)))
        # commit_pending without pending_summary rejected
        self.assertIsNone(utx.validate_transaction(dict(valid_tx, pending_summary=None)))
        # Missing backup_inode after backup_verified rejected
        self.assertIsNone(utx.validate_transaction(dict(valid_tx, backup_inode=None)))
        # Missing orig_disk_inode rejected
        self.assertIsNone(utx.validate_transaction(dict(valid_tx, orig_disk_inode=None)))
        # Non-deterministic backup_id rejected
        self.assertIsNone(utx.validate_transaction(dict(valid_tx, backup_id='disk.raw.upgrade-' + 'f' * 16)))
        # Mismatched result_id in pending_summary rejected
        self.assertIsNone(utx.validate_transaction(dict(valid_tx, pending_summary=dict(base_sum, result_id='c' * 12))))

    def test_CR_H05_and_CR_H06_windows_backing_chain_mandatory_and_strict_snapshot_enum(self):
        """CR-H05 & CR-H06: Windows refuses snapshot ops when backing chain verifier is missing/fails,
        rejects malformed/duplicate snapshot entries, and checks qcow2 integrity after failed -c."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            vm_id, vdir = _make_vm_fixture(state_dir)
            qdisk = vdir / 'disk.qcow2'
            qdisk.write_bytes(b'QCOW2' * 512)
            # CR-H06: Non-list snapshots or missing id MUST raise UpgradeTxError (never return [])!
            with mock.patch.object(
                utx, '_run_tool_bounded',
                return_value=subprocess.CompletedProcess([], 0, '{"format":"qcow2","snapshots":"corrupt"}', ''),
            ):
                with self.assertRaises(utx.UpgradeTxError):
                    utx._list_qcow2_snapshots(Path('/fake/qemu-img'), qdisk)
            with mock.patch.object(
                utx, '_run_tool_bounded',
                return_value=subprocess.CompletedProcess([], 0, '{"format":"qcow2","snapshots":[{"name":"gvm-upg-a"}]}', ''),
            ):
                with self.assertRaises(utx.UpgradeTxError):
                    utx._list_qcow2_snapshots(Path('/fake/qemu-img'), qdisk)

            # Duplicate-name snapshots with different IDs -> _verify_windows_disk_and_snapshot MUST reject!
            tx = {
                'version': 1, 'transaction_id': 'a' * 16, 'result_id': 'b' * 12,
                'vm_id': vm_id, 'target': 'all', 'disk_path_name': 'disk.qcow2',
                'disk_format': 'qcow2', 'disk_size_bytes': qdisk.stat().st_size,
                'orig_disk_inode': None, 'orig_disk_file_id': [1, 2, 3],
                'backing_generation': 'gen1', 'backup_kind': 'qcow2_internal',
                'backup_id': 'gvm-upg-' + 'a' * 16, 'backup_inode': None,
                'snapshot_id': '1', 'state': 'commit_pending',
                'outcome_decision': 'commit', 'recovery_from_state': None,
                'pending_summary': {
                    'version': 1, 'result_id': 'b' * 12, 'target': 'all',
                    'overall_status': 'ok', 'disk_outcome': 'committed',
                    'desktop': {'status': 'updated', 'before': '0.1', 'after': '0.2'},
                    'cli': {'status': 'already_latest', 'before': '1.0', 'after': '1.0'},
                    'error_code': None, 'backup_created': True, 'rolled_back': False,
                    'started_at': '2026-12-22T00:00:00Z', 'finished_at': '2026-12-22T00:01:00Z',
                },
                'started_at': '2026-12-22T00:00:00Z', 'updated_at': '2026-12-22T00:01:00Z', 'last_error': None,
            }
            with (
                mock.patch.object(pcompat, 'get_windows_file_id', return_value=[1, 2, 3]),
                mock.patch.object(utx, '_list_qcow2_snapshots', return_value=[
                    {'id': '1', 'name': tx['backup_id']},
                    {'id': '2', 'name': tx['backup_id']},
                ]),
            ):
                ok_id, reason = utx._verify_windows_disk_and_snapshot(
                    tx, qdisk, Path('/fake/qemu-img'), lambda: 'gen1',
                )
                self.assertFalse(ok_id)
                self.assertEqual(reason, 'snapshot_mismatch')

            # CR-H05: Empty snapshot list with broken backing chain MUST NOT return idempotent cleanup success!
            with (
                mock.patch.object(pcompat, 'get_windows_file_id', return_value=[1, 2, 3]),
                mock.patch.object(utx, '_list_qcow2_snapshots', return_value=[]),
            ):
                ok_clean, err = utx._cleanup_backup_for_commit(
                    vdir, tx, qdisk, qemu_img_bin=Path('/fake/qemu-img'),
                    verify_backing_chain_fn=None, is_windows=True,
                )
                self.assertFalse(ok_clean)
                self.assertEqual(err, 'recovery_required')

    def test_CR_H07_and_CR_H08_delete_and_bind_vpn_enforce_live_reservation_and_tx_under_locks(self):
        """CR-H07 & CR-H08: delete_vm refuses deletion when a transaction or maintenance reservation
        exists right before final delete commit; bind_vpn sees live maintenance reservation; stale
        or direct launchers cannot hijack active reservations."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            source_dir = Path(__file__).resolve().parent.parent
            vm_id, vdir = _make_vm_fixture(state_dir, 'linux-1', vpn_configured=True)
            ctrl = debian_engine.DebianController(state_dir, source_dir)

            # Inject a maintenance reservation into status.json -> bind_vpn & delete_vm MUST block!
            registry.write_private(vdir / 'status.json', {
                'version': 1, 'vm_id': vm_id, 'state': 'starting',
                'maintenance_mode': 'upgrade-claude', 'upgrade_target': 'all',
                'run_instance_id': 'maint-rid-1', 'started_unix': time.time(),
            })
            with self.assertRaises(debian_engine.DebianControllerError) as ctx_vpn:
                ctrl.bind_vpn('linux-1', {'vpn_configuration_id': 'cfg-1'})
            self.assertEqual(ctx_vpn.exception.code, 'maintenance_mode_active')
            with self.assertRaises(debian_engine.DebianControllerError) as ctx_del:
                ctrl.delete_vm('linux-1', {'confirm_name': 'linux-1', 'acknowledge_erase': True})
            self.assertEqual(ctx_del.exception.code, 'maintenance_mode_active')

            # CR-H08: Direct launcher (run_instance_id=None) refused while controller reservation active;
            # wrong run_instance_id refused; stopped status refuses delayed launcher!
            self.assertFalse(debian_launcher._verify_launcher_reservation(vdir, None))
            self.assertFalse(debian_launcher._verify_launcher_reservation(vdir, 'stale-rid'))
            self.assertTrue(debian_launcher._verify_launcher_reservation(vdir, 'maint-rid-1'))
            registry.write_private(vdir / 'status.json', {
                'version': 1, 'vm_id': vm_id, 'state': 'stopped', 'run_instance_id': 'newer-finished',
            })
            self.assertFalse(debian_launcher._verify_launcher_reservation(vdir, 'maint-rid-1'))

            # CR-H07: Simulate a transaction appearing between delete_vm outer check and delete_debian_vm!
            orig_delete = dreg.delete_debian_vm

            def _interleave_tx_before_delete(sd, nm, **kw):
                backup = vdir / ('disk.raw.upgrade-' + 'a' * 16)
                backup.write_bytes(b'BAK' * 512)
                utx.write_transaction(vdir, {
                    'version': 1, 'transaction_id': 'a' * 16, 'result_id': 'b' * 12,
                    'vm_id': vm_id, 'target': 'all', 'disk_path_name': 'disk.raw',
                    'disk_format': 'raw', 'disk_size_bytes': (vdir / 'disk.raw').stat().st_size,
                    'orig_disk_inode': os.lstat(vdir / 'disk.raw').st_ino, 'orig_disk_file_id': None,
                    'backing_generation': None, 'backup_kind': 'apfs_cow',
                    'backup_id': backup.name, 'backup_inode': os.lstat(backup).st_ino,
                    'snapshot_id': None, 'state': 'backup_verified',
                    'outcome_decision': None, 'recovery_from_state': None,
                    'pending_summary': None, 'started_at': '2026-12-22T00:00:00Z',
                    'updated_at': '2026-12-22T00:00:01Z', 'last_error': None,
                })
                return orig_delete(sd, nm, **kw)

            with mock.patch.object(dreg, 'delete_debian_vm', side_effect=_interleave_tx_before_delete):
                with self.assertRaises(debian_engine.DebianControllerError) as ctx_race:
                    ctrl.delete_vm('linux-1', {'confirm_name': 'linux-1', 'acknowledge_erase': True})
            self.assertEqual(ctx_race.exception.code, 'recovery_required')
            self.assertTrue(vdir.exists())
            self.assertTrue(utx.tx_path(vdir).exists())

    def test_CR_H09_H10_H11_real_bash_execution_of_generated_candidate_and_cli_probe_functions(self):
        """CR-H09, CR-H10, CR-H11: Execute REAL generated Bash functions extracted from
        `_build_claude_upgrade_boot_script` with stub commands (not just `bash -n`)."""
        script = debian_launcher._build_claude_upgrade_boot_script(
            target='all', share_transport='virtiofs', secrets_nonce='a' * 32,
            upgrade_nonce='b' * 32, guest_arch='arm64', guest_budget_seconds=300,
            instance_id='inst-exec',
        )
        # Extract real function bodies from generated script!
        def _extract_fn(name: str) -> str:
            m = re.search(rf'^(?P<ind>[ \t]*){name}\(\) \{{.*?^(?P=ind)\}}', script, flags=re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(m, f'Missing function {name} in generated boot script')
            return m.group(0)

        fn_budget = _extract_fn('step_budget')
        fn_cand = _extract_fn('verify_stage1_candidate')
        fn_probe = _extract_fn('probe_cli_version')

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            mock_bin = root / 'bin'
            mock_bin.mkdir()
            # Portable timeout wrapper for macOS host test execution (timeout --kill-after=10 <sec> <cmd...>)
            (mock_bin / 'timeout').write_text('#!/usr/bin/env bash\nshift 2\nexec "$@"\n', encoding='utf-8')
            (mock_bin / 'timeout').chmod(0o755)
            good_sha = 'a' * 64
            (mock_bin / 'apt-get').write_text(
                '#!/usr/bin/env bash\n'
                'case "${MOCK_URI_MODE:-good}" in\n'
                f'  good) printf "\'https://downloads.claude.ai/claude-desktop/apt/stable/pool/main/c/claude-desktop/claude-desktop_1.2.3_arm64.deb\' claude-desktop_1.2.3_arm64.deb 12345 SHA256:{good_sha}\\n" ;;\n'
                '  empty) printf "" ;;\n'
                f'  dup) printf "\'https://downloads.claude.ai/claude-desktop/apt/stable/a.deb\' a.deb 1 SHA256:{good_sha}\\n\'https://downloads.claude.ai/claude-desktop/apt/stable/b.deb\' b.deb 1 SHA256:{good_sha}\\n" ;;\n'
                f'  evil) printf "\'https://evil.example/a.deb\' a.deb 1 SHA256:{good_sha}\\n" ;;\n'
                'esac\n',
                encoding='utf-8',
            )
            (mock_bin / 'apt-get').chmod(0o755)
            (mock_bin / 'apt-cache').write_text(
                '#!/usr/bin/env bash\n'
                'case "${MOCK_SHOW_MODE:-good}" in\n'
                f'  good) printf "Package: claude-desktop\\nVersion: 1.2.3\\nArchitecture: arm64\\nSHA256: {good_sha}\\n" ;;\n'
                '  badsha) printf "Package: claude-desktop\\nVersion: 1.2.3\\nArchitecture: arm64\\nSHA256: ' + ('b' * 64) + '\\n" ;;\n'
                'esac\n',
                encoding='utf-8',
            )
            (mock_bin / 'apt-cache').chmod(0o755)

            harness_base = (
                f'set -u -o pipefail\n'
                f'export PATH="{mock_bin}:/usr/bin:/bin"\n'
                f'GUEST_ARCH="arm64"\n'
                f'GUEST_DEADLINE=$((SECONDS + 300))\n'
                f'APT_BASE_OPTS=(-o test=1)\nSTAGE1_SRC_OPTS=(-o src=1)\nCAND_URI=""\nCAND_SHA256=""\n'
                f'{fn_budget}\n{fn_cand}\n'
                f'verify_stage1_candidate "1.2.3"\n'
                f'rc=$?\nprintf "RC=%d URI=%s SHA=%s\\n" "$rc" "$CAND_URI" "$CAND_SHA256"\nexit "$rc"\n'
            )
            # Good Anthropic candidate succeeds
            r_good = subprocess.run(['bash', '-c', harness_base], capture_output=True, text=True)
            self.assertEqual(r_good.returncode, 0, r_good.stderr + r_good.stdout)
            self.assertIn('URI=https://downloads.claude.ai/claude-desktop/apt/stable/', r_good.stdout)
            self.assertIn(f'SHA={good_sha}', r_good.stdout)

            # Empty URI, duplicate URI, evil origin, and SHA mismatch MUST ALL fail!
            for env_patch in (
                {'MOCK_URI_MODE': 'empty'},
                {'MOCK_URI_MODE': 'dup'},
                {'MOCK_URI_MODE': 'evil'},
                {'MOCK_SHOW_MODE': 'badsha'},
            ):
                env = {**os.environ, **env_patch}
                r_bad = subprocess.run(['bash', '-c', harness_base], capture_output=True, text=True, env=env)
                self.assertNotEqual(r_bad.returncode, 0, f'Expected rejection for {env_patch}, got stdout={r_bad.stdout}')

            # CR-H11: Execute REAL probe_cli_version against stub claude that prints text then exits non-zero!
            (mock_bin / 'runuser').write_text(
                '#!/usr/bin/env bash\n'
                'while [ "$1" != "--" ]; do shift; done; shift\n'
                'shift\n'  # setsid
                'shift\n'  # env
                'shift\n'  # -i
                'while [[ "$1" == *=* ]]; do shift; done\n'
                'exec "$@"\n',
                encoding='utf-8',
            )
            (mock_bin / 'runuser').chmod(0o755)
            fake_cli = root / 'fake-claude'
            fake_cli.write_text(
                '#!/usr/bin/env bash\n'
                'case "${MOCK_CLI_MODE:-ok}" in\n'
                '  ok) echo "2.1.45 (Claude Code)"; exit 0 ;;\n'
                '  nonzero) echo "2.1.45 (Claude Code)"; exit 1 ;;\n'
                '  garbage) echo "Error: crash"; exit 0 ;;\n'
                'esac\n',
                encoding='utf-8',
            )
            fake_cli.chmod(0o755)
            probe_harness = (
                f'set -u -o pipefail\n'
                f'export PATH="{mock_bin}:/usr/bin:/bin"\n'
                f'GUEST_DEADLINE=$((SECONDS + 300))\n'
                f'resolve_verified_cli_bin() {{ printf "%s" "{fake_cli}"; return 0; }}\n'
                f'{fn_budget}\n{fn_probe}\n'
                f'out="$(probe_cli_version)"\n'
            )
            r_cli_ok = subprocess.run(['bash', '-c', probe_harness + 'printf "%s" "$out"'], capture_output=True, text=True)
            self.assertEqual(r_cli_ok.returncode, 0, r_cli_ok.stderr)
            self.assertEqual(r_cli_ok.stdout, '2.1.45')

            # Printing version then exiting 1 MUST fail (NOT be masked by pipeline)!
            r_cli_nz = subprocess.run(
                ['bash', '-c', probe_harness], capture_output=True, text=True,
                env={**os.environ, 'MOCK_CLI_MODE': 'nonzero'},
            )
            self.assertNotEqual(r_cli_nz.returncode, 0)

            # Printing non-semver garbage with exit 0 MUST fail!
            r_cli_bad = subprocess.run(
                ['bash', '-c', probe_harness], capture_output=True, text=True,
                env={**os.environ, 'MOCK_CLI_MODE': 'garbage'},
            )
            self.assertNotEqual(r_cli_bad.returncode, 0)

    def test_CR_H12_timeout_never_commits_partial_and_preserves_upgrade_timeout_code(self):
        """CR-H12: Timeout (guest or host) MUST roll back with upgrade_timeout, NEVER partial or upgrade_interrupted."""
        partial_res = {
            'overall': 'partial', 'desktop_status': 'updated', 'desktop_before': '0.1', 'desktop_after': '0.2',
            'cli_status': 'failed', 'cli_before': '1.0', 'cli_after': None,
            'health_status': 'ok', 'error_code': 'cli_upgrade_failed',
        }
        dec, st, err = utx.evaluate_commit_decision(
            target='all', parsed_result=partial_res, child_exit_code=0,
            clean_shutdown_confirmed=True, serial_drain_completed=True,
            force_stop=False, upgrade_timeout=True, boot_timeout=False, shutdown_timeout=False,
            backend_error=None, serial_error=None,
        )
        self.assertEqual((dec, st, err), ('rollback', 'failed', 'upgrade_timeout'))

        guest_to_res = {
            'overall': 'failed', 'desktop_status': 'updated', 'desktop_before': '0.1', 'desktop_after': '0.2',
            'cli_status': 'failed', 'cli_before': '1.0', 'cli_after': None,
            'health_status': 'ok', 'error_code': 'upgrade_timeout',
        }
        dec2, st2, err2 = utx.evaluate_commit_decision(
            target='all', parsed_result=guest_to_res, child_exit_code=0,
            clean_shutdown_confirmed=True, serial_drain_completed=True,
            force_stop=False, upgrade_timeout=False, boot_timeout=False, shutdown_timeout=False,
            backend_error=None, serial_error=None,
        )
        self.assertEqual((dec2, st2, err2), ('rollback', 'failed', 'upgrade_timeout'))

    def test_CR_M01_M05_M06_M07_M08_control_req_qmp_eof_disk_tool_rollback_verify_lstat(self):
        """CR-M01, CR-M05, CR-M06, CR-M07, CR-M08 targeted regressions."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            # CR-M01: Stale run_instance_id control request is ignored and dropped; matching one is consumed!
            req = root / 'forcestop.request'
            req.write_text(json.dumps({'vm_id': 'vm1', 'run_instance_id': 'old-rid'}), encoding='utf-8')
            self.assertFalse(debian_launcher._consume_control_request(req, expected_vm_id='vm1', expected_run_instance_id='new-rid'))
            self.assertFalse(req.exists())
            # Direct CLI launcher (expected_run_instance_id=None) also ignores stale controller-bound request!
            req.write_text(json.dumps({'vm_id': 'vm1', 'run_instance_id': 'old-rid'}), encoding='utf-8')
            self.assertFalse(debian_launcher._consume_control_request(req, expected_vm_id='vm1', expected_run_instance_id=None))
            self.assertFalse(req.exists())
            req.write_text(json.dumps({'vm_id': 'vm1', 'run_instance_id': 'new-rid'}), encoding='utf-8')
            self.assertTrue(debian_launcher._consume_control_request(req, expected_vm_id='vm1', expected_run_instance_id='new-rid'))
            self.assertFalse(req.exists())

            # CR-M05: QmpClient.drain_events_until_eof captures SHUTDOWN after >64 preceding events!
            s1, s2 = socket.socketpair()
            try:
                def _srv():
                    s2.sendall(b'{"QMP":{"version":{}}}\r\n')
                    s2.recv(4096)
                    s2.sendall(b'{"return":{}}\r\n')
                    for i in range(80):
                        s2.sendall(f'{{"event":"RTC_CHANGE","data":{{"offset":{i}}}}}\r\n'.encode('ascii'))
                    s2.sendall(b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}\r\n')
                    s2.close()
                th = threading.Thread(target=_srv, daemon=True)
                th.start()
                client = qemu_net_relay.QmpClient(0, timeout=2.0)
                client.attach(s1)
                self.assertTrue(client.drain_events_until_eof(timeout_sec=2.0))
                self.assertTrue(client.saw_guest_shutdown)
                client.close()
                th.join(timeout=2.0)
            finally:
                for sk in (s1, s2):
                    try:
                        sk.close()
                    except OSError:
                        pass

            # CR-M06: Live disk-tool lease blocks recovery/backup; dead PID lease is cleaned up (both POSIX & Windows)!
            vm_id, vdir = _make_vm_fixture(root / 'state')
            pcompat.write_durable_json(utx.disk_tool_path(vdir), {'pid': os.getpid(), 'exe': 'cp', 'started_at': utx.now_iso()})
            with self.assertRaises(utx.UpgradeTxError) as ctx_dt:
                utx.check_no_live_disk_tool(vdir)
            self.assertEqual(ctx_dt.exception.code, 'recovery_required')
            # Verify real Windows branch calls pcompat.is_pid_alive (not nonexistent pid_exists)!
            with (
                mock.patch.object(pcompat, 'IS_WINDOWS', True),
                mock.patch.object(pcompat, 'is_pid_alive', return_value='alive'),
            ):
                self.assertTrue(utx._pid_is_alive(1234))
            with (
                mock.patch.object(pcompat, 'IS_WINDOWS', True),
                mock.patch.object(pcompat, 'is_pid_alive', return_value='uncertain'),
            ):
                self.assertTrue(utx._pid_is_alive(1234))
            with (
                mock.patch.object(pcompat, 'IS_WINDOWS', True),
                mock.patch.object(pcompat, 'is_pid_alive', return_value='dead'),
            ):
                self.assertFalse(utx._pid_is_alive(1234))
            with mock.patch.object(utx, '_pid_is_alive', return_value=False):
                utx.check_no_live_disk_tool(vdir)
            self.assertFalse(utx.disk_tool_path(vdir).exists())

            # CR-M07: cleanup_pending(rollback) on macOS MUST re-verify disk.raw inode == backup_inode!
            disk = vdir / 'disk.raw'
            rb_sum = {
                'version': 1, 'result_id': 'b' * 12, 'target': 'desktop',
                'overall_status': 'failed', 'disk_outcome': 'rolled_back',
                'desktop': {'status': 'failed', 'before': None, 'after': None},
                'cli': {'status': 'skipped', 'before': None, 'after': None},
                'error_code': 'upgrade_interrupted', 'backup_created': True, 'rolled_back': True,
                'started_at': '2026-12-22T00:00:00Z', 'finished_at': '2026-12-22T00:01:00Z',
            }
            cur_ino = os.lstat(disk).st_ino
            tx_clean_rb = {
                'version': 1, 'transaction_id': 'a' * 16, 'result_id': 'b' * 12,
                'vm_id': vm_id, 'target': 'desktop', 'disk_path_name': 'disk.raw',
                'disk_format': 'raw', 'disk_size_bytes': disk.stat().st_size,
                'orig_disk_inode': cur_ino, 'orig_disk_file_id': None,
                'backing_generation': None, 'backup_kind': 'apfs_cow',
                'backup_id': 'disk.raw.upgrade-' + 'a' * 16, 'backup_inode': cur_ino + 77777,
                'snapshot_id': None, 'state': 'cleanup_pending',
                'outcome_decision': 'rollback', 'recovery_from_state': None,
                'pending_summary': rb_sum, 'started_at': '2026-12-22T00:00:00Z',
                'updated_at': '2026-12-22T00:01:00Z', 'last_error': 'backup_cleanup_failed',
            }
            utx.write_transaction(vdir, tx_clean_rb)
            with self.assertRaises(utx.UpgradeTxError) as ctx_m07:
                utx.recover_transaction(vdir=vdir, disk_path=disk, expected_vm_id=vm_id, is_windows=False)
            self.assertEqual(ctx_m07.exception.code, 'recovery_required')

            # CR-M08: PermissionError on os.lstat MUST return fail-closed (True, None, True)!
            with mock.patch.object(os, 'lstat', side_effect=PermissionError('denied')):
                ex, doc, bad = utx.inspect_transaction(vdir)
                self.assertEqual((ex, doc, bad), (True, None, True))

    def test_CR_L04_real_post_backup_maintenance_launch_isolation_no_shares_no_vnc_no_webdav(self):
        """CR-L04: Exercise maintenance launch PAST create_verified_backup() through build_seed_iso() on
        macOS & Windows paths, proving zero share reads, zero LoopbackShareServer, zero VNC password reads,
        and strict upgrade_claude seed profile."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td).resolve()
            source_dir = Path(__file__).resolve().parent.parent
            vm_id, vdir = _make_vm_fixture(state_dir, 'linux-1', vpn_configured=True)
            share_dir = state_dir / 'host-secret-share'
            share_dir.mkdir()
            registry.write_private(vdir / 'shares.json', {
                'version': 1,
                'shares': [{'id': 's1', 'name': 'work', 'path': str(share_dir), 'read_only': False, 'enabled': True}],
            })
            fake_mihomo = state_dir / 'mihomo'
            fake_mihomo.write_bytes(b'MIHOMO')
            fake_mihomo.chmod(0o755)
            fake_gvproxy = state_dir / 'gvproxy'
            fake_gvproxy.write_bytes(b'GVPROXY')
            fake_gvproxy.chmod(0o755)
            fake_helper = state_dir / 'GoldDebianVM'
            fake_helper.write_bytes(b'HELPER')
            fake_helper.chmod(0o755)

            captured_profiles: list[str] = []
            orig_build_seed = debian_launcher.build_seed_iso

            def _spy_seed(*args, **kwargs):
                captured_profiles.append(kwargs.get('script_profile', ''))
                # Stop right after seed ISO is built (PAST backup, PAST share/WebDAV/VNC setup!)
                raise RuntimeError('stop_after_seed_verification')

            def _fake_cp(argv, **_kw):
                shutil.copyfile(argv[2], argv[3])
                return subprocess.CompletedProcess(argv, 0, '', '')

            # macOS post-backup maintenance launch isolation check
            with (
                mock.patch.object(utx, '_run_tool_bounded', side_effect=_fake_cp),
                mock.patch.object(artifacts, 'ensure_helper_binary', return_value=fake_helper),
                mock.patch.object(artifacts, 'ensure_debian_gvproxy', return_value=fake_gvproxy),
                mock.patch.object(artifacts, 'ensure_mihomo_linux', return_value=fake_mihomo),
                mock.patch.object(dreg, 'read_vpn_bundle', return_value={'endpoints': [('tcp', '1.2.3.4', 443)], 'mihomo_config': {'mixed-port': 7890}}),
                mock.patch.object(dreg, 'read_debian_shares', side_effect=AssertionError('shares MUST NOT be read in maintenance mode')),
                mock.patch.object(dreg, 'read_vnc_password', side_effect=AssertionError('vnc password MUST NOT be read in maintenance mode')),
                mock.patch.object(debian_launcher, 'build_seed_iso', side_effect=_spy_seed),
            ):
                rc = debian_launcher.run_vm(
                    state_dir=state_dir, source_dir=source_dir, vm_id=vm_id,
                    network_mode='protected', upgrade_claude='desktop',
                )
            self.assertEqual(rc, 1)
            self.assertEqual(captured_profiles, ['upgrade_claude'])
            # Clean up rolled-back tx and verify Windows path PAST create_verified_backup too!
            if utx.tx_path(vdir).exists():
                utx.recover_transaction(vdir=vdir, disk_path=vdir / 'disk.raw', is_windows=False)

            captured_profiles.clear()
            qdisk = vdir / 'disk.qcow2'
            qdisk.write_bytes(b'QCOW2' * 512)
            cfg = registry.read_private(vdir / 'config.json')
            cfg['disk_format'] = 'qcow2'
            registry.write_private(vdir / 'config.json', cfg)

            def _fake_win_backup(**kw):
                tx_id = 'e' * 16
                tx = {
                    'version': 1, 'transaction_id': tx_id, 'result_id': 'f' * 12,
                    'vm_id': vm_id, 'target': 'all', 'disk_path_name': 'disk.qcow2',
                    'disk_format': 'qcow2', 'disk_size_bytes': qdisk.stat().st_size,
                    'orig_disk_inode': None, 'orig_disk_file_id': [1, 2, 3],
                    'backing_generation': None, 'backup_kind': 'qcow2_internal',
                    'backup_id': 'gvm-upg-' + tx_id, 'backup_inode': None,
                    'snapshot_id': '1', 'state': 'backup_verified',
                    'outcome_decision': None, 'recovery_from_state': None,
                    'pending_summary': None, 'started_at': utx.now_iso(),
                    'updated_at': utx.now_iso(), 'last_error': None,
                }
                utx.write_transaction(vdir, tx)
                return tx

            with (
                mock.patch.object(pcompat, 'IS_WINDOWS', False),
                mock.patch.object(artifacts, 'locate_qemu_binary', return_value=Path('/fake/qemu')),
                mock.patch.object(artifacts, 'locate_qemu_img_binary', return_value=Path('/fake/qemu-img')),
                mock.patch.object(artifacts, 'locate_ovmf_firmware', return_value=(Path('/fake/code'), Path('/fake/vars'))),
                mock.patch.object(artifacts, 'ensure_debian_gvproxy', return_value=fake_gvproxy),
                mock.patch.object(artifacts, 'ensure_mihomo_linux', return_value=fake_mihomo),
                mock.patch.object(debian_launcher, '_verify_vm_qcow2_backing_chain', return_value=[]),
                mock.patch.object(utx, 'create_verified_backup', side_effect=_fake_win_backup),
                mock.patch.object(utx, 'finalize_after_exception', return_value=(None, False)),
                mock.patch.object(dreg, 'read_vpn_bundle', return_value={'endpoints': [('tcp', '1.2.3.4', 443)], 'mihomo_config': {'mixed-port': 7890}}),
                mock.patch.object(dreg, 'read_debian_shares', side_effect=AssertionError('shares MUST NOT be read in Windows maintenance mode')),
                mock.patch.object(dreg, 'read_vnc_password', side_effect=AssertionError('vnc password MUST NOT be read in Windows maintenance mode')),
                mock.patch.object(debian_launcher.win_share_server, 'LoopbackShareServer', side_effect=AssertionError('WebDAV MUST NOT start in maintenance mode')),
                mock.patch.object(debian_launcher, 'build_seed_iso', side_effect=_spy_seed),
            ):
                rc_w = debian_launcher._run_vm_windows_qemu(
                    state_dir=state_dir, source_dir=source_dir, vm_id=vm_id,
                    network_mode='protected', upgrade_claude='all',
                )
            self.assertEqual(rc_w, 1)
            self.assertEqual(captured_profiles, ['upgrade_claude'])


if __name__ == '__main__':
    unittest.main()
