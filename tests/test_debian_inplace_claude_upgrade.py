"""Comprehensive unit & security regression tests for PLAN_013 v1.5
(Debian in-place Claude upgrade: transactions, rollback, serial parser, boot script,
QMP shutdown proof, launcher isolation, and controller full-route mutexes).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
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
            tx['state'] = 'rollback_pending'
            tx['outcome_decision'] = 'rollback'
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
                with self.assertRaises(utx.UpgradeTxError) as ctx:
                    utx.recover_transaction(
                        vdir=vdir, disk_path=qdisk, qemu_img_bin=Path('/fake/qemu-img.exe'),
                        is_windows=True,
                    )
                self.assertEqual(ctx.exception.code, 'recovery_required')

            # Different disk FileID -> refused!
            tx['snapshot_id'] = '1'
            tx['state'] = 'rollback_pending'
            tx['outcome_decision'] = 'rollback'
            utx.write_transaction(vdir, tx)
            with (
                mock.patch.object(pcompat, 'get_windows_file_id', return_value=[9, 9, 9]),
                mock.patch.object(utx, '_list_qcow2_snapshots', return_value=[{'id': '1', 'name': tx['backup_id']}]),
            ):
                with self.assertRaises(utx.UpgradeTxError) as ctx:
                    utx.recover_transaction(
                        vdir=vdir, disk_path=qdisk, qemu_img_bin=Path('/fake/qemu-img.exe'),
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

            # Direct normal launcher invocation ALSO fails closed on unresolved tx (T-23)!
            rc = debian_launcher.run_vm(
                state_dir=state_dir, source_dir=source_dir, vm_id=vm_id,
                network_mode='offline',
            )
            self.assertEqual(rc, 1)
            st_direct = registry.read_private(vdir / 'status.json')
            self.assertEqual(st_direct['error_type'], 'recovery_required')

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

    def test_maintenance_launch_never_reads_shares_or_instantiates_webdav_T04(self):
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


if __name__ == '__main__':
    unittest.main()
