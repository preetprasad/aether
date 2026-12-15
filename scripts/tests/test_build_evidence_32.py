"""Real Git operations (not fake Rust builds) test release reproducibility."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build_evidence import inspect_lockfiles, LOCK_PATHS
import release_gate
import environment_doctor


def git(root, *argv):
    subprocess.run(['git', *argv], cwd=root, check=True, capture_output=True)


class LockfileEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        for name in LOCK_PATHS:
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b'# locked test fixture\n')

    def tearDown(self):
        self.dir.cleanup()

    def test_downloaded_zip_is_not_a_committed_release(self):
        status = inspect_lockfiles(self.root)
        self.assertTrue(status['both_present'])
        self.assertFalse(status['both_committed_unchanged'])

    def test_lockfiles_staged_but_uncommitted_do_not_count(self):
        git(self.root, 'init', '-q')
        git(self.root, 'add', *LOCK_PATHS)
        status = inspect_lockfiles(self.root)
        self.assertFalse(status['both_committed_unchanged'])

    def test_only_identical_committed_files_count(self):
        git(self.root, 'init', '-q')
        git(self.root, '-c', 'user.name=Aether Test', '-c', 'user.email=test@example.invalid',
            'commit', '-q', '--allow-empty', '-m', 'init')
        git(self.root, 'add', *LOCK_PATHS)
        git(self.root, '-c', 'user.name=Aether Test', '-c', 'user.email=test@example.invalid',
            'commit', '-q', '-m', 'commit lockfiles')
        self.assertTrue(inspect_lockfiles(self.root)['both_committed_unchanged'])
        (self.root / LOCK_PATHS[0]).write_text('modified without commit')
        status = inspect_lockfiles(self.root)
        self.assertFalse(status['both_committed_unchanged'])
        self.assertIn('differs_from_head', status['reason'])

    def test_missing_one_lockfile_blocks(self):
        (self.root / LOCK_PATHS[1]).unlink()
        status = inspect_lockfiles(self.root)
        self.assertEqual('lockfiles_missing', status['reason'])


class GateEvidenceTests(unittest.TestCase):
    def test_native_gate_does_not_claim_build_success_when_toolchain_missing(self):
        with mock.patch.object(environment_doctor, 'diagnose', return_value={
            'native_build_possible_here': False, 'blockers': ['cargo_missing']
        }), mock.patch.object(release_gate, 'command_status', return_value={
            'name': 'mocked-source', 'status': 'passed'
        }):
            report, rc = release_gate.gate(native=True, smoke=True, validation_only=True)
        self.assertEqual(2, rc)
        self.assertFalse(report['rust_compilation_verified'])
        self.assertFalse(report['release_ready'])

    def test_validation_only_never_makes_uncommitted_snapshot_release_ready(self):
        fake = {'native_build_possible_here': True, 'blockers': []}
        uncommitted = {'files': {name: True for name in LOCK_PATHS},
                       'both_present': True, 'both_committed_unchanged': False,
                       'reason': 'not_repository_root'}
        with mock.patch.object(environment_doctor, 'diagnose', return_value=fake), \
             mock.patch.object(release_gate, 'command_status', return_value={
                 'name': 'mocked', 'status': 'passed'
             }), mock.patch.object(release_gate.shutil, 'which', return_value='/mocked/tool'), \
             mock.patch.object(release_gate, 'inspect_lockfiles', return_value=uncommitted):
            report, rc = release_gate.gate(native=True, smoke=True, validation_only=True)
        self.assertEqual(0, rc)  # CI validation can be reported as passing
        self.assertFalse(report['release_ready'])
        self.assertTrue(report['rust_compilation_verified'])  # mocked: NOT actual build
        self.assertTrue(report['real_p2p_delivery_verified'])  # mocked: NOT actual delivery
        self.assertFalse(report['reproducible_lockfile_present'])
        self.assertIn('workspace_and_desktop_lockfiles_not_committed_in_HEAD',
                      report['release_blockers'])

    def test_fail_closed_without_validation_only(self):
        fake = {'native_build_possible_here': True, 'blockers': []}
        with mock.patch.object(environment_doctor, 'diagnose', return_value=fake), \
             mock.patch.object(release_gate, 'command_status', return_value={
                 'name': 'mocked', 'status': 'passed'
             }), mock.patch.object(release_gate.shutil, 'which', return_value='/mocked/tool'):
            report, rc = release_gate.gate(native=True, smoke=False)
        self.assertEqual(2, rc)
        self.assertFalse(report['release_ready'])

    def test_missing_cargo_audit_fails_closed_before_any_native_stage(self):
        fake = {'native_build_possible_here': True, 'blockers': []}
        ran = []

        def record(name, *args, **kwargs):
            ran.append(name)
            return {'name': name, 'status': 'passed'}

        def which(tool):
            return None if tool == 'cargo-audit' else '/mocked/' + tool

        with mock.patch.object(environment_doctor, 'diagnose', return_value=fake), \
             mock.patch.object(release_gate, 'command_status', side_effect=record), \
             mock.patch.object(release_gate.shutil, 'which', side_effect=which):
            report, rc = release_gate.gate(native=True, smoke=True, validation_only=True)
        self.assertEqual(1, rc)
        self.assertEqual('failed', report['native_status'])
        self.assertFalse(report['rust_compilation_verified'])
        self.assertFalse(report['release_ready'])
        audit = [s for s in report['stages'] if s['name'] == 'supply_chain_audit']
        self.assertEqual('cargo_audit_missing', audit[0]['reason'])
        self.assertNotIn('rust_compile', ran)

    def test_failed_supply_chain_audit_stops_the_gate(self):
        fake = {'native_build_possible_here': True, 'blockers': []}

        def status(name, *args, **kwargs):
            return {'name': name, 'status': 'failed' if name == 'supply_chain_audit' else 'passed'}

        with mock.patch.object(environment_doctor, 'diagnose', return_value=fake), \
             mock.patch.object(release_gate, 'command_status', side_effect=status), \
             mock.patch.object(release_gate.shutil, 'which', return_value='/mocked/tool'):
            report, rc = release_gate.gate(native=True, smoke=True, validation_only=True)
        self.assertEqual(1, rc)
        self.assertEqual('failed', report['native_status'])
        self.assertFalse(report['rust_compilation_verified'])

    def test_failed_process_writes_local_log(self):
        with tempfile.TemporaryDirectory() as d:
            result = release_gate.command_status('test_failure',
                [sys.executable, '-c', 'import sys; print("compile fixture failed"); sys.exit(17)'],
                timeout_seconds=5, log_dir=Path(d))
            self.assertEqual('failed', result['status'])
            self.assertEqual(17, result['exit_code'])
            self.assertIn('compile fixture failed', (Path(d) / 'test_failure.log').read_text())


if __name__ == '__main__':
    unittest.main()
