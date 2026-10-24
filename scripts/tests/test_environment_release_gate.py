"""Regression tests for fail-closed MVP 3.1 release verification.

These tests do not compile Rust or pretend to: they only exercise the Python
control plane, including behaviour when the build tools are unavailable.
"""
import json
import pathlib
import sys
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import environment_doctor  # noqa: E402
import release_gate  # noqa: E402


class EnvironmentDoctorTests(unittest.TestCase):
    def test_source_manifest_version(self):
        result = environment_doctor.diagnose()
        self.assertEqual('3.1.0', result['version'])
        self.assertEqual('aether.environment.v1', result['schema'])
        self.assertNotIn('dns', result)  # opt-in only

    def test_missing_cargo_and_rustc_cannot_claim_buildability(self):
        with mock.patch.object(environment_doctor.shutil, 'which', return_value=None):
            result = environment_doctor.diagnose()
        self.assertFalse(result['native_build_possible_here'])
        self.assertIn('cargo_missing', result['blockers'])
        self.assertIn('rustc_missing', result['blockers'])

    def test_no_secret_or_profile_fields_in_report(self):
        report = json.dumps(environment_doctor.diagnose())
        for token in ('identity.vault', 'private_key', 'plaintext', 'passphrase_value'):
            self.assertNotIn(token, report)


class ReleaseGateTests(unittest.TestCase):
    def test_native_gate_missing_toolchain_exits_blocked_not_passed(self):
        fake_report = {'native_build_possible_here': False,
                       'blockers': ['cargo_missing', 'rustc_missing']}
        with mock.patch.object(environment_doctor, 'diagnose', return_value=fake_report), \
             mock.patch.object(release_gate, 'command_status', return_value={'name': 'dummy', 'status': 'passed'}):
            result, rc = release_gate.gate(native=True, smoke=True)
        self.assertEqual(2, rc)
        self.assertFalse(result['release_ready'])
        self.assertFalse(result['rust_compilation_verified'])
        self.assertFalse(result['real_p2p_delivery_verified'])
        self.assertEqual('blocked_missing_cargo_or_rustc', result['native_status'])
        self.assertEqual(['cargo_missing', 'rustc_missing'], result['release_blockers'])

    def test_source_only_does_not_claim_native_verification(self):
        with mock.patch.object(release_gate, 'command_status', return_value={'name': 'dummy', 'status': 'passed'}):
            result, rc = release_gate.gate(native=False, smoke=False)
        self.assertEqual(0, rc)
        self.assertFalse(result['release_ready'])
        self.assertEqual('not_run_source_only', result['native_status'])
        self.assertFalse(result['rust_compilation_verified'])


if __name__ == '__main__':
    unittest.main()
