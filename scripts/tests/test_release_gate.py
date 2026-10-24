"""Source-only tests of gate status reporting; do not stand in for Cargo."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release_gate import command_status


class GateTests(unittest.TestCase):
    def test_success_reports_passed(self):
        row = command_status('fixture_success', [sys.executable, '-c', 'raise SystemExit(0)'], 10)
        self.assertEqual(row['status'], 'passed')
        self.assertEqual(row['exit_code'], 0)

    def test_failure_is_not_reported_as_success(self):
        row = command_status('fixture_error', [sys.executable, '-c', 'raise SystemExit(13)'], 10)
        self.assertEqual(row['status'], 'failed')
        self.assertEqual(row['exit_code'], 13)

    def test_missing_executable_reports_failure(self):
        row = command_status('fixture_missing', ['/aether-no-such-executable'], 10)
        self.assertEqual(row['status'], 'failed')
        self.assertEqual(row['reason'], 'executable_unavailable')


if __name__ == '__main__':
    unittest.main()
