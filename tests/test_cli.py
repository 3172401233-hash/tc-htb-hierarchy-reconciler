import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def test_help(self):
        proc = subprocess.run(
            [sys.executable, "-m", "htb_reconciler.cli", "--help"],
            cwd=ROOT, text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("apply", proc.stdout)
        self.assertIn("rollback", proc.stdout)

    def test_status_without_state(self):
        with tempfile.TemporaryDirectory() as td:
            proc = subprocess.run(
                [sys.executable, "-m", "htb_reconciler.cli", "--state-dir", td, "status"],
                cwd=ROOT, text=True, capture_output=True, timeout=10,
                env={**__import__("os").environ, "PYTHONPATH": str(ROOT)},
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = __import__("json").loads(proc.stdout)
            self.assertEqual(payload["committed_version"], None)


if __name__ == "__main__":
    unittest.main()
