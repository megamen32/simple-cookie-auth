"""Public CLI contract for an isolated readiness consumer."""
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class VaultHandoffContract(unittest.TestCase):
    def test_fixed_consumer_rejects_empty_stdin(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as directory:
            binary = str(Path(directory) / "consumer")
            subprocess.run(["go", "build", "-o", binary, str(ROOT / "service-grants/vault_bridge.go")], check=True)
            result = subprocess.run([binary, "readiness"], input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(2, result.returncode, "missing stdin must fail before network")
            self.assertEqual(b"", result.stdout)


if __name__ == "__main__":
    unittest.main()
