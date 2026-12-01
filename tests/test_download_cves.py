import hashlib
from pathlib import Path
import tempfile
import unittest
from scripts.download_cves import verify


class IntegrityTests(unittest.TestCase):
    def test_accept_exact_bytes_reject_tampering_and_wrong_size(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "data.csv"
            content = b"reference data\n"
            target.write_bytes(content)
            expected = {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}
            verify(target, expected)
            with self.assertRaises(ValueError):
                verify(target, {**expected, "bytes": 0})
            target.write_bytes(b"tampered data!\n")
            with self.assertRaises(ValueError):
                verify(target, expected)
