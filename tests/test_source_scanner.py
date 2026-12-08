
import tempfile
import unittest

from pathlib import Path

from quantumready.discovery.source_scanner import (
    scan_file,
    scan_directory,
)


class TestSourceScanner(unittest.TestCase):

    def test_scan_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "example.py"

            file_path.write_text(
                "import hashlib\n"
                "result = hashlib.sha256(b'test')\n",
                encoding="utf-8",
            )

            result = scan_file(file_path)

            self.assertIsNone(result.error)
            self.assertIn(
                "SHA-256",
                [item.algorithm for item in result.findings],
            )

    def test_scan_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)

            (root / "first.py").write_text(
                "import hashlib\n"
                "hashlib.sha256(b'test')\n",
                encoding="utf-8",
            )

            (root / "second.py").write_text(
                "# RSA is mentioned here only\n",
                encoding="utf-8",
            )

            results = scan_directory(root)

            self.assertEqual(len(results), 2)

            detected = [
                item.algorithm
                for result in results
                for item in result.findings
            ]

            self.assertIn("SHA-256", detected)
            self.assertNotIn("RSA", detected)

    def test_ignore_virtual_environment(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)

            venv = root / ".venv"
            venv.mkdir()

            (venv / "example.py").write_text(
                "import hashlib\nhashlib.sha256(b'test')",
                encoding="utf-8",
            )

            results = scan_directory(root)

            self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
