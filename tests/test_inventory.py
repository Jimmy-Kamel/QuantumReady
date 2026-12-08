
import json
import tempfile
import unittest

from pathlib import Path

from quantumready.discovery.source_scanner import scan_file
from quantumready.reports.inventory import (
    build_inventory,
    export_inventory,
)


class TestCryptographicInventory(unittest.TestCase):

    def test_build_inventory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "crypto_example.py"

            file_path.write_text(
                "import hashlib\n"
                "result = hashlib.sha256(b'test')\n",
                encoding="utf-8",
            )

            scan_result = scan_file(file_path)
            inventory = build_inventory([scan_result])

            self.assertEqual(len(inventory), 1)
            self.assertEqual(inventory[0].algorithm, "SHA-256")
            self.assertEqual(inventory[0].quantum_risk, "Moderate")

    def test_export_inventory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "crypto_example.py"

            file_path.write_text(
                "import hashlib\n"
                "result = hashlib.sha256(b'test')\n",
                encoding="utf-8",
            )

            scan_result = scan_file(file_path)
            inventory = build_inventory([scan_result])

            output_path = Path(temp_dir) / "inventory.json"

            export_inventory(inventory, output_path)

            self.assertTrue(output_path.exists())

            exported_data = json.loads(
                output_path.read_text(encoding="utf-8")
            )

            self.assertEqual(
                exported_data[0]["algorithm"],
                "SHA-256",
            )

    def test_inventory_skips_failed_scans(self):
        from quantumready.discovery.source_scanner import FileScanResult

        failed_result = FileScanResult(
            file_path="broken.py",
            findings=[],
            error="Syntax error",
        )

        inventory = build_inventory([failed_result])

        self.assertEqual(inventory, [])


if __name__ == "__main__":
    unittest.main()
