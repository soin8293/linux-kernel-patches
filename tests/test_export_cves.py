import csv
from pathlib import Path
import tempfile
import unittest

from scripts.export_cves import export


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.shards = self.root / "shards"
        self.shards.mkdir()
        self.output = self.root / "output.csv"
        self.output.write_text("previous snapshot", encoding="utf-8")

    def shard(self, name, rows, fields=None):
        with (self.shards / name).open("w", encoding="utf-8", newline="") as target:
            writer = csv.writer(target)
            writer.writerow(fields or ["cve_id", "products", "date_published", "description_en"])
            writer.writerows(rows)

    def test_filter_sort_deduplicate_and_preserve_csv_text(self):
        older = ["CVE-2025-1000", "Linux kernel", "2025-01-01", 'comma, quote " and\nnewline']
        newer = ["CVE-2026-1000", "LINUX KERNEL", "2026-01-01", "new"]
        self.shard("a.csv", [older, ["CVE-2026-1001", "Other product", "2026-01-01", "other"]])
        self.shard("b.csv", [newer, older])
        self.assertEqual(export(self.shards, self.output), 2)
        with self.output.open(encoding="utf-8", newline="") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual([row["cve_id"] for row in rows], [newer[0], older[0]])
        self.assertEqual(rows[1]["description_en"], older[3])
        original = self.output.read_bytes()
        export(self.shards, self.output)
        self.assertEqual(self.output.read_bytes(), original)

    def test_bad_input_preserves_previous_snapshot(self):
        cases = {
            "missing": None,
            "empty": [],
            "unmatched": [["CVE-2026-1000", "Other", "2026-01-01", "x"]],
            "truncated": [["CVE-2026-1000", "Linux kernel"]],
            "extra": [["CVE-2026-1000", "Linux kernel", "2026-01-01", "x", "extra"]],
            "bad-id": [["invalid", "Linux kernel", "2026-01-01", "x"]],
            "conflict": [["CVE-2026-1000", "Linux kernel", "2026-01-01", "x"], ["CVE-2026-1000", "Linux kernel", "2026-01-01", "y"]],
        }
        for name, rows in cases.items():
            with self.subTest(name=name):
                for file in self.shards.iterdir():
                    file.unlink()
                if rows is not None:
                    self.shard("a.csv", rows)
                with self.assertRaises(ValueError):
                    export(self.shards, self.output)
                self.assertEqual(self.output.read_text(encoding="utf-8"), "previous snapshot")

    def test_missing_and_inconsistent_columns(self):
        self.shard("a.csv", [], ["cve_id"])
        with self.assertRaises(ValueError):
            export(self.shards, self.output)
        self.shard("a.csv", [["CVE-2026-1000", "Linux kernel", "2026-01-01", "x"]])
        self.shard("b.csv", [], ["cve_id", "products", "date_published", "different"])
        with self.assertRaises(ValueError):
            export(self.shards, self.output)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "previous snapshot")


if __name__ == "__main__":
    unittest.main()
