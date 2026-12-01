import csv
import gzip
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.build_context import build
from scripts.dispatch import dispatch_locked, read_index, submit


class ContextAndDispatchTests(unittest.TestCase):
    def test_whitespace_does_not_count_as_remediation_evidence(self):
        reply = {"assignment_id": "test", "status": "remediated_verified", "evidence": [" "]}
        command = [sys.executable, "-c", f"print({json.dumps(json.dumps(reply))})"]
        with self.assertRaisesRegex(ValueError, "requires evidence"):
            submit(command, {"assignment_id": "test"}, 5)

    def test_only_exact_upstream_fix_reference_yields_a_queue_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            published = root / "published" / "2026"
            published.mkdir(parents=True)
            rows = root / "source.csv"
            fieldnames = ["cve_id", "title", "description_en", "cvss_base_score", "cisa_kev"]
            with rows.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerow({"cve_id": "CVE-2026-1111"})
            match = "a" * 40
            missing = "b" * 40
            for identifier, commit in (("CVE-2026-2222", match), ("CVE-2026-3333", missing)):
                record = {"cveMetadata": {"cveId": identifier, "state": "PUBLISHED"},
                          "containers": {"cna": {"references": [{"url": f"https://git.kernel.org/stable/c/{commit}"}],
                                                 "affected": [{"product": "Linux"}]}}}
                (published / f"{identifier}.json").write_text(json.dumps(record), encoding="utf-8")
            queue = root / "patches" / "queue-6.12"
            queue.mkdir(parents=True)
            (queue / "candidate.patch").write_text(f"commit {match} upstream.\nCVE-2026-3333\n", encoding="utf-8")
            output = root / "context.jsonl.gz"
            build(published.parent, rows, queue.parent, output)
            records = read_index(output, lambda record: record)
            original = output.read_bytes()
            build(published.parent, rows, queue.parent, output)
            self.assertEqual(output.read_bytes(), original)
            self.assertEqual(records["CVE-2026-1111"]["patch_status"], "no_match_in_snapshot")
            self.assertEqual(records["CVE-2026-2222"]["patch_status"], "queue_candidate")
            self.assertIn("patches/queue-6.12/candidate.patch", records["CVE-2026-2222"]["queue_candidates"])
            self.assertEqual(records["CVE-2026-3333"]["patch_status"], "upstream_fix_reference")
            self.assertFalse(records["CVE-2026-3333"]["queue_candidates"])

    @unittest.skipUnless(sys.platform == "linux", "Linux dispatch and directory fsync")
    def test_deduplication_update_and_uncertain_delivery(self):
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory)
            (repository / "cves").mkdir()
            index = repository / "cves/remediation-context.jsonl.gz"
            (repository / "sources.json").write_text("{}")
            state = repository / "state.json"
            inbox = repository / "inbox"
            config = {"agent_command": [sys.executable, str(Path("examples/file-inbox.py").resolve()), str(inbox)]}
            target = {"id": "vm", "state": "one", "scope": "authorized scope"}
            record = {"id": "CVE-2026-1111", "description": "initial"}
            index.write_bytes(gzip.compress((json.dumps(record) + "\n").encode()))
            with patch("scripts.dispatch.local_target", return_value=target), patch("scripts.dispatch.refresh"):
                self.assertEqual(dispatch_locked(config, repository, state)["status"], "baseline")
                self.assertEqual(dispatch_locked(config, repository, state)["receipts"], 0)
                record["description"] = "changed"
                index.write_bytes(gzip.compress((json.dumps(record) + "\n").encode()))
                original = submit

                def uncertain(*args):
                    original(*args)
                    raise subprocess.TimeoutExpired(args[0], 1)

                with patch("scripts.dispatch.submit", side_effect=uncertain):
                    self.assertEqual(dispatch_locked(config, repository, state)["delivery_failures"], 1)
                files = list(inbox.glob("*.json"))
                self.assertEqual(len(files), 1)
                self.assertEqual(dispatch_locked(config, repository, state)["receipts"], 1)
                self.assertEqual(list(inbox.glob("*.json")), files)
                self.assertEqual(dispatch_locked(config, repository, state)["receipts"], 0)
                target["state"] = "two"
                self.assertEqual(dispatch_locked(config, repository, state)["receipts"], 1)
                self.assertEqual(len(list(inbox.glob("*.json"))), 2)
