"""Read one CVE from the local reference snapshot."""

import argparse
import json
from pathlib import Path

from scripts.build_context import CVE_ID
from scripts.dispatch import iter_index


PATCH_EVIDENCE = {
    "queue_candidate": "Matching patch in the local stable queue",
    "upstream_fix_reference": "Upstream fix reference with no local queue match",
    "no_match_in_snapshot": "No fix reference or matching patch in this snapshot",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cve_id", help="CVE ID, for example CVE-2024-43888")
    parser.add_argument("--json", action="store_true", help="show the complete record as JSON")
    args = parser.parse_args()
    identifier = args.cve_id.upper()
    if not CVE_ID.fullmatch(identifier):
        parser.error("use a CVE ID such as CVE-2024-43888")

    snapshot = Path(__file__).resolve().parents[1] / "cves/remediation-context.jsonl.gz"
    if not snapshot.is_file():
        parser.exit(1, "No snapshot found. Use a checkout that contains cves/remediation-context.jsonl.gz.\n")
    record = next((value for key, value in iter_index(snapshot) if key == identifier), None)
    if record is None:
        parser.exit(1, f"{identifier} is absent from this snapshot.\n")
    if args.json:
        print(json.dumps(record, indent=2, ensure_ascii=True))
        return

    print(identifier)
    if record["summary"]:
        print(record["summary"])
    print(PATCH_EVIDENCE[record["patch_status"]])
    print(f"Official record: {record['references'][0]}")
    for path in record["queue_candidates"]:
        print(f"Queue patch: {path}")
    for url in record["fix_references"]:
        print(f"Upstream fix: {url}")


if __name__ == "__main__":
    main()
