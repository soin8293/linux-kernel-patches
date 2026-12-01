"""Build agent-readable context from the Linux kernel CNA feed and imported CSV."""

import argparse
import csv
import gzip
import hashlib
import io
import json
import re
from collections import defaultdict
from pathlib import Path

CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
FIX_LINK = re.compile(r"https://git\.kernel\.org/stable/c/([a-f0-9]{40})")
QUEUE_COMMIT = re.compile(r"^(?:From ([a-f0-9]{40}) |commit ([a-f0-9]{40}) upstream\.)", re.M)


def queued_commits(root):
    result = defaultdict(dict)
    for path in sorted(root.glob("queue-*/*.patch")):
        with path.open("rb") as source:
            header = source.read(16384).decode("utf-8", "replace").split("\ndiff --git ", 1)[0]
        commits = QUEUE_COMMIT.findall(header)
        if commits:
            with path.open("rb") as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
            for first, second in commits:
                result[first or second][f"patches/{path.relative_to(root).as_posix()}"] = digest
    return result


def build(published, exported, patches, output):
    queue = queued_commits(patches)
    records = {}
    with exported.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            identifier = row["cve_id"]
            if not CVE_ID.fullmatch(identifier) or identifier in records:
                raise ValueError("Malformed or duplicate CVE ID in CSV")
            records[identifier] = {
                "id": identifier, "summary": row["title"], "description": row["description_en"],
                "cvss": row["cvss_base_score"], "kev": row["cisa_kev"], "source": "cve-program-csv",
                "references": [f"https://www.cve.org/CVERecord?id={identifier}"],
                "affected": [], "fix_references": [], "queue_candidates": {},
                "patch_status": "no_match_in_snapshot",
            }
    paths = sorted(published.glob("*/CVE-*.json"))
    if not paths or not records:
        raise ValueError("CNA and CSV inputs must both be populated")
    for rejected in published.with_name("rejected").glob("*/CVE-*.json"):
        records.pop(rejected.stem, None)
    for path in paths:
        record = json.loads(path.read_text(encoding="utf-8"))
        metadata = record["cveMetadata"]
        identifier = metadata["cveId"]
        if identifier != path.stem or not CVE_ID.fullmatch(identifier):
            raise ValueError(f"Mismatched CVE identifier in {path.name}")
        if metadata["state"] != "PUBLISHED":
            records.pop(identifier, None)
            continue
        cna = record["containers"]["cna"]
        references = sorted({entry["url"] for entry in cna.get("references", [])})
        fixes = {url: match[1] for url in references if (match := FIX_LINK.fullmatch(url))}
        candidates = {path: digest for commit in fixes.values() for path, digest in queue[commit].items()}
        old = records.get(identifier, {})
        records[identifier] = {
            "id": identifier, "source": "kernel-cna", "summary": cna.get("title", old.get("summary", "")),
            "cvss": old.get("cvss", ""), "kev": old.get("kev", ""),
            "references": [f"https://www.cve.org/CVERecord?id={identifier}", *references],
            "affected": cna.get("affected", []), "fix_references": list(fixes),
            "queue_candidates": candidates,
            "patch_status": ("queue_candidate" if candidates else
                             "upstream_fix_reference" if fixes else "no_match_in_snapshot"),
        }
    def write_records(destination):
        for identifier in sorted(records):
            destination.write(json.dumps(records[identifier], sort_keys=True, ensure_ascii=False) + "\n")

    if output.suffix == ".gz":
        with output.open("wb") as stream, gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0) as compressed:
            with io.TextIOWrapper(compressed, encoding="utf-8", newline="\n") as destination:
                write_records(destination)
    else:
        with output.open("w", encoding="utf-8", newline="\n") as destination:
            write_records(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("published", "exported", "patches", "output"):
        parser.add_argument(argument, type=Path)
    args = parser.parse_args()
    build(args.published, args.exported, args.patches, args.output)
