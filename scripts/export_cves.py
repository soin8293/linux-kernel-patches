"""Export keyword-matched Linux kernel CVE records without changing the host."""
import argparse
import csv
import os
from pathlib import Path
import tempfile


def export(shard_directory: Path, output: Path) -> int:
    csv.field_size_limit(10**7)
    shards = sorted(shard_directory.glob("*.csv"))
    if not shards:
        raise ValueError("No CSV shards found; existing output was preserved")
    fields = None
    records = {}
    for shard in shards:
        with shard.open(encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            if not reader.fieldnames or not {"cve_id", "products", "date_published"}.issubset(reader.fieldnames):
                raise ValueError(f"Missing required columns in {shard.name}")
            if fields is None:
                fields = reader.fieldnames
            elif fields != reader.fieldnames:
                raise ValueError(f"Inconsistent columns in {shard.name}")
            for row in reader:
                if None in row or any(value is None for value in row.values()):
                    raise ValueError(f"Malformed CSV record in {shard.name}")
                if "linux kernel" in row["products"].lower():
                    identifier = row["cve_id"]
                    if not identifier.startswith("CVE-"):
                        raise ValueError(f"Invalid CVE identifier in {shard.name}")
                    if identifier in records and records[identifier] != row:
                        raise ValueError(f"Conflicting duplicate {identifier}")
                    records[identifier] = row
    if not records:
        raise ValueError("No Linux kernel matches; existing output was preserved")
    ordered = sorted(records.values(), key=lambda row: (row["date_published"], row["cve_id"]), reverse=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="", dir=output.parent, delete=False) as target:
            temporary = Path(target.name)
            writer = csv.DictWriter(target, fieldnames=fields, lineterminator="\n")
            writer.writeheader()
            writer.writerows(ordered)
        os.replace(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return len(ordered)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shards", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(f"Exported {export(args.shards, args.output)} Linux kernel keyword matches")
