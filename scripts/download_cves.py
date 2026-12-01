"""Download upstream release CSVs and verify hashes against the cloned state."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
from urllib.request import urlopen

SHARDS = ("cve_2022_and_before", "cve_2023_to_2025", "cve_2026_to_now")
BASE = "https://github.com/flying-coyote/nvd-csv/releases/download/latest/"


def verify(path: Path, expected: dict) -> None:
    with path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    if path.stat().st_size != expected["bytes"] or digest != expected["sha256"]:
        raise ValueError(f"Upstream size/hash mismatch for {path.name}; retry after upstream publication settles")


def download(state_path: Path, output: Path) -> None:
    state = json.loads(state_path.read_text(encoding="utf-8"))
    if set(state["shards"]) != set(SHARDS):
        raise ValueError("Upstream shard layout changed; review before refreshing")
    output.mkdir(parents=True, exist_ok=True)
    for name in SHARDS:
        target = output / f"{name}.csv"
        partial = output / f"{name}.csv.part"
        try:
            with urlopen(BASE + target.name, timeout=120) as source, partial.open("wb") as destination:
                shutil.copyfileobj(source, destination)
            verify(partial, state["shards"][name])
            partial.replace(target)
        finally:
            partial.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    download(args.state, args.output)
