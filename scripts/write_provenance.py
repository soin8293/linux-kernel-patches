"""Record upstream revisions for a successful reference-data refresh."""
import argparse
import json
from pathlib import Path
import subprocess


def revision(directory: Path) -> str:
    return subprocess.check_output(["git", "-C", str(directory), "rev-parse", "HEAD"], text=True).strip()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stable_queue", type=Path)
    parser.add_argument("cve_csv", type=Path)
    parser.add_argument("kernel_cna", type=Path)
    args = parser.parse_args()
    sources = {
        "stable_queue": {"url": "https://git.kernel.org/pub/scm/linux/kernel/git/stable/stable-queue.git", "revision": revision(args.stable_queue)},
        "cve_csv": {"url": "https://github.com/flying-coyote/nvd-csv", "revision": revision(args.cve_csv)},
        "kernel_cna": {"url": "https://git.kernel.org/pub/scm/linux/security/vulns.git", "revision": revision(args.kernel_cna)},
        "filter": "case-insensitive substring 'linux kernel' in products; not an applicability assessment",
    }
    Path("sources.json").write_text(json.dumps(sources, indent=2) + "\n", encoding="utf-8")
