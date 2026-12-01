#!/usr/bin/env bash
set -euo pipefail

scripts=$(cd -- "$(dirname -- "$0")" && pwd)
repository=$(cd -- "${1:-$scripts/..}" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

git clone --depth 1 --no-checkout https://git.kernel.org/pub/scm/linux/kernel/git/stable/stable-queue.git "$work/stable"
git -C "$work/stable" sparse-checkout set --no-cone '/queue-*/' '/staging-*/' '/active_kernel_versions' '/README'
git -C "$work/stable" checkout
git clone --depth 1 --no-checkout https://git.kernel.org/pub/scm/linux/security/vulns.git "$work/cna"
git -C "$work/cna" sparse-checkout set --cone cve/published cve/rejected
git -C "$work/cna" checkout
git clone --depth 1 https://github.com/flying-coyote/nvd-csv.git "$work/csv"
python3 "$scripts/download_cves.py" "$work/csv/data/state.json" "$work/csv/data/shards"
python3 "$scripts/export_cves.py" "$work/csv/data/shards" "$work/linux_kernel_cves_full.csv"
test -s "$work/stable/active_kernel_versions"
test -s "$work/stable/README"
compgen -G "$work/stable/queue-*" > /dev/null
python3 "$scripts/build_context.py" "$work/cna/cve/published" "$work/linux_kernel_cves_full.csv" \
  "$work/stable" "$work/remediation-context.jsonl.gz"
(cd -- "$work" && python3 "$scripts/write_provenance.py" stable csv cna)

mkdir -p "$repository/patches" "$repository/cves"
rm -rf -- "$repository"/patches/queue-* "$repository"/patches/staging-*
cp -r -- "$work"/stable/queue-* "$repository/patches/"
for directory in "$work"/stable/staging-*; do
  if [ -d "$directory" ]; then cp -r -- "$directory" "$repository/patches/"; fi
done
cp -- "$work/stable/active_kernel_versions" "$work/stable/README" "$work/sources.json" "$repository/"
cp -- "$work/linux_kernel_cves_full.csv" "$work/remediation-context.jsonl.gz" "$repository/cves/"
