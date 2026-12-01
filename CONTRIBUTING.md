# Contributing

Keep changes focused on reference-data collection, integrity, and reproducible research. Link the original advisory or upstream commit when correcting a record or attribution. Preserve upstream patch authorship and notices.

Run `python3 -m unittest discover -s tests -v` and `git diff --check`. Check workflow changes with actionlint. Before a release, run `gitleaks git --redact` over all history and `gitleaks dir --redact` over the working tree. Existing allowlists cover only specific upstream prose and public commit hashes; review new findings individually.

Do not add credentials, local machine logs, installed-host inventories, or production upgrade scripts. Features that infer applicability or apply patches require a separate design, meaningful validation, and an explicit deployment boundary.
