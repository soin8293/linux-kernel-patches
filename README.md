# Linux Kernel CVE Intelligence

Give an existing AI agent current Linux kernel CVEs, upstream patch candidates, affected-version information, and links to original evidence. A scheduled dispatcher delivers new or materially changed records. Your agent assesses and remediates the authorized Linux target under your own permissions and provider configuration.

## How it fits together

```mermaid
flowchart LR
    CNA["Linux kernel CNA and CVE Program"] --> REF["Daily GitHub refresh"]
    QUEUE["kernel.org stable queue"] --> REF
    REF --> DATA["CVE context, patches, and source revisions"]
    DATA --> CRON["Cron refresh and change detection"]
    CRON --> AGENT["Configured agent assesses the authorized target"]
    AGENT --> TARGET["Agent plans, applies, verifies, or recovers"]
    AGENT --> RESULT["Scoped result and evidence"]
```

The repository publishes vulnerability intelligence and submits assignments. The agent owns applicability, patch choice, execution, verification, and recovery. OpenBot and Hermes are optional.

## Reference data

| File | Contents |
| --- | --- |
| cves/remediation-context.jsonl.gz | Combined context with CVE IDs, summaries, authoritative version ranges when available, original references, and exact upstream patch candidates. |
| [cves/linux_kernel_cves_full.csv](cves/linux_kernel_cves_full.csv) | Supplemental CVE Program records selected by the Linux kernel product-text filter. |
| [patches/](patches/) | Linux stable-queue and staging patches. Those directories also contain changes unrelated to security. |
| sources.json | Exact upstream Git revisions used for the generated snapshot. |

The [GitHub refresh](.github/workflows/update.yml) is scheduled for 06:00 UTC and supports manual dispatch. It uses the same [refresh script](scripts/refresh.sh) as a local installation. It validates CVE release shards, builds context before publishing, and commits changed data with provenance. Check the [workflow run history](https://github.com/soin8293/linux-kernel-patches/actions/workflows/update.yml) for the most recent successful execution.

A record may include a **queue candidate** matched by commit hash, an **upstream fix reference** without a match in the copied queue, or **no match in this snapshot**. A missing match says nothing about availability from a distribution vendor. Review the affected-version evidence and upstream base before applying any source diff.

## Install scheduled delivery

On an authorized Linux machine, install Python 3.11+, Git, Bash, gzip, and a cron service. Clone the repository and install a reviewed copy of the scheduler outside the data checkout:

```sh
git clone https://github.com/soin8293/linux-kernel-patches.git "$HOME/linux-kernel-patches"
install -d -m 700 "$HOME/.local/lib/cve-agent" "$HOME/.config/cve-agent"
cd "$HOME/linux-kernel-patches"
install -m 600 scripts/dispatch.py scripts/refresh.sh scripts/build_context.py \
  scripts/download_cves.py scripts/export_cves.py scripts/write_provenance.py \
  examples/file-inbox.py "$HOME/.local/lib/cve-agent/"
install -m 600 examples/dispatch.example.json "$HOME/.config/cve-agent/dispatch.json"
install -m 600 examples/scope.example.md "$HOME/.config/cve-agent/scope.md"
```

Edit the [configuration template](examples/dispatch.example.json) to use your actual absolute paths. Set your authorized target ID and make the [scope file](examples/scope.example.md) describe the exact target and allowed changes. Set refresh to pull for GitHub or local for a direct upstream refresh. Local refresh requires write access to the checkout. Use your own agent adapter command and keep its inference credentials in its private configuration.

Run once to register the starting snapshot, then use crontab -e and add [the schedule](examples/crontab.example) with your absolute paths:

```sh
python3 "$HOME/.local/lib/cve-agent/dispatch.py" "$HOME/.config/cve-agent/dispatch.json"
```

The first run establishes a baseline. Later runs queue new or materially changed records. A changed target identity, scope, kernel, or configured inventory can trigger a reassessment of previously sent records. See [scheduled delivery and the agent contract](docs/agent-integration.md), including a reproducible update and retry check and instructions for optional Hermes and OpenBot.

## Remediation and evidence

Use [AGENTS.md](AGENTS.md) as the agent's project instructions. A completion claim needs evidence for the exact target. If the agent installs a kernel package and a reboot is still needed, report that state separately. Preserve the previous bootable kernel and verify the active version after an authorized reboot. Count a verified outcome only after checking the actual result.

The [verification report](docs/verification.md) documents a real upstream fix that an agent applied and checked on an isolated source fixture before restoring it. The [historical patcher walkthrough](docs/experimental-cve-patcher.md) covers the earlier prototype and the misleading result counter that the dispatcher avoids.

## Sources and licensing

- Kernel CVE context and affected-version assertions come from [the Linux kernel CNA feed](https://git.kernel.org/pub/scm/linux/security/vulns.git). See the [kernel CVE process](https://docs.kernel.org/process/cve.html).
- Patches and the root README come from [kernel.org stable-queue](https://git.kernel.org/pub/scm/linux/kernel/git/stable/stable-queue.git). Preserve upstream notices.
- Supplemental CVE records come from [flying-coyote/nvd-csv](https://github.com/flying-coyote/nvd-csv) and retain the CVE Program's terms. Vendor package guidance is available from [Ubuntu Security](https://ubuntu.com/security/cves) and the [Debian Security Tracker](https://security-tracker.debian.org/tracker/).
- Project-authored scripts and documentation use the [MIT license](LICENSE). Imported material retains its own terms. See [third-party notices](THIRD_PARTY_NOTICES.md), [contributing](CONTRIBUTING.md), and [security reporting](SECURITY.md).
