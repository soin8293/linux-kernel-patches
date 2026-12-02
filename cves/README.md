# Browse the CVE data

The snapshot combines records from the Linux kernel CVE team with a supplemental CSV from the CVE Program. The JSON Lines file is the full context snapshot. The CSV covers records selected by Linux kernel product text.

| Open | What you'll find |
| --- | --- |
| [Full context snapshot](remediation-context.jsonl.gz) | A compressed JSON Lines file with one record per CVE. Each record can include upstream version ranges, fix links, and matching queue files. |
| [Supplemental CSV](linux_kernel_cves_full.csv) | Tabular records that GitHub can preview. |
| [Patch files](../patches/) | Upstream stable and staging queues. The `series` file in a queue records its order. Queues include security fixes and other changes. |
| [Active upstream versions](../active_kernel_versions) | Versions reported by the upstream stable queue. |
| [Upstream revisions](../sources.json) | The Git revisions used to generate this snapshot. |
| [Upstream stable queue README](../README) | The source project's notes on how it maintains its queues. |

## Read the patch evidence

| Status | Meaning |
| --- | --- |
| `queue_candidate` | A local queue patch refers to a fix commit listed by the kernel CVE team. The record gives its path and SHA-256. |
| `upstream_fix_reference` | The kernel CVE record lists one or more fix commits. This snapshot has no matching patch file. |
| `no_match_in_snapshot` | The snapshot provides neither a matching queue file nor a kernel fix reference. Check the original record and distribution advisories for other fixes. |

A queue match identifies source evidence. Confirm the exact kernel base and any distribution backports before relying on it. A version range from the Linux kernel CVE team describes the upstream kernel. Distributions publish separate package status. [Ubuntu Security](https://ubuntu.com/security/cves) · [Debian Security Tracker](https://security-tracker.debian.org/tracker/)

To follow an example, open the [CVE-2024-43888 walkthrough](../docs/verification.md#follow-cve-2024-43888). For the terminal command, see [Try a CVE lookup](../README.md#try-a-cve-lookup).
