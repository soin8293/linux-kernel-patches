# Linux Kernel CVE Intelligence

Look up a Linux kernel CVE, see the affected versions reported upstream, and follow the original fix. On Linux, you can also schedule checks for new or changed records and hand them to an agent you configure.

## Start here

| I want to… | Where to go |
| --- | --- |
| Browse records and patches on GitHub | [Data guide](cves/README.md) |
| See what happened in a real run | [CVE-2024-43888 walkthrough](docs/verification.md#follow-cve-2024-43888) |
| Set up scheduled checks on Linux | [Installation and agent setup](docs/agent-integration.md#install-scheduled-delivery) |
| Check when the data last refreshed | [GitHub Actions runs](https://github.com/soin8293/linux-kernel-patches/actions/workflows/update.yml) |
| Explore the earlier AI patcher prototype | [Lab audit and limitations](docs/experimental-cve-patcher.md) |

## Try a CVE lookup

Run this from a terminal with Git and Python 3.11 or newer. On Windows, use `python` if your system uses that name.

```sh
git clone --depth 1 https://github.com/soin8293/linux-kernel-patches.git
cd linux-kernel-patches
python3 -m scripts.lookup_cve CVE-2024-43888
```

You get the CVE title, the available patch evidence, and links to the official record and upstream fixes. Add `--json` to see the complete record, including any version ranges. The lookup reads the cloned data and needs no API key or agent.

## How it works

```mermaid
flowchart LR
    A["Linux kernel CVE records and stable patch queues"] --> B["GitHub Actions refresh"]
    B --> C["CVE records, patch files, and source revisions"]
    C --> D["Read or look up a CVE"]
    C --> E["Optional Linux cron job"]
    E --> F["Your agent's assessment queue"]
```

GitHub Actions is configured to refresh the data daily at 06:23 UTC. Each update records its [upstream revisions](sources.json). The Linux dispatcher starts with a baseline and sends later changes to the adapter you choose. The supplied adapter writes assignments to a private inbox. An agent needs to consume that inbox before assessment or remediation can begin.

## What the evidence shows

The [verification report](docs/verification.md) records a scheduled run that delivered a real CVE to an agent. The agent applied the official fix to a disposable source copy, checked the resulting bytes against upstream, and restored the original bytes. Distribution package installation and remediation of a running kernel remain unqualified. Always check your distribution's advisory and installed kernel before applying a fix.

[Contribute](CONTRIBUTING.md) · [Report a security issue](SECURITY.md) · [Sources and license terms](THIRD_PARTY_NOTICES.md)
