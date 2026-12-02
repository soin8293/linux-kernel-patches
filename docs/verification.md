# What has been verified

## Follow CVE-2024-43888

1. **Find the evidence.** Run the [CVE lookup](../README.md#try-a-cve-lookup) or open the [official CVE record](https://www.cve.org/CVERecord?id=CVE-2024-43888). The record links to the [upstream fix](https://git.kernel.org/stable/c/5161b48712dcd08ec427c450399d4d1483e21dea) used in our test. The list of locally copied patches can change as stable queues move.
2. **Deliver the assignment.** A scheduled Hermes run picked up the CVE from a changed snapshot and handed it to the test agent. The agent inspected the disposable source target before using the scoped tool to apply the official diff.
3. **Check the outcome.** The test compared the patched file byte for byte with the independently downloaded upstream file. It then reversed the diff and verified the original bytes. The same snapshot did not trigger a second agent run.

The receipt records rollback of a real source diff in a disposable fixture. Distribution package installation, a rebuilt kernel, and remediation of a running system were outside the test. Those outcomes require evidence from the operator's target.

## Refresh and delivery

On December 1, 2026, the Linux refresh fetched the upstream stable queues and kernel CNA records, validated supplemental CSV shards against their upstream state, and generated 20,170 vulnerability context records with pinned provenance. The [hosted workflow history](https://github.com/soin8293/linux-kernel-patches/actions/workflows/update.yml) shows scheduled and manually dispatched GitHub runs.

On the same isolated Linux environment, a native Hermes cron job recorded a baseline from a disposable Git mirror. A due native tick pulled a new snapshot and admitted one assignment into the file inbox. An unchanged tick admitted no duplicate. The test suite also checks replay after an uncertain acknowledgement and reassessment after a target state change.

## Orchestration boundaries

The portable file adapter and native Hermes scheduler were exercised. The source qualification used a separate test adapter constrained to that specific source target. Other agent adapters must implement the [delivery and idempotency contract](agent-integration.md). The optional OpenBot/Hermes Linux v0.1 archive carries separate Gemini qualification evidence. Its CVE-specific enrollment and recovery path remains unqualified.
