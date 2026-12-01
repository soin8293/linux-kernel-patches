# Verification

## Refresh and delivery

On December 1, 2026, the Linux refresh fetched the upstream stable queues and kernel CNA records, validated supplemental CSV shards against their upstream state, and generated 20,170 vulnerability context records with pinned provenance. The [hosted workflow history](https://github.com/soin8293/linux-kernel-patches/actions/workflows/update.yml) shows scheduled and manually dispatched GitHub runs.

On the same isolated Linux environment, a native Hermes cron job recorded a baseline from a disposable Git mirror. A due native tick pulled a new snapshot and admitted one assignment into the file inbox. An unchanged tick admitted no duplicate. The test suite also checks replay after an uncertain acknowledgement and reassessment after a target state change.

## Real CVE, isolated source target

A second isolated Hermes schedule picked up CVE-2024-43888 from a changed Git snapshot. The configured test adapter used authorized live inference. The agent inspected the source target, invoked the exact upstream fix through a constrained tool, and invoked a separate byte-for-byte verification against the fixed file downloaded independently from upstream. The fixture was then reversed, and the original source bytes were restored. The unchanged repeat did not launch another agent execution. [CVE record](https://www.cve.org/CVERecord?id=CVE-2024-43888) · [Upstream fix](https://git.kernel.org/stable/c/5161b48712dcd08ec427c450399d4d1483e21dea)

This was a real source diff with controlled capabilities on a disposable source fixture. The receipt records rollback. It does not establish installation of a distribution package, a rebuilt kernel, or remediation of a running system. Those outcomes require verification on the operator's target.

## Orchestration boundaries

The portable file adapter and native Hermes scheduler were exercised. The source qualification used a separate test adapter constrained to that specific source target. Other agent adapters must implement the [delivery and idempotency contract](agent-integration.md). The optional OpenBot/Hermes Linux v0.1 archive carries separate Gemini qualification evidence. Its CVE-specific enrollment and recovery path remains unqualified.
