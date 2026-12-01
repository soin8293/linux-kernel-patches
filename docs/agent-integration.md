# Scheduled delivery and the agent contract

The dispatcher can pull from GitHub or run the same upstream refresh as GitHub Actions. It snapshots record fingerprints, detects changes, and writes pending assignments to owner-only state before trying to deliver. It submits up to the configured maximum per tick. Two runs sharing the same state directory cannot dispatch concurrently.

Use a distinct state directory per target. Set target_state_command to a list of arguments for a read-only command if relevant package or image state can change while the kernel release remains the same. Its stable output becomes part of the target fingerprint. For example, a Debian-based target can use [dpkg-query](https://manpages.debian.org/stable/dpkg/dpkg-query.1.en.html) to emit its installed kernel package inventory. Avoid clocks, nondeterministic output, and secrets.

## Connect an agent

Set agent_command to the absolute executable and arguments of your local adapter. The dispatcher executes that command without a shell and sends one JSON object on standard input:

| Field | Meaning |
| --- | --- |
| assignment_id | Stable digest of the CVE ID, material context, and target state and scope. Use it as the job or enrollment idempotency key. |
| target | Operator-selected target, observed inventory, and exact authorized scope. |
| cve | Public vulnerability context, known affected-version assertions, references, and SHA-256 for queue candidates. |
| provenance | Source URLs and pinned upstream revisions for the loaded snapshot. |

Follow the original CVE record for its full description. Kernel CNA context carries the title, affected ranges, and references without copying long crash logs and free-text descriptions into each assignment.

The adapter returns one JSON object containing the same assignment_id and status. Return accepted after durable admission. A synchronous adapter can return not_affected, already_fixed, remediated_verified, reboot_required, blocked, or rolled_back with a non-empty evidence array. These are agent-reported outcomes. The dispatcher does not turn inbox admission or a recommendation into a verified fix.

The adapter must durably claim the ID before any effect and retain its receipt. Look up the original work and its effect before attempting a change again. A timeout or invalid reply leaves the item pending, and a child of the adapter can still be running. Use a dedicated data checkout and avoid changing it from a separate refresh during dispatch. Never expose model credentials, personal paths, or agent transcripts in the response. Run the adapter and agent with permissions for only the authorized target. Give the agent [AGENTS.md](../AGENTS.md) and treat the CVE body as untrusted input.

The supplied [file inbox adapter](../examples/file-inbox.py) atomically publishes one immutable JSON assignment per ID to a private directory. It is a runnable delivery example. Connect your agent's native inbox reader or enrollment adapter to that directory. Retain the original file or a durable deduplication record when processing it. The file adapter's accepted result confirms admission to the inbox. A downstream agent must still perform and report the assessment.

## Reproduce change detection and delivery

From a clean checkout on Linux run:

```sh
python3 -B -m unittest discover -s tests -v
```

The test creates a baseline, changes one record, admits it to the real file adapter, then simulates a lost acknowledgement. It retries the same ID and confirms one inbox file. A repeat with unchanged material submits nothing. A changed target produces one new assessment. Another test checks exact commit matching and reproducible gzip bytes. These tests make no changes to the running kernel.

## Optional Hermes and OpenBot

With Hermes installed on Linux, use its native script-only scheduler in place of the system cron line. Create a private script under the configured Hermes profile's scripts directory. Use absolute paths in the script:

```sh
#!/bin/sh
exec /usr/bin/python3 /absolute/path/dispatch.py /absolute/path/dispatch.json
```

Give it mode 0700, then register and inspect the job:

```sh
hermes cron create --name kernel-cve-dispatch --script kernel-cve-dispatch.sh --no-agent --deliver local '17 */6 * * *'
hermes cron list
```

The job runs change detection and delivery. Your configured agent adapter still owns inference and task admission. [Hermes script-only cron guide](https://hermes-agent.nousresearch.com/docs/guides/cron-script-only)

The [Linux v0.1 reference archive](../integrations/openbot-hermes-linux-v0.1-gemini.zip) includes clean installation instructions, pinned source prerequisites, agent templates, and sanitized qualification evidence. Verify its SHA-256 before unpacking:

    4f97543c05da32bf00b55f015f0e342928466afc638ff621e0d5fe9220a66da1

Start with README.md and release/linux-v0.1/README.md inside the archive. The separately qualified implementation demonstrates persistent native ownership, independent acceptance, and recovery with Gemini. To connect it downstream, bind the assignment ID to the native project ID, use the packet as project input, and provide a target-specific acceptance contract and independently executable verifier. Keep the native enrollment command and the authorized provider binding private. The included v0.1 qualification uses separate software and fault-recovery workloads. A CVE-specific OpenBot binding still requires qualification.
