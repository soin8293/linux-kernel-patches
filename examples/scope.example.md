# Authorized target

This disposable Linux VM is the only target. Read the running kernel, installed
kernel packages, distribution release, and official vendor advisories. Assess
whether the CVE affects this VM. Use its distribution's supported, signed
security update if the applicable advisory names a fix and the VM owner has
authorized installation. The installed policy must separately grant any
required privilege and reboot permission.

Keep the previous bootable kernel. Verify the version actually running before
claiming remediation. Record a reboot requirement or other blocked outcome
with evidence when the active fix cannot yet be verified.
