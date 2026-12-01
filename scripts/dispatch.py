"""Refresh CVE context and submit new or changed assessments to an agent adapter."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def write_state(path, state):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(encode(state))
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def iter_index(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as stream:
        for line in stream:
            record = json.loads(line)
            identifier = record["id"]
            if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", identifier):
                raise ValueError("Invalid CVE in context file")
            yield identifier, record


def read_index(path, transform):
    records = {}
    for identifier, record in iter_index(path):
        if identifier in records:
            raise ValueError("Duplicate CVE in context file")
        records[identifier] = transform(record)
    if not records:
        raise ValueError("CVE context is empty")
    return records


def refresh(config, repository):
    if config["refresh"] == "pull":
        command = ["git", "-C", str(repository), "pull", "--ff-only"]
    elif config["refresh"] == "local":
        command = ["bash", str(Path(__file__).with_name("refresh.sh")), str(repository)]
    else:
        raise ValueError("refresh must be pull or local")
    subprocess.run(command, check=True, timeout=1500)


def local_target(config):
    if platform.system() != "Linux":
        raise ValueError("Use an authorized Linux target")
    runtime = {"kernel_release": platform.release(), "architecture": platform.machine()}
    if command := config.get("target_state_command"):
        runtime["operator_state"] = subprocess.check_output(command, timeout=30).decode("utf-8").strip()
    scope = Path(config["scope_file"]).read_text(encoding="utf-8")
    if not scope.strip():
        raise ValueError("Target scope cannot be empty")
    return {"id": config["target_id"], "state": runtime, "scope": scope}


STATUSES = {"accepted", "not_affected", "already_fixed", "remediated_verified",
            "reboot_required", "blocked", "rolled_back"}


def submit(command, assignment, timeout):
    result = subprocess.run(command, input=encode(assignment), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=timeout)
    receipt = json.loads(result.stdout)
    if (not isinstance(receipt, dict) or receipt.get("assignment_id") != assignment["assignment_id"]
            or receipt.get("status") not in STATUSES):
        raise ValueError("Invalid agent receipt")
    if receipt["status"] != "accepted":
        evidence = receipt.get("evidence")
        if not isinstance(evidence, list) or not evidence or not all(
            isinstance(item, str) and item.strip() for item in evidence
        ):
            raise ValueError("An assessment outcome requires evidence")
    return receipt


def dispatch(config):
    import fcntl

    os.umask(0o077)
    repository = Path(config["repository"]).resolve(strict=True)
    directory = Path(config["state_directory"])
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_uid != os.getuid() or directory.stat().st_mode & 0o077:
        raise ValueError("Use an owner-only state directory")
    if directory.resolve().is_relative_to(repository):
        raise ValueError("Keep dispatch state outside the data checkout")
    with (directory / "dispatch.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "already_running"}
        return dispatch_locked(config, repository, directory / "state.json")


def dispatch_locked(config, repository, state_path):
    max_assignments = config.get("max_assignments", 5)
    if type(max_assignments) is not int or max_assignments < 1:
        raise ValueError("max_assignments must be a positive integer")
    target = local_target(config)
    refresh(config, repository)
    index = repository / "cves/remediation-context.jsonl.gz"
    fingerprints = read_index(index, digest)
    source = json.loads((repository / "sources.json").read_text(encoding="utf-8"))
    if not state_path.exists():
        write_state(state_path, {"seen": fingerprints, "pending": {}, "receipts": {},
                                 "target": digest(target)})
        return {"status": "baseline", "records": len(fingerprints), "receipts": 0}
    state = json.loads(state_path.read_text(encoding="utf-8"))
    target_digest = digest(target)
    for identifier, fingerprint in fingerprints.items():
        previously_assigned = identifier in state["receipts"]
        changed = state["seen"].get(identifier) != fingerprint
        if changed or (state["target"] != target_digest and previously_assigned):
            state["pending"][identifier] = 0
    state["seen"] = fingerprints
    state["target"] = target_digest
    state["pending"] = {identifier: tries for identifier, tries in state["pending"].items()
                        if identifier in fingerprints}
    write_state(state_path, state)
    submitted = 0
    failures = 0
    selected = sorted(state["pending"], key=state["pending"].get)[:max_assignments]
    records = {identifier: record for identifier, record in iter_index(index)
               if identifier in selected} if selected else {}
    for identifier in selected:
        if digest(records[identifier]) != fingerprints[identifier]:
            raise ValueError("Reference data changed during dispatch")
        assignment_id = digest([identifier, fingerprints[identifier], target_digest])
        old_receipt = state["receipts"].get(identifier, {})
        if old_receipt.get("assignment_id") != assignment_id:
            assignment = {"assignment_id": assignment_id, "target": target,
                          "cve": records[identifier], "provenance": source}
            try:
                receipt = submit(config["agent_command"], assignment, config.get("agent_timeout", 300))
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                failures += 1
                state["pending"][identifier] += 1
                write_state(state_path, state)
                continue
            state["receipts"][identifier] = receipt
            submitted += 1
        del state["pending"][identifier]
        write_state(state_path, state)
    return {"status": "delivery_failed" if failures else "checked", "records": len(fingerprints),
            "receipts": submitted, "pending": len(state["pending"]), "delivery_failures": failures}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    result = dispatch(json.loads(args.config.read_text(encoding="utf-8")))
    print(json.dumps(result))
    raise SystemExit(result["status"] == "delivery_failed")
