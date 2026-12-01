"""Contract example: atomically admit one assignment to a private agent inbox."""

import json
import os
from pathlib import Path
import re
import sys
import tempfile

os.umask(0o077)
inbox = Path(sys.argv[1])
inbox.mkdir(mode=0o700, parents=True, exist_ok=True)
if inbox.is_symlink() or inbox.stat().st_uid != os.getuid() or inbox.stat().st_mode & 0o077:
    raise ValueError("Use an owner-only agent inbox")
assignment = json.load(sys.stdin)
identifier = assignment["assignment_id"]
if not re.fullmatch(r"[a-f0-9]{64}", identifier):
    raise ValueError("Invalid assignment ID")
target = inbox / f"{identifier}.json"
with tempfile.NamedTemporaryFile(dir=inbox, delete=False, mode="w", encoding="utf-8") as stream:
    temporary = Path(stream.name)
    try:
        json.dump(assignment, stream, ensure_ascii=False)
        stream.flush()
        os.fsync(stream.fileno())
        try:
            os.link(temporary, target)
        except FileExistsError:
            existing = json.loads(target.read_text(encoding="utf-8"))
            if any(existing[key] != assignment[key] for key in ("assignment_id", "cve", "target")):
                raise ValueError("Assignment ID does not match the existing job")
        directory = os.open(inbox, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)
print(json.dumps({"assignment_id": identifier, "status": "accepted"}))
