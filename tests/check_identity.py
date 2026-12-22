"""Independent reference for action/2. Only reads the pinned, public fixtures."""

import hashlib
import json
from pathlib import Path


def identity(proposal):
    identity_fields = {
        "schema_version": "qsol-chatgpt-action/2",
        "kind": proposal["kind"],
        "args": ordered(proposal.get("args", {})),
        "requested_by": proposal.get("requested_by", "agent"),
        "credential_handles": sorted(set(proposal.get("credential_handles", []))),
    }
    encoded = json.dumps(identity_fields, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def ordered(value):
    if isinstance(value, dict):
        return {key: ordered(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [ordered(item) for item in value]
    return value


if __name__ == "__main__":
    path = Path(__file__).with_name("fixtures") / "identity.json"
    fixtures = json.loads(path.read_text(encoding="utf-8"))
    if len(fixtures) != 5:
        raise SystemExit("Missing identity fixtures")
    for index, row in enumerate(fixtures):
        if identity(row["proposal"]) != row["action_id"]:
            raise SystemExit(f"Identity mismatch at fixture {index}")
    print(f"Verified {len(fixtures)} action/2 identities in Python")
