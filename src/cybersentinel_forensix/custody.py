"""Tamper-evident, append-only chain-of-custody event logs."""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cybersentinel_forensix.core import ForensicError

GENESIS_HASH = "0" * 64
ALLOWED_ACTIONS = {"collection", "transfer", "examination", "storage", "release"}


def _canonical_bytes(event: dict[str, Any]) -> bytes:
    return json.dumps(
        event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _event_digest(event: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(event)).hexdigest()


def initialize_custody_log(path_value: str | Path) -> None:
    """Create an empty custody log without overwriting an existing file."""
    path = Path(path_value)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
    except FileExistsError as exc:
        raise ForensicError(f"Custody log already exists: {path}") from exc
    except OSError as exc:
        raise ForensicError(f"Unable to initialize custody log: {exc}") from exc


def append_custody_event(
    path_value: str | Path,
    case_id: str,
    actor: str,
    action: str,
    item: str = "",
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one hash-linked custody event and fsync it to disk."""
    path = Path(path_value)
    if not path.is_file() or path.is_symlink():
        raise ForensicError("Custody log must be an existing regular file.")
    if not case_id.strip() or not actor.strip():
        raise ForensicError("Case ID and actor are required.")
    if action not in ALLOWED_ACTIONS:
        raise ForensicError(f"Unsupported custody action: {action}")
    if details is not None and not isinstance(details, dict):
        raise ForensicError("Custody event details must be a JSON object.")

    history = verify_custody_log(path)
    if history["status"] != "valid":
        raise ForensicError("Cannot append to an invalid custody log.")
    if history["case_id"] and history["case_id"] != case_id:
        raise ForensicError("Case ID does not match the custody log.")

    event: dict[str, Any] = {
        "schema_version": 1,
        "sequence": history["event_count"] + 1,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "case_id": case_id,
        "actor": actor,
        "action": action,
        "item": item,
        "details": details or {},
        "previous_hash": history["last_hash"] or GENESIS_HASH,
    }
    event["event_hash"] = _event_digest(event)
    encoded = _canonical_bytes(event) + b"\n"
    try:
        descriptor = os.open(path, os.O_APPEND | os.O_WRONLY)
        try:
            written = os.write(descriptor, encoded)
            if written != len(encoded):
                raise OSError("Incomplete custody event write.")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise ForensicError(f"Unable to append custody event: {exc}") from exc
    return event


def verify_custody_log(path_value: str | Path) -> dict[str, Any]:
    """Validate JSONL structure, sequence, case consistency, and hash links."""
    path = Path(path_value)
    if path.is_symlink() or not path.is_file():
        raise ForensicError("Custody log must be an existing regular file.")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ForensicError(f"Unable to read custody log: {exc}") from exc

    previous_hash = GENESIS_HASH
    case_id = ""
    for expected_sequence, line in enumerate(lines, start=1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ForensicError(
                f"Invalid custody event JSON at line {expected_sequence}."
            ) from exc
        if not isinstance(event, dict):
            raise ForensicError(f"Custody event at line {expected_sequence} is not an object.")
        supplied_hash = event.get("event_hash")
        if not isinstance(supplied_hash, str) or len(supplied_hash) != 64:
            raise ForensicError(f"Invalid event hash at line {expected_sequence}.")
        unsigned = dict(event)
        unsigned.pop("event_hash", None)
        if _event_digest(unsigned) != supplied_hash:
            raise ForensicError(f"Event integrity check failed at line {expected_sequence}.")
        if event.get("schema_version") != 1:
            raise ForensicError(f"Unsupported event schema at line {expected_sequence}.")
        if event.get("sequence") != expected_sequence:
            raise ForensicError(f"Invalid event sequence at line {expected_sequence}.")
        if event.get("previous_hash") != previous_hash:
            raise ForensicError(f"Broken hash chain at line {expected_sequence}.")
        if event.get("action") not in ALLOWED_ACTIONS:
            raise ForensicError(f"Invalid custody action at line {expected_sequence}.")
        if not isinstance(event.get("case_id"), str) or not event["case_id"].strip():
            raise ForensicError(f"Invalid case ID at line {expected_sequence}.")
        if not isinstance(event.get("actor"), str) or not event["actor"].strip():
            raise ForensicError(f"Invalid actor at line {expected_sequence}.")
        if not isinstance(event.get("details"), dict):
            raise ForensicError(f"Invalid event details at line {expected_sequence}.")
        if case_id and event["case_id"] != case_id:
            raise ForensicError(f"Mixed case IDs at line {expected_sequence}.")
        case_id = event["case_id"]
        previous_hash = supplied_hash

    return {
        "status": "valid",
        "case_id": case_id,
        "event_count": len(lines),
        "last_hash": previous_hash if lines else "",
    }
