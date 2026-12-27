"""HMAC-SHA256 signing and verification for evidence manifests.

HMAC provides integrity and shared-secret authentication. It is not a
public-key signature and cannot provide non-repudiation.
"""

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

from cybersentinel_forensix.core import ForensicError
from cybersentinel_forensix.custody import verify_custody_log

SCHEMA_VERSION = 1
ALGORITHM = "HMAC-SHA256"
MINIMUM_KEY_BYTES = 32


def _canonical_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _read_regular_file(path_value: str | Path, label: str) -> bytes:
    path = Path(path_value)
    if path.is_symlink() or not path.is_file():
        raise ForensicError(f"{label} must be an existing regular file.")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ForensicError(f"Unable to read {label.lower()}: {exc}") from exc


def _write_new_file(path_value: str | Path, content: bytes, label: str) -> None:
    destination = Path(path_value)
    if destination.is_symlink():
        raise ForensicError(f"{label} output must not be a symbolic link.")
    descriptor = None
    created = False
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(
            destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        created = True
        remaining = memoryview(content)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0:
                raise OSError("Incomplete file write.")
            remaining = remaining[written:]
        os.fsync(descriptor)
    except FileExistsError as exc:
        raise ForensicError(f"{label} output already exists: {destination}") from exc
    except OSError as exc:
        raise ForensicError(f"Unable to write {label.lower()} output: {exc}") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if created and destination.exists():
            try:
                if destination.stat().st_size != len(content):
                    destination.unlink()
            except OSError:
                pass


def _load_key(path_value: str | Path) -> bytes:
    key = _read_regular_file(path_value, "HMAC key file")
    if len(key) < MINIMUM_KEY_BYTES:
        raise ForensicError(
            f"HMAC key must contain at least {MINIMUM_KEY_BYTES} bytes."
        )
    return key


def sign_manifest(
    manifest_path: str | Path, key_path: str | Path, signature_path: str | Path
) -> dict[str, str | int]:
    """Sign exact manifest bytes and create a new JSON signature sidecar."""
    manifest = _read_regular_file(manifest_path, "Manifest")
    key = _load_key(key_path)
    payload: dict[str, str | int] = {
        "schema_version": SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
    }
    signature = hmac.new(key, _canonical_bytes(payload), hashlib.sha256).hexdigest()
    document = {**payload, "signature": signature}
    _write_new_file(signature_path, _canonical_bytes(document) + b"\n", "Signature")
    return document


def verify_manifest_signature(
    manifest_path: str | Path, key_path: str | Path, signature_path: str | Path
) -> dict[str, str | bool]:
    """Verify the HMAC sidecar and the exact bytes of an evidence manifest."""
    manifest = _read_regular_file(manifest_path, "Manifest")
    key = _load_key(key_path)
    raw_signature = _read_regular_file(signature_path, "Signature file")
    try:
        document = json.loads(raw_signature)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise ForensicError("Signature file is not valid UTF-8 JSON.") from exc
    if not isinstance(document, dict):
        raise ForensicError("Signature document must be a JSON object.")
    if set(document) != {
        "schema_version", "algorithm", "manifest_sha256", "signature"
    }:
        raise ForensicError("Signature document has missing or unsupported fields.")
    schema_version = document.get("schema_version")
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise ForensicError("Unsupported signature schema version.")
    if document.get("algorithm") != ALGORITHM:
        raise ForensicError("Unsupported signature algorithm.")
    supplied_digest = document.get("manifest_sha256")
    supplied_signature = document.get("signature")
    if (
        not isinstance(supplied_digest, str)
        or len(supplied_digest) != 64
        or not isinstance(supplied_signature, str)
        or len(supplied_signature) != 64
    ):
        raise ForensicError("Signature document is missing valid digest or signature fields.")
    try:
        bytes.fromhex(supplied_digest)
        bytes.fromhex(supplied_signature)
    except ValueError as exc:
        raise ForensicError("Signature digest and value must be hexadecimal.") from exc

    actual_digest = hashlib.sha256(manifest).hexdigest()
    if not hmac.compare_digest(actual_digest, supplied_digest):
        raise ForensicError("Manifest digest does not match the signed manifest.")
    payload = {
        "schema_version": SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "manifest_sha256": supplied_digest,
    }
    expected_signature = hmac.new(
        key, _canonical_bytes(payload), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected_signature, supplied_signature):
        raise ForensicError("Manifest signature verification failed.")
    return {"status": "verified", "algorithm": ALGORITHM, "manifest_sha256": actual_digest}



def sign_custody_log(
    log_path: str | Path, key_path: str | Path, signature_path: str | Path
) -> dict[str, str | int]:
    """Sign exact custody-log bytes and create a new JSON signature sidecar."""
    verify_custody_log(log_path)
    log_bytes = _read_regular_file(log_path, "Custody log")
    key = _load_key(key_path)
    payload: dict[str, str | int] = {
        "schema_version": SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "custody_log_sha256": hashlib.sha256(log_bytes).hexdigest(),
    }
    signature = hmac.new(key, _canonical_bytes(payload), hashlib.sha256).hexdigest()
    document = {**payload, "signature": signature}
    _write_new_file(
        signature_path, _canonical_bytes(document) + b"\n", "Custody log signature"
    )
    return document


def verify_custody_log_signature(
    log_path: str | Path, key_path: str | Path, signature_path: str | Path
) -> dict[str, str | bool]:
    """Verify the HMAC sidecar and the exact bytes of a custody event log."""
    log_bytes = _read_regular_file(log_path, "Custody log")
    key = _load_key(key_path)
    raw_signature = _read_regular_file(signature_path, "Signature file")
    try:
        document = json.loads(raw_signature)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise ForensicError("Signature file is not valid UTF-8 JSON.") from exc
    if not isinstance(document, dict):
        raise ForensicError("Signature document must be a JSON object.")
    if set(document) != {
        "schema_version", "algorithm", "custody_log_sha256", "signature"
    }:
        raise ForensicError("Signature document has missing or unsupported fields.")
    schema_version = document.get("schema_version")
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise ForensicError("Unsupported signature schema version.")
    if document.get("algorithm") != ALGORITHM:
        raise ForensicError("Unsupported signature algorithm.")
    supplied_digest = document.get("custody_log_sha256")
    supplied_signature = document.get("signature")
    if (
        not isinstance(supplied_digest, str)
        or len(supplied_digest) != 64
        or not isinstance(supplied_signature, str)
        or len(supplied_signature) != 64
    ):
        raise ForensicError("Signature document is missing valid digest or signature fields.")
    try:
        bytes.fromhex(supplied_digest)
        bytes.fromhex(supplied_signature)
    except ValueError as exc:
        raise ForensicError("Signature digest and value must be hexadecimal.") from exc

    actual_digest = hashlib.sha256(log_bytes).hexdigest()
    if not hmac.compare_digest(actual_digest, supplied_digest):
        raise ForensicError("Custody log digest does not match the signed log.")
    payload = {
        "schema_version": SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "custody_log_sha256": supplied_digest,
    }
    expected_signature = hmac.new(
        key, _canonical_bytes(payload), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected_signature, supplied_signature):
        raise ForensicError("Custody log signature verification failed.")
    return {
        "status": "verified",
        "algorithm": ALGORITHM,
        "custody_log_sha256": actual_digest,
    }
