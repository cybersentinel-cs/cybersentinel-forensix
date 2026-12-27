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
    destination = Path(signature_path)
    if destination.is_symlink():
        raise ForensicError("Signature output must not be a symbolic link.")
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(
            destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        try:
            encoded = (_canonical_bytes(document) + b"\\n")
            written = os.write(descriptor, encoded)
            if written != len(encoded):
                raise OSError("Incomplete signature file write.")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except FileExistsError as exc:
        raise ForensicError(f"Signature output already exists: {destination}") from exc
    except OSError as exc:
        raise ForensicError(f"Unable to write signature file: {exc}") from exc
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
    if document.get("schema_version") != SCHEMA_VERSION:
        raise ForensicError("Unsupported signature schema version.")
    if document.get("algorithm") != ALGORITHM:
        raise ForensicError("Unsupported signature algorithm.")
    supplied_digest = document.get("manifest_sha256")
    supplied_signature = document.get("signature")
    if not isinstance(supplied_digest, str) or not isinstance(supplied_signature, str):
        raise ForensicError("Signature document is missing required fields.")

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
