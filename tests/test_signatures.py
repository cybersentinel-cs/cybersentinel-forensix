import json

import pytest

from cybersentinel_forensix.core import ForensicError
from cybersentinel_forensix.custody import append_custody_event, initialize_custody_log
from cybersentinel_forensix.signatures import (
    sign_custody_log,
    sign_manifest,
    verify_custody_log_signature,
    verify_manifest_signature,
)


def _fixture(tmp_path):
    manifest = tmp_path / "case.json"
    manifest.write_text('{"case_id":"CASE-1","files":[]}\n', encoding="utf-8")
    key = tmp_path / "secret.key"
    key.write_bytes(b"K" * 32)
    signature = tmp_path / "case.json.sig"
    return manifest, key, signature


def test_sign_and_verify_manifest(tmp_path):
    manifest, key, signature = _fixture(tmp_path)
    signed = sign_manifest(manifest, key, signature)
    assert signed["algorithm"] == "HMAC-SHA256"
    assert signature.stat().st_mode & 0o077 == 0
    assert verify_manifest_signature(manifest, key, signature)["status"] == "verified"


def test_signature_detects_manifest_modification(tmp_path):
    manifest, key, signature = _fixture(tmp_path)
    sign_manifest(manifest, key, signature)
    manifest.write_text('{"case_id":"CASE-1","files":[{"path":"changed"}]}', encoding="utf-8")
    with pytest.raises(ForensicError, match="digest"):
        verify_manifest_signature(manifest, key, signature)


def test_signature_rejects_wrong_key(tmp_path):
    manifest, key, signature = _fixture(tmp_path)
    sign_manifest(manifest, key, signature)
    wrong_key = tmp_path / "wrong.key"
    wrong_key.write_bytes(b"X" * 32)
    with pytest.raises(ForensicError, match="verification failed"):
        verify_manifest_signature(manifest, wrong_key, signature)


def test_signature_rejects_short_key(tmp_path):
    manifest, _, signature = _fixture(tmp_path)
    short_key = tmp_path / "short.key"
    short_key.write_bytes(b"short")
    with pytest.raises(ForensicError, match="at least 32 bytes"):
        sign_manifest(manifest, short_key, signature)


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"schema_version": 1},
        {
            "schema_version": True,
            "algorithm": "HMAC-SHA256",
            "manifest_sha256": "a" * 64,
            "signature": "b" * 64,
        },
        {
            "schema_version": 1,
            "algorithm": "unknown",
            "manifest_sha256": "a" * 64,
            "signature": "b" * 64,
        },
        {
            "schema_version": 1,
            "algorithm": "HMAC-SHA256",
            "manifest_sha256": "z" * 64,
            "signature": "b" * 64,
        },
        {
            "schema_version": 1,
            "algorithm": "HMAC-SHA256",
            "manifest_sha256": "a" * 64,
            "signature": "b" * 64,
            "extra": True,
        },
    ],
)
def test_reject_malformed_signature_documents(tmp_path, document):
    manifest, key, signature = _fixture(tmp_path)
    signature.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ForensicError):
        verify_manifest_signature(manifest, key, signature)


def test_signature_output_never_overwrites_existing_file(tmp_path):
    manifest, key, signature = _fixture(tmp_path)
    signature.write_text("preserve", encoding="utf-8")
    with pytest.raises(ForensicError, match="already exists"):
        sign_manifest(manifest, key, signature)
    assert signature.read_text(encoding="utf-8") == "preserve"


def test_reject_symlink_key(tmp_path):
    manifest, key, signature = _fixture(tmp_path)
    link = tmp_path / "key-link"
    try:
        link.symlink_to(key)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available.")
    with pytest.raises(ForensicError, match="regular file"):
        sign_manifest(manifest, link, signature)



def test_sign_and_verify_custody_log(tmp_path):
    log = tmp_path / "custody.jsonl"
    initialize_custody_log(log)
    append_custody_event(log, "CASE-1", "Analyst", "collection", "disk-01")
    key = tmp_path / "secret.key"
    key.write_bytes(b"K" * 32)
    signature = tmp_path / "custody.sig.json"
    signed = sign_custody_log(log, key, signature)
    assert signed["algorithm"] == "HMAC-SHA256"
    assert verify_custody_log_signature(log, key, signature)["status"] == "verified"


def test_custody_signature_detects_log_modification(tmp_path):
    log = tmp_path / "custody.jsonl"
    initialize_custody_log(log)
    append_custody_event(log, "CASE-1", "Analyst", "collection", "disk-01")
    key = tmp_path / "secret.key"
    key.write_bytes(b"K" * 32)
    signature = tmp_path / "custody.sig.json"
    sign_custody_log(log, key, signature)
    log.write_text("", encoding="utf-8")
    with pytest.raises(ForensicError, match="digest"):
        verify_custody_log_signature(log, key, signature)


def test_cannot_sign_invalid_custody_log(tmp_path):
    log = tmp_path / "custody.jsonl"
    log.write_text("{broken}\n", encoding="utf-8")
    key = tmp_path / "secret.key"
    key.write_bytes(b"K" * 32)
    signature = tmp_path / "custody.sig.json"
    with pytest.raises(ForensicError, match="Invalid custody event JSON"):
        sign_custody_log(log, key, signature)
    assert not signature.exists()
