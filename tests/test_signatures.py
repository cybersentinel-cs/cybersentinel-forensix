import json

import pytest

from cybersentinel_forensix.core import ForensicError
from cybersentinel_forensix.signatures import sign_manifest, verify_manifest_signature


def test_sign_and_verify_manifest(tmp_path):
    manifest = tmp_path / "case.json"
    manifest.write_text('{"case_id":"CASE-1"}')
    key = tmp_path / "hmac.key"
    key.write_bytes(b"K" * 32)
    signature = tmp_path / "case.sig.json"

    signed = sign_manifest(manifest, key, signature)
    assert signed["algorithm"] == "HMAC-SHA256"
    result = verify_manifest_signature(manifest, key, signature)
    assert result["status"] == "verified"


def test_manifest_tampering_is_detected(tmp_path):
    manifest = tmp_path / "case.json"
    manifest.write_text('{"case_id":"CASE-1"}')
    key = tmp_path / "hmac.key"
    key.write_bytes(b"K" * 32)
    signature = tmp_path / "case.sig.json"
    sign_manifest(manifest, key, signature)

    manifest.write_text('{"case_id":"CASE-2"}')
    with pytest.raises(ForensicError, match="digest"):
        verify_manifest_signature(manifest, key, signature)


def test_wrong_key_is_rejected(tmp_path):
    manifest = tmp_path / "case.json"
    manifest.write_text("{}")
    key = tmp_path / "hmac.key"
    key.write_bytes(b"A" * 32)
    wrong_key = tmp_path / "wrong.key"
    wrong_key.write_bytes(b"B" * 32)
    signature = tmp_path / "case.sig.json"
    sign_manifest(manifest, key, signature)
    with pytest.raises(ForensicError, match="verification failed"):
        verify_manifest_signature(manifest, wrong_key, signature)


def test_short_key_is_rejected(tmp_path):
    manifest = tmp_path / "case.json"
    manifest.write_text("{}")
    key = tmp_path / "short.key"
    key.write_bytes(b"short")
    with pytest.raises(ForensicError, match="at least 32 bytes"):
        sign_manifest(manifest, key, tmp_path / "case.sig.json")


def test_signature_output_is_not_overwritten(tmp_path):
    manifest = tmp_path / "case.json"
    manifest.write_text("{}")
    key = tmp_path / "hmac.key"
    key.write_bytes(b"K" * 32)
    signature = tmp_path / "case.sig.json"
    signature.write_text("keep")
    with pytest.raises(ForensicError, match="already exists"):
        sign_manifest(manifest, key, signature)
    assert signature.read_text() == "keep"


def test_malformed_signature_document_is_rejected(tmp_path):
    manifest = tmp_path / "case.json"
    manifest.write_text("{}")
    key = tmp_path / "hmac.key"
    key.write_bytes(b"K" * 32)
    signature = tmp_path / "case.sig.json"
    signature.write_text(json.dumps(["not", "an", "object"]))
    with pytest.raises(ForensicError, match="JSON object"):
        verify_manifest_signature(manifest, key, signature)
