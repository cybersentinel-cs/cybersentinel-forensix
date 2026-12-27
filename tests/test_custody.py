import json

import pytest

from cybersentinel_forensix.core import ForensicError
from cybersentinel_forensix.custody import (
    append_custody_event,
    initialize_custody_log,
    verify_custody_log,
)


def test_initialize_and_append_hash_linked_events(tmp_path):
    path = tmp_path / "custody.jsonl"
    initialize_custody_log(path)
    first = append_custody_event(
        path, "CASE-100", "Analyst A", "collection", "disk-01",
        {"method": "read-only acquisition"},
    )
    second = append_custody_event(
        path, "CASE-100", "Analyst B", "transfer", "disk-01",
        {"recipient": "Evidence locker"},
    )
    assert first["sequence"] == 1
    assert second["sequence"] == 2
    assert second["previous_hash"] == first["event_hash"]
    assert verify_custody_log(path)["event_count"] == 2


def test_empty_log_is_valid(tmp_path):
    path = tmp_path / "empty.jsonl"
    initialize_custody_log(path)
    assert verify_custody_log(path)["status"] == "valid"


def test_initialize_never_overwrites_existing_log(tmp_path):
    path = tmp_path / "existing.jsonl"
    path.write_text("preserve")
    with pytest.raises(ForensicError, match="already exists"):
        initialize_custody_log(path)
    assert path.read_text() == "preserve"


@pytest.mark.parametrize("action", ["collection", "transfer", "examination", "storage", "release"])
def test_supported_custody_actions(tmp_path, action):
    path = tmp_path / "events.jsonl"
    initialize_custody_log(path)
    append_custody_event(path, "CASE-101", "Analyst", action)
    assert verify_custody_log(path)["event_count"] == 1


def test_reject_invalid_actor_case_and_action(tmp_path):
    path = tmp_path / "events.jsonl"
    initialize_custody_log(path)
    with pytest.raises(ForensicError, match="required"):
        append_custody_event(path, "CASE", "", "collection")
    with pytest.raises(ForensicError, match="required"):
        append_custody_event(path, "", "Analyst", "collection")
    with pytest.raises(ForensicError, match="Unsupported"):
        append_custody_event(path, "CASE", "Analyst", "delete")


def test_reject_case_id_mismatch(tmp_path):
    path = tmp_path / "events.jsonl"
    initialize_custody_log(path)
    append_custody_event(path, "CASE-A", "Analyst", "collection")
    with pytest.raises(ForensicError, match="does not match"):
        append_custody_event(path, "CASE-B", "Analyst", "transfer")


def test_detect_modified_event(tmp_path):
    path = tmp_path / "events.jsonl"
    initialize_custody_log(path)
    append_custody_event(path, "CASE", "Analyst", "collection")
    event = json.loads(path.read_text())
    event["actor"] = "Changed"
    path.write_text(json.dumps(event) + "\n")
    with pytest.raises(ForensicError, match="integrity"):
        verify_custody_log(path)


def test_detect_deleted_middle_event(tmp_path):
    path = tmp_path / "events.jsonl"
    initialize_custody_log(path)
    append_custody_event(path, "CASE", "Analyst", "collection")
    append_custody_event(path, "CASE", "Analyst", "transfer")
    append_custody_event(path, "CASE", "Analyst", "storage")
    lines = path.read_text().splitlines()
    path.write_text(lines[0] + "\n" + lines[2] + "\n")
    with pytest.raises(ForensicError, match="sequence|hash chain"):
        verify_custody_log(path)


def test_detect_truncated_and_malformed_log(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("{broken}\n")
    with pytest.raises(ForensicError, match="Invalid custody event JSON"):
        verify_custody_log(path)


def test_reject_mixed_case_ids_even_with_recomputed_hash(tmp_path):
    from cybersentinel_forensix.custody import _event_digest

    path = tmp_path / "events.jsonl"
    initialize_custody_log(path)
    append_custody_event(path, "CASE-A", "Analyst", "collection")
    event = append_custody_event(path, "CASE-A", "Analyst", "transfer")
    event["case_id"] = "CASE-B"
    event.pop("event_hash")
    event["event_hash"] = _event_digest(event)
    lines = path.read_text().splitlines()
    lines[-1] = json.dumps(event)
    path.write_text("\n".join(lines) + "\n")
    with pytest.raises(ForensicError, match="Mixed case IDs"):
        verify_custody_log(path)


def test_reject_non_object_details(tmp_path):
    path = tmp_path / "events.jsonl"
    initialize_custody_log(path)
    with pytest.raises(ForensicError, match="JSON object"):
        append_custody_event(path, "CASE", "Analyst", "collection", details=["bad"])
