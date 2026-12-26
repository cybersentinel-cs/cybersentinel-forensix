import json

import pytest

from cybersentinel_forensix.core import (
    ForensicError,
    build_timeline,
    collect_case,
    detect_file_type,
    load_manifest,
    verify_case,
    write_manifest,
)


def test_detect_common_file_signatures():
    assert detect_file_type(b"%PDF-1.7") == "PDF document"
    assert detect_file_type(b"\x89PNG\r\n\x1a\nrest") == "PNG image"
    assert detect_file_type(b"unknown") == "Unknown"


def test_collect_case_and_exclude_manifest(tmp_path):
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "note.txt").write_text("evidence")
    manifest_path = root / "case.json"
    manifest = collect_case(
        root, "CASE-001", "Analyst", notes="Initial triage", exclude_path=manifest_path
    )
    assert len(manifest.files) == 1
    assert manifest.files[0].path == "note.txt"
    assert manifest.files[0].sha256
    assert manifest.files[0].detected_type == "Unknown"
    assert manifest.notes == "Initial triage"


def test_verify_clean_and_changed_case(tmp_path):
    root = tmp_path / "evidence"
    root.mkdir()
    sample = root / "sample.txt"
    sample.write_text("original")
    manifest = collect_case(root, "CASE-002", "Analyst").to_dict()
    assert verify_case(root, manifest)["status"] == "verified"
    sample.write_text("modified")
    result = verify_case(root, manifest)
    assert result["status"] == "changed"
    assert result["modified"] == ["sample.txt"]


def test_timeline_is_sorted(tmp_path):
    root = tmp_path / "timeline"
    root.mkdir()
    (root / "a.txt").write_text("A")
    (root / "b.txt").write_text("B")
    manifest = collect_case(root, "CASE-003", "Analyst").to_dict()
    timeline = build_timeline(manifest)
    assert len(timeline) == 2
    assert timeline == sorted(timeline, key=lambda item: (item["mtime_utc"], item["path"]))


def test_manifest_round_trip(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    (root / "file.txt").write_text("content")
    manifest = collect_case(root, "CASE-004", "Analyst")
    path = tmp_path / "case.json"
    write_manifest(path, manifest)
    loaded = load_manifest(path)
    assert loaded["case_id"] == "CASE-004"
    assert verify_case(root, loaded)["status"] == "verified"


def test_reject_invalid_case_metadata_and_target(tmp_path):
    with pytest.raises(ForensicError):
        collect_case(tmp_path, "", "Analyst")
    with pytest.raises(ForensicError):
        collect_case(tmp_path, "CASE-005", "")
    with pytest.raises(ForensicError):
        collect_case(tmp_path / "missing", "CASE-005", "Analyst")


def test_reject_invalid_manifest(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{}")
    with pytest.raises(ForensicError):
        load_manifest(path)
    path.write_text(json.dumps({
        "schema_version": 1,
        "files": [{"path": "../escape", "sha256": "a" * 64, "size_bytes": 1}],
    }))
    with pytest.raises(ForensicError, match="Unsafe"):
        load_manifest(path)


def test_reject_duplicate_manifest_paths(tmp_path):
    path = tmp_path / "duplicate.json"
    record = {"path": "same.txt", "sha256": "a" * 64, "size_bytes": 1}
    path.write_text(json.dumps({"schema_version": 1, "files": [record, record]}))
    with pytest.raises(ForensicError, match="Duplicate"):
        load_manifest(path)


def test_reject_symlink_target(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("evidence")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available.")
    with pytest.raises(ForensicError):
        collect_case(link, "CASE-006", "Analyst")
