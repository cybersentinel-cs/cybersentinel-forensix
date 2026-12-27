import json

import pytest

from cybersentinel_forensix.core import (
    ForensicError,
    _collect_file,
    _enumerate_files,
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



def test_skip_symlink_files_inside_evidence_directory(tmp_path):
    root = tmp_path / "evidence"
    root.mkdir()
    target = root / "real.txt"
    target.write_text("evidence")
    link = root / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available.")
    manifest = collect_case(root, "CASE-SYMLINK", "Analyst")
    assert [item.path for item in manifest.files] == ["real.txt"]


def test_reject_manifest_path_equal_to_single_evidence_file(tmp_path):
    target = tmp_path / "important.bin"
    target.write_bytes(b"original evidence")
    with pytest.raises(ForensicError, match="cannot overwrite"):
        collect_case(target, "CASE-OVERWRITE", "Analyst", exclude_path=target)
    assert target.read_bytes() == b"original evidence"


def test_enforce_file_count_limit_during_traversal(monkeypatch, tmp_path):
    import cybersentinel_forensix.core as core

    root = tmp_path / "many"
    root.mkdir()
    (root / "one.txt").write_text("1")
    (root / "two.txt").write_text("2")
    monkeypatch.setattr(core, "MAX_FILES", 1)
    with pytest.raises(ForensicError, match="file limit"):
        collect_case(root, "CASE-LIMIT", "Analyst")


def test_collection_does_not_modify_evidence(tmp_path):
    root = tmp_path / "evidence"
    root.mkdir()
    sample = root / "note.txt"
    sample.write_bytes(b"do not modify")
    before = sample.read_bytes()
    collect_case(root, "CASE-READONLY", "Analyst")
    assert sample.read_bytes() == before



def test_enumerate_files_rejects_missing_and_symlink_targets(tmp_path):
    with pytest.raises(ForensicError, match="does not exist"):
        _enumerate_files(tmp_path / "missing")
    target = tmp_path / "target.txt"
    target.write_text("data")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available.")
    with pytest.raises(ForensicError, match="symbolic link"):
        _enumerate_files(link)


def test_enumerate_files_rejects_special_files(tmp_path):
    import os

    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO files are not supported.")
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ForensicError, match="regular file or directory"):
        _enumerate_files(fifo)


def test_collect_single_file_target(tmp_path):
    sample = tmp_path / "single.txt"
    sample.write_text("evidence")
    manifest = collect_case(sample, "CASE-SINGLE", "Analyst")
    assert len(manifest.files) == 1
    assert manifest.files[0].path == "single.txt"


def test_collect_file_wraps_read_error(monkeypatch, tmp_path):
    sample = tmp_path / "unreadable.txt"
    sample.write_text("evidence")

    def fail_open(*_args, **_kwargs):
        raise OSError("read denied")

    monkeypatch.setattr(type(sample), "open", fail_open)
    with pytest.raises(ForensicError, match="read denied"):
        _collect_file(tmp_path, sample)


def test_collect_file_detects_change_during_read(monkeypatch, tmp_path):
    sample = tmp_path / "changing.txt"
    sample.write_text("before")
    original_open = type(sample).open

    class MutatingReader:
        def __init__(self, handle):
            self.handle = handle
            self.mutated = False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.handle.close()

        def read(self, size):
            chunk = self.handle.read(size)
            if chunk and not self.mutated:
                self.mutated = True
                with original_open(sample, "wb") as writer:
                    writer.write(b"changed while collecting")
            return chunk

    def open_with_mutation(path, *args, **kwargs):
        return MutatingReader(original_open(path, *args, **kwargs))

    monkeypatch.setattr(type(sample), "open", open_with_mutation)
    with pytest.raises(ForensicError, match="changed during collection"):
        _collect_file(tmp_path, sample)


def test_write_manifest_cleans_temporary_file_on_replace_error(monkeypatch, tmp_path):
    import cybersentinel_forensix.core as core

    root = tmp_path / "evidence"
    root.mkdir()
    manifest = collect_case(root, "CASE-WRITE", "Analyst")
    destination = tmp_path / "case.json"

    def fail_replace(*_args):
        raise OSError("replace failed")

    monkeypatch.setattr(core.os, "replace", fail_replace)
    with pytest.raises(ForensicError, match="replace failed"):
        write_manifest(destination, manifest)
    assert list(tmp_path.glob(".case.json.*.tmp")) == []


@pytest.mark.parametrize(
    "payload",
    [
        {"schema_version": 1, "files": "not-a-list"},
        {"schema_version": 1, "files": ["not-an-object"]},
        {"schema_version": 1, "files": [{"path": "", "sha256": "a" * 64, "size_bytes": 1}]},
        {"schema_version": 1, "files": [{"path": "a", "sha256": "bad", "size_bytes": 1}]},
        {"schema_version": 1, "files": [{"path": "a", "sha256": "a" * 64, "size_bytes": True}]},
        {
            "schema_version": 1,
            "files": [
                {"path": "folder\\\\file", "sha256": "a" * 64, "size_bytes": 1}
            ],
        },
    ],
)
def test_load_manifest_rejects_invalid_file_records(tmp_path, payload):
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(payload))
    with pytest.raises(ForensicError):
        load_manifest(path)


def test_load_manifest_reports_missing_and_malformed_files(tmp_path):
    with pytest.raises(ForensicError, match="Unable to read"):
        load_manifest(tmp_path / "missing.json")
    path = tmp_path / "broken.json"
    path.write_text("{broken")
    with pytest.raises(ForensicError, match="Unable to read"):
        load_manifest(path)


def test_verify_case_rejects_missing_target(tmp_path):
    with pytest.raises(ForensicError, match="Invalid evidence target"):
        verify_case(tmp_path / "missing", {"files": [], "case_id": "CASE"})



def test_collect_file_rejects_non_regular_path(tmp_path):
    directory = tmp_path / "directory"
    directory.mkdir()
    with pytest.raises(ForensicError, match="Not a regular evidence file"):
        _collect_file(tmp_path, directory)


def test_case_manifest_uses_common_cybersentinel_envelope():
    from cybersentinel_forensix.models import CaseManifest

    payload = CaseManifest(
        case_id="CASE-1", operator="Analyst", source_root="/evidence",
        collection_time="2026-01-01T00:00:00+00:00",
    ).to_dict()
    assert payload["report_schema_version"] == "1.0"
    assert payload["report_type"] == "digital_forensics"
    assert payload["tool"] == "CyberSentinel ForensiX"
    assert payload["generated_at"]
    assert payload["collection_time"] == "2026-01-01T00:00:00+00:00"


def test_case_manifest_normalizes_to_suite_integration_report(tmp_path):
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "note.txt").write_text("evidence")
    manifest = collect_case(root, "CASE-SUITE", "Analyst")
    payload = manifest.to_integration_dict()
    assert payload["schema_version"] == "1.0"
    assert payload["report_type"] == "digital_forensics"
    assert payload["case_id"] == "CASE-SUITE"
    assert payload["summary"]["file_count"] == 1
    assert payload["artifacts"][0]["reference"] == "note.txt"
    assert "source_root" not in payload["data"]


def test_integration_report_rejects_invalid_case_id(tmp_path):
    root = tmp_path / "evidence"
    root.mkdir()
    manifest = collect_case(root, "CASE-VALID", "Analyst")
    manifest.case_id = " "
    with pytest.raises(ValueError, match="Case ID"):
        manifest.to_integration_dict()
