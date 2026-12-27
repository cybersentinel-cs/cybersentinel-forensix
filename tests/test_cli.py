import json

import pytest

from cybersentinel_forensix.cli import main
from cybersentinel_forensix.core import collect_case


def test_cli_collect_verify_and_timeline(monkeypatch, tmp_path, capsys):
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "note.txt").write_text("evidence")
    manifest = tmp_path / "case.json"

    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-forensix", "collect", str(root), "--case-id", "CASE-CLI",
            "--operator", "Analyst", "--output", str(manifest),
        ],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["files"] == 1

    monkeypatch.setattr(
        "sys.argv",
        ["cs-forensix", "verify", str(root), "--manifest", str(manifest)],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["status"] == "verified"

    output = tmp_path / "timeline.csv"
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-forensix", "timeline", "--manifest", str(manifest),
            "--format", "csv", "--output", str(output),
        ],
    )
    assert main() == 0
    assert "note.txt" in output.read_text()


def test_cli_returns_one_when_evidence_changes(monkeypatch, tmp_path, capsys):
    root = tmp_path / "evidence"
    root.mkdir()
    sample = root / "file.txt"
    sample.write_text("before")
    manifest = tmp_path / "case.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-forensix", "collect", str(root), "--case-id", "CASE-CHG",
            "--operator", "Analyst", "--output", str(manifest),
        ],
    )
    assert main() == 0
    capsys.readouterr()
    sample.write_text("after")
    monkeypatch.setattr(
        "sys.argv", ["cs-forensix", "verify", str(root), "--manifest", str(manifest)]
    )
    assert main() == 1
    assert json.loads(capsys.readouterr().out)["modified"] == ["file.txt"]


def test_cli_reports_invalid_manifest(monkeypatch, tmp_path, capsys):
    manifest = tmp_path / "bad.json"
    manifest.write_text("{}")
    monkeypatch.setattr(
        "sys.argv",
        ["cs-forensix", "timeline", "--manifest", str(manifest)],
    )
    assert main() == 2
    assert "Error:" in capsys.readouterr().err


def test_cli_module_entrypoint(monkeypatch):
    import runpy

    monkeypatch.setattr("cybersentinel_forensix.cli.main", lambda: 8)
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("cybersentinel_forensix.__main__", run_name="__main__")
    assert exc_info.value.code == 8



def test_cli_timeline_json_to_stdout(monkeypatch, tmp_path, capsys):
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "sample.txt").write_text("content")
    manifest = tmp_path / "case.json"
    manifest.write_text(
        json.dumps(collect_case(root, "CASE-JSON", "Analyst").to_dict())
    )
    monkeypatch.setattr(
        "sys.argv",
        ["cs-forensix", "timeline", "--manifest", str(manifest), "--format", "json"],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)[0]["path"] == "sample.txt"


def test_cli_reports_timeline_write_error(monkeypatch, tmp_path, capsys):
    from pathlib import Path

    manifest = tmp_path / "case.json"
    manifest.write_text(json.dumps({"schema_version": 1, "files": []}))

    def fail_write(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(Path, "write_text", fail_write)
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-forensix", "timeline", "--manifest", str(manifest),
            "--output", str(tmp_path / "timeline.json"),
        ],
    )
    assert main() == 2
    assert "disk full" in capsys.readouterr().err


def test_cli_direct_module_entrypoint(monkeypatch, tmp_path):
    import runpy

    manifest = tmp_path / "case.json"
    manifest.write_text(json.dumps({"schema_version": 1, "files": []}))
    monkeypatch.setattr(
        "sys.argv",
        ["cs-forensix", "timeline", "--manifest", str(manifest)],
    )
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("cybersentinel_forensix.cli", run_name="__main__")
    assert exc_info.value.code == 0


def test_cli_sign_and_verify_manifest(monkeypatch, tmp_path, capsys):
    manifest = tmp_path / "case.json"
    manifest.write_text('{"case_id":"CASE-SIGN"}')
    key = tmp_path / "hmac.key"
    key.write_bytes(b"S" * 32)
    signature = tmp_path / "case.sig.json"

    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-forensix", "custody", "sign", "--manifest", str(manifest),
            "--key", str(key), "--output", str(signature),
        ],
    )
    assert main() == 0
    signed_output = capsys.readouterr().out
    assert signed_output.endswith("\n")
    assert json.loads(signed_output)["status"] == "signed"

    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-forensix", "custody", "verify-signature", "--manifest", str(manifest),
            "--key", str(key), "--signature", str(signature),
        ],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["status"] == "verified"



def test_cli_sign_and_verify_custody_log(monkeypatch, tmp_path, capsys):
    log = tmp_path / "custody.jsonl"
    key = tmp_path / "hmac.key"
    key.write_bytes(b"S" * 32)
    signature = tmp_path / "custody.sig.json"

    monkeypatch.setattr(
        "sys.argv",
        ["cs-forensix", "custody", "init", "--output", str(log)],
    )
    assert main() == 0
    capsys.readouterr()

    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-forensix", "custody", "add", "--log", str(log),
            "--case-id", "CASE-LOG", "--actor", "Analyst",
            "--action", "collection", "--item", "disk-01",
        ],
    )
    assert main() == 0
    capsys.readouterr()

    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-forensix", "custody", "sign-log", "--log", str(log),
            "--key", str(key), "--output", str(signature),
        ],
    )
    assert main() == 0
    signed = json.loads(capsys.readouterr().out)
    assert signed["status"] == "signed"

    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-forensix", "custody", "verify-log-signature", "--log", str(log),
            "--key", str(key), "--signature", str(signature),
        ],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["status"] == "verified"


def test_cli_collect_writes_normalized_integration_report(monkeypatch, tmp_path, capsys):
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "sample.txt").write_text("forensic evidence")
    manifest = tmp_path / "case.json"
    integration = tmp_path / "integration.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-forensix", "collect", str(root),
            "--case-id", "CASE-INTEGRATION",
            "--operator", "Analyst",
            "--output", str(manifest),
            "--integration-output", str(integration),
        ],
    )
    assert main() == 0
    capsys.readouterr()
    report = json.loads(integration.read_text())
    assert report["schema_version"] == "1.0"
    assert report["report_type"] == "digital_forensics"
    assert report["case_id"] == "CASE-INTEGRATION"
    assert report["summary"]["file_count"] == 1
    assert report["artifacts"][0]["reference"] == "sample.txt"
    assert report["artifacts"][0]["role"] == "evidence"
    assert "source_root" not in report["data"]
