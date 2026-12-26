"""Evidence collection, manifest validation, verification, and timeline generation."""

import hashlib
import json
import os
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from cybersentinel_forensix.models import CaseManifest, EvidenceFile, utc_timestamp

MAX_FILES = 100_000
_CHUNK_SIZE = 1024 * 1024
_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image"),
    (b"GIF89a", "GIF image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b", "GZIP archive"),
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "Windows PE or DOS executable"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound document"),
)


class ForensicError(ValueError):
    """Raised when evidence collection or manifest handling fails."""


def detect_file_type(header: bytes) -> str:
    """Identify a small set of common file formats from their magic bytes."""
    for signature, label in _SIGNATURES:
        if header.startswith(signature):
            return label
    return "Unknown"


def _enumerate_files(target: Path, exclude_path: Path | None = None) -> list[Path]:
    if target.is_symlink():
        raise ForensicError("The evidence target cannot be a symbolic link.")
    if not target.exists():
        raise ForensicError(f"Evidence target does not exist: {target}")
    if target.is_file():
        candidates = [target]
    elif target.is_dir():
        candidates = []
        for item in target.rglob("*"):
            if item.is_symlink():
                continue
            if item.is_file():
                candidates.append(item)
                if len(candidates) > MAX_FILES:
                    raise ForensicError(
                        f"Evidence target exceeds the {MAX_FILES}-file limit."
                    )
    else:
        raise ForensicError("Evidence target must be a regular file or directory.")

    excluded = exclude_path.resolve(strict=False) if exclude_path else None
    files = [
        item for item in candidates
        if excluded is None or item.resolve(strict=False) != excluded
    ]
    if len(files) > MAX_FILES:
        raise ForensicError(f"Evidence target exceeds the {MAX_FILES}-file limit.")
    return sorted(files, key=lambda item: item.as_posix())


def _relative_path(target: Path, item: Path) -> str:
    if target.is_file():
        return item.name
    return item.relative_to(target).as_posix()


def _collect_file(target: Path, path: Path) -> EvidenceFile:
    if path.is_symlink() or not path.is_file():
        raise ForensicError(f"Not a regular evidence file: {path}")
    try:
        before = path.stat()
        digest = hashlib.sha256()
        header = b""
        with path.open("rb") as handle:
            while chunk := handle.read(_CHUNK_SIZE):
                if len(header) < 32:
                    header += chunk[:32 - len(header)]
                digest.update(chunk)
        after = path.stat()
    except OSError as exc:
        raise ForensicError(f"Unable to read evidence file {path}: {exc}") from exc

    if (
        before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or before.st_ino != after.st_ino
        or before.st_dev != after.st_dev
    ):
        raise ForensicError(f"Evidence file changed during collection: {path}")

    relative = _relative_path(target, path)
    return EvidenceFile(
        path=relative,
        size_bytes=after.st_size,
        sha256=digest.hexdigest(),
        extension=path.suffix.lower(),
        detected_type=detect_file_type(header),
        mode_octal=oct(stat.S_IMODE(after.st_mode)),
        mtime_utc=utc_timestamp(after.st_mtime),
        ctime_utc=utc_timestamp(after.st_ctime),
    )


def collect_case(
    target_value: str | Path,
    case_id: str,
    operator: str,
    notes: str = "",
    exclude_path: str | Path | None = None,
) -> CaseManifest:
    """Create a metadata and hash inventory without modifying evidence files."""
    if not case_id.strip() or not operator.strip():
        raise ForensicError("Case ID and operator are required.")
    target = Path(target_value)
    if not target.exists() or target.is_symlink():
        raise ForensicError(f"Invalid evidence target: {target}")
    target = target.resolve()
    exclude = Path(exclude_path).resolve(strict=False) if exclude_path else None
    if target.is_file() and exclude == target:
        raise ForensicError("The manifest path cannot overwrite the evidence file.")
    files = _enumerate_files(target, exclude)
    records = [_collect_file(target, item) for item in files]
    return CaseManifest(
        case_id=case_id,
        operator=operator,
        source_root=str(target),
        collection_time=datetime.now(timezone.utc).isoformat(),
        files=records,
        notes=notes,
    )


def write_manifest(path_value: str | Path, manifest: CaseManifest) -> None:
    """Write a case manifest atomically."""
    path = Path(path_value)
    temporary_name = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.",
            suffix=".tmp", delete=False
        ) as handle:
            temporary_name = handle.name
            json.dump(manifest.to_dict(), handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
    except OSError as exc:
        raise ForensicError(f"Unable to write case manifest: {exc}") from exc
    finally:
        if temporary_name and os.path.exists(temporary_name):
            os.unlink(temporary_name)


def load_manifest(path_value: str | Path) -> dict[str, Any]:
    """Load and validate a ForensiX case manifest."""
    path = Path(path_value)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ForensicError(f"Unable to read case manifest: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise ForensicError("Unsupported or invalid case manifest schema.")
    records = payload.get("files")
    if not isinstance(records, list):
        raise ForensicError("Manifest files must be a list.")
    seen: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            raise ForensicError("Manifest file records must be objects.")
        relative = record.get("path")
        digest = record.get("sha256")
        size = record.get("size_bytes")
        if not isinstance(relative, str) or not relative:
            raise ForensicError("Manifest contains an invalid evidence path.")
        parsed = PurePosixPath(relative)
        if parsed.is_absolute() or ".." in parsed.parts or "\\" in relative:
            raise ForensicError(f"Unsafe evidence path in manifest: {relative}")
        if relative in seen:
            raise ForensicError(f"Duplicate evidence path in manifest: {relative}")
        if not isinstance(digest, str) or len(digest) != 64:
            raise ForensicError(f"Invalid SHA-256 digest for {relative}.")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ForensicError(f"Invalid file size for {relative}.")
        seen.add(relative)
    return payload


def verify_case(
    target_value: str | Path,
    manifest: dict[str, Any],
    exclude_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compare current evidence hashes and sizes with the case manifest."""
    target = Path(target_value)
    if not target.exists() or target.is_symlink():
        raise ForensicError(f"Invalid evidence target: {target}")
    target = target.resolve()
    current_files = _enumerate_files(
        target, Path(exclude_path).resolve(strict=False) if exclude_path else None
    )
    current = {
        _relative_path(target, path): _collect_file(target, path)
        for path in current_files
    }
    expected = {record["path"]: record for record in manifest["files"]}
    added = sorted(set(current) - set(expected))
    deleted = sorted(set(expected) - set(current))
    modified = sorted(
        path for path in set(current) & set(expected)
        if current[path].sha256 != expected[path]["sha256"]
        or current[path].size_bytes != expected[path]["size_bytes"]
    )
    return {
        "status": "verified" if not (added or deleted or modified) else "changed",
        "case_id": manifest.get("case_id", ""),
        "checked_files": len(current),
        "added": added,
        "deleted": deleted,
        "modified": modified,
    }


def build_timeline(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Return file metadata ordered by modification time."""
    records = [
        {
            "path": item["path"],
            "mtime_utc": item["mtime_utc"],
            "ctime_utc": item["ctime_utc"],
            "size_bytes": item["size_bytes"],
            "sha256": item["sha256"],
            "detected_type": item["detected_type"],
        }
        for item in manifest["files"]
    ]
    return sorted(records, key=lambda item: (item["mtime_utc"], item["path"]))
