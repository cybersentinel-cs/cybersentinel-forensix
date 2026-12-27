"""Structured digital evidence models."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass
class EvidenceFile:
    """Metadata and digest for one collected evidence file."""

    path: str
    size_bytes: int
    sha256: str
    extension: str
    detected_type: str
    mode_octal: str
    mtime_utc: str
    ctime_utc: str


@dataclass
class CaseManifest:
    """Evidence inventory and collection context."""

    case_id: str
    operator: str
    source_root: str
    collection_time: str
    files: list[EvidenceFile] = field(default_factory=list)
    notes: str = ""
    schema_version: int = 1
    tool: str = "CyberSentinel ForensiX"
    version: str = "0.1.0"
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict:
        payload = asdict(self)
        payload["report_schema_version"] = "1.0"
        payload["report_type"] = "digital_forensics"
        return payload

    def to_integration_dict(self) -> dict:
        """Return a normalized suite report without disclosing the absolute source root."""
        if (
            not isinstance(self.case_id, str)
            or not self.case_id.strip()
            or len(self.case_id) > 128
            or any(ord(character) < 32 for character in self.case_id)
        ):
            raise ValueError("Case ID must be 1-128 printable characters.")

        artifacts = [
            {
                "reference": item.path,
                "role": "evidence",
                "sha256": item.sha256,
                "size_bytes": item.size_bytes,
            }
            for item in self.files
        ]
        return {
            "schema_version": "1.0",
            "report_type": "digital_forensics",
            "tool": self.tool,
            "tool_version": self.version,
            "generated_at": self.generated_at,
            "case_id": self.case_id,
            "summary": {
                "file_count": len(self.files),
                "total_bytes": sum(item.size_bytes for item in self.files),
                "collection_time": self.collection_time,
            },
            "artifacts": artifacts,
            "provenance": {"execution_mode": "offline"},
            "data": {
                "operator": self.operator,
                "notes": self.notes,
                "files": [asdict(item) for item in self.files],
            },
        }


def utc_timestamp(epoch_seconds: float) -> str:
    """Format a filesystem timestamp as an offset-aware UTC string."""
    return datetime.fromtimestamp(epoch_seconds, timezone.utc).isoformat()
