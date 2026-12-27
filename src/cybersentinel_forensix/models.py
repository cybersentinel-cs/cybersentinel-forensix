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


def utc_timestamp(epoch_seconds: float) -> str:
    """Format a filesystem timestamp as an offset-aware UTC string."""
    return datetime.fromtimestamp(epoch_seconds, timezone.utc).isoformat()
