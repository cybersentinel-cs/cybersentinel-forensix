"""Command-line interface for CyberSentinel ForensiX."""

import argparse
import csv
import io
import json
import sys
from pathlib import Path

from cybersentinel_forensix import __version__
from cybersentinel_forensix.core import (
    ForensicError,
    build_timeline,
    collect_case,
    load_manifest,
    verify_case,
    write_manifest,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cs-forensix",
        description="Offline evidence inventory, hashing, and timeline generation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    collect = commands.add_parser("collect", help="Create a case evidence manifest.")
    collect.add_argument("target", type=Path, help="Evidence file or directory.")
    collect.add_argument("--case-id", required=True, help="Case identifier.")
    collect.add_argument("--operator", required=True, help="Analyst or operator label.")
    collect.add_argument("--notes", default="", help="Optional collection notes.")
    collect.add_argument("--output", type=Path, required=True, help="Manifest output path.")

    verify = commands.add_parser("verify", help="Verify evidence against a case manifest.")
    verify.add_argument("target", type=Path, help="Evidence file or directory.")
    verify.add_argument("--manifest", type=Path, required=True, help="Case manifest path.")

    timeline = commands.add_parser("timeline", help="Generate a file metadata timeline.")
    timeline.add_argument("--manifest", type=Path, required=True, help="Case manifest path.")
    timeline.add_argument("--format", choices=("json", "csv"), default="json")
    timeline.add_argument("--output", type=Path, help="Timeline output path.")
    return parser


def _render_timeline(records: list[dict], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(records, indent=2, ensure_ascii=False) + "\n"
    output = io.StringIO(newline="")
    fields = ("path", "mtime_utc", "ctime_utc", "size_bytes", "sha256", "detected_type")
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    writer.writerows(records)
    return output.getvalue()


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command == "collect":
            manifest = collect_case(
                args.target,
                case_id=args.case_id,
                operator=args.operator,
                notes=args.notes,
                exclude_path=args.output,
            )
            write_manifest(args.output, manifest)
            result = {
                "status": "collected",
                "case_id": manifest.case_id,
                "manifest": str(args.output),
                "files": len(manifest.files),
            }
            rendered = json.dumps(result, indent=2) + "\n"
            sys.stdout.write(rendered)
            return 0
        manifest = load_manifest(args.manifest)
        if args.command == "verify":
            result = verify_case(args.target, manifest, exclude_path=args.manifest)
            sys.stdout.write(json.dumps(result, indent=2) + "\n")
            return 0 if result["status"] == "verified" else 1
        records = build_timeline(manifest)
        rendered = _render_timeline(records, args.format)
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0
    except (ForensicError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
