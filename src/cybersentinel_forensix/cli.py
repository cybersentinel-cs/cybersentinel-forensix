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
from cybersentinel_forensix.custody import (
    append_custody_event,
    initialize_custody_log,
    verify_custody_log,
)
from cybersentinel_forensix.signatures import (
    sign_custody_log,
    sign_manifest,
    verify_custody_log_signature,
    verify_manifest_signature,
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
    collect.add_argument(
        "--integration-output",
        type=Path,
        help="Optional normalized CyberSentinel suite report output path.",
    )

    verify = commands.add_parser("verify", help="Verify evidence against a case manifest.")
    verify.add_argument("target", type=Path, help="Evidence file or directory.")
    verify.add_argument("--manifest", type=Path, required=True, help="Case manifest path.")

    timeline = commands.add_parser("timeline", help="Generate a file metadata timeline.")
    timeline.add_argument("--manifest", type=Path, required=True, help="Case manifest path.")
    timeline.add_argument("--format", choices=("json", "csv"), default="json")
    timeline.add_argument("--output", type=Path, help="Timeline output path.")

    custody = commands.add_parser("custody", help="Manage custody logs and manifest signatures.")
    custody_commands = custody.add_subparsers(dest="custody_command", required=True)

    custody_init = custody_commands.add_parser("init", help="Create a new custody log.")
    custody_init.add_argument("--output", type=Path, required=True, help="New JSONL log path.")

    custody_add = custody_commands.add_parser("add", help="Append a custody event.")
    custody_add.add_argument("--log", type=Path, required=True, help="Custody JSONL log.")
    custody_add.add_argument("--case-id", required=True, help="Case identifier.")
    custody_add.add_argument("--actor", required=True, help="Person recording the event.")
    custody_add.add_argument(
        "--action", choices=("collection", "transfer", "examination", "storage", "release"),
        required=True, help="Custody event type.",
    )
    custody_add.add_argument("--item", default="", help="Evidence item reference.")
    custody_add.add_argument(
        "--details", default="{}", help="Additional JSON object describing the event."
    )

    custody_verify = custody_commands.add_parser(
        "verify", help="Verify the custody event hash chain."
    )
    custody_verify.add_argument("--log", type=Path, required=True, help="Custody JSONL log.")

    custody_sign = custody_commands.add_parser(
        "sign", help="Sign a manifest with a protected HMAC key."
    )
    custody_sign.add_argument("--manifest", type=Path, required=True, help="Evidence manifest.")
    custody_sign.add_argument(
        "--key", type=Path, required=True, help="Raw HMAC key file (32+ bytes)."
    )
    custody_sign.add_argument("--output", type=Path, required=True, help="New signature sidecar.")

    custody_signature_verify = custody_commands.add_parser(
        "verify-signature", help="Verify a manifest HMAC signature."
    )
    custody_signature_verify.add_argument("--manifest", type=Path, required=True)
    custody_signature_verify.add_argument("--key", type=Path, required=True)
    custody_signature_verify.add_argument("--signature", type=Path, required=True)

    custody_log_sign = custody_commands.add_parser(
        "sign-log", help="Sign exact custody-log bytes with a protected HMAC key."
    )
    custody_log_sign.add_argument("--log", type=Path, required=True, help="Custody JSONL log.")
    custody_log_sign.add_argument("--key", type=Path, required=True, help="Raw HMAC key file.")
    custody_log_sign.add_argument(
        "--output", type=Path, required=True, help="New custody-log signature sidecar."
    )

    custody_log_verify = custody_commands.add_parser(
        "verify-log-signature", help="Verify a custody-log HMAC signature."
    )
    custody_log_verify.add_argument("--log", type=Path, required=True)
    custody_log_verify.add_argument("--key", type=Path, required=True)
    custody_log_verify.add_argument("--signature", type=Path, required=True)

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
        if args.command == "custody":
            if args.custody_command == "init":
                initialize_custody_log(args.output)
                rendered = json.dumps({"status": "initialized", "log": str(args.output)}) + "\n"
                sys.stdout.write(rendered)
                return 0
            if args.custody_command == "add":
                details = json.loads(args.details)
                event = append_custody_event(
                    args.log, args.case_id, args.actor, args.action, args.item, details
                )
                sys.stdout.write(json.dumps({
                    "status": "appended",
                    "sequence": event["sequence"],
                    "event_hash": event["event_hash"],
                }, indent=2) + "\n")
                return 0
            if args.custody_command == "sign-log":
                result = sign_custody_log(args.log, args.key, args.output)
                sys.stdout.write(json.dumps({
                    "status": "signed",
                    "algorithm": result["algorithm"],
                    "custody_log_sha256": result["custody_log_sha256"],
                    "signature_file": str(args.output),
                }, indent=2) + "\n")
                return 0
            if args.custody_command == "verify-log-signature":
                result = verify_custody_log_signature(
                    args.log, args.key, args.signature
                )
                sys.stdout.write(json.dumps(result, indent=2) + "\n")
                return 0
            if args.custody_command == "sign":
                result = sign_manifest(args.manifest, args.key, args.output)
                sys.stdout.write(json.dumps({
                    "status": "signed",
                    "algorithm": result["algorithm"],
                    "manifest_sha256": result["manifest_sha256"],
                    "signature_file": str(args.output),
                }, indent=2) + "\n")
                return 0
            if args.custody_command == "verify-signature":
                result = verify_manifest_signature(
                    args.manifest, args.key, args.signature
                )
                sys.stdout.write(json.dumps(result, indent=2) + "\n")
                return 0
            result = verify_custody_log(args.log)
            sys.stdout.write(json.dumps(result, indent=2) + "\n")
            return 0
        if args.command == "collect":
            manifest = collect_case(
                args.target,
                case_id=args.case_id,
                operator=args.operator,
                notes=args.notes,
                exclude_path=args.output,
            )
            write_manifest(args.output, manifest)
            if args.integration_output:
                integration = manifest.to_integration_dict()
                args.integration_output.write_text(
                    json.dumps(integration, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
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
    except (ForensicError, OSError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
