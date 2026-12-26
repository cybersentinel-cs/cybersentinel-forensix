# CyberSentinel ForensiX

**CyberSentinel ForensiX** is an offline digital evidence inventory, hashing, and timeline toolkit for authorized forensic triage.

## Features

- Inventory files and directories without modifying source evidence.
- Calculate SHA-256 hashes in fixed-size chunks.
- Record file size, extension, permissions, modification time, and metadata-change time.
- Identify common file signatures using a small local magic-byte catalog.
- Skip symbolic links and exclude the output manifest from collection.
- Create a case manifest with case ID, operator, collection timestamp, and notes.
- Verify evidence against a prior manifest.
- Generate a chronological file timeline in JSON or CSV.

## Installation

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Usage

Collect evidence:

```bash
cs-forensix collect ./evidence --case-id CASE-2026-001 --operator "Analyst" --output case-manifest.json
```

Verify a later copy:

```bash
cs-forensix verify ./evidence --manifest case-manifest.json
```

Generate a timeline:

```bash
cs-forensix timeline --manifest case-manifest.json --format csv --output timeline.csv
```

## Evidence-handling limitations

- ForensiX is a triage and inventory utility, not a forensic acquisition imager.
- It does not create bit-for-bit disk images, recover deleted data, parse file systems, or inspect memory.
- Hashes support integrity comparison but do not establish provenance or authenticity.
- Timestamps reflect file-system metadata and may be altered or interpreted differently across platforms.
- A case manifest is not digitally signed. Protect it separately and document transfers and custody events using your organization's procedures.
- Signature identification is based on a small local magic-byte catalog and is not a malware verdict.

Only collect evidence you are authorized to handle. Preserve originals, work from verified copies when possible, and document acquisition methods and custody.

## Project status

Version 0.1.0 — Alpha.

## License

MIT. See [LICENSE](LICENSE).
