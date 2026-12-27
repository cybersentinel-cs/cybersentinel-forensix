# CyberSentinel ForensiX

**CyberSentinel ForensiX** is an offline digital evidence inventory, hashing, and timeline toolkit for authorized forensic triage.

## Features

- Inventory files and directories without modifying source evidence.
- Calculate SHA-256 hashes in fixed-size chunks.
- Record file size, extension, permissions, modification time, and metadata-change time.
- Identify common file signatures using a small local magic-byte catalog.
- Skip symbolic links and exclude the output manifest from collection.
- Create a case manifest with case ID, operator, collection timestamp, and notes.
- Export an opt-in normalized suite integration report with evidence artifact references and hashes.
- Verify evidence against a prior manifest.
- Generate a chronological file timeline in JSON or CSV.
- Maintain a JSONL chain-of-custody log with collection, transfer, examination, storage, and release events.
- Verify event ordering and SHA-256 hash links to detect edits, deletions, and reordering.
- Sign exact manifest and custody-log bytes with HMAC-SHA256 using an externally managed key file.
- Verify signature sidecars and detect manifest changes or use of the wrong key.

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

Manage a chain-of-custody log:

```bash
cs-forensix custody init --output custody.jsonl
cs-forensix custody add --log custody.jsonl --case-id CASE-2026-001 --actor "Analyst" --action collection --item disk-01 --details '{"method":"read-only acquisition"}'
cs-forensix custody add --log custody.jsonl --case-id CASE-2026-001 --actor "Analyst" --action storage --item disk-01 --details '{"location":"Evidence locker A"}'
cs-forensix custody verify --log custody.jsonl
cs-forensix custody sign-log --log custody.jsonl --key forensix-hmac.key --output custody.sig.json
cs-forensix custody verify-log-signature --log custody.jsonl --key forensix-hmac.key --signature custody.sig.json
```

Create a random 256-bit key file (keep it outside the repository and evidence directory):

```bash
python -c "import os, secrets; fd=os.open('forensix-hmac.key', os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600); os.write(fd, secrets.token_bytes(32)); os.close(fd)"
```

Sign and verify a manifest:

```bash
cs-forensix custody sign --manifest case-manifest.json --key forensix-hmac.key --output case-manifest.sig.json
cs-forensix custody verify-signature --manifest case-manifest.json --key forensix-hmac.key --signature case-manifest.sig.json
```

The key file must contain at least 32 random bytes. Keep it separate from the evidence and signature files, restrict access, and maintain a protected backup. Never commit key material to GitHub. Transfer the key to verifiers through a separate trusted channel. Anyone who obtains the key can create valid HMACs. Key rotation and distribution are operational responsibilities; never commit key material to the repository.

## Suite integration

The optional `collect --integration-output` flag writes a normalized CyberSentinel report (schema 1.0) alongside the native case manifest. Evidence references are relative to the collected target, and the integration export omits the absolute source root. The native manifest format is unchanged. See the [suite integration contract](https://github.com/cybersentinel-cs/cybersentinel-loghunter/blob/main/docs/INTEGRATION_ARCHITECTURE.md) and [JSON Schema](https://github.com/cybersentinel-cs/cybersentinel-loghunter/blob/main/schemas/integration-report.schema.json).

## Security model and limitations

- HMAC-SHA256 is a keyed message authentication code, not an asymmetric digital signature. Verification requires the same secret key used for signing; it does not provide public verification or non-repudiation.
- The signature covers the exact manifest bytes. Reformatting the JSON changes the digest and requires a new signature.
- Signature sidecars are created without overwriting existing files and use restrictive permissions where supported.
- Hashes and signatures support integrity checks but do not independently establish evidence provenance, acquisition authenticity, or legal admissibility.
- The custody log is hash-linked; an optional HMAC sidecar binds its exact bytes. HMAC does not provide public-key identity authentication or non-repudiation. Protect the log and key with access controls and preserve an independent copy.
- ForensiX is a triage and inventory utility, not a forensic acquisition imager. It does not create bit-for-bit disk images, recover deleted data, parse file systems, or inspect memory.
- Timestamps reflect file-system metadata and may be altered or interpreted differently across platforms.
- Signature identification uses a small local magic-byte catalog and is not a malware verdict.

Only collect evidence you are authorized to handle. Preserve originals, work from verified copies when possible, and document acquisition methods and custody.

## Project status

Version 0.1.0 — Alpha.

## License

MIT. See [LICENSE](LICENSE).
