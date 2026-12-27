# Evidence Handling and Integrity

ForensiX records file metadata and SHA-256 hashes for authorized forensic triage.

## Collection behavior

- Source files are opened read-only.
- File contents are read in fixed-size chunks for hashing.
- Symbolic links are skipped and the target itself cannot be a symbolic link.
- A file changing during collection causes the operation to fail.
- The output manifest is excluded from the inventory when stored inside the evidence directory.
- Common file types are identified using a local magic-byte catalog.

## Timeline semantics

- `mtime_utc` is the file modification timestamp.
- `ctime_utc` is the file-system metadata-change timestamp on POSIX systems; on other systems its semantics may differ.
- Timestamps are converted to UTC for consistent sorting and display.

## Chain of custody

Use `cs-forensix custody init --output custody.jsonl` to create a separate JSONL event log. Add events with `cs-forensix custody add` and one of these action types: `collection`, `transfer`, `examination`, `storage`, or `release`. Each event records a UTC timestamp, case ID, actor label, evidence item reference, optional JSON details, sequence number, previous-event hash, and its own SHA-256 event hash.

Run `cs-forensix custody verify --log custody.jsonl` to validate the event sequence and hash chain. The verifier detects changes, missing events, and reordering when checked against the current chain. A hash chain does not authenticate the actor, prove that recorded events occurred, or prevent an attacker who can rewrite the entire log from recomputing every hash. Keep independent, access-controlled copies and use a trusted digital-signature or immutable-storage system when stronger assurance is required.

The case manifest and custody log are separate artifacts. Preserve the original acquisition context, restrict write access, and follow your organization's evidence-handling procedures.

## Limitations

ForensiX is not a disk imaging or deleted-file recovery tool. It does not preserve slack space, unallocated sectors, alternate data streams, extended attributes, or file-system journals. A hash match proves only that the compared bytes match the recorded digest.
