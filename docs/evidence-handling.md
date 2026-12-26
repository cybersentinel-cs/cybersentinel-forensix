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

The manifest records case ID, operator label, source root, collection timestamp, and notes. It is not digitally signed and does not replace a formal chain-of-custody log. Store the manifest separately, restrict write access, record transfers, and preserve the original acquisition context.

## Limitations

ForensiX is not a disk imaging or deleted-file recovery tool. It does not preserve slack space, unallocated sectors, alternate data streams, extended attributes, or file-system journals. A hash match proves only that the compared bytes match the recorded digest.
