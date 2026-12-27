# Changelog

All notable changes to CyberSentinel ForensiX are documented here.

## [Unreleased]

### Added
- Opt-in normalized suite integration report export from evidence collection, including relative artifact references and SHA-256 digests.

### Added
- HMAC-SHA256 manifest signing and verification with externally managed key files.
- Documentation for generating a random 256-bit key with restrictive file permissions and transferring it securely.
- Signature sidecars that bind the exact manifest bytes and refuse to overwrite existing outputs.
- CLI commands for signing and verifying manifest signatures.
- HMAC-SHA256 signing and verification for validated custody logs.
- Custody log signatures bind the exact JSONL bytes and refuse to overwrite existing sidecars.
- Hash-linked JSONL chain-of-custody event log with collection, transfer, examination, storage, and release actions.
- Custody log initialization, append, and integrity verification CLI commands.
- Validation for event sequence, case consistency, and SHA-256 hash-chain continuity.

## [0.1.0] - 2026-12-26

### Added
- Offline file evidence inventory and SHA-256 hashing.
- File metadata collection and common magic-byte identification.
- Case manifests with operator, case ID, timestamp, and notes.
- Evidence verification and chronological timeline generation.
- Symlink-safe collection, atomic manifest writes, CLI, tests, and CI.
