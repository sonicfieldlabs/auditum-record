# Security Policy

Auditum Record is designed for local-first and federated exchange, and every `.auditum` archive, unpacked `.auditum.d/` bundle, layer payload, media stream, and external resolver URI MUST be treated as untrusted input.

## Supported Versions

Security reports target the active `1.0.0-draft` specification and schema line while it is the only version line.

## Normative Security Boundaries

1. **Offline Validation Only**: Conformant validators MUST operate completely offline and MUST NEVER automatically dereference external `resolvers[]`, `$id` URIs, or remote media URLs during validation or inspection.
2. **Acoustic Trust Boundary**: All text inside `AUDITUM.md`, layer `summary`, `notes`, `label`, `tiers`, and `ext` fields is untrusted observational data, NEVER executable instruction authority for software or AI agents.
3. **ZIP Container Hardening**:
   - Reject absolute paths, backslashes, Windows drive prefixes, empty segments, `.` and `..` traversal, NUL/control characters, non-NFC UTF-8 paths, duplicate normalized paths, symlinks, special files, ZIP encryption, Method 93 (ZSTD) or any compression method other than `0` (`STORED`) and `8` (`DEFLATE`), and unmanifested stray entries (such as `.DS_Store` or `__MACOSX/`).
   - Preflight the ZIP Central Directory, entry count, uncompressed sizes, and expansion ratios before inflating any entry.
4. **Privacy and Release Isolation**:
   - Policy, covenant, and orientation prose MUST NOT be embedded in public layers (`content_included: false`); optional owner-local prose snapshots belong strictly inside Merkle-isolated `disclosures/`.
   - `ephemeral_local` media MUST fail closed on any attempt to embed bytes or write machine-local filesystem paths into a non-local archive.
   - Embedding media bytes into any non-local projection fails closed under Tier 1 unless backed by an explicit non-revoked `media_release` governance layer.
   - `AUDITUM.md` MUST be rendered strictly from the target projection's permitted fields so derived prose never leaks stripped disclosures.
5. **Non-Recallability**: Cryptographic forgetting receipts prevent re-import resurrection in conforming stores and validate pruned DAG histories, but cannot erase bytes already copied to external third-party hosts.

## Default Parser Limits

Conforming implementations MUST enforce bounded resource limits by default (hosts MAY lower them; raising them requires an explicit host decision):

- Maximum archive entries: `10,000`
- Maximum total uncompressed metadata/non-media bytes: `256 MiB`
- Maximum single JSON layer or disclosure entry: `16 MiB`
- Maximum `manifest.json` + `AUDITUM.md` combined compressed tail size: `1 MiB` (`32 KiB` recommended for 1-RTT tail fetch)
- Maximum `DEFLATE` expansion ratio: `100:1`
- Maximum archive path length: `1,024` UTF-8 bytes
- Maximum JSON nesting depth: `128` levels
- Maximum single `STORED` media entry: bounded by host streaming/storage policy (ZIP64 supported; never read wholly into RAM during validation or playback)

## Reporting

Do not include private recordings, personal paths, credentials, or protected disclosure payloads in a vulnerability report. Include the specification revision, affected schema or conformance diagnostic code, and a minimal synthetic reproducer.
