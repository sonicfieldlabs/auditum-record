# `auditum` (Python Reference Library & CLI)

Zero-dependency Python (`>=3.10`) reference implementation of the **Auditum Record (`auditum/1`)** open standard (Tier 0 and Tier 1).

## Highlights

- **Zero runtime dependencies** for Tier 0 and Tier 1 container packing/unpacking, RFC 8785 JCS canonicalization, Merkle DAG validation, governance rules, projection/redaction, diffing, and deterministic `AUDITUM.md` rendering.
- **Optional `[crypto]` extra** (`cryptography`) for detached Ed25519 layer signing and verification (`signatures/<layer-hex>.<key-fp>.sig.json`).
- **Deterministic OCF-ZIP64 packing** with a fixed encoder and settings uses fixed offset-30/38 `mimetype`, 64-byte aligned `STORED` media payloads, fixed DOS timestamps (`1980-01-01 00:00:00`), strict path/zip-bomb safety, and tail-adjacent `AUDITUM.md` + `manifest.json`.

## CLI Usage

```bash
# Create an unpacked .auditum.d/ encounter bundle
auditum init encounter.auditum.d --subject "Dawn chorus passive recording"

# Append an observation layer
auditum append encounter.auditum.d --kind observation --layer-file obs.json

# Pack to an immutable .auditum archive and verify
auditum pack encounter.auditum.d encounter.auditum
auditum verify encounter.auditum
auditum inspect encounter.auditum

# Create a redacted projection dropping private disclosures
auditum project encounter.auditum public.auditum --projection redacted --authority "conservation-policy" --context host-context.json

# Unpack losslessly or diff branches/snapshots
auditum unpack encounter.auditum unpacked.auditum.d
auditum diff encounter.auditum public.auditum
```

## Signing and inspection

Use `--sign-key-file seed.bin` for an owner-only regular file, `--sign-key-file -` for stdin, or `--sign-key-fd 3` for an inherited file descriptor. Supply 32 raw bytes or 64 hex digits. The deprecated `--sign-key-hex` exposes private material in process listings and shell history. File inputs on this reference CLI use POSIX ownership and permission checks.

`verify(path)` runs offline. Check `ok` and `assurance` together. Only `complete` includes all requested signature checks. A skipped or unavailable signature supplies no verified target, media or snapshot assurance. The `trusted_media_keys` argument accepts full 32-byte public keys already approved by the host for this record. A current snapshot covers only the selected state in §7.3. A playback slice reports `integrity="unverified"` until the payload is independently verified.

## Authorizing a transfer

Both runtimes accept the same host context for a single reviewed transfer. This example assumes the host has reviewed the exact public fields of a record with no embedded audio or optional artifacts. Use a separately trusted input file for the CLI.

```json
{
  "destination_audience": "research",
  "evaluation_time": "2026-12-27T09:59:59.999999999Z",
  "public_fields_reviewed": true
}
```

Call `authorize_export(path, context)` before sending an existing snapshot across a boundary, including a local `full` snapshot. Use `project(source, destination, context=context, target_projection="redacted", authority="gate")` to construct a derivative. Both calls reject a denied transfer. Local packing and inspection grant no export permission.

- Supply `approved_receipts` and `rejected_receipts` as full release layer IDs independently accepted or rejected by the host for the encounter, authority, audience and action. Unresolved revocations block release. The optional `trusted_authorities` array narrows these decisions. Never derive approvals automatically from an archive.
- Supply `reviewed_profiles` for reviewed non-Core profiles. `approved_disclosure`, `approved_hints`, `approved_feature`, `approved_preview` and `approved_extension` are arrays of bare SHA-256 hex digests for the exact artifacts reviewed for this audience. Review opaque bytes, MIME declarations and resolver values independently. Absence metadata requires IDs in `approved_absence_metadata`.
- A retained preview also requires an active release for its exact bytes. Only add a digest to `non_audio_previews` when the host independently verifies those bytes are non-audio. A declared `audio/*` preview always requires a release.
- For `approved_external`, supply `sha256_jcs_hex(descriptor)` for each complete reviewed external descriptor. Payload hashes alone no longer authorize a resolver. Thin conversion uses the final object with `id`, `status` set to `external`, `sha256`, `bytes`, `mime` and the ordered `resolvers` array supplied through `external_resolvers[media_hash]`. Recheck every changed destination.
- Verification accepts a host registry keyed by genesis with typed pruning arrays. For `approved_pruning` pass a set of exact `(genesis_id, receipt_id, scope)` tuples after independent target and history checks. `policy_history_confirmed` must also be true for export across cuts. Standalone export requires local evidence for every omission. A matching ledger entry alone leaves `registry_dependent` false. The library never persists imported tombstones or removes shared store content. Store-wide enforcement and namespace authority belong to the host.

`verify_container(snapshot, limits=...)` applies the caller's bounds to the recorded ZIP sizes and methods. To retain optional STORED methods when repacking, pass `source_records=snapshot.zip_entries` to `pack`. An unpacked directory carries no ZIP extras. Without a compression claim, features and extensions fall back to STORED if DEFLATE would exceed the ratio limit.

Bundle changes stage and verify a sibling before promotion, including when the bundle is the current directory (`.`). On macOS and Linux the implementation uses directory exchange where available. The recovery fallback on other platforms uses a backup rename. Coordinate concurrent writers externally.
