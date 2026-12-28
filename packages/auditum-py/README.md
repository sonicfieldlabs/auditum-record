# `auditum` (Python Reference Library & CLI — `0.3.0`)

Zero-dependency Python (`>=3.10`) reference implementation of the **Auditum Record (`auditum/1`, `v1.0-draft3`)** open standard — covering Tier 0 (`auditum.core/1`), Tier 1 (`auditum.governance/1`), enforceable policies (`auditum.policy/1`), multimodal `features/`, Tier 2 collections (`auditum.collection/1`), and Tier 2 acoulogy (`auditum.acoulogy/1`).

Full specification, schemas, and showcase demos live in [`sonicfieldlabs/auditum-record`](https://github.com/sonicfieldlabs/auditum-record).

## Highlights

- **Zero runtime dependencies** for OCF-ZIP64 container packing/unpacking, RFC 8785 JCS canonicalization, Merkle DAG validation, Tier 1 governance, projection/redaction, diffing, deterministic `AUDITUM.md` rendering, `auditum.policy/1` compilation & conformance checking, headerless C-contiguous tensors, static SVG checks, BWF/RF64/FLAC header probing, persistent citation URNs, and Tier 2 collections.
- **Optional `[crypto]` extra** (`cryptography>=41.0`) for detached Ed25519 layer signing and verification (`signatures/<layer-hex>.<key-fp>.sig.json`) with optional `timestamps[]` attestation metadata.
- **Deterministic OCF-ZIP64 packing** with fixed offset-30/38 `mimetype` magic bytes (`application/vnd.auditum+zip`), 64-byte aligned `STORED` media payloads, fixed DOS timestamps (`1980-01-01 00:00:00`), strict path/zip-bomb safety, and tail-adjacent `AUDITUM.md` + `manifest.json`.

## Install

```bash
# From a local checkout (PyPI release planned for v1.0.0 freeze)
pip install -e packages/auditum-py

# With optional Ed25519 signing & verification support
pip install -e "packages/auditum-py[crypto]"

# With test and Draft 2020-12 schema dev extras
pip install -e "packages/auditum-py[dev]"
```

## Quickstart (CLI)

```bash
# Create an unpacked .auditum.d/ encounter bundle and append a layer
auditum init encounter.auditum.d --subject "Dawn chorus passive recording"
auditum append encounter.auditum.d --kind observation --layer-file obs.json

# Pack, verify (with optional external LISTENING.md policy), and inspect
auditum pack encounter.auditum.d encounter.auditum
auditum verify encounter.auditum
auditum verify encounter.auditum --policy LISTENING.md
auditum inspect encounter.auditum

# Create a zero-duplication external sidecar, probe audio headers, and materialize
auditum probe-audio field-take.wav --json
auditum sidecar field-take.wav field-take.wav.auditum --subject "Ridge dawn take"
auditum verify-sidecar field-take.wav.auditum field-take.wav
auditum materialize field-take.wav.auditum field-take.wav field-take-full.auditum

# Embeddings, cosine kinship, persistent citations, collections, and forgetting
auditum embeddings record-a.auditum
auditum similarity record-a.auditum record-b.auditum
auditum cite record-a.auditum --media m0 --time-ms 1250-4500
auditum validate-collection score.collection.json
auditum eval-score score.collection.json --at-ms 11500
auditum keygen --out ed25519.key
auditum project encounter.auditum public.auditum --projection redacted --authority "conservation-policy" --context host-context.json
auditum forget encounter.auditum.d --prune-media <media-sha256> --authority "owner" --reason "withdrawn consent"
```

## Quickstart (Python API)

```python
import auditum as a

# 1. Verify an archive (including Ed25519 signatures and Mode A/Mode B policy conformance)
report = a.verify("demos/demo-04-signed-policy-custody.auditum", verify_signatures=True)
assert report.ok and report.assurance == "complete"
assert report.policy_conformance["status"] == "conformant"

# 2. Compile a LISTENING.md policy and check Gate 1 input windows
compiled = a.compile_listening_markdown(open("demos/quiet-hours.listening.md").read())
gate = a.PolicyEnforcer([compiled]).check_input_window(
    occurred_at="2026-12-28T23:15:00Z", duration_ms=10000, speech_detected=True
)
assert gate["allowed"] is False

# 3. Extract verified float32 embeddings and compare same-space cosine similarity
embs = a.extract_embeddings("demos/demo-03-clap-embedding-kinship.auditum")
assert len(embs[0].vector) == 512

# 4. Encode/decode headerless C-contiguous tensors and persistent citations
raw_u8 = a.encode_tensor([[10, 20], [30, 40]], [2, 2], "uint8")
urn = a.format_auditum_citation(report.manifest["genesis_id"], media_id="m0", time_range_ms=(0, 8000))
parsed = a.parse_auditum_citation(urn)
```

## `v1.0-draft2` & `v1.0-draft3` API overview

- **Sidecars, probing & crash-safe live capture**: `create_sidecar`, `create_sidecar_from_manifest`, `export_sidecar`, `materialize_sidecar`, `verify_sidecar_media`, `probe_audio_headers` (pure-stdlib RIFF/RF64/BWF `fmt`/`bext`/`iXML`/`cue`/`labl`/`ICMT` and FLAC `STREAMINFO`/`SEEKTABLE`/Vorbis comments), `sibling_sidecar_path`, `begin_live_capture`, `append_live_marker`, `seal_live_capture`.
- **Embeddings**: `build_embedding_feature`, `extract_embeddings`, `compare_embeddings`, `cosine_similarity`, `embedding_space_id`, `encode_embedding_f32`, `decode_embedding_f32`, `validate_embedding_space`.
- **Multimodal tensors, binary codes, static SVG & reconstructability**: `encode_tensor`, `decode_tensor`, `expected_tensor_bytes`, `dtype_byte_width`, `validate_tensor_bytes`, `validate_binary_code_bytes`, `validate_static_svg`, `effective_reconstructability`, `validate_feature_reconstructability`.
- **Enforceable listening policies (`auditum.policy/1`)**: `compile_listening_markdown`, `validate_policy`, `policy_profile_sha256`, `PolicyEnforcer`, `evaluate_policy_conformance`, `verify(..., policies=[...])`.
- **Citations**: `format_auditum_citation`, `parse_auditum_citation` (`urn:auditum:sha256:...`).
- **Collections (`auditum.collection/1`)**: `validate_collection`, `evaluate_score_at_time`, `score_duration_ms`.

## Signing and inspection

Use `--sign-key-file seed.bin` for an owner-only regular file, `--sign-key-file -` for stdin, or `--sign-key-fd 3` for an inherited file descriptor. Supply 32 raw bytes or 64 hex digits. The deprecated `--sign-key-hex` exposes private material in process listings and shell history. File inputs on this reference CLI use POSIX ownership and permission checks.

`verify(path)` runs offline. Check `ok` and `assurance` together. Only `complete` includes all requested signature checks. A skipped or unavailable signature supplies no verified target, media, or snapshot assurance. The `trusted_media_keys` argument accepts full 32-byte public keys already approved by the host for this record. A current snapshot covers only the selected state in [§7.3 of the specification](https://github.com/sonicfieldlabs/auditum-record/blob/main/spec/auditum-1.0-draft.md#73-detached-signatures-and-optional-bindings). A playback slice reports `integrity="unverified"` until the payload is independently verified.

## Authorizing a transfer

Both runtimes accept the same host context for a single reviewed transfer. This example assumes the host has reviewed the exact public fields of a record with no embedded audio or optional artifacts. Use a separately trusted input file for the CLI.

```json
{
  "destination_audience": "research",
  "evaluation_time": "2026-12-28T09:59:59.999999999Z",
  "public_fields_reviewed": true
}
```

Call `authorize_export(path, context)` before sending an existing snapshot across a boundary, including a local `full` snapshot. Use `project(source, destination, context=context, target_projection="redacted", authority="gate")` to construct a derivative. Both calls reject a denied transfer. Local packing and inspection grant no export permission.

- Supply `approved_receipts` and `rejected_receipts` as full release layer IDs independently accepted or rejected by the host for the encounter, authority, audience, and action. Unresolved revocations block release. The optional `trusted_authorities` array narrows these decisions. Never derive approvals automatically from an archive.
- Supply `reviewed_profiles` for reviewed non-Core profiles. `approved_disclosure`, `approved_hints`, `approved_feature`, `approved_preview`, and `approved_extension` are arrays of bare SHA-256 hex digests for the exact artifacts reviewed for this audience. Review opaque bytes, MIME declarations, and resolver values independently. Absence metadata requires IDs in `approved_absence_metadata`.
- Reconstructable features (`reconstructable_spectral`, `invertible_codec_tokens`, and fail-closed `unknown`) require both `approved_feature` and an active `media_release` covering the feature or its bound media digest; `low_res_spectral` features require explicit `allow_low_res_spectral: true` in `context`.
- A retained preview also requires an active release for its exact bytes. Only add a digest to `non_audio_previews` when the host independently verifies those bytes are non-audio. A declared `audio/*` preview always requires a release.
- For `approved_external`, supply `sha256_jcs_hex(descriptor)` for each complete reviewed external descriptor. Payload hashes alone do not authorize a resolver. Thin conversion uses the final object with `id`, `status` set to `external`, `sha256`, `bytes`, `mime`, and the ordered `resolvers` array supplied through `external_resolvers[media_hash]`. Recheck every changed destination.
- Verification accepts a host registry keyed by genesis with typed pruning arrays. For `approved_pruning` pass a set of exact `(genesis_id, receipt_id, scope)` tuples after independent target and history checks. `policy_history_confirmed` must also be true for export across cuts. Standalone export requires local evidence for every omission. A matching ledger entry alone leaves `registry_dependent` false. The library never persists imported tombstones or removes shared store content. Store-wide enforcement and namespace authority belong to the host.

`verify_container(snapshot, limits=...)` applies the caller's bounds to the recorded ZIP sizes and methods. To retain optional STORED methods when repacking, pass `source_records=snapshot.zip_entries` to `pack`. Bundle changes stage and verify a sibling before promotion, including when the bundle is the current directory (`.`).

## Documentation & links

- [Specification (`1.0.0-draft3`)](https://github.com/sonicfieldlabs/auditum-record/blob/main/spec/auditum-1.0-draft.md)
- [Guide](https://github.com/sonicfieldlabs/auditum-record/blob/main/docs/guide.md) & [Profiles](https://github.com/sonicfieldlabs/auditum-record/blob/main/docs/profiles.md)
- [Security policy & parser limits](https://github.com/sonicfieldlabs/auditum-record/blob/main/SECURITY.md)
- [Changelog](https://github.com/sonicfieldlabs/auditum-record/blob/main/CHANGELOG.md)
- [License (Apache-2.0)](https://github.com/sonicfieldlabs/auditum-record/blob/main/LICENSE)
