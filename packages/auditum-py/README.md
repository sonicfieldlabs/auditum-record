# `auditum` (Python Reference Library & CLI)

Zero-dependency Python (`>=3.10`) reference implementation of the **Auditum Record (`auditum/1`)** open standard (Tier 0 and Tier 1).

## Highlights

- **Zero runtime dependencies** for Tier 0 and Tier 1 container packing/unpacking, RFC 8785 JCS canonicalization, Merkle DAG validation, governance rules, projection/redaction, diffing, and deterministic `AUDITUM.md` rendering.
- **Optional `[crypto]` extra** (`cryptography`) for detached Ed25519 layer signing and verification (`signatures/<layer-hex>.<key-fp>.sig.json`).
- **Bit-reproducible OCF-ZIP64 packing**: fixed offset-30/38 `mimetype`, 64-byte aligned `STORED` media payloads, fixed DOS timestamps (`1980-01-01 00:00:00`), strict path/zip-bomb safety, and tail-adjacent `AUDITUM.md` + `manifest.json`.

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
auditum project encounter.auditum public.auditum --projection redacted --authority "conservation-policy" --strip-audience conservation_stewards

# Unpack losslessly or diff branches/snapshots
auditum unpack encounter.auditum unpacked.auditum.d
auditum diff encounter.auditum public.auditum
```
