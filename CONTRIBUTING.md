# Contributing to Auditum Record

Start with a concrete interoperability need. Keep Core vendor-neutral. Domain vocabularies belong in reverse-DNS profiles until at least two independent operational implementations across distinct domains demonstrate a shared Core requirement.

## Contract changes

Change the [specification](spec/auditum-1.0-draft.md), affected [schemas](schemas/v1/), [canonicalization cases](conformance/jcs-vectors.json), [matrix](conformance/matrix.json), fixtures, reference tests and public guidance together. Preserve dated decisions, original receipts and sealed evidence. Supersede a changed expectation explicitly and keep prior versions retrievable.

The schemas define the data shapes. RFC 8785 defines canonical JSON. Specification §§3–7 and the matrix supply constraints requiring byte, graph, policy or host context. Language bindings must enforce all applicable constraints. Validation stays offline, including schema references.

## Reproduce the schema check

Use Node with Ajv 8 and `ajv-formats` 3 available on the development module path. The following command runs from the repository root. It loads the five local Draft 2020-12 schemas and makes unknown formats, schema errors and warnings fatal. These tools are development dependencies only.

```sh
node --input-type=commonjs <<'JS'
const fs = require("node:fs")
const Ajv2020 = require("ajv/dist/2020").default
const addFormats = require("ajv-formats")
const fail = message => { throw new Error(String(message)) }
const ajv = new Ajv2020({
  strict: true,
  validateFormats: true,
  logger: { log() {}, warn: fail, error: fail }
})
addFormats(ajv)
for (const name of ["manifest", "layer", "signature", "disclosure", "collection"]) {
  const schema = JSON.parse(fs.readFileSync("schemas/v1/" + name + ".schema.json", "utf8"))
  ajv.compile(schema)
  console.log("compiled", name)
}
JS
```

[Ajv format validation](https://ajv.js.org/guide/formats.html) requires the format plugin for `uri` and `date-time`. Other Draft 2020-12 implementations may treat `format` as an annotation. Explicitly enforce the URI and calendar checks in §§5.2 and 6.6 regardless of library. Compilation alone does not establish acceptance or rejection behavior.

## Interoperability evidence

- Exercise every positive JCS vector from its decoded input and any raw JSON, then compare canonical bytes, lengths and digests. Run the separate rejection inputs as raw bytes with a strict parser.
- Match every declared archive ID to a fixture. Check properties and exact diagnostics, including independent manifest and filename checks. Exercise host inputs separately from structural results. Missing cases are incomplete coverage.
- Test both directions independently. Have each producer sign, project and repack. Have the other reader verify the signatures, bindings, exact remaining entries, canonical summary, head set, privacy markers and authorization outcomes. Compare logical entry bytes across encoders. Test archive-byte repeatability only under a pinned encoder configuration.
- Record source availability, units exercised, interoperability and real runtime qualification separately. Never infer player or persistent-store behavior from an archive fixture.
- Keep examples synthetic and free of private paths, credentials, protected material, internal records and unverified runtime claims.

## Running the reference checks

From the repository root, use a Python environment with the `dev` extra, Node with native TypeScript support and a recent TypeScript compiler. The Python suite invokes the Node producer. The TypeScript suite invokes the isolated Python emitter. Ajv 8 and `ajv-formats` 3 are needed only for the independent schema check.

```sh
python3 conformance/embed_schemas.py --check
python3 -m pytest packages/auditum-py/tests
(cd packages/auditum-ts && node --test test/*.test.ts && tsc --noEmit && tsc && deno check src/index.ts)
(cd packages/auditum-player && node --test test/*.test.ts && tsc --noEmit && node scripts/build.mjs)
node conformance/check_schemas.cjs
MAGIC="$PWD/standards/libmagic/auditum.magic" file --mime-type conformance/vectors/pos-*.auditum
xmllint --noout standards/freedesktop/application-vnd-auditum+zip.xml
```

After an intentional schema revision run `python3 conformance/embed_schemas.py` to update the offline runtime copies. The evaluators implement the keyword subset used in the five normative schemas. Review keyword changes before regenerating. Use `python3 conformance/vectors/generate_vectors.py` to reproduce the synthetic binaries and index. The generator validates the outputs before writing the index. Earlier snapshots remain in Git history.
