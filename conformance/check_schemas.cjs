// Development check only. The two runtime distributions have no Ajv dependency.
const fs = require("node:fs");
const path = require("node:path");
const Ajv2020 = require("ajv/dist/2020").default;
const formats = require("ajv-formats");
const fail = (message) => {
  throw new Error(String(message));
};
const ajv = new Ajv2020({
  strict: true,
  validateFormats: true,
  logger: { log() {}, warn: fail, error: fail },
});
formats(ajv);
const schemas = {};
const counts = {};
for (const name of ["manifest", "layer", "signature", "disclosure", "collection", "policy", "acoulogy"]) {
  schemas[name] = ajv.compile(require("../schemas/v1/" + name + ".schema.json"));
  counts[name] = 0;
}
const cases = require("./validation-cases.json");
const uri = ajv.compile({ type: "string", format: "uri" });
for (const value of cases.valid_uri) if (!uri(value)) fail("Unexpected URI rejection " + value);
for (const value of cases.invalid_uri) if (uri(value)) fail("Unexpected URI acceptance " + value);
const idx = require("./vectors/vectors-index.json");
async function run() {
  const { readZipArchive } = await import("../packages/auditum-ts/src/index.ts");
  for (const { file } of [...idx.positive, ...idx.companions]) {
    const { entries } = await readZipArchive(
      fs.readFileSync(path.join(__dirname, "vectors", file)),
    );
    for (const [p, b] of entries) {
      if (!p.endsWith(".json")) continue;
      const kind = p === "manifest.json" ? "manifest" : p.split("/")[0].slice(0, -1);
      const validate = schemas[kind];
      if (!validate || !validate(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(b))))
        fail(file + " " + p + " " + JSON.stringify(validate?.errors));
      counts[kind]++;
    }
  }
  console.log(
    "7 schemas compiled,",
    idx.positive.length + idx.companions.length,
    "archives,",
    Object.values(counts).reduce((a, b) => a + b, 0),
    "JSON entries",
    counts,
    cases.valid_uri.length + cases.invalid_uri.length,
    "URI cases",
  );
}
run().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
