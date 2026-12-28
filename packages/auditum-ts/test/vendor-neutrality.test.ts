import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SRC_DIR = resolve(__dirname, "../src");
const PKG_JSON_PATH = resolve(__dirname, "../package.json");

const FORBIDDEN_VENDOR_TOKENS = ["akm_", "earworm", "oida", "khipu", "akouo", "masa", "akousmata"];

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectTsFiles(full));
    } else if (
      entry.isFile() &&
      (entry.name.endsWith(".ts") || /\.(js|json|md)$/.test(entry.name))
    ) {
      out.push(full);
    }
  }
  return out.sort();
}

test("vendor-neutrality: zero vendor-lock-in tokens in packages/auditum-ts/src/", () => {
  const files = [
    SRC_DIR,
    resolve(__dirname, "../../../schemas"),
    resolve(__dirname, "../../../spec"),
  ].flatMap(collectTsFiles);
  assert.ok(files.length >= 6, `Expected >= 6 source files in ${SRC_DIR}`);

  for (const file of files) {
    const content = readFileSync(file, "utf-8").toLowerCase();
    for (const token of FORBIDDEN_VENDOR_TOKENS) {
      assert.equal(
        content.includes(token),
        false,
        `Forbidden vendor-lock-in token "${token}" found in ${file}`,
      );
    }
  }
});

test("browser-safety & zero runtime dependencies in @auditum/core", () => {
  const pkg = JSON.parse(readFileSync(PKG_JSON_PATH, "utf-8")) as {
    name: string;
    dependencies?: Record<string, string>;
  };
  assert.equal(pkg.name, "@auditum/core");
  assert.deepEqual(pkg.dependencies ?? {}, {});

  const files = collectTsFiles(SRC_DIR);
  for (const file of files) {
    const content = readFileSync(file, "utf-8");
    assert.equal(
      /from\s+["']node:/.test(content),
      false,
      `Node-only import found in browser-safe source file ${file}`,
    );
    assert.equal(
      /\bBuffer\b/.test(content),
      false,
      `Node-only Buffer reference found in browser-safe source file ${file}`,
    );
  }
});
