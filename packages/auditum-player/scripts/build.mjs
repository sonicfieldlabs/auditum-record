#!/usr/bin/env node
/**
 * Build @auditum/player browser/PWA bundle using tsc with zero external bundlers.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(pkgDir, "../..");
const distDir = path.join(pkgDir, "dist");
const publicDir = path.join(pkgDir, "public");
const webDir = path.join(distDir, "web");

function findTsc() {
  const candidates = [
    process.env.AUDITUM_TSC,
    path.join(pkgDir, "node_modules/.bin/tsc"),
    path.join(repoRoot, "packages/auditum-ts/node_modules/.bin/tsc"),
    path.join(repoRoot, "node_modules/.bin/tsc"),
    "tsc",
  ].filter(Boolean);
  for (const bin of candidates) {
    try {
      execFileSync(bin, ["--version"], { stdio: "ignore" });
      return bin;
    } catch {
      // try next
    }
  }
  throw new Error(
    "TypeScript compiler (tsc) not found. Install typescript or set AUDITUM_TSC=/path/to/tsc.",
  );
}

const tscBin = findTsc();
fs.rmSync(distDir, { recursive: true, force: true });
execFileSync(tscBin, ["-p", path.join(pkgDir, "tsconfig.json")], { stdio: "inherit" });

fs.mkdirSync(webDir, { recursive: true });
for (const name of fs.readdirSync(publicDir)) {
  fs.copyFileSync(path.join(publicDir, name), path.join(webDir, name));
}
fs.cpSync(path.join(distDir, "auditum-ts"), path.join(webDir, "dist/auditum-ts"), {
  recursive: true,
});
fs.cpSync(path.join(distDir, "auditum-player"), path.join(webDir, "dist/auditum-player"), {
  recursive: true,
});
// Keep top-level dist/web self-contained for static hosting and PWA deployment.
console.log(`Built @auditum/player PWA bundle in ${webDir}`);
