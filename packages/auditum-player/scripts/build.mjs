#!/usr/bin/env node
/**
 * Build @auditum/player browser/PWA bundle using tsc with zero external bundlers.
 * Populates dist/web/sw.js with the complete compiled JS module shell list so
 * offline PWA launches work without network access.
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

function collectJsAssets(rootDir, baseRel) {
  const out = [];
  if (!fs.existsSync(rootDir)) {
    return out;
  }
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    const full = path.join(rootDir, entry.name);
    const rel = `${baseRel}/${entry.name}`;
    if (entry.isDirectory()) {
      out.push(...collectJsAssets(full, rel));
    } else if (entry.isFile() && entry.name.endsWith(".js")) {
      out.push(rel);
    }
  }
  return out.sort();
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

// Populate dist/web/sw.js with all compiled executable JS modules for full offline PWA boot.
const shellAssets = [
  "./",
  "./index.html",
  "./styles.css",
  "./manifest.webmanifest",
  "./icon.svg",
  ...collectJsAssets(path.join(webDir, "dist/auditum-ts/src"), "./dist/auditum-ts/src"),
  ...collectJsAssets(path.join(webDir, "dist/auditum-player/src"), "./dist/auditum-player/src"),
];
const swPath = path.join(webDir, "sw.js");
const swSource = fs.readFileSync(swPath, "utf8");
const replacedSw = swSource.replace(
  /const SHELL_ASSETS = \[[\s\S]*?\];/,
  `const SHELL_ASSETS = ${JSON.stringify(shellAssets, null, 2)};`,
);
fs.writeFileSync(swPath, replacedSw);

console.log(`Built @auditum/player PWA bundle in ${webDir} (${shellAssets.length} offline shell assets)`);
