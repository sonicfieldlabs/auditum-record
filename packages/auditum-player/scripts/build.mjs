#!/usr/bin/env node
/**
 * Build @auditum/player npm library (`dist/`) and static browser/PWA bundle (`dist/web/`)
 * using tsc with zero external bundlers.
 *
 * Copies `@auditum/core/dist/*.js` into `dist/web/vendor/auditum-core/` (resolved via
 * browser `<script type="importmap">` in `index.html`), bundles local fonts and licenses,
 * copies showcase `demos/` into
 * `dist/web/demos/`, and populates `dist/web/sw.js` with the exact generated `SHELL_ASSETS`.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ensureLocalCoreLink } from "./link-core.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(pkgDir, "../..");
const distDir = path.join(pkgDir, "dist");
const publicDir = path.join(pkgDir, "public");
const webDir = path.join(distDir, "web");
const demosSrcDir = path.join(repoRoot, "demos");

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

function resolveCoreDistDir() {
  try {
    const entryPath = fileURLToPath(import.meta.resolve("@auditum/core"));
    const dir = path.dirname(entryPath);
    if (fs.existsSync(path.join(dir, "index.js"))) {
      return dir;
    }
  } catch {
    // Fall back to monorepo sibling path
  }
  const siblingDist = path.join(repoRoot, "packages/auditum-ts/dist");
  if (fs.existsSync(path.join(siblingDist, "index.js"))) {
    return siblingDist;
  }
  throw new Error(
    "@auditum/core dist/index.js not found. Build packages/auditum-ts (`npm --prefix packages/auditum-ts run build`) or install @auditum/core first.",
  );
}

function copyRuntimeFiles(srcDir, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  let copied = 0;
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (entry.isFile() && (entry.name.endsWith(".js") || entry.name.endsWith(".js.map"))) {
      fs.copyFileSync(path.join(srcDir, entry.name), path.join(destDir, entry.name));
      copied += 1;
    }
  }
  return copied;
}

function copyShowcaseDemos(srcDir, destDir) {
  if (!fs.existsSync(srcDir)) {
    return [];
  }
  fs.mkdirSync(destDir, { recursive: true });
  const copied = [];
  // Take the policy filename from the showcase index, keeping it local to this directory.
  const indexPath = path.join(srcDir, "demos-index.json");
  const demos = fs.existsSync(indexPath) ? JSON.parse(fs.readFileSync(indexPath, "utf8")).archives : [];
  const policy = demos.find((demo) => demo.id === "demo-05-playing-absence-refusal")?.external_policy_file;
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (!entry.isFile()) {
      continue;
    }
    const name = entry.name;
    const include =
      name.endsWith(".auditum") ||
      name.endsWith(".collection.json") ||
      name === "demos-index.json" ||
      (name === policy && name.startsWith("quiet-hours.") && name.endsWith(".md"));
    if (!include) {
      continue;
    }
    fs.copyFileSync(path.join(srcDir, name), path.join(destDir, name));
    copied.push(name);
  }
  return copied.sort();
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

ensureLocalCoreLink();
const tscBin = findTsc();

if (process.argv.includes("--check")) {
  execFileSync(tscBin, ["-p", path.join(pkgDir, "tsconfig.json"), "--noEmit"], {
    stdio: "inherit",
  });
  process.exit(0);
}

const coreDistDir = resolveCoreDistDir();

fs.rmSync(distDir, { recursive: true, force: true });
execFileSync(tscBin, ["-p", path.join(pkgDir, "tsconfig.json")], { stdio: "inherit" });

fs.mkdirSync(webDir, { recursive: true });
for (const name of fs.readdirSync(publicDir)) {
  const srcPath = path.join(publicDir, name);
  if (fs.statSync(srcPath).isFile()) {
    fs.copyFileSync(srcPath, path.join(webDir, name));
  }
}

const fontDir = path.join(publicDir, "fonts");
const fontFiles = fs.readdirSync(fontDir)
  .filter((name) => name.endsWith(".woff2") || name.endsWith("-LICENSE.txt"))
  .sort();
fs.mkdirSync(path.join(webDir, "fonts"));
for (const name of fontFiles) {
  fs.copyFileSync(path.join(fontDir, name), path.join(webDir, "fonts", name));
}

const playerJsCount = copyRuntimeFiles(distDir, path.join(webDir, "dist"));
const vendorDir = path.join(webDir, "vendor/auditum-core");
const vendorJsCount = copyRuntimeFiles(coreDistDir, vendorDir);
const demoFiles = copyShowcaseDemos(demosSrcDir, path.join(webDir, "demos"));

const indexHtmlPath = path.join(webDir, "index.html");
const indexHtml = fs.readFileSync(indexHtmlPath, "utf8");
if (!indexHtml.includes('"@auditum/core": "./vendor/auditum-core/index.js"')) {
  throw new Error("dist/web/index.html is missing the @auditum/core browser importmap.");
}

// Precache the static interface, including the typefaces and their licenses.
const shellAssets = [
  "./",
  "./index.html",
  "./styles.css",
  "./manifest.webmanifest",
  "./icon.svg",
  ...fontFiles.map((name) => `./fonts/${name}`),
  ...collectJsAssets(path.join(webDir, "dist"), "./dist"),
  ...collectJsAssets(vendorDir, "./vendor/auditum-core"),
];
const swPath = path.join(webDir, "sw.js");
const swSource = fs.readFileSync(swPath, "utf8");
const replacedSw = swSource.replace(
  /const SHELL_ASSETS = \[[\s\S]*?\];/,
  `const SHELL_ASSETS = ${JSON.stringify(shellAssets, null, 2)};`,
);
fs.writeFileSync(swPath, replacedSw);

console.log(
  `Built @auditum/player PWA bundle in ${webDir} (${shellAssets.length} offline shell assets, ${playerJsCount} player runtime files, ${vendorJsCount} @auditum/core vendor files, ${demoFiles.length} demo showcase files)`,
);
