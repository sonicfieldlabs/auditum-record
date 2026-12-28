#!/usr/bin/env node
/**
 * Ensure `@auditum/core` is resolvable inside the monorepo without requiring
 * an explicit workspace install (no-op when already installed via npm).
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, "..");
const coreLink = path.join(pkgDir, "node_modules", "@auditum", "core");
const monorepoCore = path.resolve(pkgDir, "../auditum-ts");

export function ensureLocalCoreLink() {
  if (fs.existsSync(path.join(coreLink, "package.json"))) {
    return coreLink;
  }
  if (!fs.existsSync(path.join(monorepoCore, "package.json"))) {
    return null;
  }
  fs.mkdirSync(path.dirname(coreLink), { recursive: true });
  try {
    const stat = fs.lstatSync(coreLink);
    if (stat.isSymbolicLink()) {
      fs.unlinkSync(coreLink);
    }
  } catch {
    // Link does not exist yet.
  }
  const relTarget = path.relative(path.dirname(coreLink), monorepoCore);
  fs.symlinkSync(relTarget, coreLink, process.platform === "win32" ? "junction" : "dir");
  return coreLink;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  ensureLocalCoreLink();
}
