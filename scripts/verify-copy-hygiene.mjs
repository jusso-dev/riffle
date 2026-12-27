#!/usr/bin/env node
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const FORBIDDEN_TERM = ["Pro", "techt"].join("");
const EM_DASH = "\u2014";

const CHECK_TARGETS = [
  "README.md",
  "docs",
  "src",
  "tests",
  "frontend/src",
];

const SKIP_DIRS = new Set(["node_modules", "dist", "bin", "obj", "publish", ".git"]);

function collectFiles(targetPath) {
  const full = path.resolve(ROOT, targetPath);
  const stat = statSync(full);
  if (stat.isFile()) return [full];
  const files = [];
  for (const entry of readdirSync(full)) {
    if (SKIP_DIRS.has(entry)) continue;
    files.push(...collectFiles(path.join(full, entry)));
  }
  return files;
}

const failures = [];

for (const target of CHECK_TARGETS) {
  for (const file of collectFiles(target)) {
    const content = readFileSync(file, "utf8");
    const rel = path.relative(ROOT, file);
    if (content.includes(EM_DASH)) {
      failures.push(`Em dash found in ${rel}`);
    }
    if (content.toLowerCase().includes(FORBIDDEN_TERM.toLowerCase())) {
      failures.push(`Forbidden vendor reference found in ${rel}`);
    }
  }
}

if (failures.length > 0) {
  console.error("Copy hygiene verification failed:");
  for (const f of failures) console.error(` - ${f}`);
  process.exit(1);
}

console.log("Copy hygiene verification passed (0 em dashes, 0 forbidden references across C# sources, tests, UI, and docs).");
