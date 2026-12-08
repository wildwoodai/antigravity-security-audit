#!/usr/bin/env node
/**
 * Zero-dependency installer for the Antigravity Security Audit skill (`/security-audit`).
 *
 * Usage:
 *   node scripts/install.mjs                   # Global install -> ~/.gemini/config/skills/security-audit
 *   node scripts/install.mjs --global          # Global install -> ~/.gemini/config/skills/security-audit
 *   node scripts/install.mjs --project <dir>   # Project install -> <dir>/.agents/skills/security-audit
 *   node scripts/install.mjs --help
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SKILL_NAME = "security-audit";

const EXCLUDED_DIRS = new Set([
  ".agents",
  ".git",
  "__pycache__",
  "node_modules",
  ".qa",
  ".adherence",
  ".optimizer",
  ".security-audit",
]);

const EXCLUDED_FILES = new Set([".DS_Store"]);

function printHelp() {
  console.log(`Antigravity Security Audit — Skill Installer

Usage:
  node scripts/install.mjs [options]

Options:
  --global           Install globally to ~/.gemini/config/skills/${SKILL_NAME} (default)
  --project <dir>    Install into <dir>/.agents/skills/${SKILL_NAME}
  -h, --help         Show this help message
`);
}

function parseArgs(argv) {
  let mode = null;
  let projectDir = null;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      process.exit(0);
    } else if (arg === "--global") {
      if (mode === "project") {
        console.error("Error: Cannot combine --global and --project.");
        process.exit(1);
      }
      mode = "global";
    } else if (arg === "--project") {
      if (mode === "global") {
        console.error("Error: Cannot combine --global and --project.");
        process.exit(1);
      }
      const next = argv[i + 1];
      if (!next || next.startsWith("-")) {
        console.error("Error: --project requires a target directory path.");
        process.exit(1);
      }
      mode = "project";
      projectDir = next;
      i += 1;
    } else if (arg.startsWith("--project=")) {
      if (mode === "global") {
        console.error("Error: Cannot combine --global and --project.");
        process.exit(1);
      }
      const val = arg.slice("--project=".length).trim();
      if (!val) {
        console.error("Error: --project= requires a non-empty target directory path.");
        process.exit(1);
      }
      mode = "project";
      projectDir = val;
    } else {
      console.error(`Error: Unknown option "${arg}". Run with --help for usage.`);
      process.exit(1);
    }
  }

  return { mode: mode || "global", projectDir };
}

function shouldSkip(entryName, isDirectory) {
  if (isDirectory) {
    return EXCLUDED_DIRS.has(entryName);
  }
  if (EXCLUDED_FILES.has(entryName)) {
    return true;
  }
  if (
    entryName.endsWith(".pyc") ||
    entryName.endsWith(".pyo") ||
    entryName.endsWith(".tmp")
  ) {
    return true;
  }
  return false;
}

const CASE_INSENSITIVE_FS =
  process.platform === "darwin" || process.platform === "win32";

function realpathNative(targetPath) {
  return typeof fs.realpathSync.native === "function"
    ? fs.realpathSync.native(targetPath)
    : fs.realpathSync(targetPath);
}

function lstatOrNull(targetPath) {
  try {
    return fs.lstatSync(targetPath);
  } catch {
    return null;
  }
}

function normalizeForCompare(targetPath) {
  const resolved = path.resolve(targetPath);
  return CASE_INSENSITIVE_FS ? resolved.toLowerCase() : resolved;
}

function canonicalizePath(targetPath, depth = 0) {
  if (depth > 40) {
    throw new Error(
      `Too many levels of symbolic links while resolving "${targetPath}".`,
    );
  }
  const abs = path.resolve(targetPath);
  const trailing = [];
  let cursor = abs;

  while (true) {
    const st = lstatOrNull(cursor);
    if (st !== null) {
      if (st.isSymbolicLink()) {
        try {
          const realLink = realpathNative(cursor);
          return trailing.length > 0 ? path.join(realLink, ...trailing) : realLink;
        } catch {
          // Dangling symlink: resolve link target recursively rather than walking past it.
          const linkTarget = fs.readlinkSync(cursor);
          const nextAbs = path.resolve(path.dirname(cursor), linkTarget);
          const resolvedTarget = canonicalizePath(nextAbs, depth + 1);
          return trailing.length > 0
            ? path.join(resolvedTarget, ...trailing)
            : resolvedTarget;
        }
      }
      let realBase = cursor;
      try {
        realBase = realpathNative(cursor);
      } catch {
        // Keep resolved cursor if realpath cannot be queried
      }
      return trailing.length > 0 ? path.join(realBase, ...trailing) : realBase;
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    trailing.unshift(path.basename(cursor));
    cursor = parent;
  }

  return trailing.length > 0 ? path.join(cursor, ...trailing) : cursor;
}

function isSubPath(parentDir, childDir) {
  const normParent = normalizeForCompare(parentDir);
  const normChild = normalizeForCompare(childDir);
  const rel = path.relative(normParent, normChild);
  return (
    rel !== "" &&
    rel !== ".." &&
    !rel.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(rel)
  );
}

function hasPathOverlap(canonA, canonB) {
  const normA = normalizeForCompare(canonA);
  const normB = normalizeForCompare(canonB);
  return normA === normB || isSubPath(normA, normB) || isSubPath(normB, normA);
}

function assertSafeDestination(baseDir, relComponents, expectedLeafName) {
  const canonBase = canonicalizePath(baseDir);
  let cursor = canonBase;
  for (const part of relComponents) {
    cursor = path.join(cursor, part);
    const st = lstatOrNull(cursor);
    if (st && st.isSymbolicLink()) {
      throw new Error(`Refusing to install through symbolic link: "${cursor}".`);
    }
  }
  const canonDest = canonicalizePath(cursor);
  if (!isSubPath(canonBase, canonDest)) {
    throw new Error(
      `Refusing to install because destination "${canonDest}" escapes target root "${canonBase}".`,
    );
  }
  const leaf = path.basename(canonDest);
  const leafMatches = CASE_INSENSITIVE_FS
    ? leaf.toLowerCase() === expectedLeafName.toLowerCase()
    : leaf === expectedLeafName;
  if (!leafMatches) {
    throw new Error(
      `Refusing to overwrite unexpected directory "${canonDest}".`,
    );
  }
  return { canonBase, canonDest };
}

function dirIdentity(dirPath) {
  try {
    const st = fs.statSync(dirPath);
    if (st.dev !== undefined && st.ino !== undefined && st.ino !== 0) {
      return `${st.dev}:${st.ino}`;
    }
  } catch {
    // Fallback to canonical path
  }
  try {
    return realpathNative(dirPath);
  } catch {
    return path.resolve(dirPath);
  }
}

function copyTree(srcDir, destDir, visitedDirs = new Set()) {
  const id = dirIdentity(srcDir);
  if (visitedDirs.has(id)) {
    return 0;
  }
  visitedDirs.add(id);

  fs.mkdirSync(destDir, { recursive: true });
  let count = 0;

  const entries = fs.readdirSync(srcDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) {
      continue;
    }
    if (shouldSkip(entry.name, entry.isDirectory())) {
      continue;
    }

    const srcPath = path.join(srcDir, entry.name);
    const destPath = path.join(destDir, entry.name);

    if (entry.isDirectory()) {
      count += copyTree(srcPath, destPath, visitedDirs);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
      try {
        const st = fs.statSync(srcPath);
        fs.chmodSync(destPath, st.mode);
      } catch {
        // Ignore chmod errors on filesystems without POSIX mode support
      }
      count += 1;
    }
  }

  return count;
}

function main() {
  const { mode, projectDir } = parseArgs(process.argv.slice(2));

  const scriptFile = fileURLToPath(import.meta.url);
  const canonSource = realpathNative(path.resolve(path.dirname(scriptFile), ".."));

  const skillManifest = path.join(canonSource, "SKILL.md");
  if (!fs.existsSync(skillManifest)) {
    console.error(`Error: SKILL.md not found in ${canonSource}. Run installer from the repository.`);
    process.exit(1);
  }

  let baseDir;
  let relComponents;
  if (mode === "project") {
    baseDir = path.resolve(projectDir);
    relComponents = [".agents", "skills", SKILL_NAME];
  } else {
    baseDir = path.join(os.homedir(), ".gemini", "config", "skills");
    relComponents = [SKILL_NAME];
  }

  let canonDest;
  try {
    ({ canonDest } = assertSafeDestination(baseDir, relComponents, SKILL_NAME));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }

  if (hasPathOverlap(canonSource, canonDest)) {
    console.error(
      `Error: Refusing to install because destination "${canonDest}" overlaps with source repository "${canonSource}".`,
    );
    process.exit(1);
  }

  const existingDest = lstatOrNull(canonDest);
  if (existingDest !== null) {
    if (existingDest.isSymbolicLink()) {
      console.error(`Error: Refusing to overwrite symbolic link "${canonDest}".`);
      process.exit(1);
    }
    const leaf = path.basename(canonDest);
    const leafMatches = CASE_INSENSITIVE_FS
      ? leaf.toLowerCase() === SKILL_NAME.toLowerCase()
      : leaf === SKILL_NAME;
    if (!leafMatches) {
      console.error(`Error: Refusing to overwrite unexpected directory "${canonDest}".`);
      process.exit(1);
    }
    fs.rmSync(canonDest, { recursive: true, force: true });
  }

  const copiedFiles = copyTree(canonSource, canonDest);

  console.log(`Installed "${SKILL_NAME}" (${copiedFiles} files) to:`);
  console.log(`  ${canonDest}`);
  console.log("");
  console.log("Next steps in Google Antigravity:");
  console.log("  1. Run /skills reload");
  console.log("  2. Run /security-audit to start a defensive 360° web security audit");
  console.log("");
  console.log("Optional CLI verification:");
  console.log(`  python3 "${path.join(canonDest, "scripts", "audit_website.py")}" --help`);
}

main();
