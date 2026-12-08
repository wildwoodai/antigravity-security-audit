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
  ".git",
  "__pycache__",
  ".security-audit",
  "node_modules",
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
  let mode = "global";
  let projectDir = null;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      process.exit(0);
    } else if (arg === "--global") {
      mode = "global";
    } else if (arg === "--project") {
      const next = argv[i + 1];
      if (!next || next.startsWith("-")) {
        console.error("Error: --project requires a target directory path.");
        process.exit(1);
      }
      mode = "project";
      projectDir = next;
      i += 1;
    } else if (arg.startsWith("--project=")) {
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

  return { mode, projectDir };
}

function shouldSkip(entryName, isDirectory) {
  if (isDirectory) {
    return EXCLUDED_DIRS.has(entryName);
  }
  if (EXCLUDED_FILES.has(entryName)) {
    return true;
  }
  if (entryName.endsWith(".pyc") || entryName.endsWith(".pyo")) {
    return true;
  }
  return false;
}

function copyTree(srcDir, destDir) {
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
      count += copyTree(srcPath, destPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
      const st = fs.statSync(srcPath);
      fs.chmodSync(destPath, st.mode);
      count += 1;
    }
  }

  return count;
}

function isSubPath(parentDir, childDir) {
  const rel = path.relative(parentDir, childDir);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function main() {
  const { mode, projectDir } = parseArgs(process.argv.slice(2));

  const scriptFile = fileURLToPath(import.meta.url);
  const repoRoot = path.resolve(path.dirname(scriptFile), "..");

  const skillManifest = path.join(repoRoot, "SKILL.md");
  if (!fs.existsSync(skillManifest)) {
    console.error(`Error: SKILL.md not found in ${repoRoot}. Run installer from the repository.`);
    process.exit(1);
  }

  let destDir;
  if (mode === "project") {
    const resolvedProject = path.resolve(projectDir);
    destDir = path.join(resolvedProject, ".agents", "skills", SKILL_NAME);
  } else {
    destDir = path.join(os.homedir(), ".gemini", "config", "skills", SKILL_NAME);
  }

  const resolvedDest = path.resolve(destDir);
  if (resolvedDest === repoRoot) {
    console.log(`Skill "${SKILL_NAME}" is already located at ${resolvedDest}.`);
    console.log("\nNext steps in Google Antigravity:");
    console.log("  1. Run /skills reload");
    console.log("  2. Invoke /security-audit on your web repository or live URL");
    return;
  }

  if (isSubPath(resolvedDest, repoRoot)) {
    console.error(
      `Error: Refusing to install into ancestor directory "${resolvedDest}" of source "${repoRoot}".`,
    );
    process.exit(1);
  }

  if (fs.existsSync(resolvedDest)) {
    fs.rmSync(resolvedDest, { recursive: true, force: true });
  }

  const copiedFiles = copyTree(repoRoot, resolvedDest);

  console.log(`Installed "${SKILL_NAME}" (${copiedFiles} files) to:`);
  console.log(`  ${resolvedDest}`);
  console.log("");
  console.log("Next steps in Google Antigravity:");
  console.log("  1. Run /skills reload");
  console.log("  2. Run /security-audit to start a defensive 360° web security audit");
  console.log("");
  console.log("Optional CLI verification:");
  console.log(`  python3 "${path.join(resolvedDest, "scripts", "audit_website.py")}" --help`);
}

main();
