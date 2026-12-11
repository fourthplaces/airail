#!/usr/bin/env node
// Ambient-authority & Trust Contract CI wall check (modeled on dotwork/scripts/check-walls.mjs).
// Usage: node scripts/check-trust-walls.mjs <experiment-root> <trust-cli-bin>

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const root = path.resolve(process.argv[2] || ".");
const trustBin = path.resolve(process.argv[3] || path.join(root, "target/debug/trust_cli"));
const trustToml = path.join(root, "trust.toml");
const trustLock = path.join(root, "trust.lock");
const wfDir = path.join(root, "crates/unplug-publish-workflow");

const errors = [];

// 1. Ambient-authority crate ban in workflow Cargo.toml
const BANNED_CRATES = ["reqwest", "ureq", "hyper", "surf", "isahc", "curl", "tokio", "sqlx", "aws-sdk"];
const cargoToml = fs.readFileSync(path.join(wfDir, "Cargo.toml"), "utf8");
for (const crateName of BANNED_CRATES) {
  const re = new RegExp(`^\\s*${crateName}\\s*=`, "m");
  if (re.test(cargoToml)) {
    errors.push(`WALL-AMBIENT-CRATE: workflow crate depends on forbidden ambient-authority crate \`${crateName}\``);
  }
}

// 2. Ambient-authority std::* ban & exact `declassify(` call-site count in workflow src/
const BANNED_IMPORTS = [
  { pat: /\bstd::net\b/, msg: "std::net (raw network socket)" },
  { pat: /\bTcpStream\b|\bUdpSocket\b/, msg: "raw socket handle" },
  { pat: /\bstd::fs\b/, msg: "std::fs (raw filesystem access)" },
  { pat: /\bstd::env\b/, msg: "std::env (environment/secret read)" },
  { pat: /\bstd::process\b|\bCommand::new\b/, msg: "std::process::Command (shell-out)" },
  { pat: /\breqwest\b|\bureq\b|\bhyper\b/, msg: "HTTP client import" },
];

function walkRs(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkRs(p));
    else if (entry.name.endsWith(".rs")) out.push(p);
  }
  return out;
}

let declassifyCalls = 0;
for (const file of walkRs(path.join(wfDir, "src"))) {
  const raw = fs.readFileSync(file, "utf8");
  // Strip line comments so doc comments don't inflate declassify() count
  const code = raw.replace(/\/\/[^\n]*/g, "");
  for (const rule of BANNED_IMPORTS) {
    if (rule.pat.test(code)) {
      errors.push(`WALL-AMBIENT-STD: \`${path.relative(root, file)}\` uses forbidden ${rule.msg}`);
    }
  }
  const matches = code.match(/\bdeclassify\s*\(/g);
  if (matches) declassifyCalls += matches.length;
}

// Parse allowed_declassify_sites from trust.toml
const tomlRaw = fs.readFileSync(trustToml, "utf8");
const mDeclass = tomlRaw.match(/allowed_declassify_sites\s*=\s*(\d+)/);
const allowedDeclass = mDeclass ? Number(mDeclass[1]) : 0;
if (declassifyCalls > allowedDeclass) {
  errors.push(
    `WALL-DECLASSIFY-EXCEEDED: workflow crate has ${declassifyCalls} declassify() call(s), but trust.toml allows at most ${allowedDeclass}`
  );
}

// 3. Fail-closed trust.lock + narrowing-only ratchet check via `trust_cli diff`
let diffOutput = "";
try {
  diffOutput = execFileSync(trustBin, ["diff", trustToml, trustLock], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
} catch (err) {
  const out = ((err.stdout || "") + "\n" + (err.stderr || "")).trim();
  errors.push(`WALL-TRUST-LOCK: ${out}`);
}

if (errors.length > 0) {
  console.error("TRUST WALLS FAILED:");
  for (const e of errors) console.error("  ✗ " + e);
  process.exit(1);
} else {
  console.log(`TRUST WALLS PASSED (0 ambient authority, ${declassifyCalls}/${allowedDeclass} declassify sites).`);
  if (diffOutput.trim()) console.log(diffOutput.trim());
}
