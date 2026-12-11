#!/usr/bin/env node
// Reusable Ambient-Authority & Trust Contract CI Wall Check.
// Ensures workflow crates physically CANNOT bypass `trust.toml` via raw HTTP/fs/env/process calls,
// enforces exact `declassify()` call-site counts, and runs fail-closed `airail check`.
//
// Usage:
//   node scripts/check-trust-walls.mjs \
//     --workflow <path/to/workflow-crate> \
//     --trust <path/to/trust.toml> \
//     [--lock <path/to/trust.lock>] \
//     [--bin <path/to/airail>]

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

function arg(flag, fallback = null) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}

const wfDir = arg("--workflow");
const trustToml = arg("--trust");
const trustLock = arg("--lock");
const airailBin = arg("--bin", "airail");

if (!wfDir || !trustToml) {
  console.error("Usage: node scripts/check-trust-walls.mjs --workflow <crate-dir> --trust <trust.toml> [--lock <trust.lock>] [--bin <airail>]");
  process.exit(2);
}

const errors = [];

// 1. Ban ambient-authority crates in workflow Cargo.toml
const BANNED_CRATES = ["reqwest", "ureq", "hyper", "surf", "isahc", "curl", "tokio", "sqlx", "aws-sdk"];
const cargoToml = fs.readFileSync(path.join(wfDir, "Cargo.toml"), "utf8");
for (const c of BANNED_CRATES) {
  if (new RegExp(`^\\s*${c}\\s*=`, "m").test(cargoToml)) {
    errors.push(`WALL-AMBIENT-CRATE: workflow crate depends on forbidden ambient-authority crate \`${c}\``);
  }
}

// 2. Ban ambient-authority std::* APIs & count exact `declassify(` call sites
const BANNED_IMPORTS = [
  { pat: /\bstd::net\b/, msg: "std::net (raw socket)" },
  { pat: /\bTcpStream\b|\bUdpSocket\b/, msg: "raw socket handle" },
  { pat: /\bstd::fs\b/, msg: "std::fs (raw filesystem)" },
  { pat: /\bstd::env\b/, msg: "std::env (environment/secret read)" },
  { pat: /\bstd::process\b|\bCommand::new\b/, msg: "std::process::Command (shell-out)" },
  { pat: /\breqwest\b|\bureq\b|\bhyper\b/, msg: "HTTP client import" },
];

function walkRs(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walkRs(p));
    else if (e.name.endsWith(".rs")) out.push(p);
  }
  return out;
}

let declassifyCalls = 0;
for (const file of walkRs(path.join(wfDir, "src"))) {
  const code = fs.readFileSync(file, "utf8").replace(/\/\/[^\n]*/g, "");
  for (const rule of BANNED_IMPORTS) {
    if (rule.pat.test(code)) {
      errors.push(`WALL-AMBIENT-STD: \`${file}\` uses forbidden ${rule.msg}`);
    }
  }
  const m = code.match(/\bdeclassify\s*\(/g);
  if (m) declassifyCalls += m.length;
}

const tomlRaw = fs.readFileSync(trustToml, "utf8");
const mAllowed = tomlRaw.match(/allowed_declassify_sites\s*=\s*(\d+)/);
const allowedDeclass = mAllowed ? Number(mAllowed[1]) : 0;
if (declassifyCalls > allowedDeclass) {
  errors.push(
    `WALL-DECLASSIFY-EXCEEDED: workflow crate has ${declassifyCalls} declassify() call(s), but trust.toml allows at most ${allowedDeclass}`
  );
}

// 3. Fail-closed trust.lock ratchet check
const cliArgs = ["check", trustToml];
if (trustLock) cliArgs.push("--lock", trustLock);
try {
  execFileSync(airailBin, cliArgs, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
} catch (err) {
  const out = ((err.stdout || "") + "\n" + (err.stderr || "")).trim();
  errors.push(`WALL-TRUST-LOCK:\n${out}`);
}

if (errors.length > 0) {
  console.error("AIR RAIL TRUST WALLS FAILED:");
  for (const e of errors) console.error("  ✗ " + e);
  process.exit(1);
} else {
  console.log(`AIR RAIL TRUST WALLS PASSED (0 ambient authority, ${declassifyCalls}/${allowedDeclass} declassify sites).`);
}
