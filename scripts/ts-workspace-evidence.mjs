#!/usr/bin/env node
/**
 * Polyglot Workspace Evidence Producer (`workspace.evidence.v1`).
 *
 * Inspects a real npm/pnpm TypeScript workspace (`package.json` workspaces)
 * AND optional Cargo workspace(s) (`cargo metadata --no-deps --format-version 1`),
 * emitting canonical `workspace.evidence.v1` JSON for zero-dep `rail check --evidence`.
 *
 * Usage:
 *   node scripts/ts-workspace-evidence.mjs <repo_dir> [--cargo <cargo_dir>] [--out <evidence.json>]
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const args = process.argv.slice(2);
let repoDir = null;
const cargoDirs = [];
const extraPkgDirs = [];
let outPath = null;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--cargo' && args[i + 1]) {
    cargoDirs.push(args[++i]);
  } else if (args[i] === '--pkg' && args[i + 1]) {
    extraPkgDirs.push(args[++i]);
  } else if (args[i] === '--out' && args[i + 1]) {
    outPath = args[++i];
  } else if (!args[i].startsWith('--')) {
    repoDir = args[i];
  }
}

if (!repoDir) {
  console.error('Usage: node scripts/ts-workspace-evidence.mjs <repo_dir> [--cargo <cargo_dir>] [--out <file.json>]');
  process.exit(2);
}

const rootAbs = path.resolve(repoDir);
const norm = (s) => s.trim().replace(/-/g, '_');

function expandWorkspaceGlob(root, pattern) {
  const clean = pattern.replace(/\/+$/, '');
  if (clean.endsWith('/*')) {
    const base = path.join(root, clean.slice(0, -2));
    if (!fs.existsSync(base)) return [];
    return fs
      .readdirSync(base, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => path.join(clean.slice(0, -2), d.name))
      .filter((rel) => fs.existsSync(path.join(root, rel, 'package.json')));
  }
  return fs.existsSync(path.join(root, clean, 'package.json')) ? [clean] : [];
}

const packages = [];

// 1. TypeScript / npm workspace packages
const rootPkgPath = path.join(rootAbs, 'package.json');
if (fs.existsSync(rootPkgPath)) {
  const rootPkg = JSON.parse(fs.readFileSync(rootPkgPath, 'utf8'));
  const patterns = Array.isArray(rootPkg.workspaces)
    ? rootPkg.workspaces
    : Array.isArray(rootPkg.workspaces?.packages)
      ? rootPkg.workspaces.packages
      : [];

  const relDirs = [];
  for (const pat of patterns) {
    relDirs.push(...expandWorkspaceGlob(rootAbs, pat));
  }
  for (const extra of extraPkgDirs) {
    for (const rel of expandWorkspaceGlob(rootAbs, extra)) {
      if (!relDirs.includes(rel)) relDirs.push(rel);
    }
  }

  const pkgNameToKey = new Map();
  const parsedPkgs = [];
  for (const rel of relDirs) {
    const pJson = JSON.parse(fs.readFileSync(path.join(rootAbs, rel, 'package.json'), 'utf8'));
    const leaf = rel.split('/').pop();
    const key = norm(leaf);
    if (pJson.name) {
      pkgNameToKey.set(pJson.name, key);
      pkgNameToKey.set(norm(pJson.name), key);
    }
    pkgNameToKey.set(rel, key);
    pkgNameToKey.set(key, key);
    parsedPkgs.push({ rel, key, pJson });
  }

  for (const { rel, key, pJson } of parsedPkgs) {
    const prodDeps = new Set();
    const devDeps = new Set();
    const extDeps = new Set();

    for (const [depName] of Object.entries(pJson.dependencies || {})) {
      const inTree = pkgNameToKey.get(depName) || pkgNameToKey.get(norm(depName));
      if (inTree && inTree !== key) prodDeps.add(inTree);
      else if (!inTree) extDeps.add(depName);
    }
    for (const [depName] of Object.entries(pJson.devDependencies || {})) {
      const inTree = pkgNameToKey.get(depName) || pkgNameToKey.get(norm(depName));
      if (inTree && inTree !== key) devDeps.add(inTree);
    }

    packages.push({
      name: key,
      package: pJson.name || key,
      path: rel,
      ecosystem: 'typescript',
      prod_deps: [...prodDeps].sort(),
      dev_deps: [...devDeps].sort(),
      external_deps: [...extDeps].sort(),
    });
  }
}

// 2. Optional Cargo workspaces (`cargo metadata --no-deps --format-version 1`)
for (const cDir of cargoDirs) {
  const cAbs = path.resolve(rootAbs, cDir);
  const manifest = path.join(cAbs, 'Cargo.toml');
  const res = spawnSync('cargo', ['metadata', '--no-deps', '--format-version', '1', '--manifest-path', manifest], {
    encoding: 'utf8',
    maxBuffer: 20 * 1024 * 1024,
  });
  if (res.status !== 0) {
    console.error(`cargo metadata failed for ${manifest}:\n${res.stderr}`);
    process.exit(1);
  }
  const meta = JSON.parse(res.stdout);
  const wsMembers = new Set(meta.workspace_members || []);
  const wsRoot = (meta.workspace_root || '').replace(/\/+$/, '');
  const pkgToKey = new Map();
  const members = [];

  for (const pkg of meta.packages || []) {
    if (wsMembers.size > 0 && !wsMembers.has(pkg.id)) continue;
    const dir = (pkg.manifest_path || '').replace(/\/Cargo\.toml$/, '');
    const rel = dir.startsWith(rootAbs) ? path.relative(rootAbs, dir) : path.relative(wsRoot, dir);
    const leaf = rel.split('/').pop() || pkg.name;
    const key = norm(leaf);
    pkgToKey.set(pkg.name, key);
    pkgToKey.set(norm(pkg.name), key);
    members.push({ pkg, rel, key });
  }

  for (const { pkg, rel, key } of members) {
    const prodDeps = new Set();
    const devDeps = new Set();
    const extDeps = new Set();
    for (const d of pkg.dependencies || []) {
      const isDev = d.kind === 'dev';
      const isLocal = Boolean(d.path) || d.source == null;
      const inTree = isLocal ? (pkgToKey.get(d.name) || pkgToKey.get(norm(d.name))) : null;
      if (inTree && inTree !== key) {
        if (isDev) devDeps.add(inTree);
        else prodDeps.add(inTree);
      } else if (!inTree && !isDev) {
        extDeps.add(d.name);
      }
    }
    packages.push({
      name: key,
      package: pkg.name,
      path: rel,
      ecosystem: 'cargo',
      prod_deps: [...prodDeps].sort(),
      dev_deps: [...devDeps].sort(),
      external_deps: [...extDeps].sort(),
    });
  }
}

const evidence = {
  schema: 'workspace.evidence.v1',
  ecosystem: cargoDirs.length > 0 ? 'polyglot' : 'typescript',
  producer: 'ts-workspace-evidence',
  packages,
};

const serialized = JSON.stringify(evidence, null, 2) + '\n';
if (outPath) {
  fs.writeFileSync(outPath, serialized);
} else {
  process.stdout.write(serialized);
}
