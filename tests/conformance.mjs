#!/usr/bin/env node
/**
 * Cross-Tool Conformance + Astra Negative-Fixture Suite.
 *
 * Exercises the REAL binaries across all four tools:
 *   - Paperclip (`dotwork`)
 *   - Tinkertank (`machine` + runtime)
 *   - Air Rail (`rail`)
 *   - Airlock (`airlock`)
 *
 * Proves both:
 *   1. Positive end-to-end conformance (compile, emit via external adapters, execute runtime, run live Airlock walls).
 *   2. Negative falsification corpus (every broken/incomplete/widened/trifecta case fails for its exact expected reason).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const AIRAIL_ROOT = path.resolve(import.meta.dirname, '..');
const FOURTHPLACES = path.resolve(AIRAIL_ROOT, '..');

const BINS = {
  rail: path.join(AIRAIL_ROOT, 'target/debug/rail'),
  machine: path.join(FOURTHPLACES, 'tinkertank/target/debug/machine'),
  dotwork: path.join(FOURTHPLACES, 'dotwork/libs/rust/target/debug/dotwork'),
  airlock: path.join(FOURTHPLACES, 'airlock/target/debug/airlock'),
  tinkertankRuntime: path.join(FOURTHPLACES, 'tinkertank/libs/runtime'),
  mothershipSchema: path.join(AIRAIL_ROOT, 'examples/hosts/mothership.schema.json'),
  rootsignalSchema: path.join(AIRAIL_ROOT, 'examples/hosts/rootsignal.schema.json'),
  rootsignalModules: path.join(FOURTHPLACES, 'rootsignal/modules'),
};

function run(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 20 * 1024 * 1024, ...opts });
  return {
    code: res.status ?? -1,
    ok: res.status === 0,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
    combined: `${res.stdout || ''}\n${res.stderr || ''}`.trim(),
  };
}

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    console.error(`  [FAIL] ${name}`);
    console.error(err);
    process.exit(1);
  }
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rail-conformance-'));
console.log(`Cross-Tool Conformance Suite · workspace: ${tmpDir}\n`);

// ── 1. POSITIVE END-TO-END CONFORMANCE (ALL 4 TOOLS COMPILED & EXECUTED) ─────
await test('E2E Positive: .machine + .rail -> dotwork scaffold -> rail build -> dotwork mounts -> Node runtime -> Airlock 15/15 walls', async () => {
  const appDir = path.join(tmpDir, 'e2e_app');
  fs.mkdirSync(path.join(appDir, 'gen'), { recursive: true });
  fs.mkdirSync(path.join(appDir, 'ui'), { recursive: true });
  fs.mkdirSync(path.join(appDir, 'manifests'), { recursive: true });

  const machineSrc = `context ledger (layer: domain, reaches: [host]) {
  struct Entry { id: string, amount: i64 }
  struct View { phase: string, totalLabel: string, overCap: bool, rows: Entry[], query: string }

  in submitClicked
  in resetClicked
  in queryChanged(value: string)
  pub fact entry_recorded(id: string, amount: i64)

  machine flow {
    data { entries: Entry[] = [], cap: i64 = 500, query: string = "" }
    states initial idle {
      idle {
        on submitClicked -> saving
        on queryChanged
      }
      saving {
        on saveEntry.ok -> idle emit pub entry_recorded(id, amount)
        on saveEntry.fail -> error
      }
      error(message: string) {
        on resetClicked -> idle
      }
    }
    property "entry count never decreases"
  }

  pub view ui: View reads flow

  effect saveEntry (in: saving, concurrency: leading, uses: [host]) {
    on enter saving
    ok   (id: string, amount: i64)
    fail (message: string)
  }
}
`;

  const railSrc = `rail ledger (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    llm      classifyEntry (max: $0.25/day, tools: none)
    store    sqlite        (table: ledger, scope: owner(account_id), cas: rev)
    limits   (max_step_ms: 50, max_payload_bytes: 65536)
    taint    untrusted:    [classifyEntry.rawText]
    classify pii:          [ledger.note]
  }

  mount LedgerApp to ledger.flow {
    phase      <- ui.phase
    overCap    <- ui.overCap
    totalLabel <- ui.totalLabel
    each entryList <- ui.rows (key: id) as EntryRow {
      label <- row.id
      meta  <- row.amount
    }
    query <- ui.query
    on queryChanged -> queryChanged
    on submitRequested -> submitClicked
    on resetRequested  -> resetClicked
  }

  routes (mode: durable) {
    on ledger.entry_recorded -> [audit_log] (dedupe: id, deadline: 30s) taint propagate
  }

  always "untrusted text never reaches irreversible sinks unapproved and daily spend stays <= $0.50/day" {
    (tainted_by(classifyEntry.rawText, untrusted) => require_approval) and max_spend <= $0.50/day and no_lethal_trifecta
  }
}
`;

  const mPath = path.join(appDir, 'ledger.machine');
  const rPath = path.join(appDir, 'ledger.rail');
  const mManPath = path.join(appDir, 'manifests/machine.manifest.v1.json');
  const uManPath = path.join(appDir, 'manifests/ui.manifest.v1.json');
  const pcPath = path.join(appDir, 'ui/app.pc');
  const planPath = path.join(appDir, 'gen/topology.plan.json');
  fs.writeFileSync(mPath, machineSrc);
  fs.writeFileSync(rPath, railSrc);

  // 1. Tinkertank check + inspect + build
  const mc = run(BINS.machine, ['check', mPath]);
  assert.equal(mc.code, 0, mc.combined);
  const mi = run(BINS.machine, ['inspect', '--json', mPath]);
  assert.equal(mi.code, 0, mi.combined);
  fs.writeFileSync(mManPath, mi.stdout);
  const mMan = JSON.parse(mi.stdout);
  assert.equal(mMan.schema, 'machine.manifest.v1');
  assert.equal(mMan.producer, 'tinkertank');
  assert.ok(mMan.types?.Entry?.fields?.amount, 'machine manifest should export struct fields');

  // Symlink @fourthplaces/machine-runtime
  const nm = path.join(appDir, 'node_modules/@fourthplaces/machine-runtime');
  fs.mkdirSync(path.dirname(nm), { recursive: true });
  fs.symlinkSync(BINS.tinkertankRuntime, nm, 'dir');

  const mb = run(BINS.machine, ['build', '--emit', 'ts', '--runtime', '@fourthplaces/machine-runtime', '--out', path.join(appDir, 'gen'), mPath]);
  assert.equal(mb.code, 0, mb.combined);

  // 2. Rail plan -> dotwork rail-scaffold -> dotwork verify --fix -> dotwork ui-manifest
  const rp = run(BINS.rail, ['plan', rPath, '--out', planPath]);
  assert.equal(rp.code, 0, rp.combined);
  const scaf = run(BINS.dotwork, ['rail-scaffold', planPath, '--machine', mManPath, '--out', pcPath]);
  assert.equal(scaf.code, 0, scaf.combined);
  const dv = run(BINS.dotwork, ['verify', '--fix', '--json', pcPath]);
  assert.equal(dv.code, 0, dv.combined);
  const um = run(BINS.dotwork, ['ui-manifest', pcPath]);
  assert.equal(um.code, 0, um.combined);
  fs.writeFileSync(uManPath, um.stdout);
  const uMan = JSON.parse(um.stdout);
  assert.equal(uMan.schema, 'ui.manifest.v1');
  assert.equal(uMan.producer, 'dotwork');
  assert.ok(uMan.source_digest?.startsWith('fnv1a64:'));

  // 3. Complete closed-mode rail build (all manifests supplied!)
  const rb = run(BINS.rail, [
    'build', rPath,
    '--ui', uManPath,
    '--machine', mManPath,
    '--host-schema', BINS.mothershipSchema,
    '--out', path.join(appDir, 'policy'),
  ]);
  assert.equal(rb.code, 0, rb.combined);
  assert.ok(fs.existsSync(path.join(appDir, 'policy/trust.toml')));
  assert.ok(fs.existsSync(path.join(appDir, 'policy/topology.v1.json')));
  // airail-core must NOT emit React/SwiftUI directly!
  assert.ok(!fs.existsSync(path.join(appDir, 'policy/ledger.mounts.tsx')));
  assert.ok(!fs.existsSync(path.join(appDir, 'policy/ledger.mounts.swift')));

  // 4. External dotwork mount adapter consumes topology.v1.json into separate mounts/ dir (Metal + React + SwiftUI!)
  const rm = run(BINS.dotwork, [
    'rail-mounts',
    path.join(appDir, 'policy/topology.v1.json'),
    '--pc', pcPath,
    '--out', path.join(appDir, 'mounts'),
    '--target', 'all',
  ]);
  assert.equal(rm.code, 0, rm.combined);
  const tsx = fs.readFileSync(path.join(appDir, 'mounts/ledger.mounts.tsx'), 'utf8');
  const swift = fs.readFileSync(path.join(appDir, 'mounts/ledger.mounts.swift'), 'utf8');
  const metal = fs.readFileSync(path.join(appDir, 'mounts/ledger.metal.mjs'), 'utf8');
  assert.ok(tsx.includes('submitRequestedDisabled: !canAccept("submitClicked")'));
  assert.ok(swift.includes('ForEach(store.ui.rows, id: \\.id)'));
  assert.ok(metal.includes('export function mountApp'));
  assert.ok(!metal.includes('from "react"'), 'metal emitter must NEVER import React');
  assert.ok(!metal.includes('querySelector'), 'compiled metal must NEVER use querySelector');
  assert.ok(!metal.includes('MOUNTS'), 'compiled metal must NEVER interpret MOUNTS JSON');
  const domMjs = fs.readFileSync(path.join(appDir, 'mounts/app.pc.dom.mjs'), 'utf8');
  assert.ok(!domMjs.includes('querySelector'), 'compiled pc-dom must NEVER use querySelector');
  assert.ok(!domMjs.includes('data-pc-slot'), 'compiled pc-dom must NEVER wrap slots in span');

  // 5. Execute the real compiled Tinkertank machine + pure handler + autoVerifyContext!
  const pureTs = `import { defineLedgerPure } from "./ledger.gen.ts";
export const ledgerPure = defineLedgerPure({
  flow: {
    idle: {
      submitClicked: (_state, _ev, next) => next.saving(),
      queryChanged: (_state, ev, data) => {
        data.query = ev.value;
      },
    },
    saving: {
      "saveEntry.ok": (_state, ev, next, data) => {
        data.entries = [...data.entries, { id: ev.id, amount: ev.amount }];
        return next.idle();
      },
      "saveEntry.fail": (_state, ev, next) => next.error({ message: ev.message }),
    },
    error: {
      resetClicked: (_state, _ev, next) => next.idle(),
    },
    properties: {
      "entry count never decreases": (before, after, ev) => {
        const bLen = before.flowData.entries.length;
        const aLen = after.flowData.entries.length;
        return aLen >= bLen && (ev.type === "saveEntry.ok" ? aLen === bLen + 1 : aLen === bLen);
      },
    },
  },
  views: {
    ui: (state, data) => {
      const total = data.entries.reduce((s, e) => s + e.amount, 0);
      const q = data.query.toLowerCase();
      return {
        phase: state.state,
        totalLabel: String(total),
        overCap: total > data.cap,
        rows: q ? data.entries.filter((e) => e.id.toLowerCase().includes(q)) : data.entries,
        query: data.query,
      };
    },
  },
});
`;
  fs.writeFileSync(path.join(appDir, 'gen/ledger.pure.ts'), pureTs);
  const mcd = run(BINS.machine, ['check', '--dir', path.join(appDir, 'gen'), mPath]);
  assert.equal(mcd.code, 0, mcd.combined);

  const genMod = await import(pathToFileURL(path.join(appDir, 'gen/ledger.gen.ts')).href);
  const pureMod = await import(pathToFileURL(path.join(appDir, 'gen/ledger.pure.ts')).href);
  const rtMod = await import(pathToFileURL(path.join(BINS.tinkertankRuntime, 'index.ts')).href);
  const testMod = await import(pathToFileURL(path.join(BINS.tinkertankRuntime, 'testing.ts')).href);

  const autoRes = await testMod.autoVerifyContext(genMod.LedgerSpec, pureMod.ledgerPure, { steps: 300, seed: 7 });
  assert.equal(autoRes.steps, 300, JSON.stringify(autoRes));
  assert.ok(autoRes.propertyMutationCatches['entry count never decreases'] >= 1, JSON.stringify(autoRes));

  // Observable execution trace check
  const clock = testMod.createFakeClock();
  const rt = rtMod.createContextRuntime(genMod.LedgerSpec, {
    pure: pureMod.ledgerPure,
    io: {
      effects: {
        saveEntry: (_ctx, { ok }) => Promise.resolve(ok({ id: 'e1', amount: 650 })),
      },
    },
    clock,
    enforceProperties: true,
  });
  rt.dispatch('submitClicked', {});
  await new Promise((r) => setTimeout(r, 20));
  const v = rt.evalView('ui');
  assert.equal(v.phase, 'idle');
  assert.equal(v.overCap, true);
  assert.equal(v.rows.length, 1);
  rt.dispose();

  // 6. Real Airlock live outer fortress proof against emitted trust.toml!
  const aw = run(BINS.airlock, ['test-walls', path.join(appDir, 'policy/trust.toml')]);
  assert.equal(aw.code, 0, aw.combined);
  assert.ok(aw.combined.includes('WALL PROOF CERT:'), aw.combined);
});

// ── 2. REAL WORKSPACE EVIDENCE CONFORMANCE (CARGO METADATA ON ROOT SIGNAL) ───
await test('Workspace Evidence: Root Signal requires --host-schema (INCOMPLETE=3) and passes with cargo metadata (PASS=0)', () => {
  const rsRail = path.join(AIRAIL_ROOT, 'examples/rootsignal.rail');
  const inc = run(BINS.rail, ['check', rsRail, '--workspace', BINS.rootsignalModules]);
  assert.equal(inc.code, 3, `expected exit 3 (INCOMPLETE), got ${inc.code}: ${inc.combined}`);
  assert.ok(inc.combined.includes('RAIL-INCOMPLETE-HOST-SCHEMA'), inc.combined);

  const pass = run(BINS.rail, [
    'check', rsRail,
    '--host-schema', BINS.rootsignalSchema,
    '--workspace', BINS.rootsignalModules,
  ]);
  assert.equal(pass.code, 0, pass.combined);
  assert.ok(pass.combined.includes('rail check: PASS'), pass.combined);
});

// ── 3. ASTRA NEGATIVE-FIXTURE CORPUS ─────────────────────────────────────────
await test('Negative 1 (Astra #1): Closed-mode receipt_tracker without manifests returns INCOMPLETE (exit 3), never PASS', () => {
  const res = run(BINS.rail, ['check', path.join(AIRAIL_ROOT, 'examples/receipt_tracker.rail')]);
  assert.equal(res.code, 3, `expected exit 3, got ${res.code}: ${res.combined}`);
  assert.ok(res.combined.includes('RAIL-INCOMPLETE-UI'));
  assert.ok(res.combined.includes('RAIL-INCOMPLETE-MACHINE'));
  assert.ok(res.combined.includes('RAIL-INCOMPLETE-HOST-SCHEMA'));
});

await test('Negative 2: rail build in closed mode without manifests refuses to emit trust.toml (exit 3)', () => {
  const outDir = path.join(tmpDir, 'incomplete_build');
  const res = run(BINS.rail, ['build', path.join(AIRAIL_ROOT, 'examples/receipt_tracker.rail'), '--out', outDir]);
  assert.equal(res.code, 3, `expected exit 3, got ${res.code}: ${res.combined}`);
  assert.ok(!fs.existsSync(path.join(outDir, 'trust.toml')), 'must NOT emit trust.toml on INCOMPLETE');
});

await test('Negative 3 (Astra #2): $0.25/day -> $0.25/hour fails rail diff AND changes trust.toml', () => {
  const dPath = path.join(tmpDir, 'day.rail');
  const hPath = path.join(tmpDir, 'hour.rail');
  fs.writeFileSync(dPath, 'rail app (version: v1, host: "mothership/v1", mode: closed) { cap { llm p (max: $0.25/day, tools: none) } }\n');
  fs.writeFileSync(hPath, 'rail app (version: v1, host: "mothership/v1", mode: closed) { cap { llm p (max: $0.25/hour, tools: none) } }\n');

  const dRes = run(BINS.rail, ['diff', dPath, hPath]);
  assert.equal(dRes.code, 1, `expected diff BLOCK, got ${dRes.code}: ${dRes.combined}`);
  assert.ok(dRes.combined.includes('[WIDENING:budget]'), dRes.combined);

  const dOut = path.join(tmpDir, 'out_day');
  const hOut = path.join(tmpDir, 'out_hour');
  assert.equal(run(BINS.rail, ['build', dPath, '--host-schema', BINS.mothershipSchema, '--out', dOut]).code, 0);
  assert.equal(run(BINS.rail, ['build', hPath, '--host-schema', BINS.mothershipSchema, '--out', hOut]).code, 0);
  const tDay = fs.readFileSync(path.join(dOut, 'trust.toml'), 'utf8');
  const tHour = fs.readFileSync(path.join(hOut, 'trust.toml'), 'utf8');
  assert.ok(tDay.includes('max_budget_micro_usd = 250000'));
  assert.ok(tHour.includes('max_budget_micro_usd = 6000000'));
});

await test('Negative 4: Unknown spend period ($0.25/fortnight) fails loudly (RAIL-POLICY-UNSUPPORTED-PERIOD)', () => {
  const p = path.join(tmpDir, 'bad_period.rail');
  fs.writeFileSync(p, 'rail app (version: v1, host: "mothership/v1", mode: closed) { cap { llm p (max: $0.25/fortnight) } }\n');
  const res = run(BINS.rail, ['check', p, '--host-schema', BINS.mothershipSchema]);
  assert.equal(res.code, 1);
  assert.ok(res.combined.includes('RAIL-POLICY-UNSUPPORTED-PERIOD'), res.combined);
});

await test('Negative 5: Lethal Trifecta fails loudly (RAIL-POLICY-LETHAL-TRIFECTA)', () => {
  const p = path.join(tmpDir, 'trifecta.rail');
  fs.writeFileSync(p, `rail app (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    http web (allow: ["api.example.com"])
    taint untrusted: [web.body]
    classify secret: [vault.key]
  }
}\n`);
  const res = run(BINS.rail, ['check', p, '--host-schema', BINS.mothershipSchema]);
  assert.equal(res.code, 1);
  assert.ok(res.combined.includes('RAIL-POLICY-LETHAL-TRIFECTA'), res.combined);
});

await test('Negative 6 (Astra #3): Unexecuted `expect` block is rejected at parse time', () => {
  const p = path.join(tmpDir, 'expect.rail');
  fs.writeFileSync(p, 'rail app (version: v1, mode: closed) { expect "foo" { send a assert ok == true } }\n');
  const res = run(BINS.rail, ['check', p]);
  assert.equal(res.code, 1);
  assert.ok(res.combined.includes('expect'), res.combined);
});

await test('Negative 7: Sidecar rail.baseline.json shrinking ratchet CLI lifecycle (init -> pass -> stale fail -> prune -> pass -> trade fail -> incomplete fail)', () => {
  const bDir = path.join(tmpDir, 'baseline_test');
  fs.mkdirSync(bDir, { recursive: true });
  const rPath = path.join(bDir, 'app.rail');
  const evBad = path.join(bDir, 'ev_bad.json');
  const evFixed = path.join(bDir, 'ev_fixed.json');
  const b0Path = path.join(bDir, 'rail.baseline.b0.json');
  const b1Path = path.join(bDir, 'rail.baseline.json');

  fs.writeFileSync(rPath, `rail debt (version: v1, mode: ratchet) {
  layers [base, service]
  organ a (layer: base, allow: [])
  organ b (layer: service, allow: [a])
}\n`);
  fs.writeFileSync(evBad, JSON.stringify({
    schema: 'workspace.evidence.v1',
    ecosystem: 'cargo',
    packages: [
      { name: 'a', path: 'a', prod_deps: ['b'], dev_deps: [], external_deps: [] },
      { name: 'b', path: 'b', prod_deps: ['a'], dev_deps: [], external_deps: [] },
    ],
  }));
  fs.writeFileSync(evFixed, JSON.stringify({
    schema: 'workspace.evidence.v1',
    ecosystem: 'cargo',
    packages: [
      { name: 'a', path: 'a', prod_deps: [], dev_deps: [], external_deps: [] },
      { name: 'b', path: 'b', prod_deps: ['a'], dev_deps: [], external_deps: [] },
    ],
  }));

  // init baseline
  assert.equal(run(BINS.rail, ['baseline', 'init', rPath, '--evidence', evBad, '--out', b1Path]).code, 0);
  fs.copyFileSync(b1Path, b0Path);

  // existing debt passes
  assert.equal(run(BINS.rail, ['check', rPath, '--evidence', evBad, '--baseline', b1Path, '--base-baseline', b0Path]).code, 0);

  // missing evidence with baseline STILL returns INCOMPLETE (exit 3)
  assert.equal(run(BINS.rail, ['check', rPath, '--baseline', b1Path, '--base-baseline', b0Path]).code, 3);

  // fixed debt without pruning MUST FAIL with RAIL-BASELINE-STALE
  const stale = run(BINS.rail, ['check', rPath, '--evidence', evFixed, '--baseline', b1Path, '--base-baseline', b0Path]);
  assert.equal(stale.code, 1);
  assert.ok(stale.combined.includes('RAIL-BASELINE-STALE'), stale.combined);

  // prune removes resolved entry, then passes!
  assert.equal(run(BINS.rail, ['baseline', 'prune', rPath, '--evidence', evFixed, '--baseline', b1Path]).code, 0);
  assert.equal(run(BINS.rail, ['check', rPath, '--evidence', evFixed, '--baseline', b1Path, '--base-baseline', b0Path]).code, 0);

  // trading debt (adding a new entry not in B0) MUST FAIL with RAIL-BASELINE-WIDENED
  fs.writeFileSync(b1Path, JSON.stringify({
    version: 1,
    violations: [{ rule: 'RAIL-WS-EDGE-FORBIDDEN', subject: 'a', target: 'c', evidence: 'ws:a:prod->c' }],
  }));
  const trade = run(BINS.rail, ['check', rPath, '--evidence', evBad, '--baseline', b1Path, '--base-baseline', b0Path]);
  assert.equal(trade.code, 1);
  assert.ok(trade.combined.includes('RAIL-BASELINE-WIDENED'), trade.combined);
});

await test('Negative 8 (SRP Guard): airail-core has ZERO external deps and ZERO React/SwiftUI/Paperclip codegen', () => {
  const cargoToml = fs.readFileSync(path.join(AIRAIL_ROOT, 'crates/airail-core/Cargo.toml'), 'utf8');
  const depsSection = cargoToml.split('[dependencies]')[1]?.split('[')[0]?.trim() || '';
  assert.equal(depsSection, '', `airail-core [dependencies] must stay empty, found: ${depsSection}`);

  const srcDir = path.join(AIRAIL_ROOT, 'crates/airail-core/src');
  for (const file of fs.readdirSync(srcDir)) {
    const body = fs.readFileSync(path.join(srcDir, file), 'utf8');
    assert.ok(!body.includes('import React'), `${file} leaked React codegen`);
    assert.ok(!body.includes('import SwiftUI'), `${file} leaked SwiftUI codegen`);
  }
});

await test('Polyglot Workspace Evidence: Omono (TypeScript + Rust hybrid) passes rail check in closed mode', () => {
  const omonoEv = path.join(tmpDir, 'omono.ev.json');
  const evRes = run('node', [
    path.join(AIRAIL_ROOT, 'scripts/ts-workspace-evidence.mjs'),
    path.join(FOURTHPLACES, 'omono'),
    '--cargo', 'apps/omono',
    '--out', omonoEv,
  ]);
  assert.equal(evRes.code, 0, evRes.combined);
  const chk = run(BINS.rail, [
    'check',
    path.join(AIRAIL_ROOT, 'examples/omono.rail'),
    '--host-schema', path.join(AIRAIL_ROOT, 'examples/hosts/omono.schema.json'),
    '--evidence', omonoEv,
  ]);
  assert.equal(chk.code, 0, chk.combined);
  assert.ok(chk.combined.includes('rail check: PASS'), chk.combined);
});

await test('Negative 9: Violated or undecidable `always` laws fail loudly (ZERO unexecuted assertions)', () => {
  const p = path.join(tmpDir, 'bad_laws.rail');
  fs.writeFileSync(p, `rail app (version: v1, host: "mothership/v1", mode: advisory) {
  cap { llm a (max: $0.50/day) }
  always "violated cap" { max_spend <= $0.10/day }
  always "undecidable prose" { outcome == ConfirmedEmpty }
}\n`);
  const res = run(BINS.rail, ['check', p]);
  assert.equal(res.code, 1, res.combined);
  assert.ok(res.combined.includes('RAIL-LAW-VIOLATED'), res.combined);
  assert.ok(res.combined.includes('RAIL-LAW-UNDECIDABLE'), res.combined);
});

await test('Clean-Room Metal Demo: real Run-4 Invoice Desk compiles end-to-end with 0 React + Airlock 15/15 walls', () => {
  const res = run('node', [
    path.join(AIRAIL_ROOT, 'examples/metal_demo/build_and_serve.mjs'),
    '--build-only',
  ]);
  assert.equal(res.code, 0, res.combined);
  assert.ok(res.combined.includes('ZERO React, ZERO npm deps'), res.combined);
  assert.ok(res.combined.includes('WALL PROOF CERT:'), res.combined);
});

await test('Mothership Gate 1-3 E2E: shared types.machine + multi-evidence merge + multi-file .pc + bodyless host widget + multi-context DOM/React/SwiftUI', async () => {
  const msDir = path.join(tmpDir, 'mothership_e2e');
  const pcAppDir = path.join(msDir, 'pc/app');
  const pcKitDir = path.join(msDir, 'pc/kit');
  const machDir = path.join(msDir, 'machines');
  const manDir = path.join(msDir, 'manifests');
  const outDir = path.join(msDir, 'out');
  fs.mkdirSync(pcAppDir, { recursive: true });
  fs.mkdirSync(pcKitDir, { recursive: true });
  fs.mkdirSync(machDir, { recursive: true });
  fs.mkdirSync(manDir, { recursive: true });
  fs.mkdirSync(outDir, { recursive: true });

  // 1. Shared types.machine + 2 separate contexts (chat & composer), NO workspace.machine
  fs.writeFileSync(path.join(machDir, 'types.machine'), `types shared {
  enum MsgKind { user, assistant }
  struct MsgRow { id: string, kind: MsgKind, body: string }
}
`);
  fs.writeFileSync(path.join(machDir, 'chat.machine'), `context chat (layer: domain) {
  struct ChatUi { title: string, showPreview: bool, previewMd: string, messages: MsgRow[] }
  in linkOpened(href: string)
  in messageCopied(id: string)
  machine flow {
    data { title: string = "Room", showPreview: bool = true, previewMd: string = "# Hi", messages: MsgRow[] = [] }
    states initial ready {
      ready {
        on linkOpened
        on messageCopied
      }
    }
  }
  pub view ui: ChatUi reads flow
}
`);
  fs.writeFileSync(path.join(machDir, 'composer.machine'), `context composer (layer: domain) {
  struct DraftUi { text: string }
  in draftUpdated(value: string)
  in messageSent
  machine flow {
    data { text: string = "" }
    states initial idle {
      idle {
        on draftUpdated
        on messageSent
      }
    }
  }
  pub view draft: DraftUi reads flow
}
`);

  // Verify workspace-less `machine check` + batch `machine inspect --json --out` with shared types.machine!
  const chkMach = run(BINS.machine, [
    'check',
    path.join(machDir, 'types.machine'),
    path.join(machDir, 'chat.machine'),
    path.join(machDir, 'composer.machine'),
  ]);
  assert.equal(chkMach.code, 0, chkMach.combined);

  const inspMach = run(BINS.machine, [
    'inspect', '--json', '--out', manDir,
    path.join(machDir, 'types.machine'),
    path.join(machDir, 'chat.machine'),
    path.join(machDir, 'composer.machine'),
  ]);
  assert.equal(inspMach.code, 0, inspMach.combined);
  const chatManifest = JSON.parse(fs.readFileSync(path.join(manDir, 'chat.manifest.v1.json'), 'utf8'));
  assert.ok(chatManifest.types.MsgKind?.variants?.includes('assistant'), 'shared enum must resolve into manifest');
  assert.equal(chatManifest.views.ui.fields.messages, 'MsgRow[]');

  // 2. Multi-file .pc graph: pc/kit/markdown.pc (bodyless host widget) + pc/kit/row.pc + pc/app/chat.pc
  fs.writeFileSync(path.join(pcKitDir, 'markdown.pc'), `public component MarkdownStream {
  prop markdown: string = ""
  signal linkClicked(href: string)
}
`);
  fs.writeFileSync(path.join(pcKitDir, 'row.pc'), `public component MessageRow {
  prop body: string = ""
  signal copied
  render div rowRoot {
    span { text body }
    button copyBtn (type: "button") {
      on press -> copied
      text "Copy"
    }
  }
}
`);
  fs.writeFileSync(path.join(pcAppDir, 'chat.pc'), `import "../kit/markdown.pc" as md
import "../kit/row.pc" as rows

public component ChatColumn {
  prop title: string = ""
  prop draftText: string = ""
  signal draftChanged(value: string)
  signal sent
  render div root {
    h2 { text title }
    slot messages { text "No messages" }
    slot previewSlot { text "" }
    input draftIn (type: "text", value: draftText) {
      on input -> draftChanged
    }
    button sendBtn (type: "button") {
      on press -> sent
      text "Send"
    }
  }
}
`);

  const uiManRes = run(BINS.dotwork, ['ui-manifest', path.join(pcAppDir, 'chat.pc')]);
  assert.equal(uiManRes.code, 0, uiManRes.combined);
  const uiManPath = path.join(manDir, 'ui.manifest.v1.json');
  fs.writeFileSync(uiManPath, uiManRes.stdout);
  const uiMan = JSON.parse(uiManRes.stdout);
  assert.ok(uiMan.components.ChatColumn, 'entry ChatColumn must be exported');
  assert.ok(uiMan.components.MessageRow, 'imported MessageRow must be exported via PcGraph');
  assert.ok(uiMan.components.MarkdownStream, 'imported bodyless MarkdownStream host widget must be exported');
  assert.equal(uiMan.components.MarkdownStream.ports.linkClicked.kind, 'signal');

  // 3. Repeatable polyglot --evidence (Rust + TS) + multi-context mount + expanded mothership caps
  const rustEv = path.join(manDir, 'rust.ev.json');
  const tsEv = path.join(manDir, 'ts.ev.json');
  fs.writeFileSync(rustEv, JSON.stringify({
    schema: 'workspace.evidence.v1',
    ecosystem: 'cargo',
    packages: [{ name: 'ms_kernel', path: 'crates/ms-kernel', prod_deps: [], dev_deps: [], external_deps: [] }],
  }));
  fs.writeFileSync(tsEv, JSON.stringify({
    schema: 'workspace.evidence.v1',
    ecosystem: 'typescript',
    packages: [{ name: 'ms_desktop', path: 'apps/desktop', prod_deps: ['ms_kernel'], dev_deps: [], external_deps: [] }],
  }));

  const railPath = path.join(msDir, 'chat_app.rail');
  fs.writeFileSync(railPath, `rail chat_app (version: v1, host: "mothership/v1", mode: closed) {
  layers [domain, app]
  cap {
    fs_workspace ws (scope: folder(root))
    shell_watch watch (cost: 0)
    surface tab (kind: live)
    agent_turn spec (role: reviewer)
  }
  organ ms_kernel (layer: domain, allow: [])
  organ ms_desktop (layer: app, allow: [ms_kernel])

  mount ChatColumn to chat.flow, composer.flow {
    title <- chat.ui.title
    draftText <- composer.draft.text
    on draftChanged -> composer.draftUpdated
    on sent -> composer.messageSent
    each messages <- chat.ui.messages (key: id) as MessageRow {
      body <- row.body
      on copied -> chat.messageCopied(row.id)
    }
    when chat.ui.showPreview mount MarkdownStream at previewSlot {
      markdown <- chat.ui.previewMd
      on linkClicked -> chat.linkOpened
    }
  }
}
`);

  const railChk = run(BINS.rail, [
    'check', railPath,
    '--host-schema', BINS.mothershipSchema,
    '--ui', uiManPath,
    '--machine', path.join(manDir, 'chat.manifest.v1.json'),
    '--machine', path.join(manDir, 'composer.manifest.v1.json'),
    '--evidence', rustEv,
    '--evidence', tsEv,
  ]);
  assert.equal(railChk.code, 0, railChk.combined);
  assert.ok(railChk.combined.includes('rail check: PASS'), railChk.combined);

  const railBuild = run(BINS.rail, [
    'build', railPath,
    '--host-schema', BINS.mothershipSchema,
    '--ui', uiManPath,
    '--machine', path.join(manDir, 'chat.manifest.v1.json'),
    '--machine', path.join(manDir, 'composer.manifest.v1.json'),
    '--evidence', rustEv,
    '--evidence', tsEv,
    '--out', outDir,
  ]);
  assert.equal(railBuild.code, 0, railBuild.combined);

  // 4. Emit DOM + React (--target react) + SwiftUI from ONE topology.v1.json + multi-file .pc graph!
  const mountsRes = run(BINS.dotwork, [
    'rail-mounts', path.join(outDir, 'topology.v1.json'),
    '--pc', path.join(pcAppDir, 'chat.pc'),
    '--target', 'all',
    '--out', outDir,
  ]);
  assert.equal(mountsRes.code, 0, mountsRes.combined);

  // Verify multi-file DOM outputs (app/chat.pc.dom.mjs + kit/markdown.pc.dom.mjs + kit/row.pc.dom.mjs)
  assert.ok(fs.existsSync(path.join(outDir, 'app/chat.pc.dom.mjs')), 'missing app/chat.pc.dom.mjs');
  assert.ok(fs.existsSync(path.join(outDir, 'kit/markdown.pc.dom.mjs')), 'missing kit/markdown.pc.dom.mjs');
  assert.ok(fs.existsSync(path.join(outDir, 'kit/row.pc.dom.mjs')), 'missing kit/row.pc.dom.mjs');

  const metalSrc = fs.readFileSync(path.join(outDir, 'chat_app.metal.mjs'), 'utf8');
  assert.ok(metalSrc.includes('import { createChatColumn } from "./app/chat.pc.dom.mjs"'), metalSrc);
  assert.ok(metalSrc.includes('import { createMarkdownStream } from "./kit/markdown.pc.dom.mjs"'), metalSrc);
  assert.ok(metalSrc.includes('import { createMessageRow } from "./kit/row.pc.dom.mjs"'), metalSrc);
  assert.ok(metalSrc.includes('const _ctx_chat = _resolveCtx(ctxMap, "chat.flow", null);'), metalSrc);
  assert.ok(metalSrc.includes('const _ctx_composer = _resolveCtx(ctxMap, "composer.flow", null);'), metalSrc);
  assert.ok(metalSrc.includes('_h.onSignal("linkClicked"'), metalSrc);

  // Verify `--target react` alias emits both ChatColumnScreen AND ChatColumnMount (useSyncExternalStore)
  const reactOnlyRes = run(BINS.dotwork, [
    'rail-mounts', path.join(outDir, 'topology.v1.json'),
    '--pc', path.join(pcAppDir, 'chat.pc'),
    '--target', 'react',
    '--out', outDir,
  ]);
  assert.equal(reactOnlyRes.code, 0, reactOnlyRes.combined);
  const reactSrc = fs.readFileSync(path.join(outDir, 'chat_app.mounts.tsx'), 'utf8');
  assert.ok(reactSrc.includes('export function ChatColumnScreen('), reactSrc);
  assert.ok(reactSrc.includes('export function ChatColumnMount('), reactSrc);
  assert.ok(reactSrc.includes('React.useSyncExternalStore('), reactSrc);

  // Verify multi-context SwiftUI output
  const swiftSrc = fs.readFileSync(path.join(outDir, 'chat_app.mounts.swift'), 'utf8');
  assert.ok(swiftSrc.includes('public struct ChatColumnScreen<ChatStore: RailMachineStore, ComposerStore: RailMachineStore>: View'), swiftSrc);
  assert.ok(swiftSrc.includes('composer.send(.messageSent)'), swiftSrc);
  assert.ok(swiftSrc.includes('chat.send(.linkOpened(href: href))'), swiftSrc);
});

fs.rmSync(tmpDir, { recursive: true, force: true });
console.log(`\nALL ${passed}/${passed} CROSS-TOOL CONFORMANCE & NEGATIVE-FIXTURE TESTS PASSED!`);
