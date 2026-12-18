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
    '--pkg', 'apps/workbench',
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

await test('Mothership Gate 1-3 E2E: shared types.machine + multi-evidence + multi-file .pc + row host widget + submount override + LIVE DOM/TS/SwiftUI', async () => {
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

  // 1. Shared types.machine + 3 separate contexts (chat, composer, confirm), NO workspace.machine
  fs.writeFileSync(path.join(machDir, 'types.machine'), `types shared {
  enum MsgKind { user, assistant }
  struct MsgRow { id: string, kind: MsgKind, body: string }
}
`);
  fs.writeFileSync(path.join(machDir, 'chat.machine'), `context chat (layer: domain) {
  struct ChatUi { title: string, showPreview: bool, confirmOpen: bool, previewMd: string, messages: MsgRow[] }
  in linkOpened(href: string)
  in rowLinkOpened(id: string, href: string)
  in messageCopied(id: string)
  machine flow {
    data { title: string = "Room", showPreview: bool = true, confirmOpen: bool = false, previewMd: string = "# Hi", messages: MsgRow[] = [] }
    states initial ready {
      ready {
        on linkOpened
        on rowLinkOpened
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
  fs.writeFileSync(path.join(machDir, 'confirm.machine'), `context confirm (layer: domain) {
  struct ConfirmUi { prompt: string }
  in accepted
  machine flow {
    data { prompt: string = "Delete?" }
    states initial open {
      open { on accepted }
    }
  }
  pub view ui: ConfirmUi reads flow
}
`);

  // Verify workspace-less `machine check` + batch `machine inspect --json --out` with shared types.machine!
  const chkMach = run(BINS.machine, [
    'check',
    path.join(machDir, 'types.machine'),
    path.join(machDir, 'chat.machine'),
    path.join(machDir, 'composer.machine'),
    path.join(machDir, 'confirm.machine'),
  ]);
  assert.equal(chkMach.code, 0, chkMach.combined);

  const inspMach = run(BINS.machine, [
    'inspect', '--json', '--out', manDir,
    path.join(machDir, 'types.machine'),
    path.join(machDir, 'chat.machine'),
    path.join(machDir, 'composer.machine'),
    path.join(machDir, 'confirm.machine'),
  ]);
  assert.equal(inspMach.code, 0, inspMach.combined);
  const chatManifest = JSON.parse(fs.readFileSync(path.join(manDir, 'chat.manifest.v1.json'), 'utf8'));
  assert.ok(chatManifest.types.MsgKind?.variants?.includes('assistant'), 'shared enum must resolve into manifest');
  assert.equal(chatManifest.views.ui.fields.messages, 'MsgRow[]');

  // 2. Multi-file .pc graph: pc/kit/markdown.pc (bodyless host widget) + pc/kit/row.pc (embeds MarkdownStream!) + pc/app/chat.pc
  fs.writeFileSync(path.join(pcKitDir, 'markdown.pc'), `public component MarkdownStream {
  prop markdown: string = ""
  signal linkClicked(href: string)
}
`);
  fs.writeFileSync(path.join(pcKitDir, 'row.pc'), `import "./markdown.pc" as md

public component MessageRow {
  prop body: string = ""
  signal copied
  signal linkClicked(href: string)
  render div rowRoot {
    md.MarkdownStream (markdown: body) {
      on linkClicked -> linkClicked
    }
    button copyBtn (type: "button") {
      on press -> copied
      text "Copy"
    }
  }
}
`);
  fs.writeFileSync(path.join(pcAppDir, 'chat.pc'), `import "../kit/markdown.pc" as md
import "../kit/row.pc" as rows

public component ConfirmDialog {
  prop prompt: string = ""
  signal accepted
  render div dlg {
    span { text prompt }
    button okBtn (type: "button") {
      on press -> accepted
      text "OK"
    }
  }
}

public component ChatColumn {
  prop title: string = ""
  prop draftText: string = ""
  signal draftChanged(value: string)
  signal sent
  render div root {
    h2 { text title }
    slot messages { text "No messages" }
    slot previewSlot { text "" }
    slot modalSlot { text "" }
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

  // 3. Repeatable polyglot --evidence (Rust + TS) + multi-context mount + submount override + expanded mothership caps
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
    fs_workspace ws (mode: read, paths: ["./docs"])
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
      on linkClicked -> chat.rowLinkOpened(row.id)
    }
    when chat.ui.showPreview mount MarkdownStream at previewSlot {
      markdown <- chat.ui.previewMd
      on linkClicked -> chat.linkOpened
    }
    when chat.ui.confirmOpen mount ConfirmDialog at modalSlot to confirm.flow {
      prompt <- ui.prompt
      on accepted -> accepted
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
    '--machine', path.join(manDir, 'confirm.manifest.v1.json'),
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
    '--machine', path.join(manDir, 'confirm.manifest.v1.json'),
    '--evidence', rustEv,
    '--evidence', tsEv,
    '--out', outDir,
  ]);
  assert.equal(railBuild.code, 0, railBuild.combined);

  // 4. Emit DOM (with RELATIVE `--runtime ./pc-dom.mjs`!) + React + SwiftUI from ONE topology.v1.json
  const mountsRes = run(BINS.dotwork, [
    'rail-mounts', path.join(outDir, 'topology.v1.json'),
    '--pc', path.join(pcAppDir, 'chat.pc'),
    '--runtime', './pc-dom.mjs',
    '--target', 'all',
    '--out', outDir,
  ]);
  assert.equal(mountsRes.code, 0, mountsRes.combined);

  // Verify nested relative runtime rewrite (`../pc-dom.mjs`) in subdir .pc.dom.mjs files!
  const chatDomSrc = fs.readFileSync(path.join(outDir, 'app/chat.pc.dom.mjs'), 'utf8');
  const rowDomSrc = fs.readFileSync(path.join(outDir, 'kit/row.pc.dom.mjs'), 'utf8');
  assert.ok(chatDomSrc.includes('from "../pc-dom.mjs"'), chatDomSrc);
  assert.ok(rowDomSrc.includes('from "../pc-dom.mjs"'), rowDomSrc);

  // 5. LIVE EXECUTION of multi-file `chat_app.metal.mjs` with host:MarkdownStream inside `each` MessageRow + `confirm.flow` override!
  const pcDomSrcUrl = pathToFileURL(path.join(FOURTHPLACES, 'dotwork/libs/pc-dom/src/index.ts')).href;
  fs.writeFileSync(path.join(outDir, 'pc-dom.mjs'), `export * from ${JSON.stringify(pcDomSrcUrl)};\n`);
  const liveRunner = path.join(outDir, 'run_live.mjs');
  fs.writeFileSync(liveRunner, `
import assert from 'node:assert/strict';

// Minimal DOM shim supporting nested template parsing for live verification
class NodeShim {
  constructor(nodeType) { this.nodeType = nodeType; this.parentNode = null; this.childNodes = []; this._ls = new Map(); }
  get firstChild() { return this.childNodes[0] ?? null; }
  get nextSibling() { if (!this.parentNode) return null; const i = this.parentNode.childNodes.indexOf(this); return i >= 0 ? this.parentNode.childNodes[i + 1] ?? null : null; }
  appendChild(ch) {
    if (ch.nodeType === 11) { for (const c of [...ch.childNodes]) this.appendChild(c); return ch; }
    if (ch.parentNode) ch.remove();
    ch.parentNode = this; this.childNodes.push(ch); return ch;
  }
  insertBefore(ch, ref) {
    if (!ref) return this.appendChild(ch);
    if (ch.nodeType === 11) { for (const c of [...ch.childNodes]) this.insertBefore(c, ref); return ch; }
    if (ch.parentNode) ch.remove();
    const idx = this.childNodes.indexOf(ref);
    ch.parentNode = this;
    if (idx < 0) this.childNodes.push(ch); else this.childNodes.splice(idx, 0, ch);
    return ch;
  }
  removeChild(ch) { ch.remove(); return ch; }
  remove() { if (!this.parentNode) return; const i = this.parentNode.childNodes.indexOf(this); if (i >= 0) this.parentNode.childNodes.splice(i, 1); this.parentNode = null; }
  addEventListener(t, fn) { if (!this._ls.has(t)) this._ls.set(t, new Set()); this._ls.get(t).add(fn); }
  removeEventListener(t, fn) { this._ls.get(t)?.delete(fn); }
  dispatchEvent(ev) {
    ev.target ??= this; ev.preventDefault ??= () => {};
    const path = []; let cur = this; while (cur) { path.push(cur); cur = cur.parentNode; }
    ev.composedPath = () => path;
    for (const n of path) { for (const fn of n._ls?.get(ev.type) ?? []) fn(ev); }
  }
  cloneNode(deep) {
    const c = this.nodeType === 3 ? new TextShim(this.data) : this.nodeType === 8 ? new CommentShim(this.data) : new ElShim(this.tagName);
    if (this.nodeType === 1) { c.className = this.className; for (const [k, v] of this._attrs) c._attrs.set(k, v); }
    if (deep) for (const ch of this.childNodes) c.appendChild(ch.cloneNode(true));
    return c;
  }
}
class TextShim extends NodeShim { constructor(d) { super(3); this.data = String(d); } }
class CommentShim extends NodeShim { constructor(d) { super(8); this.data = String(d); } }
class FragShim extends NodeShim { constructor() { super(11); } }
class ElShim extends NodeShim {
  constructor(tag) { super(1); this.tagName = String(tag).toUpperCase(); this.className = ''; this._attrs = new Map(); this.style = {}; this.value = ''; }
  setAttribute(k, v) { this._attrs.set(k, String(v)); if (k === 'class') this.className = String(v); }
  getAttribute(k) { return this._attrs.get(k) ?? null; }
  hasAttribute(k) { return this._attrs.has(k); }
  querySelector() { return null; }
  get textContent() { return this.childNodes.map((c) => c.nodeType === 3 ? c.data : c.nodeType === 1 ? c.textContent : '').join(''); }
  set textContent(v) { this.childNodes = []; if (v) this.appendChild(new TextShim(v)); }
  set innerHTML(html) {
    this.childNodes = [];
    const stack = [this];
    const re = /<!--([\\s\\S]*?)-->|<\\/([a-zA-Z0-9-]+)>|<([a-zA-Z0-9-]+)([^>]*?)(\\/?)>|([^<]+)/g;
    let m;
    while ((m = re.exec(html))) {
      const parent = stack[stack.length - 1];
      if (m[1] !== undefined) parent.appendChild(new CommentShim(m[1]));
      else if (m[2]) { if (stack.length > 1) stack.pop(); }
      else if (m[3]) {
        const el = new ElShim(m[3]);
        const attrRe = /([a-zA-Z0-9_:-]+)(?:="([^"]*)")?/g;
        let am;
        while ((am = attrRe.exec(m[4] || ''))) el.setAttribute(am[1], am[2] ?? '');
        parent.appendChild(el);
        const voidTag = /^(input|br|hr|img|meta|link)$/i.test(m[3]);
        if (!m[5] && !voidTag) stack.push(el);
      } else if (m[6]) parent.appendChild(new TextShim(m[6]));
    }
  }
}
globalThis.Element = ElShim;
globalThis.HTMLElement = ElShim;
globalThis.document = {
  head: new ElShim('head'),
  createElement(tag) { const el = new ElShim(tag); if (tag === 'template') { el.content = new FragShim(); Object.defineProperty(el, 'innerHTML', { set(v) { el.content.childNodes = []; const tmp = new ElShim('div'); tmp.innerHTML = v; for (const c of [...tmp.childNodes]) el.content.appendChild(c); } }); } return el; },
  createDocumentFragment: () => new FragShim(),
  createTextNode: (t) => new TextShim(t),
  createComment: (t) => new CommentShim(t),
  addEventListener() {}, removeEventListener() {},
};

const { registerTargetAdapter } = await import('./pc-dom.mjs');
const { mountChatColumn } = await import('./chat_app.metal.mjs');

const widgetSpecs = [];
registerTargetAdapter('host:MarkdownStream', (_el, spec) => {
  widgetSpecs.push(spec);
  return { update(p) { Object.assign(spec.params, p); }, destroy() {} };
});

const dispatched = [];
function makeCtx(name, viewsObj) {
  const subs = new Map();
  return {
    views: Object.fromEntries(Object.entries(viewsObj).map(([k, fn]) => [k, fn])),
    subscribeView(v, cb) { if (!subs.has(v)) subs.set(v, new Set()); subs.get(v).add(cb); return () => subs.get(v).delete(cb); },
    notify(v) { for (const cb of subs.get(v) ?? []) cb(); },
    dispatch(fact, payload) { dispatched.push({ ctx: name, fact, payload }); },
    canAccept() { return true; },
    getStateEpoch() { return 1; },
  };
}

let chatState = { title: 'Mothership', showPreview: true, confirmOpen: true, previewMd: '# Preview', messages: [{ id: 'm1', kind: 'assistant', body: '[Docs](https://dotwork.dev)' }] };
let draftState = { text: 'hello' };
let confirmState = { prompt: 'Confirm action?' };

const chatCtx = makeCtx('chat', { ui: () => chatState });
const composerCtx = makeCtx('composer', { draft: () => draftState });
const confirmCtx = makeCtx('confirm', { ui: () => confirmState });

const root = new ElShim('div');
const app = mountChatColumn(root, { chat: chatCtx, composer: composerCtx, confirm: confirmCtx }, { injectCss: false });

assert.ok(root.textContent.includes('Mothership'), 'chat title rendered');
assert.ok(root.textContent.includes('Confirm action?'), 'independent confirm.flow submount rendered');
assert.equal(widgetSpecs.length, 2, 'both MessageRow embedded MarkdownStream and preview MarkdownStream mounted');

// 1. Trigger embedded MarkdownStream inside MessageRow (each row!) -> fires chat.rowLinkOpened({ id: 'm1', href: 'https://dotwork.dev' })
const rowWidget = widgetSpecs.find((w) => w.params.markdown === '[Docs](https://dotwork.dev)');
assert.ok(rowWidget, 'row MarkdownStream widget mounted with row.body');
rowWidget.emit('linkClicked', { href: 'https://dotwork.dev' });

// 2. Trigger standalone preview MarkdownStream -> fires chat.linkOpened({ href: 'https://preview.dev' })
const previewWidget = widgetSpecs.find((w) => w.params.markdown === '# Preview');
assert.ok(previewWidget, 'preview MarkdownStream widget mounted');
previewWidget.emit('linkClicked', { href: 'https://preview.dev' });

// 3. Trigger ConfirmDialog button -> fires confirm.accepted (independent submount context!)
const okBtn = (function findBtn(n) { if (n.tagName === 'BUTTON' && n.textContent === 'OK') return n; for (const c of n.childNodes) { const r = findBtn(c); if (r) return r; } return null; })(root);
assert.ok(okBtn, 'ConfirmDialog OK button rendered');
okBtn.dispatchEvent({ type: 'click' });

assert.deepEqual(dispatched, [
  { ctx: 'chat', fact: 'rowLinkOpened', payload: { id: 'm1', href: 'https://dotwork.dev' } },
  { ctx: 'chat', fact: 'linkOpened', payload: { href: 'https://preview.dev' } },
  { ctx: 'confirm', fact: 'accepted', payload: {} },
]);
app.destroy();
`);
  const liveRes = run('node', [liveRunner]);
  assert.equal(liveRes.code, 0, liveRes.combined);

  // 6. Strict TypeScript typecheck on multi-context `--target react` output (including ConfirmDialogMount submount override!)
  const reactSrc = fs.readFileSync(path.join(outDir, 'chat_app.mounts.tsx'), 'utf8');
  assert.ok(reactSrc.includes('export function ChatColumnMount('), reactSrc);
  assert.ok(reactSrc.includes('export function ConfirmDialogMount('), reactSrc);
  assert.ok(reactSrc.includes('chat?.ui?.title'), reactSrc);
  assert.ok(reactSrc.includes('React.createElement(ConfirmDialogMount, { ctx, Components })'), reactSrc);
  const tscBin = path.join(FOURTHPLACES, 'dotwork/node_modules/.bin/tsc');
  const uiMods = path.join(FOURTHPLACES, 'dotwork/libs/ui/node_modules');
  const tscRes = run(tscBin, [
    '--noEmit', '--strict', '--jsx', 'react', '--esModuleInterop', '--moduleResolution', 'node',
    '--target', 'ES2022', '--skipLibCheck', '--baseUrl', uiMods, '--typeRoots', path.join(uiMods, '@types'),
    path.join(outDir, 'chat_app.mounts.tsx'),
  ]);
  assert.equal(tscRes.code, 0, tscRes.combined);

  // 7. Real `swiftc -typecheck` on multi-context SwiftUI output (with typed per-context protocols!)
  const swiftSrc = fs.readFileSync(path.join(outDir, 'chat_app.mounts.swift'), 'utf8');
  assert.ok(swiftSrc.includes('public struct ChatColumnScreen<ChatStore: ChatMachineStore, ComposerStore: ComposerMachineStore, ConfirmStore: ConfirmMachineStore>: View'), swiftSrc);
  assert.ok(swiftSrc.includes('ConfirmDialogScreen(store: confirm)'), swiftSrc);
  const swiftHarness = path.join(outDir, 'SwiftHarness.swift');
  fs.writeFileSync(swiftHarness, `import SwiftUI
import Observation
public struct ChatRow: Identifiable { public let id: String; public let body: String }
public struct ChatUi { public var title = ""; public var showPreview = true; public var confirmOpen = false; public var previewMd = ""; public var messages: [ChatRow] = [] }
public enum ChatAct { case linkOpened(href: String); case rowLinkOpened(id: String, href: String); case messageCopied(id: String) }
public enum ChatEv { case linkOpened, rowLinkOpened, messageCopied }
public protocol ChatMachineStore: AnyObject, Observable {
  var ui: ChatUi { get }
  func send(_ a: ChatAct)
  func canAccept(_ a: ChatEv) -> Bool
}
public struct DraftUi { public var text = "" }
public enum CompAct { case draftUpdated(value: String); case messageSent }
public enum CompEv { case draftUpdated, messageSent }
public protocol ComposerMachineStore: AnyObject, Observable {
  var draft: DraftUi { get }
  func send(_ a: CompAct)
  func canAccept(_ a: CompEv) -> Bool
}
public struct ConfUi { public var prompt = "" }
public enum ConfAct { case accepted }
public enum ConfEv { case accepted }
public protocol ConfirmMachineStore: AnyObject, Observable {
  var ui: ConfUi { get }
  func send(_ a: ConfAct)
  func canAccept(_ a: ConfEv) -> Bool
}
@Observable final class ChatS: ChatMachineStore { var ui = ChatUi(); func send(_ a: ChatAct) {}; func canAccept(_ a: ChatEv) -> Bool { true } }
@Observable final class CompS: ComposerMachineStore { var draft = DraftUi(); func send(_ a: CompAct) {}; func canAccept(_ a: CompEv) -> Bool { true } }
@Observable final class ConfS: ConfirmMachineStore { var ui = ConfUi(); func send(_ a: ConfAct) {}; func canAccept(_ a: ConfEv) -> Bool { true } }
struct MessageRowView: View { let row: ChatRow; let onCopied: () -> Void; let onLinkClicked: (String) -> Void; var body: some View { EmptyView() } }
struct MarkdownStreamView: View { let markdown: String; let onLinkClicked: (String) -> Void; let linkClickedDisabled: Bool; var body: some View { EmptyView() } }
struct ConfirmDialogView: View { let prompt: String; let onAccepted: () -> Void; let acceptedDisabled: Bool; var body: some View { EmptyView() } }
struct ChatColumnView<M: View, P: View, D: View>: View {
  let title: String; let draftText: String
  @ViewBuilder let messages: () -> M; @ViewBuilder let previewSlot: () -> P; @ViewBuilder let modalSlot: () -> D
  let onDraftChanged: (String) -> Void; let onSent: () -> Void
  let draftChangedDisabled: Bool; let sentDisabled: Bool
  var body: some View { EmptyView() }
}
func _checkType(a: ChatS, b: CompS, c: ConfS) -> some View {
  ChatColumnScreen(chat: a, composer: b, confirm: c)
}
`);
  const swiftRes = run('swiftc', ['-typecheck', swiftHarness, path.join(outDir, 'chat_app.mounts.swift')], {
    env: { ...process.env, DEVELOPER_DIR: '/Applications/Xcode.app/Contents/Developer' },
  });
  assert.equal(swiftRes.code, 0, swiftRes.combined);
});

await test('1-Command CI Ergonomics: native polyglot --workspace (Cargo+pnpm) + --git-base + .rail protected_files + machine inspect --dir + dotwork pc-dom', () => {
  const ciDir = path.join(tmpDir, 'ci_ergo');
  const machDir = path.join(ciDir, 'machines');
  const pkgADir = path.join(ciDir, 'packages/ui');
  const crateDir = path.join(ciDir, 'crates/core_rs');
  const pcDir = path.join(ciDir, 'pc');
  const outDir = path.join(ciDir, 'out');
  fs.mkdirSync(machDir, { recursive: true });
  fs.mkdirSync(pkgADir, { recursive: true });
  fs.mkdirSync(path.join(crateDir, 'src'), { recursive: true });
  fs.mkdirSync(pcDir, { recursive: true });
  fs.mkdirSync(outDir, { recursive: true });

  const pkgSharedDir = path.join(ciDir, 'packages/shared');
  fs.mkdirSync(pkgSharedDir, { recursive: true });
  // 1. Native polyglot workspace: BOTH Cargo.toml AND pnpm-workspace.yaml in one repo!
  fs.writeFileSync(path.join(ciDir, 'Cargo.toml'), `[workspace]\nmembers = ["crates/core_rs"]\nresolver = "2"\n`);
  fs.writeFileSync(path.join(crateDir, 'Cargo.toml'), `[package]\nname = "core_rs"\nversion = "0.1.0"\nedition = "2021"\n`);
  fs.writeFileSync(path.join(crateDir, 'src/lib.rs'), `pub fn ok() -> bool { true }\n`);
  fs.writeFileSync(path.join(ciDir, 'pnpm-workspace.yaml'), `packages:\n  - "packages/*"\n`);
  fs.writeFileSync(path.join(pkgSharedDir, 'package.json'), JSON.stringify({ name: 'shared_ts', version: '0.1.0', dependencies: {} }));
  fs.writeFileSync(path.join(pkgADir, 'package.json'), JSON.stringify({ name: 'ui_pkg', version: '0.1.0', dependencies: { shared_ts: 'workspace:*' } }));

  const railFile = path.join(ciDir, 'app.rail');
  fs.writeFileSync(railFile, `rail ci_demo (version: v1, host: "mothership/v1", mode: closed) {
  layers [domain, app]
  cap {
    fs_workspace ws (mode: read, paths: ["./docs"])
  }
  organ core_rs   (layer: domain, allow: [])
  organ shared_ts (layer: domain, allow: [])
  organ ui_pkg    (layer: app,    allow: [shared_ts])
}
`);

  // Initialize a tiny git repo so `--git-base HEAD` and `protected_files = ["app.rail"]` run against real git!
  assert.equal(run('git', ['init', '-q'], { cwd: ciDir }).code, 0);
  assert.equal(run('git', ['config', 'user.email', 'ci@dotwork.dev'], { cwd: ciDir }).code, 0);
  assert.equal(run('git', ['config', 'user.name', 'CI'], { cwd: ciDir }).code, 0);
  assert.equal(run('git', ['add', 'app.rail'], { cwd: ciDir }).code, 0);
  assert.equal(run('git', ['commit', '-q', '-m', 'init'], { cwd: ciDir }).code, 0);

  // Single-flag `--workspace .` scans BOTH Cargo.toml and pnpm-workspace.yaml natively!
  const chk = run(BINS.rail, [
    'check', 'app.rail',
    '--host-schema', BINS.mothershipSchema,
    '--workspace', '.',
  ], { cwd: ciDir });
  assert.equal(chk.code, 0, chk.combined);
  assert.ok(chk.combined.includes('rail check: PASS'), chk.combined);

  // `rail build` automatically seals `protected_files = ["app.rail"]` into trust.toml!
  const bld = run(BINS.rail, [
    'build', 'app.rail',
    '--host-schema', BINS.mothershipSchema,
    '--workspace', '.',
    '--out', 'out',
  ], { cwd: ciDir });
  assert.equal(bld.code, 0, bld.combined);
  const trustToml = fs.readFileSync(path.join(outDir, 'trust.toml'), 'utf8');
  assert.ok(trustToml.includes('protected_files = ["app.rail"]'), trustToml);

  // `rail diff app.rail --git-base HEAD` passes when unchanged, and blocks widening when edited!
  const diffOk = run(BINS.rail, ['diff', 'app.rail', '--git-base', 'HEAD'], { cwd: ciDir });
  assert.equal(diffOk.code, 0, diffOk.combined);
  fs.writeFileSync(railFile, fs.readFileSync(railFile, 'utf8').replace('mode: read', 'mode: rw'));
  const diffFail = run(BINS.rail, ['diff', 'app.rail', '--git-base', 'HEAD'], { cwd: ciDir });
  assert.equal(diffFail.code, 1, diffFail.combined);
  assert.ok(diffFail.combined.includes('changed `mode`'), diffFail.combined);

  // 2. `machine inspect --json --out <dir> --dir <machines>` auto-discovers types.machine + contexts!
  fs.writeFileSync(path.join(machDir, 'types.machine'), `types shared { struct Ping { ok: bool } }\n`);
  fs.writeFileSync(path.join(machDir, 'a.machine'), `context alpha (layer: domain) { machine flow { states initial ready { ready {} } } pub view ui: Ping reads flow }\n`);
  const insp = run(BINS.machine, ['inspect', '--json', '--out', outDir, '--dir', machDir]);
  assert.equal(insp.code, 0, insp.combined);
  assert.ok(fs.existsSync(path.join(outDir, 'alpha.manifest.v1.json')), 'missing alpha.manifest.v1.json');

  // 3. Standalone `dotwork pc-dom` compiles .pc -> .pc.dom.ts + .pc.css without .rail!
  fs.writeFileSync(path.join(pcDir, 'card.pc'), `public component Card { prop title: string = "Hi"; render div root { span { text title } } }\n`);
  const pcdom = run(BINS.dotwork, ['pc-dom', path.join(pcDir, 'card.pc'), '--out', outDir]);
  assert.equal(pcdom.code, 0, pcdom.combined);
  assert.ok(fs.existsSync(path.join(outDir, 'card.pc.dom.ts')), 'missing card.pc.dom.ts');
  assert.ok(fs.existsSync(path.join(outDir, 'card.pc.css')), 'missing card.pc.css');
});

await test('Reviewer Ergonomics & Scaling: --policy modular .rail fragments + rail diff --summary + fail-closed machine diff --git-base', () => {
  const modDir = path.join(tmpDir, 'modular_review');
  const featDir = path.join(modDir, 'features');
  const machDir = path.join(modDir, 'machines');
  const genDir = path.join(modDir, 'gen');
  fs.mkdirSync(featDir, { recursive: true });
  fs.mkdirSync(machDir, { recursive: true });
  fs.mkdirSync(genDir, { recursive: true });

  // Root policy owns ALL authority & secret classification (never touched by feature PRs)
  const rootPolicy = path.join(modDir, 'app.rail');
  fs.writeFileSync(rootPolicy, `rail app_policy (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    http api (allow: ["api.example.com"])
    classify secret: [ui.secretToken]
  }
  always "policy guard" {
    no_lethal_trifecta and secret_never_mounted
  }
}
`);

  // UI & Machine manifests for 2 independent feature screens
  const uiManifest = path.join(modDir, 'ui.manifest.v1.json');
  fs.writeFileSync(uiManifest, JSON.stringify({
    schema: 'ui.manifest.v1',
    components: {
      ChatPanel: {
        ports: {
          heading: { kind: 'prop' },
          sent: { kind: 'signal', event: 'press', params: {}, required: true },
        },
      },
      SettingsPanel: {
        ports: {
          plan: { kind: 'prop' },
          saved: { kind: 'signal', event: 'press', params: {}, required: true },
        },
      },
    },
  }));

  const chatMachFile = path.join(machDir, 'chat.machine');
  fs.writeFileSync(chatMachFile, `context chat (layer: domain, reaches: [api]) {
  struct ChatUi { heading: string, secretToken: string }
  in sendClicked
  machine flow {
    states initial idle {
      idle { on sendClicked -> sending }
      sending {
        on post.ok -> idle
        on post.fail -> idle
      }
    }
    property "never send twice concurrently"
  }
  effect post (in: sending, deadline: 5000ms, uses: [api]) {
    on enter sending
    ok ()
    fail ()
  }
  pub view ui: ChatUi reads flow
}
`);
  const settingsMachFile = path.join(machDir, 'settings.machine');
  fs.writeFileSync(settingsMachFile, `context settings (layer: domain) {
  struct SettingsUi { plan: string }
  in saveClicked
  machine flow {
    states initial ready { ready { on saveClicked } }
  }
  pub view ui: SettingsUi reads flow
}
`);
  assert.equal(run(BINS.machine, ['inspect', '--json', '--out', genDir, '--dir', machDir]).code, 0);

  // Two mount-only feature fragments
  const chatFeat = path.join(featDir, 'chat.rail');
  fs.writeFileSync(chatFeat, `rail chat_mounts (version: v1, host: "mothership/v1") {
  mount ChatPanel to chat.flow {
    heading <- ui.heading
    on sent -> sendClicked
  }
}
`);
  const settingsFeat = path.join(featDir, 'settings.rail');
  fs.writeFileSync(settingsFeat, `rail settings_mounts (version: v1, host: "mothership/v1") {
  mount SettingsPanel to settings.flow {
    plan <- ui.plan
    on saved -> saveClicked
  }
}
`);

  // 1. Multi-fragment `rail check --policy app.rail features/*.rail` PASSES
  const modChk = run(BINS.rail, [
    'check', '--policy', rootPolicy, chatFeat, settingsFeat,
    '--ui', uiManifest,
    '--machine', path.join(genDir, 'chat.manifest.v1.json'),
    '--machine', path.join(genDir, 'settings.manifest.v1.json'),
  ]);
  assert.equal(modChk.code, 0, modChk.combined);
  assert.ok(modChk.combined.includes('2 fragment(s), 2 mount(s)'), modChk.combined);

  // 2. Fragment cannot declare `cap` (RAIL-FRAGMENT-AUTHORITY)
  const rogueFeat = path.join(featDir, 'rogue.rail');
  fs.writeFileSync(rogueFeat, `rail rogue (version: v1, host: "mothership/v1") {
  cap { http bad (allow: ["evil.com"]) }
  mount ChatPanel to chat.flow {
    heading <- ui.heading
    on sent -> sendClicked
  }
}
`);
  const rogueChk = run(BINS.rail, [
    'check', '--policy', rootPolicy, rogueFeat,
    '--ui', uiManifest,
    '--machine', path.join(genDir, 'chat.manifest.v1.json'),
  ]);
  assert.equal(rogueChk.code, 1, rogueChk.combined);
  assert.ok(rogueChk.combined.includes('RAIL-FRAGMENT-AUTHORITY'), rogueChk.combined);

  // 3. Fragment inherits root policy's `classify secret: [ui.secretToken]` -> RAIL-SECRET-UI
  const leakFeat = path.join(featDir, 'leak.rail');
  fs.writeFileSync(leakFeat, `rail leak (version: v1, host: "mothership/v1") {
  mount ChatPanel to chat.flow {
    heading <- ui.secretToken
    on sent -> sendClicked
  }
}
`);
  const leakChk = run(BINS.rail, [
    'check', '--policy', rootPolicy, leakFeat,
    '--ui', uiManifest,
    '--machine', path.join(genDir, 'chat.manifest.v1.json'),
  ]);
  assert.equal(leakChk.code, 1, leakChk.combined);
  assert.ok(leakChk.combined.includes('RAIL-SECRET-UI'), leakChk.combined);

  // 4. `rail build --policy` emits per-fragment `<name>.topology.v1.json` and NEVER touches `trust.toml`
  const fragOut = path.join(modDir, 'frag_out');
  const modBld = run(BINS.rail, [
    'build', '--policy', rootPolicy, chatFeat, settingsFeat,
    '--ui', uiManifest,
    '--machine', path.join(genDir, 'chat.manifest.v1.json'),
    '--machine', path.join(genDir, 'settings.manifest.v1.json'),
    '--out', fragOut,
  ]);
  assert.equal(modBld.code, 0, modBld.combined);
  assert.ok(fs.existsSync(path.join(fragOut, 'chat_mounts.topology.v1.json')), 'missing chat_mounts.topology.v1.json');
  assert.ok(fs.existsSync(path.join(fragOut, 'settings_mounts.topology.v1.json')), 'missing settings_mounts.topology.v1.json');
  assert.ok(!fs.existsSync(path.join(fragOut, 'trust.toml')), 'fragment build must NEVER emit trust.toml');

  // 5. Real git repo for `rail diff --summary --git-base HEAD` AND `machine diff --summary --git-base HEAD`
  assert.equal(run('git', ['init', '-q'], { cwd: modDir }).code, 0);
  assert.equal(run('git', ['config', 'user.email', 'ci@dotwork.dev'], { cwd: modDir }).code, 0);
  assert.equal(run('git', ['config', 'user.name', 'CI'], { cwd: modDir }).code, 0);
  assert.equal(run('git', ['add', 'app.rail', 'machines/chat.machine'], { cwd: modDir }).code, 0);
  assert.equal(run('git', ['commit', '-q', '-m', 'init'], { cwd: modDir }).code, 0);

  // Rail diff --summary SAFE
  const rDiffSafe = run(BINS.rail, ['diff', 'app.rail', '--git-base', 'HEAD', '--summary'], { cwd: modDir });
  assert.equal(rDiffSafe.code, 0, rDiffSafe.combined);
  assert.ok(rDiffSafe.combined.includes('**Verdict:** SAFE'), rDiffSafe.combined);

  // Rail diff --summary BLOCKED on egress widening
  fs.writeFileSync(rootPolicy, fs.readFileSync(rootPolicy, 'utf8').replace('"api.example.com"', '"api.example.com", "evil.com"'));
  const rDiffBad = run(BINS.rail, ['diff', 'app.rail', '--git-base', 'HEAD', '--summary'], { cwd: modDir });
  assert.equal(rDiffBad.code, 1, rDiffBad.combined);
  assert.ok(rDiffBad.combined.includes('**Verdict:** BLOCKED'), rDiffBad.combined);
  assert.ok(rDiffBad.combined.includes('evil.com'), rDiffBad.combined);

  // Machine diff --summary SAFE when adding a state & view
  const origChat = fs.readFileSync(chatMachFile, 'utf8');
  fs.writeFileSync(chatMachFile, origChat.replace(
    'on post.ok -> idle',
    'on post.ok -> done'
  ).replace(
    '      }\n    }\n    property',
    '      }\n      done { on sendClicked -> idle }\n    }\n    property'
  ));
  const mDiffSafe = run(BINS.machine, ['diff', 'machines/chat.machine', '--git-base', 'HEAD', '--summary'], { cwd: modDir });
  assert.equal(mDiffSafe.code, 0, mDiffSafe.combined);
  assert.ok(mDiffSafe.combined.includes('**Verdict:** SAFE'), mDiffSafe.combined);
  assert.ok(mDiffSafe.combined.includes('+states [done]'), mDiffSafe.combined);

  // Machine diff --summary BLOCKED when deleting a `property` or widening `reaches`
  fs.writeFileSync(chatMachFile, origChat
    .replace('reaches: [api]', 'reaches: [api, shell]')
    .replace('property "never send twice concurrently"', '')
  );
  const mDiffBad = run(BINS.machine, ['diff', 'machines/chat.machine', '--git-base', 'HEAD', '--summary'], { cwd: modDir });
  assert.equal(mDiffBad.code, 1, mDiffBad.combined);
  assert.ok(mDiffBad.combined.includes('**Verdict:** BLOCKED'), mDiffBad.combined);
  assert.ok(mDiffBad.combined.includes('[REGRESSION:property]'), mDiffBad.combined);
  assert.ok(mDiffBad.combined.includes('[WIDENING:reaches]'), mDiffBad.combined);
});

await test('Choice C Unified Contract + Mothership Polish: unified WidgetContext (renderMode+mountSlot+snapshot), multi-element & transitive child onSignal, named/literal FactCall args across DOM/React/SwiftUI with zero double-firing', () => {
  const cDir = path.join(tmpDir, 'choice_c');
  const outDir = path.join(cDir, 'out');
  fs.mkdirSync(outDir, { recursive: true });

  // 1. .pc with unified widget + insert slot + multi-element signal + transitive child signal + row click!
  const pcFile = path.join(cDir, 'app.pc');
  fs.writeFileSync(pcFile, `target html

public component InteractiveMap {
  prop zoom: number = 12
  signal panned(x: number, y: number)
}

public component ModalHeader {
  signal closeClicked
  render header bar {
    button xBtn(type: "button") {
      on press -> closeClicked
      text "X"
    }
  }
}

public component ThreadRow {
  prop title: string = ""
  signal opened
  render button rowBtn(type: "button") {
    on press -> opened
    span { text title }
  }
}

public component WorkspaceView {
  prop zoom: number = 12
  signal dismissed
  signal settingsClicked
  signal mapPanned(x: number, y: number)

  render div root {
    ModalHeader {
      on closeClicked -> dismissed
    }
    button cancelBtn(type: "button") {
      on press -> dismissed
      text "Cancel"
    }
    button settingsBtn(type: "button") {
      on press -> settingsClicked
      text "Settings"
    }
    div list {
      slot threads
    }
    InteractiveMap map(zoom: zoom) {
      on panned -> mapPanned
      insert pin {
        span pinLabel { text "SF Studio" }
      }
    }
  }
}
`);

  const machFile = path.join(cDir, 'hub.machine');
  fs.writeFileSync(machFile, `context hub (layer: domain) {
  enum TabKind { chat, canvas, settings }
  struct ThreadItem { id: string, title: string }
  struct HubUi { zoom: u64, threads: ThreadItem[] }
  in closeDialog
  in selectTab(tab: TabKind)
  in openThread(threadId: string)
  in mapMoved(x: u64, y: u64)
  machine flow {
    states initial ready {
      ready {
        on closeDialog
        on selectTab
        on openThread
        on mapMoved
      }
    }
  }
  pub view ui: HubUi reads flow
}
`);

  const railFile = path.join(cDir, 'hub.rail');
  fs.writeFileSync(railFile, `rail hub_app (version: v1, host: "mothership/v1", mode: closed) {
  mount WorkspaceView to hub.flow {
    zoom <- ui.zoom
    on dismissed -> closeDialog
    on settingsClicked -> selectTab(tab: "settings")
    on mapPanned -> mapMoved
    each threads <- ui.threads (key: id) as ThreadRow {
      title <- row.title
      on opened -> openThread(threadId: row.id)
    }
  }
}
`);

  // 2. Manifests -> rail check -> rail build -> dotwork rail-mounts --target all
  const uiManifest = path.join(outDir, 'ui.manifest.v1.json');
  const uiRes = run(BINS.dotwork, ['ui-manifest', pcFile]);
  assert.equal(uiRes.code, 0, uiRes.combined);
  fs.writeFileSync(uiManifest, uiRes.stdout);
  const mRes = run(BINS.machine, ['inspect', '--json', '--out', outDir, machFile]);
  assert.equal(mRes.code, 0, mRes.combined);
  const chk = run(BINS.rail, ['check', railFile, '--ui', uiManifest, '--machine', path.join(outDir, 'hub.manifest.v1.json')]);
  assert.equal(chk.code, 0, chk.combined);
  const bld = run(BINS.rail, ['build', railFile, '--ui', uiManifest, '--machine', path.join(outDir, 'hub.manifest.v1.json'), '--out', outDir]);
  assert.equal(bld.code, 0, bld.combined);

  // Re-export live @dotwork/pc-dom so Node executes generated Direct-DOM code directly
  const pcDomSrcUrl = pathToFileURL(path.join(FOURTHPLACES, 'dotwork/libs/pc-dom/src/index.ts')).href;
  fs.writeFileSync(path.join(outDir, 'pc-dom.mjs'), `export * from ${JSON.stringify(pcDomSrcUrl)};\n`);

  const rm = run(BINS.dotwork, [
    'rail-mounts', path.join(outDir, 'topology.v1.json'),
    '--pc', pcFile, '--target', 'all', '--runtime', './pc-dom.mjs', '--out', outDir,
  ]);
  assert.equal(rm.code, 0, rm.combined);

  // 3. LIVE Direct-DOM execution verifying:
  //    - Unified WidgetContext (renderMode='canvas', mountSlot projects 'SF Studio', emit fires mapMoved)
  //    - Multi-element + transitive child signal (`X` inside ModalHeader AND `Cancel` both fire closeDialog!)
  //    - Named literal arg (`settingsBtn` fires selectTab({ tab: 'settings' }))
  //    - Named path arg on row (`rowBtn` fires openThread({ threadId: 't1' }) ONCE — zero double-firing!)
  const runner = path.join(outDir, 'run_choice_c.mjs');
  fs.writeFileSync(runner, `
import assert from 'node:assert/strict';
class NodeShim {
  constructor() { this.parentNode = null; this.childNodes = []; this.listeners = new Map(); this.nodeType = 1; }
  get firstChild() { return this.childNodes[0] ?? null; }
  get nextSibling() { if (!this.parentNode) return null; const i = this.parentNode.childNodes.indexOf(this); return this.parentNode.childNodes[i + 1] ?? null; }
  appendChild(c) {
    if (c.nodeType === 11) { for (const k of [...c.childNodes]) this.appendChild(k); return c; }
    if (c.parentNode) c.parentNode.removeChild(c);
    c.parentNode = this; this.childNodes.push(c); return c;
  }
  insertBefore(c, r) {
    if (!r) return this.appendChild(c);
    if (c.nodeType === 11) { for (const k of [...c.childNodes]) this.insertBefore(k, r); return c; }
    if (c.parentNode) c.parentNode.removeChild(c);
    const i = this.childNodes.indexOf(r); c.parentNode = this; this.childNodes.splice(i, 0, c); return c;
  }
  removeChild(c) { const i = this.childNodes.indexOf(c); if (i >= 0) { this.childNodes.splice(i, 1); c.parentNode = null; } return c; }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  addEventListener(t, fn) { if (!this.listeners.has(t)) this.listeners.set(t, new Set()); this.listeners.get(t).add(fn); }
  removeEventListener(t, fn) { this.listeners.get(t)?.delete(fn); }
  dispatchEvent(ev) {
    const p = []; let cur = this; while (cur) { p.push(cur); cur = cur.parentNode; }
    ev.target = ev.target ?? this; ev.composedPath = () => p; ev.preventDefault = () => {};
    for (const n of p) for (const fn of [...(n.listeners.get(ev.type) ?? [])]) fn(ev);
  }
  cloneNode(d) { const c = new NodeShim(); if (d) for (const k of this.childNodes) c.appendChild(k.cloneNode(true)); return c; }
}
class TextShim extends NodeShim { constructor(s) { super(); this.data = s; this.nodeType = 3; } get textContent() { return this.data; } cloneNode() { return new TextShim(this.data); } }
class CommentShim extends NodeShim { constructor(s) { super(); this.data = s; this.nodeType = 8; } cloneNode() { return new CommentShim(this.data); } }
class FragShim extends NodeShim { constructor() { super(); this.nodeType = 11; } cloneNode(d) { const f = new FragShim(); if (d) for (const k of this.childNodes) f.appendChild(k.cloneNode(true)); return f; } }
class ElShim extends NodeShim {
  constructor(tag) { super(); this.tagName = tag.toUpperCase(); this.attrs = new Map(); this.style = {}; this.className = ''; this.disabled = false; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); if (k === 'class') this.className = String(v); }
  getAttribute(k) { return this.attrs.get(k) ?? null; }
  hasAttribute(k) { return this.attrs.has(k); }
  removeAttribute(k) { this.attrs.delete(k); }
  cloneNode(d) { const c = new ElShim(this.tagName); c.className = this.className; for (const [k, v] of this.attrs) c.attrs.set(k, v); if (d) for (const k of this.childNodes) c.appendChild(k.cloneNode(true)); return c; }
  get textContent() { return this.childNodes.map((c) => c.textContent ?? '').join(''); }
  set innerHTML(html) {
    this.childNodes = []; const stack = [this];
    const re = /<!--([\\s\\S]*?)-->|<\\/([a-zA-Z0-9-]+)>|<([a-zA-Z0-9-]+)([^>]*?)(\\/?)>|([^<]+)/g;
    let m; while ((m = re.exec(html))) {
      const parent = stack[stack.length - 1];
      if (m[1] !== undefined) parent.appendChild(new CommentShim(m[1]));
      else if (m[2]) { if (stack.length > 1) stack.pop(); }
      else if (m[3]) {
        const el = new ElShim(m[3]); const ar = /([a-zA-Z0-9_:-]+)(?:="([^"]*)")?/g; let am;
        while ((am = ar.exec(m[4] || ''))) el.setAttribute(am[1], am[2] ?? '');
        parent.appendChild(el);
        if (!m[5] && !/^(input|br|hr|img|meta|link)$/i.test(m[3])) stack.push(el);
      } else if (m[6]) parent.appendChild(new TextShim(m[6]));
    }
  }
}
globalThis.Element = ElShim; globalThis.HTMLElement = ElShim;
globalThis.document = {
  head: new ElShim('head'),
  createElement(tag) { const el = new ElShim(tag); if (tag === 'template') { el.content = new FragShim(); Object.defineProperty(el, 'innerHTML', { set(v) { el.content.childNodes = []; const tmp = new ElShim('div'); tmp.innerHTML = v; for (const c of [...tmp.childNodes]) el.content.appendChild(c); } }); } return el; },
  createDocumentFragment: () => new FragShim(), createTextNode: (t) => new TextShim(t), createComment: (t) => new CommentShim(t),
  addEventListener() {}, removeEventListener() {},
};

const { registerTargetAdapter, adaptBackingComponent } = await import('./pc-dom.mjs');
const { mountWorkspaceView } = await import('./hub_app.metal.mjs');

let observedMode = null;
let widgetEmit = null;
registerTargetAdapter('host:InteractiveMap', adaptBackingComponent((ctx, _props) => {
  observedMode = ctx.renderMode;
  widgetEmit = ctx.emit;
  const pinOutlet = new ElShim('div');
  ctx.el.appendChild(pinOutlet);
  const disposePin = ctx.mountSlot('pin', pinOutlet);
  return { unmount() { disposePin(); } };
}));

const dispatched = [];
const ctx = {
  views: { ui: () => ({ zoom: 14, threads: [{ id: 't1', title: 'Alpha Thread' }] }) },
  subscribeView() { return () => {}; },
  dispatch(fact, payload) { dispatched.push({ fact, payload }); },
  canAccept() { return true; },
  getStateEpoch() { return 1; },
};

const host = new ElShim('div');
const app = mountWorkspaceView(host, ctx, { injectCss: false, renderMode: 'canvas' });

assert.equal(observedMode, 'canvas', 'renderMode flowed through rail mount into widget');
assert.ok(host.textContent.includes('SF Studio'), 'widget insert pin slot projected cleanly');

function findBtn(node, label) {
  if (node.tagName === 'BUTTON' && node.textContent.trim() === label) return node;
  for (const c of node.childNodes) { const r = findBtn(c, label); if (r) return r; }
  return null;
}

// 1. Transitive child signal: X inside ModalHeader -> dismissed -> closeDialog
findBtn(host, 'X').dispatchEvent({ type: 'click' });
// 2. Multi-element same signal: Cancel button -> dismissed -> closeDialog
findBtn(host, 'Cancel').dispatchEvent({ type: 'click' });
// 3. Named literal arg: Settings button -> selectTab({ tab: 'settings' })
findBtn(host, 'Settings').dispatchEvent({ type: 'click' });
// 4. Named path arg on row (delegated ONLY, zero double-firing!): Alpha Thread -> openThread({ threadId: 't1' })
findBtn(host, 'Alpha Thread').dispatchEvent({ type: 'click' });
// 5. Widget signal emit: panned -> mapPanned -> mapMoved
widgetEmit('panned', { x: 10, y: 20 });

assert.deepEqual(dispatched, [
  { fact: 'closeDialog', payload: {} },
  { fact: 'closeDialog', payload: {} },
  { fact: 'selectTab', payload: { tab: 'settings' } },
  { fact: 'openThread', payload: { threadId: 't1' } },
  { fact: 'mapMoved', payload: { x: 10, y: 20 } },
]);
app.destroy();
`);
  const live = run('node', [runner]);
  assert.equal(live.code, 0, live.combined);

  // 4. Verify React & SwiftUI targets also emit named literal & path args cleanly!
  const reactSrc = fs.readFileSync(path.join(outDir, 'hub_app.mounts.tsx'), 'utf8');
  assert.ok(reactSrc.includes('send("selectTab", { tab: "settings" })'), reactSrc);
  assert.ok(reactSrc.includes('send("openThread", { threadId: row?.id })'), reactSrc);
  const tscBin = path.join(FOURTHPLACES, 'dotwork/node_modules/.bin/tsc');
  const uiMods = path.join(FOURTHPLACES, 'dotwork/libs/ui/node_modules');
  const tscRes = run(tscBin, [
    '--noEmit', '--strict', '--jsx', 'react', '--esModuleInterop', '--moduleResolution', 'node',
    '--target', 'ES2022', '--skipLibCheck', '--baseUrl', uiMods, '--typeRoots', path.join(uiMods, '@types'),
    path.join(outDir, 'hub_app.mounts.tsx'),
  ]);
  assert.equal(tscRes.code, 0, tscRes.combined);

  const swiftSrc = fs.readFileSync(path.join(outDir, 'hub_app.mounts.swift'), 'utf8');
  assert.ok(swiftSrc.includes('store.send(.selectTab(tab: "settings"))'), swiftSrc);
  assert.ok(swiftSrc.includes('store.send(.openThread(threadId: row.id))'), swiftSrc);
});

fs.rmSync(tmpDir, { recursive: true, force: true });
console.log(`\nALL ${passed}/${passed} CROSS-TOOL CONFORMANCE & NEGATIVE-FIXTURE TESTS PASSED!`);
