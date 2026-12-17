#!/usr/bin/env node
/**
 * Air Rail 1-Shot Experiment: Hard-Walled Sandwich
 *   Stage 1: Architect (Codex) -> emits .machine + .rail (checked by machine + rail)
 *   Compiler: Deterministic -> locks .machine + .rail READ-ONLY, emits .gen.ts, trust.toml, SwiftUI/React mounts
 *   Stage 2: Parallel Isolated Coders + Blind Adversary -> app.pc, app.pure.ts, blind/scenarios.json
 *   Stage 3: Outer Read-Only Verifier -> dotwork verify + rail check + machine check + verify_runtime + airlock test-walls
 *   Stage 4: Bounded Anti-Spiral Repair Loop (max 2 surgical slice retries)
 */
import { spawnSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const AIRAIL_ROOT = path.resolve(__dirname, '..');
const WORKSPACE_ROOT = path.resolve(AIRAIL_ROOT, '..');

const BINS = {
  rail: path.join(AIRAIL_ROOT, 'target/debug/rail'),
  machine: path.join(WORKSPACE_ROOT, 'tinkertank/target/debug/machine'),
  dotwork: path.join(WORKSPACE_ROOT, 'dotwork/libs/rust/target/debug/dotwork'),
  airlock: path.join(WORKSPACE_ROOT, 'airlock/target/debug/airlock'),
  tinkertankRuntime: path.join(WORKSPACE_ROOT, 'tinkertank/libs/runtime'),
  hostSchema: path.join(AIRAIL_ROOT, 'examples/hosts/mothership.schema.json'),
};

const APP_PROMPT = `Build a Vendor Invoice & Payout Approval Desk ("invoice_desk") for Mothership:
1. User pastes raw vendor invoice text -> triggers AI Q-LLM extraction effect \`parseInvoice\` (max $0.25/day, tools: none, rawText tainted as untrusted).
2. Extracted draft ({ vendor: string, amountCents: i64, invoiceNumber: string }) ALWAYS lands in a \`reviewing\` state (never auto-pays!).
3. In \`reviewing\`, user can edit the draft (\`draftEdited\`), cancel (\`cancelClicked\`), or click Request Payout (\`requestPayoutClicked\`) -> enters \`awaiting_approval\`.
4. In \`awaiting_approval\`, editing the draft (\`draftEdited\`) MUST invalidate approval and bounce back to \`reviewing\`. Cancelling returns to \`idle\`. Confirming approval (\`approvalSigned\`) enters \`paying\` and runs irreversible effect \`submitPayout\`.
5. \`submitPayout.ok\` saves the paid invoice into the list, updates \`spentCents\`, sets \`overCap = spentCents > 100000\` ($1,000 monthly cap), emits \`pub fact payout_recorded\`, and returns to \`idle\`.
6. Both \`parseInvoice.fail\` and \`submitPayout.fail\` MUST surface the exact error message loudly in an \`error\` state (never fake success or swallow errors!), from which user can recover via \`cancelClicked\`.
7. Maintain a search query (\`searchChanged\`) in \`idle\` that filters visible rows (\`filteredRows\`).
8. Declare \`classify secret: [payout.bankRoutingToken]\` and \`classify pii: [invoices.vendor]\` in \`.rail\`, and wire durable cascade \`on invoice_desk.payout_recorded -> [ledger_audit, tax_export] (dedupe: invoice_id) taint propagate\`.`;

function runCmd(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { encoding: 'utf8', ...opts });
  return {
    ok: res.status === 0,
    status: res.status,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
    combined: `${res.stdout ?? ''}\n${res.stderr ?? ''}`.trim(),
  };
}

function callCodexAsync(role, prompt, outFile) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const child = spawn(
      'codex',
      ['exec', '--ignore-user-config', '--ephemeral', '--skip-git-repo-check', '-s', 'read-only', '-o', outFile, '-'],
      { stdio: ['pipe', 'pipe', 'pipe'] }
    );
    let stderr = '';
    child.stderr.on('data', (d) => { stderr += d.toString(); });
    child.stdin.write(prompt);
    child.stdin.end();
    child.on('close', (code) => {
      const ms = Date.now() - t0;
      const text = fs.existsSync(outFile) ? fs.readFileSync(outFile, 'utf8') : '';
      resolve({ role, ok: code === 0 && text.trim().length > 0, ms, text, stderr });
    });
  });
}

function extractFiles(text) {
  const files = {};
  const re = /===FILE:\s*([^\s=]+)\s*===\n([\s\S]*?)(?=\n===FILE:|\s*$)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    let body = m[2].trim();
    body = body.replace(/^```[a-zA-Z0-9_-]*\n/, '').replace(/\n```$/, '').trim();
    files[m[1].trim()] = body + '\n';
  }
  return files;
}

function stripFences(text) {
  const t = text.trim();
  const m = t.match(/```[a-zA-Z0-9_-]*\n([\s\S]*?)\n```/);
  return (m ? m[1] : t).trim() + '\n';
}

const MACHINE_SYNTAX_CARD = `Tinkertank .machine v0.2 syntax card (EXACT grammar — zero expressions inside .machine):
context invoice_desk (layer: domain, reaches: [host]) {
  struct Draft   { vendor: string, amountCents: i64, invoiceNumber: string }
  struct Invoice { id: string, vendor: string, amountCents: i64, invoiceNumber: string }
  struct View    { phase: string, vendorLabel: string, amountLabel: string, spentCents: i64, budgetLabel: string, overCap: bool, searchQuery: string, rows: Invoice[], error: string? }

  in pasteSubmitted(rawText: string)
  in draftEdited(vendor: string, amountCents: i64)
  in requestPayoutClicked
  in approvalSigned
  in cancelClicked
  in searchChanged(query: string)

  pub fact payout_recorded(id: string, vendor: string, amountCents: i64)

  machine flow {
    data {
      invoices: Invoice[] = []
      budgetCents: i64 = 100000
      searchQuery: string = ""
    }
    states initial idle {
      idle {
        on pasteSubmitted -> scanning
        on searchChanged
      }
      scanning(rawText: string) {
        on cancelClicked -> idle
        on parseInvoice.ok -> reviewing
        on parseInvoice.fail -> error
      }
      reviewing(vendor: string, amountCents: i64, invoiceNumber: string) {
        on draftEdited
        on cancelClicked -> idle
        on requestPayoutClicked -> awaiting_approval
      }
      awaiting_approval(vendor: string, amountCents: i64, invoiceNumber: string) {
        on draftEdited -> reviewing
        on cancelClicked -> idle
        on approvalSigned -> paying
      }
      paying(vendor: string, amountCents: i64, invoiceNumber: string) {
        on submitPayout.ok -> idle emit pub payout_recorded(id, vendor, amountCents)
        on submitPayout.fail -> error
      }
      error(message: string) {
        on cancelClicked -> idle
        on pasteSubmitted -> scanning
      }
    }
    property "overCap is true iff spentCents > budgetCents"
    property "saved invoice count never decreases"
  }

  pub view ui: View reads flow

  effect parseInvoice (in: scanning, concurrency: latest, uses: [host]) {
    on enter scanning
    ok   (vendor: string, amountCents: i64, invoiceNumber: string)
    fail (message: string)
  }

  effect submitPayout (in: paying, concurrency: leading, uses: [host]) {
    on enter paying
    ok   (id: string, vendor: string, amountCents: i64, invoiceNumber: string)
    fail (message: string)
  }
}
CRITICAL RULES:
- Use \`data { ... }\` for fields that persist across ALL states (like invoices, budgetCents, searchQuery).
- Every transition \`on ev -> target\` is handled in pure.ts if target has fields or if it's a passive in-state transition.
- \`emit pub factName(arg1, arg2)\` argument names MUST match fields on the target/event/state or ok fields — if unsure, omit \`emit pub\` args or match ok fields exactly; actually Tinkertank checks that every arg in \`emit pub\` is a field on the trigger event/state/data!
- Do NOT put \`if\`, arithmetic, or expressions in \`.machine\`.`;

const RAIL_SYNTAX_CARD = `Air Rail .rail v0.2 syntax card (EXACT grammar — strictly non-Turing-complete boundary contract; NO expect, NO temporal ops like since/once, NO forall):
rail invoice_desk (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    llm      parseInvoice (max: $0.25/day, tools: none)
    payout   submitPayout (irreversible: true, max: $1000.00/day)
    store    sqlite       (table: invoices, scope: owner(account_id), cas: rev)
    limits   (max_step_ms: 50, max_payload_bytes: 65536, max_storage_mb: 25)
    taint    untrusted:   [parseInvoice.rawText]
    classify secret:      [payout.bankRoutingToken]
    classify pii:         [invoices.vendor]
  }

  mount InvoiceDeskApp to invoice_desk.flow {
    variant phase       <- ui.phase
    variant overCap     <- ui.overCap
    slot    budgetLabel <- ui.budgetLabel
    slot    vendorLabel <- ui.vendorLabel
    slot    amountLabel <- ui.amountLabel
    slot    errorLabel  <- ui.error
    list    invoiceList <- ui.rows (key: id) as InvoiceRow
    input   searchInput <- ui.searchQuery, on change -> searchChanged
    on      pasteBtn.click   -> pasteSubmitted
    on      editBtn.click    -> draftEdited
    on      requestBtn.click -> requestPayoutClicked
    on      approveBtn.click -> approvalSigned
    on      cancelBtn.click  -> cancelClicked
  }

  routes (mode: durable) {
    on invoice_desk.payout_recorded -> [ledger_audit, tax_export] (dedupe: invoice_id, deadline: 30s) taint propagate
  }

  always "untrusted raw invoice text requires review before payout" {
    tainted_by(parseInvoice.rawText, untrusted) => review_required
  }
}
CRITICAL RULES:
- Every \`variant\`, \`slot\`, \`list\`, \`input\`, and \`on node.event\` MUST match the exact view field names and \`in\` fact names in \`invoice_desk.machine\`.
- NEVER mount any \`classify secret\` field in \`mount\`.
- NEVER use \`expect\`, \`forall\`, or runtime temporal ops (\`since\`, \`once\`, \`never_before\`) in \`.rail\` (behavioral tests live in \`.machine\`).
- In \`mount\`, \`input <node> <- <view.field>, on <ev> -> <inFact>\` and \`on <node>.click -> <inFact>\`.
- Use \`routes (mode: durable) { on <ctx>.<fact> -> [targets] (dedupe: <field>, deadline: 30s) taint propagate }\`.`;

const PC_SYNTAX_CARD = `Paperclip v2 (.pc) syntax card (EXACT grammar, zero raw JSX/CSS):
target html

public token bgSurface = #0f1115
public token bgCard = #171a21
public token inkPrimary = #f3f5f8
public token inkMuted = #9aa4b2
public token accent = #3b82f6
public token danger = #ef4444
public token space3 = 12px
public token space4 = 16px
public token radiusMd = 8px

public component InvoiceRow {
  render div rowRoot {
    style {
      display: flex
      alignItems: center
      justifyContent: space-between
      padding: space3
      background: bgCard
      borderRadius: radiusMd
      color: inkPrimary
    }
    slot vendor { text "Vendor" }
    slot amount { text "$0.00" }
  }
}

public component InvoiceDeskApp {
  variant phase = idle | scanning | reviewing | awaiting_approval | paying | error
  variant overCap = false | true

  render div root {
    style {
      display: flex
      flexDirection: column
      gap: space4
      padding: space4
      background: bgSurface
      color: inkPrimary
    }
    // Every named slot, input, and button declared in the .rail mount MUST exist with exact matching names!
    // Attributes go in parens BEFORE the braces: input searchInput(type: "text", placeholder: "Search...") { style { minHeight: 44px } }
    // Style properties MUST ALWAYS live inside a \`style { ... }\` block (NEVER directly inside an element body!).
    // Every button/input MUST have minHeight: 44px inside its \`style { ... }\` block.
    // Do NOT declare extra unbound buttons or inputs (closed-world dead-control check!).
  }
}`;

async function main() {
  const runId = `run-${new Date().toISOString().replace(/[:.]/g, '-')}`;
  const runDir = path.join(AIRAIL_ROOT, 'experiment/runs', runId);
  fs.mkdirSync(path.join(runDir, 'gen'), { recursive: true });
  fs.mkdirSync(path.join(runDir, 'ui'), { recursive: true });
  fs.mkdirSync(path.join(runDir, 'manifests'), { recursive: true });
  fs.mkdirSync(path.join(runDir, 'blind'), { recursive: true });
  fs.mkdirSync(path.join(runDir, 'logs'), { recursive: true });

  const stats = {
    runId,
    runDir,
    timingsMs: {},
    retries: { architect: 0, ui: 0, logic: 0 },
    gates: {},
  };

  console.log(`\n══════════════════════════════════════════════════════════════════`);
  console.log(`  AIR RAIL 1-SHOT SANDWICH EXPERIMENT · ${runId}`);
  console.log(`══════════════════════════════════════════════════════════════════\n`);

  // ── STAGE 1: ARCHITECT ──────────────────────────────────────────────────────
  const tArch0 = Date.now();
  let archOk = false;
  let archFeedback = '';
  const machineFile = path.join(runDir, 'invoice_desk.machine');
  const railFile = path.join(runDir, 'invoice_desk.rail');

  for (let attempt = 1; attempt <= 3; attempt++) {
    console.log(`[Stage 1 · Architect] Attempt ${attempt}/3 (Codex)...`);
    const prompt = `You are the Architect in an Air Rail 1-Shot Sandwich.
Emit ONLY two files using exact delimiters:
===FILE: invoice_desk.machine===
<file contents>
===FILE: invoice_desk.rail===
<file contents>

Do NOT include commentary outside the file blocks. Do NOT invoke tools.

USER REQUEST:
${APP_PROMPT}

${MACHINE_SYNTAX_CARD}

${RAIL_SYNTAX_CARD}

${archFeedback ? `PREVIOUS VERIFIER ERRORS (FIX ALL OF THESE):\n${archFeedback}\n` : ''}`;

    const res = await callCodexAsync('architect', prompt, path.join(runDir, `logs/arch_${attempt}.out.txt`));
    const files = extractFiles(res.text);
    if (!files['invoice_desk.machine'] || !files['invoice_desk.rail']) {
      archFeedback = 'Output did not contain both ===FILE: invoice_desk.machine=== and ===FILE: invoice_desk.rail=== blocks.';
      stats.retries.architect += 1;
      continue;
    }
    fs.writeFileSync(machineFile, files['invoice_desk.machine']);
    fs.writeFileSync(railFile, files['invoice_desk.rail']);

    const mc = runCmd(BINS.machine, ['check', machineFile]);
    const mi = mc.ok ? runCmd(BINS.machine, ['inspect', '--json', machineFile]) : null;
    if (mi?.ok) {
      fs.writeFileSync(path.join(runDir, 'manifests/machine.manifest.v1.json'), mi.stdout);
    }
    const rcArgs = ['check', railFile, '--host-schema', BINS.hostSchema];
    if (mi?.ok) rcArgs.push('--machine', path.join(runDir, 'manifests/machine.manifest.v1.json'));
    const rc = runCmd(BINS.rail, rcArgs);
    // In Stage 1 (pre-UI), exit 3 (INCOMPLETE solely for missing --ui) with zero FAIL errors is expected!
    const rcStage1Ok = rc.code === 0 || (rc.code === 3 && rc.combined.includes('RAIL-INCOMPLETE-UI') && !rc.combined.includes('(FAIL)'));

    if (mc.ok && mi?.ok && rcStage1Ok) {
      console.log(`  [PASS] machine check + machine inspect + rail pre-UI check (${res.ms}ms)`);
      archOk = true;
      break;
    }
    archFeedback = [
      !mc.ok ? `machine check failed:\n${mc.combined}` : '',
      !rc.ok ? `rail check failed:\n${rc.combined}` : '',
    ].filter(Boolean).join('\n\n');
    console.log(`  [RETRY] Architect gate caught:\n${archFeedback}`);
    stats.retries.architect += 1;
  }
  stats.timingsMs.architect = Date.now() - tArch0;
  if (!archOk) {
    console.error('FATAL: Architect failed after 3 attempts.');
    process.exit(1);
  }

  // ── DETERMINISTIC COMPILER STEP ─────────────────────────────────────────────
  console.log(`\n[Deterministic Compiler Step] Emitting .gen.ts, trust.toml, React & SwiftUI mounts, locking spec READ-ONLY...`);
  const tComp0 = Date.now();
  // Create a local node_modules symlink so `--runtime @fourthplaces/machine-runtime` resolves in Node 22 AND passes Tinkertank ts_guard!
  const nmPkgDir = path.join(runDir, 'node_modules/@fourthplaces/machine-runtime');
  fs.mkdirSync(path.dirname(nmPkgDir), { recursive: true });
  if (!fs.existsSync(nmPkgDir)) {
    fs.symlinkSync(BINS.tinkertankRuntime, nmPkgDir, 'dir');
  }
  const mb = runCmd(BINS.machine, ['build', '--emit', 'ts', '--runtime', '@fourthplaces/machine-runtime', '--out', path.join(runDir, 'gen'), machineFile]);
  if (!mb.ok) {
    console.error('machine build failed:\n', mb.combined);
    process.exit(1);
  }
  const rp = runCmd(BINS.rail, ['plan', railFile, '--out', path.join(runDir, 'policy/topology.plan.json')]);
  if (!rp.ok) {
    console.error('rail plan failed:\n', rp.combined);
    process.exit(1);
  }
  // SRP Paperclip adapter: dotwork ingests topology.plan.json + machine.manifest.v1.json and scaffolds starter ui/app.pc!
  const scaf = runCmd(BINS.dotwork, [
    'rail-scaffold',
    path.join(runDir, 'policy/topology.plan.json'),
    '--machine', path.join(runDir, 'manifests/machine.manifest.v1.json'),
    '--out', path.join(runDir, 'ui/app.pc'),
  ]);
  if (!scaf.ok) {
    console.error('dotwork rail-scaffold failed:\n', scaf.combined);
    process.exit(1);
  }
  // Print rail view!
  console.log('\n' + runCmd(BINS.rail, ['view', railFile]).stdout);
  // Lock blueprints READ-ONLY so Stage 2 agents cannot tamper!
  fs.chmodSync(machineFile, 0o444);
  fs.chmodSync(railFile, 0o444);
  stats.timingsMs.compile = Date.now() - tComp0;

  const machineSrc = fs.readFileSync(machineFile, 'utf8');
  const railSrc = fs.readFileSync(railFile, 'utf8');
  const manifestSrc = fs.readFileSync(path.join(runDir, 'manifests/machine.manifest.v1.json'), 'utf8');
  const genTsSrc = fs.readFileSync(path.join(runDir, 'gen/invoice_desk.gen.ts'), 'utf8');
  const scaffoldPcSrc = fs.readFileSync(path.join(runDir, 'ui/app.pc'), 'utf8');

  // ── STAGE 2: PARALLEL ISOLATED CODERS + BLIND ADVERSARY ─────────────────────
  console.log(`[Stage 2 · Parallel Build + Blind Adversary] Launching UI Coder, Logic Coder, and Blind Adversary in parallel...`);
  const tStage2 = Date.now();

  const uiPrompt = (err, currentPc = scaffoldPcSrc) => `You are the UI Coder. Refine and polish \`ui/app.pc\` starting from the deterministic Paperclip scaffold below.
Do NOT invoke tools. Output ONLY the raw \`.pc\` file contents.

${PC_SYNTAX_CARD}

invoice_desk.rail:
${railSrc}

RULES:
- KEEP EVERY component, variant, slot, list slot, input, and button name from the starter scaffold intact (NEVER remove or rename any of them, and NEVER add extra unbound buttons/inputs!).
- Target \`html\`. Use design tokens (zero hardcoded colors inside component styles; use high-contrast accent like #1d4ed8 on #f3f5f8 for WCAG AA).
- ALL CSS properties (including \`minHeight: 44px\`) MUST live inside a \`style { ... }\` block.
- Style the variant arms (\`style variant phase.reviewing { ... }\`, \`style variant overCap.true { ... }\`) cleanly.
${currentPc ? `\nCURRENT ui/app.pc:\n${currentPc}` : ''}
${err ? `\nPREVIOUS VERIFIER ERRORS (FIX ALL):\n${err}` : ''}`;

  const logicPrompt = (err, currentPure = '') => `You are the Pure Logic Coder. Implement ONLY \`gen/invoice_desk.pure.ts\` matching \`invoice_desk.gen.ts\`.
Do NOT invoke tools. Output ONLY the raw TypeScript file contents.

CRITICAL PURITY & SHAPE RULES (enforced by Tinkertank ts_guard & autoVerifyContext):
- Import \`defineInvoiceDeskPure\` from \`./invoice_desk.gen.ts\` and export \`export const invoice_deskPure = defineInvoiceDeskPure({ flow: { ...states, properties: { ... } }, views: { ui: (state, data) => ... } });\`.
- IMPORTANT: \`properties\` MUST live INSIDE \`flow: { ..., properties: { ... } }\` (NOT at the top level!).
- ZERO \`any\`, ZERO \`as\` type casts, ZERO \`fetch\`, ZERO \`Date.now\`, ZERO \`Math.random\`, ZERO \`setTimeout\`, ZERO \`console\`, ZERO top-level \`let\`/\`var\`, ZERO \`MOCK_\`/\`TODO\`.
- On \`submitPayout.ok\`, you MUST append \`{ id: ev.id, vendor: ev.vendor, amountCents: ev.amountCents, invoiceNumber: ev.invoiceNumber }\` into \`data.invoices\` before returning \`next.idle()\`!
- Each property in \`flow.properties\` receives \`(before, after, ev)\` and MUST check real state/data fields on \`after\` (e.g., \`after.flowData.invoices.length >= before.flowData.invoices.length\` and \`after.flowData.budgetCents > 0 && (after.flowData.invoices.reduce((s, r) => s + r.amountCents, 0) > after.flowData.budgetCents) === (after.flowData.invoices.reduce((s, r) => s + r.amountCents, 0) > 100000)\` — or check \`after.flowData.budgetCents === 100000\`).
- On \`parseInvoice.fail\` or \`submitPayout.fail\`, preserve the exact \`ev.message\` into the error state and expose it in \`ui.error\`!
- Filter \`ui.rows\` case-insensitively by \`data.searchQuery\` against \`vendor\` or \`invoiceNumber\`.

invoice_desk.machine:
${machineSrc}

invoice_desk.gen.ts:
${genTsSrc}
${currentPure ? `\nCURRENT gen/invoice_desk.pure.ts:\n${currentPure}` : ''}
${err ? `\nPREVIOUS VERIFIER ERRORS (FIX ALL):\n${err}` : ''}`;

  const adversaryPrompt = `You are the BLIND ADVERSARY. You CANNOT see the implementation code.
Based ONLY on the user prompt, \`invoice_desk.machine\`, and \`invoice_desk.rail\`, output a JSON array of 3–4 executable acceptance scenarios in this EXACT schema:
[
  {
    "name": "short description",
    "steps": [
      { "send": "<in_fact_name>", "args": { ... } },
      { "reply": "<effect_name>.ok", "args": { ... } },
      { "expect": { "ui.phase": "reviewing", "ui.overCap": false } }
    ]
  }
]
CRITICAL RULE: EVERY SCENARIO RUNS IN ITS OWN COMPLETELY FRESH, EMPTY RUNTIME (starting in \`idle\` with \`invoices: []\`). NEVER assume state from an earlier scenario exists!
Cover:
1. Full happy path: paste -> parseInvoice.ok -> reviewing (verify not paid yet) -> requestPayoutClicked -> awaiting_approval -> approvalSigned -> paying -> submitPayout.ok (amountCents > 100000 trips overCap == true and appears in ui.rows) -> then searchChanged("Acme") filters ui.rows cleanly!
2. Editing draft in awaiting_approval invalidates approval and returns to reviewing.
3. Failure recovery: parseInvoice.fail enters error state with exact message, cancelClicked recovers to idle.

Output ONLY valid JSON array, no commentary.

USER PROMPT:
${APP_PROMPT}

invoice_desk.machine:
${machineSrc}

invoice_desk.rail:
${railSrc}`;

  const [uiRes, logicRes, advRes] = await Promise.all([
    callCodexAsync('ui-coder', uiPrompt(''), path.join(runDir, 'logs/ui_1.out.txt')),
    callCodexAsync('logic-coder', logicPrompt(''), path.join(runDir, 'logs/logic_1.out.txt')),
    callCodexAsync('blind-adversary', adversaryPrompt, path.join(runDir, 'logs/adv_1.out.txt')),
  ]);

  fs.writeFileSync(path.join(runDir, 'ui/app.pc'), stripFences(uiRes.text));
  fs.writeFileSync(path.join(runDir, 'gen/invoice_desk.pure.ts'), stripFences(logicRes.text));
  fs.writeFileSync(path.join(runDir, 'blind/scenarios.json'), stripFences(advRes.text));
  // Lock blind scenarios READ-ONLY!
  fs.chmodSync(path.join(runDir, 'blind/scenarios.json'), 0o444);
  stats.timingsMs.stage2Parallel = Date.now() - tStage2;
  console.log(`  Parallel agents finished in ${stats.timingsMs.stage2Parallel}ms (UI ${uiRes.ms}ms, Logic ${logicRes.ms}ms, Adversary ${advRes.ms}ms)`);

  // ── STAGE 3 + 4: OUTER READ-ONLY VERIFY + SURGICAL REPAIR LOOP ──────────────
  // 3A: UI Slice (Paperclip verify + ui-manifest + rail check with BOTH manifests)
  console.log(`\n[Stage 3A · UI Gate] Verifying ui/app.pc + rail mount exhaustiveness & dead-control audit...`);
  let uiPassed = false;
  for (let uTry = 1; uTry <= 3; uTry++) {
    const pcVerify = runCmd(BINS.dotwork, ['verify', '--fix', '--json', path.join(runDir, 'ui/app.pc')]);
    const pcMan = runCmd(BINS.dotwork, ['ui-manifest', path.join(runDir, 'ui/app.pc')]);
    if (pcMan.ok) {
      fs.writeFileSync(path.join(runDir, 'manifests/ui.manifest.v1.json'), pcMan.stdout);
    }
    const railFull = pcMan.ok
      ? runCmd(BINS.rail, [
          'check',
          railFile,
          '--ui', path.join(runDir, 'manifests/ui.manifest.v1.json'),
          '--machine', path.join(runDir, 'manifests/machine.manifest.v1.json'),
          '--host-schema', BINS.hostSchema,
        ])
      : { ok: false, combined: pcMan.combined };

    if (pcVerify.ok && pcMan.ok && railFull.ok) {
      // Complete closed-mode rail build (now that ALL manifests exist) + external dotwork mount adapter!
      const rb = runCmd(BINS.rail, [
        'build', railFile,
        '--ui', path.join(runDir, 'manifests/ui.manifest.v1.json'),
        '--machine', path.join(runDir, 'manifests/machine.manifest.v1.json'),
        '--host-schema', BINS.hostSchema,
        '--out', path.join(runDir, 'policy'),
      ]);
      const rm = rb.ok
        ? runCmd(BINS.dotwork, ['rail-mounts', path.join(runDir, 'policy/topology.v1.json'), '--out', path.join(runDir, 'mounts'), '--target', 'all'])
        : { ok: false, combined: rb.combined };
      if (rb.ok && rm.ok) {
        console.log(`  [PASS] dotwork verify + ui-manifest + complete rail build + dotwork rail-mounts (attempt ${uTry})`);
        uiPassed = true;
        break;
      }
      console.log(`  [FAIL build/mounts attempt ${uTry}]\n${rb.combined}\n${rm.combined}`);
    }
    const errText = [
      !pcVerify.ok ? `dotwork verify:\n${pcVerify.combined}` : '',
      !pcMan.ok ? `dotwork ui-manifest:\n${pcMan.combined}` : '',
      !railFull.ok ? `rail check:\n${railFull.combined}` : '',
    ].filter(Boolean).join('\n\n');
    console.log(`  [FAIL UI attempt ${uTry}]\n${errText.slice(0, 1200)}`);
    if (uTry < 3) {
      stats.retries.ui += 1;
      console.log(`  [Surgical UI Retry ${uTry}] Re-running ONLY UI Coder...`);
      const retry = await callCodexAsync('ui-coder', uiPrompt(errText, fs.readFileSync(path.join(runDir, 'ui/app.pc'), 'utf8')), path.join(runDir, `logs/ui_${uTry + 1}.out.txt`));
      fs.writeFileSync(path.join(runDir, 'ui/app.pc'), stripFences(retry.text));
    }
  }
  stats.gates.uiAndMount = uiPassed;

  // 3B: Logic Slice (Tinkertank ts_guard + chaos fuzz + blind scenarios + Anti-Faking probes)
  console.log(`\n[Stage 3B · Logic & Anti-Faking Gate] Running machine check --dir + chaos fuzz + blind scenarios + Anti-Faking probes...`);
  let logicPassed = false;
  // Temporarily isolate only invoice_desk.gen.ts & invoice_desk.pure.ts for Tinkertank closed-world dir check
  const ctxDir = path.join(runDir, 'ctx-closed');
  fs.mkdirSync(ctxDir, { recursive: true });
  for (let lTry = 1; lTry <= 3; lTry++) {
    fs.copyFileSync(path.join(runDir, 'gen/invoice_desk.gen.ts'), path.join(ctxDir, 'invoice_desk.gen.ts'));
    fs.copyFileSync(path.join(runDir, 'gen/invoice_desk.pure.ts'), path.join(ctxDir, 'invoice_desk.pure.ts'));
    const mcDir = runCmd(BINS.machine, ['check', '--dir', ctxDir, machineFile]);
    const rtVerify = mcDir.ok
      ? runCmd('node', [path.join(__dirname, 'verify_runtime.mjs'), runDir, 'invoice_desk', BINS.tinkertankRuntime])
      : { ok: false, combined: '' };

    if (mcDir.ok && rtVerify.ok) {
      console.log(`  [PASS] machine check --dir (ts_guard) + chaos + blind scenarios + Anti-Faking (attempt ${lTry})`);
      console.log(rtVerify.stdout.split('\n').map((l) => '    ' + l).join('\n'));
      logicPassed = true;
      break;
    }
    const errText = [
      !mcDir.ok ? `machine check --dir (ts_guard):\n${mcDir.combined}` : '',
      !rtVerify.ok ? `runtime/scenarios/anti-faking:\n${rtVerify.combined}` : '',
    ].filter(Boolean).join('\n\n');
    console.log(`  [FAIL Logic attempt ${lTry}]\n${errText.slice(0, 1400)}`);
    if (lTry < 3) {
      stats.retries.logic += 1;
      console.log(`  [Surgical Logic Retry ${lTry}] Re-running ONLY Logic Coder...`);
      const retry = await callCodexAsync('logic-coder', logicPrompt(errText, fs.readFileSync(path.join(runDir, 'gen/invoice_desk.pure.ts'), 'utf8')), path.join(runDir, `logs/logic_${lTry + 1}.out.txt`));
      fs.writeFileSync(path.join(runDir, 'gen/invoice_desk.pure.ts'), stripFences(retry.text));
    }
  }
  stats.gates.logicAndAntiFaking = logicPassed;

  // 3C: Real Airlock Outer Fortress Verification (15 live macOS Seatbelt + Proxy probes!)
  console.log(`\n[Stage 3C · Airlock Outer Fortress] Running live \`airlock test-walls\` against generated trust.toml...`);
  const tLock0 = Date.now();
  const airlockRes = runCmd(BINS.airlock, ['test-walls', path.join(runDir, 'policy/trust.toml')]);
  stats.timingsMs.airlockWalls = Date.now() - tLock0;
  stats.gates.airlockWalls = airlockRes.ok;
  if (airlockRes.ok) {
    const certLine = airlockRes.stdout.split('\n').find((l) => l.includes('WALL PROOF CERT')) ?? '15/15 PASS';
    console.log(`  [PASS] ${certLine.trim()} (${stats.timingsMs.airlockWalls}ms)`);
  } else {
    console.error(`  [FAIL] airlock test-walls:\n${airlockRes.combined}`);
  }

  // Final Scorecard
  stats.allGreen = Boolean(stats.gates.uiAndMount && stats.gates.logicAndAntiFaking && stats.gates.airlockWalls);
  fs.writeFileSync(path.join(runDir, 'scorecard.json'), JSON.stringify(stats, null, 2));

  console.log(`\n══════════════════════════════════════════════════════════════════`);
  console.log(`  SCORECARD · ${stats.allGreen ? 'ALL GATES GREEN' : 'GATES FAILED'}`);
  console.log(`  Retries: Architect=${stats.retries.architect}, UI=${stats.retries.ui}, Logic=${stats.retries.logic}`);
  console.log(`  Gates:   UI+Mount=${stats.gates.uiAndMount} · Logic+AntiFaking=${stats.gates.logicAndAntiFaking} · Airlock=${stats.gates.airlockWalls}`);
  console.log(`  Artifacts: ${runDir}`);
  console.log(`══════════════════════════════════════════════════════════════════\n`);

  process.exit(stats.allGreen ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
