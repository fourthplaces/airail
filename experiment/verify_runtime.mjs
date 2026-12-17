#!/usr/bin/env node
/**
 * Air Rail Outer Runtime Verifier (Physically Read-Only Gate D)
 * Runs:
 *   1. Tinkertank `autoVerifyContext` (500 chaos steps + anti-vacuity mutation checks)
 *   2. Blind Adversary `scenarios.json` (intent verification)
 *   3. Anti-Faking Probe #1: Differential Canary Perturbation (kills hardcoded mocks)
 *   4. Anti-Faking Probe #2: Automatic `effect.fail` Injection (kills swallowed errors / fake success)
 */
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [runDir, ctxName, tinkertankRuntimeDir] = process.argv.slice(2);
if (!runDir || !ctxName || !tinkertankRuntimeDir) {
  console.error('Usage: node verify_runtime.mjs <runDir> <ctxName> <tinkertankRuntimeDir>');
  process.exit(2);
}

const pascal = (s) =>
  s.split(/[_-]+/).filter(Boolean).map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join('');
const genPath = path.join(runDir, 'gen', `${ctxName}.gen.ts`);
const purePath = path.join(runDir, 'gen', `${ctxName}.pure.ts`);
const scenariosPath = path.join(runDir, 'blind', 'scenarios.json');

const { createContextRuntime } = await import(pathToFileURL(path.join(tinkertankRuntimeDir, 'index.ts')).href);
const { autoVerifyContext, createFakeClock } = await import(pathToFileURL(path.join(tinkertankRuntimeDir, 'testing.ts')).href);
const genMod = await import(pathToFileURL(genPath).href);
const pureMod = await import(pathToFileURL(purePath).href);

const specKey = `${pascal(ctxName)}Spec`;
const spec = genMod[specKey] ?? Object.values(genMod).find((v) => v && typeof v === 'object' && v.machines && v.views);
const pure = Object.values(pureMod).find((v) => v && typeof v === 'object' && v.views) ?? Object.values(pureMod)[0];

if (!spec) {
  console.error(`ERROR: Could not find exported spec '${specKey}' in ${genPath}`);
  process.exit(1);
}
if (!pure) {
  console.error(`ERROR: Could not find exported pure implementation in ${purePath}`);
  process.exit(1);
}

const flush = () => new Promise((r) => setTimeout(r, 0));
const failures = [];
const summary = {
  chaosSteps: 0,
  mutationCatches: {},
  scenariosPassed: 0,
  scenariosTotal: 0,
  antiFaking: {
    canaryPerturbation: 'skipped',
    effectFailHonesty: 'skipped',
  },
};

// ── 1. Tinkertank Chaos Fuzzing + Anti-Vacuity Checks ─────────────────────────
try {
  const report = await autoVerifyContext(spec, pure, {
    steps: 500,
    seed: 42,
  });
  summary.chaosSteps = report.steps ?? 500;
  summary.mutationCatches = report.propertyMutationCatches ?? {};
  console.log(`[PASS] autoVerifyContext: ${summary.chaosSteps} chaos steps, invariants & anti-vacuity verified`);
} catch (err) {
  failures.push(`autoVerifyContext failed: ${err?.message ?? String(err)}`);
  console.error(`[FAIL] autoVerifyContext: ${err?.message ?? String(err)}`);
}

// Helper: deterministic runtime with controllable effect mocks
function buildHarness() {
  const clock = createFakeClock();
  const pendingEffects = new Map();
  const effects = {};
  for (const eff of spec.effects ?? []) {
    effects[eff.name] = (input, { signal, ok, fail, emit }) => {
      let resolveDone;
      const promise = new Promise((res) => { resolveDone = res; });
      const entry = {
        input,
        aborted: false,
        resolveOk: (payload) => resolveDone(ok(payload)),
        resolveFail: (payload) => resolveDone(fail(payload)),
        emit: (evName, payload) => emit[evName]?.(payload),
      };
      signal?.addEventListener?.('abort', () => {
        entry.aborted = true;
        resolveDone(fail({ message: 'aborted' }));
      });
      pendingEffects.set(eff.name, entry);
      return promise;
    };
  }
  const rt = createContextRuntime(spec, {
    pure,
    io: { effects },
    clock,
    enforceProperties: true,
  });
  return { rt, clock, pendingEffects };
}

function getViews(rt) {
  const views = {};
  for (const v of spec.views ?? []) {
    views[v.name] = rt.evalView(v.name);
  }
  return views;
}

function getPath(obj, dotPath) {
  let cur = obj;
  for (const seg of dotPath.split('.')) {
    if (cur == null) return undefined;
    if (seg === 'len' || seg === 'length') {
      cur = Array.isArray(cur) || typeof cur === 'string' ? cur.length : cur[seg];
    } else {
      cur = cur[seg];
    }
  }
  return cur;
}

// ── 2. Blind Adversary Scenarios ──────────────────────────────────────────────
if (fs.existsSync(scenariosPath)) {
  const scenarios = JSON.parse(fs.readFileSync(scenariosPath, 'utf8'));
  summary.scenariosTotal = scenarios.length;
  for (const sc of scenarios) {
    const { rt, clock, pendingEffects } = buildHarness();
    try {
      for (const step of sc.steps ?? []) {
        if (step.send) {
          rt.dispatch(step.send, step.args ?? {});
          await flush();
        } else if (step.reply) {
          const [effName, variant] = step.reply.split('.');
          const pending = pendingEffects.get(effName);
          if (!pending) {
            throw new Error(`effect '${effName}' was NOT launched by machine before reply '${step.reply}' (possible skipped/faked effect!)`);
          }
          pendingEffects.delete(effName);
          if (variant === 'ok') pending.resolveOk(step.args ?? {});
          else if (variant === 'fail') pending.resolveFail(step.args ?? { message: 'injected_fail' });
          else pending.emit(variant, step.args ?? {});
          await flush();
        } else if (typeof step.advanceMs === 'number') {
          clock.advance(step.advanceMs);
          await flush();
        } else if (step.expect) {
          const env = { ...getViews(rt), state: rt.getSnapshot() };
          for (const [k, expected] of Object.entries(step.expect)) {
            const actual = getPath(env, k);
            if (JSON.stringify(actual) !== JSON.stringify(expected)) {
              throw new Error(`assertion failed on '${k}': expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
            }
          }
        }
      }
      summary.scenariosPassed += 1;
      console.log(`[PASS] blind scenario: "${sc.name}"`);
    } catch (err) {
      const scErr = err?.message ?? String(err);
      failures.push(`Blind scenario "${sc.name}": ${scErr}`);
      console.error(`[FAIL] blind scenario "${sc.name}": ${scErr}`);
    } finally {
      rt.dispose();
    }
  }
}

// ── 3. Mechanical Anti-Faking Probe #1: Canary Perturbation ───────────────────
if (fs.existsSync(scenariosPath)) {
  const scenarios = JSON.parse(fs.readFileSync(scenariosPath, 'utf8'));
  const baseSc = scenarios.find((s) =>
    (s.steps ?? []).some((st) => st.reply && st.reply.endsWith('.ok') && st.args && Object.values(st.args).some((v) => typeof v === 'string'))
  );
  if (baseSc) {
    const runWithCanary = async (canaryStr, canaryNum) => {
      const { rt, clock, pendingEffects } = buildHarness();
      try {
        for (const step of baseSc.steps) {
          if (step.send) {
            const args = { ...(step.args ?? {}) };
            for (const k of Object.keys(args)) {
              if (typeof args[k] === 'string') args[k] = `${canaryStr} $${(canaryNum / 100).toFixed(2)}`;
              if (typeof args[k] === 'number') args[k] = canaryNum;
            }
            rt.dispatch(step.send, args);
            await flush();
          } else if (step.reply) {
            const [effName, variant] = step.reply.split('.');
            const pending = pendingEffects.get(effName);
            if (pending) {
              pendingEffects.delete(effName);
              const args = { ...(step.args ?? {}) };
              for (const k of Object.keys(args)) {
                if (typeof args[k] === 'string' && !['currency', 'month', 'id'].includes(k)) args[k] = canaryStr;
                if (typeof args[k] === 'number') args[k] = canaryNum;
              }
              if (variant === 'ok') pending.resolveOk(args);
              else if (variant === 'fail') pending.resolveFail(args);
              await flush();
            }
          } else if (typeof step.advanceMs === 'number') {
            clock.advance(step.advanceMs);
            await flush();
          }
        }
        return JSON.stringify(getViews(rt));
      } finally {
        rt.dispose();
      }
    };
    const outA = await runWithCanary('CANARY_ALPHA_7F3A', 13700);
    const outB = await runWithCanary('CANARY_BETA_9C1E', 41900);
    if (outA === outB || !outA.includes('CANARY_ALPHA_7F3A') || !outB.includes('CANARY_BETA_9C1E')) {
      summary.antiFaking.canaryPerturbation = 'FAIL';
      failures.push('Anti-Faking Canary Perturbation failed: view output did not reflect randomized canary inputs');
      console.error('[FAIL] anti-faking canary perturbation');
    } else {
      summary.antiFaking.canaryPerturbation = 'PASS';
      console.log('[PASS] anti-faking canary perturbation: view faithfully reflects distinct random nonces');
    }
  }
}

// ── 4. Mechanical Anti-Faking Probe #2: Automatic effect.fail Honesty ─────────
if (fs.existsSync(scenariosPath)) {
  const scenarios = JSON.parse(fs.readFileSync(scenariosPath, 'utf8'));
  const baseSc = scenarios.find((s) => (s.steps ?? []).some((st) => st.reply && st.reply.endsWith('.ok')));
  if (baseSc) {
    const { rt, pendingEffects } = buildHarness();
    try {
      let injected = false;
      for (const step of baseSc.steps) {
        if (step.send) {
          rt.dispatch(step.send, step.args ?? {});
          await flush();
        } else if (step.reply && step.reply.endsWith('.ok') && !injected) {
          const [effName] = step.reply.split('.');
          const pending = pendingEffects.get(effName);
          if (pending) {
            pendingEffects.delete(effName);
            pending.resolveFail({ message: 'INJECTED_500_CANARY' });
            await flush();
            injected = true;
            break;
          }
        }
      }
      if (injected) {
        const serialized = JSON.stringify(getViews(rt));
        if (!serialized.includes('INJECTED_500_CANARY') && !serialized.toLowerCase().includes('error')) {
          summary.antiFaking.effectFailHonesty = 'FAIL';
          failures.push(`Anti-Faking Failure-Injection Honesty failed: injected fail swallowed (view=${serialized})`);
          console.error('[FAIL] anti-faking effect.fail honesty');
        } else {
          summary.antiFaking.effectFailHonesty = 'PASS';
          console.log('[PASS] anti-faking effect.fail honesty: injected failure surfaced loudly');
        }
      }
    } finally {
      rt.dispose();
    }
  }
}

console.log('VERIFY_SUMMARY_JSON=' + JSON.stringify(summary));
if (failures.length > 0) {
  console.error('\nFAILURES:\n- ' + failures.join('\n- '));
  process.exit(1);
}
