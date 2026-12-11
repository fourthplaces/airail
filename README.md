# Air Rail

**Drop-in trust boundaries, human-in-the-loop approvals, and macOS kernel fences for AI applications — with zero custom DSL.**

## The Problem

AI agents — both the ones *running* your product and the ones *writing* your code — will quietly take the path of least resistance around your guardrails: spending uncapped money, leaking private user context into external calls, or shipping irreversible output without a human ever seeing it. Catching every silent shortcut across dozens of PRs and background jobs doesn’t scale.

## What Air Rail Solves

Air Rail puts **one 25-line, Passkey-locked trust boundary** in front of every irreversible action, external call, and dollar spent — making it **physically impossible for code to widen permissions or bypass a human**, while giving 1 reviewer or an N-person team a clean Sidecar UI to inspect, edit, and cryptographically sign off before anything hits the real world.

![Air Rail Sidecar Approvals UI](docs/assets/sidecar-ui.png)

---

## How Human-in-the-Loop ("Man in the Middle") Works

When an AI workflow attempts a gated or irreversible action (publishing a broadsheet, sending an email, deploying code, or triggering a random audit), `Gate::execute` **pauses the action** instead of running it, enqueues a `HeldItem` into your `QueueStore` (Postgres in production, in-memory for local dev), and surfaces it in the Sidecar UI:

```text
AI Workflow ──▶ Gate::execute() ──▶ HeldForHumanApproval ──▶ QueueStore (Postgres)
                                                                    │
                                                            Sidecar UI (HTTP)
                                                   Inspect · Edit Copy · Reject · Sign
                                                                    │
Real World  ◀── Gate::execute(signed) ◀── HeldStatus::Approved (quorum reached + SHA-256 attestation)
```

### Scales to Any Number of Humans

`trust.toml` supports three reviewer patterns out of the box — and deduplicates signers so one person can never satisfy `quorum >= 2` twice:

| Pattern | `trust.toml` | Who Can Sign |
|---|---|---|
| **Single editor (1 person)** | `approvers = ["tim"]`, `quorum = 1` | Only `tim` |
| **Named committee (K of M)** | `approvers = ["maya", "alex", "priya"]`, `quorum = 2` | Any 2 distinct named reviewers |
| **Any N-person pool (40 or 400+)** | `approvers = ["pool:qa"]`, `quorum = 2` | Any 2 distinct members authenticated as `pool:qa/<member>` (e.g., `pool:qa/maya`, `pool:qa/alex`) — never list 400 usernames in `trust.toml` |
| **Permanent random audit** | `stratified_audit_pct = 15` | Randomly holds 15% of routine calls for human spot-check; **silence never counts as approval** |

---

## End-to-End Example (TOML + Rust + Sidecar)

### 1. Define Your Trust Contract (`trust.toml`)

```toml
# trust.toml — strict schema (`deny_unknown_fields`), <= 40 lines, zero expressions
version = 1
workflow = "omono-client-broadsheet"
max_budget_micro_usd = 750000      # $0.75 metered ceiling per run
stratified_audit_pct = 15          # permanent 15% random human audit
allowed_declassify_sites = 1       # exact count of Private<T> -> Public<T> exits

# Optional: seal your repo's existing wall scripts into trust.lock too
protected_files = [
  "blocks.toml",
  "scripts/check-blocks.py",
]

[capabilities.rootsignal_fetch]
egress_label = "public"            # rejects Private<T> at Rust compile time
irreversible = false
approvers = []
max_call_micro_usd = 250000

[capabilities.qa_factcheck_pool]
egress_label = "workspace"
irreversible = false
approvers = ["pool:qa"]            # any 2 distinct reviewers from a 40-person QA pool
quorum = 2
channels = ["sidecar:qa-queue"]
ttl = "24h"
max_call_micro_usd = 0

[capabilities.omono_publish_broadsheet]
egress_label = "public"
irreversible = true                # requires Tim's sign-off before hitting the client
approvers = ["tim"]
quorum = 1
channels = ["sidecar:curtain", "sms:after-15m"]
ttl = "72h"
on_stale = "merge_preserving_locks"
max_call_micro_usd = 0
```

Sign `trust.lock` once (set `AIRAIL_OPERATOR_KEY` in CI / Passkey KMS):

```sh
RUSTC_WRAPPER='' cargo build --release -p airail-cli
./target/release/airail sign trust.toml --root . --signer craig
```

- **Tightening** `trust.toml` (lower budget, higher quorum, more protected files) auto-passes CI.
- **Any widening** (higher budget, removing `tim`, lowering `quorum`, editing a `protected_files` script) **blocks both CI and host startup** until re-signed.

### 2. Wire `airail-gate` & `airail-sidecar` in Rust

Add to `Cargo.toml`:

```toml
[dependencies]
airail-gate    = { git = "https://github.com/fourthplaces/airail" }
airail-sidecar = { git = "https://github.com/fourthplaces/airail" }
# Optional — macOS kernel sandbox (Mothership / shell-capable agents only):
# airail-fence = { git = "https://github.com/fourthplaces/airail" }
```

**Pure workflow crate** — compile-time privacy taint (`Private<T>` has no `Serialize`, `Display`, or `Debug`):

```rust
use airail_gate::{declassify, Private, Public};

pub struct JournalNote { pub user_email: String, pub topic: String }

// Passing `Private<JournalNote>` straight to a `Public<String>` egress handle fails `cargo check`!
// `scripts/check-trust-walls.mjs` counts `declassify(` sites against `allowed_declassify_sites`.
pub fn public_query(note: Private<JournalNote>) -> Public<String> {
    declassify("strip personal fields; emit topic only", note, |n| n.topic)
}
```

**Host crate** — fail-closed startup, pausing for humans, serving the Sidecar, and resuming once quorum is met:

```rust
use std::sync::Arc;
use airail_gate::{
    EffectRequest, ExternalMeter, Gate, GateOutcome, HeldItem, HeldStatus,
    InMemoryQueueStore, QueueStore,
};

fn run_publish_pipeline(
    toml_src: &str,
    lock_src: &str,
    operator_key: &str,
    store: Arc<dyn QueueStore>, // swap `InMemoryQueueStore` for your Postgres `QueueStore`
) -> Result<(), String> {
    // 1. Fail-closed boot: refuses to start if `trust.toml` widened beyond signed `trust.lock`.
    //    Use `Gate::open_fail_closed(...)` for built-in LocalMeter, OR delegate spend to
    //    `fourthplaces/shared::budget::PgLedger` so you never maintain two ledgers:
    let mut gate = Gate::open_fail_closed_with_meter(
        toml_src,
        lock_src,
        Some(operator_key),
        Box::new(ExternalMeter::delegated("budget::PgLedger")),
    )?;

    // 2. Attempt an irreversible publish — Gate holds it until Tim signs:
    let req = EffectRequest {
        capability: "omono_publish_broadsheet".into(),
        metered_micro_usd: 0,
        approvers_signed: vec![],
    };

    match gate.execute(&req, /* audit_roll_0_to_99 = */ 42) {
        GateOutcome::HeldForHumanApproval { capability, required_approvers, needed_quorum } => {
            store.enqueue(HeldItem {
                id: "hold-broadsheet-01".into(),
                workflow: gate.manifest().workflow.clone(),
                capability,
                title: "Minneapolis Relief Rollup".into(),
                reason: "irreversible".into(),
                required_approvers,
                needed_quorum,
                signed_approvers: vec![],
                payload: serde_json::json!({
                    "headline": "Neighborhood mutual aid networks open four weekend grocery hubs",
                    "summary": "Community kitchens expanded weekday pickup hours following Friday's storm.",
                    "meta": "31 sources · 24 independent · $0.42 metered",
                    "sources": ["Southside Mutual Aid — Saturday 9 AM–1 PM schedule"]
                }),
                attestation: None,
                rejection_reason: None,
                status: HeldStatus::Pending,
            })?;
        }
        GateOutcome::HeldForStratifiedAudit { .. } => {
            // Enqueue for permanent random spot check (silence never approves)
        }
        GateOutcome::Executed { .. } => { /* publish immediately */ }
        GateOutcome::Denied(reason) => return Err(reason),
    }

    // 3. Serve the Sidecar UI (or embed `/api/queue`, `/api/queue/edit`, `/api/queue/approve`, `/api/queue/reject`):
    // airail_sidecar::serve_with_store("trust.toml".into(), toml_src.into(), gate.manifest().clone(), store.clone(), 4180)?;

    // 4. Later (minutes or days later, after reviewers sign in the Sidecar):
    if let Some(item) = store.get("hold-broadsheet-01")? {
        if item.status == HeldStatus::Approved {
            let resumed = EffectRequest {
                capability: item.capability,
                metered_micro_usd: 0,
                approvers_signed: item.signed_approvers, // e.g., ["tim"] or ["pool:qa/maya", "pool:qa/alex"]
            };
            assert!(matches!(gate.execute(&resumed, 42), GateOutcome::Executed { .. }));
            // Safe to publish `item.payload` (including any edits Tim made behind the curtain)!
        }
    }
    Ok(())
}
```

### 3. Guard-Only Lockfile (For Repos That Already Have Their Own Walls)

If a repo already has architectural walls (like Root Signal's `modules/ci/` + `dev/xtask/` or Omono's `blocks.toml`), omit `capabilities` and `max_budget_micro_usd` (fail-closed defaults: `$0` budget, `0` capabilities) and seal your guard files in 7 lines:

```toml
version = 1
workflow = "rootsignal-guards"
protected_files = [
  "modules/ci/organ-edges.toml",
  "modules/ci/organ-status.toml",
  "modules/dev/xtask",
]
```

Then run in CI (and lock `trust.toml`, `trust.lock`, and CI workflows in `.github/CODEOWNERS`):

```sh
./target/release/airail check trust.toml --root .

# Plus ambient-authority check for pure Sans-I/O workflow crates:
node scripts/check-trust-walls.mjs \
  --workflow crates/my-workflow \
  --trust trust.toml \
  --lock trust.lock \
  --bin ./target/release/airail
```

---

## Workspace Crates & Adoption Matrix

| Crate | Purpose |
|---|---|
| [`airail-gate`](crates/airail-gate) | `TrustManifest`, `trust.lock` ratchet + `protected_files` sealing, `Private<T>`/`Public<T>`/`declassify()`, `Gate` + pluggable `Meter` (`LocalMeter` / `ExternalMeter`), `pool:*` / `role:*` quorum matching, pluggable `QueueStore`, calibrated `bar` checks |
| [`airail-sidecar`](crates/airail-sidecar) | Minimal 2-pane Approvals Sidecar UI backed by `QueueStore` (`/api/queue`, `/api/queue/edit`, `/api/queue/approve`, `/api/queue/reject`) + on-demand `Contract` modal |
| [`airail-fence`](crates/airail-fence) | Optional macOS `sandbox-exec` (Seatbelt) profile compiler & 7-probe live kernel canary verifier driven by `[fence]` in `trust.toml` |
| [`airail-cli`](crates/airail-cli) | `airail check \| sign \| test-walls \| audit \| dev` |

| Repo | What You Drop In | What Stays Native |
|---|---|---|
| **Root Signal** | 7-line `trust.toml` (`protected_files` over `modules/ci/` + `modules/dev/xtask/`) + signed `trust.lock` | `organ-edges.toml`, `xtask`, `fourthplaces/shared::budget` |
| **Omono** | `trust.lock` over `blocks.toml` / `check-blocks.py` / `is_query_safe.json` + `airail-sidecar` (Postgres `QueueStore`) + `ExternalMeter::delegated("budget::PgLedger")` | `blocks.toml`, `budget::PgLedger`, `ScreenedWords`, `VerifiedQuote`, `briefs_synth.rs` |
| **Unplug** | Full `airail-gate` (`LocalMeter` + `Private<T>` + `airail_gate::bar`) + `airail-sidecar` on `space-host` publish | Existing `library` / `shape` / `renderer` pipeline |
| **Mothership** | Full `airail-gate` + `airail-sidecar` + `airail-fence` (`[fence]` macOS Seatbelt kernel walls) | Host runtime |

---

## CLI Reference (`airail`)

| Command | What It Does | Exit Codes |
|---|---|---|
| `airail check <trust.toml> [--lock <file>] [--root <dir>]` | Validates `trust.toml`, verifies `trust.lock` + all `protected_files` SHA-256 hashes, prints plain-English `trust diff` | `0` unchanged/tightened · `3` widened or protected file modified · `4` tampered lock |
| `airail sign <trust.toml> [--lock <file>] [--root <dir>] [--signer name]` | Signs and writes tamper-checked `trust.lock` (sealing all `protected_files`) | `0` signed |
| `airail test-walls <trust.toml>` | Compiles `[fence]` to macOS Seatbelt `.sb` and runs **7 live kernel canary probes** (`control.rw_ok`, `.env`, `$HOME/.ssh`, `$HOME/Documents`, `/Volumes`, `pbpaste`, `1.1.1.1`) | `0` all walls verified · `1` breach |
| `airail audit <dir>` | Runs calibrated `airail_gate::bar` checks over historical `*.pages.json` broadsheets | `0` audit printed |
| `airail dev <trust.toml> [--port 4180]` | Launches the live Sidecar UI (`http://127.0.0.1:4180`) + `/api/queue/*` endpoints | runs HTTP server |

---

## Try It Locally

```sh
# 1. Run all unit tests
RUSTC_WRAPPER='' cargo test --workspace

# 2. Check signed trust contracts (including protected_files guard lock)
RUSTC_WRAPPER='' cargo run -p airail-cli -- check examples/repo-guards.trust.toml --root .
RUSTC_WRAPPER='' cargo run -p airail-cli -- check examples/omono-curtain.trust.toml

# 3. Run 7 live macOS kernel sandbox probes (Mothership)
RUSTC_WRAPPER='' cargo run -p airail-cli -- test-walls examples/mothership.trust.toml

# 4. Launch the clean Approvals Sidecar UI at http://127.0.0.1:4180
RUSTC_WRAPPER='' cargo run -p airail-cli -- dev examples/omono-curtain.trust.toml --port 4180
```

### Included Examples

- [`examples/omono-curtain.trust.toml`](examples/omono-curtain.trust.toml) — Single editor (`tim`, `quorum = 1`) + scalable N-person QA pool (`pool:qa`, `quorum = 2`) + 15% stratified audit.
- [`examples/repo-guards.trust.toml`](examples/repo-guards.trust.toml) — 7-line guard-only lockfile sealing `protected_files` against coding-agent tampering.
- [`examples/unplug-publish.trust.toml`](examples/unplug-publish.trust.toml) — Unplug broadsheet publish (`Private<T>` journal isolation, `allowed_declassify_sites = 1`, `$2.50` metered ceiling).
- [`examples/mothership.trust.toml`](examples/mothership.trust.toml) — Mothership autonomous agent with `[fence]` macOS Seatbelt kernel walls.
