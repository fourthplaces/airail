# Air Rail

**Drop-in trust boundaries, human-in-the-loop Sidecar UI, and macOS kernel fences for AI applications — with zero custom DSL.**

## The Problem

AI agents — both the ones *running* your product and the ones *writing* your code — will quietly take the path of least resistance around your guardrails: spending uncapped money, leaking private user context into external calls, or shipping irreversible output without a human ever seeing it. Catching every silent shortcut across dozens of PRs and background jobs doesn’t scale.

## What Air Rail Solves

Air Rail puts **one 25-line, Passkey-locked trust boundary** in front of every irreversible action, external call, and dollar spent — making it **physically impossible for code to widen permissions or bypass a human**, while giving humans (Tim, a QA pool, or you) a durable Sidecar to review, edit, and sign off before anything hits the real world.

No custom parser, no second durable runtime, and full IDE / `rust-analyzer` ergonomics across **Omono**, **Unplug**, **Root Signal**, and **Mothership**.

---

## Why Air Rail (No Custom DSL)

An AI coding agent editing a repository can silently delete a runtime check, widen a spend cap, drop a human approver, or add a raw `reqwest` call. Air Rail makes that physically impossible through four small, composable pieces:

1. **`trust.toml` + `trust.lock` (`airail-gate`)** — A `<= 40`-line strict TOML manifest (`#[serde(deny_unknown_fields)]`, zero expressions) paired with a tamper-checked, operator-signed `trust.lock`. **Narrowing permissions auto-passes CI; ANY widening blocks both CI and host startup** until re-signed.
2. **Compile-time Privacy Taint (`Private<T>` / `Public<T>`)** — `Private<T>` implements **no** `Serialize`, `Display`, `Debug`, or `Deref`. Passing private user data directly into a public egress handle fails at Rust compile time (`E0277`). The only exit is an explicit, CI-counted `declassify()` call.
3. **No Ambient Authority (`scripts/check-trust-walls.mjs` + `CODEOWNERS`)** — Workflow crates are forbidden from depending on `reqwest`, `std::net`, `std::fs`, `std::env`, or `std::process::Command`. Every external effect flows through the host-owned `Gate`.
4. **Embeddable Human-in-the-Loop Sidecar (`airail-sidecar`) + Optional OS Fence (`airail-fence`)** — Gives designers (Tim’s Behind-the-Curtain editor), QA pools (multi-reviewer quorum), and Mothership (live macOS `sandbox-exec` kernel walls) the exact same signed contract.

---

## Workspace Crates

| Crate | Purpose | Who Uses It |
|---|---|---|
| [`airail-gate`](crates/airail-gate) | `TrustManifest`, `trust.lock` ratchet + `protected_files` sealing, `Private<T>`/`Public<T>`/`declassify()`, `Gate` + pluggable `Meter` (`LocalMeter` / `ExternalMeter`), pluggable `QueueStore`, stratified random audit, calibrated `bar` checks | **All apps** (Unplug, Omono, Root Signal, Mothership) |
| [`airail-sidecar`](crates/airail-sidecar) | Embeddable Behind-the-Curtain & QA Pool Sidecar UI (`serve_with_store` over any `QueueStore` + `/api/queue/*` endpoints, SMS preview, live section locking, overnight stale-data merge, live ratchet check) | **Omono**, **Unplug**, **Mothership** |
| [`airail-fence`](crates/airail-fence) | Optional macOS `sandbox-exec` (Seatbelt) profile compiler & live 7-probe kernel canary verifier driven by `[fence]` in `trust.toml` | **Mothership** / shell-capable agents only |
| [`airail-cli`](crates/airail-cli) | Single `airail` binary: `check`, `sign`, `test-walls`, `audit`, `dev` | Local dev & CI |

### Adoption Matrix (Zero Duplication with Existing Walls)

| Repo | What You Drop In | What Stays Native |
|---|---|---|
| **Root Signal** | `trust.toml` (`protected_files` over `modules/ci/` + `modules/dev/xtask/`) + signed `trust.lock` | `organ-edges.toml`, `xtask`, `fourthplaces/shared::budget` |
| **Omono** | `trust.lock` (`protected_files` over `blocks.toml`, `scripts/check-blocks.py`, `is_query_safe.json`) + `airail-sidecar` (`serve_with_store` over Postgres `QueueStore`) + `ExternalMeter::delegated("budget::PgLedger")` | `blocks.toml`, `budget::PgLedger`, `ScreenedWords`, `VerifiedQuote`, `briefs_synth.rs` |
| **Unplug** | Full `airail-gate` (`LocalMeter` + `Private<T>` + `airail_gate::bar`) + `airail-sidecar` on `space-host` publish | Existing `library` / `shape` / `renderer` pipeline |
| **Mothership** | Full `airail-gate` + `airail-sidecar` + `airail-fence` (`[fence]` macOS Seatbelt kernel walls) | Host runtime |

---

## Quickstart (3 Steps to Add to Any Repo)

### 1. Add `airail-gate` to your `Cargo.toml`

```toml
[dependencies]
airail-gate = { git = "https://github.com/fourthplaces/airail" }
# Optional — only if you want the Human-in-the-Loop UI or macOS OS sandbox:
airail-sidecar = { git = "https://github.com/fourthplaces/airail" }
airail-fence   = { git = "https://github.com/fourthplaces/airail" }
```

### 2. Write a 25-line `trust.toml` and sign `trust.lock`

```toml
# trust.toml
version = 1
workflow = "unplug-broadsheet-publish"
max_budget_micro_usd = 2500000      # $2.50 hard metered ceiling per run
stratified_audit_pct = 10           # permanent 10% random human audit (silence never approves)
allowed_declassify_sites = 1        # exact count of declassify() exits in workflow crate

[capabilities.rootsignal_research]
egress_label = "public"             # rejects Private<T> at compile time
irreversible = false
approvers = []
max_call_micro_usd = 1000000        # $1.00 per metered search

[capabilities.unplug_mint_edition]
egress_label = "public"
irreversible = true                 # irreversible public publish requires human sign-off
approvers = ["owner", "tim"]
quorum = 1
channels = ["sidecar:curtain", "sms:after-15m"]
ttl = "72h"
on_stale = "merge_preserving_locks"
max_call_micro_usd = 0
```

Sign the initial lockfile (set `AIRAIL_OPERATOR_KEY` in CI / Passkey KMS):

```sh
RUSTC_WRAPPER='' cargo build --release -p airail-cli
./target/release/airail sign examples/unplug-publish.trust.toml --signer craig
```

### 3. Enforce in Host Startup & CI

**In your workflow crate** (pure Sans-I/O, zero `reqwest` / `std::net` / `std::fs` / `std::env`):

```rust
use airail_gate::{declassify, Private, Public};

pub struct JournalNote { pub email: String, pub topic: String }

// Passing `Private<JournalNote>` straight to a `Public<String>` egress handle fails `cargo check`!
// This single counted exit is verified against `allowed_declassify_sites = 1`:
pub fn extract_query(note: Private<JournalNote>) -> Public<String> {
    declassify("strip personal journal fields; emit topic only", note, |n| n.topic)
}
```

**In your host crate** (fail-closed startup + pluggable `Meter` + durable `QueueStore`):

```rust
use airail_gate::{EffectRequest, ExternalMeter, Gate, GateOutcome};

// Refuses to boot if `trust.toml` widens beyond signed `trust.lock`!
// Use `Gate::open_fail_closed(...)` for standalone `LocalMeter`, OR delegate spend
// to `fourthplaces/shared::budget::PgLedger` so Omono never maintains two ledgers:
let mut gate = Gate::open_fail_closed_with_meter(
    toml_src,
    lock_src,
    Some(&operator_key),
    Box::new(ExternalMeter::delegated("budget::PgLedger")),
)?;

match gate.execute(&EffectRequest {
    capability: "omono_publish_broadsheet".into(),
    metered_micro_usd: 0,
    approvers_signed: vec![],
}, audit_roll) {
    GateOutcome::HeldForHumanApproval { required_approvers, needed_quorum, .. } => {
        // Persist via your Postgres `QueueStore` and serve in `airail_sidecar::serve_with_store(...)`!
    }
    GateOutcome::HeldForStratifiedAudit { .. } => {
        // Permanent random human check — silence NEVER counts as approval!
    }
    GateOutcome::Executed { remaining_micro_usd, .. } => { /* proceed */ }
    GateOutcome::Denied(reason) => { /* fail loud */ }
}
```

**Guard-only lockfile (e.g., locking Root Signal's `ci/` + `dev/xtask/` or Omono's `blocks.toml`):**

```toml
# 7-line fail-closed guard lock ($0 budget, 0 capabilities; seals SHA-256 of every listed file/dir)
version = 1
workflow = "rootsignal-guards"
protected_files = [
  "modules/ci/organ-edges.toml",
  "modules/ci/organ-status.toml",
  "modules/dev/xtask",
]
```

**In CI + `.github/CODEOWNERS`:**

```sh
# Verifies trust.toml ratchet + SHA-256 of every path in `protected_files`:
./target/release/airail check trust.toml --root .

# Plus ambient-authority check for Sans-I/O workflow crates:
node scripts/check-trust-walls.mjs \
  --workflow crates/my-workflow \
  --trust trust.toml \
  --lock trust.lock \
  --bin ./target/release/airail
```

Lock `trust.toml`, `trust.lock`, `scripts/check-trust-walls.mjs`, and `.github/workflows/` in `CODEOWNERS` so coding agents cannot edit the walls themselves.

---

## CLI Reference (`airail`)

| Command | What It Does | Exit Codes |
|---|---|---|
| `airail check <trust.toml> [--lock <file>] [--root <dir>]` | Validates `trust.toml` (`deny_unknown_fields`), verifies `trust.lock` + all `protected_files` SHA-256 hashes, prints plain-English 6-line `trust diff` | `0` identical/tightened · `3` widened or protected file modified (blocked) · `4` tampered lock |
| `airail sign <trust.toml> [--lock <file>] [--root <dir>] [--signer name]` | Signs and writes tamper-checked `trust.lock` (sealing all `protected_files`) | `0` signed |
| `airail test-walls <trust.toml>` | Compiles `[fence]` to macOS Seatbelt `.sb` and runs **7 live kernel canary probes** (`control.rw_ok`, `.env`, `$HOME/.ssh`, `$HOME/Documents`, `/Volumes`, `pbpaste`, `1.1.1.1`) | `0` all walls verified · `1` breach |
| `airail audit <dir>` | Runs calibrated `airail_gate::bar` checks over historical `*.pages.json` broadsheets to measure false-positive rate before shipping rules | `0` audit printed |
| `airail dev <trust.toml> [--port 4180]` | Launches the live Human-in-the-Loop Sidecar UI (`http://127.0.0.1:4180`) + `/api/queue` endpoints | runs HTTP server |

---

## Included Examples

- [`examples/repo-guards.trust.toml`](examples/repo-guards.trust.toml) — 7-line guard-only lockfile sealing `protected_files` (`scripts/check-trust-walls.mjs`) against coding-agent tampering (the pattern for Root Signal `ci/` + `dev/xtask/` and Omono `blocks.toml`).
- [`examples/unplug-publish.trust.toml`](examples/unplug-publish.trust.toml) — Unplug broadsheet publish (`Private<T>` journal isolation, `allowed_declassify_sites = 1`, `\$2.50` metered ceiling, irreversible edition hold).
- [`examples/omono-curtain.trust.toml`](examples/omono-curtain.trust.toml) — Omono Tim’s Behind-the-Curtain + 40-person QA pool (`quorum = 2`, quiet hours, `72h` TTL, `merge_preserving_locks`).
- [`examples/mothership.trust.toml`](examples/mothership.trust.toml) — Mothership autonomous agent with `[fence]` macOS Seatbelt wall (`rw_paths`, `hide_globs`, `forbid_paths`, `allow_domains`, `deny_desktop`).

### Try It Locally

```sh
# 1. Run all unit tests
RUSTC_WRAPPER='' cargo test --workspace

# 2. Check signed trust contracts
RUSTC_WRAPPER='' cargo run -p airail-cli -- check examples/omono-curtain.trust.toml

# 3. Run 7 live macOS kernel sandbox probes (Mothership)
RUSTC_WRAPPER='' cargo run -p airail-cli -- test-walls examples/mothership.trust.toml

# 4. Launch Tim's Behind-the-Curtain Sidecar UI at http://127.0.0.1:4180
RUSTC_WRAPPER='' cargo run -p airail-cli -- dev examples/omono-curtain.trust.toml --port 4180
```

---

## Design Decisions & Calibration Notes

- **No silence-as-approval (`graduate` removed):** Silence during a timeout window must never auto-approve irreversible actions. Use `stratified_audit_pct` for permanent random human audits instead.
- **Output bars stay out of `trust.toml`:** House-style checks live in plain Rust (`airail_gate::bar`) so designers aren’t Passkey-signing em-dash tweaks, and every rule should be calibrated against real historical broadsheets (`airail audit`) before enforcement.
- **macOS build note:** Prefix Cargo commands with `RUSTC_WRAPPER=''` if a global `sccache` wrapper is active on macOS.
