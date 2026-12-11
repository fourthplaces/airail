# Air Rail (`.rail`) — Adversarial Red-Team Audit (v0.1 → v0.2 Hardened)

> **Status (v0.2):** All 5 **P0** exploits, all 4 **P1** gaps, and **P2-1** below have been fixed and locked down with automated red-team regression tests in [`crates/airail-core/tests/adversarial_v02.rs`](../crates/airail-core/tests/adversarial_v02.rs) and [`crates/airail-codegen/tests/hardening_v02.rs`](../crates/airail-codegen/tests/hardening_v02.rs) (`12/12` passing, `rustc -D warnings` clean on emitted Rust, `dotwork verify --strict` 0 errors / 0 warnings on emitted `.pc`).
>
> **Goal:** Ruthlessly attack both the **`.rail` language design** and the **v0.1 Rust prototype** (`airail-core`, `airail-codegen`, `airail-sim`, `airail-cli`) to expose every soundness hole, privilege escalation, silent-failure trap, and security-theater risk before relying on it for real Omono, Dotwork, or Mothership workflows.

---

## Executive Verdict

The **3-atom conceptual model** (`Value` provenance/taint + monotonic `Seal <=` + durable `Step | Park`) holds up strongly under attack, **but the v0.1 prototype has 8 critical/high soundness holes**—several of which let a rogue AI completely bypass Tim's Curtain, exfiltrate `$HOME/.ssh`, or silently weaken a signed Trust Contract with exit code `0`.

Every single finding below is directly verified against the live source code in this repo.

---

## P0 Critical Vulnerabilities (Complete Boundary Bypasses)

### P0-1 — Self-Declared `Signed<Board, tim>` Forgery on Any `step`
- **Where:** [crates/airail-core/src/checker.rs](../crates/airail-core/src/checker.rs) (`let mut out_ty = step.output_type.clone()`)
- **Attack:** A rogue AI writes:
  ```rail
  step draft: Signed<Board, tim> {
    do: dotwork.shotgun()
    using: ai
    cost: $0.10
  }
  step publish {
    do: omono.publish(draft)
    mutates: true
    undo { omono.unpublish() }
  }
  ```
- **Why it works today:** `checker.rs` blindly trusts `step.output_type`'s `signed_by` set instead of rejecting any `step` that claims an actor signature not already proven on its inputs.
- **Result:** **Total Curtain bypass.** `rail check` exits `0` with zero errors.
- **Fix:** Hard invariant in `checker.rs`: **ONLY `Node::Park` (`switch`) may mint `Signed<T, Actor>`**. Any `step` annotating `Signed<..., A>` where `A` wasn't proven on the exact propagated input value must fail with `E303: forged attestation on step`.

---

### P0-2 — Untrusted AI Declares Service Policies, Costs, `mutates`, and `sanitizer: true` Inside the Same File
- **Where:** `.rail` language model itself ([parser.rs](../crates/airail-core/src/parser.rs), [checker.rs](../crates/airail-core/src/checker.rs))
- **Attack:** If an AI is allowed to author or edit `workflow.rail`, it can simply:
  1. Write `cost: $0.00` on a `$50` Opus step → passes `budget $0.75`.
  2. Write `mutates: false` on `omono.publish` → skips `E601` undo check.
  3. Write `sanitizer: true` on any arbitrary step → launders `Tainted<_, _, untrusted>` into `Verified` with zero sanitization.
  4. Omit `requires_signed_by: ["tim"]` or raise `accepts: secret` on `seal omono = service(...)`.
- **Why this is the #1 DSL design flaw:** Mixing **host-owned capability definitions** (what services cost, whether they mutate, which signers they require) with **AI-authored track topology** in one mutable file destroys the entire security model.
- **Fix (Architectural):** Split `.rail` strictly into:
  1. **Host-Owned Capability Catalog (`capabilities.rail` / compiled Rust host registry):** Defines `service`, `secret`, `os_fence` templates, real `cost`, `mutates`, `requires_signed_by`, and `sanitizer` signatures. **Read-only to AIs.**
  2. **AI-Authorable Track (`workflow.rail`):** Can *only* import and wire host-declared capabilities; cannot invent costs, mark steps non-mutating, or redefine service security requirements.

---

### P0-3 — Confused-Deputy Argument Pooling Bypasses `Signed<Board, tim>`
- **Where:** [crates/airail-core/src/checker.rs](../crates/airail-core/src/checker.rs) (`satisfied_signers.extend(arg_ty.signed_by...)`)
- **Attack:** Suppose Tim previously approved a trivial value `ok_note: Signed<Note, tim>`. A rogue AI passes **both** an unapproved draft and `ok_note`:
  ```rail
  step publish {
    do: omono.publish(unapproved_draft, ok_note)
  }
  ```
- **Why it works today:** `checker.rs` unions `signed_by` across *all* arguments to a step instead of checking the exact typed parameter slot (`board: Signed<Board, tim>`).
- **Fix:** Bind every `service.op` to a **positional/named typed signature** (`op publish(client: ClientId, board: Signed<Board, tim>)`) and check proof types **per parameter**, never pooled across arguments.

---

### P0-4 — Generated macOS Seatbelt Profile Does NOT Expand `$HOME` (Silent Sandbox Failure!)
- **Where:** [crates/airail-codegen/src/lib.rs](../crates/airail-codegen/src/lib.rs) (`emit_seatbelt`) & [examples/mothership-fence.rail](../examples/mothership-fence.rail)
- **Attack:** `mothership-fence.rail` declares `forbid: ["$HOME/.ssh", "$HOME/Documents"]`. `emit_seatbelt` emits:
  ```scheme
  (deny file-read* file-write* (subpath "$HOME/.ssh"))
  ```
- **Why it breaks in reality:** macOS `sandbox-exec` / Seatbelt **does NOT expand shell variables like `$HOME`**! That rule literally denies a nonexistent path named `$HOME/.ssh` while leaving `/Users/craig/.ssh` unmentioned (and relies solely on `(deny default)`—whereas any overlapping `(allow ...)` or `hide` glob with unescaped regex metacharacters breaks containment or crashes `sandbox-exec`!).
- **Bonus bug in `emit_seatbelt`:** `hide_globs` uses naive `replace('.', "\\.").replace('*', ".*")` without escaping quotes `"` or regex metacharacters (`(`, `)`, `+`, `?`, `$`)—allowing S-expression injection into the `.sb` file!
- **Fix:**
  1. Resolve canonical absolute paths at compile/launch time (via Seatbelt `(param "HOME")` passed via `sandbox-exec -D HOME=...`, never literal `$HOME`).
  2. Strict identifier/glob validation + proper S-expression escaping.
  3. **Never trust generated `.sb` on faith**—always gate activation behind a real live `rail test-walls` canary execution!

---

### P0-5 — Silent Parser Swallowing Drops Security Clauses on Typos
- **Where:** [crates/airail-core/src/parser.rs](../crates/airail-core/src/parser.rs) (`_ => { let _ = self.bump(); }` in `parse_seal`, `parse_step`, `parse_park`)
- **Attack / Failure Mode:** A developer or AI writes `require_signed_by: ["tim"]` (missing `s`) or `fail_close: true` or `on_stales: rerun`.
- **Why it's catastrophic:** The parser **silently skips the unknown key** and compiles with exit code `0`, silently removing the security rule!
- **Fix:** **Fail-closed parser.** Every unrecognized keyword, field name, or trailing token MUST emit a hard compile error with a "did you mean ...?" hint.

---

## P1 High Vulnerabilities (Contract Escalation, Weak Checks, & Security Theater)

### P1-1 — `rail.contract.lock` Misses 6 Major Privilege Escalations & Lacks Tamper Verification
- **Where:** [crates/airail-core/src/contract.rs](../crates/airail-core/src/contract.rs) (`diff_against`, `parse_lockfile`)
- **Unflagged escalations today:**
  1. Widening `max_rounds` (`3` → `999`) is NOT flagged as `Escalated`.
  2. Widening `max_ttl_hours` (`72h` → `8760h`) is NOT flagged as `Escalated`.
  3. Weakening `graduate` (`match_pct: 96%` → `1%` — instant autopilot!) is NOT included in `TrustContract` at all.
  4. Weakening `quorum` (`2` → `1` on a breaking-news QA pool!) is NOT included in `TrustContract`.
  5. Removing `undo { ... }` on a mutating step is NOT flagged as `Escalated`.
  6. `parse_lockfile` does not re-hash the body to verify `digest`, AND `rail sign` has no external cryptographic key (an AI inside the repo can run `rail sign` itself!).
- **Fix:**
  - Include `max_rounds`, `max_ttl_hours`, `quorum`, `graduate` thresholds, and `mutating_undo < mutating_total` in `diff_against`.
  - Verify `sha256(body) == digest` on lockfile read (fail loud on tamper).
  - Sign `rail.contract.lock` with a **host-held Ed25519 / Passkey key stored outside the agent's writable sandbox**.

---

### P1-2 — Switch `actors: [tim, virtual_tim]` Ambiguity (`OR` vs `AND` + Escalation Inflation)
- **Where:** [crates/airail-core/src/checker.rs](../crates/airail-core/src/checker.rs) (`valid_signers` in `Node::Park`)
- **Vulnerability:** When a switch declares `actors: [tim, virtual_tim]` (or `actors: [virtual_tim]` with `when borderline => escalate tim`), `checker.rs` inserts **both** `tim` and `virtual_tim` into `out_ty.signed_by`. Downstream, `req_signers.iter().any(...)` treats `out_ty` as proven by `tim` **even if only the AI critic `virtual_tim` ran**!
- **Fix:** Distinguish **proven conjunctive signers (`AND`: `{tim & maya}`)** from **disjunctive union signers (`OR`: `tim | virtual_tim`)**. A service requiring `Signed<Board, tim>` MUST reject `Signed<Board, tim | virtual_tim>` unless the service explicitly accepts `tim | virtual_tim`!

---

### P1-3 — Opaque Unchecked `check { ... }` and `undo { ... }` Blocks (Empty Undo Bypass)
- **Where:** [crates/airail-core/src/parser.rs](../crates/airail-core/src/parser.rs) (`parse_raw_brace_block`)
- **Vulnerability:** Writing `undo { }` (empty braces!) or `undo { noop }` satisfies `E601` and reports `2/2 external mutating steps have Saga compensators`, while actually performing zero rollback!
- **Fix:** Parse `undo` as a **typed capability call** (`undo: dotwork.delete_preview(draft)`) validated against the Host Capability Catalog (verifying the inverse op exists and its arguments are in scope), and parse `check` as a typed predicate AST—never opaque raw strings.

---

### P1-4 — `airail-sim` Currently Produces "Security Theater" Green Certificates
- **Where:** [crates/airail-sim/src/lib.rs](../crates/airail-sim/src/lib.rs)
- **Honest flaw:** `simulate_track` runs a synthetic abstract interpreter that always inserts `attested_actors` on `Park`, doesn't inspect `Service.requires_signed_by`, doesn't execute real `check`/`undo` logic, and doesn't test real `os_fence` rules—yet prints a reassuring `1000/1000 PASS · PROOF CERTIFICATE [READY TO SIGN]`.
- **Risk:** Developers and non-engineers will mistake a structural graph simulation for end-to-end runtime security!
- **Fix:** Split simulation & proof honestly into **three distinct, truthfully labeled layers**:
  1. **Static Graph Proof (`rail check`):** Mathematical type/taint/budget/quorum proof.
  2. **State-Machine Model Check (`rail sim`):** Exhaustive state-space exploration of the actual compiled `durable` state machine (all crash points, all double-taps, all timeout/drift interleavings) using real `durable::memory_store` + `clock::FakeClock`.
  3. **Live Canary Proof (`rail test-walls`):** Actually executes real attack probes inside the real OS sandbox/proxy and against real `station` adapters.

---

## P2 Medium Design & Codegen Gaps

### P2-1 — Generated Rust Code Discards Proof-Carrying Types at the Trait Boundary
- **Where:** [crates/airail-codegen/src/lib.rs](../crates/airail-codegen/src/lib.rs) (`emit_rust`)
- **Issue:** `emit_rust` defines `pub struct Signed<T, Actor>` with a private constructor—great!—but then generates `fn step_publish(&self, input_json: &str) -> Result<String, String>` taking raw `&str` instead of `fn step_publish(&self, client: ClientId, curated: Signed<Board, ActorTim>)`.
- **Fix:** Generate strongly typed Rust handler signatures using `Draft<T>`, `Fresh<T>`, and `Signed<T, ActorTim>` directly, so **even a buggy Rust backend implementation cannot compile if it tries to call `publish` without Tim's `Signed` token**.

### P2-2 — Missing First-Class `branch` and `parallel` Primitives
- **Issue:** Real Omono/Shotgun workflows need:
  - **Typed conditional routing (`branch`)**: e.g., breaking-news rollups require `quorum: 2`, routine rollups require `quorum: 1`.
  - **Bounded `parallel` fan-out / `Settled<E>` join**: e.g., 3 Shotgun variations + parallel CV + editorial checks.
- **Fix:** Add bounded `branch` and `parallel` as structured DAG edges inside `Node` (still 100% total / non-Turing-complete!).

### P2-3 — Implicit Information-Flow Channels (Honest Scope Boundary)
- **Issue:** Even with strict 2D taint tracking (`public < workspace < private < secret`), if a track branches on a `private` boolean and performs a `public` network request on one branch, it leaks 1 bit (classic implicit flow).
- **Fix:** Document explicitly as a known IFC boundary (or forbid branching on `private`/`secret` values when any downstream branch has `public` egress).

---

## Priority Fix Checklist (Turning v0.1 Into a Sound v0.2)

1. **[P0-1]** Forbid `step` from minting `Signed<_, Actor>` (`E303`).
2. **[P0-2]** Split host-owned read-only Capability Catalog from AI-authored `.rail` tracks.
3. **[P0-3]** Enforce per-parameter typed signatures (`op publish(client: ClientId, board: Signed<Board, tim>)`).
4. **[P0-4]** Fix Seatbelt `(param "HOME")` expansion + strict S-expression escaping + live `rail test-walls`.
5. **[P0-5]** Make `parser.rs` 100% fail-closed on any unknown keyword/field.
6. **[P1-1]** Expand `rail.contract.lock` to cover `rounds`, `ttl`, `quorum`, `graduate`, `undo`, digest tamper check, and host-held Ed25519/Passkey signatures.
7. **[P1-2]** Separate `AND` vs `OR` signers in `ProofType` so `virtual_tim` can never impersonate `tim`.
8. **[P1-3]** Replace raw `{ ... }` string blocks in `undo` and `check` with typed AST calls.
9. **[P2-1]** Emit real phantom-typed Rust signatures (`Signed<Board, ActorTim>`) in `airail-codegen`.
