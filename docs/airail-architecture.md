# Air Rail (`.rail`) — Historical v2 DSL Exploration (Superseded by v0.3 Outer Fortress)

> **Current Architecture:** Air Rail v0.3 retired the custom `.rail` text DSL in favor of a smaller, auditable **Outer Fortress** (`airail run` + Ed25519-signed `trust.toml`/`trust.lock` + per-session DNS-pinning Egress & Blind-Key LLM Proxy + tamper-evident JSONL AI Audit Ledger + authenticated Ed25519 human approvals). See [`README.md`](../README.md) for the live architecture, CLI reference, and examples.
>
> **Homework Doc:** [docs/airail-homework.md](./airail-homework.md)

---

## 1. What Makes v2 an 11/10 Design (Six Ruthless Cuts & Upgrades Over v1)

A kitchen-sink DSL with 11 keywords and ad-hoc annotations is a 9/10 spec, not an 11/10 language. To make Air Rail genuinely iconic—closer to Rust's borrow checker meets Erlang/OTP meets Paperclip—v2 makes **six decisive architectural leaps**:

1. **Collapse 11 constructs into 4 orthogonal primitives (`seal`, `station`, `switch`, `track`):**
   - No split brain between "OS fence language" and "workflow language." One algebraic grammar handles OS sandboxes, secret bridges, spend caps, durable multi-day sagas, human curtains, optimistic veto gates, and autopilot graduation.
2. **Proof-Carrying Types replace ad-hoc security checks:**
   - Safety is enforced by the **type checker**, not string annotations.
   - `omono.publish(client, doc: Signed<Board, tim>)` *cannot even compile* if handed a `Draft<Board>` from an AI—because **only** `switch tim` has the type signature `Draft<Board> -> Signed<Board, tim>`.
   - `Secret<K>` has zero `read`/`print` operations; `Tainted<T, untrusted>` cannot enter a privileged station; `Fresh<T>` forces an `attest::into_current` basis check across any durable sleep.
3. **Contract-Locked Evolution (`rail.contract.lock` — Like `Cargo.lock` for Trust):**
   - Every `.rail` file compiles down to a **6-line, human-readable, cryptographically hashed Trust Contract**.
   - **Zero-nag safe iteration:** An AI can freely refactor prompts, tune layouts, add stricter `check` invariants, or swap models *within the same seal*—because the Trust Contract hash doesn't widen, it deploys with **zero human nags**.
   - **Hard privilege ratchet:** The instant an AI or PR widens a folder, adds a domain, raises a spend cap, or weakens a human gate, `rail.contract.lock` diffs in bright red and **mechanically refuses to run until a human re-signs with FaceID/Passkey**.
4. **Four Execution Modes From the Exact Same 25-Line File (Zero Mocks):**
   - `rail run` — Live durable execution (`durable` + `attest` + real OS walls + real SMS/Passkey).
   - `rail shadow` — Silent live mirror on 100% of real events; the compiler **physically strips all write seals** and scores a new AI model against Tim's real shipped decisions under a hard dollar cap.
   - `rail sim` — Fast-forward adversarial chaos simulator (`shared/rust/clock` + `durable::memory_store`) executing **1,000 worlds in ~1.5 seconds** (prompt injections, 72h timeouts, double-taps, mid-cleanup crashes, overnight data drift).
   - `rail dev` — Instant local Mission Control (Paperclip Train-Track Map + 1-tap Mobile Curtain + **Fork-the-Universe** time-travel debugger).
5. **Closed-Loop Taste Harvesting (`rail harvest`):**
   - Human edits behind the curtain aren't throwaway labor. Every `(Draft<T> -> Signed<T, human>)` pair is stored as a signed attestation diff. `rail harvest` mines recurring human edits into concrete `check { ... }` invariants and measures flight hours for **Earned Autonomy** (`100% Curtain -> Optimistic Veto -> Sampled Audit`, with instant auto-demotion on regression).
6. **Composable "Lego Tracks" With Algebraic Contract Roll-Up:**
   - Tracks and seals import and compose like Paperclip components. Composing two tracks automatically computes the **exact algebraic union** of capabilities, worst-case spend sum, and end-to-end taint proof across module boundaries.

---

## 2. What Air Rail DOES vs. What Air Rail DOES NOT DO

| Air Rail **DOES** | Air Rail **DOES NOT DO** |
|---|---|
| Compiles **boundaries, spend caps, taint rules, durable multi-day sagas, and human curtains** from one `.rail` file into Rust, TS, Swift, Paperclip `.pc`, MCP/GBNF, and OS walls (`Seatbelt`/`Landlock`/VM). | **Not a general-purpose programming language** — no arbitrary recursion, `while(true)`, SQL queries, or CSS styling. Real compute stays in normal Rust/TS/Swift functions or sealed toolboxes. |
| Proves **at compile time** that no AI path can reach a protected sink without passing through an authorized human `switch` (`Signed<T, Actor>`). | **Does not replace `bash` or `git`** inside a coding sandbox — it compiles the *seal around* the sandbox and the *switches crossing out* of it. |
| Generates **1-tap editable mobile/desktop Curtain micro-apps** (via Paperclip `.pc` + `collab-guard`) and deduplicated SMS/Watch/Dashboard alerts. | **Does not replace Paperclip (`.pc`) or Shotgun (`.machine`)** — Paperclip owns pixels, Shotgun owns interactive app state, Air Rail owns cross-boundary trust, durability, and human curtains. |
| Proves trust with code via **`rail.contract.lock`**, **`rail sim`** (1,000 chaos runs), and **`rail test-walls`** (live OS canary attacks). | **Not magic alignment** — it can't fix a human who clicks Ship without looking; it guarantees *what they saw is what ships*, *nothing ships without them*, and *mistakes undo cleanly*. |

---

## 3. The 4-Primitive Proof-Carrying Calculus

Every single Air Rail workflow—whether Tim's broadsheet curtain, Mothership's OS fence, a multi-week agency relay, or a storage backup saga—is built from **only four primitives** and **five built-in proof types**:

### The 5 Built-In Proof Types

| Proof Type | Meaning | How It Is Created | How It Can Be Consumed |
|---|---|---|---|
| `Draft<T>` | AI- or code-generated candidate value | Any AI/compute `station` | Can be previewed, edited, checked, or passed into a `switch` — **never** accepted by `Signed`-gated sinks |
| `Signed<T, Actor>` | Cryptographically attested by `Actor` (`attest::Attestation`) | **Only** emitted by a `switch` owned by `Actor` (or graduated policy) | Required by protected publish/push/spend/delete stations |
| `Fresh<T>` | Value bound to an `attest::Basis` digest | Any data-gathering `station` | Checked via `attest::into_current` on resume from multi-day sleep; forces explicit `on_stale` handling |
| `Tainted<T, Label>` | 2D label `(public\|workspace\|private\|secret, untrusted\|verified)` | External web/PDF/file/vault `seal`s | Compiler rejects `private -> cloud_model` and `untrusted -> privileged_station` without explicit `sanitize` or `switch` |
| `Secret<K>` | Blind host-held credential handle | `seal` backed by Keychain / KeePassXC / vault | Passed only to pinned wire-injection or signing bridges; **zero `read`/`print`/`serialize` ops exist** |

### The 4 Primitives

1. **`seal`** — Declares a bounded trust zone: a human actor + channels, an OS/network/filesystem fence, a blind credential, a model sink (with allowed confidentiality labels), or an external service (with spend/rate caps).
2. **`station`** — A single journaled step (`durable::Ctx::run`), optionally with deterministic `check { ... }` post-conditions and an `undo { ... }` Saga compensator. Any station calling a mutable capability **must** declare `undo` or be immediately preceded by a human `switch`.
3. **`switch`** — A durable, zero-cost junction where a train parks (for seconds or weeks), wakes humans via multi-channel escalation + compiled Paperclip surface, handles staleness (`on_stale`), optionally loops back with human `locks`, supports **Optimistic Veto** (`default: pass after 30m`), and tracks **Earned Autonomy** (`graduate`).
4. **`track`** — A total, bounded, versioned DAG composing `seal`s, `station`s, `switch`es, and imported sub-tracks—with explicit `budget`, `ttl`, and `rounds` ceilings.

---

## 4. See How Clean 28 Lines Actually Look

### Example 1 — Tim’s Omono Broadsheet Curtain (Full End-to-End, 28 Lines)

```rail
// omono/broadsheet.rail
rail 1
import "@fourthplaces/seals/public-only.rail" as safe

seal tim     = human("tim") via [dashboard("omono"), sms(after: 15m, quiet: "22:00..08:00")]
seal ai      = model("gemini-flash-lite") inside safe.public_only max $0.50/run
seal omono   = service("omono-nebari")
seal dotwork = service("dotwork-shotgun")

track client_broadsheet(client: ClientId, topic: Text, place: PlaceId)
  version 1 · budget $0.75/run · ttl 72h · rounds <= 4
{
  rollup: Fresh<Rollup> = omono.fetch_rollup(topic, place)

  draft: Draft<Board> = dotwork.shotgun(rollup, variations: 3, using: ai)
    check { lint == 0 && overflow == 0 && contrast == "AA" }
    undo  { dotwork.delete_preview(draft.id) }

  // The ONLY path in the type system that turns `Draft<Board>` into `Signed<Board, tim>`
  curated: Signed<Board, tim> = switch tim on draft {
    surface:   paperclip.curtain(draft, editable: true, locks: true)
    sms_text:  "Broadsheet ready: ${topic} — tap to curate"
    on_stale:  merge_preserving_locks(rollup)
    graduate:  match >= 96% over 40 -> veto(30m) | veto_streak >= 2 -> require

    when ship(board)       => pass(board)
    when revise(pins, lok) => loop draft(feedback: pins, locks: lok)
    when reject | timeout  => unwind
  }

  // Compile error if handed `draft` instead of `curated: Signed<Board, tim>`!
  omono.publish(client, curated)
    undo { omono.unpublish(client, curated.version) }
}
```

### Example 2 — Mothership Fenced Coding + Multi-Day Phone Push Gate (26 Lines)

```rail
// mothership/coding-agent.rail
rail 1

seal owner = human("craig") via [mothership("board"), push(after: 2m), watch]
seal git_key: Secret<SshSign> = keychain("id_ed25519_work") pinned { host: "github.com", repo: "fourthplaces/*" }

seal worktree = os_fence(tier: macos_seatbelt | linux_vm, fail_closed: true) {
  fs:      rw "${REPO_ROOT}" hide [".env", ".env.*", "*.key", "*.kdbx"]
  forbid:  ["$HOME/Documents", "$HOME/.ssh", "$HOME/Library", "/Volumes/*"]
  net:     allow ["api.anthropic.com", "github.com", "crates.io", "registry.npmjs.org"] else hold(owner)
  desktop: deny [clipboard, screen, apps]
}

track ship_branch(branch: Text) version 1 · ttl 14d {
  build: Fresh<Build> = worktree.exec(["pnpm", "check:all"])
    check { exit_code == 0 }

  pr = github.create_draft_pr(branch, diff: build.diff)
    undo { github.close_pr(pr.id) }

  approved: Signed<Build, owner> = switch owner on build {
    surface:  paperclip.diff_card(build.diff, pr: pr.url, walls: worktree.canary_cert)
    on_stale: rerun(build)
    when approve     => pass(build)
    when deny(note)  => unwind then notify(agent, note)
    when timeout     => unwind
  }

  github.push_and_ready(pr, approved, auth: git_key)
    undo { github.revert_ready(pr.id) }
}
```

---

## 5. Contract-Locked Evolution (`rail.contract.lock`)

This is the mechanism that makes **AI-authored railways safe to trust with a FaceID tap**:

```mermaid
flowchart LR
    AI["AI writes or edits\nworkflow.rail"] --> COMP["airail-core\nTypecheck + Taint + Budget"]
    COMP --> SIM["rail sim\n1,000 chaos worlds (~1.5s)"]
    SIM --> DIFF{"Compare compiled\nTrust Contract vs.\nrail.contract.lock"}
    DIFF -->|"Contract identical\nor strictly tighter"| AUTO["Zero-Nag Deploy ✓\n(e.g., better prompt, stricter check)"]
    DIFF -->|"New domain, higher $,\nweaker gate, or new track"| SIGN["6-Line Trust Contract Diff\nRequires FaceID / Passkey Signature"]
    SIGN -->|"Signed"| LOCK["Update rail.contract.lock\n& Activate Track"]
    SIGN -->|"Rejected"| STOP["Refused (0 side effects)"]
```

### Example Contract Diff When an AI Tries to Sneak In Extra Privilege

```text
$ rail check omono/broadsheet.rail

  CONTRACT ESCALATION DETECTED (requires owner Passkey to update rail.contract.lock):
    ~ budget:      $0.75/run  ->  $4.00/run        [WIDENED]
    + net.allow:   "hooks.slack.com"               [NEW EGRESS]
    - switch tim:  graduate threshold 96% -> 80%   [WEAKENED GATE]

  Run `rail sign omono/broadsheet.rail` to approve, or reject the AI's edit.
```

---

## 6. Polyglot Compilation & Shared Crate Mapping

One pure-Rust compiler (`airail-core`, zero `std::fs`, zero `std::net`, compiles to WASM) lowers the validated `.rail` IR cleanly onto **every target in the Fourth Places ecosystem**:

```mermaid
flowchart TB
    IR["airail-core Verified IR\n(4 primitives + Proof-Carrying Types + Contract Digest)"]

    IR --> RS["target rust\nshared/rust/{durable, attest, budget, collab-guard, keyframe, clock}\nGenerates typed Rust traits, Settled<E> trees, & unforgeable Attestor bindings"]
    IR --> TS["target ts\nshared/ts/{live-view, machine, surface-port}\nGenerates typed React Curtain hooks, Review Dashboard client, & API bindings"]
    IR --> PC["target paperclip (.pc)\nGenerates bespoke 1-tap Mobile/Desktop Curtain UI,\nTrust Contract Card, & Live Train-Track Subway Map"]
    IR --> AI["target mcp / gbnf\nGenerates lean closed tool surface, GBNF grammar,\n& 30-line .rail/AGENT.md briefing"]
    IR --> OS["target os\nGenerates macOS Seatbelt (.sb), Linux Landlock/VM,\negress proxy rules, & rail test-walls canary binary"]
    IR --> SW["target swift\nGenerates Swift 6 Passkey approval payloads,\niOS Live Activities, & Apple Watch tap-to-veto cards"]
    IR --> SM["target sim\nCompiles 1,000 adversarial virtual-clock runs\n(crash, prompt injection, double-tap, stale basis, timeout)"]
```

### Exact Mapping to `fourthplaces/shared` (Zero Reinvention)

| Air Rail Runtime Need | Existing `fourthplaces/shared` Crate | Small Addition Needed |
|---|---|---|
| Crash-recoverable multi-day journal & `Settled<E>` fan-out | [`rust/durable`](file:///Users/craig/Developer/fourthplaces/shared/rust/durable/README.md) | Add first-class `Park` / `ResumeGate` state (releases lease while parked; wakes on signed signal or timer) |
| Non-forgeable `Signed<T, Actor>` & `Fresh<T>` staleness | [`rust/attest`](file:///Users/craig/Developer/fourthplaces/shared/rust/attest/README.md) | Already fits verbatim (`Attestor` for a person + `Basis` + `into_current`!) |
| Hard `budget $X/run` & `/week` caps with idempotent hold/settle | [`rust/budget`](file:///Users/craig/Developer/fourthplaces/shared/rust/budget/README.md) | Already fits verbatim! |
| Signed mobile/desktop Curtain links & concurrent `ControlBaton` | [`rust/collab-guard`](file:///Users/craig/Developer/fourthplaces/shared/rust/collab-guard/README.md) | Already fits verbatim! |
| Preserving Tim's locked design decisions across AI revisions | [`rust/keyframe`](file:///Users/craig/Developer/fourthplaces/shared/rust/keyframe/README.md) | Already fits verbatim! |
| Live Train-Track Map & Curtain state streaming | [`rust/live-view`](file:///Users/craig/Developer/fourthplaces/shared/rust/live-view/README.md) | Already fits verbatim! |
| Deterministic 1,000-world fast-forward chaos simulator | [`rust/clock`](file:///Users/craig/Developer/fourthplaces/shared/rust/clock/README.md) + `durable::memory_store` | Already fits verbatim! |

---

## 7. Closed-Loop Autonomy Flywheel (`rail harvest` + Shadow Tracks)

```mermaid
flowchart LR
    RUN["1. Live Track\nAI drafts -> Tim curates\nbehind 1-tap Curtain"] --> LOG["2. Signed Attestation Ledger\n(Draft<Board> -> Signed<Board, tim>)"]
    LOG --> HARV["3. rail harvest\nExtracts recurring human edits\ninto deterministic check {} rules"]
    HARV --> SHAD["4. rail shadow\nTests upgraded track silently\non 100% live traffic (write-stripped)"]
    SHAD --> GRAD["5. Earned Autonomy\n96% match over 40 runs ->\n1-click graduate to 30m Veto"]
    GRAD -->|"Any veto streak\nor regression"| RUN
```

---

## 8. Minimal Crate Layout & Hard Architectural Walls

```text
airail/
├── Cargo.toml
├── crates/
│   ├── airail-core/       # Pure Rust (ZERO std::fs, ZERO std::net, WASM-safe):
│   │                      #   lexer, parser, normalizer, proof-typechecker,
│   │                      #   2D taint & budget analyzer, Contract Digest & Lock diff
│   ├── airail-codegen/    # Pure Rust targets: rust, ts, paperclip (.pc), mcp/gbnf, os (.sb/proxy), swift
│   ├── airail-sim/        # Fast-forward chaos simulator over shared/{clock, durable::memory_store}
│   ├── airail-runtime/    # Live engine wiring shared/{durable, attest, budget, collab-guard, live-view}
│   │                      #   + SMS/Push/Dashboard channel router + rail harvest
│   ├── airail-fence/      # macOS Seatbelt + proxy + VM + live `rail test-walls` canary runner
│   └── airail-cli/        # Single `rail` binary: check, sign, sim, shadow, dev, run, test-walls, harvest
├── examples/
│   ├── omono-broadsheet/  # Tim's 28-line broadsheet curtain + generated Rust/TS/.pc + sim proof
│   └── mothership-fence/  # 26-line Fenced Mac + multi-day phone push gate + canary proof
└── docs/
    ├── airail-homework.md
    └── airail-architecture.md
```

### Hard Walls (Enforced in CI)
1. `airail-core` and `airail-codegen` have **zero I/O** (`std::fs`, `std::net`, `std::process` banned).
2. **Zero self-modification:** No compiled track or AI surface can ever mutate its own `.rail` source or `rail.contract.lock`.
3. **Fail-closed everywhere:** Any missing signature, widened contract without Passkey, stale basis without explicit handling, or enforcer init error **refuses to run**.
4. **Transport-derived identity:** Human `Signed<T, Actor>` proofs come strictly from verified `collab-guard` / Passkey auth—never from untrusted payloads.

---

## 9. Phased Delivery (From First Proof to Full 11/10)

| Slice | Deliverable | Concrete Proof It Works |
|---|---|---|
| **Slice 1** | `airail-core` (4-primitive parser + proof-carrying typechecker + `rail.contract.lock` diff) + `airail-sim` + `rail` CLI | Run `rail check` & `rail sim examples/omono-broadsheet/broadsheet.rail` → outputs the 6-line Trust Contract, catches a forged publish at compile time, and passes 1,000 chaos runs (crash, double-tap, stale basis, 72h unwind) in < 2s. |
| **Slice 2** | `target rust` + `target ts` + `target paperclip` + live Curtain server (`rail dev`) | Tim taps a live signed Curtain link, edits a broadsheet preview, hits Ship (or Revise with locks), and watches the live Paperclip Train-Track Map update in real time. |
| **Slice 3** | `airail-fence` + `target os` + `rail test-walls` | `rail test-walls examples/mothership-fence/coding-agent.rail` mechanically proves `.env`, `~/.ssh`, `~/Documents`, `/Volumes/*`, clipboard, and unapproved domains are blocked on macOS. |
| **Slice 4** | `rail shadow` + `rail harvest` + Earned Autonomy (`graduate`) + `target swift` | Live Shadow Track scores `flash_lite` vs. Tim's real shipped broadsheets, harvests a concrete `check {}` rule, and proves automatic demotion on regression. |
