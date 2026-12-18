# Air Rail (`.rail`)

**The smallest possible architecture, contract, and security schematic for modern & AI-authored software — verified in milliseconds, zero external dependencies, strictly non-Turing-complete.**

> Writing leaf functions is easy. What breaks real applications — especially at AI coding speed — is everything **between** the pieces: undeclared imports creeping across layers, a silent capability widening that slips past code review, a UI button wired to a renamed machine event, or untrusted text flowing into a raw HTML sink.
>
> Air Rail puts your entire **topology, authority budget, taint rules, and UI ↔ state wiring** in one tiny, expression-free `.rail` file — so humans and CI audit **40 lines instead of 40,000**.

---

## Why Air Rail (The Selling Point)

- **One tiny schematic, zero boilerplate:** Declare module layers, organ dependencies, runtime capabilities, taint/PII classifications, domain routes, and multi-context UI mounts in one readable file.
- **Tri-state verification (`PASS` / `FAIL` / `INCOMPLETE`):** Closed mode *never* fakes a green check when a manifest or workspace scan is missing — missing evidence exits `3` (`INCOMPLETE`) and blocks release.
- **Fail-closed security ratchet (`rail diff --git-base`):** Adding a capability, raising a spend rate (`\$0.25/day` → `\$0.25/hour`), widening an HTTP domain list, weakening `mode: read` to `mode: rw`, or dropping a `commands` constraint fails CI immediately.
- **Zero-rewrite legacy adoption (`rail.baseline.json`):** Drop Air Rail onto an existing Rust, TypeScript, or polyglot repo. Existing debt lives in a sidecar `rail.baseline.json` that can **only shrink** — new violations fail, and fixed violations fail until pruned.
- **100% platform-agnostic & zero dependencies:** `airail-core` has **zero external crates** and **zero React/SwiftUI/DOM/Paperclip codegen**. It consumes frozen JSON manifests (`ui.manifest.v1`, `machine.manifest.v1`, `workspace.evidence.v1`, `host.schema.v1`) and emits canonical `topology.v1.json` + Airlock `trust.toml`.

---

## Examples

### 1. Polyglot Backend & Repo Guardrails (Zero UI Required)

Enforce acyclic layers, organ dependency walls across Rust + TypeScript packages, runtime capabilities, and shrinking legacy debt:

```text
rail mothership_core (version: v1, host: "mothership/v1", mode: closed) {
  layers [domain, service, app]

  cap {
    fs_workspace workspace (mode: read, paths: ["./docs"])
    shell_watch  watcher   (cost: 0, commands: ["git status"])
    llm          planner   (max: $0.50/day, tools: none)
    http         webhook   (allow: ["api.example.com"], irreversible: true)
    store        sqlite    (table: runs, scope: owner(user_id), cas: rev)
    taint        untrusted: [planner.rawText]
    classify     pii:       [users.email]
  }

  organ kernel  (layer: domain,  allow: [])
  organ engine  (layer: service, allow: [kernel])
  organ desktop (layer: app,     allow: [kernel, engine])

  routes (mode: durable) {
    on kernel.run_completed -> engine (dedupe: run_id) taint block
  }

  always "spend never exceeds daily cap" { max_spend <= $0.50/day }
}
```

Scan Cargo, pnpm/npm, or polyglot Rust + TypeScript workspaces natively in one command:

```bash
rail check mothership_core.rail \
  --host-schema examples/hosts/mothership.schema.json \
  --workspace .
```

### 2. Multi-Context UI ↔ State Wiring (Compiles to Direct-DOM, React & SwiftUI)

Air Rail binds **only** public component ports (`prop`, `variant`, `slot`, `signal`) to public `.machine` views and facts — never reaching into DOM nodes, CSS, or internal component markup:

```text
rail chat_app (version: v1, host: "mothership/v1", mode: closed) {
  mount ChatColumn to chat.flow, composer.flow {
    title     <- chat.ui.title
    draftText <- composer.draft.text
    on draftChanged -> composer.draftUpdated
    on sent         -> composer.messageSent

    each messages <- chat.ui.messages (key: id) as MessageRow {
      body <- row.body
      on copied      -> chat.messageCopied(row.id)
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
```

From that single validated `topology.v1.json`, external adapters (like `dotwork rail-mounts`) emit **Direct-DOM** (zero React), **React** (`useSyncExternalStore`), and **SwiftUI** (`@Bindable`) with full type and payload parity.

### 3. Scaling Large Apps (1 Root Policy + N Feature Mounts) & PR Review Cards

Large apps split UI wiring into mount-only feature files (`features/*.rail`) while keeping all security authority (`cap`, `organ`, `layers`, `routes`, `always`, Airlock `trust.toml`) locked inside **one root policy file** (`app.rail`):

```bash
# Check N mount-only feature files against 1 sealed root policy
# (rejects any `cap`/`organ`/`layers`/`routes`/`always` inside feature files,
#  while still inheriting root `taint` and `classify secret` rules!)
rail check --policy app.rail features/*.rail --ui ui.manifest.v1.json --machine manifests/*.json

# Emit per-feature `<name>.topology.v1.json` WITHOUT touching Airlock `trust.toml`
rail build --policy app.rail features/*.rail --ui ui.manifest.v1.json --machine manifests/*.json --out gen/

# Render a Markdown-ready PR Review Card (exits 1 if any authority widened or law regressed)
rail diff app.rail --git-base origin/main --summary
```

### 4. Shrinking Debt Ratchet (`rail.baseline.json`)

```bash
# Onboard an existing repo without rewriting it on day 1
rail baseline init app.rail --workspace . --out rail.baseline.json

# CI fails on any new violation OR any fixed violation not yet removed from baseline
rail check app.rail --workspace . --baseline rail.baseline.json

# Shrink the baseline after fixing debt (can only delete resolved entries)
rail baseline prune app.rail --workspace . --baseline rail.baseline.json
```

---

## What Air Rail Is — and Is Not

| Air Rail **IS** | Air Rail **IS NOT** |
| :--- | :--- |
| A **strictly non-Turing-complete** declarative contract & boundary schematic (no expressions, loops, variables, or functions) | A general-purpose programming language or scripting DSL |
| A **manifest-driven verifier** checking module layers, organ deps, capabilities, taint, exhaustive `match`/`each`, and signal ↔ fact payload types | A UI framework, CSS/layout engine, or DOM/React/SwiftUI code generator (those live in Paperclip/Dotwork) |
| A **semantic diff ratchet & canonical emitter** producing `topology.v1.json` and fail-closed Airlock `trust.toml` | A statechart runtime or durable workflow executor like Temporal/Restate (state & async execution live in Tinkertank) |
| A **compile-time architectural & policy guardrail** that refuses incomplete evidence in closed mode | A runtime OS sandbox or credential proxy (kernel/network enforcement lives in Airlock) |

---

## How It Fits in the Four-Pillar Stack

| Pillar | Question It Owns | Never Implies |
| :--- | :--- | :--- |
| **[Paperclip / Dotwork](../dotwork)** (`.pc`) | What can the user see and interact with? | Application state or business logic |
| **[Tinkertank](../tinkertank)** (`.machine`) | What transitions, timers, effects, and views are legal? | Visual layout or runtime OS security |
| **Air Rail** (`.rail`) | Which components may talk, bind, and exercise authority? | Runtime enforcement outside the process |
| **[Airlock](../airlock)** (`trust.toml`) | What authority can this running process actually exercise? | That every permitted action is semantically right |

---

## CLI Reference

| Command | Purpose | Exit Codes |
| :--- | :--- | :--- |
| `rail view <app.rail>` | Render deterministic ASCII schematic of layers, organs, caps, routes, and mounts | `0` ok |
| `rail check [--policy <root.rail>] <file.rail...>` | Verify manifests, organs, caps, taint, laws, mount fragments, and optional `--baseline` | `0` PASS · `1` FAIL · `3` INCOMPLETE |
| `rail diff <head.rail> --git-base <ref> [--summary]` | Fail-closed semantic authority & guardrail widening ratchet + Markdown PR review card | `0` clean · `1` widened/regressed |
| `rail build [--policy <root.rail>] <file.rail...> --out <dir>` | Check first, then emit `topology.v1.json` + Airlock `trust.toml` (or per-fragment `*.topology.v1.json` in `--policy` mode without touching `trust.toml`) | `0` emitted · `1` FAIL · `3` INCOMPLETE |
| `rail baseline init \| prune <app.rail>` | Initialize or monotonically shrink `rail.baseline.json` | `0` ok · `1` error |

Key flags: `--policy <root.rail>`, `--ui <ui.manifest.v1.json>` (repeatable), `--machine <machine.manifest.v1.json>` (repeatable), `--host-schema <host.schema.json>`, `--workspace <dir>` (repeatable, native Cargo + pnpm/npm), `--evidence <workspace.evidence.v1.json>` (repeatable), `--baseline <rail.baseline.json>`, `--summary`.

---

## Quick Start & Verification

```bash
# Run unit tests + zero-warning clippy + build CLI
RUSTC_WRAPPER='' cargo test --workspace
RUSTC_WRAPPER='' cargo clippy --workspace --all-targets -- -D warnings
RUSTC_WRAPPER='' cargo build --bin rail

# Run the full 16-test cross-tool conformance & negative-fixture suite
# (Paperclip + Tinkertank + Air Rail + Airlock, including live DOM, strict TS, SwiftUI, --policy, and review cards)
node tests/conformance.mjs
```
