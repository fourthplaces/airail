# Air Rail (`.rail`)

**The smallest possible architecture, contract, and security schematic for modern & AI-authored software — verified in milliseconds, zero external dependencies, strictly non-Turing-complete.**

> Writing leaf functions is easy. What breaks real applications — especially at AI coding speed — is everything **between** the pieces: undeclared imports creeping across layers, a silent capability widening that slips past code review, a UI button wired to a renamed machine event, a generated mount drifting from its source, or untrusted text flowing into a raw HTML sink.
>
> Air Rail puts your entire **topology, authority budget, storage policy, taint rules, and UI ↔ state provenance** in one tiny, expression-free `.rail` schematic — so humans and CI audit **40 lines instead of 40,000**.

---

## Why Air Rail

- **One tiny schematic, zero boilerplate:** Declare module layers, organ dependency walls (across Rust + TypeScript), runtime capabilities, tenant-scoped SQLite tables, taint/secret classifications, durable routes, and multi-context UI mounts in one readable file.
- **Tri-state fail-closed verification (`PASS` / `FAIL` / `INCOMPLETE`):** Closed mode *never* fakes a green check when a manifest, workspace scan, or binding evidence file is missing — missing evidence exits `3` (`INCOMPLETE`) and blocks release.
- **Coherent, tamper-evident build generations (`build.manifest.v1.json`):** `rail build` compiles your `.rail` spec into canonical `topology.v1.json`, fail-closed [Airlock](../airlock) `trust.toml`, tenant-scoped `store_policy.json` (for Airlock's `StoreBroker`), and a SHA-256 `build.manifest.v1.json` sealing the entire generation together.
- **End-to-end `.pcm` mount & generated-output provenance:** Enforce `--require-binding-evidence`, `--expected-pcm` (including root `mount` vs. fragment-only `submount` separation), and `--require-output-provenance` so generated Direct-DOM / React / SwiftUI mounts can never drift silently from checked policy or leak tainted/secret fields.
- **Fail-closed security ratchet (`rail diff --git-base`):** Adding a capability, raising a spend rate (`$0.25/day` → `$0.25/hour`), widening an HTTP domain list, weakening `mode: read` to `mode: rw`, dropping a `commands` constraint, or loosening an `always` law fails CI immediately with a Markdown PR review card.
- **Zero-rewrite legacy adoption (`rail.baseline.json`):** Drop Air Rail onto an existing Rust, TypeScript, or polyglot repo. Existing debt lives in a sidecar `rail.baseline.json` that can **only shrink** — new violations fail, and fixed violations fail until pruned.
- **100% platform-agnostic & zero external crates:** `airail-core` has **zero external dependencies** and **zero React/SwiftUI/DOM/Paperclip codegen**. Prebuilt `rail` binaries ship via GitHub Releases (`v0.2.0`+, macOS arm64 & Linux x64/arm64 with `SHA256SUMS.txt`).

---

## Examples

### 1. Polyglot Rust + TypeScript Architecture, Capability & Storage Schematic (Zero UI Required)

Enforce acyclic layers, phantom-organ checks, layer-purity laws (`no_reach`), runtime capabilities, tenant-scoped CAS storage, and taint rules across Cargo + pnpm/npm workspaces:

```text
rail mothership_core (version: v1, host: "mothership/v1", mode: closed) {
  layers [base, core, data, service, app]

  cap {
    fs_workspace workspace (mode: read, paths: ["./docs"])
    shell_watch  watcher   (cost: 0, commands: ["git status"])
    llm          planner   (max: $0.50/day, tools: none)
    http         webhook   (allow: ["api.example.com"], irreversible: true)
    store        sqlite    (table: runs, scope: owner(user_id), cas: rev)
    taint        untrusted: [planner.rawText]
    classify     pii:       [users.email]
  }

  organ     mothership_kit    (layer: base,    allow: [])
  organ     mothership_core   (layer: core,    allow: [mothership_kit])
  organ     mothership_store  (layer: data,    allow: [mothership_core], reaches: [database])
  organ     mothership_server (layer: service, allow: [mothership_core, mothership_store], reaches: [database, network, model])
  app organ desktop           (layer: app,     allow: [mothership_core, mothership_kit], reaches: [network])

  routes (mode: durable) {
    on mothership_core.run_completed -> mothership_server (dedupe: run_id) taint block
  }

  always "core layer performs zero direct I/O" {
    no_reach(core, database) and no_reach(core, network) and no_reach(core, model)
  }

  always "spend never exceeds daily cap" { max_spend <= $0.50/day }
}
```

Scan Cargo, pnpm/npm, or polyglot workspaces natively and emit a coherent policy bundle (`trust.toml` + `store_policy.json` + `topology.v1.json` + `build.manifest.v1.json`):

```bash
# Verify layers, organ imports, phantom organs, host-schema dep_reaches, and laws
rail check mothership_core.rail \
  --host-schema examples/hosts/mothership.schema.json \
  --workspace .

# Emit canonical Airlock trust.toml, store_policy.json, topology.v1.json & build.manifest.v1.json
rail build mothership_core.rail \
  --host-schema examples/hosts/mothership.schema.json \
  --workspace . \
  --out ./policy
```

### 2. Multi-Context UI ↔ State Wiring (Named Args, Exhaustive Matching & Multi-Target Output)

Air Rail binds **only** public component ports (`prop`, `variant`, `slot`, `signal`) to public `.machine` views and facts — with compile-time enum validation on named & literal `FactCall` arguments and zero access to internal DOM/CSS:

```text
rail chat_app (version: v1, host: "mothership/v1", mode: closed) {
  mount ChatColumn to chat.flow, composer.flow, overlay.modal {
    title     <- chat.ui.title
    draftText <- composer.draft.text
    on draftChanged        -> composer.draftUpdated
    on sent                -> composer.messageSent
    on notificationsOpened -> overlay.toggled(kind: "notifications")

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

From the verified `topology.v1.json`, external adapters (such as Dotwork's mount emitter) generate **Direct-DOM** (zero React), **React** (`useSyncExternalStore`), and **SwiftUI** (`@Bindable`) with identical type and payload parity.

### 3. Closed-Mode `.pcm` Binding Evidence & Generated-Output Provenance

When UI mounts live in dedicated `.pcm` (Paperclip Mount) files — including multi-file `submount` fragments — Air Rail verifies the complete chain from `.rail` policy → `.pcm` sources → generated `.mount.dom.ts` / `.mount.tsx` artifacts:

```bash
# Enforce per-document & per-instance binding.evidence.v1, exact .pcm file coverage
# (verifying root mount vs. fragment-only submount separation), and SHA-256 output provenance
rail check zen.rail \
  --ui manifests/ui.manifest.v1.json \
  --machine manifests/zenShell.manifest.json \
  --machine manifests/airlock.manifest.json \
  --binding mounts/zen.binding.evidence.v1.json \
  --require-binding-evidence \
  --expected-pcm mounts/zen.pcm \
  --expected-pcm mounts/zen/ \
  --require-output-provenance \
  --provenance-root .
```

### 4. Scaling Large Apps (1 Sealed Root Policy + N Feature Fragments) & PR Review Cards

Keep all security authority (`cap`, `organ`, `layers`, `routes`, `always`, Airlock `trust.toml`) locked inside **one root policy file** (`app.rail`) while teams author mount-only feature fragments (`features/*.rail`):

```bash
# Check N mount-only feature files against 1 sealed root policy
# (rejects any cap/organ/layers/routes/always in feature files while inheriting root taint & secret rules)
rail check --policy app.rail features/*.rail \
  --ui ui.manifest.v1.json \
  --machine manifests/*.json

# Emit per-feature <name>.topology.v1.json WITHOUT touching Airlock trust.toml
rail build --policy app.rail features/*.rail \
  --ui ui.manifest.v1.json \
  --machine manifests/*.json \
  --out gen/

# Render a Markdown-ready PR Review Card (exits 1 if any authority widened or law regressed)
rail diff app.rail --git-base origin/main --summary
```

### 5. Monotonically Shrinking Legacy Debt (`rail.baseline.json`)

Adopt Air Rail on day 1 without rewriting existing violations — then enforce in CI that debt can **only shrink**:

```bash
# Capture existing debt once
rail baseline init app.rail --workspace . --out rail.baseline.json

# CI fails on any new violation, any fixed violation not yet pruned, OR any baseline growth vs origin/main
rail check app.rail --workspace . \
  --baseline rail.baseline.json \
  --git-base-baseline origin/main:rail.baseline.json

# Shrink the baseline after fixing debt (can only delete resolved entries)
rail baseline prune app.rail --workspace . --baseline rail.baseline.json
```

---

## What Air Rail Is — and Is Not

| Air Rail **IS** | Air Rail **IS NOT** |
| :--- | :--- |
| A **strictly non-Turing-complete** declarative architecture, contract & policy schematic (no expressions, loops, variables, or functions) | A general-purpose programming language or scripting DSL |
| A **manifest- & provenance-driven verifier** checking layers, organ deps, capabilities, taint/secret flows, exhaustive `match`/`each`, `.pcm` coverage, and output SHA-256 provenance | A UI framework, CSS/layout engine, or DOM/React/SwiftUI code generator (those live in Paperclip / Dotwork) |
| A **semantic diff ratchet & canonical emitter** producing `topology.v1.json`, `store_policy.json`, fail-closed Airlock `trust.toml`, and `build.manifest.v1.json` | A statechart runtime or workflow executor (state, timing, and async effects live in [Tinkertank](../tinkertank)) |
| A **compile-time architectural & policy guardrail** that exits `3` (`INCOMPLETE`) instead of faking green checks in closed mode | A runtime OS sandbox, egress proxy, or credential vault (kernel & runtime enforcement live in [Airlock](../airlock)) |

---

## How It Fits in the Four-Pillar Stack

| Pillar | Question It Owns | Never Implies |
| :--- | :--- | :--- |
| **[Paperclip / Dotwork](../dotwork)** (`.pc` / `.pcm`) | What can the user see and interact with? | Application state or business logic |
| **[Tinkertank](../tinkertank)** (`.machine`) | What transitions, timers, effects, guards, and views are legal? | Visual layout or runtime OS security |
| **Air Rail** (`.rail`) | Which modules and components may talk, bind, store data, and exercise authority? | Runtime enforcement outside the process |
| **[Airlock](../airlock)** (`trust.toml` + `store_policy.json`) | What authority can this running process actually exercise at OS, network, and DB boundaries? | That every permitted action is semantically right |

---

## CLI Reference

| Command | Purpose | Exit Codes |
| :--- | :--- | :--- |
| `rail view <app.rail>` | Render deterministic ASCII schematic of layers, organs, caps, routes, and mounts | `0` ok |
| `rail plan <app.rail> --out <topology.v1.json>` | Emit canonical topology IR plan for external scaffolding adapters | `0` ok |
| `rail check [--policy <root.rail>] <file.rail...>` | Verify manifests, organs, caps, taint/secrets, laws, `.pcm` provenance, outputs, and optional `--baseline` | `0` PASS · `1` FAIL · `3` INCOMPLETE |
| `rail diff <head.rail> --git-base <ref> [--summary]` | Fail-closed semantic authority & guardrail widening ratchet + Markdown PR review card | `0` clean · `1` widened/regressed |
| `rail build [--policy <root.rail>] <file.rail...> --out <dir>` | Check first, then atomically emit `topology.v1.json`, `trust.toml`, optional `store_policy.json`, and `build.manifest.v1.json` | `0` emitted · `1` FAIL · `3` INCOMPLETE |
| `rail baseline init \| prune <app.rail>` | Initialize or monotonically shrink `rail.baseline.json` | `0` ok · `1` error |

Key flags: `--policy <root.rail>`, `--ui <ui.manifest.v1.json>` (repeatable), `--machine <machine.manifest.v1.json>` (repeatable), `--binding <binding.evidence.v1.json>` (repeatable), `--require-binding-evidence`, `--expected-pcm <file-or-dir>` (repeatable), `--require-output-provenance`, `--provenance-root <dir>`, `--host-schema <host.schema.json>`, `--workspace <dir>` (repeatable, native Cargo + pnpm/npm), `--evidence <workspace.evidence.v1.json>` (repeatable), `--baseline <rail.baseline.json>`, `--git-base-baseline <ref:path>`, `--summary`.

---

## Quick Start & Verification

Requires **Rust** (stable) — or download a prebuilt `rail` release tarball (with `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/fourthplaces/airail/releases).

```bash
# 1. Run all 29 Rust workspace tests + zero-warning clippy + build CLI
RUSTC_WRAPPER='' cargo test --workspace
RUSTC_WRAPPER='' cargo clippy --workspace --all-targets -- -D warnings
RUSTC_WRAPPER='' cargo build --release --bin rail

# 2. Run the cross-tool conformance & negative-fixture suite
# (Paperclip + Tinkertank + Air Rail + Airlock: live DOM, strict TS, SwiftUI, --policy, provenance, and review cards)
node tests/conformance.mjs
```
