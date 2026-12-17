# Air Rail (`.rail`) v0.2

**Zero-dependency, strictly non-Turing-complete declarative boundary verifier, schematic viewer, semantic diff ratchet, shrinking baseline engine, and canonical policy/topology emitter.**

## The Four-Tool Suite
- **Paperclip (`.pc`)** — Front Panel (visuals, tokens, layout, Tailwind lens, HTML / Metal DOM / SwiftUI / Compose)
- **Tinkertank (`.machine`)** — Nervous System (hierarchical states, timers, async scopes, replay, chaos + mutation-kill `property` verification)
- **Air Rail (`.rail`)** — Tracks, Schematic & Guardrails (module walls, `organ` contracts, domain-fact `routes`, 1:1 `mount` bindings, capabilities/taint/classification, tri-state `PASS` / `FAIL` / `INCOMPLETE` checking, shrinking `rail.baseline.json` ratchet)
- **Airlock (`airlock`)** — Pressurized Outer Hull (OS kernel sandbox, blind `Secret<T>` proxy, SSRF guard, spend caps, Ed25519 human approvals, Lethal Trifecta guard, audit ledger)

`airail-core` has **zero external dependencies** and **zero knowledge of `.pc`, `.machine`, React, SwiftUI, or Compose syntax** — it consumes frozen manifests (`ui.manifest.v1`, `machine.manifest.v1`, `workspace.evidence.v1`, `host.schema.v1`) and emits canonical `topology.v1.json` + Airlock `trust.toml`.

## Quick Start

```bash
RUSTC_WRAPPER='' cargo test --workspace
RUSTC_WRAPPER='' cargo build --bin rail

# Tri-state check (exit 0=PASS, 1=FAIL, 3=INCOMPLETE)
./target/debug/rail view  examples/rootsignal.rail
./target/debug/rail check examples/rootsignal.rail \
  --host-schema examples/hosts/rootsignal.schema.json \
  --workspace ../rootsignal/modules

# Cross-tool conformance + Astra negative-fixture suite
node tests/conformance.mjs

# 1-Shot Architect -> Code -> Verify -> Loop Experiment
node experiment/sandwich.mjs
```
