# Project Charter — Air Rail

> Canonical Height-1 entry point. **One authoritative home per fact:** link to `contracts/README.md` and `examples/`.

## 1. Problem, Edge & Bounds (IS / IS NOT)
- **What this project IS:** A zero-dependency, non-Turing-complete `.rail` architecture, capability, storage-policy, taint, and UI ↔ state provenance compiler (`airail-core` + `rail` CLI) that verifies system walls in milliseconds and emits coherent, tamper-evident policy bundles (`topology.v1.json`, Airlock `trust.toml`, `store_policy.json`, `build.manifest.v1.json`).
- **The Edge (where we win):** Puts layers, organ import walls (Cargo + pnpm/npm), capability budgets, tenant storage rules, `.pcm` provenance, and `rail diff --git-base` security ratchets into one expression-free 40-line schematic with tri-state fail-closed exit `3` (`INCOMPLETE`) when evidence is missing.
- **What this project IS NOT:**
  - Not a Turing-complete scripting language or runtime execution engine.
  - Not a UI codegen framework (zero React, SwiftUI, DOM, or Paperclip codegen inside `airail-core`).
  - Not a heavy external-dependency tool (`airail-core` keeps zero third-party crate dependencies).
- **Lifecycle stance:** `shipped` *(v0.2.0 prebuilt release binaries + consumed by Mothership & Vivarium — preserve `.rail` grammar and `v1` JSON manifest schemas)*
- **Horizon goals (`HORIZON`):** Additional language workspace scanners beyond Cargo + pnpm/npm behind the same workspace-evidence contract.

## 2. Key Domain Nouns (Non-Obvious Words Only)
- **Tri-State Exit (`PASS` / `FAIL` / `INCOMPLETE = 3`):** Closed mode never fakes a green check when a manifest, workspace scan, or `.pcm` provenance file is missing.
- **`build.manifest.v1.json`:** SHA-256 generation manifest sealing `topology.v1.json`, `trust.toml`, and `store_policy.json` together so downstream consumers reject mixed-generation drift.
- **`rail.baseline.json`:** Shrinking-only legacy debt sidecar allowing zero-rewrite adoption on existing repos (new violations fail; fixed violations fail until pruned).

## 3. Organ Map
| Organ / Path | One-Sentence Job | Explicit "Is Not" |
|---|---|---|
| `crates/airail-core` | Zero-dependency `.rail` parser, validator, workspace/provenance checker, diff ratchet, and JSON/TOML policy emitter | Zero CLI I/O assumptions, zero third-party crates, zero UI framework codegen |
| `crates/airail-cli` | Thin `rail` CLI (`check`, `build`, `diff`) returning deterministic tri-state exit codes | Not a policy logic owner |

## 4. Project-Specific Lints & Mechanical Commands (`$0` First)
1. **Zero external crate dependencies in `airail-core`:** Keep `crates/airail-core/Cargo.toml` dependency-free.
2. **Closed-mode fail-closed:** Missing evidence must exit `3` (`INCOMPLETE`), never `0`.
```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## 5. Authoritative Pointers (Zero Duplication)
- **Living Use Cases:** `.fractal/USE-CASES.md`
- **Living Floor & Rulings:** `.fractal/FLOOR.md`
- **Executable Contracts:** `contracts/README.md`
- **Examples & Integration Tests:** `examples/`, `tests/`
