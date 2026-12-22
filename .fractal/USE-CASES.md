# Living Use Cases — Air Rail

> Neutral, implementation-free demand ledger for `fourthplaces/airail`.

## Use-Case Matrix

| ID | Lifecycle | Neutral Scenario (Situation → Need → Unacceptable Outcome) | Fit Today | Evidence / Contract |
|---|---|---|---|---|
| `UC-01` | `LIVE` | A polyglot Rust/TS repo defines layers and organ import walls → compiler catches forbidden imports, cycles, and phantom organs in milliseconds → undeclared dependencies silently cross layer walls | `NATURAL` | `cargo test --workspace` |
| `UC-02` | `LIVE` | A closed-mode CI check runs when a required manifest or `.pcm` evidence file is absent → check exits `3` (`INCOMPLETE`) and blocks release → silent green pass on missing evidence | `NATURAL` | Closed-mode tests in `tests/` |
| `UC-03` | `LIVE` | A PR widens capabilities, spend rates, HTTP domains, or relaxes an `always` law → `rail diff --git-base` fails CI with a clear PR review card → silent authority widening slips past review | `NATURAL` | `rail diff` tests |
| `UC-04` | `LIVE` | A host compiles `.rail` into downstream security and storage policies → `rail build` emits coherent `topology.v1.json`, `trust.toml`, `store_policy.json`, and SHA-256 `build.manifest.v1.json` → mixed or drifted policy artifacts | `NATURAL` | `779a0bf` + `rail build` tests |
| `UC-05` | `LIVE` | UI mounts use multi-file `.pcm` root mounts and `submount` fragments → provenance checker enforces exact file coverage, root vs. fragment separation, and SHA-256 output hashes → generated UI mounts drift from checked policy or leak tainted fields | `NATURAL` | `091ffd5` provenance tests |
| `UC-06` | `LIVE` | A legacy repo adopts walls incrementally without a rewrite → shrinking-only `rail.baseline.json` blocks new violations and forces pruning when debt is fixed → permanent baseline rot | `NATURAL` | Baseline tests in `tests/` |
| `UC-07` | `REFUSED` | Adding third-party crates to `airail-core`, Turing-complete expressions, or React/SwiftUI/DOM codegen → violating zero-dep platform-agnostic schematic SRP | `N/A` | `PROJECT.md §1` |
