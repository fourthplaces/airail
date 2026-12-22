# Living Floor & Rulings — Air Rail

> Single authoritative home for settled truth in `fourthplaces/airail`. **Status is a command, not a sentence.**

## Current Baseline
- **Milestone:** `M0 — Fractal Grounding` · **Commit:** `779a0bf` (`2026-12-22`) · **Conservative Grade:** `UNVERIFIED` *(pending blind Fractal grade run)*
- **Verify command:** `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
- **Reconstruction status:** `UNVERIFIED`

## 1. Settled Rulings & Chesterton's Fences
| Date / SHA | Ruling or Fence | Why (What Breaks If Undone) | State |
|---|---|---|---|
| `v0.2.0` | **Zero external crate dependencies in `airail-core` and strictly non-Turing-complete `.rail` grammar** | Keeps compilation instant, auditable, and embeddable inside `vivarium` and CI binaries with zero dependency bloat. | `SETTLED` |
| `v0.2.0` | **Tri-state fail-closed exit `3` (`INCOMPLETE`) on missing evidence in closed mode** | Prevents silent false-green CI when manifests or bindings are omitted. | `SETTLED` |
| `091ffd5` | **Multi-file `.pcm` provenance + root `mount` vs. fragment-only `submount` separation + `build.manifest.v1.json`** | Stops generated UI mounts and policy bundles from silently drifting out of sync. | `SETTLED` |

## 2. Retired Terms (Banned in Live Docs)
- *(None retired yet.)*

## 3. Emergent Behaviors ("Not Bugs") & Locked Details
- **Not a bug:** Fixing a violation recorded in `rail.baseline.json` intentionally fails `rail check` until the stale baseline entry is pruned — guaranteeing debt only shrinks.

## 4. Data Model, Flows & Executable Contracts
- **Canonical state owners:** `airail-core` owns `.rail` AST, validation laws, baseline ratchet, diff engine, and canonical JSON/TOML emitters.
- **Executable contracts:** `contracts/README.md`

## 5. Known Cracks & Open P0/P1 Ledger
| ID | Severity | Location (`file:line`) | Honest Description of Crack / Tangle | State |
|---|---|---|---|---|
| *(None logged yet — run blind Fractal audit to populate.)* | — | — | — | — |

## 6. Milestone History
| Milestone | Commit | Conservative Grade | Key Movement |
|---|---|---|---|
| `M0 — Fractal Grounding` | `779a0bf` | `UNVERIFIED` | Wired `.fractal/` Floor, Use Cases, `contracts/README.md`, and `AGENTS.md`. |
