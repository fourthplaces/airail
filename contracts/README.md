# Executable Contracts — Air Rail

> Visible, runnable determinism anchor outside `.fractal/`. Status is a runnable command, never a stale sentence.

## 1. External Boundaries & Wire / Storage Formats
| Contract | File | What It Locks | Verify Command |
|---|---|---|---|
| `.rail` parser, validator, laws & emitters | `crates/airail-core` | Canonical `topology.v1.json`, `trust.toml`, `store_policy.json`, `build.manifest.v1.json`, tri-state exit codes | `cargo test -p airail-core` |
| `rail` CLI & integration suites | `crates/airail-cli`, `tests/` | `rail check`, `rail build`, `rail diff --git-base`, `.pcm` provenance & baseline ratchet | `cargo test --workspace` |

## 2. Golden Test Vectors & Boundary Examples
| Suite | File | Scope | Verify Command |
|---|---|---|---|
| Workspace & CLI contract suite | `tests/`, `examples/` | Polyglot Cargo/TS scans, multi-file `.pcm` provenance, security ratchet | `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings` |

## 3. Visual References, Simulators & Eval Bars
- **Visual references:** `N/A` (headless compiler)
- **Fault / chaos simulator:** `N/A`
- **Model / taste eval set:** `N/A`
