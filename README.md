# Air Rail (`.rail`)

> **Let AI vibe-code multi-day, real-world autonomous systems in 30 seconds—and trust them with a FaceID tap—because a deterministic compiler proves the blast radius into a 6-line Trust Contract, humans steer from a 1-tap mobile curtain, and every human edit compiles the track closer to autopilot.**

## How Air Rail Fits the Fourth Places Skeletal Stack

- **Paperclip (`.pc`)** — Deterministic visual skeleton *(how pixels & UI look)*
- **DW Shotgun (`.machine`)** — Deterministic app skeleton *(interactive state & 3s parallel slices)*
- **Air Rail (`.rail`)** — Deterministic reality skeleton *(OS walls, durable multi-day sagas, spend caps, taint flow, and non-forgeable human curtains)*

## Four Primitives, Six Targets, Four Modes

One 25-line `.rail` file—built from just **four primitives** (`seal`, `station`, `switch`, `track`) and **proof-carrying types** (`Signed<T, Actor>`, `Fresh<T>`, `Tainted<T>`, `Secret<K>`)—compiles into:
- **Targets:** `rust` (`fourthplaces/shared/{durable, attest, budget, collab-guard, keyframe}`), `ts`, `swift`, `paperclip` (`.pc` Curtain micro-UI & Train-Track map), `mcp` / GBNF, and OS walls (`Seatbelt` / `Landlock` / VM / proxy / `rail test-walls`).
- **Modes (zero mocks, zero rewrites):** `rail run` (live production), `rail shadow` (silent write-stripped parallel scoring), `rail sim` (1,000 adversarial virtual-clock worlds in ~1.5s), and `rail dev` (local Mission Control + 1-tap Mobile Curtain + Fork-the-Universe replay).

## Documents

- [docs/airail-homework.md](docs/airail-homework.md) — Problem, non-goals, required user affordances, end-to-end flows, 12 adversarial stress scenarios, and non-negotiable invariants.
- [docs/airail-architecture.md](docs/airail-architecture.md) — The v2 11/10 design: 4-primitive proof-carrying calculus, Contract-Locked Evolution (`rail.contract.lock`), Taste Harvesting, Earned Autonomy, and polyglot compilation onto `fourthplaces/shared`.
- [docs/airail-use-cases-and-kernel.md](docs/airail-use-cases-and-kernel.md) — Outer horizons (Russian-doll delegation, cross-org contracts, Morning Curtain), 30-item use-case catalog, and the irreducible 3-atom Occam kernel.
- [docs/airail-adversarial-audit.md](docs/airail-adversarial-audit.md) — Brutal red-team security & design audit of the v0.1 `.rail` DSL and compiler (5 P0 soundness holes, 4 P1 contract/sim gaps, and exact v0.2 fix checklist).
