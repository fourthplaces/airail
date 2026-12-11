# Air Rail — Outer Horizons, Full Use-Case Catalog & The 3-Atom Occam Kernel

> How far Air Rail can actually go—and how **every single wild use case** collapses cleanly onto **three tiny mathematical atoms** on top of `fourthplaces/shared`.

---

## 1. Have We Gone Far Enough? Three Even Bigger Horizons

### Horizon A — Russian-Doll Delegation (Monotonic Sub-Agent Attenuation)
Today, when an orchestrator agent spawns 10 sub-agents, every sub-agent inherits ambient permissions or relies on prompt promises (*"please only edit `sidebar.pc`"*).

In Air Rail, a `Seal` is an **attenuatable algebraic object**:
```rail
child_seal = my_seal.narrow(fs: rw "pc/slices/sidebar.pc", net: offline, budget: $0.10, ttl: 2m)
```
The compiler enforces **`child_seal <= parent_seal`** (monotonic attenuation). An AI can dynamically mint 12 ephemeral, hyper-narrow child rails for parallel `flash_lite` workers—and it is **mathematically impossible** for any agent to grant a child more authority, spend, or visibility than it holds itself.

### Horizon B — Cross-Org "Smart Contracts for Real-World AI" (Zero Blockchain)
Because `Signed<T, Actor>` is a cryptographic `attest::Attestation` and `rail.contract.lock` is a content-addressed contract digest, **one `.rail` track can cross company and trust boundaries**:
- Omono drafts → Tim signs behind the curtain → an external client opens a signed Guest Curtain link, sees the exact Trust Contract proving what data was used, picks Option B, and signs with Passkey → triggers delivery and billing settlement.
- No blockchain, no Zapier glue—just Passkeys, `attest`, `durable`, and a shared `.rail` contract.

### Horizon C — Attention-Budgeted "Morning Curtain" & Optimistic Reversible Reality
Instead of spamming humans with 40 approval popups a day:
1. **Attention Budget:** A human `seal` declares `max_interrupts: 3/day`. Only urgent gates break through to SMS/Watch; everything else auto-bundles into **one 90-second Morning Curtain deck** (swipe Ship, drag to tweak, voice-note Revise, or pull the Brake).
2. **Reversible-First Execution:** Whenever an action is locally reversible (CoW filesystem/disk snapshots, staging previews, draft PRs, uncaptured payment holds), the AI runs ahead optimistically so the human reviews the **actual finished visual artifact**, snapping it live in 10ms on Ship or vanishing it cleanly on Reject.

---

## 2. The Complete Laundry List of Use Cases

### A. Creative, Design & Editorial (Omono, Dotwork, Agencies)
1. **Designer "Man Behind the Curtain" (Omono × Tim):** AI drafts 3 broadsheets → SMS/Dashboard ping → Tim drags layout/copy behind the curtain hours later → ships his exact attested version; overnight news drift auto-merges preserving Tim's locks.
2. **Optimistic-Veto Daily Editions:** Morning community rollups auto-publish at 9:00 AM unless an editor pulls the brake from their phone/Watch within a 2-hour window.
3. **Multi-Week Agency Client Relays:** AI research → Legal redline quorum (Day 2) → Shotgun visual decks honoring legal locks (Day 3) → Designer Curtain (Day 4) → External Client Passkey sign-off (Day 7) → Publish & invoice settle (Day 8).
4. **Shadow-Model Creative Bake-Offs (`rail shadow`):** Run a cheaper/newer model silently on 100% of live traffic, scored automatically against Tim's real shipped edits with zero write capability.
5. **Brand-Safe Campaign & Print Pipelines:** Enforce strict token/contrast/legal `check {}` invariants + 2-of-2 brand sign-off before sending paid ads or print files to vendors, with `undo` takedown hooks.
6. **Camera / Media Card Ingest Railway:** Mount SD card → SHA-256 copy to RAID + backup SSD → AI proxy transcode & rough cut → Passkey gate before formatting the card.

### B. Software Engineering & Autonomous Swarms (Mothership, Coding Agents)
7. **Single-Source Private-Life OS Fences:** One `.rail` file compiles macOS Seatbelt + Linux VM + egress proxy + Claude/Agy/Codex flags + UI Trust Card + live `rail test-walls` canary proofs.
8. **Multi-Day Remote `git push` & Deploy Approvals:** Agent finishes tests Friday evening → hibernates across laptop sleep/reboot → owner taps Approve on phone Monday morning → drift check → secretless SSH push.
9. **Russian-Doll Parallel Agent Swarms:** Architect dynamically mints strictly narrowed `$0.10` single-slice rails for 12 parallel `flash_lite` Shotgun workers.
10. **Untrusted PR / Issue Triage:** External PRs enter as `Tainted<Text, untrusted>`, run inside a zero-network VM, and cannot touch `.env`, Keychain, or outbound sinks.
11. **Dependency & CVE Auto-Patching With Staging Burn-In:** AI patches → CI passes → 24h staging soak → Optimistic Veto → merge, with automatic `undo` revert if error telemetry spikes.
12. **Coordinated Multi-Target Releases (Web + iOS + Android):** Saga ensures if App Store / Play Store / Web step 3 fails, steps 2 and 1 cleanly roll back draft releases and tags.
13. **"Trust Contract in Git" PR Security Reviews:** Security reviewers ignore internal prompt/code tweaks when `rail.contract.lock` is unchanged, and get an automatic red diff the moment a PR widens blast radius.

### C. Personal OS, Files, Disks & Private Life
14. **Untrusted Downloads & Receipts Organizer:** Zero-network PDF extractor → APFS CoW snapshot → organize receipts into `~/Documents` → declassified summary totals emailed to CPA (prompt injections inside PDFs mechanically trapped).
15. **Safe Disk & NAS Archive Maintenance:** SMART health check → CoW snapshot → archive cold files → checksum verify → Passkey gate before deleting source (`format` / `erase` unrepresentable).
16. **Local-Only Private Life Assistant:** `private` folders (`~/Documents`, taxes, medical, journals) compile ONLY against `model("local_ollama")`—cloud LLM exfiltration is a compile error.
17. **Sealed Clipboard & Screen Firewall:** Agents are mechanically blind to personal clipboard, Safari, Mail, and KeePassXC unless the user triggers a single-use `declassify` handoff.
18. **90-Second "Morning Curtain" Chief-of-Staff:** Bundles overnight draft emails, calendar reshuffles, and file cleanups into one calm morning swipe/voice deck.

### D. Money, Commerce & Operations
19. **Budget-Capped Treasury & Vendor Payouts:** Auto-settles recurring bills ≤ \$100; > \$100 pauses for Passkey + Watch tap with line-item proof; `undo` voids uncaptured holds.
20. **Graduated Support Refunds & Credits:** Refunds < \$25 graduate to autopilot after 98% agreement; > \$25 parks for lead review with full customer context.
21. **Multi-Vendor Booking Sagas:** Reserve flight + hotel + car; if any leg fails or human rejects hours later, Saga `undo` cancels prior reservations deterministically.
22. **Cloud Infra Cost-Guardrails:** AI proposes scaling/migrations inside a hard monthly dollar ceiling; anything crossing cost or deletion thresholds triggers an Optimistic Veto or Quorum gate.

### E. Civic, Journalism & Trust Networks (Omono, Root Signal)
23. **Local Organizer Claim Verification:** AI drafts civic listing → sends magic SMS/email verification link to local organizer → wakes days later on confirm → publishes verified badge.
24. **Breaking-News Quorum Publishing:** High-severity local alerts require 2-of-3 human editor sign-off before hitting the public front page.
25. **Live Citation & Retraction Propagation:** `Fresh<Source>` tracks upstream provenance; if a cited post is retracted or edited, downstream rollups automatically flag stale and enter a review switch.

### F. Physical World, Hardware & Robotics
26. **Smart Home / Solar / HVAC / Irrigation Railways:** AI optimizes schedules strictly inside hard physical safety seals (min/max temps, max gallon caps); unusual overrides wait for Watch veto.
27. **3D Printer / CNC / Lab / Drone Mission Gates:** AI generates toolpath/mission → simulator verifies collision & geofence bounds → physical Passkey tap required before energizing motors.
28. **Physical Access / Delivery / Guest Pass Flows:** Time-bounded, auto-revoking temporary codes with human Passkey confirmation and complete audit trail.

### G. Science, Legal & Regulated Workflows
29. **HIPAA / Attorney-Client Taint Isolation:** `private + regulated` labels mechanically forbid regulated records from ever crossing into non-BAA cloud endpoints.
30. **Deterministic Research & Experiment Pipelines:** Content-addressed `attest` lineage + `rail sim` + Fork-the-Universe replay let teams reproduce or swap a model at Step 3 of a 10-step study with zero drift.

---

## 3. Occam’s Razor: The Irreducible 3-Atom Kernel

Here is the punchline: **all 30 use cases above do NOT require 30 features.** Under Occam's razor, the entire Air Rail compiler and runtime collapses to **just three tiny mathematical atoms** (~1,500 lines of pure Rust in `airail-core` wired to `fourthplaces/shared`):

```mermaid
flowchart TB
    A1["ATOM 1 · Value<T>\n(payload, provenance: Set<AttestorId>, basis: Digest, taint: Conf × Integ)\n\nUnifies Draft, Signed, Fresh, Tainted, and Secret into ONE struct"]
    A2["ATOM 2 · Seal (Partial Order <=)\n(resources, ops, ceilings, taint_bounds)\n\nOne `<=` operator gives you OS fences, Russian-doll delegation,\nrail.contract.lock escalation diffs, AND write-stripped rail shadow!"]
    A3["ATOM 3 · Node (Step | Park)\nStep(fn, check, undo)  |  Park(actors, surface, notify, on_stale, default_after, graduate)\n\nExecuted on shared/rust/{durable, attest, budget, collab-guard, keyframe, clock}"]

    A1 --> CORE["airail-core\n(Zero-I/O Pure Rust)"]
    A2 --> CORE
    A3 --> CORE
```

### Proof That Every Wild Feature Falls Out of Those 3 Atoms for Free

| Wild Capability | Exact Expression in the 3-Atom Kernel |
|---|---|
| **Tim's Editable Curtain** | `Park(actors: [tim], surface: editable_pc)` returning `Value` with `tim` added to `provenance` |
| **Unbypassable Publish Gate** | `Step` requiring `tim ∈ input.provenance` (pure typecheck on Atom 1!) |
| **2-of-3 Legal / News Quorum** | `Park(actors: quorum(2, [a, b, c]))` |
| **Optimistic Veto Gate** | `Park(default_after: 30m => pass)` |
| **Morning Curtain Batching** | `Park(notify: batch("08:30"))` |
| **Overnight Data-Drift Catch** | `attest::into_current(input.basis)` on `Park` wake (Atom 1!) |
| **Multi-Day Zero-Cost Sleep & Undo** | `durable` lease release on `Park` + reverse `Step.undo` walk on reject/timeout (Atom 3!) |
| **Prompt Injection & Private-Data Block** | Taint check `(conf, integ)` at every `Step` edge (Atom 1!) |
| **OS Sandbox + Proxy + `test-walls`** | Lowering Atom 2 (`Seal`) to Seatbelt/Landlock/VM + probe each forbidden edge |
| **Russian-Doll Sub-Agent Delegation** | `child_seal <= parent_seal` (Atom 2!) |
| **`rail.contract.lock` (FaceID Ratchet)** | `new_contract_seal <= signed_lock_seal` (the exact same `<=` operator on Atom 2!) |
| **Silent Live Shadow Tracks (`rail shadow`)** | Execute `Track` with `seal.strip_writes()` (Atom 2!) |
| **1,000-World Chaos Simulator (`rail sim`)** | Run `Track` on `durable::memory_store` + `clock::FakeClock` (Atom 3!) |
| **Fork-the-Universe Time Travel** | Clone `durable` journal `0..k`, swap `Step[k]`, resume `k..n` (Atom 3!) |
| **Taste Harvesting & Earned Autonomy** | Diff `(pre_park_value, post_park_value)` from `attest` ledger → promote `Step.check` / `Park.graduate` |

**Nothing is bolted on.** Every "wild" capability is just a different configuration of the **exact same 3 atoms**.
