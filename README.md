# Air Rail (`airail`)

**The unbypassable outer fortress for AI apps and agents: kernel sandboxing, blind secret injection, hard spend caps, human-in-the-loop approvals, and a tamper-proof AI audit log — with zero custom DSL.**

---

## The Problem

AI agents — both the ones **running** your software and the ones **vibe-coding** it — create two incompatible risks on your computer and servers:

1. **You can't trust runtime AI with your private life or production keys.**
   A single coding agent (`claude`, `codex`, `agy`), open-web researcher, or prompt-injected webpage/email/PDF running inside your normal OS user boundary can silently read `~/.ssh`, `~/Documents`, browser cookies, Keychains, or the clipboard, burn \$400 in an infinite LLM loop, SSRF internal services, or publish/push/send irreversible output without a human ever seeing it.
2. **You can't trust vibe-coded security checks that live *inside* the app.**
   Compile-time linters catch accidental shortcuts in your own source code, but they give **0% protection** against runtime shell commands, prompt injection, compromised `npm`/`cargo`/`build.rs` dependencies, or vibe-coded micro-apps. If the running process still holds your API keys, open internet, and `$HOME` access, one slip walks right past every linter.

**The choice today is broken:** either hand over the keys and pray, or manually audit 100,000 lines of fast-moving AI code and lose all speed.

---

## Why Air Rail (The Selling Point)

Air Rail flips the trust model inside out. Instead of embedding guardrails *inside* the AI app you're vibe-coding, **`airail` is a tiny, frozen outer guardian process** that wraps the app from the outside:

- **Move at vibe-code speed, audit 30 lines instead of 100,000:** Your entire blast radius (spend caps, allowed domains, forbidden paths, human sign-offs, and protected CI walls) lives in one human-readable, Ed25519-signed `trust.toml` enforced *outside* the app.
- **"All AI calls go through `airail`" becomes a law of physics, not a coding convention:** The wrapped app and its agents **never possess your raw API or publish keys** and have **no raw outbound internet**. Every LLM call and external request must pass through `airail`'s local proxy — which injects keys blindly on the wire, enforces domain allowlists + DNS-pinning SSRF checks, caps micro-USD spend, and blocks cloud models in `local_only` rooms.
- **Unbypassable human-in-the-loop:** Irreversible actions (publishing a broadsheet, pushing code, sending messages, spending money) pause until authorized humans cryptographically sign the **exact canonical payload hash** (preventing bait-and-switch). Permanent random audits (`stratified_audit_pct`) catch silent drift before users notice.
- **Tamper-proof "Black-Box Flight Recorder" for free:** Every process spawn, LLM call, source fetch, dollar spent, secret injection, and blocked SSRF/domain attempt is automatically recorded in a **hash-chained JSONL audit ledger** outside the sandboxed process — giving you instant cost attribution, debugging, and verifiable provenance receipts.
- **Zero-config ambient UX for end users:** Embedded directly as a Rust library (`AirailHost` in `airail-fence`) inside trusted outer hosts like `mothership-host`, `AirailHost::open_ambient()` auto-generates an operator key and seals private life on first launch in ~50ms — regular users never touch a terminal, a TOML file, or extra sidecar binaries, and unlisted-domain prompts appear right inside Mothership's own UI.

---

## How It Works (The Outer Fortress Architecture)

```text
┌─────────────────────────────────────────────────────────────────────────┐
│  OUTER FORTRESS: `airail run` (Tiny, Frozen, Human-Audited Rust Binary) │
│                                                                         │
│  The ONLY process holding:                                              │
│   1. Ed25519-verified `trust.toml` / `trust.lock` (fail-closed ratchet) │
│   2. Per-session Egress + Blind-Key LLM Proxy (DNS-pinning SSRF guard,  │
│      domain allowlist, `Secret<T>` wire injection, response scrubbing,  │
│      micro-USD budget ceiling, `local_only` cloud block)                │
│   3. OS Kernel Fence (`sandbox-exec` Seatbelt on macOS / `bwrap` Linux) │
│   4. Tamper-Evident Hash-Chained JSONL AI Audit Ledger                  │
│   5. Authenticated Ed25519 Human Approval Medium (`airail-sidecar`)     │
└───────────────────────────────────▲─────────────────────────────────────┘
                                    │  Session Proxy Port ONLY
                                    │  (Zero raw net · Zero raw keys · Zero $HOME secrets)
┌───────────────────────────────────┴─────────────────────────────────────┐
│  INNER VIBE-CODE ZONE (Zero Trust Required — Move at 100 mph)           │
│                                                                         │
│  • `mothershipd` + all coding agents (`claude`, `codex`, `agy`)         │
│  • `omono-server`, Root Signal crawlers, disposable micro-apps          │
│  • Untrusted MCP servers, `npm`/`cargo` builds, generated broadsheets   │
│                                                                         │
│  + Mechanical lints (`clippy.toml` + `protected_files`) for 2-second    │
│    editor/CI feedback while vibe-coding.                                │
└─────────────────────────────────────────────────────────────────────────┘
```

### Key Guarantees Enforced Mechanically
1. **Asymmetric Ed25519 `trust.lock` Ratchet (`airail-gate`):**
   - Tightening `trust.toml` (lower budget, fewer domains, higher quorum, stricter `local_only`, more `protected_files`) auto-passes CI.
   - **Any widening** — or editing any file sealed in `protected_files` (like `clippy.toml` or `check-walls.mjs`) — blocks CI and fails closed at startup until re-signed with the operator's `0600` Ed25519 private key stored outside all repos (`~/.config/airail/operator.key`, kernel-sealed from every sandbox).
2. **Static Lethal Trifecta & Local-Only Proofs (`airail-gate`):**
   - `TrustManifest::from_toml` statically rejects combining `untrusted_inbound = true` + `private_data = true` + unmediated outbound egress in a single cage.
   - `local_only = true` mechanically forbids all external domains and cloud LLM proxy routes.
   - `TrustManifest::narrow(&child)` enforces Russian-doll attenuation (`child <= parent`) so spawned sub-agents can never widen permissions.
3. **Zero-Leak `Secret<T>` + Blind Wire Injection (`airail-gate` + `airail-fence`):**
   - Raw API/OAuth/publish keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `OMONO_API_KEY`, `GITHUB_TOKEN`, etc.) are **stripped** from the child's environment.
   - The child receives dummy handles (`ANTHROPIC_API_KEY=airail-blind-handle:anthropic`, `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/__airail/anthropic`). `airail` validates the domain, pins DNS (blocking private/loopback/metadata IPs & DNS rebinding), injects the real `Secret<T>` strictly on the TLS wire, and scrubs any echoed secret from the upstream response.
4. **Payload-Bound Ed25519 Human Approvals (`airail-gate` + `airail-sidecar`):**
   - Mutating sidecar endpoints require a CSPRNG `Authorization: Bearer` token + loopback `Origin` check (unauthenticated requests get `401 Unauthorized`).
   - Every human approval is an Ed25519 signature over `(approver, item_id, capability, payload_sha256, nonce)` with replay-nonce protection. Editing a held draft clears prior signatures and rotates the nonce — making bait-and-switch impossible.
5. **Live Kernel & Proxy Proof (`airail test-walls` / `AirailHost::test_walls()`):**
   - Never trust sandbox config on faith. In ~200ms, `airail test-walls` executes **14 real live canary probes** inside macOS `sandbox-exec` + the live egress proxy + audit ledger (`control.rw_ok`, `.env` + `.ENV` case-insensitive APFS, `$HOME/.ssh`, `$HOME/Documents`, `/Volumes`, `$HOME/.config/airail`, `pbpaste`, raw `1.1.1.1`, `proxy.block(evil+ssrf)`, `proxy.auth_required`, `net.dns_exfil`, `audit.hash_chain`, `fs.persist(hooks+agents)`, and `fs.nuclear(rm_outside_rw)`).

---

## Use Cases

### 1. Mothership — Ambient Personal OS & Multi-Agent Coding Cockpit
- **Direct Rust library in `mothership-host` (zero extra daemons):** `mothership-host` (the outer desktop/local control plane, which runs zero AI) embeds `airail-gate` + `airail-fence` (`AirailHost::open_ambient()`) directly in-process, fencing `mothershipd` and every local Hub via `airail.spawn_fenced(...)`.
- **Consistent in-app domain confirmation:** When an agent tries to reach an unlisted public website, `AirailHost::on_domain_hold` pushes instantly over host-authenticated SSE (`/host/airail/holds/stream`) to Mothership's own confirmation modal (*Deny / Allow Once / Allow for Session*) — zero jarring OS AppleScript popups and zero polling.
- **Private life sealed by default:** Users run autonomous `claude`, `codex`, and `agy` sessions across their repos while `~/.ssh`, `~/Documents`, `~/Desktop`, `~/Downloads`, `~/Pictures`, Keychains, Mail, Messages, Safari/Chrome profiles, `/Volumes`, `.env`, `*.key`, `*.kdbx`, `.git/hooks`, `LaunchAgents`, clipboard, and screen capture are kernel-denied.
- **Local-only private rooms:** Personal finance, tax, or health rooms set `local_only = true`, making cloud model exfiltration mechanically impossible.

### 2. Omono — "Inverse Web" Broadsheets & Behind-the-Curtain Editorial Sign-Off
- **Universal zero-bloat `airail-gate` crate:** Omono imports `airail-gate` directly (zero OS sandbox or TLS bloat) for `Gate`, `ExternalMeter::delegated(...)` (plugging straight into Postgres ledgers), payload-hashed Ed25519 `SignedApproval` quorums, DNS-pinning `ssrf`, and the hash-chained `AuditLedger`.
- **Two-cage prompt-injection immunity:**
  - *Cage 1 (`omono-scout`):* Zero `$HOME`/Vault access, network pinned strictly to `api.dev.omono.io` via `airail` proxy (blind OAuth token swap + `$` cap).
  - *Cage 2 (`broadsheet-render`):* **100% offline (`allow_domains = []`)**, renders local Dotwork/HTML broadsheets and disposable decision micro-sites with zero trackers or outbound phone-home.
- **Tim's Curtain & N-person QA pools:** `omono-server` holds zero production publish keys. Only `airail` holds the publish credential and releases it after Tim (`quorum = 1`) or 2 distinct reviewers from `pool:qa` (`quorum = 2`) sign the exact broadsheet SHA-256 hash.
- **Verifiable epistemic receipts:** Every model call, fetched source, cost, and human edit is recorded in the hash-chained audit log outside Omono.

### 3. Root Signal — Civic Intelligence & Guard-File Sealing
- **Open-web crawler protection:** Root Signal imports `airail-gate` for DNS-pinning `ssrf` checks, hash-chained `AuditLedger` provenance, and CI `protected_files` sealing — and can run crawlers inside `airail run` so poisoned pages can never hit internal infrastructure (`169.254.169.254`, `127.0.0.1`, RFC1918) or steal DB/LLM keys.
- **Unbreakable architectural walls:** Sealing `modules/ci/organ-edges.toml`, `organ-status.toml`, and `modules/dev/xtask` into `trust.lock` ensures vibe-coding agents can never silently loosen a repo boundary check to make a PR pass.
- **High-stakes civic alerts & drift audits:** Sensitive public briefings pause for editor quorum; routine minute-loop investigations get permanent `stratified_audit_pct` spot checks + provable provenance logs.

### 4. Standalone CLI Agents & Disposable Vibe-Coded Micro-Apps
- Run `airail run --trust claude.trust.toml -- claude` from any terminal for the exact same kernel fence, blind key injection, `$` ceiling, and hash-chained audit receipt.
- Spin up a 30-second vibe-coded web scraper, comparison dashboard, or personal tool inside `airail run` and execute it immediately with zero fear of leaked keys or hidden exfiltration.

---

## Concrete Examples

### Example 1 — Zero-Config Ambient Protection (1 Command, Zero Setup)

```sh
# First run auto-generates ~/.config/airail/operator.key (0600) and signs
# ~/.config/airail/mothership.ambient.trust.toml + .lock automatically:
airail run --ambient -- claude
```

### Example 2 — Explicit Ed25519-Signed Outer Fortress (`trust.toml`)

**1. Generate your operator keypair once (saved `0600` outside all repos):**
```sh
airail keygen --signer craig
# Prints: operator_pubkeys = ["ed25519:..."]
```

**2. Define a 30-line `trust.toml`:**
```toml
version = 1
workflow = "mothership-outer-fortress"
max_budget_micro_usd = 5000000      # $5.00 hard metered ceiling per run
stratified_audit_pct = 10           # 10% permanent random human audit
allowed_declassify_sites = 0
operator_pubkeys = ["ed25519:<your-pubkey-from-keygen>"]

# Seal mechanical walls so vibe-coding agents cannot weaken them
protected_files = [
  "scripts/check-walls.mjs",
  "crates/mothership-core/clippy.toml",
]

[capabilities.workspace_edit]
egress_label = "workspace"
irreversible = false
approvers = []
max_call_micro_usd = 1000000

[capabilities.git_push_or_deploy]
egress_label = "public"
irreversible = true                 # requires signed human approval over exact payload hash
approvers = ["craig"]
quorum = 1
channels = ["sidecar:curtain"]
max_call_micro_usd = 0

[fence]
fail_closed = true
rw_paths = ["."]
hide_globs = [".env", ".env.*", "*.key", "*.pem", "*.kdbx"]
forbid_paths = ["$HOME/.ssh", "$HOME/Documents", "$HOME/Library/Keychains", "/Volumes"]
allow_domains = ["api.anthropic.com", "api.github.com", "crates.io"]
deny_desktop = ["clipboard", "screen_capture", "accessibility"]
```

**3. Sign, prove the walls live, run inside the fortress, and verify the AI audit log:**
```sh
# Sign trust.lock (sealing trust.toml + all protected_files)
airail sign trust.toml --root .

# Prove all 10 live macOS kernel + egress proxy + audit hash-chain walls (~110ms)
airail test-walls trust.toml

# Run any app/agent with raw API keys stripped and blind-injected on the wire
airail run --trust trust.toml --audit-log ./session.jsonl -- claude

# Cryptographically verify the tamper-evident AI audit ledger
airail verify-audit ./session.jsonl
```

### Example 3 — Guard-Only Lockfile (Root Signal / Omono CI Walls)

If a repo already has architectural wall scripts and just wants to stop coding agents from weakening them:
```toml
version = 1
workflow = "rootsignal-guards"
operator_pubkeys = ["ed25519:<your-pubkey>"]
protected_files = [
  "modules/ci/organ-edges.toml",
  "modules/ci/organ-status.toml",
  "modules/dev/xtask",
]
```

### Example 4 — Local-Only Private Room (Taxes / Medical / Vault)

```toml
version = 1
workflow = "private-finances"
local_only = true                   # mechanically blocks ALL external domains & cloud LLMs
private_data = true
operator_pubkeys = ["ed25519:<your-pubkey>"]

[fence]
fail_closed = true
rw_paths = ["./finances-2026"]
hide_globs = ["*.key", "*.kdbx"]
forbid_paths = ["$HOME/.ssh", "$HOME/Library/Keychains", "/Volumes"]
allow_domains = []
deny_desktop = ["clipboard", "screen_capture", "accessibility"]
```

### Example 5 — Human-in-the-Loop Approvals (`airail-gate` + `airail-sidecar`)

![Air Rail Sidecar Approvals UI](docs/assets/sidecar-ui.png)

```sh
# Launch the authenticated Sidecar UI (prints one-time Bearer token URL):
airail dev examples/omono-curtain.trust.toml --port 4180
```

In Rust, `Gate::execute` verifies real Ed25519 `SignedApproval` signatures against the exact canonical `payload_sha256` and rejects replayed nonces or bait-and-switch payload edits:

```rust
use airail_gate::{
    canonical_payload_sha256, EffectRequest, Gate, GateOutcome,
    OperatorKeypair, SignedApproval,
};

let op = OperatorKeypair::generate("craig")?;
let tim = OperatorKeypair::generate("tim")?;
let trusted = vec![op.pubkey(), tim.pubkey()];

let mut gate = Gate::open_fail_closed(toml_src, lock_src, &trusted)?;
let payload = serde_json::json!({ "headline": "Verified Civic Brief" });
let payload_sha256 = canonical_payload_sha256(&payload);

// 1. Unsigned irreversible call pauses for Tim:
let held = EffectRequest {
    capability: "omono_publish_broadsheet".into(),
    metered_micro_usd: 0,
    payload_sha256: payload_sha256.clone(),
    approvals: vec![],
};
assert!(matches!(gate.execute(&held, 42), GateOutcome::HeldForHumanApproval { .. }));

// 2. Tim signs the exact payload hash + nonce with Ed25519:
let approval = SignedApproval::sign(
    &tim, None, "hold-01", "omono_publish_broadsheet", &payload_sha256, "nonce-01"
);
let signed_req = EffectRequest { approvals: vec![approval], ..held };
assert!(matches!(gate.execute(&signed_req, 42), GateOutcome::Executed { .. }));
```

---

## CLI Reference (`airail`)

| Command | What It Does | Exit Codes |
| --- | --- | --- |
| `airail ensure-ready [--trust f] [--key-file k]` | Zero-config first-boot setup (auto-generates `0600` Ed25519 key + signed ambient `trust.toml`) | `0` ready |
| `airail keygen [--signer name] [--key-file path]` | Generates Ed25519 operator keypair (`0600`, stored outside repos) | `0` created |
| `airail sign <trust.toml> [--lock f] [--root d] [--key-file k]` | Signs Ed25519 `trust.lock` (sealing manifest + all `protected_files` SHA-256 hashes) | `0` signed |
| `airail check <trust.toml> [--lock f] [--root d] [--pubkey k]` | Fail-closed Ed25519 lock verification, plain-English Trust Diff & `protected_files` check | `0` ok/narrowed · `3` widened/modified · `4` unsigned/tampered |
| `airail run --trust <f> \| --ambient [--audit-log f] -- <cmd>` | Launches `<cmd>` inside Outer Fortress (Seatbelt/bwrap + DNS-pinning Egress/LLM Proxy + blind keys + Audit Ledger) | child exit code |
| `airail test-walls <trust.toml>` | Runs **10 live macOS kernel + egress proxy + audit hash-chain probes** | `0` all 10 verified · `1` breach |
| `airail verify-audit <audit.jsonl>` | Cryptographically verifies hash chain of an AI/egress audit log | `0` intact · `4` tampered |
| `airail dev <trust.toml> [--port 4180]` | Launches authenticated Ed25519 Approvals Sidecar UI (`401` on unauthenticated mutations) | runs HTTP server |
| `airail audit <dir>` | Runs calibrated `airail_gate::bar` checks over `*.pages.json` broadsheets | `0` audit printed |

---

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| [`crates/airail-gate`](crates/airail-gate) | Ed25519 signing (`OperatorKeypair` / `OperatorPubkey`), `Secret<T>`, `Private<T>` / `Public<T>` / `declassify()`, `TrustManifest` + Lethal Trifecta + `narrow()`, `trust.lock` ratchet + `protected_files`, payload-bound `SignedApproval` + `Gate` + `Meter` + `QueueStore`, calibrated `bar` |
| [`crates/airail-fence`](crates/airail-fence) | Outer Fortress OS kernel fence (`sandbox-exec` Seatbelt / Linux `bwrap`), DNS-pinning SSRF firewall (`ssrf.rs`), per-session Egress & Blind-Key LLM Proxy (`proxy.rs`), hash-chained JSONL Audit Ledger (`audit.rs`), `run_fenced_command`, and 10-probe live canary (`run_live_wall_tests`) |
| [`crates/airail-sidecar`](crates/airail-sidecar) | Authenticated 2-pane Human-in-the-Loop Approvals UI (CSPRNG Bearer auth, loopback Origin check, Ed25519 payload-bound approval signing) |
| [`crates/airail-cli`](crates/airail-cli) | `airail ensure-ready \| keygen \| sign \| check \| run \| test-walls \| verify-audit \| dev \| audit` |

---

## Build & Verify Locally

```sh
# 1. Run full workspace test suite (12 unit tests across gate, fence, proxy, SSRF, audit chain, sidecar)
RUSTC_WRAPPER='' cargo test --workspace

# 2. Build optimized release binary
RUSTC_WRAPPER='' cargo build --release -p airail-cli

# 3. Run 10 live macOS kernel + egress proxy + audit chain probes
./target/release/airail test-walls examples/mothership.trust.toml
```

### Related Design & Historical Docs
- [`docs/airail-use-cases-and-kernel.md`](docs/airail-use-cases-and-kernel.md) — 30 use cases across creative, engineering, personal OS, commerce, civic journalism, hardware, and regulated workflows.
- [`docs/airail-adversarial-audit.md`](docs/airail-adversarial-audit.md) — Red-team findings that drove moving from a custom `.rail` DSL to the smaller, fail-closed `trust.toml` + Outer Fortress model.
- [`docs/airail-architecture.md`](docs/airail-architecture.md) & [`docs/airail-homework.md`](docs/airail-homework.md) — Original v1/v2 design homework and `.rail` exploration.
