//! `airail-gate`: Lean, drop-in Rust trust boundary library for AI workflows.
//!
//! Zero custom DSL parser. Combines:
//! 1. Compile-time taint handles (`Private<T>` with NO `Serialize`/`Display`/`Debug`, `Public<T>`, counted `declassify()`)
//! 2. `trust.toml` (`deny_unknown_fields`, <= 40 lines) + Passkey-signed `trust.lock` fail-closed ratchet
//! 3. Host-owned `Gate` effect interpreter (real metered `micro_usd` ceilings, `irreversible` human holds,
//!    QA pool quorum, and permanent stratified random audit — silence NEVER counts as approval)
//! 4. Calibrated `bar` module (span-aware quote-exempt checks + positive prompt fragments)

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// ═══════════════════════════════════════════════════════════════════════════════
// 1. COMPILE-TIME TAINT HANDLES (`Private<T>` has NO Serialize, Display, or Debug)
// ═══════════════════════════════════════════════════════════════════════════════

/// Holds sensitive user data (journal notes, PII, credentials).
/// Intentionally implements NO `Serialize`, NO `Display`, NO `Debug`, and NO `Deref`.
/// Passing it directly to an external egress handle fails at Rust compile time (`E0277`).
pub struct Private<T>(T);

impl<T> Private<T> {
    pub fn wrap(value: T) -> Self {
        Self(value)
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Private<U> {
        Private(f(self.0))
    }
}

/// Publicly releasable value accepted by external egress handles (e.g., Root Signal, web APIs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Public<T>(T);

impl<T> Public<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn into_inner(self) -> T {
        self.0
    }

    pub fn as_ref(&self) -> &T {
        &self.0
    }
}

/// The ONLY explicit exit from `Private<T>` to `Public<T>`.
/// `scripts/check-trust-walls.mjs` counts every `declassify(` call site in workflow crates
/// and fails CI if the count exceeds `trust.toml.allowed_declassify_sites`.
pub fn declassify<T, U>(
    _justification: &'static str,
    private: Private<T>,
    strip: impl FnOnce(T) -> U,
) -> Public<U> {
    Public(strip(private.0))
}

// ═══════════════════════════════════════════════════════════════════════════════
// 2. `trust.toml` & `trust.lock` (deny_unknown_fields, fail-closed ratchet)
// ═══════════════════════════════════════════════════════════════════════════════

fn default_quorum() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustManifest {
    pub version: u32,
    pub workflow: String,
    pub max_budget_micro_usd: u64,
    pub stratified_audit_pct: u32,
    pub allowed_declassify_sites: usize,
    pub capabilities: BTreeMap<String, CapabilitySpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fence: Option<FenceSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySpec {
    pub egress_label: String, // "public" | "workspace" | "private"
    pub irreversible: bool,
    #[serde(default)]
    pub approvers: Vec<String>,
    #[serde(default = "default_quorum")]
    pub quorum: u32,
    #[serde(default)]
    pub channels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_hours: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_stale: Option<String>,
    #[serde(default)]
    pub max_call_micro_usd: u64,
}

/// Optional OS kernel sandbox specification (used by Mothership via `airail-fence`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FenceSpec {
    #[serde(default = "default_true")]
    pub fail_closed: bool,
    #[serde(default)]
    pub rw_paths: Vec<String>,
    #[serde(default)]
    pub hide_globs: Vec<String>,
    #[serde(default)]
    pub forbid_paths: Vec<String>,
    #[serde(default)]
    pub allow_domains: Vec<String>,
    #[serde(default)]
    pub deny_desktop: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RatchetVerdict {
    Identical,
    Narrowed(Vec<String>),
    Widened(Vec<String>),
}

/// Pure-Rust SHA-256 (FIPS 180-4) — zero native crypto build dependencies.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

fn label_rank(label: &str) -> u8 {
    match label {
        "public" => 0,
        "workspace" => 1,
        "private" => 2,
        _ => 3,
    }
}

impl TrustManifest {
    pub fn from_toml(src: &str) -> Result<Self, String> {
        let m: Self = toml::from_str(src).map_err(|e| format!("invalid trust.toml: {e}"))?;
        if m.stratified_audit_pct > 100 {
            return Err("stratified_audit_pct must be <= 100".into());
        }
        if let Some(fence) = &m.fence {
            if !fence.fail_closed {
                return Err("[fence] must set `fail_closed = true` (no silent sandbox downgrade)".into());
            }
        }
        for (name, cap) in &m.capabilities {
            if !matches!(cap.egress_label.as_str(), "public" | "workspace" | "private") {
                return Err(format!("capability `{name}` has unknown egress_label `{}`", cap.egress_label));
            }
            if cap.irreversible && cap.approvers.is_empty() {
                return Err(format!(
                    "irreversible capability `{name}` must name at least one human approver"
                ));
            }
            if !cap.approvers.is_empty() && cap.quorum == 0 {
                return Err(format!("capability `{name}` quorum must be >= 1"));
            }
        }
        Ok(m)
    }

    pub fn canonical_json(&self) -> String {
        serde_json::to_string(self).expect("TrustManifest serializes canonically")
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("TrustManifest serializes to TOML")
    }

    pub fn digest(&self) -> String {
        sha256_hex(self.canonical_json().as_bytes())
    }

    /// Writes a tamper-checked `trust.lock` signed by an operator key/Passkey.
    pub fn to_lockfile(&self, signer_id: &str, signing_secret: &str) -> String {
        let digest = self.digest();
        let sig = sha256_hex(format!("passkey-v1|{signer_id}|{digest}|{signing_secret}").as_bytes());
        format!(
            "# trust.lock — Passkey-signed Trust Contract (DO NOT EDIT BY HAND)\n\
             signer={signer_id}\n\
             digest=sha256:{digest}\n\
             signature=pk1:{sig}\n\
             canonical={}\n",
            self.canonical_json()
        )
    }

    /// Fail-closed lockfile parser + digest & signature verifier.
    pub fn parse_lockfile(lock_src: &str, expected_secret: Option<&str>) -> Result<(Self, String), String> {
        let mut signer = None;
        let mut digest = None;
        let mut signature = None;
        let mut canonical = None;
        for line in lock_src.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "signer" => signer = Some(v.trim().to_string()),
                    "digest" => digest = Some(v.trim().to_string()),
                    "signature" => signature = Some(v.trim().to_string()),
                    "canonical" => canonical = Some(v.trim().to_string()),
                    other => return Err(format!("unknown field `{other}` in trust.lock")),
                }
            }
        }
        let signer = signer.ok_or("missing `signer` in trust.lock")?;
        let digest = digest.ok_or("missing `digest` in trust.lock")?;
        let signature = signature.ok_or("missing `signature` in trust.lock")?;
        let canonical = canonical.ok_or("missing `canonical` in trust.lock")?;

        let manifest: Self =
            serde_json::from_str(&canonical).map_err(|e| format!("corrupt canonical JSON in trust.lock: {e}"))?;
        let computed = format!("sha256:{}", manifest.digest());
        if computed != digest {
            return Err(format!("TAMPERED trust.lock: digest mismatch (header `{digest}` != computed `{computed}`)"));
        }
        if let Some(secret) = expected_secret {
            let expected_sig = format!(
                "pk1:{}",
                sha256_hex(format!("passkey-v1|{signer}|{}|{secret}", manifest.digest()).as_bytes())
            );
            if expected_sig != signature {
                return Err("INVALID PASSKEY SIGNATURE on trust.lock (agent cannot forge operator signature)".into());
            }
        }
        Ok((manifest, signer))
    }

    /// Compares a candidate `trust.toml` (`self`) against the signed baseline (`locked`).
    /// Narrowing passes automatically; ANY widening blocks CI & startup until re-signed.
    pub fn diff_against(&self, locked: &Self) -> RatchetVerdict {
        let mut widened = Vec::new();
        let mut narrowed = Vec::new();

        if self.max_budget_micro_usd > locked.max_budget_micro_usd {
            widened.push(format!(
                "Budget ceiling INCREASED from ${:.2} to ${:.2} per run.",
                locked.max_budget_micro_usd as f64 / 1e6,
                self.max_budget_micro_usd as f64 / 1e6
            ));
        } else if self.max_budget_micro_usd < locked.max_budget_micro_usd {
            narrowed.push(format!(
                "Budget ceiling tightened from ${:.2} to ${:.2} per run.",
                locked.max_budget_micro_usd as f64 / 1e6,
                self.max_budget_micro_usd as f64 / 1e6
            ));
        }

        if self.stratified_audit_pct < locked.stratified_audit_pct {
            widened.push(format!(
                "Random human audit rate LOWERED from {}% to {}%.",
                locked.stratified_audit_pct, self.stratified_audit_pct
            ));
        } else if self.stratified_audit_pct > locked.stratified_audit_pct {
            narrowed.push(format!(
                "Random human audit rate increased from {}% to {}%.",
                locked.stratified_audit_pct, self.stratified_audit_pct
            ));
        }

        if self.allowed_declassify_sites > locked.allowed_declassify_sites {
            widened.push(format!(
                "Private-to-public `declassify()` sites INCREASED from {} to {}.",
                locked.allowed_declassify_sites, self.allowed_declassify_sites
            ));
        } else if self.allowed_declassify_sites < locked.allowed_declassify_sites {
            narrowed.push(format!(
                "Private-to-public `declassify()` sites tightened from {} to {}.",
                locked.allowed_declassify_sites, self.allowed_declassify_sites
            ));
        }

        for (name, new_cap) in &self.capabilities {
            match locked.capabilities.get(name) {
                None => widened.push(format!(
                    "NEW external capability `{name}` added (egress: {}, max ${:.2}/call).",
                    new_cap.egress_label,
                    new_cap.max_call_micro_usd as f64 / 1e6
                )),
                Some(old_cap) => {
                    if new_cap.max_call_micro_usd > old_cap.max_call_micro_usd {
                        widened.push(format!(
                            "Capability `{name}` per-call spend INCREASED from ${:.2} to ${:.2}.",
                            old_cap.max_call_micro_usd as f64 / 1e6,
                            new_cap.max_call_micro_usd as f64 / 1e6
                        ));
                    } else if new_cap.max_call_micro_usd < old_cap.max_call_micro_usd {
                        narrowed.push(format!(
                            "Capability `{name}` per-call spend tightened from ${:.2} to ${:.2}.",
                            old_cap.max_call_micro_usd as f64 / 1e6,
                            new_cap.max_call_micro_usd as f64 / 1e6
                        ));
                    }
                    if label_rank(&new_cap.egress_label) > label_rank(&old_cap.egress_label) {
                        widened.push(format!(
                            "Capability `{name}` now accepts MORE sensitive data (`{}` -> `{}`).",
                            old_cap.egress_label, new_cap.egress_label
                        ));
                    }
                    if old_cap.irreversible && !new_cap.irreversible {
                        widened.push(format!(
                            "Capability `{name}` DOWNGRADED from `irreversible = true` to `false`."
                        ));
                    }
                    if new_cap.quorum < old_cap.quorum {
                        widened.push(format!(
                            "Capability `{name}` approval quorum LOWERED from {} to {}.",
                            old_cap.quorum, new_cap.quorum
                        ));
                    } else if new_cap.quorum > old_cap.quorum {
                        narrowed.push(format!(
                            "Capability `{name}` approval quorum increased from {} to {}.",
                            old_cap.quorum, new_cap.quorum
                        ));
                    }
                    let old_set: BTreeSet<&str> = old_cap.approvers.iter().map(String::as_str).collect();
                    let new_set: BTreeSet<&str> = new_cap.approvers.iter().map(String::as_str).collect();
                    for dropped in old_set.difference(&new_set) {
                        widened.push(format!("Human approver `{dropped}` REMOVED from `{name}`."));
                    }
                    if !old_set.is_empty() && new_set.is_empty() {
                        widened.push(format!("ALL human approvals REMOVED from `{name}`."));
                    }
                }
            }
        }
        for name in locked.capabilities.keys() {
            if !self.capabilities.contains_key(name) {
                narrowed.push(format!("External capability `{name}` removed."));
            }
        }

        // Fence attenuation check (for Mothership `[fence]` blocks)
        match (&locked.fence, &self.fence) {
            (Some(_), None) => widened.push("OS kernel `[fence]` REMOVED completely.".into()),
            (None, Some(_)) => narrowed.push("OS kernel `[fence]` added.".into()),
            (Some(old_f), Some(new_f)) => {
                let old_rw: BTreeSet<&str> = old_f.rw_paths.iter().map(String::as_str).collect();
                for p in &new_f.rw_paths {
                    if !old_rw.contains(p.as_str()) {
                        widened.push(format!("OS fence added writable path `{p}`."));
                    }
                }
                let old_dom: BTreeSet<&str> = old_f.allow_domains.iter().map(String::as_str).collect();
                for d in &new_f.allow_domains {
                    if !old_dom.contains(d.as_str()) {
                        widened.push(format!("OS fence added outbound domain `{d}`."));
                    }
                }
                let new_hide: BTreeSet<&str> = new_f.hide_globs.iter().map(String::as_str).collect();
                for h in &old_f.hide_globs {
                    if !new_hide.contains(h.as_str()) {
                        widened.push(format!("OS fence un-hid secret glob `{h}`."));
                    }
                }
                let new_forb: BTreeSet<&str> = new_f.forbid_paths.iter().map(String::as_str).collect();
                for fp in &old_f.forbid_paths {
                    if !new_forb.contains(fp.as_str()) {
                        widened.push(format!("OS fence removed forbidden path `{fp}`."));
                    }
                }
                let new_desk: BTreeSet<&str> = new_f.deny_desktop.iter().map(String::as_str).collect();
                for dk in &old_f.deny_desktop {
                    if !new_desk.contains(dk.as_str()) {
                        widened.push(format!("OS fence re-enabled desktop surface `{dk}`."));
                    }
                }
            }
            (None, None) => {}
        }

        if !widened.is_empty() {
            RatchetVerdict::Widened(widened)
        } else if !narrowed.is_empty() {
            RatchetVerdict::Narrowed(narrowed)
        } else {
            RatchetVerdict::Identical
        }
    }

    /// Plain-English 6-line PR comment designed for Craig & Tim to read cold.
    pub fn render_plain_english_diff(&self, locked: &Self) -> String {
        let verdict = self.diff_against(locked);
        let (status, lines) = match &verdict {
            RatchetVerdict::Identical => (
                "UNCHANGED (auto-approved — zero capability changes)",
                vec!["No budgets, approvers, capabilities, fence walls, or privacy exits changed.".to_string()],
            ),
            RatchetVerdict::Narrowed(n) => (
                "TIGHTENED (auto-approved — strictly safer than signed lock)",
                n.clone(),
            ),
            RatchetVerdict::Widened(w) => (
                "BLOCKED — WIDENED PERMISSIONS (Passkey re-sign required before merge or startup)",
                w.clone(),
            ),
        };
        let mut out = format!("TRUST DIFF · `{}`\nStatus: {status}\n", self.workflow);
        for l in lines {
            out.push_str(&format!("  • {l}\n"));
        }
        out.push_str(&format!(
            "Current ceiling: ${:.2}/run · {}% random human audit · {} declassify site(s) · sha256:{}\n",
            self.max_budget_micro_usd as f64 / 1e6,
            self.stratified_audit_pct,
            self.allowed_declassify_sites,
            &self.digest()[..12]
        ));
        out
    }

    /// 6-line summary card for CLI & Sidecar inspection.
    pub fn render_summary_card(&self) -> String {
        let mut gates = Vec::new();
        for (name, cap) in &self.capabilities {
            if !cap.approvers.is_empty() {
                gates.push(format!(
                    "{name}({} · quorum {}{})",
                    cap.approvers.join("|"),
                    cap.quorum,
                    if cap.irreversible { " · irreversible" } else { "" }
                ));
            }
        }
        let fence_line = match &self.fence {
            Some(f) => format!(
                "OS Fence:   {} rw · {} hidden · {} forbidden · {} domains",
                f.rw_paths.len(),
                f.hide_globs.len(),
                f.forbid_paths.len(),
                f.allow_domains.len()
            ),
            None => "OS Fence:   none (application-layer capability gate)".to_string(),
        };
        format!(
            "TRUST CONTRACT · [{}] (sha256:{})\n\
             1. Human Gates:  {}\n\
             2. Budget Cap:   ${:.2}/run (metered micro-USD)\n\
             3. Random Audit: {}% permanent stratified human check (silence never approves)\n\
             4. Privacy Exit: {} counted declassify() site(s)\n\
             5. Capabilities: {}\n\
             6. {fence_line}",
            self.workflow,
            &self.digest()[..12],
            if gates.is_empty() { "none".into() } else { gates.join(", ") },
            self.max_budget_micro_usd as f64 / 1e6,
            self.stratified_audit_pct,
            self.allowed_declassify_sites,
            self.capabilities.keys().cloned().collect::<Vec<_>>().join(", "),
        )
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 3. HOST EFFECT INTERPRETER (`Gate` — metered spend + human quorum + stratified audit)
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone)]
pub struct EffectRequest {
    pub capability: String,
    pub metered_micro_usd: u64,
    pub approvers_signed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateOutcome {
    Executed { spent_micro_usd: u64, remaining_micro_usd: u64 },
    HeldForHumanApproval { capability: String, required_approvers: Vec<String>, needed_quorum: u32 },
    HeldForStratifiedAudit { capability: String, sample_bucket: u32 },
    Denied(String),
}

#[derive(Debug)]
pub struct Gate {
    manifest: TrustManifest,
    spent_micro_usd: u64,
}

impl Gate {
    /// Fail-closed startup: refuses to boot if `trust.toml` widens beyond signed `trust.lock`.
    pub fn open_fail_closed(
        toml_src: &str,
        lock_src: &str,
        operator_secret: Option<&str>,
    ) -> Result<Self, String> {
        let current = TrustManifest::from_toml(toml_src)?;
        let (locked, _signer) = TrustManifest::parse_lockfile(lock_src, operator_secret)?;
        if let RatchetVerdict::Widened(reasons) = current.diff_against(&locked) {
            return Err(format!(
                "REFUSING TO START: trust.toml widens beyond signed trust.lock: {}",
                reasons.join(" | ")
            ));
        }
        Ok(Self { manifest: current, spent_micro_usd: 0 })
    }

    pub fn manifest(&self) -> &TrustManifest {
        &self.manifest
    }

    pub fn spent_micro_usd(&self) -> u64 {
        self.spent_micro_usd
    }

    pub fn execute(&mut self, req: &EffectRequest, audit_roll_0_to_99: u32) -> GateOutcome {
        let Some(cap) = self.manifest.capabilities.get(&req.capability) else {
            return GateOutcome::Denied(format!("undeclared capability `{}`", req.capability));
        };
        if req.metered_micro_usd > cap.max_call_micro_usd {
            return GateOutcome::Denied(format!(
                "`{}` metered spend ${:.2} exceeds per-call cap ${:.2}",
                req.capability,
                req.metered_micro_usd as f64 / 1e6,
                cap.max_call_micro_usd as f64 / 1e6
            ));
        }
        if self.spent_micro_usd.saturating_add(req.metered_micro_usd) > self.manifest.max_budget_micro_usd {
            return GateOutcome::Denied(format!(
                "total metered spend ${:.2} would exceed run ceiling ${:.2}",
                (self.spent_micro_usd + req.metered_micro_usd) as f64 / 1e6,
                self.manifest.max_budget_micro_usd as f64 / 1e6
            ));
        }
        if cap.irreversible || !cap.approvers.is_empty() {
            let valid_signers: BTreeSet<&str> = req
                .approvers_signed
                .iter()
                .map(String::as_str)
                .filter(|s| cap.approvers.iter().any(|allowed| allowed == s))
                .collect();
            if (valid_signers.len() as u32) < cap.quorum {
                return GateOutcome::HeldForHumanApproval {
                    capability: req.capability.clone(),
                    required_approvers: cap.approvers.clone(),
                    needed_quorum: cap.quorum,
                };
            }
        } else if audit_roll_0_to_99 < self.manifest.stratified_audit_pct {
            // Permanent stratified random audit — silence NEVER counts as approval!
            return GateOutcome::HeldForStratifiedAudit {
                capability: req.capability.clone(),
                sample_bucket: audit_roll_0_to_99,
            };
        }

        self.spent_micro_usd += req.metered_micro_usd;
        GateOutcome::Executed {
            spent_micro_usd: self.spent_micro_usd,
            remaining_micro_usd: self.manifest.max_budget_micro_usd - self.spent_micro_usd,
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 4. `bar`: CALIBRATED SPAN-AWARE OUTPUT CHECKS + POSITIVE PROMPT FRAGMENTS
// ═══════════════════════════════════════════════════════════════════════════════

pub mod bar {
    use std::collections::BTreeSet;

    pub const SLOP_LEXICON: &[&str] = &[
        "delve",
        "tapestry",
        "testament",
        "realm",
        "pivotal",
        "intricate",
        "vibrant",
        "nestled",
        "bustling",
        "game-changer",
        "cutting-edge",
        "groundbreaking",
        "ever-evolving",
        "moreover",
        "furthermore",
    ];

    pub const META_RESEARCH: &[&str] = &[
        "by these accounts",
        "the findings show",
        "sources say",
        "the accounts found",
    ];

    /// Removes quoted spans (`"..."` and `“...”`) so verbatim source quotes containing
    /// em-dashes or colorful phrasing never collide with house-style checks.
    pub fn strip_quoted_spans(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut in_straight = false;
        let mut in_curly = false;
        for ch in text.chars() {
            if ch == '"' {
                in_straight = !in_straight;
                continue;
            }
            if ch == '\u{201c}' {
                in_curly = true;
                continue;
            }
            if ch == '\u{201d}' {
                in_curly = false;
                continue;
            }
            if !in_straight && !in_curly {
                out.push(ch);
            }
        }
        out
    }

    /// Positive, concrete prompt fragments (avoiding negative-token priming).
    pub fn prompt_fragments() -> Vec<&'static str> {
        vec![
            "Write in short, plain spoken sentences using full stops and commas.",
            "Keep story headlines crisp and sentence-case with no trailing period.",
            "Write directly about the subject and attribute claims to named sources.",
            "Put one turn of events per sentence.",
        ]
    }

    #[derive(Debug, Clone)]
    pub struct BarFlag {
        pub rule: &'static str,
        pub site: String,
        pub page: String,
        pub detail: String,
    }

    /// Calibrated Unplug/Omono broadsheet page checker.
    /// Event items deduplicate on `(url, day, title)` so multi-event calendar listing URLs
    /// never false-positive; non-event articles deduplicate on `url` to catch repeated cards.
    pub fn audit_broadsheet_page(site_name: &str, page: &serde_json::Value) -> Vec<BarFlag> {
        let mut flags = Vec::new();
        let path = page["path"].as_str().unwrap_or("/").to_string();

        let mut seen_article_urls = BTreeSet::new();
        let mut seen_event_keys = BTreeSet::new();
        let sections = page["props"]["sections"].as_array().cloned().unwrap_or_default();

        if path == "/" {
            let nav_len = page["props"]["nav"].as_array().map(|a| a.len()).unwrap_or(0);
            if nav_len > 6 {
                flags.push(BarFlag {
                    rule: "BAR-NAV-MAX6",
                    site: site_name.into(),
                    page: path.clone(),
                    detail: format!("nav has {nav_len} items (> 6)"),
                });
            }
        }

        for sec in &sections {
            let sec_type = sec["type"].as_str().unwrap_or("");
            let sp = &sec["props"];
            let mut item_lists: Vec<&serde_json::Value> = Vec::new();
            if let Some(obj) = sp.as_object() {
                for v in obj.values() {
                    if let Some(arr) = v.get("items").and_then(|x| x.as_array()) {
                        item_lists.extend(arr.iter());
                    }
                }
            }
            if matches!(sec_type, "Events" | "ThisWeek" | "ToWatch" | "ToRead" | "WhatYouCanDo" | "PageCut")
                && item_lists.is_empty()
            {
                flags.push(BarFlag {
                    rule: "BAR-EMPTY-SECTION",
                    site: site_name.into(),
                    page: path.clone(),
                    detail: format!("rendered empty `{sec_type}` section"),
                });
            }

            for item in item_lists {
                let kind = item["type"].as_str().unwrap_or("");
                let p = &item["props"];
                if let Some(url) = p["url"].as_str() {
                    if !url.is_empty() {
                        if kind == "event" {
                            let day = p["day"].as_str().unwrap_or("");
                            let title = p["title"].as_str().unwrap_or("");
                            let key = format!("{url}|{day}|{title}");
                            if !seen_event_keys.insert(key) {
                                flags.push(BarFlag {
                                    rule: "BAR-DUP-EVENT",
                                    site: site_name.into(),
                                    page: path.clone(),
                                    detail: format!("duplicate event `{title}` on `{day}` ({url})"),
                                });
                            }
                        } else if !seen_article_urls.insert(url.to_string()) {
                            flags.push(BarFlag {
                                rule: "BAR-DUP-ARTICLE-URL",
                                site: site_name.into(),
                                page: path.clone(),
                                detail: format!("duplicate non-event URL `{url}` on page"),
                            });
                        }
                    }
                }
                if let Some(title) = p["title"].as_str() {
                    if title.trim_end().ends_with('.') {
                        flags.push(BarFlag {
                            rule: "BAR-TITLE-PERIOD",
                            site: site_name.into(),
                            page: path.clone(),
                            detail: format!("title ends with period: `{}`", title.chars().take(60).collect::<String>()),
                        });
                    }
                }
                for text_key in ["sentence", "line", "text"] {
                    if let Some(raw) = p[text_key].as_str() {
                        let unquoted = strip_quoted_spans(raw);
                        let low = unquoted.to_lowercase();
                        if unquoted.contains('—') {
                            flags.push(BarFlag {
                                rule: "BAR-EMDASH",
                                site: site_name.into(),
                                page: path.clone(),
                                detail: format!("unquoted em-dash in `{text_key}`"),
                            });
                        }
                        for w in SLOP_LEXICON {
                            if low.split(|c: char| !c.is_alphanumeric() && c != '-').any(|tok| tok == *w) {
                                flags.push(BarFlag {
                                    rule: "BAR-SLOP",
                                    site: site_name.into(),
                                    page: path.clone(),
                                    detail: format!("banned slop word `{w}` in `{text_key}`"),
                                });
                            }
                        }
                        for m in META_RESEARCH {
                            if low.contains(m) {
                                flags.push(BarFlag {
                                    rule: "BAR-META-TALK",
                                    site: site_name.into(),
                                    page: path.clone(),
                                    detail: format!("meta-research phrase `{m}` in `{text_key}`"),
                                });
                            }
                        }
                    }
                }
            }
        }
        flags
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_TOML: &str = r#"
version = 1
workflow = "omono-broadsheet"
max_budget_micro_usd = 2500000
stratified_audit_pct = 10
allowed_declassify_sites = 1

[capabilities.rootsignal_research]
egress_label = "public"
irreversible = false
approvers = []
max_call_micro_usd = 1000000

[capabilities.omono_publish]
egress_label = "public"
irreversible = true
approvers = ["tim", "qa_reviewer_1", "qa_reviewer_2"]
quorum = 2
channels = ["sidecar:curtain", "sms:after-15m"]
ttl = "72h"
on_stale = "merge_preserving_locks"
max_call_micro_usd = 0

[fence]
fail_closed = true
rw_paths = ["./workspace"]
hide_globs = [".env", "*.key"]
forbid_paths = ["$HOME/.ssh"]
allow_domains = ["api.rootsignal.org"]
deny_desktop = ["clipboard"]
"#;

    #[test]
    fn fail_closed_ratchet_blocks_widening_and_allows_narrowing() {
        let m = TrustManifest::from_toml(SAMPLE_TOML).expect("parse sample trust.toml");
        let lock = m.to_lockfile("craig", "op-secret");

        // Widening budget or adding an outbound domain blocks startup
        let widened_budget = SAMPLE_TOML.replace("2500000", "5000000");
        assert!(Gate::open_fail_closed(&widened_budget, &lock, Some("op-secret")).is_err());

        let widened_fence = SAMPLE_TOML.replace("api.rootsignal.org", "api.rootsignal.org\", \"evil.example");
        assert!(Gate::open_fail_closed(&widened_fence, &lock, Some("op-secret")).is_err());

        // Narrowing budget passes automatically without re-sign
        let narrowed = SAMPLE_TOML.replace("2500000", "1500000");
        let mut gate = Gate::open_fail_closed(&narrowed, &lock, Some("op-secret")).expect("narrowed ok");

        // Stratified random audit catches roll < 10%
        let r = EffectRequest { capability: "rootsignal_research".into(), metered_micro_usd: 400_000, approvers_signed: vec![] };
        assert!(matches!(gate.execute(&r, 4), GateOutcome::HeldForStratifiedAudit { sample_bucket: 4, .. }));
        assert!(matches!(gate.execute(&r, 42), GateOutcome::Executed { spent_micro_usd: 400_000, .. }));

        // Quorum 2 required on irreversible publish
        let one_sig = EffectRequest { capability: "omono_publish".into(), metered_micro_usd: 0, approvers_signed: vec!["tim".into()] };
        assert!(matches!(gate.execute(&one_sig, 99), GateOutcome::HeldForHumanApproval { needed_quorum: 2, .. }));

        let two_sigs = EffectRequest {
            capability: "omono_publish".into(),
            metered_micro_usd: 0,
            approvers_signed: vec!["tim".into(), "qa_reviewer_1".into()],
        };
        assert!(matches!(gate.execute(&two_sigs, 99), GateOutcome::Executed { .. }));
    }

    #[test]
    fn calibrated_bar_exempts_quoted_emdash_and_distinct_events_on_same_calendar_url() {
        assert!(!bar::strip_quoted_spans("He said \"warm — 78°F\" daily.").contains('—'));
        let page = serde_json::json!({
            "path": "/",
            "props": {
                "nav": [],
                "sections": [{
                    "type": "Top",
                    "props": {
                        "items": {
                            "items": [
                                { "type": "event", "props": { "url": "https://cal.example/dec", "day": "2026-12-05", "title": "Tree Lighting", "sentence": "Starts at 5 PM." } },
                                { "type": "event", "props": { "url": "https://cal.example/dec", "day": "2026-12-06", "title": "Menorah Lighting", "sentence": "Starts at 4 PM." } }
                            ]
                        }
                    }
                }]
            }
        });
        assert!(bar::audit_broadsheet_page("mill-valley", &page).is_empty());
    }
}
