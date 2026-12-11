//! `shared-gate`: Host-owned effect interpreter, `trust.toml` / `trust.lock` fail-closed ratchet,
//! compile-time `Private<T>` / `Public<T>` taint handles, metered spend enforcement,
//! permanent stratified audit (silence NEVER counts as approval), and `shared::bar` output checks.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// ═══════════════════════════════════════════════════════════════════════════════
// 1. COMPILE-TIME TAINT HANDLES (`Private<T>` has NO Serialize, Display, or Debug!)
// ═══════════════════════════════════════════════════════════════════════════════

/// Holds sensitive user data (e.g. Unplug journal notes).
/// Intentionally implements NO `Serialize`, NO `Display`, NO `Debug`, and NO `Deref`.
/// It CANNOT be passed to any `Public<T>` egress handle without an explicit counted `declassify()`.
pub struct Private<T>(T);

impl<T> Private<T> {
    pub fn wrap(value: T) -> Self {
        Self(value)
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Private<U> {
        Private(f(self.0))
    }
}

/// Publicly releasable value accepted by external egress handles (e.g. Root Signal).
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

/// The ONLY exit from `Private<T>` to `Public<T>`.
/// `scripts/check-trust-walls.mjs` counts every `declassify(` call site in workflow crates
/// and fails CI if the count exceeds `trust.toml.allowed_declassify_sites`!
pub fn declassify<T, U>(
    _justification: &'static str,
    private: Private<T>,
    strip: impl FnOnce(T) -> U,
) -> Public<U> {
    Public(strip(private.0))
}

// ═══════════════════════════════════════════════════════════════════════════════
// 2. `trust.toml` & `trust.lock` (deny_unknown_fields, fail-closed, narrowing-only)
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustManifest {
    pub version: u32,
    pub workflow: String,
    pub max_budget_micro_usd: u64,
    pub stratified_audit_pct: u32,
    pub allowed_declassify_sites: usize,
    pub capabilities: BTreeMap<String, CapabilitySpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySpec {
    pub egress_label: String, // "public" | "workspace" | "private"
    pub irreversible: bool,
    pub approvers: Vec<String>,
    pub max_call_micro_usd: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RatchetVerdict {
    Identical,
    Narrowed(Vec<String>),
    Widened(Vec<String>),
}

/// Pure-Rust SHA-256 (FIPS 180-4) — zero external crypto dependencies needed for lockfile digest.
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
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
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
        for (name, cap) in &m.capabilities {
            if !matches!(cap.egress_label.as_str(), "public" | "workspace" | "private") {
                return Err(format!("capability `{name}` has unknown egress_label `{}`", cap.egress_label));
            }
            if cap.irreversible && cap.approvers.is_empty() {
                return Err(format!(
                    "irreversible capability `{name}` must name at least one human approver"
                ));
            }
        }
        Ok(m)
    }

    pub fn canonical_json(&self) -> String {
        serde_json::to_string(self).expect("TrustManifest serializes canonically")
    }

    pub fn digest(&self) -> String {
        sha256_hex(self.canonical_json().as_bytes())
    }

    /// Writes `trust.lock` with a tamper-checked canonical digest + operator signature tag.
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

    /// Fail-closed lockfile parser + signature verifier.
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

    /// Compares a candidate `trust.toml` (`self`) against the locked baseline (`locked`).
    /// Narrowing passes automatically; ANY widening blocks CI & startup until Passkey re-sign!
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
                    let old_set: BTreeSet<&str> = old_cap.approvers.iter().map(String::as_str).collect();
                    let new_set: BTreeSet<&str> = new_cap.approvers.iter().map(String::as_str).collect();
                    for dropped in old_set.difference(&new_set) {
                        widened.push(format!(
                            "Human approver `{dropped}` REMOVED from `{name}`."
                        ));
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
                vec!["No budgets, approvers, capabilities, or privacy exits changed.".to_string()],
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
        let mut out = format!(
            "TRUST DIFF · `{}`\nStatus: {status}\n",
            self.workflow
        );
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
}

// ═══════════════════════════════════════════════════════════════════════════════
// 3. HOST EFFECT INTERPRETER (`Gate` — metered spend + human holds + stratified audit)
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone)]
pub enum Effect {
    RootsignalResearch {
        query: Public<String>,
        metered_micro_usd: u64,
    },
    UnplugSynthesize {
        prompt_summary: String,
        metered_micro_usd: u64,
    },
    UnplugMintEdition {
        space_id: String,
        approved_by: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateOutcome {
    Executed { spent_micro_usd: u64, remaining_micro_usd: u64 },
    HeldForHumanApproval { capability: String, required_approvers: Vec<String> },
    HeldForStratifiedAudit { capability: String, sample_bucket: u32 },
    Denied(String),
}

pub struct Gate {
    manifest: TrustManifest,
    spent_micro_usd: u64,
}

impl Gate {
    /// Fail-closed startup: refuses to boot if `trust.toml` widens beyond signed `trust.lock`!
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

    pub fn execute(&mut self, effect: &Effect, audit_roll_0_to_99: u32) -> GateOutcome {
        let (cap_name, metered, approver) = match effect {
            Effect::RootsignalResearch { metered_micro_usd, .. } => ("rootsignal_research", *metered_micro_usd, None),
            Effect::UnplugSynthesize { metered_micro_usd, .. } => ("unplug_synthesize", *metered_micro_usd, None),
            Effect::UnplugMintEdition { approved_by, .. } => ("unplug_mint_edition", 0, approved_by.as_deref()),
        };

        let Some(cap) = self.manifest.capabilities.get(cap_name) else {
            return GateOutcome::Denied(format!("undeclared capability `{cap_name}`"));
        };
        if metered > cap.max_call_micro_usd {
            return GateOutcome::Denied(format!(
                "`{cap_name}` metered spend ${:.2} exceeds per-call cap ${:.2}",
                metered as f64 / 1e6,
                cap.max_call_micro_usd as f64 / 1e6
            ));
        }
        if self.spent_micro_usd.saturating_add(metered) > self.manifest.max_budget_micro_usd {
            return GateOutcome::Denied(format!(
                "total metered spend ${:.2} would exceed run ceiling ${:.2}",
                (self.spent_micro_usd + metered) as f64 / 1e6,
                self.manifest.max_budget_micro_usd as f64 / 1e6
            ));
        }
        if cap.irreversible || !cap.approvers.is_empty() {
            match approver {
                Some(a) if cap.approvers.iter().any(|allowed| allowed == a) => {}
                Some(a) => {
                    return GateOutcome::Denied(format!(
                        "approver `{a}` is not authorized for `{cap_name}` (allowed: {:?})",
                        cap.approvers
                    ));
                }
                None => {
                    return GateOutcome::HeldForHumanApproval {
                        capability: cap_name.into(),
                        required_approvers: cap.approvers.clone(),
                    };
                }
            }
        } else if audit_roll_0_to_99 < self.manifest.stratified_audit_pct {
            // Permanent stratified random audit — silence NEVER counts as approval!
            return GateOutcome::HeldForStratifiedAudit {
                capability: cap_name.into(),
                sample_bucket: audit_roll_0_to_99,
            };
        }

        self.spent_micro_usd += metered;
        GateOutcome::Executed {
            spent_micro_usd: self.spent_micro_usd,
            remaining_micro_usd: self.manifest.max_budget_micro_usd - self.spent_micro_usd,
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 4. `shared::bar` — SPAN-AWARE RUST OUTPUT CHECKS + PROMPT FRAGMENTS (NO DSL!)
// ═══════════════════════════════════════════════════════════════════════════════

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

/// Removes quoted spans (`"..."` and `“...”`) so verbatim quotes containing em-dashes
/// or colorful source language NEVER create unsatisfiable conflicts with house-style rules!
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

#[derive(Debug, Clone)]
pub struct BarFlag {
    pub rule: &'static str,
    pub site: String,
    pub page: String,
    pub detail: String,
}

/// Positive, concrete prompt fragments (spliced into hand-written prompts, avoiding negative priming).
pub fn style_prompt_fragments() -> Vec<&'static str> {
    vec![
        "Use short, plain spoken words; end sentences with full stops or commas.",
        "Keep every story headline under 80 characters (target <= 55 chars) with no trailing period.",
        "State facts directly about the subject; attribute claims to named people or outlets.",
        "Write one turn of events per sentence.",
    ]
}

/// Evaluates ONE rendered Unplug page JSON (`library/screen/*.pages.json` format) using span-aware `shared::bar` checks.
pub fn audit_unplug_page(site_name: &str, page: &serde_json::Value) -> Vec<BarFlag> {
    let mut flags = Vec::new();
    let path = page["path"].as_str().unwrap_or("/").to_string();

    let mut seen_urls = BTreeSet::new();
    let sections = page["props"]["sections"].as_array().cloned().unwrap_or_default();

    // Check 1: Front nav cap <= 6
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
        // Collect all item arrays inside section props (`items.items`, `lead.items`, etc.)
        let mut item_lists: Vec<&serde_json::Value> = Vec::new();
        if let Some(obj) = sp.as_object() {
            for (_k, v) in obj {
                if let Some(arr) = v.get("items").and_then(|x| x.as_array()) {
                    item_lists.extend(arr.iter());
                }
            }
        }
        // Check 2: Empty rendered section (Rule 19: nothing empty may show!)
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

        // Check 3: Items — duplicate URL across page (`once: true`), headline length (> 80 chars), span-aware slop/em-dash/meta-talk
        for item in item_lists {
            let p = &item["props"];
            if let Some(url) = p["url"].as_str() {
                if !url.is_empty() && !seen_urls.insert(url.to_string()) {
                    flags.push(BarFlag {
                        rule: "BAR-DUP-URL",
                        site: site_name.into(),
                        page: path.clone(),
                        detail: format!("duplicate URL `{url}` on page"),
                    });
                }
            }
            if let Some(title) = p["title"].as_str() {
                let len = title.chars().count();
                if len > 80 {
                    flags.push(BarFlag {
                        rule: "BAR-TITLE-OVER80",
                        site: site_name.into(),
                        page: path.clone(),
                        detail: format!("title `{}` is {len} chars (> 80)", title.chars().take(60).collect::<String>()),
                    });
                }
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
                            detail: format!("unquoted em-dash in `{text_key}`: \"{}\"", raw.chars().take(75).collect::<String>()),
                        });
                    }
                    for w in SLOP_LEXICON {
                        if low.split(|c: char| !c.is_alphanumeric() && c != '-').any(|tok| tok == *w) {
                            flags.push(BarFlag {
                                rule: "BAR-SLOP",
                                site: site_name.into(),
                                page: path.clone(),
                                detail: format!("banned slop word `{w}` in `{text_key}`: \"{}\"", raw.chars().take(75).collect::<String>()),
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

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_TOML: &str = include_str!("../../../trust.toml");

    #[test]
    fn gate_enforces_lockfile_metered_budget_irreversible_and_stratified_audit() {
        let m = TrustManifest::from_toml(BASE_TOML).expect("valid trust.toml");
        let lock = m.to_lockfile("craig", "secret-key");

        // Widening budget without re-signing fails closed at startup!
        let widened = BASE_TOML.replace("2500000", "9000000");
        assert!(Gate::open_fail_closed(&widened, &lock, Some("secret-key")).is_err());

        // Narrowing budget passes automatically without re-signing!
        let narrowed = BASE_TOML.replace("2500000", "1500000");
        let mut gate = Gate::open_fail_closed(&narrowed, &lock, Some("secret-key")).expect("narrowed passes");

        // Stratified random audit catches roll < 10% (silence never approves!)
        let q = Effect::RootsignalResearch { query: Public::new("sourdough".into()), metered_micro_usd: 500_000 };
        assert!(matches!(gate.execute(&q, 3), GateOutcome::HeldForStratifiedAudit { sample_bucket: 3, .. }));

        // Roll >= 10% executes & meters real spend
        assert_eq!(
            gate.execute(&q, 50),
            GateOutcome::Executed { spent_micro_usd: 500_000, remaining_micro_usd: 1_000_000 }
        );

        // Exceeding metered per-call cap ($1.00) is denied loudly!
        let over = Effect::RootsignalResearch { query: Public::new("big".into()), metered_micro_usd: 1_200_000 };
        assert!(matches!(gate.execute(&over, 50), GateOutcome::Denied(_)));

        // Irreversible mint_edition WITHOUT human approval is HELD (never auto-passed!)
        let unapproved = Effect::UnplugMintEdition { space_id: "sourdough".into(), approved_by: None };
        assert!(matches!(gate.execute(&unapproved, 99), GateOutcome::HeldForHumanApproval { .. }));

        // With Tim's approval, irreversible mint executes cleanly
        let approved = Effect::UnplugMintEdition { space_id: "sourdough".into(), approved_by: Some("tim".into()) };
        assert!(matches!(gate.execute(&approved, 99), GateOutcome::Executed { .. }));
    }

    #[test]
    fn strip_quoted_spans_exempts_emdash_inside_verbatim_quotes() {
        let s = "Maurizio Leo wrote \"keep it warm — 74°F to 82°F\" in his guide.";
        let stripped = strip_quoted_spans(s);
        assert!(!stripped.contains('—'));
    }
}
