//! Pure canonical emitters for `.rail` v0.2:
//! - Airlock `trust.toml` (fail-closed policy compilation with zero silent drops)
//! - Canonical `topology.v1.json` binding plan (consumed by external UI/platform adapters)
//!
//! Target-specific UI codegen (Metal DOM, React, SwiftUI, Compose) lives strictly in
//! external replaceable adapters, NEVER inside `airail-core`.

use crate::ast::*;
use crate::checker::{Diagnostic, Severity};
use crate::json::escape_json;
use std::collections::BTreeSet;

/// Deterministic 64-bit FNV-1a hex digest (zero external dependencies).
pub fn fnv1a64_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("fnv1a64:{hash:016x}")
}

/// Compile `.rail` capability, taint, and classification declarations into an Airlock v1 `trust.toml`.
///
/// Policy compilation fidelity rules:
/// 1. Spend `period` is NEVER silently dropped: known periods normalize to conservative daily micro-USD;
///    unknown periods fail compilation (`RAIL-POLICY-UNSUPPORTED-PERIOD`).
/// 2. Multiple budget caps sum cleanly instead of overwriting each other.
/// 3. `taint untrusted:` compiles to `untrusted_inbound = true`; `classify secret:` / `classify pii:`
///    compiles to `private_data = true`.
/// 4. Combining `untrusted_inbound`, `private_data`, and unmediated outbound egress (`http allow_domains`
///    or unapproved `public` capability) fails compilation (`RAIL-POLICY-LETHAL-TRIFECTA`), matching
///    Airlock's own runtime invariant.
/// 5. Wildcard egress domains (`*`) fail compilation (`RAIL-POLICY-WILDCARD-DOMAIN`).
pub fn emit_airlock_trust_toml(rail: &RailFile, source_text: &str) -> Result<String, Vec<Diagnostic>> {
    let mut diags: Vec<Diagnostic> = Vec::new();
    let mut domains: BTreeSet<String> = BTreeSet::new();
    let mut total_budget_micro_usd: u64 = 0;
    let mut has_explicit_budget = false;
    let mut untrusted_inbound = false;
    let mut private_data = false;
    let mut local_only = false;
    let mut cap_entries: Vec<(String, String, bool, u64)> = Vec::new();

    for cap in &rail.caps {
        match cap {
            CapItem::Taint { label, .. } => {
                if label == "untrusted" {
                    untrusted_inbound = true;
                }
            }
            CapItem::Classify { level, .. } => {
                if matches!(level, ClassifyLevel::Secret | ClassifyLevel::Pii) {
                    private_data = true;
                }
            }
            CapItem::Forbid { .. } => {}
            CapItem::Resource { kind, name, attrs, span } => {
                let cap_id = name.clone().unwrap_or_else(|| kind.clone());
                let mut call_cap: u64 = 0;

                if attrs.get("local_only") == Some(&Value::Bool(true))
                    || attrs.get("local") == Some(&Value::Bool(true))
                {
                    local_only = true;
                }

                if let Some(val) = attrs.get("max") {
                    match val {
                        Value::Money { amount_micro_usd, period, raw } => {
                            match money_to_daily_micro_usd(*amount_micro_usd, period.as_deref()) {
                                Ok(daily_micro_usd) => {
                                    has_explicit_budget = true;
                                    total_budget_micro_usd =
                                        total_budget_micro_usd.saturating_add(daily_micro_usd);
                                    call_cap = (*amount_micro_usd).min(daily_micro_usd);
                                }
                                Err(msg) => {
                                    diags.push(Diagnostic {
                                        code: "RAIL-POLICY-UNSUPPORTED-PERIOD",
                                        severity: Severity::Error,
                                        message: format!(
                                            "cap '{cap_id}' declares `max: {raw}`: {msg}"
                                        ),
                                        line: span.line,
                                        subject: Some(cap_id.clone()),
                                        target: Some(raw.clone()),
                                        evidence: Some(format!("cap.{cap_id}.max")),
                                    });
                                }
                            }
                        }
                        other => {
                            diags.push(Diagnostic {
                                code: "RAIL-POLICY-INVALID-CAP",
                                severity: Severity::Error,
                                message: format!(
                                    "cap '{cap_id}' `max` must be a Money literal (got `{}`)",
                                    other.display()
                                ),
                                line: span.line,
                                subject: Some(cap_id.clone()),
                                target: Some(other.display()),
                                evidence: Some(format!("cap.{cap_id}.max")),
                            });
                        }
                    }
                }

                // Only explicit `http` capabilities grant raw outbound `fence.allow_domains`.
                // Host-brokered capabilities (like `llm`) execute via Airlock capability gates,
                // never raw sandbox egress.
                if kind == "http"
                    && let Some(list) = attrs.get("allow").and_then(Value::as_string_list) {
                        for d in list {
                            if d.contains('*') || d.trim().is_empty() {
                                diags.push(Diagnostic {
                                    code: "RAIL-POLICY-WILDCARD-DOMAIN",
                                    severity: Severity::Error,
                                    message: format!(
                                        "cap '{cap_id}' cannot allow wildcard or empty domain '{d}'"
                                    ),
                                    line: span.line,
                                    subject: Some(cap_id.clone()),
                                    target: Some(d),
                                    evidence: Some(format!("cap.{cap_id}.allow")),
                                });
                            } else {
                                domains.insert(d);
                            }
                        }
                    }

                let irreversible = attrs.get("irreversible") == Some(&Value::Bool(true));
                let egress_label = if irreversible {
                    "public".to_string()
                } else {
                    "workspace".to_string()
                };
                if kind != "limits" && kind != "budget" && kind != "store" {
                    cap_entries.push((cap_id, egress_label, irreversible, call_cap));
                }
            }
        }
    }

    let has_external_domains = !domains.is_empty();
    let has_unapproved_public = cap_entries
        .iter()
        .any(|(_, egress, irrev, _)| egress == "public" && !*irrev);

    if local_only && (has_external_domains || has_unapproved_public) {
        diags.push(Diagnostic {
            code: "RAIL-POLICY-LOCAL-ONLY",
            severity: Severity::Error,
            message: "local_only policy forbids outbound `http` allow_domains or unapproved public egress".into(),
            line: rail.span.line,
            subject: Some(rail.name.clone()),
            target: None,
            evidence: Some("trust.local_only".into()),
        });
    }

    if untrusted_inbound && private_data && (has_external_domains || has_unapproved_public) {
        diags.push(Diagnostic {
            code: "RAIL-POLICY-LETHAL-TRIFECTA",
            severity: Severity::Error,
            message: "Lethal Trifecta: a single cage cannot combine `taint untrusted`, `classify secret/pii`, and unmediated outbound `http` egress; split into separate cages or broker through an irreversible approval gate".into(),
            line: rail.span.line,
            subject: Some(rail.name.clone()),
            target: Some(domains.iter().cloned().collect::<Vec<_>>().join(",")),
            evidence: Some("trust.lethal_trifecta".into()),
        });
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    let budget_micro_usd = if has_explicit_budget {
        total_budget_micro_usd.max(1)
    } else {
        1_000_000 // $1.00 conservative default when no explicit money cap is declared
    };

    let digest = fnv1a64_hex(source_text);
    let mut out = String::new();
    out.push_str(&format!(
        "# Auto-generated from {}.rail ({digest}) by Air Rail v{} (`rail build`)\n",
        rail.name,
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str("version = 1\n");
    out.push_str(&format!("workflow = {}\n", escape_json(&rail.name)));
    out.push_str(&format!("max_budget_micro_usd = {budget_micro_usd}\n"));
    out.push_str("stratified_audit_pct = 10\n");
    out.push_str("allowed_declassify_sites = 0\n");
    if local_only {
        out.push_str("local_only = true\n");
    }
    if untrusted_inbound {
        out.push_str("untrusted_inbound = true\n");
    }
    if private_data {
        out.push_str("private_data = true\n");
    }
    out.push('\n');

    if cap_entries.is_empty() {
        out.push_str("[capabilities.local_step]\n");
        out.push_str("egress_label = \"workspace\"\n");
        out.push_str("irreversible = false\n");
        out.push_str("approvers = []\n");
        out.push_str("max_call_micro_usd = 0\n\n");
    } else {
        for (cap_id, egress_label, irreversible, call_cap) in cap_entries {
            out.push_str(&format!("[capabilities.{cap_id}]\n"));
            out.push_str(&format!("egress_label = {}\n", escape_json(&egress_label)));
            out.push_str(&format!(
                "irreversible = {}\n",
                if irreversible { "true" } else { "false" }
            ));
            if irreversible {
                out.push_str("approvers = [\"operator\"]\n");
                out.push_str("quorum = 1\n");
                out.push_str("channels = [\"sidecar:curtain\"]\n");
                out.push_str("ttl = \"24h\"\n");
            } else {
                out.push_str("approvers = []\n");
            }
            out.push_str(&format!("max_call_micro_usd = {call_cap}\n\n"));
        }
    }

    let dom_list: Vec<String> = domains.iter().map(|d| escape_json(d)).collect();
    out.push_str("[fence]\n");
    out.push_str("fail_closed = true\n");
    out.push_str("rw_paths = [\"./workspace\"]\n");
    out.push_str("hide_globs = [\".env\", \".env.*\", \"*.key\", \"*.pem\"]\n");
    out.push_str("forbid_paths = [\"$HOME/.ssh\", \"$HOME/Documents\", \"$HOME/Library/Keychains\", \"/Volumes\"]\n");
    out.push_str(&format!("allow_domains = [{}]\n", dom_list.join(", ")));
    out.push_str("deny_desktop = [\"clipboard\", \"screen_capture\", \"accessibility\"]\n");
    Ok(out)
}

/// Emit the canonical, target-agnostic `topology.v1.json` binding plan.
/// Consumed by external adapters (`dotwork rail-scaffold`, `dotwork rail-mounts`, SwiftUI/Compose/Metal).
pub fn emit_topology_json(rail: &RailFile, source_text: &str) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema\": \"topology.v1\",\n");
    out.push_str(&format!(
        "  \"producer\": \"airail-core/{}\",\n",
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str(&format!("  \"source_digest\": {},\n", escape_json(&fnv1a64_hex(source_text))));
    out.push_str(&format!("  \"name\": {},\n", escape_json(&rail.name)));
    out.push_str(&format!("  \"version\": {},\n", escape_json(&rail.version)));
    out.push_str(&format!("  \"host\": {},\n", escape_json(&rail.host)));
    out.push_str(&format!("  \"mode\": {},\n", escape_json(rail.mode.as_str())));
    let layers: Vec<String> = rail.layers.iter().map(|l| escape_json(l)).collect();
    out.push_str(&format!("  \"layers\": [{}],\n", layers.join(", ")));
    let organs: Vec<String> = rail
        .organs
        .iter()
        .map(|o| {
            let allow: Vec<String> = o.allow().iter().map(|s| escape_json(s)).collect();
            let dev_allow: Vec<String> = o.dev_allow().iter().map(|s| escape_json(s)).collect();
            let reaches: Vec<String> = o.reaches().iter().map(|s| escape_json(s)).collect();
            format!(
                "{{ \"name\": {}, \"kind\": {}, \"layer\": {}, \"allow\": [{}], \"dev_allow\": [{}], \"reaches\": [{}] }}",
                escape_json(&o.name),
                escape_json(o.modifier.as_str()),
                o.layer().map(escape_json).unwrap_or_else(|| "null".into()),
                allow.join(", "),
                dev_allow.join(", "),
                reaches.join(", ")
            )
        })
        .collect();
    out.push_str(&format!("  \"organs\": [{}],\n", organs.join(", ")));

    let mounts: Vec<String> = rail
        .mounts
        .iter()
        .map(|m| {
            let mut variants = Vec::new();
            let mut slots = Vec::new();
            let mut surfaces = Vec::new();
            let mut lists = Vec::new();
            let mut inputs = Vec::new();
            let mut events = Vec::new();
            for item in &m.items {
                match item {
                    MountItem::Variant { name, from, partial, .. } => variants.push(format!(
                        "{{ \"name\": {}, \"from\": {}, \"exhaustive\": {} }}",
                        escape_json(name),
                        escape_json(from),
                        if *partial { "false" } else { "true" }
                    )),
                    MountItem::Slot { name, from, .. } => slots.push(format!(
                        "{{ \"name\": {}, \"from\": {} }}",
                        escape_json(name),
                        escape_json(from)
                    )),
                    MountItem::Surface { name, from, .. } => surfaces.push(format!(
                        "{{ \"name\": {}, \"from\": {} }}",
                        escape_json(name),
                        escape_json(from)
                    )),
                    MountItem::List { slot, from, key, component, .. } => lists.push(format!(
                        "{{ \"slot\": {}, \"from\": {}, \"key\": {}, \"component\": {} }}",
                        escape_json(slot),
                        escape_json(from),
                        escape_json(key),
                        escape_json(component)
                    )),
                    MountItem::Input { node, from, event, send, .. } => inputs.push(format!(
                        "{{ \"node\": {}, \"from\": {}, \"event\": {}, \"send\": {} }}",
                        escape_json(node),
                        escape_json(from),
                        escape_json(event),
                        escape_json(send)
                    )),
                    MountItem::Event { node_event, send, always_enabled, .. } => {
                        let mut parts = node_event.split('.');
                        let node = parts.next().unwrap_or(node_event);
                        let ev = parts.next().unwrap_or("click");
                        events.push(format!(
                            "{{ \"node\": {}, \"event\": {}, \"send\": {}, \"auto_disable\": {} }}",
                            escape_json(node),
                            escape_json(ev),
                            escape_json(send),
                            if *always_enabled { "false" } else { "true" }
                        ));
                    }
                }
            }
            format!(
                "{{ \"component\": {}, \"machine\": {}, \"variants\": [{}], \"slots\": [{}], \"surfaces\": [{}], \"lists\": [{}], \"inputs\": [{}], \"events\": [{}] }}",
                escape_json(&m.component),
                escape_json(&m.machine_path),
                variants.join(", "),
                slots.join(", "),
                surfaces.join(", "),
                lists.join(", "),
                inputs.join(", "),
                events.join(", ")
            )
        })
        .collect();
    out.push_str(&format!("  \"mounts\": [{}],\n", mounts.join(", ")));
    out.push_str(&format!("  \"always\": {}\n", rail.always.len()));
    out.push_str("}\n");
    out
}
