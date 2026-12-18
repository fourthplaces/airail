//! Pure canonical emitters for `.rail` v0.2:
//! - Airlock `trust.toml` (fail-closed policy compilation with zero silent drops)
//! - Canonical `topology.v1.json` binding plan (consumed by external UI/platform adapters)
//!
//! Target-specific UI codegen (Metal DOM, React, SwiftUI, Compose) lives strictly in
//! external replaceable adapters, NEVER inside `airail-core`.

use crate::ast::*;
use crate::checker::{Diagnostic, Severity};
use crate::json::escape_json;
use std::collections::{BTreeMap, BTreeSet};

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
    emit_airlock_trust_toml_with_protected(rail, source_text, &[])
}

pub fn emit_airlock_trust_toml_with_protected(
    rail: &RailFile,
    source_text: &str,
    protected_files: &[&str],
) -> Result<String, Vec<Diagnostic>> {
    let mut diags: Vec<Diagnostic> = Vec::new();
    let mut domains: BTreeSet<String> = BTreeSet::new();
    let mut rw_paths: BTreeSet<String> = BTreeSet::new();
    let mut has_explicit_fs_cap = false;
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

                if kind == "fs_workspace" {
                    has_explicit_fs_cap = true;
                    let is_read_only = attrs
                        .get("mode")
                        .and_then(Value::as_ident_or_str)
                        .is_some_and(|m| m == "read" || m == "ro");
                    if !is_read_only {
                        let declared_paths = attrs
                            .get("rw_paths")
                            .or_else(|| attrs.get("paths"))
                            .and_then(Value::as_string_list)
                            .unwrap_or_default();
                        if declared_paths.is_empty() {
                            rw_paths.insert("./workspace".to_string());
                        } else {
                            for p in declared_paths {
                                if !p.trim().is_empty() {
                                    rw_paths.insert(p);
                                }
                            }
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
    if !protected_files.is_empty() {
        let pf_list: Vec<String> = protected_files.iter().map(|p| escape_json(p)).collect();
        out.push_str(&format!("protected_files = [{}]\n", pf_list.join(", ")));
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
    let rw_list: Vec<String> = if has_explicit_fs_cap {
        rw_paths.iter().map(|p| escape_json(p)).collect()
    } else {
        vec!["\"./workspace\"".to_string()]
    };
    out.push_str("[fence]\n");
    out.push_str("fail_closed = true\n");
    out.push_str(&format!("rw_paths = [{}]\n", rw_list.join(", ")));
    out.push_str("hide_globs = [\".env\", \".env.*\", \"*.key\", \"*.pem\"]\n");
    out.push_str("forbid_paths = [\"$HOME/.ssh\", \"$HOME/Documents\", \"$HOME/Library/Keychains\", \"/Volumes\"]\n");
    out.push_str(&format!("allow_domains = [{}]\n", dom_list.join(", ")));
    out.push_str("deny_desktop = [\"clipboard\", \"screen_capture\", \"accessibility\"]\n");
    Ok(out)
}

fn valid_sql_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn extract_owner_column(attrs: &BTreeMap<String, Value>) -> Option<String> {
    if let Some(scope) = attrs.get("scope") {
        match scope {
            Value::Call { name, args } if name == "owner" || name == "tenant" => {
                if let Some((_, val)) = args.first()
                    && let Some(col) = val.as_ident_or_str()
                {
                    return Some(col.to_string());
                }
            }
            other => {
                if let Some(col) = other.as_ident_or_str() {
                    return Some(col.to_string());
                }
            }
        }
    }
    if let Some(part) = attrs.get("partition_by")
        && let Some(col) = part.as_ident_or_str()
    {
        return Some(col.to_string());
    }
    None
}

/// Emit canonical `store_policy.json` matching `airlock_gate::StorePolicy` (schema_version = 1)
/// directly from `.rail` `cap { store ... }` declarations.
/// Returns `Ok(None)` when the rail declares no scoped `store` tables.
pub fn emit_store_policy_json(rail: &RailFile) -> Result<Option<String>, Vec<Diagnostic>> {
    struct EmittedTable {
        table: String,
        owner_column: String,
        cas_column: Option<String>,
        allow_delete: bool,
    }

    let mut tables: BTreeMap<String, EmittedTable> = BTreeMap::new();
    let mut diags: Vec<Diagnostic> = Vec::new();

    for cap in &rail.caps {
        let CapItem::Resource {
            kind,
            name,
            attrs,
            span,
        } = cap
        else {
            continue;
        };
        if kind != "store" {
            continue;
        }
        let table = attrs
            .get("table")
            .and_then(Value::as_ident_or_str)
            .or(name.as_deref())
            .unwrap_or("default")
            .to_string();
        if !valid_sql_ident(&table) {
            diags.push(Diagnostic::err_id(
                "RAIL-STORE-IDENT",
                span.line,
                &table,
                None,
                format!("store:{table}:invalid_table_ident"),
                format!("store table `{table}` must be a valid SQL identifier `[A-Za-z_][A-Za-z0-9_]*`"),
            ));
            continue;
        }
        let Some(owner_column) = extract_owner_column(attrs) else {
            if attrs.contains_key("write") {
                continue;
            }
            if rail.mode == RailMode::Closed {
                diags.push(Diagnostic::err_id(
                    "RAIL-STORE-OWNER",
                    span.line,
                    &table,
                    None,
                    format!("store:{table}:missing_owner_column"),
                    format!("store table `{table}` must declare `scope: owner(<col>)` or `partition_by: <col>` to emit Airlock StorePolicy"),
                ));
            }
            continue;
        };
        if !valid_sql_ident(&owner_column) {
            diags.push(Diagnostic::err_id(
                "RAIL-STORE-IDENT",
                span.line,
                &table,
                Some(owner_column.clone()),
                format!("store:{table}:invalid_owner_ident"),
                format!("store owner column `{owner_column}` must be a valid SQL identifier"),
            ));
            continue;
        }
        let cas_column = attrs
            .get("cas")
            .and_then(Value::as_ident_or_str)
            .map(ToString::to_string);
        if let Some(cas) = &cas_column
            && !valid_sql_ident(cas)
        {
            diags.push(Diagnostic::err_id(
                "RAIL-STORE-IDENT",
                span.line,
                &table,
                Some(cas.to_string()),
                format!("store:{table}:invalid_cas_ident"),
                format!("store CAS column `{cas}` must be a valid SQL identifier"),
            ));
            continue;
        }
        let allow_delete = attrs.get("allow_delete") == Some(&Value::Bool(true));
        if tables.contains_key(&table) {
            diags.push(Diagnostic::err_id(
                "RAIL-STORE-DUPLICATE",
                span.line,
                &table,
                None,
                format!("store:{table}:duplicate"),
                format!("duplicate `store` capability targeting table `{table}`; declare each table once"),
            ));
            continue;
        }
        tables.insert(
            table.clone(),
            EmittedTable {
                table,
                owner_column,
                cas_column,
                allow_delete,
            },
        );
    }

    if !diags.is_empty() {
        return Err(diags);
    }
    if tables.is_empty() {
        return Ok(None);
    }

    let mut out = String::from("{\n  \"schema_version\": 1,\n  \"tables\": {\n");
    for (idx, (_, t)) in tables.iter().enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        }
        out.push_str(&format!(
            "    {}: {{\n      \"table\": {},\n      \"owner_column\": {}",
            escape_json(&t.table),
            escape_json(&t.table),
            escape_json(&t.owner_column),
        ));
        if let Some(cas) = &t.cas_column {
            out.push_str(&format!(",\n      \"cas_column\": {}", escape_json(cas)));
        }
        out.push_str(&format!(
            ",\n      \"allow_delete\": {}\n    }}",
            if t.allow_delete { "true" } else { "false" }
        ));
    }
    out.push_str("\n  }\n}\n");
    Ok(Some(out))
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

    let mut taints = Vec::new();
    let mut classifications = Vec::new();
    for cap in &rail.caps {
        match cap {
            CapItem::Taint { label, paths, .. } => {
                let ps: Vec<String> = paths.iter().map(|p| escape_json(p)).collect();
                taints.push(format!(
                    "{{ \"label\": {}, \"paths\": [{}] }}",
                    escape_json(label),
                    ps.join(", ")
                ));
            }
            CapItem::Classify { level, paths, .. } => {
                let ps: Vec<String> = paths.iter().map(|p| escape_json(p)).collect();
                classifications.push(format!(
                    "{{ \"level\": {}, \"paths\": [{}] }}",
                    escape_json(level.as_str()),
                    ps.join(", ")
                ));
            }
            _ => {}
        }
    }
    out.push_str(&format!("  \"taints\": [{}],\n", taints.join(", ")));
    out.push_str(&format!("  \"classifications\": [{}],\n", classifications.join(", ")));

    let mounts: Vec<String> = rail.mounts.iter().map(emit_mount_json).collect();
    out.push_str(&format!("  \"mounts\": [{}],\n", mounts.join(", ")));
    out.push_str(&format!("  \"always\": {}\n", rail.always.len()));
    out.push_str("}\n");
    out
}

fn emit_fact_arg_json(arg: &FactArg) -> String {
    match (&arg.name, &arg.value) {
        (None, FactArgValue::Path(p)) => escape_json(p),
        (name_opt, val) => {
            let name_field = match name_opt {
                Some(n) => format!("\"name\": {}, ", escape_json(n)),
                None => String::new(),
            };
            match val {
                FactArgValue::Path(p) => {
                    format!("{{ {name_field}\"kind\": \"path\", \"value\": {} }}", escape_json(p))
                }
                FactArgValue::Str(s) => {
                    format!("{{ {name_field}\"kind\": \"str\", \"value\": {} }}", escape_json(s))
                }
                FactArgValue::Int(n) => {
                    format!("{{ {name_field}\"kind\": \"num\", \"value\": {n} }}")
                }
                FactArgValue::Float(f) => {
                    format!("{{ {name_field}\"kind\": \"num\", \"value\": {f} }}")
                }
                FactArgValue::Bool(b) => {
                    format!("{{ {name_field}\"kind\": \"bool\", \"value\": {b} }}")
                }
            }
        }
    }
}

fn emit_mount_json(m: &MountBlock) -> String {
    let mut bindings = Vec::new();
    let mut signals = Vec::new();
    let mut eaches = Vec::new();
    let mut submounts = Vec::new();

    for item in &m.items {
        match item {
            MountItem::Binding { port, from, .. } => {
                bindings.push(format!(
                    "{{ \"port\": {}, \"from\": {} }}",
                    escape_json(port),
                    escape_json(from)
                ));
            }
            MountItem::Signal { signal, call, always_enabled, .. } => {
                let args: Vec<String> = call.args.iter().map(emit_fact_arg_json).collect();
                signals.push(format!(
                    "{{ \"signal\": {}, \"send\": {}, \"args\": [{}], \"auto_disable\": {} }}",
                    escape_json(signal),
                    escape_json(&call.fact),
                    args.join(", "),
                    if *always_enabled { "false" } else { "true" }
                ));
            }
            MountItem::Each { port, from, key, match_field, arms, .. } => {
                let arms_json: Vec<String> = arms
                    .iter()
                    .map(|arm| {
                        let ab: Vec<String> = arm
                            .body
                            .bindings
                            .iter()
                            .map(|b| {
                                format!(
                                    "{{ \"port\": {}, \"from\": {} }}",
                                    escape_json(&b.port),
                                    escape_json(&b.from)
                                )
                            })
                            .collect();
                        let asig: Vec<String> = arm
                            .body
                            .signals
                            .iter()
                            .map(|s| {
                                let args: Vec<String> =
                                    s.call.args.iter().map(emit_fact_arg_json).collect();
                                format!(
                                    "{{ \"signal\": {}, \"send\": {}, \"args\": [{}], \"auto_disable\": {} }}",
                                    escape_json(&s.signal),
                                    escape_json(&s.call.fact),
                                    args.join(", "),
                                    if s.always_enabled { "false" } else { "true" }
                                )
                            })
                            .collect();
                        format!(
                            "{{ \"tag\": {}, \"target\": {}, \"bindings\": [{}], \"signals\": [{}] }}",
                            arm.tag.as_deref().map(escape_json).unwrap_or_else(|| "null".into()),
                            escape_json(&arm.target),
                            ab.join(", "),
                            asig.join(", ")
                        )
                    })
                    .collect();
                eaches.push(format!(
                    "{{ \"port\": {}, \"from\": {}, \"key\": {}, \"match_field\": {}, \"arms\": [{}] }}",
                    escape_json(port),
                    escape_json(from),
                    escape_json(key),
                    match_field.as_deref().map(escape_json).unwrap_or_else(|| "null".into()),
                    arms_json.join(", ")
                ));
            }
            MountItem::SubMount(sub) => {
                submounts.push(format!(
                    "{{ \"port\": {}, \"kind\": \"always\", \"from\": null, \"cases\": [{{ \"tag\": null, \"mount\": {} }}] }}",
                    sub.at.as_deref().map(escape_json).unwrap_or_else(|| "null".into()),
                    emit_mount_json(sub)
                ));
            }
            MountItem::WhenMount { from, mount, .. } => {
                submounts.push(format!(
                    "{{ \"port\": {}, \"kind\": \"when\", \"from\": {}, \"cases\": [{{ \"tag\": null, \"mount\": {} }}] }}",
                    mount.at.as_deref().map(escape_json).unwrap_or_else(|| "null".into()),
                    escape_json(from),
                    emit_mount_json(mount)
                ));
            }
            MountItem::MatchMount { from, at, cases, .. } => {
                let cases_json: Vec<String> = cases
                    .iter()
                    .map(|c| {
                        format!(
                            "{{ \"tag\": {}, \"mount\": {} }}",
                            escape_json(&c.tag),
                            emit_mount_json(&c.mount)
                        )
                    })
                    .collect();
                submounts.push(format!(
                    "{{ \"port\": {}, \"kind\": \"match\", \"from\": {}, \"cases\": [{}] }}",
                    escape_json(at),
                    escape_json(from),
                    cases_json.join(", ")
                ));
            }
        }
    }

    let machines_json: Vec<String> = m.machines.iter().map(|mp| escape_json(mp)).collect();
    format!(
        "{{ \"component\": {}, \"machines\": [{}], \"at\": {}, \"bindings\": [{}], \"signals\": [{}], \"each\": [{}], \"submounts\": [{}] }}",
        escape_json(&m.component),
        machines_json.join(", "),
        m.at.as_deref().map(escape_json).unwrap_or_else(|| "null".into()),
        bindings.join(", "),
        signals.join(", "),
        eaches.join(", "),
        submounts.join(", ")
    )
}
