//! Static verification engine for `.rail` v0.2.
//!
//! Tri-state outcome contract:
//! - `Pass`: all required evidence established and zero violations detected.
//! - `Fail`: one or more architectural, mount, manifest, or policy violations demonstrated.
//! - `Incomplete`: required verification evidence was unavailable (MUST fail closed-mode checks).

use crate::ast::*;
use crate::emit;
use crate::json::Json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Incomplete,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Error => "FAIL",
            Severity::Incomplete => "INCOMPLETE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckOutcome {
    Pass,
    Fail,
    Incomplete,
}

impl CheckOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            CheckOutcome::Pass => "PASS",
            CheckOutcome::Fail => "FAIL",
            CheckOutcome::Incomplete => "INCOMPLETE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub severity: Severity,
    pub message: String,
    pub line: usize,
    pub subject: Option<String>,
    pub target: Option<String>,
    pub evidence: Option<String>,
}

impl Diagnostic {
    pub fn err(code: &'static str, line: usize, message: impl Into<String>) -> Self {
        Self {
            code,
            severity: Severity::Error,
            message: message.into(),
            line,
            subject: None,
            target: None,
            evidence: None,
        }
    }

    pub fn err_id(
        code: &'static str,
        line: usize,
        subject: impl Into<String>,
        target: Option<String>,
        evidence: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            severity: Severity::Error,
            message: message.into(),
            line,
            subject: Some(subject.into()),
            target,
            evidence: Some(evidence.into()),
        }
    }

    pub fn incomplete(
        code: &'static str,
        line: usize,
        evidence: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            severity: Severity::Incomplete,
            message: message.into(),
            line,
            subject: None,
            target: None,
            evidence: Some(evidence.into()),
        }
    }
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{}] ({}) line {}: {}",
            self.code,
            self.severity.as_str(),
            self.line,
            self.message
        )
    }
}

#[derive(Debug, Default)]
pub struct CheckContext {
    pub ui_manifests: Vec<Json>,
    pub machine_manifests: Vec<Json>,
    pub host_schema: Option<Json>,
    pub workspace_evidence: Option<Json>,
}

#[derive(Debug, Clone)]
pub struct CheckReport {
    pub outcome: CheckOutcome,
    pub diagnostics: Vec<Diagnostic>,
}

impl CheckReport {
    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics.iter().filter(|d| d.severity == Severity::Error)
    }
    pub fn incompletes(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics.iter().filter(|d| d.severity == Severity::Incomplete)
    }
}

pub fn check_rail(rail: &RailFile, ctx: &CheckContext) -> CheckReport {
    let mut diags = Vec::new();
    check_manifest_schemas(rail, ctx, &mut diags);
    check_completeness(rail, ctx, &mut diags);
    check_layers_and_organs(rail, &mut diags);
    check_caps_and_security(rail, ctx, &mut diags);
    check_routes_and_cascades(rail, &mut diags);
    check_mounts(rail, ctx, &mut diags);
    crate::laws::check_always_and_forbid_laws(rail, &mut diags);
    if let Err(policy_diags) = emit::emit_airlock_trust_toml(rail, "") {
        diags.extend(policy_diags);
    }
    if let Some(ev) = &ctx.workspace_evidence {
        diags.extend(crate::workspace::check_workspace_evidence(rail, ev));
    }

    let has_error = diags.iter().any(|d| d.severity == Severity::Error);
    let has_incomplete = diags.iter().any(|d| d.severity == Severity::Incomplete);
    let outcome = if has_error {
        CheckOutcome::Fail
    } else if has_incomplete {
        CheckOutcome::Incomplete
    } else {
        CheckOutcome::Pass
    };

    CheckReport { outcome, diagnostics: diags }
}

fn check_manifest_schemas(rail: &RailFile, ctx: &CheckContext, diags: &mut Vec<Diagnostic>) {
    for (idx, m) in ctx.ui_manifests.iter().enumerate() {
        if m.get("schema").and_then(Json::as_str) != Some("ui.manifest.v1") {
            diags.push(Diagnostic::err_id(
                "RAIL-MANIFEST-SCHEMA",
                rail.span.line,
                format!("ui_manifest[{idx}]"),
                Some("ui.manifest.v1".into()),
                format!("ui_manifest[{idx}].schema"),
                format!("ui manifest #{idx} is missing or has unsupported `schema` (expected \"ui.manifest.v1\")"),
            ));
        }
    }
    for (idx, m) in ctx.machine_manifests.iter().enumerate() {
        if m.get("schema").and_then(Json::as_str) != Some("machine.manifest.v1") {
            diags.push(Diagnostic::err_id(
                "RAIL-MANIFEST-SCHEMA",
                rail.span.line,
                format!("machine_manifest[{idx}]"),
                Some("machine.manifest.v1".into()),
                format!("machine_manifest[{idx}].schema"),
                format!("machine manifest #{idx} is missing or has unsupported `schema` (expected \"machine.manifest.v1\")"),
            ));
        }
    }
    if let Some(ev) = &ctx.workspace_evidence
        && ev.get("schema").and_then(Json::as_str) != Some("workspace.evidence.v1") {
            diags.push(Diagnostic::err_id(
                "RAIL-MANIFEST-SCHEMA",
                rail.span.line,
                "workspace_evidence",
                Some("workspace.evidence.v1".into()),
                "workspace_evidence.schema",
                "workspace evidence is missing or has unsupported `schema` (expected \"workspace.evidence.v1\")",
            ));
        }
}

/// Completeness check: in `mode: closed` (or `ratchet`), missing required evidence produces
/// `INCOMPLETE` rather than silently returning `PASS`.
fn check_completeness(rail: &RailFile, ctx: &CheckContext, diags: &mut Vec<Diagnostic>) {
    if rail.mode == RailMode::Advisory {
        return;
    }

    if !rail.mounts.is_empty() && ctx.ui_manifests.is_empty() {
        diags.push(Diagnostic::incomplete(
            "RAIL-INCOMPLETE-UI",
            rail.mounts[0].span.line,
            "missing:--ui",
            format!(
                "rail '{}' declares {} mount(s) in {} mode, but no `--ui` manifest (`ui.manifest.v1`) was supplied",
                rail.name,
                rail.mounts.len(),
                rail.mode.as_str()
            ),
        ));
    }

    if !rail.mounts.is_empty() && ctx.machine_manifests.is_empty() {
        diags.push(Diagnostic::incomplete(
            "RAIL-INCOMPLETE-MACHINE",
            rail.mounts[0].span.line,
            "missing:--machine",
            format!(
                "rail '{}' declares {} mount(s) in {} mode, but no `--machine` manifest (`machine.manifest.v1`) was supplied",
                rail.name,
                rail.mounts.len(),
                rail.mode.as_str()
            ),
        ));
    }

    let has_resource_caps = rail.caps.iter().any(|c| matches!(c, CapItem::Resource { .. }));
    if has_resource_caps && rail.host != "default/v1" && ctx.host_schema.is_none() {
        diags.push(Diagnostic::incomplete(
            "RAIL-INCOMPLETE-HOST-SCHEMA",
            rail.span.line,
            format!("missing:--host-schema:{}", rail.host),
            format!(
                "rail '{}' declares capabilities against host '{}' in {} mode, but no `--host-schema` was supplied",
                rail.name,
                rail.host,
                rail.mode.as_str()
            ),
        ));
    }

    if !rail.organs.is_empty() && ctx.workspace_evidence.is_none() {
        diags.push(Diagnostic::incomplete(
            "RAIL-INCOMPLETE-WORKSPACE",
            rail.organs[0].span.line,
            "missing:--workspace",
            format!(
                "rail '{}' declares {} organ(s) in {} mode, but no `--workspace` or `--evidence` was supplied",
                rail.name,
                rail.organs.len(),
                rail.mode.as_str()
            ),
        ));
    }
}

fn check_layers_and_organs(rail: &RailFile, diags: &mut Vec<Diagnostic>) {
    let layer_rank: BTreeMap<&str, usize> = rail
        .layers
        .iter()
        .enumerate()
        .map(|(i, l)| (l.as_str(), i))
        .collect();

    let mut by_name: BTreeMap<&str, &OrganDecl> = BTreeMap::new();
    for o in &rail.organs {
        if by_name.insert(o.name.as_str(), o).is_some() {
            diags.push(Diagnostic::err_id(
                "RAIL-ORG-DUP",
                o.span.line,
                &o.name,
                None,
                format!("organ:{}", o.name),
                format!("duplicate organ '{}'", o.name),
            ));
        }
    }

    for o in &rail.organs {
        if !rail.layers.is_empty() && o.modifier != OrganMod::Dev {
            match o.layer() {
                Some(l) if layer_rank.contains_key(l) => {}
                Some(l) => diags.push(Diagnostic::err_id(
                    "RAIL-LAYER-UNKNOWN",
                    o.span.line,
                    &o.name,
                    Some(l.to_string()),
                    format!("organ:{}:layer:{l}", o.name),
                    format!("organ '{}' declares unknown layer '{l}'", o.name),
                )),
                None => diags.push(Diagnostic::err_id(
                    "RAIL-LAYER-MISSING",
                    o.span.line,
                    &o.name,
                    None,
                    format!("organ:{}:layer:missing", o.name),
                    format!("organ '{}' must declare a layer when `layers [...]` is present", o.name),
                )),
            }
        }

        let prod_allow = o.allow();
        let dev_allow = o.dev_allow();
        let prod_set: BTreeSet<&str> = prod_allow.iter().map(String::as_str).collect();
        for d in &dev_allow {
            if prod_set.contains(d.as_str()) {
                diags.push(Diagnostic::err_id(
                    "RAIL-DEV-OVERLAP",
                    o.span.line,
                    &o.name,
                    Some(d.clone()),
                    format!("organ:{}:overlap:{d}", o.name),
                    format!("organ '{}' lists '{d}' in both `allow` and `dev_allow`", o.name),
                ));
            }
        }

        for dep in prod_allow.iter().chain(dev_allow.iter()) {
            let Some(target) = by_name.get(dep.as_str()) else {
                diags.push(Diagnostic::err_id(
                    "RAIL-DEP-UNKNOWN",
                    o.span.line,
                    &o.name,
                    Some(dep.clone()),
                    format!("organ:{}:unknown_dep:{dep}", o.name),
                    format!("organ '{}' allows unknown organ '{dep}'", o.name),
                ));
                continue;
            };
            if o.modifier != OrganMod::Dev && target.modifier == OrganMod::Dev {
                diags.push(Diagnostic::err_id(
                    "RAIL-DEV-LEAK",
                    o.span.line,
                    &o.name,
                    Some(dep.clone()),
                    format!("organ:{}:dev_leak:{dep}", o.name),
                    format!("runtime organ '{}' cannot depend on dev organ '{dep}'", o.name),
                ));
            }
            if o.modifier != OrganMod::App && o.modifier != OrganMod::Dev && target.modifier == OrganMod::App {
                diags.push(Diagnostic::err_id(
                    "RAIL-APP-DEP",
                    o.span.line,
                    &o.name,
                    Some(dep.clone()),
                    format!("organ:{}:app_dep:{dep}", o.name),
                    format!("organ '{}' cannot depend on app organ '{dep}'", o.name),
                ));
            }
            if o.modifier != OrganMod::Dev && !rail.layers.is_empty()
                && let (Some(ol), Some(tl)) = (o.layer(), target.layer())
                    && let (Some(&orank), Some(&trank)) = (layer_rank.get(ol), layer_rank.get(tl))
                        && trank > orank {
                            diags.push(Diagnostic::err_id(
                                "RAIL-LAYER-UPWARD",
                                o.span.line,
                                &o.name,
                                Some(dep.clone()),
                                format!("{}({ol})->{}({tl})", o.name, dep),
                                format!(
                                    "organ '{}' (layer '{ol}') cannot depend upward on '{dep}' (layer '{tl}')",
                                    o.name
                                ),
                            ));
                        }
        }

        if let Some(cons) = o.consistency() {
            let is_eventual = matches!(cons, Value::Call { name, .. } if name == "eventual")
                || matches!(cons, Value::Ident(s) if s == "eventual");
            let sensitive_name = o.name.contains("budget")
                || o.name.contains("wallet")
                || o.name.contains("auth")
                || o.name.contains("account");
            if is_eventual && sensitive_name {
                diags.push(Diagnostic::err_id(
                    "RAIL-CDC-CONSISTENCY",
                    o.span.line,
                    &o.name,
                    Some("eventual".into()),
                    format!("organ:{}:consistency:eventual", o.name),
                    format!(
                        "organ '{}' handles money/auth and cannot use `eventual` replica consistency (requires `strong`)",
                        o.name
                    ),
                ));
            }
        }
    }

    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for o in &rail.organs {
        let deps: Vec<&str> = o
            .allow()
            .into_iter()
            .filter_map(|d| by_name.get(d.as_str()).map(|t| t.name.as_str()))
            .collect();
        adj.insert(o.name.as_str(), deps);
    }
    if let Some(cycle) = find_cycle(&adj) {
        let joined = cycle.join(" -> ");
        diags.push(Diagnostic::err_id(
            "RAIL-ORG-CYCLE",
            rail.span.line,
            rail.name.clone(),
            None,
            format!("cycle:{joined}"),
            format!("cyclic organ dependency detected: {joined}"),
        ));
    }
}

fn check_caps_and_security(rail: &RailFile, ctx: &CheckContext, diags: &mut Vec<Diagnostic>) {
    let allowed_cap_kinds: Option<BTreeSet<String>> = ctx
        .host_schema
        .as_ref()
        .and_then(|j| j.get("capabilities"))
        .and_then(Json::as_obj)
        .map(|m| m.keys().cloned().collect());

    let mut secret_paths: BTreeSet<String> = BTreeSet::new();
    let mut untrusted_paths: BTreeSet<String> = BTreeSet::new();
    let mut irreversible_caps: BTreeSet<String> = BTreeSet::new();

    for cap in &rail.caps {
        match cap {
            CapItem::Classify { level: ClassifyLevel::Secret, paths, .. } => {
                for p in paths {
                    secret_paths.insert(p.clone());
                }
            }
            CapItem::Taint { label, paths, .. } if label == "untrusted" => {
                for p in paths {
                    untrusted_paths.insert(p.clone());
                }
            }
            CapItem::Resource { kind, name, attrs, span } => {
                if let Some(allowed) = &allowed_cap_kinds
                    && !allowed.contains(kind) && kind != "limits" && kind != "budget" {
                        diags.push(Diagnostic::err_id(
                            "RAIL-CAP-UNKNOWN",
                            span.line,
                            kind.clone(),
                            Some(rail.host.clone()),
                            format!("cap:{kind}:host:{}", rail.host),
                            format!(
                                "capability '{kind}' is not registered in host schema '{}'",
                                rail.host
                            ),
                        ));
                    }
                if kind == "store" && rail.mode == RailMode::Closed {
                    let has_scope = attrs.contains_key("scope")
                        || attrs.contains_key("partition_by")
                        || attrs.contains_key("write");
                    if !has_scope {
                        let sname = name.as_deref().unwrap_or("default");
                        diags.push(Diagnostic::err_id(
                            "RAIL-STORE-SCOPE",
                            span.line,
                            sname,
                            None,
                            format!("store:{sname}:missing_scope"),
                            format!(
                                "store '{sname}' must declare `scope` (e.g. `scope: owner(user_id)`) or `write: strong` in closed mode"
                            ),
                        ));
                    }
                }
                if attrs.get("irreversible") == Some(&Value::Bool(true)) {
                    if let Some(n) = name {
                        irreversible_caps.insert(n.clone());
                    }
                    irreversible_caps.insert(kind.clone());
                }
            }
            _ => {}
        }
    }

    for m in &rail.mounts {
        for item in &m.items {
            let (from, span) = match item {
                MountItem::Variant { from, span, .. }
                | MountItem::Slot { from, span, .. }
                | MountItem::Surface { from, span, .. }
                | MountItem::List { from, span, .. }
                | MountItem::Input { from, span, .. } => (from.as_str(), *span),
                MountItem::Event { .. } => continue,
            };
            for sec in &secret_paths {
                let sec_leaf = sec.rsplit('.').next().unwrap_or(sec);
                let from_leaf = from.rsplit('.').next().unwrap_or(from);
                if from == sec || from_leaf == sec_leaf {
                    diags.push(Diagnostic::err_id(
                        "RAIL-SECRET-UI",
                        span.line,
                        &m.component,
                        Some(sec.clone()),
                        format!("mount:{}:secret:{sec}", m.component),
                        format!("classified secret '{sec}' cannot be mounted to UI binding '{from}'"),
                    ));
                }
            }
        }
    }

    for rb in &rail.routes {
        for rule in &rb.rules {
            let (src, targets) = match &rule.kind {
                RouteKind::Cascade { fact, targets } => (fact.as_str(), targets.clone()),
                RouteKind::Seam { from, to } => (from.as_str(), vec![to.clone()]),
            };
            let src_untrusted = untrusted_paths.iter().any(|u| {
                let u_root = u.split('.').next().unwrap_or(u);
                src.starts_with(u_root) || src == u
            });
            if src_untrusted {
                for t in &targets {
                    let t_root = t.split('.').next().unwrap_or(t);
                    if irreversible_caps.contains(t_root)
                        && rule.taint != Some(TaintAction::RequireApproval)
                        && rule.taint != Some(TaintAction::Block)
                    {
                        diags.push(Diagnostic::err_id(
                            "RAIL-TAINT-SINK",
                            rule.span.line,
                            src,
                            Some(t.clone()),
                            format!("route:{src}->{t}"),
                            format!(
                                "untrusted source '{src}' cannot reach irreversible target '{t}' without `taint require_approval`"
                            ),
                        ));
                    }
                }
            }
        }
    }
}

fn check_routes_and_cascades(rail: &RailFile, diags: &mut Vec<Diagnostic>) {
    let organs_by_name: BTreeMap<&str, &OrganDecl> =
        rail.organs.iter().map(|o| (o.name.as_str(), o)).collect();

    let mut cascade_adj: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for rb in &rail.routes {
        let block_mode = rb.attrs.get("mode").and_then(Value::as_ident_or_str);
        let boundary = rb.attrs.get("boundary").and_then(Value::as_ident_or_str);

        for rule in &rb.rules {
            let mode = rule
                .attrs
                .get("mode")
                .and_then(Value::as_ident_or_str)
                .or(block_mode);

            match &rule.kind {
                RouteKind::Cascade { fact, targets } => {
                    let src_root = fact.split('.').next().unwrap_or(fact).to_string();
                    for t in targets {
                        let dst_root = t.split('.').next().unwrap_or(t).to_string();
                        cascade_adj.entry(src_root.clone()).or_default().push(dst_root);
                    }
                    if mode == Some("durable")
                        && !rule.attrs.contains_key("dedupe")
                        && !rule.attrs.contains_key("idempotent_by")
                    {
                        diags.push(Diagnostic::err_id(
                            "RAIL-DURABLE-IDEMPOTENCY",
                            rule.span.line,
                            fact,
                            None,
                            format!("cascade:{fact}:missing_dedupe"),
                            format!(
                                "durable cascade `on {fact}` must declare `dedupe:` or `idempotent_by:`"
                            ),
                        ));
                    }
                }
                RouteKind::Seam { from, to } => {
                    let from_root = from.split('.').next().unwrap_or(from);
                    let to_root = to.split('.').next().unwrap_or(to);

                    if (mode == Some("sync") || mode == Some("rpc"))
                        && let (Some(src), Some(dst)) =
                            (organs_by_name.get(from_root), organs_by_name.get(to_root))
                        {
                            let src_public = src.exposure() == Some("public");
                            let dst_singleton =
                                matches!(dst.shape(), Some(Value::Ident(s)) if s == "singleton");
                            if src_public && dst_singleton {
                                diags.push(Diagnostic::err_id(
                                    "RAIL-SCALE-SINGLETON",
                                    rule.span.line,
                                    from_root,
                                    Some(to_root.to_string()),
                                    format!("seam:{from_root}->{to_root}:singleton"),
                                    format!(
                                        "public organ '{from_root}' cannot make synchronous calls to singleton '{to_root}'"
                                    ),
                                ));
                            }
                        }

                    if boundary == Some("client_server") {
                        if let Some(dst) = organs_by_name.get(to_root)
                            && dst.exposure() == Some("private_vpc") {
                                diags.push(Diagnostic::err_id(
                                    "RAIL-BOUNDARY-PRIVATE",
                                    rule.span.line,
                                    from_root,
                                    Some(to_root.to_string()),
                                    format!("seam:{from_root}->{to_root}:private_vpc"),
                                    format!(
                                        "client_server route cannot target private_vpc organ '{to_root}'"
                                    ),
                                ));
                            }
                        if mode == Some("rpc") && !rule.attrs.contains_key("auth") {
                            diags.push(Diagnostic::err_id(
                                "RAIL-RPC-AUTH",
                                rule.span.line,
                                from,
                                Some(to.clone()),
                                format!("seam:{from}->{to}:missing_auth"),
                                format!(
                                    "client_server rpc `{from} -> {to}` must declare explicit `auth:`"
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    let adj_ref: BTreeMap<&str, Vec<&str>> = cascade_adj
        .iter()
        .map(|(k, vs)| (k.as_str(), vs.iter().map(String::as_str).collect()))
        .collect();
    if let Some(cycle) = find_cycle(&adj_ref) {
        let joined = cycle.join(" -> ");
        diags.push(Diagnostic::err_id(
            "RAIL-CASCADE-CYCLE",
            rail.span.line,
            rail.name.clone(),
            None,
            format!("cascade_cycle:{joined}"),
            format!("cyclic domain-fact cascade detected: {joined}"),
        ));
    }
}

fn check_mounts(rail: &RailFile, ctx: &CheckContext, diags: &mut Vec<Diagnostic>) {
    let mut ui_components: BTreeMap<String, &Json> = BTreeMap::new();
    for m in &ctx.ui_manifests {
        if let Some(comps) = m.get("components").and_then(Json::as_obj) {
            for (name, val) in comps {
                ui_components.insert(name.clone(), val);
            }
        }
    }

    let mut machine_ctxs: BTreeMap<String, &Json> = BTreeMap::new();
    for m in &ctx.machine_manifests {
        if let Some(name) = m.get("context").and_then(Json::as_str) {
            machine_ctxs.insert(name.to_string(), m);
        }
    }

    for mb in &rail.mounts {
        let ui_comp = ui_components.get(&mb.component).copied();
        if !ui_components.is_empty() && ui_comp.is_none() {
            diags.push(Diagnostic::err_id(
                "RAIL-MOUNT-UI",
                mb.span.line,
                &mb.component,
                None,
                format!("mount:{}:missing_ui", mb.component),
                format!("mounted component '{}' not found in ui.manifest.v1", mb.component),
            ));
        }

        let mut parts = mb.machine_path.split('.');
        let ctx_name = parts.next().unwrap_or("");
        let mach_name = parts.next();
        let m_ctx = machine_ctxs.get(ctx_name).copied();
        if !machine_ctxs.is_empty() && m_ctx.is_none() {
            diags.push(Diagnostic::err_id(
                "RAIL-MOUNT-MACHINE",
                mb.span.line,
                &mb.component,
                Some(ctx_name.to_string()),
                format!("mount:{}:missing_ctx:{ctx_name}", mb.component),
                format!("mounted machine context '{ctx_name}' not found in machine.manifest.v1"),
            ));
        }

        let machine_obj = m_ctx.and_then(|c| {
            let machines = c.get("machines")?.as_obj()?;
            match mach_name {
                Some(mn) => machines.get(mn),
                None => machines.values().next(),
            }
        });
        if m_ctx.is_some() && machine_obj.is_none() {
            diags.push(Diagnostic::err_id(
                "RAIL-MOUNT-MACHINE",
                mb.span.line,
                &mb.component,
                Some(mb.machine_path.clone()),
                format!("mount:{}:missing_machine:{}", mb.component, mb.machine_path),
                format!("machine '{}' not found in context '{ctx_name}'", mb.machine_path),
            ));
        }

        let valid_in_facts: BTreeSet<String> = m_ctx
            .and_then(|c| c.get("in_facts"))
            .and_then(Json::as_arr)
            .map(|arr| {
                arr.iter()
                    .filter_map(|f| f.get("name").and_then(Json::as_str).map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let machine_states: Vec<String> = machine_obj
            .and_then(|m| m.get("states"))
            .and_then(Json::as_arr)
            .map(|arr| {
                arr.iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let mut bound_nodes: BTreeSet<String> = BTreeSet::new();

        for item in &mb.items {
            match item {
                MountItem::Variant { name, from, partial, span } => {
                    check_view_path(m_ctx, from, *span, diags);
                    if let Some(comp) = ui_comp {
                        let variants = comp.get("variants").and_then(Json::as_obj);
                        let ui_states = variants
                            .and_then(|vs| vs.get(name))
                            .and_then(Json::as_arr);
                        let Some(states_arr) = ui_states else {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-VARIANT",
                                span.line,
                                &mb.component,
                                Some(name.clone()),
                                format!("mount:{}:variant:{name}", mb.component),
                                format!("variant '{name}' not declared on component '{}'", mb.component),
                            ));
                            continue;
                        };
                        if !partial
                            && (name == "phase" || name == "state" || name == "mode")
                            && !machine_states.is_empty()
                        {
                            let ui_set: BTreeSet<&str> = states_arr
                                .iter()
                                .filter_map(Json::as_str)
                                .collect();
                            for st in &machine_states {
                                let top = st.split('.').next().unwrap_or(st);
                                if !ui_set.contains(st.as_str()) && !ui_set.contains(top) {
                                    diags.push(Diagnostic::err_id(
                                        "RAIL-MOUNT-EXHAUSTIVE",
                                        span.line,
                                        &mb.component,
                                        Some(st.clone()),
                                        format!("mount:{}:variant:{name}:missing:{st}", mb.component),
                                        format!(
                                            "variant '{name}' on '{}' is missing machine state '{st}' (exhaustive by default)",
                                            mb.component
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
                MountItem::Slot { name, from, span } | MountItem::Surface { name, from, span } => {
                    check_view_path(m_ctx, from, *span, diags);
                    if let Some(comp) = ui_comp {
                        let has_slot = comp
                            .get("slots")
                            .and_then(Json::as_arr)
                            .is_some_and(|arr| arr.iter().any(|s| s.as_str() == Some(name.as_str())));
                        let has_node = comp
                            .get("nodes")
                            .and_then(Json::as_obj)
                            .is_some_and(|m| m.contains_key(name));
                        if !has_slot && !has_node {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-SLOT",
                                span.line,
                                &mb.component,
                                Some(name.clone()),
                                format!("mount:{}:slot:{name}", mb.component),
                                format!("slot/surface '{name}' not found on component '{}'", mb.component),
                            ));
                        }
                    }
                }
                MountItem::List { slot, from, component, span, .. } => {
                    check_view_path(m_ctx, from, *span, diags);
                    if let Some(comp) = ui_comp {
                        let has_slot = comp
                            .get("slots")
                            .and_then(Json::as_arr)
                            .is_some_and(|arr| arr.iter().any(|s| s.as_str() == Some(slot.as_str())));
                        if !has_slot {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-SLOT",
                                span.line,
                                &mb.component,
                                Some(slot.clone()),
                                format!("mount:{}:list_slot:{slot}", mb.component),
                                format!("list slot '{slot}' not found on component '{}'", mb.component),
                            ));
                        }
                    }
                    if !ui_components.is_empty() && !ui_components.contains_key(component) {
                        diags.push(Diagnostic::err_id(
                            "RAIL-MOUNT-UI",
                            span.line,
                            &mb.component,
                            Some(component.clone()),
                            format!("mount:{}:list_comp:{component}", mb.component),
                            format!("list row component '{component}' not found in ui.manifest.v1"),
                        ));
                    }
                }
                MountItem::Input { node, from, send, span, .. } => {
                    bound_nodes.insert(node.clone());
                    check_view_path(m_ctx, from, *span, diags);
                    if let Some(comp) = ui_comp {
                        let has_node = comp
                            .get("nodes")
                            .and_then(Json::as_obj)
                            .is_some_and(|m| m.contains_key(node));
                        if !has_node {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-NODE",
                                span.line,
                                &mb.component,
                                Some(node.clone()),
                                format!("mount:{}:input_node:{node}", mb.component),
                                format!("input node '{node}' not found on component '{}'", mb.component),
                            ));
                        }
                    }
                    if m_ctx.is_some() && !valid_in_facts.contains(send) {
                        diags.push(Diagnostic::err_id(
                            "RAIL-MOUNT-EVENT",
                            span.line,
                            &mb.component,
                            Some(send.clone()),
                            format!("mount:{}:event:{send}", mb.component),
                            format!("input event '{send}' is not an `in` fact on context '{ctx_name}'"),
                        ));
                    }
                }
                MountItem::Event { node_event, send, span, .. } => {
                    let node_name = node_event.split('.').next().unwrap_or(node_event);
                    bound_nodes.insert(node_name.to_string());
                    if let Some(comp) = ui_comp {
                        let has_node = comp
                            .get("nodes")
                            .and_then(Json::as_obj)
                            .is_some_and(|m| m.contains_key(node_name));
                        if !has_node {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-NODE",
                                span.line,
                                &mb.component,
                                Some(node_name.to_string()),
                                format!("mount:{}:event_node:{node_name}", mb.component),
                                format!("event node '{node_name}' not found on component '{}'", mb.component),
                            ));
                        }
                    }
                    if m_ctx.is_some() && !valid_in_facts.contains(send) {
                        diags.push(Diagnostic::err_id(
                            "RAIL-MOUNT-EVENT",
                            span.line,
                            &mb.component,
                            Some(send.clone()),
                            format!("mount:{}:event:{send}", mb.component),
                            format!("event '{send}' is not an `in` fact on context '{ctx_name}'"),
                        ));
                    }
                }
            }
        }

        if rail.mode == RailMode::Closed
            && let Some(comp) = ui_comp
                && let Some(nodes) = comp.get("nodes").and_then(Json::as_obj) {
                    for (node_name, tag_val) in nodes {
                        let tag = tag_val.as_str().unwrap_or("").to_ascii_lowercase();
                        let is_interactive = matches!(tag.as_str(), "button" | "input" | "textarea" | "select")
                            || tag.contains("button")
                            || tag.contains("input");
                        if is_interactive && !bound_nodes.contains(node_name) {
                            diags.push(Diagnostic::err_id(
                                "RAIL-DEAD-CONTROL",
                                mb.span.line,
                                &mb.component,
                                Some(node_name.clone()),
                                format!("mount:{}:dead_control:{node_name}", mb.component),
                                format!(
                                    "interactive control '{node_name}' ({tag}) on '{}' is not wired in `mount` (dead UI control)",
                                    mb.component
                                ),
                            ));
                        }
                    }
                }
    }
}

fn check_view_path(m_ctx: Option<&Json>, path: &str, span: Span, diags: &mut Vec<Diagnostic>) {
    let Some(ctx) = m_ctx else { return };
    let mut parts = path.split('.');
    let Some(view_name) = parts.next() else { return };
    let Some(views) = ctx.get("views").and_then(Json::as_obj) else { return };
    let Some(view_obj) = views.get(view_name) else {
        diags.push(Diagnostic::err_id(
            "RAIL-MOUNT-VIEW",
            span.line,
            view_name,
            Some(path.to_string()),
            format!("view:{view_name}"),
            format!("view '{view_name}' in '{path}' not found in machine manifest"),
        ));
        return;
    };
    if let Some(field) = parts.next()
        && let Some(fields) = view_obj.get("fields").and_then(Json::as_obj)
            && !fields.is_empty() && !fields.contains_key(field) {
                diags.push(Diagnostic::err_id(
                    "RAIL-MOUNT-FIELD",
                    span.line,
                    view_name,
                    Some(field.to_string()),
                    format!("view:{view_name}:field:{field}"),
                    format!("field '{field}' in '{path}' not found on view '{view_name}'"),
                ));
            }
}


fn find_cycle<'a>(adj: &BTreeMap<&'a str, Vec<&'a str>>) -> Option<Vec<String>> {
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();
    for &node in adj.keys() {
        if color.get(node).copied().unwrap_or(0) == 0
            && let Some(c) = dfs_cycle(node, adj, &mut color, &mut stack) {
                return Some(c);
            }
    }
    None
}

fn dfs_cycle<'a>(
    u: &'a str,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    color: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
) -> Option<Vec<String>> {
    color.insert(u, 1);
    stack.push(u);
    if let Some(neighbors) = adj.get(u) {
        for &v in neighbors {
            match color.get(v).copied().unwrap_or(0) {
                1 => {
                    let pos = stack.iter().position(|&x| x == v).unwrap_or(0);
                    let mut cyc: Vec<String> = stack[pos..].iter().map(|s| (*s).to_string()).collect();
                    cyc.push(v.to_string());
                    return Some(cyc);
                }
                0 => {
                    if let Some(c) = dfs_cycle(v, adj, color, stack) {
                        return Some(c);
                    }
                }
                _ => {}
            }
        }
    }
    stack.pop();
    color.insert(u, 2);
    None
}
