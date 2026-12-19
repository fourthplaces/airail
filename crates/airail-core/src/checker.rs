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
use std::path::PathBuf;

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
    pub binding_evidences: Vec<Json>,
    pub host_schema: Option<Json>,
    pub workspace_evidence: Option<Json>,
    /// Optional base directory for resolving relative `provenance.inputs[].path` entries
    /// during live freshness checks in closed mode. Defaults to current working directory when `None`.
    pub provenance_base_dir: Option<PathBuf>,
    /// Strict Wave 4 profile: when `true` in `mode: closed`, every declared `mount` MUST have a
    /// matching, non-empty `binding.evidence.v1` record or checking returns `INCOMPLETE` (exit 3).
    pub require_binding_evidence: bool,
    /// Optional explicit set of `.pcm` source files that MUST each be covered by a live-verified
    /// `binding.evidence.v1` record in closed mode (closes the policy-only `.rail` partial-drop gap).
    pub expected_pcm_files: Vec<PathBuf>,
    /// When `true` in `mode: closed`, every `binding.evidence.v1` record MUST declare non-empty
    /// `provenance.outputs` (SHA-256 of emitted `.mount.tsx`/`.dom.ts`), verified live on disk.
    pub require_output_provenance: bool,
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
    check_provenance_freshness(rail, ctx, &mut diags);
    check_completeness(rail, ctx, &mut diags);
    check_layers_and_organs(rail, &mut diags);
    check_caps_and_security(rail, ctx, &mut diags);
    check_routes_and_cascades(rail, &mut diags);
    check_mounts(rail, ctx, &mut diags);
    crate::laws::check_always_and_forbid_laws(rail, &mut diags);
    if let Err(policy_diags) = emit::emit_airlock_trust_toml(rail, "") {
        diags.extend(policy_diags);
    }
    if let Err(store_diags) = emit::emit_store_policy_json(rail) {
        diags.extend(store_diags);
    }
    if let Some(ev) = &ctx.workspace_evidence {
        diags.extend(crate::workspace::check_workspace_evidence_with_host(
            rail,
            ev,
            ctx.host_schema.as_ref(),
        ));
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

/// Compose a mount-only feature `.rail` fragment with its root security/architecture policy `.rail`.
///
/// Enforces the modular security invariant:
/// - Feature fragments may ONLY declare `mount` blocks (zero `cap`, `organ`, `layers`, `routes`, `always`).
/// - Feature fragments ALWAYS inherit the root policy's `mode`, `host`, and `taint`/`classify` rules.
/// - Returns `(effective_rail, fragment_authority_errors)`.
pub fn compose_mount_fragment(fragment: &RailFile, policy: &RailFile) -> (RailFile, Vec<Diagnostic>) {
    let mut diags = Vec::new();
    if !fragment.caps.is_empty() {
        diags.push(Diagnostic::err_id(
            "RAIL-FRAGMENT-AUTHORITY",
            fragment.span.line,
            &fragment.name,
            Some("cap".into()),
            format!("fragment:{}:cap", fragment.name),
            format!(
                "feature rail '{}' cannot declare `cap` blocks; capabilities belong exclusively in root policy '{}'",
                fragment.name, policy.name
            ),
        ));
    }
    if !fragment.organs.is_empty() {
        diags.push(Diagnostic::err_id(
            "RAIL-FRAGMENT-AUTHORITY",
            fragment.span.line,
            &fragment.name,
            Some("organ".into()),
            format!("fragment:{}:organ", fragment.name),
            format!(
                "feature rail '{}' cannot declare `organ` blocks; module architecture belongs exclusively in root policy '{}'",
                fragment.name, policy.name
            ),
        ));
    }
    if !fragment.layers.is_empty() {
        diags.push(Diagnostic::err_id(
            "RAIL-FRAGMENT-AUTHORITY",
            fragment.span.line,
            &fragment.name,
            Some("layers".into()),
            format!("fragment:{}:layers", fragment.name),
            format!(
                "feature rail '{}' cannot declare `layers`; layers belong exclusively in root policy '{}'",
                fragment.name, policy.name
            ),
        ));
    }
    if !fragment.routes.is_empty() {
        diags.push(Diagnostic::err_id(
            "RAIL-FRAGMENT-AUTHORITY",
            fragment.span.line,
            &fragment.name,
            Some("routes".into()),
            format!("fragment:{}:routes", fragment.name),
            format!(
                "feature rail '{}' cannot declare `routes`; cross-organ routes belong exclusively in root policy '{}'",
                fragment.name, policy.name
            ),
        ));
    }
    if !fragment.always.is_empty() {
        diags.push(Diagnostic::err_id(
            "RAIL-FRAGMENT-AUTHORITY",
            fragment.span.line,
            &fragment.name,
            Some("always".into()),
            format!("fragment:{}:always", fragment.name),
            format!(
                "feature rail '{}' cannot declare `always` laws; global laws belong exclusively in root policy '{}'",
                fragment.name, policy.name
            ),
        ));
    }
    if !fragment.sockets.is_empty() {
        diags.push(Diagnostic::err_id(
            "RAIL-FRAGMENT-AUTHORITY",
            fragment.span.line,
            &fragment.name,
            Some("socket".into()),
            format!("fragment:{}:socket", fragment.name),
            format!(
                "feature rail '{}' cannot declare `socket` contracts; extension sockets belong exclusively in root policy '{}'",
                fragment.name, policy.name
            ),
        ));
    }

    // Inherit root policy mode, host, and taint/classify rules (never external resource caps so
    // fragment check doesn't require host_schema unless explicitly provided, while STILL enforcing
    // every `taint` and `classify secret/pii` rule from root policy!).
    let inherited_caps: Vec<CapItem> = policy
        .caps
        .iter()
        .filter(|c| matches!(c, CapItem::Taint { .. } | CapItem::Classify { .. } | CapItem::Forbid { .. }))
        .cloned()
        .collect();

    let effective = RailFile {
        name: fragment.name.clone(),
        version: fragment.version.clone(),
        host: policy.host.clone(),
        mode: policy.mode,
        attrs: fragment.attrs.clone(),
        includes: Vec::new(),
        layers: Vec::new(),
        caps: inherited_caps,
        organs: Vec::new(),
        routes: Vec::new(),
        sockets: Vec::new(),
        mounts: fragment.mounts.clone(),
        always: Vec::new(),
        span: fragment.span,
    };
    (effective, diags)
}

/// Check a mount-only feature `.rail` fragment against its root policy `.rail`.
pub fn check_mount_fragment(
    fragment: &RailFile,
    policy: &RailFile,
    ctx: &CheckContext,
) -> CheckReport {
    let (effective, mut diags) = compose_mount_fragment(fragment, policy);
    let inner = check_rail(&effective, ctx);
    diags.extend(inner.diagnostics);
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

fn format_available_list<S: AsRef<str>>(items: &[S]) -> String {
    if items.is_empty() {
        String::new()
    } else {
        let joined: Vec<&str> = items.iter().map(AsRef::as_ref).collect();
        format!(" (available: [{}])", joined.join(", "))
    }
}

fn list_ui_ports(comp: &Json, kind_filter: Option<&str>) -> Vec<String> {
    comp.get("ports")
        .and_then(Json::as_obj)
        .map(|ports| {
            ports
                .iter()
                .filter(|(_, v)| {
                    let k = v.get("kind").and_then(Json::as_str);
                    match kind_filter {
                        Some("bindable") => k != Some("signal"),
                        Some(want) => k == Some(want),
                        None => true,
                    }
                })
                .map(|(name, _)| name.clone())
                .collect()
        })
        .unwrap_or_default()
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
    for (idx, b) in ctx.binding_evidences.iter().enumerate() {
        if b.get("schema").and_then(Json::as_str) != Some("binding.evidence.v1") {
            diags.push(Diagnostic::err_id(
                "RAIL-MANIFEST-SCHEMA",
                rail.span.line,
                format!("binding_evidence[{idx}]"),
                Some("binding.evidence.v1".into()),
                format!("binding_evidence[{idx}].schema"),
                format!("binding evidence #{idx} is missing or has unsupported `schema` (expected \"binding.evidence.v1\")"),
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

fn verify_provenance_artifacts(
    rail: &RailFile,
    ctx: &CheckContext,
    kind: &str,
    field_name: &str,
    artifacts: &[Json],
    diags: &mut Vec<Diagnostic>,
) {
    for (idx, item) in artifacts.iter().enumerate() {
        let Some(path_str) = item
            .get("path")
            .and_then(Json::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            diags.push(Diagnostic::incomplete(
                "RAIL-PROVENANCE-STALE",
                rail.span.line,
                format!("provenance:{kind}:{field_name}[{idx}]"),
                format!("{kind} provenance.{field_name}[{idx}] is missing a non-empty `path` string"),
            ));
            continue;
        };
        let Some(expected_raw) = item.get("sha256").and_then(Json::as_str) else {
            diags.push(Diagnostic::incomplete(
                "RAIL-PROVENANCE-STALE",
                rail.span.line,
                format!("provenance:{kind}:{field_name}:{path_str}"),
                format!("{kind} provenance {field_name} '{path_str}' is missing `sha256` digest"),
            ));
            continue;
        };
        let expected = expected_raw
            .strip_prefix("sha256:")
            .unwrap_or(expected_raw)
            .to_ascii_lowercase();
        let candidate = PathBuf::from(path_str);
        if ctx.provenance_base_dir.is_some()
            && candidate
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            diags.push(Diagnostic::incomplete(
                "RAIL-PROVENANCE-STALE",
                rail.span.line,
                format!("provenance:{kind}:{field_name}:{path_str}"),
                format!(
                    "UNSAFE PROVENANCE PATH ({kind} {field_name}): '{path_str}' contains '..' outside provenance root"
                ),
            ));
            continue;
        }
        let resolved = if candidate.is_absolute() {
            candidate
        } else if let Some(base) = &ctx.provenance_base_dir {
            base.join(candidate)
        } else {
            candidate
        };
        match std::fs::read(&resolved) {
            Ok(bytes) => {
                let live = crate::sha256::sha256_hex(&bytes);
                if live != expected {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-PROVENANCE-STALE",
                        rail.span.line,
                        format!("provenance:{kind}:{field_name}:{path_str}"),
                        format!(
                            "STALE MANIFEST ({kind} {field_name}): '{path_str}' changed on disk (manifest={expected}, live={live}); regenerate artifacts before closed check"
                        ),
                    ));
                }
            }
            Err(e) => {
                diags.push(Diagnostic::incomplete(
                    "RAIL-PROVENANCE-STALE",
                    rail.span.line,
                    format!("provenance:{kind}:{field_name}:{path_str}"),
                    format!(
                        "MISSING PROVENANCE ARTIFACT ({kind} {field_name}): cannot read '{}' to verify freshness ({e})",
                        resolved.display()
                    ),
                ));
            }
        }
    }
}

/// Completeness check: in `mode: closed` (or `ratchet`), missing required evidence produces
/// `INCOMPLETE` rather than silently returning `PASS`.
fn check_provenance_freshness(rail: &RailFile, ctx: &CheckContext, diags: &mut Vec<Diagnostic>) {
    if rail.mode != RailMode::Closed {
        return;
    }
    let manifests: Vec<(&str, &Json)> = ctx
        .ui_manifests
        .iter()
        .map(|m| ("ui.manifest.v1", m))
        .chain(ctx.machine_manifests.iter().map(|m| ("machine.manifest.v1", m)))
        .chain(ctx.binding_evidences.iter().map(|m| ("binding.evidence.v1", m)))
        .chain(ctx.workspace_evidence.iter().map(|m| ("workspace.evidence.v1", m)))
        .collect();

    for (kind, manifest) in manifests {
        let Some(prov) = manifest.get("provenance") else {
            continue;
        };
        if let Some(inputs_val) = prov.get("inputs") {
            match inputs_val.as_arr() {
                Some(inputs) if !inputs.is_empty() => {
                    verify_provenance_artifacts(rail, ctx, kind, "inputs", inputs, diags);
                }
                _ => {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-PROVENANCE-STALE",
                        rail.span.line,
                        format!("provenance:{kind}:inputs"),
                        format!("{kind} provenance.inputs must be a non-empty array when present"),
                    ));
                }
            }
        }
        if let Some(outputs_val) = prov.get("outputs") {
            match outputs_val.as_arr() {
                Some(outputs) if !outputs.is_empty() => {
                    verify_provenance_artifacts(rail, ctx, kind, "outputs", outputs, diags);
                }
                _ => {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-PROVENANCE-STALE",
                        rail.span.line,
                        format!("provenance:{kind}:outputs"),
                        format!("{kind} provenance.outputs must be a non-empty array when present"),
                    ));
                }
            }
        }
    }
}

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

struct BindingPcmProvenance<'a> {
    /// Owning root `.pcm` path (explicit `binding.source`, or sole `.pcm` in legacy evidence).
    owner_raw: Option<&'a str>,
    /// Canonical path of `owner_raw` on disk (if unambiguous, safe, and readable).
    owner_canon: Option<PathBuf>,
    /// Canonical paths of all other `.pcm` entries in `provenance.inputs` (imported fragments).
    imports_canon: BTreeSet<PathBuf>,
    /// True iff this binding passed closed-mode structural provenance checks and is eligible to
    /// credit `covered_canon_pcms` / `covered_imported_pcms`.
    valid_for_coverage: bool,
}

fn resolve_provenance_candidate(raw: &str, base_dir: Option<&PathBuf>) -> Option<PathBuf> {
    let cand = PathBuf::from(raw);
    if base_dir.is_some()
        && cand
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    if cand.is_absolute() {
        Some(cand)
    } else if let Some(base) = base_dir {
        Some(base.join(cand))
    } else {
        Some(cand)
    }
}

/// Validates closed-mode `.pcm` ownership (`source` + pure flat `provenance.inputs`) once per
/// binding document so `--require-output-provenance`, `--expected-pcm`, and multi-mount
/// `pcm_components` sibling completeness share one canonical identity.
fn inspect_all_binding_pcm_provenance<'a>(
    rail: &RailFile,
    ctx: &'a CheckContext,
    diags: &mut Vec<Diagnostic>,
) -> Vec<BindingPcmProvenance<'a>> {
    let mut results = Vec::with_capacity(ctx.binding_evidences.len());

    for binding in &ctx.binding_evidences {
        let component_opt = binding
            .get("component")
            .and_then(Json::as_str)
            .filter(|s| !s.trim().is_empty());
        let comp = component_opt.unwrap_or("<unknown>");
        let has_edges = binding.get("edges").and_then(Json::as_arr).is_some();
        let mut prov_valid = component_opt.is_some()
            && has_edges
            && binding.get("complete").and_then(Json::as_bool) == Some(true);

        let inputs_arr = binding
            .get("provenance")
            .and_then(|p| p.get("inputs"))
            .and_then(Json::as_arr);

        let Some(inputs) = inputs_arr.filter(|arr| !arr.is_empty()) else {
            results.push(BindingPcmProvenance {
                owner_raw: None,
                owner_canon: None,
                imports_canon: BTreeSet::new(),
                valid_for_coverage: false,
            });
            continue;
        };

        let mut pcm_inputs: Vec<(&'a str, Option<PathBuf>)> = Vec::new();
        for inp in inputs {
            let Some(p) = inp
                .get("path")
                .and_then(Json::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            if !crate::pcm::is_pcm_path(p) {
                continue;
            }
            let canon = resolve_provenance_candidate(p, ctx.provenance_base_dir.as_ref())
                .and_then(|r| std::fs::canonicalize(&r).ok());
            if canon.is_none() {
                prov_valid = false;
            }
            pcm_inputs.push((p, canon));
        }

        let (owner_raw, owner_canon, imports_canon) = if let Some(source_val) = binding.get("source")
        {
            let source_opt = source_val
                .as_str()
                .filter(|s| !s.trim().is_empty() && crate::pcm::is_pcm_path(s));
            let resolved_opt = source_opt
                .and_then(|s| resolve_provenance_candidate(s, ctx.provenance_base_dir.as_ref()));
            match (source_opt, resolved_opt) {
                (Some(source_str), Some(resolved)) => {
                    let source_canon = std::fs::canonicalize(&resolved).ok();
                    let in_provenance = if let Some(ref sc) = source_canon {
                        pcm_inputs.iter().any(|(_, c)| c.as_ref() == Some(sc))
                    } else {
                        pcm_inputs.iter().any(|(raw, _)| *raw == source_str)
                    };
                    if !in_provenance {
                        prov_valid = false;
                        diags.push(Diagnostic::incomplete(
                            "RAIL-BINDING-INCOMPLETE",
                            rail.span.line,
                            format!("binding:{comp}:source_missing_from_provenance"),
                            format!(
                                "binding.evidence.v1 for '{comp}' declares `source: \"{source_str}\"` which is missing from `provenance.inputs`"
                            ),
                        ));
                        (None, None, BTreeSet::new())
                    } else {
                        if source_canon.is_none() {
                            prov_valid = false;
                        }
                        let mut imports = BTreeSet::new();
                        for (_, canon_opt) in &pcm_inputs {
                            if let Some(c) = canon_opt
                                && source_canon.as_ref() != Some(c)
                            {
                                imports.insert(c.clone());
                            }
                        }
                        (Some(source_str), source_canon, imports)
                    }
                }
                _ => {
                    prov_valid = false;
                    diags.push(Diagnostic::incomplete(
                        "RAIL-BINDING-INCOMPLETE",
                        rail.span.line,
                        format!("binding:{comp}:invalid_source"),
                        format!(
                            "binding.evidence.v1 for '{comp}' has invalid `source` (expected safe non-empty `.pcm` path string)"
                        ),
                    ));
                    (None, None, BTreeSet::new())
                }
            }
        } else if pcm_inputs.len() > 1 {
            prov_valid = false;
            let raw_paths: Vec<&str> = pcm_inputs.iter().map(|(p, _)| *p).collect();
            diags.push(Diagnostic::incomplete(
                "RAIL-BINDING-INCOMPLETE",
                rail.span.line,
                format!("binding:{comp}:ambiguous_pcm_owner"),
                format!(
                    "binding.evidence.v1 for '{comp}' lists {} `.pcm` files in `provenance.inputs` ({raw_paths:?}) without declaring `source`; each binding record must have a single owning `.pcm` source",
                    pcm_inputs.len()
                ),
            ));
            (None, None, BTreeSet::new())
        } else if let Some((raw, canon)) = pcm_inputs.first() {
            (Some(*raw), canon.clone(), BTreeSet::new())
        } else {
            (None, None, BTreeSet::new())
        };

        // Enforce root-vs-fragment separation: a fragment-only `.pcm` (declaring only `submount`,
        // zero top-level `mount`) cannot masquerade as the owning root `.pcm` of a binding.
        if let Some(ref owner_c) = owner_canon
            && let Ok(src) = std::fs::read_to_string(owner_c)
            && let Ok(top) = crate::pcm::parse_pcm_top_level(&src)
            && top.is_fragment_only()
        {
            prov_valid = false;
            diags.push(Diagnostic::incomplete(
                "RAIL-BINDING-INCOMPLETE",
                rail.span.line,
                format!("binding:{comp}:fragment_as_owner"),
                format!(
                    "binding.evidence.v1 for '{comp}' lists fragment-only `.pcm` '{}' (declares only `submount`, zero top-level `mount`) as its owning root `.pcm`",
                    owner_c.display()
                ),
            ));
        }

        results.push(BindingPcmProvenance {
            owner_raw,
            owner_canon,
            imports_canon,
            valid_for_coverage: prov_valid,
        });
    }

    results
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
        for from in crate::laws::collect_mount_binding_paths(m) {
            for sec in &secret_paths {
                let sec_leaf = sec.rsplit('.').next().unwrap_or(sec);
                let from_leaf = from.rsplit('.').next().unwrap_or(from);
                if from == sec || from_leaf == sec_leaf {
                    diags.push(Diagnostic::err_id(
                        "RAIL-SECRET-UI",
                        m.span.line,
                        &m.component,
                        Some(sec.clone()),
                        format!("mount:{}:secret:{sec}", m.component),
                        format!("classified secret '{sec}' cannot be mounted to binding '{from}'"),
                    ));
                }
            }
        }
    }

    // Also enforce classified secret, taint sink, completeness, and wildcard-privileged rules
    // across decoupled `binding.evidence.v1` emitted by external UI mount compilers (e.g., `paperclip-mount`).
    // In closed mode, inspect each binding's `.pcm` ownership (`source` + flat `provenance.inputs`)
    // ONCE so `--require-output-provenance`, `--expected-pcm`, and multi-mount `pcm_components`
    // sibling completeness share one canonical provenance view.
    let parsed_pcm_prov: Vec<BindingPcmProvenance<'_>> = if rail.mode == RailMode::Closed {
        inspect_all_binding_pcm_provenance(rail, ctx, diags)
    } else {
        Vec::new()
    };

    let mut covered_binding_components: BTreeMap<String, usize> = BTreeMap::new();
    for (binding_idx, binding) in ctx.binding_evidences.iter().enumerate() {
        let component_opt = binding
            .get("component")
            .and_then(Json::as_str)
            .filter(|s| !s.trim().is_empty());
        let component = component_opt.unwrap_or("binding");
        if rail.mode == RailMode::Closed && component_opt.is_none() {
            diags.push(Diagnostic::incomplete(
                "RAIL-BINDING-INCOMPLETE",
                rail.span.line,
                format!("binding[{binding_idx}]:missing_component"),
                format!(
                    "binding.evidence.v1 #{binding_idx} is missing a non-empty `component` string required in closed mode"
                ),
            ));
        }
        if rail.mode == RailMode::Closed {
            if binding.get("complete").and_then(Json::as_bool) != Some(true) {
                diags.push(Diagnostic::incomplete(
                    "RAIL-BINDING-INCOMPLETE",
                    rail.span.line,
                    format!("binding:{component}:incomplete"),
                    format!(
                        "binding.evidence.v1 for '{component}' must explicitly declare `complete: true` in closed mode"
                    ),
                ));
            }
            let has_provenance = binding
                .get("provenance")
                .and_then(|p| p.get("inputs"))
                .and_then(Json::as_arr)
                .map(|arr| !arr.is_empty())
                .unwrap_or(false);
            if !has_provenance {
                diags.push(Diagnostic::incomplete(
                    "RAIL-BINDING-INCOMPLETE",
                    rail.span.line,
                    format!("binding:{component}:missing_provenance"),
                    format!(
                        "binding.evidence.v1 for '{component}' is missing non-empty `provenance.inputs` required in closed mode"
                    ),
                ));
            }
            if ctx.require_output_provenance {
                let outputs_arr = binding
                    .get("provenance")
                    .and_then(|p| p.get("outputs"))
                    .and_then(Json::as_arr);
                let target_str = binding
                    .get("target")
                    .and_then(Json::as_str)
                    .unwrap_or("");
                let pcm_stem: Option<String> = parsed_pcm_prov
                    .get(binding_idx)
                    .and_then(|p| p.owner_raw)
                    .and_then(|p| {
                        std::path::Path::new(p)
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .map(String::from)
                    });
                if pcm_stem.is_none() {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-BINDING-INCOMPLETE",
                        rail.span.line,
                        format!("binding:{component}:missing_owning_pcm"),
                        format!(
                            "binding.evidence.v1 for '{component}' must include exactly one owning `.pcm` file in `provenance.inputs` when `--require-output-provenance` is enabled"
                        ),
                    ));
                }
                let expected_names: Option<Vec<String>> = pcm_stem.as_ref().and_then(|stem| {
                    match target_str {
                        "react" => Some(vec![format!("{stem}.mount.tsx")]),
                        "dom" => Some(vec![format!("{stem}.mount.dom.ts")]),
                        _ => None,
                    }
                });
                let valid_mount_output = match (outputs_arr, &expected_names) {
                    (Some(arr), Some(allowed)) if !arr.is_empty() => arr.iter().any(|out_entry| {
                        let Some(out_path) = out_entry.get("path").and_then(Json::as_str) else {
                            return false;
                        };
                        let fname = std::path::Path::new(out_path)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(out_path);
                        allowed.iter().any(|exp| exp == fname)
                    }),
                    _ => false,
                };
                if !valid_mount_output {
                    let expected_desc = match &expected_names {
                        Some(names) => names.join(" or "),
                        None => format!("supported target ('react' or 'dom', got '{target_str}')"),
                    };
                    diags.push(Diagnostic::incomplete(
                        "RAIL-BINDING-INCOMPLETE",
                        rail.span.line,
                        format!("binding:{component}:missing_output_provenance"),
                        format!(
                            "binding.evidence.v1 for '{component}' (target={target_str}) is missing exact mount output provenance ({expected_desc}) required by `--require-output-provenance`"
                        ),
                    ));
                }
                if binding.get("pcm_components").is_none() {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-BINDING-INCOMPLETE",
                        rail.span.line,
                        format!("binding:{component}:missing_pcm_components"),
                        format!(
                            "binding.evidence.v1 for '{component}' is missing `pcm_components` sibling inventory required by `--require-output-provenance`"
                        ),
                    ));
                }
            }
        }
        let Some(edges) = binding.get("edges").and_then(Json::as_arr) else {
            if rail.mode == RailMode::Closed {
                diags.push(Diagnostic::incomplete(
                    "RAIL-BINDING-INCOMPLETE",
                    rail.span.line,
                    format!("binding:{component}:missing_edges"),
                    format!("binding.evidence.v1 for '{component}' is missing `edges` array"),
                ));
            }
            continue;
        };
        if let Some(comp_name) = component_opt {
            let entry = covered_binding_components
                .entry(comp_name.to_string())
                .or_insert(0);
            *entry = (*entry).max(edges.len());
        }
        for (edge_idx, edge) in edges.iter().enumerate() {
            let from = edge.get("from").and_then(Json::as_str).unwrap_or("");
            let to = edge.get("to").and_then(Json::as_str).unwrap_or("");
            if rail.mode == RailMode::Closed && (from.trim().is_empty() || to.trim().is_empty()) {
                diags.push(Diagnostic::incomplete(
                    "RAIL-BINDING-INCOMPLETE",
                    rail.span.line,
                    format!("binding:{component}:edge[{edge_idx}]:missing_endpoints"),
                    format!(
                        "binding.evidence.v1 edge #{edge_idx} for '{component}' must declare non-empty `from` and `to` strings"
                    ),
                ));
                continue;
            }
            if rail.mode == RailMode::Closed
                && let Some(transforms_val) = edge.get("transforms")
            {
                let valid_transforms = transforms_val
                    .as_arr()
                    .map(|arr| {
                        arr.iter()
                            .all(|item| item.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))
                    })
                    .unwrap_or(false);
                if !valid_transforms {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-BINDING-INCOMPLETE",
                        rail.span.line,
                        format!("binding:{component}:edge[{edge_idx}]:invalid_transforms"),
                        format!(
                            "binding.evidence.v1 edge #{edge_idx} for '{component}' has invalid `transforms` (expected array of non-empty strings)"
                        ),
                    ));
                }
            }
            let is_wildcard = edge.get("wildcard").and_then(Json::as_bool).unwrap_or(false);
            let is_privileged = edge.get("privileged").and_then(Json::as_bool).unwrap_or(false);
            // Policy boundary: binding evidence is factual dataflow only; producers cannot
            // self-declassify tainted sinks (Air Rail policy alone authorizes declassification).
            let sink = edge.get("sink").and_then(Json::as_str).unwrap_or("");
            if is_wildcard && is_privileged {
                diags.push(Diagnostic::err_id(
                    "RAIL-WILDCARD-PRIVILEGED",
                    rail.span.line,
                    component,
                    Some(to.to_string()),
                    format!("binding:{component}:wildcard_privileged:{from}->{to}"),
                    format!(
                        "wildcard binding '{from} -> {to}' cannot target privileged command '{to}'; bind privileged commands explicitly"
                    ),
                ));
            }
            if matches!(
                sink,
                "raw_html" | "inner_html" | "unsafe_html" | "eval" | "url_href" | "log" | "error" | "telemetry"
            ) {
                let from_untrusted = untrusted_paths.iter().any(|u| {
                    let u_leaf = u.rsplit('.').next().unwrap_or(u);
                    let f_leaf = from.rsplit('.').next().unwrap_or(from);
                    !from.is_empty() && (from == u || f_leaf == u_leaf)
                });
                if from_untrusted {
                    diags.push(Diagnostic::err_id(
                        "RAIL-TAINT-UI-SINK",
                        rail.span.line,
                        component,
                        Some(to.to_string()),
                        format!("binding:{component}:taint_sink:{from}->{to}"),
                        format!(
                            "untrusted tainted source '{from}' cannot flow into dangerous sink '{to}' (sink={sink})"
                        ),
                    ));
                }
            }
            for sec in &secret_paths {
                let sec_leaf = sec.rsplit('.').next().unwrap_or(sec);
                let from_leaf = from.rsplit('.').next().unwrap_or(from);
                if !from.is_empty() && (from == sec || from_leaf == sec_leaf) {
                    diags.push(Diagnostic::err_id(
                        "RAIL-SECRET-UI",
                        rail.span.line,
                        component,
                        Some(sec.clone()),
                        format!("binding:{component}:secret:{sec}->{to}"),
                        format!(
                            "classified secret '{sec}' cannot flow from '{from}' into UI sink '{to}'"
                        ),
                    ));
                }
            }
        }
    }

    // Enforce closed-mode evidence coverage & manifest completeness when `--require-binding-evidence`,
    // `--require-output-provenance`, `--expected-pcm`, or `binding.evidence.v1` documents are supplied!
    if rail.mode == RailMode::Closed {
        if (ctx.require_binding_evidence
            || ctx.require_output_provenance
            || !ctx.expected_pcm_files.is_empty())
            && ctx.binding_evidences.is_empty()
        {
            diags.push(Diagnostic::incomplete(
                "RAIL-BINDING-INCOMPLETE",
                rail.span.line,
                "binding:missing_required_evidence".to_string(),
                "--require-binding-evidence / --require-output-provenance / --expected-pcm requires at least one `binding.evidence.v1` document in closed mode".to_string(),
            ));
        }
        if !ctx.binding_evidences.is_empty() {
            if ctx.ui_manifests.is_empty() {
                diags.push(Diagnostic::incomplete(
                    "RAIL-BINDING-INCOMPLETE",
                    rail.span.line,
                    "binding:missing_ui_manifest".to_string(),
                    "closed-mode `binding.evidence.v1` verification requires `--ui <ui.manifest.v1.json>`".to_string(),
                ));
            }
            if ctx.machine_manifests.is_empty() {
                diags.push(Diagnostic::incomplete(
                    "RAIL-BINDING-INCOMPLETE",
                    rail.span.line,
                    "binding:missing_machine_manifest".to_string(),
                    "closed-mode `binding.evidence.v1` verification requires `--machine <machine.manifest.v1.json>`".to_string(),
                ));
            }
        }

        // Build coverage sets from the single-pass `parsed_pcm_prov` analysis so `--expected-pcm`
        // coverage and multi-mount `pcm_components` sibling completeness share one canonical
        // identity, and only valid closed-mode bindings credit owning or imported `.pcm` files.
        let mut owned_pcm_by_binding: Vec<Option<PathBuf>> =
            Vec::with_capacity(ctx.binding_evidences.len());
        let mut covered_canon_pcms: BTreeSet<PathBuf> = BTreeSet::new();
        let mut covered_imported_pcms: BTreeSet<PathBuf> = BTreeSet::new();
        for prov in &parsed_pcm_prov {
            if prov.valid_for_coverage
                && let Some(ref canon) = prov.owner_canon
            {
                covered_canon_pcms.insert(canon.clone());
                covered_imported_pcms.extend(prov.imports_canon.iter().cloned());
            }
            owned_pcm_by_binding.push(prov.owner_canon.clone());
        }

        // Enforce explicit `--expected-pcm` coverage: every expected `.pcm` file on disk MUST
        // either be the unambiguous owning root `.pcm` of a valid `binding.evidence.v1` record,
        // OR be a strictly fragment-only `.pcm` (>=1 top-level `submount`, 0 top-level `mount`)
        // that is transitively imported by a valid closed-mode root binding.
        if !ctx.expected_pcm_files.is_empty() {
            for expected_pcm in &ctx.expected_pcm_files {
                let resolved = if expected_pcm.is_absolute() {
                    expected_pcm.clone()
                } else if let Some(base) = &ctx.provenance_base_dir {
                    base.join(expected_pcm)
                } else {
                    expected_pcm.clone()
                };
                match std::fs::canonicalize(&resolved) {
                    Ok(canon) => {
                        if covered_canon_pcms.contains(&canon) {
                            continue;
                        }
                        let credited_as_fragment = covered_imported_pcms.contains(&canon)
                            && std::fs::read_to_string(&canon)
                                .ok()
                                .and_then(|src| crate::pcm::parse_pcm_top_level(&src).ok())
                                .map(|top| top.is_fragment_only())
                                .unwrap_or(false);
                        if !credited_as_fragment {
                            diags.push(Diagnostic::incomplete(
                                "RAIL-BINDING-INCOMPLETE",
                                rail.span.line,
                                format!("expected_pcm:missing:{}", expected_pcm.display()),
                                format!(
                                    "expected mount file '{}' has no covering `binding.evidence.v1` record in closed mode",
                                    expected_pcm.display()
                                ),
                            ));
                        }
                    }
                    Err(e) => {
                        diags.push(Diagnostic::incomplete(
                            "RAIL-BINDING-INCOMPLETE",
                            rail.span.line,
                            format!("expected_pcm:unreadable:{}", expected_pcm.display()),
                            format!(
                                "cannot read expected mount file '{}' ({e})",
                                resolved.display()
                            ),
                        ));
                    }
                }
            }
        }

        // Multi-mount `.pcm` completeness: keyed by `(canonical_pcm_path, target)`.
        // If any binding in a `(canonical_pcm, target)` group declares `pcm_components`, EVERY
        // sibling component MUST have a covering binding in the same group AND all bindings in the
        // group must agree on the same `pcm_components` inventory.
        type SiblingGroupMember = (String, Option<BTreeSet<String>>);
        let mut seen_by_pcm_target: BTreeMap<(PathBuf, String), BTreeSet<String>> = BTreeMap::new();
        let mut group_bindings: BTreeMap<(PathBuf, String), Vec<SiblingGroupMember>> =
            BTreeMap::new();
        let mut declared_siblings: Vec<(PathBuf, String, String, Vec<String>)> = Vec::new();
        for (idx, binding) in ctx.binding_evidences.iter().enumerate() {
            let Some(comp) = binding
                .get("component")
                .and_then(Json::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let target = binding
                .get("target")
                .and_then(Json::as_str)
                .unwrap_or("default")
                .to_string();
            let owner_pcm = owned_pcm_by_binding.get(idx).and_then(|o| o.clone());

            let parsed_sibs: Option<Vec<String>> = if let Some(sib_val) =
                binding.get("pcm_components")
            {
                match sib_val.as_arr() {
                    Some(arr)
                        if !arr.is_empty()
                            && arr.iter().all(|x| {
                                x.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false)
                            }) =>
                    {
                        let sibs: Vec<String> = arr
                            .iter()
                            .filter_map(Json::as_str)
                            .map(String::from)
                            .collect();
                        if !sibs.iter().any(|s| s == comp) {
                            diags.push(Diagnostic::incomplete(
                                "RAIL-BINDING-INCOMPLETE",
                                rail.span.line,
                                format!("binding:{comp}:pcm_components_self"),
                                format!(
                                    "binding.evidence.v1 for '{comp}' declares `pcm_components` without including itself"
                                ),
                            ));
                        }
                        Some(sibs)
                    }
                    _ => {
                        diags.push(Diagnostic::incomplete(
                            "RAIL-BINDING-INCOMPLETE",
                            rail.span.line,
                            format!("binding:{comp}:invalid_pcm_components"),
                            format!(
                                "binding.evidence.v1 for '{comp}' has invalid `pcm_components` (expected non-empty array of component names)"
                            ),
                        ));
                        None
                    }
                }
            } else {
                None
            };

            let Some(pcm_canon) = owner_pcm else {
                if parsed_sibs.is_some() {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-BINDING-INCOMPLETE",
                        rail.span.line,
                        format!("binding:{comp}:pcm_components_missing_pcm"),
                        format!(
                            "binding.evidence.v1 for '{comp}' declares `pcm_components` without a valid owning `.pcm` file in `provenance.inputs`"
                        ),
                    ));
                }
                continue;
            };

            seen_by_pcm_target
                .entry((pcm_canon.clone(), target.clone()))
                .or_default()
                .insert(comp.to_string());
            let sib_set = parsed_sibs
                .as_ref()
                .map(|v| v.iter().cloned().collect::<BTreeSet<_>>());
            group_bindings
                .entry((pcm_canon.clone(), target.clone()))
                .or_default()
                .push((comp.to_string(), sib_set));
            if let Some(sibs) = parsed_sibs {
                declared_siblings.push((pcm_canon, target, comp.to_string(), sibs));
            }
        }
        for (pcm_canon, target, comp, sibs) in declared_siblings {
            let present = seen_by_pcm_target.get(&(pcm_canon.clone(), target.clone()));
            for sib in sibs {
                if !present.map(|s| s.contains(&sib)).unwrap_or(false) {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-BINDING-INCOMPLETE",
                        rail.span.line,
                        format!("binding:{comp}:missing_sibling:{sib}:{target}"),
                        format!(
                            "binding.evidence.v1 for '{comp}' (target={target}, source='{}') declares sibling mount '{sib}', but no matching `binding.evidence.v1` for '{sib}' was provided",
                            pcm_canon.display()
                        ),
                    ));
                }
            }
        }
        for ((pcm_canon, target), members) in group_bindings {
            let first_declared = members.iter().find_map(|(_, s)| s.as_ref());
            if let Some(expected_set) = first_declared {
                for (comp, sib_opt) in &members {
                    if sib_opt.as_ref() != Some(expected_set) {
                        diags.push(Diagnostic::incomplete(
                            "RAIL-BINDING-INCOMPLETE",
                            rail.span.line,
                            format!("binding:{comp}:inconsistent_pcm_components:{target}"),
                            format!(
                                "binding.evidence.v1 for '{comp}' (target={target}, source='{}') has inconsistent or missing `pcm_components` compared to sibling evidence",
                                pcm_canon.display()
                            ),
                        ));
                    }
                }
            }
        }
    }

    // Enforce mount-to-evidence coverage whenever the strict Wave 4 profile is enabled OR
    // decoupled `binding.evidence.v1` files are supplied alongside declared mounts in closed mode.
    if rail.mode == RailMode::Closed
        && (ctx.require_binding_evidence || !ctx.binding_evidences.is_empty())
    {
        for m in &rail.mounts {
            match covered_binding_components.get(&m.component) {
                None => {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-BINDING-INCOMPLETE",
                        m.span.line,
                        format!("mount:{}:missing_binding_evidence", m.component),
                        format!(
                            "mount '{}' requires a matching `binding.evidence.v1` record in closed mode",
                            m.component
                        ),
                    ));
                }
                Some(&edge_count) if !m.items.is_empty() && edge_count == 0 => {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-BINDING-INCOMPLETE",
                        m.span.line,
                        format!("mount:{}:empty_binding_edges", m.component),
                        format!(
                            "binding.evidence.v1 for populated mount '{}' reported 0 edges",
                            m.component
                        ),
                    ));
                }
                Some(_) => {}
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

#[derive(Debug, Clone)]
struct PortInfo {
    kind: String,
    states: Vec<String>,
}

/// Platform-agnostic port lookup against canonical `ui.manifest.v1` `components[name].ports[port]`.
fn lookup_port(comp: &Json, port: &str) -> Option<PortInfo> {
    let ports = comp.get("ports").and_then(Json::as_obj)?;
    let p = ports.get(port)?;
    let kind = p.get("kind").and_then(Json::as_str).unwrap_or("port").to_string();
    let states = p
        .get("states")
        .and_then(Json::as_arr)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    Some(PortInfo { kind, states })
}

/// Collect required ports with their declared kind (`"signal" | "slot" | "prop" | "variant"`).
/// Zero hardcoded HTML/DOM tag names inside `airail-core`.
fn required_ports_with_kind(comp: &Json) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(ports) = comp.get("ports").and_then(Json::as_obj) {
        for (name, p) in ports {
            if p.get("required").and_then(Json::as_bool) == Some(true) {
                let kind = p
                    .get("kind")
                    .and_then(Json::as_str)
                    .unwrap_or("prop")
                    .to_string();
                out.push((name.clone(), kind));
            }
        }
    }
    out
}

fn port_kind_bucket(kind: &str) -> &'static str {
    match kind {
        "signal" => "signal",
        "slot" | "extern" => "slot",
        _ => "prop",
    }
}

/// Look up an encapsulated component-level signal port in `ui.manifest.v1`
/// (`components[comp].ports[sig]` with `kind == "signal"`).
/// Returns `Some(params_map)` mapping parameter name -> type string when found.
fn lookup_ui_signal_params(comp: &Json, sig: &str) -> Option<BTreeMap<String, String>> {
    let ports = comp.get("ports").and_then(Json::as_obj)?;
    let p = ports.get(sig)?;
    if p.get("kind").and_then(Json::as_str) != Some("signal") {
        return None;
    }
    let mut params = BTreeMap::new();
    if let Some(pm) = p.get("params").and_then(Json::as_obj) {
        for (k, v) in pm {
            if let Some(ty) = v.as_str() {
                params.insert(k.clone(), ty.to_string());
            }
        }
    }
    Some(params)
}

fn normalize_payload_type(raw: &str) -> String {
    let t = raw.trim().trim_end_matches('?').trim().to_ascii_lowercase();
    match t.as_str() {
        "string" | "str" => "string".into(),
        "bool" | "boolean" => "bool".into(),
        "number" | "int" | "float" | "i8" | "i16" | "i32" | "i64" | "u8" | "u16" | "u32"
        | "u64" | "f32" | "f64" | "usize" | "isize" => "number".into(),
        _ => t,
    }
}

fn payload_types_compatible(actual: &str, expected: &str) -> bool {
    normalize_payload_type(actual) == normalize_payload_type(expected)
}

#[derive(Debug, Clone)]
struct MountedCtx<'a> {
    ctx_name: String,
    ctx_json: Option<&'a Json>,
    machine_states: Vec<String>,
    valid_in_facts: BTreeSet<String>,
    in_fact_fields: BTreeMap<String, BTreeMap<String, String>>,
}

struct MountScope<'a> {
    entries: Vec<MountedCtx<'a>>,
}

impl<'a> MountScope<'a> {
    fn resolve_view<'b>(&'a self, path: &'b str) -> Result<(Option<&'a MountedCtx<'a>>, &'b str), String> {
        if self.entries.is_empty() {
            return Ok((None, path));
        }
        if self.entries.len() == 1 {
            let only = &self.entries[0];
            if let Some((head, rest)) = path.split_once('.')
                && head == only.ctx_name
            {
                return Ok((Some(only), rest));
            }
            return Ok((Some(only), path));
        }
        let Some((ctx_prefix, rest)) = path.split_once('.') else {
            return Err(format!(
                "multi-context mount requires qualified '<context>.<view>.<field>', got '{path}'"
            ));
        };
        if let Some(found) = self.entries.iter().find(|e| e.ctx_name == ctx_prefix) {
            Ok((Some(found), rest))
        } else {
            let names: Vec<&str> = self.entries.iter().map(|e| e.ctx_name.as_str()).collect();
            Err(format!(
                "view path '{path}' references context '{ctx_prefix}' not mounted here (mounted: [{}])",
                names.join(", ")
            ))
        }
    }

    fn resolve_fact<'b>(&'a self, fact: &'b str) -> Result<(Option<&'a MountedCtx<'a>>, &'b str), String> {
        if self.entries.is_empty() {
            return Ok((None, fact));
        }
        if self.entries.len() == 1 {
            let only = &self.entries[0];
            if let Some((head, rest)) = fact.split_once('.') {
                if head == only.ctx_name {
                    return Ok((Some(only), rest));
                }
                return Err(format!(
                    "signal target '{fact}' references context '{head}' not mounted here (mounted: ['{}'])",
                    only.ctx_name
                ));
            }
            return Ok((Some(only), fact));
        }
        let Some((ctx_prefix, fact_name)) = fact.split_once('.') else {
            let names: Vec<&str> = self.entries.iter().map(|e| e.ctx_name.as_str()).collect();
            return Err(format!(
                "multi-context mount requires qualified '<context>.<fact>', got '{fact}' (mounted: [{}])",
                names.join(", ")
            ));
        };
        if let Some(found) = self.entries.iter().find(|e| e.ctx_name == ctx_prefix) {
            Ok((Some(found), fact_name))
        } else {
            let names: Vec<&str> = self.entries.iter().map(|e| e.ctx_name.as_str()).collect();
            Err(format!(
                "signal target '{fact}' references context '{ctx_prefix}' not mounted here (mounted: [{}])",
                names.join(", ")
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_signal_payload(
    target_comp: &str,
    signal_name: &str,
    ui_params: &BTreeMap<String, String>,
    call: &FactCall,
    scope: &MountScope<'_>,
    fact_ctx: &MountedCtx<'_>,
    fact_name: &str,
    elem_struct_fields: Option<&BTreeMap<String, Json>>,
    diags: &mut Vec<Diagnostic>,
) {
    let Some(expected_fields) = fact_ctx.in_fact_fields.get(fact_name) else {
        return;
    };
    let mut provided: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
    for (k, ty) in ui_params {
        provided.insert(k.clone(), (Some(ty.clone()), None));
    }
    for arg in &call.args {
        let field_name = match &arg.name {
            Some(n) => n.clone(),
            None => match &arg.value {
                FactArgValue::Path(p) => p.rsplit('.').next().unwrap_or(p).to_string(),
                _ => continue,
            },
        };
        if let Some(ref explicit_name) = arg.name
            && !expected_fields.is_empty()
            && !expected_fields.contains_key(explicit_name)
        {
            let avail: Vec<&str> = expected_fields.keys().map(String::as_str).collect();
            diags.push(Diagnostic::err_id(
                "RAIL-SIGNAL-PAYLOAD-MISMATCH",
                call.span.line,
                target_comp,
                Some(explicit_name.clone()),
                format!("mount:{target_comp}:signal:{signal_name}:unknown_param:{explicit_name}"),
                format!(
                    "signal '{signal_name}' -> fact '{}' passes unknown parameter '{explicit_name}'{}",
                    call.fact,
                    format_available_list(&avail)
                ),
            ));
            continue;
        }
        let resolved = match &arg.value {
            FactArgValue::Str(s) => (Some("string".to_string()), Some(s.clone())),
            FactArgValue::Int(_) | FactArgValue::Float(_) => (Some("number".to_string()), None),
            FactArgValue::Bool(_) => (Some("bool".to_string()), None),
            FactArgValue::Path(p) => {
                let ty = if let Some(rest) = p.strip_prefix("row.").or_else(|| p.strip_prefix("item.")) {
                    let f = rest.split('.').next().unwrap_or(rest);
                    elem_struct_fields
                        .and_then(|ef| ef.get(f))
                        .and_then(Json::as_str)
                        .map(String::from)
                } else if let Ok((Some(vc), local_path)) = scope.resolve_view(p) {
                    lookup_view_field_type(vc.ctx_json, local_path).map(String::from)
                } else {
                    None
                };
                (ty, None)
            }
        };
        provided.insert(field_name, resolved);
    }
    for (param_name, expected_ty) in expected_fields {
        let is_opt = expected_ty.trim().ends_with('?');
        match provided.get(param_name) {
            None if !is_opt => {
                diags.push(Diagnostic::err_id(
                    "RAIL-SIGNAL-PAYLOAD-MISMATCH",
                    call.span.line,
                    target_comp,
                    Some(param_name.clone()),
                    format!("mount:{target_comp}:signal:{signal_name}:missing_param:{param_name}"),
                    format!(
                        "signal '{signal_name}' -> fact '{}' is missing required parameter '{param_name}: {expected_ty}'",
                        call.fact
                    ),
                ));
            }
            Some((Some(actual_ty), str_lit)) => {
                if let Some(lit) = str_lit
                    && let Some(tags) = resolve_type_tags(fact_ctx.ctx_json, expected_ty)
                {
                    if !tags.iter().any(|t| t == lit) {
                        diags.push(Diagnostic::err_id(
                            "RAIL-SIGNAL-PAYLOAD-MISMATCH",
                            call.span.line,
                            target_comp,
                            Some(param_name.clone()),
                            format!("mount:{target_comp}:signal:{signal_name}:bad_variant:{param_name}:{lit}"),
                            format!(
                                "signal '{signal_name}' -> fact '{}' parameter '{param_name}' literal \"{lit}\" is not a valid variant of '{expected_ty}'{}",
                                call.fact,
                                format_available_list(&tags)
                            ),
                        ));
                    }
                } else if !payload_types_compatible(actual_ty, expected_ty) {
                    diags.push(Diagnostic::err_id(
                        "RAIL-SIGNAL-PAYLOAD-MISMATCH",
                        call.span.line,
                        target_comp,
                        Some(param_name.clone()),
                        format!("mount:{target_comp}:signal:{signal_name}:type_mismatch:{param_name}"),
                        format!(
                            "signal '{signal_name}' -> fact '{}' parameter '{param_name}' type mismatch: UI provides '{actual_ty}', machine expects '{expected_ty}'",
                            call.fact
                        ),
                    ));
                }
            }
            _ => {}
        }
    }
}

/// Resolve finite tag set for an enum type or string-literal union in `machine.manifest.v1`.
fn resolve_type_tags(m_ctx: Option<&Json>, ty: &str) -> Option<Vec<String>> {
    let ty = ty.trim().trim_end_matches('?').trim();
    if ty.contains('|') {
        let mut tags = Vec::new();
        for part in ty.split('|') {
            let p = part.trim();
            if p.starts_with('"') && p.ends_with('"') && p.len() >= 2 {
                tags.push(p[1..p.len() - 1].to_string());
            } else {
                return None;
            }
        }
        return if tags.is_empty() { None } else { Some(tags) };
    }
    let ctx = m_ctx?;
    let types = ctx.get("types").and_then(Json::as_obj)?;
    let td = types.get(ty)?;
    if td.get("kind").and_then(Json::as_str) == Some("enum") {
        let arr = td.get("variants").and_then(Json::as_arr)?;
        let tags: Vec<String> = arr.iter().filter_map(|v| v.as_str().map(String::from)).collect();
        return if tags.is_empty() { None } else { Some(tags) };
    }
    None
}

fn lookup_view_field_type<'a>(m_ctx: Option<&'a Json>, path: &str) -> Option<&'a str> {
    let ctx = m_ctx?;
    let mut parts = path.split('.');
    let view_name = parts.next()?;
    let field = parts.next()?;
    let views = ctx.get("views").and_then(Json::as_obj)?;
    let view_obj = views.get(view_name)?;
    let fields = view_obj.get("fields").and_then(Json::as_obj)?;
    fields.get(field).and_then(Json::as_str)
}

fn lookup_struct_fields<'a>(m_ctx: Option<&'a Json>, struct_name: &str) -> Option<&'a BTreeMap<String, Json>> {
    let ctx = m_ctx?;
    let types = ctx.get("types").and_then(Json::as_obj)?;
    let td = types.get(struct_name)?;
    if td.get("kind").and_then(Json::as_str) == Some("struct") {
        td.get("fields").and_then(Json::as_obj)
    } else {
        None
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

    // Verify EVERY `binding.evidence.v1` document INDEPENDENTLY (strictly isolated per document
    // so two partial targets — e.g. React + DOM — can NEVER combine into a false PASS, even when
    // an inline `.rail` mount also exists for that component!).
    if rail.mode == RailMode::Closed && !ctx.binding_evidences.is_empty() {
        if ui_components.is_empty() {
            diags.push(Diagnostic::incomplete(
                "RAIL-BINDING-INCOMPLETE",
                rail.span.line,
                "binding:empty_ui_components".to_string(),
                "closed-mode `binding.evidence.v1` verification requires at least one declared component in `ui.manifest.v1`".to_string(),
            ));
        }
        if machine_ctxs.is_empty() {
            diags.push(Diagnostic::incomplete(
                "RAIL-BINDING-INCOMPLETE",
                rail.span.line,
                "binding:empty_machine_contexts".to_string(),
                "closed-mode `binding.evidence.v1` verification requires at least one declared context in `machine.manifest.v1`".to_string(),
            ));
        }
    }

    // Track per-component wired ports via SET INTERSECTION across documents for inline `.rail`
    // mount fallback so two partial documents can NEVER union into a PASS!
    let mut evidence_docs_by_comp: BTreeMap<String, Vec<BTreeMap<&'static str, BTreeSet<String>>>> =
        BTreeMap::new();

    // Pre-collect inline `.rail` mount wired ports per component so an inline mount + a complete
    // evidence doc collaborate cleanly without ever leaking across separate evidence docs.
    let mut inline_wired_by_comp: BTreeMap<(String, &'static str), BTreeSet<String>> =
        BTreeMap::new();
    for mb in &rail.mounts {
        for item in &mb.items {
            match item {
                MountItem::Binding { port, .. } => {
                    inline_wired_by_comp
                        .entry((mb.component.clone(), "prop"))
                        .or_default()
                        .insert(port.clone());
                }
                MountItem::Signal { signal, .. } => {
                    inline_wired_by_comp
                        .entry((mb.component.clone(), "signal"))
                        .or_default()
                        .insert(signal.clone());
                }
                MountItem::Each { port, .. } => {
                    inline_wired_by_comp
                        .entry((mb.component.clone(), "slot"))
                        .or_default()
                        .insert(port.clone());
                }
                MountItem::SubMount(sub) => {
                    if let Some(at) = &sub.at {
                        inline_wired_by_comp
                            .entry((mb.component.clone(), "slot"))
                            .or_default()
                            .insert(at.clone());
                    }
                }
                MountItem::WhenMount { mount, .. } => {
                    if let Some(at) = &mount.at {
                        inline_wired_by_comp
                            .entry((mb.component.clone(), "slot"))
                            .or_default()
                            .insert(at.clone());
                    }
                }
                MountItem::MatchMount { at, .. } => {
                    inline_wired_by_comp
                        .entry((mb.component.clone(), "slot"))
                        .or_default()
                        .insert(at.clone());
                }
            }
        }
    }

    for (doc_idx, binding) in ctx.binding_evidences.iter().enumerate() {
        let root_comp_opt = binding
            .get("component")
            .and_then(Json::as_str)
            .filter(|s| !s.trim().is_empty());

        // Document-scoped instance table: instance_id -> declared component_name.
        let mut doc_instances: BTreeMap<String, String> = BTreeMap::new();
        let mut has_explicit_instances = false;
        if let Some(insts_val) = binding.get("mounted_instances") {
            let Some(insts) = insts_val.as_arr() else {
                if rail.mode == RailMode::Closed {
                    diags.push(Diagnostic::incomplete(
                        "RAIL-BINDING-INCOMPLETE",
                        rail.span.line,
                        format!("binding[{doc_idx}]:invalid_mounted_instances"),
                        format!(
                            "binding.evidence.v1 #{doc_idx} `mounted_instances` must be an array"
                        ),
                    ));
                }
                continue;
            };
            if !insts.is_empty() {
                has_explicit_instances = true;
                for (ii, inst) in insts.iter().enumerate() {
                    let comp_opt = inst
                        .get("component")
                        .and_then(Json::as_str)
                        .filter(|s| !s.trim().is_empty());
                    let id_opt = inst
                        .get("instance")
                        .and_then(Json::as_str)
                        .filter(|s| !s.trim().is_empty());
                    match (id_opt, comp_opt) {
                        (Some(inst_id), Some(comp)) => {
                            if let Some(prev) =
                                doc_instances.insert(inst_id.to_string(), comp.to_string())
                            {
                                diags.push(Diagnostic::err_id(
                                    "RAIL-MOUNT-UI",
                                    rail.span.line,
                                    comp,
                                    Some(inst_id.to_string()),
                                    format!("binding[{doc_idx}]:duplicate_instance:{inst_id}"),
                                    format!(
                                        "binding.evidence.v1 #{doc_idx} declares duplicate instance '{inst_id}' (was '{prev}', redefined as '{comp}')"
                                    ),
                                ));
                            }
                        }
                        _ => {
                            if rail.mode == RailMode::Closed {
                                diags.push(Diagnostic::incomplete(
                                    "RAIL-BINDING-INCOMPLETE",
                                    rail.span.line,
                                    format!("binding[{doc_idx}]:malformed_instance[{ii}]"),
                                    format!(
                                        "binding.evidence.v1 #{doc_idx} `mounted_instances[{ii}]` must declare non-empty `instance` and `component` strings"
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
        }
        // Authoritative root identity check: root `component` MUST match if `mounted_instances`
        // declares an entry under the root ID, and MUST itself exist in `ui.manifest.v1`!
        if let Some(root_comp) = root_comp_opt {
            if let Some(existing) = doc_instances.get(root_comp) {
                if existing != root_comp {
                    diags.push(Diagnostic::err_id(
                        "RAIL-MOUNT-UI",
                        rail.span.line,
                        root_comp,
                        Some(existing.clone()),
                        format!("binding[{doc_idx}]:root_conflict:{root_comp}:{existing}"),
                        format!(
                            "binding.evidence.v1 #{doc_idx} root component '{root_comp}' conflicts with `mounted_instances` entry mapping '{root_comp}' to '{existing}'"
                        ),
                    ));
                }
            } else {
                doc_instances.insert(root_comp.to_string(), root_comp.to_string());
            }
            if !ui_components.is_empty() && !ui_components.contains_key(root_comp) {
                diags.push(Diagnostic::err_id(
                    "RAIL-MOUNT-UI",
                    rail.span.line,
                    root_comp,
                    None,
                    format!("binding[{doc_idx}]:root_missing_ui:{root_comp}"),
                    format!(
                        "binding.evidence.v1 #{doc_idx} root component '{root_comp}' not found in ui.manifest.v1"
                    ),
                ));
            }
        }

        // Document-scoped wired port index: (instance_id, component_name, kind_bucket) -> ports.
        let mut doc_wired: BTreeMap<(String, String, &'static str), BTreeSet<String>> =
            BTreeMap::new();
        let mut doc_root_wired_by_bucket: BTreeMap<&'static str, BTreeSet<String>> =
            BTreeMap::new();

        if let Some(edges) = binding.get("edges").and_then(Json::as_arr) {
            for edge in edges {
                let kind = edge.get("kind").and_then(Json::as_str).unwrap_or("prop");
                let bucket = port_kind_bucket(kind);
                let from = edge.get("from").and_then(Json::as_str).unwrap_or("");
                let to = edge.get("to").and_then(Json::as_str).unwrap_or("");
                let explicit_inst = edge
                    .get("instance")
                    .and_then(Json::as_str)
                    .filter(|s| !s.trim().is_empty());

                if bucket == "signal" {
                    if let Some((endpoint_comp, port)) = from.split_once('.') {
                        let inst_key = explicit_inst.unwrap_or(endpoint_comp);
                        let expected_comp = doc_instances
                            .get(inst_key)
                            .map(String::as_str)
                            .or(if !has_explicit_instances {
                                root_comp_opt
                            } else {
                                None
                            });
                        if let Some(exp) = expected_comp {
                            if endpoint_comp != exp {
                                diags.push(Diagnostic::err_id(
                                    "RAIL-MOUNT-UI",
                                    rail.span.line,
                                    endpoint_comp,
                                    Some(port.to_string()),
                                    format!(
                                        "binding[{doc_idx}]:{inst_key}:endpoint_mismatch:{endpoint_comp}:{exp}"
                                    ),
                                    format!(
                                        "binding.evidence.v1 signal '{from}' targets component '{endpoint_comp}', which does not match declared instance '{inst_key}' component '{exp}'"
                                    ),
                                ));
                            } else {
                                doc_wired
                                    .entry((inst_key.to_string(), exp.to_string(), "signal"))
                                    .or_default()
                                    .insert(port.to_string());
                                if Some(exp) == root_comp_opt && inst_key == exp {
                                    doc_root_wired_by_bucket
                                        .entry("signal")
                                        .or_default()
                                        .insert(port.to_string());
                                }
                            }
                        } else if has_explicit_instances {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-UI",
                                rail.span.line,
                                endpoint_comp,
                                Some(port.to_string()),
                                format!("binding[{doc_idx}]:undeclared_instance:{inst_key}"),
                                format!(
                                    "binding.evidence.v1 edge '{from} -> {to}' references undeclared instance '{inst_key}'"
                                ),
                            ));
                        }
                    }
                    // Independently verify the target fact exists in `machine.manifest.v1`.
                    if !machine_ctxs.is_empty() && !to.trim().is_empty() {
                        let fact_exists = if let Some((ctx_name, fact_name)) = to.split_once('.') {
                            machine_ctxs
                                .get(ctx_name)
                                .and_then(|mc| mc.get("in_facts"))
                                .and_then(Json::as_arr)
                                .map(|arr| {
                                    arr.iter().any(|f| {
                                        f.get("name").and_then(Json::as_str) == Some(fact_name)
                                    })
                                })
                                .unwrap_or(false)
                        } else {
                            machine_ctxs.values().any(|mc| {
                                mc.get("in_facts")
                                    .and_then(Json::as_arr)
                                    .map(|arr| {
                                        arr.iter().any(|f| {
                                            f.get("name").and_then(Json::as_str) == Some(to)
                                        })
                                    })
                                    .unwrap_or(false)
                            })
                        };
                        if !fact_exists {
                            let comp_subject = explicit_inst.or(root_comp_opt).unwrap_or("binding");
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-EVENT",
                                rail.span.line,
                                comp_subject,
                                Some(to.to_string()),
                                format!("binding[{doc_idx}]:{comp_subject}:missing_fact:{to}"),
                                format!(
                                    "binding.evidence.v1 signal '{from} -> {to}' targets undeclared machine fact '{to}'"
                                ),
                            ));
                        }
                    }
                } else if kind != "signal_arg"
                    && let Some((endpoint_comp, port)) = to.split_once('.')
                {
                    let inst_key = explicit_inst.unwrap_or(endpoint_comp);
                    let expected_comp = doc_instances
                        .get(inst_key)
                        .map(String::as_str)
                        .or(if !has_explicit_instances {
                            root_comp_opt
                        } else {
                            None
                        });
                    if let Some(exp) = expected_comp {
                        if endpoint_comp != exp {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-UI",
                                rail.span.line,
                                endpoint_comp,
                                Some(port.to_string()),
                                format!(
                                    "binding[{doc_idx}]:{inst_key}:prop_endpoint_mismatch:{endpoint_comp}:{exp}"
                                ),
                                format!(
                                    "binding.evidence.v1 {kind} edge '{from} -> {to}' targets component '{endpoint_comp}', which does not match declared instance '{inst_key}' component '{exp}'"
                                ),
                            ));
                        } else {
                            doc_wired
                                .entry((inst_key.to_string(), exp.to_string(), bucket))
                                .or_default()
                                .insert(port.to_string());
                            if Some(exp) == root_comp_opt && inst_key == exp {
                                doc_root_wired_by_bucket
                                    .entry(bucket)
                                    .or_default()
                                    .insert(port.to_string());
                            }
                        }
                    } else if has_explicit_instances {
                        diags.push(Diagnostic::err_id(
                            "RAIL-MOUNT-UI",
                            rail.span.line,
                            endpoint_comp,
                            Some(port.to_string()),
                            format!("binding[{doc_idx}]:undeclared_prop_instance:{inst_key}"),
                            format!(
                                "binding.evidence.v1 {kind} edge '{from} -> {to}' references undeclared instance '{inst_key}'"
                            ),
                        ));
                    }
                }
            }
        }

        if let Some(rc) = root_comp_opt {
            evidence_docs_by_comp
                .entry(rc.to_string())
                .or_default()
                .push(doc_root_wired_by_bucket);
        }

        // Verify EVERY declared component instance in THIS document independently — including
        // root components that also have inline `.rail` mounts (combining ONLY this document's
        // edges with inline `.rail` bindings, NEVER with another evidence document!).
        for (inst_id, comp_name) in &doc_instances {
            if !ui_components.is_empty() && !ui_components.contains_key(comp_name) {
                diags.push(Diagnostic::err_id(
                    "RAIL-MOUNT-UI",
                    rail.span.line,
                    comp_name,
                    None,
                    format!("binding[{doc_idx}]:{inst_id}:missing_ui:{comp_name}"),
                    format!(
                        "binding.evidence.v1 component '{comp_name}' (instance '{inst_id}') not found in ui.manifest.v1"
                    ),
                ));
                continue;
            }
            if rail.mode != RailMode::Closed {
                continue;
            }
            if let Some(ui_comp) = ui_components.get(comp_name).copied() {
                for (req, req_kind) in required_ports_with_kind(ui_comp) {
                    let bucket = port_kind_bucket(&req_kind);
                    let wired_in_doc = doc_wired
                        .get(&(inst_id.clone(), comp_name.clone(), bucket))
                        .map(|s| s.contains(&req))
                        .unwrap_or(false);
                    let wired_inline = inst_id == comp_name
                        && inline_wired_by_comp
                            .get(&(comp_name.clone(), bucket))
                            .map(|s| s.contains(&req))
                            .unwrap_or(false);
                    if !wired_in_doc && !wired_inline {
                        diags.push(Diagnostic::err_id(
                            "RAIL-DEAD-CONTROL",
                            rail.span.line,
                            comp_name,
                            Some(req.clone()),
                            format!("binding[{doc_idx}]:{inst_id}:dead_control:{req}"),
                            format!(
                                "required {req_kind} port '{req}' on '{comp_name}' (instance '{inst_id}') is not wired with a matching '{bucket}' edge in binding.evidence.v1 #{doc_idx} (dead control)"
                            ),
                        ));
                    }
                }
            }
        }
    }

    // Build intersection across all evidence documents for each root component so inline `.rail`
    // mounts only credit a port as evidence-wired when EVERY evidence document for that component
    // wires it!
    let mut evidence_wired_by_comp: BTreeMap<(String, &'static str), BTreeSet<String>> =
        BTreeMap::new();
    for (comp, docs) in &evidence_docs_by_comp {
        for bucket in ["signal", "prop", "slot"] {
            let mut iter = docs.iter();
            if let Some(first) = iter.next() {
                let mut common: BTreeSet<String> =
                    first.get(bucket).cloned().unwrap_or_default();
                for other in iter {
                    let other_set = other.get(bucket);
                    common.retain(|p| other_set.map(|s| s.contains(p)).unwrap_or(false));
                }
                if !common.is_empty() {
                    evidence_wired_by_comp.insert((comp.clone(), bucket), common);
                }
            }
        }
    }

    let mut active_stack: Vec<String> = Vec::new();
    for mb in &rail.mounts {
        check_mount_block(
            rail,
            mb,
            &[],
            &ui_components,
            &machine_ctxs,
            &evidence_wired_by_comp,
            &mut active_stack,
            diags,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn check_mount_block(
    rail: &RailFile,
    mb: &MountBlock,
    inherited_machines: &[String],
    ui_components: &BTreeMap<String, &Json>,
    machine_ctxs: &BTreeMap<String, &Json>,
    evidence_wired: &BTreeMap<(String, &'static str), BTreeSet<String>>,
    active_stack: &mut Vec<String>,
    diags: &mut Vec<Diagnostic>,
) {
    if let Some(pos) = active_stack.iter().position(|c| c == &mb.component) {
        let mut cyc: Vec<String> = active_stack[pos..].to_vec();
        cyc.push(mb.component.clone());
        let joined = cyc.join(" -> ");
        diags.push(Diagnostic::err_id(
            "RAIL-MOUNT-CYCLE",
            mb.span.line,
            &mb.component,
            None,
            format!("mount:cycle:{joined}"),
            format!("cyclic sub-mount detected: {joined}"),
        ));
        return;
    }

    let ui_comp = ui_components.get(&mb.component).copied();
    if !ui_components.is_empty() && ui_comp.is_none() {
        diags.push(Diagnostic::err_id(
            "RAIL-MOUNT-UI",
            mb.span.line,
            &mb.component,
            None,
            format!("mount:{}:missing_ui", mb.component),
            format!("mounted target '{}' not found in manifest", mb.component),
        ));
    }

    let eff_machines: &[String] = if mb.machines.is_empty() {
        inherited_machines
    } else {
        &mb.machines
    };

    let mut scope_entries: Vec<MountedCtx<'_>> = Vec::new();
    if eff_machines.is_empty() {
        diags.push(Diagnostic::err_id(
            "RAIL-MOUNT-MACHINE",
            mb.span.line,
            &mb.component,
            None,
            format!("mount:{}:missing_machine", mb.component),
            format!("mount '{}' has no `to <source>` and no enclosing source context", mb.component),
        ));
    } else {
        let mut seen_ctxs: BTreeSet<&str> = BTreeSet::new();
        for mp in eff_machines {
            let mut parts = mp.split('.');
            let cn = parts.next().unwrap_or("");
            if !seen_ctxs.insert(cn) {
                diags.push(Diagnostic::err_id(
                    "RAIL-MOUNT-DUPLICATE-CTX",
                    mb.span.line,
                    &mb.component,
                    Some(cn.to_string()),
                    format!("mount:{}:duplicate_ctx:{cn}", mb.component),
                    format!(
                        "mount '{}' lists context '{}' more than once; mount at most one machine per context",
                        mb.component, cn
                    ),
                ));
                continue;
            }
            let mn = parts.next();
            let mc = machine_ctxs.get(cn).copied();
            if !machine_ctxs.is_empty() && mc.is_none() {
                diags.push(Diagnostic::err_id(
                    "RAIL-MOUNT-MACHINE",
                    mb.span.line,
                    &mb.component,
                    Some(cn.to_string()),
                    format!("mount:{}:missing_ctx:{cn}", mb.component),
                    format!("mounted machine context '{cn}' not found in machine.manifest.v1"),
                ));
            }
            let mo = mc.and_then(|c| {
                let machines = c.get("machines")?.as_obj()?;
                match mn {
                    Some(name) => machines.get(name),
                    None => machines.values().next(),
                }
            });
            if mc.is_some() && mo.is_none() {
                diags.push(Diagnostic::err_id(
                    "RAIL-MOUNT-MACHINE",
                    mb.span.line,
                    &mb.component,
                    Some(mp.to_string()),
                    format!("mount:{}:missing_machine:{mp}", mb.component),
                    format!("machine '{mp}' not found in context '{cn}'"),
                ));
            }
            let valid_in_facts: BTreeSet<String> = mc
                .and_then(|c| c.get("in_facts"))
                .and_then(Json::as_arr)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|f| f.get("name").and_then(Json::as_str).map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let in_fact_fields: BTreeMap<String, BTreeMap<String, String>> = mc
                .and_then(|c| c.get("in_facts"))
                .and_then(Json::as_arr)
                .map(|arr| {
                    let mut map = BTreeMap::new();
                    for f in arr {
                        if let Some(name) = f.get("name").and_then(Json::as_str) {
                            let mut fields = BTreeMap::new();
                            if let Some(fm) = f.get("fields").and_then(Json::as_obj) {
                                for (k, v) in fm {
                                    if let Some(ty) = v.as_str() {
                                        fields.insert(k.clone(), ty.to_string());
                                    }
                                }
                            }
                            map.insert(name.to_string(), fields);
                        }
                    }
                    map
                })
                .unwrap_or_default();
            let machine_states: Vec<String> = mo
                .and_then(|m| m.get("states"))
                .and_then(Json::as_arr)
                .map(|arr| arr.iter().filter_map(|s| s.as_str().map(String::from)).collect())
                .unwrap_or_default();
            scope_entries.push(MountedCtx {
                ctx_name: cn.to_string(),
                ctx_json: mc,
                machine_states,
                valid_in_facts,
                in_fact_fields,
            });
        }
    }
    let scope = MountScope { entries: scope_entries };

    active_stack.push(mb.component.clone());
    let mut wired_ports: BTreeSet<String> = BTreeSet::new();

    for item in &mb.items {
        match item {
            MountItem::Binding { port, from, span } => {
                wired_ports.insert(port.clone());
                let resolved_ctx = check_scoped_view_path(&scope, &mb.component, from, *span, diags);
                if let Some(comp) = ui_comp {
                    match lookup_port(comp, port) {
                        None => {
                            let hint = format_available_list(&list_ui_ports(comp, Some("bindable")));
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-PORT",
                                span.line,
                                &mb.component,
                                Some(port.clone()),
                                format!("mount:{}:port:{port}", mb.component),
                                format!("port '{port}' not declared on target '{}'{}", mb.component, hint),
                            ));
                        }
                        Some(pinfo) => {
                            if let Some(mc) = resolved_ctx
                                && pinfo.kind == "variant"
                                && !pinfo.states.is_empty()
                                && (port == "phase" || port == "state" || port == "mode")
                                && !mc.machine_states.is_empty()
                            {
                                let ui_set: BTreeSet<&str> =
                                    pinfo.states.iter().map(String::as_str).collect();
                                for st in &mc.machine_states {
                                    let top = st.split('.').next().unwrap_or(st);
                                    if !ui_set.contains(st.as_str()) && !ui_set.contains(top) {
                                        diags.push(Diagnostic::err_id(
                                            "RAIL-MOUNT-EXHAUSTIVE",
                                            span.line,
                                            &mb.component,
                                            Some(st.clone()),
                                            format!("mount:{}:port:{port}:missing:{st}", mb.component),
                                            format!(
                                                "port '{port}' on '{}' is missing machine state '{st}' (exhaustive by default)",
                                                mb.component
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            MountItem::Signal { signal, call, span, .. } => {
                wired_ports.insert(signal.clone());
                let mut ui_sig_params: Option<BTreeMap<String, String>> = None;
                if let Some(comp) = ui_comp {
                    match lookup_ui_signal_params(comp, signal) {
                        None => {
                            let hint = format_available_list(&list_ui_ports(comp, Some("signal")));
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-SIGNAL",
                                span.line,
                                &mb.component,
                                Some(signal.clone()),
                                format!("mount:{}:signal:{signal}", mb.component),
                                format!("declared signal '{signal}' not found on target '{}'{}", mb.component, hint),
                            ));
                        }
                        Some(params) => ui_sig_params = Some(params),
                    }
                }
                match scope.resolve_fact(&call.fact) {
                    Err(msg) => diags.push(Diagnostic::err_id(
                        "RAIL-MOUNT-EVENT",
                        call.span.line,
                        &mb.component,
                        Some(call.fact.clone()),
                        format!("mount:{}:event:{}", mb.component, call.fact),
                        msg,
                    )),
                    Ok((Some(fc), fact_name)) => {
                        if fc.ctx_json.is_some() && !fc.valid_in_facts.contains(fact_name) {
                            let avail: Vec<String> = fc.valid_in_facts.iter().cloned().collect();
                            let hint = format_available_list(&avail);
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-EVENT",
                                call.span.line,
                                &mb.component,
                                Some(call.fact.clone()),
                                format!("mount:{}:event:{}", mb.component, call.fact),
                                format!(
                                    "signal target '{fact_name}' is not an `in` fact on context '{}'{}",
                                    fc.ctx_name, hint
                                ),
                            ));
                        }
                        if let Some(ref ui_params) = ui_sig_params {
                            check_signal_payload(
                                &mb.component,
                                signal,
                                ui_params,
                                call,
                                &scope,
                                fc,
                                fact_name,
                                None,
                                diags,
                            );
                        }
                    }
                    Ok((None, _)) => {}
                }
                for arg in &call.args {
                    if let FactArgValue::Path(p) = &arg.value {
                        if p.starts_with("row.") || p.starts_with("item.") {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-ARG",
                                call.span.line,
                                &mb.component,
                                Some(p.clone()),
                                format!("mount:{}:arg:{p}", mb.component),
                                format!("row/item argument '{p}' is only valid inside an `each` block"),
                            ));
                        } else {
                            let _ = check_scoped_view_path(&scope, &mb.component, p, call.span, diags);
                        }
                    }
                }
            }
            MountItem::Each { port, from, key, match_field, arms, span } => {
                wired_ports.insert(port.clone());
                let _ = check_scoped_view_path(&scope, &mb.component, from, *span, diags);
                if let Some(comp) = ui_comp
                    && lookup_port(comp, port).is_none()
                {
                    diags.push(Diagnostic::err_id(
                        "RAIL-MOUNT-PORT",
                        span.line,
                        &mb.component,
                        Some(port.clone()),
                        format!("mount:{}:each_port:{port}", mb.component),
                        format!("each port '{port}' not found on target '{}'", mb.component),
                    ));
                }

                // Resolve element struct fields from the owning context's machine manifest
                let (each_ctx_json, each_local_from) = match scope.resolve_view(from) {
                    Ok((Some(vc), lp)) => (vc.ctx_json, lp),
                    _ => (None, from.as_str()),
                };
                let elem_struct_fields = lookup_view_field_type(each_ctx_json, each_local_from)
                    .and_then(|t| t.trim().strip_suffix("[]"))
                    .and_then(|elem_ty| lookup_struct_fields(each_ctx_json, elem_ty.trim()));

                if let Some(ef) = elem_struct_fields
                    && !ef.is_empty()
                    && !ef.contains_key(key)
                {
                    diags.push(Diagnostic::err_id(
                        "RAIL-MOUNT-FIELD",
                        span.line,
                        &mb.component,
                        Some(key.clone()),
                        format!("mount:{}:each_key:{key}", mb.component),
                        format!("each key '{key}' not found on element struct of '{from}'"),
                    ));
                }

                if let Some(mf) = match_field {
                    let mut seen_tags: BTreeSet<&str> = BTreeSet::new();
                    for arm in arms {
                        if let Some(t) = &arm.tag
                            && !seen_tags.insert(t.as_str())
                        {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MATCH-DUP",
                                arm.span.line,
                                &mb.component,
                                Some(t.clone()),
                                format!("mount:{}:each_match:dup:{t}", mb.component),
                                format!("duplicate `each ... match {mf}` arm tag '{t}'"),
                            ));
                        }
                    }
                    if let Some(ef) = elem_struct_fields {
                        match ef.get(mf).and_then(Json::as_str) {
                            None if !ef.is_empty() => diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-FIELD",
                                span.line,
                                &mb.component,
                                Some(mf.clone()),
                                format!("mount:{}:each_match_field:{mf}", mb.component),
                                format!("match field '{mf}' not found on element struct of '{from}'"),
                            )),
                            Some(mf_ty) => {
                                if let Some(expected_tags) = resolve_type_tags(each_ctx_json, mf_ty) {
                                    let expected_set: BTreeSet<&str> =
                                        expected_tags.iter().map(String::as_str).collect();
                                    for arm in arms {
                                        if let Some(t) = &arm.tag
                                            && !expected_set.contains(t.as_str())
                                        {
                                            diags.push(Diagnostic::err_id(
                                                "RAIL-MATCH-UNKNOWN",
                                                arm.span.line,
                                                &mb.component,
                                                Some(t.clone()),
                                                format!("mount:{}:each_match:unknown:{t}", mb.component),
                                                format!("unknown `each ... match {mf}` arm tag '{t}' (expected one of [{}])", expected_tags.join(", ")),
                                            ));
                                        }
                                    }
                                    for exp in &expected_tags {
                                        if !seen_tags.contains(exp.as_str()) {
                                            diags.push(Diagnostic::err_id(
                                                "RAIL-MATCH-EXHAUSTIVE",
                                                span.line,
                                                &mb.component,
                                                Some(exp.clone()),
                                                format!("mount:{}:each_match:missing:{exp}", mb.component),
                                                format!("non-exhaustive `each ... match {mf}`: missing tag '{exp}'"),
                                            ));
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }

                for arm in arms {
                    let arm_comp = ui_components.get(&arm.target).copied();
                    if !ui_components.is_empty() && arm_comp.is_none() {
                        diags.push(Diagnostic::err_id(
                            "RAIL-MOUNT-UI",
                            arm.span.line,
                            &mb.component,
                            Some(arm.target.clone()),
                            format!("mount:{}:each_target:{}", mb.component, arm.target),
                            format!("each item target '{}' not found in manifest", arm.target),
                        ));
                    }
                    let mut arm_wired: BTreeSet<String> = BTreeSet::new();
                    for b in &arm.body.bindings {
                        arm_wired.insert(b.port.clone());
                        if let Some(ac) = arm_comp
                            && lookup_port(ac, &b.port).is_none()
                        {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-PORT",
                                b.span.line,
                                &arm.target,
                                Some(b.port.clone()),
                                format!("mount:{}:port:{}", arm.target, b.port),
                                format!("port '{}' not declared on target '{}'", b.port, arm.target),
                            ));
                        }
                        check_item_path(&scope, &arm.target, elem_struct_fields, &b.from, b.span, diags);
                    }
                    for s in &arm.body.signals {
                        arm_wired.insert(s.signal.clone());
                        let mut ui_sig_params: Option<BTreeMap<String, String>> = None;
                        if let Some(ac) = arm_comp {
                            match lookup_ui_signal_params(ac, &s.signal) {
                                None => diags.push(Diagnostic::err_id(
                                    "RAIL-MOUNT-SIGNAL",
                                    s.span.line,
                                    &arm.target,
                                    Some(s.signal.clone()),
                                    format!("mount:{}:signal:{}", arm.target, s.signal),
                                    format!("declared signal '{}' not found on target '{}'", s.signal, arm.target),
                                )),
                                Some(params) => ui_sig_params = Some(params),
                            }
                        }
                        match scope.resolve_fact(&s.call.fact) {
                            Err(msg) => diags.push(Diagnostic::err_id(
                                "RAIL-MOUNT-EVENT",
                                s.call.span.line,
                                &arm.target,
                                Some(s.call.fact.clone()),
                                format!("mount:{}:event:{}", arm.target, s.call.fact),
                                msg,
                            )),
                            Ok((Some(fc), fact_name)) => {
                                if fc.ctx_json.is_some() && !fc.valid_in_facts.contains(fact_name) {
                                    diags.push(Diagnostic::err_id(
                                        "RAIL-MOUNT-EVENT",
                                        s.call.span.line,
                                        &arm.target,
                                        Some(s.call.fact.clone()),
                                        format!("mount:{}:event:{}", arm.target, s.call.fact),
                                        format!(
                                            "signal target '{fact_name}' is not an `in` fact on context '{}'",
                                            fc.ctx_name
                                        ),
                                    ));
                                }
                                if let Some(ref ui_params) = ui_sig_params {
                                    check_signal_payload(
                                        &arm.target,
                                        &s.signal,
                                        ui_params,
                                        &s.call,
                                        &scope,
                                        fc,
                                        fact_name,
                                        elem_struct_fields,
                                        diags,
                                    );
                                }
                            }
                            Ok((None, _)) => {}
                        }
                        for arg in &s.call.args {
                            if let FactArgValue::Path(p) = &arg.value {
                                check_item_path(&scope, &arm.target, elem_struct_fields, p, s.call.span, diags);
                            }
                        }
                    }
                    if rail.mode == RailMode::Closed
                        && let Some(ac) = arm_comp
                    {
                        for (req, req_kind) in required_ports_with_kind(ac) {
                            let bucket = port_kind_bucket(&req_kind);
                            let wired_in_evidence = evidence_wired
                                .get(&(arm.target.clone(), bucket))
                                .map(|s| s.contains(&req))
                                .unwrap_or(false);
                            if !arm_wired.contains(&req) && !wired_in_evidence {
                                diags.push(Diagnostic::err_id(
                                    "RAIL-DEAD-CONTROL",
                                    arm.span.line,
                                    &arm.target,
                                    Some(req.clone()),
                                    format!("mount:{}:dead_control:{req}", arm.target),
                                    format!(
                                        "required interactive port '{req}' on '{}' is not wired in `each` (dead control)",
                                        arm.target
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            MountItem::SubMount(sub) => {
                if let Some(at_port) = &sub.at {
                    wired_ports.insert(at_port.clone());
                    if let Some(comp) = ui_comp
                        && lookup_port(comp, at_port).is_none()
                    {
                        diags.push(Diagnostic::err_id(
                            "RAIL-MOUNT-PORT",
                            sub.span.line,
                            &mb.component,
                            Some(at_port.clone()),
                            format!("mount:{}:at:{at_port}", mb.component),
                            format!("sub-mount port '{at_port}' not found on target '{}'", mb.component),
                        ));
                    }
                }
                check_mount_block(
                    rail,
                    sub,
                    eff_machines,
                    ui_components,
                    machine_ctxs,
                    evidence_wired,
                    active_stack,
                    diags,
                );
            }
            MountItem::WhenMount { from, mount, span } => {
                let _ = check_scoped_view_path(&scope, &mb.component, from, *span, diags);
                if let Some(at_port) = &mount.at {
                    wired_ports.insert(at_port.clone());
                    if let Some(comp) = ui_comp
                        && lookup_port(comp, at_port).is_none()
                    {
                        diags.push(Diagnostic::err_id(
                            "RAIL-MOUNT-PORT",
                            span.line,
                            &mb.component,
                            Some(at_port.clone()),
                            format!("mount:{}:when_at:{at_port}", mb.component),
                            format!("when sub-mount port '{at_port}' not found on target '{}'", mb.component),
                        ));
                    }
                }
                check_mount_block(
                    rail,
                    mount,
                    eff_machines,
                    ui_components,
                    machine_ctxs,
                    evidence_wired,
                    active_stack,
                    diags,
                );
            }
            MountItem::MatchMount { from, at, cases, span } => {
                wired_ports.insert(at.clone());
                let _ = check_scoped_view_path(&scope, &mb.component, from, *span, diags);
                if let Some(comp) = ui_comp
                    && lookup_port(comp, at).is_none()
                {
                    diags.push(Diagnostic::err_id(
                        "RAIL-MOUNT-PORT",
                        span.line,
                        &mb.component,
                        Some(at.clone()),
                        format!("mount:{}:match_at:{at}", mb.component),
                        format!("match sub-mount port '{at}' not found on target '{}'", mb.component),
                    ));
                }
                let mut seen_tags: BTreeSet<&str> = BTreeSet::new();
                for c in cases {
                    if !seen_tags.insert(c.tag.as_str()) {
                        diags.push(Diagnostic::err_id(
                            "RAIL-MATCH-DUP",
                            c.span.line,
                            &mb.component,
                            Some(c.tag.clone()),
                            format!("mount:{}:match:dup:{}", mb.component, c.tag),
                            format!("duplicate `match {from}` tag '{}'", c.tag),
                        ));
                    }
                }
                if let Ok((Some(vc), local_from)) = scope.resolve_view(from)
                    && let Some(ty) = lookup_view_field_type(vc.ctx_json, local_from)
                    && let Some(expected_tags) = resolve_type_tags(vc.ctx_json, ty)
                {
                    let expected_set: BTreeSet<&str> =
                        expected_tags.iter().map(String::as_str).collect();
                    for c in cases {
                        if !expected_set.contains(c.tag.as_str()) {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MATCH-UNKNOWN",
                                c.span.line,
                                &mb.component,
                                Some(c.tag.clone()),
                                format!("mount:{}:match:unknown:{}", mb.component, c.tag),
                                format!(
                                    "unknown `match {from}` tag '{}' (expected one of [{}])",
                                    c.tag,
                                    expected_tags.join(", ")
                                ),
                            ));
                        }
                    }
                    for exp in &expected_tags {
                        if !seen_tags.contains(exp.as_str()) {
                            diags.push(Diagnostic::err_id(
                                "RAIL-MATCH-EXHAUSTIVE",
                                span.line,
                                &mb.component,
                                Some(exp.clone()),
                                format!("mount:{}:match:missing:{exp}", mb.component),
                                format!("non-exhaustive `match {from}`: missing tag '{exp}'"),
                            ));
                        }
                    }
                }
                for c in cases {
                    check_mount_block(
                        rail,
                        &c.mount,
                        eff_machines,
                        ui_components,
                        machine_ctxs,
                        evidence_wired,
                        active_stack,
                        diags,
                    );
                }
            }
        }
    }

    if rail.mode == RailMode::Closed
        && let Some(comp) = ui_comp
    {
        for (req, req_kind) in required_ports_with_kind(comp) {
            let bucket = port_kind_bucket(&req_kind);
            let wired_in_evidence = evidence_wired
                .get(&(mb.component.clone(), bucket))
                .map(|s| s.contains(&req))
                .unwrap_or(false);
            if !wired_ports.contains(&req) && !wired_in_evidence {
                diags.push(Diagnostic::err_id(
                    "RAIL-DEAD-CONTROL",
                    mb.span.line,
                    &mb.component,
                    Some(req.clone()),
                    format!("mount:{}:dead_control:{req}", mb.component),
                    format!(
                        "required interactive port '{req}' on '{}' is not wired in `mount` (dead control)",
                        mb.component
                    ),
                ));
            }
        }
    }

    active_stack.pop();
}

fn check_scoped_view_path<'a>(
    scope: &'a MountScope<'a>,
    comp_name: &str,
    path: &str,
    span: Span,
    diags: &mut Vec<Diagnostic>,
) -> Option<&'a MountedCtx<'a>> {
    match scope.resolve_view(path) {
        Err(msg) => {
            diags.push(Diagnostic::err_id(
                "RAIL-MOUNT-VIEW",
                span.line,
                comp_name,
                Some(path.to_string()),
                format!("view:{path}"),
                msg,
            ));
            None
        }
        Ok((Some(mc), local_path)) => {
            check_view_path(mc.ctx_json, local_path, span, diags);
            Some(mc)
        }
        Ok((None, _)) => None,
    }
}

fn check_item_path(
    scope: &MountScope<'_>,
    comp_name: &str,
    elem_struct_fields: Option<&BTreeMap<String, Json>>,
    path: &str,
    span: Span,
    diags: &mut Vec<Diagnostic>,
) {
    if let Some(rest) = path.strip_prefix("row.").or_else(|| path.strip_prefix("item.")) {
        let field = rest.split('.').next().unwrap_or(rest);
        if let Some(ef) = elem_struct_fields
            && !ef.is_empty()
            && !ef.contains_key(field)
        {
            let avail: Vec<&str> = ef.keys().map(String::as_str).collect();
            diags.push(Diagnostic::err_id(
                "RAIL-MOUNT-FIELD",
                span.line,
                "row",
                Some(field.to_string()),
                format!("row:field:{field}"),
                format!(
                    "field '{field}' in '{path}' not found on `each` element struct{}",
                    format_available_list(&avail)
                ),
            ));
        }
    } else {
        let _ = check_scoped_view_path(scope, comp_name, path, span, diags);
    }
}

fn check_view_path(m_ctx: Option<&Json>, path: &str, span: Span, diags: &mut Vec<Diagnostic>) {
    let Some(ctx) = m_ctx else { return };
    let mut parts = path.split('.');
    let Some(view_name) = parts.next() else { return };
    let Some(views) = ctx.get("views").and_then(Json::as_obj) else { return };
    let Some(view_obj) = views.get(view_name) else {
        let avail: Vec<&str> = views.keys().map(String::as_str).collect();
        diags.push(Diagnostic::err_id(
            "RAIL-MOUNT-VIEW",
            span.line,
            view_name,
            Some(path.to_string()),
            format!("view:{view_name}"),
            format!(
                "view '{view_name}' in '{path}' not found in machine manifest{}",
                format_available_list(&avail)
            ),
        ));
        return;
    };
    if let Some(field) = parts.next()
        && let Some(fields) = view_obj.get("fields").and_then(Json::as_obj)
            && !fields.is_empty() && !fields.contains_key(field) {
                let avail: Vec<&str> = fields.keys().map(String::as_str).collect();
                diags.push(Diagnostic::err_id(
                    "RAIL-MOUNT-FIELD",
                    span.line,
                    view_name,
                    Some(field.to_string()),
                    format!("view:{view_name}:field:{field}"),
                    format!(
                        "field '{field}' in '{path}' not found on view '{view_name}'{}",
                        format_available_list(&avail)
                    ),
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
