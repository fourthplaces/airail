//! Deterministic proof-carrying typechecker (v0.2 Hardened):
//! - P0-1: Only `switch` (`Node::Park`) may mint `Signed<_, Actor>` (`E303`).
//! - P0-2: `check_with_catalog` enforces host-owned capability seals & forbids AI overrides (`E901`, `E902`).
//! - P0-3: Per-parameter proof binding (kills confused-deputy argument pooling!).
//! - P1-2: Exact `AllOf` (AND) vs `OneOf` (OR) signer proof checking (`E304`).
//! - P1-3: Validated structured `UndoCall` (verifies service exists & matches catalog `undo_op`).

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::*;

#[derive(Debug, Clone)]
pub struct VerifiedProgram {
    pub program: Program,
    pub worst_case_budget_cents: u64,
    pub node_types: BTreeMap<String, ProofType>,
    pub used_host_catalog: bool,
}

/// Atom 2 Monotonic Partial Order (`child <= parent`).
pub fn seal_is_within(child: &SealKind, parent: &SealKind) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    match (child, parent) {
        (
            SealKind::OsFence {
                fail_closed: c_fc,
                rw_paths: c_rw,
                hide_globs: c_hide,
                forbid_paths: c_forbid,
                allow_domains: c_net,
                deny_desktop: c_desk,
                ..
            },
            SealKind::OsFence {
                fail_closed: p_fc,
                rw_paths: p_rw,
                hide_globs: p_hide,
                forbid_paths: p_forbid,
                allow_domains: p_net,
                deny_desktop: p_desk,
                ..
            },
        ) => {
            if *p_fc && !*c_fc {
                violations.push("cannot weaken `fail_closed: true` to `false`".into());
            }
            for p in c_rw {
                if !p_rw.iter().any(|parent_p| p == parent_p || p.starts_with(&format!("{parent_p}/"))) {
                    violations.push(format!("rw path `{p}` escapes parent fence"));
                }
            }
            for h in p_hide {
                if !c_hide.contains(h) {
                    violations.push(format!("cannot un-hide parent secret glob `{h}`"));
                }
            }
            for f in p_forbid {
                if !c_forbid.contains(f) {
                    violations.push(format!("cannot remove parent forbidden path `{f}`"));
                }
            }
            for d in c_net {
                if !p_net.contains(d) {
                    violations.push(format!("outbound domain `{d}` not allowed by parent fence"));
                }
            }
            for dk in p_desk {
                if !c_desk.contains(dk) {
                    violations.push(format!("cannot re-enable denied desktop surface `{dk}`"));
                }
            }
        }
        (
            SealKind::Model { accepts_max_conf: c_conf, budget_cents: c_bud, .. },
            SealKind::Model { accepts_max_conf: p_conf, budget_cents: p_bud, .. },
        ) => {
            if c_conf > p_conf {
                violations.push(format!(
                    "model confidentiality `{}` exceeds parent `{}`",
                    c_conf.as_str(),
                    p_conf.as_str()
                ));
            }
            if let Some(pb) = p_bud {
                match c_bud {
                    Some(cb) if cb <= pb => {}
                    Some(cb) => violations.push(format!(
                        "child model budget ${:.2} exceeds parent ${:.2}",
                        *cb as f64 / 100.0,
                        *pb as f64 / 100.0
                    )),
                    None => violations.push("child model must declare a budget <= parent".into()),
                }
            }
        }
        _ => violations.push("incompatible seal kinds cannot attenuate across types".into()),
    }
    if violations.is_empty() { Ok(()) } else { Err(violations) }
}

pub fn check(program: Program) -> Result<VerifiedProgram, Vec<Diagnostic>> {
    check_internal(None, program)
}

/// Strict AI-safe compilation mode:
/// `catalog` is host-owned and read-only; `track_prog` may NOT redefine capability seals
/// or override host-declared `cost`, `mutates`, or `sanitizer` flags!
pub fn check_with_catalog(catalog: Program, track_prog: Program) -> Result<VerifiedProgram, Vec<Diagnostic>> {
    check_internal(Some(catalog), track_prog)
}

fn check_internal(
    catalog: Option<Program>,
    mut program: Program,
) -> Result<VerifiedProgram, Vec<Diagnostic>> {
    let mut errors = Vec::new();
    let used_host_catalog = catalog.is_some();

    // P0-2: Merge host-owned catalog seals and reject unauthorized seal redefinitions in AI track!
    let mut seals_owned: Vec<SealDecl> = Vec::new();
    let mut host_seal_names = BTreeSet::new();

    if let Some(cat) = catalog {
        if !cat.tracks.is_empty() {
            errors.push(Diagnostic {
                code: "E900",
                message: "host catalog file must declare `seal`s only (no `track`s)".into(),
                hint: None,
                span: cat.tracks[0].span,
            });
        }
        for s in cat.seals {
            host_seal_names.insert(s.name.clone());
            seals_owned.push(s);
        }
        for s in &program.seals {
            if host_seal_names.contains(&s.name) {
                errors.push(Diagnostic {
                    code: "E901",
                    message: format!("AI track cannot redefine host catalog seal `{}`", s.name),
                    hint: Some("reference the host seal directly without redeclaring it".into()),
                    span: s.span,
                });
            } else {
                // In strict catalog mode, tracks cannot invent new services, secrets, models, or OS fences!
                match &s.kind {
                    SealKind::Service { .. }
                    | SealKind::SecretBridge { .. }
                    | SealKind::OsFence { .. }
                    | SealKind::Model { .. } => {
                        errors.push(Diagnostic {
                            code: "E901",
                            message: format!(
                                "AI track cannot declare capability seal `{}` when compiling against a host catalog",
                                s.name
                            ),
                            hint: Some("declare services, models, secrets, and fences in the host-owned catalog file".into()),
                            span: s.span,
                        });
                    }
                    _ => seals_owned.push(s.clone()),
                }
            }
        }
        program.seals = seals_owned;
    }

    let mut seals: BTreeMap<String, &SealDecl> = BTreeMap::new();
    for s in &program.seals {
        if seals.insert(s.name.clone(), s).is_some() {
            errors.push(Diagnostic {
                code: "E101",
                message: format!("duplicate seal `{}`", s.name),
                hint: None,
                span: s.span,
            });
        }
        if let SealKind::OsFence { fail_closed: false, .. } = &s.kind {
            errors.push(Diagnostic {
                code: "E801",
                message: format!("os_fence `{}` sets `fail_closed: false`", s.name),
                hint: Some("Air Rail fences must be `fail_closed: true` (no silent downgrade)".into()),
                span: s.span,
            });
        }
    }

    let mut seen_tracks = BTreeSet::new();
    let mut node_types: BTreeMap<String, ProofType> = BTreeMap::new();
    let mut worst_case_budget_cents = 0u64;

    // Resolve host op specs onto StepNodes before checking (mutable pass)
    for track in &mut program.tracks {
        for node in &mut track.nodes {
            if let Node::Step(step) = node {
                if let Some(d) = seals.get(&step.service).copied() {
                    if let SealKind::Service { ops, .. } = &d.kind {
                        if let Some(op_spec) = ops.get(&step.op) {
                            if used_host_catalog {
                                if step.explicit_cost_cents.is_some()
                                    || step.explicit_mutates.is_some()
                                    || step.explicit_sanitizer.is_some()
                                {
                                    errors.push(Diagnostic {
                                        code: "E902",
                                        message: format!(
                                            "step `{}` cannot override host-owned `cost`, `mutates`, or `sanitizer` declared on `{}.{}`",
                                            step.name, step.service, step.op
                                        ),
                                        hint: Some("remove `cost`/`mutates`/`sanitizer` from the AI track; values are inherited authoritatively from the catalog".into()),
                                        span: step.span,
                                    });
                                }
                            }
                            // Authoritatively inherit from op_spec
                            step.cost_cents = op_spec.cost_cents;
                            step.mutates_external = op_spec.mutates;
                            step.is_sanitizer = op_spec.is_sanitizer;
                        } else if used_host_catalog && !ops.is_empty() {
                            errors.push(Diagnostic {
                                code: "E903",
                                message: format!(
                                    "step `{}` calls undeclared operation `{}.{}` (not in host catalog)",
                                    step.name, step.service, step.op
                                ),
                                hint: Some(format!(
                                    "allowed ops on `{}`: {}",
                                    step.service,
                                    ops.keys().cloned().collect::<Vec<_>>().join(", ")
                                )),
                                span: step.span,
                            });
                        }
                    }
                }
            }
        }
    }

    // Re-borrow immutable seals map after mutating tracks
    let seals: BTreeMap<String, &SealDecl> = program
        .seals
        .iter()
        .map(|s| (s.name.clone(), s))
        .collect();

    // Validate `contract` declarations (E103 duplicate, E610 unknown parameter reference)
    let mut contracts_map: BTreeMap<String, &ContractDecl> = BTreeMap::new();
    for c in &program.contracts {
        if contracts_map.insert(c.name.clone(), c).is_some() {
            errors.push(Diagnostic {
                code: "E103",
                message: format!("duplicate contract `{}`", c.name),
                hint: None,
                span: c.span,
            });
        }
        let param_names: BTreeSet<&str> = c.params.iter().map(|p| p.name.as_str()).collect();
        let mut check_param = |p: &str, span: Span| {
            if !param_names.contains(p) {
                errors.push(Diagnostic {
                    code: "E610",
                    message: format!("contract `{}` references unknown parameter `{p}`", c.name),
                    hint: Some(format!(
                        "declared parameters: {}",
                        param_names.iter().copied().collect::<Vec<_>>().join(", ")
                    )),
                    span,
                });
            }
        };
        for rule in &c.rules {
            match rule {
                ContractRule::Ground { target, source_param, span, .. } => {
                    if let Some(root) = target.first() { check_param(root, *span); }
                    check_param(source_param, *span);
                }
                ContractRule::RequireDistinct { path, span, .. }
                | ContractRule::RequireMaxLen { path, span, .. }
                | ContractRule::RequireUnique { path, span }
                | ContractRule::ForbidMaxLen { path, span, .. }
                | ContractRule::ForbidMatches { path, span, .. } => {
                    if let Some(root) = path.first() { check_param(root, *span); }
                }
                ContractRule::Stable { path, against_param, span, .. }
                | ContractRule::Freeze { path, against_param, span } => {
                    if let Some(root) = path.first() { check_param(root, *span); }
                    check_param(against_param, *span);
                }
            }
        }
    }

    for track in &program.tracks {
        if !seen_tracks.insert(track.name.clone()) {
            errors.push(Diagnostic {
                code: "E102",
                message: format!("duplicate track `{}`", track.name),
                hint: None,
                span: track.span,
            });
        }
        if track.max_rounds == 0 {
            errors.push(Diagnostic {
                code: "E701",
                message: format!("track `{}` has `rounds 0` (must be >= 1)", track.name),
                hint: Some("set e.g. `rounds 3` to bound revision loops".into()),
                span: track.span,
            });
        }
        if track.ttl_hours == 0 {
            errors.push(Diagnostic {
                code: "E702",
                message: format!("track `{}` has `ttl 0h` (must be >= 1h)", track.name),
                hint: Some("set e.g. `ttl 72h`".into()),
                span: track.span,
            });
        }

        let mut env: BTreeMap<String, ProofType> = BTreeMap::new();
        for p in &track.params {
            env.insert(p.name.clone(), p.ty.clone());
        }

        let mut step_names = BTreeSet::new();
        let mut prev_was_human_park = false;
        let mut track_base_cost = 0u64;
        let mut step_costs_by_index: Vec<u64> = Vec::new();
        let mut node_index_by_name: BTreeMap<String, usize> = BTreeMap::new();
        let mut back_edges: Vec<(usize, usize)> = Vec::new(); // (target_idx, origin_idx)

        for (node_idx, node) in track.nodes.iter().enumerate() {
            node_index_by_name.insert(node.name().to_string(), node_idx);
            match node {
                Node::Step(step) => {
                    step_names.insert(step.name.clone());
                    step_costs_by_index.push(step.cost_cents);

                    let svc_seal = seals.get(&step.service).copied();
                    if svc_seal.is_none() {
                        errors.push(Diagnostic {
                            code: "E201",
                            message: format!("step `{}` references unknown service/seal `{}`", step.name, step.service),
                            hint: Some(format!("declare `seal {} = service(\"...\")`", step.service)),
                            span: step.span,
                        });
                    }

                    let using_seal_decl = if let Some(u) = &step.using_seal {
                        match seals.get(u).copied() {
                            Some(d) => Some(d),
                            None => {
                                errors.push(Diagnostic {
                                    code: "E202",
                                    message: format!("step `{}` uses unknown seal `{u}`", step.name),
                                    hint: None,
                                    span: step.span,
                                });
                                None
                            }
                        }
                    } else {
                        None
                    };

                    if let Some(sec) = &step.auth_secret {
                        match seals.get(sec) {
                            Some(d) if matches!(d.kind, SealKind::SecretBridge { .. }) => {}
                            Some(_) => errors.push(Diagnostic {
                                code: "E403",
                                message: format!("`auth: {sec}` is not a `secret(...)` bridge seal"),
                                hint: None,
                                span: step.span,
                            }),
                            None => errors.push(Diagnostic {
                                code: "E203",
                                message: format!("step `{}` references unknown secret `{sec}`", step.name),
                                hint: None,
                                span: step.span,
                            }),
                        }
                    }

                    let mut req_signers = step.requires_signed_by.clone();
                    let mut svc_max_conf = Confidentiality::Secret;
                    let mut svc_min_integ = Integrity::Untrusted;
                    let mut op_spec: Option<&OpSpec> = None;

                    if let Some(d) = svc_seal {
                        if let SealKind::Service {
                            requires_signed_by,
                            accepts_max_conf,
                            requires_min_integ,
                            ops,
                            ..
                        } = &d.kind
                        {
                            req_signers.extend(requires_signed_by.iter().cloned());
                            svc_max_conf = *accepts_max_conf;
                            svc_min_integ = *requires_min_integ;
                            op_spec = ops.get(&step.op);
                        }
                    }

                    let mut max_in_conf = Confidentiality::Public;
                    let mut min_in_integ = Integrity::Trusted;
                    let mut any_input_fresh = false;
                    let mut resolved_args: Vec<(String, ProofType)> = Vec::new();

                    for arg in &step.arg_refs {
                        if let Some(arg_ty) = env.get(arg) {
                            if arg_ty.is_secret {
                                errors.push(Diagnostic {
                                    code: "E403",
                                    message: format!(
                                        "step `{}` cannot pass opaque `Secret<{}>` (`{arg}`) as a data argument",
                                        step.name, arg_ty.base
                                    ),
                                    hint: Some("secrets can only be bound via `auth: <secret_seal>` on pinned wire bridges".into()),
                                    span: step.span,
                                });
                            }
                            if arg_ty.conf > max_in_conf { max_in_conf = arg_ty.conf; }
                            if arg_ty.integ < min_in_integ { min_in_integ = arg_ty.integ; }
                            if arg_ty.is_fresh { any_input_fresh = true; }
                            resolved_args.push((arg.clone(), arg_ty.clone()));
                        } else if !seals.contains_key(arg) {
                            errors.push(Diagnostic {
                                code: "E204",
                                message: format!("step `{}` references unknown value `{arg}`", step.name),
                                hint: None,
                                span: step.span,
                            });
                        }
                    }

                    // P0-3: PER-PARAMETER TYPED PROOF CHECKING (when op_spec declares params!)
                    if let Some(spec) = op_spec {
                        if resolved_args.len() != spec.params.len() {
                            errors.push(Diagnostic {
                                code: "E305",
                                message: format!(
                                    "step `{}` calls `{}.{}` with {} arg(s), expected {}",
                                    step.name, step.service, step.op, resolved_args.len(), spec.params.len()
                                ),
                                hint: None,
                                span: step.span,
                            });
                        } else {
                            for ((arg_name, arg_ty), param) in resolved_args.iter().zip(spec.params.iter()) {
                                if arg_ty.base != param.ty.base {
                                    errors.push(Diagnostic {
                                        code: "E305",
                                        message: format!(
                                            "argument `{arg_name}` to `{}.{}` has base type `{}`, expected `{}`",
                                            step.service, step.op, arg_ty.base, param.ty.base
                                        ),
                                        hint: None,
                                        span: step.span,
                                    });
                                }
                                // Exact parameter signer proof (P0-3 + P1-2)!
                                if !param.ty.signers.is_empty() {
                                    let allowed = param.ty.signers.actors();
                                    if !arg_ty.signers.satisfies_any_of(&allowed) {
                                        let allowed_s: Vec<&str> = allowed.iter().map(|s| s.as_str()).collect();
                                        errors.push(Diagnostic {
                                            code: "E301",
                                            message: format!(
                                                "parameter `{}` (`{arg_name}`) of `{}.{}` requires `Signed<{}, {}>`, got `{}`",
                                                param.name,
                                                step.service,
                                                step.op,
                                                param.ty.base,
                                                allowed_s.join(" | "),
                                                arg_ty.display_compact()
                                            ),
                                            hint: Some(format!(
                                                "route `{arg_name}` directly through a `switch` owned exclusively by `{}`",
                                                allowed_s.join(" | ")
                                            )),
                                            span: step.span,
                                        });
                                    }
                                }
                            }
                        }
                    }

                    // Service-level `requires_signed_by` check (hardened against P0-3 argument pooling + P1-2 OR inflation!):
                    if !req_signers.is_empty() {
                        // P0-3 fix: NEVER allow an unsigned Draft<_> argument to ride alongside a signed decoy!
                        let unsigned_draft = resolved_args
                            .iter()
                            .find(|(_, ty)| ty.is_draft && !ty.signers.satisfies_any_of(&req_signers));
                        let has_valid_arg = resolved_args
                            .iter()
                            .any(|(_, ty)| ty.signers.satisfies_any_of(&req_signers));

                        if let Some((draft_name, draft_ty)) = unsigned_draft {
                            let req_list: Vec<&str> = req_signers.iter().map(|s| s.as_str()).collect();
                            errors.push(Diagnostic {
                                code: "E301",
                                message: format!(
                                    "step `{}` passes unsigned draft `{draft_name}` (`{}`) to `{}.{}` which requires `Signed<_, {}>`",
                                    step.name,
                                    draft_ty.display_compact(),
                                    step.service,
                                    step.op,
                                    req_list.join(" | ")
                                ),
                                hint: Some("cannot launder an unsigned draft alongside another signed value".into()),
                                span: step.span,
                            });
                        } else if !has_valid_arg {
                            let req_list: Vec<&str> = req_signers.iter().map(|s| s.as_str()).collect();
                            // Distinguish P1-2 disjunctive union inflation (`E304`) vs missing signer (`E301`)
                            let has_overwide_union = resolved_args.iter().any(|(_, ty)| {
                                matches!(&ty.signers, SignerProof::OneOf(u) if u.iter().any(|a| req_signers.contains(a)))
                            });
                            let code = if has_overwide_union { "E304" } else { "E301" };
                            errors.push(Diagnostic {
                                code,
                                message: format!(
                                    "step `{}` ({}.{}) requires input guaranteed `Signed<_, {}>`, which is not proven on its inputs",
                                    step.name,
                                    step.service,
                                    step.op,
                                    req_list.join(" | ")
                                ),
                                hint: Some(if has_overwide_union {
                                    "a disjunctive `OneOf` switch (`a | b`) cannot satisfy a sink that only trusts `a`; require `a` exclusively or add `b` to the sink's allowed signers".into()
                                } else {
                                    format!("route the draft through a `switch` owned by `{}` before `{}`", req_list.join(" | "), step.name)
                                }),
                                span: step.span,
                            });
                        }
                    }

                    // 2D CONFIDENTIALITY CHECK (E401)
                    if let Some(d) = using_seal_decl {
                        if let SealKind::Model { model_id, accepts_max_conf, .. } = &d.kind {
                            if max_in_conf > *accepts_max_conf {
                                errors.push(Diagnostic {
                                    code: "E401",
                                    message: format!(
                                        "illegal confidentiality flow `{}` -> model `{}` (`{model_id}` accepts max `{}`)",
                                        max_in_conf.as_str(),
                                        d.name,
                                        accepts_max_conf.as_str()
                                    ),
                                    hint: Some("switch to a local model seal (`accepts: private`) or route through a human `declassify` switch".into()),
                                    span: step.span,
                                });
                            }
                        }
                    }
                    if max_in_conf > svc_max_conf {
                        errors.push(Diagnostic {
                            code: "E401",
                            message: format!(
                                "illegal confidentiality flow `{}` -> service `{}` (accepts max `{}`)",
                                max_in_conf.as_str(),
                                step.service,
                                svc_max_conf.as_str()
                            ),
                            hint: Some("add an explicit human `switch` to declassify before sending externally".into()),
                            span: step.span,
                        });
                    }

                    // 2D INTEGRITY CHECK (E402)
                    if !step.is_sanitizer && min_in_integ < svc_min_integ {
                        errors.push(Diagnostic {
                            code: "E402",
                            message: format!(
                                "illegal integrity flow `{}` -> service `{}` (requires min `{}`)",
                                min_in_integ.as_str(),
                                step.service,
                                svc_min_integ.as_str()
                            ),
                            hint: Some("pass untrusted data through a host-declared `sanitizer` op or human `switch` first".into()),
                            span: step.span,
                        });
                    }

                    // P1-3: SAGA UNDO COMPLETENESS & VALIDATION (E601 / E604)
                    if step.mutates_external && step.undo.is_none() && !prev_was_human_park {
                        errors.push(Diagnostic {
                            code: "E601",
                            message: format!(
                                "mutating step `{}` has neither a structured `undo {{ svc.op(...) }}` compensator nor an immediately preceding human `switch`",
                                step.name
                            ),
                            hint: Some("add `undo { <service>.<inverse_op>(...) }`".into()),
                            span: step.span,
                        });
                    }
                    if let Some(undo) = &step.undo {
                        if !seals.contains_key(&undo.service) {
                            errors.push(Diagnostic {
                                code: "E604",
                                message: format!("`undo` on step `{}` references unknown service `{}`", step.name, undo.service),
                                hint: None,
                                span: undo.span,
                            });
                        }
                        // Round-2 fix: validate every argument in `undo { svc.op(args...) }` is in scope!
                        for uarg in &undo.arg_refs {
                            if uarg != &step.name && !env.contains_key(uarg) && !seals.contains_key(uarg) {
                                errors.push(Diagnostic {
                                    code: "E605",
                                    message: format!(
                                        "`undo` on step `{}` references unknown value `{uarg}`",
                                        step.name
                                    ),
                                    hint: Some("pass an in-scope parameter, prior node, or this step's own output".into()),
                                    span: undo.span,
                                });
                            }
                        }
                        if let Some(spec) = op_spec {
                            if let Some(expected_undo) = &spec.undo_op {
                                if &undo.op != expected_undo {
                                    errors.push(Diagnostic {
                                        code: "E604",
                                        message: format!(
                                            "`undo` on `{}.{}` calls `{}`, but host catalog requires inverse op `{expected_undo}`",
                                            step.service, step.op, undo.op
                                        ),
                                        hint: Some(format!("use `undo {{ {}.{expected_undo}(...) }}`", step.service)),
                                        span: undo.span,
                                    });
                                }
                            }
                        }
                    }

                    // Validate `satisfies: Contract(args...)` bindings (E607/E608/E609)
                    for sat in &step.satisfies {
                        match contracts_map.get(&sat.contract) {
                            None => errors.push(Diagnostic {
                                code: "E607",
                                message: format!(
                                    "step `{}` references unknown contract `{}`",
                                    step.name, sat.contract
                                ),
                                hint: Some("declare `contract <Name>(...) { ... }` at top level".into()),
                                span: sat.span,
                            }),
                            Some(cdecl) => {
                                if sat.args.len() != cdecl.params.len() {
                                    errors.push(Diagnostic {
                                        code: "E608",
                                        message: format!(
                                            "contract `{}` expects {} argument(s), got {}",
                                            cdecl.name,
                                            cdecl.params.len(),
                                            sat.args.len()
                                        ),
                                        hint: None,
                                        span: sat.span,
                                    });
                                }
                                for a in &sat.args {
                                    if a != &step.name && !env.contains_key(a) {
                                        errors.push(Diagnostic {
                                            code: "E609",
                                            message: format!(
                                                "`satisfies: {}(...)` on step `{}` passes unknown value `{a}`",
                                                cdecl.name, step.name
                                            ),
                                            hint: Some("pass this step's output, a track param, or a prior step".into()),
                                            span: sat.span,
                                        });
                                    }
                                }
                            }
                        }
                    }

                    if let Some(loop_target) = &step.on_check_fail_loop {
                        if let Some(&t_idx) = node_index_by_name.get(loop_target) {
                            back_edges.push((t_idx, node_idx));
                        } else {
                            errors.push(Diagnostic {
                                code: "E205",
                                message: format!("step `{}` loops to unknown step `{loop_target}`", step.name),
                                hint: None,
                                span: step.span,
                            });
                        }
                    }

                    // P0-1 FIX: FORBID ANY `step` FROM MINTING `Signed<_, Actor>`!
                    let mut out_ty = step.output_type.clone().unwrap_or_else(|| ProofType::plain("Value"));
                    if !out_ty.signers.is_empty() {
                        errors.push(Diagnostic {
                            code: "E303",
                            message: format!(
                                "forged attestation on step `{}`: a `step` cannot mint `Signed<_, {}>`",
                                step.name,
                                out_ty.signers.display_compact()
                            ),
                            hint: Some("only a `switch` owned by that actor can produce a `Signed<...>` proof".into()),
                            span: step.span,
                        });
                        out_ty.signers = SignerProof::None;
                    }

                    if !step.is_sanitizer {
                        if max_in_conf > out_ty.conf { out_ty.conf = max_in_conf; }
                        if min_in_integ < out_ty.integ && !out_ty.is_draft { out_ty.integ = min_in_integ; }
                    } else {
                        out_ty.integ = Integrity::Verified;
                    }
                    if any_input_fresh && !out_ty.is_fresh {
                        out_ty.is_fresh = true;
                    }

                    track_base_cost += step.cost_cents;
                    if let Some(d) = using_seal_decl {
                        if let SealKind::Model { budget_cents: Some(mb), .. } = &d.kind {
                            if step.cost_cents > *mb {
                                errors.push(Diagnostic {
                                    code: "E703",
                                    message: format!(
                                        "step `{}` cost ${:.2} exceeds model seal `{}` budget ${:.2}",
                                        step.name,
                                        step.cost_cents as f64 / 100.0,
                                        d.name,
                                        *mb as f64 / 100.0
                                    ),
                                    hint: None,
                                    span: step.span,
                                });
                            }
                        }
                    }

                    env.insert(step.name.clone(), out_ty.clone());
                    node_types.insert(format!("{}.{}", track.name, step.name), out_ty);
                    prev_was_human_park = false;
                }

                Node::Park(park) => {
                    step_costs_by_index.push(0);
                    let mut switch_actors = BTreeSet::new();
                    let mut is_human_park = false;
                    for a in &park.actors {
                        match seals.get(a) {
                            Some(d) => match &d.kind {
                                SealKind::Human { .. } | SealKind::Pool { .. } => {
                                    switch_actors.insert(a.clone());
                                    is_human_park = true;
                                }
                                SealKind::Critic { .. } => {
                                    switch_actors.insert(a.clone());
                                }
                                _ => errors.push(Diagnostic {
                                    code: "E206",
                                    message: format!(
                                        "switch `{}` actor `{a}` must be a `human(...)`, `pool(...)`, or `critic(...)` seal",
                                        park.name
                                    ),
                                    hint: None,
                                    span: park.span,
                                }),
                            },
                            None => errors.push(Diagnostic {
                                code: "E201",
                                message: format!("switch `{}` references unknown actor `{a}`", park.name),
                                hint: None,
                                span: park.span,
                            }),
                        }
                    }

                    let mut escalation_actors = BTreeSet::new();
                    for o in &park.outcomes {
                        match &o.action {
                            ParkAction::Escalate(esc) => {
                                if matches!(
                                    seals.get(esc).map(|d| &d.kind),
                                    Some(SealKind::Human { .. } | SealKind::Pool { .. })
                                ) {
                                    escalation_actors.insert(esc.clone());
                                    is_human_park = true;
                                } else {
                                    errors.push(Diagnostic {
                                        code: "E206",
                                        message: format!(
                                            "switch `{}` escalates to `{esc}` which is not a `human(...)` or `pool(...)` seal",
                                            park.name
                                        ),
                                        hint: None,
                                        span: park.span,
                                    });
                                }
                            }
                            ParkAction::Loop(target) => {
                                if let Some(&t_idx) = node_index_by_name.get(target) {
                                    back_edges.push((t_idx, node_idx));
                                } else {
                                    errors.push(Diagnostic {
                                        code: "E205",
                                        message: format!("switch `{}` loops to unknown step `{target}`", park.name),
                                        hint: None,
                                        span: park.span,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }

                    let base_ty = match env.get(&park.target_var) {
                        Some(t) => {
                            if t.is_fresh && park.on_stale.is_none() {
                                errors.push(Diagnostic {
                                    code: "E501",
                                    message: format!(
                                        "switch `{}` parks on `Fresh<{}>` (`{}`) without declaring `on_stale`",
                                        park.name, t.base, park.target_var
                                    ),
                                    hint: Some("add `on_stale: merge_preserving_locks` or `on_stale: rerun`".into()),
                                    span: park.span,
                                });
                            }
                            t.clone()
                        }
                        None => {
                            errors.push(Diagnostic {
                                code: "E204",
                                message: format!("switch `{}` targets unknown value `{}`", park.name, park.target_var),
                                hint: None,
                                span: park.span,
                            });
                            ProofType::plain("Value")
                        }
                    };

                    // P1-2 FIX: Honest SignerProof construction!
                    // - Single actor & no escalation -> `AllOf({actor})` (GUARANTEED that actor signed!)
                    // - Multiple actors OR escalation target -> `OneOf(all_possible)` (disjunctive union:
                    //   cannot satisfy a sink that only trusts ONE of them!)
                    let mut all_possible = switch_actors.clone();
                    all_possible.extend(escalation_actors);
                    let computed_signers = if all_possible.len() == 1 {
                        SignerProof::AllOf(all_possible.clone())
                    } else {
                        SignerProof::OneOf(all_possible.clone())
                    };

                    let mut out_ty = park.output_type.clone().unwrap_or(base_ty);
                    // Verify declared Signed<...> matches valid actors and does not inflate OneOf -> AllOf!
                    if !out_ty.signers.is_empty() {
                        for declared in out_ty.signers.actors() {
                            if !all_possible.contains(&declared) {
                                errors.push(Diagnostic {
                                    code: "E302",
                                    message: format!(
                                        "switch `{}` declares `Signed<_, {declared}>` but `{declared}` is not an actor or escalation target",
                                        park.name
                                    ),
                                    hint: None,
                                    span: park.span,
                                });
                            }
                        }
                        if matches!(computed_signers, SignerProof::OneOf(_))
                            && matches!(out_ty.signers, SignerProof::AllOf(_))
                        {
                            errors.push(Diagnostic {
                                code: "E304",
                                message: format!(
                                    "switch `{}` has multiple possible signers ({}) so its output must be a union `Signed<_, {}>`, not guaranteed single/conjunctive `{}`",
                                    park.name,
                                    computed_signers.display_compact(),
                                    computed_signers.display_compact(),
                                    out_ty.signers.display_compact()
                                ),
                                hint: Some("use `Signed<T, a | b>` or restrict `actor:` to the single required human".into()),
                                span: park.span,
                            });
                        }
                    }
                    out_ty.signers = computed_signers;
                    out_ty.is_draft = false;
                    out_ty.integ = Integrity::Verified;

                    env.insert(park.name.clone(), out_ty.clone());
                    node_types.insert(format!("{}.{}", track.name, park.name), out_ty);
                    prev_was_human_park = is_human_park;
                }
            }
        }

        // Round-2 fix: exact worst-case cost across ALL loop back-edges (both `step` AND `switch`!)
        let max_cycle_cost: u64 = back_edges
            .iter()
            .map(|&(t_idx, o_idx)| {
                let lo = t_idx.min(o_idx);
                let hi = t_idx.max(o_idx).min(step_costs_by_index.len().saturating_sub(1));
                step_costs_by_index[lo..=hi].iter().sum::<u64>()
            })
            .max()
            .unwrap_or(0);
        let worst_track_cost =
            track_base_cost + max_cycle_cost.saturating_mul(track.max_rounds.saturating_sub(1) as u64);
        if worst_track_cost > track.budget_cents {
            errors.push(Diagnostic {
                code: "E704",
                message: format!(
                    "track `{}` worst-case spend (${:.2} over {} rounds) exceeds declared `budget ${:.2}`",
                    track.name,
                    worst_track_cost as f64 / 100.0,
                    track.max_rounds,
                    track.budget_cents as f64 / 100.0
                ),
                hint: Some("lower step costs, reduce `rounds`, or raise track `budget` (requires Passkey re-sign)".into()),
                span: track.span,
            });
        }
        worst_case_budget_cents += track.budget_cents;
    }

    if errors.is_empty() {
        Ok(VerifiedProgram {
            program,
            worst_case_budget_cents,
            node_types,
            used_host_catalog,
        })
    } else {
        Err(errors)
    }
}
