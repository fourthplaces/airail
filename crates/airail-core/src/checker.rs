//! Deterministic proof-carrying typechecker, 2D taint analyzer, budget verifier,
//! Saga undo completeness checker, and monotonic `Seal <= Seal` attenuation engine.

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::*;

/// Verified, checked program ready for Trust Contract generation, polyglot codegen, or simulation.
#[derive(Debug, Clone)]
pub struct VerifiedProgram {
    pub program: Program,
    /// Worst-case computed spend across all tracks (in cents).
    pub worst_case_budget_cents: u64,
    /// Resolved output type of every node (`track.node` -> `ProofType`).
    pub node_types: BTreeMap<String, ProofType>,
}

/// Atom 2 Monotonic Partial Order (`child <= parent`):
/// Returns `Ok(())` iff `child` grants strictly equal or fewer privileges than `parent`.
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
            SealKind::Model {
                accepts_max_conf: c_conf,
                budget_cents: c_bud,
                ..
            },
            SealKind::Model {
                accepts_max_conf: p_conf,
                budget_cents: p_bud,
                ..
            },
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
        _ => {
            violations.push("incompatible seal kinds cannot attenuate across types".into());
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

pub fn check(program: Program) -> Result<VerifiedProgram, Vec<Diagnostic>> {
    let mut errors = Vec::new();
    let mut seals: BTreeMap<String, &SealDecl> = BTreeMap::new();

    // 1. Validate seals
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

    // 2. Validate every track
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
        let mut loopable_cost = 0u64;

        for node in &track.nodes {
            match node {
                Node::Step(step) => {
                    step_names.insert(step.name.clone());

                    // Validate service seal exists
                    let svc_seal = seals.get(&step.service).copied();
                    if svc_seal.is_none() {
                        errors.push(Diagnostic {
                            code: "E201",
                            message: format!(
                                "step `{}` references unknown service/seal `{}`",
                                step.name, step.service
                            ),
                            hint: Some(format!("declare `seal {} = service(\"...\")`", step.service)),
                            span: step.span,
                        });
                    }

                    // Validate `using` model/critic seal if specified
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

                    // Validate `auth` secret seal if specified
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

                    // Aggregate required signers from both step and service seal
                    let mut req_signers = step.requires_signed_by.clone();
                    let mut svc_max_conf = Confidentiality::Secret;
                    let mut svc_min_integ = Integrity::Untrusted;
                    if let Some(d) = svc_seal {
                        if let SealKind::Service {
                            requires_signed_by,
                            accepts_max_conf,
                            requires_min_integ,
                            ..
                        } = &d.kind
                        {
                            req_signers.extend(requires_signed_by.iter().cloned());
                            svc_max_conf = *accepts_max_conf;
                            svc_min_integ = *requires_min_integ;
                        }
                    }

                    // Inspect every input argument's ProofType
                    let mut max_in_conf = Confidentiality::Public;
                    let mut min_in_integ = Integrity::Trusted;
                    let mut satisfied_signers = BTreeSet::new();
                    let mut any_input_fresh = false;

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
                            if arg_ty.conf > max_in_conf {
                                max_in_conf = arg_ty.conf;
                            }
                            if arg_ty.integ < min_in_integ {
                                min_in_integ = arg_ty.integ;
                            }
                            if arg_ty.is_fresh {
                                any_input_fresh = true;
                            }
                            satisfied_signers.extend(arg_ty.signed_by.iter().cloned());
                        } else if !seals.contains_key(arg) {
                            errors.push(Diagnostic {
                                code: "E204",
                                message: format!("step `{}` references unknown value `{arg}`", step.name),
                                hint: None,
                                span: step.span,
                            });
                        }
                    }

                    // PROOF-CARRYING GATE CHECK (E301): Cannot bypass required human/critic sign-off!
                    if !req_signers.is_empty() {
                        let has_valid_signer = req_signers.iter().any(|r| satisfied_signers.contains(r));
                        if !has_valid_signer {
                            let req_list: Vec<&str> = req_signers.iter().map(|s| s.as_str()).collect();
                            errors.push(Diagnostic {
                                code: "E301",
                                message: format!(
                                    "step `{}` ({}.{}) requires input `Signed<_, {}>`, which is not proven on its inputs",
                                    step.name,
                                    step.service,
                                    step.op,
                                    req_list.join(" | ")
                                ),
                                hint: Some(format!(
                                    "route the draft through a `switch` owned by `{}` before `{}`",
                                    req_list.join(" | "),
                                    step.name
                                )),
                                span: step.span,
                            });
                        }
                    }

                    // 2D CONFIDENTIALITY CHECK (E401): Cannot leak private data into cloud model or lower-conf service!
                    if let Some(d) = using_seal_decl {
                        if let SealKind::Model {
                            model_id,
                            accepts_max_conf,
                            ..
                        } = &d.kind
                        {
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

                    // 2D INTEGRITY CHECK (E402): Untrusted data cannot hit high-integrity external sinks without sanitizer or switch!
                    if !step.is_sanitizer && min_in_integ < svc_min_integ {
                        errors.push(Diagnostic {
                            code: "E402",
                            message: format!(
                                "illegal integrity flow `{}` -> service `{}` (requires min `{}`)",
                                min_in_integ.as_str(),
                                step.service,
                                svc_min_integ.as_str()
                            ),
                            hint: Some("pass untrusted data through a `sanitizer: true` step or human `switch` first".into()),
                            span: step.span,
                        });
                    }

                    // SAGA UNDO COMPLETENESS CHECK (E601)
                    if step.mutates_external && step.undo.is_none() && !prev_was_human_park {
                        errors.push(Diagnostic {
                            code: "E601",
                            message: format!(
                                "mutating step `{}` has neither an `undo {{ ... }}` compensator nor an immediately preceding human `switch`",
                                step.name
                            ),
                            hint: Some("add `undo { ... }` so Saga rollback can clean up on downstream reject/timeout".into()),
                            span: step.span,
                        });
                    }

                    // Validate loop target if present
                    if let Some(loop_target) = &step.on_check_fail_loop {
                        if !step_names.contains(loop_target) {
                            errors.push(Diagnostic {
                                code: "E205",
                                message: format!(
                                    "step `{}` loops to unknown step `{loop_target}`",
                                    step.name
                                ),
                                hint: None,
                                span: step.span,
                            });
                        } else {
                            loopable_cost += step.cost_cents;
                        }
                    }

                    // Compute step output ProofType
                    let mut out_ty = step
                        .output_type
                        .clone()
                        .unwrap_or_else(|| ProofType::plain("Value"));
                    if !step.is_sanitizer {
                        if max_in_conf > out_ty.conf {
                            out_ty.conf = max_in_conf;
                        }
                        if min_in_integ < out_ty.integ && !out_ty.is_draft {
                            out_ty.integ = min_in_integ;
                        }
                    } else {
                        out_ty.integ = Integrity::Verified;
                    }
                    if any_input_fresh && !out_ty.is_fresh {
                        // Track upstream freshness transitively unless explicitly re-bound
                        out_ty.is_fresh = true;
                    }

                    // Cost accounting
                    track_base_cost += step.cost_cents;
                    if let Some(d) = using_seal_decl {
                        if let SealKind::Model {
                            budget_cents: Some(mb),
                            ..
                        } = &d.kind
                        {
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
                    // Validate actors exist and are Human or Critic seals
                    let mut valid_signers = BTreeSet::new();
                    let mut is_human_park = false;
                    for a in &park.actors {
                        match seals.get(a) {
                            Some(d) => match &d.kind {
                                SealKind::Human { .. } | SealKind::Pool { .. } => {
                                    valid_signers.insert(a.clone());
                                    is_human_park = true;
                                }
                                SealKind::Critic { .. } => {
                                    valid_signers.insert(a.clone());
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

                    // Also include escalation actors as possible signers
                    for o in &park.outcomes {
                        match &o.action {
                            ParkAction::Escalate(esc) => {
                                if matches!(seals.get(esc).map(|d| &d.kind), Some(SealKind::Human { .. })) {
                                    valid_signers.insert(esc.clone());
                                    is_human_park = true;
                                } else {
                                    errors.push(Diagnostic {
                                        code: "E206",
                                        message: format!(
                                            "switch `{}` escalates to `{esc}` which is not a `human(...)` seal",
                                            park.name
                                        ),
                                        hint: None,
                                        span: park.span,
                                    });
                                }
                            }
                            ParkAction::Loop(target) => {
                                if !step_names.contains(target) {
                                    errors.push(Diagnostic {
                                        code: "E205",
                                        message: format!(
                                            "switch `{}` loops to unknown step `{target}`",
                                            park.name
                                        ),
                                        hint: None,
                                        span: park.span,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }

                    // Validate target_var exists & enforce Freshness staleness rule (E501)
                    let base_ty = match env.get(&park.target_var) {
                        Some(t) => {
                            if t.is_fresh && park.on_stale.is_none() {
                                errors.push(Diagnostic {
                                    code: "E501",
                                    message: format!(
                                        "switch `{}` parks on `Fresh<{}>` (`{}`) without declaring `on_stale`",
                                        park.name, t.base, park.target_var
                                    ),
                                    hint: Some("add `on_stale: merge_preserving_locks` or `on_stale: rerun` to handle multi-day data drift".into()),
                                    span: park.span,
                                });
                            }
                            t.clone()
                        }
                        None => {
                            errors.push(Diagnostic {
                                code: "E204",
                                message: format!(
                                    "switch `{}` targets unknown value `{}`",
                                    park.name, park.target_var
                                ),
                                hint: None,
                                span: park.span,
                            });
                            ProofType::plain("Value")
                        }
                    };

                    // Construct signed output ProofType
                    let mut out_ty = park.output_type.clone().unwrap_or(base_ty);
                    // Verify declared Signed<T, ...> signers don't claim actors not present on this switch!
                    for declared in &out_ty.signed_by {
                        if !valid_signers.contains(declared) {
                            errors.push(Diagnostic {
                                code: "E302",
                                message: format!(
                                    "switch `{}` declares `Signed<_, {declared}>` but `{declared}` is not an actor or escalation target of this switch",
                                    park.name
                                ),
                                hint: None,
                                span: park.span,
                            });
                        }
                    }
                    out_ty.signed_by.extend(valid_signers);
                    out_ty.is_draft = false;
                    out_ty.integ = Integrity::Verified;
                    // Human switch can declassify private -> workspace/public if declared
                    if is_human_park && park.output_type.is_some() {
                        // Keep explicit output confidentiality from declaration
                    }

                    env.insert(park.name.clone(), out_ty.clone());
                    node_types.insert(format!("{}.{}", track.name, park.name), out_ty);
                    prev_was_human_park = is_human_park;
                }
            }
        }

        // Static worst-case budget bound check (E704)
        let worst_track_cost =
            track_base_cost + loopable_cost.saturating_mul(track.max_rounds.saturating_sub(1) as u64);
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
                hint: Some("lower step costs, reduce `rounds`, or raise track `budget` (will require Passkey re-sign)".into()),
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
        })
    } else {
        Err(errors)
    }
}
