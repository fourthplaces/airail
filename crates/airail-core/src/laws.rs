//! Mechanically evaluated static boundary laws (`always` & `cap.forbid`) for `.rail` v0.2.
//!
//! Every `always` predicate MUST resolve to a decidable static query over the `.rail` graph
//! (`no_reach`, `no_dep`, `max_spend`, `secret_never_mounted`, `no_wildcard_egress`,
//! `no_lethal_trifecta`, `tainted_by`). Unevaluated runtime prose fails loudly with
//! `RAIL-LAW-UNDECIDABLE` — zero unexecuted assertions.

use crate::ast::*;
use crate::checker::Diagnostic;
use std::collections::{BTreeMap, BTreeSet};

pub fn check_always_and_forbid_laws(rail: &RailFile, diags: &mut Vec<Diagnostic>) {
    // 1. Mechanically evaluate `forbid <subject> inside <inside>` declarations in `cap`
    let mut secret_paths: BTreeSet<String> = BTreeSet::new();
    let mut pii_paths: BTreeSet<String> = BTreeSet::new();
    for cap in &rail.caps {
        if let CapItem::Classify { level, paths, .. } = cap {
            for p in paths {
                match level {
                    ClassifyLevel::Secret => {
                        secret_paths.insert(p.clone());
                    }
                    ClassifyLevel::Pii => {
                        pii_paths.insert(p.clone());
                    }
                }
            }
        }
    }
    for cap in &rail.caps {
        if let CapItem::Forbid { subject, inside, span } = cap
            && (inside == "ui" || inside == "mount")
        {
            let paths = match subject.as_str() {
                "secret" => &secret_paths,
                "pii" => &pii_paths,
                _ => continue,
            };
            for m in &rail.mounts {
                for from in collect_mount_binding_paths(m) {
                    for p in paths {
                        let p_leaf = p.rsplit('.').next().unwrap_or(p);
                        let f_leaf = from.rsplit('.').next().unwrap_or(from);
                        if from == p || f_leaf == p_leaf {
                            diags.push(Diagnostic::err_id(
                                "RAIL-FORBID-VIOLATION",
                                span.line,
                                subject,
                                Some(inside.clone()),
                                format!("forbid:{subject}:inside:{inside}:{from}"),
                                format!(
                                    "`forbid {subject} inside {inside}` violated: classified path '{p}' is mounted to binding '{from}'"
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    // 2. Mechanically evaluate every `always` law
    for al in &rail.always {
        match &al.pred {
            Pred::Atom(Value::Bool(true)) => {
                diags.push(Diagnostic::err_id(
                    "RAIL-VACUOUS-LAW",
                    al.span.line,
                    &al.description,
                    None,
                    format!("always:{}:true", al.description),
                    format!("always law '{}' is tautologically `true`", al.description),
                ));
                continue;
            }
            Pred::Compare { left, op: CmpOp::Eq, right } if left == right => {
                diags.push(Diagnostic::err_id(
                    "RAIL-VACUOUS-LAW",
                    al.span.line,
                    &al.description,
                    None,
                    format!("always:{}:self_eq", al.description),
                    format!("always law '{}' compares identical expressions", al.description),
                ));
                continue;
            }
            _ => {}
        }

        match eval_static_pred(&al.pred, rail) {
            Ok(true) => {}
            Ok(false) => diags.push(Diagnostic::err_id(
                "RAIL-LAW-VIOLATED",
                al.span.line,
                &al.description,
                None,
                format!("always:violated:{}", al.description),
                format!(
                    "always law '{}' evaluated to FALSE on the `.rail` boundary graph (`{}`)",
                    al.description,
                    al.pred.display()
                ),
            )),
            Err(reason) => diags.push(Diagnostic::err_id(
                "RAIL-LAW-UNDECIDABLE",
                al.span.line,
                &al.description,
                None,
                format!("always:undecidable:{}", al.description),
                format!(
                    "always law '{}' cannot be statically decided on the `.rail` graph ({reason}); use decidable boundary predicates (no_reach, no_dep, max_spend, secret_never_mounted, no_wildcard_egress, no_lethal_trifecta, tainted_by) or move runtime invariants to `.machine` `property`",
                    al.description
                ),
            )),
        }
    }
}

fn eval_static_pred(pred: &Pred, rail: &RailFile) -> Result<bool, String> {
    match pred {
        Pred::And(a, b) => Ok(eval_static_pred(a, rail)? && eval_static_pred(b, rail)?),
        Pred::Or(a, b) => Ok(eval_static_pred(a, rail)? || eval_static_pred(b, rail)?),
        Pred::Not(a) => Ok(!eval_static_pred(a, rail)?),
        Pred::Implies(a, b) => {
            if let (Pred::TaintedBy { path, label }, Pred::Atom(Value::Ident(act))) = (a.as_ref(), b.as_ref())
                && (act == "require_approval" || act == "block")
            {
                return Ok(check_taint_route_policy(rail, path, label, act));
            }
            let lhs = eval_static_pred(a, rail)?;
            if !lhs {
                Ok(true)
            } else {
                eval_static_pred(b, rail)
            }
        }
        Pred::TaintedBy { path, label } => Ok(rail.caps.iter().any(|c| match c {
            CapItem::Taint { label: l, paths, .. } => l == label && paths.iter().any(|p| p == path),
            _ => false,
        })),
        Pred::Compare { left, op, right } => {
            let is_max_spend = matches!(left, Value::Ident(s) if s == "max_spend")
                || matches!(left, Value::Path(p) if p.len() == 1 && p[0] == "max_spend");
            if is_max_spend
                && let Value::Money { amount_micro_usd, period, .. } = right
            {
                let limit = money_to_daily_micro_usd(*amount_micro_usd, period.as_deref())?;
                let actual = total_daily_spend_micro_usd(rail)?;
                return Ok(match op {
                    CmpOp::Le => actual <= limit,
                    CmpOp::Lt => actual < limit,
                    CmpOp::Eq => actual == limit,
                    CmpOp::Ne => actual != limit,
                    CmpOp::Ge => actual >= limit,
                    CmpOp::Gt => actual > limit,
                });
            }
            Err(format!("unsupported comparison `{} {} {}`", left.display(), op.as_str(), right.display()))
        }
        Pred::Atom(val) => match val {
            Value::Ident(s) => eval_static_flag(s, rail),
            Value::Path(p) if p.len() == 1 => eval_static_flag(&p[0], rail),
            Value::Call { name, args } => eval_static_call(name, args, rail),
            other => Err(format!("unknown static atom `{}`", other.display())),
        },
    }
}

fn eval_static_flag(name: &str, rail: &RailFile) -> Result<bool, String> {
    match name {
        "secret_never_mounted" => {
            let mut secrets = BTreeSet::new();
            for c in &rail.caps {
                if let CapItem::Classify { level: ClassifyLevel::Secret, paths, .. } = c {
                    for p in paths {
                        secrets.insert(p.as_str());
                    }
                }
            }
            for m in &rail.mounts {
                for from in collect_mount_binding_paths(m) {
                    let f_leaf = from.rsplit('.').next().unwrap_or(from);
                    for s in &secrets {
                        let s_leaf = s.rsplit('.').next().unwrap_or(s);
                        if from == *s || f_leaf == s_leaf {
                            return Ok(false);
                        }
                    }
                }
            }
            Ok(true)
        }
        "no_wildcard_egress" => {
            for c in &rail.caps {
                if let CapItem::Resource { kind, attrs, .. } = c
                    && kind == "http"
                    && let Some(list) = attrs.get("allow").and_then(Value::as_string_list)
                    && list.iter().any(|d| d.contains('*'))
                {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        "no_lethal_trifecta" => {
            let untrusted = rail
                .caps
                .iter()
                .any(|c| matches!(c, CapItem::Taint { label, .. } if label == "untrusted"));
            let private = rail.caps.iter().any(|c| matches!(c, CapItem::Classify { .. }));
            let has_http = rail.caps.iter().any(|c| {
                matches!(
                    c,
                    CapItem::Resource { kind, attrs, .. }
                        if kind == "http"
                            && attrs.get("allow").and_then(Value::as_string_list).is_some_and(|l| !l.is_empty())
                )
            });
            Ok(!(untrusted && private && has_http))
        }
        other => Err(format!("unknown static predicate `{other}`")),
    }
}

fn eval_static_call(name: &str, args: &[(Option<String>, Value)], rail: &RailFile) -> Result<bool, String> {
    let arg_str = |idx: usize| -> Result<&str, String> {
        args.get(idx)
            .and_then(|(_, v)| v.as_ident_or_str())
            .ok_or_else(|| format!("`{name}` expects identifier/string argument #{}", idx + 1))
    };
    match name {
        "no_reach" => {
            let scope = arg_str(0)?;
            let authority = arg_str(1)?;
            let matching: Vec<&OrganDecl> = rail
                .organs
                .iter()
                .filter(|o| o.name == scope || o.layer() == Some(scope))
                .collect();
            if matching.is_empty() {
                return Err(format!("`no_reach({scope}, {authority})`: no organ or layer named '{scope}'"));
            }
            Ok(!matching.iter().any(|o| o.reaches().iter().any(|r| r == authority)))
        }
        "no_dep" => {
            let from_scope = arg_str(0)?;
            let to_scope = arg_str(1)?;
            let starts: Vec<&str> = rail
                .organs
                .iter()
                .filter(|o| o.name == from_scope || o.layer() == Some(from_scope))
                .map(|o| o.name.as_str())
                .collect();
            let targets: BTreeSet<&str> = rail
                .organs
                .iter()
                .filter(|o| o.name == to_scope || o.layer() == Some(to_scope))
                .map(|o| o.name.as_str())
                .collect();
            if starts.is_empty() || targets.is_empty() {
                return Err(format!("`no_dep({from_scope}, {to_scope})`: unknown organ or layer"));
            }
            let by_name: BTreeMap<&str, &OrganDecl> =
                rail.organs.iter().map(|o| (o.name.as_str(), o)).collect();
            for st in starts {
                let mut visited: BTreeSet<&str> = BTreeSet::new();
                let mut stack: Vec<&str> = vec![st];
                while let Some(cur) = stack.pop() {
                    if let Some(org) = by_name.get(cur) {
                        for dep in org.allow() {
                            if let Some(dep_org) = by_name.get(dep.as_str()) {
                                if targets.contains(dep_org.name.as_str()) {
                                    return Ok(false);
                                }
                                if visited.insert(dep_org.name.as_str()) {
                                    stack.push(dep_org.name.as_str());
                                }
                            }
                        }
                    }
                }
            }
            Ok(true)
        }
        other => Err(format!("unknown static query `{other}(...)`")),
    }
}

fn check_taint_route_policy(rail: &RailFile, path: &str, label: &str, required: &str) -> bool {
    let is_tainted = rail.caps.iter().any(|c| match c {
        CapItem::Taint { label: l, paths, .. } => l == label && paths.iter().any(|p| p == path),
        _ => false,
    });
    if !is_tainted {
        return true;
    }
    let mut irreversible_caps: BTreeSet<String> = BTreeSet::new();
    for c in &rail.caps {
        if let CapItem::Resource { kind, name, attrs, .. } = c
            && attrs.get("irreversible") == Some(&Value::Bool(true))
        {
            if let Some(n) = name {
                irreversible_caps.insert(n.clone());
            }
            irreversible_caps.insert(kind.clone());
        }
    }
    let min_strict = if required == "block" {
        TaintAction::strictness(Some(TaintAction::Block))
    } else {
        TaintAction::strictness(Some(TaintAction::RequireApproval))
    };
    let root = path.split('.').next().unwrap_or(path);
    for rb in &rail.routes {
        for rule in &rb.rules {
            let (src, targets) = match &rule.kind {
                RouteKind::Cascade { fact, targets } => (fact.as_str(), targets.clone()),
                RouteKind::Seam { from, to } => (from.as_str(), vec![to.clone()]),
            };
            if src == path || src.starts_with(root) {
                for t in &targets {
                    let t_root = t.split('.').next().unwrap_or(t);
                    if irreversible_caps.contains(t_root) && TaintAction::strictness(rule.taint) < min_strict {
                        return false;
                    }
                }
            }
        }
    }
    true
}

fn total_daily_spend_micro_usd(rail: &RailFile) -> Result<u64, String> {
    let mut total = 0u64;
    for c in &rail.caps {
        if let CapItem::Resource { attrs, .. } = c
            && let Some(Value::Money { amount_micro_usd, period, .. }) = attrs.get("max")
        {
            total = total.saturating_add(money_to_daily_micro_usd(*amount_micro_usd, period.as_deref())?);
        }
    }
    Ok(total)
}

pub(crate) fn collect_mount_binding_paths(m: &MountBlock) -> Vec<&str> {
    let mut out = Vec::new();
    for item in &m.items {
        match item {
            MountItem::Binding { from, .. } => out.push(from.as_str()),
            MountItem::Each { from, arms, .. } => {
                out.push(from.as_str());
                for arm in arms {
                    for b in &arm.body.bindings {
                        out.push(b.from.as_str());
                    }
                }
            }
            MountItem::SubMount(sub) => out.extend(collect_mount_binding_paths(sub)),
            MountItem::WhenMount { from, mount, .. } => {
                out.push(from.as_str());
                out.extend(collect_mount_binding_paths(mount));
            }
            MountItem::MatchMount { from, cases, .. } => {
                out.push(from.as_str());
                for c in cases {
                    out.extend(collect_mount_binding_paths(&c.mount));
                }
            }
            MountItem::Signal { .. } => {}
        }
    }
    out
}
