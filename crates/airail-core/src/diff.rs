//! Semantic non-widening security, topology & invariant diff ratchet (`rail diff --git-base`).
//!
//! Compares EVERY supported authority dimension; unknown or incomparable changes fail closed
//! as `WIDENING` requiring explicit human review.

use crate::ast::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffFinding {
    pub severity: &'static str, // "WIDENING" | "REGRESSION"
    pub category: &'static str,
    pub message: String,
}

impl std::fmt::Display for DiffFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}:{}] {}", self.severity, self.category, self.message)
    }
}

pub fn semantic_diff(base: &RailFile, head: &RailFile) -> Vec<DiffFinding> {
    let mut findings = Vec::new();

    // 1. Mode downgrade check (closed -> ratchet -> advisory)
    let mode_rank = |m: RailMode| match m {
        RailMode::Advisory => 0,
        RailMode::Ratchet => 1,
        RailMode::Closed => 2,
    };
    if mode_rank(head.mode) < mode_rank(base.mode) {
        findings.push(DiffFinding {
            severity: "WIDENING",
            category: "mode",
            message: format!(
                "rail mode weakened from '{}' to '{}'",
                base.mode.as_str(),
                head.mode.as_str()
            ),
        });
    }

    // 2. Capabilities widening (new cap, higher spend rate/period, higher limits, new http domains,
    //    widened store scope, dropped irreversible/tools:none, dropped taint/classify/forbid)
    check_cap_diff(&base.caps, &head.caps, &mut findings);

    // 3. Organ authority widening (new `allow`, new `dev_allow`, new `reaches`, exposure escalation,
    //    modifier escalation, consistency weakening)
    check_organ_diff(&base.organs, &head.organs, &mut findings);

    // 4. Route security widening (weakened taint, dropped dedupe/idempotent_by, dropped auth)
    check_route_diff(&base.routes, &head.routes, &mut findings);

    // 4b. Mount wiring guardrails (dropped auto_disable, dropped conditional `when` guards)
    check_mount_diff(&base.mounts, &head.mounts, &mut findings);

    // 5. Dropped or modified `always` laws
    let head_always: BTreeMap<&str, String> = head
        .always
        .iter()
        .map(|a| (a.description.as_str(), a.pred.display()))
        .collect();
    for ba in &base.always {
        match head_always.get(ba.description.as_str()) {
            None => findings.push(DiffFinding {
                severity: "REGRESSION",
                category: "always",
                message: format!("always law removed: \"{}\"", ba.description),
            }),
            Some(hp) if *hp != ba.pred.display() => findings.push(DiffFinding {
                severity: "REGRESSION",
                category: "always",
                message: format!(
                    "always law predicate modified for \"{}\": `{}` -> `{hp}`",
                    ba.description,
                    ba.pred.display()
                ),
            }),
            _ => {}
        }
    }

    findings
}

fn check_organ_diff(base: &[OrganDecl], head: &[OrganDecl], findings: &mut Vec<DiffFinding>) {
    let base_organs: BTreeMap<&str, &OrganDecl> =
        base.iter().map(|o| (o.name.as_str(), o)).collect();

    for ho in head {
        let Some(bo) = base_organs.get(ho.name.as_str()) else {
            // New organ gaining external reaches or public exposure is flagged
            if !ho.reaches().is_empty() {
                findings.push(DiffFinding {
                    severity: "WIDENING",
                    category: "reaches",
                    message: format!(
                        "new organ '{}' declares external `reaches`: [{}]",
                        ho.name,
                        ho.reaches().join(", ")
                    ),
                });
            }
            if ho.exposure() == Some("public") {
                findings.push(DiffFinding {
                    severity: "WIDENING",
                    category: "exposure",
                    message: format!("new organ '{}' declares `exposure: public`", ho.name),
                });
            }
            continue;
        };

        // Widened production `allow`
        let b_allow: BTreeSet<String> = bo.allow().into_iter().collect();
        for dep in ho.allow() {
            if !b_allow.contains(&dep) {
                findings.push(DiffFinding {
                    severity: "WIDENING",
                    category: "allow",
                    message: format!("organ '{}' gained new `allow` dependency '{dep}'", ho.name),
                });
            }
        }

        // Widened `dev_allow`
        let b_dev: BTreeSet<String> = bo.dev_allow().into_iter().collect();
        for dep in ho.dev_allow() {
            if !b_dev.contains(&dep) {
                findings.push(DiffFinding {
                    severity: "WIDENING",
                    category: "dev_allow",
                    message: format!("organ '{}' gained new `dev_allow` dependency '{dep}'", ho.name),
                });
            }
        }

        // Widened `reaches`
        let b_reaches: BTreeSet<String> = bo.reaches().into_iter().collect();
        for r in ho.reaches() {
            if !b_reaches.contains(&r) {
                findings.push(DiffFinding {
                    severity: "WIDENING",
                    category: "reaches",
                    message: format!("organ '{}' gained new `reaches` authority '{r}'", ho.name),
                });
            }
        }

        // Exposure escalation
        if bo.exposure() != Some("public") && ho.exposure() == Some("public") {
            findings.push(DiffFinding {
                severity: "WIDENING",
                category: "exposure",
                message: format!(
                    "organ '{}' escalated exposure from '{}' to 'public'",
                    ho.name,
                    bo.exposure().unwrap_or("default")
                ),
            });
        }

        // Modifier promotion from dev -> runtime
        if bo.modifier == OrganMod::Dev && ho.modifier != OrganMod::Dev {
            findings.push(DiffFinding {
                severity: "WIDENING",
                category: "organ_mod",
                message: format!(
                    "dev organ '{}' promoted to runtime '{}'",
                    ho.name,
                    ho.modifier.as_str()
                ),
            });
        }

        // Consistency weakening (strong -> eventual)
        let is_strong = |v: Option<&Value>| matches!(v, Some(Value::Ident(s)) if s == "strong");
        let is_eventual = |v: Option<&Value>| {
            matches!(v, Some(Value::Ident(s)) if s == "eventual")
                || matches!(v, Some(Value::Call { name, .. }) if name == "eventual")
        };
        if is_strong(bo.consistency()) && is_eventual(ho.consistency()) {
            findings.push(DiffFinding {
                severity: "WIDENING",
                category: "consistency",
                message: format!(
                    "organ '{}' weakened consistency from `strong` to `{}`",
                    ho.name,
                    ho.consistency().map(Value::display).unwrap_or_default()
                ),
            });
        }
    }
}

fn check_route_diff(base: &[RoutesBlock], head: &[RoutesBlock], findings: &mut Vec<DiffFinding>) {
    fn route_key(r: &RouteRule) -> String {
        match &r.kind {
            RouteKind::Cascade { fact, targets } => format!("on {fact} -> [{}]", targets.join(",")),
            RouteKind::Seam { from, to } => format!("{from} -> {to}"),
        }
    }

    let mut base_rules: BTreeMap<String, &RouteRule> = BTreeMap::new();
    for rb in base {
        for r in &rb.rules {
            base_rules.insert(route_key(r), r);
        }
    }

    for rb in head {
        for hr in &rb.rules {
            let key = route_key(hr);
            if let Some(br) = base_rules.get(&key) {
                // Taint strictness cannot be weakened
                if TaintAction::strictness(hr.taint) < TaintAction::strictness(br.taint) {
                    findings.push(DiffFinding {
                        severity: "WIDENING",
                        category: "route_taint",
                        message: format!(
                            "route `{key}` weakened taint action from `{}` to `{}`",
                            br.taint.map(|t| t.as_str()).unwrap_or("none"),
                            hr.taint.map(|t| t.as_str()).unwrap_or("none")
                        ),
                    });
                }
                // Removed auth
                if br.attrs.contains_key("auth") && !hr.attrs.contains_key("auth") {
                    findings.push(DiffFinding {
                        severity: "WIDENING",
                        category: "route_auth",
                        message: format!("route `{key}` removed `auth:` requirement"),
                    });
                }
                // Removed dedupe / idempotent_by
                let had_dedupe = br.attrs.contains_key("dedupe") || br.attrs.contains_key("idempotent_by");
                let has_dedupe = hr.attrs.contains_key("dedupe") || hr.attrs.contains_key("idempotent_by");
                if had_dedupe && !has_dedupe {
                    findings.push(DiffFinding {
                        severity: "REGRESSION",
                        category: "route_idempotency",
                        message: format!("route `{key}` removed `dedupe`/`idempotent_by` guard"),
                    });
                }
            }
        }
    }
}

/// Exact rational comparison of Money caps, accounting for both amount AND period!
/// Returns `Some(reason)` if `head` widens spend authority or is incomparable/unknown.
fn money_widening_reason(
    b_amt: u64,
    b_period: Option<&str>,
    b_raw: &str,
    h_amt: u64,
    h_period: Option<&str>,
    h_raw: &str,
) -> Option<String> {
    let bk = classify_money_period(b_period);
    let hk = classify_money_period(h_period);

    match (bk, hk) {
        (MoneyPeriodKind::Unknown, _) | (_, MoneyPeriodKind::Unknown) => Some(format!(
            "incomparable/unknown spend period change from {b_raw} to {h_raw} (requires manual review)"
        )),
        (MoneyPeriodKind::DurationSecs(b_secs), MoneyPeriodKind::DurationSecs(h_secs)) => {
            // Rate comparison: h_amt / h_secs > b_amt / b_secs  <=>  h_amt * b_secs > b_amt * h_secs
            let h_cross = (h_amt as u128).saturating_mul(b_secs as u128);
            let b_cross = (b_amt as u128).saturating_mul(h_secs as u128);
            if h_cross > b_cross {
                Some(format!(
                    "increased effective spend rate from {b_raw} to {h_raw}"
                ))
            } else {
                None
            }
        }
        (MoneyPeriodKind::Total, MoneyPeriodKind::Total)
        | (MoneyPeriodKind::PerCall, MoneyPeriodKind::PerCall) => {
            if h_amt > b_amt {
                Some(format!("increased limit from {b_raw} to {h_raw}"))
            } else {
                None
            }
        }
        _ => {
            // Changing between total, per-call, and time-windowed caps cannot be proved non-widening
            Some(format!(
                "changed spend cap dimension from {b_raw} to {h_raw} (incomparable periods; requires manual review)"
            ))
        }
    }
}

fn check_cap_diff(base: &[CapItem], head: &[CapItem], findings: &mut Vec<DiffFinding>) {
    let mut base_res: BTreeMap<(String, Option<String>), &BTreeMap<String, Value>> = BTreeMap::new();
    let mut base_taint: BTreeSet<(String, String)> = BTreeSet::new();
    let mut base_classify: BTreeSet<(ClassifyLevel, String)> = BTreeSet::new();
    let mut base_forbid: BTreeSet<(String, String)> = BTreeSet::new();

    for c in base {
        match c {
            CapItem::Resource { kind, name, attrs, .. } => {
                base_res.insert((kind.clone(), name.clone()), attrs);
            }
            CapItem::Taint { label, paths, .. } => {
                for p in paths {
                    base_taint.insert((label.clone(), p.clone()));
                }
            }
            CapItem::Classify { level, paths, .. } => {
                for p in paths {
                    base_classify.insert((*level, p.clone()));
                }
            }
            CapItem::Forbid { subject, inside, .. } => {
                base_forbid.insert((subject.clone(), inside.clone()));
            }
        }
    }

    let mut head_taint: BTreeSet<(String, String)> = BTreeSet::new();
    let mut head_classify: BTreeSet<(ClassifyLevel, String)> = BTreeSet::new();
    let mut head_forbid: BTreeSet<(String, String)> = BTreeSet::new();

    for c in head {
        match c {
            CapItem::Resource { kind, name, attrs, .. } => {
                let key = (kind.clone(), name.clone());
                let label = name.as_deref().unwrap_or(kind.as_str());
                match base_res.get(&key) {
                    None => findings.push(DiffFinding {
                        severity: "WIDENING",
                        category: "cap",
                        message: format!(
                            "new capability added: {kind}{}",
                            name.as_deref().map(|n| format!(" {n}")).unwrap_or_default()
                        ),
                    }),
                    Some(b_attrs) => {
                        // Dropped `max` budget ceiling
                        if b_attrs.contains_key("max") && !attrs.contains_key("max") {
                            findings.push(DiffFinding {
                                severity: "WIDENING",
                                category: "budget",
                                message: format!("cap '{label}' removed `max` spend cap"),
                            });
                        }

                        // Dropped `irreversible: true`
                        if b_attrs.get("irreversible") == Some(&Value::Bool(true))
                            && attrs.get("irreversible") != Some(&Value::Bool(true))
                        {
                            findings.push(DiffFinding {
                                severity: "WIDENING",
                                category: "irreversible",
                                message: format!("cap '{label}' removed `irreversible: true` approval gate"),
                            });
                        }

                        // Dropped `tools: none`
                        if b_attrs.get("tools").and_then(Value::as_ident_or_str) == Some("none")
                            && attrs.get("tools").and_then(Value::as_ident_or_str) != Some("none")
                        {
                            findings.push(DiffFinding {
                                severity: "WIDENING",
                                category: "tools",
                                message: format!("cap '{label}' weakened `tools: none`"),
                            });
                        }

                        // Widened `allow` domain list on http / network caps
                        if let Some(h_list) = attrs.get("allow").and_then(Value::as_string_list) {
                            let b_set: BTreeSet<String> = b_attrs
                                .get("allow")
                                .and_then(Value::as_string_list)
                                .unwrap_or_default()
                                .into_iter()
                                .collect();
                            for item in h_list {
                                if !b_set.contains(&item) {
                                    findings.push(DiffFinding {
                                        severity: "WIDENING",
                                        category: "egress",
                                        message: format!(
                                            "cap '{label}' added new allowed egress target '{item}'"
                                        ),
                                    });
                                }
                            }
                        }

                        // Per-attribute comparison: Money (amount + period), numeric limits, store scope, unknown diffs
                        for (ak, hv) in attrs {
                            match (b_attrs.get(ak), hv) {
                                (
                                    Some(Value::Money {
                                        amount_micro_usd: b_amt,
                                        period: b_per,
                                        raw: b_raw,
                                    }),
                                    Value::Money {
                                        amount_micro_usd: h_amt,
                                        period: h_per,
                                        raw: h_raw,
                                    },
                                ) => {
                                    if let Some(reason) = money_widening_reason(
                                        *b_amt,
                                        b_per.as_deref(),
                                        b_raw,
                                        *h_amt,
                                        h_per.as_deref(),
                                        h_raw,
                                    ) {
                                        findings.push(DiffFinding {
                                            severity: "WIDENING",
                                            category: "budget",
                                            message: format!("cap '{label}' `{ak}` {reason}"),
                                        });
                                    }
                                }
                                (Some(Value::Int(b_n)), Value::Int(h_n)) if ak.starts_with("max_") => {
                                    if h_n > b_n {
                                        findings.push(DiffFinding {
                                            severity: "WIDENING",
                                            category: "limits",
                                            message: format!(
                                                "cap '{label}' increased `{ak}` from {b_n} to {h_n}"
                                            ),
                                        });
                                    }
                                }
                                (Some(Value::Duration { ms: b_ms, raw: b_raw }), Value::Duration { ms: h_ms, raw: h_raw })
                                    if ak.starts_with("max_") =>
                                {
                                    if h_ms > b_ms {
                                        findings.push(DiffFinding {
                                            severity: "WIDENING",
                                            category: "limits",
                                            message: format!(
                                                "cap '{label}' increased `{ak}` from {b_raw} to {h_raw}"
                                            ),
                                        });
                                    }
                                }
                                (Some(bs), hs) if ak == "scope" => {
                                    if bs.display() != hs.display() {
                                        findings.push(DiffFinding {
                                            severity: "WIDENING",
                                            category: "scope",
                                            message: format!(
                                                "cap '{label}' changed scope from {} to {} (requires review)",
                                                bs.display(),
                                                hs.display()
                                            ),
                                        });
                                    }
                                }
                                (Some(_), _)
                                    if ak == "max"
                                        || ak == "irreversible"
                                        || ak == "tools"
                                        || ak == "allow" => {}
                                (None, _)
                                    if ak == "max"
                                        || ak == "irreversible"
                                        || ak == "tools"
                                        || ak == "allow" => {}
                                (Some(bv), hv) => {
                                    if bv.display() != hv.display() {
                                        findings.push(DiffFinding {
                                            severity: "WIDENING",
                                            category: "cap",
                                            message: format!(
                                                "cap '{label}' changed `{ak}` from {} to {} (requires review)",
                                                bv.display(),
                                                hv.display()
                                            ),
                                        });
                                    }
                                }
                                (None, hv) => {
                                    findings.push(DiffFinding {
                                        severity: "WIDENING",
                                        category: "cap",
                                        message: format!(
                                            "cap '{label}' added attribute `{ak}: {}` (requires review)",
                                            hv.display()
                                        ),
                                    });
                                }
                            }
                        }

                        // Fail closed when any restricting capability attribute is removed
                        // (removing `allow` narrows egress; `max`/`irreversible`/`tools` handled above).
                        for (bk, bv) in *b_attrs {
                            if !attrs.contains_key(bk)
                                && !matches!(bk.as_str(), "max" | "irreversible" | "tools" | "allow")
                            {
                                findings.push(DiffFinding {
                                    severity: "WIDENING",
                                    category: "cap",
                                    message: format!(
                                        "cap '{label}' removed `{bk}: {}` constraint (requires review)",
                                        bv.display()
                                    ),
                                });
                            }
                        }
                    }
                }
            }
            CapItem::Taint { label, paths, .. } => {
                for p in paths {
                    head_taint.insert((label.clone(), p.clone()));
                }
            }
            CapItem::Classify { level, paths, .. } => {
                for p in paths {
                    head_classify.insert((*level, p.clone()));
                }
            }
            CapItem::Forbid { subject, inside, .. } => {
                head_forbid.insert((subject.clone(), inside.clone()));
            }
        }
    }

    for (l, p) in base_taint {
        if !head_taint.contains(&(l.clone(), p.clone())) {
            findings.push(DiffFinding {
                severity: "WIDENING",
                category: "taint",
                message: format!("removed taint rule `{l}: {p}`"),
            });
        }
    }
    for (lvl, p) in base_classify {
        if !head_classify.contains(&(lvl, p.clone())) {
            findings.push(DiffFinding {
                severity: "WIDENING",
                category: "classify",
                message: format!("removed classification `classify {}: {p}`", lvl.as_str()),
            });
        }
    }
    for (s, i) in base_forbid {
        if !head_forbid.contains(&(s.clone(), i.clone())) {
            findings.push(DiffFinding {
                severity: "WIDENING",
                category: "forbid",
                message: format!("removed forbid rule `forbid {s} inside {i}`"),
            });
        }
    }
}

fn check_mount_diff(base: &[MountBlock], head: &[MountBlock], findings: &mut Vec<DiffFinding>) {
    fn collect_mount_facts(
        m: &MountBlock,
        prefix: &str,
        auto_disabled: &mut BTreeSet<String>,
        when_guards: &mut BTreeMap<String, String>,
    ) {
        let scope = if prefix.is_empty() {
            m.component.clone()
        } else {
            format!("{prefix}/{}", m.component)
        };
        for item in &m.items {
            match item {
                MountItem::Signal { signal, call, always_enabled, .. } => {
                    if !always_enabled {
                        auto_disabled.insert(format!("{scope}:{signal}->{}", call.fact));
                    }
                }
                MountItem::Each { port, arms, .. } => {
                    for arm in arms {
                        let arm_scope = format!("{scope}#{port}/{}", arm.target);
                        for s in &arm.body.signals {
                            if !s.always_enabled {
                                auto_disabled.insert(format!(
                                    "{arm_scope}:{}->{}",
                                    s.signal, s.call.fact
                                ));
                            }
                        }
                    }
                }
                MountItem::SubMount(sub) => {
                    collect_mount_facts(sub, &scope, auto_disabled, when_guards);
                }
                MountItem::WhenMount { from, mount, .. } => {
                    let key = format!(
                        "{scope}@{}->{}",
                        mount.at.as_deref().unwrap_or("*"),
                        mount.component
                    );
                    when_guards.insert(key, from.clone());
                    collect_mount_facts(mount, &scope, auto_disabled, when_guards);
                }
                MountItem::MatchMount { cases, .. } => {
                    for c in cases {
                        collect_mount_facts(&c.mount, &scope, auto_disabled, when_guards);
                    }
                }
                MountItem::Binding { .. } => {}
            }
        }
    }

    fn collect_all_signals(m: &MountBlock, prefix: &str, out: &mut BTreeMap<String, bool>) {
        let scope = if prefix.is_empty() {
            m.component.clone()
        } else {
            format!("{prefix}/{}", m.component)
        };
        for item in &m.items {
            match item {
                MountItem::Signal { signal, call, always_enabled, .. } => {
                    out.insert(format!("{scope}:{signal}->{}", call.fact), !*always_enabled);
                }
                MountItem::Each { port, arms, .. } => {
                    for arm in arms {
                        let arm_scope = format!("{scope}#{port}/{}", arm.target);
                        for s in &arm.body.signals {
                            out.insert(
                                format!("{arm_scope}:{}->{}", s.signal, s.call.fact),
                                !s.always_enabled,
                            );
                        }
                    }
                }
                MountItem::SubMount(sub) | MountItem::WhenMount { mount: sub, .. } => {
                    collect_all_signals(sub, &scope, out);
                }
                MountItem::MatchMount { cases, .. } => {
                    for c in cases {
                        collect_all_signals(&c.mount, &scope, out);
                    }
                }
                MountItem::Binding { .. } => {}
            }
        }
    }

    let mut base_auto = BTreeSet::new();
    let mut base_when = BTreeMap::new();
    for m in base {
        collect_mount_facts(m, "", &mut base_auto, &mut base_when);
    }

    let mut head_signals = BTreeMap::new();
    let mut head_auto = BTreeSet::new();
    let mut head_when = BTreeMap::new();
    for m in head {
        collect_all_signals(m, "", &mut head_signals);
        collect_mount_facts(m, "", &mut head_auto, &mut head_when);
    }

    for sig in base_auto {
        if let Some(&still_auto) = head_signals.get(&sig)
            && !still_auto
        {
            findings.push(DiffFinding {
                severity: "WIDENING",
                category: "mount_auto_disable",
                message: format!("signal `{sig}` disabled `auto_disable` guard (`always_enabled`)"),
            });
        }
    }

    for (key, cond) in base_when {
        if !head_when.contains_key(&key) {
            // Check if it was promoted to an unconditional mount
            findings.push(DiffFinding {
                severity: "WIDENING",
                category: "mount_guard",
                message: format!("conditional `when {cond}` mount `{key}` was removed or unguarded"),
            });
        }
    }
}

/// Render a concise, Markdown-ready PR Review Card comparing `base` and `head` `.rail` files.
/// Suitable for terminal output, GitHub PR comments, or `$GITHUB_STEP_SUMMARY`.
pub fn render_review_card(base: &RailFile, head: &RailFile, findings: &[DiffFinding]) -> String {
    fn summarize_mounts(mounts: &[MountBlock], out: &mut BTreeMap<String, (usize, usize, usize, usize)>) {
        fn walk(m: &MountBlock, prefix: &str, out: &mut BTreeMap<String, (usize, usize, usize, usize)>) {
            let key = if prefix.is_empty() {
                m.component.clone()
            } else {
                format!("{prefix}/{}", m.component)
            };
            let (mut binds, mut sigs, mut eachs, mut subs) = (0, 0, 0, 0);
            for item in &m.items {
                match item {
                    MountItem::Binding { .. } => binds += 1,
                    MountItem::Signal { .. } => sigs += 1,
                    MountItem::Each { .. } => eachs += 1,
                    MountItem::SubMount(sub) | MountItem::WhenMount { mount: sub, .. } => {
                        subs += 1;
                        walk(sub, &key, out);
                    }
                    MountItem::MatchMount { cases, .. } => {
                        subs += cases.len();
                        for c in cases {
                            walk(&c.mount, &key, out);
                        }
                    }
                }
            }
            out.insert(key, (binds, sigs, eachs, subs));
        }
        for m in mounts {
            walk(m, "", out);
        }
    }

    let mut out = String::new();
    out.push_str(&format!("## Air Rail Review — `{}`\n\n", head.name));
    if findings.is_empty() {
        out.push_str("- **Verdict:** SAFE (0 authority widenings or invariant regressions)\n");
    } else {
        out.push_str(&format!(
            "- **Verdict:** BLOCKED ({} authority widening(s) / regression(s))\n",
            findings.len()
        ));
    }

    out.push_str("\n### Authority & Policy Delta\n");
    if findings.is_empty() {
        out.push_str("- None (no cap, budget, egress, FS scope, organ, or law widenings)\n");
    } else {
        for f in findings {
            out.push_str(&format!("- {f}\n"));
        }
    }

    let mut base_mounts = BTreeMap::new();
    let mut head_mounts = BTreeMap::new();
    summarize_mounts(&base.mounts, &mut base_mounts);
    summarize_mounts(&head.mounts, &mut head_mounts);
    let mut mount_lines = Vec::new();
    for (k, &(b, s, e, u)) in &head_mounts {
        match base_mounts.get(k) {
            None => mount_lines.push(format!(
                "- `+ mount {k}` ({b} bindings, {s} signals, {e} each, {u} submounts)"
            )),
            Some(&prev) if prev != (b, s, e, u) => mount_lines.push(format!(
                "- `~ mount {k}` ({}->{b} bindings, {}->{s} signals, {}->{e} each, {}->{u} submounts)",
                prev.0, prev.1, prev.2, prev.3
            )),
            _ => {}
        }
    }
    for k in base_mounts.keys() {
        if !head_mounts.contains_key(k) {
            mount_lines.push(format!("- `- mount {k}` (removed)"));
        }
    }
    out.push_str("\n### Screens & Wiring Delta\n");
    if mount_lines.is_empty() {
        out.push_str("- No mount changes\n");
    } else {
        for line in mount_lines {
            out.push_str(&line);
            out.push('\n');
        }
    }

    let taint_cnt = head
        .caps
        .iter()
        .filter(|c| matches!(c, CapItem::Taint { .. }))
        .count();
    let classify_cnt = head
        .caps
        .iter()
        .filter(|c| matches!(c, CapItem::Classify { .. }))
        .count();
    out.push_str(&format!(
        "\n### Policy Guardrails\n- Mode: `{}` · {} taint rule(s) · {} classification rule(s) · {} organ(s) · {} always law(s)\n",
        head.mode.as_str(),
        taint_cnt,
        classify_cnt,
        head.organs.len(),
        head.always.len()
    ));
    out
}
