//! Sidecar shrinking-debt baseline ratchet (`rail.baseline.json`).
//!
//! Keeps `.rail` strictly as the *intended* architecture while recording measurable
//! historical distance outside the schematic.
//!
//! Mathematical invariant:
//!   Let B0 = protected base baseline, B1 = proposed baseline, V1 = actual eligible violations.
//!   1. Verification completeness MUST hold first (`INCOMPLETE` can never be baselined or mistaken for debt repayment).
//!   2. Security/policy/manifest violations are NEVER eligible for baseline suppression.
//!   3. B1 ⊆ B0  (debt may only shrink; cannot add or trade one violation for another).
//!   4. V1 = B1  (new violation fails; fixed violation still listed in B1 ALSO fails so debt shrinks).

use crate::checker::{CheckOutcome, CheckReport, Diagnostic, Severity};
use crate::json::{escape_json, Json};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaselineEntry {
    pub rule: String,
    pub subject: String,
    pub target: String,
    pub evidence: String,
}

impl BaselineEntry {
    pub fn from_diag(d: &Diagnostic) -> Self {
        Self {
            rule: d.code.to_string(),
            subject: d.subject.clone().unwrap_or_default(),
            target: d.target.clone().unwrap_or_default(),
            evidence: d.evidence.clone().unwrap_or_default(),
        }
    }
}

/// Only structural / architectural legacy debt rules are eligible for sidecar baselining.
/// Completeness (`RAIL-INCOMPLETE-*`), security/policy (`RAIL-SECRET-*`, `RAIL-TAINT-*`,
/// `RAIL-POLICY-*`, `RAIL-CAP-*`, `RAIL-STORE-SCOPE`), and manifest errors are NEVER eligible.
pub fn is_baseline_eligible(code: &str) -> bool {
    matches!(
        code,
        "RAIL-LAYER-UPWARD"
            | "RAIL-WS-EDGE-FORBIDDEN"
            | "RAIL-WS-DEV-EDGE-FORBIDDEN"
            | "RAIL-WS-DEV-IN-PROD"
            | "RAIL-WS-DEAD-ALLOW"
            | "RAIL-WS-REACHES-UNDECLARED"
            | "RAIL-WS-UNLISTED"
    )
}

pub fn parse_baseline_json(j: &Json) -> Result<Vec<BaselineEntry>, String> {
    let ver = j.get("version").and_then(Json::as_i64);
    if ver != Some(1) {
        return Err("rail.baseline.json must have `\"version\": 1`".into());
    }
    let arr = j
        .get("violations")
        .and_then(Json::as_arr)
        .ok_or_else(|| "rail.baseline.json missing `violations` array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let rule = item
            .get("rule")
            .and_then(Json::as_str)
            .ok_or_else(|| "baseline entry missing `rule`".to_string())?
            .to_string();
        let subject = item
            .get("subject")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let target = item
            .get("target")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let evidence = item
            .get("evidence")
            .and_then(Json::as_str)
            .ok_or_else(|| "baseline entry missing `evidence`".to_string())?
            .to_string();
        out.push(BaselineEntry { rule, subject, target, evidence });
    }
    out.sort();
    out.dedup();
    Ok(out)
}

pub fn serialize_baseline_json(entries: &[BaselineEntry]) -> String {
    let mut sorted: Vec<BaselineEntry> = entries.to_vec();
    sorted.sort();
    sorted.dedup();
    let items: Vec<String> = sorted
        .iter()
        .map(|e| {
            format!(
                "    {{ \"rule\": {}, \"subject\": {}, \"target\": {}, \"evidence\": {} }}",
                escape_json(&e.rule),
                escape_json(&e.subject),
                escape_json(&e.target),
                escape_json(&e.evidence)
            )
        })
        .collect();
    if items.is_empty() {
        "{\n  \"version\": 1,\n  \"violations\": []\n}\n".to_string()
    } else {
        format!(
            "{{\n  \"version\": 1,\n  \"violations\": [\n{}\n  ]\n}}\n",
            items.join(",\n")
        )
    }
}

/// Apply sidecar shrinking-baseline reconciliation onto a `CheckReport`.
///
/// - If `report` has ANY `Incomplete` diagnostics, baseline reconciliation is skipped and
///   `CheckOutcome::Incomplete` is preserved (missing evidence can NEVER repay debt).
/// - If `base_baseline` (`B0`) is supplied, verifies `B1 ⊆ B0`.
/// - Enforces `V1 = B1` over eligible violations; ineligible violations always remain `Fail`.
pub fn apply_baseline(
    report: CheckReport,
    proposed_b1: &[BaselineEntry],
    base_b0: Option<&[BaselineEntry]>,
) -> CheckReport {
    let has_incomplete = report
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Incomplete);
    if has_incomplete {
        // Completeness MUST be checked first — never allow missing evidence to mask or repay debt.
        return CheckReport {
            outcome: CheckOutcome::Incomplete,
            diagnostics: report.diagnostics,
        };
    }

    let mut out_diags: Vec<Diagnostic> = Vec::new();
    let b1_set: BTreeSet<BaselineEntry> = proposed_b1.iter().cloned().collect();

    // 1. Reject ineligible rules in B1 (security / completeness rules cannot be baselined)
    for b in &b1_set {
        if !is_baseline_eligible(&b.rule) {
            out_diags.push(Diagnostic::err_id(
                "RAIL-BASELINE-INELIGIBLE",
                1,
                &b.subject,
                Some(b.target.clone()),
                &b.evidence,
                format!(
                    "baseline entry for '{}' ({}) is NOT eligible for debt suppression",
                    b.rule, b.evidence
                ),
            ));
        }
    }

    // 2. Enforce B1 ⊆ B0 when base baseline is provided (cannot add or trade debt)
    if let Some(b0) = base_b0 {
        let b0_set: BTreeSet<BaselineEntry> = b0.iter().cloned().collect();
        for b in &b1_set {
            if !b0_set.contains(b) {
                out_diags.push(Diagnostic::err_id(
                    "RAIL-BASELINE-WIDENED",
                    1,
                    &b.subject,
                    Some(b.target.clone()),
                    &b.evidence,
                    format!(
                        "baseline widened: entry [{} {}] is not present in protected base baseline (B1 must be a subset of B0)",
                        b.rule, b.evidence
                    ),
                ));
            }
        }
    }

    // 3. Reconcile actual violations V1 against B1
    let mut matched_b1: BTreeSet<BaselineEntry> = BTreeSet::new();
    for d in report.diagnostics {
        if is_baseline_eligible(d.code) {
            let key = BaselineEntry::from_diag(&d);
            if b1_set.contains(&key) {
                matched_b1.insert(key);
                continue; // Known historical debt recorded in B1
            }
        }
        // Either ineligible OR new unbaselined violation -> FAIL
        out_diags.push(d);
    }

    // 4. Enforce stale-entry pruning: any b ∈ B1 \ V1 MUST fail so the list only shrinks
    for b in &b1_set {
        if is_baseline_eligible(&b.rule) && !matched_b1.contains(b) {
            out_diags.push(Diagnostic::err_id(
                "RAIL-BASELINE-STALE",
                1,
                &b.subject,
                Some(b.target.clone()),
                &b.evidence,
                format!(
                    "stale baseline entry [{} {}]: violation is already fixed — run `rail baseline prune` to shrink debt",
                    b.rule, b.evidence
                ),
            ));
        }
    }

    let outcome = if out_diags.is_empty() {
        CheckOutcome::Pass
    } else {
        CheckOutcome::Fail
    };

    CheckReport { outcome, diagnostics: out_diags }
}

/// Produce a strictly pruned baseline containing ONLY entries from `current_b1` that are
/// still present in `report`'s actual eligible violations (`B1 ∩ V1`).
/// Refuses to prune if `report` is `Incomplete`.
pub fn prune_baseline(
    report: &CheckReport,
    current_b1: &[BaselineEntry],
) -> Result<Vec<BaselineEntry>, String> {
    if report
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Incomplete)
    {
        return Err(
            "refusing to prune baseline while verification is INCOMPLETE (missing required evidence)"
                .into(),
        );
    }
    let v1_set: BTreeSet<BaselineEntry> = report
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error && is_baseline_eligible(d.code))
        .map(BaselineEntry::from_diag)
        .collect();

    let pruned: Vec<BaselineEntry> = current_b1
        .iter()
        .filter(|b| is_baseline_eligible(&b.rule) && v1_set.contains(*b))
        .cloned()
        .collect();
    Ok(pruned)
}
