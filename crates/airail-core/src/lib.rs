//! `airail-core`: Pure, zero-I/O Air Rail compiler, proof-carrying typechecker,
//! and Trust Contract ratchet.

pub mod ast;
pub mod checker;
pub mod contract;
pub mod parser;
pub mod sha256;

use ast::Diagnostic;
use checker::VerifiedProgram;

pub fn compile(source: &str) -> Result<VerifiedProgram, Vec<Diagnostic>> {
    let program = parser::parse(source).map_err(|e| vec![e])?;
    checker::check(program)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Confidentiality, SealKind};
    use crate::checker::seal_is_within;
    use crate::contract::{ContractDiffStatus, TrustContract};
    use std::collections::BTreeSet;

    #[test]
    fn rejects_bypassing_tim_curtain() {
        let src = r#"
rail 1
seal tim = human("tim") { channels: ["dashboard", "sms"] }
seal ai = model("gemini-flash") { accepts: workspace, budget: $0.50 }
seal dotwork = service("dotwork-shotgun")
seal omono = service("omono-nebari") { requires_signed_by: ["tim"] }

track bypass budget $1.00 ttl 24h rounds 2 {
  step draft: Draft<Board> {
    do: dotwork.shotgun()
    using: ai
    cost: $0.10
  }
  step publish {
    do: omono.publish(draft)
    mutates: true
    undo { omono.unpublish() }
  }
}
"#;
        let errs = compile(src).expect_err("must reject un-attested publish");
        assert!(
            errs.iter().any(|e| e.code == "E301"),
            "expected E301 gate bypass error, got: {errs:?}"
        );
    }

    #[test]
    fn rejects_private_leak_to_cloud_model() {
        let src = r#"
rail 1
seal cloud = model("gemini-flash") { accepts: workspace, budget: $0.50 }
seal local_docs = service("local-fs")

track leak(taxes: Tainted<Pdf, private, trusted>) budget $1.00 ttl 24h rounds 2 {
  step summarize: Draft<Summary> {
    do: local_docs.summarize(taxes)
    using: cloud
    cost: $0.05
  }
}
"#;
        let errs = compile(src).expect_err("must reject private -> cloud leak");
        assert!(
            errs.iter().any(|e| e.code == "E401"),
            "expected E401 confidentiality leak, got: {errs:?}"
        );
    }

    #[test]
    fn rejects_missing_on_stale_across_durable_switch() {
        let src = r#"
rail 1
seal tim = human("tim")
seal omono = service("omono")

track stale_bug budget $1.00 ttl 72h rounds 2 {
  step gather: Fresh<Rollup> {
    do: omono.fetch()
  }
  switch tim_curtain: Signed<Rollup, tim> {
    actor: tim
    on: gather
    when ship => pass
  }
}
"#;
        let errs = compile(src).expect_err("must reject missing on_stale");
        assert!(
            errs.iter().any(|e| e.code == "E501"),
            "expected E501 freshness staleness error, got: {errs:?}"
        );
    }

    #[test]
    fn russian_doll_seal_attenuation_enforces_partial_order() {
        let parent = SealKind::OsFence {
            tier: "macos_seatbelt".into(),
            fail_closed: true,
            rw_paths: BTreeSet::from(["/work/repo".into()]),
            hide_globs: BTreeSet::from([".env".into()]),
            forbid_paths: BTreeSet::from(["$HOME/.ssh".into()]),
            allow_domains: BTreeSet::from(["github.com".into(), "crates.io".into()]),
            on_other_domain: "hold".into(),
            deny_desktop: BTreeSet::from(["clipboard".into()]),
        };
        let valid_child = SealKind::OsFence {
            tier: "macos_seatbelt".into(),
            fail_closed: true,
            rw_paths: BTreeSet::from(["/work/repo/pc".into()]),
            hide_globs: BTreeSet::from([".env".into(), "*.key".into()]),
            forbid_paths: BTreeSet::from(["$HOME/.ssh".into()]),
            allow_domains: BTreeSet::from(["github.com".into()]),
            on_other_domain: "deny".into(),
            deny_desktop: BTreeSet::from(["clipboard".into(), "screen".into()]),
        };
        assert!(seal_is_within(&valid_child, &parent).is_ok());

        let escaped_child = SealKind::OsFence {
            tier: "macos_seatbelt".into(),
            fail_closed: true,
            rw_paths: BTreeSet::from(["/work/other".into()]),
            hide_globs: BTreeSet::new(),
            forbid_paths: BTreeSet::from(["$HOME/.ssh".into()]),
            allow_domains: BTreeSet::from(["evil.com".into()]),
            on_other_domain: "deny".into(),
            deny_desktop: BTreeSet::from(["clipboard".into()]),
        };
        let errs = seal_is_within(&escaped_child, &parent).unwrap_err();
        assert!(errs.len() >= 3, "expected multiple attenuation violations: {errs:?}");
    }

    #[test]
    fn contract_lockfile_detects_escalation_vs_tightening() {
        let base_src = r#"
rail 1
seal tim = human("tim")
seal ai = model("gemini-flash") { accepts: workspace, budget: $0.50 }
seal dotwork = service("dotwork")
seal omono = service("omono") { requires_signed_by: ["tim"] }

track broadsheet budget $1.00 ttl 72h rounds 3 {
  step draft: Draft<Board> {
    do: dotwork.shotgun()
    using: ai
    cost: $0.10
  }
  switch tim_curtain: Signed<Board, tim> {
    actor: tim
    on: draft
    when ship => pass
  }
  step publish {
    do: omono.publish(tim_curtain)
    mutates: true
    undo { omono.unpublish() }
  }
}
"#;
        let v1 = compile(base_src).unwrap();
        let c1 = TrustContract::from_verified(&v1);
        let locked = TrustContract::parse_lockfile(&c1.to_lockfile()).unwrap();
        assert_eq!(c1.diff_against(&locked), ContractDiffStatus::Identical);

        // Tightening budget -> zero-nag deploy!
        let tighter = compile(&base_src.replace("$1.00", "$0.60")).unwrap();
        let c_tight = TrustContract::from_verified(&tighter);
        assert!(matches!(
            c_tight.diff_against(&locked),
            ContractDiffStatus::Tightened(_)
        ));

        // Escalating budget -> requires FaceID/Passkey re-sign!
        let wider = compile(&base_src.replace("$1.00", "$5.00")).unwrap();
        let c_wide = TrustContract::from_verified(&wider);
        assert!(matches!(
            c_wide.diff_against(&locked),
            ContractDiffStatus::Escalated(_)
        ));
        let _ = Confidentiality::Public;
    }
}
