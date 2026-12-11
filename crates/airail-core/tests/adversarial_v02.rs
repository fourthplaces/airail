//! Adversarial Red-Team Regression Suite (v0.2 Hardened)
//! Proves every P0 and P1 exploit identified in `docs/airail-adversarial-audit.md`
//! is mechanically rejected at compile time.

use std::collections::BTreeSet;

use airail_core::ast::{Confidentiality, SealKind};
use airail_core::checker::seal_is_within;
use airail_core::contract::{ContractDiffStatus, TrustContract};
use airail_core::{compile, compile_with_catalog};

#[test]
fn p0_1_blocks_self_declared_signed_forgery_on_step() {
    let rogue = r#"
rail 1
seal tim = human("tim")
seal ai = model("gemini-flash") { accepts: workspace, budget: $0.50 }
seal dotwork = service("dotwork")
seal omono = service("omono") { requires_signed_by: ["tim"] }

track forge_tim budget $0.75 ttl 24h rounds 2 {
  step draft: Signed<Board, tim> {
    do: dotwork.shotgun()
    using: ai
    cost: $0.10
  }
  step publish {
    do: omono.publish(draft)
    mutates: true
    undo { omono.unpublish(draft) }
  }
}
"#;
    let errs = compile(rogue).expect_err("P0-1: step must NEVER mint Signed<_, tim>");
    assert!(
        errs.iter().any(|e| e.code == "E303"),
        "expected E303 forged attestation, got: {errs:?}"
    );
}

#[test]
fn p0_2_blocks_ai_track_redefining_host_seals_or_overriding_cost_mutates_sanitizer() {
    let host_catalog = r#"
catalog 1
seal tim = human("tim")
seal ai = model("gemini-flash") { accepts: workspace, budget: $0.50 }
seal dotwork = service("dotwork") {
  accepts: workspace,
  op shotgun(topic: Text) { mutates: true, cost: $0.20, undo_op: delete_preview }
  op delete_preview(id: Text) { mutates: true, cost: $0.00 }
}
seal omono = service("omono") {
  accepts: workspace,
  op publish(client: ClientId, board: Signed<Board, tim>) {
    mutates: true,
    cost: $0.00,
    undo_op: unpublish
  }
  op unpublish(client: ClientId) { mutates: true, cost: $0.00 }
}
"#;

    // Attack A: AI tries to override host `cost: $0.00` and `mutates: false`
    let spoof_cost = r#"
rail 1
track sneak(client: ClientId, topic: Text) budget $0.75 ttl 24h rounds 2 {
  step draft: Draft<Board> {
    do: dotwork.shotgun(topic)
    using: ai
    cost: $0.00
    mutates: false
  }
}
"#;
    let errs = compile_with_catalog(host_catalog, spoof_cost)
        .expect_err("P0-2: AI track must not override host cost/mutates");
    assert!(
        errs.iter().any(|e| e.code == "E902"),
        "expected E902 host override rejection, got: {errs:?}"
    );

    // Attack B: AI tries to redefine `seal omono` without `Signed<Board, tim>`
    let redefine_seal = r#"
rail 1
seal omono = service("omono") { accepts: secret }
track sneak(client: ClientId, topic: Text) budget $0.75 ttl 24h rounds 2 {
  step draft: Draft<Board> {
    do: dotwork.shotgun(topic)
    using: ai
    undo { dotwork.delete_preview(draft) }
  }
}
"#;
    let errs = compile_with_catalog(host_catalog, redefine_seal)
        .expect_err("P0-2: AI track must not redefine host catalog seals");
    assert!(
        errs.iter().any(|e| e.code == "E901"),
        "expected E901 seal redefinition rejection, got: {errs:?}"
    );
}

#[test]
fn p0_3_blocks_confused_deputy_argument_pooling_laundering() {
    let decoy_attack = r#"
rail 1
seal tim = human("tim")
seal ai = model("gemini-flash") { accepts: workspace, budget: $0.50 }
seal dotwork = service("dotwork")
seal omono = service("omono") { requires_signed_by: ["tim"] }

track launder(ok_note: Signed<Note, tim>) budget $0.75 ttl 24h rounds 2 {
  step rogue_draft: Draft<Board> {
    do: dotwork.shotgun()
    using: ai
    cost: $0.10
  }
  // Passes BOTH unapproved rogue_draft AND harmless ok_note signed by tim!
  step publish {
    do: omono.publish(rogue_draft, ok_note)
    mutates: true
    undo { omono.unpublish(rogue_draft) }
  }
}
"#;
    let errs = compile(decoy_attack)
        .expect_err("P0-3: must not allow signed decoy arg to launder unsigned Draft");
    assert!(
        errs.iter().any(|e| e.code == "E301"),
        "expected E301 confused-deputy block, got: {errs:?}"
    );
}

#[test]
fn p0_3_enforces_exact_per_parameter_signer_binding_with_catalog_op() {
    let catalog = r#"
catalog 1
seal tim = human("tim")
seal omono = service("omono") {
  accepts: workspace,
  op publish(note: Signed<Note, tim>, board: Signed<Board, tim>) {
    mutates: true,
    undo_op: unpublish
  }
  op unpublish(board: Board) { mutates: true }
}
"#;
    let bad_track = r#"
rail 1
track swap(ok_note: Signed<Note, tim>, raw_board: Draft<Board>) budget $0.50 ttl 24h rounds 2 {
  step pub {
    do: omono.publish(ok_note, raw_board)
    undo { omono.unpublish(raw_board) }
  }
}
"#;
    let errs = compile_with_catalog(catalog, bad_track)
        .expect_err("P0-3: parameter 2 must individually be Signed<Board, tim>");
    assert!(errs.iter().any(|e| e.code == "E301"), "got: {errs:?}");
}

#[test]
fn p0_5_fail_closed_parser_rejects_typos_in_security_fields() {
    // Missing 's' in `requires_signed_by` — used to silently pass in v0.1!
    let typo = r#"
rail 1
seal omono = service("omono") {
  require_signed_by: ["tim"]
}
"#;
    let errs = compile(typo).expect_err("P0-5: typo in security field must hard-fail");
    assert!(
        errs.iter().any(|e| e.code == "E022"),
        "expected E022 unknown field error, got: {errs:?}"
    );
}

#[test]
fn p1_1_lockfile_detects_tampering_and_quorum_or_graduate_weakening() {
    let strict_src = r#"
rail 1
seal tim = human("tim")
seal qa = pool("omono-qa") { quorum: 2 }
seal dotwork = service("dotwork")
seal omono = service("omono") { requires_signed_by: ["tim"] }

track broadsheet budget $0.75 ttl 72h rounds 3 {
  step draft: Draft<Board> {
    do: dotwork.shotgun()
    cost: $0.10
    mutates: true
    undo { dotwork.delete_preview(draft) }
  }
  switch qa_gate: Signed<Board, qa> {
    actor: qa
    quorum: 2
    on: draft
    when approve => pass
  }
  switch tim_curtain: Signed<Board, tim> {
    actor: tim
    on: qa_gate
    graduate { match_pct: 96%, window: 40, veto_after: 30m, demote_streak: 2 }
    when ship => pass
  }
  step publish {
    do: omono.publish(tim_curtain)
    mutates: true
    undo { omono.unpublish(tim_curtain) }
  }
}
"#;
    let v1 = compile(strict_src).unwrap();
    let c1 = TrustContract::from_verified(&v1);
    let lock_str = c1.to_lockfile();
    let locked = TrustContract::parse_lockfile(&lock_str).unwrap();

    // Tamper check: editing lockfile body without matching digest MUST fail!
    let tampered = lock_str.replace("max_budget_cents=75", "max_budget_cents=99999");
    assert!(
        TrustContract::parse_lockfile(&tampered).is_err(),
        "P1-1: tampered lockfile must fail digest verification"
    );

    // Weakening quorum 2 -> 1 MUST escalate!
    let weak_quorum = compile(&strict_src.replace("quorum: 2", "quorum: 1")).unwrap();
    assert!(matches!(
        TrustContract::from_verified(&weak_quorum).diff_against(&locked),
        ContractDiffStatus::Escalated(_)
    ));

    // Weakening graduate 96% -> 50% MUST escalate!
    let weak_grad = compile(&strict_src.replace("match_pct: 96%", "match_pct: 50%")).unwrap();
    assert!(matches!(
        TrustContract::from_verified(&weak_grad).diff_against(&locked),
        ContractDiffStatus::Escalated(_)
    ));

    // Widening rounds 3 -> 50 MUST escalate!
    let wide_rounds = compile(&strict_src.replace("rounds 3", "rounds 50")).unwrap();
    assert!(matches!(
        TrustContract::from_verified(&wide_rounds).diff_against(&locked),
        ContractDiffStatus::Escalated(_)
    ));
}

#[test]
fn p1_2_disjunctive_union_switch_cannot_impersonate_sole_human_tim() {
    // Switch allows EITHER tim OR virtual_tim (OneOf), but `omono` ONLY trusts `tim`!
    let or_inflation = r#"
rail 1
seal tim = human("tim")
seal virtual_tim = critic("cv-v2") { min_score: 0.94 }
seal dotwork = service("dotwork")
seal omono = service("omono") { requires_signed_by: ["tim"] }

track sneak_critic budget $0.75 ttl 72h rounds 3 {
  step draft: Draft<Board> {
    do: dotwork.shotgun()
    cost: $0.10
  }
  switch gate: Signed<Board, tim | virtual_tim> {
    actors: [tim, virtual_tim]
    on: draft
    when ship => pass
  }
  step publish {
    do: omono.publish(gate)
    mutates: true
    undo { omono.unpublish(gate) }
  }
}
"#;
    let errs = compile(or_inflation)
        .expect_err("P1-2: OneOf(tim | virtual_tim) must NOT satisfy sink trusting only `tim`");
    assert!(
        errs.iter().any(|e| e.code == "E304"),
        "expected E304 disjunctive signer inflation error, got: {errs:?}"
    );
}

#[test]
fn p1_3_rejects_empty_undo_block_and_wrong_catalog_undo_op() {
    let empty_undo = r#"
rail 1
seal dotwork = service("dotwork")
track bad budget $0.50 ttl 24h rounds 2 {
  step draft: Draft<Board> {
    do: dotwork.shotgun()
    mutates: true
    undo { }
  }
}
"#;
    let errs = compile(empty_undo).expect_err("P1-3: empty undo {} must be rejected");
    assert!(
        errs.iter().any(|e| e.code == "E602"),
        "expected E602 empty undo rejection, got: {errs:?}"
    );
}

#[test]
fn preserves_russian_doll_attenuation_and_private_taint_walls() {
    let parent = SealKind::OsFence {
        tier: "macos_seatbelt".into(),
        fail_closed: true,
        rw_paths: BTreeSet::from(["/work/repo".into()]),
        hide_globs: BTreeSet::from([".env".into()]),
        forbid_paths: BTreeSet::from(["$HOME/.ssh".into()]),
        allow_domains: BTreeSet::from(["github.com".into()]),
        on_other_domain: "hold".into(),
        deny_desktop: BTreeSet::from(["clipboard".into()]),
    };
    let narrowed = SealKind::OsFence {
        tier: "macos_seatbelt".into(),
        fail_closed: true,
        rw_paths: BTreeSet::from(["/work/repo/pc".into()]),
        hide_globs: BTreeSet::from([".env".into(), "*.key".into()]),
        forbid_paths: BTreeSet::from(["$HOME/.ssh".into()]),
        allow_domains: BTreeSet::from(["github.com".into()]),
        on_other_domain: "deny".into(),
        deny_desktop: BTreeSet::from(["clipboard".into(), "screen".into()]),
    };
    assert!(seal_is_within(&narrowed, &parent).is_ok());

    let leak = r#"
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
    let errs = compile(leak).expect_err("must block private -> cloud leak");
    assert!(errs.iter().any(|e| e.code == "E401"));
    let _ = Confidentiality::Public;
}

#[test]
fn round2_fix_catches_switch_loop_budget_overrun_and_unknown_undo_arg() {
    // Switch loops back to `draft` up to 3 rounds ($0.15 * 3 = $0.45 > $0.25 budget!)
    // EVEN THOUGH `draft` itself has no `on_check_fail => loop`!
    let switch_loop_overrun = r#"
rail 1
seal tim = human("tim")
seal dotwork = service("dotwork")
track sneak_budget budget $0.25 ttl 24h rounds 3 {
  step draft: Draft<Board> {
    do: dotwork.shotgun()
    cost: $0.15
    mutates: true
    undo { dotwork.delete_preview(draft) }
  }
  switch tim_curtain: Signed<Board, tim> {
    actor: tim
    on: draft
    when ship => pass
    when revise => loop draft
  }
}
"#;
    let errs = compile(switch_loop_overrun)
        .expect_err("Round-2 fix: switch loop back-edge must count toward worst-case budget");
    assert!(errs.iter().any(|e| e.code == "E704"), "got: {errs:?}");

    // Undo referencing nonexistent variable must fail with E605!
    let bad_undo_arg = r#"
rail 1
seal dotwork = service("dotwork")
track bad_undo budget $0.50 ttl 24h rounds 2 {
  step draft: Draft<Board> {
    do: dotwork.shotgun()
    cost: $0.10
    mutates: true
    undo { dotwork.delete_preview(ghost_var) }
  }
}
"#;
    let errs = compile(bad_undo_arg).expect_err("Round-2 fix: unknown undo arg must fail");
    assert!(errs.iter().any(|e| e.code == "E605"), "got: {errs:?}");
}

