use airail_codegen::{emit_all, emit_seatbelt};
use airail_core::compile;

#[test]
fn p0_4_seatbelt_expands_home_via_param_and_blocks_sexpr_injection() {
    let src = r#"
rail 1
seal fence = os_fence {
  tier: macos_seatbelt,
  fail_closed: true,
  rw: ["/work/repo"],
  hide: [".env", "*.key", "evil\") (allow default) ("],
  forbid: ["$HOME/.ssh", "$HOME/Documents"],
  deny_desktop: ["clipboard", "screen", "apps"]
}
"#;
    let vp = compile(src).unwrap();
    let sb = emit_seatbelt(&vp).expect("seatbelt should emit");
    let rules_only: String = sb
        .lines()
        .filter(|l| !l.trim_start().starts_with(";;"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        rules_only.contains("(subpath (string-append (param \"HOME\") \"/.ssh\"))"),
        "Seatbelt must use (param \"HOME\") instead of literal $HOME:\n{rules_only}"
    );
    assert!(
        !rules_only.contains("\"$HOME"),
        "Literal $HOME must never appear in Seatbelt rules:\n{rules_only}"
    );
    assert!(
        !rules_only.contains("(allow default)"),
        "S-expression injection must be neutralized:\n{rules_only}"
    );
}

#[test]
fn p2_1_rust_codegen_emits_phantom_typed_signed_parameter() {
    let src = r#"
rail 1
seal tim = human("tim")
seal dotwork = service("dotwork")
seal omono = service("omono") { requires_signed_by: ["tim"] }
track broadsheet(client: ClientId) budget $0.50 ttl 72h rounds 2 {
  step draft: Draft<Board> { do: dotwork.shotgun() }
  switch tim_curtain: Signed<Board, tim> {
    actor: tim
    on: draft
    when ship => pass
  }
  step publish {
    do: omono.publish(client, tim_curtain)
    mutates: true
    undo { omono.unpublish(client) }
  }
}
"#;
    let vp = compile(src).unwrap();
    let bundle = emit_all(&vp);
    assert!(
        bundle
            .rust_rs
            .contains("fn step_publish(&self, client: &String, tim_curtain: &Signed<String, ActorTim>)"),
        "Expected phantom-typed Signed<String, ActorTim> in Rust trait:\n{}",
        bundle.rust_rs
    );
}
