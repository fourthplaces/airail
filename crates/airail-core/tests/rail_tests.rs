use airail_core::{baseline, checker, diff, emit, json, parser, view, workspace};

#[test]
fn astra_falsification_1_closed_mode_missing_manifests_is_incomplete_not_pass() {
    let src = include_str!("../../../examples/receipt_tracker.rail");
    let rail = parser::parse_rail(src).expect("receipt_tracker.rail should parse");

    // Supplying NO ui/machine/host manifests MUST return INCOMPLETE (never PASS!)
    let report = checker::check_rail(&rail, &checker::CheckContext::default());
    assert_eq!(report.outcome, checker::CheckOutcome::Incomplete, "{:?}", report.diagnostics);
    let codes: Vec<&str> = report.diagnostics.iter().map(|d| d.code).collect();
    assert!(codes.contains(&"RAIL-INCOMPLETE-UI"), "codes: {codes:?}");
    assert!(codes.contains(&"RAIL-INCOMPLETE-MACHINE"), "codes: {codes:?}");
    assert!(codes.contains(&"RAIL-INCOMPLETE-HOST-SCHEMA"), "codes: {codes:?}");
}

#[test]
fn astra_falsification_2_spend_period_change_blocks_diff_and_changes_trust_toml() {
    let day_src = r#"
rail app (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    llm parse (max: $0.25/day, tools: none)
  }
}
"#;
    let hour_src = r#"
rail app (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    llm parse (max: $0.25/hour, tools: none)
  }
}
"#;
    let base = parser::parse_rail(day_src).unwrap();
    let head = parser::parse_rail(hour_src).unwrap();

    // 1. Semantic diff MUST catch $0.25/day -> $0.25/hour (24x spend rate increase)
    let findings = diff::semantic_diff(&base, &head);
    assert!(
        findings.iter().any(|f| f.category == "budget"),
        "expected budget widening finding, got: {findings:?}"
    );

    // 2. Emitted trust.toml MUST reflect the 24x difference (250_000 vs 6_000_000)
    let trust_day = emit::emit_airlock_trust_toml(&base, day_src).unwrap();
    let trust_hour = emit::emit_airlock_trust_toml(&head, hour_src).unwrap();
    assert!(trust_day.contains("max_budget_micro_usd = 250000"), "{trust_day}");
    assert!(trust_hour.contains("max_budget_micro_usd = 6000000"), "{trust_hour}");
    assert_ne!(trust_day, trust_hour);

    // 3. Unknown period MUST refuse silent drop
    let bad_period = r#"
rail app (version: v1, host: "mothership/v1", mode: closed) {
  cap { llm parse (max: $0.25/fortnight, tools: none) }
}
"#;
    let bad_rail = parser::parse_rail(bad_period).unwrap();
    let err = emit::emit_airlock_trust_toml(&bad_rail, bad_period).unwrap_err();
    assert!(
        err.iter().any(|d| d.code == "RAIL-POLICY-UNSUPPORTED-PERIOD"),
        "expected unsupported period error, got: {err:?}"
    );
}

#[test]
fn astra_falsification_3_unexecuted_expect_and_runtime_temporal_ops_are_rejected_at_parse() {
    let with_expect = r#"
rail app (version: v1, mode: closed) {
  expect "fake test" { send go assert ok == true }
}
"#;
    let err = parser::parse_rail(with_expect).unwrap_err();
    assert!(err.contains("expect"), "unexpected error: {err}");

    let with_temporal = r#"
rail app (version: v1, mode: closed) {
  always "runtime trace" { saveReceipt => since(confirming, idle) }
}
"#;
    let err2 = parser::parse_rail(with_temporal).unwrap_err();
    assert!(err2.contains("temporal"), "unexpected error: {err2}");

    let with_forall = r#"
rail app (version: v1, mode: closed) {
  always "runtime quant" { forall x in rows: x.ok == true }
}
"#;
    let err3 = parser::parse_rail(with_forall).unwrap_err();
    assert!(err3.contains("forall"), "unexpected error: {err3}");
}

#[test]
fn policy_compilation_blocks_lethal_trifecta_and_wildcard_domains() {
    let trifecta = r#"
rail risky (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    http fetch (allow: ["api.example.com"])
    taint untrusted: [fetch.body]
    classify secret: [vault.key]
  }
}
"#;
    let rail = parser::parse_rail(trifecta).unwrap();
    let err = emit::emit_airlock_trust_toml(&rail, trifecta).unwrap_err();
    assert!(
        err.iter().any(|d| d.code == "RAIL-POLICY-LETHAL-TRIFECTA"),
        "expected lethal trifecta error, got: {err:?}"
    );

    let wildcard = r#"
rail wild (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    http fetch (allow: ["*.example.com"])
  }
}
"#;
    let w_rail = parser::parse_rail(wildcard).unwrap();
    let w_err = emit::emit_airlock_trust_toml(&w_rail, wildcard).unwrap_err();
    assert!(
        w_err.iter().any(|d| d.code == "RAIL-POLICY-WILDCARD-DOMAIN"),
        "expected wildcard domain error, got: {w_err:?}"
    );
}

#[test]
fn catches_upward_layer_dev_leak_secret_ui_dead_control_and_cycle() {
    let bad = r#"
rail bad_app (version: v1, host: "mothership/v1", mode: closed) {
  layers [base, service]
  cap {
    store sqlite (table: notes)
    classify secret: [auth.token]
  }
  organ a (layer: base, allow: [b, tool_dev])
  organ b (layer: service, allow: [a])
  dev organ tool_dev (allow: [])
  mount App to ctx.flow {
    phase <- ui.phase
    leak  <- ui.token
    on saved -> saveClicked
  }
  routes (mode: durable) {
    on a.ev -> b (dedupe: id)
    on b.ev -> a (dedupe: id)
  }
  always "vacuous" { true }
}
"#;
    let rail = parser::parse_rail(bad).expect("bad_app should parse");
    let ui = json::parse_json(r#"{
      "schema": "ui.manifest.v1",
      "components": {
        "App": {
          "ports": {
            "phase": { "kind": "variant", "states": ["idle"] },
            "leak": { "kind": "slot" },
            "saved": { "kind": "signal", "event": "press", "params": {}, "required": true },
            "unusedDeleted": { "kind": "signal", "event": "press", "params": {}, "required": true }
          }
        }
      }
    }"#).unwrap();
    let mach = json::parse_json(r#"{
      "schema": "machine.manifest.v1",
      "context": "ctx",
      "in_facts": [{ "name": "saveClicked", "fields": {} }],
      "machines": { "flow": { "states": ["idle", "saving"], "legal_inputs_by_state": {} } },
      "views": { "ui": { "pub": true, "type": "View", "fields": { "phase": "string", "token": "string" } } }
    }"#).unwrap();
    let host = json::parse_json(include_str!("../../../examples/hosts/mothership.schema.json")).unwrap();
    let ws = json::parse_json(r#"{
      "schema": "workspace.evidence.v1",
      "ecosystem": "cargo",
      "packages": [
        { "name": "a", "path": "a", "prod_deps": ["b", "tool_dev"], "dev_deps": [], "external_deps": [] },
        { "name": "b", "path": "b", "prod_deps": ["a"], "dev_deps": [], "external_deps": [] },
        { "name": "tool_dev", "path": "tool_dev", "prod_deps": [], "dev_deps": [], "external_deps": [] }
      ]
    }"#).unwrap();
    let ctx = checker::CheckContext {
        ui_manifests: vec![ui],
        machine_manifests: vec![mach],
        host_schema: Some(host),
        workspace_evidence: Some(ws),
        ..Default::default()
    };
    let report = checker::check_rail(&rail, &ctx);
    assert_eq!(report.outcome, checker::CheckOutcome::Fail);
    let codes: Vec<&str> = report.diagnostics.iter().map(|d| d.code).collect();
    assert!(codes.contains(&"RAIL-LAYER-UPWARD"), "codes: {codes:?}");
    assert!(codes.contains(&"RAIL-DEV-LEAK"), "codes: {codes:?}");
    assert!(codes.contains(&"RAIL-ORG-CYCLE"), "codes: {codes:?}");
    assert!(codes.contains(&"RAIL-STORE-SCOPE"), "codes: {codes:?}");
    assert!(codes.contains(&"RAIL-SECRET-UI"), "codes: {codes:?}");
    assert!(codes.contains(&"RAIL-MOUNT-EXHAUSTIVE"), "codes: {codes:?}");
    assert!(codes.contains(&"RAIL-DEAD-CONTROL"), "codes: {codes:?}");
    assert!(codes.contains(&"RAIL-CASCADE-CYCLE"), "codes: {codes:?}");
    assert!(codes.contains(&"RAIL-VACUOUS-LAW"), "codes: {codes:?}");
}

#[test]
fn semantic_diff_ratchet_catches_all_authority_widenings() {
    let base_src = r#"
rail app (version: v1, host: "mothership/v1", mode: closed) {
  layers [base, service]
  cap {
    llm parse (max: $0.25/day, tools: none)
    http hook (allow: ["safe.example.com"], irreversible: true)
    store sqlite (table: receipts, scope: owner(user_id))
    limits (max_step_ms: 50)
    taint untrusted: [parse.rawText]
  }
  organ a (layer: base, allow: [], consistency: strong)
  organ b (layer: service, allow: [a])
  routes (mode: durable) {
    on a.done -> b (dedupe: id) taint block
  }
  always "never overspend" { spent <= cap }
}
"#;
    let head_src = r#"
rail app (version: v1, host: "mothership/v1", mode: advisory) {
  layers [base, service]
  cap {
    llm parse (max: $0.25/hour, tools: all)
    http hook (allow: ["safe.example.com", "evil.example.com"], irreversible: false)
    store sqlite (table: receipts, scope: public_read)
    limits (max_step_ms: 500)
  }
  organ a (layer: base, allow: [b], reaches: [network], consistency: eventual(5s))
  organ b (layer: service, allow: [a])
  routes (mode: durable) {
    on a.done -> b taint propagate
  }
}
"#;
    let base = parser::parse_rail(base_src).unwrap();
    let head = parser::parse_rail(head_src).unwrap();
    let findings = diff::semantic_diff(&base, &head);
    let cats: Vec<&str> = findings.iter().map(|f| f.category).collect();
    for expected in [
        "mode",
        "budget",
        "tools",
        "egress",
        "irreversible",
        "scope",
        "limits",
        "taint",
        "allow",
        "reaches",
        "consistency",
        "route_taint",
        "route_idempotency",
        "always",
    ] {
        assert!(cats.contains(&expected), "missing '{expected}' in {findings:?}");
    }
}

#[test]
fn sidecar_baseline_enforces_shrinking_ratchet_and_rejects_security_or_incomplete() {
    let rail_src = r#"
rail debt_app (version: v1, mode: ratchet) {
  layers [base, service]
  organ a (layer: base, allow: [])
  organ b (layer: service, allow: [a])
}
"#;
    let rail = parser::parse_rail(rail_src).unwrap();

    // Workspace with 1 forbidden edge: a -> b
    let ws_bad = json::parse_json(r#"{
      "schema": "workspace.evidence.v1",
      "ecosystem": "cargo",
      "packages": [
        { "name": "a", "path": "a", "prod_deps": ["b"], "dev_deps": [], "external_deps": [] },
        { "name": "b", "path": "b", "prod_deps": ["a"], "dev_deps": [], "external_deps": [] }
      ]
    }"#).unwrap();

    let ctx_bad = checker::CheckContext {
        workspace_evidence: Some(ws_bad),
        ..Default::default()
    };
    let raw_report = checker::check_rail(&rail, &ctx_bad);
    assert_eq!(raw_report.outcome, checker::CheckOutcome::Fail);

    let b0: Vec<baseline::BaselineEntry> = raw_report
        .diagnostics
        .iter()
        .map(baseline::BaselineEntry::from_diag)
        .collect();
    assert_eq!(b0.len(), 1);

    // 1. Existing listed violation passes when B1 == B0 == V1
    let ok_report = baseline::apply_baseline(raw_report.clone(), &b0, Some(&b0));
    assert_eq!(ok_report.outcome, checker::CheckOutcome::Pass, "{:?}", ok_report.diagnostics);

    // 2. Fixed violation still listed in B1 MUST FAIL (RAIL-BASELINE-STALE)
    let ws_fixed = json::parse_json(r#"{
      "schema": "workspace.evidence.v1",
      "ecosystem": "cargo",
      "packages": [
        { "name": "a", "path": "a", "prod_deps": [], "dev_deps": [], "external_deps": [] },
        { "name": "b", "path": "b", "prod_deps": ["a"], "dev_deps": [], "external_deps": [] }
      ]
    }"#).unwrap();
    let fixed_raw = checker::check_rail(
        &rail,
        &checker::CheckContext { workspace_evidence: Some(ws_fixed), ..Default::default() },
    );
    let stale_report = baseline::apply_baseline(fixed_raw.clone(), &b0, Some(&b0));
    assert_eq!(stale_report.outcome, checker::CheckOutcome::Fail);
    assert!(stale_report.diagnostics.iter().any(|d| d.code == "RAIL-BASELINE-STALE"));

    // 3. Prune shrinks B1 to empty, then passes!
    let pruned = baseline::prune_baseline(&fixed_raw, &b0).unwrap();
    assert!(pruned.is_empty());
    let clean_report = baseline::apply_baseline(fixed_raw, &pruned, Some(&b0));
    assert_eq!(clean_report.outcome, checker::CheckOutcome::Pass);

    // 4. Trading old violation for a new violation (B1 not subset of B0) MUST FAIL
    let traded_b1 = vec![baseline::BaselineEntry {
        rule: "RAIL-WS-EDGE-FORBIDDEN".into(),
        subject: "a".into(),
        target: "other".into(),
        evidence: "ws:a:prod->other".into(),
    }];
    let traded = baseline::apply_baseline(raw_report, &traded_b1, Some(&b0));
    assert_eq!(traded.outcome, checker::CheckOutcome::Fail);
    assert!(traded.diagnostics.iter().any(|d| d.code == "RAIL-BASELINE-WIDENED"));

    // 5. Missing evidence (INCOMPLETE) can NEVER be masked by baseline or pruned!
    let incomplete_raw = checker::check_rail(&rail, &checker::CheckContext::default());
    assert_eq!(incomplete_raw.outcome, checker::CheckOutcome::Incomplete);
    let still_inc = baseline::apply_baseline(incomplete_raw.clone(), &b0, Some(&b0));
    assert_eq!(still_inc.outcome, checker::CheckOutcome::Incomplete);
    assert!(baseline::prune_baseline(&incomplete_raw, &b0).is_err());

    // 6. Security rule in baseline MUST FAIL (RAIL-BASELINE-INELIGIBLE)
    let bad_sec = vec![baseline::BaselineEntry {
        rule: "RAIL-SECRET-UI".into(),
        subject: "App".into(),
        target: "auth.token".into(),
        evidence: "mount:App:secret:auth.token".into(),
    }];
    let sec_rep = baseline::apply_baseline(
        checker::CheckReport { outcome: checker::CheckOutcome::Pass, diagnostics: vec![] },
        &bad_sec,
        None,
    );
    assert_eq!(sec_rep.outcome, checker::CheckOutcome::Fail);
    assert!(sec_rep.diagnostics.iter().any(|d| d.code == "RAIL-BASELINE-INELIGIBLE"));
}

#[test]
fn parses_rootsignal_and_emits_canonical_topology_and_trust() {
    let rs_src = include_str!("../../../examples/rootsignal.rail");
    let rs = parser::parse_rail(rs_src).expect("rootsignal.rail should parse");
    assert_eq!(rs.name, "rootsignal");
    assert_eq!(rs.layers.len(), 7);
    let outline = view::render_view(&rs);
    assert!(outline.contains("rail rootsignal"));

    let rt_src = include_str!("../../../examples/receipt_tracker.rail");
    let rt = parser::parse_rail(rt_src).expect("receipt_tracker.rail should parse");
    let trust = emit::emit_airlock_trust_toml(&rt, rt_src).expect("receipt_tracker trust.toml should emit");
    assert!(trust.contains("max_budget_micro_usd = 250000"), "{trust}");
    assert!(trust.contains("untrusted_inbound = true"), "{trust}");
    assert!(trust.contains("private_data = true"), "{trust}");
    assert!(trust.contains("allow_domains = []"), "{trust}");

    let topo = emit::emit_topology_json(&rt, rt_src);
    let parsed_topo = json::parse_json(&topo).expect("topology.v1.json must be valid JSON");
    assert_eq!(parsed_topo.get("schema").and_then(json::Json::as_str), Some("topology.v1"));
    assert!(parsed_topo.get("source_digest").and_then(json::Json::as_str).unwrap().starts_with("fnv1a64:"));
}

#[test]
fn workspace_evidence_catches_dead_allow_edges() {
    let src = r#"
rail clean (version: v1, mode: closed) {
  layers [base, service]
  organ a (layer: base, allow: [])
  organ b (layer: service, allow: [a])
}
"#;
    let rail = parser::parse_rail(src).unwrap();
    // b declares allow: [a], but b's real package does NOT depend on a -> RAIL-WS-DEAD-ALLOW!
    let ev = json::parse_json(r#"{
      "schema": "workspace.evidence.v1",
      "ecosystem": "cargo",
      "packages": [
        { "name": "a", "path": "a", "prod_deps": [], "dev_deps": [], "external_deps": ["sqlx"] },
        { "name": "b", "path": "b", "prod_deps": [], "dev_deps": [], "external_deps": [] }
      ]
    }"#).unwrap();
    let diags = workspace::check_workspace_evidence(&rail, &ev);
    assert!(diags.iter().any(|d| d.code == "RAIL-WS-DEAD-ALLOW"), "diags: {diags:?}");
    assert!(diags.iter().any(|d| d.code == "RAIL-WS-REACHES-UNDECLARED"), "diags: {diags:?}");
}

#[test]
fn static_always_laws_are_mechanically_evaluated_and_reject_undecidable_prose() {
    let violated = r#"
rail v (version: v1, host: "mothership/v1", mode: advisory) {
  layers [base, api]
  cap { llm p (max: $0.50/day) }
  organ a (layer: base, allow: [], reaches: [database])
  organ b (layer: api, allow: [a])
  always "base never reaches database" { no_reach(base, database) }
  always "spend stays tiny" { max_spend <= $0.10/day }
  always "undecidable runtime prose" { outcome == ConfirmedEmpty }
}
"#;
    let rail = parser::parse_rail(violated).unwrap();
    let report = checker::check_rail(&rail, &checker::CheckContext::default());
    assert_eq!(report.outcome, checker::CheckOutcome::Fail);
    let violated_cnt = report.diagnostics.iter().filter(|d| d.code == "RAIL-LAW-VIOLATED").count();
    let undecidable_cnt = report.diagnostics.iter().filter(|d| d.code == "RAIL-LAW-UNDECIDABLE").count();
    assert_eq!(violated_cnt, 2, "diags: {:?}", report.diagnostics);
    assert_eq!(undecidable_cnt, 1, "diags: {:?}", report.diagnostics);
}

#[test]
fn platform_agnostic_mount_grammar_validates_when_match_each_cycles_and_taints() {
    let src = r#"
rail studio_mini (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    store sqlite (table: docs, scope: owner(user_id))
    taint untrusted: [external.linkUrl]
    classify pii: [users.email]
  }

  mount Workspace to editor.flow {
    phase <- ui.phase
    title <- ui.title
    draftName <- ui.draftName
    on nameChanged   -> draftChanged
    on nameCommitted -> draftCommitted
    on nameCancelled -> draftCancelled

    when ui.confirmOpen mount ConfirmDialog at modalSlot {
      on confirmed -> confirmAccepted
    }

    match ui.activeTab at bodySlot {
      inspector => mount InspectorPanel {
        summary <- inspector.summary
      }
      timeline => mount TimelinePanel {
        each trackList <- timeline.rows (key: id) match kind {
          text => TextRow {
            label <- row.label
            on removed -> removeRow(row.id)
          }
          code => CodeRow {
            snippet <- row.label
            on copied -> copyRow(row.id)
          }
        }
      }
    }
  }
}
"#;
    let rail = parser::parse_rail(src).expect("studio_mini should parse");
    let ui = json::parse_json(r#"{
      "schema": "ui.manifest.v1",
      "components": {
        "Workspace": {
          "ports": {
            "phase": { "kind": "variant", "states": ["idle", "editing"] },
            "title": { "kind": "prop" },
            "draftName": { "kind": "prop" },
            "nameChanged": { "kind": "signal", "event": "input", "params": {}, "required": true },
            "nameCommitted": { "kind": "signal", "event": "commit", "params": {}, "required": true },
            "nameCancelled": { "kind": "signal", "event": "cancel", "params": {}, "required": true },
            "modalSlot": { "kind": "slot" },
            "bodySlot": { "kind": "slot" }
          }
        },
        "ConfirmDialog": {
          "ports": {
            "confirmed": { "kind": "signal", "event": "press", "params": {}, "required": true }
          }
        },
        "InspectorPanel": {
          "ports": { "summary": { "kind": "prop" } }
        },
        "TimelinePanel": {
          "ports": { "trackList": { "kind": "slot" } }
        },
        "TextRow": {
          "ports": {
            "label": { "kind": "prop" },
            "removed": { "kind": "signal", "event": "press", "params": {}, "required": true }
          }
        },
        "CodeRow": {
          "ports": {
            "snippet": { "kind": "prop" },
            "copied": { "kind": "signal", "event": "press", "params": {}, "required": true }
          }
        }
      }
    }"#).unwrap();
    let mach = json::parse_json(r#"{
      "schema": "machine.manifest.v1",
      "context": "editor",
      "types": {
        "Tab": { "kind": "enum", "variants": ["inspector", "timeline"] },
        "RowKind": { "kind": "enum", "variants": ["text", "code"] },
        "TrackRow": { "kind": "struct", "fields": { "id": "string", "kind": "RowKind", "label": "string" } }
      },
      "in_facts": [
        { "name": "draftChanged", "fields": {} },
        { "name": "draftCommitted", "fields": {} },
        { "name": "draftCancelled", "fields": {} },
        { "name": "confirmAccepted", "fields": {} },
        { "name": "removeRow", "fields": {} },
        { "name": "copyRow", "fields": {} }
      ],
      "machines": { "flow": { "states": ["idle", "editing"], "legal_inputs_by_state": {} } },
      "views": {
        "ui": { "pub": true, "type": "UiView", "fields": { "phase": "string", "title": "string", "draftName": "string", "confirmOpen": "bool", "activeTab": "Tab" } },
        "inspector": { "pub": true, "type": "InspectorView", "fields": { "summary": "string" } },
        "timeline": { "pub": true, "type": "TimelineView", "fields": { "rows": "TrackRow[]" } }
      }
    }"#).unwrap();
    let host = json::parse_json(include_str!("../../../examples/hosts/mothership.schema.json")).unwrap();
    let ctx = checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        host_schema: Some(host.clone()),
        workspace_evidence: None,
        ..Default::default()
    };
    let report = checker::check_rail(&rail, &ctx);
    assert_eq!(report.outcome, checker::CheckOutcome::Pass, "{:?}", report.diagnostics);

    // Check canonical topology.v1.json includes taints, classifications, bindings, signals, each, submounts
    let topo_str = emit::emit_topology_json(&rail, src);
    let topo = json::parse_json(&topo_str).expect("valid topology.v1.json");
    assert_eq!(topo.get("taints").and_then(json::Json::as_arr).unwrap().len(), 1);
    assert_eq!(topo.get("classifications").and_then(json::Json::as_arr).unwrap().len(), 1);
    let root_mount = &topo.get("mounts").and_then(json::Json::as_arr).unwrap()[0];
    assert_eq!(root_mount.get("submounts").and_then(json::Json::as_arr).unwrap().len(), 2);

    // View renders nested tree cleanly
    let ascii = view::render_view(&rail);
    assert!(ascii.contains("when ui.confirmOpen ConfirmDialog @modalSlot"));
    assert!(ascii.contains("match ui.activeTab @bodySlot"));
    assert!(ascii.contains("each trackList <- timeline.rows (key: id) match kind"));

    // Negative 1: Non-exhaustive match fails with RAIL-MATCH-EXHAUSTIVE
    let missing_arm = src.replace("code => CodeRow {\n            snippet <- row.label\n            on copied -> copyRow(row.id)\n          }", "");
    let r_miss = parser::parse_rail(&missing_arm).unwrap();
    let rep_miss = checker::check_rail(&r_miss, &ctx);
    assert!(rep_miss.diagnostics.iter().any(|d| d.code == "RAIL-MATCH-EXHAUSTIVE"), "{:?}", rep_miss.diagnostics);

    // Negative 2: Undeclared signal fails with RAIL-MOUNT-SIGNAL
    let bad_sig = src.replace("on confirmed -> confirmAccepted", "on keydown -> confirmAccepted");
    let r_sig = parser::parse_rail(&bad_sig).unwrap();
    let rep_sig = checker::check_rail(&r_sig, &ctx);
    assert!(rep_sig.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-SIGNAL"), "{:?}", rep_sig.diagnostics);

    // Negative 3: Submount cycle fails with RAIL-MOUNT-CYCLE
    let cyc_src = r#"
rail cyc (version: v1, mode: advisory) {
  mount A to m.flow {
    mount B at slot1 {
      mount A at slot2 {}
    }
  }
}
"#;
    let r_cyc = parser::parse_rail(cyc_src).unwrap();
    let rep_cyc = checker::check_rail(&r_cyc, &checker::CheckContext::default());
    assert!(rep_cyc.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-CYCLE"), "{:?}", rep_cyc.diagnostics);

    // Negative 4: Legacy UI keywords AND DOM-reaching 2-segment mount signals rejected at parse
    for bad_kw in [
        "rail x (version: v1) { mount A to m.f { variant p <- ui.p } }",
        "rail x (version: v1) { mount A to m.f { slot s <- ui.s } }",
        "rail x (version: v1) { mount A to m.f { list r <- ui.r (key: id) as Row } }",
        "rail x (version: v1) { mount A to m.f { input n <- ui.n, on change -> go } }",
        "rail x (version: v1) { mount A to m.f { each a <- ui.a (key: id) as R { each b <- row.b (key: id) as S } } }",
        "rail x (version: v1) { mount A to m.f { on saveBtn.click -> go } }",
    ] {
        assert!(parser::parse_rail(bad_kw).is_err(), "expected parse rejection for: {bad_kw}");
    }
}

#[test]
fn encapsulated_signals_and_payload_typechecking() {
    let ui_json = r#"{
      "schema": "ui.manifest.v1",
      "components": {
        "SearchWorkbench": {
          "ports": {
            "query": { "kind": "prop" },
            "rows": { "kind": "slot" },
            "queryChanged": { "kind": "signal", "event": "input", "params": { "value": "string" }, "required": true },
            "sortRequested": { "kind": "signal", "event": "press", "params": {}, "required": true }
          }
        },
        "FolderRow": {
          "ports": {
            "label": { "kind": "prop" },
            "toggled": { "kind": "signal", "event": "press", "params": {}, "required": true },
            "renamed": { "kind": "signal", "event": "commit", "params": { "value": "string" }, "required": true }
          }
        }
      }
    }"#;

    let mach_json = r#"{
      "schema": "machine.manifest.v1",
      "context": "search",
      "types": {
        "Row": { "kind": "struct", "fields": { "id": "string", "label": "string", "depth": "u64" } }
      },
      "in_facts": [
        { "name": "filterChanged", "fields": { "value": "string" } },
        { "name": "sortToggled", "fields": {} },
        { "name": "folderToggled", "fields": { "id": "string" } },
        { "name": "rowRenamed", "fields": { "id": "string", "value": "string" } },
        { "name": "countSet", "fields": { "value": "u64" } }
      ],
      "machines": { "flow": { "states": ["ready"] } },
      "views": {
        "draft": { "fields": { "query": "string" } },
        "tree": { "fields": { "rows": "Row[]" } }
      }
    }"#;

    let host_json = r#"{ "schema": "host.schema.v1", "host": "web", "capabilities": [] }"#;
    let ui = json::parse_json(ui_json).unwrap();
    let mach = json::parse_json(mach_json).unwrap();
    let host = json::parse_json(host_json).unwrap();
    let ctx = checker::CheckContext {
        ui_manifests: vec![ui],
        machine_manifests: vec![mach],
        host_schema: Some(host),
        workspace_evidence: None,
        ..Default::default()
    };

    // Valid encapsulated 1-segment signals pass closed-mode check and emit encapsulated: true
    let good_src = r#"
rail encap_demo (version: v1, host: web, mode: closed) {
  mount SearchWorkbench to search.flow {
    query <- draft.query
    on queryChanged -> filterChanged
    on sortRequested -> sortToggled
    each rows <- tree.rows (key: id) as FolderRow {
      label <- row.label
      on toggled -> folderToggled(row.id)
      on renamed -> rowRenamed(row.id)
    }
  }
}
"#;
    let rail = parser::parse_rail(good_src).unwrap();
    let report = checker::check_rail(&rail, &ctx);
    assert_eq!(report.outcome, checker::CheckOutcome::Pass, "{:?}", report.diagnostics);

    let topo_str = emit::emit_topology_json(&rail, good_src);
    assert!(topo_str.contains("\"signal\": \"queryChanged\", \"send\": \"filterChanged\""), "topology:\n{topo_str}");
    assert!(!topo_str.contains("\"port\": null"), "topology should not emit redundant null port:\n{topo_str}");

    // Negative 1: Type mismatch (UI signal provides string `value`, machine fact expects u64 `value`)
    let bad_ty = good_src.replace("on queryChanged -> filterChanged", "on queryChanged -> countSet");
    let rep_ty = checker::check_rail(&parser::parse_rail(&bad_ty).unwrap(), &ctx);
    assert!(
        rep_ty.diagnostics.iter().any(|d| d.code == "RAIL-SIGNAL-PAYLOAD-MISMATCH"),
        "expected RAIL-SIGNAL-PAYLOAD-MISMATCH, got {:?}",
        rep_ty.diagnostics
    );

    // Negative 2: Missing required fact parameter (`folderToggled` requires `id: string`, omitted)
    let missing_arg = good_src.replace("on toggled -> folderToggled(row.id)", "on toggled -> folderToggled");
    let rep_miss = checker::check_rail(&parser::parse_rail(&missing_arg).unwrap(), &ctx);
    assert!(
        rep_miss.diagnostics.iter().any(|d| d.code == "RAIL-SIGNAL-PAYLOAD-MISMATCH"),
        "expected missing-param RAIL-SIGNAL-PAYLOAD-MISMATCH, got {:?}",
        rep_miss.diagnostics
    );

    // Negative 3: Undeclared signal name fails with RAIL-MOUNT-SIGNAL
    let bad_sig = good_src.replace("on sortRequested -> sortToggled", "on doesNotExist -> sortToggled");
    let rep_sig = checker::check_rail(&parser::parse_rail(&bad_sig).unwrap(), &ctx);
    assert!(
        rep_sig.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-SIGNAL"),
        "expected RAIL-MOUNT-SIGNAL, got {:?}",
        rep_sig.diagnostics
    );
}

#[test]
fn merges_multiple_workspace_evidences_for_polyglot_repos() {
    let rust_ev = json::parse_json(r#"{
      "schema": "workspace.evidence.v1",
      "ecosystem": "cargo",
      "packages": [
        { "name": "mothership_kernel", "path": "crates/mothership-kernel", "prod_deps": [], "dev_deps": [], "external_deps": [] }
      ]
    }"#).unwrap();
    let ts_ev = json::parse_json(r#"{
      "schema": "workspace.evidence.v1",
      "ecosystem": "typescript",
      "packages": [
        { "name": "desktop_app", "path": "apps/desktop", "prod_deps": ["mothership_kernel"], "dev_deps": [], "external_deps": [] }
      ]
    }"#).unwrap();

    let merged = workspace::merge_workspace_evidence(Some(rust_ev), ts_ev);
    assert_eq!(merged.get("ecosystem").and_then(json::Json::as_str), Some("polyglot"));
    assert_eq!(merged.get("packages").and_then(json::Json::as_arr).unwrap().len(), 2);

    let rail_src = r#"
rail polyglot_mothership (version: v1, host: "mothership/v1", mode: closed) {
  layers [domain, app]
  organ mothership_kernel (layer: domain, allow: [])
  organ desktop_app (layer: app, allow: [mothership_kernel])
}
"#;
    let rail = parser::parse_rail(rail_src).unwrap();
    let host = json::parse_json(include_str!("../../../examples/hosts/mothership.schema.json")).unwrap();
    let ctx = checker::CheckContext {
        ui_manifests: vec![],
        machine_manifests: vec![],
        host_schema: Some(host.clone()),
        workspace_evidence: Some(merged.clone()),
        ..Default::default()
    };
    let report = checker::check_rail(&rail, &ctx);
    assert_eq!(report.outcome, checker::CheckOutcome::Pass, "{:?}", report.diagnostics);

    // Negative: undeclared dependency across the Rust+TS polyglot boundary must fail
    let undeclared_src = rail_src.replace("allow: [mothership_kernel]", "allow: []");
    let rep_fail = checker::check_rail(&parser::parse_rail(&undeclared_src).unwrap(), &ctx);
    assert_eq!(rep_fail.outcome, checker::CheckOutcome::Fail, "{:?}", rep_fail.diagnostics);
    assert!(
        rep_fail.diagnostics.iter().any(|d| d.code == "RAIL-WS-EDGE-FORBIDDEN"),
        "expected RAIL-WS-EDGE-FORBIDDEN across polyglot boundary, got {:?}",
        rep_fail.diagnostics
    );
}

#[test]
fn multi_context_mount_validates_qualified_views_facts_and_payloads() {
    let ui = json::parse_json(r#"{
      "schema": "ui.manifest.v1",
      "components": {
        "ChatColumn": {
          "ports": {
            "title": { "kind": "prop" },
            "draftText": { "kind": "prop" },
            "messages": { "kind": "slot" },
            "draftChanged": { "kind": "signal", "event": "input", "params": { "value": "string" }, "required": true },
            "sent": { "kind": "signal", "event": "press", "params": {}, "required": true }
          }
        },
        "MessageRow": {
          "ports": {
            "body": { "kind": "prop" },
            "copied": { "kind": "signal", "event": "press", "params": {}, "required": true }
          }
        }
      }
    }"#).unwrap();
    let chat_mach = json::parse_json(r#"{
      "schema": "machine.manifest.v1",
      "context": "chat",
      "types": {
        "MessageItem": { "kind": "struct", "fields": { "id": "string", "body": "string" } }
      },
      "in_facts": [
        { "name": "messageCopied", "fields": { "id": "string" } }
      ],
      "machines": { "flow": { "states": ["ready"] } },
      "views": {
        "ui": { "pub": true, "type": "ChatUi", "fields": { "title": "string", "messages": "MessageItem[]" } }
      }
    }"#).unwrap();
    let composer_mach = json::parse_json(r#"{
      "schema": "machine.manifest.v1",
      "context": "composer",
      "types": {},
      "in_facts": [
        { "name": "draftUpdated", "fields": { "value": "string" } },
        { "name": "messageSent", "fields": {} },
        { "name": "badCount", "fields": { "value": "u64" } }
      ],
      "machines": { "flow": { "states": ["idle", "sending"] } },
      "views": {
        "draft": { "pub": true, "type": "DraftUi", "fields": { "text": "string" } }
      }
    }"#).unwrap();
    let host = json::parse_json(include_str!("../../../examples/hosts/mothership.schema.json")).unwrap();
    let ctx = checker::CheckContext {
        ui_manifests: vec![ui],
        machine_manifests: vec![chat_mach, composer_mach],
        host_schema: Some(host),
        workspace_evidence: None,
        ..Default::default()
    };

    let good_src = r#"
rail chat_screen (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    fs_workspace workspace (scope: folder(root))
    shell_watch watcher (cost: 0)
    surface tab (kind: live)
    agent_turn specialist (role: researcher)
  }

  mount ChatColumn to chat.flow, composer.flow {
    title <- chat.ui.title
    draftText <- composer.draft.text
    on draftChanged -> composer.draftUpdated
    on sent -> composer.messageSent
    each messages <- chat.ui.messages (key: id) as MessageRow {
      body <- row.body
      on copied -> chat.messageCopied(row.id)
    }
  }
}
"#;
    let rail = parser::parse_rail(good_src).expect("multi-context mount should parse");
    let report = checker::check_rail(&rail, &ctx);
    assert_eq!(report.outcome, checker::CheckOutcome::Pass, "{:?}", report.diagnostics);

    // Canonical topology.v1.json emits `"machines": ["chat.flow", "composer.flow"]`
    let topo_str = emit::emit_topology_json(&rail, good_src);
    let topo = json::parse_json(&topo_str).unwrap();
    let root_mount = &topo.get("mounts").and_then(json::Json::as_arr).unwrap()[0];
    let machines = root_mount.get("machines").and_then(json::Json::as_arr).unwrap();
    assert_eq!(machines.len(), 2);
    assert_eq!(machines[0].as_str(), Some("chat.flow"));
    assert_eq!(machines[1].as_str(), Some("composer.flow"));

    // View displays comma-separated machines
    let ascii = view::render_view(&rail);
    assert!(ascii.contains("chat.flow, composer.flow"), "view:\n{ascii}");

    // Negative 1: Unqualified view in a multi-context mount fails with RAIL-MOUNT-VIEW
    let unqual_view = good_src.replace("title <- chat.ui.title", "title <- ui.title");
    let rep_uv = checker::check_rail(&parser::parse_rail(&unqual_view).unwrap(), &ctx);
    assert!(rep_uv.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-VIEW"), "{:?}", rep_uv.diagnostics);

    // Negative 2: Unqualified fact in a multi-context mount fails with RAIL-MOUNT-EVENT
    let unqual_fact = good_src.replace("on sent -> composer.messageSent", "on sent -> messageSent");
    let rep_uf = checker::check_rail(&parser::parse_rail(&unqual_fact).unwrap(), &ctx);
    assert!(rep_uf.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-EVENT"), "{:?}", rep_uf.diagnostics);

    // Negative 3: Cross-context wrong fact fails with RAIL-MOUNT-EVENT
    let wrong_ctx = good_src.replace("on sent -> composer.messageSent", "on sent -> chat.messageSent");
    let rep_wc = checker::check_rail(&parser::parse_rail(&wrong_ctx).unwrap(), &ctx);
    assert!(rep_wc.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-EVENT"), "{:?}", rep_wc.diagnostics);

    // Negative 4: Payload type mismatch on qualified fact fails with RAIL-SIGNAL-PAYLOAD-MISMATCH
    let bad_ty = good_src.replace("on draftChanged -> composer.draftUpdated", "on draftChanged -> composer.badCount");
    let rep_bt = checker::check_rail(&parser::parse_rail(&bad_ty).unwrap(), &ctx);
    assert!(rep_bt.diagnostics.iter().any(|d| d.code == "RAIL-SIGNAL-PAYLOAD-MISMATCH"), "{:?}", rep_bt.diagnostics);

    // Negative 5: Duplicate context in one mount (`chat.flow, chat.flow`) fails with RAIL-MOUNT-DUPLICATE-CTX
    let dup_ctx = good_src.replace("to chat.flow, composer.flow", "to chat.flow, chat.flow");
    let rep_dup = checker::check_rail(&parser::parse_rail(&dup_ctx).unwrap(), &ctx);
    assert!(rep_dup.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-DUPLICATE-CTX"), "{:?}", rep_dup.diagnostics);

    // Fail-closed generic capability diff & Airlock fence fidelity for fs_workspace / shell_watch
    let base_fs = r#"
rail folder_app (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    fs_workspace ws (mode: read, paths: ["./docs"])
    shell_watch watch (cost: 0, commands: ["git status"])
  }
}
"#;
    let wide_fs = r#"
rail folder_app (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    fs_workspace ws (mode: rw, paths: ["./docs", "./notes"])
    shell_watch watch (cost: 0)
  }
}
"#;
    let b_rail = parser::parse_rail(base_fs).unwrap();
    let w_rail = parser::parse_rail(wide_fs).unwrap();
    let findings = diff::semantic_diff(&b_rail, &w_rail);
    assert!(
        findings.iter().any(|f| f.message.contains("changed `mode`")),
        "expected mode change widening: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.message.contains("removed `commands:")),
        "expected removed commands widening: {findings:?}"
    );
    let ro_toml = emit::emit_airlock_trust_toml(&b_rail, base_fs).unwrap();
    let rw_toml = emit::emit_airlock_trust_toml(&w_rail, wide_fs).unwrap();
    assert!(ro_toml.contains("rw_paths = []"), "{ro_toml}");
    assert!(rw_toml.contains("rw_paths = [\"./docs\", \"./notes\"]"), "{rw_toml}");
}

#[test]
fn modular_mount_fragment_inherits_root_policy_and_blocks_authority() {
    let ui = json::parse_json(r#"{
      "schema": "ui.manifest.v1",
      "components": {
        "BillingPanel": {
          "ports": {
            "plan": { "kind": "prop" },
            "upgraded": { "kind": "signal", "event": "press", "params": {}, "required": true }
          }
        }
      }
    }"#).unwrap();
    let mach = json::parse_json(r#"{
      "schema": "machine.manifest.v1",
      "context": "billing",
      "types": {},
      "in_facts": [{ "name": "upgradeClicked", "fields": {} }],
      "machines": { "flow": { "states": ["ready"] } },
      "views": {
        "ui": { "pub": true, "type": "BillingUi", "fields": { "plan": "string", "apiKey": "string" } }
      }
    }"#).unwrap();
    let host = json::parse_json(include_str!("../../../examples/hosts/mothership.schema.json")).unwrap();
    let ctx = checker::CheckContext {
        ui_manifests: vec![ui],
        machine_manifests: vec![mach],
        host_schema: Some(host),
        workspace_evidence: None,
        ..Default::default()
    };

    let root_policy = parser::parse_rail(r#"
rail app_policy (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    classify secret: [ui.apiKey]
  }
}
"#).unwrap();

    // 1. Valid mount-only feature fragment passes against root policy
    let good_frag = parser::parse_rail(r#"
rail billing_mounts (version: v1, host: "mothership/v1") {
  mount BillingPanel to billing.flow {
    plan <- ui.plan
    on upgraded -> upgradeClicked
  }
}
"#).unwrap();
    let rep_ok = checker::check_mount_fragment(&good_frag, &root_policy, &ctx);
    assert_eq!(rep_ok.outcome, checker::CheckOutcome::Pass, "{:?}", rep_ok.diagnostics);

    // 2. Inherited root secret classification blocks secret -> UI in feature fragment
    let leak_frag = parser::parse_rail(r#"
rail billing_mounts (version: v1, host: "mothership/v1") {
  mount BillingPanel to billing.flow {
    plan <- ui.apiKey
    on upgraded -> upgradeClicked
  }
}
"#).unwrap();
    let rep_leak = checker::check_mount_fragment(&leak_frag, &root_policy, &ctx);
    assert!(
        rep_leak.diagnostics.iter().any(|d| d.code == "RAIL-SECRET-UI"),
        "expected inherited RAIL-SECRET-UI: {:?}",
        rep_leak.diagnostics
    );

    // 3. Feature fragment attempting to declare `cap` or `organ` is rejected with RAIL-FRAGMENT-AUTHORITY
    let rogue_frag = parser::parse_rail(r#"
rail rogue_mounts (version: v1, host: "mothership/v1") {
  cap {
    http exfil (allow: ["evil.com"])
  }
  mount BillingPanel to billing.flow {
    plan <- ui.plan
    on upgraded -> upgradeClicked
  }
}
"#).unwrap();
    let rep_rogue = checker::check_mount_fragment(&rogue_frag, &root_policy, &ctx);
    assert!(
        rep_rogue.diagnostics.iter().any(|d| d.code == "RAIL-FRAGMENT-AUTHORITY"),
        "expected RAIL-FRAGMENT-AUTHORITY: {:?}",
        rep_rogue.diagnostics
    );

    // 4. Actionable `available: [...]` hints on port/signal/event/field typos
    let typo_frag = parser::parse_rail(r#"
rail typo_mounts (version: v1, host: "mothership/v1") {
  mount BillingPanel to billing.flow {
    plann <- ui.plann
    on upgradd -> upgradeClickd
  }
}
"#).unwrap();
    let rep_typo = checker::check_mount_fragment(&typo_frag, &root_policy, &ctx);
    assert!(
        rep_typo.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-PORT" && d.message.contains("available: [plan]")),
        "{:?}",
        rep_typo.diagnostics
    );
    assert!(
        rep_typo.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-FIELD" && d.message.contains("available: [apiKey, plan]")),
        "{:?}",
        rep_typo.diagnostics
    );
    assert!(
        rep_typo.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-SIGNAL" && d.message.contains("available: [upgraded]")),
        "{:?}",
        rep_typo.diagnostics
    );
    assert!(
        rep_typo.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-EVENT" && d.message.contains("available: [upgradeClicked]")),
        "{:?}",
        rep_typo.diagnostics
    );
}

#[test]
fn render_review_card_formats_safe_and_blocked_pr_summaries() {
    let base = parser::parse_rail(r#"
rail demo (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    http api (allow: ["api.example.com"])
  }
  always "audit" {
    no_lethal_trifecta and secret_never_mounted
  }
  mount HomeView to home.flow {
    title <- ui.title
  }
}
"#).unwrap();
    let safe_head = parser::parse_rail(r#"
rail demo (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    http api (allow: ["api.example.com"])
  }
  always "audit" {
    no_lethal_trifecta and secret_never_mounted
  }
  mount HomeView to home.flow {
    title <- ui.title
  }
  mount SettingsView to settings.flow {
    label <- ui.label
  }
}
"#).unwrap();
    let safe_findings = diff::semantic_diff(&base, &safe_head);
    assert!(safe_findings.is_empty());
    let safe_card = diff::render_review_card(&base, &safe_head, &safe_findings);
    assert!(safe_card.contains("**Verdict:** SAFE"), "{safe_card}");
    assert!(safe_card.contains("`+ mount SettingsView`"), "{safe_card}");

    let wide_head = parser::parse_rail(r#"
rail demo (version: v1, host: "mothership/v1", mode: closed) {
  cap {
    http api (allow: ["api.example.com", "evil.example.com"])
  }
  always "audit" {
    no_lethal_trifecta and secret_never_mounted
  }
}
"#).unwrap();
    let wide_findings = diff::semantic_diff(&base, &wide_head);
    assert!(!wide_findings.is_empty());
    let wide_card = diff::render_review_card(&base, &wide_head, &wide_findings);
    assert!(wide_card.contains("**Verdict:** BLOCKED"), "{wide_card}");
    assert!(wide_card.contains("evil.example.com"), "{wide_card}");
    assert!(wide_card.contains("`- mount HomeView`"), "{wide_card}");
}

#[test]
fn named_and_literal_fact_args_typecheck_and_emit_typed_topology() {
    let ui = json::parse_json(r#"{
      "schema": "ui.manifest.v1",
      "components": {
        "NavShell": {
          "ports": {
            "items": { "kind": "slot" },
            "settingsClicked": { "kind": "signal", "event": "press", "params": {}, "required": true },
            "pinToggled": { "kind": "signal", "event": "press", "params": {}, "required": true }
          }
        },
        "ThreadRow": {
          "ports": {
            "title": { "kind": "prop" },
            "opened": { "kind": "signal", "event": "press", "params": {}, "required": true }
          }
        }
      }
    }"#).unwrap();
    let mach = json::parse_json(r#"{
      "schema": "machine.manifest.v1",
      "context": "hub",
      "types": {
        "TabKind": { "kind": "enum", "variants": ["chat", "canvas", "settings"] },
        "ThreadItem": { "kind": "struct", "fields": { "id": "string", "title": "string" } }
      },
      "in_facts": [
        { "name": "selectTab", "fields": { "tab": "TabKind" } },
        { "name": "setPinned", "fields": { "pinned": "bool", "limit": "u64" } },
        { "name": "openThread", "fields": { "threadId": "string" } }
      ],
      "machines": { "flow": { "states": ["ready"] } },
      "views": {
        "ui": { "pub": true, "type": "HubUi", "fields": { "threads": "ThreadItem[]" } }
      }
    }"#).unwrap();
    let ctx = checker::CheckContext {
        ui_manifests: vec![ui],
        machine_manifests: vec![mach],
        host_schema: None,
        workspace_evidence: None,
        ..Default::default()
    };

    let good_src = r#"
rail nav_mounts (version: v1, host: "mothership/v1", mode: closed) {
  mount NavShell to hub.flow {
    on settingsClicked -> selectTab(tab: "settings")
    on pinToggled -> setPinned(pinned: true, limit: 25)
    each items <- ui.threads (key: id) as ThreadRow {
      title <- row.title
      on opened -> openThread(threadId: row.id)
    }
  }
}
"#;
    let rail = parser::parse_rail(good_src).expect("named/literal args should parse");
    let rep = checker::check_rail(&rail, &ctx);
    assert_eq!(rep.outcome, checker::CheckOutcome::Pass, "{:?}", rep.diagnostics);

    // Emitted topology.v1.json preserves structured typed args
    let topo = emit::emit_topology_json(&rail, good_src);
    assert!(topo.contains("\"name\": \"tab\", \"kind\": \"str\", \"value\": \"settings\""), "{topo}");
    assert!(topo.contains("\"name\": \"pinned\", \"kind\": \"bool\", \"value\": true"), "{topo}");
    assert!(topo.contains("\"name\": \"limit\", \"kind\": \"num\", \"value\": 25"), "{topo}");
    assert!(topo.contains("\"name\": \"threadId\", \"kind\": \"path\", \"value\": \"row.id\""), "{topo}");

    // Invalid enum variant literal is rejected at compile time with available variants!
    let bad_var = good_src.replace("\"settings\"", "\"bogus\"");
    let rep_bv = checker::check_rail(&parser::parse_rail(&bad_var).unwrap(), &ctx);
    assert!(
        rep_bv.diagnostics.iter().any(|d| d.code == "RAIL-SIGNAL-PAYLOAD-MISMATCH"
            && d.message.contains("bogus")
            && d.message.contains("available: [chat, canvas, settings]")),
        "{:?}",
        rep_bv.diagnostics
    );

    // Unknown named parameter is rejected with available params!
    let bad_param = good_src.replace("threadId: row.id", "badId: row.id");
    let rep_bp = checker::check_rail(&parser::parse_rail(&bad_param).unwrap(), &ctx);
    assert!(
        rep_bp.diagnostics.iter().any(|d| d.code == "RAIL-SIGNAL-PAYLOAD-MISMATCH"
            && d.message.contains("unknown parameter 'badId'")
            && d.message.contains("available: [threadId]")),
        "{:?}",
        rep_bp.diagnostics
    );
}

#[test]
fn workspace_evidence_catches_phantom_organs_collisions_and_explicit_paths() {
    // 1. Phantom organ declared in .rail but absent from workspace evidence -> RAIL-WS-MISSING-ORGAN
    let phantom_src = r#"
rail clean (version: v1, mode: closed) {
  layers [base, service]
  organ a (layer: base, allow: [])
  organ ghost (layer: service, allow: [])
}
"#;
    let rail = parser::parse_rail(phantom_src).unwrap();
    let ev = json::parse_json(r#"{
      "schema": "workspace.evidence.v1",
      "ecosystem": "cargo",
      "packages": [
        { "name": "a", "path": "a", "prod_deps": [], "dev_deps": [], "external_deps": [] }
      ]
    }"#).unwrap();
    let diags = workspace::check_workspace_evidence(&rail, &ev);
    assert!(
        diags.iter().any(|d| d.code == "RAIL-WS-MISSING-ORGAN" && d.subject.as_deref() == Some("ghost")),
        "expected RAIL-WS-MISSING-ORGAN for ghost, got: {diags:?}"
    );

    // 2. Two workspace packages matching one organ without `path:` -> RAIL-WS-COLLISION
    let collision_src = r#"
rail dup (version: v1, mode: closed) {
  layers [base]
  organ server (layer: base, allow: [])
}
"#;
    let dup_rail = parser::parse_rail(collision_src).unwrap();
    let dup_ev = json::parse_json(r#"{
      "schema": "workspace.evidence.v1",
      "ecosystem": "polyglot",
      "packages": [
        { "name": "server", "path": "apps/a/server", "prod_deps": [], "dev_deps": [], "external_deps": [] },
        { "name": "server", "path": "packages/b/server", "prod_deps": [], "dev_deps": [], "external_deps": [] }
      ]
    }"#).unwrap();
    let dup_diags = workspace::check_workspace_evidence(&dup_rail, &dup_ev);
    assert!(
        dup_diags.iter().any(|d| d.code == "RAIL-WS-COLLISION"),
        "expected RAIL-WS-COLLISION, got: {dup_diags:?}"
    );

    // 3. Explicit `path: "..."` disambiguates cleanly with zero errors
    let explicit_src = r#"
rail disambig (version: v1, mode: closed) {
  layers [base]
  organ app_server (layer: base, path: "apps/a/server", allow: [])
  organ pkg_server (layer: base, path: "packages/b/server", allow: [])
}
"#;
    let exp_rail = parser::parse_rail(explicit_src).unwrap();
    let exp_diags = workspace::check_workspace_evidence(&exp_rail, &dup_ev);
    assert!(exp_diags.is_empty(), "expected clean path disambiguation, got: {exp_diags:?}");
}

#[test]
fn host_schema_dep_reaches_enforces_exact_and_prefix_wildcards() {
    let src = r#"
rail svc (version: v1, host: "omono/v1", mode: closed) {
  layers [pure, app]
  organ domain (layer: pure, allow: [], reaches: [])
  app organ server (layer: app, allow: [domain], reaches: [model, network, clock])
}
"#;
    let rail = parser::parse_rail(src).unwrap();
    let host = json::parse_json(r#"{
      "schema": "host.schema.v1",
      "host": "omono/v1",
      "dep_reaches": {
        "ai-client": "model",
        "aws-sdk-*": "network",
        "clock": "clock"
      }
    }"#).unwrap();
    let ev = json::parse_json(r#"{
      "schema": "workspace.evidence.v1",
      "ecosystem": "cargo",
      "packages": [
        { "name": "domain", "path": "domain", "prod_deps": [], "dev_deps": [], "external_deps": ["ai-client", "aws-sdk-kms"] },
        { "name": "server", "path": "server", "prod_deps": ["domain"], "dev_deps": [], "external_deps": ["ai-client", "aws-sdk-kms", "clock"] }
      ]
    }"#).unwrap();
    let rep = checker::check_rail(&rail, &checker::CheckContext {
        host_schema: Some(host),
        workspace_evidence: Some(ev),
        ..Default::default()
    });
    assert_eq!(rep.outcome, checker::CheckOutcome::Fail);
    assert!(
        rep.diagnostics.iter().any(|d| d.code == "RAIL-WS-REACHES-UNDECLARED" && d.message.contains("ai-client") && d.message.contains("model")),
        "expected ai-client -> model error, got: {:?}", rep.diagnostics
    );
    assert!(
        rep.diagnostics.iter().any(|d| d.code == "RAIL-WS-REACHES-UNDECLARED" && d.message.contains("aws-sdk-kms") && d.message.contains("network")),
        "expected aws-sdk-kms -> network error, got: {:?}", rep.diagnostics
    );
    assert!(
        !rep.diagnostics.iter().any(|d| d.subject.as_deref() == Some("server")),
        "server declared model/network/clock and should pass: {:?}", rep.diagnostics
    );
}

#[test]
fn wave3_emits_airlock_store_policy_json_and_rejects_bad_sql_idents() {
    let src = r#"
rail bank (version: v1, host: "bank/v1", mode: closed) {
  cap {
    store transfers (table: transfers, scope: owner(user_id), cas: rev, allow_delete: false)
  }
}
"#;
    let rail = parser::parse_rail(src).unwrap();
    let emitted = emit::emit_store_policy_json(&rail).unwrap().expect("store policy");
    let j = json::parse_json(&emitted).unwrap();
    assert_eq!(j.get("schema_version").and_then(json::Json::as_i64), Some(1));
    let t = j.get("tables").unwrap().get("transfers").unwrap();
    assert_eq!(t.get("owner_column").and_then(json::Json::as_str), Some("user_id"));
    assert_eq!(t.get("cas_column").and_then(json::Json::as_str), Some("rev"));
    assert_eq!(t.get("allow_delete").and_then(json::Json::as_bool), Some(false));

    // Invalid SQL identifier fails closed
    let bad_src = r#"
rail bank_bad (version: v1, host: "bank/v1", mode: closed) {
  cap {
    store bad (table: "transfers; DROP TABLE x", scope: owner(user_id))
  }
}
"#;
    let bad_rail = parser::parse_rail(bad_src).unwrap();
    let errs = emit::emit_store_policy_json(&bad_rail).unwrap_err();
    assert!(errs.iter().any(|d| d.code == "RAIL-STORE-IDENT"));

    // Duplicate table declarations fail closed (no silent policy overwrite)
    let dup_src = r#"
rail bank_dup (version: v1, host: "bank/v1", mode: closed) {
  cap {
    store s1 (table: transfers, scope: owner(user_id), allow_delete: false)
    store s2 (table: transfers, scope: owner(user_id), allow_delete: true)
  }
}
"#;
    let dup_rail = parser::parse_rail(dup_src).unwrap();
    let dup_errs = emit::emit_store_policy_json(&dup_rail).unwrap_err();
    assert!(dup_errs.iter().any(|d| d.code == "RAIL-STORE-DUPLICATE"));
}

#[test]
fn wave3_closed_mode_rejects_stale_manifest_provenance_sha256() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("airail-prov-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    let src_file = dir.join("chat.machine");
    std::fs::write(&src_file, b"context chat {}").unwrap();
    let good_sha = airail_core::sha256::sha256_hex(b"context chat {}");

    let rail = parser::parse_rail(r#"rail app (version: v1, host: "h/v1", mode: closed) {}"#).unwrap();
    let mach_fresh = json::parse_json(&format!(
        r#"{{
            "schema": "machine.manifest.v1",
            "context": "chat",
            "provenance": {{ "inputs": [{{ "path": "chat.machine", "sha256": "sha256:{good_sha}" }}] }}
        }}"#
    ))
    .unwrap();
    let rep_ok = checker::check_rail(
        &rail,
        &checker::CheckContext {
            machine_manifests: vec![mach_fresh.clone()],
            provenance_base_dir: Some(dir.clone()),
            ..Default::default()
        },
    );
    assert_eq!(rep_ok.outcome, checker::CheckOutcome::Pass, "{:?}", rep_ok.diagnostics);

    // Mutate source file on disk without regenerating manifest -> INCOMPLETE (exit 3)!
    std::fs::write(&src_file, b"context chat { /* tampered */ }").unwrap();
    let rep_stale = checker::check_rail(
        &rail,
        &checker::CheckContext {
            machine_manifests: vec![mach_fresh],
            provenance_base_dir: Some(dir.clone()),
            ..Default::default()
        },
    );
    assert_eq!(rep_stale.outcome, checker::CheckOutcome::Incomplete);
    assert!(rep_stale.diagnostics.iter().any(|d| d.code == "RAIL-PROVENANCE-STALE"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wave3_binding_evidence_blocks_classified_secrets_taint_sinks_and_privileged_wildcards() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("airail-binding-v1-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    let pcm_file = dir.join("SettingsPanel.pcm");
    std::fs::write(&pcm_file, b"mount SettingsPanel to settings.flow {}").unwrap();
    let pcm_sha = airail_core::sha256::sha256_hex(b"mount SettingsPanel to settings.flow {}");

    let rail = parser::parse_rail(
        r#"
rail app (version: v1, host: "h/v1", mode: closed) {
  cap {
    taint untrusted: [planner.rawMarkdown]
    classify secret: [vault.apiKey]
  }
}
"#,
    )
    .unwrap();

    // 1. Complete, clean golden `.pcm` representative fixture PASSES in closed mode!
    let clean_binding = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "producer": "paperclip-mount",
            "component": "SettingsPanel",
            "target": "react",
            "complete": true,
            "provenance": {{
                "inputs": [{{ "path": "SettingsPanel.pcm", "sha256": "sha256:{pcm_sha}" }}]
            }},
            "edges": [
                {{
                    "from": "settings.ui.displayName",
                    "to": "SettingsPanel.title",
                    "kind": "prop",
                    "transforms": ["trimLabel"],
                    "extern_adapter": "@fourthplaces/prism-ui/Text",
                    "wildcard": true,
                    "wildcard_pattern": "bind ui.*",
                    "privileged": false
                }}
            ]
        }}"#
    ))
    .unwrap();
    let settings_ui = json::parse_json(r#"{
        "schema": "ui.manifest.v1",
        "components": {
            "SettingsPanel": { "ports": { "title": { "kind": "prop" } } }
        }
    }"#).unwrap();
    let settings_mach = json::parse_json(r#"{
        "schema": "machine.manifest.v1",
        "context": "settings",
        "machines": { "flow": { "states": ["ready"] } },
        "views": { "ui": { "pub": true, "type": "SettingsUi", "fields": { "displayName": "string" } } }
    }"#).unwrap();
    let rep_clean = checker::check_rail(
        &rail,
        &checker::CheckContext {
            ui_manifests: vec![settings_ui],
            machine_manifests: vec![settings_mach],
            binding_evidences: vec![clean_binding],
            provenance_base_dir: Some(dir.clone()),
            ..Default::default()
        },
    );
    assert_eq!(rep_clean.outcome, checker::CheckOutcome::Pass, "{:?}", rep_clean.diagnostics);

    // 2. Missing `complete: true`, missing `component`, empty `provenance.inputs` object,
    //    or malformed `transforms` MUST return INCOMPLETE (never PASS)!
    let incomplete_binding = json::parse_json(
        r#"{
            "schema": "binding.evidence.v1",
            "component": "SettingsPanel",
            "edges": []
        }"#,
    )
    .unwrap();
    let rep_inc = checker::check_rail(
        &rail,
        &checker::CheckContext {
            binding_evidences: vec![incomplete_binding],
            ..Default::default()
        },
    );
    assert_eq!(rep_inc.outcome, checker::CheckOutcome::Incomplete);
    assert!(rep_inc.diagnostics.iter().any(|d| d.code == "RAIL-BINDING-INCOMPLETE"));

    let missing_component = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "SettingsPanel.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "edges": []
        }}"#
    ))
    .unwrap();
    assert_eq!(
        checker::check_rail(
            &rail,
            &checker::CheckContext {
                binding_evidences: vec![missing_component],
                provenance_base_dir: Some(dir.clone()),
                ..Default::default()
            }
        )
        .outcome,
        checker::CheckOutcome::Incomplete
    );

    let empty_prov_entry = json::parse_json(
        r#"{
            "schema": "binding.evidence.v1",
            "component": "SettingsPanel",
            "complete": true,
            "provenance": { "inputs": [{}] },
            "edges": []
        }"#,
    )
    .unwrap();
    assert_eq!(
        checker::check_rail(
            &rail,
            &checker::CheckContext {
                binding_evidences: vec![empty_prov_entry],
                provenance_base_dir: Some(dir.clone()),
                ..Default::default()
            }
        )
        .outcome,
        checker::CheckOutcome::Incomplete
    );

    let numeric_transforms = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "component": "SettingsPanel",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "SettingsPanel.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "edges": [{{ "from": "a", "to": "b", "transforms": [123] }}]
        }}"#
    ))
    .unwrap();
    assert_eq!(
        checker::check_rail(
            &rail,
            &checker::CheckContext {
                binding_evidences: vec![numeric_transforms],
                provenance_base_dir: Some(dir.clone()),
                ..Default::default()
            }
        )
        .outcome,
        checker::CheckOutcome::Incomplete
    );

    // 3. Classified secret, untrusted taint sinks (`raw_html`, `url_href`), and privileged wildcard FAIL loudly!
    let bad_binding = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "producer": "paperclip-mount",
            "component": "SettingsPanel",
            "complete": true,
            "provenance": {{
                "inputs": [{{ "path": "SettingsPanel.pcm", "sha256": "sha256:{pcm_sha}" }}]
            }},
            "edges": [
                {{ "from": "vault.apiKey", "to": "SettingsPanel.tokenLabel", "wildcard": false, "privileged": false }},
                {{ "from": "planner.rawMarkdown", "to": "SettingsPanel.previewHtml", "wildcard": false, "privileged": false, "sink": "raw_html" }},
                {{ "from": "planner.rawMarkdown", "to": "SettingsPanel.docLink", "wildcard": false, "privileged": false, "sink": "url_href" }},
                {{ "from": "onDeleteClick", "to": "account.deleteAll", "wildcard": true, "wildcard_pattern": "on * -> *", "privileged": true }}
            ]
        }}"#
    ))
    .unwrap();
    let rep = checker::check_rail(
        &rail,
        &checker::CheckContext {
            binding_evidences: vec![bad_binding],
            provenance_base_dir: Some(dir.clone()),
            ..Default::default()
        },
    );
    assert_eq!(rep.outcome, checker::CheckOutcome::Fail);
    assert!(rep.diagnostics.iter().any(|d| d.code == "RAIL-SECRET-UI"));
    assert_eq!(
        rep.diagnostics.iter().filter(|d| d.code == "RAIL-TAINT-UI-SINK").count(),
        2
    );
    assert!(rep.diagnostics.iter().any(|d| d.code == "RAIL-WILDCARD-PRIVILEGED"));

    // 4. Mandatory mount-to-evidence coverage under strict Wave 4 profile (`require_binding_evidence: true`):
    let ui_ws = json::parse_json(r#"{
        "schema": "ui.manifest.v1",
        "components": {
            "Workspace": { "ports": { "title": { "kind": "prop" } } },
            "OtherPanel": { "ports": { "title": { "kind": "prop" } } }
        }
    }"#).unwrap();
    let mach_ws = json::parse_json(r#"{
        "schema": "machine.manifest.v1",
        "context": "workspace",
        "machines": { "flow": { "states": ["ready"] } },
        "views": { "ui": { "pub": true, "type": "WsUi", "fields": { "title": "string" } } }
    }"#).unwrap();
    let rail_with_mount = parser::parse_rail(r#"
rail ws_app (version: v1, host: "h/v1", mode: closed) {
  mount Workspace to workspace.flow {
    title <- ui.title
  }
}
"#).unwrap();
    // 4a. Missing binding evidence under strict mode -> INCOMPLETE!
    assert_eq!(
        checker::check_rail(
            &rail_with_mount,
            &checker::CheckContext {
                ui_manifests: vec![ui_ws.clone()],
                machine_manifests: vec![mach_ws.clone()],
                require_binding_evidence: true,
                ..Default::default()
            }
        )
        .outcome,
        checker::CheckOutcome::Incomplete
    );
    // 4b. Unrelated component evidence -> INCOMPLETE!
    let unrelated = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "component": "OtherPanel",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "SettingsPanel.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "edges": [{{ "from": "workspace.ui.title", "to": "OtherPanel.title" }}]
        }}"#
    ))
    .unwrap();
    assert_eq!(
        checker::check_rail(
            &rail_with_mount,
            &checker::CheckContext {
                ui_manifests: vec![ui_ws.clone()],
                machine_manifests: vec![mach_ws.clone()],
                binding_evidences: vec![unrelated],
                provenance_base_dir: Some(dir.clone()),
                require_binding_evidence: true,
                ..Default::default()
            }
        )
        .outcome,
        checker::CheckOutcome::Incomplete
    );
    // 4c. Matching component but empty edges for populated mount -> INCOMPLETE!
    let empty_edges = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "component": "Workspace",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "SettingsPanel.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "edges": []
        }}"#
    ))
    .unwrap();
    assert_eq!(
        checker::check_rail(
            &rail_with_mount,
            &checker::CheckContext {
                ui_manifests: vec![ui_ws.clone()],
                machine_manifests: vec![mach_ws.clone()],
                binding_evidences: vec![empty_edges],
                provenance_base_dir: Some(dir.clone()),
                require_binding_evidence: true,
                ..Default::default()
            }
        )
        .outcome,
        checker::CheckOutcome::Incomplete
    );
    // 4d. Matching component with complete non-empty edges & fresh provenance -> PASS!
    let matched_ws = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "component": "Workspace",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "SettingsPanel.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "edges": [{{ "from": "workspace.ui.title", "to": "Workspace.title" }}]
        }}"#
    ))
    .unwrap();
    let rep_ws = checker::check_rail(
        &rail_with_mount,
        &checker::CheckContext {
            ui_manifests: vec![ui_ws],
            machine_manifests: vec![mach_ws],
            binding_evidences: vec![matched_ws],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_ws.outcome, checker::CheckOutcome::Pass, "{:?}", rep_ws.diagnostics);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn binding_evidence_replaces_rail_mounts_for_dead_control_and_ignores_producer_declassified() {
    let dir = std::env::temp_dir().join(format!("airail_wave401_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pcm_path = dir.join("AddStyleForm.pcm");
    let pcm_bytes = b"mount AddStyleForm to styles.flow {\n  title <- ui.title\n  on submit -> styles.createStyle\n}\n";
    std::fs::write(&pcm_path, pcm_bytes).unwrap();
    let pcm_sha = airail_core::sha256::sha256_hex(pcm_bytes);

    let ui = json::parse_json(r#"{
        "schema": "ui.manifest.v1",
        "components": {
            "ParentShell": {
                "ports": {
                    "formSlot": { "kind": "slot" }
                }
            },
            "AddStyleForm": {
                "ports": {
                    "title": { "kind": "prop" },
                    "previewHtml": { "kind": "prop" },
                    "submit": { "kind": "signal", "event": "press", "params": {}, "required": true }
                }
            }
        }
    }"#).unwrap();
    let mach = json::parse_json(r#"{
        "schema": "machine.manifest.v1",
        "context": "styles",
        "in_facts": [{ "name": "createStyle", "fields": {} }],
        "machines": { "flow": { "states": ["ready"] } },
        "views": {
            "ui": { "pub": true, "type": "StylesUi", "fields": { "title": "string", "rawHtml": "string" } }
        }
    }"#).unwrap();
    // Policy-only app.rail with ZERO mount blocks!
    let policy_only_rail = parser::parse_rail(r#"
rail policy_only (version: v1, host: "h/v1", mode: closed) {
  cap {
    taint untrusted: [styles.ui.rawHtml]
  }
}
"#).unwrap();

    // 1. Standalone .pcm evidence wiring the required `submit` signal -> PASS with zero .rail mounts!
    let complete_ev = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "producer": "paperclip-mount",
            "component": "AddStyleForm",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "AddStyleForm.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "mounted_instances": [{{ "instance": "AddStyleForm", "component": "AddStyleForm" }}],
            "edges": [
                {{ "instance": "AddStyleForm", "kind": "prop", "from": "styles.ui.title", "to": "AddStyleForm.title", "wildcard": false, "privileged": false }},
                {{ "instance": "AddStyleForm", "kind": "signal", "from": "AddStyleForm.submit", "to": "styles.createStyle", "wildcard": false, "privileged": false }}
            ]
        }}"#
    )).unwrap();
    let rep_ok = checker::check_rail(
        &policy_only_rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![complete_ev],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_ok.outcome, checker::CheckOutcome::Pass, "{:?}", rep_ok.diagnostics);

    // 2. Omitting the required `submit` signal in .pcm evidence -> FAIL RAIL-DEAD-CONTROL!
    let dead_ev = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "producer": "paperclip-mount",
            "component": "AddStyleForm",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "AddStyleForm.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "edges": [
                {{ "kind": "prop", "from": "styles.ui.title", "to": "AddStyleForm.title", "wildcard": false, "privileged": false }}
            ]
        }}"#
    )).unwrap();
    let rep_dead = checker::check_rail(
        &policy_only_rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![dead_ev],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_dead.outcome, checker::CheckOutcome::Fail, "{:?}", rep_dead.diagnostics);
    assert!(
        rep_dead.diagnostics.iter().any(|d| d.code == "RAIL-DEAD-CONTROL"),
        "expected RAIL-DEAD-CONTROL, got: {:?}",
        rep_dead.diagnostics
    );

    // 3. Required signal misrepresented by a `prop` or `extern` slot edge MUST still fail RAIL-DEAD-CONTROL!
    for wrong_kind in ["prop", "extern"] {
        let wrong_kind_ev = json::parse_json(&format!(
            r#"{{
                "schema": "binding.evidence.v1",
                "producer": "paperclip-mount",
                "component": "AddStyleForm",
                "complete": true,
                "provenance": {{ "inputs": [{{ "path": "AddStyleForm.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
                "edges": [
                    {{ "kind": "{wrong_kind}", "from": "styles.ui.title", "to": "AddStyleForm.submit", "wildcard": false, "privileged": false }}
                ]
            }}"#
        )).unwrap();
        let rep_wk = checker::check_rail(
            &policy_only_rail,
            &checker::CheckContext {
                ui_manifests: vec![ui.clone()],
                machine_manifests: vec![mach.clone()],
                binding_evidences: vec![wrong_kind_ev],
                provenance_base_dir: Some(dir.clone()),
                require_binding_evidence: true,
                ..Default::default()
            },
        );
        assert_eq!(rep_wk.outcome, checker::CheckOutcome::Fail, "{wrong_kind}: {:?}", rep_wk.diagnostics);
        assert!(
            rep_wk.diagnostics.iter().any(|d| d.code == "RAIL-DEAD-CONTROL"),
            "wrong kind '{wrong_kind}' must not satisfy required signal: {:?}",
            rep_wk.diagnostics
        );
    }

    // 4. Signal targeting nonexistent machine fact MUST fail RAIL-MOUNT-EVENT!
    let bad_fact_ev = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "producer": "paperclip-mount",
            "component": "AddStyleForm",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "AddStyleForm.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "edges": [
                {{ "kind": "signal", "from": "AddStyleForm.submit", "to": "styles.nonexistentFact", "wildcard": false, "privileged": false }}
            ]
        }}"#
    )).unwrap();
    let rep_bf = checker::check_rail(
        &policy_only_rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![bad_fact_ev],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_bf.outcome, checker::CheckOutcome::Fail, "{:?}", rep_bf.diagnostics);
    assert!(
        rep_bf.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-EVENT"),
        "expected RAIL-MOUNT-EVENT for unknown fact: {:?}",
        rep_bf.diagnostics
    );

    // 5. Nested mounted instance missing required signals MUST fail RAIL-DEAD-CONTROL!
    let nested_dead_ev = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "producer": "paperclip-mount",
            "component": "ParentShell",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "AddStyleForm.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "mounted_instances": [
                {{ "instance": "ParentShell", "component": "ParentShell" }},
                {{ "instance": "ParentShell.when[formSlot].AddStyleForm", "component": "AddStyleForm" }}
            ],
            "edges": [
                {{ "instance": "ParentShell.when[formSlot].AddStyleForm", "kind": "prop", "from": "styles.ui.title", "to": "AddStyleForm.title", "wildcard": false, "privileged": false }}
            ]
        }}"#
    )).unwrap();
    let rep_nested = checker::check_rail(
        &policy_only_rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![nested_dead_ev],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_nested.outcome, checker::CheckOutcome::Fail, "{:?}", rep_nested.diagnostics);
    assert!(
        rep_nested.diagnostics.iter().any(|d| d.code == "RAIL-DEAD-CONTROL" && d.subject.as_deref() == Some("AddStyleForm")),
        "nested child missing required signal must fail RAIL-DEAD-CONTROL: {:?}",
        rep_nested.diagnostics
    );

    // 6. Unknown component in binding.evidence.v1 MUST fail RAIL-MOUNT-UI!
    let unknown_comp_ev = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "producer": "paperclip-mount",
            "component": "GhostComponent",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "AddStyleForm.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "edges": [
                {{ "kind": "prop", "from": "styles.ui.title", "to": "GhostComponent.title", "wildcard": false, "privileged": false }}
            ]
        }}"#
    )).unwrap();
    let rep_unk = checker::check_rail(
        &policy_only_rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![unknown_comp_ev],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_unk.outcome, checker::CheckOutcome::Fail, "{:?}", rep_unk.diagnostics);
    assert!(
        rep_unk.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-UI"),
        "unknown component in binding.evidence.v1 must fail RAIL-MOUNT-UI: {:?}",
        rep_unk.diagnostics
    );

    // 7. Producer-supplied `declassified: true` on untrusted sink edge MUST be ignored!
    let self_declassified_ev = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "producer": "paperclip-mount",
            "component": "AddStyleForm",
            "complete": true,
            "provenance": {{ "inputs": [{{ "path": "AddStyleForm.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
            "edges": [
                {{ "kind": "prop", "from": "styles.ui.rawHtml", "to": "AddStyleForm.previewHtml", "sink": "raw_html", "declassified": true, "wildcard": false, "privileged": false }},
                {{ "kind": "signal", "from": "AddStyleForm.submit", "to": "styles.createStyle", "wildcard": false, "privileged": false }}
            ]
        }}"#
    )).unwrap();
    let rep_taint = checker::check_rail(
        &policy_only_rail,
        &checker::CheckContext {
            ui_manifests: vec![ui],
            machine_manifests: vec![mach],
            binding_evidences: vec![self_declassified_ev],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_taint.outcome, checker::CheckOutcome::Fail, "{:?}", rep_taint.diagnostics);
    assert!(
        rep_taint.diagnostics.iter().any(|d| d.code == "RAIL-TAINT-UI-SINK"),
        "producer-supplied declassified: true must not bypass RAIL-TAINT-UI-SINK: {:?}",
        rep_taint.diagnostics
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn airail_isolates_documents_validates_endpoints_and_requires_closed_mode_inputs() {
    let dir = std::env::temp_dir().join(format!("airail_wave403_p0a_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pcm_bytes = b"mount Form to app.flow {\n  on a -> doA\n  on b -> doB\n}\n";
    std::fs::write(dir.join("Form.pcm"), pcm_bytes).unwrap();
    let pcm_sha = airail_core::sha256::sha256_hex(pcm_bytes);

    let ui = json::parse_json(r#"{
        "schema": "ui.manifest.v1",
        "components": {
            "Form": {
                "ports": {
                    "a": { "kind": "signal", "required": true },
                    "b": { "kind": "signal", "required": true }
                }
            }
        }
    }"#).unwrap();
    let mach = json::parse_json(r#"{
        "schema": "machine.manifest.v1",
        "context": "app",
        "machines": { "flow": { "states": ["ready"] } },
        "in_facts": [
            { "name": "doA", "fields": {} },
            { "name": "doB", "fields": {} }
        ],
        "views": {}
    }"#).unwrap();
    let rail = parser::parse_rail(r#"rail p (version: v1, host: "h/v1", mode: closed) {}"#).unwrap();

    // 1. Two individually failing evidence docs (React has only `a`, DOM has only `b`) MUST FAIL when combined!
    let react_partial = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "Form",
        "target": "react",
        "complete": true,
        "provenance": {{ "inputs": [{{ "path": "Form.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
        "mounted_instances": [{{ "instance": "Form", "component": "Form" }}],
        "edges": [{{ "instance": "Form", "kind": "signal", "from": "Form.a", "to": "app.doA" }}]
    }}"#)).unwrap();
    let dom_partial = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "Form",
        "target": "dom",
        "complete": true,
        "provenance": {{ "inputs": [{{ "path": "Form.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
        "mounted_instances": [{{ "instance": "Form", "component": "Form" }}],
        "edges": [{{ "instance": "Form", "kind": "signal", "from": "Form.b", "to": "app.doB" }}]
    }}"#)).unwrap();
    let rep_split = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![react_partial, dom_partial],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        ..Default::default()
    });
    assert_eq!(rep_split.outcome, checker::CheckOutcome::Fail, "{:?}", rep_split.diagnostics);
    assert_eq!(
        rep_split.diagnostics.iter().filter(|d| d.code == "RAIL-DEAD-CONTROL").count(),
        2,
        "each partial target document must independently report its missing required signal: {:?}",
        rep_split.diagnostics
    );

    // 2. Endpoint component mismatch (`Ghost.b` on instance `Form`) MUST FAIL (not credit `Form.b`)!
    let mismatched_ep = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "Form",
        "target": "dom",
        "complete": true,
        "provenance": {{ "inputs": [{{ "path": "Form.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
        "mounted_instances": [{{ "instance": "Form", "component": "Form" }}],
        "edges": [
            {{ "instance": "Form", "kind": "signal", "from": "Form.a", "to": "app.doA" }},
            {{ "instance": "Form", "kind": "signal", "from": "Ghost.b", "to": "app.doB" }}
        ]
    }}"#)).unwrap();
    let rep_ep = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![mismatched_ep],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        ..Default::default()
    });
    assert_eq!(rep_ep.outcome, checker::CheckOutcome::Fail, "{:?}", rep_ep.diagnostics);
    assert!(rep_ep.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-UI"), "{:?}", rep_ep.diagnostics);
    assert!(rep_ep.diagnostics.iter().any(|d| d.code == "RAIL-DEAD-CONTROL"), "{:?}", rep_ep.diagnostics);

    // 3. Unknown root component hiding behind valid `mounted_instances` MUST FAIL RAIL-MOUNT-UI!
    let ghost_root = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "GhostRoot",
        "complete": true,
        "provenance": {{ "inputs": [{{ "path": "Form.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
        "mounted_instances": [{{ "instance": "Form", "component": "Form" }}],
        "edges": [
            {{ "instance": "Form", "kind": "signal", "from": "Form.a", "to": "app.doA" }},
            {{ "instance": "Form", "kind": "signal", "from": "Form.b", "to": "app.doB" }}
        ]
    }}"#)).unwrap();
    let rep_gr = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![ghost_root],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        ..Default::default()
    });
    assert_eq!(rep_gr.outcome, checker::CheckOutcome::Fail, "{:?}", rep_gr.diagnostics);
    assert!(rep_gr.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-UI"), "{:?}", rep_gr.diagnostics);

    // 4. Malformed `mounted_instances: [{}]` MUST produce RAIL-BINDING-INCOMPLETE!
    let malformed_inst = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "Form",
        "complete": true,
        "provenance": {{ "inputs": [{{ "path": "Form.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
        "mounted_instances": [{{}}],
        "edges": []
    }}"#)).unwrap();
    let rep_mi = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![malformed_inst],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        ..Default::default()
    });
    assert!(rep_mi.diagnostics.iter().any(|d| d.code == "RAIL-BINDING-INCOMPLETE"), "{:?}", rep_mi.diagnostics);

    // 5. Policy-only rail with `--require-binding-evidence` and ZERO evidence docs -> INCOMPLETE!
    let rep_zero = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![],
        require_binding_evidence: true,
        ..Default::default()
    });
    assert_eq!(rep_zero.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_zero.diagnostics);

    // 6. Closed-mode evidence without `--ui` or `--machine` -> INCOMPLETE!
    let valid_ev = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "Form",
        "complete": true,
        "provenance": {{ "inputs": [{{ "path": "Form.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
        "mounted_instances": [{{ "instance": "Form", "component": "Form" }}],
        "edges": [
            {{ "instance": "Form", "kind": "signal", "from": "Form.a", "to": "app.doA" }},
            {{ "instance": "Form", "kind": "signal", "from": "Form.b", "to": "app.doB" }}
        ]
    }}"#)).unwrap();
    let rep_no_ui = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![valid_ev.clone()],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        ..Default::default()
    });
    assert_eq!(rep_no_ui.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_no_ui.diagnostics);
    let rep_no_mach = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![],
        binding_evidences: vec![valid_ev.clone()],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        ..Default::default()
    });
    assert_eq!(rep_no_mach.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_no_mach.diagnostics);

    // 7. P0.1: Split React + DOM partial evidence MUST STILL FAIL even with an inline `.rail` mount!
    let rail_inline = parser::parse_rail(
        r#"rail p (version: v1, host: "h/v1", mode: closed) { mount Form to app.flow {} }"#,
    ).unwrap();
    let react_p = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "Form",
        "target": "react",
        "complete": true,
        "provenance": {{ "inputs": [{{ "path": "Form.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
        "mounted_instances": [{{ "instance": "Form", "component": "Form" }}],
        "edges": [{{ "instance": "Form", "kind": "signal", "from": "Form.a", "to": "app.doA" }}]
    }}"#)).unwrap();
    let dom_p = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "Form",
        "target": "dom",
        "complete": true,
        "provenance": {{ "inputs": [{{ "path": "Form.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
        "mounted_instances": [{{ "instance": "Form", "component": "Form" }}],
        "edges": [{{ "instance": "Form", "kind": "signal", "from": "Form.b", "to": "app.doB" }}]
    }}"#)).unwrap();
    let rep_inline_split = checker::check_rail(&rail_inline, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![react_p, dom_p],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        ..Default::default()
    });
    assert_eq!(rep_inline_split.outcome, checker::CheckOutcome::Fail, "{:?}", rep_inline_split.diagnostics);
    assert!(rep_inline_split.diagnostics.iter().any(|d| d.code == "RAIL-DEAD-CONTROL"), "{:?}", rep_inline_split.diagnostics);

    // 8. P0.2: Conflicting root identity (`component: "GhostRoot"` + `mounted_instances: [{ instance: "GhostRoot", component: "Form" }]`) MUST FAIL!
    let conflicting_root = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "GhostRoot",
        "complete": true,
        "provenance": {{ "inputs": [{{ "path": "Form.pcm", "sha256": "sha256:{pcm_sha}" }}] }},
        "mounted_instances": [{{ "instance": "GhostRoot", "component": "Form" }}],
        "edges": [
            {{ "instance": "GhostRoot", "kind": "signal", "from": "Form.a", "to": "app.doA" }},
            {{ "instance": "GhostRoot", "kind": "signal", "from": "Form.b", "to": "app.doB" }}
        ]
    }}"#)).unwrap();
    let rep_conflict = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![conflicting_root],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        ..Default::default()
    });
    assert_eq!(rep_conflict.outcome, checker::CheckOutcome::Fail, "{:?}", rep_conflict.diagnostics);
    assert!(rep_conflict.diagnostics.iter().any(|d| d.code == "RAIL-MOUNT-UI"), "{:?}", rep_conflict.diagnostics);

    // 9. P0.3: Empty usable UI components or empty usable machine contexts MUST return INCOMPLETE!
    let empty_ui = json::parse_json(r#"{ "schema": "ui.manifest.v1", "components": {} }"#).unwrap();
    let empty_mach = json::parse_json(r#"{ "schema": "machine.manifest.v1" }"#).unwrap();
    let rep_empty_ui = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![empty_ui],
        machine_manifests: vec![mach],
        binding_evidences: vec![valid_ev.clone()],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        ..Default::default()
    });
    assert_eq!(rep_empty_ui.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_empty_ui.diagnostics);
    let rep_empty_mach = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui],
        machine_manifests: vec![empty_mach],
        binding_evidences: vec![valid_ev],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        ..Default::default()
    });
    assert_eq!(rep_empty_mach.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_empty_mach.diagnostics);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wave4_expected_pcm_multi_mount_siblings_and_output_provenance_close_tamper_gaps() {
    let dir = std::env::temp_dir().join(format!("airail-wave4-hardening-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let pcm_a_bytes = b"mount FormA <- app {}\nmount BannerA <- app {}\n";
    let pcm_b_bytes = b"mount FormB <- app {}\n";
    let mount_a_bytes = b"// emitted mount A\nexport function FormAMount() {}\n";
    let mount_b_bytes = b"// emitted mount B\nexport function FormBMount() {}\n";
    std::fs::write(dir.join("a.pcm"), pcm_a_bytes).unwrap();
    std::fs::write(dir.join("b.pcm"), pcm_b_bytes).unwrap();
    std::fs::write(dir.join("a.mount.tsx"), mount_a_bytes).unwrap();
    std::fs::write(dir.join("b.mount.tsx"), mount_b_bytes).unwrap();

    let sha_a = airail_core::sha256::sha256_hex(pcm_a_bytes);
    let sha_b = airail_core::sha256::sha256_hex(pcm_b_bytes);
    let sha_ma = airail_core::sha256::sha256_hex(mount_a_bytes);
    let sha_mb = airail_core::sha256::sha256_hex(mount_b_bytes);

    let rail = parser::parse_rail(r#"
rail policy_only (version: v1, mode: closed) {
  layers [ui]
}
"#).unwrap();
    let ui = json::parse_json(r#"{
        "schema": "ui.manifest.v1",
        "components": {
            "FormA":   { "ports": { "submit":  { "kind": "signal", "required": true } } },
            "BannerA": { "ports": { "dismiss": { "kind": "signal", "required": true } } },
            "FormB":   { "ports": { "save":    { "kind": "signal", "required": true } } }
        }
    }"#).unwrap();
    let mach = json::parse_json(r#"{
        "schema": "machine.manifest.v1",
        "context": "app",
        "machines": { "flow": { "states": ["ready"] } },
        "in_facts": [
            { "name": "doSubmit", "fields": {} },
            { "name": "doDismiss", "fields": {} },
            { "name": "doSave", "fields": {} }
        ],
        "views": {}
    }"#).unwrap();

    let ev_form_a = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "FormA",
        "target": "react",
        "complete": true,
        "pcm_components": ["FormA", "BannerA"],
        "provenance": {{
            "inputs": [{{ "path": "a.pcm", "sha256": "sha256:{sha_a}" }}],
            "outputs": [{{ "path": "a.mount.tsx", "sha256": "sha256:{sha_ma}" }}]
        }},
        "mounted_instances": [{{ "instance": "FormA", "component": "FormA" }}],
        "edges": [{{ "instance": "FormA", "kind": "signal", "from": "FormA.submit", "to": "app.doSubmit" }}]
    }}"#)).unwrap();
    let ev_banner_a = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "BannerA",
        "target": "react",
        "complete": true,
        "pcm_components": ["FormA", "BannerA"],
        "provenance": {{
            "inputs": [{{ "path": "a.pcm", "sha256": "sha256:{sha_a}" }}],
            "outputs": [{{ "path": "a.mount.tsx", "sha256": "sha256:{sha_ma}" }}]
        }},
        "mounted_instances": [{{ "instance": "BannerA", "component": "BannerA" }}],
        "edges": [{{ "instance": "BannerA", "kind": "signal", "from": "BannerA.dismiss", "to": "app.doDismiss" }}]
    }}"#)).unwrap();
    let ev_form_b = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "FormB",
        "target": "react",
        "complete": true,
        "pcm_components": ["FormB"],
        "provenance": {{
            "inputs": [{{ "path": "b.pcm", "sha256": "sha256:{sha_b}" }}],
            "outputs": [{{ "path": "b.mount.tsx", "sha256": "sha256:{sha_mb}" }}]
        }},
        "mounted_instances": [{{ "instance": "FormB", "component": "FormB" }}],
        "edges": [{{ "instance": "FormB", "kind": "signal", "from": "FormB.save", "to": "app.doSave" }}]
    }}"#)).unwrap();

    // 1. All 3 evidence files present + outputs untampered -> PASS
    let rep_ok = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![ev_form_a.clone(), ev_banner_a.clone(), ev_form_b.clone()],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        expected_pcm_files: vec![dir.join("a.pcm"), dir.join("b.pcm")],
        require_output_provenance: true,
        ..Default::default()
    });
    assert_eq!(rep_ok.outcome, checker::CheckOutcome::Pass, "{:?}", rep_ok.diagnostics);

    // 2. Drop b.pcm's evidence -> INCOMPLETE (RAIL-BINDING-INCOMPLETE)
    let rep_drop_pcm = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![ev_form_a.clone(), ev_banner_a.clone()],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        expected_pcm_files: vec![dir.join("a.pcm"), dir.join("b.pcm")],
        require_output_provenance: true,
        ..Default::default()
    });
    assert_eq!(rep_drop_pcm.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_drop_pcm.diagnostics);
    assert!(rep_drop_pcm.diagnostics.iter().any(|d| d.code == "RAIL-BINDING-INCOMPLETE" && d.message.contains("b.pcm")), "{:?}", rep_drop_pcm.diagnostics);

    // 3. Drop 1 of 2 sibling mounts from multi-mount a.pcm (drop BannerA) -> INCOMPLETE
    let rep_drop_sib = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![ev_form_a.clone(), ev_form_b.clone()],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        expected_pcm_files: vec![dir.join("a.pcm"), dir.join("b.pcm")],
        require_output_provenance: true,
        ..Default::default()
    });
    assert_eq!(rep_drop_sib.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_drop_sib.diagnostics);
    assert!(rep_drop_sib.diagnostics.iter().any(|d| d.code == "RAIL-BINDING-INCOMPLETE" && d.message.contains("BannerA")), "{:?}", rep_drop_sib.diagnostics);

    // 4. Tamper 1 byte in a.mount.tsx on disk -> INCOMPLETE (RAIL-PROVENANCE-STALE)
    std::fs::write(dir.join("a.mount.tsx"), b"// TAMPERED mount A\nexport function FormAMount() {}\n").unwrap();
    let rep_tamper = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![ev_form_a.clone(), ev_banner_a.clone(), ev_form_b.clone()],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        expected_pcm_files: vec![dir.join("a.pcm"), dir.join("b.pcm")],
        require_output_provenance: true,
        ..Default::default()
    });
    assert_eq!(rep_tamper.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_tamper.diagnostics);
    assert!(rep_tamper.diagnostics.iter().any(|d| d.code == "RAIL-PROVENANCE-STALE" && d.message.contains("a.mount.tsx")), "{:?}", rep_tamper.diagnostics);

    // 5. Missing provenance.outputs when require_output_provenance=true -> INCOMPLETE
    std::fs::write(dir.join("a.mount.tsx"), mount_a_bytes).unwrap();
    let ev_no_out = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "FormB",
        "target": "react",
        "complete": true,
        "provenance": {{ "inputs": [{{ "path": "b.pcm", "sha256": "sha256:{sha_b}" }}] }},
        "mounted_instances": [{{ "instance": "FormB", "component": "FormB" }}],
        "edges": [{{ "instance": "FormB", "kind": "signal", "from": "FormB.save", "to": "app.doSave" }}]
    }}"#)).unwrap();
    let rep_no_out = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![ev_form_a.clone(), ev_banner_a.clone(), ev_no_out],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        expected_pcm_files: vec![dir.join("a.pcm"), dir.join("b.pcm")],
        require_output_provenance: true,
        ..Default::default()
    });
    assert_eq!(rep_no_out.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_no_out.diagnostics);
    assert!(rep_no_out.diagnostics.iter().any(|d| d.code == "RAIL-BINDING-INCOMPLETE" && d.message.contains("output provenance")), "{:?}", rep_no_out.diagnostics);

    // 6. require_output_provenance=true with 0 bindings -> INCOMPLETE
    let rep_zero = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![],
        provenance_base_dir: Some(dir.clone()),
        require_output_provenance: true,
        ..Default::default()
    });
    assert_eq!(rep_zero.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_zero.diagnostics);

    // 7. Arbitrary unrelated file in provenance.outputs (not a matching .mount.tsx) -> INCOMPLETE
    let unrelated_bytes = b"[package]\nname = \"dummy\"\n";
    std::fs::write(dir.join("Cargo.toml"), unrelated_bytes).unwrap();
    let sha_cargo = airail_core::sha256::sha256_hex(unrelated_bytes);
    let ev_bad_out = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "FormB",
        "target": "react",
        "complete": true,
        "provenance": {{
            "inputs": [{{ "path": "b.pcm", "sha256": "sha256:{sha_b}" }}],
            "outputs": [{{ "path": "Cargo.toml", "sha256": "sha256:{sha_cargo}" }}]
        }},
        "mounted_instances": [{{ "instance": "FormB", "component": "FormB" }}],
        "edges": [{{ "instance": "FormB", "kind": "signal", "from": "FormB.save", "to": "app.doSave" }}]
    }}"#)).unwrap();
    let rep_bad_out = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![ev_form_a.clone(), ev_banner_a.clone(), ev_bad_out],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        expected_pcm_files: vec![dir.join("a.pcm"), dir.join("b.pcm")],
        require_output_provenance: true,
        ..Default::default()
    });
    assert_eq!(rep_bad_out.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_bad_out.diagnostics);
    assert!(rep_bad_out.diagnostics.iter().any(|d| d.code == "RAIL-BINDING-INCOMPLETE" && d.message.contains("b.mount.tsx")), "{:?}", rep_bad_out.diagnostics);

    // 8. One binding listing TWO `.pcm` files cannot cover both expected_pcm files -> INCOMPLETE
    let ev_multi_pcm = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "FormA",
        "target": "react",
        "complete": true,
        "provenance": {{
            "inputs": [
                {{ "path": "a.pcm", "sha256": "sha256:{sha_a}" }},
                {{ "path": "b.pcm", "sha256": "sha256:{sha_b}" }}
            ],
            "outputs": [{{ "path": "a.mount.tsx", "sha256": "sha256:{sha_ma}" }}]
        }},
        "mounted_instances": [{{ "instance": "FormA", "component": "FormA" }}],
        "edges": [{{ "instance": "FormA", "kind": "signal", "from": "FormA.submit", "to": "app.doSubmit" }}]
    }}"#)).unwrap();
    let rep_multi_pcm = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![ev_multi_pcm],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        expected_pcm_files: vec![dir.join("a.pcm"), dir.join("b.pcm")],
        require_output_provenance: true,
        ..Default::default()
    });
    assert_eq!(rep_multi_pcm.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_multi_pcm.diagnostics);
    assert!(rep_multi_pcm.diagnostics.iter().any(|d| d.code == "RAIL-BINDING-INCOMPLETE" && d.message.contains("single owning `.pcm`")), "{:?}", rep_multi_pcm.diagnostics);

    // 9. Equivalent relative paths (`./a.pcm` vs `a.pcm`) canonicalize to the SAME sibling group -> PASS
    let ev_banner_rel = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "BannerA",
        "target": "react",
        "complete": true,
        "pcm_components": ["FormA", "BannerA"],
        "provenance": {{
            "inputs": [{{ "path": "./a.pcm", "sha256": "sha256:{sha_a}" }}],
            "outputs": [{{ "path": "a.mount.tsx", "sha256": "sha256:{sha_ma}" }}]
        }},
        "mounted_instances": [{{ "instance": "BannerA", "component": "BannerA" }}],
        "edges": [{{ "instance": "BannerA", "kind": "signal", "from": "BannerA.dismiss", "to": "app.doDismiss" }}]
    }}"#)).unwrap();
    let rep_rel_sib = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui.clone()],
        machine_manifests: vec![mach.clone()],
        binding_evidences: vec![ev_form_a.clone(), ev_banner_rel, ev_form_b.clone()],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        expected_pcm_files: vec![dir.join("a.pcm"), dir.join("b.pcm")],
        require_output_provenance: true,
        ..Default::default()
    });
    assert_eq!(rep_rel_sib.outcome, checker::CheckOutcome::Pass, "{:?}", rep_rel_sib.diagnostics);

    // 10. Inconsistent / omitted `pcm_components` on a sibling in the same `.pcm` group -> INCOMPLETE
    let ev_banner_no_sib = json::parse_json(&format!(r#"{{
        "schema": "binding.evidence.v1",
        "component": "BannerA",
        "target": "react",
        "complete": true,
        "provenance": {{
            "inputs": [{{ "path": "a.pcm", "sha256": "sha256:{sha_a}" }}],
            "outputs": [{{ "path": "a.mount.tsx", "sha256": "sha256:{sha_ma}" }}]
        }},
        "mounted_instances": [{{ "instance": "BannerA", "component": "BannerA" }}],
        "edges": [{{ "instance": "BannerA", "kind": "signal", "from": "BannerA.dismiss", "to": "app.doDismiss" }}]
    }}"#)).unwrap();
    let rep_inconsistent = checker::check_rail(&rail, &checker::CheckContext {
        ui_manifests: vec![ui],
        machine_manifests: vec![mach],
        binding_evidences: vec![ev_form_a, ev_banner_no_sib, ev_form_b],
        provenance_base_dir: Some(dir.clone()),
        require_binding_evidence: true,
        expected_pcm_files: vec![dir.join("a.pcm"), dir.join("b.pcm")],
        require_output_provenance: true,
        ..Default::default()
    });
    assert_eq!(rep_inconsistent.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_inconsistent.diagnostics);
    assert!(rep_inconsistent.diagnostics.iter().any(|d| d.code == "RAIL-BINDING-INCOMPLETE" && d.message.contains("inconsistent or missing `pcm_components`")), "{:?}", rep_inconsistent.diagnostics);

    // 11. Workspace evidence merge is order-independent for empty outputs AND null inputs!
    let ws_valid = json::parse_json(&format!(
        r#"{{"schema":"workspace.evidence.v1","packages":[],"provenance":{{"outputs":[{{"path":"Cargo.toml","sha256":"sha256:{sha_cargo}"}}]}}}}"#
    )).unwrap();
    let ws_empty_out = json::parse_json(r#"{"schema":"workspace.evidence.v1","packages":[],"provenance":{"outputs":[]}}"#).unwrap();
    for (first, second) in [
        (ws_valid.clone(), ws_empty_out.clone()),
        (ws_empty_out, ws_valid),
    ] {
        let merged = airail_core::workspace::merge_workspace_evidence(Some(first), second);
        let rep_ws = checker::check_rail(&rail, &checker::CheckContext {
            workspace_evidence: Some(merged),
            provenance_base_dir: Some(dir.clone()),
            ..Default::default()
        });
        assert_eq!(rep_ws.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_ws.diagnostics);
    }
    let ws_null_in = json::parse_json(r#"{"schema":"workspace.evidence.v1","packages":[],"provenance":{"inputs":null}}"#).unwrap();
    let ws_stale_in = json::parse_json(r#"{"schema":"workspace.evidence.v1","packages":[],"provenance":{"inputs":[{"path":"Cargo.toml","sha256":"0"}]}}"#).unwrap();
    for (first, second) in [
        (ws_null_in.clone(), ws_stale_in.clone()),
        (ws_stale_in, ws_null_in),
    ] {
        let merged = airail_core::workspace::merge_workspace_evidence(Some(first), second);
        let rep_ws = checker::check_rail(&rail, &checker::CheckContext {
            workspace_evidence: Some(merged),
            provenance_base_dir: Some(dir.clone()),
            ..Default::default()
        });
        assert_eq!(rep_ws.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_ws.diagnostics);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multifile_pcm_source_provenance_enforces_freshness_ownership_and_expected_pcm_boundaries() {
    let dir = std::env::temp_dir().join(format!("airail-multifile-pcm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mounts_dir = dir.join("mounts");
    let zen_dir = mounts_dir.join("zen");
    let nested_dir = zen_dir.join("nested");
    std::fs::create_dir_all(&nested_dir).unwrap();

    // Owning root `.pcm` + 3 fragment-only `.pcm` files (including tricky `to mount.flow`,
    // `as mount`, and comments/strings mentioning `mount`).
    let zen_pcm_bytes = br#"
import "./zen/chat.pcm" as ChatPanel
import "./zen/sidebar.pcm" as SidebarPanel

mount ZenWindow to app.flow, mount.flow {
  mount ChatPanel at chatSlot
  mount SidebarPanel at sidebarSlot
}
"#;
    let chat_pcm_bytes = br#"
// mount FakeCommentRoot to app.flow {}
/* mount FakeBlockCommentRoot to app.flow {} */
import "./nested/row.pcm" as mount

submount ChatPanel: ZenChatColumn to mount.flow {
  title <- "mount FakeStringRoot {}"
  on send -> app.sendMessage
  mount mount at rowSlot
}
"#;
    let row_pcm_bytes = b"submount RowItem: ChatRow {\n  on open -> app.openRow\n}\n";
    let sidebar_pcm_bytes = b"submount SidebarPanel: ZenSidebar {\n  on select -> app.selectItem\n}\n";
    let zen_out_bytes = b"// emitted zen mount\nexport function mountZenWindowDom() {}\n";

    std::fs::write(mounts_dir.join("zen.pcm"), zen_pcm_bytes).unwrap();
    std::fs::write(zen_dir.join("chat.pcm"), chat_pcm_bytes).unwrap();
    std::fs::write(nested_dir.join("row.pcm"), row_pcm_bytes).unwrap();
    std::fs::write(zen_dir.join("sidebar.pcm"), sidebar_pcm_bytes).unwrap();
    std::fs::write(dir.join("zen.mount.dom.ts"), zen_out_bytes).unwrap();

    let sha_zen = airail_core::sha256::sha256_hex(zen_pcm_bytes);
    let sha_chat = airail_core::sha256::sha256_hex(chat_pcm_bytes);
    let sha_row = airail_core::sha256::sha256_hex(row_pcm_bytes);
    let sha_sidebar = airail_core::sha256::sha256_hex(sidebar_pcm_bytes);
    let sha_out = airail_core::sha256::sha256_hex(zen_out_bytes);

    let rail = parser::parse_rail(
        r#"
rail zen_policy (version: v1, mode: closed) {
  layers [ui]
}
"#,
    )
    .unwrap();
    let ui = json::parse_json(
        r#"{
        "schema": "ui.manifest.v1",
        "components": {
            "ZenWindow":     { "ports": { "chatSlot": { "kind": "slot" }, "sidebarSlot": { "kind": "slot" } } },
            "ZenChatColumn": { "ports": { "send": { "kind": "signal", "required": true } } },
            "ZenSidebar":    { "ports": { "select": { "kind": "signal", "required": true } } },
            "ChatRow":       { "ports": { "open": { "kind": "signal", "required": true } } }
        }
    }"#,
    )
    .unwrap();
    let mach = json::parse_json(
        r#"{
        "schema": "machine.manifest.v1",
        "context": "app",
        "machines": { "flow": { "states": ["ready"] } },
        "in_facts": [
            { "name": "sendMessage", "fields": {} },
            { "name": "selectItem", "fields": {} },
            { "name": "openRow", "fields": {} }
        ],
        "views": {}
    }"#,
    )
    .unwrap();

    let make_valid_ev = || {
        json::parse_json(&format!(
            r#"{{
                "schema": "binding.evidence.v1",
                "producer": "paperclip-mount",
                "source": "mounts/zen.pcm",
                "component": "ZenWindow",
                "target": "dom",
                "complete": true,
                "pcm_components": ["ZenWindow"],
                "provenance": {{
                    "inputs": [
                        {{ "path": "mounts/zen.pcm", "sha256": "sha256:{sha_zen}" }},
                        {{ "path": "mounts/zen/chat.pcm", "sha256": "sha256:{sha_chat}" }},
                        {{ "path": "mounts/zen/nested/row.pcm", "sha256": "sha256:{sha_row}" }},
                        {{ "path": "mounts/zen/sidebar.pcm", "sha256": "sha256:{sha_sidebar}" }}
                    ],
                    "outputs": [
                        {{ "path": "zen.mount.dom.ts", "sha256": "sha256:{sha_out}" }}
                    ]
                }},
                "mounted_instances": [
                    {{ "instance": "ZenWindow", "component": "ZenWindow" }},
                    {{ "instance": "ZenWindow.chatSlot.ZenChatColumn", "component": "ZenChatColumn" }},
                    {{ "instance": "ZenWindow.chatSlot.ZenChatColumn.rowSlot.ChatRow", "component": "ChatRow" }},
                    {{ "instance": "ZenWindow.sidebarSlot.ZenSidebar", "component": "ZenSidebar" }}
                ],
                "edges": [
                    {{ "instance": "ZenWindow.chatSlot.ZenChatColumn", "kind": "signal", "from": "ZenChatColumn.send", "to": "app.sendMessage" }},
                    {{ "instance": "ZenWindow.chatSlot.ZenChatColumn.rowSlot.ChatRow", "kind": "signal", "from": "ChatRow.open", "to": "app.openRow" }},
                    {{ "instance": "ZenWindow.sidebarSlot.ZenSidebar", "kind": "signal", "from": "ZenSidebar.select", "to": "app.selectItem" }}
                ]
            }}"#
        ))
        .unwrap()
    };

    let all_expected_pcms = vec![
        mounts_dir.join("zen.pcm"),
        zen_dir.join("chat.pcm"),
        nested_dir.join("row.pcm"),
        zen_dir.join("sidebar.pcm"),
    ];

    // 1. Valid multi-file binding.evidence.v1 (`source` + flat `provenance.inputs` +
    //    `--require-binding-evidence` + `--require-output-provenance` + `--expected-pcm`) -> PASS
    let rep_ok = checker::check_rail(
        &rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![make_valid_ev()],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            expected_pcm_files: all_expected_pcms.clone(),
            require_output_provenance: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_ok.outcome, checker::CheckOutcome::Pass, "{:?}", rep_ok.diagnostics);

    // 2. Tampering 1 byte in an imported fragment `.pcm` on disk -> INCOMPLETE (RAIL-PROVENANCE-STALE)
    let mut tampered_sidebar = sidebar_pcm_bytes.to_vec();
    tampered_sidebar.push(b' ');
    std::fs::write(zen_dir.join("sidebar.pcm"), &tampered_sidebar).unwrap();
    let rep_tamper = checker::check_rail(
        &rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![make_valid_ev()],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            expected_pcm_files: all_expected_pcms.clone(),
            require_output_provenance: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_tamper.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_tamper.diagnostics);
    assert!(
        rep_tamper
            .diagnostics
            .iter()
            .any(|d| d.code == "RAIL-PROVENANCE-STALE" && d.message.contains("sidebar.pcm")),
        "{:?}",
        rep_tamper.diagnostics
    );
    assert!(
        rep_tamper.diagnostics.iter().all(|d| d.code == "RAIL-PROVENANCE-STALE"),
        "tampering 1 byte should report clean RAIL-PROVENANCE-STALE: {:?}",
        rep_tamper.diagnostics
    );
    std::fs::write(zen_dir.join("sidebar.pcm"), sidebar_pcm_bytes).unwrap();

    // 3. Deleting an imported fragment `.pcm` on disk -> INCOMPLETE (RAIL-PROVENANCE-STALE)
    std::fs::remove_file(nested_dir.join("row.pcm")).unwrap();
    let rep_deleted = checker::check_rail(
        &rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![make_valid_ev()],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            require_output_provenance: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_deleted.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_deleted.diagnostics);
    assert!(
        rep_deleted
            .diagnostics
            .iter()
            .any(|d| d.code == "RAIL-PROVENANCE-STALE" && d.message.contains("row.pcm")),
        "{:?}",
        rep_deleted.diagnostics
    );
    std::fs::write(nested_dir.join("row.pcm"), row_pcm_bytes).unwrap();

    // 4. Legacy multi-`.pcm` evidence WITHOUT `source` -> still INCOMPLETE (`ambiguous_pcm_owner`)
    let ev_no_source_multi = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "component": "ZenWindow",
            "target": "dom",
            "complete": true,
            "pcm_components": ["ZenWindow"],
            "provenance": {{
                "inputs": [
                    {{ "path": "mounts/zen.pcm", "sha256": "sha256:{sha_zen}" }},
                    {{ "path": "mounts/zen/sidebar.pcm", "sha256": "sha256:{sha_sidebar}" }}
                ],
                "outputs": [{{ "path": "zen.mount.dom.ts", "sha256": "sha256:{sha_out}" }}]
            }},
            "mounted_instances": [{{ "instance": "ZenWindow", "component": "ZenWindow" }}],
            "edges": []
        }}"#
    ))
    .unwrap();
    let rep_ambig = checker::check_rail(
        &rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![ev_no_source_multi],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_ambig.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_ambig.diagnostics);
    assert!(
        rep_ambig.diagnostics.iter().any(|d| {
            d.code == "RAIL-BINDING-INCOMPLETE"
                && d.evidence.as_deref() == Some("binding:ZenWindow:ambiguous_pcm_owner")
        }),
        "{:?}",
        rep_ambig.diagnostics
    );

    // 5a. Spoofing a real root `.pcm` (declaring top-level `mount ...`) into another binding's
    //     `provenance.inputs` under `--expected-pcm` -> INCOMPLETE (spoofing blocked).
    let real_root_bytes = b"mount OtherRoot to app.flow {\n  on send -> app.sendMessage\n}\n";
    let hybrid_bytes = b"submount SharedSub: ZenSidebar {\n  on select -> app.selectItem\n}\nmount HybridRoot to app.flow {}\n";
    let malformed_frag_bytes = b"submount Broken: ZenSidebar {\n  title <- ui.t\nmount HiddenRoot to app.flow {}\n";
    std::fs::write(mounts_dir.join("other.pcm"), real_root_bytes).unwrap();
    std::fs::write(mounts_dir.join("hybrid.pcm"), hybrid_bytes).unwrap();
    std::fs::write(mounts_dir.join("broken.pcm"), malformed_frag_bytes).unwrap();
    let sha_other = airail_core::sha256::sha256_hex(real_root_bytes);
    let sha_hybrid = airail_core::sha256::sha256_hex(hybrid_bytes);
    let sha_broken = airail_core::sha256::sha256_hex(malformed_frag_bytes);

    for (spoof_name, spoof_sha) in [
        ("other.pcm", &sha_other),
        ("hybrid.pcm", &sha_hybrid),
        ("broken.pcm", &sha_broken),
    ] {
        let ev_spoof = json::parse_json(&format!(
            r#"{{
                "schema": "binding.evidence.v1",
                "source": "mounts/zen.pcm",
                "component": "ZenWindow",
                "target": "dom",
                "complete": true,
                "pcm_components": ["ZenWindow"],
                "provenance": {{
                    "inputs": [
                        {{ "path": "mounts/zen.pcm", "sha256": "sha256:{sha_zen}" }},
                        {{ "path": "mounts/zen/chat.pcm", "sha256": "sha256:{sha_chat}" }},
                        {{ "path": "mounts/zen/nested/row.pcm", "sha256": "sha256:{sha_row}" }},
                        {{ "path": "mounts/zen/sidebar.pcm", "sha256": "sha256:{sha_sidebar}" }},
                        {{ "path": "mounts/{spoof_name}", "sha256": "sha256:{spoof_sha}" }}
                    ],
                    "outputs": [{{ "path": "zen.mount.dom.ts", "sha256": "sha256:{sha_out}" }}]
                }},
                "mounted_instances": [{{ "instance": "ZenWindow", "component": "ZenWindow" }}],
                "edges": []
            }}"#
        ))
        .unwrap();
        let mut expected = all_expected_pcms.clone();
        expected.push(mounts_dir.join(spoof_name));
        let rep_spoof = checker::check_rail(
            &rail,
            &checker::CheckContext {
                ui_manifests: vec![ui.clone()],
                machine_manifests: vec![mach.clone()],
                binding_evidences: vec![ev_spoof],
                provenance_base_dir: Some(dir.clone()),
                require_binding_evidence: true,
                expected_pcm_files: expected,
                require_output_provenance: true,
                ..Default::default()
            },
        );
        assert_eq!(rep_spoof.outcome, checker::CheckOutcome::Incomplete, "{spoof_name}: {:?}", rep_spoof.diagnostics);
        assert!(
            rep_spoof.diagnostics.iter().any(|d| {
                d.code == "RAIL-BINDING-INCOMPLETE"
                    && d.evidence
                        .as_deref()
                        .map(|e| e.starts_with("expected_pcm:missing:") && e.contains(spoof_name))
                        .unwrap_or(false)
            }),
            "{spoof_name} must not bypass --expected-pcm as a fragment: {:?}",
            rep_spoof.diagnostics
        );
    }

    // 6. Orphan fragment-only `.pcm` in `mounts/` (not listed in any root binding's
    //    `provenance.inputs`) -> INCOMPLETE (`expected_pcm:missing`)
    std::fs::write(zen_dir.join("orphan.pcm"), b"submount Orphan: ZenSidebar {}\n").unwrap();
    let mut expected_with_orphan = all_expected_pcms.clone();
    expected_with_orphan.push(zen_dir.join("orphan.pcm"));
    let rep_orphan = checker::check_rail(
        &rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![make_valid_ev()],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            expected_pcm_files: expected_with_orphan,
            require_output_provenance: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_orphan.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_orphan.diagnostics);
    assert!(
        rep_orphan
            .diagnostics
            .iter()
            .any(|d| d.code == "RAIL-BINDING-INCOMPLETE" && d.message.contains("orphan.pcm")),
        "{:?}",
        rep_orphan.diagnostics
    );

    // 7. Invalid `source` values (non-string, null, empty, non-`.pcm`, escaping `..`) -> INCOMPLETE
    for bad_source_json in [
        "123",
        "null",
        r#""""#,
        r#""ui.manifest.v1.json""#,
        r#""../outside.pcm""#,
    ] {
        let ev_bad_source = json::parse_json(&format!(
            r#"{{
                "schema": "binding.evidence.v1",
                "source": {bad_source_json},
                "component": "ZenWindow",
                "target": "dom",
                "complete": true,
                "provenance": {{
                    "inputs": [{{ "path": "mounts/zen.pcm", "sha256": "sha256:{sha_zen}" }}]
                }},
                "mounted_instances": [{{ "instance": "ZenWindow", "component": "ZenWindow" }}],
                "edges": []
            }}"#
        ))
        .unwrap();
        let rep_bs = checker::check_rail(
            &rail,
            &checker::CheckContext {
                ui_manifests: vec![ui.clone()],
                machine_manifests: vec![mach.clone()],
                binding_evidences: vec![ev_bad_source],
                provenance_base_dir: Some(dir.clone()),
                require_binding_evidence: true,
                ..Default::default()
            },
        );
        assert_eq!(rep_bs.outcome, checker::CheckOutcome::Incomplete, "source={bad_source_json}: {:?}", rep_bs.diagnostics);
        assert!(
            rep_bs.diagnostics.iter().any(|d| {
                d.code == "RAIL-BINDING-INCOMPLETE"
                    && d.evidence.as_deref() == Some("binding:ZenWindow:invalid_source")
            }),
            "source={bad_source_json}: {:?}",
            rep_bs.diagnostics
        );
    }

    // 8. `source` omitted from `provenance.inputs` (not cryptographically hashed!) -> INCOMPLETE
    let ev_unhashed_source = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "source": "mounts/zen.pcm",
            "component": "ZenWindow",
            "target": "dom",
            "complete": true,
            "provenance": {{
                "inputs": [{{ "path": "mounts/zen/sidebar.pcm", "sha256": "sha256:{sha_sidebar}" }}]
            }},
            "mounted_instances": [{{ "instance": "ZenWindow", "component": "ZenWindow" }}],
            "edges": []
        }}"#
    ))
    .unwrap();
    let rep_unhashed = checker::check_rail(
        &rail,
        &checker::CheckContext {
            ui_manifests: vec![ui.clone()],
            machine_manifests: vec![mach.clone()],
            binding_evidences: vec![ev_unhashed_source],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_unhashed.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_unhashed.diagnostics);
    assert!(
        rep_unhashed.diagnostics.iter().any(|d| {
            d.code == "RAIL-BINDING-INCOMPLETE"
                && d.evidence.as_deref() == Some("binding:ZenWindow:source_missing_from_provenance")
        }),
        "{:?}",
        rep_unhashed.diagnostics
    );

    // 9. Fragment-only `.pcm` masquerading as owning `source` -> INCOMPLETE (`fragment_as_owner`)
    let ev_frag_source = json::parse_json(&format!(
        r#"{{
            "schema": "binding.evidence.v1",
            "source": "mounts/zen/sidebar.pcm",
            "component": "ZenWindow",
            "target": "dom",
            "complete": true,
            "provenance": {{
                "inputs": [{{ "path": "mounts/zen/sidebar.pcm", "sha256": "sha256:{sha_sidebar}" }}]
            }},
            "mounted_instances": [{{ "instance": "ZenWindow", "component": "ZenWindow" }}],
            "edges": []
        }}"#
    ))
    .unwrap();
    let rep_frag_owner = checker::check_rail(
        &rail,
        &checker::CheckContext {
            ui_manifests: vec![ui],
            machine_manifests: vec![mach],
            binding_evidences: vec![ev_frag_source],
            provenance_base_dir: Some(dir.clone()),
            require_binding_evidence: true,
            ..Default::default()
        },
    );
    assert_eq!(rep_frag_owner.outcome, checker::CheckOutcome::Incomplete, "{:?}", rep_frag_owner.diagnostics);
    assert!(
        rep_frag_owner.diagnostics.iter().any(|d| {
            d.code == "RAIL-BINDING-INCOMPLETE"
                && d.evidence.as_deref() == Some("binding:ZenWindow:fragment_as_owner")
        }),
        "{:?}",
        rep_frag_owner.diagnostics
    );

    let _ = std::fs::remove_dir_all(&dir);
}
