//! End-to-end proof that a single declarative `contract BroadsheetBar(...)` in `.rail`
//! compiles to `rustc -D warnings`-clean Rust that:
//!   1. Emits synchronized LLM prompt instructions (`broadsheet_bar_instructions()`), AND
//!   2. Executes a real zero-LLM validator (`check_broadsheet_bar`) catching every sloppy draft
//!      failure (provenance, numbers, quotes, slop, privacy, dedup, drift, frozen writeups)
//!      while passing a clean Sourdough broadsheet!

use std::fs;
use std::process::Command;

use airail_codegen::emit_all;
use airail_core::compile;

#[test]
fn compiled_unplug_contract_runs_under_rustc_and_enforces_all_rules() {
    let rail_src = include_str!("../../../examples/unplug-broadsheet.rail");
    let verified = compile(rail_src).expect("unplug-broadsheet.rail must compile cleanly");
    assert_eq!(verified.program.contracts.len(), 1);
    assert_eq!(verified.program.contracts[0].name, "BroadsheetBar");

    let bundle = emit_all(&verified);
    assert!(bundle.rust_rs.contains("pub fn broadsheet_bar_instructions()"));
    assert!(bundle.rust_rs.contains("pub fn check_broadsheet_bar("));
    assert!(bundle.typescript_ts.contains("BROADSHEET_BAR_INSTRUCTIONS"));

    // Append a live test harness to the GENERATED Rust and compile + execute it with `rustc -D warnings --test`!
    let harness = r#"
#[cfg(test)]
mod generated_contract_e2e {
    use super::*;

    fn sources() -> Vec<ContractEvidence> {
        vec![
            ContractEvidence {
                id: 1,
                site: "King Arthur Baking".into(),
                excerpt: "Substitute 10% to 20% of your total flour with whole wheat or rye flour to wake up a sluggish starter.".into(),
            },
            ContractEvidence {
                id: 2,
                site: "The Perfect Loaf".into(),
                excerpt: "A mature starter thrives between 74°F and 82°F; if it peaks too fast, raise the feeding ratio to 1:5:5.".into(),
            },
        ]
    }

    fn prev_live() -> ContractDoc {
        ContractDoc {
            section_names: vec!["Top".into(), "Watch".into(), "Read".into(), "Craft path".into()],
            writeups: vec![("/starter/how-it-works".into(), "Wild yeast and lactic acid bacteria ferment flour sugars.".into())],
            ..ContractDoc::default()
        }
    }

    #[test]
    fn prompt_instructions_stay_synchronized_with_rules() {
        let prompt = broadsheet_bar_instructions();
        assert!(prompt.contains("CONTRACT `BroadsheetBar`"));
        assert!(prompt.contains("`[fN]` citation"));
        assert!(prompt.contains("verbatim substring"));
        assert!(prompt.contains("within 45 characters"));
        assert!(prompt.contains("`delve`"));
        assert!(prompt.contains("at most 20% may change"));
        assert!(prompt.contains("FROZEN"));
    }

    #[test]
    fn generated_validator_catches_all_sloppy_draft_breaches() {
        let sloppy = ContractDoc {
            headlines: vec!["King Arthur Complete Guide to Waking Up a Sluggish Starter Today".into()],
            nav_names: vec!["A".into(), "B".into(), "C".into(), "D".into(), "E".into(), "F".into(), "G".into()],
            section_names: vec!["New1".into(), "New2".into(), "New3".into(), "New4".into(), "New5".into(), "New6".into()],
            item_urls: vec!["https://a.test/1".into(), "https://a.test/1".into()],
            prose: vec![
                "Delve into wild yeast — sources say 999% faster rise [f1].".into(),
                "Uncited hallucinated paragraph.".into(),
            ],
            quotes: vec![ContractQuote {
                speaker: "Maurizio Leo".into(),
                text: "Bake at 900 degrees in a volcano.".into(),
                source_id: 2,
            }],
            queries: vec!["Why is my bread in /Users/craig/notes failing?".into()],
            writeups: vec![], // Wiped out frozen writeup!
        };
        let rep = check_broadsheet_bar(&sloppy, &sources(), Some(&prev_live()));
        assert!(!rep.passed);
        // Must catch citation, verbatim quote, hallucinated 999, >5 sections, >6 nav, dup url, >45 headline, slop/emdash, privacy leak, >20% drift, frozen writeup!
        assert!(rep.violations.len() >= 10, "expected >= 10 violations, got {:?}", rep.violations);
    }

    #[test]
    fn generated_validator_passes_clean_sourdough_broadsheet() {
        let clean = ContractDoc {
            headlines: vec!["Reviving a sluggish starter with rye".into()],
            nav_names: vec!["Starter".into(), "First loaf".into(), "Folding".into()],
            section_names: vec!["Top".into(), "Watch".into(), "Read".into(), "Craft path".into()],
            item_urls: vec!["https://kingarthurbaking.com/starter".into(), "https://theperfectloaf.com/routine".into()],
            prose: vec![
                "Substitute 10% to 20% rye flour and aim for 74°F to 82°F warmth [f1][f2].".into(),
            ],
            quotes: vec![ContractQuote {
                speaker: "Maurizio Leo".into(),
                text: "A mature starter thrives between 74°F and 82°F".into(),
                source_id: 2,
            }],
            queries: vec!["sourdough starter feeding ratios and fermentation temperature".into()],
            writeups: vec![("/starter/how-it-works".into(), "Wild yeast and lactic acid bacteria ferment flour sugars.".into())],
        };
        let rep = check_broadsheet_bar(&clean, &sources(), Some(&prev_live()));
        assert!(rep.passed, "clean broadsheet must pass generated validator: {:?}", rep.violations);
    }
}
"#;

    let tmp_dir = std::env::temp_dir().join("airail-contract-e2e");
    let _ = fs::create_dir_all(&tmp_dir);
    let rs_file = tmp_dir.join("unplug_broadsheet_contract_test.rs");
    let bin_file = tmp_dir.join("unplug_broadsheet_contract_test");
    fs::write(&rs_file, format!("{}\n{harness}", bundle.rust_rs)).expect("write generated rs");

    let compile_out = Command::new("rustc")
        .env("RUSTC_WRAPPER", "")
        .args(["-D", "warnings", "--test", "--edition=2021"])
        .arg(&rs_file)
        .arg("-o")
        .arg(&bin_file)
        .output()
        .expect("invoke rustc");
    assert!(
        compile_out.status.success(),
        "generated Rust failed `rustc -D warnings --test`:\n{}",
        String::from_utf8_lossy(&compile_out.stderr)
    );

    let run_out = Command::new(&bin_file).output().expect("run generated test binary");
    assert!(
        run_out.status.success(),
        "generated contract tests failed:\n{}\n{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}
