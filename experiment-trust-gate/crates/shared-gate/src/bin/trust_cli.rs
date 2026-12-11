//! `trust` CLI:
//!   trust sign   <trust.toml> <trust.lock> <signer>
//!   trust diff   <trust.toml> <trust.lock>
//!   trust audit-unplug <path/to/unplug/library/screen>

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use shared_gate::{audit_unplug_page, RatchetVerdict, TrustManifest};

const DEMO_OPERATOR_SECRET: &str = "craig-passkey-demo-key-do-not-grant-to-agent";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage:\n  trust sign <toml> <lock> <signer>\n  trust diff <toml> <lock>\n  trust audit-unplug <unplug/library/screen>");
        return ExitCode::from(2);
    }
    match args[1].as_str() {
        "sign" => {
            let toml_src = fs::read_to_string(&args[2]).expect("read trust.toml");
            let lock_path = &args[3];
            let signer = args.get(4).map(String::as_str).unwrap_or("craig");
            let m = match TrustManifest::from_toml(&toml_src) {
                Ok(m) => m,
                Err(e) => { eprintln!("ERROR: {e}"); return ExitCode::from(1); }
            };
            let secret = env::var("TRUST_OPERATOR_SECRET").unwrap_or_else(|_| DEMO_OPERATOR_SECRET.into());
            fs::write(lock_path, m.to_lockfile(signer, &secret)).expect("write trust.lock");
            println!("SIGNED `{lock_path}` by `{signer}` (sha256:{})", &m.digest()[..12]);
            ExitCode::SUCCESS
        }
        "diff" => {
            let toml_src = fs::read_to_string(&args[2]).expect("read trust.toml");
            let lock_src = fs::read_to_string(&args[3]).expect("read trust.lock");
            let m = match TrustManifest::from_toml(&toml_src) {
                Ok(m) => m,
                Err(e) => { eprintln!("ERROR: {e}"); return ExitCode::from(1); }
            };
            let secret = env::var("TRUST_OPERATOR_SECRET").unwrap_or_else(|_| DEMO_OPERATOR_SECRET.into());
            let (locked, _signer) = match TrustManifest::parse_lockfile(&lock_src, Some(&secret)) {
                Ok(x) => x,
                Err(e) => { eprintln!("LOCKFILE ERROR: {e}"); return ExitCode::from(4); }
            };
            print!("{}", m.render_plain_english_diff(&locked));
            match m.diff_against(&locked) {
                RatchetVerdict::Widened(_) => ExitCode::from(3),
                _ => ExitCode::SUCCESS,
            }
        }
        "audit-unplug" => {
            let dir = Path::new(&args[2]);
            let mut entries: Vec<_> = fs::read_dir(dir)
                .expect("read unplug screen dir")
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with(".pages.json")))
                .collect();
            entries.sort();

            let mut total_real_sites = 0usize;
            let mut total_real_pages = 0usize;
            let mut flagged_real_pages = 0usize;
            let mut by_rule: BTreeMap<&'static str, usize> = BTreeMap::new();
            let mut samples: Vec<String> = Vec::new();

            for path in entries {
                let raw = fs::read_to_string(&path).expect("read pages.json");
                let v: serde_json::Value = serde_json::from_str(&raw).expect("parse pages.json");
                // Audit ONLY real (non-made-up) Unplug broadsheets!
                if v["made_up"].as_bool() == Some(true) {
                    continue;
                }
                total_real_sites += 1;
                let fname = path.file_name().unwrap().to_string_lossy().to_string();
                let pages_vec: Vec<&serde_json::Value> = match &v["pages"] {
                    serde_json::Value::Array(a) => a.iter().collect(),
                    serde_json::Value::Object(m) => m.values().collect(),
                    _ => vec![],
                };
                for p in pages_vec {
                    total_real_pages += 1;
                    let flags = audit_unplug_page(&fname, p);
                    if !flags.is_empty() {
                        flagged_real_pages += 1;
                        for f in flags {
                            *by_rule.entry(f.rule).or_default() += 1;
                            if samples.len() < 20 {
                                samples.push(format!("  [{}] {}:{} -> {}", f.rule, f.site, f.page, f.detail));
                            }
                        }
                    }
                }
            }

            let pct = if total_real_pages == 0 {
                0.0
            } else {
                (flagged_real_pages as f64 / total_real_pages as f64) * 100.0
            };
            println!("REAL UNPLUG CORPUS AUDIT (`made_up = false` only)");
            println!("  Real sites audited:   {total_real_sites}");
            println!("  Real pages audited:   {total_real_pages}");
            println!("  Pages flagged:        {flagged_real_pages} ({pct:.2}%)");
            println!("  Flags by rule:");
            for (r, c) in &by_rule {
                println!("    {r:20}: {c}");
            }
            println!("  Sample flags (for Craig to label true-positive vs noise):");
            for s in &samples {
                println!("{s}");
            }
            ExitCode::SUCCESS
        }
        _ => ExitCode::from(2),
    }
}
