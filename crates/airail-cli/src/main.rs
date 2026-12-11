//! The `airail` CLI — 5 sharp commands (zero custom DSL parser!):
//!   airail check      <trust.toml> [--lock <trust.lock>]
//!   airail sign       <trust.toml> [--lock <trust.lock>] [--signer <name>]
//!   airail test-walls <trust.toml>
//!   airail audit      <dir-of-pages-json>
//!   airail dev        <trust.toml> [--port 4180]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use airail_gate::{
    bar, hash_protected_paths, verify_protected_files, RatchetVerdict, TrustManifest,
};

const DEFAULT_DEMO_SECRET: &str = "airail-local-operator-key-set-AIRAIL_OPERATOR_KEY-in-ci";

fn default_lock_path(toml_path: &Path) -> PathBuf {
    let mut p = toml_path.to_path_buf();
    let stem = toml_path.file_stem().and_then(|s| s.to_str()).unwrap_or("trust");
    let clean = stem.strip_suffix(".trust").unwrap_or(stem);
    p.set_file_name(format!("{clean}.trust.lock"));
    p
}

fn find_flag(args: &[String], flag: &str) -> Option<String> {
    let mut i = 3;
    while i + 1 < args.len() {
        if args[i] == flag {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn usage() {
    eprintln!(
        "airail v0.2 — Trust Boundaries, Human-in-the-Loop Sidecar & macOS Fences\n\
         Usage:\n\
         \x20 airail check      <trust.toml> [--lock <file>] [--root <dir>]           Validate trust.toml, diff against signed lock & verify protected_files\n\
         \x20 airail sign       <trust.toml> [--lock <file>] [--root <dir>] [--signer name]  Sign tamper-checked trust.lock (sealing protected_files)\n\
         \x20 airail test-walls <trust.toml>                                          Run 7 live macOS sandbox-exec kernel canary probes\n\
         \x20 airail audit      <dir>                                                 Measure calibrated bar flags over historical *.pages.json\n\
         \x20 airail dev        <trust.toml> [--port 4180]                            Launch live Human-in-the-Loop Sidecar UI"
    );
}

fn operator_secret() -> String {
    env::var("AIRAIL_OPERATOR_KEY").unwrap_or_else(|_| DEFAULT_DEMO_SECRET.to_string())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        usage();
        return ExitCode::from(2);
    }

    match args[1].as_str() {
        "check" => {
            let toml_path = PathBuf::from(&args[2]);
            let lock_path = find_flag(&args, "--lock")
                .map(PathBuf::from)
                .unwrap_or_else(|| default_lock_path(&toml_path));
            let root_dir = find_flag(&args, "--root")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let toml_src = match fs::read_to_string(&toml_path) {
                Ok(s) => s,
                Err(e) => { eprintln!("error: failed to read `{}`: {e}", toml_path.display()); return ExitCode::from(1); }
            };
            let manifest = match TrustManifest::from_toml(&toml_src) {
                Ok(m) => m,
                Err(e) => { eprintln!("ERROR: {e}"); return ExitCode::from(1); }
            };
            println!("{}\n", manifest.render_summary_card());

            if !lock_path.exists() {
                println!(
                    "LOCKFILE: UNSIGNED (no `{}`). Run `airail sign {}` after reviewing.",
                    lock_path.display(),
                    toml_path.display()
                );
                return ExitCode::SUCCESS;
            }
            let lock_src = match fs::read_to_string(&lock_path) {
                Ok(s) => s,
                Err(e) => { eprintln!("error: failed to read `{}`: {e}", lock_path.display()); return ExitCode::from(1); }
            };
            let signed = match TrustManifest::parse_lockfile_full(&lock_src, Some(&operator_secret())) {
                Ok(x) => x,
                Err(e) => { eprintln!("LOCKFILE ERROR ({}): {e}", lock_path.display()); return ExitCode::from(4); }
            };
            print!("{}", manifest.render_plain_english_diff(&signed.manifest));
            let prot_violations =
                verify_protected_files(&root_dir, &signed.protected_hashes, &manifest.protected_files);
            if !prot_violations.is_empty() {
                println!("\nPROTECTED GUARD FILES — BLOCKED (Passkey re-sign required):");
                for v in &prot_violations {
                    println!("  • {v}");
                }
                return ExitCode::from(3);
            } else if !signed.protected_hashes.is_empty() {
                println!(
                    "Protected guard files: {} file(s) verified intact.",
                    signed.protected_hashes.len()
                );
            }
            match manifest.diff_against(&signed.manifest) {
                RatchetVerdict::Widened(_) => ExitCode::from(3),
                _ => ExitCode::SUCCESS,
            }
        }

        "sign" => {
            let toml_path = PathBuf::from(&args[2]);
            let lock_path = find_flag(&args, "--lock")
                .map(PathBuf::from)
                .unwrap_or_else(|| default_lock_path(&toml_path));
            let root_dir = find_flag(&args, "--root")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let signer = find_flag(&args, "--signer").unwrap_or_else(|| "craig".to_string());
            let toml_src = match fs::read_to_string(&toml_path) {
                Ok(s) => s,
                Err(e) => { eprintln!("error: failed to read `{}`: {e}", toml_path.display()); return ExitCode::from(1); }
            };
            let manifest = match TrustManifest::from_toml(&toml_src) {
                Ok(m) => m,
                Err(e) => { eprintln!("ERROR: {e}"); return ExitCode::from(1); }
            };
            let protected_hashes = match hash_protected_paths(&root_dir, &manifest.protected_files) {
                Ok(h) => h,
                Err(e) => { eprintln!("PROTECTED PATH ERROR: {e}"); return ExitCode::from(1); }
            };
            println!("{}\n", manifest.render_summary_card());
            let lock = manifest.to_lockfile_with_protected(&protected_hashes, &signer, &operator_secret());
            if let Err(e) = fs::write(&lock_path, lock) {
                eprintln!("error: failed to write `{}`: {e}", lock_path.display());
                return ExitCode::from(1);
            }
            println!(
                "SIGNED: wrote `{}` by `{signer}` ({} protected file(s) sealed · sha256:{}).",
                lock_path.display(),
                protected_hashes.len(),
                &manifest.digest()[..12]
            );
            ExitCode::SUCCESS
        }

        "test-walls" => {
            let toml_path = PathBuf::from(&args[2]);
            let toml_src = match fs::read_to_string(&toml_path) {
                Ok(s) => s,
                Err(e) => { eprintln!("error: failed to read `{}`: {e}", toml_path.display()); return ExitCode::from(1); }
            };
            let manifest = match TrustManifest::from_toml(&toml_src) {
                Ok(m) => m,
                Err(e) => { eprintln!("ERROR: {e}"); return ExitCode::from(1); }
            };
            match airail_fence::run_live_wall_tests(&manifest) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::from(1),
                Err(e) => { eprintln!("error: {e}"); ExitCode::from(1) }
            }
        }

        "audit" => {
            let dir = Path::new(&args[2]);
            let mut entries: Vec<_> = match fs::read_dir(dir) {
                Ok(rd) => rd
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with(".pages.json")))
                    .collect(),
                Err(e) => { eprintln!("error: failed to read dir `{}`: {e}", dir.display()); return ExitCode::from(1); }
            };
            entries.sort();

            let mut real_sites = 0usize;
            let mut real_pages = 0usize;
            let mut flagged_pages = 0usize;
            let mut by_rule: BTreeMap<&'static str, usize> = BTreeMap::new();
            let mut samples = Vec::new();

            for path in entries {
                let Ok(raw) = fs::read_to_string(&path) else { continue };
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else { continue };
                if v["made_up"].as_bool() == Some(true) {
                    continue;
                }
                real_sites += 1;
                let fname = path.file_name().unwrap().to_string_lossy().to_string();
                let pages: Vec<&serde_json::Value> = match &v["pages"] {
                    serde_json::Value::Array(a) => a.iter().collect(),
                    serde_json::Value::Object(m) => m.values().collect(),
                    _ => vec![],
                };
                for p in pages {
                    real_pages += 1;
                    let flags = bar::audit_broadsheet_page(&fname, p);
                    if !flags.is_empty() {
                        flagged_pages += 1;
                        for f in flags {
                            *by_rule.entry(f.rule).or_default() += 1;
                            if samples.len() < 12 {
                                samples.push(format!("  [{}] {}:{} -> {}", f.rule, f.site, f.page, f.detail));
                            }
                        }
                    }
                }
            }
            let pct = if real_pages == 0 { 0.0 } else { (flagged_pages as f64 / real_pages as f64) * 100.0 };
            println!("AIR RAIL CALIBRATED BAR AUDIT (`made_up = false` only)");
            println!("  Real sites audited: {real_sites}");
            println!("  Real pages audited: {real_pages}");
            println!("  Pages flagged:      {flagged_pages} ({pct:.2}%)");
            for (r, c) in &by_rule {
                println!("    {r:22}: {c}");
            }
            if !samples.is_empty() {
                println!("  Samples:");
                for s in samples { println!("{s}"); }
            }
            ExitCode::SUCCESS
        }

        "dev" => {
            let toml_path = PathBuf::from(&args[2]);
            let port: u16 = find_flag(&args, "--port").and_then(|s| s.parse().ok()).unwrap_or(4180);
            let toml_src = match fs::read_to_string(&toml_path) {
                Ok(s) => s,
                Err(e) => { eprintln!("error: failed to read `{}`: {e}", toml_path.display()); return ExitCode::from(1); }
            };
            let manifest = match TrustManifest::from_toml(&toml_src) {
                Ok(m) => m,
                Err(e) => { eprintln!("ERROR: {e}"); return ExitCode::from(1); }
            };
            let file_name = toml_path.file_name().and_then(|s| s.to_str()).unwrap_or("trust.toml").to_string();
            match airail_sidecar::serve(file_name, toml_src, manifest, port) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => { eprintln!("error: {e}"); ExitCode::from(1) }
            }
        }

        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}
