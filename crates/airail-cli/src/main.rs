//! The `airail` CLI — Outer Fortress Launcher, Ed25519 Trust Ratchet, Live Canaries & Audit Verifier:
//!   airail keygen       [--signer <name>] [--key-file <path>]
//!   airail sign         <trust.toml> [--lock <file>] [--root <dir>] [--key-file <path>]
//!   airail check        <trust.toml> [--lock <file>] [--root <dir>] [--pubkey <ed25519:...>]
//!   airail run          --trust <trust.toml> [--lock <file>] [--root <dir>] [--audit-log <file>] -- <cmd> [args...]
//!   airail test-walls   <trust.toml>
//!   airail verify-audit <audit.jsonl>
//!   airail audit        <dir-of-pages-json>
//!   airail dev          <trust.toml> [--port 4180] [--key-file <path>]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use airail_fence::proxy::DomainHoldMode;
use airail_fence::{ensure_ambient_files, run_fenced_command, RunOptions};
use airail_gate::{
    bar, hash_protected_paths, verify_audit_chain, verify_protected_files, OperatorKeypair,
    OperatorPubkey, RatchetVerdict, TrustManifest,
};

fn default_lock_path(toml_path: &Path) -> PathBuf {
    let mut p = toml_path.to_path_buf();
    let stem = toml_path.file_stem().and_then(|s| s.to_str()).unwrap_or("trust");
    let clean = stem.strip_suffix(".trust").unwrap_or(stem);
    p.set_file_name(format!("{clean}.trust.lock"));
    p
}

fn default_key_path() -> PathBuf {
    if let Ok(explicit) = env::var("AIRAIL_KEY_FILE") {
        if !explicit.trim().is_empty() {
            return PathBuf::from(explicit);
        }
    }
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".config/airail/operator.key")
}

fn default_audit_path(workflow: &str) -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let safe_wf: String = workflow
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    // Stored inside ~/.config/airail/audit/ which is unconditionally kernel-sealed from all sandboxes
    PathBuf::from(home)
        .join(".config/airail/audit")
        .join(format!("{safe_wf}-{}.jsonl", std::process::id()))
}

fn find_flag(args: &[String], start_idx: usize, flag: &str) -> Option<String> {
    let mut i = start_idx;
    while i + 1 < args.len() {
        if args[i] == "--" {
            break;
        }
        if args[i] == flag {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], start_idx: usize, flag: &str) -> bool {
    for a in &args[start_idx..] {
        if a == "--" {
            break;
        }
        if a == flag {
            return true;
        }
    }
    false
}

fn default_ambient_trust_path() -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".config/airail/mothership.ambient.trust.toml")
}

fn usage() {
    eprintln!(
        "airail v0.3 — Outer Fortress Sandbox, Ed25519 Trust Ratchet, Egress/LLM Proxy & Audit Flight Recorder\n\
         Usage:\n\
         \x20 airail ensure-ready [--trust file] [--key-file path]                     Zero-config first-boot setup (auto keygen + signed ambient trust.toml)\n\
         \x20 airail keygen       [--signer name] [--key-file path]                    Generate Ed25519 operator keypair (0600 outside repos)\n\
         \x20 airail sign         <trust.toml> [--lock file] [--root dir] [--key-file] Sign Ed25519 trust.lock (sealing protected_files)\n\
         \x20 airail check        <trust.toml> [--lock file] [--root dir] [--pubkey k] Fail-closed Ed25519 lock & protected_files verification\n\
         \x20 airail run          --trust <trust.toml> [--lock f] [--root d] [--audit-log f] [--allow-unsigned] -- <cmd> [args...]\n\
         \x20 airail test-walls   <trust.toml>                                         Run 10 live macOS kernel + egress proxy + audit probes\n\
         \x20 airail verify-audit <audit.jsonl>                                        Cryptographically verify tamper-evident AI audit log\n\
         \x20 airail audit        <dir>                                                Measure calibrated bar flags over *.pages.json\n\
         \x20 airail dev          <trust.toml> [--port 4180] [--key-file path]         Launch authenticated Ed25519 Approvals Sidecar UI"
    );
}

fn resolve_trusted_pubkeys(
    args: &[String],
    start_idx: usize,
    manifest: &TrustManifest,
) -> Result<Vec<OperatorPubkey>, String> {
    let mut keys = manifest.parsed_operator_pubkeys()?;
    if let Some(pk_str) = find_flag(args, start_idx, "--pubkey") {
        let pk = OperatorPubkey::parse(&pk_str)?;
        if !keys.iter().any(|k| k == &pk) {
            keys.push(pk);
        }
    }
    if keys.is_empty() {
        let key_path = find_flag(args, start_idx, "--key-file")
            .map(PathBuf::from)
            .unwrap_or_else(default_key_path);
        if key_path.exists() {
            if let Ok(kp) = OperatorKeypair::load_from_file(&key_path) {
                keys.push(kp.pubkey());
            }
        }
    }
    Ok(keys)
}

fn verify_manifest_and_lock(
    toml_path: &Path,
    lock_path: &Path,
    root_dir: &Path,
    args: &[String],
    start_idx: usize,
    allow_unsigned: bool,
) -> Result<TrustManifest, (ExitCode, String)> {
    let toml_src = fs::read_to_string(toml_path)
        .map_err(|e| (ExitCode::from(1), format!("failed to read `{}`: {e}", toml_path.display())))?;
    let manifest = TrustManifest::from_toml(&toml_src)
        .map_err(|e| (ExitCode::from(1), format!("ERROR: {e}")))?;

    if !lock_path.exists() {
        if allow_unsigned {
            eprintln!("WARNING: running UNSIGNED `{}` (--allow-unsigned enabled)", toml_path.display());
            return Ok(manifest);
        }
        return Err((
            ExitCode::from(4),
            format!(
                "FAIL-CLOSED: missing signed `{}`. Run `airail keygen` (once) and `airail sign {}`.",
                lock_path.display(),
                toml_path.display()
            ),
        ));
    }

    let lock_src = fs::read_to_string(lock_path)
        .map_err(|e| (ExitCode::from(1), format!("failed to read `{}`: {e}", lock_path.display())))?;
    let trusted_pubkeys = resolve_trusted_pubkeys(args, start_idx, &manifest)
        .map_err(|e| (ExitCode::from(1), e))?;
    let signed = TrustManifest::parse_lockfile_full(&lock_src, &trusted_pubkeys)
        .map_err(|e| (ExitCode::from(4), format!("LOCKFILE ERROR ({}): {e}", lock_path.display())))?;

    let prot_violations =
        verify_protected_files(root_dir, &signed.protected_hashes, &manifest.protected_files);
    if !prot_violations.is_empty() {
        let mut msg = String::from("PROTECTED GUARD FILES — BLOCKED (operator Ed25519 re-sign required):\n");
        for v in &prot_violations {
            msg.push_str(&format!("  • {v}\n"));
        }
        return Err((ExitCode::from(3), msg));
    }
    if let RatchetVerdict::Widened(_) = manifest.diff_against(&signed.manifest) {
        return Err((ExitCode::from(3), manifest.render_plain_english_diff(&signed.manifest)));
    }
    Ok(manifest)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::from(2);
    }

    match args[1].as_str() {
        "ensure-ready" => {
            let signer = find_flag(&args, 2, "--signer")
                .or_else(|| env::var("USER").ok())
                .unwrap_or_else(|| "operator".to_string());
            let key_path = find_flag(&args, 2, "--key-file")
                .map(PathBuf::from)
                .unwrap_or_else(default_key_path);
            let trust_path = find_flag(&args, 2, "--trust")
                .map(PathBuf::from)
                .unwrap_or_else(default_ambient_trust_path);
            match ensure_ambient_files(&trust_path, &key_path, &signer) {
                Ok((tp, lp)) => {
                    println!("{}", tp.display());
                    eprintln!("airail ready: trust={} lock={}", tp.display(), lp.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }

        "keygen" => {
            let signer = find_flag(&args, 2, "--signer").unwrap_or_else(|| "craig".to_string());
            let key_path = find_flag(&args, 2, "--key-file")
                .map(PathBuf::from)
                .unwrap_or_else(default_key_path);
            let kp = match OperatorKeypair::generate(&signer) {
                Ok(k) => k,
                Err(e) => { eprintln!("error: {e}"); return ExitCode::from(1); }
            };
            if let Err(e) = kp.save_to_file(&key_path) {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            println!("GENERATED Ed25519 operator keypair for `{signer}`:");
            println!("  Private key (0600, keep outside repos): {}", key_path.display());
            println!("  Public key  (pin in trust.toml):        {}", kp.pubkey().to_encoded());
            println!("\nAdd to trust.toml:\n  operator_pubkeys = [\"{}\"]", kp.pubkey().to_encoded());
            ExitCode::SUCCESS
        }

        "check" => {
            if args.len() < 3 {
                usage();
                return ExitCode::from(2);
            }
            let toml_path = PathBuf::from(&args[2]);
            let lock_path = find_flag(&args, 3, "--lock")
                .map(PathBuf::from)
                .unwrap_or_else(|| default_lock_path(&toml_path));
            let root_dir = find_flag(&args, 3, "--root")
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
                eprintln!(
                    "LOCKFILE: UNSIGNED (missing `{}`). Fail-closed: run `airail sign {}` after reviewing.",
                    lock_path.display(),
                    toml_path.display()
                );
                return ExitCode::from(4);
            }
            let lock_src = match fs::read_to_string(&lock_path) {
                Ok(s) => s,
                Err(e) => { eprintln!("error: failed to read `{}`: {e}", lock_path.display()); return ExitCode::from(1); }
            };
            let trusted_pubkeys = match resolve_trusted_pubkeys(&args, 3, &manifest) {
                Ok(k) => k,
                Err(e) => { eprintln!("ERROR: {e}"); return ExitCode::from(1); }
            };
            let signed = match TrustManifest::parse_lockfile_full(&lock_src, &trusted_pubkeys) {
                Ok(x) => x,
                Err(e) => { eprintln!("LOCKFILE ERROR ({}): {e}", lock_path.display()); return ExitCode::from(4); }
            };
            print!("{}", manifest.render_plain_english_diff(&signed.manifest));
            let prot_violations =
                verify_protected_files(&root_dir, &signed.protected_hashes, &manifest.protected_files);
            if !prot_violations.is_empty() {
                println!("\nPROTECTED GUARD FILES — BLOCKED (operator Ed25519 re-sign required):");
                for v in &prot_violations {
                    println!("  • {v}");
                }
                return ExitCode::from(3);
            } else if !signed.protected_hashes.is_empty() {
                println!(
                    "Protected guard files: {} file(s) verified intact (signed by `{}` · {}).",
                    signed.protected_hashes.len(),
                    signed.signer,
                    &signed.pubkey.to_encoded()[..22]
                );
            }
            match manifest.diff_against(&signed.manifest) {
                RatchetVerdict::Widened(_) => ExitCode::from(3),
                _ => ExitCode::SUCCESS,
            }
        }

        "sign" => {
            if args.len() < 3 {
                usage();
                return ExitCode::from(2);
            }
            let toml_path = PathBuf::from(&args[2]);
            let lock_path = find_flag(&args, 3, "--lock")
                .map(PathBuf::from)
                .unwrap_or_else(|| default_lock_path(&toml_path));
            let root_dir = find_flag(&args, 3, "--root")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let key_path = find_flag(&args, 3, "--key-file")
                .map(PathBuf::from)
                .unwrap_or_else(default_key_path);

            let kp = match OperatorKeypair::load_from_file(&key_path) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!(
                        "ERROR loading operator key `{}`: {e}\nRun `airail keygen` first to create an Ed25519 operator key outside your repos.",
                        key_path.display()
                    );
                    return ExitCode::from(1);
                }
            };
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
            let lock = manifest.to_lockfile_with_protected(&protected_hashes, &kp);
            if let Err(e) = fs::write(&lock_path, lock) {
                eprintln!("error: failed to write `{}`: {e}", lock_path.display());
                return ExitCode::from(1);
            }
            println!(
                "SIGNED (Ed25519): wrote `{}` by `{}` ({}) · {} protected file(s) sealed · sha256:{}.",
                lock_path.display(),
                kp.signer_id(),
                kp.pubkey().to_encoded(),
                protected_hashes.len(),
                &manifest.digest()[..12]
            );
            ExitCode::SUCCESS
        }

        "run" => {
            let ambient = has_flag(&args, 2, "--ambient");
            let toml_path = if let Some(trust_str) = find_flag(&args, 2, "--trust") {
                PathBuf::from(trust_str)
            } else if ambient {
                let signer = env::var("USER").unwrap_or_else(|_| "operator".to_string());
                let key_path = find_flag(&args, 2, "--key-file")
                    .map(PathBuf::from)
                    .unwrap_or_else(default_key_path);
                let trust_path = default_ambient_trust_path();
                match ensure_ambient_files(&trust_path, &key_path, &signer) {
                    Ok((tp, _)) => tp,
                    Err(e) => {
                        eprintln!("AIR RAIL AMBIENT INIT FAILED: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                eprintln!("error: `airail run` requires `--trust <trust.toml>` or `--ambient`");
                usage();
                return ExitCode::from(2);
            };
            let Some(sep_idx) = args.iter().position(|a| a == "--") else {
                eprintln!("error: `airail run` requires `-- <cmd> [args...]`");
                usage();
                return ExitCode::from(2);
            };
            if sep_idx + 1 >= args.len() {
                eprintln!("error: missing command after `--`");
                return ExitCode::from(2);
            }
            let lock_path = find_flag(&args, 2, "--lock")
                .map(PathBuf::from)
                .unwrap_or_else(|| default_lock_path(&toml_path));
            let root_dir = find_flag(&args, 2, "--root")
                .map(PathBuf::from)
                .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let allow_unsigned = has_flag(&args, 2, "--allow-unsigned");

            let manifest = match verify_manifest_and_lock(
                &toml_path,
                &lock_path,
                &root_dir,
                &args,
                2,
                allow_unsigned,
            ) {
                Ok(m) => m,
                Err((code, msg)) => {
                    eprintln!("{msg}");
                    return code;
                }
            };

            let audit_log_path = find_flag(&args, 2, "--audit-log")
                .map(PathBuf::from)
                .unwrap_or_else(|| default_audit_path(&manifest.workflow));

            let domain_hold_mode = if has_flag(&args, 2, "--ask-domains") {
                DomainHoldMode::NativeMacOsPrompt {
                    timeout: std::time::Duration::from_secs(60),
                }
            } else {
                DomainHoldMode::DenyImmediate
            };

            let opts = RunOptions {
                work_dir: root_dir,
                audit_log_path,
                domain_hold_mode,
                cmd: args[sep_idx + 1].clone(),
                args: args[sep_idx + 2..].to_vec(),
            };
            match run_fenced_command(&manifest, &opts) {
                Ok(code) => ExitCode::from((code & 0xff) as u8),
                Err(e) => {
                    eprintln!("AIR RAIL RUN FAILED: {e}");
                    ExitCode::from(1)
                }
            }
        }

        "test-walls" => {
            if args.len() < 3 {
                usage();
                return ExitCode::from(2);
            }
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

        "verify-audit" => {
            if args.len() < 3 {
                usage();
                return ExitCode::from(2);
            }
            let path = PathBuf::from(&args[2]);
            match verify_audit_chain(&path) {
                Ok((count, tip)) => {
                    println!(
                        "AUDIT CHAIN VERIFIED: `{}` · {count} entries intact · tip=sha256:{}",
                        path.display(),
                        &tip[..16]
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("AUDIT VERIFICATION FAILED: {e}");
                    ExitCode::from(4)
                }
            }
        }

        "audit" => {
            if args.len() < 3 {
                usage();
                return ExitCode::from(2);
            }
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
            if args.len() < 3 {
                usage();
                return ExitCode::from(2);
            }
            let toml_path = PathBuf::from(&args[2]);
            let port: u16 = find_flag(&args, 3, "--port").and_then(|s| s.parse().ok()).unwrap_or(4180);
            let key_path = find_flag(&args, 3, "--key-file")
                .map(PathBuf::from)
                .unwrap_or_else(default_key_path);
            let kp = OperatorKeypair::load_from_file(&key_path)
                .or_else(|_| OperatorKeypair::generate("sidecar-ephemeral"))
                .expect("generate sidecar keypair");
            let toml_src = match fs::read_to_string(&toml_path) {
                Ok(s) => s,
                Err(e) => { eprintln!("error: failed to read `{}`: {e}", toml_path.display()); return ExitCode::from(1); }
            };
            let manifest = match TrustManifest::from_toml(&toml_src) {
                Ok(m) => m,
                Err(e) => { eprintln!("ERROR: {e}"); return ExitCode::from(1); }
            };
            let file_name = toml_path.file_name().and_then(|s| s.to_str()).unwrap_or("trust.toml").to_string();
            match airail_sidecar::serve(file_name, toml_src, manifest, kp, port) {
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
