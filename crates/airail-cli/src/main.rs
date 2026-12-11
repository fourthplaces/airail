//! The single `rail` CLI binary:
//!   rail check <file.rail>
//!   rail sign  <file.rail>
//!   rail sim   <file.rail> [--scenarios 1000] [--seed 42]
//!   rail build <file.rail> [--out generated/]

mod dev_server;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use airail_codegen::emit_all;
use airail_core::compile;
use airail_core::contract::{ContractDiffStatus, TrustContract};
use airail_sim::{run_simulation, SimConfig};

fn lock_path_for(rail_file: &Path) -> PathBuf {
    let mut p = rail_file.to_path_buf();
    let stem = rail_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("rail");
    p.set_file_name(format!("{stem}.contract.lock"));
    p
}

fn usage() {
    eprintln!(
        "Air Rail (`rail`) v0.1.0\n\
         Usage:\n\
         \x20 rail check <file.rail>                        Parse, proof-typecheck, print 6-line Trust Contract & diff lockfile\n\
         \x20 rail sign  <file.rail>                        Sign and write <name>.contract.lock\n\
         \x20 rail sim   <file.rail> [--scenarios N]        Run fast-forward adversarial chaos simulator\n\
         \x20 rail build <file.rail> [--out <dir>]          Emit Rust, TypeScript, Paperclip (.pc), and Seatbelt (.sb)\n\
         \x20 rail dev   <file.rail> [--port 4180]          Launch live Air Rail Sidecar (Tim's Curtain + QA Pool + Sim)"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        usage();
        return ExitCode::from(2);
    }
    let cmd = args[1].as_str();
    let file = PathBuf::from(&args[2]);

    let src = match fs::read_to_string(&file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read `{}`: {e}", file.display());
            return ExitCode::from(1);
        }
    };

    let verified = match compile(&src) {
        Ok(v) => v,
        Err(errs) => {
            eprintln!(
                "AIR RAIL COMPILE FAILED ({} error{}) in `{}`:\n",
                errs.len(),
                if errs.len() == 1 { "" } else { "s" },
                file.display()
            );
            for e in errs {
                eprintln!("  {e}\n");
            }
            return ExitCode::from(1);
        }
    };

    let contract = TrustContract::from_verified(&verified);

    match cmd {
        "check" => {
            println!("{}\n", contract.render_six_line_card());
            let lock_path = lock_path_for(&file);
            if lock_path.exists() {
                if let Ok(lock_src) = fs::read_to_string(&lock_path) {
                    if let Ok(locked) = TrustContract::parse_lockfile(&lock_src) {
                        match contract.diff_against(&locked) {
                            ContractDiffStatus::Identical => {
                                println!("LOCKFILE: MATCH ({}) — zero-nag deploy allowed.", lock_path.display());
                            }
                            ContractDiffStatus::Tightened(notes) => {
                                println!("LOCKFILE: TIGHTENED ({}) — zero-nag deploy allowed:", lock_path.display());
                                for n in notes {
                                    println!("  {n}");
                                }
                            }
                            ContractDiffStatus::Escalated(notes) => {
                                eprintln!(
                                    "LOCKFILE: CONTRACT ESCALATION DETECTED against `{}` (requires Passkey re-sign!):",
                                    lock_path.display()
                                );
                                for n in notes {
                                    eprintln!("  {n}");
                                }
                                eprintln!("\nRun `rail sign {}` to approve.", file.display());
                                return ExitCode::from(3);
                            }
                        }
                    }
                }
            } else {
                println!(
                    "LOCKFILE: UNSIGNED (no `{}` yet). Run `rail sign {}` after reviewing.",
                    lock_path.display(),
                    file.display()
                );
            }
            ExitCode::SUCCESS
        }

        "sign" => {
            let lock_path = lock_path_for(&file);
            println!("{}\n", contract.render_six_line_card());
            if let Err(e) = fs::write(&lock_path, contract.to_lockfile()) {
                eprintln!("error: failed to write `{}`: {e}", lock_path.display());
                return ExitCode::from(1);
            }
            println!(
                "SIGNED: wrote `{}` (sha256:{}).",
                lock_path.display(),
                &contract.digest[..12]
            );
            ExitCode::SUCCESS
        }

        "sim" => {
            let mut cfg = SimConfig::default();
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--scenarios" && i + 1 < args.len() {
                    cfg.scenarios = args[i + 1].parse().unwrap_or(1000);
                    i += 2;
                } else if args[i] == "--seed" && i + 1 < args.len() {
                    cfg.seed = args[i + 1].parse().unwrap_or(42);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let report = run_simulation(&verified, &cfg);
            println!("{}", report.render_summary());
            if report.all_passed() {
                ExitCode::SUCCESS
            } else {
                for f in &report.failures {
                    eprintln!("  FAIL: {f}");
                }
                ExitCode::from(1)
            }
        }

        "build" => {
            let mut out_dir = PathBuf::from("generated");
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--out" && i + 1 < args.len() {
                    out_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let bundle = emit_all(&verified);
            if let Err(e) = fs::create_dir_all(&out_dir) {
                eprintln!("error: failed to create `{}`: {e}", out_dir.display());
                return ExitCode::from(1);
            }
            let stem = file
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("rail")
                .replace('-', "_");
            let mut written = Vec::new();

            let rs_path = out_dir.join(format!("{stem}.rs"));
            let _ = fs::write(&rs_path, &bundle.rust_rs);
            written.push(rs_path);

            let ts_path = out_dir.join(format!("{stem}.ts"));
            let _ = fs::write(&ts_path, &bundle.typescript_ts);
            written.push(ts_path);

            let pc_path = out_dir.join(format!("{stem}.pc"));
            let _ = fs::write(&pc_path, &bundle.paperclip_pc);
            written.push(pc_path);

            if let Some(sb) = &bundle.seatbelt_sb {
                let sb_path = out_dir.join(format!("{stem}.sb"));
                let _ = fs::write(&sb_path, sb);
                written.push(sb_path);
            }

            println!(
                "BUILT {} artifacts for `{}` (contract sha256:{}):",
                written.len(),
                file.display(),
                &contract.digest[..12]
            );
            for p in written {
                println!("  -> {}", p.display());
            }
            ExitCode::SUCCESS
        }

        "dev" => {
            let mut port: u16 = 4180;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--port" && i + 1 < args.len() {
                    port = args[i + 1].parse().unwrap_or(4180);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let file_name = file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("workflow.rail")
                .to_string();
            match dev_server::serve(file_name, src, verified, port) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }

        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}
