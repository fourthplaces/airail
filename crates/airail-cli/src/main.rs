//! The single `rail` CLI binary (v0.2 Hardened):
//!   rail check <file.rail> [--catalog <host.catalog.rail>]
//!   rail sign  <file.rail> [--catalog <host.catalog.rail>]
//!   rail sim   <file.rail> [--catalog <host.catalog.rail>] [--scenarios 1000] [--seed 42]
//!   rail build <file.rail> [--catalog <host.catalog.rail>] [--out generated/]
//!   rail dev   <file.rail> [--catalog <host.catalog.rail>] [--port 4180]

mod broadsheet_refinery;
mod dev_server;
mod nyt_html;
mod test_walls;
mod unplug_html;
mod unplug_refinery;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use airail_codegen::emit_all;
use airail_core::{compile, compile_with_catalog};
use airail_core::contract::{ContractDiffStatus, TrustContract};
use airail_core::migrate::analyze_migration;
use airail_sim::verify::verify_exhaustive;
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
        "Air Rail (`rail`) v0.2.0 (Hardened)\n\
         Usage:\n\
         \x20 rail check      <file.rail> [--catalog <c.rail>]  Parse, proof-typecheck, 6-line Trust Contract & diff lockfile\n\
         \x20 rail sign       <file.rail> [--catalog <c.rail>]  Sign and write tamper-checked <name>.contract.lock\n\
         \x20 rail verify     <file.rail> [--catalog <c.rail>]  Exhaustive BFS state-space proof (100% reachable states)\n\
         \x20 rail migrate    <v1.rail>   <v2.rail>             Prove zero-ReplayMismatch migration for parked multi-day runs\n\
         \x20 rail test-walls <file.rail>                       Run REAL live macOS sandbox-exec kernel wall canary probes\n\
         \x20 rail sim        <file.rail> [--scenarios N]       Run seeded state-machine simulation\n\
         \x20 rail build      <file.rail> [--out <dir>]         Emit Rust, TypeScript, Paperclip (.pc), and Seatbelt (.sb)\n\
         \x20 rail dev        <file.rail> [--port 4180]         Launch live Air Rail Sidecar (Tim's Curtain + QA Pool + Sim)"
    );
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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        usage();
        return ExitCode::from(2);
    }
    let cmd = args[1].as_str();
    let file = PathBuf::from(&args[2]);
    let catalog_path = find_flag(&args, "--catalog").map(PathBuf::from);

    let src = match fs::read_to_string(&file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read `{}`: {e}", file.display());
            return ExitCode::from(1);
        }
    };

    let compiled = if let Some(cat_p) = &catalog_path {
        let cat_src = match fs::read_to_string(cat_p) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to read catalog `{}`: {e}", cat_p.display());
                return ExitCode::from(1);
            }
        };
        compile_with_catalog(&cat_src, &src)
    } else {
        compile(&src)
    };

    let verified = match compiled {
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
                match fs::read_to_string(&lock_path) {
                    Ok(lock_src) => match TrustContract::parse_lockfile(&lock_src) {
                        Ok(locked) => match contract.diff_against(&locked) {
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
                        },
                        Err(tamper_err) => {
                            eprintln!("LOCKFILE ERROR ({}): {tamper_err}", lock_path.display());
                            return ExitCode::from(4);
                        }
                    },
                    Err(e) => {
                        eprintln!("error: failed to read `{}`: {e}", lock_path.display());
                        return ExitCode::from(1);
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
            println!("SIGNED: wrote `{}` (sha256:{}).", lock_path.display(), &contract.digest[..12]);
            ExitCode::SUCCESS
        }

        "verify" => {
            let report = verify_exhaustive(&verified);
            print!("{}", report.render_summary());
            if report.all_proven() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }

        "migrate" => {
            if args.len() < 4 {
                eprintln!("error: `rail migrate` requires `<v1.rail> <v2.rail>`");
                return ExitCode::from(2);
            }
            let file_v2 = PathBuf::from(&args[3]);
            let src_v2 = match fs::read_to_string(&file_v2) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: failed to read `{}`: {e}", file_v2.display());
                    return ExitCode::from(1);
                }
            };
            let verified_v2 = match compile(&src_v2) {
                Ok(v) => v,
                Err(errs) => {
                    eprintln!("AIR RAIL COMPILE FAILED in `{}`:", file_v2.display());
                    for e in errs {
                        eprintln!("  {e}");
                    }
                    return ExitCode::from(1);
                }
            };
            let plan = analyze_migration(&verified, &verified_v2);
            print!("{}", plan.render_report());
            if plan.has_breaking() {
                ExitCode::from(3)
            } else {
                ExitCode::SUCCESS
            }
        }

        "test-walls" => match test_walls::run_live_wall_tests(&verified) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::from(1),
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },

        "sim" => {
            let mut cfg = SimConfig::default();
            if let Some(s) = find_flag(&args, "--scenarios") {
                cfg.scenarios = s.parse().unwrap_or(1000);
            }
            if let Some(s) = find_flag(&args, "--seed") {
                cfg.seed = s.parse().unwrap_or(42);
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
            let out_dir = find_flag(&args, "--out")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("generated"));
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
            let port: u16 = find_flag(&args, "--port")
                .and_then(|s| s.parse().ok())
                .unwrap_or(4180);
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
