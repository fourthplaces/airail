#![forbid(unsafe_code)]

//! `rail` CLI — Air Rail (`.rail`) v0.2 verifier, schematic viewer, semantic diff ratchet,
//! shrinking baseline tool, and canonical policy/topology emitter.
//!
//! Exit codes for `rail check`:
//!   0 = PASS       (required evidence established, zero violations)
//!   1 = FAIL       (violation demonstrated)
//!   2 = USAGE      (invalid CLI invocation)
//!   3 = INCOMPLETE (required evidence unavailable in closed/ratchet mode)

use airail_core::{baseline, checker, diff, emit, json, parser, view, workspace};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        process::exit(2);
    }

    match args[0].as_str() {
        "check" => cmd_check(&args[1..]),
        "view" => cmd_view(&args[1..]),
        "plan" => cmd_plan(&args[1..]),
        "build" => cmd_build(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "baseline" => cmd_baseline(&args[1..]),
        "help" | "-h" | "--help" => print_usage(),
        other => {
            eprintln!("rail: unknown subcommand '{other}'");
            print_usage();
            process::exit(2);
        }
    }
}

fn print_usage() {
    eprintln!(
        "Air Rail (`rail`) v0.2\n\
Usage:\n\
  rail check    <file.rail> [--ui <ui.manifest.json>...] [--machine <machine.manifest.json>...] [--host-schema <host.schema.json>] [--workspace <cargo_dir> | --evidence <workspace.evidence.v1.json>] [--baseline <rail.baseline.json>] [--base-baseline <base.json> | --git-base-baseline <ref:path>]\n\
  rail view     <file.rail>\n\
  rail plan     <file.rail> --out <topology.v1.json>\n\
  rail build    <file.rail> --out <dir> [--ui ...] [--machine ...] [--host-schema ...] [--workspace ... | --evidence ...]\n\
  rail diff     --git-base <ref:path> <file.rail> | rail diff <base.rail> <head.rail>\n\
  rail baseline init  <file.rail> [check flags...] --out <rail.baseline.json>\n\
  rail baseline prune <file.rail> [check flags...] --baseline <rail.baseline.json>"
    );
}

fn load_rail(path: &str) -> (airail_core::ast::RailFile, String) {
    let src = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("rail: failed to read '{path}': {e}");
        process::exit(1);
    });
    let rail = parser::parse_rail(&src).unwrap_or_else(|e| {
        eprintln!("rail: parse error in '{path}': {e}");
        process::exit(1);
    });
    (rail, src)
}

fn collect_cargo_evidence(ws_dir: &Path) -> json::Json {
    let manifest_path = ws_dir.join("Cargo.toml");
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(&manifest_path)
        .output()
        .unwrap_or_else(|e| {
            eprintln!(
                "rail: failed to run `cargo metadata` for '{}': {e}",
                manifest_path.display()
            );
            process::exit(1);
        });
    if !output.status.success() {
        eprintln!(
            "rail: `cargo metadata` failed for '{}':\n{}",
            manifest_path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        process::exit(1);
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let meta = json::parse_json(&raw).unwrap_or_else(|e| {
        eprintln!("rail: failed to parse `cargo metadata` JSON: {e}");
        process::exit(1);
    });
    let ev_str = workspace::cargo_metadata_to_evidence_json(&meta).unwrap_or_else(|e| {
        eprintln!("rail: failed to normalize `cargo metadata`: {e}");
        process::exit(1);
    });
    json::parse_json(&ev_str).unwrap_or_else(|e| {
        eprintln!("rail: internal error parsing normalized workspace evidence: {e}");
        process::exit(1);
    })
}

struct ParsedCheckArgs {
    rail_path: String,
    ctx: checker::CheckContext,
    baseline_path: Option<PathBuf>,
    base_baseline_path: Option<PathBuf>,
    git_base_baseline: Option<String>,
    out_path: Option<PathBuf>,
}

fn parse_check_args(args: &[String], cmd_name: &str) -> ParsedCheckArgs {
    let mut rail_path: Option<String> = None;
    let mut ctx = checker::CheckContext::default();
    let mut baseline_path: Option<PathBuf> = None;
    let mut base_baseline_path: Option<PathBuf> = None;
    let mut git_base_baseline: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--workspace" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --workspace requires a Cargo workspace directory");
                    process::exit(2);
                });
                let ev = collect_cargo_evidence(Path::new(p));
                ctx.workspace_evidence = Some(workspace::merge_workspace_evidence(
                    ctx.workspace_evidence.take(),
                    ev,
                ));
                i += 2;
            }
            "--evidence" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --evidence requires a JSON path");
                    process::exit(2);
                });
                let raw = fs::read_to_string(p).unwrap_or_else(|e| {
                    eprintln!("rail {cmd_name}: failed to read evidence '{p}': {e}");
                    process::exit(1);
                });
                let j = json::parse_json(&raw).unwrap_or_else(|e| {
                    eprintln!("rail {cmd_name}: invalid JSON in '{p}': {e}");
                    process::exit(1);
                });
                ctx.workspace_evidence = Some(workspace::merge_workspace_evidence(
                    ctx.workspace_evidence.take(),
                    j,
                ));
                i += 2;
            }
            "--ui" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --ui requires a path");
                    process::exit(2);
                });
                let raw = fs::read_to_string(p).unwrap_or_else(|e| {
                    eprintln!("rail {cmd_name}: failed to read ui manifest '{p}': {e}");
                    process::exit(1);
                });
                let j = json::parse_json(&raw).unwrap_or_else(|e| {
                    eprintln!("rail {cmd_name}: invalid JSON in '{p}': {e}");
                    process::exit(1);
                });
                ctx.ui_manifests.push(j);
                i += 2;
            }
            "--machine" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --machine requires a path");
                    process::exit(2);
                });
                let raw = fs::read_to_string(p).unwrap_or_else(|e| {
                    eprintln!("rail {cmd_name}: failed to read machine manifest '{p}': {e}");
                    process::exit(1);
                });
                let j = json::parse_json(&raw).unwrap_or_else(|e| {
                    eprintln!("rail {cmd_name}: invalid JSON in '{p}': {e}");
                    process::exit(1);
                });
                ctx.machine_manifests.push(j);
                i += 2;
            }
            "--host-schema" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --host-schema requires a path");
                    process::exit(2);
                });
                let raw = fs::read_to_string(p).unwrap_or_else(|e| {
                    eprintln!("rail {cmd_name}: failed to read host schema '{p}': {e}");
                    process::exit(1);
                });
                let j = json::parse_json(&raw).unwrap_or_else(|e| {
                    eprintln!("rail {cmd_name}: invalid JSON in '{p}': {e}");
                    process::exit(1);
                });
                ctx.host_schema = Some(j);
                i += 2;
            }
            "--baseline" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --baseline requires a path");
                    process::exit(2);
                });
                baseline_path = Some(PathBuf::from(p));
                i += 2;
            }
            "--base-baseline" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --base-baseline requires a path");
                    process::exit(2);
                });
                base_baseline_path = Some(PathBuf::from(p));
                i += 2;
            }
            "--git-base-baseline" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --git-base-baseline requires <ref:path>");
                    process::exit(2);
                });
                git_base_baseline = Some(p.clone());
                i += 2;
            }
            "--out" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --out requires a path");
                    process::exit(2);
                });
                out_path = Some(PathBuf::from(p));
                i += 2;
            }
            other if other.starts_with("--") => {
                eprintln!("rail {cmd_name}: unknown flag '{other}'");
                process::exit(2);
            }
            other => {
                rail_path = Some(other.to_string());
                i += 1;
            }
        }
    }

    let rail_path = rail_path.unwrap_or_else(|| {
        eprintln!("rail {cmd_name}: missing <file.rail>");
        process::exit(2);
    });

    ParsedCheckArgs {
        rail_path,
        ctx,
        baseline_path,
        base_baseline_path,
        git_base_baseline,
        out_path,
    }
}

fn load_baseline_file(p: &Path) -> Vec<baseline::BaselineEntry> {
    let raw = fs::read_to_string(p).unwrap_or_else(|e| {
        eprintln!("rail: failed to read baseline '{}': {e}", p.display());
        process::exit(1);
    });
    let j = json::parse_json(&raw).unwrap_or_else(|e| {
        eprintln!("rail: invalid JSON in baseline '{}': {e}", p.display());
        process::exit(1);
    });
    baseline::parse_baseline_json(&j).unwrap_or_else(|e| {
        eprintln!("rail: invalid baseline '{}': {e}", p.display());
        process::exit(1);
    })
}

fn cmd_check(args: &[String]) {
    let parsed = parse_check_args(args, "check");
    let (rail, _) = load_rail(&parsed.rail_path);
    let mut report = checker::check_rail(&rail, &parsed.ctx);

    if let Some(b1_path) = &parsed.baseline_path {
        let b1 = load_baseline_file(b1_path);
        let b0 = if let Some(b0_path) = &parsed.base_baseline_path {
            Some(load_baseline_file(b0_path))
        } else if let Some(git_spec) = &parsed.git_base_baseline {
            let output = Command::new("git")
                .args(["show", git_spec])
                .output()
                .unwrap_or_else(|e| {
                    eprintln!("rail check: failed to invoke git show '{git_spec}': {e}");
                    process::exit(1);
                });
            if !output.status.success() {
                eprintln!(
                    "rail check: git show '{git_spec}' failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                process::exit(1);
            }
            let raw = String::from_utf8_lossy(&output.stdout);
            let j = json::parse_json(&raw).unwrap_or_else(|e| {
                eprintln!("rail check: invalid JSON in git base baseline '{git_spec}': {e}");
                process::exit(1);
            });
            Some(baseline::parse_baseline_json(&j).unwrap_or_else(|e| {
                eprintln!("rail check: invalid base baseline '{git_spec}': {e}");
                process::exit(1);
            }))
        } else {
            None
        };
        report = baseline::apply_baseline(report, &b1, b0.as_deref());
    }

    match report.outcome {
        checker::CheckOutcome::Pass => {
            println!(
                "rail check: PASS ({}, mode: {}, {} organ(s), {} mount(s), {} always law(s))",
                rail.name,
                rail.mode.as_str(),
                rail.organs.len(),
                rail.mounts.len(),
                rail.always.len()
            );
        }
        checker::CheckOutcome::Incomplete => {
            for d in &report.diagnostics {
                eprintln!("{d}");
            }
            eprintln!("rail check: INCOMPLETE (required evidence unavailable in {} mode)", rail.mode.as_str());
            process::exit(3);
        }
        checker::CheckOutcome::Fail => {
            for d in &report.diagnostics {
                eprintln!("{d}");
            }
            eprintln!("rail check: FAIL ({} diagnostic(s))", report.diagnostics.len());
            process::exit(1);
        }
    }
}

fn cmd_view(args: &[String]) {
    let path = args.first().unwrap_or_else(|| {
        eprintln!("Usage: rail view <file.rail>");
        process::exit(2);
    });
    let (rail, _) = load_rail(path);
    print!("{}", view::render_view(&rail));
}

/// Emit ONLY the canonical target-agnostic `topology.v1.json` binding plan (never `trust.toml`),
/// used for greenfield scaffolding before UI manifests exist. Still rejects any structural `FAIL` error.
fn cmd_plan(args: &[String]) {
    let parsed = parse_check_args(args, "plan");
    let out_file = parsed.out_path.unwrap_or_else(|| PathBuf::from("topology.v1.json"));
    let (rail, src) = load_rail(&parsed.rail_path);
    let report = checker::check_rail(&rail, &parsed.ctx);
    let errors: Vec<_> = report.errors().collect();
    if !errors.is_empty() {
        for d in errors {
            eprintln!("{d}");
        }
        process::exit(1);
    }
    if let Some(parent) = out_file.parent()
        && !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    fs::write(&out_file, emit::emit_topology_json(&rail, &src)).unwrap_or_else(|e| {
        eprintln!("rail plan: failed to write '{}': {e}", out_file.display());
        process::exit(1);
    });
    println!("rail plan: wrote canonical topology.v1.json to '{}'", out_file.display());
}

fn cmd_build(args: &[String]) {
    let parsed = parse_check_args(args, "build");
    let out_dir = parsed.out_path.unwrap_or_else(|| PathBuf::from("gen"));
    let (rail, src) = load_rail(&parsed.rail_path);

    // Run full check (fails on FAIL or INCOMPLETE in closed mode — no unverified build outputs!)
    let report = checker::check_rail(&rail, &parsed.ctx);
    match report.outcome {
        checker::CheckOutcome::Pass => {}
        checker::CheckOutcome::Incomplete => {
            for d in &report.diagnostics {
                eprintln!("{d}");
            }
            eprintln!("rail build: INCOMPLETE (supply required manifests/evidence before emitting artifacts in closed mode)");
            process::exit(3);
        }
        checker::CheckOutcome::Fail => {
            for d in &report.diagnostics {
                eprintln!("{d}");
            }
            process::exit(1);
        }
    }

    let trust_toml = match emit::emit_airlock_trust_toml(&rail, &src) {
        Ok(t) => t,
        Err(diags) => {
            for d in &diags {
                eprintln!("{d}");
            }
            process::exit(1);
        }
    };
    let topo_json = emit::emit_topology_json(&rail, &src);

    fs::create_dir_all(&out_dir).unwrap_or_else(|e| {
        eprintln!("rail build: failed to create '{}': {e}", out_dir.display());
        process::exit(1);
    });
    fs::write(out_dir.join("trust.toml"), trust_toml).unwrap();
    fs::write(out_dir.join("topology.v1.json"), topo_json).unwrap();
    println!(
        "rail build: wrote canonical trust.toml & topology.v1.json for '{}' to '{}'",
        rail.name,
        out_dir.display()
    );
}

fn cmd_diff(args: &[String]) {
    let (base_src, head_path) = if args.first().map(String::as_str) == Some("--git-base") {
        let git_spec = args.get(1).unwrap_or_else(|| {
            eprintln!("Usage: rail diff --git-base <ref:path> <head.rail>");
            process::exit(2);
        });
        let head = args.get(2).unwrap_or_else(|| {
            eprintln!("Usage: rail diff --git-base <ref:path> <head.rail>");
            process::exit(2);
        });
        let output = Command::new("git")
            .args(["show", git_spec])
            .output()
            .unwrap_or_else(|e| {
                eprintln!("rail diff: failed to invoke git show '{git_spec}': {e}");
                process::exit(1);
            });
        if !output.status.success() {
            eprintln!(
                "rail diff: git show '{git_spec}' failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            process::exit(1);
        }
        (String::from_utf8_lossy(&output.stdout).into_owned(), head.as_str())
    } else if args.len() >= 2 {
        let b = fs::read_to_string(&args[0]).unwrap_or_else(|e| {
            eprintln!("rail diff: failed to read base '{}': {e}", args[0]);
            process::exit(1);
        });
        (b, args[1].as_str())
    } else {
        eprintln!("Usage: rail diff --git-base <ref:path> <head.rail> | rail diff <base.rail> <head.rail>");
        process::exit(2);
    };

    let base_rail = parser::parse_rail(&base_src).unwrap_or_else(|e| {
        eprintln!("rail diff: base parse error: {e}");
        process::exit(1);
    });
    let (head_rail, _) = load_rail(head_path);
    let findings = diff::semantic_diff(&base_rail, &head_rail);
    if findings.is_empty() {
        println!("rail diff: OK (no capability widenings or invariant regressions)");
    } else {
        for f in &findings {
            eprintln!("BLOCKED {f}");
        }
        process::exit(1);
    }
}

fn cmd_baseline(args: &[String]) {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("Usage: rail baseline init|prune <file.rail> ...");
        process::exit(2);
    };
    let parsed = parse_check_args(&args[1..], &format!("baseline {sub}"));
    let (rail, _) = load_rail(&parsed.rail_path);
    let report = checker::check_rail(&rail, &parsed.ctx);

    if report.diagnostics.iter().any(|d| d.severity == checker::Severity::Incomplete) {
        for d in &report.diagnostics {
            eprintln!("{d}");
        }
        eprintln!("rail baseline {sub}: INCOMPLETE (cannot initialize or prune baseline with missing evidence)");
        process::exit(3);
    }

    match sub {
        "init" => {
            let out = parsed.out_path.unwrap_or_else(|| PathBuf::from("rail.baseline.json"));
            let mut entries = Vec::new();
            let mut ineligible = Vec::new();
            for d in &report.diagnostics {
                if baseline::is_baseline_eligible(d.code) {
                    entries.push(baseline::BaselineEntry::from_diag(d));
                } else {
                    ineligible.push(d);
                }
            }
            if !ineligible.is_empty() {
                for d in ineligible {
                    eprintln!("INELIGIBLE {d}");
                }
                eprintln!("rail baseline init: refused to baseline non-debt security/manifest errors");
                process::exit(1);
            }
            fs::write(&out, baseline::serialize_baseline_json(&entries)).unwrap();
            println!(
                "rail baseline init: wrote {} eligible debt entry(s) to '{}'",
                entries.len(),
                out.display()
            );
        }
        "prune" => {
            let b_path = parsed.baseline_path.unwrap_or_else(|| {
                eprintln!("rail baseline prune: requires --baseline <rail.baseline.json>");
                process::exit(2);
            });
            let current = load_baseline_file(&b_path);
            let pruned = baseline::prune_baseline(&report, &current).unwrap_or_else(|e| {
                eprintln!("rail baseline prune: {e}");
                process::exit(1);
            });
            let removed = current.len().saturating_sub(pruned.len());
            fs::write(&b_path, baseline::serialize_baseline_json(&pruned)).unwrap();
            println!(
                "rail baseline prune: removed {removed} resolved entry(s); {} remaining in '{}'",
                pruned.len(),
                b_path.display()
            );
        }
        other => {
            eprintln!("rail baseline: unknown action '{other}' (expected init | prune)");
            process::exit(2);
        }
    }
}
