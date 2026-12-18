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
use std::collections::{BTreeMap, BTreeSet};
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
  rail check    [--policy <root.rail>] <file.rail...> [--ui <ui.manifest.json>...] [--machine <machine.manifest.json>...] [--binding <binding.evidence.v1.json>...] [--require-binding-evidence] [--expected-pcm <file-or-dir>...] [--require-output-provenance] [--provenance-root <dir>] [--host-schema <host.schema.json>] [--workspace <dir>...] [--evidence <workspace.evidence.v1.json>...] [--baseline <rail.baseline.json>] [--git-base <ref> | --base-baseline <base.json> | --git-base-baseline <ref:path>]\n\
  rail view     <file.rail>\n\
  rail plan     <file.rail> --out <topology.v1.json>\n\
  rail build    [--policy <root.rail>] <file.rail...> --out <dir> [--ui ...] [--machine ...] [--host-schema ...] [--workspace ... | --evidence ...]\n\
  rail diff     <file.rail> --git-base <ref[:path]> [--summary] | rail diff <base.rail> <head.rail> [--summary]\n\
  rail baseline init  <file.rail> [check flags...] --out <rail.baseline.json>\n\
  rail baseline prune <file.rail> [check flags...] --baseline <rail.baseline.json>"
    );
}

/// Resolve a file path cleanly relative to the enclosing git repo root (or CWD if not in git).
fn repo_relative_path(path: &Path) -> Option<String> {
    let abs = fs::canonicalize(path).ok().unwrap_or_else(|| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            env::current_dir().map(|c| c.join(path)).unwrap_or_else(|_| path.to_path_buf())
        }
    });
    let search_dir = abs.parent().unwrap_or_else(|| Path::new("."));
    if let Ok(out) = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(search_dir)
        .output()
        && out.status.success()
    {
        let root_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if let Ok(canon_root) = fs::canonicalize(&root_str)
            && let Ok(rel) = abs.strip_prefix(&canon_root)
        {
            let s = rel.to_string_lossy().replace('\\', "/");
            if !s.is_empty() && !s.starts_with('/') && !s.contains("..") {
                return Some(s);
            }
        }
    }
    if let Ok(cwd) = env::current_dir().and_then(fs::canonicalize)
        && let Ok(rel) = abs.strip_prefix(&cwd)
    {
        let s = rel.to_string_lossy().replace('\\', "/");
        if !s.is_empty() && !s.starts_with('/') && !s.contains("..") {
            return Some(s);
        }
    }
    let raw = path.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim_start_matches("./");
    if !trimmed.is_empty() && !trimmed.starts_with('/') && !trimmed.contains("..") {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn git_show_file(spec: &str, context_dir: Option<&Path>) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.args(["show", spec]);
    if let Some(d) = context_dir
        && !d.as_os_str().is_empty()
    {
        cmd.current_dir(d);
    }
    let output = cmd
        .output()
        .map_err(|e| format!("failed to invoke git show '{spec}': {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git show '{spec}' failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn expand_ts_workspace_globs(ws_dir: &Path, patterns: &[String]) -> Vec<PathBuf> {
    let mut pkg_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for raw in patterns {
        let pat = raw.trim().trim_matches('"').trim_matches('\'').trim_end_matches('/');
        if pat.is_empty() || pat.starts_with('!') {
            continue;
        }
        if let Some(prefix) = pat.strip_suffix("/*") {
            let base = ws_dir.join(prefix);
            if let Ok(entries) = fs::read_dir(&base) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    if p.is_dir() && p.join("package.json").is_file() {
                        pkg_dirs.insert(p);
                    }
                }
            }
        } else {
            let p = ws_dir.join(pat);
            if p.is_dir() && p.join("package.json").is_file() {
                pkg_dirs.insert(p);
            }
        }
    }
    pkg_dirs.into_iter().collect()
}

fn parse_pnpm_workspace_yaml(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_packages = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "packages:" {
            in_packages = true;
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.starts_with('-') {
            in_packages = false;
            continue;
        }
        if in_packages && let Some(item) = trimmed.strip_prefix('-') {
            let clean = item.trim().trim_matches('"').trim_matches('\'').to_string();
            if !clean.is_empty() {
                out.push(clean);
            }
        }
    }
    out
}

/// Pure-Rust TypeScript/pnpm/npm workspace evidence scanner (zero Node dependency).
fn collect_ts_workspace_evidence(ws_dir: &Path) -> Option<json::Json> {
    let mut patterns: Vec<String> = Vec::new();
    let pnpm_yaml = ws_dir.join("pnpm-workspace.yaml");
    if pnpm_yaml.is_file()
        && let Ok(raw) = fs::read_to_string(&pnpm_yaml)
    {
        patterns.extend(parse_pnpm_workspace_yaml(&raw));
    }
    let root_pkg = ws_dir.join("package.json");
    if patterns.is_empty() && root_pkg.is_file()
        && let Ok(raw) = fs::read_to_string(&root_pkg)
        && let Ok(j) = json::parse_json(&raw)
    {
        if let Some(ws_arr) = j.get("workspaces").and_then(json::Json::as_arr) {
            for item in ws_arr {
                if let Some(s) = item.as_str() {
                    patterns.push(s.to_string());
                }
            }
        } else if let Some(pkgs) = j
            .get("workspaces")
            .and_then(|w| w.get("packages"))
            .and_then(json::Json::as_arr)
        {
            for item in pkgs {
                if let Some(s) = item.as_str() {
                    patterns.push(s.to_string());
                }
            }
        }
    }
    if patterns.is_empty() {
        return None;
    }

    let pkg_dirs = expand_ts_workspace_globs(ws_dir, &patterns);
    if pkg_dirs.is_empty() {
        return None;
    }

    let mut parsed_pkgs: Vec<(String, String, Vec<String>, Vec<String>)> = Vec::new();
    let mut internal_names: BTreeSet<String> = BTreeSet::new();
    for dir in &pkg_dirs {
        let Ok(raw) = fs::read_to_string(dir.join("package.json")) else {
            continue;
        };
        let Ok(j) = json::parse_json(&raw) else {
            continue;
        };
        let rel = dir
            .strip_prefix(ws_dir)
            .unwrap_or(dir)
            .to_string_lossy()
            .replace('\\', "/");
        let name = j
            .get("name")
            .and_then(json::Json::as_str)
            .map(String::from)
            .unwrap_or_else(|| rel.clone());
        internal_names.insert(name.clone());
        let deps: Vec<String> = j
            .get("dependencies")
            .and_then(json::Json::as_obj)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let dev_deps: Vec<String> = j
            .get("devDependencies")
            .and_then(json::Json::as_obj)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        parsed_pkgs.push((name, rel, deps, dev_deps));
    }

    let mut pkg_objs: Vec<json::Json> = Vec::new();
    for (name, rel, deps, dev_deps) in parsed_pkgs {
        let mut prod_internal = Vec::new();
        let mut dev_internal = Vec::new();
        let mut external = Vec::new();
        for d in deps {
            if internal_names.contains(&d) {
                prod_internal.push(json::Json::Str(d));
            } else {
                external.push(json::Json::Str(d));
            }
        }
        for d in dev_deps {
            if internal_names.contains(&d) {
                dev_internal.push(json::Json::Str(d));
            } else {
                external.push(json::Json::Str(d));
            }
        }
        let mut obj = BTreeMap::new();
        obj.insert("name".into(), json::Json::Str(name));
        obj.insert("path".into(), json::Json::Str(rel));
        obj.insert("prod_deps".into(), json::Json::Arr(prod_internal));
        obj.insert("dev_deps".into(), json::Json::Arr(dev_internal));
        obj.insert("external_deps".into(), json::Json::Arr(external));
        pkg_objs.push(json::Json::Obj(obj));
    }

    let mut root = BTreeMap::new();
    root.insert("schema".into(), json::Json::Str("workspace.evidence.v1".into()));
    root.insert("ecosystem".into(), json::Json::Str("typescript".into()));
    root.insert("packages".into(), json::Json::Arr(pkg_objs));
    Some(json::Json::Obj(root))
}

fn collect_workspace_evidence(ws_dir: &Path) -> json::Json {
    let mut combined: Option<json::Json> = None;
    if ws_dir.join("Cargo.toml").is_file() {
        let ev = collect_cargo_evidence(ws_dir);
        combined = Some(workspace::merge_workspace_evidence(combined, ev));
    }
    if let Some(ts_ev) = collect_ts_workspace_evidence(ws_dir) {
        combined = Some(workspace::merge_workspace_evidence(combined, ts_ev));
    }
    combined.unwrap_or_else(|| {
        eprintln!(
            "rail: '{}' contains neither Cargo.toml nor a pnpm/npm workspace (pnpm-workspace.yaml / package.json workspaces)",
            ws_dir.display()
        );
        process::exit(1);
    })
}

fn collect_pcm_files_recursive(
    dir: &Path,
    visited: &mut std::collections::BTreeSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let canon_dir = fs::canonicalize(dir)
        .map_err(|e| format!("failed to canonicalize directory '{}': {e}", dir.display()))?;
    if !visited.insert(canon_dir) {
        return Ok(());
    }
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| format!("failed to read directory entry in '{}': {e}", dir.display()))?;
        children.push(entry.path());
    }
    children.sort();
    for p in children {
        let meta = fs::metadata(&p)
            .map_err(|e| format!("failed to inspect '{}': {e}", p.display()))?;
        if meta.is_dir() {
            collect_pcm_files_recursive(&p, visited, out)?;
        } else if p.extension().and_then(|e| e.to_str()) == Some("pcm") {
            let canon = fs::canonicalize(&p)
                .map_err(|e| format!("failed to canonicalize '{}': {e}", p.display()))?;
            out.push(canon);
        }
    }
    Ok(())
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
    rail_paths: Vec<String>,
    policy_path: Option<PathBuf>,
    ctx: checker::CheckContext,
    baseline_path: Option<PathBuf>,
    base_baseline_path: Option<PathBuf>,
    git_base_baseline: Option<String>,
    git_base_ref: Option<String>,
    out_path: Option<PathBuf>,
}

fn parse_check_args(args: &[String], cmd_name: &str) -> ParsedCheckArgs {
    let mut rail_paths: Vec<String> = Vec::new();
    let mut policy_path: Option<PathBuf> = None;
    let mut ctx = checker::CheckContext::default();
    let mut baseline_path: Option<PathBuf> = None;
    let mut base_baseline_path: Option<PathBuf> = None;
    let mut git_base_baseline: Option<String> = None;
    let mut git_base_ref: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--policy" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --policy requires a root <policy.rail> path");
                    process::exit(2);
                });
                policy_path = Some(PathBuf::from(p));
                i += 2;
            }
            "--workspace" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --workspace requires a Cargo or TS/pnpm workspace directory");
                    process::exit(2);
                });
                let ev = collect_workspace_evidence(Path::new(p));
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
            "--binding" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --binding requires a path");
                    process::exit(2);
                });
                let raw = fs::read_to_string(p).unwrap_or_else(|e| {
                    eprintln!("rail {cmd_name}: failed to read binding evidence '{p}': {e}");
                    process::exit(1);
                });
                let j = json::parse_json(&raw).unwrap_or_else(|e| {
                    eprintln!("rail {cmd_name}: invalid JSON in '{p}': {e}");
                    process::exit(1);
                });
                ctx.binding_evidences.push(j);
                i += 2;
            }
            "--require-binding-evidence" => {
                ctx.require_binding_evidence = true;
                i += 1;
            }
            "--expected-pcm" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --expected-pcm requires a .pcm file or directory");
                    process::exit(2);
                });
                let path = PathBuf::from(p);
                if p.starts_with("--") && !path.exists() {
                    eprintln!("rail {cmd_name}: --expected-pcm requires a .pcm file or directory (got flag '{p}')");
                    process::exit(2);
                }
                let meta = fs::metadata(&path).unwrap_or_else(|e| {
                    eprintln!(
                        "rail {cmd_name}: --expected-pcm path '{}' cannot be accessed: {e}",
                        path.display()
                    );
                    process::exit(1);
                });
                if meta.is_dir() {
                    let mut found = Vec::new();
                    let mut visited = std::collections::BTreeSet::new();
                    if let Err(e) = collect_pcm_files_recursive(&path, &mut visited, &mut found) {
                        eprintln!("rail {cmd_name}: --expected-pcm traversal error: {e}");
                        process::exit(1);
                    }
                    found.sort();
                    found.dedup();
                    if found.is_empty() {
                        eprintln!(
                            "rail {cmd_name}: --expected-pcm directory '{}' contains 0 .pcm files",
                            path.display()
                        );
                        process::exit(1);
                    }
                    ctx.expected_pcm_files.extend(found);
                } else if meta.is_file() {
                    if path.extension().and_then(|e| e.to_str()) != Some("pcm") {
                        eprintln!(
                            "rail {cmd_name}: --expected-pcm file '{}' must have a .pcm extension",
                            path.display()
                        );
                        process::exit(1);
                    }
                    let canon = fs::canonicalize(&path).unwrap_or_else(|e| {
                        eprintln!(
                            "rail {cmd_name}: failed to canonicalize --expected-pcm '{}': {e}",
                            path.display()
                        );
                        process::exit(1);
                    });
                    ctx.expected_pcm_files.push(canon);
                } else {
                    eprintln!(
                        "rail {cmd_name}: --expected-pcm path '{}' is neither a file nor a directory",
                        path.display()
                    );
                    process::exit(1);
                }
                i += 2;
            }
            "--require-output-provenance" => {
                ctx.require_output_provenance = true;
                i += 1;
            }
            "--provenance-root" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --provenance-root requires a directory");
                    process::exit(2);
                });
                ctx.provenance_base_dir = Some(PathBuf::from(p));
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
            "--git-base" => {
                let p = args.get(i + 1).unwrap_or_else(|| {
                    eprintln!("rail {cmd_name}: --git-base requires a git ref (e.g. origin/main)");
                    process::exit(2);
                });
                git_base_ref = Some(p.clone());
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
                rail_paths.push(other.to_string());
                i += 1;
            }
        }
    }

    if rail_paths.is_empty() {
        eprintln!("rail {cmd_name}: missing <file.rail>");
        process::exit(2);
    }
    if policy_path.is_none() && rail_paths.len() > 1 {
        eprintln!(
            "rail {cmd_name}: multiple .rail files require --policy <root.rail> (got {} files)",
            rail_paths.len()
        );
        process::exit(2);
    }

    ParsedCheckArgs {
        rail_paths,
        policy_path,
        ctx,
        baseline_path,
        base_baseline_path,
        git_base_baseline,
        git_base_ref,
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

    if let Some(policy_path) = &parsed.policy_path {
        let policy_str = policy_path.to_string_lossy().to_string();
        let (policy_rail, _) = load_rail(&policy_str);
        let mut any_fail = false;
        let mut any_incomplete = false;
        let mut total_mounts = 0usize;

        for frag_path in &parsed.rail_paths {
            let (frag_rail, _) = load_rail(frag_path);
            let report = checker::check_mount_fragment(&frag_rail, &policy_rail, &parsed.ctx);
            match report.outcome {
                checker::CheckOutcome::Pass => {
                    total_mounts += frag_rail.mounts.len();
                    println!(
                        "  ✓ {frag_path} ({}, {} mount(s))",
                        frag_rail.name,
                        frag_rail.mounts.len()
                    );
                }
                checker::CheckOutcome::Incomplete => {
                    any_incomplete = true;
                    for d in &report.diagnostics {
                        eprintln!("[{frag_path}] {d}");
                    }
                }
                checker::CheckOutcome::Fail => {
                    any_fail = true;
                    for d in &report.diagnostics {
                        eprintln!("[{frag_path}] {d}");
                    }
                }
            }
        }

        if any_fail {
            eprintln!(
                "rail check: FAIL across {} mount fragment(s) against policy '{}'",
                parsed.rail_paths.len(),
                policy_rail.name
            );
            process::exit(1);
        }
        if any_incomplete {
            eprintln!(
                "rail check: INCOMPLETE across {} mount fragment(s) against policy '{}' (mode: {})",
                parsed.rail_paths.len(),
                policy_rail.name,
                policy_rail.mode.as_str()
            );
            process::exit(3);
        }
        println!(
            "rail check: PASS ({} fragment(s), {} mount(s), policy: '{}', mode: {})",
            parsed.rail_paths.len(),
            total_mounts,
            policy_rail.name,
            policy_rail.mode.as_str()
        );
        return;
    }

    let (rail, _) = load_rail(&parsed.rail_paths[0]);
    let mut report = checker::check_rail(&rail, &parsed.ctx);

    if let Some(b1_path) = &parsed.baseline_path {
        let b1 = load_baseline_file(b1_path);
        let resolved_git_spec = parsed.git_base_baseline.clone().or_else(|| {
            parsed.git_base_ref.as_ref().and_then(|git_ref| {
                if git_ref.contains(':') {
                    Some(git_ref.clone())
                } else {
                    repo_relative_path(b1_path).map(|rel| format!("{git_ref}:{rel}"))
                }
            })
        });
        let b0 = if let Some(b0_path) = &parsed.base_baseline_path {
            Some(load_baseline_file(b0_path))
        } else if let Some(git_spec) = &resolved_git_spec {
            let raw = git_show_file(git_spec, b1_path.parent()).unwrap_or_else(|e| {
                eprintln!("rail check: {e}");
                process::exit(1);
            });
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
    let (rail, src) = load_rail(&parsed.rail_paths[0]);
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

    if let Some(policy_path) = &parsed.policy_path {
        let policy_str = policy_path.to_string_lossy().to_string();
        let (policy_rail, _) = load_rail(&policy_str);
        fs::create_dir_all(&out_dir).unwrap_or_else(|e| {
            eprintln!("rail build: failed to create '{}': {e}", out_dir.display());
            process::exit(1);
        });
        let mut written = Vec::new();
        for frag_path in &parsed.rail_paths {
            let (frag_rail, frag_src) = load_rail(frag_path);
            let report = checker::check_mount_fragment(&frag_rail, &policy_rail, &parsed.ctx);
            match report.outcome {
                checker::CheckOutcome::Pass => {}
                checker::CheckOutcome::Incomplete => {
                    for d in &report.diagnostics {
                        eprintln!("[{frag_path}] {d}");
                    }
                    eprintln!("rail build: INCOMPLETE for '{frag_path}' against policy '{}'", policy_rail.name);
                    process::exit(3);
                }
                checker::CheckOutcome::Fail => {
                    for d in &report.diagnostics {
                        eprintln!("[{frag_path}] {d}");
                    }
                    process::exit(1);
                }
            }
            let (effective, _) = checker::compose_mount_fragment(&frag_rail, &policy_rail);
            let topo_json = emit::emit_topology_json(&effective, &frag_src);
            let file_name = format!("{}.topology.v1.json", effective.name);
            let dest = out_dir.join(&file_name);
            fs::write(&dest, topo_json).unwrap_or_else(|e| {
                eprintln!("rail build: failed to write '{}': {e}", dest.display());
                process::exit(1);
            });
            written.push(file_name);
        }
        println!(
            "rail build: wrote {} fragment topology file(s) ({}) to '{}' under policy '{}' (trust.toml untouched)",
            written.len(),
            written.join(", "),
            out_dir.display(),
            policy_rail.name
        );
        return;
    }

    let (rail, src) = load_rail(&parsed.rail_paths[0]);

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

    // Seal the source `.rail` path into Airlock's `protected_files` when clean & repo-relative
    // so an agent cannot widen `.rail` and regenerate `trust.toml` without operator re-signing.
    let protected_rel = repo_relative_path(Path::new(&parsed.rail_paths[0]));
    let protected_slice: Vec<&str> = protected_rel.iter().map(String::as_str).collect();
    let trust_toml = match emit::emit_airlock_trust_toml_with_protected(&rail, &src, &protected_slice) {
        Ok(t) => t,
        Err(diags) => {
            for d in &diags {
                eprintln!("{d}");
            }
            process::exit(1);
        }
    };
    let topo_json = emit::emit_topology_json(&rail, &src);
    let store_policy_json = match emit::emit_store_policy_json(&rail) {
        Ok(s) => s,
        Err(diags) => {
            for d in &diags {
                eprintln!("{d}");
            }
            process::exit(1);
        }
    };

    fs::create_dir_all(&out_dir).unwrap_or_else(|e| {
        eprintln!("rail build: failed to create '{}': {e}", out_dir.display());
        process::exit(1);
    });
    let write_atomic = |dest: &Path, content: &str| {
        let tmp = dest.with_extension(format!("tmp.{}", process::id()));
        let mut f = fs::File::create(&tmp).unwrap_or_else(|e| {
            eprintln!("rail build: failed to create temp '{}': {e}", tmp.display());
            process::exit(1);
        });
        if let Err(e) = std::io::Write::write_all(&mut f, content.as_bytes())
            .and_then(|_| f.sync_all())
        {
            let _ = fs::remove_file(&tmp);
            eprintln!("rail build: failed to write '{}': {e}", dest.display());
            process::exit(1);
        }
        if let Err(e) = fs::rename(&tmp, dest) {
            let _ = fs::remove_file(&tmp);
            eprintln!("rail build: failed to commit '{}': {e}", dest.display());
            process::exit(1);
        }
    };
    write_atomic(&out_dir.join("trust.toml"), &trust_toml);
    write_atomic(&out_dir.join("topology.v1.json"), &topo_json);
    let store_policy_path = out_dir.join("store_policy.json");
    let mut artifacts = vec![
        ("trust.toml", airail_core::sha256::sha256_hex(trust_toml.as_bytes())),
        ("topology.v1.json", airail_core::sha256::sha256_hex(topo_json.as_bytes())),
    ];
    if let Some(store_json) = store_policy_json {
        write_atomic(&store_policy_path, &store_json);
        artifacts.push((
            "store_policy.json",
            airail_core::sha256::sha256_hex(store_json.as_bytes()),
        ));
    } else {
        // Remove any stale store_policy.json from an earlier build; fail loudly on I/O errors
        // (ignoring only NotFound) so stale policy files can never survive silently.
        match fs::remove_file(&store_policy_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!(
                    "rail build: failed to remove stale '{}': {e}",
                    store_policy_path.display()
                );
                process::exit(1);
            }
        }
    }
    // Commit coherent generation manifest LAST via atomic tmp->fsync->rename so consumers
    // can verify the exact artifact set and SHA-256 digests of this build generation!
    let mut manifest_json = format!(
        "{{\n  \"schema\": \"rail.build.v1\",\n  \"rail\": \"{}\",\n  \"artifacts\": [\n",
        rail.name
    );
    for (idx, (name, digest)) in artifacts.iter().enumerate() {
        let comma = if idx + 1 < artifacts.len() { "," } else { "" };
        manifest_json.push_str(&format!(
            "    {{ \"file\": \"{name}\", \"sha256\": \"sha256:{digest}\" }}{comma}\n"
        ));
    }
    manifest_json.push_str("  ]\n}\n");
    write_atomic(&out_dir.join("build.manifest.v1.json"), &manifest_json);
    let names: Vec<&str> = artifacts.iter().map(|(n, _)| *n).collect();
    println!(
        "rail build: wrote coherent generation ({} + build.manifest.v1.json) for '{}' to '{}'",
        names.join(", "),
        rail.name,
        out_dir.display()
    );
}

fn cmd_diff(args: &[String]) {
    let mut git_base: Option<String> = None;
    let mut summary = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--git-base" {
            let Some(v) = args.get(i + 1) else {
                eprintln!("Usage: rail diff <head.rail> --git-base <ref[:path]> [--summary] | rail diff <base.rail> <head.rail> [--summary]");
                process::exit(2);
            };
            git_base = Some(v.clone());
            i += 2;
        } else if args[i] == "--base" {
            let Some(v) = args.get(i + 1) else {
                eprintln!("Usage: rail diff <head.rail> --base <base.rail> [--summary]");
                process::exit(2);
            };
            positional.insert(0, v.clone());
            i += 2;
        } else if args[i] == "--summary" {
            summary = true;
            i += 1;
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }

    let (base_src, head_path) = if let Some(git_ref) = git_base {
        let Some(head) = positional.first() else {
            eprintln!("Usage: rail diff <head.rail> --git-base <ref[:path]> [--summary]");
            process::exit(2);
        };
        let git_spec = if git_ref.contains(':') {
            git_ref
        } else {
            let rel = repo_relative_path(Path::new(head)).unwrap_or_else(|| {
                eprintln!("rail diff: cannot resolve repo-relative path for '{head}'; pass --git-base <ref:path>");
                process::exit(1);
            });
            format!("{git_ref}:{rel}")
        };
        let raw = git_show_file(&git_spec, Path::new(head).parent()).unwrap_or_else(|e| {
            eprintln!("rail diff: {e}");
            process::exit(1);
        });
        (raw, head.clone())
    } else if positional.len() >= 2 {
        let b = fs::read_to_string(&positional[0]).unwrap_or_else(|e| {
            eprintln!("rail diff: failed to read base '{}': {e}", positional[0]);
            process::exit(1);
        });
        (b, positional[1].clone())
    } else {
        eprintln!("Usage: rail diff <head.rail> --git-base <ref[:path]> [--summary] | rail diff <base.rail> <head.rail> [--summary]");
        process::exit(2);
    };

    let base_rail = parser::parse_rail(&base_src).unwrap_or_else(|e| {
        eprintln!("rail diff: base parse error: {e}");
        process::exit(1);
    });
    let (head_rail, _) = load_rail(&head_path);
    let findings = diff::semantic_diff(&base_rail, &head_rail);
    if summary {
        print!("{}", diff::render_review_card(&base_rail, &head_rail, &findings));
        if !findings.is_empty() {
            process::exit(1);
        }
    } else if findings.is_empty() {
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
    let (rail, _) = load_rail(&parsed.rail_paths[0]);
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
