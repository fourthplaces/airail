//! Pure, zero-dependency canonical workspace evidence verifier (`workspace.evidence.v1`).
//!
//! Ecosystem tools (`cargo metadata --no-deps --format-version 1`, TypeScript module resolvers, etc.)
//! produce authoritative dependency evidence JSON; `airail-core` verifies that evidence against `.rail`.

use crate::ast::{RailFile, RailMode};
use crate::checker::Diagnostic;
use crate::json::{escape_json, Json};
use std::collections::{BTreeMap, BTreeSet};

/// Purely merge two `workspace.evidence.v1` JSON objects (e.g., Cargo `--workspace` + TS `--evidence`)
/// into one combined polyglot evidence object. Zero I/O.
pub fn merge_workspace_evidence(existing: Option<Json>, incoming: Json) -> Json {
    let Some(mut base) = existing else {
        return incoming;
    };
    let incoming_pkgs = incoming
        .get("packages")
        .and_then(Json::as_arr)
        .map(|s| s.to_vec())
        .unwrap_or_default();
    let incoming_eco = incoming
        .get("ecosystem")
        .and_then(Json::as_str)
        .map(String::from);

    if let Json::Obj(ref mut map) = base {
        let base_eco = map.get("ecosystem").and_then(Json::as_str).map(String::from);
        if base_eco != incoming_eco && incoming_eco.is_some() {
            map.insert("ecosystem".into(), Json::Str("polyglot".into()));
        }
        match map.get_mut("packages") {
            Some(Json::Arr(arr)) => arr.extend(incoming_pkgs),
            _ => {
                map.insert("packages".into(), Json::Arr(incoming_pkgs));
            }
        }
        base
    } else {
        incoming
    }
}

/// Convert authoritative `cargo metadata --no-deps --format-version 1` JSON into canonical
/// `workspace.evidence.v1` JSON string (pure function, zero I/O).
pub fn cargo_metadata_to_evidence_json(meta: &Json) -> Result<String, String> {
    let ws_root = meta
        .get("workspace_root")
        .and_then(Json::as_str)
        .unwrap_or("")
        .trim_end_matches('/');

    let ws_members: BTreeSet<String> = meta
        .get("workspace_members")
        .and_then(Json::as_arr)
        .ok_or_else(|| "cargo metadata missing `workspace_members` array".to_string())?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();

    let packages = meta
        .get("packages")
        .and_then(Json::as_arr)
        .ok_or_else(|| "cargo metadata missing `packages` array".to_string())?;

    // Map package name -> workspace member organ key (from manifest_path dir leaf)
    let mut pkg_name_to_key: BTreeMap<String, String> = BTreeMap::new();
    let mut member_pkgs: Vec<(&Json, String, String)> = Vec::new();

    for pkg in packages {
        let id = pkg.get("id").and_then(Json::as_str).unwrap_or("");
        if !ws_members.is_empty() && !ws_members.contains(id) {
            continue;
        }
        let name = pkg.get("name").and_then(Json::as_str).unwrap_or("");
        let manifest_path = pkg.get("manifest_path").and_then(Json::as_str).unwrap_or("");
        let dir = manifest_path
            .strip_suffix("/Cargo.toml")
            .unwrap_or(manifest_path);
        let rel_path = if !ws_root.is_empty() {
            dir.strip_prefix(ws_root)
                .map(|s| s.trim_start_matches('/'))
                .unwrap_or(dir)
        } else {
            dir
        };
        let leaf = rel_path.rsplit('/').next().unwrap_or(name);
        let key = norm_name(if leaf.is_empty() { name } else { leaf });
        pkg_name_to_key.insert(name.to_string(), key.clone());
        pkg_name_to_key.insert(norm_name(name), key.clone());
        member_pkgs.push((pkg, rel_path.to_string(), key));
    }

    let mut pkg_entries = Vec::new();
    for (pkg, rel_path, key) in member_pkgs {
        let pkg_name = pkg.get("name").and_then(Json::as_str).unwrap_or(&key);
        let mut prod_deps: BTreeSet<String> = BTreeSet::new();
        let mut dev_deps: BTreeSet<String> = BTreeSet::new();
        let mut ext_deps: BTreeSet<String> = BTreeSet::new();

        if let Some(deps) = pkg.get("dependencies").and_then(Json::as_arr) {
            for d in deps {
                let d_name = d.get("name").and_then(Json::as_str).unwrap_or("");
                let kind = d.get("kind").and_then(Json::as_str); // null -> normal, "build" -> build, "dev" -> dev
                let is_dev = kind == Some("dev");
                let has_local_path = d.get("path").and_then(Json::as_str).is_some();

                let in_tree_key = if has_local_path || d.get("source").is_none() || matches!(d.get("source"), Some(Json::Null)) {
                    pkg_name_to_key
                        .get(d_name)
                        .or_else(|| pkg_name_to_key.get(&norm_name(d_name)))
                        .cloned()
                } else {
                    None
                };

                if let Some(in_tree) = in_tree_key {
                    if in_tree != key {
                        if is_dev {
                            dev_deps.insert(in_tree);
                        } else {
                            prod_deps.insert(in_tree);
                        }
                    }
                } else if !is_dev && !d_name.is_empty() {
                    ext_deps.insert(d_name.to_string());
                }
            }
        }

        let prod_json: Vec<String> = prod_deps.iter().map(|s| escape_json(s)).collect();
        let dev_json: Vec<String> = dev_deps.iter().map(|s| escape_json(s)).collect();
        let ext_json: Vec<String> = ext_deps.iter().map(|s| escape_json(s)).collect();

        pkg_entries.push(format!(
            "    {{ \"name\": {}, \"package\": {}, \"path\": {}, \"prod_deps\": [{}], \"dev_deps\": [{}], \"external_deps\": [{}] }}",
            escape_json(&key),
            escape_json(pkg_name),
            escape_json(&rel_path),
            prod_json.join(", "),
            dev_json.join(", "),
            ext_json.join(", ")
        ));
    }

    Ok(format!(
        "{{\n  \"schema\": \"workspace.evidence.v1\",\n  \"ecosystem\": \"cargo\",\n  \"producer\": \"cargo-metadata\",\n  \"packages\": [\n{}\n  ]\n}}\n",
        pkg_entries.join(",\n")
    ))
}

/// Verify canonical `workspace.evidence.v1` JSON against a `.rail` file.
pub fn check_workspace_evidence(rail: &RailFile, ev: &Json) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let Some(pkgs) = ev.get("packages").and_then(Json::as_arr) else {
        diags.push(Diagnostic::err_id(
            "RAIL-WS-EMPTY",
            rail.span.line,
            rail.name.clone(),
            None,
            "workspace.packages",
            "workspace evidence contains no `packages` array",
        ));
        return diags;
    };

    let mut organs_by_norm: BTreeMap<String, &crate::ast::OrganDecl> = BTreeMap::new();
    for o in &rail.organs {
        organs_by_norm.insert(norm_name(&o.name), o);
    }

    let mut seen_organs: BTreeSet<String> = BTreeSet::new();

    for p in pkgs {
        let name = p.get("name").and_then(Json::as_str).unwrap_or("");
        let rel_path = p.get("path").and_then(Json::as_str).unwrap_or(name);
        let m_key = norm_name(name);
        seen_organs.insert(m_key.clone());

        let Some(organ) = organs_by_norm.get(&m_key) else {
            if rail.mode == RailMode::Closed || rail.mode == RailMode::Ratchet {
                diags.push(Diagnostic::err_id(
                    "RAIL-WS-UNLISTED",
                    rail.span.line,
                    rel_path,
                    None,
                    format!("ws:unlisted:{m_key}"),
                    format!(
                        "workspace package '{rel_path}' is not declared in {}.rail ({} mode: a new package is a decision)",
                        rail.name,
                        rail.mode.as_str()
                    ),
                ));
            }
            continue;
        };

        let prod_allow: BTreeSet<String> = organ.allow().into_iter().map(|s| norm_name(&s)).collect();
        let dev_allow: BTreeSet<String> = organ.dev_allow().into_iter().map(|s| norm_name(&s)).collect();

        let prod_deps: BTreeSet<String> = p
            .get("prod_deps")
            .and_then(Json::as_arr)
            .map(|a| a.iter().filter_map(|v| v.as_str().map(norm_name)).collect())
            .unwrap_or_default();
        let dev_deps: BTreeSet<String> = p
            .get("dev_deps")
            .and_then(Json::as_arr)
            .map(|a| a.iter().filter_map(|v| v.as_str().map(norm_name)).collect())
            .unwrap_or_default();

        // 1. Forbidden prod deps & dev_allow leaked into prod
        for dep_key in &prod_deps {
            if dep_key == &m_key {
                continue;
            }
            if dev_allow.contains(dep_key) && !prod_allow.contains(dep_key) {
                diags.push(Diagnostic::err_id(
                    "RAIL-WS-DEV-IN-PROD",
                    organ.span.line,
                    &organ.name,
                    Some(dep_key.clone()),
                    format!("ws:{}:prod_uses_dev_allow:{dep_key}", organ.name),
                    format!(
                        "package '{rel_path}' imports '{dep_key}' in production dependencies, but '{dep_key}' is only in `dev_allow`"
                    ),
                ));
            } else if !prod_allow.contains(dep_key) {
                diags.push(Diagnostic::err_id(
                    "RAIL-WS-EDGE-FORBIDDEN",
                    organ.span.line,
                    &organ.name,
                    Some(dep_key.clone()),
                    format!("ws:{}:prod->{dep_key}", organ.name),
                    format!(
                        "package '{rel_path}' depends on in-tree package '{dep_key}' which is NOT in `{}.allow`",
                        organ.name
                    ),
                ));
            }
        }

        // 2. Forbidden dev deps
        for dep_key in &dev_deps {
            if dep_key == &m_key {
                continue;
            }
            if !prod_allow.contains(dep_key) && !dev_allow.contains(dep_key) {
                diags.push(Diagnostic::err_id(
                    "RAIL-WS-DEV-EDGE-FORBIDDEN",
                    organ.span.line,
                    &organ.name,
                    Some(dep_key.clone()),
                    format!("ws:{}:dev->{dep_key}", organ.name),
                    format!(
                        "package '{rel_path}' dev-depends on in-tree package '{dep_key}' which is NOT in `{}.allow` or `dev_allow`",
                        organ.name
                    ),
                ));
            }
        }

        // 3. Dead/stale `allow` & `dev_allow` edge check (stops bit rot after refactors)
        for allowed in &prod_allow {
            if !prod_deps.contains(allowed) && !dev_deps.contains(allowed) {
                diags.push(Diagnostic::err_id(
                    "RAIL-WS-DEAD-ALLOW",
                    organ.span.line,
                    &organ.name,
                    Some(allowed.clone()),
                    format!("ws:{}:dead_allow:{allowed}", organ.name),
                    format!(
                        "organ '{}' declares `allow: [{allowed}]`, but package '{rel_path}' does not depend on '{allowed}' (stale edge)",
                        organ.name
                    ),
                ));
            }
        }
        for allowed in &dev_allow {
            if !dev_deps.contains(allowed) && !prod_deps.contains(allowed) {
                diags.push(Diagnostic::err_id(
                    "RAIL-WS-DEAD-ALLOW",
                    organ.span.line,
                    &organ.name,
                    Some(allowed.clone()),
                    format!("ws:{}:dead_dev_allow:{allowed}", organ.name),
                    format!(
                        "organ '{}' declares `dev_allow: [{allowed}]`, but package '{rel_path}' does not dev-depend on '{allowed}' (stale edge)",
                        organ.name
                    ),
                ));
            }
        }

        // 4. External capability / `reaches` enforcement on real external_deps
        if organ.modifier != crate::ast::OrganMod::Dev {
            let declared_reaches: BTreeSet<String> = organ.reaches().into_iter().collect();
            let ext_deps: Vec<String> = p
                .get("external_deps")
                .and_then(Json::as_arr)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            for ext in &ext_deps {
                if let Some(req_cap) = external_dep_required_reach(ext) {
                    let satisfied = declared_reaches.contains(req_cap)
                        || (req_cap == "database" && declared_reaches.contains("database_read"));
                    if !satisfied {
                        diags.push(Diagnostic::err_id(
                            "RAIL-WS-REACHES-UNDECLARED",
                            organ.span.line,
                            &organ.name,
                            Some(req_cap.to_string()),
                            format!("ws:{}:reaches:{req_cap}:via:{ext}", organ.name),
                            format!(
                                "package '{rel_path}' depends on external '{ext}' (requires `reaches: [{req_cap}]`), which is NOT declared on organ '{}'",
                                organ.name
                            ),
                        ));
                    }
                }
            }
        }
    }

    diags
}

/// Maps unmistakable I/O crates/packages to their canonical `.rail` `reaches` authority.
pub fn external_dep_required_reach(dep: &str) -> Option<&'static str> {
    let d = dep.to_ascii_lowercase();
    match d.as_str() {
        "sqlx" | "postgres" | "tokio-postgres" | "deadpool-postgres" | "diesel" | "rusqlite"
        | "libsql" | "pg" | "prisma" | "@prisma/client" | "drizzle-orm" | "better-sqlite3" => {
            Some("database")
        }
        "reqwest" | "ureq" | "surf" | "axios" | "undici" | "node-fetch" | "graphql-request"
        | "ws" | "socket.io" => Some("network"),
        "async-openai" | "openai" | "@anthropic-ai/sdk" | "anthropic"
        | "@google/generative-ai" => Some("model"),
        _ => None,
    }
}

pub fn norm_name(s: &str) -> String {
    s.trim().replace('-', "_")
}
