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

    let incoming_prov_inputs = incoming
        .get("provenance")
        .and_then(|p| p.get("inputs"))
        .cloned();
    let incoming_prov_outputs = incoming
        .get("provenance")
        .and_then(|p| p.get("outputs"))
        .cloned();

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
        if incoming_prov_inputs.is_some() || incoming_prov_outputs.is_some() {
            let prov_obj = match map.get_mut("provenance") {
                Some(Json::Obj(o)) => o,
                _ => {
                    map.insert("provenance".into(), Json::Obj(BTreeMap::new()));
                    match map.get_mut("provenance") {
                        Some(Json::Obj(o)) => o,
                        _ => unreachable!(),
                    }
                }
            };
            for (field, incoming_val) in [
                ("inputs", incoming_prov_inputs),
                ("outputs", incoming_prov_outputs),
            ] {
                let Some(val) = incoming_val else { continue };
                match (prov_obj.get_mut(field), val) {
                    (Some(Json::Arr(base_arr)), Json::Arr(inc_arr)) => {
                        let base_was_empty = base_arr.is_empty();
                        if base_was_empty || inc_arr.is_empty() {
                            // Commutatively preserve an empty-array defect regardless of merge order!
                            base_arr.push(Json::Obj(BTreeMap::new()));
                        }
                        base_arr.extend(inc_arr);
                    }
                    (None, val) => {
                        prov_obj.insert(field.into(), val);
                    }
                    (Some(existing), other) => {
                        // Preserve malformed non-array provenance commutatively in either order.
                        if matches!(existing, Json::Arr(_)) {
                            *existing = other;
                        }
                    }
                }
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

    // Collect workspace members and detect leaf-directory collisions before assigning keys.
    let mut raw_members: Vec<(&Json, String, String, String)> = Vec::new();
    let mut leaf_counts: BTreeMap<String, usize> = BTreeMap::new();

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
        let leaf_key = norm_name(if leaf.is_empty() { name } else { leaf });
        *leaf_counts.entry(leaf_key.clone()).or_insert(0) += 1;
        raw_members.push((pkg, name.to_string(), rel_path.to_string(), leaf_key));
    }

    // Map package name -> workspace member organ key (disambiguating colliding leaves by rel_path)
    let mut pkg_name_to_key: BTreeMap<String, String> = BTreeMap::new();
    let mut member_pkgs: Vec<(&Json, String, String)> = Vec::new();
    for (pkg, name, rel_path, leaf_key) in raw_members {
        let key = if leaf_counts.get(&leaf_key).copied().unwrap_or(0) > 1 && !rel_path.is_empty() {
            norm_name(&rel_path.replace('/', "_"))
        } else {
            leaf_key
        };
        pkg_name_to_key.insert(name.clone(), key.clone());
        pkg_name_to_key.insert(norm_name(&name), key.clone());
        member_pkgs.push((pkg, rel_path, key));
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

fn norm_rel_path(p: &str) -> String {
    let mut s = p.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.trim_matches('/').to_string()
}

/// Verify canonical `workspace.evidence.v1` JSON against a `.rail` file.
pub fn check_workspace_evidence(rail: &RailFile, ev: &Json) -> Vec<Diagnostic> {
    check_workspace_evidence_with_host(rail, ev, None)
}

/// Verify canonical `workspace.evidence.v1` JSON against a `.rail` file, optionally honoring
/// custom `dep_reaches` mappings from `host.schema.v1`.
pub fn check_workspace_evidence_with_host(
    rail: &RailFile,
    ev: &Json,
    host_schema: Option<&Json>,
) -> Vec<Diagnostic> {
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
    let mut organs_by_path: BTreeMap<String, &crate::ast::OrganDecl> = BTreeMap::new();
    for o in &rail.organs {
        organs_by_norm.insert(norm_name(&o.name), o);
        if let Some(p) = o.path() {
            let np = norm_rel_path(p);
            if !np.is_empty() {
                organs_by_path.insert(np, o);
            }
        }
    }

    // Track matched declared organs -> first matched rel_path (for collision & phantom detection)
    let mut seen_organs: BTreeMap<String, String> = BTreeMap::new();

    for p in pkgs {
        let name = p.get("name").and_then(Json::as_str).unwrap_or("");
        let rel_path = p.get("path").and_then(Json::as_str).unwrap_or(name);
        let norm_path = norm_rel_path(rel_path);
        let m_key = norm_name(name);

        let organ_opt = organs_by_path
            .get(&norm_path)
            .copied()
            .or_else(|| organs_by_norm.get(&m_key).copied());

        let Some(organ) = organ_opt else {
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

        let organ_key = norm_name(&organ.name);
        if let Some(prev_path) = seen_organs.get(&organ_key) {
            diags.push(Diagnostic::err_id(
                "RAIL-WS-COLLISION",
                organ.span.line,
                &organ.name,
                Some(rel_path.to_string()),
                format!("ws:collision:{organ_key}:{rel_path}"),
                format!(
                    "organ '{}' matched multiple workspace packages ('{prev_path}' and '{rel_path}'); disambiguate with explicit `path: \"...\"`",
                    organ.name
                ),
            ));
            continue;
        }
        seen_organs.insert(organ_key.clone(), rel_path.to_string());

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
            if dep_key == &organ_key || dep_key == &m_key {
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
            if dep_key == &organ_key || dep_key == &m_key {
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
                if let Some(req_cap) = resolve_dep_required_reach(ext, host_schema) {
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

    // 5. Phantom-organ check: every organ declared in `.rail` must exist in workspace evidence
    if rail.mode == RailMode::Closed || rail.mode == RailMode::Ratchet {
        for organ in &rail.organs {
            let key = norm_name(&organ.name);
            if !seen_organs.contains_key(&key) {
                diags.push(Diagnostic::err_id(
                    "RAIL-WS-MISSING-ORGAN",
                    organ.span.line,
                    &organ.name,
                    None,
                    format!("ws:missing:{key}"),
                    format!(
                        "organ '{}' is declared in {}.rail but was not found in workspace evidence ({} mode)",
                        organ.name,
                        rail.name,
                        rail.mode.as_str()
                    ),
                ));
            }
        }
    }

    diags
}

/// Resolve an external dependency to its required `.rail` `reaches` capability, checking
/// optional `host.schema.v1` `dep_reaches` (exact match, then trailing `*` prefix wildcard)
/// before falling back to built-in defaults.
pub fn resolve_dep_required_reach<'a>(dep: &str, host_schema: Option<&'a Json>) -> Option<&'a str> {
    let dep_lower = dep.to_ascii_lowercase();
    if let Some(map) = host_schema
        .and_then(|s| s.get("dep_reaches"))
        .and_then(Json::as_obj)
    {
        for (pat, val) in map {
            let Some(cap) = val.as_str() else { continue };
            let pat_lower = pat.to_ascii_lowercase();
            if pat_lower == dep_lower {
                return Some(cap);
            }
        }
        for (pat, val) in map {
            let Some(cap) = val.as_str() else { continue };
            if let Some(prefix) = pat.strip_suffix('*')
                && !prefix.is_empty()
                && dep_lower.starts_with(&prefix.to_ascii_lowercase())
            {
                return Some(cap);
            }
        }
    }
    external_dep_required_reach(dep)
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
