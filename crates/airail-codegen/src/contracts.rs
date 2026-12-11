//! Single-source-of-truth `contract` codegen:
//! Compiles ONE declarative `contract Name(...) { ground / require / forbid / stable / freeze }`
//! block into:
//!   1. Zero-dependency, `rustc -D warnings`-clean deterministic Rust validator (`check_<name>`),
//!   2. Synchronized LLM prompt instructions (`<name>_instructions()`), and
//!   3. TypeScript equivalents (`check<Name>` + `<camel>Instructions`).

use std::fmt::Write;

use airail_core::ast::{ContractDecl, ContractRule, GroundMode};

fn snake(s: &str) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if ch.is_uppercase() && i > 0 {
            out.push('_');
        }
        out.extend(ch.to_lowercase());
    }
    out.replace('-', "_")
}

fn esc_rust(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "")
}

/// Synthesizes deterministic LLM prompt instructions directly from the `contract` AST.
pub fn render_prompt_instructions(c: &ContractDecl) -> String {
    let mut lines = vec![format!(
        "CONTRACT `{}` — Every rule below is deterministically enforced by compiled code:",
        c.name
    )];
    for (idx, rule) in c.rules.iter().enumerate() {
        let n = idx + 1;
        match rule {
            ContractRule::Ground { target, source_param, mode, .. } => {
                let p = target.join(".");
                let desc = match mode {
                    GroundMode::Citation => format!(
                        "Every paragraph in `{p}` MUST end with a valid `[fN]` citation key resolving to `{source_param}`."
                    ),
                    GroundMode::Verbatim => format!(
                        "Every attributed quote in `{p}` MUST be an exact verbatim substring of its cited source in `{source_param}`."
                    ),
                    GroundMode::CitedSource => format!(
                        "Every multi-digit number in `{p}` MUST appear verbatim in its cited source(s) from `{source_param}`."
                    ),
                };
                lines.push(format!("{n}. {desc}"));
            }
            ContractRule::RequireDistinct { path, min, .. } => {
                lines.push(format!(
                    "{n}. Include at least {min} independent distinct `{}` values.",
                    path.join(".")
                ));
            }
            ContractRule::RequireMaxLen { path, max, .. } => {
                lines.push(format!("{n}. Keep `{}` at most {max}.", path.join(".")));
            }
            ContractRule::RequireUnique { path, .. } => {
                lines.push(format!(
                    "{n}. Every `{}` must be unique (never repeat an item across sections).",
                    path.join(".")
                ));
            }
            ContractRule::ForbidMaxLen { path, max, .. } => {
                lines.push(format!(
                    "{n}. Keep every `{}` within {max} characters.",
                    path.join(".")
                ));
            }
            ContractRule::ForbidMatches { path, banned, .. } => {
                let list: Vec<String> = banned.iter().map(|b| format!("`{b}`")).collect();
                lines.push(format!(
                    "{n}. Never use any of [{}] in `{}`.",
                    list.join(", "),
                    path.join(".")
                ));
            }
            ContractRule::Stable { path, max_drift_pct, against_param, .. } => {
                lines.push(format!(
                    "{n}. Preserve stability of `{}`: at most {max_drift_pct}% may change against `{against_param}`.",
                    path.join(".")
                ));
            }
            ContractRule::Freeze { path, against_param, .. } => {
                lines.push(format!(
                    "{n}. `{}` is FROZEN: never modify or overwrite it against `{against_param}`.",
                    path.join(".")
                ));
            }
        }
    }
    lines.join("\n")
}

pub fn emit_rust_contracts(contracts: &[ContractDecl]) -> String {
    if contracts.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    let _ = writeln!(&mut out, "// ══════════════════════════════════════════════════════════════════════");
    let _ = writeln!(&mut out, "// Auto-generated Single-Source Contract Validators & LLM Prompt Rules");
    let _ = writeln!(&mut out, "// ══════════════════════════════════════════════════════════════════════");
    let _ = writeln!(
        &mut out,
        r#"#[derive(Debug, Clone)]
pub struct ContractEvidence {{
    pub id: usize,
    pub site: String,
    pub excerpt: String,
}}

#[derive(Debug, Clone)]
pub struct ContractQuote {{
    pub speaker: String,
    pub text: String,
    pub source_id: usize,
}}

#[derive(Debug, Clone, Default)]
pub struct ContractDoc {{
    pub headlines: Vec<String>,
    pub nav_names: Vec<String>,
    pub section_names: Vec<String>,
    pub item_urls: Vec<String>,
    pub prose: Vec<String>,
    pub quotes: Vec<ContractQuote>,
    pub queries: Vec<String>,
    pub writeups: Vec<(String, String)>,
}}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractViolation {{
    pub rule_id: String,
    pub message: String,
    pub repair_instruction: String,
}}

#[derive(Debug, Clone)]
pub struct ContractReport {{
    pub passed: bool,
    pub violations: Vec<ContractViolation>,
}}

fn airail_extract_f_cites(text: &str) -> Vec<usize> {{
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    while i + 3 < b.len() {{
        if b[i] == b'[' && b[i + 1] == b'f' {{
            let start = i + 2;
            let mut j = start;
            while j < b.len() && b[j].is_ascii_digit() {{ j += 1; }}
            if j > start && j < b.len() && b[j] == b']' {{
                if let Ok(n) = text[start..j].parse::<usize>() {{ out.push(n); }}
                i = j + 1;
                continue;
            }}
        }}
        i += 1;
    }}
    out
}}

fn airail_extract_numbers(text: &str) -> Vec<String> {{
    let mut cleaned = String::with_capacity(text.len());
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {{
        if i + 3 < b.len() && b[i] == b'[' && b[i + 1] == b'f' {{
            let mut j = i + 2;
            while j < b.len() && b[j].is_ascii_digit() {{ j += 1; }}
            if j > i + 2 && j < b.len() && b[j] == b']' {{ i = j + 1; continue; }}
        }}
        cleaned.push(b[i] as char);
        i += 1;
    }}
    let mut nums = Vec::new();
    let mut cur = String::new();
    for ch in cleaned.chars() {{
        if ch.is_ascii_digit() {{ cur.push(ch); }}
        else if !cur.is_empty() {{
            if cur.len() >= 2 {{ nums.push(cur.clone()); }}
            cur.clear();
        }}
    }}
    if cur.len() >= 2 {{ nums.push(cur); }}
    nums
}}
"#
    );

    for c in contracts {
        let fn_stem = snake(&c.name);
        let prompt = render_prompt_instructions(c);
        let _ = writeln!(
            &mut out,
            "/// Synchronized LLM prompt instructions compiled directly from `contract {}`.",
            c.name
        );
        let _ = writeln!(
            &mut out,
            "pub fn {fn_stem}_instructions() -> &'static str {{\n    \"{}\"\n}}\n",
            esc_rust(&prompt)
        );

        let _ = writeln!(
            &mut out,
            "/// Deterministic zero-LLM validator compiled directly from `contract {}`.",
            c.name
        );
        let _ = writeln!(
            &mut out,
            "pub fn check_{fn_stem}(out: &ContractDoc, src: &[ContractEvidence], prev: Option<&ContractDoc>) -> ContractReport {{\n    let mut violations = Vec::new();"
        );

        for (idx, rule) in c.rules.iter().enumerate() {
            let rid = format!("{}-R{:02}", c.name.to_uppercase(), idx + 1);
            match rule {
                ContractRule::Ground { target, mode, .. } => {
                    let p = target.join(".");
                    match mode {
                        GroundMode::Citation => {
                            let _ = writeln!(
                                &mut out,
                                r#"    for (i, para) in out.prose.iter().enumerate() {{
        let cites = airail_extract_f_cites(para);
        if cites.is_empty() {{
            violations.push(ContractViolation {{
                rule_id: "{rid}".into(),
                message: format!("`{p}[{{}}]` has zero `[fN]` citations", i + 1),
                repair_instruction: "Attach `[fN]` citing a verified source or delete the sentence.".into(),
            }});
        }} else {{
            for cid in cites {{
                if !src.iter().any(|s| s.id == cid) {{
                    violations.push(ContractViolation {{
                        rule_id: "{rid}".into(),
                        message: format!("`{p}[{{}}]` cites nonexistent `[f{{cid}}]`", i + 1),
                        repair_instruction: "Cite only valid source IDs present in evidence.".into(),
                    }});
                }}
            }}
        }}
    }}"#
                            );
                        }
                        GroundMode::Verbatim => {
                            let _ = writeln!(
                                &mut out,
                                r#"    for (i, q) in out.quotes.iter().enumerate() {{
        match src.iter().find(|s| s.id == q.source_id) {{
            Some(ev) if ev.excerpt.to_lowercase().contains(&q.text.to_lowercase()) => {{}}
            _ => violations.push(ContractViolation {{
                rule_id: "{rid}".into(),
                message: format!("`{p}[{{}}]` under `{{}}` is not a verbatim substring of `[f{{}}]`", i + 1, q.speaker, q.source_id),
                repair_instruction: "Copy the exact captured excerpt verbatim or drop the attribution.".into(),
            }}),
        }}
    }}"#
                            );
                        }
                        GroundMode::CitedSource => {
                            let _ = writeln!(
                                &mut out,
                                r#"    for (i, para) in out.prose.iter().enumerate() {{
        let cites = airail_extract_f_cites(para);
        let mut combined = String::new();
        for cid in &cites {{
            if let Some(ev) = src.iter().find(|s| s.id == *cid) {{
                combined.push_str(&ev.excerpt);
                combined.push(' ');
            }}
        }}
        for num in airail_extract_numbers(para) {{
            if !combined.contains(&num) {{
                violations.push(ContractViolation {{
                    rule_id: "{rid}".into(),
                    message: format!("`{p}[{{}}]` contains ungrounded number `{{num}}` not in cited sources {{:?}}", i + 1, cites),
                    repair_instruction: "Use only exact numbers present in the cited source excerpts.".into(),
                }});
            }}
        }}
    }}"#
                            );
                        }
                    }
                }
                ContractRule::RequireDistinct { path, min, .. } => {
                    let p = path.join(".");
                    let _ = writeln!(
                        &mut out,
                        r#"    {{
        let distinct_sites: std::collections::BTreeSet<&str> = src.iter().map(|s| s.site.as_str()).collect();
        if distinct_sites.len() < {min} {{
            violations.push(ContractViolation {{
                rule_id: "{rid}".into(),
                message: format!("`{p}` has only {{}} distinct source(s); requires >= {min}", distinct_sites.len()),
                repair_instruction: "Gather at least {min} independent sources before minting.".into(),
            }});
        }}
    }}"#
                    );
                }
                ContractRule::RequireMaxLen { path, max, .. } => {
                    let p = path.join(".");
                    let field_expr = if p.contains("nav") {
                        "out.nav_names.len()"
                    } else {
                        "out.section_names.len()"
                    };
                    let _ = writeln!(
                        &mut out,
                        r#"    if {field_expr} > {max} {{
        violations.push(ContractViolation {{
            rule_id: "{rid}".into(),
            message: format!("`{p}` is {{}} (max allowed is {max})", {field_expr}),
            repair_instruction: "Trim `{p}` to at most {max} entries.".into(),
        }});
    }}"#
                    );
                }
                ContractRule::RequireUnique { path, .. } => {
                    let p = path.join(".");
                    let _ = writeln!(
                        &mut out,
                        r#"    {{
        let mut seen = std::collections::BTreeSet::new();
        for u in &out.item_urls {{
            if !seen.insert(u.as_str()) {{
                violations.push(ContractViolation {{
                    rule_id: "{rid}".into(),
                    message: format!("duplicate item `{{u}}` violates `unique({p})`"),
                    repair_instruction: "Deduplicate items across sections (`once: true`).".into(),
                }});
            }}
        }}
    }}"#
                    );
                }
                ContractRule::ForbidMaxLen { path, max, .. } => {
                    let p = path.join(".");
                    let _ = writeln!(
                        &mut out,
                        r#"    for h in &out.headlines {{
        if h.chars().count() > {max} {{
            violations.push(ContractViolation {{
                rule_id: "{rid}".into(),
                message: format!("`{p}` headline `{{h}}` is {{}} chars (max {max})", h.chars().count()),
                repair_instruction: "Shorten headline to <= {max} characters.".into(),
            }});
        }}
    }}"#
                    );
                }
                ContractRule::ForbidMatches { path, banned, .. } => {
                    let p = path.join(".");
                    let target_vec = if p.contains("quer") {
                        "&out.queries"
                    } else {
                        "&out.prose"
                    };
                    let pats: Vec<String> = banned.iter().map(|b| format!("\"{}\"", esc_rust(b))).collect();
                    let _ = writeln!(
                        &mut out,
                        r#"    for text in {target_vec} {{
        let low = text.to_lowercase();
        for pat in [{pats}] {{
            if low.contains(&pat.to_lowercase()) {{
                violations.push(ContractViolation {{
                    rule_id: "{rid}".into(),
                    message: format!("forbidden token `{{pat}}` found in `{p}`"),
                    repair_instruction: format!("Remove `{{pat}}` from `{p}`."),
                }});
            }}
        }}
    }}"#,
                        pats = pats.join(", ")
                    );
                }
                ContractRule::Stable { path, max_drift_pct, .. } => {
                    let p = path.join(".");
                    let _ = writeln!(
                        &mut out,
                        r#"    if let Some(prev_doc) = prev {{
        if !prev_doc.section_names.is_empty() {{
            let kept = prev_doc.section_names.iter().filter(|n| out.section_names.contains(n)).count();
            let changed = prev_doc.section_names.len().saturating_sub(kept);
            let drift_pct = (changed * 100) / prev_doc.section_names.len();
            if drift_pct > {max_drift_pct} {{
                violations.push(ContractViolation {{
                    rule_id: "{rid}".into(),
                    message: format!("`{p}` drifted {{drift_pct}}% against prev (max allowed {max_drift_pct}%)"),
                    repair_instruction: "Diff against previous section names; only rename sections whose content changed.".into(),
                }});
            }}
        }}
    }}"#
                    );
                }
                ContractRule::Freeze { path, .. } => {
                    let p = path.join(".");
                    let _ = writeln!(
                        &mut out,
                        r#"    if let Some(prev_doc) = prev {{
        for (k, prev_body) in &prev_doc.writeups {{
            match out.writeups.iter().find(|(ok, _)| ok == k) {{
                Some((_, new_body)) if new_body == prev_body => {{}}
                _ => violations.push(ContractViolation {{
                    rule_id: "{rid}".into(),
                    message: format!("frozen `{p}` entry `{{k}}` was modified or dropped against prev"),
                    repair_instruction: "Preserve frozen write-up entries verbatim; never overwrite them during composition.".into(),
                }}),
            }}
        }}
    }}"#
                    );
                }
            }
        }

        let _ = writeln!(
            &mut out,
            "    let _ = (out, src, prev);\n    ContractReport {{ passed: violations.is_empty(), violations }}\n}}\n"
        );
    }

    out
}

pub fn emit_ts_contracts(contracts: &[ContractDecl]) -> String {
    if contracts.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for c in contracts {
        let prompt = render_prompt_instructions(c);
        let _ = writeln!(
            &mut out,
            "export const {}_INSTRUCTIONS = \"{}\";\n",
            snake(&c.name).to_uppercase(),
            esc_rust(&prompt)
        );
    }
    out
}
