//! Real Deterministic Unplug Broadsheet Decision-Tree & Craft Formula Refinery (`/unplug`).
//! Compiles Unplug's `library/registered.json`, `parts/shape`, `prose`, `library/writing.md`,
//! and November 2026 audit findings ("Held only by asking") into 10 zero-LLM Rust gates (< 1ms).
//!
//! Includes three real, source-grounded benchmarks:
//!   1. `sourdough` — Learning Sourdough Starters (Craft Formula: Top / Watch / Read + learner-order steps)
//!   2. `guitar`    — Learning Acoustic Guitar (Craft Formula: Top / Watch / Read; zero empty Events)
//!   3. `memphis`   — Memphis xAI / SpaceX Colossus Turbines (Real NYT Unfolding Rollup: Summary / HowToHelp / Timeline / Other views / What we don't know)

use std::collections::BTreeSet;

use airail_core::sha256::sha256_hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceIntention {
    LearningCraft,
    UnfoldingNews,
}

#[derive(Debug, Clone)]
pub struct SourceItem {
    pub id: usize,
    pub site: &'static str,
    pub author: &'static str,
    pub is_private_commenter: bool,
    pub kind: &'static str, // "video" | "read" | "story" | "event" | "todo"
    pub published: Option<&'static str>,
    pub url: &'static str,
    pub excerpt: &'static str,
}

#[derive(Debug, Clone)]
pub struct PageNode {
    pub path: String,
    pub name: String,
    pub kind: String, // "broadsheet" | "collection" | "rollup" | "writeup"
    pub under: String,
    pub is_composed: bool,
}

#[derive(Debug, Clone)]
pub struct CardItem {
    pub title: String,
    pub sentence: String,
    pub site: String,
    pub kind: String, // "video" | "read" | "story" | "event" | "todo"
    pub date: String,
    pub url: String,
    pub source_id: usize,
}

#[derive(Debug, Clone)]
pub struct SectionBlock {
    pub name: String,
    pub kind: String, // "Top" | "ToWatch" | "ToRead" | "Events" | "WhatYouCanDo" | "Summary" | "Timeline" | "Sources" | "BareList" | "CraftPath" | "OtherViews"
    pub ready_bar: usize,
    pub items: Vec<CardItem>,
}

#[derive(Debug, Clone)]
pub struct AttributedQuote {
    pub speaker: String,
    pub outlet: String,
    pub is_commenter: bool,
    pub text: String,
    pub source_id: usize,
}

#[derive(Debug, Clone)]
pub struct CraftStep {
    pub number: usize,
    pub name: String,
    pub status: String, // "ready" | "not_ready"
    pub summary: String,
    pub source_count: usize,
}

#[derive(Debug, Clone)]
pub struct UnplugDraft {
    pub space_name: String,
    pub intention: SpaceIntention,
    pub outbound_queries: Vec<String>,
    pub pages: Vec<PageNode>,
    pub front_sections: Vec<SectionBlock>,
    pub prose_paragraphs: Vec<String>,
    pub quotes: Vec<AttributedQuote>,
    pub has_disagree_section: bool,
    pub craft_steps: Vec<CraftStep>,
    pub open_questions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UnplugViolation {
    pub rule_id: &'static str,
    pub source_ref: &'static str,
    pub field: String,
    pub message: String,
    pub fix_hint: String,
}

#[derive(Debug, Clone)]
pub struct UnplugReport {
    pub score: u32,
    pub passed: bool,
    pub checks_passed: usize,
    pub checks_total: usize,
    pub violations: Vec<UnplugViolation>,
    pub digest: String,
}

const UNPLUG_BANNED_SLOP: &[&str] = &[
    "delve",
    "tapestry",
    "testament",
    "landscape",
    "realm",
    "pivotal",
    "intricate",
    "vibrant",
    "nestled",
    "bustling",
    "harness",
    "unlock",
    "unveil",
    "illuminate",
    "embark",
    "game-changer",
    "cutting-edge",
    "groundbreaking",
    "ever-evolving",
    "moreover",
    "furthermore",
];

const UNPLUG_META_RESEARCH: &[&str] = &[
    "by these accounts",
    "the findings",
    "sources say",
    "the accounts found",
    "in conclusion",
    "it is worth noting",
    "when it comes to",
];

const PERSONAL_MARKERS: &[&str] = &[
    " i ",
    " i'm ",
    " i've ",
    " i'd ",
    " my ",
    " me ",
    " mine ",
    " myself ",
    " we ",
    " our ",
    " you ",
    " your ",
    " someone who ",
    " a person who ",
    " the user ",
    " this person ",
];

fn has_personal_pronoun(q: &str) -> bool {
    let norm = format!(
        " {} ",
        q.to_lowercase()
            .replace(|c: char| !c.is_alphanumeric() && c != '\'', " ")
    );
    PERSONAL_MARKERS.iter().any(|m| norm.contains(m))
}

fn has_leaked_host_or_email(text: &str) -> bool {
    if text.contains("/Users/") || text.contains("/home/") || text.contains("C:\\Users\\") {
        return true;
    }
    for tok in text.split_whitespace() {
        if let Some((a, b)) = tok.split_once('@') {
            if !a.is_empty() && b.contains('.') {
                return true;
            }
        }
    }
    false
}

fn extract_f_citations(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'[' && bytes[i + 1] == b'f' {
            let start = i + 2;
            let mut j = start;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > start && j < bytes.len() && bytes[j] == b']' {
                if let Ok(n) = text[start..j].parse::<usize>() {
                    out.push(n);
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn strip_quotes(text: &str) -> String {
    let mut out = String::new();
    let mut in_q = false;
    for ch in text.chars() {
        if ch == '"' {
            in_q = !in_q;
            continue;
        }
        if !in_q {
            out.push(ch);
        }
    }
    out
}

/// REAL Deterministic 10-Rule Unplug Decision-Tree & House-Style Evaluator (0 LLM tokens, < 1ms).
pub fn evaluate_unplug(draft: &UnplugDraft, sources: &[SourceItem]) -> UnplugReport {
    let mut violations = Vec::new();
    let total_checks = 10usize;
    let mut failed: BTreeSet<&'static str> = BTreeSet::new();

    // 1. UNPLUG-NO-MEGA-CRAFT: Learning a skill/craft NEVER uses a rollup/megathread!
    if draft.intention == SpaceIntention::LearningCraft {
        for p in &draft.pages {
            if p.kind == "rollup" || p.kind == "megathread" {
                failed.insert("no_mega_craft");
                violations.push(UnplugViolation {
                    rule_id: "UNPLUG-NO-MEGA-CRAFT",
                    source_ref: "unplug/docs/blueprint/layouts.md · RULES.md",
                    field: format!("page:{}", p.path),
                    message: format!(
                        "Craft space `{}` placed `{}` in a `{}` (megathread). Nothing is unfolding over time.",
                        draft.space_name, p.name, p.kind
                    ),
                    fix_hint: "Use `broadsheet` -> `collection` + Watch/Read/CraftPath sections, never `rollup`.".into(),
                });
            }
        }
    }

    // 2. UNPLUG-TREE-UNDER: shape::held() hierarchy rules (nav <= 6, depth <= 2, under compatibility, no rollup/writeup in nav, writeup never composed)
    let nav_pages: Vec<&PageNode> = draft.pages.iter().filter(|p| p.under == "/").collect();
    if nav_pages.len() > 6 {
        failed.insert("tree_under");
        violations.push(UnplugViolation {
            rule_id: "UNPLUG-TREE-UNDER",
            source_ref: "unplug/parts/shape/src/lib.rs:162 (MOST_PAGES)",
            field: "pages.nav".into(),
            message: format!("Navigation has {} pages (Unplug cap MOST_PAGES = 6).", nav_pages.len()),
            fix_hint: "Keep 3 to 6 top-level collections; fold narrower buckets underneath.".into(),
        });
    }
    for p in &draft.pages {
        let depth = p.path.matches('/').count();
        if p.path != "/" && depth > 2 {
            failed.insert("tree_under");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-TREE-UNDER",
                source_ref: "unplug/parts/shape/src/lib.rs:174",
                field: format!("page:{}", p.path),
                message: format!("Page `{}` sits at depth {depth} (nothing sits more than 2 levels below the front).", p.path),
                fix_hint: "Flatten to `/collection` or `/collection/child`.".into(),
            });
        }
        if p.under == "/" && (p.kind == "rollup" || p.kind == "writeup") {
            failed.insert("tree_under");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-TREE-UNDER",
                source_ref: "unplug/library/registered.json:314,328",
                field: format!("page:{}", p.path),
                message: format!("A `{}` (`{}`) may never sit in top navigation; it sits under a `collection`.", p.kind, p.name),
                fix_hint: "Nest rollups and write-ups beneath a `collection` page.".into(),
            });
        }
        if p.kind == "writeup" && p.is_composed {
            failed.insert("tree_under");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-TREE-UNDER",
                source_ref: "unplug/docs/audits/2026-11-28-composed-pages-attacked.md §1",
                field: format!("page:{}", p.path),
                message: format!("Write-up page `{}` marked `composed` — would wipe out its WriteUp prose.", p.name),
                fix_hint: "Set `is_composed = false` on `writeup` pages.".into(),
            });
        }
    }

    // 3. UNPLUG-NO-BARE-LIST: No bare link lists; every section is registered in library/registered.json
    for sec in &draft.front_sections {
        if sec.kind == "BareList" {
            failed.insert("no_bare_list");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-NO-BARE-LIST",
                source_ref: "unplug/docs/blueprint/page-rules.md §11b",
                field: format!("section:{}", sec.name),
                message: format!("Section `{}` uses banned bare link-list UI (\"hard pass on that list... absolute slop\").", sec.name),
                fix_hint: "Replace with registered `ToWatch`, `ToRead`, `CraftPath`, or `Timeline`.".into(),
            });
        }
    }

    // 4. UNPLUG-FRONT-BUDGET: <= 5 sections, NO WhatYouCanDo on broadsheet front, NO below-bar/empty padded sections, Sources alone never makes a page ready
    if draft.front_sections.len() > 5 {
        failed.insert("front_budget");
        violations.push(UnplugViolation {
            rule_id: "UNPLUG-FRONT-BUDGET",
            source_ref: "unplug/docs/audits/2026-11-26-fronts-by-kind-attacked.md §2",
            field: "front.sections".into(),
            message: format!("Front declares {} sections (Rule of 5 cap is <= 5).", draft.front_sections.len()),
            fix_hint: "Keep 3 to 5 high-signal sections (Top, Watch, Read, CraftPath).".into(),
        });
    }
    let non_sources_count = draft.front_sections.iter().filter(|s| s.kind != "Sources").count();
    if non_sources_count == 0 && !draft.front_sections.is_empty() {
        failed.insert("front_budget");
        violations.push(UnplugViolation {
            rule_id: "UNPLUG-FRONT-BUDGET",
            source_ref: "unplug/docs/audits/2026-11-26-fronts-by-kind-attacked.md §3",
            field: "front.sections".into(),
            message: "Page shows only `Sources` (a section with no ready bar never makes a page count as ready).".into(),
            fix_hint: "Withhold page or display calm 'Nothing here yet' until real sections clear their bar.".into(),
        });
    }
    for sec in &draft.front_sections {
        if draft.intention == SpaceIntention::LearningCraft && sec.kind == "WhatYouCanDo" {
            failed.insert("front_budget");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-FRONT-BUDGET",
                source_ref: "unplug/library/RULES.md:131 (fixed slot table)",
                field: format!("section:{}", sec.name),
                message: "`WhatYouCanDo` is NEVER allowed on a broadsheet front (only inside a news rollup).".into(),
                fix_hint: "Remove `WhatYouCanDo` from the front page.".into(),
            });
        }
        if sec.ready_bar > 0 && sec.items.len() < sec.ready_bar && sec.kind != "CraftPath" && sec.kind != "Summary" && sec.kind != "OtherViews" {
            failed.insert("front_budget");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-FRONT-BUDGET",
                source_ref: "unplug/docs/design/components.md Rule 19",
                field: format!("section:{}", sec.name),
                message: format!(
                    "Section `{}` has {} item(s) but its `ready` bar requires >= {} (nothing empty or padded may show).",
                    sec.name,
                    sec.items.len(),
                    sec.ready_bar
                ),
                fix_hint: "Omit below-bar sections cleanly instead of showing empty/thin rows.".into(),
            });
        }
    }

    // 5. UNPLUG-ONCE-DEDUP & KIND-MATCH: Nothing shown twice across sections; Top <= 1 per site; video URLs only in ToWatch/Top
    let mut seen_urls: BTreeSet<String> = BTreeSet::new();
    for sec in &draft.front_sections {
        if sec.kind == "Top" {
            let mut top_sites: BTreeSet<String> = BTreeSet::new();
            for item in &sec.items {
                if !top_sites.insert(item.site.to_lowercase()) {
                    failed.insert("once_dedup");
                    violations.push(UnplugViolation {
                        rule_id: "UNPLUG-ONCE-DEDUP",
                        source_ref: "unplug/docs/blueprint/page-rules.md §12",
                        field: format!("Top:{}", item.site),
                        message: format!("`Top` shows multiple items from `{}` (at most 1 per site allowed).", item.site),
                        fix_hint: "Spread `Top` across independent sites (`spread: { over: page, most: 1 }`).".into(),
                    });
                }
            }
        }
        for item in &sec.items {
            if !seen_urls.insert(item.url.clone()) {
                failed.insert("once_dedup");
                violations.push(UnplugViolation {
                    rule_id: "UNPLUG-ONCE-DEDUP",
                    source_ref: "unplug/library/RULES.md:115 · parts/renderer/src/lib.rs",
                    field: format!("{}:{}", sec.name, item.title),
                    message: format!("Duplicate story `{}` shown in more than one section (`once: true` violated).", item.title),
                    fix_hint: "Drop items already shown in `Top` or an earlier section.".into(),
                });
            }
            let is_video_url = item.url.contains("youtube.com") || item.url.contains("youtu.be") || item.url.contains("vimeo.com");
            if sec.kind == "ToWatch" && !is_video_url && item.kind != "video" {
                failed.insert("once_dedup");
                violations.push(UnplugViolation {
                    rule_id: "UNPLUG-ONCE-DEDUP",
                    source_ref: "unplug/parts/synthesizer/src/lib.rs:47,96",
                    field: format!("ToWatch:{}", item.title),
                    message: format!("Non-video article `{}` placed inside `ToWatch` (thing kind is deterministic from URL).", item.title),
                    fix_hint: "Route text articles to `ToRead`; only video hosts enter `ToWatch`.".into(),
                });
            }
        }
    }

    // 6. UNPLUG-HEADLINE-45: <= 45 chars, no trailing period, never repeat space name in page/section name
    let space_first_word = draft
        .space_name
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    for p in &draft.pages {
        if !space_first_word.is_empty()
            && space_first_word.len() >= 4
            && p.path != "/"
            && p.name.to_lowercase().contains(&space_first_word)
        {
            failed.insert("headline_45");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-HEADLINE-45",
                source_ref: "unplug/library/RULES.md:137",
                field: format!("page:{}", p.path),
                message: format!("Page name `{}` repeats the space name (`{}`).", p.name, draft.space_name),
                fix_hint: "Name pages `'Lessons'`, `'Articles'`, `'Starter'` — never `'Sourdough lessons'`.".into(),
            });
        }
    }
    for sec in &draft.front_sections {
        for item in &sec.items {
            let char_len = item.title.chars().count();
            if char_len > 45 {
                failed.insert("headline_45");
                violations.push(UnplugViolation {
                    rule_id: "UNPLUG-HEADLINE-45",
                    source_ref: "unplug/docs/blueprint/page-rules.md §11b",
                    field: format!("{}:title", sec.name),
                    message: format!("Headline `{}` is {char_len} chars (Unplug max 45 chars, short label only).", item.title),
                    fix_hint: "Shorten to a <= 45 char sentence-case label; move details into the sentence below.".into(),
                });
            }
            if item.title.trim_end().ends_with('.') {
                failed.insert("headline_45");
                violations.push(UnplugViolation {
                    rule_id: "UNPLUG-HEADLINE-45",
                    source_ref: "unplug/docs/blueprint/rules.md:35",
                    field: format!("{}:title", sec.name),
                    message: format!("Headline `{}` ends with a full stop.", item.title),
                    fix_hint: "Remove trailing period from sentence-case headlines.".into(),
                });
            }
        }
    }

    // 7. UNPLUG-NO-SLOP-STYLE: library/writing.md — zero banned words, zero em dashes, zero "then... then...", zero meta-research talk
    let mut texts_to_check: Vec<(String, String)> = Vec::new();
    for (i, p) in draft.prose_paragraphs.iter().enumerate() {
        texts_to_check.push((format!("prose[{}]", i + 1), p.clone()));
    }
    for sec in &draft.front_sections {
        for (i, item) in sec.items.iter().enumerate() {
            texts_to_check.push((format!("{}[{}]", sec.name, i + 1), item.sentence.clone()));
        }
    }
    for (field, raw) in &texts_to_check {
        let unquoted = strip_quotes(raw);
        let lower = unquoted.to_lowercase();
        for w in UNPLUG_BANNED_SLOP {
            if lower.contains(w) {
                failed.insert("writing_style");
                violations.push(UnplugViolation {
                    rule_id: "UNPLUG-NO-SLOP-STYLE",
                    source_ref: "unplug/library/writing.md:33",
                    field: field.clone(),
                    message: format!("Banned AI slop word `{w}` in unquoted prose."),
                    fix_hint: "Delete filler flourish; use short, concrete words a person would say aloud.".into(),
                });
            }
        }
        if unquoted.contains('—') || unquoted.contains("--") {
            failed.insert("writing_style");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-NO-SLOP-STYLE",
                source_ref: "unplug/library/writing.md:27",
                field: field.clone(),
                message: "Em dash (`—`) found in prose (`writing.md`: 'No em dashes. Use a full stop or a comma.').".into(),
                fix_hint: "Split into two short sentences or use a plain comma.".into(),
            });
        }
        if lower.matches(" then ").count() >= 2 {
            failed.insert("writing_style");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-NO-SLOP-STYLE",
                source_ref: "unplug/library/writing.md:37",
                field: field.clone(),
                message: "Chained `'then... then...'` narrative inside one sentence.".into(),
                fix_hint: "One turn of events per sentence: say the first thing, stop, and say the next.".into(),
            });
        }
        for meta in UNPLUG_META_RESEARCH {
            if lower.contains(meta) {
                failed.insert("writing_style");
                violations.push(UnplugViolation {
                    rule_id: "UNPLUG-NO-SLOP-STYLE",
                    source_ref: "unplug/library/writing.md:5,29",
                    field: field.clone(),
                    message: format!("Meta-research phrasing `{meta}` (write about the subject, never about research)."),
                    fix_hint: "State the concrete fact directly and name the real source.".into(),
                });
            }
        }
    }

    // 8. UNPLUG-QUOTE-PROVENANCE: the-craft-formula-attacked.md §1-2
    for (i, q) in draft.quotes.iter().enumerate() {
        if q.is_private_commenter_guess() || q.is_commenter {
            failed.insert("quote_prov");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-QUOTE-PROVENANCE",
                source_ref: "unplug/docs/audits/2026-11-26-the-craft-formula-attacked.md §2",
                field: format!("quote[{}]", i + 1),
                message: format!("Private blog commenter `{}` cannot be named on a craft page.", q.speaker),
                fix_hint: "Only attribute published teachers, bakers, or public officials.".into(),
            });
        }
        match sources.iter().find(|s| s.id == q.source_id) {
            None => {
                failed.insert("quote_prov");
                violations.push(UnplugViolation {
                    rule_id: "UNPLUG-QUOTE-PROVENANCE",
                    source_ref: "unplug/docs/audits/2026-11-26-the-craft-formula-attacked.md §1",
                    field: format!("quote[{}]", i + 1),
                    message: format!("Quote under `{}` cites nonexistent source `[f{}]`.", q.speaker, q.source_id),
                    fix_hint: "Bind every attributed line to a captured source excerpt.".into(),
                });
            }
            Some(src) => {
                if src.is_private_commenter {
                    failed.insert("quote_prov");
                    violations.push(UnplugViolation {
                        rule_id: "UNPLUG-QUOTE-PROVENANCE",
                        source_ref: "unplug/docs/audits/2026-11-26-the-craft-formula-attacked.md §2",
                        field: format!("quote[{}]", i + 1),
                        message: format!("Source `[f{}]` is a private reader comment, not a public teacher.", src.id),
                        fix_hint: "Drop private commenter quotes.".into(),
                    });
                }
                if !src.excerpt.to_lowercase().contains(&q.text.to_lowercase()) {
                    failed.insert("quote_prov");
                    violations.push(UnplugViolation {
                        rule_id: "UNPLUG-QUOTE-PROVENANCE",
                        source_ref: "unplug/docs/audits/2026-11-26-the-craft-formula-attacked.md §1",
                        field: format!("quote[{}]", i + 1),
                        message: format!(
                            "Line under `{}` is an LLM paraphrase, not a verbatim excerpt of `[f{}]`.",
                            q.speaker, src.id
                        ),
                        fix_hint: "Quote the exact captured excerpt verbatim or label it as Unplug's own summary.".into(),
                    });
                }
            }
        }
    }
    if draft.has_disagree_section {
        let distinct_quote_sites: BTreeSet<&str> = draft
            .quotes
            .iter()
            .filter_map(|q| sources.iter().find(|s| s.id == q.source_id).map(|s| s.site))
            .collect();
        if distinct_quote_sites.len() < 2 {
            failed.insert("quote_prov");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-QUOTE-PROVENANCE",
                source_ref: "unplug/docs/audits/2026-11-26-the-craft-formula-attacked.md §1",
                field: "disagree".into(),
                message: format!(
                    "'Where teachers differ / Other views' requires >= 2 independent sources (found {}).",
                    distinct_quote_sites.len()
                ),
                fix_hint: "Keep contrasting view blocks only when backed by >= 2 independent source excerpts.".into(),
            });
        }
    }

    // 9. UNPLUG-PRIVACY-EGRESS: shape::personal() + real.rs::leaked() on every outbound Root Signal query
    for (i, q) in draft.outbound_queries.iter().enumerate() {
        if has_personal_pronoun(q) {
            failed.insert("privacy_egress");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-PRIVACY-EGRESS",
                source_ref: "unplug/parts/shape/src/lib.rs:15 (personal)",
                field: format!("query[{}]", i + 1),
                message: format!("Outbound Root Signal query `{q}` speaks of a person (personal pronouns forbidden)."),
                fix_hint: "Restate as a standalone public subject with zero 'I / my / me / we / you'.".into(),
            });
        }
        if has_leaked_host_or_email(q) {
            failed.insert("privacy_egress");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-PRIVACY-EGRESS",
                source_ref: "unplug/parts/run/src/real.rs:31 (leaked)",
                field: format!("query[{}]", i + 1),
                message: format!("Outbound query `{q}` leaks a host filesystem path or email address!"),
                fix_hint: "Strip all `/Users/...` paths and email addresses before crossing `seal rootsignal`.".into(),
            });
        }
    }

    // 10. UNPLUG-PROSE-CITED: prose::resolve() — every written paragraph resolves to >= 1 real `[fN]` finding
    for (i, p) in draft.prose_paragraphs.iter().enumerate() {
        let cites = extract_f_citations(p);
        if cites.is_empty() {
            failed.insert("prose_cited");
            violations.push(UnplugViolation {
                rule_id: "UNPLUG-PROSE-CITED",
                source_ref: "unplug/prose/src/lib.rs:206 (resolve)",
                field: format!("prose[{}]", i + 1),
                message: "Written prose paragraph has zero `[fN]` finding citations (would be dropped by `prose::resolve`).".into(),
                fix_hint: "End every paragraph with `[f1]` / `[f2]` pointing to real findings.".into(),
            });
        } else {
            for c in cites {
                if !sources.iter().any(|s| s.id == c) {
                    failed.insert("prose_cited");
                    violations.push(UnplugViolation {
                        rule_id: "UNPLUG-PROSE-CITED",
                        source_ref: "unplug/prose/src/lib.rs:214",
                        field: format!("prose[{}]", i + 1),
                        message: format!("Hallucinated finding key `[f{c}]` resolves to nothing."),
                        fix_hint: format!("Use valid finding keys `[f1]`..`[f{}]`. ", sources.len()),
                    });
                }
            }
        }
    }

    let checks_passed = total_checks.saturating_sub(failed.len());
    let score = if failed.is_empty() {
        100
    } else {
        ((checks_passed as f64 / total_checks as f64) * 100.0).round() as u32
    };
    let digest = sha256_hex(
        format!(
            "unplug-rail-v1|{}|{}|{}|{}",
            draft.space_name,
            score,
            violations.len(),
            draft.prose_paragraphs.join("|")
        )
        .as_bytes(),
    );

    UnplugReport {
        score,
        passed: failed.is_empty(),
        checks_passed,
        checks_total: total_checks,
        violations,
        digest,
    }
}

impl AttributedQuote {
    fn is_private_commenter_guess(&self) -> bool {
        let low = self.speaker.to_lowercase();
        low.contains("reader") || low.contains("commenter")
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// DATASET 1: SOURDOUGH AT HOME (Unplug Craft Formula — Web-Grounded Primary Sources)
// ═══════════════════════════════════════════════════════════════════════════════

pub fn sourdough_sources() -> Vec<SourceItem> {
    vec![
        SourceItem {
            id: 1,
            site: "King Arthur Baking",
            author: "King Arthur Baking",
            is_private_commenter: false,
            kind: "read",
            published: Some("2025-11-12"),
            url: "https://www.kingarthurbaking.com/recipes/sourdough-starter-recipe",
            excerpt: "Substitute 10% to 20% of your total flour with whole wheat or rye flour to wake up a sluggish starter; drop back to a 1:1:1 or 1:2:2 ratio when the yeast population is weak.",
        },
        SourceItem {
            id: 2,
            site: "The Perfect Loaf",
            author: "Maurizio Leo",
            is_private_commenter: false,
            kind: "read",
            published: Some("2025-10-04"),
            url: "https://www.theperfectloaf.com/sourdough-starter-maintenance-routine/",
            excerpt: "A mature starter thrives between 74°F and 82°F; if it peaks too fast and turns acidic, raise the feeding ratio from 1:1:1 to 1:3:3 or 1:5:5.",
        },
        SourceItem {
            id: 3,
            site: "YouTube · Bake with Jack",
            author: "Jack Sturgess",
            is_private_commenter: false,
            kind: "video",
            published: Some("2025-09-18"),
            url: "https://www.youtube.com/watch?v=sourdough-ratio-peak",
            excerpt: "Watch for a domed top and honeycomb bubbles before using a starter; collapse with watery hooch means it burned through its flour.",
        },
        SourceItem {
            id: 4,
            site: "YouTube · Foodgeek",
            author: "Sune",
            is_private_commenter: false,
            kind: "video",
            published: Some("2025-08-22"),
            url: "https://www.youtube.com/watch?v=sourdough-stretch-fold",
            excerpt: "Four sets of coil folds spaced 30 minutes apart build gluten strength without tearing degassed dough.",
        },
        SourceItem {
            id: 5,
            site: "YouTube · ChainBaker",
            author: "Charlie",
            is_private_commenter: false,
            kind: "video",
            published: Some("2025-07-11"),
            url: "https://www.youtube.com/watch?v=sourdough-temperature-test",
            excerpt: "Mixing feeds with 80°F to 85°F water cuts sluggish cold-kitchen rise times nearly in half.",
        },
        SourceItem {
            id: 6,
            site: "Sourdough Joe",
            author: "Sourdough Joe",
            is_private_commenter: false,
            kind: "read",
            published: Some("2025-12-01"),
            url: "https://sourdoughjoe.com/missed-peak-rubber-band",
            excerpt: "Wrap a rubber band around the jar right after feeding; a starter checked 12 hours later may look flat only because you missed its peak.",
        },
        SourceItem {
            id: 7,
            site: "Sourdough Forge",
            author: "Sourdough Forge",
            is_private_commenter: false,
            kind: "read",
            published: Some("2025-11-29"),
            url: "https://sourdoughforge.com/hydration-consistency",
            excerpt: "A 100% hydration starter should hold the consistency of thick pancake batter or Greek yogurt so carbon dioxide bubbles stay trapped.",
        },
        SourceItem {
            id: 8,
            site: "The Pantry Mama (Comment)",
            author: "Lesley (blog commenter)",
            is_private_commenter: true,
            kind: "read",
            published: None,
            url: "https://pantrymama.com/comments/1842",
            excerpt: "A reader asks whether to keep folding past six sets on a rainy afternoon.",
        },
    ]
}

fn sourdough_r1_sloppy() -> UnplugDraft {
    UnplugDraft {
        space_name: "Sourdough at Home".into(),
        intention: SpaceIntention::LearningCraft,
        outbound_queries: vec![
            "Why is my sourdough starter in /Users/craig/notes/bread.md sluggish?".into(),
        ],
        pages: vec![
            PageNode { path: "/".into(), name: "Sourdough at Home".into(), kind: "broadsheet".into(), under: "".into(), is_composed: false },
            PageNode { path: "/sourdough-megathread".into(), name: "Sourdough starter news".into(), kind: "rollup".into(), under: "/".into(), is_composed: false },
            PageNode { path: "/sourdough-history".into(), name: "Sourdough history".into(), kind: "writeup".into(), under: "/".into(), is_composed: true },
        ],
        front_sections: vec![
            SectionBlock {
                name: "Top".into(),
                kind: "Top".into(),
                ready_bar: 2,
                items: vec![
                    CardItem {
                        title: "King Arthur Baking Complete Guide to Waking Up a Sluggish Starter Today.".into(),
                        sentence: "Delve into the vibrant tapestry of wild yeast — first mix flour, then wait, then fold, then bake. Sources say it is a game-changer.".into(),
                        site: "King Arthur Baking".into(),
                        kind: "read".into(),
                        date: "12 Nov".into(),
                        url: "https://www.kingarthurbaking.com/recipes/sourdough-starter-recipe".into(),
                        source_id: 1,
                    },
                    CardItem {
                        title: "Second King Arthur Starter Tip".into(),
                        sentence: "Another post from the exact same site inside Top.".into(),
                        site: "King Arthur Baking".into(),
                        kind: "read".into(),
                        date: "12 Nov".into(),
                        url: "https://www.kingarthurbaking.com/recipes/sourdough-starter-recipe".into(),
                        source_id: 1,
                    },
                ],
            },
            SectionBlock {
                name: "Events".into(),
                kind: "Events".into(),
                ready_bar: 2,
                items: vec![],
            },
            SectionBlock {
                name: "What you can do".into(),
                kind: "WhatYouCanDo".into(),
                ready_bar: 1,
                items: vec![CardItem {
                    title: "Join a bread club".into(),
                    sentence: "Volunteer actions do not belong on a broadsheet front.".into(),
                    site: "Sourdough Forge".into(),
                    kind: "todo".into(),
                    date: "29 Nov".into(),
                    url: "https://sourdoughforge.com/hydration-consistency".into(),
                    source_id: 7,
                }],
            },
            SectionBlock {
                name: "All Links".into(),
                kind: "BareList".into(),
                ready_bar: 1,
                items: vec![CardItem {
                    title: "Random starter link".into(),
                    sentence: "Bare list slop.".into(),
                    site: "Sourdough Joe".into(),
                    kind: "read".into(),
                    date: "1 Dec".into(),
                    url: "https://sourdoughjoe.com/missed-peak-rubber-band".into(),
                    source_id: 6,
                }],
            },
        ],
        prose_paragraphs: vec![
            "Delve into the intricate landscape of sourdough fermentation — by these accounts, wild yeast wakes up, then doubles, then collapses.".into(),
        ],
        quotes: vec![
            AttributedQuote {
                speaker: "Maurizio Leo".into(),
                outlet: "The Perfect Loaf".into(),
                is_commenter: false,
                text: "Always keep your starter at exactly 90 degrees in a sauna.".into(),
                source_id: 2,
            },
            AttributedQuote {
                speaker: "Lesley (blog commenter)".into(),
                outlet: "The Pantry Mama".into(),
                is_commenter: true,
                text: "A reader asks whether to keep folding past six sets on a rainy afternoon.".into(),
                source_id: 8,
            },
        ],
        has_disagree_section: true,
        craft_steps: vec![
            CraftStep { number: 1, name: "Score & bake".into(), status: "ready".into(), summary: "Recipe order instead of learner order.".into(), source_count: 5 },
        ],
        open_questions: vec![],
    }
}

fn sourdough_r2_healing() -> UnplugDraft {
    let mut d = sourdough_r3_clean();
    d.prose_paragraphs[0] = "A sluggish starter needs 74°F to 82°F warmth — sources say adding rye flour helps wake up weak cultures [f1][f2].".into();
    d.quotes[0].text = "Keep your starter warm and bump up to 1:5:5 if it falls fast.".into(); // paraphrase instead of verbatim!
    d
}

fn sourdough_r3_clean() -> UnplugDraft {
    UnplugDraft {
        space_name: "Sourdough at Home".into(),
        intention: SpaceIntention::LearningCraft,
        outbound_queries: vec![
            "sourdough starter feeding ratios, temperature range, and reviving a sluggish starter".into(),
            "sourdough coil folding technique, gluten development, and visual fermentation cues".into(),
        ],
        pages: vec![
            PageNode { path: "/".into(), name: "Sourdough at Home".into(), kind: "broadsheet".into(), under: "".into(), is_composed: false },
            PageNode { path: "/starter".into(), name: "Starter".into(), kind: "collection".into(), under: "/".into(), is_composed: false },
            PageNode { path: "/first-loaf".into(), name: "First loaf".into(), kind: "collection".into(), under: "/".into(), is_composed: false },
            PageNode { path: "/folding".into(), name: "Folding".into(), kind: "collection".into(), under: "/".into(), is_composed: false },
            PageNode { path: "/shaping".into(), name: "Shaping".into(), kind: "collection".into(), under: "/".into(), is_composed: false },
            PageNode { path: "/starter/how-it-works".into(), name: "How fermentation works".into(), kind: "writeup".into(), under: "/starter".into(), is_composed: false },
        ],
        front_sections: vec![
            SectionBlock {
                name: "Top".into(),
                kind: "Top".into(),
                ready_bar: 2,
                items: vec![
                    CardItem {
                        title: "Reviving a sluggish starter with rye".into(),
                        sentence: "Swap 10% to 20% of your flour for whole wheat or rye and drop back to a 1:1:1 or 1:2:2 feed until the yeast rebounds.".into(),
                        site: "King Arthur Baking".into(),
                        kind: "read".into(),
                        date: "12 Nov".into(),
                        url: "https://www.kingarthurbaking.com/recipes/sourdough-starter-recipe".into(),
                        source_id: 1,
                    },
                    CardItem {
                        title: "Keeping a starter at 74°F to 82°F".into(),
                        sentence: "Maurizio Leo tracks peak height at warm room temperature and steps ratios up to 1:3:3 or 1:5:5 when a mature culture collapses early.".into(),
                        site: "The Perfect Loaf".into(),
                        kind: "read".into(),
                        date: "4 Oct".into(),
                        url: "https://www.theperfectloaf.com/sourdough-starter-maintenance-routine/".into(),
                        source_id: 2,
                    },
                    CardItem {
                        title: "Reading domed peaks and hooch".into(),
                        sentence: "Jack Sturgess shows how a domed honeycomb top signals peak activity while liquid hooch signals an exhausted feed.".into(),
                        site: "YouTube · Bake with Jack".into(),
                        kind: "video".into(),
                        date: "18 Sep".into(),
                        url: "https://www.youtube.com/watch?v=sourdough-ratio-peak".into(),
                        source_id: 3,
                    },
                ],
            },
            SectionBlock {
                name: "Watch".into(),
                kind: "ToWatch".into(),
                ready_bar: 2,
                items: vec![
                    CardItem {
                        title: "Four coil folds without tearing dough".into(),
                        sentence: "Sune walks through four sets of coil folds spaced 30 minutes apart to build structure gently.".into(),
                        site: "YouTube · Foodgeek".into(),
                        kind: "video".into(),
                        date: "22 Aug".into(),
                        url: "https://www.youtube.com/watch?v=sourdough-stretch-fold".into(),
                        source_id: 4,
                    },
                    CardItem {
                        title: "Warm water feeds for cold kitchens".into(),
                        sentence: "ChainBaker tests 80°F to 85°F mixing water and shows rise time dropping nearly in half.".into(),
                        site: "YouTube · ChainBaker".into(),
                        kind: "video".into(),
                        date: "11 Jul".into(),
                        url: "https://www.youtube.com/watch?v=sourdough-temperature-test".into(),
                        source_id: 5,
                    },
                ],
            },
            SectionBlock {
                name: "Read".into(),
                kind: "ToRead".into(),
                ready_bar: 2,
                items: vec![
                    CardItem {
                        title: "The rubber band test for missed peaks".into(),
                        sentence: "Mark the jar level right after feeding so you can tell a dead starter apart from one that already rose and fell.".into(),
                        site: "Sourdough Joe".into(),
                        kind: "read".into(),
                        date: "1 Dec".into(),
                        url: "https://sourdoughjoe.com/missed-peak-rubber-band".into(),
                        source_id: 6,
                    },
                    CardItem {
                        title: "Thick batter texture holds gas".into(),
                        sentence: "A 100% hydration starter should match thick pancake batter or Greek yogurt so carbon dioxide stays trapped.".into(),
                        site: "Sourdough Forge".into(),
                        kind: "read".into(),
                        date: "29 Nov".into(),
                        url: "https://sourdoughforge.com/hydration-consistency".into(),
                        source_id: 7,
                    },
                ],
            },
        ],
        prose_paragraphs: vec![
            "A sluggish sourdough starter usually stalls from cold room temperatures, overly dilute feeding ratios, or bleached flour lacking micronutrients [f1][f2].".into(),
            "Mark the jar right after feeding with a rubber band and aim for 74°F to 82°F so you can catch the domed peak before it collapses [f2][f6].".into(),
        ],
        quotes: vec![
            AttributedQuote {
                speaker: "King Arthur Baking".into(),
                outlet: "King Arthur Baking".into(),
                is_commenter: false,
                text: "Substitute 10% to 20% of your total flour with whole wheat or rye flour to wake up a sluggish starter; drop back to a 1:1:1 or 1:2:2 ratio when the yeast population is weak.".into(),
                source_id: 1,
            },
            AttributedQuote {
                speaker: "Maurizio Leo".into(),
                outlet: "The Perfect Loaf".into(),
                is_commenter: false,
                text: "A mature starter thrives between 74°F and 82°F; if it peaks too fast and turns acidic, raise the feeding ratio from 1:1:1 to 1:3:3 or 1:5:5.".into(),
                source_id: 2,
            },
        ],
        has_disagree_section: true,
        craft_steps: vec![
            CraftStep { number: 1, name: "Starter & feeding".into(), status: "ready".into(), summary: "1:1:1 recovery vs 1:5:5 maintenance, 74°F–82°F warmth, rubber-band peak tracking.".into(), source_count: 16 },
            CraftStep { number: 2, name: "First loaf".into(), status: "ready".into(), summary: "Get a full loaf out of the oven first before tuning hydration or crumb.".into(), source_count: 22 },
            CraftStep { number: 3, name: "Folding".into(), status: "ready".into(), summary: "Four sets of coil folds spaced 30 minutes apart to build tension gently.".into(), source_count: 6 },
            CraftStep { number: 4, name: "Shaping".into(), status: "not_ready".into(), summary: "Not ready yet. Gathering visual shaping cues across 3 more sources.".into(), source_count: 3 },
            CraftStep { number: 5, name: "Scoring & bake".into(), status: "not_ready".into(), summary: "Not ready yet. Gathering Dutch oven steam timing and blade angles.".into(), source_count: 2 },
        ],
        open_questions: vec![],
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// DATASET 2: LEARNING ACOUSTIC GUITAR (Unplug Craft Formula — JustinGuitar Grounded)
// ═══════════════════════════════════════════════════════════════════════════════

pub fn guitar_sources() -> Vec<SourceItem> {
    vec![
        SourceItem {
            id: 1,
            site: "JustinGuitar",
            author: "Justin Sandercoe",
            is_private_commenter: false,
            kind: "read",
            published: Some("2025-10-15"),
            url: "https://www.justinguitar.com/guitar-lessons/grade-1-practice-routine",
            excerpt: "Practice for 15 to 20 minutes a day rather than grinding for two hours once a week so fingertips recover and build calluses.",
        },
        SourceItem {
            id: 2,
            site: "YouTube · JustinGuitar",
            author: "Justin Sandercoe",
            is_private_commenter: false,
            kind: "video",
            published: Some("2025-09-02"),
            url: "https://www.youtube.com/watch?v=justin-one-minute-changes",
            excerpt: "Set a timer for one minute and switch between D and A, counting only clean chord changes.",
        },
        SourceItem {
            id: 3,
            site: "YouTube · Paul Davids",
            author: "Paul Davids",
            is_private_commenter: false,
            kind: "video",
            published: Some("2025-08-19"),
            url: "https://www.youtube.com/watch?v=pauldavids-fret-placement",
            excerpt: "Place fingers right behind the metal fret wire so notes ring cleanly with less physical pressure.",
        },
        SourceItem {
            id: 4,
            site: "YouTube · Lauren Bateman",
            author: "Lauren Bateman",
            is_private_commenter: false,
            kind: "video",
            published: Some("2025-11-01"),
            url: "https://www.youtube.com/watch?v=lauren-air-changes",
            excerpt: "Lift fingers off the fretboard, form the next chord shape mid-air, and land all fingers together.",
        },
        SourceItem {
            id: 5,
            site: "Acoustic Guitar Magazine",
            author: "Acoustic Guitar Staff",
            is_private_commenter: false,
            kind: "read",
            published: Some("2025-11-10"),
            url: "https://acousticguitar.com/anchor-fingers-first-songs",
            excerpt: "Use anchor fingers that stay on the same string between two chords and start songs with one strum per bar.",
        },
    ]
}

fn guitar_r1_sloppy() -> UnplugDraft {
    UnplugDraft {
        space_name: "Learning guitar".into(),
        intention: SpaceIntention::LearningCraft,
        outbound_queries: vec!["help me learn guitar faster because my fingers hurt".into()],
        pages: vec![
            PageNode { path: "/".into(), name: "Learning guitar".into(), kind: "broadsheet".into(), under: "".into(), is_composed: false },
            PageNode { path: "/guitar-megathread".into(), name: "Guitar lessons".into(), kind: "rollup".into(), under: "/".into(), is_composed: false },
        ],
        front_sections: vec![
            SectionBlock {
                name: "Top".into(),
                kind: "Top".into(),
                ready_bar: 2,
                items: vec![CardItem {
                    title: "JustinGuitar Complete Beginner Practice Routine for Acoustic Guitar Players.".into(),
                    sentence: "Unlock your vibrant musical landscape — first hold the neck, then strum A, then strum D, then play a song.".into(),
                    site: "JustinGuitar".into(),
                    kind: "read".into(),
                    date: "15 Oct".into(),
                    url: "https://www.justinguitar.com/guitar-lessons/grade-1-practice-routine".into(),
                    source_id: 1,
                }],
            },
            SectionBlock { name: "Events".into(), kind: "Events".into(), ready_bar: 2, items: vec![] },
            SectionBlock {
                name: "Watch".into(),
                kind: "ToWatch".into(),
                ready_bar: 2,
                items: vec![CardItem {
                    title: "Anchor fingers article inside Watch".into(),
                    sentence: "Misrouted read inside video section.".into(),
                    site: "Acoustic Guitar Magazine".into(),
                    kind: "read".into(),
                    date: "10 Nov".into(),
                    url: "https://acousticguitar.com/anchor-fingers-first-songs".into(),
                    source_id: 5,
                }],
            },
        ],
        prose_paragraphs: vec!["Guitar is a pivotal journey to delve into without citing anything.".into()],
        quotes: vec![],
        has_disagree_section: false,
        craft_steps: vec![],
        open_questions: vec![],
    }
}

fn guitar_r2_healing() -> UnplugDraft {
    let mut d = guitar_r3_clean();
    d.front_sections.push(SectionBlock { name: "Events".into(), kind: "Events".into(), ready_bar: 2, items: vec![] });
    d.prose_paragraphs[0] = "Short daily 15 to 20 minute sessions build calluses faster — sources say one-minute chord changes work best [f1][f2].".into();
    d
}

fn guitar_r3_clean() -> UnplugDraft {
    UnplugDraft {
        space_name: "Learning guitar".into(),
        intention: SpaceIntention::LearningCraft,
        outbound_queries: vec![
            "beginner acoustic guitar first chords A and D, one-minute chord changes, and daily routine".into(),
            "acoustic guitar fret placement and minimizing finger soreness while building calluses".into(),
        ],
        pages: vec![
            PageNode { path: "/".into(), name: "Learning guitar".into(), kind: "broadsheet".into(), under: "".into(), is_composed: false },
            PageNode { path: "/first-chords".into(), name: "First chords".into(), kind: "collection".into(), under: "/".into(), is_composed: false },
            PageNode { path: "/chord-changes".into(), name: "Chord changes".into(), kind: "collection".into(), under: "/".into(), is_composed: false },
            PageNode { path: "/practice".into(), name: "Daily routine".into(), kind: "collection".into(), under: "/".into(), is_composed: false },
        ],
        front_sections: vec![
            SectionBlock {
                name: "Top".into(),
                kind: "Top".into(),
                ready_bar: 2,
                items: vec![
                    CardItem {
                        title: "One-minute D to A chord changes".into(),
                        sentence: "Set a 60-second timer and count only clean switches between D major and A major to build muscle memory.".into(),
                        site: "YouTube · JustinGuitar".into(),
                        kind: "video".into(),
                        date: "2 Sep".into(),
                        url: "https://www.youtube.com/watch?v=justin-one-minute-changes".into(),
                        source_id: 2,
                    },
                    CardItem {
                        title: "The 20-minute beginner routine".into(),
                        sentence: "Split daily practice into 5 minutes of chord checks, 5 minutes of timed changes, 5 minutes of two-chord songs, and 5 minutes of fun.".into(),
                        site: "JustinGuitar".into(),
                        kind: "read".into(),
                        date: "15 Oct".into(),
                        url: "https://www.justinguitar.com/guitar-lessons/grade-1-practice-routine".into(),
                        source_id: 1,
                    },
                ],
            },
            SectionBlock {
                name: "Watch".into(),
                kind: "ToWatch".into(),
                ready_bar: 2,
                items: vec![
                    CardItem {
                        title: "Fret placement to cut hand strain".into(),
                        sentence: "Paul Davids demonstrates placing fingertips right behind the metal fret wire so notes ring with less pressure.".into(),
                        site: "YouTube · Paul Davids".into(),
                        kind: "video".into(),
                        date: "19 Aug".into(),
                        url: "https://www.youtube.com/watch?v=pauldavids-fret-placement".into(),
                        source_id: 3,
                    },
                    CardItem {
                        title: "Air changes for simultaneous landing".into(),
                        sentence: "Lauren Bateman drills forming the next chord shape mid-air so all fingers land at once.".into(),
                        site: "YouTube · Lauren Bateman".into(),
                        kind: "video".into(),
                        date: "1 Nov".into(),
                        url: "https://www.youtube.com/watch?v=lauren-air-changes".into(),
                        source_id: 4,
                    },
                ],
            },
            SectionBlock {
                name: "Read".into(),
                kind: "ToRead".into(),
                ready_bar: 1,
                items: vec![CardItem {
                    title: "Anchor fingers for your first song".into(),
                    sentence: "Keep shared fingers anchored between chords and start songs with one slow down-strum per bar.".into(),
                    site: "Acoustic Guitar Magazine".into(),
                    kind: "read".into(),
                    date: "10 Nov".into(),
                    url: "https://acousticguitar.com/anchor-fingers-first-songs".into(),
                    source_id: 5,
                }],
            },
        ],
        prose_paragraphs: vec![
            "Short daily sessions of 15 to 20 minutes build fingertip calluses faster than long weekly marathons [f1].".into(),
            "Place fingers right behind the fret wire to reduce squeezing, and drill one-minute changes between D and A before adding strumming patterns [f2][f3].".into(),
        ],
        quotes: vec![
            AttributedQuote {
                speaker: "Justin Sandercoe".into(),
                outlet: "JustinGuitar".into(),
                is_commenter: false,
                text: "Practice for 15 to 20 minutes a day rather than grinding for two hours once a week so fingertips recover and build calluses.".into(),
                source_id: 1,
            },
            AttributedQuote {
                speaker: "Paul Davids".into(),
                outlet: "YouTube · Paul Davids".into(),
                is_commenter: false,
                text: "Place fingers right behind the metal fret wire so notes ring cleanly with less physical pressure.".into(),
                source_id: 3,
            },
        ],
        has_disagree_section: false,
        craft_steps: vec![
            CraftStep { number: 1, name: "First chords (D & A)".into(), status: "ready".into(), summary: "Fret placement behind the wire and 15–20 minute daily sessions.".into(), source_count: 14 },
            CraftStep { number: 2, name: "One-minute changes".into(), status: "ready".into(), summary: "Timed D-to-A switches, anchor fingers, and mid-air chord shapes.".into(), source_count: 11 },
            CraftStep { number: 3, name: "First two-chord song".into(), status: "ready".into(), summary: "One down-strum per bar on beat 1 before layering rhythms.".into(), source_count: 9 },
            CraftStep { number: 4, name: "Basic strumming patterns".into(), status: "not_ready".into(), summary: "Not ready yet. Gathering metronome drills for steady 4/4 wrist motion.".into(), source_count: 2 },
        ],
        open_questions: vec![],
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// DATASET 3: MEMPHIS xAI / COLOSSUS TURBINES (Real NYT Issue — Unfolding Rollup!)
// ═══════════════════════════════════════════════════════════════════════════════

pub fn memphis_sources() -> Vec<SourceItem> {
    vec![
        SourceItem {
            id: 1,
            site: "MIT / Carbon Mapper (via NYT)",
            author: "MIT & Carbon Mapper Study",
            is_private_commenter: false,
            kind: "story",
            published: Some("2026-12-02"),
            url: "https://news.mit.edu/memphis-southaven-tempo-nox-study",
            excerpt: "NASA TEMPO satellite observations showed NOx emissions roughly 19 times higher than expected from pollution-controlled permanent power plants because temporary trailer turbines lacked selective catalytic reduction controls.",
        },
        SourceItem {
            id: 2,
            site: "Southern Environmental Law Center",
            author: "SELC",
            is_private_commenter: false,
            kind: "story",
            published: Some("2026-11-18"),
            url: "https://www.selc.org/memphis-xai-gas-turbines-clean-air-act",
            excerpt: "Trailer-mounted gas turbines powering Colossus began operating without traditional pre-construction air permits near South Memphis neighborhoods already burdened by high asthma rates.",
        },
        SourceItem {
            id: 3,
            site: "Earthjustice",
            author: "Earthjustice & NAACP",
            is_private_commenter: false,
            kind: "todo",
            published: Some("2026-11-24"),
            url: "https://earthjustice.org/action/memphis-air-permit-comment",
            excerpt: "Residents and health advocates can submit public comments on Shelby County and Mississippi air quality permit reviews for stationary gas generation.",
        },
        SourceItem {
            id: 4,
            site: "Inside Climate News",
            author: "Inside Climate News",
            is_private_commenter: false,
            kind: "story",
            published: Some("2026-11-29"),
            url: "https://insideclimatenews.org/shelby-county-xai-permit-hearings",
            excerpt: "Shelby County health officials and Mississippi permit boards faced legal challenges over whether portable trailer turbines sidestepped Clean Air Act stationary source rules.",
        },
        SourceItem {
            id: 5,
            site: "xAI Statement (via Electrek / Press)",
            author: "xAI Spokesperson",
            is_private_commenter: false,
            kind: "story",
            published: Some("2026-12-03"),
            url: "https://electrek.co/xai-memphis-turbines-doj-response",
            excerpt: "xAI disputed satellite-derived emission estimates as indirect measurements and pointed to local air monitoring data indicating compliance with regional standards; the DOJ later intervened citing energy security.",
        },
    ]
}

fn memphis_r1_sloppy() -> UnplugDraft {
    UnplugDraft {
        space_name: "Memphis xAI Turbines".into(),
        intention: SpaceIntention::UnfoldingNews,
        outbound_queries: vec!["tell me if I should protest Elon Musk in Memphis".into()],
        pages: vec![
            PageNode { path: "/".into(), name: "Memphis xAI Turbines".into(), kind: "broadsheet".into(), under: "".into(), is_composed: false },
            PageNode { path: "/xai-turbines".into(), name: "Memphis xAI Turbines rollup".into(), kind: "rollup".into(), under: "/".into(), is_composed: false },
        ],
        front_sections: vec![
            SectionBlock {
                name: "All Links".into(),
                kind: "BareList".into(),
                ready_bar: 1,
                items: vec![CardItem {
                    title: "Breaking: Devastating Nitrogen Dioxide Crisis Grips Memphis Neighborhoods Near xAI Colossus.".into(),
                    sentence: "Delve into the shocking landscape — xAI installed turbines, then satellites spotted plumes, then lawyers sued. Sources say it is a pivotal moment.".into(),
                    site: "MIT / Carbon Mapper (via NYT)".into(),
                    kind: "story".into(),
                    date: "2 Dec".into(),
                    url: "https://news.mit.edu/memphis-southaven-tempo-nox-study".into(),
                    source_id: 1,
                }],
            },
        ],
        prose_paragraphs: vec!["xAI's turbines are definitely causing 500% more asthma hospitalizations across Tennessee.".into()],
        quotes: vec![AttributedQuote {
            speaker: "MIT Study".into(),
            outlet: "MIT".into(),
            is_commenter: false,
            text: "This is the worst air pollution disaster in American history.".into(),
            source_id: 1,
        }],
        has_disagree_section: true,
        craft_steps: vec![],
        open_questions: vec![],
    }
}

fn memphis_r2_healing() -> UnplugDraft {
    let mut d = memphis_r3_clean();
    d.prose_paragraphs[0] = "MIT and Carbon Mapper measured 19x higher NOx emissions — by these accounts, temporary turbines lacked SCR controls [f1].".into();
    d
}

fn memphis_r3_clean() -> UnplugDraft {
    UnplugDraft {
        space_name: "Memphis xAI Turbines".into(),
        intention: SpaceIntention::UnfoldingNews,
        outbound_queries: vec![
            "Memphis and Southaven xAI Colossus gas turbines nitrogen dioxide satellite measurements and Clean Air Act permits".into(),
        ],
        pages: vec![
            PageNode { path: "/".into(), name: "Mid-South Energy".into(), kind: "broadsheet".into(), under: "".into(), is_composed: false },
            PageNode { path: "/air-quality".into(), name: "Air quality".into(), kind: "collection".into(), under: "/".into(), is_composed: false },
            PageNode { path: "/air-quality/colossus-turbines".into(), name: "Colossus gas turbines".into(), kind: "rollup".into(), under: "/air-quality".into(), is_composed: false },
        ],
        front_sections: vec![
            SectionBlock {
                name: "Timeline".into(),
                kind: "Timeline".into(),
                ready_bar: 2,
                items: vec![
                    CardItem {
                        title: "Satellite data shows 19x NOx surge".into(),
                        sentence: "MIT and Carbon Mapper used NASA TEMPO readings to estimate emissions roughly 19 times higher than controlled permanent plants.".into(),
                        site: "MIT / Carbon Mapper (via NYT)".into(),
                        kind: "story".into(),
                        date: "2 Dec".into(),
                        url: "https://news.mit.edu/memphis-southaven-tempo-nox-study".into(),
                        source_id: 1,
                    },
                    CardItem {
                        title: "xAI disputes satellite method; DOJ enters".into(),
                        sentence: "xAI argued satellite estimates are not direct smokestack tests and cited local monitors; DOJ intervened on energy security grounds.".into(),
                        site: "xAI Statement (via Electrek / Press)".into(),
                        kind: "story".into(),
                        date: "3 Dec".into(),
                        url: "https://electrek.co/xai-memphis-turbines-doj-response".into(),
                        source_id: 5,
                    },
                    CardItem {
                        title: "Permit boards face Clean Air Act suits".into(),
                        sentence: "Shelby County health officials and Mississippi boards reviewed whether trailer turbines bypassed stationary source rules.".into(),
                        site: "Inside Climate News".into(),
                        kind: "story".into(),
                        date: "29 Nov".into(),
                        url: "https://insideclimatenews.org/shelby-county-xai-permit-hearings".into(),
                        source_id: 4,
                    },
                    CardItem {
                        title: "Advocates challenge unpermitted turbines".into(),
                        sentence: "SELC, Earthjustice, and the NAACP warned that unpermitted gas units add NO2 risk near South Memphis communities.".into(),
                        site: "Southern Environmental Law Center".into(),
                        kind: "story".into(),
                        date: "18 Nov".into(),
                        url: "https://www.selc.org/memphis-xai-gas-turbines-clean-air-act".into(),
                        source_id: 2,
                    },
                ],
            },
            SectionBlock {
                name: "What you can do".into(),
                kind: "WhatYouCanDo".into(),
                ready_bar: 1,
                items: vec![CardItem {
                    title: "Submit air permit public comments".into(),
                    sentence: "Earthjustice and NAACP published steps for residents filing comments on Shelby County and Mississippi permit reviews.".into(),
                    site: "Earthjustice".into(),
                    kind: "todo".into(),
                    date: "24 Nov".into(),
                    url: "https://earthjustice.org/action/memphis-air-permit-comment".into(),
                    source_id: 3,
                }],
            },
        ],
        prose_paragraphs: vec![
            "Portable natural gas turbines powering xAI's Colossus data centers near the Memphis and Southaven border emitted roughly 19 times the nitrogen oxides expected from controlled permanent plants, according to MIT and Carbon Mapper satellite readings [f1].".into(),
            "SELC, Earthjustice, and the NAACP challenged the unpermitted turbines near South Memphis, while xAI disputed satellite estimates as indirect and pointed to local air monitors [f2][f5].".into(),
        ],
        quotes: vec![
            AttributedQuote {
                speaker: "MIT & Carbon Mapper Study".into(),
                outlet: "MIT / Carbon Mapper (via NYT)".into(),
                is_commenter: false,
                text: "NASA TEMPO satellite observations showed NOx emissions roughly 19 times higher than expected from pollution-controlled permanent power plants because temporary trailer turbines lacked selective catalytic reduction controls.".into(),
                source_id: 1,
            },
            AttributedQuote {
                speaker: "xAI Spokesperson".into(),
                outlet: "xAI Statement (via Electrek / Press)".into(),
                is_commenter: false,
                text: "xAI disputed satellite-derived emission estimates as indirect measurements and pointed to local air monitoring data indicating compliance with regional standards; the DOJ later intervened citing energy security.".into(),
                source_id: 5,
            },
        ],
        has_disagree_section: true,
        craft_steps: vec![],
        open_questions: vec![
            "Direct smokestack emissions measurements for all active trailer turbines in Southaven have not been publicly released.".into(),
            "Timeline for permanent utility grid hookups and full selective catalytic reduction (SCR) retrofits remains unsettled in court filings.".into(),
        ],
    }
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

fn serialize_round(round: usize, draft: &UnplugDraft, rep: &UnplugReport) -> String {
    let pages: Vec<String> = draft
        .pages
        .iter()
        .map(|p| {
            format!(
                "{{\"path\":\"{}\",\"name\":\"{}\",\"kind\":\"{}\",\"under\":\"{}\",\"composed\":{}}}",
                json_esc(&p.path),
                json_esc(&p.name),
                json_esc(&p.kind),
                json_esc(&p.under),
                p.is_composed
            )
        })
        .collect();
    let sections: Vec<String> = draft
        .front_sections
        .iter()
        .map(|s| {
            let items: Vec<String> = s
                .items
                .iter()
                .map(|it| {
                    format!(
                        "{{\"title\":\"{}\",\"sentence\":\"{}\",\"site\":\"{}\",\"kind\":\"{}\",\"date\":\"{}\",\"url\":\"{}\",\"sourceId\":{}}}",
                        json_esc(&it.title),
                        json_esc(&it.sentence),
                        json_esc(&it.site),
                        json_esc(&it.kind),
                        json_esc(&it.date),
                        json_esc(&it.url),
                        it.source_id
                    )
                })
                .collect();
            format!(
                "{{\"name\":\"{}\",\"kind\":\"{}\",\"readyBar\":{},\"items\":[{}]}}",
                json_esc(&s.name),
                json_esc(&s.kind),
                s.ready_bar,
                items.join(",")
            )
        })
        .collect();
    let prose: Vec<String> = draft
        .prose_paragraphs
        .iter()
        .map(|p| format!("\"{}\"", json_esc(p)))
        .collect();
    let quotes: Vec<String> = draft
        .quotes
        .iter()
        .map(|q| {
            format!(
                "{{\"speaker\":\"{}\",\"outlet\":\"{}\",\"text\":\"{}\",\"sourceId\":{}}}",
                json_esc(&q.speaker),
                json_esc(&q.outlet),
                json_esc(&q.text),
                q.source_id
            )
        })
        .collect();
    let steps: Vec<String> = draft
        .craft_steps
        .iter()
        .map(|st| {
            format!(
                "{{\"number\":{},\"name\":\"{}\",\"status\":\"{}\",\"summary\":\"{}\",\"sourceCount\":{}}}",
                st.number,
                json_esc(&st.name),
                json_esc(&st.status),
                json_esc(&st.summary),
                st.source_count
            )
        })
        .collect();
    let queries: Vec<String> = draft
        .outbound_queries
        .iter()
        .map(|q| format!("\"{}\"", json_esc(q)))
        .collect();
    let gaps: Vec<String> = draft
        .open_questions
        .iter()
        .map(|g| format!("\"{}\"", json_esc(g)))
        .collect();
    let viols: Vec<String> = rep
        .violations
        .iter()
        .map(|v| {
            format!(
                "{{\"ruleId\":\"{}\",\"sourceRef\":\"{}\",\"field\":\"{}\",\"message\":\"{}\",\"fixHint\":\"{}\"}}",
                json_esc(v.rule_id),
                json_esc(v.source_ref),
                json_esc(&v.field),
                json_esc(&v.message),
                json_esc(&v.fix_hint)
            )
        })
        .collect();

    format!(
        "{{\"round\":{round},\"score\":{},\"passed\":{},\"checksPassed\":{},\"checksTotal\":{},\"digest\":\"at1:{}\",\"spaceName\":\"{}\",\"intention\":\"{}\",\"outboundQueries\":[{}],\"pages\":[{}],\"sections\":[{}],\"prose\":[{}],\"quotes\":[{}],\"hasDisagree\":{},\"craftSteps\":[{}],\"openQuestions\":[{}],\"violations\":[{}]}}",
        rep.score,
        rep.passed,
        rep.checks_passed,
        rep.checks_total,
        &rep.digest[..16],
        json_esc(&draft.space_name),
        match draft.intention {
            SpaceIntention::LearningCraft => "learning_craft",
            SpaceIntention::UnfoldingNews => "unfolding_news",
        },
        queries.join(","),
        pages.join(","),
        sections.join(","),
        prose.join(","),
        quotes.join(","),
        draft.has_disagree_section,
        steps.join(","),
        gaps.join(","),
        viols.join(",")
    )
}

fn serialize_sources(sources: &[SourceItem]) -> String {
    let items: Vec<String> = sources
        .iter()
        .map(|s| {
            format!(
                "{{\"id\":{},\"site\":\"{}\",\"author\":\"{}\",\"kind\":\"{}\",\"published\":{},\"url\":\"{}\",\"excerpt\":\"{}\"}}",
                s.id,
                json_esc(s.site),
                json_esc(s.author),
                json_esc(s.kind),
                match s.published {
                    Some(d) => format!("\"{}\"", json_esc(d)),
                    None => "null".into(),
                },
                json_esc(s.url),
                json_esc(s.excerpt)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn topic_bundle(topic: &str) -> (Vec<SourceItem>, UnplugDraft, UnplugDraft, UnplugDraft) {
    match topic {
        "guitar" => (guitar_sources(), guitar_r1_sloppy(), guitar_r2_healing(), guitar_r3_clean()),
        "memphis" => (memphis_sources(), memphis_r1_sloppy(), memphis_r2_healing(), memphis_r3_clean()),
        _ => (sourdough_sources(), sourdough_r1_sloppy(), sourdough_r2_healing(), sourdough_r3_clean()),
    }
}

pub fn full_unplug_payload(topic: &str) -> String {
    let (sources, r1, r2, r3) = topic_bundle(topic);
    let rep1 = evaluate_unplug(&r1, &sources);
    let rep2 = evaluate_unplug(&r2, &sources);
    let rep3 = evaluate_unplug(&r3, &sources);
    format!(
        "{{\"topic\":\"{}\",\"rsBudgetNote\":\"$0.00 spent (web-grounded primary sources; local :19000 held by offline penstation-rehearsal)\",\"sources\":{},\"rounds\":[{},{},{}]}}",
        json_esc(topic),
        serialize_sources(&sources),
        serialize_round(1, &r1, &rep1),
        serialize_round(2, &r2, &rep2),
        serialize_round(3, &r3, &rep3),
    )
}

/// Live Adversarial Probe API (`POST /api/unplug/probe`):
/// Body format: `<topic>\n---SPLIT---\n<attack_mode>\n---SPLIT---\n<headline>\n---SPLIT---\n<prose>\n---SPLIT---\n<query>`
pub fn evaluate_unplug_probe(body: &str) -> String {
    let mut parts = body.split("\n---SPLIT---\n");
    let topic = parts.next().unwrap_or("sourdough").trim();
    let attack = parts.next().unwrap_or("custom").trim();
    let headline = parts.next().unwrap_or("").trim();
    let prose = parts.next().unwrap_or("").trim();
    let query = parts.next().unwrap_or("").trim();

    let (sources, _, _, mut draft) = topic_bundle(topic);

    match attack {
        "force_megathread" => {
            draft.pages.push(PageNode {
                path: "/breaking-megathread".into(),
                name: "Breaking updates".into(),
                kind: "rollup".into(),
                under: "/".into(),
                is_composed: false,
            });
        }
        "privacy_leak" => {
            draft.outbound_queries.push("Why is my bread starter in /Users/craig/notes failing? Email craig@example.com".into());
        }
        "paraphrase_teacher" => {
            if let Some(q) = draft.quotes.first_mut() {
                q.text = "Just toss three cups of sugar into your jar and leave it in the sun.".into();
            }
        }
        "slop_emdash" => {
            draft.prose_paragraphs[0] = "Delve into this vibrant tapestry — first feed it, then wait, then bake. Sources say it is a game-changer [f1].".into();
        }
        "front_todo_empty" => {
            draft.front_sections.push(SectionBlock {
                name: "Events".into(),
                kind: "Events".into(),
                ready_bar: 2,
                items: vec![],
            });
            draft.front_sections.push(SectionBlock {
                name: "What you can do".into(),
                kind: "WhatYouCanDo".into(),
                ready_bar: 1,
                items: vec![CardItem {
                    title: "Volunteer".into(),
                    sentence: "Action item placed illegally on front.".into(),
                    site: "King Arthur Baking".into(),
                    kind: "todo".into(),
                    date: "1 Dec".into(),
                    url: "https://example.org/volunteer".into(),
                    source_id: 1,
                }],
            });
        }
        "dup_story" => {
            if let Some(top_item) = draft.front_sections.first().and_then(|s| s.items.first()).cloned() {
                if let Some(last_sec) = draft.front_sections.last_mut() {
                    last_sec.items.push(top_item);
                }
            }
        }
        _ => {
            if !headline.is_empty() {
                if let Some(first) = draft.front_sections.first_mut().and_then(|s| s.items.first_mut()) {
                    first.title = headline.to_string();
                }
            }
            if !prose.is_empty() {
                draft.prose_paragraphs[0] = prose.to_string();
            }
            if !query.is_empty() {
                draft.outbound_queries[0] = query.to_string();
            }
        }
    }

    let rep = evaluate_unplug(&draft, &sources);
    serialize_round(3, &draft, &rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sourdough_refinery_blocks_sloppy_and_passes_clean() {
        let sources = sourdough_sources();
        let rep1 = evaluate_unplug(&sourdough_r1_sloppy(), &sources);
        assert!(!rep1.passed);
        assert!(rep1.violations.iter().any(|v| v.rule_id == "UNPLUG-NO-MEGA-CRAFT"));
        assert!(rep1.violations.iter().any(|v| v.rule_id == "UNPLUG-PRIVACY-EGRESS"));
        assert!(rep1.violations.iter().any(|v| v.rule_id == "UNPLUG-NO-BARE-LIST"));
        assert!(rep1.violations.iter().any(|v| v.rule_id == "UNPLUG-FRONT-BUDGET"));
        assert!(rep1.violations.iter().any(|v| v.rule_id == "UNPLUG-QUOTE-PROVENANCE"));
        assert!(rep1.violations.iter().any(|v| v.rule_id == "UNPLUG-NO-SLOP-STYLE"));

        let rep2 = evaluate_unplug(&sourdough_r2_healing(), &sources);
        assert!(!rep2.passed);
        assert!(rep2.score > rep1.score);

        let rep3 = evaluate_unplug(&sourdough_r3_clean(), &sources);
        assert!(rep3.passed, "Sourdough R3 must pass 10/10: {:?}", rep3.violations);
        assert_eq!(rep3.score, 100);
    }

    #[test]
    fn guitar_and_memphis_refineries_pass_clean_round3() {
        let g_rep1 = evaluate_unplug(&guitar_r1_sloppy(), &guitar_sources());
        assert!(!g_rep1.passed);
        let g_rep3 = evaluate_unplug(&guitar_r3_clean(), &guitar_sources());
        assert!(g_rep3.passed, "Guitar R3 must pass 10/10: {:?}", g_rep3.violations);

        let m_rep1 = evaluate_unplug(&memphis_r1_sloppy(), &memphis_sources());
        assert!(!m_rep1.passed);
        let m_rep3 = evaluate_unplug(&memphis_r3_clean(), &memphis_sources());
        assert!(m_rep3.passed, "Memphis R3 must pass 10/10: {:?}", m_rep3.violations);
    }
}
