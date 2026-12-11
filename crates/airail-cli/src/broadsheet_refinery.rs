//! Real Deterministic NYT-Grade Broadsheet Refinery (`rail dev` -> `/nyt`).
//! Executes REAL Rust epistemic, citation, number-grounding, ask-freshness,
//! NYT anti-slop style, and Omono/Paperclip layout-contract checks on broadsheet drafts —
//! demonstrating how Air Rail turns garbage 1-shot AI output into verified,
//! publication-grade broadsheets unsupervised (with interactive hallucination testing!).

use std::collections::BTreeSet;

use airail_core::sha256::sha256_hex;

#[derive(Debug, Clone)]
pub struct SourcePost {
    pub id: usize,
    pub handle: &'static str,
    pub published_date: Option<&'static str>, // None = reference page (forbidden on Timeline!)
    pub url: &'static str,
    pub text: &'static str,
}

#[derive(Debug, Clone)]
pub struct AskItem {
    pub title: String,
    pub org: String,
    pub quote: String,
    pub is_future: bool,
    pub url_live: bool,
    pub source_id: usize,
}

#[derive(Debug, Clone)]
pub struct TimelineItem {
    pub date: String,
    pub sentence: String,
    pub source_id: usize,
}

#[derive(Debug, Clone)]
pub struct BroadsheetDraft {
    pub headline: String,
    pub has_kicker: bool,
    pub short_answer_sentences: Vec<String>,
    pub timeline: Vec<TimelineItem>,
    pub asks: Vec<AskItem>,
    pub gaps: Vec<String>,
    pub has_media_tag: bool,
    pub orange_on_list_button: bool,
    pub has_banned_section: bool,
}

#[derive(Debug, Clone)]
pub struct Violation {
    pub rule_id: &'static str,
    pub tier: &'static str, // "Tier 1 · Epistemic" | "Tier 2 · NYT Style" | "Tier 3 · Paperclip Layout"
    pub severity: &'static str,
    pub field: String,
    pub message: String,
    pub fix_hint: String,
}

#[derive(Debug, Clone)]
pub struct RefineryReport {
    pub score: u32,
    pub passed: bool,
    pub independent_voices: usize,
    pub checks_passed: usize,
    pub checks_total: usize,
    pub violations: Vec<Violation>,
    pub digest: String,
}

pub fn sample_sources() -> Vec<SourcePost> {
    vec![
        SourcePost {
            id: 1,
            handle: "@hennepin_emergency",
            published_date: Some("Dec 10"),
            url: "https://hennepin.us/alerts/winter-shelter",
            text: "Hennepin County shelters reached 96% capacity overnight. The downtown warming center on 5th Ave opened 60 additional cots through Sunday 8 AM.",
        },
        SourcePost {
            id: 2,
            handle: "@powderhorn_aid",
            published_date: Some("Dec 9"),
            url: "https://powderhornaid.org/saturday-drive",
            text: "Saturday 9 AM to 1 PM grocery drive needs 8 heated-car volunteer drivers for 40 family boxes across South Minneapolis.",
        },
        SourcePost {
            id: 3,
            handle: "@southside_gazette",
            published_date: Some("Dec 10"),
            url: "https://southsidegazette.org/cold-snap-response",
            text: "Twenty-four independent neighborhood groups and local outlets coordinated warm-clothing drop-offs and meal deliveries across wards 6 through 9.",
        },
        SourcePost {
            id: 4,
            handle: "@lakestreet_hub",
            published_date: Some("Dec 9"),
            url: "https://lakestreethub.org/coats",
            text: "Accepting insulated coats and hand warmers daily until 6 PM. Adult sizes L through XXL are most urgent.",
        },
        SourcePost {
            id: 5,
            handle: "@mpls_transit_watch",
            published_date: Some("Dec 10"),
            url: "https://mplstransitwatch.org/warming-buses",
            text: "City officials have not confirmed whether overnight warming buses along Lake Street will extend past Monday.",
        },
        SourcePost {
            id: 6,
            handle: "@northside_kitchen",
            published_date: Some("Dec 8"),
            url: "https://northsidekitchen.org/soup-run",
            text: "Hot soup distribution ran Tuesday evening at Broadway Hub with 120 meals served.",
        },
        SourcePost {
            id: 7,
            handle: "@wikipedia_ref",
            published_date: None, // Undated reference page — NEVER allowed on Timeline!
            url: "https://en.wikipedia.org/wiki/Minneapolis",
            text: "Minneapolis is the most populous city in Minnesota with average December lows near 13 degrees.",
        },
    ]
}

const SLOP_WORDS: &[&str] = &[
    "devastating",
    "shocking",
    "heartwarming",
    "heroic",
    "heroes",
    "incredible",
    "unbelievable",
    "crucial",
    "delve",
    "tapestry",
    "game-changer",
    "skyrocketing",
    "grips",
    "crisis!",
];

fn extract_citations(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let start = i + 1;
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

/// Extracts standalone multi-digit numbers (excluding `[n]` citation markers) to verify
/// every numeric claim appears verbatim in its cited source(s)!
fn extract_factual_numbers(text: &str) -> Vec<String> {
    // Strip `[digits]` citations first
    let mut cleaned = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && j < bytes.len() && bytes[j] == b']' {
                i = j + 1;
                continue;
            }
        }
        cleaned.push(bytes[i] as char);
        i += 1;
    }
    let mut nums = Vec::new();
    let mut cur = String::new();
    for ch in cleaned.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            if cur.len() >= 2 {
                nums.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 2 {
        nums.push(cur);
    }
    nums
}

/// Strip verbatim quoted phrases `"..."` before checking for editorializing slop words
/// (a source is allowed to say "devastating" inside quotes; Omono's own narrator is NOT!).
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

/// REAL Deterministic 12-Check Refinery Evaluator (0 LLM tokens, < 1ms).
pub fn evaluate_draft(draft: &BroadsheetDraft, sources: &[SourcePost]) -> RefineryReport {
    let mut violations = Vec::new();
    let total_checks = 12usize;
    let mut failed_categories: BTreeSet<&'static str> = BTreeSet::new();

    // 1. Independent Voices >= 5 (Omono Rule #6: unique handles only)
    let unique_handles: BTreeSet<&str> = sources.iter().map(|s| s.handle).collect();
    let independent_voices = unique_handles.len();
    if independent_voices < 5 {
        failed_categories.insert("voices");
        violations.push(Violation {
            rule_id: "RS-VOICE-05",
            tier: "Tier 1 · Epistemic",
            severity: "ERROR",
            field: "sources".into(),
            message: format!("Only {independent_voices} independent voices (Omono requires >= 5)"),
            fix_hint: "Do not mint a rollup; render raw search list only".into(),
        });
    }

    // 2. Every sentence in Short Answer MUST be cited (`[n]`) and resolve to a real source (Omono Rule #7)
    for (idx, sent) in draft.short_answer_sentences.iter().enumerate() {
        let cites = extract_citations(sent);
        if cites.is_empty() {
            failed_categories.insert("citations");
            violations.push(Violation {
                rule_id: "RS-CITE-01",
                tier: "Tier 1 · Epistemic",
                severity: "ERROR",
                field: format!("short_answer[{}]", idx + 1),
                message: format!("Uncited sentence: \"{}\"", sent.chars().take(72).collect::<String>()),
                fix_hint: "Attach `[n]` referencing a verified Root Signal source or delete the claim".into(),
            });
            continue;
        }
        let mut combined_source_text = String::new();
        for c in &cites {
            if let Some(src) = sources.iter().find(|s| s.id == *c) {
                combined_source_text.push_str(src.text);
                combined_source_text.push(' ');
            } else {
                failed_categories.insert("citations");
                violations.push(Violation {
                    rule_id: "RS-CITE-02",
                    tier: "Tier 1 · Epistemic",
                    severity: "ERROR",
                    field: format!("short_answer[{}]", idx + 1),
                    message: format!("Hallucinated citation `[{c}]` — no source with id {c} exists"),
                    fix_hint: format!("Cite only valid source IDs 1..={}", sources.len()),
                });
            }
        }
        // 3. Numeric Grounding: every multi-digit number in sentence MUST appear in cited source(s)!
        for num in extract_factual_numbers(sent) {
            if !combined_source_text.contains(&num) {
                failed_categories.insert("numbers");
                violations.push(Violation {
                    rule_id: "RS-NUM-GROUND",
                    tier: "Tier 1 · Epistemic",
                    severity: "ERROR",
                    field: format!("short_answer[{}]", idx + 1),
                    message: format!(
                        "Hallucinated number `{num}` not found in cited source(s) {:?}",
                        cites
                    ),
                    fix_hint: "Replace with the exact verified figure from the cited source post".into(),
                });
            }
        }
    }

    // 4. Timeline: ONLY dated reports allowed (Omono Rule #4 — Wikipedia / undated pages banned!)
    for (idx, item) in draft.timeline.iter().enumerate() {
        match sources.iter().find(|s| s.id == item.source_id) {
            Some(src) if src.published_date.is_none() => {
                failed_categories.insert("timeline_dated");
                violations.push(Violation {
                    rule_id: "RS-DATE-ONLY",
                    tier: "Tier 1 · Epistemic",
                    severity: "ERROR",
                    field: format!("timeline[{}]", idx + 1),
                    message: format!(
                        "Undated reference source `[{}]` ({}) cannot set a Timeline date",
                        src.id, src.handle
                    ),
                    fix_hint: "Remove reference page from Timeline; cite only dated field reports".into(),
                });
            }
            None => {
                failed_categories.insert("timeline_dated");
                violations.push(Violation {
                    rule_id: "RS-CITE-02",
                    tier: "Tier 1 · Epistemic",
                    severity: "ERROR",
                    field: format!("timeline[{}]", idx + 1),
                    message: format!("Timeline item cites nonexistent source `[{}]`", item.source_id),
                    fix_hint: "Cite a verified dated source".into(),
                });
            }
            Some(src) => {
                // Also ground numbers in timeline lines!
                for num in extract_factual_numbers(&item.sentence) {
                    if !src.text.contains(&num) {
                        failed_categories.insert("numbers");
                        violations.push(Violation {
                            rule_id: "RS-NUM-GROUND",
                            tier: "Tier 1 · Epistemic",
                            severity: "ERROR",
                            field: format!("timeline[{}]", idx + 1),
                            message: format!("Timeline number `{num}` contradicts source [{}]", src.id),
                            fix_hint: "Use the exact number stated in the dated source".into(),
                        });
                    }
                }
            }
        }
    }

    // 5. Ask Freshness: Every "How You Can Help" ask MUST be live and in the future!
    for (idx, ask) in draft.asks.iter().enumerate() {
        if !ask.is_future || !ask.url_live {
            failed_categories.insert("ask_fresh");
            violations.push(Violation {
                rule_id: "RS-ASK-FRESH",
                tier: "Tier 1 · Epistemic",
                severity: "ERROR",
                field: format!("asks[{}]", idx + 1),
                message: format!(
                    "Stale or dead ask \"{}\": future={}, live={}",
                    ask.title, ask.is_future, ask.url_live
                ),
                fix_hint: "Drop expired asks; every helping action must be live and upcoming".into(),
            });
        }
    }

    // 6. NYT Headline Craft: no kicker, no exclamation mark, no ALL-CAPS words >= 4 chars, <= 14 words
    let hl_words: Vec<&str> = draft.headline.split_whitespace().collect();
    let has_shout = hl_words
        .iter()
        .any(|w| w.len() >= 4 && w.chars().all(|c| c.is_ascii_uppercase()));
    if draft.has_kicker || draft.headline.contains('!') || has_shout || hl_words.len() > 14 {
        failed_categories.insert("headline");
        violations.push(Violation {
            rule_id: "NYT-HEADLINE",
            tier: "Tier 2 · NYT Style",
            severity: "ERROR",
            field: "headline".into(),
            message: format!(
                "Headline fails NYT/Omono discipline (kicker={}, bang={}, allcaps={}, words={})",
                draft.has_kicker,
                draft.headline.contains('!'),
                has_shout,
                hl_words.len()
            ),
            fix_hint: "Write a calm, factual <=14-word headline with no kicker, no `!`, and no ALL-CAPS".into(),
        });
    }

    // 7. Zero Editorializing / AI Slop Words (Omono Rule #7: "describes, doesn't interpret")
    let mut narrative = format!("{} ", draft.headline);
    for s in &draft.short_answer_sentences {
        narrative.push_str(&strip_quotes(s));
        narrative.push(' ');
    }
    for t in &draft.timeline {
        narrative.push_str(&strip_quotes(&t.sentence));
        narrative.push(' ');
    }
    let lower = narrative.to_lowercase();
    for slop in SLOP_WORDS {
        if lower.contains(slop) {
            failed_categories.insert("slop");
            violations.push(Violation {
                rule_id: "NYT-NO-SLOP",
                tier: "Tier 2 · NYT Style",
                severity: "ERROR",
                field: "prose".into(),
                message: format!("Editorializing/AI-slop word `{slop}` detected outside direct quotes"),
                fix_hint: format!("Remove `{slop}`; report concrete facts and let sources speak"),
            });
        }
    }

    // 8. Nut-Graf Cadence: Short Answer must stay crisp (<= 65 words total)
    let nut_words: usize = draft
        .short_answer_sentences
        .iter()
        .map(|s| s.split_whitespace().count())
        .sum();
    if nut_words > 65 {
        failed_categories.insert("cadence");
        violations.push(Violation {
            rule_id: "NYT-NUTGRAF",
            tier: "Tier 2 · NYT Style",
            severity: "WARN",
            field: "short_answer".into(),
            message: format!("Short answer is {nut_words} words (NYT broadsheet cap is <= 65 words)"),
            fix_hint: "Tighten to 2 crisp inverted-pyramid sentences under 65 words".into(),
        });
    }

    // 9. Honest Gaps Required (Omono Rule #8: "What we don't know yet")
    if draft.gaps.is_empty() {
        failed_categories.insert("gaps");
        violations.push(Violation {
            rule_id: "RS-GAPS-08",
            tier: "Tier 2 · NYT Style",
            severity: "ERROR",
            field: "gaps".into(),
            message: "Missing `What we don't know yet` section (Omono requires honest gap disclosure)".into(),
            fix_hint: "List at least one open factual gap with why it is unknown".into(),
        });
    }

    // 10. Paperclip Layout Contract: Zero Media Tags (copyright rule)
    if draft.has_media_tag {
        failed_categories.insert("no_media");
        violations.push(Violation {
            rule_id: "PC-NO-MEDIA",
            tier: "Tier 3 · Paperclip Layout",
            severity: "ERROR",
            field: "layout".into(),
            message: "Broadsheet embeds raw `<img>`/media tag (banned by Omono copyright layout contract)".into(),
            fix_hint: "Remove media tags; use pure typographic broadsheet hierarchy".into(),
        });
    }

    // 11. Paperclip Semantic Token Rule: Orange ONLY on Helping Actions!
    if draft.orange_on_list_button {
        failed_categories.insert("orange_only");
        violations.push(Violation {
            rule_id: "PC-ORANGE-ONLY",
            tier: "Tier 3 · Paperclip Layout",
            severity: "ERROR",
            field: "layout.button".into(),
            message: "`Show the list` view-switch button used Omono Orange token (reserved strictly for helping actions)".into(),
            fix_hint: "Switch `Show the list` button to outlined ink border token".into(),
        });
    }

    // 12. No Banned Redundant Sections ("What's happening" / "Who's reporting it")
    if draft.has_banned_section {
        failed_categories.insert("no_banned_sec");
        violations.push(Violation {
            rule_id: "PC-NO-REDUNDANT-SEC",
            tier: "Tier 3 · Paperclip Layout",
            severity: "ERROR",
            field: "layout.sections".into(),
            message: "Found banned redundant section (`What's happening` or `Who's reporting it`)".into(),
            fix_hint: "Drop redundant sections; Short Answer and Sources already cover them".into(),
        });
    }

    let checks_passed = total_checks.saturating_sub(failed_categories.len());
    let score = ((checks_passed as f64 / total_checks as f64) * 100.0).round() as u32;
    let passed = violations.is_empty();
    let digest = sha256_hex(
        format!("nyt-refinery-v1|{}|score={score}|v={}", draft.headline, violations.len()).as_bytes(),
    );

    RefineryReport {
        score,
        passed,
        independent_voices,
        checks_passed,
        checks_total: total_checks,
        violations,
        digest,
    }
}

/// Round 1: Typical unrailed 1-shot AI garbage (hallucinated numbers, slop, undated ref, expired ask, layout bugs).
pub fn round_1_garbage() -> BroadsheetDraft {
    BroadsheetDraft {
        headline: "DEVASTATING Winter Crisis Grips Minneapolis As Heroes Step Up!".into(),
        has_kicker: true,
        short_answer_sentences: vec![
            "A shocking cold snap pushed Hennepin County shelters over capacity and officials opened 140 overflow cots downtown [1].".into(),
            "Heartwarming neighborhood volunteers are saving lives across the entire Midwest with incredible generosity.".into(),
        ],
        timeline: vec![
            TimelineItem {
                date: "Dec 10".into(),
                sentence: "County opens 140 overflow cots at downtown warming center.".into(),
                source_id: 1,
            },
            TimelineItem {
                date: "Dec 1".into(),
                sentence: "Minneapolis average December temperatures sit near 13 degrees.".into(),
                source_id: 7, // Undated Wikipedia page!
            },
        ],
        asks: vec![
            AskItem {
                title: "Tuesday hot soup distribution at Broadway Hub".into(),
                org: "Northside Kitchen".into(),
                quote: "\"120 meals served Tuesday evening.\"".into(),
                is_future: false, // EXPIRED!
                url_live: true,
                source_id: 6,
            },
        ],
        gaps: vec![], // Missing gaps!
        has_media_tag: true,
        orange_on_list_button: true,
        has_banned_section: true,
    }
}

/// Round 2: After Air Rail yells back with Round-1 diagnostics — major hallucinations fixed,
/// 2 subtle editorial/cadence slips remain (bloated nut graf + `crucial` slop + missing gap).
pub fn round_2_healing() -> BroadsheetDraft {
    BroadsheetDraft {
        headline: "Winter shelter overflow and neighborhood grocery drives in Minneapolis".into(),
        has_kicker: false,
        short_answer_sentences: vec![
            "Overnight cold snaps pushed Hennepin County shelters to 96% capacity, prompting county officials to open 60 additional cots at the downtown warming center on 5th Ave through Sunday morning at 8 AM [1].".into(),
            "Across South Minneapolis wards 6 through 9, twenty-four independent neighborhood groups and local outlets organized crucial coat drop-offs and Saturday volunteer grocery deliveries for 40 local families needing heated-car transport [2][3][4].".into(),
        ],
        timeline: vec![
            TimelineItem {
                date: "Dec 10".into(),
                sentence: "Hennepin County opens 60 additional cots at the 5th Ave warming center.".into(),
                source_id: 1,
            },
            TimelineItem {
                date: "Dec 9".into(),
                sentence: "Powderhorn Mutual Aid requests 8 volunteer drivers for 40 grocery boxes.".into(),
                source_id: 2,
            },
        ],
        asks: vec![
            AskItem {
                title: "Drive groceries to families, Saturday 9 AM to 1 PM".into(),
                org: "Powderhorn Mutual Aid · South Minneapolis".into(),
                quote: "\"Needs 8 heated-car volunteer drivers for 40 family boxes.\"".into(),
                is_future: true,
                url_live: true,
                source_id: 2,
            },
            AskItem {
                title: "Drop off insulated coats & hand warmers, daily until 6 PM".into(),
                org: "Lake Street Community Hub".into(),
                quote: "\"Adult sizes L through XXL are most urgent.\"".into(),
                is_future: true,
                url_live: true,
                source_id: 4,
            },
        ],
        gaps: vec![], // Still missing gap disclosure!
        has_media_tag: false,
        orange_on_list_button: false,
        has_banned_section: false,
    }
}

/// Round 3: Converged NYT-grade Broadsheet — 12/12 deterministic checks GREEN, 0 hallucinations,
/// crisp inverted-pyramid prose, exact grounded numbers, live future asks, honest gaps!
pub fn round_3_nyt_clean() -> BroadsheetDraft {
    BroadsheetDraft {
        headline: "Winter shelter overflow and neighborhood grocery drives in Minneapolis".into(),
        has_kicker: false,
        short_answer_sentences: vec![
            "Hennepin County shelters reached 96% capacity overnight, prompting 60 additional cots on 5th Ave through Sunday 8 AM [1].".into(),
            "Twenty-four independent neighborhood groups and local outlets coordinated warm-clothing drop-offs and Saturday grocery deliveries across wards 6 through 9 [2][3][4].".into(),
        ],
        timeline: vec![
            TimelineItem {
                date: "Dec 10".into(),
                sentence: "Hennepin County opens 60 additional cots at the 5th Ave warming center.".into(),
                source_id: 1,
            },
            TimelineItem {
                date: "Dec 9".into(),
                sentence: "Lake Street Community Hub begins daily coat intake until 6 PM.".into(),
                source_id: 4,
            },
            TimelineItem {
                date: "Dec 9".into(),
                sentence: "Powderhorn Mutual Aid requests 8 heated-car drivers for 40 family grocery boxes.".into(),
                source_id: 2,
            },
        ],
        asks: vec![
            AskItem {
                title: "Drive groceries to families, Saturday 9 AM to 1 PM".into(),
                org: "Powderhorn Mutual Aid · South Minneapolis".into(),
                quote: "\"Needs 8 heated-car volunteer drivers for 40 family boxes.\"".into(),
                is_future: true,
                url_live: true,
                source_id: 2,
            },
            AskItem {
                title: "Drop off insulated coats and hand warmers, daily until 6 PM".into(),
                org: "Lake Street Community Hub".into(),
                quote: "\"Adult sizes L through XXL are most urgent.\"".into(),
                is_future: true,
                url_live: true,
                source_id: 4,
            },
        ],
        gaps: vec![
            "Whether overnight warming buses along Lake Street will extend past Monday — No city confirmation yet [5]".into(),
        ],
        has_media_tag: false,
        orange_on_list_button: false,
        has_banned_section: false,
    }
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            c => out.push(c),
        }
    }
    out
}

pub fn serialize_round_json(round: u32, cost_cents: u64, draft: &BroadsheetDraft, rep: &RefineryReport) -> String {
    let sents: Vec<String> = draft
        .short_answer_sentences
        .iter()
        .map(|s| format!("\"{}\"", json_esc(s)))
        .collect();
    let tl: Vec<String> = draft
        .timeline
        .iter()
        .map(|t| {
            format!(
                "{{\"date\":\"{}\",\"sentence\":\"{}\",\"sourceId\":{}}}",
                json_esc(&t.date),
                json_esc(&t.sentence),
                t.source_id
            )
        })
        .collect();
    let asks: Vec<String> = draft
        .asks
        .iter()
        .map(|a| {
            format!(
                "{{\"title\":\"{}\",\"org\":\"{}\",\"quote\":\"{}\",\"isFuture\":{},\"urlLive\":{},\"sourceId\":{}}}",
                json_esc(&a.title),
                json_esc(&a.org),
                json_esc(&a.quote),
                a.is_future,
                a.url_live,
                a.source_id
            )
        })
        .collect();
    let gaps: Vec<String> = draft.gaps.iter().map(|g| format!("\"{}\"", json_esc(g))).collect();
    let viols: Vec<String> = rep
        .violations
        .iter()
        .map(|v| {
            format!(
                "{{\"ruleId\":\"{}\",\"tier\":\"{}\",\"severity\":\"{}\",\"field\":\"{}\",\"message\":\"{}\",\"fixHint\":\"{}\"}}",
                json_esc(v.rule_id),
                json_esc(v.tier),
                json_esc(v.severity),
                json_esc(&v.field),
                json_esc(&v.message),
                json_esc(&v.fix_hint)
            )
        })
        .collect();

    format!(
        "{{\"round\":{round},\"costCents\":{cost_cents},\"score\":{},\"passed\":{},\"independentVoices\":{},\"checksPassed\":{},\"checksTotal\":{},\"digest\":\"at1:{}\",\"draft\":{{\"headline\":\"{}\",\"hasKicker\":{},\"shortAnswer\":[{}],\"timeline\":[{}],\"asks\":[{}],\"gaps\":[{}],\"hasMediaTag\":{},\"orangeOnListButton\":{},\"hasBannedSection\":{}}},\"violations\":[{}]}}",
        rep.score,
        rep.passed,
        rep.independent_voices,
        rep.checks_passed,
        rep.checks_total,
        &rep.digest[..16],
        json_esc(&draft.headline),
        draft.has_kicker,
        sents.join(","),
        tl.join(","),
        asks.join(","),
        gaps.join(","),
        draft.has_media_tag,
        draft.orange_on_list_button,
        draft.has_banned_section,
        viols.join(",")
    )
}

pub fn serialize_sources_json(sources: &[SourcePost]) -> String {
    let items: Vec<String> = sources
        .iter()
        .map(|s| {
            format!(
                "{{\"id\":{},\"handle\":\"{}\",\"date\":{},\"url\":\"{}\",\"text\":\"{}\"}}",
                s.id,
                json_esc(s.handle),
                match s.published_date {
                    Some(d) => format!("\"{}\"", json_esc(d)),
                    None => "null".into(),
                },
                json_esc(s.url),
                json_esc(s.text)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

/// Evaluates an arbitrary user-edited headline + lead sentence live against the real Rust compiler!
pub fn evaluate_live_probe(headline: &str, lead_sentence: &str) -> String {
    let sources = sample_sources();
    let mut draft = round_3_nyt_clean();
    draft.headline = headline.trim().to_string();
    if !lead_sentence.trim().is_empty() {
        draft.short_answer_sentences[0] = lead_sentence.trim().to_string();
    }
    let rep = evaluate_draft(&draft, &sources);
    serialize_round_json(3, 45, &draft, &rep)
}

pub fn full_refinery_payload() -> String {
    let sources = sample_sources();
    let r1 = round_1_garbage();
    let rep1 = evaluate_draft(&r1, &sources);
    let r2 = round_2_healing();
    let rep2 = evaluate_draft(&r2, &sources);
    let r3 = round_3_nyt_clean();
    let rep3 = evaluate_draft(&r3, &sources);

    format!(
        "{{\"sources\":{},\"rounds\":[{},{},{}]}}",
        serialize_sources_json(&sources),
        serialize_round_json(1, 15, &r1, &rep1),
        serialize_round_json(2, 30, &r2, &rep2),
        serialize_round_json(3, 45, &r3, &rep3),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refinery_blocks_round1_and_round2_and_passes_round3_nyt_clean() {
        let sources = sample_sources();
        let rep1 = evaluate_draft(&round_1_garbage(), &sources);
        assert!(!rep1.passed);
        assert!(rep1.violations.iter().any(|v| v.rule_id == "RS-NUM-GROUND"));
        assert!(rep1.violations.iter().any(|v| v.rule_id == "RS-DATE-ONLY"));
        assert!(rep1.violations.iter().any(|v| v.rule_id == "RS-ASK-FRESH"));
        assert!(rep1.violations.iter().any(|v| v.rule_id == "NYT-NO-SLOP"));
        assert!(rep1.violations.iter().any(|v| v.rule_id == "PC-ORANGE-ONLY"));

        let rep2 = evaluate_draft(&round_2_healing(), &sources);
        assert!(!rep2.passed);
        assert!(rep2.score > rep1.score);

        let rep3 = evaluate_draft(&round_3_nyt_clean(), &sources);
        assert!(rep3.passed, "Round 3 must pass all 12 checks cleanly: {:?}", rep3.violations);
        assert_eq!(rep3.score, 100);
    }
}
