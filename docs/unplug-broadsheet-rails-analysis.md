# Deep Analysis: Unplug's Broadsheet Decision Tree × Air Rail

*Code-grounded architectural analysis of `/Users/craig/Developer/fourthplaces/unplug` (read across `library/registered.json`, `library/RULES.md`, `library/writing.md`, `parts/library`, `parts/shape`, `parts/cartographer`, `parts/synthesizer`, `parts/renderer`, `prose`, and the November 2026 adversarial audits).*

---

## 1. Executive Summary — What Unplug Actually Built

Unplug is **not** a freeform prompt-to-HTML generator. Over November 2026, Unplug converged on a remarkably disciplined **4-layer deterministic pipeline** that already behaves like a domain-specific language for personal broadsheets:

1. **The Component Language (`library/registered.json` + `parts/library/src/lib.rs`)** — A closed vocabulary of **4 page kinds** (`broadsheet`, `collection`, `rollup`, `writeup`), **14 section kinds**, **5 thing kinds** (`event`, `todo`, `story`, `read`, `video`), and **1 grouped piece** (`beat`). Every prop has a fixed type (`text`, `prose`, `number`, `date`, `link`, `image`, `list`) and **exactly one source** (`copy`, `write`, `query`, `group`, `value`).
2. **Pure Structural Invariants (`parts/shape/src/lib.rs`)** — `shape::held()` enforces tree depth (`<= 2` below the front), navigation cap (`MOST_PAGES = 6`), parent/child `under` compatibility, valid slugs, and egress privacy (`shape::personal()`).
3. **Deterministic Typing & Citation-Gated Prose (`parts/synthesizer/src/lib.rs`, `prose/src/lib.rs`)** — The LLM **never** chooses what kind of thing a finding is (`CalendarEvent → event`, `Listing(NEEDS) → todo`, video domain → `video`, `Occurrence + published → story`, else `read`). Every written paragraph runs through `prose::parse → prose::check → prose::resolve`, stripping disallowed Markdown nodes and **dropping any paragraph that does not resolve to a real `[fN]` Root Signal finding**.
4. **Zero-LLM Deterministic Rendering (`parts/renderer/src/lib.rs`)** — Given the same stored items, template, rank order, and explicit `today` date, rendering executes declarative queries (`under`, `upcoming`, `within`, `order`, `spread`, `once`, `with`, `ready`) with zero model calls.

### The Gap Unplug's Own Audits Exposed

Across three brutal self-audits (`2026-11-26-the-craft-formula-attacked.md`, `2026-11-26-fronts-by-kind-attacked.md`, and `2026-11-28-composed-pages-attacked.md`), Unplug's auditors found the exact class of failures that **prompt instructions alone could not hold**:

> *"The model kept these in every run, but code would let a breach through, and a different model or wording will one day make one."* — `2026-11-28-composed-pages-attacked.md` §4 (**"Held only by asking"**)

That sentence is the **exact boundary where Air Rail earns its weight**.

---

## 2. Unplug's Complete Broadsheet Decision Tree

Unplug decides layout by **intention ("what the space is for") and observed evidence shape**, NEVER by hardcoded topic names (`docs/design/components.md`, Rule 15 & Rule 18: *"A place, learning, and news are not things the engine may know. Fronts differ by what they declare, or not at all."*).

```mermaid
flowchart TD
    A["User Brief / Interest (wants + unwanted)"] --> B["Cartographer: Choose Page Kinds from library/registered.json"]
    B --> C{"What is the space's job?"}

    C -->|"Unfolding issue / crisis / dispute"| D["collection (e.g., Energy, Housing) -> rollup beneath"]
    C -->|"Learning a skill / craft (guitar, sourdough, bansuri)"| E["broadsheet -> collections / craft steps (NEVER rollup/megathread!)"]
    C -->|"Place / community (Mill Valley)"| F["broadsheet -> collections (Outdoors, Events, Schools) + writeups/rollups beneath"]
    C -->|"Broad ask (California)"| G["Stories-only broadsheet (zero invented subpages until user drills in)"]

    D --> D1["Rollup stack: Summary + HowToHelp + Events* + Timeline + Sources (+ What we don't know)"]
    E --> E1["Craft stack: Top + Watch (videos) + Read (guides) + Steps in learner order (NEVER recipe order)"]
    F --> F1["Front stack: Top (pictured lead + <=4 spread by page) + ThisWeek (upcoming<=7d, ready>=2) + Kind/Page cuts"]

    D1 --> H["Deterministic Renderer (0 LLM calls)"]
    E1 --> H
    F1 --> H
    G --> H

    H --> I{"Each section passes ready bar?"}
    I -->|"Yes (e.g., items >= 3, sites >= 2)"| J["Render section (once: true deduplicates above)"]
    I -->|"No (thin evidence)"| K["Omit section honestly; show calm 'not ready yet' once on page — NEVER pad"]
```

### How the Five Real Judged Spaces Actually Resolve

Measured on real copies in `docs/audits/2026-11-26-fronts-by-kind-attacked.md`:

| Real Unplug Space | Videos | Todos (`sites`) | Reads | Events (7d) | Resulting Broadsheet Sections | Why (Pure Rules, Zero Special Cases) |
|---|---:|---:|---:|---:|---|---|
| **Learning guitar** | 35 | 0 | 152 | 0 | `Top`, `Watch`, `Read` | Never a `rollup`; `ThisWeek` (`0 < 2`) and `Do` (`0 < 3`) fail `ready` bars and vanish cleanly. |
| **Sourdough at Home** | 8 | 1 | 111 | 0 | `Top`, `Watch`, `Read` | Craft path (`Starter → First loaf → Folding → Shaping → Scoring`) in **learner order**, not recipe order; thin steps stay cards until evidence arrives. |
| **Getting to know Mill Valley** | 14 | 28 (`15`) | 437 | 211 | `Top`, `ThisWeek`, `Watch`, `Do`, `Read` | Rich local civic space: all five bands clear their `ready` bars; `ThisWeek` spreads `<= 2/day` so today's 40 events don't crowd out the week. |
| **Around Jensen Huang** | 23 | 0 | 63 | 1 | `Top`, `Watch`, `Read` | Single event misses `ThisWeek.ready = 2` (prevents a stranded 1-item band). |
| **Backyard Birds** | 2 | 0 | 14 | 0 | `Top`, `Read` | Only 2 videos misses `Watch.ready = 3`; thin space stays short and honest with zero padding. |

---

## 3. Rule-by-Rule Audit: Enforced in Code vs. "Held Only by Asking"

Every major rule in Unplug, where it lives today, where it leaked in real audits, and how an Air Rail deterministic gate closes it:

| Rule ID | Unplug Rule & Source | Enforced in Unplug Code Today? | What Broke in Real Audits | Air Rail Deterministic Gate |
|---|---|---|---|---|
| **UNPLUG-TREE-01** | Hierarchy `under` rules, depth `<= 2`, nav `<= 6`, no `rollup`/`writeup` in top nav, no `rollup`/megathread for a craft/skill (`shape::held`, `layouts.md`, `RULES.md`) | **Partial** (`shape::held` enforces `under`, depth, `MOST_PAGES=6`; nothing stops a model putting a craft into `rollup`) | Model tried to treat slow skills as unfolding timelines or invent 16 pages (`the-craft-formula-attacked.md` §5) | Hard compile-time & refinery reject if a `learning_craft` brief contains any `rollup` / `megathread` page, depth `> 2`, or nav `> 6` |
| **UNPLUG-KIND-02** | Thing kind is deterministic from Root Signal `reading` + host (`synthesizer.rs:92-99`); LLM never guesses `video` vs `read` vs `event` | **Yes** (hardcoded in `synthesizer.rs`, moving into `made_in_order` / `made_when`) | Bansuri initially rendered videos as text articles until moved into code (`RULES.md:136`) | Type-level `Reading → ThingKind` proof; any video URL rendered as plain article or non-video in `ToWatch` fails `UNPLUG-KIND-02` |
| **UNPLUG-SECTION-03** | Section count `3–5` (Rule of 5), fixed slot table (`WhatYouCanDo` NEVER on broadsheet front, ALWAYS inside news rollup), `Sources` alone never makes a page ready, `Summary` requires `Timeline` | **Partial** (`library::check_sections` checks `Summary→Timeline` & `each:page`; **NOT** section count `3–5` or `Sources`-alone) | `composed-pages-attacked.md` §4: code would draw 9 sections; 4 Jensen Huang pages showed only `Sources` | Rejects `> 5` sections on front, rejects `WhatYouCanDo` on front, rejects `Sources`-only page readiness, rejects empty/below-bar sections |
| **UNPLUG-ONCE-04** | Nothing shown twice (`once: true`, `once: ["lead"]`); `Top` spreads `<= 1` item per page / site (`components.md`, `page-rules.md` §12) | **Yes** in `renderer.rs` (`shown_above`), **No** in freeform 1-shot LLM compositions | One club's 3 posts filled the top section (`page-rules.md:128`); composed pages duplicated lead items | Exact URL + normalized-title dedup check across `Top` and all lower sections; site-diversity check on `Top` |
| **UNPLUG-HEADLINE-05** | Headline `<= 45` chars (`<= 6–8` words), sentence case, no trailing period, no organiser/date/distance clutter, never repeat space name (`"Lessons"`, not `"Bansuri lessons"`) (`page-rules.md` §11b, `RULES.md:137`) | **No — prompt only** (`registered.json` uses `max: 80`, no clutter or space-name check) | *"Tamalpais Velo Club Saturday road ride from Equator Prooflab, Mill Valley"* (`page-rules.md:118`); *"Bansuri lessons"* (`RULES.md:137`) | Deterministic length (`<= 45` chars), trailing-period ban, space-name prefix ban, and date/organiser clutter detector |
| **UNPLUG-STYLE-06** | House style (`library/writing.md`): zero AI slop words (`delve`, `tapestry`, `vibrant`, `nestled`, `landscape`, `game-changer`, `moreover`, `furthermore`), zero em dashes (`—`), zero `"then... then..."` chains, zero meta-research talk (`"by these accounts"`, `"sources say"`, `"the findings"`) | **No — prompt only** (passed verbatim to model in `synthesizer.rs:112`) | *"Mill Valley was Coast Miwok land..., then a Mexican land grant..., then a resort..."* (`writing.md:39`); AI hedging & meta-research phrasing | Deterministic scanner over unquoted prose rejecting banned lexicon, `—`, repeated `"then"`, `"sources say"` / `"the findings"`, and `"not just X, but Y"` |
| **UNPLUG-QUOTE-07** | Craft provenance (`the-craft-formula-attacked.md` §1–2): a line under a named teacher MUST be their verbatim excerpt from Root Signal; `"The masters disagree"` requires `>= 2` conflicting excerpts from `>= 2` independent sources; private commenters NEVER named | **No — not built yet** | Model paraphrased Ellen King under her name; named a blog commenter *"Lesley, at The Pantry Mama"* on a craft page | Substring provenance check against source excerpts; `>= 2` independent sources required for any `"disagree"` block; commenter-role blocklist |
| **UNPLUG-PROSE-08** | Every paragraph resolves to `>= 1` `[fN]` Root Signal finding (`prose::read`); `composed` NEVER overwrites a `writeup` page (`composed-pages-attacked.md` §1) | **Yes** for `prose::read`; **No** (bug) for `composed` wiping `writeup` | Composing wiped out 5 real `writeup` pages including Mill Valley history | `prose::resolve` completeness invariant + immutable `writeup` section lock (cannot be replaced by `composed`) |
| **UNPLUG-PRIVACY-09** | Zero personal pronouns leaving for Root Signal (`shape::personal`), zero host `/Users/` paths or signed-in emails (`real.rs::leaked`), zero private-life lookups (`cartographer::STANDING`), zero third-party image Referer leaks (`fronts-by-kind-attacked.md` §1) | **Partial** (`shape::personal` + `real.rs::leaked` run at model/sync edges; image leaks & standing policy still partly prompt-held) | Claude Code leaked `/Users/...` & signed-in email (`real.rs:24`); 20 third-party image requests leaked Referer; naive designer built eviction/ICE tracking buckets (`cartographer.rs:24`) | Air Rail `seal` egress wall (`accepts: public_query` rejecting `Tainted<Journal>` at compile time!) + deterministic leak/STANDING filter |
| **UNPLUG-STABILITY-10** | Heading & layout stability across refreshes (`composed-pages-attacked.md` §2) + change-proposal human sign-off (`proposals.md`, `the-blocks.md`) | **Partial** (patched in Round 2 to diff against kept; `Change` proposals wait for user `yes`) | Only **6 of 66** section headings survived a 1-item refresh before diff-against-kept! | Air Rail `station` approval gate for structural `Change` proposals + `<= 20%` heading-churn budget on automatic content refreshes |

---

## 4. Concrete Walkthrough: Two Interest-Topic Examples vs. One Unfolding NYT Issue

### A. Learning Sourdough Starters (`Sourdough at Home` — Craft Formula)
- **Intention:** Learn a craft (feeding ratios, peak rise, fermentation temperature, folding, shaping, scoring).
- **What a naive 1-shot LLM gets wrong (caught by Air Rail):**
  1. Wraps sourdough in a `rollup` / `megathread` with `"Breaking updates"` and `"Timeline"` → **BLOCKED (`UNPLUG-NO-MEGA-CRAFT`)**.
  2. Puts `"What you can do"` and an empty `"Events"` band on the front page → **BLOCKED (`UNPLUG-FRONT-BUDGET`)**.
  3. Names pages `"Sourdough lessons"` and `"Sourdough articles"` → **BLOCKED (`UNPLUG-HEADLINE-05`)**.
  4. Writes a paraphrase under `"Maurizio Leo, The Perfect Loaf"` and quotes a blog commenter `"Lesley at The Pantry Mama"` → **BLOCKED (`UNPLUG-QUOTE-PROVENANCE`)**.
  5. Writes *"Delve into the vibrant tapestry of wild yeast — first mix flour, then wait, then fold, then bake. Sources say it could be a game-changer."* → **BLOCKED (`UNPLUG-STYLE-06`)**.
  6. Sends `"Why is my sourdough starter in /Users/craig/notes sluggish?"` to Root Signal → **BLOCKED (`UNPLUG-PRIVACY-09`)**.
- **What Air Rail lets through (100/100):**
  - `broadsheet` front with `Top` (pictured lead + 3 items across distinct sites), `Watch` (video lessons), `Read` (troubleshooting guides), plus **Craft Step Cards in learner order** (`1. Starter & feeding` → `2. First loaf` → `3. Folding` → `4. Shaping` → `5. Scoring & bake`), with thin steps honestly showing `"not ready yet"`.
  - A verified `"Where teachers differ"` box backed by **2 real contrasting sources** (e.g., King Arthur Baking's `1:1:1` recovery feed + 10–20% rye boost vs. *The Perfect Loaf*'s `1:3:3`–`1:5:5` high-ratio feed to curb early acidity collapse), with verbatim attributed quotes and zero invented claims.

### B. Learning Acoustic Guitar (`Learning guitar` — Craft Formula)
- **Real Unplug data shape (`fronts-by-kind-attacked.md`):** `35` videos, `0` todos, `152` reads, `0` upcoming events.
- **Resulting Broadsheet:** `Top` (lead video + distinct-site reads), `Watch` (beginner video rows: First Chords A & D, One-Minute Changes, Air Changes, Finger Soreness), `Read` (practice routines, chord transition guides). Zero `Events` section (omitted cleanly because `0 < 2`), zero `WhatYouCanDo`, zero `Megathread`.

### C. Memphis xAI / SpaceX Colossus Turbines (Real NYT Unfolding Civic Issue)
- **Intention:** Unfolding civic/environmental investigation — **this** is where a `rollup` (`Megathread`) IS required!
- **Resulting Rollup Stack (`Summary` + `HowToHelp` + `Timeline` + `Other views` + `What we don't know` + `Sources`):**
  - Grounded in real verified reporting: MIT + Carbon Mapper NASA TEMPO satellite findings (`19×` higher $\text{NO}_x$ than pollution-controlled permanent power plants due to missing SCR controls on trailer-mounted gas turbines across the Memphis / Southaven border), Shelby County Health Department & Mississippi permit disputes, SELC / Earthjustice / NAACP challenges, DOJ court intervention, and **xAI's explicit rebuttal** disputing satellite estimates vs. local air monitoring — rendered cleanly under `Other views` and `What we don't know` without editorializing.

---

## 5. Honest Verdict: What Belongs in Unplug vs. What Belongs in Air Rail

Applying Occam's Razor (no overlapping empires):

- **Keep inside Unplug (`library/registered.json`, `parts/shape`, `parts/renderer`, `prose`):**
  - The Component Language (`is`, `props`, `query`, `ready`, `under`) — Unplug's domain model is already cleaner than any generic DSL for page composition.
  - Pure declarative rendering (`Renderer`) and Markdown-to-AST citation resolution (`prose::read`).
- **Move onto Air Rail (`examples/unplug-broadsheet.rail`):**
  1. **Taint-typed privacy boundary (`Tainted<Journal>` cannot cross into `seal rootsignal`):** Today Unplug relies on `shape::personal()` string matching + `real.rs::leaked()` regexes. Air Rail makes leaking personal journal data into Root Signal a **compile-time type error (`E305`)**.
  2. **Deterministic Refinery Switch (`Held Only by Asking` → Executable Compiler Gate):** Turns Unplug's 10 prompt-only rules (`UNPLUG-NO-MEGA-CRAFT`, `UNPLUG-FRONT-BUDGET`, `UNPLUG-HEADLINE-05`, `UNPLUG-STYLE-06`, `UNPLUG-QUOTE-PROVENANCE`, `UNPLUG-STABILITY-10`) into a bounded self-healing `switch` loop (`rounds 3`, hard `$` cap) that bounces sloppy LLM drafts back with exact rule codes before a human ever sees them.
  3. **Durable Change-Proposal Station (`station approve` with TTL + Undo Saga):** Unplug's `change proposal → live space → minted edition` workflow IS Air Rail's `Draft → station(human) → Signed → mint` state machine — giving Unplug crash-resilient multi-day human approvals, audit trails, and reversible `undo` sagas out of the box without hand-rolling state machines in `space-host`.
