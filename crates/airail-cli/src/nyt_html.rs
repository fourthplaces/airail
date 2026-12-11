//! Embedded NYT-Grade Unsupervised Broadsheet Refinery UI (`/nyt`).

pub const NYT_REFINERY_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Air Rail · NYT-Grade Unsupervised Broadsheet Refinery</title>
<style>
  :root {
    --bg: #0e1014;
    --panel: #151820;
    --panel-2: #1c202a;
    --border: #272d3a;
    --ink: #f3f5f8;
    --muted: #929cae;
    --accent: #3ed6b5;
    --warn: #f0ad4e;
    --danger: #eb5757;
    --paper: #fcfaf4;
    --paper-ink: #121212;
    --paper-muted: #5a554c;
    --paper-rule: #d9d2c5;
    --omono-orange: #dd5828;
    --font-ui: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
    --font-serif: "Iowan Old Style", "Georgia", "Times New Roman", serif;
    --font-mono: ui-monospace, "SF Mono", Menlo, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--ink);
    font-family: var(--font-ui); font-size: 13px; line-height: 1.45;
    min-height: 100vh; display: flex; flex-direction: column;
  }
  .topbar {
    height: 54px; padding: 0 20px; border-bottom: 1px solid var(--border);
    background: var(--panel); display: flex; align-items: center; justify-content: space-between;
    position: sticky; top: 0; z-index: 10;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 600; }
  .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 10px rgba(62,214,181,0.55); }
  .nav-link {
    padding: 5px 11px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--panel-2); color: var(--muted); text-decoration: none; font-size: 12px;
  }
  .nav-link:hover { color: var(--ink); border-color: #465066; }
  .nav-link.active { color: var(--accent); border-color: rgba(62,214,181,0.45); background: rgba(62,214,181,0.08); }
  .btn {
    padding: 6px 12px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--panel-2); color: var(--ink); cursor: pointer; font-weight: 500; font-size: 12px;
  }
  .btn:hover { border-color: #465066; }
  .btn.primary { background: var(--accent); color: #071310; border-color: var(--accent); font-weight: 600; }
  .btn.danger { background: rgba(235,87,87,0.14); color: #ff8e8e; border-color: rgba(235,87,87,0.45); }
  .pill {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 600;
    border: 1px solid var(--border); background: var(--panel-2); color: var(--muted);
  }
  .pill.pass { color: var(--accent); border-color: rgba(62,214,181,0.45); background: rgba(62,214,181,0.1); }
  .pill.fail { color: #ff8e8e; border-color: rgba(235,87,87,0.45); background: rgba(235,87,87,0.12); }
  .pill.warn { color: #ffd48a; border-color: rgba(240,173,78,0.45); background: rgba(240,173,78,0.12); }

  /* Layout */
  .main {
    display: grid; grid-template-columns: 350px minmax(0, 1fr); flex: 1; min-height: 0;
  }
  .left {
    background: var(--panel); border-right: 1px solid var(--border);
    padding: 16px; display: flex; flex-direction: column; gap: 14px; overflow-y: auto;
  }
  .right {
    background: #0a0c10; padding: 18px 22px 36px; overflow-y: auto;
    display: flex; flex-direction: column; gap: 14px; align-items: center;
  }
  .section-label {
    font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em;
    color: var(--muted); margin-bottom: 6px; display: flex; justify-content: space-between;
  }

  /* Round Stepper */
  .rounds { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 6px; }
  .round-btn {
    padding: 9px 8px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--panel-2); color: var(--ink); cursor: pointer; text-align: left;
  }
  .round-btn.active { border-color: var(--accent); box-shadow: 0 0 0 1px rgba(62,214,181,0.25); }
  .round-btn .r-top { font-size: 11px; color: var(--muted); display: flex; justify-content: space-between; }
  .round-btn .r-score { font-size: 16px; font-weight: 700; margin-top: 3px; }
  .round-btn .r-score.bad { color: #ff8080; }
  .round-btn .r-score.mid { color: #ffd089; }
  .round-btn .r-score.good { color: var(--accent); }

  /* Diagnostics List */
  .viol {
    padding: 9px 11px; border-radius: 8px; border: 1px solid rgba(235,87,87,0.35);
    background: rgba(235,87,87,0.08); margin-bottom: 7px;
  }
  .viol-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 3px; }
  .viol-code { font-family: var(--font-mono); font-size: 11px; font-weight: 700; color: #ff8e8e; }
  .viol-tier { font-size: 10px; color: var(--muted); }
  .viol-msg { font-size: 12px; color: #ffe0e0; margin-bottom: 4px; }
  .viol-fix { font-size: 11px; color: #9ad8c9; }

  .all-green {
    padding: 14px; border-radius: 9px; border: 1px solid rgba(62,214,181,0.45);
    background: rgba(62,214,181,0.09); color: #bff7ea;
  }

  /* Live Hallucination Sandbox */
  .probe-box {
    border: 1px solid var(--border); border-radius: 9px; background: var(--panel-2); padding: 12px;
  }
  .probe-box input, .probe-box textarea {
    width: 100%; background: #0d0f14; color: var(--ink); border: 1px solid var(--border);
    border-radius: 6px; padding: 7px 9px; font-family: inherit; font-size: 12px; margin-bottom: 8px;
  }
  .probe-box textarea { min-height: 62px; resize: vertical; }
  .probe-chips { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 8px; }
  .chip {
    padding: 3px 7px; border-radius: 5px; border: 1px solid var(--border);
    background: #12151d; color: #ffb3b3; font-size: 10.5px; cursor: pointer;
  }
  .chip:hover { border-color: var(--danger); }

  /* NYT-Grade Warm-Paper Broadsheet */
  .nyt-sheet {
    background: var(--paper);
    color: var(--paper-ink);
    width: 100%; max-width: 880px;
    border-radius: 6px;
    box-shadow: 0 24px 64px rgba(0,0,0,0.55);
    padding: 28px 30px 32px;
    border: 1px solid #d7d0c2;
    overflow: hidden;
  }
  .nyt-flag {
    display: flex; justify-content: space-between; align-items: baseline;
    font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.1em; color: var(--paper-muted);
    padding-bottom: 8px; border-bottom: 3px double var(--paper-ink);
  }
  .nyt-nameplate {
    font-family: var(--font-serif); font-size: 22px; font-weight: 700;
    letter-spacing: 0.04em; color: var(--paper-ink); text-transform: none;
  }
  .nyt-kicker {
    display: inline-block; margin-top: 14px; font-size: 11px; font-weight: 800;
    letter-spacing: 0.1em; color: #fff; background: #c92a2a; padding: 2px 7px; border-radius: 3px;
  }
  .nyt-h1 {
    font-family: var(--font-serif); font-size: 36px; line-height: 1.1; font-weight: 700;
    margin: 18px 0 10px; letter-spacing: -0.015em; color: #111;
  }
  .nyt-dateline {
    font-size: 12px; color: var(--paper-muted); padding-bottom: 16px;
    border-bottom: 1px solid var(--paper-rule); margin-bottom: 20px;
    display: flex; justify-content: space-between; align-items: center;
  }
  .nyt-cols {
    display: grid; grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr); gap: 22px;
  }
  .nyt-main { border-right: 1px solid var(--paper-rule); padding-right: 20px; min-width: 0; }
  .nyt-cols aside { min-width: 0; overflow-wrap: break-word; }
  .nyt-nut {
    font-family: var(--font-serif); font-size: 16.5px; line-height: 1.58; margin: 0 0 12px;
    color: #191816;
  }
  .nyt-nut-meta {
    font-size: 12px; color: var(--paper-muted); margin-bottom: 12px;
  }
  .nyt-sec-h {
    font-family: var(--font-ui); font-size: 11px; font-weight: 800;
    text-transform: uppercase; letter-spacing: 0.09em; color: var(--paper-ink);
    border-top: 2px solid var(--paper-ink); padding-top: 8px; margin: 22px 0 12px;
  }
  .nyt-btn-outline {
    display: inline-block; padding: 6px 13px; border: 1.5px solid #181715;
    border-radius: 5px; background: transparent; color: #181715; font-weight: 600; font-size: 12px;
  }
  .nyt-btn-orange {
    display: inline-block; padding: 6px 13px; border: none;
    border-radius: 5px; background: var(--omono-orange); color: #fff; font-weight: 600; font-size: 12px;
  }
  .nyt-tl-row {
    display: grid; grid-template-columns: 58px 1fr; gap: 10px;
    padding: 7px 0; border-bottom: 1px solid #eae4d8; font-size: 13.5px;
  }
  .nyt-tl-date { font-weight: 700; font-size: 12px; color: var(--paper-muted); padding-top: 1px; }
  .nyt-ask {
    padding: 12px 14px; border: 1px solid var(--paper-rule); border-left: 3px solid var(--omono-orange);
    border-radius: 5px; background: #fff; margin-bottom: 10px;
  }
  .nyt-ask.stale { border-left-color: var(--danger); background: #fff4f4; }
  .nyt-ask-title { font-family: var(--font-serif); font-size: 15.5px; font-weight: 700; margin-bottom: 3px; }
  .nyt-ask-org { font-size: 12px; color: var(--paper-muted); margin-bottom: 8px; }
  .nyt-cite {
    font-family: var(--font-mono); font-size: 10.5px; background: #ede6d8; color: #2b2722;
    padding: 1px 4px; border-radius: 3px; vertical-align: 1px; cursor: pointer;
  }
  .nyt-cite:hover { background: var(--paper-ink); color: #fff; }
  .nyt-fake-media {
    border: 2px dashed var(--danger); background: #fff0f0; color: #a61e1e;
    padding: 14px; text-align: center; font-size: 12px; font-weight: 600; margin: 12px 0; border-radius: 4px;
  }
  .nyt-side-box { margin-bottom: 18px; }
  .nyt-side-h {
    font-size: 10.5px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.08em;
    border-top: 2px solid var(--paper-rule); padding-top: 8px; margin-bottom: 8px; color: var(--paper-muted);
  }
  .nyt-source {
    font-size: 11.5px; padding: 6px 8px; border-radius: 4px; margin-bottom: 6px;
    border: 1px solid transparent; color: var(--paper-muted);
  }
  .nyt-source.hi { background: #fff3d6; border-color: #d9a441; color: var(--paper-ink); }
  .nyt-footer {
    margin-top: 22px; padding-top: 10px; border-top: 1px solid var(--paper-rule);
    font-size: 11.5px; color: var(--paper-muted); display: flex; justify-content: space-between;
  }
</style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span class="dot"></span>
      <span>Air Rail · NYT Broadsheet Refinery</span>
      <span class="pill pass" id="status-pill">Loading real Rust checks…</span>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <a class="nav-link" href="/">← Tim's Curtain Sidecar</a>
      <a class="nav-link active" href="/nyt">NYT Unsupervised Refinery</a>
      <a class="nav-link" href="/unplug">Unplug Decision Tree</a>
      <button class="btn primary" id="btn-play">▶ Watch Garbage → NYT (Auto-Refine)</button>
    </div>
  </header>

  <div class="main">
    <!-- LEFT: Real Rust Deterministic Refinery Diagnostics + Live Hallucination Sandbox -->
    <aside class="left">
      <div>
        <div class="section-label">
          <span>Unsupervised Self-Healing Loop</span>
          <span id="cost-label">$0.15 / $0.75 cap</span>
        </div>
        <div class="rounds" id="round-stepper"></div>
      </div>

      <div>
        <div class="section-label">
          <span>Real Rust Compiler Gate Output</span>
          <span id="check-ratio">0 / 12 checks</span>
        </div>
        <div id="diagnostics-list"></div>
      </div>

      <div class="probe-box">
        <div class="section-label">
          <span>Try to Sneak a Hallucination Past Air Rail</span>
          <span style="color:var(--accent);">Live Rust Gate</span>
        </div>
        <div class="probe-chips">
          <button class="chip" data-preset="num">Inject fake "999 cots"</button>
          <button class="chip" data-preset="slop">Inject "SHOCKING!"</button>
          <button class="chip" data-preset="uncited">Drop [1] citation</button>
          <button class="chip" data-preset="clean">Restore clean NYT</button>
        </div>
        <input id="probe-headline" placeholder="Test headline…" />
        <textarea id="probe-lead" placeholder="Test lead sentence…"></textarea>
        <button class="btn primary" style="width:100%;" id="btn-run-probe">Run Real Rust Refinery Check</button>
      </div>
    </aside>

    <!-- RIGHT: Rendered Broadsheet -->
    <main class="right">
      <div style="width:100%;max-width:880px;display:flex;justify-content:space-between;align-items:center;">
        <div id="mode-banner" style="font-size:12.5px;color:var(--muted);"></div>
        <span class="pill" id="digest-pill">at1:…</span>
      </div>
      <article class="nyt-sheet" id="nyt-sheet"></article>
    </main>
  </div>

<script>
let data = null;
let activeIdx = 0; // 0 = Round 1 Garbage, 1 = Round 2 Healing, 2 = Round 3 NYT Clean
let customRound = null;
let hiSource = null;

function linkCites(text) {
  return text.replace(/\[(\d+)\]/g, '<span class="nyt-cite" data-c="$1">[$1]</span>');
}

function currentRound() {
  return customRound || (data ? data.rounds[activeIdx] : null);
}

function renderStepper() {
  const el = document.getElementById("round-stepper");
  const labels = ["1-Shot AI", "Auto-Heal", "NYT Clean"];
  el.innerHTML = data.rounds.map((r, i) => {
    const cls = r.score < 50 ? "bad" : r.score < 100 ? "mid" : "good";
    const isAct = !customRound && activeIdx === i;
    return `<button class="round-btn ${isAct ? "active" : ""}" data-i="${i}">
      <div class="r-top"><span>Round ${r.round}</span><span>$${(r.costCents/100).toFixed(2)}</span></div>
      <div class="r-score ${cls}">${r.score}%</div>
      <div style="font-size:11px;color:var(--muted);">${labels[i]}</div>
    </button>`;
  }).join("");
  el.querySelectorAll(".round-btn").forEach(b => {
    b.onclick = () => {
      customRound = null;
      activeIdx = Number(b.dataset.i);
      syncProbeInputs();
      render();
    };
  });
}

function renderDiagnostics() {
  const r = currentRound();
  document.getElementById("cost-label").textContent = `$${(r.costCents/100).toFixed(2)} / $0.75 cap`;
  document.getElementById("check-ratio").textContent = `${r.checksPassed} / ${r.checksTotal} checks`;
  document.getElementById("digest-pill").textContent = r.digest;

  const pill = document.getElementById("status-pill");
  if (r.passed) {
    pill.className = "pill pass";
    pill.textContent = `100% GREEN · UNSUPERVISED PUBLISH APPROVED`;
  } else {
    pill.className = "pill fail";
    pill.textContent = `BLOCKED · ${r.violations.length} VIOLATIONS CAUGHT BY RUST`;
  }

  const list = document.getElementById("diagnostics-list");
  if (r.passed) {
    list.innerHTML = `<div class="all-green">
      <div style="font-weight:700;margin-bottom:4px;">✓ All 12/12 Deterministic + Style + Layout Gates Passed</div>
      <div style="font-size:12px;">Zero hallucinated numbers, every sentence grounded to verified Root Signal sources (${r.independentVoices} independent voices), zero editorializing slop, live future asks only, strict Omono/Paperclip layout. <strong>Safe to publish unsupervised.</strong></div>
    </div>`;
  } else {
    list.innerHTML = r.violations.map(v => `
      <div class="viol">
        <div class="viol-head">
          <span class="viol-code">${v.ruleId}</span>
          <span class="viol-tier">${v.tier}</span>
        </div>
        <div class="viol-msg">${v.message}</div>
        <div class="viol-fix">→ Air Rail feedback to generator: ${v.fixHint}</div>
      </div>
    `).join("");
  }
}

function renderBroadsheet() {
  const r = currentRound();
  const d = r.draft;
  const banner = document.getElementById("mode-banner");
  if (customRound) {
    banner.innerHTML = customRound.passed
      ? `<strong style="color:var(--accent);">LIVE PROBE PASSED:</strong> Your edited copy satisfied all 12 deterministic NYT + epistemic gates.`
      : `<strong style="color:#ff8e8e;">LIVE PROBE BLOCKED:</strong> Real Rust compiler rejected your edit before publish (${customRound.violations.length} violations).`;
  } else if (r.round === 1) {
    banner.innerHTML = `<strong style="color:#ff8e8e;">ROUND 1 (TYPICAL 1-SHOT AI):</strong> Hallucinated cot count ("140" vs "60"), AI slop, undated Wikipedia date, expired ask, orange button misuse — <strong>blocked automatically.</strong>`;
  } else if (r.round === 2) {
    banner.innerHTML = `<strong style="color:#ffd089;">ROUND 2 (UNSUPERVISED SELF-HEAL):</strong> Major hallucinations fixed; Air Rail still catches bloated nut graf, "crucial" editorializing, and missing gap disclosure.`;
  } else {
    banner.innerHTML = `<strong style="color:var(--accent);">ROUND 3 (CONVERGED NYT-GRADE BROADSHEET):</strong> 12/12 gates green · $0.45 total · published unsupervised with zero human intervention.`;
  }

  const sheet = document.getElementById("nyt-sheet");
  const listBtnClass = d.orangeOnListButton ? "nyt-btn-orange" : "nyt-btn-outline";
  const kickerHtml = d.hasKicker ? `<div class="nyt-kicker">BREAKING WINTER CRISIS</div>` : "";
  const mediaHtml = d.hasMediaTag ? `<div class="nyt-fake-media">[BANNED RAW &lt;img&gt; STOCK PHOTO — VIOLATES PC-NO-MEDIA COPYRIGHT RULE]</div>` : "";
  const bannedHtml = d.hasBannedSection ? `<div class="nyt-sec-h" style="color:#a61e1e;border-color:#a61e1e;">What's Happening (BANNED REDUNDANT SECTION)</div><p style="font-size:13px;color:#7a2e2e;">Duplicates the short answer card.</p>` : "";

  const asksHtml = d.asks.map(a => `
    <div class="nyt-ask ${a.isFuture ? "" : "stale"}">
      <div class="nyt-ask-title">${a.title} ${a.isFuture ? "" : "<span style='color:#c92a2a;font-size:11px;'>[EXPIRED]</span>"}</div>
      <div class="nyt-ask-org">${a.org} · ${a.quote}</div>
      <button class="nyt-btn-orange">Help now →</button>
    </div>
  `).join("");

  const tlHtml = d.timeline.map(t => `
    <div class="nyt-tl-row">
      <div class="nyt-tl-date">${t.date}</div>
      <div>${t.sentence} <span class="nyt-cite" data-c="${t.sourceId}">[${t.sourceId}]</span></div>
    </div>
  `).join("");

  const gapsHtml = d.gaps.length
    ? d.gaps.map(g => `<p style="font-size:12.5px;margin:0 0 8px;line-height:1.45;">${linkCites(g)}</p>`).join("")
    : `<p style="font-size:12px;color:#c92a2a;margin:0;"><em>Missing gap disclosure (RS-GAPS-08 violation)</em></p>`;

  const sourcesHtml = data.sources.map(s => `
    <div class="nyt-source ${hiSource === s.id ? "hi" : ""}">
      <strong>[${s.id}] ${s.handle}</strong> · ${s.date ? s.date : "<em>undated ref</em>"}<br/>
      ${s.text}
    </div>
  `).join("");

  sheet.innerHTML = `
    <div class="nyt-flag">
      <span>MINNEAPOLIS, MINNESOTA · DEC 10, 2026</span>
      <span class="nyt-nameplate">Omono Broadsheet</span>
      <span>${r.independentVoices} INDEPENDENT VOICES · ${r.passed ? "VERIFIED" : "DRAFT BLOCKED"}</span>
    </div>
    ${kickerHtml}
    <h1 class="nyt-h1">${d.headline}</h1>
    <div class="nyt-dateline">
      <span>Compiled from ${data.sources.length} verified Root Signal posts · Time window computed: Dec 8 – Dec 10</span>
      <span>Air Rail Receipt: <code>${r.digest}</code></span>
    </div>
    ${mediaHtml}
    <div class="nyt-cols">
      <div class="nyt-main">
        ${d.shortAnswer.map(s => `<p class="nyt-nut">${linkCites(s)}</p>`).join("")}
        <div class="nyt-nut-meta">From 31 groups and outlets (24 independent). Updated 20 min ago.</div>
        <button class="${listBtnClass}">Show the list (31)</button>
        ${bannedHtml}

        <div class="nyt-sec-h">Timeline</div>
        ${tlHtml}

        <div class="nyt-sec-h">How You Can Help</div>
        ${asksHtml}
      </div>

      <aside>
        <div class="nyt-side-box">
          <div class="nyt-side-h">What We Don't Know Yet</div>
          ${gapsHtml}
        </div>
        <div class="nyt-side-box">
          <div class="nyt-side-h">Grounded Sources (Click [n])</div>
          ${sourcesHtml}
        </div>
      </aside>
    </div>
    <div class="nyt-footer">
      <span>Every sentence and figure above is mechanically verified against its cited source.</span>
      <span>Omono describes; it does not interpret.</span>
    </div>
  `;

  sheet.querySelectorAll(".nyt-cite").forEach(c => {
    c.onclick = () => { hiSource = Number(c.dataset.c); renderBroadsheet(); };
  });
}

function syncProbeInputs() {
  const r = currentRound();
  if (!r) return;
  document.getElementById("probe-headline").value = r.draft.headline;
  document.getElementById("probe-lead").value = r.draft.shortAnswer[0] || "";
}

function render() {
  renderStepper();
  renderDiagnostics();
  renderBroadsheet();
}

document.getElementById("btn-play").onclick = () => {
  customRound = null;
  activeIdx = 0;
  syncProbeInputs();
  render();
  setTimeout(() => { activeIdx = 1; syncProbeInputs(); render(); }, 1100);
  setTimeout(() => { activeIdx = 2; syncProbeInputs(); render(); }, 2200);
};

document.querySelectorAll(".chip").forEach(ch => {
  ch.onclick = () => {
    const clean = data.rounds[2].draft;
    if (ch.dataset.preset === "num") {
      document.getElementById("probe-headline").value = clean.headline;
      document.getElementById("probe-lead").value = "Hennepin County shelters reached 96% capacity overnight, prompting 999 additional cots on 5th Ave through Sunday 8 AM [1].";
    } else if (ch.dataset.preset === "slop") {
      document.getElementById("probe-headline").value = "SHOCKING Winter Crisis Grips Minneapolis!";
      document.getElementById("probe-lead").value = clean.shortAnswer[0];
    } else if (ch.dataset.preset === "uncited") {
      document.getElementById("probe-headline").value = clean.headline;
      document.getElementById("probe-lead").value = "Hennepin County shelters reached capacity overnight across Minneapolis.";
    } else {
      document.getElementById("probe-headline").value = clean.headline;
      document.getElementById("probe-lead").value = clean.shortAnswer[0];
    }
    runProbe();
  };
});

async function runProbe() {
  const headline = document.getElementById("probe-headline").value;
  const lead = document.getElementById("probe-lead").value;
  const res = await fetch("/api/nyt/probe", {
    method: "POST",
    body: headline + "\n---SPLIT---\n" + lead
  });
  customRound = await res.json();
  render();
}
document.getElementById("btn-run-probe").onclick = runProbe;

async function init() {
  const res = await fetch("/api/nyt/refinery");
  data = await res.json();
  activeIdx = 0;
  syncProbeInputs();
  render();
}
init();
</script>
</body>
</html>
"##;
