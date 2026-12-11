//! Embedded Unplug Broadsheet Decision-Tree & Craft Formula Refinery UI (`/unplug`).
//! Follows Unplug's own `library/RULES.md` visual rules:
//!   - Serif page title ONLY; sans-serif story titles and prose (`<= 72ch`)
//!   - Date after title with dim middot (`Title · 12 Nov`)
//!   - Thin hairlines, zero rounded list pills, honest "Not ready yet" thin-step cards

pub const UNPLUG_REFINERY_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Air Rail × Unplug · Broadsheet Decision-Tree Refinery</title>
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
    --paper: #fcfaf5;
    --paper-ink: #161513;
    --paper-muted: #666057;
    --paper-rule: #ded7ca;
    --unplug-green: #22734d;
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
    position: sticky; top: 0; z-index: 10; gap: 12px;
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
  .btn.topic.active { background: rgba(62,214,181,0.14); color: var(--accent); border-color: rgba(62,214,181,0.55); }
  .pill {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 600;
    border: 1px solid var(--border); background: var(--panel-2); color: var(--muted);
  }
  .pill.pass { color: var(--accent); border-color: rgba(62,214,181,0.45); background: rgba(62,214,181,0.1); }
  .pill.fail { color: #ff8e8e; border-color: rgba(235,87,87,0.45); background: rgba(235,87,87,0.12); }

  .main { display: grid; grid-template-columns: 370px minmax(0, 1fr); flex: 1; min-height: 0; }
  .left {
    background: var(--panel); border-right: 1px solid var(--border);
    padding: 16px; display: flex; flex-direction: column; gap: 14px; overflow-y: auto;
  }
  .right {
    background: #0a0c10; padding: 18px 22px 40px; overflow-y: auto;
    display: flex; flex-direction: column; gap: 14px; align-items: center;
  }
  .section-label {
    font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em;
    color: var(--muted); margin-bottom: 6px; display: flex; justify-content: space-between;
  }
  .topic-tabs { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 6px; }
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

  .viol {
    padding: 9px 11px; border-radius: 8px; border: 1px solid rgba(235,87,87,0.35);
    background: rgba(235,87,87,0.08); margin-bottom: 7px;
  }
  .viol-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 3px; gap: 6px; }
  .viol-code { font-family: var(--font-mono); font-size: 10.5px; font-weight: 700; color: #ff8e8e; }
  .viol-ref { font-size: 9.5px; color: var(--muted); text-align: right; }
  .viol-msg { font-size: 12px; color: #ffe0e0; margin-bottom: 4px; }
  .viol-fix { font-size: 11px; color: #9ad8c9; }
  .all-green {
    padding: 13px; border-radius: 9px; border: 1px solid rgba(62,214,181,0.45);
    background: rgba(62,214,181,0.09); color: #bff7ea; font-size: 12px;
  }

  .probe-box {
    border: 1px solid var(--border); border-radius: 9px; background: var(--panel-2); padding: 12px;
  }
  .probe-chips { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 10px; }
  .chip {
    padding: 4px 8px; border-radius: 5px; border: 1px solid var(--border);
    background: #12151d; color: #ffb3b3; font-size: 10.5px; cursor: pointer;
  }
  .chip:hover { border-color: var(--danger); }
  .probe-box input, .probe-box textarea {
    width: 100%; background: #0d0f14; color: var(--ink); border: 1px solid var(--border);
    border-radius: 6px; padding: 6px 8px; font-family: inherit; font-size: 12px; margin-bottom: 7px;
  }
  .probe-box textarea { min-height: 52px; resize: vertical; }

  .budget-banner {
    width: 100%; max-width: 900px; padding: 8px 14px; border-radius: 7px;
    border: 1px solid var(--border); background: var(--panel); color: var(--muted);
    font-size: 11.5px; display: flex; justify-content: space-between; align-items: center; gap: 12px;
  }

  /* Unplug Warm-Paper Sheet (obeying library/RULES.md) */
  .sheet {
    background: var(--paper); color: var(--paper-ink);
    width: 100%; max-width: 900px; border-radius: 6px;
    box-shadow: 0 24px 64px rgba(0,0,0,0.55);
    padding: 30px 34px 36px; border: 1px solid #d7d0c2; overflow: hidden;
  }
  .u-masthead {
    text-align: center; padding-bottom: 14px; border-bottom: 3px double var(--paper-ink); margin-bottom: 12px;
  }
  .u-title {
    font-family: var(--font-serif); font-size: 34px; font-weight: 700; margin: 0 0 6px; letter-spacing: -0.015em;
  }
  .u-meta { font-size: 11.5px; color: var(--paper-muted); }
  .u-nav {
    display: flex; justify-content: center; flex-wrap: wrap; gap: 18px;
    padding: 8px 0 18px; border-bottom: 1px solid var(--paper-rule); margin-bottom: 22px;
    font-size: 13px; font-weight: 500; color: var(--paper-ink);
  }
  .u-nav .bad-kind { color: #b91c1c; text-decoration: line-through; }
  .u-kind-tag { font-family: var(--font-mono); font-size: 10px; color: var(--paper-muted); margin-left: 4px; }

  .u-summary {
    max-width: 72ch; font-size: 14.5px; line-height: 1.62; color: #201e1b; margin-bottom: 22px;
  }
  .u-summary p { margin: 0 0 10px; }
  .u-cite {
    font-family: var(--font-mono); font-size: 10.5px; background: #ede7db; color: #2b2722;
    padding: 1px 4px; border-radius: 3px;
  }

  .u-sec { margin-top: 24px; }
  .u-sec-h {
    font-size: 17px; font-weight: 700; color: var(--paper-ink); margin: 0 0 12px;
    display: flex; align-items: baseline; gap: 10px;
  }
  .u-sec-more { font-size: 12px; font-weight: 500; color: var(--paper-muted); }
  .u-sec-bad { color: #b91c1c; font-size: 11px; font-family: var(--font-mono); }

  .u-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 18px; }
  .u-card { border-top: 1px solid var(--paper-rule); padding-top: 10px; min-width: 0; }
  .u-card-kicker { font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--unplug-green); margin-bottom: 3px; }
  .u-card-title { font-size: 14.5px; font-weight: 600; color: var(--paper-ink); margin: 0 0 4px; line-height: 1.3; }
  .u-card-date { font-size: 12px; font-weight: 400; color: var(--paper-muted); }
  .u-card-body { font-size: 13px; color: #36322c; line-height: 1.5; max-width: 72ch; margin: 0 0 5px; }
  .u-card-site { font-size: 11.5px; color: var(--paper-muted); }

  /* Craft Path Steps (Learner Order) */
  .u-steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }
  .u-step {
    border: 1px solid var(--paper-rule); border-radius: 5px; padding: 10px 12px; background: #fff;
  }
  .u-step.thin { background: #f6f2e9; border-style: dashed; color: var(--paper-muted); }
  .u-step-num { font-family: var(--font-mono); font-size: 11px; color: var(--unplug-green); font-weight: 700; }
  .u-step-name { font-size: 13.5px; font-weight: 700; margin: 2px 0 4px; color: var(--paper-ink); }
  .u-step-desc { font-size: 11.5px; line-height: 1.45; }

  /* Contrasting Voices / Where teachers differ */
  .u-quotes { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  .u-quote { border-left: 3px solid var(--paper-rule); padding: 6px 12px; background: #f8f5ee; }
  .u-quote-text { font-size: 13px; line-height: 1.5; margin-bottom: 4px; }
  .u-quote-by { font-size: 11.5px; color: var(--paper-muted); font-style: italic; }

  .u-gaps { border-top: 1px solid var(--paper-rule); margin-top: 22px; padding-top: 14px; }
  .u-gaps ul { margin: 6px 0 0 18px; padding: 0; font-size: 13px; color: #36322c; }
  .u-queries {
    margin-top: 22px; padding: 10px 12px; background: #f4efe4; border: 1px solid var(--paper-rule);
    border-radius: 4px; font-family: var(--font-mono); font-size: 11px; color: #3b362e;
  }
  .u-footer {
    margin-top: 20px; padding-top: 10px; border-top: 1px solid var(--paper-rule);
    font-size: 11.5px; color: var(--paper-muted); display: flex; justify-content: space-between;
  }
</style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span class="dot"></span>
      <span>Air Rail × Unplug · Decision-Tree Refinery</span>
      <span class="pill pass" id="status-pill">Loading real Rust checks…</span>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <a class="nav-link" href="/">Tim's Curtain</a>
      <a class="nav-link" href="/nyt">NYT Refinery</a>
      <a class="nav-link active" href="/unplug">Unplug Decision Tree</a>
      <button class="btn primary" id="btn-play">▶ Auto-Refine (R1 → R3)</button>
    </div>
  </header>

  <div class="main">
    <aside class="left">
      <div>
        <div class="section-label"><span>Real Unplug &amp; NYT Benchmarks</span></div>
        <div class="topic-tabs">
          <button class="btn topic active" data-topic="sourdough">Sourdough</button>
          <button class="btn topic" data-topic="guitar">Guitar</button>
          <button class="btn topic" data-topic="memphis">Memphis NYT</button>
        </div>
      </div>

      <div>
        <div class="section-label">
          <span>Unsupervised Refinery Loop</span>
          <span id="intention-badge">learning_craft</span>
        </div>
        <div class="rounds" id="round-stepper"></div>
      </div>

      <div>
        <div class="section-label">
          <span>10 Unplug Compiler Gates (0 LLM tokens)</span>
          <span id="check-ratio">0 / 10</span>
        </div>
        <div id="diagnostics"></div>
      </div>

      <div class="probe-box">
        <div class="section-label"><span>Live Adversarial Breaker (Real Rust)</span></div>
        <div class="probe-chips">
          <button class="chip" data-atk="force_megathread">Force Megathread</button>
          <button class="chip" data-atk="privacy_leak">Leak /Users + "my"</button>
          <button class="chip" data-atk="paraphrase_teacher">Paraphrase Teacher</button>
          <button class="chip" data-atk="slop_emdash">Slop + Em Dash</button>
          <button class="chip" data-atk="front_todo_empty">Front Todo + Empty</button>
          <button class="chip" data-atk="dup_story">Duplicate Top Story</button>
        </div>
        <input id="probe-headline" placeholder="Custom headline (test <= 45 chars / trailing period)..." />
        <textarea id="probe-prose" placeholder="Custom prose paragraph (test citations [f1], em dash, banned slop)..."></textarea>
        <input id="probe-query" placeholder="Custom outbound Root Signal query (test personal pronouns / paths)..." />
        <button class="btn" id="btn-probe" style="width:100%;">Run Custom Probe Through Rust Gate</button>
      </div>
    </aside>

    <main class="right">
      <div class="budget-banner">
        <span id="rs-budget-note">Loading…</span>
        <span id="digest-pill" style="font-family:var(--font-mono);color:var(--accent);">at1:…</span>
      </div>

      <article class="sheet" id="sheet-root"></article>
    </main>
  </div>

<script>
let currentTopic = 'sourdough';
let payload = null;
let currentRoundIdx = 0;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function formatCites(text) {
  return esc(text).replace(/\[f(\d+)\]/g, '<span class="u-cite">[f$1]</span>');
}

async function loadTopic(topic, keepRound) {
  currentTopic = topic;
  document.querySelectorAll('.btn.topic').forEach(b => b.classList.toggle('active', b.dataset.topic === topic));
  const res = await fetch('/api/unplug/refinery?topic=' + encodeURIComponent(topic));
  payload = await res.json();
  document.getElementById('rs-budget-note').textContent = payload.rsBudgetNote;
  currentRoundIdx = keepRound ? currentRoundIdx : 0;
  renderStepper();
  renderRound(payload.rounds[currentRoundIdx]);
}

function renderStepper() {
  const host = document.getElementById('round-stepper');
  host.innerHTML = payload.rounds.map((r, i) => {
    const cls = r.score === 100 ? 'good' : (r.score >= 60 ? 'mid' : 'bad');
    const lbl = i === 0 ? '1-Shot AI' : (i === 1 ? 'Healing' : 'Verified');
    return `<button class="round-btn ${i === currentRoundIdx ? 'active' : ''}" data-idx="${i}">
      <div class="r-top"><span>R${r.round}</span><span>${lbl}</span></div>
      <div class="r-score ${cls}">${r.score}/100</div>
    </button>`;
  }).join('');
  host.querySelectorAll('.round-btn').forEach(btn => {
    btn.onclick = () => {
      currentRoundIdx = Number(btn.dataset.idx);
      renderStepper();
      renderRound(payload.rounds[currentRoundIdx]);
    };
  });
}

function renderRound(r) {
  const pill = document.getElementById('status-pill');
  pill.className = 'pill ' + (r.passed ? 'pass' : 'fail');
  pill.textContent = r.passed
    ? `PASSED 10/10 · Unplug Contract Verified`
    : `BLOCKED · ${r.violations.length} rule violation(s)`;
  document.getElementById('check-ratio').textContent = `${r.checksPassed} / ${r.checksTotal} checks`;
  document.getElementById('intention-badge').textContent = r.intention;
  document.getElementById('digest-pill').textContent = r.digest;

  const diag = document.getElementById('diagnostics');
  if (r.passed) {
    diag.innerHTML = `<div class="all-green">
      <strong>All 10 deterministic Unplug gates green (0 LLM tokens).</strong><br/>
      Intention-matched layout, privacy-clean egress queries, verified verbatim quotes, zero AI slop, zero empty padding.
    </div>`;
  } else {
    diag.innerHTML = r.violations.map(v => `<div class="viol">
      <div class="viol-head">
        <span class="viol-code">${esc(v.ruleId)}</span>
        <span class="viol-ref">${esc(v.sourceRef)}</span>
      </div>
      <div class="viol-msg">${esc(v.message)}</div>
      <div class="viol-fix">→ ${esc(v.fixHint)}</div>
    </div>`).join('');
  }

  const navHtml = r.pages.filter(p => p.under === '/').map(p => {
    const bad = (r.intention === 'learning_craft' && p.kind === 'rollup') || (p.under === '/' && (p.kind === 'rollup' || p.kind === 'writeup'));
    return `<span class="${bad ? 'bad-kind' : ''}">${esc(p.name)}<span class="u-kind-tag">${esc(p.kind)}</span></span>`;
  }).join('');

  const proseHtml = r.prose.map(p => `<p>${formatCites(p)}</p>`).join('');

  const stepsHtml = r.craftSteps.length ? `<section class="u-sec">
    <h2 class="u-sec-h">Craft path <span class="u-sec-more">learner order · thin steps honest</span></h2>
    <div class="u-steps">
      ${r.craftSteps.map(st => `<div class="u-step ${st.status !== 'ready' ? 'thin' : ''}">
        <div class="u-step-num">Step ${st.number} · ${st.status === 'ready' ? st.sourceCount + ' sources' : 'not ready yet'}</div>
        <div class="u-step-name">${esc(st.name)}</div>
        <div class="u-step-desc">${esc(st.summary)}</div>
      </div>`).join('')}
    </div>
  </section>` : '';

  const secsHtml = r.sections.map(sec => {
    const isEmpty = sec.items.length === 0;
    return `<section class="u-sec">
      <h2 class="u-sec-h">
        ${esc(sec.name)}
        <span class="u-sec-more">${sec.items.length} shown · bar >= ${sec.readyBar}</span>
        ${sec.kind === 'BareList' || sec.kind === 'WhatYouCanDo' && r.intention === 'learning_craft' ? `<span class="u-sec-bad">[ILLEGAL SLOT: ${esc(sec.kind)}]</span>` : ''}
      </h2>
      ${isEmpty ? `<div style="padding:10px;border:1px dashed #b91c1c;color:#b91c1c;font-size:12px;">Empty section rendered (violates Rule 19: nothing empty may show!)</div>` :
        `<div class="u-grid">
          ${sec.items.map(it => `<div class="u-card">
            ${sec.kind === 'Top' ? `<div class="u-card-kicker">${esc(it.kind)}</div>` : ''}
            <h3 class="u-card-title">${esc(it.title)} <span class="u-card-date">· ${esc(it.date)}</span></h3>
            <p class="u-card-body">${esc(it.sentence)}</p>
            <div class="u-card-site">${esc(it.site)} · [f${it.sourceId}]</div>
          </div>`).join('')}
        </div>`}
    </section>`;
  }).join('');

  const quotesHtml = r.quotes.length ? `<section class="u-sec">
    <h2 class="u-sec-h">${r.intention === 'unfolding_news' ? 'Other views' : 'Where teachers differ'} <span class="u-sec-more">verbatim excerpts only</span></h2>
    <div class="u-quotes">
      ${r.quotes.map(q => `<div class="u-quote">
        <div class="u-quote-text">"${esc(q.text)}"</div>
        <div class="u-quote-by">${esc(q.speaker)}, ${esc(q.outlet)} · [f${q.sourceId}]</div>
      </div>`).join('')}
    </div>
  </section>` : '';

  const gapsHtml = r.openQuestions.length ? `<section class="u-gaps">
    <h2 class="u-sec-h" style="margin-bottom:6px;">What we don't know</h2>
    <ul>${r.openQuestions.map(g => `<li>${esc(g)}</li>`).join('')}</ul>
  </section>` : '';

  const queriesHtml = `<div class="u-queries">
    <strong>Outbound Root Signal Queries (checked by UNPLUG-PRIVACY-EGRESS):</strong><br/>
    ${r.outboundQueries.map(q => `• ${esc(q)}`).join('<br/>')}
  </div>`;

  document.getElementById('sheet-root').innerHTML = `
    <div class="u-masthead">
      <h1 class="u-title">${esc(r.spaceName)}</h1>
      <div class="u-meta">Unplug Component Language · ${esc(r.intention === 'learning_craft' ? 'Craft Formula Broadsheet' : 'Unfolding News Rollup')} · Deterministic Render</div>
    </div>
    <nav class="u-nav">${navHtml}</nav>
    <div class="u-summary">${proseHtml}</div>
    ${stepsHtml}
    ${secsHtml}
    ${quotesHtml}
    ${gapsHtml}
    ${queriesHtml}
    <footer class="u-footer">
      <span>Air Rail Proof Digest: ${esc(r.digest)}</span>
      <span>${r.checksPassed}/${r.checksTotal} Unplug rules verified in &lt;1ms</span>
    </footer>
  `;
}

document.querySelectorAll('.btn.topic').forEach(btn => {
  btn.onclick = () => loadTopic(btn.dataset.topic, false);
});

document.getElementById('btn-play').onclick = () => {
  let step = 0;
  const tick = () => {
    currentRoundIdx = step;
    renderStepper();
    renderRound(payload.rounds[step]);
    step++;
    if (step < payload.rounds.length) setTimeout(tick, 1200);
  };
  tick();
};

async function runProbe(mode) {
  const h = document.getElementById('probe-headline').value;
  const p = document.getElementById('probe-prose').value;
  const q = document.getElementById('probe-query').value;
  const body = [currentTopic, mode, h, p, q].join('\n---SPLIT---\n');
  const res = await fetch('/api/unplug/probe', { method: 'POST', body });
  const r = await res.json();
  renderRound(r);
}

document.querySelectorAll('.chip').forEach(ch => {
  ch.onclick = () => runProbe(ch.dataset.atk);
});
document.getElementById('btn-probe').onclick = () => runProbe('custom');

loadTopic('sourdough', false);
</script>
</body>
</html>
"##;
