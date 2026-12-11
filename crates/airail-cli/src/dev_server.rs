//! Zero-dependency local HTTP server for `rail dev` — serves the interactive
//! Air Rail Sidecar (Tim's Design Curtain + QA Pool + Live Train-Track + Chaos Simulator).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use crate::broadsheet_refinery;
use crate::nyt_html::NYT_REFINERY_HTML;
use crate::unplug_html::UNPLUG_REFINERY_HTML;
use crate::unplug_refinery;
use airail_core::checker::VerifiedProgram;
use airail_core::contract::TrustContract;
use airail_core::sha256::sha256_hex;
use airail_sim::{run_simulation, SimConfig};

struct ServerState {
    file_name: String,
    source: String,
    verified: VerifiedProgram,
    contract: TrustContract,
}

fn json_escape(s: &str) -> String {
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

fn send_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<ServerState>>) {
    let mut buf = [0u8; 16384];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");

    // Extract body after \r\n\r\n
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_response(&mut stream, "200 OK", "text/html; charset=utf-8", SIDECAR_HTML);
        }
        ("GET", "/nyt") => {
            send_response(&mut stream, "200 OK", "text/html; charset=utf-8", NYT_REFINERY_HTML);
        }
        ("GET", "/unplug") => {
            send_response(&mut stream, "200 OK", "text/html; charset=utf-8", UNPLUG_REFINERY_HTML);
        }
        ("GET", p) if p.starts_with("/api/unplug/refinery") => {
            let topic = p
                .split("topic=")
                .nth(1)
                .map(|s| s.split('&').next().unwrap_or("sourdough"))
                .unwrap_or("sourdough");
            let payload = unplug_refinery::full_unplug_payload(topic);
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        ("POST", "/api/unplug/probe") => {
            let payload = unplug_refinery::evaluate_unplug_probe(body);
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        ("GET", "/api/nyt/refinery") => {
            let payload = broadsheet_refinery::full_refinery_payload();
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        ("POST", "/api/nyt/probe") => {
            let mut parts = body.split("\n---SPLIT---\n");
            let headline = parts.next().unwrap_or("");
            let lead = parts.next().unwrap_or("");
            let payload = broadsheet_refinery::evaluate_live_probe(headline, lead);
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        ("GET", "/api/bootstrap") => {
            let st = state.lock().unwrap();
            let card = st.contract.render_six_line_card();
            let lock = st.contract.to_lockfile();
            let payload = format!(
                "{{\"file\":\"{}\",\"digest\":\"sha256:{}\",\"budgetCents\":{},\"ttlHours\":{},\"maxRounds\":{},\"card\":\"{}\",\"lockfile\":\"{}\",\"source\":\"{}\"}}",
                json_escape(&st.file_name),
                json_escape(&st.contract.digest),
                st.contract.max_budget_cents,
                st.contract.max_ttl_hours,
                st.contract.max_rounds,
                json_escape(&card),
                json_escape(&lock),
                json_escape(&st.source),
            );
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        ("POST", "/api/sim") => {
            let st = state.lock().unwrap();
            let report = run_simulation(
                &st.verified,
                &SimConfig {
                    scenarios: 1000,
                    seed: 42,
                },
            );
            let payload = format!(
                "{{\"passed\":{},\"total\":{},\"virtualDays\":{:.1},\"maxSpendCents\":{},\"budgetCapCents\":{},\"certificate\":\"sha256:{}\",\"summary\":\"{}\"}}",
                report.scenarios_passed,
                report.scenarios_total,
                report.virtual_hours_simulated as f64 / 24.0,
                report.max_spend_cents_observed,
                report.budget_cap_cents,
                json_escape(&report.certificate_sha256),
                json_escape(&report.render_summary()),
            );
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        ("POST", "/api/attest") => {
            // Generates a real deterministic SHA-256 attestation digest over the signed payload
            let digest = sha256_hex(format!("airail-attest-v1|{body}").as_bytes());
            let payload = format!(
                "{{\"attestation\":\"at1:{}\",\"short\":\"at1:{}\"}}",
                digest,
                &digest[..16]
            );
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        ("POST", "/api/test-bypass") => {
            // Proves live against airail-core that skipping Tim's Curtain fails with E301!
            let rogue = r#"
rail 1
seal tim = human("tim")
seal ai = model("gemini-flash") { accepts: workspace, budget: $0.50 }
seal dotwork = service("dotwork")
seal omono = service("omono") { requires_signed_by: ["tim"] }
track rogue budget $0.75 ttl 24h rounds 2 {
  step draft: Draft<Board> { do: dotwork.shotgun() using: ai cost: $0.15 }
  step publish { do: omono.publish(draft) mutates: true undo { omono.unpublish() } }
}
"#;
            let errs = airail_core::compile(rogue).unwrap_err();
            let msg = errs
                .iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("\n");
            let payload = format!(
                "{{\"blocked\":true,\"code\":\"E301\",\"compilerError\":\"{}\"}}",
                json_escape(&msg)
            );
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        _ => {
            send_response(&mut stream, "404 Not Found", "text/plain", "not found");
        }
    }
}

pub fn serve(file_name: String, source: String, verified: VerifiedProgram, port: u16) -> Result<(), String> {
    let contract = TrustContract::from_verified(&verified);
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("failed to bind {addr}: {e}"))?;
    println!("Air Rail Sidecar (`rail dev`) live at http://{addr}");
    println!("Loaded `{file_name}` · Contract sha256:{}", &contract.digest[..12]);
    let state = Arc::new(Mutex::new(ServerState {
        file_name,
        source,
        verified,
        contract,
    }));
    for incoming in listener.incoming() {
        if let Ok(stream) = incoming {
            let st = Arc::clone(&state);
            std::thread::spawn(move || handle_client(stream, st));
        }
    }
    Ok(())
}

const SIDECAR_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Air Rail Sidecar · Behind the Curtain</title>
<style>
  :root {
    --bg: #0f1115;
    --panel: #161920;
    --panel-2: #1d212b;
    --border: #282e3b;
    --ink: #f3f5f8;
    --muted: #939cad;
    --paper: #faf7f0;
    --paper-ink: #181715;
    --paper-muted: #5d5850;
    --paper-line: #dfd8ca;
    --accent: #3ed6b5;
    --omono-orange: #e05a2b;
    --warn: #f0ad4e;
    --danger: #e85656;
    --radius: 10px;
    --font-ui: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
    --font-serif: "Iowan Old Style", "Georgia", "Times New Roman", serif;
    --font-mono: ui-monospace, "SF Mono", Menlo, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: var(--font-ui);
    font-size: 13px;
    line-height: 1.45;
    height: 100vh;
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }
  /* Top Header */
  .topbar {
    height: 52px;
    padding: 0 18px;
    border-bottom: 1px solid var(--border);
    background: var(--panel);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-shrink: 0;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .brand-dot {
    width: 10px; height: 10px; border-radius: 50%;
    background: var(--accent);
    box-shadow: 0 0 10px rgba(62,214,181,0.6);
  }
  .pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 4px 10px; border-radius: 999px;
    background: var(--panel-2); border: 1px solid var(--border);
    font-size: 12px; color: var(--muted);
  }
  .pill.green { color: var(--accent); border-color: rgba(62,214,181,0.35); background: rgba(62,214,181,0.08); }
  .pill.warn { color: var(--warn); border-color: rgba(240,173,78,0.4); background: rgba(240,173,78,0.1); }
  .pill.danger { color: var(--danger); border-color: rgba(232,86,86,0.4); background: rgba(232,86,86,0.1); }
  .topbar-right { display: flex; align-items: center; gap: 10px; }
  select, button, input {
    font-family: inherit; font-size: 12px;
  }
  .btn {
    padding: 6px 12px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--panel-2); color: var(--ink); cursor: pointer;
    font-weight: 500; transition: all 0.12s ease;
  }
  .btn:hover { border-color: #465066; background: #242936; }
  .btn.primary {
    background: var(--accent); color: #091412; border-color: var(--accent); font-weight: 600;
  }
  .btn.primary:hover { filter: brightness(1.07); }
  .btn.danger {
    background: rgba(232,86,86,0.14); color: #ff8080; border-color: rgba(232,86,86,0.4);
  }
  .btn.warn {
    background: rgba(240,173,78,0.14); color: #ffd089; border-color: rgba(240,173,78,0.4);
  }
  .btn.sm { padding: 4px 8px; font-size: 11px; }

  /* Main 3-Column Shell */
  .shell {
    flex: 1;
    display: grid;
    grid-template-columns: 290px 1fr 310px;
    min-height: 0;
  }
  .sidebar {
    background: var(--panel);
    border-right: 1px solid var(--border);
    display: flex; flex-direction: column;
    min-height: 0;
  }
  .right-rail {
    background: var(--panel);
    border-left: 1px solid var(--border);
    display: flex; flex-direction: column;
    min-height: 0;
  }
  .section-head {
    padding: 12px 14px 8px;
    font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em;
    color: var(--muted); font-weight: 600;
    display: flex; justify-content: space-between; align-items: center;
  }
  .scroll { flex: 1; overflow-y: auto; padding: 0 12px 14px; }

  /* Queue Cards */
  .q-card {
    padding: 10px 12px; border-radius: 9px; border: 1px solid var(--border);
    background: var(--panel-2); margin-bottom: 8px; cursor: pointer;
    transition: border-color 0.12s;
  }
  .q-card:hover { border-color: #465066; }
  .q-card.active { border-color: var(--accent); box-shadow: 0 0 0 1px rgba(62,214,181,0.25); }
  .q-title { font-weight: 600; font-size: 13px; margin-bottom: 4px; color: var(--ink); }
  .q-meta { display: flex; flex-wrap: wrap; gap: 6px; font-size: 11px; color: var(--muted); }

  /* Center Stage */
  .stage {
    display: flex; flex-direction: column; min-height: 0; background: #0c0e12;
  }
  /* Train Track Strip */
  .track-bar {
    padding: 12px 20px; border-bottom: 1px solid var(--border);
    background: #12151c;
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    flex-shrink: 0;
  }
  .stations { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .station {
    padding: 5px 10px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--panel-2); font-size: 11.5px; display: flex; align-items: center; gap: 6px;
  }
  .station.done { border-color: rgba(62,214,181,0.45); color: var(--accent); }
  .station.parked {
    border-color: var(--warn); color: #ffd48a; background: rgba(240,173,78,0.12);
    box-shadow: 0 0 12px rgba(240,173,78,0.18);
  }
  .station.blocked { border-color: var(--danger); color: #ff8c8c; background: rgba(232,86,86,0.14); }
  .station.unwound { border-color: #555e70; color: var(--muted); text-decoration: line-through; }
  .arrow { color: #4d5669; font-size: 12px; }

  /* Curtain Workspace */
  .curtain-wrap {
    flex: 1; overflow-y: auto; padding: 18px 24px 24px;
    display: flex; flex-direction: column; gap: 14px;
  }
  .curtain-toolbar {
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
  }
  .var-tabs { display: flex; gap: 6px; }
  .var-tab {
    padding: 6px 11px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--panel); color: var(--muted); cursor: pointer; font-size: 12px;
  }
  .var-tab.active {
    background: var(--panel-2); color: var(--ink); border-color: var(--accent);
  }

  /* Alert Banners */
  .banner {
    padding: 10px 14px; border-radius: 9px; font-size: 12.5px;
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
  }
  .banner.warn { background: rgba(240,173,78,0.12); border: 1px solid rgba(240,173,78,0.45); color: #ffe0aa; }
  .banner.danger { background: rgba(232,86,86,0.14); border: 1px solid rgba(232,86,86,0.5); color: #ffb3b3; }
  .banner.green { background: rgba(62,214,181,0.1); border: 1px solid rgba(62,214,181,0.45); color: #b7f7e8; }

  /* Omono Warm-Paper Broadsheet Preview */
  .broadsheet {
    background: var(--paper);
    color: var(--paper-ink);
    border-radius: 12px;
    box-shadow: 0 18px 44px rgba(0,0,0,0.45);
    padding: 28px 32px;
    max-width: 900px;
    width: 100%;
    margin: 0 auto;
    border: 1px solid #d5cebf;
  }
  .bs-masthead {
    display: flex; justify-content: space-between; align-items: center;
    border-bottom: 2px solid var(--paper-ink); padding-bottom: 8px; margin-bottom: 16px;
    font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--paper-muted);
  }
  .bs-h1 {
    font-family: var(--font-serif);
    font-size: 30px; line-height: 1.15; margin: 0 0 16px; font-weight: 700;
    outline: none; border-radius: 4px; padding: 2px 4px; margin-left: -4px;
  }
  .bs-h1:focus { background: rgba(224,90,43,0.1); box-shadow: 0 0 0 2px rgba(224,90,43,0.3); }
  .bs-grid {
    display: grid; grid-template-columns: 1fr 230px; gap: 24px;
  }
  .bs-grid.v2 { grid-template-columns: 1fr; }
  .bs-grid.v3 { grid-template-columns: 220px 1fr; }
  .bs-card {
    border: 1px solid var(--paper-line); border-radius: 8px; padding: 14px 16px;
    background: #fffdf9; margin-bottom: 14px; position: relative;
  }
  .bs-card-head {
    display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;
    font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--paper-muted);
  }
  .bs-controls { display: flex; gap: 4px; }
  .bs-mini {
    border: 1px solid var(--paper-line); background: #f3eee3; color: var(--paper-ink);
    border-radius: 4px; padding: 2px 6px; font-size: 10px; cursor: pointer;
  }
  .bs-mini.locked { background: #181715; color: #fff; border-color: #181715; }
  .bs-mini:hover { filter: brightness(0.95); }
  .bs-outline-btn {
    display: inline-block; margin-top: 10px; padding: 5px 11px;
    border: 1px solid var(--paper-ink); border-radius: 6px; font-size: 11.5px;
    color: var(--paper-ink); background: transparent; font-weight: 600;
  }
  .bs-ask {
    border-left: 3px solid var(--omono-orange); padding-left: 12px; margin-bottom: 10px;
  }
  .bs-orange-btn {
    display: inline-block; margin-top: 6px; padding: 5px 11px; border-radius: 6px;
    background: var(--omono-orange); color: #fff; font-size: 11.5px; font-weight: 600; border: none;
  }
  .cite {
    display: inline-block; font-size: 10px; font-family: var(--font-mono);
    background: #ebe4d6; color: #3a352f; padding: 0 4px; border-radius: 3px; cursor: pointer;
  }
  .cite:hover { background: var(--omono-orange); color: #fff; }
  .bs-sidebar-box {
    border-top: 2px solid var(--paper-line); padding-top: 10px; margin-bottom: 14px; font-size: 12px;
  }
  .bs-sidebar-box h4 {
    margin: 0 0 6px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--paper-muted);
  }

  /* Bottom Action Dock */
  .dock {
    padding: 12px 20px; border-top: 1px solid var(--border);
    background: var(--panel); display: flex; align-items: center; gap: 10px;
    flex-shrink: 0;
  }
  .dock input {
    flex: 1; padding: 8px 12px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--bg); color: var(--ink);
  }
  .dock input:focus { outline: none; border-color: var(--accent); }

  /* Right Rail Widgets */
  .sms-box {
    background: #101820; border: 1px solid #243447; border-radius: 10px; padding: 10px 12px;
    margin-bottom: 12px; font-size: 12px;
  }
  .sms-head { font-size: 10px; color: #6ca6db; text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 4px; }
  .mono-box {
    font-family: var(--font-mono); font-size: 11px; white-space: pre-wrap;
    background: #0b0d11; border: 1px solid var(--border); border-radius: 8px;
    padding: 10px; color: #c7d0df; line-height: 1.5; margin-bottom: 10px;
  }
  .log-item {
    padding: 7px 9px; border-left: 2px solid var(--border); margin-bottom: 6px;
    background: var(--panel-2); border-radius: 0 6px 6px 0; font-size: 11.5px;
  }
  .log-item.ok { border-left-color: var(--accent); }
  .log-item.warn { border-left-color: var(--warn); }
  .log-item.err { border-left-color: var(--danger); }
  .source-item {
    padding: 8px 10px; border: 1px solid var(--border); border-radius: 7px;
    background: var(--panel-2); margin-bottom: 7px; font-size: 11.5px;
  }
  .source-item.hi { border-color: var(--omono-orange); background: rgba(224,90,43,0.1); }
  .chaos-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; padding: 0 12px 12px; }
</style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span class="brand-dot"></span>
      <span>Air Rail Sidecar</span>
      <span class="pill green" id="contract-pill">loading contract…</span>
    </div>
    <div class="topbar-right">
      <a href="/nyt" class="btn" style="text-decoration:none;">NYT Refinery</a>
      <a href="/unplug" class="btn primary" style="text-decoration:none;">Unplug Decision Tree →</a>
      <span class="pill" id="autonomy-pill">Earned Autonomy: 38/40 (95% · 2 runs to 30m Veto)</span>
      <label style="color:var(--muted);font-size:12px;">Signed in as:</label>
      <select id="persona" class="btn">
        <option value="tim">Tim · Lead Designer (Curtain)</option>
        <option value="maya">Maya · Fact-Checker #7 (QA Pool)</option>
      </select>
      <button class="btn" id="btn-sim">Run 1,000-World Sim</button>
    </div>
  </header>

  <div class="shell">
    <!-- LEFT: Air Rail Sidecar Queue & Chaos Rehearsal -->
    <aside class="sidebar">
      <div class="section-head">
        <span>Behind the Curtain Queue</span>
        <button class="btn sm" id="btn-new-run">+ New Draft</button>
      </div>
      <div class="scroll" id="queue-list"></div>

      <div class="section-head" style="border-top:1px solid var(--border);padding-top:10px;">
        <span>Live Rehearsal & Chaos</span>
      </div>
      <div class="chaos-grid">
        <button class="btn sm warn" id="btn-drift">Overnight Drift</button>
        <button class="btn sm danger" id="btn-bypass">Test AI Bypass</button>
        <button class="btn sm" id="btn-timeout">72h Timeout Undo</button>
        <button class="btn sm" id="btn-contract">6-Line Contract</button>
      </div>
    </aside>

    <!-- CENTER: Live Train-Track + Editable Broadsheet Curtain -->
    <main class="stage">
      <div class="track-bar">
        <div class="stations" id="train-track"></div>
        <div style="display:flex;gap:8px;align-items:center;">
          <span class="pill" id="spend-pill">$0.15 / $0.75</span>
          <span class="pill" id="round-pill">Round 1 / 3</span>
        </div>
      </div>

      <div class="curtain-wrap" id="curtain-stage">
        <div id="banner-slot"></div>

        <div class="curtain-toolbar">
          <div class="var-tabs" id="var-tabs">
            <button class="var-tab active" data-var="v1">V1 · Classic Broadsheet</button>
            <button class="var-tab" data-var="v2">V2 · Civic Single-Column</button>
            <button class="var-tab" data-var="v3">V3 · Left-Rail Digest</button>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;" id="tier1-checks">
            <span class="pill green">Paperclip Strict ✓</span>
            <span class="pill green">24 Independent Voices ✓</span>
            <span class="pill green">Orange Only on Asks ✓</span>
            <span class="pill green">Asks Live ✓</span>
          </div>
        </div>

        <article class="broadsheet" id="broadsheet-preview"></article>
      </div>

      <div class="dock" id="action-dock">
        <input id="feedback-input" placeholder="Drop a note for AI (e.g. 'Tighten headline and focus on Saturday groceries') — locked sections stay untouched…" />
        <button class="btn" id="btn-revise">Send Back to AI</button>
        <button class="btn danger" id="btn-reject">Reject &amp; Unwind</button>
        <button class="btn primary" id="btn-ship">Sign &amp; Ship to Client</button>
      </div>
    </main>

    <!-- RIGHT: SMS Preview, Root Signal Sources & Audit Journal -->
    <aside class="right-rail">
      <div class="section-head"><span>Phone / SMS Alert Sent</span></div>
      <div style="padding:0 12px;">
        <div class="sms-box" id="sms-preview"></div>
      </div>

      <div class="section-head">
        <span>Cited Root Signal Sources</span>
        <span style="font-weight:400;text-transform:none;">Click [n] to inspect</span>
      </div>
      <div style="padding:0 12px;max-height:210px;overflow-y:auto;" id="sources-list"></div>

      <div class="section-head" style="border-top:1px solid var(--border);padding-top:10px;">
        <span>Durable + Attest Journal</span>
      </div>
      <div class="scroll" id="audit-log"></div>
    </aside>
  </div>

<script>
const state = {
  bootstrap: null,
  persona: "tim",
  runs: [
    {
      id: "run-412",
      client: "Minneapolis Civic Edition",
      topic: "Twin Cities Winter Shelter & Mutual Aid",
      place: "Minneapolis, MN",
      status: "parked_tim", // parked_qa | parked_tim | published | unwound
      waitLabel: "Parked 14h · SMS opened",
      round: 1,
      spendCents: 15,
      stale: false,
      staleNote: "",
      variation: "v1",
      headline: "Winter shelter overflow & neighborhood grocery drives in Minneapolis",
      mastheadLocked: false,
      leadLocked: false,
      attestation: null,
      claimedBy: "tim",
      qaSignedBy: "Maya (#7)",
      sections: [
        { id: "short", title: "Short Answer", locked: false, body: "Cold snaps pushed Hennepin County shelters above 96% capacity this week [1]. Twenty-four independent neighborhood groups and local outlets coordinated warm-clothing drop-offs and Saturday grocery deliveries across South Minneapolis [2][3]." },
        { id: "asks", title: "How You Can Help", locked: false, asks: [
          { title: "Drive groceries to families, Saturday 9 AM to 1 PM", org: "Powderhorn Mutual Aid · South Minneapolis", quote: "\"We need 8 heated-car drivers for 40 boxes.\"", live: true },
          { title: "Drop off insulated coats & hand warmers, daily until 6 PM", org: "Lake Street Community Hub", quote: "\"Adult sizes L–XXL most urgent.\"", live: true }
        ]},
        { id: "timeline", title: "Timeline (Dated Reports Only)", locked: false, items: [
          "Dec 10 · County opens 60 overflow cots at downtown warming center (4 sources) [1]",
          "Dec 9 · Powderhorn Mutual Aid publishes Saturday driver callout (3 sources) [2]"
        ]}
      ],
      sources: [
        { n: 1, handle: "@hennepin_emergency", time: "2h ago", text: "Overflow warming center at 5th Ave opens 60 additional cots through Sunday 8 AM." },
        { n: 2, handle: "@powderhorn_aid", time: "5h ago", text: "Saturday 9 AM–1 PM grocery drive needs 8 volunteer drivers. Sign up live on our page." },
        { n: 3, handle: "@southside_gazette", time: "8h ago", text: "24 local orgs and outlets report coordinated coat and meal drives across wards 6–9." }
      ],
      logs: [
        { kind: "ok", text: "gather: fetched 31 posts (24 independent voices) · Fresh<Evidence> basis recorded" },
        { kind: "ok", text: "draft: 3 Shotgun variations passed Paperclip Strict + Ask Freshness ($0.15)" },
        { kind: "ok", text: "qa_check: Maya (#7) verified all citations · Signed<Board, qa_pool>" },
        { kind: "warn", text: "tim_curtain: parked durably (0 idle tokens) · SMS ping sent after 15m quiet wait" }
      ]
    },
    {
      id: "run-413",
      client: "St. Paul Transit Desk",
      topic: "Green Line Winter Signal Delays",
      place: "St. Paul, MN",
      status: "parked_qa",
      waitLabel: "Parked 8m · SLA 12m left",
      round: 1,
      spendCents: 15,
      stale: false,
      staleNote: "",
      variation: "v1",
      headline: "Green Line signal freezes add 15–20 minute delays between Snelling & Downtown",
      mastheadLocked: false,
      leadLocked: false,
      attestation: null,
      claimedBy: null,
      qaSignedBy: null,
      sections: [
        { id: "short", title: "Short Answer", locked: false, body: "Metro Transit crews reported frozen switch heaters near Snelling Ave starting at 6:10 AM [1]. Commuter groups organized carpool threads along University Ave [2]." },
        { id: "asks", title: "How You Can Help", locked: false, asks: [
          { title: "Share a ride along University Ave corridor, 7–9 AM", org: "Midway Commuters", quote: "\"Post open seats in the verified rider thread.\"", live: true }
        ]},
        { id: "timeline", title: "Timeline (Dated Reports Only)", locked: false, items: [
          "Dec 10 · Metro Transit confirms 15–20 min headways on eastbound Green Line (6 sources) [1]"
        ]}
      ],
      sources: [
        { n: 1, handle: "@metrotransit_mn", time: "25m ago", text: "Green Line delays of 15–20 minutes near Snelling Ave due to frozen switch heater." },
        { n: 2, handle: "@midway_commuters", time: "18m ago", text: "Community carpool thread open for University Ave riders through morning rush." }
      ],
      logs: [
        { kind: "ok", text: "gather: fetched 14 dated posts (9 independent voices)" },
        { kind: "ok", text: "draft: 3 Shotgun variations passed Paperclip Strict ($0.15)" },
        { kind: "warn", text: "qa_check: queued in 40-reviewer omono-qa pool (SLA 20m)" }
      ]
    }
  ],
  activeRunId: "run-412",
  highlightSource: null,
  banner: null,
};

function activeRun() {
  return state.runs.find(r => r.id === state.activeRunId) || state.runs[0];
}

function addLog(run, kind, text) {
  run.logs.unshift({ kind, text });
}

function renderQueue() {
  const el = document.getElementById("queue-list");
  el.innerHTML = state.runs.map(r => {
    const badge = r.status === "published" ? `<span class="pill green">Shipped ✓</span>`
      : r.status === "unwound" ? `<span class="pill">Unwound</span>`
      : r.status === "parked_qa" ? `<span class="pill warn">QA Pool</span>`
      : `<span class="pill warn">Tim Curtain</span>`;
    const staleTag = r.stale ? `<span class="pill danger">STALE +2</span>` : "";
    return `<div class="q-card ${r.id === state.activeRunId ? "active" : ""}" data-id="${r.id}">
      <div class="q-title">${r.topic}</div>
      <div class="q-meta">${badge} ${staleTag} <span>${r.client}</span></div>
      <div class="q-meta" style="margin-top:4px;"><span>${r.waitLabel}</span> · <span>$${(r.spendCents/100).toFixed(2)}</span></div>
    </div>`;
  }).join("");
  el.querySelectorAll(".q-card").forEach(c => {
    c.onclick = () => { state.activeRunId = c.dataset.id; state.banner = null; render(); };
  });
}

function renderTrack() {
  const r = activeRun();
  const sGather = "done";
  const sDraft = r.status === "unwound" ? "unwound" : "done";
  const sQa = r.status === "unwound" ? "unwound" : (r.status === "parked_qa" ? "parked" : "done");
  const sTim = r.status === "unwound" ? "unwound" : (r.status === "parked_tim" ? "parked" : (r.status === "published" ? "done" : ""));
  const sPub = r.status === "published" ? "done" : (r.status === "unwound" ? "unwound" : "");
  document.getElementById("train-track").innerHTML = `
    <div class="station ${sGather}">1. gather ✓</div><span class="arrow">→</span>
    <div class="station ${sDraft}">2. draft ×3 ${sDraft==="unwound"?"(undone)":"✓"}</div><span class="arrow">→</span>
    <div class="station ${sQa}">3. qa_check ${sQa==="parked"?"⏸":sQa==="done"?"✓":""}</div><span class="arrow">→</span>
    <div class="station ${sTim}">4. tim_curtain ${sTim==="parked"?"⏸":sTim==="done"?"✓":""}</div><span class="arrow">→</span>
    <div class="station ${sPub}">5. publish ${sPub==="done"?"✓":""}</div>
  `;
  const cap = state.bootstrap ? (state.bootstrap.budgetCents/100).toFixed(2) : "0.75";
  const maxR = state.bootstrap ? state.bootstrap.maxRounds : 3;
  document.getElementById("spend-pill").textContent = `$${(r.spendCents/100).toFixed(2)} / $${cap}`;
  document.getElementById("round-pill").textContent = `Round ${r.round} / ${maxR}`;
}

function renderBanner() {
  const r = activeRun();
  const slot = document.getElementById("banner-slot");
  let html = "";
  if (r.stale && r.status !== "published" && r.status !== "unwound") {
    html += `<div class="banner warn">
      <div><strong>Fresh&lt;Evidence&gt; Basis Stale:</strong> ${r.staleNote}</div>
      <button class="btn sm primary" id="btn-merge-stale">Refresh Data (Keep Tim's Locks)</button>
    </div>`;
  }
  if (r.status === "published") {
    html += `<div class="banner green">
      <div><strong>Published to ${r.client}</strong> · Cryptographic proof <code>${r.attestation}</code> · What Tim saw is exactly what shipped.</div>
      <button class="btn sm danger" id="btn-unpublish">1-Click Undo (Unpublish)</button>
    </div>`;
  }
  if (state.banner) {
    html += `<div class="banner ${state.banner.kind}">
      <div style="white-space:pre-wrap;font-family:${state.banner.mono ? 'var(--font-mono)' : 'inherit'};font-size:${state.banner.mono ? '11px' : '12.5px'};">${state.banner.text}</div>
      <button class="btn sm" id="btn-dismiss-banner">Dismiss</button>
    </div>`;
  }
  slot.innerHTML = html;
  const mergeBtn = document.getElementById("btn-merge-stale");
  if (mergeBtn) mergeBtn.onclick = () => {
    r.stale = false;
    r.sources.push({ n: r.sources.length + 1, handle: "@northside_mutual", time: "12m ago", text: "Added 25 warm meal kits for Sunday pickup at Broadway Hub." });
    addLog(r, "ok", "on_stale: refreshed Fresh<Evidence> basis while preserving all locked sections & headline");
    render();
  };
  const unpub = document.getElementById("btn-unpublish");
  if (unpub) unpub.onclick = () => {
    r.status = "parked_tim";
    r.waitLabel = "Unpublished · Back behind curtain";
    addLog(r, "warn", "undo: omono.unpublish_broadsheet executed cleanly · restored behind Tim's Curtain");
    render();
  };
  const dis = document.getElementById("btn-dismiss-banner");
  if (dis) dis.onclick = () => { state.banner = null; render(); };
}

function linkCites(text) {
  return text.replace(/\[(\d+)\]/g, '<span class="cite" data-cite="$1">[$1]</span>');
}

function renderBroadsheet() {
  const r = activeRun();
  document.querySelectorAll(".var-tab").forEach(t => {
    t.classList.toggle("active", t.dataset.var === r.variation);
  });
  const cardsHtml = r.sections.map((sec, idx) => {
    let inner = "";
    if (sec.body) {
      inner = `<p style="margin:0;font-size:13.5px;line-height:1.55;">${linkCites(sec.body)}</p>
               <div style="font-size:11.5px;color:var(--paper-muted);margin-top:8px;">From 31 groups and outlets (24 independent). Updated 20 min ago.</div>
               <button class="bs-outline-btn">Show the list (31)</button>`;
    } else if (sec.asks) {
      inner = sec.asks.map(a => `<div class="bs-ask">
        <div style="font-weight:700;font-size:13.5px;">${a.title}</div>
        <div style="font-size:11.5px;color:var(--paper-muted);">${a.org} · ${a.quote}</div>
        <button class="bs-orange-btn">Help now →</button>
      </div>`).join("");
    } else if (sec.items) {
      inner = `<ul style="margin:0;padding-left:18px;font-size:13px;">${sec.items.map(i => `<li style="margin-bottom:5px;">${linkCites(i)}</li>`).join("")}</ul>`;
    }
    return `<div class="bs-card">
      <div class="bs-card-head">
        <span>${sec.title} ${sec.locked ? "· 🔒 LOCKED" : ""}</span>
        <div class="bs-controls">
          <button class="bs-mini" data-move="up" data-idx="${idx}">↑</button>
          <button class="bs-mini" data-move="down" data-idx="${idx}">↓</button>
          <button class="bs-mini ${sec.locked ? "locked" : ""}" data-lock="${idx}">${sec.locked ? "Locked" : "Lock"}</button>
        </div>
      </div>
      ${inner}
    </div>`;
  }).join("");

  const sidebarHtml = `<div>
    <div class="bs-sidebar-box">
      <h4>What we don't know yet</h4>
      <div>Whether city warming buses extend past Monday — <em>No source yet</em></div>
    </div>
    <div class="bs-sidebar-box">
      <h4>Connected situations</h4>
      <div>Twin Cities Cold Snap Response · St. Paul Warming Centers</div>
    </div>
    <div class="bs-sidebar-box">
      <h4>Curtain Status</h4>
      <div>${r.qaSignedBy ? "QA verified by " + r.qaSignedBy : "Awaiting QA Pool check"}<br/>
      ${r.mastheadLocked ? "🔒 Masthead keyframe locked" : "Click headline to edit directly"}</div>
    </div>
  </div>`;

  const gridClass = r.variation === "v2" ? "bs-grid v2" : r.variation === "v3" ? "bs-grid v3" : "bs-grid";
  const gridInner = r.variation === "v3" ? `${sidebarHtml}<div>${cardsHtml}</div>` : `<div>${cardsHtml}</div>${sidebarHtml}`;

  const el = document.getElementById("broadsheet-preview");
  el.innerHTML = `
    <div class="bs-masthead">
      <span>OMONO BROADSHEET · ${r.place} · ${r.client}</span>
      <button class="bs-mini ${r.mastheadLocked ? "locked" : ""}" id="btn-lock-head">${r.mastheadLocked ? "🔒 Masthead Locked" : "Lock Masthead"}</button>
    </div>
    <h1 class="bs-h1" contenteditable="true" id="editable-h1">${r.headline}</h1>
    <div class="${gridClass}">${gridInner}</div>
  `;

  document.getElementById("editable-h1").oninput = (e) => { r.headline = e.target.textContent; };
  document.getElementById("btn-lock-head").onclick = () => {
    r.mastheadLocked = !r.mastheadLocked;
    addLog(r, "ok", `keyframe: masthead ${r.mastheadLocked ? "locked" : "unlocked"} by ${state.persona}`);
    render();
  };
  el.querySelectorAll("[data-move]").forEach(btn => {
    btn.onclick = () => {
      const i = Number(btn.dataset.idx);
      const j = btn.dataset.move === "up" ? i - 1 : i + 1;
      if (j >= 0 && j < r.sections.length) {
        const tmp = r.sections[i]; r.sections[i] = r.sections[j]; r.sections[j] = tmp;
        addLog(r, "ok", `curtain edit: ${state.persona} reordered "${tmp.title}" ${btn.dataset.move}`);
        render();
      }
    };
  });
  el.querySelectorAll("[data-lock]").forEach(btn => {
    btn.onclick = () => {
      const i = Number(btn.dataset.lock);
      r.sections[i].locked = !r.sections[i].locked;
      addLog(r, "ok", `keyframe: "${r.sections[i].title}" ${r.sections[i].locked ? "locked" : "unlocked"}`);
      render();
    };
  });
  el.querySelectorAll("[data-cite]").forEach(c => {
    c.onclick = () => { state.highlightSource = Number(c.dataset.cite); renderRightRail(); };
  });
}

function renderRightRail() {
  const r = activeRun();
  document.getElementById("sms-preview").innerHTML = `
    <div class="sms-head">SMS · Sent to ${state.persona === "tim" ? "Tim (+1 612-555-0194)" : "omono-qa pool"}</div>
    <div>Air Rail: Broadsheet ready — "${r.topic}" ($${(r.spendCents/100).toFixed(2)} spent). Tap signed link to curate behind the curtain → <u>rail.omono.io/c/${r.id}</u></div>
  `;
  document.getElementById("sources-list").innerHTML = r.sources.map(s => `
    <div class="source-item ${state.highlightSource === s.n ? "hi" : ""}">
      <div style="display:flex;justify-content:space-between;color:var(--muted);margin-bottom:3px;">
        <strong>[${s.n}] ${s.handle}</strong><span>${s.time}</span>
      </div>
      <div>${s.text}</div>
    </div>
  `).join("");
  document.getElementById("audit-log").innerHTML = r.logs.map(l => `
    <div class="log-item ${l.kind}">${l.text}</div>
  `).join("");
}

function renderDock() {
  const r = activeRun();
  const shipBtn = document.getElementById("btn-ship");
  if (state.persona === "maya" && r.status === "parked_qa") {
    shipBtn.textContent = "Sign QA Approval → Send to Tim";
  } else {
    shipBtn.textContent = "Sign & Ship to Client";
  }
  const disabled = r.status === "published" || r.status === "unwound";
  shipBtn.disabled = disabled;
  document.getElementById("btn-revise").disabled = disabled;
  document.getElementById("btn-reject").disabled = disabled;
}

function render() {
  renderQueue();
  renderTrack();
  renderBanner();
  renderBroadsheet();
  renderRightRail();
  renderDock();
}

// Wire toolbar & actions
document.querySelectorAll(".var-tab").forEach(btn => {
  btn.onclick = () => {
    const r = activeRun();
    r.variation = btn.dataset.var;
    addLog(r, "ok", `curtain edit: switched to layout variation ${r.variation.toUpperCase()}`);
    render();
  };
});

document.getElementById("persona").onchange = (e) => {
  state.persona = e.target.value;
  render();
};

document.getElementById("btn-ship").onclick = async () => {
  const r = activeRun();
  if (r.stale) {
    state.banner = { kind: "warn", text: "Blocked by Fresh<Evidence>: underlying Root Signal data updated while parked. Click 'Refresh Data (Keep Tim's Locks)' above before shipping." };
    render();
    return;
  }
  const res = await fetch("/api/attest", {
    method: "POST",
    body: JSON.stringify({ run: r.id, actor: state.persona, headline: r.headline, variation: r.variation })
  });
  const data = await res.json();
  if (state.persona === "maya" && r.status === "parked_qa") {
    r.qaSignedBy = "Maya (#7)";
    r.status = "parked_tim";
    r.waitLabel = "QA Passed · Waiting for Tim";
    addLog(r, "ok", `qa_check: Maya signed ${data.short} · handed off to Tim's Design Curtain`);
  } else {
    r.attestation = data.short;
    r.status = "published";
    r.waitLabel = "Published to Client ✓";
    addLog(r, "ok", `tim_curtain: Tim signed ${data.short} (Signed<Board, tim>)`);
    addLog(r, "ok", `publish: delivered curated ${r.variation.toUpperCase()} broadsheet to ${r.client}`);
  }
  state.banner = null;
  render();
};

document.getElementById("btn-revise").onclick = () => {
  const r = activeRun();
  const note = document.getElementById("feedback-input").value.trim() || "Tighten headline and keep the lead ask punchy";
  const maxR = state.bootstrap ? state.bootstrap.maxRounds : 3;
  if (r.round >= maxR) {
    state.banner = { kind: "danger", text: `Bounded Loop Ceiling Hit (Round ${r.round}/${maxR}): Air Rail prevented runaway AI spend. Edit directly behind the curtain or Reject & Unwind.` };
    render();
    return;
  }
  r.round += 1;
  r.spendCents += 15;
  if (!r.mastheadLocked) {
    r.headline = r.headline.replace("overflow & ", "") + " (Revised)";
  }
  addLog(r, "warn", `${state.persona} sent back with note: "${note}" · preserved ${r.sections.filter(s=>s.locked).length + (r.mastheadLocked?1:0)} locked keyframes`);
  addLog(r, "ok", `draft (round ${r.round}): regenerated unlocked sections · Paperclip Strict ✓ ($0.15)`);
  document.getElementById("feedback-input").value = "";
  state.banner = { kind: "green", text: `AI completed Round ${r.round} revision ($0.15) — locked keyframes preserved and parked back at your Curtain.` };
  render();
};

document.getElementById("btn-reject").onclick = () => {
  const r = activeRun();
  r.status = "unwound";
  r.waitLabel = "Rejected · Saga Unwound";
  addLog(r, "err", `${state.persona} rejected draft -> reverse Saga undo deleted staged preview & released remaining budget`);
  state.banner = { kind: "warn", text: "Rejected cleanly: reverse Saga undo deleted staged preview artifacts (0 orphaned resources)." };
  render();
};

document.getElementById("btn-drift").onclick = () => {
  const r = activeRun();
  r.stale = true;
  r.staleNote = "Root Signal added +1 verified meal-kit ask 12 min ago while parked.";
  addLog(r, "warn", "attest::into_current detected overnight upstream data drift on Fresh<Evidence>");
  render();
};

document.getElementById("btn-timeout").onclick = () => {
  const r = activeRun();
  r.status = "unwound";
  r.waitLabel = "72h TTL Expired · Unwound";
  addLog(r, "warn", "72h TTL expired -> automatic reverse Saga undo cleaned up dotwork preview & notified Tim");
  state.banner = { kind: "warn", text: "Simulated 72h TTL timeout: zero idle tokens burned while waiting, 100% clean reverse Saga unwind." };
  render();
};

document.getElementById("btn-bypass").onclick = async () => {
  const res = await fetch("/api/test-bypass", { method: "POST" });
  const data = await res.json();
  addLog(activeRun(), "err", `BLOCKED rogue AI publish attempt (${data.code}): Signed<Board, tim> missing`);
  state.banner = { kind: "danger", mono: true, text: `LIVE COMPILER WALL PROOF — ROGUE AI BYPASS REJECTED:\n${data.compilerError}` };
  render();
};

document.getElementById("btn-sim").onclick = async () => {
  const res = await fetch("/api/sim", { method: "POST" });
  const data = await res.json();
  addLog(activeRun(), "ok", `rail sim: ${data.passed}/${data.total} chaos worlds passed (${data.virtualDays} virtual days) · ${data.certificate.slice(0,22)}`);
  state.banner = { kind: "green", mono: true, text: data.summary };
  render();
};

document.getElementById("btn-contract").onclick = () => {
  if (!state.bootstrap) return;
  state.banner = { kind: "green", mono: true, text: state.bootstrap.card };
  render();
};

document.getElementById("btn-new-run").onclick = () => {
  const id = "run-" + (414 + state.runs.length);
  state.runs.unshift({
    id,
    client: "Duluth Harbor Edition",
    topic: "Lake Superior Storm Prep & Warming Centers",
    place: "Duluth, MN",
    status: "parked_tim",
    waitLabel: "Just parked · SMS pending (15m)",
    round: 1,
    spendCents: 15,
    stale: false,
    staleNote: "",
    variation: "v1",
    headline: "Harbor wind advisory & 24-hour warming centers open across Duluth",
    mastheadLocked: false,
    leadLocked: false,
    attestation: null,
    claimedBy: "tim",
    qaSignedBy: "Maya (#7)",
    sections: [
      { id: "short", title: "Short Answer", locked: false, body: "High winds along Canal Park prompted emergency shelters to open through Friday morning [1]." },
      { id: "asks", title: "How You Can Help", locked: false, asks: [
        { title: "Deliver hot soup & thermoses to Damiano Center, 5–8 PM", org: "Duluth Mutual Aid", quote: "\"Hot meals needed before temperatures drop.\"", live: true }
      ]},
      { id: "timeline", title: "Timeline (Dated Reports Only)", locked: false, items: [
        "Dec 10 · City opens emergency warming shelters at 4 PM (5 sources) [1]"
      ]}
    ],
    sources: [
      { n: 1, handle: "@duluth_civic", time: "10m ago", text: "Warming centers open at 4 PM downtown through Friday 9 AM." }
    ],
    logs: [
      { kind: "ok", text: "gather: fetched 18 posts (11 independent voices)" },
      { kind: "ok", text: "draft: 3 Shotgun variations passed Paperclip Strict ($0.15)" },
      { kind: "warn", text: "tim_curtain: parked durably · dashboard card live" }
    ]
  });
  state.activeRunId = id;
  render();
};

async function init() {
  const res = await fetch("/api/bootstrap");
  state.bootstrap = await res.json();
  document.getElementById("contract-pill").textContent =
    `${state.bootstrap.file} · ${state.bootstrap.digest.slice(0,19)}`;
  render();
}
init();
</script>
</body>
</html>
"##;
