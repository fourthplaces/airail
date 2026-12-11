//! `airail-sidecar`: Zero-dependency embeddable Human-in-the-Loop Sidecar UI.
//! Drives Tim's Behind-the-Curtain editor, 40-person QA pool quorum, SMS alert previews,
//! overnight stale-data refresh (preserving locked sections), live Passkey ratchet checks,
//! and cryptographic SHA-256 attestations — directly from `trust.toml` + `airail-gate`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use airail_gate::{sha256_hex, Gate, HeldItem, InMemoryQueueStore, QueueStore, TrustManifest};
use serde::Deserialize;

struct SidecarState {
    file_name: String,
    toml_source: String,
    manifest: TrustManifest,
    store: Arc<dyn QueueStore>,
}

#[derive(Deserialize)]
struct ApproveBody {
    id: String,
    approver: String,
    #[serde(default)]
    attestation: Option<String>,
}

#[derive(Deserialize)]
struct RejectBody {
    id: String,
    approver: String,
    #[serde(default)]
    reason: String,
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

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<SidecarState>>) {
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
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_response(&mut stream, "200 OK", "text/html; charset=utf-8", SIDECAR_HTML);
        }
        ("GET", "/api/bootstrap") => {
            let st = state.lock().unwrap();
            let card = st.manifest.render_summary_card();
            let payload = format!(
                "{{\"file\":\"{}\",\"workflow\":\"{}\",\"digest\":\"sha256:{}\",\"budgetMicroUsd\":{},\"auditPct\":{},\"declassifySites\":{},\"card\":\"{}\",\"source\":\"{}\"}}",
                json_escape(&st.file_name),
                json_escape(&st.manifest.workflow),
                json_escape(&st.manifest.digest()),
                st.manifest.max_budget_micro_usd,
                st.manifest.stratified_audit_pct,
                st.manifest.allowed_declassify_sites,
                json_escape(&card),
                json_escape(&st.toml_source),
            );
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        ("POST", "/api/attest") => {
            let digest = sha256_hex(format!("airail-attest-v2|{body}").as_bytes());
            let payload = format!(
                "{{\"attestation\":\"at1:{}\",\"short\":\"at1:{}\"}}",
                digest,
                &digest[..16]
            );
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        ("GET", "/api/queue") => {
            let store = Arc::clone(&state.lock().unwrap().store);
            match store.list() {
                Ok(items) => {
                    let json = serde_json::to_string(&items).unwrap_or_else(|_| "[]".into());
                    send_response(&mut stream, "200 OK", "application/json", &json);
                }
                Err(e) => send_response(
                    &mut stream,
                    "500 Internal Server Error",
                    "application/json",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                ),
            }
        }
        ("POST", "/api/queue/enqueue") => {
            let store = Arc::clone(&state.lock().unwrap().store);
            match serde_json::from_str::<HeldItem>(body) {
                Ok(item) => match store.enqueue(item) {
                    Ok(()) => send_response(&mut stream, "200 OK", "application/json", "{\"ok\":true}"),
                    Err(e) => send_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    ),
                },
                Err(e) => send_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &format!("{{\"error\":\"invalid HeldItem JSON: {}\"}}", json_escape(&e.to_string())),
                ),
            }
        }
        ("POST", "/api/queue/approve") => {
            let store = Arc::clone(&state.lock().unwrap().store);
            match serde_json::from_str::<ApproveBody>(body) {
                Ok(req) => {
                    let att = req.attestation.unwrap_or_else(|| {
                        format!(
                            "at1:{}",
                            sha256_hex(format!("airail-approve|{}|{}", req.id, req.approver).as_bytes())
                        )
                    });
                    match store.record_signature(&req.id, &req.approver, &att) {
                        Ok(updated) => {
                            let json = serde_json::to_string(&updated).unwrap_or_else(|_| "{}".into());
                            send_response(&mut stream, "200 OK", "application/json", &json);
                        }
                        Err(e) => send_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                        ),
                    }
                }
                Err(e) => send_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &format!("{{\"error\":\"invalid approve JSON: {}\"}}", json_escape(&e.to_string())),
                ),
            }
        }
        ("POST", "/api/queue/reject") => {
            let store = Arc::clone(&state.lock().unwrap().store);
            match serde_json::from_str::<RejectBody>(body) {
                Ok(req) => match store.reject(&req.id, &req.approver, &req.reason) {
                    Ok(updated) => {
                        let json = serde_json::to_string(&updated).unwrap_or_else(|_| "{}".into());
                        send_response(&mut stream, "200 OK", "application/json", &json);
                    }
                    Err(e) => send_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    ),
                },
                Err(e) => send_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &format!("{{\"error\":\"invalid reject JSON: {}\"}}", json_escape(&e.to_string())),
                ),
            }
        }
        ("POST", "/api/test-ratchet") => {
            // Live proof against `airail-gate`: simulate a coding agent widening budget 3x
            // and dropping human approval without Passkey re-signing!
            let st = state.lock().unwrap();
            let locked = st.manifest.clone();
            let lock_str = locked.to_lockfile("craig", "demo-operator-key");

            let mut rogue = locked.clone();
            rogue.max_budget_micro_usd = locked.max_budget_micro_usd.saturating_mul(3).max(5_000_000);
            rogue.stratified_audit_pct = 0;
            for cap in rogue.capabilities.values_mut() {
                if !cap.approvers.is_empty() {
                    cap.approvers.clear();
                    cap.irreversible = false;
                }
            }
            let diff_txt = rogue.render_plain_english_diff(&locked);
            let startup_err = Gate::open_fail_closed(
                &rogue.to_toml(),
                &lock_str,
                Some("demo-operator-key"),
            )
            .unwrap_err();
            let combined = format!("{diff_txt}\nHost Startup Check:\n  {startup_err}");
            let payload = format!(
                "{{\"blocked\":true,\"diff\":\"{}\"}}",
                json_escape(&combined)
            );
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        _ => send_response(&mut stream, "404 Not Found", "text/plain", "not found"),
    }
}

/// Launches the Sidecar UI using the default in-memory [`QueueStore`] (for `airail dev`).
pub fn serve(file_name: String, toml_source: String, manifest: TrustManifest, port: u16) -> Result<(), String> {
    serve_with_store(
        file_name,
        toml_source,
        manifest,
        Arc::new(InMemoryQueueStore::default()),
        port,
    )
}

/// Launches the Sidecar UI backed by a host-provided durable [`QueueStore`]
/// (e.g., Postgres / `shared::durable` in Omono so Tim's holds survive restarts across days).
pub fn serve_with_store(
    file_name: String,
    toml_source: String,
    manifest: TrustManifest,
    store: Arc<dyn QueueStore>,
    port: u16,
) -> Result<(), String> {
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("failed to bind {addr}: {e}"))?;
    println!("Air Rail Sidecar (`airail dev`) live at http://{addr}");
    println!(
        "Loaded `{file_name}` [{}] · sha256:{}",
        manifest.workflow,
        &manifest.digest()[..12]
    );
    let state = Arc::new(Mutex::new(SidecarState {
        file_name,
        toml_source,
        manifest,
        store,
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
    --font-ui: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
    --font-serif: "Iowan Old Style", "Georgia", "Times New Roman", serif;
    --font-mono: ui-monospace, "SF Mono", Menlo, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--ink);
    font-family: var(--font-ui); font-size: 13px; line-height: 1.45;
    height: 100vh; overflow: hidden; display: flex; flex-direction: column;
  }
  .topbar {
    height: 52px; padding: 0 18px; border-bottom: 1px solid var(--border);
    background: var(--panel); display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-shrink: 0;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 600; }
  .brand-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 10px rgba(62,214,181,0.6); }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px; border-radius: 999px;
    font-size: 11px; font-weight: 500; border: 1px solid var(--border); background: var(--panel-2); color: var(--muted);
  }
  .pill.green { color: var(--accent); border-color: rgba(62,214,181,0.35); background: rgba(62,214,181,0.08); }
  .pill.warn  { color: var(--warn); border-color: rgba(240,173,78,0.4); background: rgba(240,173,78,0.09); }
  .pill.danger{ color: #ff8080; border-color: rgba(232,86,86,0.45); background: rgba(232,86,86,0.12); }
  .topbar-right { display: flex; align-items: center; gap: 8px; }
  .btn {
    border: 1px solid var(--border); background: var(--panel-2); color: var(--ink);
    padding: 6px 12px; border-radius: 7px; font-size: 12px; font-weight: 500; cursor: pointer;
  }
  .btn:hover { border-color: #465066; }
  .btn.primary { background: var(--accent); color: #091310; border-color: var(--accent); font-weight: 600; }
  .btn.danger { background: rgba(232,86,86,0.14); color: #ff8e8e; border-color: rgba(232,86,86,0.4); }
  .btn.warn { background: rgba(240,173,78,0.14); color: #ffd48a; border-color: rgba(240,173,78,0.4); }
  .btn.sm { padding: 4px 8px; font-size: 11px; }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .shell { flex: 1; display: grid; grid-template-columns: 270px minmax(0, 1fr) 310px; min-height: 0; }
  @media (max-width: 1080px) { .shell { grid-template-columns: 220px minmax(0, 1fr); } .right-rail { display: none; } }
  .sidebar, .right-rail { background: var(--panel); display: flex; flex-direction: column; min-height: 0; }
  .sidebar { border-right: 1px solid var(--border); }
  .right-rail { border-left: 1px solid var(--border); }
  .section-head {
    padding: 12px 14px 8px; font-size: 11px; font-weight: 600; text-transform: uppercase;
    letter-spacing: 0.06em; color: var(--muted); display: flex; justify-content: space-between; align-items: center;
  }
  .scroll { flex: 1; overflow-y: auto; padding: 0 12px 14px; }
  .q-card {
    padding: 10px 11px; border: 1px solid var(--border); border-radius: 9px;
    background: var(--panel-2); margin-bottom: 8px; cursor: pointer;
  }
  .q-card.active { border-color: var(--accent); box-shadow: 0 0 0 1px rgba(62,214,181,0.25); }
  .q-title { font-weight: 600; font-size: 12.5px; margin-bottom: 4px; }
  .q-meta { font-size: 11px; color: var(--muted); display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
  .stage { display: flex; flex-direction: column; min-height: 0; background: #0c0e12; }
  .track-bar {
    padding: 10px 18px; border-bottom: 1px solid var(--border); background: var(--panel);
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-shrink: 0;
  }
  .stations { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .station { padding: 4px 9px; border-radius: 7px; font-size: 11.5px; border: 1px solid var(--border); background: var(--panel-2); color: var(--muted); }
  .station.done { color: var(--accent); border-color: rgba(62,214,181,0.35); }
  .station.parked { color: #ffd48a; border-color: rgba(240,173,78,0.5); background: rgba(240,173,78,0.12); font-weight: 600; }
  .station.unwound { color: #ff8e8e; border-color: rgba(232,86,86,0.45); }
  .curtain-wrap { flex: 1; overflow-y: auto; padding: 18px 24px 28px; display: flex; flex-direction: column; align-items: center; gap: 12px; }
  .banner {
    width: 100%; max-width: 760px; padding: 11px 14px; border-radius: 9px; font-size: 12.5px;
    display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; border: 1px solid;
  }
  .banner.warn { background: rgba(240,173,78,0.12); border-color: rgba(240,173,78,0.45); color: #ffe1ab; }
  .banner.danger { background: rgba(232,86,86,0.13); border-color: rgba(232,86,86,0.45); color: #ffb3b3; }
  .banner.green { background: rgba(62,214,181,0.11); border-color: rgba(62,214,181,0.4); color: #b9f5e6; }
  .curtain-toolbar { width: 100%; max-width: 760px; display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .var-tabs { display: flex; gap: 6px; }
  .var-tab { padding: 5px 10px; border-radius: 7px; border: 1px solid var(--border); background: var(--panel); color: var(--muted); font-size: 11.5px; cursor: pointer; }
  .var-tab.active { color: var(--ink); border-color: var(--accent); background: rgba(62,214,181,0.09); }
  .broadsheet {
    width: 100%; max-width: 760px; background: var(--paper); color: var(--paper-ink);
    border-radius: 8px; padding: 26px 28px; box-shadow: 0 18px 48px rgba(0,0,0,0.45); border: 1px solid #d9d1c2;
  }
  .bs-masthead {
    display: flex; justify-content: space-between; align-items: center;
    border-bottom: 2px solid var(--paper-ink); padding-bottom: 8px; margin-bottom: 14px;
    font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--paper-muted);
  }
  .bs-h1 { font-family: var(--font-serif); font-size: 26px; line-height: 1.18; margin: 0 0 16px; outline: none; border-radius: 4px; padding: 2px 4px; }
  .bs-h1:focus { background: rgba(224,90,43,0.08); }
  .bs-grid { display: grid; grid-template-columns: 1.5fr 1fr; gap: 20px; }
  .bs-grid.v2 { grid-template-columns: 1fr; }
  .bs-grid.v3 { grid-template-columns: 1fr 1.5fr; }
  .bs-card { border-top: 1px solid var(--paper-line); padding: 12px 0; }
  .bs-card-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--paper-muted); }
  .bs-mini { font-size: 10.5px; padding: 2px 6px; border-radius: 4px; border: 1px solid var(--paper-line); background: #fff; color: var(--paper-ink); cursor: pointer; }
  .bs-mini.locked { background: #181715; color: #fff; border-color: #181715; }
  .bs-ask { background: #fff; border: 1px solid var(--paper-line); border-left: 3px solid var(--omono-orange); padding: 10px 12px; border-radius: 5px; margin-bottom: 8px; }
  .bs-orange-btn { margin-top: 6px; border: none; background: var(--omono-orange); color: #fff; padding: 5px 10px; border-radius: 4px; font-size: 11.5px; font-weight: 600; }
  .bs-outline-btn { margin-top: 8px; border: 1.5px solid #181715; background: transparent; color: #181715; padding: 4px 10px; border-radius: 4px; font-size: 11.5px; font-weight: 600; }
  .bs-sidebar-box { border-top: 1px solid var(--paper-line); padding: 10px 0; font-size: 12px; color: var(--paper-muted); }
  .bs-sidebar-box h4 { margin: 0 0 6px; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--paper-ink); }
  .cite { font-family: var(--font-mono); font-size: 10px; background: #e9e1d2; padding: 1px 4px; border-radius: 3px; cursor: pointer; }
  .dock { padding: 12px 18px; border-top: 1px solid var(--border); background: var(--panel); display: flex; gap: 8px; align-items: center; }
  .dock input { flex: 1; background: #0d0f14; border: 1px solid var(--border); color: var(--ink); padding: 8px 11px; border-radius: 7px; font-size: 12.5px; }
  .sms-box { background: #101925; border: 1px solid #22354d; border-radius: 9px; padding: 10px 12px; font-size: 12px; color: #cde2fa; margin-bottom: 10px; }
  .sms-head { font-size: 10px; color: #6ca6db; text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 4px; }
  .log-item { padding: 7px 9px; border-left: 2px solid var(--border); margin-bottom: 6px; background: var(--panel-2); border-radius: 0 6px 6px 0; font-size: 11.5px; }
  .log-item.ok { border-left-color: var(--accent); }
  .log-item.warn { border-left-color: var(--warn); }
  .log-item.err { border-left-color: var(--danger); }
  .source-item { padding: 8px 10px; border: 1px solid var(--border); border-radius: 7px; background: var(--panel-2); margin-bottom: 7px; font-size: 11.5px; }
  .source-item.hi { border-color: var(--omono-orange); background: rgba(224,90,43,0.1); }
  .chaos-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; padding: 0 12px 12px; }
</style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span class="brand-dot"></span>
      <span>Air Rail Sidecar</span>
      <span class="pill green" id="contract-pill">loading trust.toml…</span>
    </div>
    <div class="topbar-right">
      <span class="pill" id="audit-pill">Stratified Audit: 10% (silence never approves)</span>
      <label style="color:var(--muted);font-size:12px;">Signed in as:</label>
      <select id="persona" class="btn">
        <option value="tim">Tim · Lead Designer (Curtain)</option>
        <option value="maya">Maya · Fact-Checker #7 (QA Pool)</option>
      </select>
      <button class="btn danger" id="btn-ratchet">Test Widened Lock Block</button>
    </div>
  </header>

  <div class="shell">
    <aside class="sidebar">
      <div class="section-head">
        <span>Behind the Curtain Queue</span>
        <button class="btn sm" id="btn-new-run">+ New Draft</button>
      </div>
      <div class="scroll" id="queue-list"></div>

      <div class="section-head" style="border-top:1px solid var(--border);padding-top:10px;">
        <span>Trust Gate Controls</span>
      </div>
      <div class="chaos-grid">
        <button class="btn sm warn" id="btn-drift">Overnight Drift</button>
        <button class="btn sm" id="btn-timeout">72h TTL Expire</button>
        <button class="btn sm" id="btn-contract">6-Line Contract</button>
        <button class="btn sm" id="btn-toml">View trust.toml</button>
      </div>
    </aside>

    <main class="stage">
      <div class="track-bar">
        <div class="stations" id="train-track"></div>
        <div style="display:flex;gap:8px;align-items:center;">
          <span class="pill" id="spend-pill">$0.45 / $2.50 metered</span>
          <span class="pill" id="round-pill">Round 1</span>
        </div>
      </div>

      <div class="curtain-wrap" id="curtain-stage">
        <div id="banner-slot"></div>
        <div class="curtain-toolbar">
          <div class="var-tabs">
            <button class="var-tab active" data-var="v1">V1 · Classic Broadsheet</button>
            <button class="var-tab" data-var="v2">V2 · Civic Single-Column</button>
            <button class="var-tab" data-var="v3">V3 · Left-Rail Digest</button>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <span class="pill green">Private&lt;T&gt; Taint Clean ✓</span>
            <span class="pill green">shared::bar Calibrated ✓</span>
            <span class="pill green">trust.lock Signed ✓</span>
          </div>
        </div>
        <article class="broadsheet" id="broadsheet-preview"></article>
      </div>

      <div class="dock">
        <input id="feedback-input" placeholder="Send note back to workflow (locked sections preserved)…" />
        <button class="btn" id="btn-revise">Send Back</button>
        <button class="btn danger" id="btn-reject">Reject &amp; Cancel</button>
        <button class="btn primary" id="btn-ship">Sign Attestation &amp; Publish</button>
      </div>
    </main>

    <aside class="right-rail">
      <div class="section-head"><span>Phone / SMS Alert Sent</span></div>
      <div style="padding:0 12px;"><div class="sms-box" id="sms-preview"></div></div>

      <div class="section-head">
        <span>Cited Root Signal Sources</span>
        <span style="font-weight:400;text-transform:none;">Click [n]</span>
      </div>
      <div style="padding:0 12px;max-height:210px;overflow-y:auto;" id="sources-list"></div>

      <div class="section-head" style="border-top:1px solid var(--border);padding-top:10px;">
        <span>shared::gate + Attest Log</span>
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
      status: "parked_tim",
      waitLabel: "Parked 14h · SMS opened",
      round: 1,
      spendMicro: 450000,
      stale: false,
      staleNote: "",
      variation: "v1",
      headline: "Winter shelter overflow and neighborhood grocery drives in Minneapolis",
      mastheadLocked: false,
      attestation: null,
      qaSignedBy: "Maya (#7)",
      sections: [
        { id: "short", title: "Short Answer", locked: false, body: "Cold snaps pushed Hennepin County shelters above 96% capacity this week [1]. Twenty-four independent neighborhood groups coordinated warm-clothing drop-offs and Saturday grocery deliveries across South Minneapolis [2][3]." },
        { id: "asks", title: "How You Can Help", locked: false, asks: [
          { title: "Drive groceries to families, Saturday 9 AM to 1 PM", org: "Powderhorn Mutual Aid · South Minneapolis", quote: "\"We need 8 heated-car drivers for 40 boxes.\"" },
          { title: "Drop off insulated coats & hand warmers, daily until 6 PM", org: "Lake Street Community Hub", quote: "\"Adult sizes L–XXL most urgent.\"" }
        ]},
        { id: "timeline", title: "Timeline (Dated Reports Only)", locked: false, items: [
          "Dec 10 · County opens 60 overflow cots at downtown warming center [1]",
          "Dec 9 · Powderhorn Mutual Aid publishes Saturday driver callout [2]"
        ]}
      ],
      sources: [
        { n: 1, handle: "@hennepin_emergency", time: "2h ago", text: "Overflow warming center at 5th Ave opens 60 additional cots through Sunday 8 AM." },
        { n: 2, handle: "@powderhorn_aid", time: "5h ago", text: "Saturday 9 AM–1 PM grocery drive needs 8 volunteer drivers." },
        { n: 3, handle: "@southside_gazette", time: "8h ago", text: "24 local orgs and outlets report coordinated coat and meal drives across wards 6–9." }
      ],
      logs: [
        { kind: "ok", text: "shared::gate: rootsignal_research metered $0.30 (Public<Query> verified)" },
        { kind: "ok", text: "shared::bar: quote-exempt style + event-aware dedup passed (0 flags)" },
        { kind: "ok", text: "qa_pool: Maya (#7) attested citations · quorum 1/2" },
        { kind: "warn", text: "irreversible capability held: parked durably in shared::durable · SMS sent to Tim" }
      ]
    },
    {
      id: "run-413",
      client: "Unplug · Sourdough at Home",
      topic: "Sourdough Starter Feeding & Peak Tracking",
      place: "Personal Space",
      status: "parked_qa",
      waitLabel: "Stratified 10% Audit · Waiting",
      round: 1,
      spendMicro: 320000,
      stale: false,
      staleNote: "",
      variation: "v1",
      headline: "Reviving a sluggish sourdough starter with rye and warm feeds",
      mastheadLocked: false,
      attestation: null,
      qaSignedBy: null,
      sections: [
        { id: "short", title: "Where It Stands", locked: false, body: "Substitute 10% to 20% rye flour and keep ambient temperatures between 74°F and 82°F so wild yeast peaks cleanly [1][2]." },
        { id: "timeline", title: "Craft Path (Learner Order)", locked: false, items: [
          "Step 1 · Starter & feeding (16 sources ready) [1]",
          "Step 2 · First loaf (22 sources ready) [2]"
        ]}
      ],
      sources: [
        { n: 1, handle: "King Arthur Baking", time: "guide", text: "Substitute 10% to 20% of your total flour with whole wheat or rye flour to wake up a sluggish starter." },
        { n: 2, handle: "The Perfect Loaf", time: "guide", text: "A mature starter thrives between 74°F and 82°F; raise ratios to 1:5:5 if it collapses early." }
      ],
      logs: [
        { kind: "ok", text: "declassify(1/1): stripped JournalNote -> standalone Public<String> topic" },
        { kind: "warn", text: "stratified_audit(10%): selected for human review (silence never counts as approval)" }
      ]
    }
  ],
  activeRunId: "run-412",
  highlightSource: null,
  banner: null,
};

function activeRun() { return state.runs.find(r => r.id === state.activeRunId) || state.runs[0]; }
function addLog(run, kind, text) { run.logs.unshift({ kind, text }); }

function render() {
  const r = activeRun();
  document.getElementById("queue-list").innerHTML = state.runs.map(x => {
    const badge = x.status === "published" ? `<span class="pill green">Published ✓</span>`
      : x.status === "unwound" ? `<span class="pill">Canceled</span>`
      : x.status === "parked_qa" ? `<span class="pill warn">QA / Audit</span>`
      : `<span class="pill warn">Tim Curtain</span>`;
    return `<div class="q-card ${x.id === state.activeRunId ? "active" : ""}" data-id="${x.id}">
      <div class="q-title">${x.topic}</div>
      <div class="q-meta">${badge} <span>${x.client}</span></div>
      <div class="q-meta" style="margin-top:4px;"><span>${x.waitLabel}</span> · <span>$${(x.spendMicro/1e6).toFixed(2)}</span></div>
    </div>`;
  }).join("");
  document.querySelectorAll(".q-card").forEach(c => {
    c.onclick = () => { state.activeRunId = c.dataset.id; state.banner = null; render(); };
  });

  const sQa = r.status === "unwound" ? "unwound" : (r.status === "parked_qa" ? "parked" : "done");
  const sTim = r.status === "unwound" ? "unwound" : (r.status === "parked_tim" ? "parked" : (r.status === "published" ? "done" : ""));
  const sPub = r.status === "published" ? "done" : (r.status === "unwound" ? "unwound" : "");
  document.getElementById("train-track").innerHTML = `
    <div class="station done">1. research ✓</div><span>→</span>
    <div class="station done">2. synthesize ✓</div><span>→</span>
    <div class="station ${sQa}">3. qa / audit ${sQa==="parked"?"⏸":sQa==="done"?"✓":""}</div><span>→</span>
    <div class="station ${sTim}">4. tim_curtain ${sTim==="parked"?"⏸":sTim==="done"?"✓":""}</div><span>→</span>
    <div class="station ${sPub}">5. irreversible publish ${sPub==="done"?"✓":""}</div>`;

  const capUsd = state.bootstrap ? (state.bootstrap.budgetMicroUsd / 1e6).toFixed(2) : "2.50";
  document.getElementById("spend-pill").textContent = `$${(r.spendMicro/1e6).toFixed(2)} / $${capUsd} metered`;
  document.getElementById("round-pill").textContent = `Round ${r.round}`;

  let bHtml = "";
  if (r.stale && r.status !== "published" && r.status !== "unwound") {
    bHtml += `<div class="banner warn"><div><strong>Upstream Data Moved:</strong> ${r.staleNote}</div>
      <button class="btn sm primary" id="btn-merge-stale">Merge (Keep Tim's Locks)</button></div>`;
  }
  if (r.status === "published") {
    bHtml += `<div class="banner green"><div><strong>Published (Irreversible)</strong> · Attestation <code>${r.attestation}</code></div></div>`;
  }
  if (state.banner) {
    bHtml += `<div class="banner ${state.banner.kind}">
      <div style="white-space:pre-wrap;font-family:${state.banner.mono ? 'var(--font-mono)' : 'inherit'};font-size:${state.banner.mono ? '11px' : '12.5px'};">${state.banner.text}</div>
      <button class="btn sm" id="btn-dismiss">Dismiss</button></div>`;
  }
  document.getElementById("banner-slot").innerHTML = bHtml;
  const mb = document.getElementById("btn-merge-stale");
  if (mb) mb.onclick = () => { r.stale = false; addLog(r, "ok", "on_stale: 3-way merge preserved locked headline & sections"); render(); };
  const db = document.getElementById("btn-dismiss");
  if (db) db.onclick = () => { state.banner = null; render(); };

  document.querySelectorAll(".var-tab").forEach(t => t.classList.toggle("active", t.dataset.var === r.variation));
  const linkCites = s => s.replace(/\[(\d+)\]/g, '<span class="cite" data-cite="$1">[$1]</span>');
  const cardsHtml = r.sections.map((sec, idx) => {
    let inner = sec.body ? `<p style="margin:0;font-size:13.5px;line-height:1.55;">${linkCites(sec.body)}</p><button class="bs-outline-btn">Show sources</button>`
      : sec.asks ? sec.asks.map(a => `<div class="bs-ask"><div style="font-weight:700;font-size:13.5px;">${a.title}</div><div style="font-size:11.5px;color:var(--paper-muted);">${a.org} · ${a.quote}</div><button class="bs-orange-btn">Help now →</button></div>`).join("")
      : `<ul style="margin:0;padding-left:18px;font-size:13px;">${sec.items.map(i => `<li style="margin-bottom:5px;">${linkCites(i)}</li>`).join("")}</ul>`;
    return `<div class="bs-card"><div class="bs-card-head"><span>${sec.title} ${sec.locked ? "· LOCKED" : ""}</span>
      <div><button class="bs-mini" data-move="up" data-idx="${idx}">↑</button>
      <button class="bs-mini" data-move="down" data-idx="${idx}">↓</button>
      <button class="bs-mini ${sec.locked ? "locked" : ""}" data-lock="${idx}">${sec.locked ? "Locked" : "Lock"}</button></div></div>${inner}</div>`;
  }).join("");
  const sideHtml = `<div><div class="bs-sidebar-box"><h4>Curtain Status</h4><div>${r.qaSignedBy ? "QA attested by " + r.qaSignedBy : "Awaiting QA / Audit"}<br/>${r.mastheadLocked ? "Masthead locked" : "Click headline to edit"}</div></div></div>`;
  const gridClass = r.variation === "v2" ? "bs-grid v2" : r.variation === "v3" ? "bs-grid v3" : "bs-grid";
  document.getElementById("broadsheet-preview").innerHTML = `
    <div class="bs-masthead"><span>${r.client} · ${r.place}</span>
      <button class="bs-mini ${r.mastheadLocked ? "locked" : ""}" id="btn-lock-head">${r.mastheadLocked ? "Masthead Locked" : "Lock Masthead"}</button></div>
    <h1 class="bs-h1" contenteditable="true" id="editable-h1">${r.headline}</h1>
    <div class="${gridClass}">${r.variation === "v3" ? sideHtml + `<div>${cardsHtml}</div>` : `<div>${cardsHtml}</div>` + sideHtml}</div>`;
  document.getElementById("editable-h1").oninput = e => { r.headline = e.target.textContent; };
  document.getElementById("btn-lock-head").onclick = () => { r.mastheadLocked = !r.mastheadLocked; render(); };
  document.querySelectorAll("[data-move]").forEach(btn => btn.onclick = () => {
    const i = Number(btn.dataset.idx), j = btn.dataset.move === "up" ? i - 1 : i + 1;
    if (j >= 0 && j < r.sections.length) { [r.sections[i], r.sections[j]] = [r.sections[j], r.sections[i]]; render(); }
  });
  document.querySelectorAll("[data-lock]").forEach(btn => btn.onclick = () => { r.sections[Number(btn.dataset.lock)].locked = !r.sections[Number(btn.dataset.lock)].locked; render(); });
  document.querySelectorAll("[data-cite]").forEach(c => c.onclick = () => { state.highlightSource = Number(c.dataset.cite); render(); });

  document.getElementById("sms-preview").innerHTML = `<div class="sms-head">SMS · ${state.persona === "tim" ? "Tim" : "QA Pool"}</div>
    <div>Air Rail Gate: "${r.topic}" ($${(r.spendMicro/1e6).toFixed(2)} metered). Tap to sign before irreversible publish → <u>gate.omono.io/c/${r.id}</u></div>`;
  document.getElementById("sources-list").innerHTML = r.sources.map(s =>
    `<div class="source-item ${state.highlightSource === s.n ? "hi" : ""}"><strong>[${s.n}] ${s.handle}</strong> (${s.time})<div>${s.text}</div></div>`).join("");
  document.getElementById("audit-log").innerHTML = r.logs.map(l => `<div class="log-item ${l.kind}">${l.text}</div>`).join("");
  const dis = r.status === "published" || r.status === "unwound";
  document.getElementById("btn-ship").disabled = dis;
  document.getElementById("btn-revise").disabled = dis;
  document.getElementById("btn-reject").disabled = dis;
}

document.querySelectorAll(".var-tab").forEach(b => b.onclick = () => { activeRun().variation = b.dataset.var; render(); });
document.getElementById("persona").onchange = e => { state.persona = e.target.value; render(); };
document.getElementById("btn-ship").onclick = async () => {
  const r = activeRun();
  if (r.stale) { state.banner = { kind: "warn", text: "Upstream basis stale — click 'Merge (Keep Tim's Locks)' first." }; render(); return; }
  const res = await fetch("/api/attest", { method: "POST", body: JSON.stringify({ run: r.id, actor: state.persona, headline: r.headline }) });
  const data = await res.json();
  if (state.persona === "maya" && r.status === "parked_qa") {
    r.qaSignedBy = "Maya (#7)"; r.status = "parked_tim"; r.waitLabel = "QA Attested · Waiting for Tim";
    addLog(r, "ok", `qa_pool: Maya signed ${data.short} -> handed off to Tim`);
  } else {
    r.attestation = data.short; r.status = "published"; r.waitLabel = "Published ✓";
    addLog(r, "ok", `shared::gate: ${state.persona} attested ${data.short} -> irreversible publish executed`);
  }
  state.banner = null; render();
};
document.getElementById("btn-revise").onclick = () => {
  const r = activeRun(); r.round += 1; r.spendMicro += 150000;
  addLog(r, "warn", `${state.persona} sent draft back ($0.15 metered; locked sections preserved)`);
  render();
};
document.getElementById("btn-reject").onclick = () => {
  const r = activeRun(); r.status = "unwound"; r.waitLabel = "Rejected · Canceled";
  addLog(r, "err", `${state.persona} rejected -> Event::ApprovalDenied emitted to Bones`); render();
};
document.getElementById("btn-drift").onclick = () => {
  const r = activeRun(); r.stale = true; r.staleNote = "Root Signal added +1 verified ask while parked.";
  addLog(r, "warn", "basis digest moved overnight -> merge_preserving_locks required"); render();
};
document.getElementById("btn-timeout").onclick = () => {
  const r = activeRun(); r.status = "unwound"; r.waitLabel = "72h TTL Expired";
  addLog(r, "warn", "72h TTL expired -> silence NEVER counts as approval -> canceled cleanly"); render();
};
document.getElementById("btn-ratchet").onclick = async () => {
  const res = await fetch("/api/test-ratchet", { method: "POST" });
  const data = await res.json();
  addLog(activeRun(), "err", "FAIL-CLOSED RATCHET: blocked widened trust.toml without Passkey signature");
  state.banner = { kind: "danger", mono: true, text: data.diff }; render();
};
document.getElementById("btn-contract").onclick = () => {
  if (state.bootstrap) { state.banner = { kind: "green", mono: true, text: state.bootstrap.card }; render(); }
};
document.getElementById("btn-toml").onclick = () => {
  if (state.bootstrap) { state.banner = { kind: "green", mono: true, text: state.bootstrap.source }; render(); }
};
document.getElementById("btn-new-run").onclick = () => {
  const id = "run-" + (414 + state.runs.length);
  state.runs.unshift({ ...structuredClone(state.runs[0]), id, status: "parked_tim", waitLabel: "Just parked · SMS pending", attestation: null, round: 1 });
  state.activeRunId = id; render();
};

async function init() {
  const res = await fetch("/api/bootstrap");
  state.bootstrap = await res.json();
  document.getElementById("contract-pill").textContent = `${state.bootstrap.file} · ${state.bootstrap.digest.slice(0,19)}`;
  document.getElementById("audit-pill").textContent = `Stratified Audit: ${state.bootstrap.auditPct}% (silence never approves)`;
  render();
}
init();
</script>
</body>
</html>
"##;
