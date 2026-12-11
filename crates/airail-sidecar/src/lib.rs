//! `airail-sidecar`: Clean, minimal Human-in-the-Loop Sidecar UI backed by [`QueueStore`].
//!
//! Gives 1 reviewer (e.g., Tim) or an N-person quorum pool (e.g., `pool:qa`) a calm,
//! uncluttered inbox to inspect, edit, reject, or cryptographically approve held AI actions
//! before they reach the real world.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use airail_gate::{
    random_hex_token, sha256_hex, Gate, HeldItem, HeldStatus, InMemoryQueueStore, OperatorKeypair,
    OperatorPubkey, QueueStore, Secret, SignedApproval, TrustManifest,
};
use serde::Deserialize;

struct SidecarState {
    file_name: String,
    toml_source: String,
    manifest: TrustManifest,
    store: Arc<dyn QueueStore>,
    auth_token: Secret<String>,
    signer_keypair: OperatorKeypair,
    trusted_pubkeys: Vec<OperatorPubkey>,
}

#[derive(Deserialize)]
struct ApproveBody {
    id: String,
    approver: String,
    #[serde(default)]
    signed_approval: Option<SignedApproval>,
}

#[derive(Deserialize)]
struct RejectBody {
    id: String,
    approver: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct EditBody {
    id: String,
    payload: serde_json::Value,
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

fn extract_header<'a>(headers_block: &'a str, name: &str) -> Option<&'a str> {
    for line in headers_block.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

fn check_mutation_auth(headers_block: &str, auth_token: &Secret<String>) -> Result<(), &'static str> {
    // Reject cross-origin browser CSRF requests
    if let Some(origin) = extract_header(headers_block, "origin") {
        let allowed = origin.starts_with("http://127.0.0.1:")
            || origin.starts_with("http://localhost:")
            || origin == "http://127.0.0.1"
            || origin == "http://localhost";
        if !allowed {
            return Err("cross-origin request blocked");
        }
    }
    let Some(auth) = extract_header(headers_block, "authorization") else {
        return Err("missing Authorization: Bearer <token> header");
    };
    let Some(candidate) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) else {
        return Err("Authorization header must use Bearer scheme");
    };
    if !auth_token.verify_eq_str(candidate.trim()) {
        return Err("invalid operator bearer token");
    }
    Ok(())
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<SidecarState>>) {
    let mut buf = [0u8; 32768];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let (headers_block, body) = req.split_once("\r\n\r\n").unwrap_or((req.as_ref(), ""));
    let first_line = headers_block.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or(raw_target);

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_response(&mut stream, "200 OK", "text/html; charset=utf-8", SIDECAR_HTML);
        }
        ("GET", "/api/bootstrap") => {
            let st = state.lock().unwrap();
            let card = st.manifest.render_summary_card();
            let payload = serde_json::json!({
                "file": st.file_name,
                "workflow": st.manifest.workflow,
                "digest": format!("sha256:{}", st.manifest.digest()),
                "budgetMicroUsd": st.manifest.max_budget_micro_usd,
                "auditPct": st.manifest.stratified_audit_pct,
                "declassifySites": st.manifest.allowed_declassify_sites,
                "signerPubkey": st.signer_keypair.pubkey().to_encoded(),
                "card": card,
                "source": st.toml_source,
            });
            send_response(&mut stream, "200 OK", "application/json", &payload.to_string());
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
            let store = {
                let st = state.lock().unwrap();
                if let Err(msg) = check_mutation_auth(headers_block, &st.auth_token) {
                    send_response(&mut stream, "401 Unauthorized", "application/json", &format!("{{\"error\":\"{msg}\"}}"));
                    return;
                }
                Arc::clone(&st.store)
            };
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
        ("POST", "/api/queue/edit") => {
            let store = {
                let st = state.lock().unwrap();
                if let Err(msg) = check_mutation_auth(headers_block, &st.auth_token) {
                    send_response(&mut stream, "401 Unauthorized", "application/json", &format!("{{\"error\":\"{msg}\"}}"));
                    return;
                }
                Arc::clone(&st.store)
            };
            match serde_json::from_str::<EditBody>(body) {
                Ok(req) => match store.update_payload(&req.id, req.payload) {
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
                    &format!("{{\"error\":\"invalid edit JSON: {}\"}}", json_escape(&e.to_string())),
                ),
            }
        }
        ("POST", "/api/queue/approve") => {
            let (store, trusted_pubkeys) = {
                let st = state.lock().unwrap();
                if let Err(msg) = check_mutation_auth(headers_block, &st.auth_token) {
                    send_response(&mut stream, "401 Unauthorized", "application/json", &format!("{{\"error\":\"{msg}\"}}"));
                    return;
                }
                (Arc::clone(&st.store), st.trusted_pubkeys.clone())
            };
            match serde_json::from_str::<ApproveBody>(body) {
                Ok(req) => {
                    let Some(live_item) = store.get(&req.id).ok().flatten() else {
                        send_response(&mut stream, "404 Not Found", "application/json", "{\"error\":\"held item not found\"}");
                        return;
                    };
                    let approval = match req.signed_approval {
                        Some(provided) => provided,
                        None => {
                            let st = state.lock().unwrap();
                            SignedApproval::sign(
                                &st.signer_keypair,
                                Some(&req.approver),
                                &live_item.id,
                                &live_item.capability,
                                &live_item.payload_sha256,
                                &live_item.nonce,
                            )
                        }
                    };
                    match store.record_signed_approval(&req.id, approval, &trusted_pubkeys) {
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
            let store = {
                let st = state.lock().unwrap();
                if let Err(msg) = check_mutation_auth(headers_block, &st.auth_token) {
                    send_response(&mut stream, "401 Unauthorized", "application/json", &format!("{{\"error\":\"{msg}\"}}"));
                    return;
                }
                Arc::clone(&st.store)
            };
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
        ("POST", "/api/attest") => {
            let st = state.lock().unwrap();
            if let Err(msg) = check_mutation_auth(headers_block, &st.auth_token) {
                send_response(&mut stream, "401 Unauthorized", "application/json", &format!("{{\"error\":\"{msg}\"}}"));
                return;
            }
            let digest = sha256_hex(format!("airail-attest-v2|{body}").as_bytes());
            let sig = st.signer_keypair.sign("airail-attest-v2", digest.as_bytes());
            let payload = format!(
                "{{\"attestation\":\"{}\",\"short\":\"{}\"}}",
                sig,
                &sig[..24.min(sig.len())]
            );
            send_response(&mut stream, "200 OK", "application/json", &payload);
        }
        ("POST", "/api/test-ratchet") => {
            let st = state.lock().unwrap();
            let locked = st.manifest.clone();
            let lock_str = locked.to_lockfile(&st.signer_keypair);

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
                &[st.signer_keypair.pubkey()],
            )
            .unwrap_err();
            let combined = format!("{diff_txt}\nHost Startup Check:\n  {startup_err}");
            let payload = serde_json::json!({ "blocked": true, "diff": combined });
            send_response(&mut stream, "200 OK", "application/json", &payload.to_string());
        }
        _ => send_response(&mut stream, "404 Not Found", "text/plain", "not found"),
    }
}

fn default_demo_items(manifest: &TrustManifest) -> Vec<HeldItem> {
    let wf = manifest.workflow.clone();
    vec![
        HeldItem {
            id: "hold-broadsheet-01".into(),
            workflow: wf.clone(),
            capability: "omono_publish_broadsheet".into(),
            title: "Minneapolis Relief Rollup".into(),
            reason: "irreversible".into(),
            required_approvers: vec!["tim".into()],
            needed_quorum: 1,
            signed_approvers: vec![],
            signed_approvals: vec![],
            payload: serde_json::json!({
                "kind": "broadsheet",
                "headline": "Neighborhood mutual aid networks open four weekend grocery hubs across South Minneapolis",
                "summary": "Community kitchens and church basements expanded weekday pickup hours following Friday's storm. Volunteers verified 14 active pantries with fresh produce and bilingual hotline hours.",
                "meta": "31 sources · 24 independent · $0.42 metered",
                "sources": [
                    "Southside Mutual Aid — Saturday 9 AM–1 PM distribution schedule",
                    "Twin Cities Food Rescue — Verified cold-storage intake update"
                ]
            }),
            payload_sha256: String::new(),
            nonce: String::new(),
            attestation: None,
            rejection_reason: None,
            status: HeldStatus::Pending,
        },
        HeldItem {
            id: "hold-qa-02".into(),
            workflow: wf.clone(),
            capability: "qa_factcheck_pool".into(),
            title: "Civic Aid Fact-Check Batch".into(),
            reason: "quorum_review".into(),
            required_approvers: vec!["pool:qa".into(), "maya".into(), "alex".into(), "priya".into()],
            needed_quorum: 2,
            signed_approvers: vec![],
            signed_approvals: vec![],
            payload: serde_json::json!({
                "kind": "factcheck",
                "headline": "Verify 6 shelter phone numbers and operating dates before morning send",
                "summary": "All six quotes match Root Signal captured excerpts verbatim. One listing changed Saturday hours from 10 AM to 9 AM; requires two reviewers from the QA pool before release.",
                "meta": "6 claims checked · 0 ungrounded · 0 of 2 pool signatures",
                "sources": [
                    "City Emergency Management — Shelter roster rev 14",
                    "Hennepin County Mutual Aid — Verified hotline confirmation"
                ]
            }),
            payload_sha256: String::new(),
            nonce: String::new(),
            attestation: None,
            rejection_reason: None,
            status: HeldStatus::Pending,
        },
        HeldItem {
            id: "hold-audit-03".into(),
            workflow: wf,
            capability: "rootsignal_fetch".into(),
            title: "Daily Digest · Random Audit".into(),
            reason: "stratified_audit".into(),
            required_approvers: vec!["tim".into(), "pool:qa".into()],
            needed_quorum: 1,
            signed_approvers: vec![],
            signed_approvals: vec![],
            payload: serde_json::json!({
                "kind": "audit",
                "headline": "Stratified 15% spot check on automated morning research run",
                "summary": "Selected permanently by stratified random audit (bucket 7 / 15%). Silence never approves this run — one reviewer must verify the search terms and spend receipt.",
                "meta": "3 searches · $0.18 metered · 0 private fields exited",
                "sources": [
                    "Query scope: public civic schedules (Minneapolis, MN)"
                ]
            }),
            payload_sha256: String::new(),
            nonce: String::new(),
            attestation: None,
            rejection_reason: None,
            status: HeldStatus::Pending,
        },
    ]
}

/// Launches the Sidecar UI using a pre-seeded in-memory [`QueueStore`] (for `airail dev`).
pub fn serve(
    file_name: String,
    toml_source: String,
    manifest: TrustManifest,
    signer_keypair: OperatorKeypair,
    port: u16,
) -> Result<(), String> {
    let store = Arc::new(InMemoryQueueStore::with_items(default_demo_items(&manifest)));
    serve_with_store(file_name, toml_source, manifest, store, signer_keypair, port)
}

/// Launches the Sidecar UI backed by a host-provided durable [`QueueStore`]
/// with mandatory per-session CSPRNG bearer authentication and Ed25519 approval signing.
pub fn serve_with_store(
    file_name: String,
    toml_source: String,
    manifest: TrustManifest,
    store: Arc<dyn QueueStore>,
    signer_keypair: OperatorKeypair,
    port: u16,
) -> Result<(), String> {
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("failed to bind {addr}: {e}"))?;
    let raw_token = random_hex_token(24)?;
    let mut trusted_pubkeys = manifest.parsed_operator_pubkeys().unwrap_or_default();
    let signer_pk = signer_keypair.pubkey();
    if !trusted_pubkeys.iter().any(|k| k == &signer_pk) {
        trusted_pubkeys.push(signer_pk);
    }
    println!("Air Rail Sidecar live at http://{addr}/?token={raw_token}");
    println!(
        "Loaded `{file_name}` [{}] · sha256:{} · auth=Bearer(required)",
        manifest.workflow,
        &manifest.digest()[..12]
    );
    let state = Arc::new(Mutex::new(SidecarState {
        file_name,
        toml_source,
        manifest,
        store,
        auth_token: Secret::new(raw_token),
        signer_keypair,
        trusted_pubkeys,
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
<title>Air Rail · Approvals</title>
<style>
  :root {
    --bg: #f7f7f5;
    --surface: #ffffff;
    --border: #e6e5e0;
    --border-strong: #d4d2cb;
    --ink: #171716;
    --muted: #6f6e69;
    --faint: #9b9a94;
    --green: #15803d;
    --green-bg: #eef7f1;
    --amber: #b45309;
    --amber-bg: #fef7eb;
    --red: #b91c1c;
    --red-bg: #fdf2f2;
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
    --serif: "Iowan Old Style", "Georgia", serif;
    --mono: ui-monospace, "SF Mono", Menlo, monospace;
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; }
  body {
    background: var(--bg);
    color: var(--ink);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
    display: flex;
    flex-direction: column;
    -webkit-font-smoothing: antialiased;
  }

  /* Quiet top bar */
  .topbar {
    height: 54px;
    padding: 0 24px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-shrink: 0;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 600;
    font-size: 14px;
    letter-spacing: -0.01em;
  }
  .brand-mark {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--ink);
  }
  .brand-wf {
    font-weight: 400;
    color: var(--muted);
    font-family: var(--mono);
    font-size: 12px;
  }
  .top-controls {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .reviewer-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
    color: var(--muted);
  }
  select {
    background-color: var(--bg);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 5px 10px;
    font-family: var(--sans);
    font-size: 12.5px;
    font-weight: 500;
    color: var(--ink);
    cursor: pointer;
  }
  select:focus { outline: none; border-color: var(--ink); }

  /* Two-pane workspace */
  .layout {
    flex: 1;
    display: grid;
    grid-template-columns: 280px minmax(0, 1fr);
    min-height: 0;
  }
  @media (max-width: 780px) {
    .layout { grid-template-columns: 1fr; }
    .sidebar { border-right: none; border-bottom: 1px solid var(--border); max-height: 220px; }
  }

  /* Left inbox */
  .sidebar {
    background: var(--surface);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    min-height: 0;
  }
  .sidebar-head {
    padding: 16px 18px 12px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .sidebar-title {
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
  }
  .tabs {
    display: flex;
    gap: 4px;
  }
  .tab {
    border: none;
    background: transparent;
    color: var(--muted);
    font-size: 12px;
    padding: 3px 8px;
    border-radius: 6px;
    cursor: pointer;
  }
  .tab.active {
    background: var(--bg);
    color: var(--ink);
    font-weight: 500;
  }
  .queue-list {
    flex: 1;
    overflow-y: auto;
    padding: 4px 10px 16px;
  }
  .q-item {
    padding: 11px 12px;
    border-radius: 8px;
    cursor: pointer;
    margin-bottom: 2px;
    border: 1px solid transparent;
    transition: background 0.12s ease;
  }
  .q-item:hover { background: var(--bg); }
  .q-item.active {
    background: var(--bg);
    border-color: var(--border);
  }
  .q-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .q-name {
    font-weight: 500;
    font-size: 13.5px;
    color: var(--ink);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .q-sub {
    margin-top: 3px;
    font-size: 12px;
    color: var(--muted);
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    flex-shrink: 0;
  }
  .dot.pending { background: var(--amber); }
  .dot.approved { background: var(--green); }
  .dot.rejected { background: var(--red); }

  /* Spacious main stage */
  .stage {
    overflow-y: auto;
    padding: 40px 36px 56px;
    display: flex;
    justify-content: center;
  }
  .sheet {
    width: 100%;
    max-width: 660px;
  }
  .meta-line {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--muted);
    margin-bottom: 6px;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .item-title {
    margin: 0 0 18px;
    font-size: 22px;
    font-weight: 600;
    letter-spacing: -0.02em;
    line-height: 1.25;
  }

  /* Quorum strip */
  .quorum-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 22px;
    flex-wrap: wrap;
  }
  .signers {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 12px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--muted);
  }
  .chip.signed {
    border-color: #c5e6d1;
    background: var(--green-bg);
    color: var(--green);
    font-weight: 500;
  }
  .status-badge {
    font-size: 12px;
    font-weight: 500;
    padding: 3px 10px;
    border-radius: 999px;
  }
  .status-badge.pending { background: var(--amber-bg); color: var(--amber); }
  .status-badge.approved { background: var(--green-bg); color: var(--green); }
  .status-badge.rejected { background: var(--red-bg); color: var(--red); }

  /* Single clean preview card */
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 28px 30px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.03);
  }
  .card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 16px;
    font-size: 11.5px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--faint);
    font-weight: 600;
  }
  .headline {
    font-family: var(--serif);
    font-size: 24px;
    line-height: 1.25;
    margin: 0 0 14px;
    color: var(--ink);
    font-weight: 600;
  }
  .summary {
    margin: 0 0 20px;
    font-size: 15px;
    line-height: 1.62;
    color: #343432;
  }
  .edit-input, .edit-textarea {
    width: 100%;
    font-family: var(--serif);
    font-size: 21px;
    line-height: 1.3;
    color: var(--ink);
    border: 1px solid var(--border-strong);
    border-radius: 8px;
    padding: 10px 12px;
    margin-bottom: 12px;
    background: var(--bg);
  }
  .edit-textarea {
    font-family: var(--sans);
    font-size: 14.5px;
    line-height: 1.58;
    min-height: 92px;
    resize: vertical;
  }
  .sources {
    border-top: 1px solid var(--border);
    padding-top: 14px;
    margin-top: 6px;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .source-line {
    font-size: 12.5px;
    color: var(--muted);
  }
  .card-foot {
    margin-top: 16px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
    font-size: 12px;
    color: var(--faint);
    font-family: var(--mono);
  }

  /* Calm action bar */
  .actions {
    margin-top: 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .actions-right {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-left: auto;
  }
  .btn {
    font-family: var(--sans);
    font-size: 13px;
    font-weight: 500;
    padding: 8px 14px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--ink);
    cursor: pointer;
    transition: border-color 0.12s ease, background 0.12s ease;
  }
  .btn:hover:not(:disabled) { border-color: var(--border-strong); background: var(--bg); }
  .btn.primary {
    background: var(--ink);
    color: #ffffff;
    border-color: var(--ink);
  }
  .btn.primary:hover:not(:disabled) { background: #2d2d2b; border-color: #2d2d2b; }
  .btn.ghost {
    border-color: transparent;
    background: transparent;
    color: var(--muted);
  }
  .btn.ghost:hover:not(:disabled) { color: var(--red); background: var(--red-bg); }
  .btn.sm { padding: 5px 10px; font-size: 12px; }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }

  .notice {
    margin-top: 14px;
    padding: 11px 14px;
    border-radius: 8px;
    font-size: 12.5px;
    font-family: var(--mono);
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--muted);
  }
  .notice.ok { border-color: #c5e6d1; background: var(--green-bg); color: var(--green); }
  .notice.err { border-color: #f3c6c6; background: var(--red-bg); color: var(--red); }

  /* Contract slide-over modal (out of sight until clicked) */
  .modal-bg {
    position: fixed;
    inset: 0;
    background: rgba(23, 23, 22, 0.28);
    display: none;
    align-items: center;
    justify-content: center;
    padding: 24px;
    z-index: 50;
  }
  .modal-bg.open { display: flex; }
  .modal {
    width: 100%;
    max-width: 580px;
    max-height: 82vh;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.14);
  }
  .modal-head {
    padding: 16px 20px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-weight: 600;
  }
  .modal-body {
    padding: 18px 20px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  pre {
    margin: 0;
    padding: 14px;
    border-radius: 8px;
    background: var(--bg);
    border: 1px solid var(--border);
    font-family: var(--mono);
    font-size: 12px;
    line-height: 1.5;
    overflow-x: auto;
    white-space: pre-wrap;
  }
</style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span class="brand-mark"></span>
      <span>Air Rail</span>
      <span class="brand-wf" id="wf-name">loading…</span>
    </div>
    <div class="top-controls">
      <label class="reviewer-wrap">
        <span>Acting as</span>
        <select id="reviewer-select">
          <option value="tim">Tim (Editor)</option>
          <option value="pool:qa/alex">Alex (QA Pool)</option>
          <option value="pool:qa/maya">Maya (QA Pool)</option>
          <option value="pool:qa/priya">Priya (QA Pool)</option>
        </select>
      </label>
      <button class="btn sm" id="open-contract">Contract</button>
    </div>
  </header>

  <main class="layout">
    <aside class="sidebar">
      <div class="sidebar-head">
        <span class="sidebar-title" id="queue-title">Queue</span>
        <div class="tabs">
          <button class="tab active" data-filter="pending">Pending</button>
          <button class="tab" data-filter="all">All</button>
        </div>
      </div>
      <div class="queue-list" id="queue-list"></div>
    </aside>

    <section class="stage">
      <div class="sheet" id="detail"></div>
    </section>
  </main>

  <div class="modal-bg" id="contract-modal">
    <div class="modal">
      <div class="modal-head">
        <span>Signed Trust Contract</span>
        <button class="btn sm" id="close-contract">Close</button>
      </div>
      <div class="modal-body">
        <pre id="contract-toml"></pre>
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <span style="font-size:12px;color:var(--muted)" id="contract-digest"></span>
          <button class="btn sm" id="test-ratchet-btn">Test Widened Lock Block</button>
        </div>
        <pre id="ratchet-out" style="display:none"></pre>
      </div>
    </div>
  </div>

<script>
const state = {
  bootstrap: null,
  items: [],
  selectedId: null,
  filter: "pending",
  editing: false,
  reviewer: "tim",
  flash: null,
};

function esc(s) {
  return String(s ?? "").replace(/[&<>"]/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;" }[c]));
}

function shortReviewer(id) {
  if (id.includes("/")) return id.split("/")[1];
  return id;
}

function approverAllowed(allowedList, reviewer) {
  if (!allowedList || allowedList.length === 0) return true;
  return allowedList.some(a => a === reviewer || ((a.startsWith("pool:") || a.startsWith("role:")) && reviewer.startsWith(a + "/")));
}

async function refresh() {
  const [b, q] = await Promise.all([
    fetch("/api/bootstrap").then(r => r.json()),
    fetch("/api/queue").then(r => r.json()),
  ]);
  state.bootstrap = b;
  state.items = q;
  document.getElementById("wf-name").textContent = b.workflow;
  document.getElementById("contract-toml").textContent = b.source;
  document.getElementById("contract-digest").textContent = b.digest.slice(0, 23);
  if (!state.selectedId && q.length) state.selectedId = q[0].id;
  render();
}

function render() {
  const visible = state.filter === "pending"
    ? state.items.filter(i => i.status === "pending")
    : state.items;
  const pendingCount = state.items.filter(i => i.status === "pending").length;
  document.getElementById("queue-title").textContent = `Queue · ${pendingCount}`;

  const listEl = document.getElementById("queue-list");
  listEl.innerHTML = visible.length
    ? visible.map(i => `
      <div class="q-item ${i.id === state.selectedId ? "active" : ""}" data-id="${esc(i.id)}">
        <div class="q-row">
          <span class="q-name">${esc(i.title)}</span>
          <span class="dot ${esc(i.status)}"></span>
        </div>
        <div class="q-sub">
          <span>${esc(i.capability)}</span>
          <span>${i.signed_approvers.length}/${i.needed_quorum}</span>
        </div>
      </div>`).join("")
    : `<div style="padding:18px 12px;color:var(--muted);font-size:13px;">No pending items.</div>`;

  listEl.querySelectorAll(".q-item").forEach(el => {
    el.onclick = () => {
      state.selectedId = el.dataset.id;
      state.editing = false;
      state.flash = null;
      render();
    };
  });

  const item = state.items.find(i => i.id === state.selectedId) || visible[0];
  const detailEl = document.getElementById("detail");
  if (!item) {
    detailEl.innerHTML = `<div style="color:var(--muted);padding-top:40px;">Select an item to review.</div>`;
    return;
  }
  state.selectedId = item.id;

  const p = item.payload || {};
  const canAct = approverAllowed(item.required_approvers, state.reviewer);
  const alreadySigned = item.signed_approvers.includes(state.reviewer);
  const remaining = Math.max(0, item.needed_quorum - item.signed_approvers.length);

  const signerChips = [
    ...item.signed_approvers.map(s => `<span class="chip signed">✓ ${esc(shortReviewer(s))}</span>`),
    ...Array.from({ length: remaining }, (_, idx) => `<span class="chip">Waiting (${idx + 1})</span>`),
  ].join("");

  const sourcesHtml = Array.isArray(p.sources) && p.sources.length
    ? `<div class="sources">${p.sources.map(s => `<div class="source-line">· ${esc(s)}</div>`).join("")}</div>`
    : "";

  const bodyHtml = state.editing
    ? `
      <input class="edit-input" id="edit-headline" value="${esc(p.headline || item.title)}" />
      <textarea class="edit-textarea" id="edit-summary">${esc(p.summary || "")}</textarea>
      <div style="display:flex;gap:8px;justify-content:flex-end;">
        <button class="btn sm" id="cancel-edit">Cancel</button>
        <button class="btn sm primary" id="save-edit">Save Copy</button>
      </div>`
    : `
      <h2 class="headline">${esc(p.headline || item.title)}</h2>
      <p class="summary">${esc(p.summary || "")}</p>
      ${sourcesHtml}`;

  const flashHtml = state.flash
    ? `<div class="notice ${state.flash.kind}">${esc(state.flash.text)}</div>`
    : item.status === "approved" && item.attestation
      ? `<div class="notice ok">Approved (${item.signed_approvers.length}/${item.needed_quorum}) · attestation ${esc(item.attestation.slice(0, 22))}…</div>`
      : item.status === "rejected"
        ? `<div class="notice err">Rejected${item.rejection_reason ? ` · ${esc(item.rejection_reason)}` : ""}</div>`
        : !canAct
          ? `<div class="notice">Switch reviewer in top-right — requires ${esc(item.required_approvers.join(" or "))}.</div>`
          : "";

  const approveLabel = alreadySigned
    ? `Signed (${item.signed_approvers.length}/${item.needed_quorum})`
    : item.needed_quorum > 1
      ? `Sign (${item.signed_approvers.length + 1}/${item.needed_quorum})`
      : "Approve & Sign";

  detailEl.innerHTML = `
    <div class="meta-line">
      <span>${esc(item.capability)}</span>
      <span>·</span>
      <span>${esc(item.reason)}</span>
    </div>
    <h1 class="item-title">${esc(item.title)}</h1>

    <div class="quorum-row">
      <div class="signers">${signerChips}</div>
      <span class="status-badge ${esc(item.status)}">${esc(item.status)}</span>
    </div>

    <div class="card">
      <div class="card-head">
        <span>Draft Preview</span>
        ${item.status === "pending" && !state.editing ? `<button class="btn sm" id="start-edit">Edit</button>` : ""}
      </div>
      ${bodyHtml}
      ${p.meta ? `<div class="card-foot">${esc(p.meta)}</div>` : ""}
    </div>

    ${item.status === "pending" ? `
    <div class="actions">
      <button class="btn ghost" id="reject-btn" ${!canAct ? "disabled" : ""}>Reject</button>
      <div class="actions-right">
        <button class="btn primary" id="approve-btn" ${(!canAct || alreadySigned) ? "disabled" : ""}>${esc(approveLabel)}</button>
      </div>
    </div>` : ""}

    ${flashHtml}
  `;

  const startEdit = document.getElementById("start-edit");
  if (startEdit) startEdit.onclick = () => { state.editing = true; render(); };

  const cancelEdit = document.getElementById("cancel-edit");
  if (cancelEdit) cancelEdit.onclick = () => { state.editing = false; render(); };

  const saveEdit = document.getElementById("save-edit");
  if (saveEdit) {
    saveEdit.onclick = async () => {
      const nextPayload = {
        ...p,
        headline: document.getElementById("edit-headline").value,
        summary: document.getElementById("edit-summary").value,
      };
      const authHeaders = () => {
        const h = { "Content-Type": "application/json" };
        if (window.__AIRAIL_TOKEN) h["Authorization"] = "Bearer " + window.__AIRAIL_TOKEN;
        return h;
      };
      const res = await fetch("/api/queue/edit", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ id: item.id, payload: nextPayload }),
      });
      const data = await res.json();
      if (res.ok) {
        state.editing = false;
        state.flash = { kind: "", text: "Draft updated in QueueStore." };
        await refresh();
      } else {
        state.flash = { kind: "err", text: data.error || "Failed to save." };
        render();
      }
    };
  }

  const approveBtn = document.getElementById("approve-btn");
  if (approveBtn) {
    approveBtn.onclick = async () => {
      const h = { "Content-Type": "application/json" };
      if (window.__AIRAIL_TOKEN) h["Authorization"] = "Bearer " + window.__AIRAIL_TOKEN;
      const res = await fetch("/api/queue/approve", {
        method: "POST",
        headers: h,
        body: JSON.stringify({ id: item.id, approver: state.reviewer }),
      });
      const data = await res.json();
      if (res.ok) {
        state.flash = {
          kind: "ok",
          text: data.status === "approved"
            ? `Quorum reached (${data.signed_approvers.length}/${data.needed_quorum}) · signed ${data.attestation.slice(0, 22)}…`
            : `Signature recorded (${data.signed_approvers.length}/${data.needed_quorum}) · waiting for remaining reviewer(s).`,
        };
        await refresh();
      } else {
        state.flash = { kind: "err", text: data.error || "Approval failed." };
        render();
      }
    };
  }

  const rejectBtn = document.getElementById("reject-btn");
  if (rejectBtn) {
    rejectBtn.onclick = async () => {
      const h = { "Content-Type": "application/json" };
      if (window.__AIRAIL_TOKEN) h["Authorization"] = "Bearer " + window.__AIRAIL_TOKEN;
      const res = await fetch("/api/queue/reject", {
        method: "POST",
        headers: h,
        body: JSON.stringify({ id: item.id, approver: state.reviewer, reason: "Held by reviewer" }),
      });
      const data = await res.json();
      if (res.ok) {
        state.flash = { kind: "err", text: `Rejected by ${shortReviewer(state.reviewer)}.` };
        await refresh();
      } else {
        state.flash = { kind: "err", text: data.error || "Reject failed." };
        render();
      }
    };
  }
}

document.querySelectorAll(".tab").forEach(btn => {
  btn.onclick = () => {
    document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    state.filter = btn.dataset.filter;
    render();
  };
});

document.getElementById("reviewer-select").onchange = e => {
  state.reviewer = e.target.value;
  state.flash = null;
  render();
};

const modal = document.getElementById("contract-modal");
document.getElementById("open-contract").onclick = () => modal.classList.add("open");
document.getElementById("close-contract").onclick = () => modal.classList.remove("open");
modal.onclick = e => { if (e.target === modal) modal.classList.remove("open"); };

document.getElementById("test-ratchet-btn").onclick = async () => {
  const out = document.getElementById("ratchet-out");
  out.style.display = "block";
  out.textContent = "Running fail-closed ratchet check…";
  const res = await fetch("/api/test-ratchet", { method: "POST" }).then(r => r.json());
  out.textContent = res.diff;
};

(() => {
  const params = new URLSearchParams(window.location.search);
  const tok = params.get("token");
  if (tok) {
    window.__AIRAIL_TOKEN = tok;
    params.delete("token");
    const clean = window.location.pathname + (params.toString() ? "?" + params.toString() : "");
    window.history.replaceState({}, "", clean);
  }
})();
refresh();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_endpoints_require_bearer_auth_and_reject_cross_origin() {
        let tok = Secret::new("secret-session-token-123".to_string());
        assert!(check_mutation_auth("POST /api/queue/approve HTTP/1.1\r\nHost: 127.0.0.1\r\n", &tok).is_err());
        assert!(check_mutation_auth(
            "POST /api/queue/approve HTTP/1.1\r\nAuthorization: Bearer wrong\r\n",
            &tok
        )
        .is_err());
        assert!(check_mutation_auth(
            "POST /api/queue/approve HTTP/1.1\r\nOrigin: https://evil.example\r\nAuthorization: Bearer secret-session-token-123\r\n",
            &tok
        )
        .is_err());
        assert!(check_mutation_auth(
            "POST /api/queue/approve HTTP/1.1\r\nOrigin: http://127.0.0.1:4180\r\nAuthorization: Bearer secret-session-token-123\r\n",
            &tok
        )
        .is_ok());
    }

    #[test]
    fn http_approve_rejects_unauthenticated_and_signs_authenticated_payload() {
        let kp = OperatorKeypair::generate("craig").unwrap();
        let pubkey = kp.pubkey();
        let toml = format!(
            "version = 1\nworkflow = \"sidecar-test\"\noperator_pubkeys = [\"{}\"]\n\
             [capabilities.omono_publish_broadsheet]\negress_label = \"public\"\nirreversible = true\napprovers = [\"tim\"]\nquorum = 1\n",
            pubkey.to_encoded()
        );
        let manifest = TrustManifest::from_toml(&toml).unwrap();
        let store = Arc::new(InMemoryQueueStore::with_items(default_demo_items(&manifest)));
        let token = "test-bearer-token-abc".to_string();

        let state = Arc::new(Mutex::new(SidecarState {
            file_name: "trust.toml".into(),
            toml_source: toml,
            manifest,
            store: store.clone(),
            auth_token: Secret::new(token.clone()),
            signer_keypair: kp,
            trusted_pubkeys: vec![pubkey],
        }));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let st_bg = Arc::clone(&state);
        std::thread::spawn(move || {
            for incoming in listener.incoming().take(2) {
                if let Ok(stream) = incoming {
                    handle_client(stream, Arc::clone(&st_bg));
                }
            }
        });

        // 1. Unauthenticated POST /api/queue/approve -> 401 Unauthorized
        let body = r#"{"id":"hold-broadsheet-01","approver":"tim"}"#;
        let mut s1 = TcpStream::connect(addr).unwrap();
        let req1 = format!(
            "POST /api/queue/approve HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        s1.write_all(req1.as_bytes()).unwrap();
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).unwrap();
        assert!(resp1.starts_with("HTTP/1.1 401 Unauthorized"), "expected 401, got: {resp1}");

        // 2. Authenticated POST /api/queue/approve -> 200 OK with real Ed25519 SignedApproval
        let mut s2 = TcpStream::connect(addr).unwrap();
        let req2 = format!(
            "POST /api/queue/approve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        s2.write_all(req2.as_bytes()).unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200 OK"), "expected 200, got: {resp2}");
        let item = store.get("hold-broadsheet-01").unwrap().unwrap();
        assert_eq!(item.status, HeldStatus::Approved);
        assert_eq!(item.signed_approvals.len(), 1);
        assert!(item.signed_approvals[0].signature.starts_with("ed25519sig:"));
    }
}
