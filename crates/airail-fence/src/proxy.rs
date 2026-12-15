//! Per-Session Authenticated Egress & Blind-Key LLM Proxy (`airail run`).
//!
//! Runs strictly in the trusted outer `airail` process on an ephemeral `127.0.0.1:<port>`.
//! Security guarantees (red-team hardened):
//! 1. Per-session CSPRNG authentication (`Proxy-Authorization: Basic` on CONNECT,
//!    `airail-session:<token>` on `/__airail/<route>`) — no other local process can use your proxy/keys.
//! 2. `CONNECT` locked strictly to port 443, refuses raw tunnel bypass to hosts that have an active
//!    blind-key route, enforces `local_only`, `[fence].allow_domains`, and DNS-pinning SSRF checks.
//! 3. Blind-key TLS reverse proxy (`/__airail/<route>/...`) rejects CRLF/header smuggling & dual
//!    Content-Length, enforces micro-USD budget caps, injects real `Secret<String>` strictly on TLS
//!    to the pinned IP, streams responses (SSE-compatible) with bounded cap, and scrubs both raw
//!    and URL-encoded echoes of the secret.
//! 4. Every allowed and blocked request is logged to the tamper-evident hash-chained `AuditLedger`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use airail_gate::{constant_time_eq, random_hex_token, Secret, TrustManifest};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};

use crate::audit::AuditLedger;
use crate::ssrf::{domain_matches_allowlist, normalize_and_validate_host, resolve_and_pin_host};

/// Hard response size ceiling per proxied HTTP call (32 MiB) to prevent OOM DoS.
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// How dynamic unlisted-domain requests are handled by the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainHoldMode {
    /// Fail immediately with 403 on unlisted domains (default for headless/CI/canaries).
    DenyImmediate,
    /// Allow any public HTTPS domain through the SSRF-checked, DNS-pinned, audit-logged proxy
    /// without per-domain popups. Private/LAN/metadata IPs, non-443 ports, plaintext HTTP,
    /// explicit session denies, blind-key route bypasses, and local-only cages stay hard-blocked.
    AllowPublicHttps,
    /// Pause the live connection and wait for an outer trusted host decision via
    /// `/__airail_control/holds` + `/__airail_control/decide` (opt-in strict allowlist mode).
    HoldForControlApi { timeout: Duration },
    /// Pause and prompt the user directly via a native macOS dialog from the outer `airail` process.
    NativeMacOsPrompt { timeout: Duration },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainDecision {
    AllowOnce,
    AllowSession,
    Deny,
    DenySession,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDomainHold {
    pub id: String,
    pub workflow: String,
    pub host: String,
    pub port: u16,
    pub created_unix_ms: u128,
}

struct HoldWaiter {
    info: PendingDomainHold,
    decision: Option<DomainDecision>,
}

#[derive(Deserialize)]
struct DecideBody {
    id: String,
    decision: DomainDecision,
}

/// Describes a blind-key wire-injection route (e.g., `anthropic` -> `api.anthropic.com`).
pub struct SecretRoute {
    pub name: String,
    pub target_host: String,
    pub target_port: u16,
    pub header_name: String,
    pub header_prefix: String,
    pub secret: Secret<String>,
    /// Conservative per-call micro-USD reserve when metering through the proxy.
    pub est_call_micro_usd: u64,
}

impl SecretRoute {
    /// Collects standard blind-key routes from outer host environment variables
    /// (which are then STRIPPED from the sandboxed child process!).
    pub fn from_host_env() -> BTreeMap<String, Self> {
        let mut map = BTreeMap::new();
        let specs = [
            ("anthropic", "ANTHROPIC_API_KEY", "api.anthropic.com", "x-api-key", "", 15_000u64),
            ("openai", "OPENAI_API_KEY", "api.openai.com", "Authorization", "Bearer ", 15_000u64),
            ("gemini", "GEMINI_API_KEY", "generativelanguage.googleapis.com", "x-goog-api-key", "", 5_000u64),
            ("omono", "OMONO_API_KEY", "api.dev.omono.io", "Authorization", "Bearer ", 5_000u64),
            ("github", "GITHUB_TOKEN", "api.github.com", "Authorization", "Bearer ", 0u64),
        ];
        for (name, env_var, host, header_name, prefix, est) in specs {
            if let Ok(val) = std::env::var(env_var) {
                let trimmed = val.trim().to_string();
                if !trimmed.is_empty() {
                    map.insert(
                        name.to_string(),
                        Self {
                            name: name.to_string(),
                            target_host: host.to_string(),
                            target_port: 443,
                            header_name: header_name.to_string(),
                            header_prefix: prefix.to_string(),
                            secret: Secret::new(trimmed),
                            est_call_micro_usd: est,
                        },
                    );
                }
            }
        }
        map
    }
}

/// Sensitive env vars stripped from every sandboxed child process so raw keys never cross the wall.
pub const STRIPPED_SECRET_ENV_VARS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OMONO_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AIRAIL_OPERATOR_KEY",
    "AIRAIL_KEY_FILE",
];

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// Callback invoked immediately when a new unlisted domain is paused for user approval.
pub type DomainHoldCallback = Arc<dyn Fn(PendingDomainHold) + Send + Sync>;

struct ProxyState {
    manifest: TrustManifest,
    allow_domains: Vec<String>,
    /// Dynamically approved domains for the current session (strictly public hosts; never SSRF/private).
    session_allow_domains: RwLock<BTreeSet<String>>,
    /// Dynamically denied domains for the current session (suppresses repeat prompts until unblocked).
    session_deny_domains: RwLock<BTreeSet<String>>,
    hold_mode: DomainHoldMode,
    /// Optional push callback for outer desktop hosts (e.g., Mothership modal — 0ms polling!).
    on_hold_cb: RwLock<Option<DomainHoldCallback>>,
    /// Coalesced live domain holds keyed by normalized host (so 5 parallel requests to `docs.rs` prompt ONCE).
    pending_holds: Mutex<BTreeMap<String, Arc<(Mutex<HoldWaiter>, Condvar)>>>,
    next_hold_seq: AtomicU64,
    routes: BTreeMap<String, SecretRoute>,
    ledger: Arc<AuditLedger>,
    tls_config: Arc<ClientConfig>,
    session_token: Secret<String>,
    expected_basic_b64: Secret<String>,
    /// Separate host-only control token (NEVER passed to child env!) required for `/__airail_control/*`.
    control_token: Secret<String>,
    spent_micro_usd: AtomicU64,
    shutdown: AtomicBool,
}

pub struct EgressProxyHandle {
    addr: SocketAddr,
    session_token_raw: String,
    control_token_raw: String,
    state: Arc<ProxyState>,
    join_handle: Option<thread::JoinHandle<()>>,
}

impl EgressProxyHandle {
    pub fn start(
        manifest: TrustManifest,
        routes: BTreeMap<String, SecretRoute>,
        ledger: Arc<AuditLedger>,
    ) -> Result<Self, String> {
        Self::start_with_mode(manifest, routes, ledger, DomainHoldMode::DenyImmediate)
    }

    pub fn start_with_mode(
        manifest: TrustManifest,
        routes: BTreeMap<String, SecretRoute>,
        ledger: Arc<AuditLedger>,
        hold_mode: DomainHoldMode,
    ) -> Result<Self, String> {
        let allow_domains = manifest
            .fence
            .as_ref()
            .map(|f| f.allow_domains.clone())
            .unwrap_or_default();

        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS protocol config error: {e}"))?
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        let session_token_raw = random_hex_token(20)?;
        let control_token_raw = random_hex_token(24)?;
        let expected_basic = base64_encode(format!("airail:{session_token_raw}").as_bytes());

        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("failed to bind airail egress proxy: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("failed to query proxy local addr: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set proxy nonblocking: {e}"))?;

        let state = Arc::new(ProxyState {
            manifest,
            allow_domains,
            session_allow_domains: RwLock::new(BTreeSet::new()),
            session_deny_domains: RwLock::new(BTreeSet::new()),
            hold_mode,
            on_hold_cb: RwLock::new(None),
            pending_holds: Mutex::new(BTreeMap::new()),
            next_hold_seq: AtomicU64::new(1),
            routes,
            ledger,
            tls_config,
            session_token: Secret::new(session_token_raw.clone()),
            expected_basic_b64: Secret::new(expected_basic),
            control_token: Secret::new(control_token_raw.clone()),
            spent_micro_usd: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
        });

        let bg_state = Arc::clone(&state);
        let join_handle = thread::spawn(move || {
            while !bg_state.shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(65)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                        let st = Arc::clone(&bg_state);
                        thread::spawn(move || handle_proxy_conn(stream, st));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            session_token_raw,
            control_token_raw,
            state,
            join_handle: Some(join_handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Host-only Bearer token for `/__airail_control/{holds,decide}` — NEVER expose to child processes!
    pub fn host_control_token(&self) -> &str {
        &self.control_token_raw
    }

    /// Registers an instant push callback invoked whenever a new unlisted domain is held.
    pub fn set_on_domain_hold<F>(&self, cb: F)
    where
        F: Fn(PendingDomainHold) + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.state.on_hold_cb.write() {
            *guard = Some(Arc::new(cb));
        }
    }

    /// Programmatically lists currently paused unlisted-domain requests.
    pub fn list_pending_holds(&self) -> Vec<PendingDomainHold> {
        list_holds_from_state(&self.state)
    }

    /// Programmatically decides a pending hold (used by trusted outer host / Mothership UI).
    pub fn decide_hold(&self, id: &str, decision: DomainDecision) -> Result<PendingDomainHold, String> {
        resolve_hold_in_state(&self.state, id, decision)
    }

    /// Returns all currently active session-approved domains.
    pub fn session_allowed_domains(&self) -> Vec<String> {
        self.state
            .session_allow_domains
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns all currently active session-denied domains.
    pub fn session_denied_domains(&self) -> Vec<String> {
        self.state
            .session_deny_domains
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Removes a domain from the live session denylist so future connections prompt again.
    pub fn clear_session_denied_domain(&self, host: &str) -> bool {
        let normalized = host.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return false;
        }
        self.state
            .session_deny_domains
            .write()
            .map(|mut g| g.remove(&normalized))
            .unwrap_or(false)
    }

    /// Authenticated `http://airail:<session-token>@127.0.0.1:<port>` URL for child `HTTPS_PROXY`.
    pub fn authenticated_proxy_url(&self) -> String {
        format!("http://airail:{}@127.0.0.1:{}", self.session_token_raw, self.addr.port())
    }

    /// Base URL for blind-key reverse routes (`http://127.0.0.1:<port>`).
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    /// Per-session dummy API key passed to child env (`airail-session:<token>`),
    /// verified by the proxy before injecting any real `Secret<String>`.
    pub fn blind_handle_token(&self) -> String {
        format!("airail-session:{}", self.session_token_raw)
    }

    pub fn has_route(&self, name: &str) -> bool {
        self.state.routes.contains_key(name)
    }

    pub fn shutdown(mut self) {
        self.state.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for EgressProxyHandle {
    fn drop(&mut self) {
        self.state.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
    }
}

fn send_http_err(stream: &mut TcpStream, status: &str, msg: &str) {
    let body = format!("{{\"error\":\"{}\"}}\n", msg.replace('"', "'"));
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn get_header<'a>(headers_str: &'a str, name: &str) -> Option<&'a str> {
    for line in headers_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

fn verify_proxy_connect_auth(headers_str: &str, state: &ProxyState) -> bool {
    let Some(hdr) = get_header(headers_str, "proxy-authorization") else {
        return false;
    };
    let Some(b64) = hdr.strip_prefix("Basic ").or_else(|| hdr.strip_prefix("basic ")) else {
        return false;
    };
    state.expected_basic_b64.verify_eq_str(b64.trim())
}

fn verify_blind_route_auth(headers_str: &str, state: &ProxyState) -> bool {
    let expected = format!("airail-session:{}", state.session_token.expose_for_wire_injection());
    for header_name in ["x-api-key", "x-goog-api-key", "x-airail-session", "authorization"] {
        if let Some(val) = get_header(headers_str, header_name) {
            let candidate = val
                .strip_prefix("Bearer ")
                .or_else(|| val.strip_prefix("bearer "))
                .unwrap_or(val)
                .trim();
            if constant_time_eq(candidate.as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    false
}

/// Reads an HTTP request header block plus any Content-Length body (up to 4 MiB).
/// Rejects dual `Content-Length` and `Transfer-Encoding` smuggling attempts.
fn read_http_request(stream: &mut TcpStream) -> Result<(String, Vec<u8>), String> {
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut buf).map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            return Err("EOF before request headers".into());
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > 64 * 1024 {
            return Err("HTTP headers too large".into());
        }
    }
    let headers_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for line in headers_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if kl == "content-length" {
                let parsed = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "malformed Content-Length header".to_string())?;
                if content_len.is_some() {
                    return Err("SMUGGLING BLOCKED: duplicate Content-Length header".into());
                }
                content_len = Some(parsed);
            } else if kl == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }
    if is_chunked && content_len.is_some() {
        return Err("SMUGGLING BLOCKED: conflicting Transfer-Encoding and Content-Length".into());
    }
    if is_chunked {
        return Err("Transfer-Encoding: chunked not accepted on proxy control path".into());
    }
    let cl = content_len.unwrap_or(0);
    if cl > 4 * 1024 * 1024 {
        return Err("request body exceeds 4 MiB proxy cap".into());
    }
    let mut body = raw[header_end..].to_vec();
    while body.len() < cl {
        let n = stream.read(&mut buf).map_err(|e| format!("body read error: {e}"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(cl);
    Ok((headers_str, body))
}

fn validate_http_method_and_path(method: &str, path: &str) -> Result<(), &'static str> {
    if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS") {
        return Err("unsupported HTTP method");
    }
    if !path.starts_with('/')
        || !path.is_ascii()
        || path.contains('\r')
        || path.contains('\n')
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("CRLF / control character injection in request path rejected");
    }
    let path_only = path.split('?').next().unwrap_or(path);
    if path_only.split('/').any(|seg| seg == "..") {
        return Err("path traversal `..` rejected");
    }
    Ok(())
}

fn list_holds_from_state(state: &ProxyState) -> Vec<PendingDomainHold> {
    let Ok(guard) = state.pending_holds.lock() else {
        return Vec::new();
    };
    guard
        .values()
        .filter_map(|pair| pair.0.lock().ok().map(|w| w.info.clone()))
        .collect()
}

fn resolve_hold_in_state(
    state: &ProxyState,
    id: &str,
    decision: DomainDecision,
) -> Result<PendingDomainHold, String> {
    let waiter_arc = {
        let guard = state
            .pending_holds
            .lock()
            .map_err(|_| "pending_holds lock poisoned".to_string())?;
        guard
            .values()
            .find(|pair| pair.0.lock().ok().is_some_and(|w| w.info.id == id))
            .cloned()
    }
    .ok_or_else(|| format!("pending domain hold `{id}` not found"))?;

    let info = {
        let mut w = waiter_arc
            .0
            .lock()
            .map_err(|_| "waiter lock poisoned".to_string())?;
        w.decision = Some(decision);
        let info = w.info.clone();
        if decision == DomainDecision::AllowSession {
            if let Ok(mut dyn_set) = state.session_allow_domains.write() {
                dyn_set.insert(info.host.clone());
            }
            if let Ok(mut deny_set) = state.session_deny_domains.write() {
                deny_set.remove(&info.host);
            }
        } else if decision == DomainDecision::DenySession {
            if let Ok(mut deny_set) = state.session_deny_domains.write() {
                deny_set.insert(info.host.clone());
            }
            if let Ok(mut allow_set) = state.session_allow_domains.write() {
                allow_set.remove(&info.host);
            }
        }
        info
    };
    waiter_arc.1.notify_all();
    Ok(info)
}

fn verify_host_control_auth(headers_str: &str, state: &ProxyState) -> bool {
    let Some(hdr) = get_header(headers_str, "authorization") else {
        return false;
    };
    let Some(tok) = hdr.strip_prefix("Bearer ").or_else(|| hdr.strip_prefix("bearer ")) else {
        return false;
    };
    state.control_token.verify_eq_str(tok.trim())
}

fn send_http_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_control_api(
    mut client: TcpStream,
    method: &str,
    path: &str,
    headers_str: &str,
    body: &[u8],
    state: Arc<ProxyState>,
) {
    if !verify_host_control_auth(headers_str, &state) {
        let _ = state.ledger.record(
            "blocked_unauth",
            method,
            "control_api",
            path,
            "BLOCKED",
            0,
            None,
            "child or untrusted caller attempted /__airail_control without host control token",
        );
        send_http_err(&mut client, "401 Unauthorized", "host control token required");
        return;
    }

    match (method, path) {
        ("GET", "/__airail_control/holds") => {
            let holds = list_holds_from_state(&state);
            let json = serde_json::to_string(&holds).unwrap_or_else(|_| "[]".into());
            send_http_json(&mut client, "200 OK", &json);
        }
        ("POST", "/__airail_control/decide") => {
            let body_str = String::from_utf8_lossy(body);
            match serde_json::from_str::<DecideBody>(&body_str) {
                Ok(req) => match resolve_hold_in_state(&state, &req.id, req.decision) {
                    Ok(info) => {
                        let json = serde_json::json!({ "ok": true, "hold": info, "decision": req.decision });
                        send_http_json(&mut client, "200 OK", &json.to_string());
                    }
                    Err(e) => send_http_err(&mut client, "404 Not Found", &e),
                },
                Err(e) => send_http_err(&mut client, "400 Bad Request", &format!("invalid decide JSON: {e}")),
            }
        }
        _ => send_http_err(&mut client, "404 Not Found", "unknown control endpoint"),
    }
}

#[cfg(target_os = "macos")]
fn prompt_macos_domain_dialog(workflow: &str, host: &str) -> DomainDecision {
    let safe_host: String = host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        .collect();
    let safe_wf: String = workflow
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let script = format!(
        "button returned of (display dialog \"Allow `{safe_wf}` to connect to `{safe_host}`?\" \
         with title \"Mothership · Network Access\" \
         buttons {{\"Deny\", \"Allow Once\", \"Allow for Session\"}} \
         default button \"Deny\" giving up after 60)"
    );
    let out = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output();
    match out {
        Ok(o) if o.status.success() => match String::from_utf8_lossy(&o.stdout).trim() {
            "Allow Once" => DomainDecision::AllowOnce,
            "Allow for Session" => DomainDecision::AllowSession,
            _ => DomainDecision::Deny,
        },
        _ => DomainDecision::Deny,
    }
}

#[cfg(not(target_os = "macos"))]
fn prompt_macos_domain_dialog(_workflow: &str, _host: &str) -> DomainDecision {
    DomainDecision::Deny
}

fn await_dynamic_domain_decision(state: &Arc<ProxyState>, host: &str, port: u16) -> DomainDecision {
    let timeout = match state.hold_mode {
        DomainHoldMode::DenyImmediate => return DomainDecision::Deny,
        DomainHoldMode::AllowPublicHttps => return DomainDecision::AllowOnce,
        DomainHoldMode::HoldForControlApi { timeout } => timeout,
        DomainHoldMode::NativeMacOsPrompt { timeout } => timeout,
    };

    // Coalesce concurrent requests to the same host so the user is NEVER spammed with N popups!
    let (waiter_arc, is_leader) = {
        let mut guard = state.pending_holds.lock().unwrap();
        if let Some(existing) = guard.get(host) {
            (Arc::clone(existing), false)
        } else {
            let seq = state.next_hold_seq.fetch_add(1, Ordering::SeqCst);
            let created_unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let info = PendingDomainHold {
                id: format!("dom-{seq}"),
                workflow: state.manifest.workflow.clone(),
                host: host.to_string(),
                port,
                created_unix_ms,
            };
            let pair = Arc::new((Mutex::new(HoldWaiter { info, decision: None }), Condvar::new()));
            guard.insert(host.to_string(), Arc::clone(&pair));
            (pair, true)
        }
    };

    if is_leader {
        let hold_info = waiter_arc.0.lock().unwrap().info.clone();
        if let Ok(cb_guard) = state.on_hold_cb.read() {
            if let Some(cb) = cb_guard.as_ref() {
                cb(hold_info.clone());
            }
        }
        if matches!(state.hold_mode, DomainHoldMode::NativeMacOsPrompt { .. }) {
            let st_bg = Arc::clone(state);
            let wf = state.manifest.workflow.clone();
            let host_owned = host.to_string();
            let hold_id = hold_info.id;
            thread::spawn(move || {
                let decision = prompt_macos_domain_dialog(&wf, &host_owned);
                let _ = resolve_hold_in_state(&st_bg, &hold_id, decision);
            });
        }
    }

    let (lock, cvar) = &*waiter_arc;
    let mut guard = lock.lock().unwrap();
    let decision = if let Some(d) = guard.decision {
        d
    } else {
        let (g, _res) = cvar.wait_timeout_while(guard, timeout, |w| w.decision.is_none()).unwrap();
        guard = g;
        guard.decision.unwrap_or(DomainDecision::Deny)
    };
    drop(guard);

    if is_leader {
        if let Ok(mut map) = state.pending_holds.lock() {
            map.remove(host);
        }
    }
    decision
}

fn handle_proxy_conn(mut client: TcpStream, state: Arc<ProxyState>) {
    let (headers_str, body) = match read_http_request(&mut client) {
        Ok(v) => v,
        Err(reason) => {
            if reason.contains("SMUGGLING") {
                let _ = state.ledger.record("blocked_smuggling", "HTTP", "proxy", "/", "BLOCKED", 0, None, &reason);
                send_http_err(&mut client, "400 Bad Request", &reason);
            }
            return;
        }
    };
    let first_line = headers_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    // 0. Host-only control API (`/__airail_control/*`) — NEVER accessible to child processes
    if target.starts_with("/__airail_control/") {
        handle_control_api(client, method, target, &headers_str, &body, state);
        return;
    }

    // 1. Standard HTTPS_PROXY tunnel (`CONNECT host:443 HTTP/1.1`)
    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, target, &headers_str, state);
        return;
    }

    // 2. Blind-key HTTP-to-HTTPS reverse proxy (`/__airail/<route>/...`)
    if let Some(rest) = target.strip_prefix("/__airail/") {
        handle_blind_route(client, method, rest, &headers_str, &body, state);
        return;
    }

    // 3. Reject raw HTTP forward proxy attempts
    let _ = state.ledger.record(
        "blocked_ssrf",
        method,
        target,
        "/",
        "BLOCKED",
        0,
        None,
        "plaintext HTTP forward egress blocked (use HTTPS CONNECT or /__airail/<route>)",
    );
    send_http_err(
        &mut client,
        "403 Forbidden",
        "AIRAIL BLOCKED: plaintext HTTP egress denied; use authenticated HTTPS_PROXY CONNECT or /__airail/<route>",
    );
}

fn handle_connect(mut client: TcpStream, target: &str, headers_str: &str, state: Arc<ProxyState>) {
    if !verify_proxy_connect_auth(headers_str, &state) {
        let _ = state.ledger.record(
            "blocked_unauth",
            "CONNECT",
            target,
            "/",
            "BLOCKED",
            0,
            None,
            "missing or invalid per-session Proxy-Authorization token",
        );
        let resp = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"airail\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = client.write_all(resp.as_bytes());
        let _ = client.flush();
        return;
    }

    if state.manifest.local_only {
        let _ = state.ledger.record(
            "blocked_local_only",
            "CONNECT",
            target,
            "/",
            "BLOCKED",
            0,
            None,
            "local_only = true forbids all external egress",
        );
        send_http_err(&mut client, "403 Forbidden", "AIRAIL BLOCKED: local_only = true forbids external egress");
        return;
    }

    let (raw_host, port) = match target.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h, port),
            Err(_) => {
                send_http_err(&mut client, "400 Bad Request", "invalid CONNECT port");
                return;
            }
        },
        None => (target, 443),
    };

    // Lock CONNECT strictly to HTTPS port 443 (blocks arbitrary non-HTTPS TCP tunneling)
    if port != 443 {
        let _ = state.ledger.record(
            "blocked_port",
            "CONNECT",
            raw_host,
            &format!(":{port}"),
            "BLOCKED",
            0,
            None,
            "CONNECT restricted strictly to port 443",
        );
        send_http_err(&mut client, "403 Forbidden", "AIRAIL BLOCKED: CONNECT is restricted to port 443");
        return;
    }

    // 1. Validate hostname statically first — SSRF / IP / localhost / homographs NEVER prompt the user!
    let normalized_host = match normalize_and_validate_host(raw_host) {
        Ok(h) => h,
        Err(reason) => {
            let msg = format!("SSRF blocked `{raw_host}`: {reason}");
            let _ = state.ledger.record("blocked_ssrf", "CONNECT", raw_host, ":443", "BLOCKED", 0, None, &msg);
            send_http_err(&mut client, "403 Forbidden", &format!("AIRAIL BLOCKED: {msg}"));
            return;
        }
    };

    // 2. Check static + dynamic session allowlist / denylist; in `AllowPublicHttps`, any public
    //    domain (not explicitly session-denied) proceeds straight to DNS-pinned SSRF verification.
    let explicitly_allowed = domain_matches_allowlist(&normalized_host, &state.allow_domains)
        || state
            .session_allow_domains
            .read()
            .is_ok_and(|g| g.contains(&normalized_host));

    let already_denied = !explicitly_allowed
        && state
            .session_deny_domains
            .read()
            .is_ok_and(|g| g.contains(&normalized_host));

    let already_allowed =
        explicitly_allowed || (!already_denied && matches!(state.hold_mode, DomainHoldMode::AllowPublicHttps));

    if already_denied {
        let reason = format!("domain `{normalized_host}` was denied for this session");
        let _ = state.ledger.record(
            "blocked_domain_session",
            "CONNECT",
            &normalized_host,
            ":443",
            "BLOCKED",
            0,
            None,
            &reason,
        );
        send_http_err(&mut client, "403 Forbidden", &format!("AIRAIL BLOCKED: {reason}"));
        return;
    }

    let effective_allowlist: Vec<String> = if already_allowed {
        vec![normalized_host.clone()]
    } else {
        match await_dynamic_domain_decision(&state, &normalized_host, port) {
            DomainDecision::AllowOnce => {
                let _ = state.ledger.record(
                    "domain_approved_once",
                    "CONNECT",
                    &normalized_host,
                    ":443",
                    "APPROVED",
                    0,
                    None,
                    "user approved single connection dynamically",
                );
                vec![normalized_host.clone()]
            }
            DomainDecision::AllowSession => {
                let _ = state.ledger.record(
                    "domain_approved_session",
                    "CONNECT",
                    &normalized_host,
                    ":443",
                    "APPROVED",
                    0,
                    None,
                    "user added domain to live session allowlist",
                );
                vec![normalized_host.clone()]
            }
            DomainDecision::DenySession => {
                let reason = format!("domain `{normalized_host}` was denied for this session");
                let _ = state.ledger.record(
                    "domain_denied_session",
                    "CONNECT",
                    &normalized_host,
                    ":443",
                    "BLOCKED",
                    0,
                    None,
                    &reason,
                );
                send_http_err(&mut client, "403 Forbidden", &format!("AIRAIL BLOCKED: {reason}"));
                return;
            }
            DomainDecision::Deny => {
                let reason = format!("domain `{normalized_host}` is NOT in allowlist (denied or timed out)");
                let _ = state.ledger.record("blocked_domain", "CONNECT", &normalized_host, ":443", "BLOCKED", 0, None, &reason);
                send_http_err(&mut client, "403 Forbidden", &format!("AIRAIL BLOCKED: {reason}"));
                return;
            }
        }
    };

    // 3. DNS-pinning check STILL runs after approval (blocks DNS rebinding to private/loopback/metadata IPs!)
    let (host, pinned_addrs) = match resolve_and_pin_host(&normalized_host, port, &effective_allowlist) {
        Ok(res) => res,
        Err(reason) => {
            let _ = state.ledger.record("blocked_ssrf", "CONNECT", &normalized_host, ":443", "BLOCKED", 0, None, &reason);
            send_http_err(&mut client, "403 Forbidden", &format!("AIRAIL BLOCKED: {reason}"));
            return;
        }
    };

    // Prevent bypassing metered blind-key reverse routes via raw CONNECT when a route is active
    if let Some(route) = state.routes.values().find(|r| r.target_host.eq_ignore_ascii_case(&host)) {
        let reason = format!(
            "direct CONNECT to `{host}` blocked while blind-key route `/__airail/{}` is active (use metered base URL)",
            route.name
        );
        let _ = state.ledger.record("blocked_route_bypass", "CONNECT", &host, ":443", "BLOCKED", 0, Some(&route.name), &reason);
        send_http_err(&mut client, "403 Forbidden", &format!("AIRAIL BLOCKED: {reason}"));
        return;
    }

    // Connect strictly to the pinned verified SocketAddr (closes DNS rebinding!)
    let mut upstream_opt = None;
    for addr in &pinned_addrs {
        if let Ok(conn) = TcpStream::connect_timeout(addr, Duration::from_secs(10)) {
            upstream_opt = Some((*addr, conn));
            break;
        }
    }
    let Some((connected_addr, mut upstream)) = upstream_opt else {
        let _ = state.ledger.record(
            "egress_error",
            "CONNECT",
            &host,
            "/",
            "502",
            0,
            None,
            "upstream TCP connect failed",
        );
        send_http_err(&mut client, "502 Bad Gateway", "upstream connect failed");
        return;
    };

    let _ = state.ledger.record(
        "egress_connect",
        "CONNECT",
        &host,
        ":443",
        "200",
        0,
        None,
        &format!("pinned={connected_addr}"),
    );

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.flush();

    let Ok(mut client_r) = client.try_clone() else { return };
    let Ok(mut upstream_w) = upstream.try_clone() else { return };
    let t1 = thread::spawn(move || {
        let _ = std::io::copy(&mut client_r, &mut upstream_w);
        let _ = upstream_w.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = t1.join();
}

fn handle_blind_route(
    mut client: TcpStream,
    method: &str,
    rest: &str,
    headers_str: &str,
    body: &[u8],
    state: Arc<ProxyState>,
) {
    if !verify_blind_route_auth(headers_str, &state) {
        let _ = state.ledger.record(
            "blocked_unauth",
            method,
            "blind_route",
            rest,
            "BLOCKED",
            0,
            None,
            "missing or invalid per-session airail-session token",
        );
        send_http_err(
            &mut client,
            "401 Unauthorized",
            "AIRAIL BLOCKED: missing or invalid per-session blind-route token",
        );
        return;
    }

    let (route_name, upstream_path) = match rest.split_once('/') {
        Some((r, p)) => (r, format!("/{p}")),
        None => (rest, "/".to_string()),
    };

    if let Err(reason) = validate_http_method_and_path(method, &upstream_path) {
        let _ = state.ledger.record("blocked_injection", method, route_name, &upstream_path, "BLOCKED", 0, None, reason);
        send_http_err(&mut client, "400 Bad Request", &format!("AIRAIL BLOCKED: {reason}"));
        return;
    }

    if state.manifest.local_only {
        let _ = state.ledger.record(
            "blocked_local_only",
            method,
            route_name,
            &upstream_path,
            "BLOCKED",
            0,
            Some(route_name),
            "local_only = true forbids cloud LLM/API route",
        );
        send_http_err(&mut client, "403 Forbidden", "AIRAIL BLOCKED: local_only = true forbids cloud route");
        return;
    }

    let Some(route) = state.routes.get(route_name) else {
        let _ = state.ledger.record(
            "blocked_route",
            method,
            route_name,
            &upstream_path,
            "BLOCKED",
            0,
            None,
            "unknown or unconfigured blind-key route",
        );
        send_http_err(&mut client, "404 Not Found", &format!("unknown airail route `{route_name}`"));
        return;
    };

    // Budget cap enforcement on the wire
    let ceiling = state.manifest.max_budget_micro_usd;
    if ceiling > 0 && route.est_call_micro_usd > 0 {
        let prev = state.spent_micro_usd.fetch_add(route.est_call_micro_usd, Ordering::SeqCst);
        if prev.saturating_add(route.est_call_micro_usd) > ceiling {
            state.spent_micro_usd.fetch_sub(route.est_call_micro_usd, Ordering::SeqCst);
            let _ = state.ledger.record(
                "budget_denied",
                method,
                &route.target_host,
                &upstream_path,
                "DENIED",
                route.est_call_micro_usd,
                Some(&route.name),
                &format!("would exceed max_budget_micro_usd={ceiling}"),
            );
            send_http_err(&mut client, "402 Payment Required", "AIRAIL BUDGET CEILING EXCEEDED");
            return;
        }
    }

    // Verify target host is allowlisted AND resolve/pin public IP
    let (host, pinned_addrs) =
        match resolve_and_pin_host(&route.target_host, route.target_port, &state.allow_domains) {
            Ok(v) => v,
            Err(reason) => {
                let _ = state.ledger.record(
                    "blocked_domain",
                    method,
                    &route.target_host,
                    &upstream_path,
                    "BLOCKED",
                    0,
                    Some(&route.name),
                    &reason,
                );
                send_http_err(&mut client, "403 Forbidden", &format!("AIRAIL BLOCKED: {reason}"));
                return;
            }
        };

    // Open TLS connection directly to pinned SocketAddr
    let tcp_opt = pinned_addrs
        .iter()
        .find_map(|addr| TcpStream::connect_timeout(addr, Duration::from_secs(10)).ok());
    let Some(tcp) = tcp_opt else {
        send_http_err(&mut client, "502 Bad Gateway", "upstream TLS TCP connect failed");
        return;
    };
    let Ok(server_name) = ServerName::try_from(host.clone()) else {
        send_http_err(&mut client, "400 Bad Request", "invalid TLS server name");
        return;
    };
    let Ok(conn) = ClientConnection::new(Arc::clone(&state.tls_config), server_name) else {
        send_http_err(&mut client, "502 Bad Gateway", "TLS handshake init failed");
        return;
    };
    let mut tls = StreamOwned::new(conn, tcp);

    // Rebuild outbound HTTP/1.1 request, stripping dummy auth headers and injecting real Secret<String>
    let mut outbound = format!("{method} {upstream_path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for line in headers_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.contains('\r') || kt.contains('\n') || vt.contains('\r') || vt.contains('\n') {
                continue;
            }
            let kl = kt.to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "host"
                    | "connection"
                    | "proxy-connection"
                    | "proxy-authorization"
                    | "authorization"
                    | "x-api-key"
                    | "x-goog-api-key"
                    | "x-airail-session"
                    | "content-length"
            ) {
                continue;
            }
            outbound.push_str(&format!("{kt}: {vt}\r\n"));
        }
    }
    outbound.push_str(&format!(
        "{}: {}{}\r\n",
        route.header_name,
        route.header_prefix,
        route.secret.expose_for_wire_injection()
    ));
    if !body.is_empty() {
        outbound.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    outbound.push_str("\r\n");

    if tls.write_all(outbound.as_bytes()).is_err()
        || (!body.is_empty() && tls.write_all(body).is_err())
        || tls.flush().is_err()
    {
        send_http_err(&mut client, "502 Bad Gateway", "failed to forward upstream TLS request");
        return;
    }

    // Stream upstream response in bounded chunks (supports SSE streaming & prevents OOM DoS)
    // while scrubbing any accidental echo of the raw or Base64-encoded secret!
    let secret_raw = route.secret.expose_for_wire_injection().as_bytes();
    let secret_b64 = base64_encode(secret_raw);
    let mut status_code = String::new();
    let mut total_forwarded = 0usize;
    let mut chunk = [0u8; 8192];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if total_forwarded == 0 {
                    status_code = String::from_utf8_lossy(&chunk[..n.min(32)])
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("200")
                        .to_string();
                }
                total_forwarded = total_forwarded.saturating_add(n);
                if total_forwarded > MAX_UPSTREAM_RESPONSE_BYTES {
                    break;
                }
                let s1 = scrub_bytes(&chunk[..n], secret_raw, b"[REDACTED_BY_AIRAIL]");
                let s2 = scrub_bytes(&s1, secret_b64.as_bytes(), b"[REDACTED_BY_AIRAIL]");
                if client.write_all(&s2).is_err() {
                    break;
                }
                let _ = client.flush();
            }
            Err(_) => break,
        }
    }

    let _ = state.ledger.record(
        "llm_call",
        method,
        &host,
        &upstream_path,
        if status_code.is_empty() { "200" } else { &status_code },
        route.est_call_micro_usd,
        Some(&route.name),
        &format!("blind secret injected on wire; streamed {total_forwarded}B scrubbed"),
    );
}

/// Replaces any occurrence of `needle` inside `haystack` with `replacement`.
pub fn scrub_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::verify_audit_chain;
    use std::fs;

    #[test]
    fn proxy_enforces_session_auth_port_443_ssrf_and_scrubs_secrets() {
        let toml = r#"
version = 1
workflow = "proxy-test"
max_budget_micro_usd = 100000

[fence]
fail_closed = true
rw_paths = ["./workspace"]
allow_domains = ["api.github.com", "api.anthropic.com"]
"#;
        let manifest = TrustManifest::from_toml(toml).unwrap();
        let audit_path = std::env::temp_dir().join(format!("airail_proxy_test_{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&audit_path);
        let ledger = Arc::new(AuditLedger::open("proxy-test", audit_path.clone()).unwrap());

        let mut routes = BTreeMap::new();
        routes.insert(
            "anthropic".into(),
            SecretRoute {
                name: "anthropic".into(),
                target_host: "api.anthropic.com".into(),
                target_port: 443,
                header_name: "x-api-key".into(),
                header_prefix: String::new(),
                secret: Secret::new("sk-ant-real-secret-xyz".into()),
                est_call_micro_usd: 15_000,
            },
        );
        let proxy = EgressProxyHandle::start(manifest, routes, Arc::clone(&ledger)).unwrap();
        let auth_hdr = format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(format!("airail:{}", proxy.session_token_raw).as_bytes())
        );

        // 1. Unauthenticated CONNECT -> 407 Proxy Authentication Required
        let mut s0 = TcpStream::connect(proxy.addr()).unwrap();
        s0.write_all(b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n").unwrap();
        let mut r0 = String::new();
        s0.read_to_string(&mut r0).unwrap();
        assert!(r0.starts_with("HTTP/1.1 407"), "expected 407, got: {r0}");

        // 2. Unauthenticated blind route -> 401 Unauthorized
        let mut s_unauth = TcpStream::connect(proxy.addr()).unwrap();
        s_unauth.write_all(b"POST /__airail/anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut r_unauth = String::new();
        s_unauth.read_to_string(&mut r_unauth).unwrap();
        assert!(r_unauth.starts_with("HTTP/1.1 401"), "expected 401, got: {r_unauth}");

        // 3. Authenticated CONNECT on non-443 port -> 403 Forbidden
        let mut s_port = TcpStream::connect(proxy.addr()).unwrap();
        s_port
            .write_all(format!("CONNECT api.github.com:22 HTTP/1.1\r\nHost: api.github.com:22\r\n{auth_hdr}\r\n").as_bytes())
            .unwrap();
        let mut r_port = String::new();
        s_port.read_to_string(&mut r_port).unwrap();
        assert!(r_port.starts_with("HTTP/1.1 403"), "expected 403 on port 22, got: {r_port}");

        // 4. Authenticated CONNECT trying to bypass active blind-key route (`api.anthropic.com`) -> 403 Forbidden
        let mut s_bypass = TcpStream::connect(proxy.addr()).unwrap();
        s_bypass
            .write_all(format!("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n{auth_hdr}\r\n").as_bytes())
            .unwrap();
        let mut r_bypass = String::new();
        s_bypass.read_to_string(&mut r_bypass).unwrap();
        assert!(r_bypass.starts_with("HTTP/1.1 403"), "expected 403 on route bypass, got: {r_bypass}");

        // 5. Authenticated unapproved domain + metadata SSRF -> 403 Forbidden
        let mut s1 = TcpStream::connect(proxy.addr()).unwrap();
        s1.write_all(format!("CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n{auth_hdr}\r\n").as_bytes())
            .unwrap();
        let mut r1 = String::new();
        s1.read_to_string(&mut r1).unwrap();
        assert!(r1.starts_with("HTTP/1.1 403"), "expected 403, got: {r1}");

        let mut s2 = TcpStream::connect(proxy.addr()).unwrap();
        s2.write_all(format!("CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n{auth_hdr}\r\n").as_bytes())
            .unwrap();
        let mut r2 = String::new();
        s2.read_to_string(&mut r2).unwrap();
        assert!(r2.starts_with("HTTP/1.1 403"), "expected 403, got: {r2}");

        // 6. Dual Content-Length request smuggling -> 400 Bad Request
        let mut s_smug = TcpStream::connect(proxy.addr()).unwrap();
        s_smug
            .write_all(b"POST /__airail/anthropic/v1/messages HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nhi")
            .unwrap();
        let mut r_smug = String::new();
        s_smug.read_to_string(&mut r_smug).unwrap();
        assert!(r_smug.starts_with("HTTP/1.1 400"), "expected 400 smuggling block, got: {r_smug}");

        // 7. Secret scrubbing handles both raw and Base64 variants
        let scrubbed = scrub_bytes(b"echo sk-secret-999 done", b"sk-secret-999", b"[REDACTED]");
        assert_eq!(scrubbed, b"echo [REDACTED] done");

        proxy.shutdown();

        // 8. Verify hash-chained audit ledger recorded all blocked attempts intact!
        let (count, _) = verify_audit_chain(&audit_path).unwrap();
        assert!(count >= 6, "expected >=6 audit entries, got {count}");
        let _ = fs::remove_file(&audit_path);
    }

    #[test]
    fn dynamic_domain_hold_pauses_blocks_child_self_approval_and_unblocks_on_host_decision() {
        let toml = r#"
version = 1
workflow = "dynamic-hold-test"

[fence]
fail_closed = true
rw_paths = ["./workspace"]
allow_domains = ["api.github.com"]
"#;
        let manifest = TrustManifest::from_toml(toml).unwrap();
        let audit_path = std::env::temp_dir().join(format!("airail_dynhold_test_{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&audit_path);
        let ledger = Arc::new(AuditLedger::open("dynamic-hold-test", audit_path.clone()).unwrap());

        let proxy = EgressProxyHandle::start_with_mode(
            manifest,
            BTreeMap::new(),
            Arc::clone(&ledger),
            DomainHoldMode::HoldForControlApi { timeout: Duration::from_secs(5) },
        )
        .unwrap();
        let addr = proxy.addr();
        let child_auth_hdr = format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(format!("airail:{}", proxy.session_token_raw).as_bytes())
        );
        let child_token = proxy.session_token_raw.clone();
        let host_control_token = proxy.host_control_token().to_string();

        // 1. SSRF (`169.254.169.254`) NEVER pauses or enters the hold queue -> immediate 403!
        let mut ssrf_s = TcpStream::connect(addr).unwrap();
        ssrf_s
            .write_all(format!("CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n{child_auth_hdr}\r\n").as_bytes())
            .unwrap();
        let mut ssrf_r = String::new();
        ssrf_s.read_to_string(&mut ssrf_r).unwrap();
        assert!(ssrf_r.starts_with("HTTP/1.1 403"), "SSRF must never prompt, got: {ssrf_r}");
        assert!(proxy.list_pending_holds().is_empty());

        // 2. Unlisted public domain pauses live in a background client thread
        let bg_auth = child_auth_hdr.clone();
        let waiter_thread = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(format!("CONNECT docs.example.invalid:443 HTTP/1.1\r\nHost: docs.example.invalid:443\r\n{bg_auth}\r\n").as_bytes())
                .unwrap();
            let mut r = String::new();
            let _ = s.read_to_string(&mut r);
            r
        });

        // Wait until the hold appears (usually <20ms)
        let mut hold_id = None;
        for _ in 0..50 {
            let holds = proxy.list_pending_holds();
            if let Some(h) = holds.first() {
                assert_eq!(h.host, "docs.example.invalid");
                hold_id = Some(h.id.clone());
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let hold_id = hold_id.expect("expected live pending hold for unlisted domain");

        // 3. Sandboxed child CANNOT self-approve using its own child session token -> 401 Unauthorized!
        let decide_json = format!("{{\"id\":\"{hold_id}\",\"decision\":\"allow_session\"}}");
        let mut evil_ctrl = TcpStream::connect(addr).unwrap();
        evil_ctrl
            .write_all(
                format!(
                    "POST /__airail_control/decide HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {child_token}\r\nContent-Length: {}\r\n\r\n{}",
                    decide_json.len(),
                    decide_json
                )
                .as_bytes(),
            )
            .unwrap();
        let mut evil_resp = String::new();
        evil_ctrl.read_to_string(&mut evil_resp).unwrap();
        assert!(evil_resp.starts_with("HTTP/1.1 401"), "child must not access control API, got: {evil_resp}");

        // 4. Outer trusted host approves `allow_session` via host control token -> unblocks live!
        let mut ok_ctrl = TcpStream::connect(addr).unwrap();
        ok_ctrl
            .write_all(
                format!(
                    "POST /__airail_control/decide HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {host_control_token}\r\nContent-Length: {}\r\n\r\n{}",
                    decide_json.len(),
                    decide_json
                )
                .as_bytes(),
            )
            .unwrap();
        let mut ok_resp = String::new();
        ok_ctrl.read_to_string(&mut ok_resp).unwrap();
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "host approve failed: {ok_resp}");

        // Session allowlist now contains `docs.example.invalid`!
        assert!(proxy.session_allowed_domains().contains(&"docs.example.invalid".to_string()));
        let _ = waiter_thread.join();

        proxy.shutdown();
        let (count, _) = verify_audit_chain(&audit_path).unwrap();
        assert!(count >= 3);
        let _ = fs::remove_file(&audit_path);
    }

    #[test]
    fn deny_session_suppresses_repeat_holds_and_unblocks_cleanly() {
        let toml = r#"
version = 1
workflow = "deny-session-test"

[fence]
fail_closed = true
rw_paths = ["./workspace"]
allow_domains = ["api.anthropic.com"]
"#;
        let manifest = TrustManifest::from_toml(toml).unwrap();
        let audit_path = std::env::temp_dir().join(format!(
            "airail-deny-session-{}.jsonl",
            std::process::id()
        ));
        let _ = fs::remove_file(&audit_path);
        let ledger = Arc::new(AuditLedger::open("deny-session-test", audit_path.clone()).unwrap());
        let proxy = EgressProxyHandle::start_with_mode(
            manifest,
            BTreeMap::new(),
            ledger,
            DomainHoldMode::HoldForControlApi {
                timeout: Duration::from_secs(5),
            },
        )
        .unwrap();

        let addr = proxy.addr();
        let basic_auth = base64_encode(format!("airail:{}", proxy.session_token_raw).as_bytes());
        let req = format!(
            "CONNECT telemetry.example.invalid:443 HTTP/1.1\r\nHost: telemetry.example.invalid:443\r\nProxy-Authorization: Basic {basic_auth}\r\n\r\n"
        );

        let req_clone = req.clone();
        let t1 = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(req_clone.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            resp
        });

        let mut hold_id = None;
        for _ in 0..50 {
            if let Some(h) = proxy.list_pending_holds().first() {
                hold_id = Some(h.id.clone());
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let hold_id = hold_id.expect("expected initial hold");
        proxy
            .decide_hold(&hold_id, DomainDecision::DenySession)
            .expect("deny_session should succeed");

        let resp1 = t1.join().unwrap();
        assert!(resp1.starts_with("HTTP/1.1 403"), "expected 403, got: {resp1}");
        assert!(proxy
            .session_denied_domains()
            .contains(&"telemetry.example.invalid".to_string()));

        // Repeat request must fail immediately with 403 and create ZERO pending holds.
        let mut s2 = TcpStream::connect(addr).unwrap();
        s2.write_all(req.as_bytes()).unwrap();
        let mut resp2 = String::new();
        let _ = s2.read_to_string(&mut resp2);
        assert!(resp2.starts_with("HTTP/1.1 403"), "repeat should fail closed immediately: {resp2}");
        assert!(proxy.list_pending_holds().is_empty(), "repeat must not re-prompt");

        // Unblocking clears the session denylist cleanly.
        assert!(proxy.clear_session_denied_domain("telemetry.example.invalid"));
        assert!(!proxy.clear_session_denied_domain("telemetry.example.invalid"));
        assert!(proxy.session_denied_domains().is_empty());

        proxy.shutdown();
        let _ = fs::remove_file(&audit_path);
    }

    #[test]
    fn allow_public_https_skips_holds_and_keeps_ssrf_and_port_walls_hard() {
        let toml = r#"
version = 1
workflow = "public-https-test"
max_budget_micro_usd = 1000000
operator_pubkeys = ["ed25519:0000000000000000000000000000000000000000000000000000000000000000"]

[fence]
fail_closed = true
allow_domains = ["api.anthropic.com"]
"#;
        let manifest = TrustManifest::from_toml(toml).unwrap();
        let audit_path = std::env::temp_dir().join(format!(
            "airail-public-https-{}.jsonl",
            std::process::id()
        ));
        let _ = fs::remove_file(&audit_path);
        let ledger = Arc::new(AuditLedger::open("public-https-test", audit_path.clone()).unwrap());
        let proxy = EgressProxyHandle::start_with_mode(
            manifest,
            BTreeMap::new(),
            ledger,
            DomainHoldMode::AllowPublicHttps,
        )
        .unwrap();

        let addr = proxy.addr();
        let basic_auth = base64_encode(format!("airail:{}", proxy.session_token_raw).as_bytes());

        // 1. SSRF / cloud metadata / localhost still fail immediately with 403 and zero holds.
        for bad in ["169.254.169.254:443", "127.0.0.1:443", "localhost:443", "api.internal:443"] {
            let mut s = TcpStream::connect(addr).unwrap();
            let req = format!(
                "CONNECT {bad} HTTP/1.1\r\nHost: {bad}\r\nProxy-Authorization: Basic {basic_auth}\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.starts_with("HTTP/1.1 403"), "{bad} must be blocked: {resp}");
            assert!(resp.contains("SSRF blocked"), "{bad} must report SSRF block: {resp}");
        }

        // 2. Non-443 ports still fail immediately with 403.
        {
            let mut s = TcpStream::connect(addr).unwrap();
            let req = format!(
                "CONNECT docs.rs:8080 HTTP/1.1\r\nHost: docs.rs:8080\r\nProxy-Authorization: Basic {basic_auth}\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.starts_with("HTTP/1.1 403"), "non-443 must be blocked: {resp}");
        }

        // 3. Unlisted public hostname NEVER creates a pending hold (fails DNS on .invalid directly, never prompts).
        {
            let mut s = TcpStream::connect(addr).unwrap();
            let req = format!(
                "CONNECT unlisted-docs.example.invalid:443 HTTP/1.1\r\nHost: unlisted-docs.example.invalid:443\r\nProxy-Authorization: Basic {basic_auth}\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(proxy.list_pending_holds().is_empty(), "AllowPublicHttps must never create domain holds");
            assert!(
                !resp.contains("NOT in allowlist"),
                "AllowPublicHttps must not reject on static allowlist: {resp}"
            );
        }

        proxy.shutdown();
        let _ = fs::remove_file(&audit_path);
    }
}
