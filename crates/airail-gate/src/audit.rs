//! Tamper-evident, hash-chained JSONL AI & Egress Audit Ledger ("Black-Box Flight Recorder").
//!
//! Usable directly by Omono, Root Signal, Mothership, or any Rust service via `airail-gate`.
//! Every LLM call, allowed/blocked outbound request, blind secret injection, spend meter charge,
//! and fenced process spawn/exit is appended and chained with:
//! `entry_hash = sha256(prev_hash | seq | ts | workflow | event | ...)`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::sha256_hex;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts_unix_ms: u128,
    pub workflow: String,
    pub event: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: String,
    pub est_micro_usd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_handle: Option<String>,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSummary {
    pub workflow: String,
    pub log_path: String,
    pub total_events: u64,
    pub blocked_events: u64,
    pub metered_micro_usd: u64,
    pub tip_hash: String,
}

impl AuditEntry {
    #[allow(clippy::too_many_arguments)]
    fn compute_hash(
        prev_hash: &str,
        seq: u64,
        ts_unix_ms: u128,
        workflow: &str,
        event: &str,
        method: &str,
        host: &str,
        path: &str,
        status: &str,
        est_micro_usd: u64,
        secret_handle: Option<&str>,
        detail: &str,
    ) -> String {
        let canonical = format!(
            "{prev_hash}|{seq}|{ts_unix_ms}|{workflow}|{event}|{method}|{host}|{path}|{status}|{est_micro_usd}|{}|{detail}",
            secret_handle.unwrap_or("")
        );
        sha256_hex(canonical.as_bytes())
    }
}

struct LedgerInner {
    seq: u64,
    last_hash: String,
    total_micro_usd: u64,
    blocked_count: u64,
}

pub struct AuditLedger {
    workflow: String,
    path: PathBuf,
    inner: Mutex<LedgerInner>,
}

impl AuditLedger {
    pub fn open(workflow: impl Into<String>, path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create audit log dir `{}`: {e}", parent.display()))?;
        }
        let mut seq = 0u64;
        let mut last_hash = GENESIS_HASH.to_string();
        if path.exists() {
            let existing = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read existing audit log `{}`: {e}", path.display()))?;
            for line in existing.lines().filter(|l| !l.trim().is_empty()) {
                let entry: AuditEntry = serde_json::from_str(line)
                    .map_err(|e| format!("corrupt existing audit entry: {e}"))?;
                seq = entry.seq;
                last_hash = entry.entry_hash;
            }
        }
        Ok(Self {
            workflow: workflow.into(),
            path,
            inner: Mutex::new(LedgerInner {
                seq,
                last_hash,
                total_micro_usd: 0,
                blocked_count: 0,
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        event: &str,
        method: &str,
        host: &str,
        path: &str,
        status: &str,
        est_micro_usd: u64,
        secret_handle: Option<&str>,
        detail: &str,
    ) -> Result<AuditEntry, String> {
        let mut guard = self.inner.lock().map_err(|_| "audit ledger lock poisoned".to_string())?;
        let next_seq = guard.seq + 1;
        let ts_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let prev_hash = guard.last_hash.clone();
        let entry_hash = AuditEntry::compute_hash(
            &prev_hash,
            next_seq,
            ts_unix_ms,
            &self.workflow,
            event,
            method,
            host,
            path,
            status,
            est_micro_usd,
            secret_handle,
            detail,
        );
        let entry = AuditEntry {
            seq: next_seq,
            ts_unix_ms,
            workflow: self.workflow.clone(),
            event: event.to_string(),
            method: method.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            status: status.to_string(),
            est_micro_usd,
            secret_handle: secret_handle.map(|s| s.to_string()),
            detail: detail.to_string(),
            prev_hash,
            entry_hash: entry_hash.clone(),
        };
        let line = serde_json::to_string(&entry).map_err(|e| format!("serialize audit entry: {e}"))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("failed to open audit log `{}`: {e}", self.path.display()))?;
        writeln!(file, "{line}")
            .map_err(|e| format!("failed to append audit log `{}`: {e}", self.path.display()))?;

        guard.seq = next_seq;
        guard.last_hash = entry_hash;
        guard.total_micro_usd = guard.total_micro_usd.saturating_add(est_micro_usd);
        if event.starts_with("blocked_") || status == "BLOCKED" || status == "DENIED" {
            guard.blocked_count += 1;
        }
        Ok(entry)
    }

    pub fn summary(&self) -> (u64, u64, u64, String) {
        let g = self.inner.lock().unwrap();
        (g.seq, g.blocked_count, g.total_micro_usd, g.last_hash.clone())
    }

    pub fn summary_struct(&self) -> AuditSummary {
        let g = self.inner.lock().unwrap();
        AuditSummary {
            workflow: self.workflow.clone(),
            log_path: self.path.display().to_string(),
            total_events: g.seq,
            blocked_events: g.blocked_count,
            metered_micro_usd: g.total_micro_usd,
            tip_hash: g.last_hash.clone(),
        }
    }

    pub fn recent_entries(&self, limit: usize) -> Vec<AuditEntry> {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        let mut items: Vec<AuditEntry> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        if items.len() > limit {
            items = items.split_off(items.len() - limit);
        }
        items
    }
}

/// Cryptographically verifies the entire hash chain of a JSONL audit ledger file.
pub fn verify_audit_chain(path: &Path) -> Result<(usize, String), String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read audit log `{}`: {e}", path.display()))?;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq = 0u64;
    let mut count = 0usize;
    for (idx, line) in raw.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        let entry: AuditEntry = serde_json::from_str(line)
            .map_err(|e| format!("corrupt JSON on line {}: {e}", idx + 1))?;
        expected_seq += 1;
        if entry.seq != expected_seq {
            return Err(format!(
                "TAMPERED AUDIT LOG line {}: expected seq {expected_seq}, got {}",
                idx + 1,
                entry.seq
            ));
        }
        if entry.prev_hash != expected_prev {
            return Err(format!(
                "TAMPERED AUDIT LOG line {}: broken chain (prev_hash `{}` != expected `{expected_prev}`)",
                idx + 1,
                entry.prev_hash
            ));
        }
        let recomputed = AuditEntry::compute_hash(
            &entry.prev_hash,
            entry.seq,
            entry.ts_unix_ms,
            &entry.workflow,
            &entry.event,
            &entry.method,
            &entry.host,
            &entry.path,
            &entry.status,
            entry.est_micro_usd,
            entry.secret_handle.as_deref(),
            &entry.detail,
        );
        if recomputed != entry.entry_hash {
            return Err(format!(
                "TAMPERED AUDIT LOG line {}: entry_hash mismatch (`{}` != `{recomputed}`)",
                idx + 1,
                entry.entry_hash
            ));
        }
        expected_prev = entry.entry_hash;
        count += 1;
    }
    Ok((count, expected_prev))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_verifies_intact_and_catches_tampering() {
        let tmp = std::env::temp_dir().join(format!("airail_audit_test_{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let ledger = AuditLedger::open("mothership", tmp.clone()).unwrap();
        ledger.record("process_spawn", "EXEC", "local", "/usr/bin/claude", "OK", 0, None, "fenced").unwrap();
        ledger.record("llm_call", "POST", "api.anthropic.com", "/v1/messages", "200", 12_000, Some("anthropic"), "blind key injected").unwrap();
        ledger.record("blocked_domain", "CONNECT", "evil.example", "/", "BLOCKED", 0, None, "not in allow_domains").unwrap();

        let (count, _tip) = verify_audit_chain(&tmp).unwrap();
        assert_eq!(count, 3);

        let tampered = fs::read_to_string(&tmp).unwrap().replace("12000", "1");
        fs::write(&tmp, tampered).unwrap();
        assert!(verify_audit_chain(&tmp).unwrap_err().contains("TAMPERED AUDIT LOG"));

        let _ = fs::remove_file(&tmp);
    }
}
