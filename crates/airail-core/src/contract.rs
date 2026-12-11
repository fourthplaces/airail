//! Trust Contract Compiler & `rail.contract.lock` Ratchet (v0.2 Hardened):
//! - Covers budget, rounds, TTL, quorums, graduate thresholds, undo coverage, domains, paths, secrets, gates.
//! - Verifies SHA-256 body digest on `parse_lockfile` (fails loud on tampered lockfiles!).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use crate::ast::*;
use crate::checker::VerifiedProgram;
use crate::sha256::sha256_hex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustContract {
    pub digest: String,
    pub track_names: BTreeSet<String>,
    pub human_gates: BTreeSet<String>,
    /// Per-gate quorum counts (`track.switch` -> quorum)
    pub gate_quorums: BTreeMap<String, u32>,
    /// Per-gate graduate thresholds (`track.switch` -> (min_match_pct, window_runs))
    pub gate_graduates: BTreeMap<String, (u32, u32)>,
    pub allow_domains: BTreeSet<String>,
    pub rw_paths: BTreeSet<String>,
    pub forbid_paths: BTreeSet<String>,
    pub hide_globs: BTreeSet<String>,
    pub deny_desktop: BTreeSet<String>,
    pub secret_bridges: BTreeSet<String>,
    pub max_budget_cents: u64,
    pub max_ttl_hours: u32,
    pub max_rounds: u32,
    pub max_cloud_conf: Confidentiality,
    pub mutating_steps_total: usize,
    pub mutating_steps_with_undo: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractDiffStatus {
    Identical,
    Tightened(Vec<String>),
    Escalated(Vec<String>),
}

impl TrustContract {
    pub fn from_verified(vp: &VerifiedProgram) -> Self {
        let mut track_names = BTreeSet::new();
        let mut human_gates = BTreeSet::new();
        let mut gate_quorums = BTreeMap::new();
        let mut gate_graduates = BTreeMap::new();
        let mut allow_domains = BTreeSet::new();
        let mut rw_paths = BTreeSet::new();
        let mut forbid_paths = BTreeSet::new();
        let mut hide_globs = BTreeSet::new();
        let mut deny_desktop = BTreeSet::new();
        let mut secret_bridges = BTreeSet::new();
        let mut max_budget_cents = 0u64;
        let mut max_ttl_hours = 0u32;
        let mut max_rounds = 0u32;
        let mut max_cloud_conf = Confidentiality::Public;
        let mut mutating_steps_total = 0usize;
        let mut mutating_steps_with_undo = 0usize;

        for s in &vp.program.seals {
            match &s.kind {
                SealKind::OsFence {
                    rw_paths: rw,
                    hide_globs: hide,
                    forbid_paths: forb,
                    allow_domains: net,
                    deny_desktop: desk,
                    ..
                } => {
                    rw_paths.extend(rw.iter().cloned());
                    hide_globs.extend(hide.iter().cloned());
                    forbid_paths.extend(forb.iter().cloned());
                    allow_domains.extend(net.iter().cloned());
                    deny_desktop.extend(desk.iter().cloned());
                }
                SealKind::SecretBridge { keychain_item, pinned_hosts, .. } => {
                    let hosts: Vec<&str> = pinned_hosts.iter().map(|h| h.as_str()).collect();
                    secret_bridges.insert(format!("{keychain_item}@{}", hosts.join(",")));
                }
                SealKind::Model { accepts_max_conf, .. } => {
                    if *accepts_max_conf > max_cloud_conf {
                        max_cloud_conf = *accepts_max_conf;
                    }
                }
                _ => {}
            }
        }

        for t in &vp.program.tracks {
            track_names.insert(t.name.clone());
            max_budget_cents += t.budget_cents;
            max_ttl_hours = max_ttl_hours.max(t.ttl_hours);
            max_rounds = max_rounds.max(t.max_rounds);

            for n in &t.nodes {
                match n {
                    Node::Park(p) => {
                        let key = format!("{}.{}", t.name, p.name);
                        let actors = p.actors.join("|");
                        human_gates.insert(format!("{key}({actors})"));
                        gate_quorums.insert(key.clone(), p.quorum);
                        if let Some(g) = &p.graduate {
                            gate_graduates.insert(key, (g.min_match_pct, g.window_runs));
                        }
                    }
                    Node::Step(s) => {
                        if s.mutates_external {
                            mutating_steps_total += 1;
                            if s.undo.is_some() {
                                mutating_steps_with_undo += 1;
                            }
                        }
                    }
                }
            }
        }

        let mut c = Self {
            digest: String::new(),
            track_names,
            human_gates,
            gate_quorums,
            gate_graduates,
            allow_domains,
            rw_paths,
            forbid_paths,
            hide_globs,
            deny_desktop,
            secret_bridges,
            max_budget_cents,
            max_ttl_hours,
            max_rounds,
            max_cloud_conf,
            mutating_steps_total,
            mutating_steps_with_undo,
        };
        c.digest = sha256_hex(c.to_lockfile_body().as_bytes());
        c
    }

    pub fn to_lockfile_body(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(&mut s, "tracks={}", join_set(&self.track_names));
        let _ = writeln!(&mut s, "human_gates={}", join_set(&self.human_gates));
        let quorums: Vec<String> = self
            .gate_quorums
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect();
        let _ = writeln!(&mut s, "gate_quorums={}", quorums.join(","));
        let grads: Vec<String> = self
            .gate_graduates
            .iter()
            .map(|(k, (pct, win))| format!("{k}:{pct}/{win}"))
            .collect();
        let _ = writeln!(&mut s, "gate_graduates={}", grads.join(","));
        let _ = writeln!(&mut s, "allow_domains={}", join_set(&self.allow_domains));
        let _ = writeln!(&mut s, "rw_paths={}", join_set(&self.rw_paths));
        let _ = writeln!(&mut s, "forbid_paths={}", join_set(&self.forbid_paths));
        let _ = writeln!(&mut s, "hide_globs={}", join_set(&self.hide_globs));
        let _ = writeln!(&mut s, "deny_desktop={}", join_set(&self.deny_desktop));
        let _ = writeln!(&mut s, "secret_bridges={}", join_set(&self.secret_bridges));
        let _ = writeln!(&mut s, "max_budget_cents={}", self.max_budget_cents);
        let _ = writeln!(&mut s, "max_ttl_hours={}", self.max_ttl_hours);
        let _ = writeln!(&mut s, "max_rounds={}", self.max_rounds);
        let _ = writeln!(&mut s, "max_cloud_conf={}", self.max_cloud_conf.as_str());
        let _ = writeln!(&mut s, "mutating_total={}", self.mutating_steps_total);
        let _ = writeln!(&mut s, "mutating_undo={}", self.mutating_steps_with_undo);
        s
    }

    pub fn to_lockfile(&self) -> String {
        format!(
            "# rail.contract.lock — Cryptographic Trust Contract (DO NOT EDIT BY HAND)\ndigest=sha256:{}\n{}",
            self.digest,
            self.to_lockfile_body()
        )
    }

    /// Parses lockfile AND verifies `sha256(body) == digest` (fails loud on tampering!).
    pub fn parse_lockfile(src: &str) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for line in src.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim(), v.trim());
            }
        }
        let get_set = |k: &str| -> BTreeSet<String> {
            map.get(k)
                .copied()
                .unwrap_or("")
                .split(',')
                .map(|x| x.trim())
                .filter(|x| !x.is_empty())
                .map(|x| x.to_string())
                .collect()
        };
        let mut gate_quorums = BTreeMap::new();
        for item in map.get("gate_quorums").copied().unwrap_or("").split(',').filter(|x| !x.is_empty()) {
            if let Some((k, v)) = item.rsplit_once(':') {
                if let Ok(q) = v.parse::<u32>() {
                    gate_quorums.insert(k.to_string(), q);
                }
            }
        }
        let mut gate_graduates = BTreeMap::new();
        for item in map.get("gate_graduates").copied().unwrap_or("").split(',').filter(|x| !x.is_empty()) {
            if let Some((k, v)) = item.rsplit_once(':') {
                if let Some((pct, win)) = v.split_once('/') {
                    if let (Ok(p), Ok(w)) = (pct.parse::<u32>(), win.parse::<u32>()) {
                        gate_graduates.insert(k.to_string(), (p, w));
                    }
                }
            }
        }
        let declared_digest = map
            .get("digest")
            .copied()
            .unwrap_or("")
            .trim_start_matches("sha256:")
            .to_string();

        let c = Self {
            digest: declared_digest.clone(),
            track_names: get_set("tracks"),
            human_gates: get_set("human_gates"),
            gate_quorums,
            gate_graduates,
            allow_domains: get_set("allow_domains"),
            rw_paths: get_set("rw_paths"),
            forbid_paths: get_set("forbid_paths"),
            hide_globs: get_set("hide_globs"),
            deny_desktop: get_set("deny_desktop"),
            secret_bridges: get_set("secret_bridges"),
            max_budget_cents: map.get("max_budget_cents").and_then(|v| v.parse().ok()).unwrap_or(0),
            max_ttl_hours: map.get("max_ttl_hours").and_then(|v| v.parse().ok()).unwrap_or(0),
            max_rounds: map.get("max_rounds").and_then(|v| v.parse().ok()).unwrap_or(0),
            max_cloud_conf: map
                .get("max_cloud_conf")
                .and_then(|v| Confidentiality::parse(v))
                .unwrap_or(Confidentiality::Public),
            mutating_steps_total: map.get("mutating_total").and_then(|v| v.parse().ok()).unwrap_or(0),
            mutating_steps_with_undo: map.get("mutating_undo").and_then(|v| v.parse().ok()).unwrap_or(0),
        };

        let computed = sha256_hex(c.to_lockfile_body().as_bytes());
        if declared_digest.is_empty() || computed != declared_digest {
            return Err(format!(
                "LOCKFILE TAMPERED: declared digest `{declared_digest}` != computed `{computed}`"
            ));
        }
        Ok(c)
    }

    pub fn diff_against(&self, locked: &TrustContract) -> ContractDiffStatus {
        if self.digest == locked.digest {
            return ContractDiffStatus::Identical;
        }
        let mut escalations = Vec::new();
        let mut tightenings = Vec::new();

        if self.max_budget_cents > locked.max_budget_cents {
            escalations.push(format!(
                "~ budget: ${:.2} -> ${:.2} [WIDENED]",
                locked.max_budget_cents as f64 / 100.0,
                self.max_budget_cents as f64 / 100.0
            ));
        } else if self.max_budget_cents < locked.max_budget_cents {
            tightenings.push(format!(
                "~ budget: ${:.2} -> ${:.2} [TIGHTENED]",
                locked.max_budget_cents as f64 / 100.0,
                self.max_budget_cents as f64 / 100.0
            ));
        }

        if self.max_rounds > locked.max_rounds {
            escalations.push(format!("~ max_rounds: {} -> {} [WIDENED]", locked.max_rounds, self.max_rounds));
        } else if self.max_rounds < locked.max_rounds {
            tightenings.push(format!("~ max_rounds: {} -> {} [TIGHTENED]", locked.max_rounds, self.max_rounds));
        }

        if self.max_ttl_hours > locked.max_ttl_hours {
            escalations.push(format!("~ max_ttl: {}h -> {}h [WIDENED]", locked.max_ttl_hours, self.max_ttl_hours));
        }

        if self.max_cloud_conf > locked.max_cloud_conf {
            escalations.push(format!(
                "~ model confidentiality: {} -> {} [WIDENED]",
                locked.max_cloud_conf.as_str(),
                self.max_cloud_conf.as_str()
            ));
        }

        // Quorum weakening check (`2 -> 1`)
        for (gate, locked_q) in &locked.gate_quorums {
            match self.gate_quorums.get(gate) {
                Some(new_q) if new_q < locked_q => {
                    escalations.push(format!("~ quorum({gate}): {locked_q} -> {new_q} [WEAKENED QUORUM]"));
                }
                Some(new_q) if new_q > locked_q => {
                    tightenings.push(format!("~ quorum({gate}): {locked_q} -> {new_q} [STRONGER QUORUM]"));
                }
                None => escalations.push(format!("- gate({gate}): removed [WEAKENED]")),
                _ => {}
            }
        }

        // Graduate threshold weakening check (`96%/40 -> 80%/5` or adding autopilot where none existed!)
        for (gate, (new_pct, new_win)) in &self.gate_graduates {
            match locked.gate_graduates.get(gate) {
                None => escalations.push(format!("+ graduate({gate}): {new_pct}%/{new_win} [NEW AUTOPILOT RAMP]")),
                Some((old_pct, old_win)) if new_pct < old_pct || new_win < old_win => {
                    escalations.push(format!(
                        "~ graduate({gate}): {old_pct}%/{old_win} -> {new_pct}%/{new_win} [WEAKENED AUTOPILOT BAR]"
                    ));
                }
                _ => {}
            }
        }

        // Undo coverage regression check
        let old_unprotected = locked.mutating_steps_total.saturating_sub(locked.mutating_steps_with_undo);
        let new_unprotected = self.mutating_steps_total.saturating_sub(self.mutating_steps_with_undo);
        if new_unprotected > old_unprotected {
            escalations.push(format!(
                "~ mutating steps without undo: {old_unprotected} -> {new_unprotected} [WEAKENED ROLLBACK]"
            ));
        }

        for d in self.allow_domains.difference(&locked.allow_domains) {
            escalations.push(format!("+ allow_net: \"{d}\" [NEW EGRESS]"));
        }
        for d in locked.allow_domains.difference(&self.allow_domains) {
            tightenings.push(format!("- allow_net: \"{d}\" [TIGHTENED]"));
        }
        for p in self.rw_paths.difference(&locked.rw_paths) {
            escalations.push(format!("+ rw_path: \"{p}\" [NEW WRITE ROOT]"));
        }
        for f in locked.forbid_paths.difference(&self.forbid_paths) {
            escalations.push(format!("- forbid_path: \"{f}\" [REMOVED WALL]"));
        }
        for h in locked.hide_globs.difference(&self.hide_globs) {
            escalations.push(format!("- hide_glob: \"{h}\" [EXPOSED SECRET PATTERN]"));
        }
        for g in locked.human_gates.difference(&self.human_gates) {
            escalations.push(format!("- gate: {g} [REMOVED OR ALTERED HUMAN GATE]"));
        }
        for g in self.human_gates.difference(&locked.human_gates) {
            tightenings.push(format!("+ gate: {g} [ADDED GATE]"));
        }
        for s in self.secret_bridges.difference(&locked.secret_bridges) {
            escalations.push(format!("+ secret_bridge: {s} [NEW CREDENTIAL]"));
        }

        if !escalations.is_empty() {
            ContractDiffStatus::Escalated(escalations)
        } else {
            ContractDiffStatus::Tightened(tightenings)
        }
    }

    pub fn render_six_line_card(&self) -> String {
        let tracks = if self.track_names.is_empty() { "(none)".into() } else { join_set(&self.track_names) };
        let gates = if self.human_gates.is_empty() { "none (fully autonomous)".into() } else { join_set(&self.human_gates) };
        let net = if self.allow_domains.is_empty() { "none declared (service-scoped)".into() } else { join_set(&self.allow_domains) };
        let sealed = if self.forbid_paths.is_empty() {
            format!("max model confidentiality = {}", self.max_cloud_conf.as_str())
        } else {
            format!(
                "forbids [{}], hides [{}], desktop deny [{}]",
                join_set(&self.forbid_paths),
                join_set(&self.hide_globs),
                join_set(&self.deny_desktop)
            )
        };
        format!(
            "TRUST CONTRACT · [{tracks}]  (sha256:{})\n\
             \x20 1. Gates:     {gates}\n\
             \x20 2. Network:   {net}\n\
             \x20 3. Sealed:    {sealed}\n\
             \x20 4. Ceilings:  Max ${:.2}/run · TTL {}h · Rounds <= {}\n\
             \x20 5. Undo:      {}/{} external mutating steps have Saga compensators\n\
             \x20 6. Secrets:   {}",
            &self.digest[..12],
            self.max_budget_cents as f64 / 100.0,
            self.max_ttl_hours,
            self.max_rounds,
            self.mutating_steps_with_undo,
            self.mutating_steps_total,
            if self.secret_bridges.is_empty() {
                "zero raw secrets exposed".into()
            } else {
                format!("blind bridges only [{}]", join_set(&self.secret_bridges))
            }
        )
    }
}

fn join_set(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join(", ")
}
