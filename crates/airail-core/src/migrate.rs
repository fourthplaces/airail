//! Live Multi-Day Parked-Run Migration Analyzer (`rail migrate v1.rail v2.rail`).
//! Statically proves which runs parked at a `switch` under `v1` can safely upgrade
//! in-place to `v2`, which must drain on `v1`, and which represent breaking conflicts
//! — preventing `ReplayMismatch` production outages before deploying `v2`.

use std::collections::BTreeMap;
use std::fmt::Write;

use crate::ast::*;
use crate::checker::VerifiedProgram;
use crate::contract::{ContractDiffStatus, TrustContract};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParkedMigrationVerdict {
    SafeUpgrade {
        reason: String,
    },
    DrainOnV1 {
        reason: String,
    },
    BreakingConflict {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct GateMigrationEntry {
    pub track: String,
    pub gate: String,
    pub verdict: ParkedMigrationVerdict,
}

#[derive(Debug, Clone)]
pub struct MigrationPlan {
    pub contract_diff: ContractDiffStatus,
    pub entries: Vec<GateMigrationEntry>,
    pub added_tracks: Vec<String>,
    pub removed_tracks: Vec<String>,
}

impl MigrationPlan {
    pub fn has_breaking(&self) -> bool {
        !self.removed_tracks.is_empty()
            || self
                .entries
                .iter()
                .any(|e| matches!(e.verdict, ParkedMigrationVerdict::BreakingConflict { .. }))
    }

    pub fn render_report(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(&mut out, "AIR RAIL PARKED-RUN MIGRATION PLAN (v1 -> v2)");
        match &self.contract_diff {
            ContractDiffStatus::Identical => {
                let _ = writeln!(&mut out, "  Contract: IDENTICAL (zero-nag deploy)");
            }
            ContractDiffStatus::Tightened(notes) => {
                let _ = writeln!(&mut out, "  Contract: TIGHTENED (zero-nag deploy)");
                for n in notes {
                    let _ = writeln!(&mut out, "    {n}");
                }
            }
            ContractDiffStatus::Escalated(notes) => {
                let _ = writeln!(&mut out, "  Contract: ESCALATED (requires owner Passkey signature!)");
                for n in notes {
                    let _ = writeln!(&mut out, "    {n}");
                }
            }
        }
        if !self.added_tracks.is_empty() {
            let _ = writeln!(&mut out, "  New tracks:     {}", self.added_tracks.join(", "));
        }
        if !self.removed_tracks.is_empty() {
            let _ = writeln!(
                &mut out,
                "  REMOVED tracks: {} [BREAKING — drain or migrate parked runs first!]",
                self.removed_tracks.join(", ")
            );
        }
        let _ = writeln!(&mut out, "\n  Parked Gate Compatibility Matrix:");
        if self.entries.is_empty() {
            let _ = writeln!(&mut out, "    (no parked switches in v1)");
        }
        for e in &self.entries {
            match &e.verdict {
                ParkedMigrationVerdict::SafeUpgrade { reason } => {
                    let _ = writeln!(&mut out, "    [SAFE_UPGRADE]      {}.{} — {reason}", e.track, e.gate);
                }
                ParkedMigrationVerdict::DrainOnV1 { reason } => {
                    let _ = writeln!(&mut out, "    [DRAIN_ON_V1]       {}.{} — {reason}", e.track, e.gate);
                }
                ParkedMigrationVerdict::BreakingConflict { reason } => {
                    let _ = writeln!(&mut out, "    [BREAKING_CONFLICT] {}.{} — {reason}", e.track, e.gate);
                }
            }
        }
        let _ = writeln!(
            &mut out,
            "\n  Verdict: {}",
            if self.has_breaking() {
                "BLOCKED — resolve BREAKING_CONFLICT before deploy"
            } else {
                "ZERO-DOWNTIME MIGRATION SAFE (0 ReplayMismatch possible)"
            }
        );
        out
    }
}

fn upstream_prefix_signature(track: &TrackDecl, gate_idx: usize) -> Vec<String> {
    track.nodes[..gate_idx]
        .iter()
        .map(|n| match n {
            Node::Step(s) => format!("step:{}:{}.{}", s.name, s.service, s.op),
            Node::Park(p) => format!("switch:{}:{}", p.name, p.actors.join("|")),
        })
        .collect()
}

pub fn analyze_migration(v1: &VerifiedProgram, v2: &VerifiedProgram) -> MigrationPlan {
    let c1 = TrustContract::from_verified(v1);
    let c2 = TrustContract::from_verified(v2);
    let contract_diff = c2.diff_against(&c1);

    let v1_tracks: BTreeMap<&str, &TrackDecl> = v1
        .program
        .tracks
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();
    let v2_tracks: BTreeMap<&str, &TrackDecl> = v2
        .program
        .tracks
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();

    let mut added_tracks = Vec::new();
    let mut removed_tracks = Vec::new();
    let mut entries = Vec::new();

    for name in v2_tracks.keys() {
        if !v1_tracks.contains_key(name) {
            added_tracks.push((*name).to_string());
        }
    }

    for (tname, t1) in &v1_tracks {
        let Some(t2) = v2_tracks.get(tname) else {
            removed_tracks.push((*tname).to_string());
            continue;
        };

        for (idx1, node1) in t1.nodes.iter().enumerate() {
            let Node::Park(p1) = node1 else { continue };

            // Find matching switch by name in v2
            let match_v2 = t2
                .nodes
                .iter()
                .enumerate()
                .find_map(|(i, n)| match n {
                    Node::Park(p2) if p2.name == p1.name => Some((i, p2)),
                    _ => None,
                });

            let verdict = match match_v2 {
                None => ParkedMigrationVerdict::BreakingConflict {
                    reason: format!(
                        "gate `{}` was deleted or renamed in v2; parked runs have no resume target",
                        p1.name
                    ),
                },
                Some((idx2, p2)) => {
                    let pre1 = upstream_prefix_signature(t1, idx1);
                    let pre2 = upstream_prefix_signature(t2, idx2);

                    if p1.target_var != p2.target_var {
                        ParkedMigrationVerdict::BreakingConflict {
                            reason: format!(
                                "gate `{}` changed target input `{}` -> `{}` (incompatible parked payload)",
                                p1.name, p1.target_var, p2.target_var
                            ),
                        }
                    } else if pre1 != pre2 {
                        ParkedMigrationVerdict::DrainOnV1 {
                            reason: format!(
                                "upstream steps before `{}` changed ({} -> {} nodes); drain parked runs on v{}, route new runs to v{}",
                                p1.name,
                                pre1.len(),
                                pre2.len(),
                                t1.version,
                                t2.version
                            ),
                        }
                    } else if p2.quorum > p1.quorum {
                        ParkedMigrationVerdict::DrainOnV1 {
                            reason: format!(
                                "quorum tightened ({} -> {}); existing parked runs drain on v{}, new runs require quorum {}",
                                p1.quorum, p2.quorum, t1.version, p2.quorum
                            ),
                        }
                    } else {
                        ParkedMigrationVerdict::SafeUpgrade {
                            reason: format!(
                                "identical upstream prefix & payload `{}`; parked runs upgrade seamlessly to v{}",
                                p1.target_var, t2.version
                            ),
                        }
                    }
                }
            };

            entries.push(GateMigrationEntry {
                track: (*tname).to_string(),
                gate: p1.name.clone(),
                verdict,
            });
        }
    }

    MigrationPlan {
        contract_diff,
        entries,
        added_tracks,
        removed_tracks,
    }
}
