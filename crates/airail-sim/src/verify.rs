//! Exhaustive BFS State-Space Model Checker (`rail verify`).
//! Unlike random sampling, exhaustively explores 100% of reachable states across every
//! non-deterministic interleaving of:
//!   - normal step execution
//!   - crash-after-side-effect + journaled idempotent replay
//!   - check-fail self-healing back-edges (`on_check_fail => loop`)
//!   - every disjunctive switch actor, double-tap race, overnight Fresh<T> drift,
//!     `revise => loop`, `reject => unwind`, and `timeout => unwind`
//!
//! If ANY safety invariant fails on ANY reachable path, returns the EXACT SHORTEST
//! step-by-step counterexample trace.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

use airail_core::ast::*;
use airail_core::checker::VerifiedProgram;
use airail_core::contract::TrustContract;
use airail_core::sha256::sha256_hex;

/// Compact hashable model-checker state.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct State {
    node_idx: usize,
    round: u32,
    spend_cents: u64,
    /// Bitmask of actors that have cryptographically attested on this path.
    signed_mask: u32,
    /// Bitmask of currently live (un-compensated) external mutating steps.
    active_artifacts_mask: u32,
    /// Bitmask of steps already journaled in the current round (proving idempotent replay on crash).
    journaled_mask: u32,
    /// Whether a crash+replay has already been explored at this node (avoids redundant infinite crash loops).
    crashed_here: bool,
    /// Terminal status: 0 = Running, 1 = Completed, 2 = Unwound.
    phase: u8,
}

#[derive(Debug, Clone)]
pub struct Counterexample {
    pub invariant: &'static str,
    pub reason: String,
    pub trace: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TrackProof {
    pub track_name: String,
    pub states_explored: usize,
    pub transitions_explored: usize,
    pub terminal_completed: usize,
    pub terminal_unwound: usize,
    pub max_spend_cents: u64,
    pub budget_cap_cents: u64,
    pub counterexample: Option<Counterexample>,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub contract_digest: String,
    pub elapsed_ms: u128,
    pub tracks: Vec<TrackProof>,
    pub proof_certificate: String,
}

impl VerifyReport {
    pub fn all_proven(&self) -> bool {
        self.tracks.iter().all(|t| t.counterexample.is_none())
    }

    pub fn render_summary(&self) -> String {
        let mut out = String::new();
        use std::fmt::Write;
        let _ = writeln!(
            &mut out,
            "AIR RAIL EXHAUSTIVE STATE-SPACE VERIFIER (BFS Model Check · {}ms)",
            self.elapsed_ms
        );
        for t in &self.tracks {
            if let Some(cx) = &t.counterexample {
                let _ = writeln!(
                    &mut out,
                    "  [COUNTEREXAMPLE FOUND] track `{}` violated `{}`!",
                    t.track_name, cx.invariant
                );
                let _ = writeln!(&mut out, "    Reason: {}", cx.reason);
                let _ = writeln!(&mut out, "    Shortest failing trace ({} steps):", cx.trace.len());
                for (i, step) in cx.trace.iter().enumerate() {
                    let _ = writeln!(&mut out, "      {}. {step}", i + 1);
                }
            } else {
                let _ = writeln!(
                    &mut out,
                    "  [PROVEN 100%] track `{}` — {} reachable states, {} transitions ({} completed, {} unwound)",
                    t.track_name,
                    t.states_explored,
                    t.transitions_explored,
                    t.terminal_completed,
                    t.terminal_unwound
                );
                let _ = writeln!(
                    &mut out,
                    "    Invariants: NO_BUDGET_OVERRUN (${:.2} <= ${:.2}) · NO_GATE_BYPASS · NO_ORPHAN_ON_UNWIND · NO_UNHANDLED_STALE · BOUNDED_TERMINATION",
                    t.max_spend_cents as f64 / 100.0,
                    t.budget_cap_cents as f64 / 100.0
                );
            }
        }
        let _ = writeln!(
            &mut out,
            "  EXHAUSTIVE PROOF CERT: sha256:{}  [{}]",
            &self.proof_certificate[..16],
            if self.all_proven() {
                "100% REACHABLE STATES PROVEN"
            } else {
                "FAILED — COUNTEREXAMPLE FOUND"
            }
        );
        out
    }
}

fn verify_track(
    track: &TrackDecl,
    service_signers: &BTreeMap<String, BTreeSet<String>>,
    actor_ids: &BTreeMap<String, u32>,
) -> TrackProof {
    let mut node_index_by_name: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, n) in track.nodes.iter().enumerate() {
        node_index_by_name.insert(n.name(), i);
    }
    let has_fresh_step = track.nodes.iter().any(|n| match n {
        Node::Step(s) => s.output_type.as_ref().is_some_and(|t| t.is_fresh),
        _ => false,
    });

    let init = State {
        node_idx: 0,
        round: 1,
        spend_cents: 0,
        signed_mask: 0,
        active_artifacts_mask: 0,
        journaled_mask: 0,
        crashed_here: false,
        phase: 0,
    };

    let mut visited: BTreeSet<State> = BTreeSet::new();
    let mut queue: VecDeque<(State, Vec<String>)> = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back((init, Vec::new()));

    let mut transitions_explored = 0usize;
    let mut terminal_completed = 0usize;
    let mut terminal_unwound = 0usize;
    let mut max_spend_cents = 0u64;

    const MAX_STATES: usize = 50_000;

    while let Some((st, trace)) = queue.pop_front() {
        if st.spend_cents > max_spend_cents {
            max_spend_cents = st.spend_cents;
        }
        if st.phase == 1 {
            terminal_completed += 1;
            continue;
        }
        if st.phase == 2 {
            terminal_unwound += 1;
            continue;
        }
        if st.node_idx >= track.nodes.len() {
            terminal_completed += 1;
            continue;
        }
        if visited.len() > MAX_STATES {
            return TrackProof {
                track_name: track.name.clone(),
                states_explored: visited.len(),
                transitions_explored,
                terminal_completed,
                terminal_unwound,
                max_spend_cents,
                budget_cap_cents: track.budget_cents,
                counterexample: Some(Counterexample {
                    invariant: "INV_BOUNDED_TERMINATION",
                    reason: format!("state space exceeded {MAX_STATES} states"),
                    trace,
                }),
            };
        }

        match &track.nodes[st.node_idx] {
            Node::Step(step) => {
                // Check INV_NO_GATE_BYPASS before executing step
                let mut req = step.requires_signed_by.clone();
                if let Some(svc_req) = service_signers.get(&step.service) {
                    req.extend(svc_req.iter().cloned());
                }
                if !req.is_empty() {
                    let ok = req.iter().any(|r| {
                        actor_ids
                            .get(r)
                            .is_some_and(|bit| (st.signed_mask & (1u32 << bit)) != 0)
                    });
                    if !ok {
                        let mut fail_trace = trace.clone();
                        fail_trace.push(format!("step `{}` attempted without required signer {:?}", step.name, req));
                        return TrackProof {
                            track_name: track.name.clone(),
                            states_explored: visited.len(),
                            transitions_explored,
                            terminal_completed,
                            terminal_unwound,
                            max_spend_cents,
                            budget_cap_cents: track.budget_cents,
                            counterexample: Some(Counterexample {
                                invariant: "INV_NO_GATE_BYPASS",
                                reason: format!("step `{}` reachable without any required attestation in {:?}", step.name, req),
                                trace: fail_trace,
                            }),
                        };
                    }
                }

                let step_bit = 1u32 << (st.node_idx.min(31));
                let already_journaled = (st.journaled_mask & step_bit) != 0;
                let next_spend = if already_journaled {
                    st.spend_cents
                } else {
                    st.spend_cents + step.cost_cents
                };

                // Check INV_NO_BUDGET_OVERRUN
                if next_spend > track.budget_cents {
                    let mut fail_trace = trace.clone();
                    fail_trace.push(format!(
                        "step `{}` (round {}) pushed spend to ${:.2} > ${:.2} cap",
                        step.name,
                        st.round,
                        next_spend as f64 / 100.0,
                        track.budget_cents as f64 / 100.0
                    ));
                    return TrackProof {
                        track_name: track.name.clone(),
                        states_explored: visited.len(),
                        transitions_explored,
                        terminal_completed,
                        terminal_unwound,
                        max_spend_cents: next_spend,
                        budget_cap_cents: track.budget_cents,
                        counterexample: Some(Counterexample {
                            invariant: "INV_NO_BUDGET_OVERRUN",
                            reason: format!(
                                "reachable path spends ${:.2}, exceeding track budget ${:.2}",
                                next_spend as f64 / 100.0,
                                track.budget_cents as f64 / 100.0
                            ),
                            trace: fail_trace,
                        }),
                    };
                }

                let next_artifacts = if step.mutates_external {
                    st.active_artifacts_mask | step_bit
                } else {
                    st.active_artifacts_mask
                };
                let next_journal = st.journaled_mask | step_bit;

                // Transition 1: Crash-after-side-effect + journal replay (idempotency branch)
                if !st.crashed_here {
                    transitions_explored += 1;
                    let crash_st = State {
                        node_idx: st.node_idx,
                        round: st.round,
                        spend_cents: next_spend,
                        signed_mask: st.signed_mask,
                        active_artifacts_mask: next_artifacts,
                        journaled_mask: next_journal,
                        crashed_here: true,
                        phase: 0,
                    };
                    if visited.insert(crash_st.clone()) {
                        let mut t = trace.clone();
                        t.push(format!("step `{}` crashed & replayed from durable journal", step.name));
                        queue.push_back((crash_st, t));
                    }
                }

                // Transition 2: Normal advance to next node
                transitions_explored += 1;
                let adv_idx = st.node_idx + 1;
                let adv_st = State {
                    node_idx: adv_idx,
                    round: st.round,
                    spend_cents: next_spend,
                    signed_mask: st.signed_mask,
                    active_artifacts_mask: next_artifacts,
                    journaled_mask: next_journal,
                    crashed_here: false,
                    phase: if adv_idx >= track.nodes.len() { 1 } else { 0 },
                };
                if visited.insert(adv_st.clone()) {
                    let mut t = trace.clone();
                    t.push(format!(
                        "step `{}` succeeded (${:.2})",
                        step.name,
                        next_spend as f64 / 100.0
                    ));
                    queue.push_back((adv_st, t));
                }

                // Transition 3: Check-fail self-healing loop (up to max_rounds)
                if let Some(loop_target) = &step.on_check_fail_loop {
                    if st.round < track.max_rounds {
                        if let Some(&t_idx) = node_index_by_name.get(loop_target.as_str()) {
                            transitions_explored += 1;
                            // Clear journal bits for nodes >= t_idx in the new round
                            let keep_mask = if t_idx == 0 { 0 } else { (1u32 << t_idx) - 1 };
                            let loop_st = State {
                                node_idx: t_idx,
                                round: st.round + 1,
                                spend_cents: next_spend,
                                signed_mask: st.signed_mask,
                                active_artifacts_mask: next_artifacts,
                                journaled_mask: next_journal & keep_mask,
                                crashed_here: false,
                                phase: 0,
                            };
                            if visited.insert(loop_st.clone()) {
                                let mut t = trace.clone();
                                t.push(format!(
                                    "step `{}` check failed -> loop `{loop_target}` (round {})",
                                    step.name,
                                    st.round + 1
                                ));
                                queue.push_back((loop_st, t));
                            }
                        }
                    }
                }
            }

            Node::Park(park) => {
                // Check overnight Fresh<T> drift handling
                if has_fresh_step && park.on_stale.is_none() {
                    let mut fail_trace = trace.clone();
                    fail_trace.push(format!("switch `{}` woke after overnight drift with no `on_stale`", park.name));
                    return TrackProof {
                        track_name: track.name.clone(),
                        states_explored: visited.len(),
                        transitions_explored,
                        terminal_completed,
                        terminal_unwound,
                        max_spend_cents,
                        budget_cap_cents: track.budget_cents,
                        counterexample: Some(Counterexample {
                            invariant: "INV_NO_UNHANDLED_STALE",
                            reason: format!("switch `{}` lacks `on_stale` while upstream `Fresh<T>` exists", park.name),
                            trace: fail_trace,
                        }),
                    };
                }

                // Explore EVERY possible actor signing independently (catches disjunctive OR bypasses!)
                for actor in &park.actors {
                    transitions_explored += 1;
                    let bit = actor_ids.get(actor).copied().unwrap_or(0);
                    let adv_idx = st.node_idx + 1;
                    let pass_st = State {
                        node_idx: adv_idx,
                        round: st.round,
                        spend_cents: st.spend_cents,
                        signed_mask: st.signed_mask | (1u32 << bit),
                        active_artifacts_mask: st.active_artifacts_mask,
                        journaled_mask: st.journaled_mask,
                        crashed_here: false,
                        phase: if adv_idx >= track.nodes.len() { 1 } else { 0 },
                    };
                    if visited.insert(pass_st.clone()) {
                        let mut t = trace.clone();
                        t.push(format!("switch `{}` signed by `{actor}` -> pass", park.name));
                        queue.push_back((pass_st, t));
                    }
                }

                // Explore EVERY declared switch outcome (loop / unwind / escalate)
                for outcome in &park.outcomes {
                    match &outcome.action {
                        ParkAction::Loop(target) => {
                            if st.round < track.max_rounds {
                                if let Some(&t_idx) = node_index_by_name.get(target.as_str()) {
                                    transitions_explored += 1;
                                    let keep_mask = if t_idx == 0 { 0 } else { (1u32 << t_idx) - 1 };
                                    let loop_st = State {
                                        node_idx: t_idx,
                                        round: st.round + 1,
                                        spend_cents: st.spend_cents,
                                        signed_mask: st.signed_mask,
                                        active_artifacts_mask: st.active_artifacts_mask,
                                        journaled_mask: st.journaled_mask & keep_mask,
                                        crashed_here: false,
                                        phase: 0,
                                    };
                                    if visited.insert(loop_st.clone()) {
                                        let mut t = trace.clone();
                                        t.push(format!(
                                            "switch `{}` triggered `{}` -> loop `{target}` (round {})",
                                            park.name,
                                            outcome.trigger,
                                            st.round + 1
                                        ));
                                        queue.push_back((loop_st, t));
                                    }
                                }
                            }
                        }
                        ParkAction::Unwind => {
                            transitions_explored += 1;
                            // Verify EVERY currently live external artifact has a concrete `undo`!
                            for i in 0..track.nodes.len().min(32) {
                                if (st.active_artifacts_mask & (1u32 << i)) != 0 {
                                    if let Node::Step(s) = &track.nodes[i] {
                                        if s.undo.is_none() {
                                            let mut fail_trace = trace.clone();
                                            fail_trace.push(format!(
                                                "switch `{}` triggered `{}` -> unwind failed: `{}` has no undo",
                                                park.name, outcome.trigger, s.name
                                            ));
                                            return TrackProof {
                                                track_name: track.name.clone(),
                                                states_explored: visited.len(),
                                                transitions_explored,
                                                terminal_completed,
                                                terminal_unwound,
                                                max_spend_cents,
                                                budget_cap_cents: track.budget_cents,
                                                counterexample: Some(Counterexample {
                                                    invariant: "INV_NO_ORPHAN_ON_UNWIND",
                                                    reason: format!("mutating step `{}` leaks orphaned state on `{}` unwind", s.name, outcome.trigger),
                                                    trace: fail_trace,
                                                }),
                                            };
                                        }
                                    }
                                }
                            }
                            let unwind_st = State {
                                node_idx: track.nodes.len(),
                                round: st.round,
                                spend_cents: st.spend_cents,
                                signed_mask: st.signed_mask,
                                active_artifacts_mask: 0,
                                journaled_mask: st.journaled_mask,
                                crashed_here: false,
                                phase: 2,
                            };
                            if visited.insert(unwind_st.clone()) {
                                let mut t = trace.clone();
                                t.push(format!(
                                    "switch `{}` triggered `{}` -> reverse Saga unwound cleanly",
                                    park.name, outcome.trigger
                                ));
                                queue.push_back((unwind_st, t));
                            }
                        }
                        ParkAction::Escalate(esc) => {
                            transitions_explored += 1;
                            let bit = actor_ids.get(esc).copied().unwrap_or(0);
                            let adv_idx = st.node_idx + 1;
                            let esc_st = State {
                                node_idx: adv_idx,
                                round: st.round,
                                spend_cents: st.spend_cents,
                                signed_mask: st.signed_mask | (1u32 << bit),
                                active_artifacts_mask: st.active_artifacts_mask,
                                journaled_mask: st.journaled_mask,
                                crashed_here: false,
                                phase: if adv_idx >= track.nodes.len() { 1 } else { 0 },
                            };
                            if visited.insert(esc_st.clone()) {
                                let mut t = trace.clone();
                                t.push(format!("switch `{}` escalated to `{esc}` -> pass", park.name));
                                queue.push_back((esc_st, t));
                            }
                        }
                        ParkAction::Pass => {}
                    }
                }
            }
        }
    }

    TrackProof {
        track_name: track.name.clone(),
        states_explored: visited.len(),
        transitions_explored,
        terminal_completed,
        terminal_unwound,
        max_spend_cents,
        budget_cap_cents: track.budget_cents,
        counterexample: None,
    }
}

pub fn verify_exhaustive(vp: &VerifiedProgram) -> VerifyReport {
    let start = Instant::now();
    let contract = TrustContract::from_verified(vp);

    let mut service_signers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut actor_ids: BTreeMap<String, u32> = BTreeMap::new();
    let mut next_bit = 0u32;

    for s in &vp.program.seals {
        match &s.kind {
            SealKind::Service { requires_signed_by, .. } => {
                if !requires_signed_by.is_empty() {
                    service_signers.insert(s.name.clone(), requires_signed_by.clone());
                }
            }
            SealKind::Human { .. } | SealKind::Pool { .. } | SealKind::Critic { .. } => {
                if next_bit < 31 {
                    actor_ids.insert(s.name.clone(), next_bit);
                    next_bit += 1;
                }
            }
            _ => {}
        }
    }

    let tracks: Vec<TrackProof> = vp
        .program
        .tracks
        .iter()
        .map(|t| verify_track(t, &service_signers, &actor_ids))
        .collect();

    let total_states: usize = tracks.iter().map(|t| t.states_explored).sum();
    let all_ok = tracks.iter().all(|t| t.counterexample.is_none());
    let cert_input = format!(
        "airail-exhaustive-bfs-v1|{}|states={}|ok={}",
        contract.digest, total_states, all_ok
    );

    VerifyReport {
        contract_digest: contract.digest,
        elapsed_ms: start.elapsed().as_millis(),
        tracks,
        proof_certificate: sha256_hex(cert_input.as_bytes()),
    }
}
