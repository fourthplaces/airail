//! Pure Sans-I/O Unplug Broadsheet Publish Workflow (Bones style).
//! ZERO network, filesystem, process, or env dependencies — verified by `check-trust-walls.mjs`!
//! Emits `Effect`s to `shared-gate` and consumes domain `Event`s.

use shared_gate::{declassify, Effect, Private, Public};

pub struct JournalNote {
    pub author_email: String,
    pub personal_text: String,
    pub subject_topic: String,
}

#[derive(Debug, Clone)]
pub enum Event {
    Requested { space_id: String, topic: String },
    EvidenceReady { metered_micro_usd: u64 },
    DraftSynthesized { metered_micro_usd: u64 },
    ApprovalReceived { approver: String },
    ApprovalDenied { reason: String },
}

/// The ONE declared `declassify()` site counted by `trust.toml.allowed_declassify_sites = 1`.
/// Strips author email & personal journal prose, emitting only a standalone public subject.
pub fn extract_public_query(note: Private<JournalNote>) -> Public<String> {
    declassify("strip personal journal fields; emit standalone topic only", note, |n| {
        n.subject_topic
    })
}

/// Pure transition: emits `Effect`s without holding any ambient authority.
pub fn plan_publish_effects(
    space_id: &str,
    note: Private<JournalNote>,
    approved_by: Option<String>,
) -> Vec<Effect> {
    let query = extract_public_query(note);
    vec![
        Effect::RootsignalResearch {
            query,
            metered_micro_usd: 450_000, // $0.45 metered
        },
        Effect::UnplugSynthesize {
            prompt_summary: format!("Synthesize broadsheet for {space_id}"),
            metered_micro_usd: 150_000, // $0.15 metered
        },
        Effect::UnplugMintEdition {
            space_id: space_id.to_string(),
            approved_by,
        },
    ]
}
