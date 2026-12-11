//! The 3-Atom Air Rail AST & IR (v0.2 Hardened):
//! 1. `ProofType` (Honest AND/OR `SignerProof`, freshness basis, 2D taint, secret)
//! 2. `Seal` (Monotonic capability partial order `<=`, typed host `OpSpec`s)
//! 3. `Node` (`Step` | `Park`) composed into bounded `Track`s

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

/// Confidentiality lattice: Public < Workspace < Private < Secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidentiality {
    Public = 0,
    Workspace = 1,
    Private = 2,
    Secret = 3,
}

impl Confidentiality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Workspace => "workspace",
            Self::Private => "private",
            Self::Secret => "secret",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "public" => Some(Self::Public),
            "workspace" => Some(Self::Workspace),
            "private" => Some(Self::Private),
            "secret" => Some(Self::Secret),
            _ => None,
        }
    }
}

/// Integrity lattice: Untrusted < Generated < Verified < Trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Integrity {
    Untrusted = 0,
    Generated = 1,
    Verified = 2,
    Trusted = 3,
}

impl Integrity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Generated => "generated",
            Self::Verified => "verified",
            Self::Trusted => "trusted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "untrusted" => Some(Self::Untrusted),
            "generated" => Some(Self::Generated),
            "verified" => Some(Self::Verified),
            "trusted" => Some(Self::Trusted),
            _ => None,
        }
    }
}

/// Honest cryptographic signer proof distinguishing:
/// - `None`: unsigned
/// - `AllOf(S)`: EVERY actor in `S` has signed (conjunctive / sequential gates)
/// - `OneOf(U)`: AT LEAST ONE actor in `U` signed, unknown statically which one (disjunctive union)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SignerProof {
    #[default]
    None,
    AllOf(BTreeSet<String>),
    OneOf(BTreeSet<String>),
}

impl SignerProof {
    pub fn is_empty(&self) -> bool {
        match self {
            Self::None => true,
            Self::AllOf(s) | Self::OneOf(s) => s.is_empty(),
        }
    }

    /// Returns true iff this proof is GUARANTEED to satisfy a requirement accepting
    /// any actor in `allowed_signers`.
    /// - `AllOf(S)` satisfies iff `∃ a ∈ S : a ∈ allowed_signers`.
    /// - `OneOf(U)` satisfies iff `U` is non-empty AND `∀ a ∈ U : a ∈ allowed_signers`
    ///   (so `tim | virtual_tim` CANNOT satisfy a sink that ONLY trusts `tim`!).
    pub fn satisfies_any_of(&self, allowed_signers: &BTreeSet<String>) -> bool {
        if allowed_signers.is_empty() {
            return true;
        }
        match self {
            Self::None => false,
            Self::AllOf(proven) => proven.iter().any(|a| allowed_signers.contains(a)),
            Self::OneOf(possible) => {
                !possible.is_empty() && possible.iter().all(|a| allowed_signers.contains(a))
            }
        }
    }

    pub fn actors(&self) -> BTreeSet<String> {
        match self {
            Self::None => BTreeSet::new(),
            Self::AllOf(s) | Self::OneOf(s) => s.clone(),
        }
    }

    pub fn display_compact(&self) -> String {
        match self {
            Self::None => String::new(),
            Self::AllOf(s) => s.iter().cloned().collect::<Vec<_>>().join(" & "),
            Self::OneOf(s) => s.iter().cloned().collect::<Vec<_>>().join(" | "),
        }
    }
}

/// Atom 1: Unified Proof-Carrying Value Type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofType {
    pub base: String,
    pub is_draft: bool,
    pub is_fresh: bool,
    pub is_secret: bool,
    pub signers: SignerProof,
    pub conf: Confidentiality,
    pub integ: Integrity,
}

impl ProofType {
    pub fn plain(base: impl Into<String>) -> Self {
        Self {
            base: base.into(),
            is_draft: false,
            is_fresh: false,
            is_secret: false,
            signers: SignerProof::None,
            conf: Confidentiality::Public,
            integ: Integrity::Verified,
        }
    }

    pub fn display_compact(&self) -> String {
        if self.is_secret {
            return format!("Secret<{}>", self.base);
        }
        let mut s = self.base.clone();
        if !self.signers.is_empty() {
            s = format!("Signed<{s}, {}>", self.signers.display_compact());
        } else if self.is_draft {
            s = format!("Draft<{s}>");
        }
        if self.is_fresh {
            s = format!("Fresh<{s}>");
        }
        if self.conf != Confidentiality::Public || self.integ != Integrity::Verified {
            s = format!("Tainted<{s}, {}, {}>", self.conf.as_str(), self.integ.as_str());
        }
        s
    }
}

/// Typed host-declared operation inside a `service(...)` seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpSpec {
    pub name: String,
    pub params: Vec<Param>,
    pub mutates: bool,
    pub is_sanitizer: bool,
    pub cost_cents: u64,
    pub undo_op: Option<String>,
    pub span: Span,
}

/// Atom 2: Capability Seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealDecl {
    pub name: String,
    pub kind: SealKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealKind {
    Human {
        person_id: String,
        channels: Vec<String>,
        quiet_hours: Option<String>,
        max_interrupts_per_day: Option<u32>,
    },
    Pool {
        pool_id: String,
        roles: Vec<String>,
        sla_mins: u32,
        golden_rate_pct: u32,
        default_quorum: u32,
        channels: Vec<String>,
    },
    Model {
        model_id: String,
        accepts_max_conf: Confidentiality,
        budget_cents: Option<u64>,
    },
    Critic {
        critic_id: String,
        min_score_bps: u32,
    },
    Service {
        service_id: String,
        requires_signed_by: BTreeSet<String>,
        accepts_max_conf: Confidentiality,
        requires_min_integ: Integrity,
        ops: BTreeMap<String, OpSpec>,
    },
    SecretBridge {
        keychain_item: String,
        pinned_hosts: BTreeSet<String>,
        pinned_repos: BTreeSet<String>,
    },
    OsFence {
        tier: String,
        fail_closed: bool,
        rw_paths: BTreeSet<String>,
        hide_globs: BTreeSet<String>,
        forbid_paths: BTreeSet<String>,
        allow_domains: BTreeSet<String>,
        on_other_domain: String,
        deny_desktop: BTreeSet<String>,
    },
}

/// Structured, validated Saga undo invocation (`undo { service.op(args...) }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoCall {
    pub service: String,
    pub op: String,
    pub arg_refs: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroundMode {
    Citation,
    Verbatim,
    CitedSource,
}

impl GroundMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Citation => "citation",
            Self::Verbatim => "verbatim",
            Self::CitedSource => "cited_source",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractRule {
    Ground {
        target: Vec<String>,
        source_param: String,
        mode: GroundMode,
        span: Span,
    },
    RequireDistinct {
        path: Vec<String>,
        min: usize,
        span: Span,
    },
    RequireMaxLen {
        path: Vec<String>,
        max: usize,
        span: Span,
    },
    RequireUnique {
        path: Vec<String>,
        span: Span,
    },
    ForbidMaxLen {
        path: Vec<String>,
        max: usize,
        span: Span,
    },
    ForbidMatches {
        path: Vec<String>,
        banned: Vec<String>,
        span: Span,
    },
    Stable {
        path: Vec<String>,
        max_drift_pct: u32,
        against_param: String,
        span: Span,
    },
    Freeze {
        path: Vec<String>,
        against_param: String,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub rules: Vec<ContractRule>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SatisfiesCall {
    pub contract: String,
    pub args: Vec<String>,
    pub span: Span,
}

/// Atom 3: Two-Variant Durable Node (`Step` | `Park`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Step(StepNode),
    Park(ParkNode),
}

impl Node {
    pub fn span(&self) -> Span {
        match self {
            Node::Step(s) => s.span,
            Node::Park(p) => p.span,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Node::Step(s) => &s.name,
            Node::Park(p) => &p.name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepNode {
    pub name: String,
    pub output_type: Option<ProofType>,
    pub service: String,
    pub op: String,
    pub arg_refs: Vec<String>,
    pub using_seal: Option<String>,
    pub auth_secret: Option<String>,
    pub checks: Vec<String>,
    pub satisfies: Vec<SatisfiesCall>,
    pub undo: Option<UndoCall>,
    pub on_check_fail_loop: Option<String>,
    /// Tracks whether the source explicitly set these (banned in AI track mode when catalog is authoritative!)
    pub explicit_mutates: Option<bool>,
    pub explicit_sanitizer: Option<bool>,
    pub explicit_cost_cents: Option<u64>,
    pub mutates_external: bool,
    pub is_sanitizer: bool,
    pub requires_signed_by: BTreeSet<String>,
    pub cost_cents: u64,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkNode {
    pub name: String,
    pub output_type: Option<ProofType>,
    pub actors: Vec<String>,
    pub quorum: u32,
    pub target_var: String,
    pub surface: String,
    pub sms_text: Option<String>,
    pub on_stale: Option<String>,
    pub graduate: Option<GraduateRule>,
    pub default_pass_after_mins: Option<u32>,
    pub outcomes: Vec<ParkOutcome>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraduateRule {
    pub min_match_pct: u32,
    pub window_runs: u32,
    pub veto_mins: u32,
    pub demote_on_veto_streak: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkOutcome {
    pub trigger: String,
    pub action: ParkAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParkAction {
    Pass,
    Loop(String),
    Escalate(String),
    Unwind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub ty: ProofType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackDecl {
    pub name: String,
    pub version: u32,
    pub budget_cents: u64,
    pub ttl_hours: u32,
    pub max_rounds: u32,
    pub params: Vec<Param>,
    pub nodes: Vec<Node>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRole {
    /// Combined standalone file (`rail 1`)
    Combined,
    /// Host-owned, read-only capability catalog (`catalog 1`)
    Catalog,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub role: FileRole,
    pub rail_version: u32,
    pub imports: Vec<String>,
    pub seals: Vec<SealDecl>,
    pub contracts: Vec<ContractDecl>,
    pub tracks: Vec<TrackDecl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
    pub hint: Option<String>,
    pub span: Span,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error[{}] ({}): {}", self.code, self.span, self.message)?;
        if let Some(hint) = &self.hint {
            write!(f, "\n  hint: {hint}")?;
        }
        Ok(())
    }
}
