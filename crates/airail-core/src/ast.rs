//! The 3-Atom Air Rail AST & IR:
//! 1. `ValueType` (Proof-carrying metadata: provenance, freshness basis, 2D taint, secret)
//! 2. `Seal` (Monotonic capability partial order `<=`)
//! 3. `Node` (`Step` | `Park`) composed into bounded `Track`s

use std::collections::BTreeSet;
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

/// Atom 1: Unified Proof-Carrying Value Type.
/// Unifies `Plain`, `Draft<T>`, `Signed<T, Actor>`, `Fresh<T>`, `Tainted<T, Conf, Integ>`, `Secret<K>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofType {
    pub base: String,
    pub is_draft: bool,
    pub is_fresh: bool,
    pub is_secret: bool,
    /// Actors whose cryptographic attestation (`attest::Attestation`) is proven on this value.
    /// Any of these actors satisfies a union requirement like `Signed<Rollup, virtual_tim | tim>`.
    pub signed_by: BTreeSet<String>,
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
            signed_by: BTreeSet::new(),
            conf: Confidentiality::Public,
            integ: Integrity::Verified,
        }
    }

    pub fn display_compact(&self) -> String {
        if self.is_secret {
            return format!("Secret<{}>", self.base);
        }
        let mut s = self.base.clone();
        if !self.signed_by.is_empty() {
            let actors: Vec<&str> = self.signed_by.iter().map(|a| a.as_str()).collect();
            s = format!("Signed<{s}, {}>", actors.join(" | "));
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
        min_score_bps: u32, // e.g., 9400 = 0.94
    },
    Service {
        service_id: String,
        /// If non-empty, mutating ops on this service require input signed by one of these actors.
        requires_signed_by: BTreeSet<String>,
        accepts_max_conf: Confidentiality,
        requires_min_integ: Integrity,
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
    pub undo: Option<String>,
    pub on_check_fail_loop: Option<String>,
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
    pub trigger: String, // "ship" | "approve" | "revise" | "reject" | "deny" | "timeout" | "escalate"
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub rail_version: u32,
    pub imports: Vec<String>,
    pub seals: Vec<SealDecl>,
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
