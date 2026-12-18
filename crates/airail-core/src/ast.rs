//! `.rail` v0.2 Abstract Syntax Tree (strictly non-Turing-complete boundary contract).

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RailMode {
    Advisory,
    Ratchet,
    Closed,
}

impl RailMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            RailMode::Advisory => "advisory",
            RailMode::Ratchet => "ratchet",
            RailMode::Closed => "closed",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RailFile {
    pub name: String,
    pub version: String,
    pub host: String,
    pub mode: RailMode,
    pub attrs: BTreeMap<String, Value>,
    pub layers: Vec<String>,
    pub caps: Vec<CapItem>,
    pub organs: Vec<OrganDecl>,
    pub sockets: Vec<SocketDecl>,
    pub routes: Vec<RoutesBlock>,
    pub mounts: Vec<MountBlock>,
    pub always: Vec<AlwaysBlock>,
    pub includes: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoneyPeriodKind {
    /// Fixed total/session cap (no `/period` suffix).
    Total,
    /// Per-call cap (`/call`, `/req`, `/step`).
    PerCall,
    /// Rate cap over a known duration in seconds (e.g. `/min`, `/hour`, `/day`, `/week`, `/month`).
    DurationSecs(u64),
    /// Unrecognized period — must NEVER be silently discarded.
    Unknown,
}

pub fn classify_money_period(period: Option<&str>) -> MoneyPeriodKind {
    match period {
        None => MoneyPeriodKind::Total,
        Some("call" | "req" | "request" | "step") => MoneyPeriodKind::PerCall,
        Some("s" | "sec" | "second") => MoneyPeriodKind::DurationSecs(1),
        Some("m" | "min" | "minute") => MoneyPeriodKind::DurationSecs(60),
        Some("h" | "hr" | "hour") => MoneyPeriodKind::DurationSecs(3_600),
        Some("d" | "day") => MoneyPeriodKind::DurationSecs(86_400),
        Some("w" | "wk" | "week") => MoneyPeriodKind::DurationSecs(604_800),
        Some("mo" | "month") => MoneyPeriodKind::DurationSecs(2_592_000),
        Some(_) => MoneyPeriodKind::Unknown,
    }
}

/// Convert a Money cap to conservative daily micro-USD for Airlock's `max_budget_micro_usd`.
/// Returns `Err` if the period is unknown (refuses silent policy loss).
pub fn money_to_daily_micro_usd(amount_micro_usd: u64, period: Option<&str>) -> Result<u64, String> {
    match classify_money_period(period) {
        MoneyPeriodKind::Total => Ok(amount_micro_usd),
        MoneyPeriodKind::PerCall => Ok(amount_micro_usd),
        MoneyPeriodKind::DurationSecs(secs) => {
            if secs <= 86_400 {
                let multiplier = 86_400u128 / (secs as u128);
                let scaled = (amount_micro_usd as u128).saturating_mul(multiplier);
                Ok(scaled.min(u64::MAX as u128) as u64)
            } else {
                // Longer window than 1 day (e.g. /week, /month): conservatively floor per-day ceiling
                // so single-day session enforcement is at least as strict as the declared period rate.
                let divisor = (secs as u128) / 86_400u128;
                let scaled = (amount_micro_usd as u128) / divisor.max(1);
                Ok(scaled.max(1) as u64)
            }
        }
        MoneyPeriodKind::Unknown => Err(format!(
            "unsupported spend period '/{}' (supported: /min, /hour, /day, /week, /month, /call, or bare total)",
            period.unwrap_or("")
        )),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Money { amount_micro_usd: u64, period: Option<String>, raw: String },
    Duration { ms: u64, raw: String },
    Ident(String),
    Path(Vec<String>),
    Call { name: String, args: Vec<(Option<String>, Value)> },
    List(Vec<Value>),
}

impl Value {
    pub fn display(&self) -> String {
        match self {
            Value::Str(s) => format!("\"{s}\""),
            Value::Int(n) => n.to_string(),
            Value::Float(f) => f.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Money { raw, .. } => raw.clone(),
            Value::Duration { raw, .. } => raw.clone(),
            Value::Ident(s) => s.clone(),
            Value::Path(p) => p.join("."),
            Value::Call { name, args } => {
                let inner: Vec<String> = args
                    .iter()
                    .map(|(k, v)| match k {
                        Some(k) => format!("{k}: {}", v.display()),
                        None => v.display(),
                    })
                    .collect();
                format!("{name}({})", inner.join(", "))
            }
            Value::List(items) => {
                let inner: Vec<String> = items.iter().map(Value::display).collect();
                format!("[{}]", inner.join(", "))
            }
        }
    }

    pub fn as_ident_or_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) | Value::Ident(s) => Some(s.as_str()),
            Value::Path(p) if p.len() == 1 => Some(p[0].as_str()),
            _ => None,
        }
    }

    pub fn as_string_list(&self) -> Option<Vec<String>> {
        match self {
            Value::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Value::Str(s) | Value::Ident(s) => out.push(s.clone()),
                        Value::Path(p) => out.push(p.join(".")),
                        _ => return None,
                    }
                }
                Some(out)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum CapItem {
    Resource {
        kind: String,
        name: Option<String>,
        attrs: BTreeMap<String, Value>,
        span: Span,
    },
    Taint {
        label: String,
        paths: Vec<String>,
        span: Span,
    },
    Classify {
        level: ClassifyLevel,
        paths: Vec<String>,
        span: Span,
    },
    Forbid {
        subject: String,
        inside: String,
        span: Span,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClassifyLevel {
    Secret,
    Pii,
}

impl ClassifyLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClassifyLevel::Secret => "secret",
            ClassifyLevel::Pii => "pii",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrganMod {
    Default,
    Pub,
    App,
    Dev,
}

impl OrganMod {
    pub fn as_str(&self) -> &'static str {
        match self {
            OrganMod::Default => "organ",
            OrganMod::Pub => "pub organ",
            OrganMod::App => "app organ",
            OrganMod::Dev => "dev organ",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct OrganDecl {
    pub modifier: OrganMod,
    pub name: String,
    pub attrs: BTreeMap<String, Value>,
    pub in_type: Option<String>,
    pub out_type: Option<String>,
    pub emits: Vec<String>,
    pub span: Span,
}

impl OrganDecl {
    pub fn layer(&self) -> Option<&str> {
        self.attrs.get("layer").and_then(Value::as_ident_or_str)
    }
    pub fn allow(&self) -> Vec<String> {
        self.attrs.get("allow").and_then(Value::as_string_list).unwrap_or_default()
    }
    pub fn dev_allow(&self) -> Vec<String> {
        self.attrs.get("dev_allow").and_then(Value::as_string_list).unwrap_or_default()
    }
    pub fn reaches(&self) -> Vec<String> {
        self.attrs.get("reaches").and_then(Value::as_string_list).unwrap_or_default()
    }
    pub fn shape(&self) -> Option<&Value> {
        self.attrs.get("shape")
    }
    pub fn exposure(&self) -> Option<&str> {
        self.attrs.get("exposure").and_then(Value::as_ident_or_str)
    }
    pub fn consistency(&self) -> Option<&Value> {
        self.attrs.get("consistency")
    }
    pub fn path(&self) -> Option<&str> {
        self.attrs.get("path").and_then(Value::as_ident_or_str)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SocketDecl {
    pub name: String,
    pub attrs: BTreeMap<String, Value>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RoutesBlock {
    pub attrs: BTreeMap<String, Value>,
    pub rules: Vec<RouteRule>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaintAction {
    Propagate,
    RequireApproval,
    Block,
}

impl TaintAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            TaintAction::Propagate => "propagate",
            TaintAction::RequireApproval => "require_approval",
            TaintAction::Block => "block",
        }
    }

    /// Higher rank = stricter protection.
    pub fn strictness(opt: Option<Self>) -> u8 {
        match opt {
            None => 0,
            Some(TaintAction::Propagate) => 1,
            Some(TaintAction::RequireApproval) => 2,
            Some(TaintAction::Block) => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum RouteKind {
    /// Past-tense domain-fact cascade: `on source.fact -> [targets]`
    Cascade {
        fact: String,
        targets: Vec<String>,
    },
    /// Explicit boundary seam: `from -> to`
    Seam {
        from: String,
        to: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct RouteRule {
    pub kind: RouteKind,
    pub attrs: BTreeMap<String, Value>,
    pub map_entries: Vec<(String, String)>,
    pub taint: Option<TaintAction>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MountBlock {
    pub component: String,
    pub at: Option<String>,
    /// One or more target machine contexts (`to app.flow` or `to chat.flow, composer.flow`).
    /// Empty when inherited from the enclosing mount.
    pub machines: Vec<String>,
    pub items: Vec<MountItem>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FactArgValue {
    Path(String),
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq)]
pub struct FactArg {
    pub name: Option<String>,
    pub value: FactArgValue,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FactCall {
    pub fact: String,
    pub args: Vec<FactArg>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ItemBinding {
    pub port: String,
    pub from: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ItemSignal {
    pub signal: String,
    pub call: FactCall,
    pub always_enabled: bool,
    pub span: Span,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ItemBlock {
    pub bindings: Vec<ItemBinding>,
    pub signals: Vec<ItemSignal>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EachArm {
    pub tag: Option<String>,
    pub target: String,
    pub body: ItemBlock,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MatchCase {
    pub tag: String,
    pub mount: MountBlock,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum MountItem {
    /// `port <- view.field`
    Binding {
        port: String,
        from: String,
        span: Span,
    },
    /// `on signal -> fact(item.field)?`
    Signal {
        signal: String,
        call: FactCall,
        always_enabled: bool,
        span: Span,
    },
    /// Flat collection mount:
    /// `each port <- view.rows (key: id) as Target { ... }`
    /// or `each port <- view.rows (key: id) match kind { tag => Target { ... } }`
    Each {
        port: String,
        from: String,
        key: String,
        match_field: Option<String>,
        arms: Vec<EachArm>,
        span: Span,
    },
    /// Unconditional nested `mount Target (at port)? (to Source)? { ... }`
    SubMount(MountBlock),
    /// Conditional `when view.flag mount Target at port (to Source)? { ... }`
    WhenMount {
        from: String,
        mount: MountBlock,
        span: Span,
    },
    /// Switched `match view.tag at port { tag => mount Target (to Source)? { ... } }`
    MatchMount {
        from: String,
        at: String,
        cases: Vec<MatchCase>,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct AlwaysBlock {
    pub description: String,
    pub pred: Pred,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            CmpOp::Eq => "==",
            CmpOp::Ne => "!=",
            CmpOp::Lt => "<",
            CmpOp::Le => "<=",
            CmpOp::Gt => ">",
            CmpOp::Ge => ">=",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Pred {
    Or(Box<Pred>, Box<Pred>),
    Implies(Box<Pred>, Box<Pred>),
    And(Box<Pred>, Box<Pred>),
    Not(Box<Pred>),
    TaintedBy { path: String, label: String },
    Compare { left: Value, op: CmpOp, right: Value },
    Atom(Value),
}

impl Pred {
    pub fn display(&self) -> String {
        match self {
            Pred::Or(a, b) => format!("({} or {})", a.display(), b.display()),
            Pred::Implies(a, b) => format!("({} => {})", a.display(), b.display()),
            Pred::And(a, b) => format!("({} and {})", a.display(), b.display()),
            Pred::Not(a) => format!("not {}", a.display()),
            Pred::TaintedBy { path, label } => format!("tainted_by({path}, {label})"),
            Pred::Compare { left, op, right } => {
                format!("{} {} {}", left.display(), op.as_str(), right.display())
            }
            Pred::Atom(v) => v.display(),
        }
    }
}
