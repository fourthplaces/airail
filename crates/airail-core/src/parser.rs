//! Fail-closed recursive-descent parser for `.rail` (v0.2 Hardened).
//! Every unknown keyword or field is a hard compile error (`E022`).
//! `undo` blocks are parsed as structured `service.op(args...)` calls (empty `undo {}` rejected!).

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::*;

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    Str(String),
    Num(String),
    Dollar(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Le,        // <=
    Ge,        // >=
    Colon,
    Comma,
    Dot,
    Eq,
    Pipe,
    Amp,
    Arrow,     // =>
    ThinArrow, // ->
    Eof,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    span: Span,
}

fn tokenize(src: &str) -> Result<Vec<Tok>, Diagnostic> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut out = Vec::new();

    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch == ' ' || ch == '\t' || ch == '\r' || ch == ';' {
            i += 1;
            col += 1;
            continue;
        }
        if ch == '\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if src[i..].starts_with('·') {
            i += '·'.len_utf8();
            col += 1;
            continue;
        }
        if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let span = Span { line, col };
        match ch {
            '{' => { out.push(Tok { kind: TokKind::LBrace, span }); i += 1; col += 1; }
            '}' => { out.push(Tok { kind: TokKind::RBrace, span }); i += 1; col += 1; }
            '(' => { out.push(Tok { kind: TokKind::LParen, span }); i += 1; col += 1; }
            ')' => { out.push(Tok { kind: TokKind::RParen, span }); i += 1; col += 1; }
            '[' => { out.push(Tok { kind: TokKind::LBracket, span }); i += 1; col += 1; }
            ']' => { out.push(Tok { kind: TokKind::RBracket, span }); i += 1; col += 1; }
            '<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Tok { kind: TokKind::Le, span });
                    i += 2; col += 2;
                } else {
                    out.push(Tok { kind: TokKind::LAngle, span });
                    i += 1; col += 1;
                }
            }
            '>' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Tok { kind: TokKind::Ge, span });
                    i += 2; col += 2;
                } else {
                    out.push(Tok { kind: TokKind::RAngle, span });
                    i += 1; col += 1;
                }
            }
            ':' => { out.push(Tok { kind: TokKind::Colon, span }); i += 1; col += 1; }
            ',' => { out.push(Tok { kind: TokKind::Comma, span }); i += 1; col += 1; }
            '.' => { out.push(Tok { kind: TokKind::Dot, span }); i += 1; col += 1; }
            '|' => { out.push(Tok { kind: TokKind::Pipe, span }); i += 1; col += 1; }
            '&' => { out.push(Tok { kind: TokKind::Amp, span }); i += 1; col += 1; }
            '=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    out.push(Tok { kind: TokKind::Arrow, span });
                    i += 2; col += 2;
                } else {
                    out.push(Tok { kind: TokKind::Eq, span });
                    i += 1; col += 1;
                }
            }
            '-' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    out.push(Tok { kind: TokKind::ThinArrow, span });
                    i += 2; col += 2;
                } else {
                    return Err(Diagnostic {
                        code: "E001",
                        message: format!("unexpected character '{ch}'"),
                        hint: None,
                        span,
                    });
                }
            }
            '"' => {
                i += 1; col += 1;
                let mut s = String::new();
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1; col += 1;
                        let ch_esc = src[i..].chars().next().unwrap();
                        s.push(ch_esc);
                        i += ch_esc.len_utf8(); col += 1;
                    } else {
                        let ch_u = src[i..].chars().next().unwrap();
                        if ch_u == '\n' { line += 1; col = 0; }
                        s.push(ch_u);
                        i += ch_u.len_utf8(); col += 1;
                    }
                }
                if i >= bytes.len() {
                    return Err(Diagnostic {
                        code: "E002",
                        message: "unterminated string literal".into(),
                        hint: Some("add closing `\"`".into()),
                        span,
                    });
                }
                i += 1; col += 1;
                out.push(Tok { kind: TokKind::Str(s), span });
            }
            '$' => {
                i += 1; col += 1;
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1; col += 1;
                }
                let val = src[start..i].to_string();
                if val.is_empty() {
                    return Err(Diagnostic {
                        code: "E003",
                        message: "expected dollar amount after `$` (e.g. `$0.75`)".into(),
                        hint: None,
                        span,
                    });
                }
                out.push(Tok { kind: TokKind::Dollar(val), span });
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'%')
                {
                    i += 1; col += 1;
                }
                out.push(Tok { kind: TokKind::Num(src[start..i].to_string()), span });
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
                {
                    i += 1; col += 1;
                }
                out.push(Tok { kind: TokKind::Ident(src[start..i].to_string()), span });
            }
            _ => {
                return Err(Diagnostic {
                    code: "E001",
                    message: format!("unexpected character '{ch}'"),
                    hint: None,
                    span,
                });
            }
        }
    }

    out.push(Tok { kind: TokKind::Eof, span: Span { line, col } });
    Ok(out)
}

fn parse_dollars_to_cents(s: &str, span: Span) -> Result<u64, Diagnostic> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 2 {
        return Err(Diagnostic { code: "E004", message: format!("invalid dollar amount `${s}`"), hint: None, span });
    }
    let dollars: u64 = parts[0].parse().map_err(|_| Diagnostic {
        code: "E004", message: format!("invalid dollar amount `${s}`"), hint: None, span,
    })?;
    let cents: u64 = if parts.len() == 2 {
        let frac = parts[1];
        match frac.len() {
            0 => 0,
            1 => frac.parse::<u64>().unwrap_or(0) * 10,
            _ => frac[..2].parse::<u64>().unwrap_or(0),
        }
    } else {
        0
    };
    Ok(dollars * 100 + cents)
}

fn parse_duration_hours(s: &str, span: Span) -> Result<u32, Diagnostic> {
    if let Some(d) = s.strip_suffix('d') {
        return d.parse::<u32>().map(|v| v * 24).map_err(|_| Diagnostic {
            code: "E005", message: format!("invalid duration `{s}`"), hint: Some("use e.g. `72h` or `7d`".into()), span,
        });
    }
    if let Some(h) = s.strip_suffix('h') {
        return h.parse::<u32>().map_err(|_| Diagnostic {
            code: "E005", message: format!("invalid duration `{s}`"), hint: Some("use e.g. `72h` or `7d`".into()), span,
        });
    }
    s.parse::<u32>().map_err(|_| Diagnostic {
        code: "E005", message: format!("invalid duration `{s}`"), hint: Some("use e.g. `72h` or `7d`".into()), span,
    })
}

fn parse_duration_mins(s: &str, span: Span) -> Result<u32, Diagnostic> {
    if let Some(m) = s.strip_suffix('m') {
        return m.parse::<u32>().map_err(|_| Diagnostic {
            code: "E005", message: format!("invalid minute duration `{s}`"), hint: None, span,
        });
    }
    if let Some(h) = s.strip_suffix('h') {
        return h.parse::<u32>().map(|v| v * 60).map_err(|_| Diagnostic {
            code: "E005", message: format!("invalid duration `{s}`"), hint: None, span,
        });
    }
    s.parse::<u32>().map_err(|_| Diagnostic {
        code: "E005", message: format!("invalid duration `{s}`"), hint: None, span,
    })
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }

    fn bump(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }

    fn is_ident(&self, kw: &str) -> bool {
        matches!(&self.peek().kind, TokKind::Ident(s) if s == kw)
    }

    fn eat_ident(&mut self, kw: &str) -> bool {
        if self.is_ident(kw) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_ident(&mut self, ctx: &str) -> Result<(String, Span), Diagnostic> {
        let t = self.bump();
        match t.kind {
            TokKind::Ident(s) => Ok((s, t.span)),
            _ => Err(Diagnostic {
                code: "E010",
                message: format!("expected identifier for {ctx}, found {:?}", t.kind),
                hint: None,
                span: t.span,
            }),
        }
    }

    fn expect_bool(&mut self, ctx: &str) -> Result<bool, Diagnostic> {
        let (s, span) = self.expect_ident(ctx)?;
        match s.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(Diagnostic {
                code: "E012",
                message: format!("expected `true` or `false` for {ctx}, found `{s}`"),
                hint: None,
                span,
            }),
        }
    }

    fn expect_str(&mut self, ctx: &str) -> Result<(String, Span), Diagnostic> {
        let t = self.bump();
        match t.kind {
            TokKind::Str(s) => Ok((s, t.span)),
            _ => Err(Diagnostic {
                code: "E011",
                message: format!("expected string literal for {ctx}, found {:?}", t.kind),
                hint: None,
                span: t.span,
            }),
        }
    }

    fn expect_tok(&mut self, expected: TokKind, label: &str) -> Result<Span, Diagnostic> {
        let t = self.bump();
        if t.kind == expected {
            Ok(t.span)
        } else {
            Err(Diagnostic {
                code: "E012",
                message: format!("expected {label}, found {:?}", t.kind),
                hint: None,
                span: t.span,
            })
        }
    }

    fn unknown_field(&self, scope: &str, field: &str, allowed: &str, span: Span) -> Diagnostic {
        Diagnostic {
            code: "E022",
            message: format!("unknown field `{field}` inside {scope} (fail-closed parser rejects typos)"),
            hint: Some(format!("allowed fields: {allowed}")),
            span,
        }
    }

    fn parse_str_list(&mut self) -> Result<Vec<String>, Diagnostic> {
        self.expect_tok(TokKind::LBracket, "`[`")?;
        let mut items = Vec::new();
        while self.peek().kind != TokKind::RBracket && self.peek().kind != TokKind::Eof {
            let t = self.bump();
            match t.kind {
                TokKind::Str(s) | TokKind::Ident(s) => items.push(s),
                _ => {
                    return Err(Diagnostic {
                        code: "E013",
                        message: format!("expected string or identifier in list, found {:?}", t.kind),
                        hint: None,
                        span: t.span,
                    });
                }
            }
            if self.peek().kind == TokKind::Comma {
                self.bump();
            }
        }
        self.expect_tok(TokKind::RBracket, "`]`")?;
        Ok(items)
    }

    fn parse_raw_brace_block(&mut self) -> Result<(String, Span), Diagnostic> {
        let open_span = self.expect_tok(TokKind::LBrace, "`{`")?;
        let mut depth = 1usize;
        let mut parts = Vec::new();
        while depth > 0 && self.peek().kind != TokKind::Eof {
            let t = self.bump();
            match t.kind {
                TokKind::LBrace => { depth += 1; parts.push("{".into()); }
                TokKind::RBrace => {
                    depth -= 1;
                    if depth > 0 { parts.push("}".into()); }
                }
                TokKind::Ident(s) | TokKind::Num(s) => parts.push(s),
                TokKind::Str(s) => parts.push(format!("\"{s}\"")),
                TokKind::Dollar(s) => parts.push(format!("${s}")),
                TokKind::LParen => parts.push("(".into()),
                TokKind::RParen => parts.push(")".into()),
                TokKind::LBracket => parts.push("[".into()),
                TokKind::RBracket => parts.push("]".into()),
                TokKind::LAngle => parts.push("<".into()),
                TokKind::RAngle => parts.push(">".into()),
                TokKind::Le => parts.push("<=".into()),
                TokKind::Ge => parts.push(">=".into()),
                TokKind::Colon => parts.push(":".into()),
                TokKind::Comma => parts.push(",".into()),
                TokKind::Dot => parts.push(".".into()),
                TokKind::Eq => parts.push("=".into()),
                TokKind::Pipe => parts.push("|".into()),
                TokKind::Amp => parts.push("&".into()),
                TokKind::Arrow => parts.push("=>".into()),
                TokKind::ThinArrow => parts.push("->".into()),
                TokKind::Eof => break,
            }
        }
        Ok((parts.join(" "), open_span))
    }

    /// Parses a structured `undo { service.op(args...) }` block (rejects empty `undo {}`!).
    fn parse_undo_block(&mut self) -> Result<UndoCall, Diagnostic> {
        let span = self.expect_tok(TokKind::LBrace, "`{`")?;
        if self.peek().kind == TokKind::RBrace {
            return Err(Diagnostic {
                code: "E602",
                message: "empty `undo {}` block is forbidden".into(),
                hint: Some("provide a concrete inverse call like `undo { dotwork.delete_preview(draft) }`".into()),
                span,
            });
        }
        let (service, _) = self.expect_ident("undo service name")?;
        self.expect_tok(TokKind::Dot, "`.` between undo service and operation")?;
        let (op, _) = self.expect_ident("undo operation name")?;
        let mut arg_refs = Vec::new();
        self.expect_tok(TokKind::LParen, "`(`")?;
        while self.peek().kind != TokKind::RParen && self.peek().kind != TokKind::Eof {
            let t = self.bump();
            if let TokKind::Ident(arg) = t.kind {
                if self.peek().kind == TokKind::Colon {
                    self.bump();
                    let v = self.bump();
                    if let TokKind::Ident(vref) = v.kind {
                        arg_refs.push(vref);
                    }
                } else {
                    arg_refs.push(arg);
                }
            }
            if self.peek().kind == TokKind::Comma {
                self.bump();
            }
        }
        self.expect_tok(TokKind::RParen, "`)`")?;
        self.expect_tok(TokKind::RBrace, "`}` closing undo block")?;
        Ok(UndoCall { service, op, arg_refs, span })
    }

    fn parse_proof_type(&mut self) -> Result<ProofType, Diagnostic> {
        let (head, span) = self.expect_ident("type name")?;
        if self.peek().kind != TokKind::LAngle {
            return Ok(ProofType::plain(head));
        }
        self.bump(); // `<`
        match head.as_str() {
            "Draft" => {
                let mut inner = self.parse_proof_type()?;
                self.expect_tok(TokKind::RAngle, "`>`")?;
                inner.is_draft = true;
                inner.integ = Integrity::Generated;
                Ok(inner)
            }
            "Fresh" => {
                let mut inner = self.parse_proof_type()?;
                self.expect_tok(TokKind::RAngle, "`>`")?;
                inner.is_fresh = true;
                Ok(inner)
            }
            "Secret" => {
                let (k, _) = self.expect_ident("secret key kind")?;
                self.expect_tok(TokKind::RAngle, "`>`")?;
                let mut pt = ProofType::plain(k);
                pt.is_secret = true;
                pt.conf = Confidentiality::Secret;
                pt.integ = Integrity::Trusted;
                Ok(pt)
            }
            "Signed" => {
                let mut inner = self.parse_proof_type()?;
                self.expect_tok(TokKind::Comma, "`,` before signer actor")?;
                let mut signers = BTreeSet::new();
                let mut is_union = false;
                let mut is_conj = false;
                loop {
                    let (actor, _) = self.expect_ident("signer actor")?;
                    signers.insert(actor);
                    if self.peek().kind == TokKind::Pipe {
                        self.bump();
                        is_union = true;
                    } else if self.peek().kind == TokKind::Amp {
                        self.bump();
                        is_conj = true;
                    } else {
                        break;
                    }
                }
                self.expect_tok(TokKind::RAngle, "`>`")?;
                if is_union && is_conj {
                    return Err(Diagnostic {
                        code: "E016",
                        message: "cannot mix `|` and `&` in one `Signed<...>` signer expression".into(),
                        hint: Some("use either `Signed<T, a | b>` (OR) or `Signed<T, a & b>` (AND)".into()),
                        span,
                    });
                }
                inner.signers = if is_union {
                    SignerProof::OneOf(signers)
                } else {
                    SignerProof::AllOf(signers)
                };
                inner.is_draft = false;
                inner.integ = Integrity::Verified;
                Ok(inner)
            }
            "Tainted" => {
                let mut inner = self.parse_proof_type()?;
                self.expect_tok(TokKind::Comma, "`,` before confidentiality label")?;
                let (c_str, c_span) = self.expect_ident("confidentiality label")?;
                let conf = Confidentiality::parse(&c_str).ok_or(Diagnostic {
                    code: "E014",
                    message: format!("unknown confidentiality label `{c_str}`"),
                    hint: Some("use one of: public, workspace, private, secret".into()),
                    span: c_span,
                })?;
                inner.conf = conf;
                if self.peek().kind == TokKind::Comma {
                    self.bump();
                    let (i_str, i_span) = self.expect_ident("integrity label")?;
                    let integ = Integrity::parse(&i_str).ok_or(Diagnostic {
                        code: "E015",
                        message: format!("unknown integrity label `{i_str}`"),
                        hint: Some("use one of: untrusted, generated, verified, trusted".into()),
                        span: i_span,
                    })?;
                    inner.integ = integ;
                }
                self.expect_tok(TokKind::RAngle, "`>`")?;
                Ok(inner)
            }
            other => Err(Diagnostic {
                code: "E016",
                message: format!("unknown proof wrapper `{other}<...>`"),
                hint: Some("supported wrappers: Draft, Signed, Fresh, Tainted, Secret".into()),
                span,
            }),
        }
    }

    fn parse_params(&mut self) -> Result<Vec<Param>, Diagnostic> {
        let mut params = Vec::new();
        self.expect_tok(TokKind::LParen, "`(`")?;
        while self.peek().kind != TokKind::RParen && self.peek().kind != TokKind::Eof {
            let (pname, _) = self.expect_ident("param name")?;
            self.expect_tok(TokKind::Colon, "`:`")?;
            let ty = self.parse_proof_type()?;
            params.push(Param { name: pname, ty });
            if self.peek().kind == TokKind::Comma {
                self.bump();
            }
        }
        self.expect_tok(TokKind::RParen, "`)`")?;
        Ok(params)
    }

    fn parse_op_spec(&mut self) -> Result<OpSpec, Diagnostic> {
        let span = self.bump().span; // `op`
        let (name, _) = self.expect_ident("op name")?;
        let params = self.parse_params()?;
        let mut mutates = false;
        let mut is_sanitizer = false;
        let mut cost_cents = 0u64;
        let mut undo_op = None;
        if self.peek().kind == TokKind::LBrace {
            self.bump();
            while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
                let (k, kspan) = self.expect_ident("op field")?;
                self.expect_tok(TokKind::Colon, "`:`")?;
                match k.as_str() {
                    "mutates" => mutates = self.expect_bool("mutates")?,
                    "sanitizer" => is_sanitizer = self.expect_bool("sanitizer")?,
                    "cost" => {
                        let t = self.bump();
                        match t.kind {
                            TokKind::Dollar(d) => cost_cents = parse_dollars_to_cents(&d, t.span)?,
                            _ => return Err(Diagnostic { code: "E004", message: "expected `$amount` for op `cost`".into(), hint: None, span: t.span }),
                        }
                    }
                    "undo_op" => undo_op = Some(self.expect_ident("undo_op name")?.0),
                    other => return Err(self.unknown_field("op", other, "mutates, sanitizer, cost, undo_op", kspan)),
                }
                if self.peek().kind == TokKind::Comma {
                    self.bump();
                }
            }
            self.expect_tok(TokKind::RBrace, "`}`")?;
        }
        Ok(OpSpec { name, params, mutates, is_sanitizer, cost_cents, undo_op, span })
    }

    fn parse_program(&mut self) -> Result<Program, Diagnostic> {
        let mut role = FileRole::Combined;
        let mut rail_version = 1u32;
        if self.eat_ident("catalog") {
            role = FileRole::Catalog;
            if let TokKind::Num(n) = self.peek().kind.clone() {
                self.bump();
                rail_version = n.parse().unwrap_or(1);
            }
        } else if self.eat_ident("rail") {
            if let TokKind::Num(n) = self.peek().kind.clone() {
                self.bump();
                rail_version = n.parse().unwrap_or(1);
            }
        }

        let mut imports = Vec::new();
        let mut seals = Vec::new();
        let mut contracts = Vec::new();
        let mut tracks = Vec::new();

        while self.peek().kind != TokKind::Eof {
            if self.eat_ident("import") {
                let (path, _) = self.expect_str("import path")?;
                if self.eat_ident("as") {
                    let _ = self.expect_ident("import alias")?;
                }
                imports.push(path);
            } else if self.is_ident("seal") {
                seals.push(self.parse_seal()?);
            } else if self.is_ident("contract") {
                contracts.push(self.parse_contract()?);
            } else if self.is_ident("track") {
                tracks.push(self.parse_track()?);
            } else {
                let t = self.peek().clone();
                return Err(Diagnostic {
                    code: "E017",
                    message: format!("unexpected top-level token {:?}", t.kind),
                    hint: Some("expected `import`, `seal`, `contract`, or `track`".into()),
                    span: t.span,
                });
            }
        }

        Ok(Program { role, rail_version, imports, seals, contracts, tracks })
    }

    fn parse_dotted_path(&mut self) -> Result<Vec<String>, Diagnostic> {
        let mut parts = vec![self.expect_ident("path segment")?.0];
        while self.peek().kind == TokKind::Dot {
            self.bump();
            parts.push(self.expect_ident("path segment")?.0);
        }
        Ok(parts)
    }

    fn parse_usize_tok(&mut self, ctx: &str) -> Result<usize, Diagnostic> {
        let t = self.bump();
        match t.kind {
            TokKind::Num(n) => n.trim_end_matches('%').parse::<usize>().map_err(|_| Diagnostic {
                code: "E012",
                message: format!("expected integer for {ctx}, found `{n}`"),
                hint: None,
                span: t.span,
            }),
            _ => Err(Diagnostic {
                code: "E012",
                message: format!("expected integer for {ctx}"),
                hint: None,
                span: t.span,
            }),
        }
    }

    fn parse_contract(&mut self) -> Result<ContractDecl, Diagnostic> {
        let span = self.bump().span; // `contract`
        let (name, _) = self.expect_ident("contract name")?;
        let params = self.parse_params()?;
        self.expect_tok(TokKind::LBrace, "`{`")?;
        let mut rules = Vec::new();

        while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
            let (kw, rspan) = self.expect_ident("contract rule")?;
            match kw.as_str() {
                "ground" => {
                    let target = self.parse_dotted_path()?;
                    if !self.eat_ident("in") {
                        return Err(Diagnostic {
                            code: "E022",
                            message: "expected `in <source_param>` after `ground <path>`".into(),
                            hint: Some("example: `ground out.prose in src by citation`".into()),
                            span: self.peek().span,
                        });
                    }
                    let (source_param, _) = self.expect_ident("source parameter")?;
                    if !self.eat_ident("by") {
                        return Err(Diagnostic {
                            code: "E022",
                            message: "expected `by citation|verbatim|cited_source` in `ground` rule".into(),
                            hint: None,
                            span: self.peek().span,
                        });
                    }
                    let (mstr, mspan) = self.expect_ident("grounding mode")?;
                    let mode = match mstr.as_str() {
                        "citation" => GroundMode::Citation,
                        "verbatim" => GroundMode::Verbatim,
                        "cited_source" => GroundMode::CitedSource,
                        other => {
                            return Err(self.unknown_field(
                                "ground mode",
                                other,
                                "citation, verbatim, cited_source",
                                mspan,
                            ));
                        }
                    };
                    rules.push(ContractRule::Ground { target, source_param, mode, span: rspan });
                }
                "require" => {
                    if self.eat_ident("distinct") {
                        self.expect_tok(TokKind::LParen, "`(`")?;
                        let path = self.parse_dotted_path()?;
                        self.expect_tok(TokKind::RParen, "`)`")?;
                        self.expect_tok(TokKind::Ge, "`>=`")?;
                        let min = self.parse_usize_tok("distinct minimum")?;
                        rules.push(ContractRule::RequireDistinct { path, min, span: rspan });
                    } else if self.eat_ident("unique") {
                        self.expect_tok(TokKind::LParen, "`(`")?;
                        let path = self.parse_dotted_path()?;
                        self.expect_tok(TokKind::RParen, "`)`")?;
                        rules.push(ContractRule::RequireUnique { path, span: rspan });
                    } else {
                        let path = self.parse_dotted_path()?;
                        self.expect_tok(TokKind::Le, "`<=`")?;
                        let max = self.parse_usize_tok("max count")?;
                        rules.push(ContractRule::RequireMaxLen { path, max, span: rspan });
                    }
                }
                "forbid" => {
                    let path = self.parse_dotted_path()?;
                    if self.eat_ident("matches") {
                        let banned = self.parse_str_list()?;
                        rules.push(ContractRule::ForbidMatches { path, banned, span: rspan });
                    } else {
                        self.expect_tok(TokKind::RAngle, "`>`")?;
                        let max = self.parse_usize_tok("forbid max length")?;
                        rules.push(ContractRule::ForbidMaxLen { path, max, span: rspan });
                    }
                }
                "stable" => {
                    let path = self.parse_dotted_path()?;
                    if !self.eat_ident("drift") {
                        return Err(Diagnostic {
                            code: "E022",
                            message: "expected `drift <= N%` in `stable` rule".into(),
                            hint: Some("example: `stable out.sections.name drift <= 20% against prev`".into()),
                            span: self.peek().span,
                        });
                    }
                    self.expect_tok(TokKind::Le, "`<=`")?;
                    let max_drift_pct = self.parse_usize_tok("drift percent")? as u32;
                    if !self.eat_ident("against") {
                        return Err(Diagnostic {
                            code: "E022",
                            message: "expected `against <prev_param>` in `stable` rule".into(),
                            hint: None,
                            span: self.peek().span,
                        });
                    }
                    let (against_param, _) = self.expect_ident("previous state param")?;
                    rules.push(ContractRule::Stable { path, max_drift_pct, against_param, span: rspan });
                }
                "freeze" => {
                    let path = self.parse_dotted_path()?;
                    if !self.eat_ident("against") {
                        return Err(Diagnostic {
                            code: "E022",
                            message: "expected `against <prev_param>` in `freeze` rule".into(),
                            hint: Some("example: `freeze out.writeups against prev`".into()),
                            span: self.peek().span,
                        });
                    }
                    let (against_param, _) = self.expect_ident("previous state param")?;
                    rules.push(ContractRule::Freeze { path, against_param, span: rspan });
                }
                other => {
                    return Err(self.unknown_field(
                        "contract",
                        other,
                        "ground, require, forbid, stable, freeze",
                        rspan,
                    ));
                }
            }
            if self.peek().kind == TokKind::Comma {
                self.bump();
            }
        }
        self.expect_tok(TokKind::RBrace, "`}`")?;
        if rules.is_empty() {
            return Err(Diagnostic {
                code: "E606",
                message: format!("empty `contract {name}` is forbidden"),
                hint: Some("declare at least one `ground`, `require`, `forbid`, `stable`, or `freeze` rule".into()),
                span,
            });
        }
        Ok(ContractDecl { name, params, rules, span })
    }

    fn parse_seal(&mut self) -> Result<SealDecl, Diagnostic> {
        let span = self.bump().span; // `seal`
        let (name, _) = self.expect_ident("seal name")?;
        self.expect_tok(TokKind::Eq, "`=`")?;
        let (kind_kw, kind_span) = self.expect_ident("seal kind")?;

        let kind = match kind_kw.as_str() {
            "human" => {
                self.expect_tok(TokKind::LParen, "`(`")?;
                let (person_id, _) = self.expect_str("human id")?;
                self.expect_tok(TokKind::RParen, "`)`")?;
                let mut channels = Vec::new();
                let mut quiet_hours = None;
                let mut max_interrupts_per_day = None;
                if self.peek().kind == TokKind::LBrace {
                    self.bump();
                    while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
                        let (k, kspan) = self.expect_ident("human field")?;
                        self.expect_tok(TokKind::Colon, "`:`")?;
                        match k.as_str() {
                            "channels" => channels = self.parse_str_list()?,
                            "quiet" => quiet_hours = Some(self.expect_str("quiet hours")?.0),
                            "max_interrupts" => {
                                let t = self.bump();
                                match t.kind {
                                    TokKind::Num(n) => max_interrupts_per_day = n.parse().ok(),
                                    _ => return Err(Diagnostic { code: "E012", message: "expected integer for `max_interrupts`".into(), hint: None, span: t.span }),
                                }
                            }
                            other => return Err(self.unknown_field("human seal", other, "channels, quiet, max_interrupts", kspan)),
                        }
                        if self.peek().kind == TokKind::Comma { self.bump(); }
                    }
                    self.expect_tok(TokKind::RBrace, "`}`")?;
                }
                SealKind::Human { person_id, channels, quiet_hours, max_interrupts_per_day }
            }
            "pool" => {
                self.expect_tok(TokKind::LParen, "`(`")?;
                let (pool_id, _) = self.expect_str("pool id")?;
                self.expect_tok(TokKind::RParen, "`)`")?;
                let mut roles = Vec::new();
                let mut sla_mins = 20u32;
                let mut golden_rate_pct = 5u32;
                let mut default_quorum = 1u32;
                let mut channels = Vec::new();
                if self.peek().kind == TokKind::LBrace {
                    self.bump();
                    while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
                        let (k, kspan) = self.expect_ident("pool field")?;
                        self.expect_tok(TokKind::Colon, "`:`")?;
                        match k.as_str() {
                            "roles" => roles = self.parse_str_list()?,
                            "channels" => channels = self.parse_str_list()?,
                            "sla" => {
                                let t = self.bump();
                                if let TokKind::Num(n) = t.kind { sla_mins = parse_duration_mins(&n, t.span)?; }
                                else { return Err(Diagnostic { code: "E005", message: "expected duration for `sla`".into(), hint: None, span: t.span }); }
                            }
                            "golden_rate" => {
                                let t = self.bump();
                                if let TokKind::Num(n) = t.kind { golden_rate_pct = n.trim_end_matches('%').parse().unwrap_or(5); }
                                else { return Err(Diagnostic { code: "E012", message: "expected percentage for `golden_rate`".into(), hint: None, span: t.span }); }
                            }
                            "quorum" => {
                                let t = self.bump();
                                if let TokKind::Num(n) = t.kind { default_quorum = n.parse().unwrap_or(1); }
                                else { return Err(Diagnostic { code: "E012", message: "expected integer for `quorum`".into(), hint: None, span: t.span }); }
                            }
                            other => return Err(self.unknown_field("pool seal", other, "roles, channels, sla, golden_rate, quorum", kspan)),
                        }
                        if self.peek().kind == TokKind::Comma { self.bump(); }
                    }
                    self.expect_tok(TokKind::RBrace, "`}`")?;
                }
                SealKind::Pool { pool_id, roles, sla_mins, golden_rate_pct, default_quorum, channels }
            }
            "model" => {
                self.expect_tok(TokKind::LParen, "`(`")?;
                let (model_id, _) = self.expect_str("model id")?;
                self.expect_tok(TokKind::RParen, "`)`")?;
                let mut accepts_max_conf = Confidentiality::Workspace;
                let mut budget_cents = None;
                if self.peek().kind == TokKind::LBrace {
                    self.bump();
                    while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
                        let (k, kspan) = self.expect_ident("model field")?;
                        self.expect_tok(TokKind::Colon, "`:`")?;
                        match k.as_str() {
                            "accepts" => {
                                let (c, c_span) = self.expect_ident("confidentiality")?;
                                accepts_max_conf = Confidentiality::parse(&c).ok_or(Diagnostic {
                                    code: "E014", message: format!("unknown confidentiality `{c}`"), hint: None, span: c_span,
                                })?;
                            }
                            "budget" => {
                                let t = self.bump();
                                if let TokKind::Dollar(d) = t.kind { budget_cents = Some(parse_dollars_to_cents(&d, t.span)?); }
                                else { return Err(Diagnostic { code: "E004", message: "expected `$amount` for model `budget`".into(), hint: None, span: t.span }); }
                            }
                            other => return Err(self.unknown_field("model seal", other, "accepts, budget", kspan)),
                        }
                        if self.peek().kind == TokKind::Comma { self.bump(); }
                    }
                    self.expect_tok(TokKind::RBrace, "`}`")?;
                }
                SealKind::Model { model_id, accepts_max_conf, budget_cents }
            }
            "critic" => {
                self.expect_tok(TokKind::LParen, "`(`")?;
                let (critic_id, _) = self.expect_str("critic id")?;
                self.expect_tok(TokKind::RParen, "`)`")?;
                let mut min_score_bps = 9400u32;
                if self.peek().kind == TokKind::LBrace {
                    self.bump();
                    while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
                        let (k, kspan) = self.expect_ident("critic field")?;
                        self.expect_tok(TokKind::Colon, "`:`")?;
                        match k.as_str() {
                            "min_score" => {
                                let t = self.bump();
                                if let TokKind::Num(n) = t.kind {
                                    if let Ok(f) = n.parse::<f64>() { min_score_bps = (f * 10_000.0).round() as u32; }
                                } else {
                                    return Err(Diagnostic { code: "E012", message: "expected number for `min_score`".into(), hint: None, span: t.span });
                                }
                            }
                            other => return Err(self.unknown_field("critic seal", other, "min_score", kspan)),
                        }
                        if self.peek().kind == TokKind::Comma { self.bump(); }
                    }
                    self.expect_tok(TokKind::RBrace, "`}`")?;
                }
                SealKind::Critic { critic_id, min_score_bps }
            }
            "service" => {
                self.expect_tok(TokKind::LParen, "`(`")?;
                let (service_id, _) = self.expect_str("service id")?;
                self.expect_tok(TokKind::RParen, "`)`")?;
                let mut requires_signed_by = BTreeSet::new();
                let mut accepts_max_conf = Confidentiality::Workspace;
                let mut requires_min_integ = Integrity::Generated;
                let mut ops = BTreeMap::new();
                if self.peek().kind == TokKind::LBrace {
                    self.bump();
                    while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
                        if self.is_ident("op") {
                            let op = self.parse_op_spec()?;
                            ops.insert(op.name.clone(), op);
                        } else {
                            let (k, kspan) = self.expect_ident("service field")?;
                            self.expect_tok(TokKind::Colon, "`:`")?;
                            match k.as_str() {
                                "requires_signed_by" => requires_signed_by = self.parse_str_list()?.into_iter().collect(),
                                "accepts" => {
                                    let (c, c_span) = self.expect_ident("confidentiality")?;
                                    accepts_max_conf = Confidentiality::parse(&c).ok_or(Diagnostic {
                                        code: "E014", message: format!("unknown confidentiality `{c}`"), hint: None, span: c_span,
                                    })?;
                                }
                                "min_integrity" => {
                                    let (ig, ig_span) = self.expect_ident("integrity")?;
                                    requires_min_integ = Integrity::parse(&ig).ok_or(Diagnostic {
                                        code: "E015", message: format!("unknown integrity `{ig}`"), hint: None, span: ig_span,
                                    })?;
                                }
                                other => return Err(self.unknown_field("service seal", other, "requires_signed_by, accepts, min_integrity, op ...", kspan)),
                            }
                        }
                        if self.peek().kind == TokKind::Comma { self.bump(); }
                    }
                    self.expect_tok(TokKind::RBrace, "`}`")?;
                }
                SealKind::Service { service_id, requires_signed_by, accepts_max_conf, requires_min_integ, ops }
            }
            "secret" => {
                self.expect_tok(TokKind::LParen, "`(`")?;
                let (keychain_item, _) = self.expect_str("keychain item")?;
                self.expect_tok(TokKind::RParen, "`)`")?;
                let mut pinned_hosts = BTreeSet::new();
                let mut pinned_repos = BTreeSet::new();
                if self.peek().kind == TokKind::LBrace {
                    self.bump();
                    while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
                        let (k, kspan) = self.expect_ident("secret field")?;
                        self.expect_tok(TokKind::Colon, "`:`")?;
                        match k.as_str() {
                            "hosts" => pinned_hosts = self.parse_str_list()?.into_iter().collect(),
                            "repos" => pinned_repos = self.parse_str_list()?.into_iter().collect(),
                            other => return Err(self.unknown_field("secret seal", other, "hosts, repos", kspan)),
                        }
                        if self.peek().kind == TokKind::Comma { self.bump(); }
                    }
                    self.expect_tok(TokKind::RBrace, "`}`")?;
                }
                SealKind::SecretBridge { keychain_item, pinned_hosts, pinned_repos }
            }
            "os_fence" => {
                let mut tier = "macos_seatbelt".to_string();
                let mut fail_closed = true;
                let mut rw_paths = BTreeSet::new();
                let mut hide_globs = BTreeSet::new();
                let mut forbid_paths = BTreeSet::new();
                let mut allow_domains = BTreeSet::new();
                let mut on_other_domain = "hold_for_human".to_string();
                let mut deny_desktop = BTreeSet::new();

                self.expect_tok(TokKind::LBrace, "`{`")?;
                while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
                    let (k, kspan) = self.expect_ident("os_fence field")?;
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    match k.as_str() {
                        "tier" => {
                            let t = self.bump();
                            match t.kind {
                                TokKind::Ident(s) | TokKind::Str(s) => tier = s,
                                _ => return Err(Diagnostic { code: "E012", message: "expected identifier/string for `tier`".into(), hint: None, span: t.span }),
                            }
                        }
                        "fail_closed" => fail_closed = self.expect_bool("fail_closed")?,
                        "rw" => rw_paths = self.parse_str_list()?.into_iter().collect(),
                        "hide" => hide_globs = self.parse_str_list()?.into_iter().collect(),
                        "forbid" => forbid_paths = self.parse_str_list()?.into_iter().collect(),
                        "allow_net" => allow_domains = self.parse_str_list()?.into_iter().collect(),
                        "on_other_net" => on_other_domain = self.expect_ident("on_other_net")?.0,
                        "deny_desktop" => deny_desktop = self.parse_str_list()?.into_iter().collect(),
                        other => return Err(self.unknown_field("os_fence", other, "tier, fail_closed, rw, hide, forbid, allow_net, on_other_net, deny_desktop", kspan)),
                    }
                    if self.peek().kind == TokKind::Comma { self.bump(); }
                }
                self.expect_tok(TokKind::RBrace, "`}`")?;
                SealKind::OsFence { tier, fail_closed, rw_paths, hide_globs, forbid_paths, allow_domains, on_other_domain, deny_desktop }
            }
            other => {
                return Err(Diagnostic {
                    code: "E018",
                    message: format!("unknown seal kind `{other}`"),
                    hint: Some("use one of: human, pool, model, critic, service, secret, os_fence".into()),
                    span: kind_span,
                });
            }
        };

        Ok(SealDecl { name, kind, span })
    }

    fn parse_track(&mut self) -> Result<TrackDecl, Diagnostic> {
        let span = self.bump().span; // `track`
        let (name, _) = self.expect_ident("track name")?;
        let params = if self.peek().kind == TokKind::LParen {
            self.parse_params()?
        } else {
            Vec::new()
        };

        let mut version = 1u32;
        let mut budget_cents = 100u64;
        let mut ttl_hours = 72u32;
        let mut max_rounds = 3u32;

        while self.peek().kind != TokKind::LBrace && self.peek().kind != TokKind::Eof {
            let (k, kspan) = self.expect_ident("track header attribute")?;
            match k.as_str() {
                "version" => {
                    let t = self.bump();
                    if let TokKind::Num(n) = t.kind { version = n.parse().unwrap_or(1); }
                    else { return Err(Diagnostic { code: "E012", message: "expected integer for `version`".into(), hint: None, span: t.span }); }
                }
                "budget" => {
                    let t = self.bump();
                    if let TokKind::Dollar(d) = t.kind { budget_cents = parse_dollars_to_cents(&d, t.span)?; }
                    else { return Err(Diagnostic { code: "E004", message: "expected `$amount` for `budget`".into(), hint: None, span: t.span }); }
                }
                "ttl" => {
                    let t = self.bump();
                    if let TokKind::Num(n) = t.kind { ttl_hours = parse_duration_hours(&n, t.span)?; }
                    else { return Err(Diagnostic { code: "E005", message: "expected duration for `ttl`".into(), hint: None, span: t.span }); }
                }
                "rounds" => {
                    let t = self.bump();
                    if let TokKind::Num(n) = t.kind { max_rounds = n.parse().unwrap_or(3); }
                    else { return Err(Diagnostic { code: "E012", message: "expected integer for `rounds`".into(), hint: None, span: t.span }); }
                }
                other => return Err(self.unknown_field("track header", other, "version, budget, ttl, rounds", kspan)),
            }
        }

        self.expect_tok(TokKind::LBrace, "`{`")?;
        let mut nodes = Vec::new();
        while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
            if self.is_ident("step") {
                nodes.push(Node::Step(self.parse_step()?));
            } else if self.is_ident("switch") {
                nodes.push(Node::Park(self.parse_park()?));
            } else {
                let t = self.peek().clone();
                return Err(Diagnostic {
                    code: "E020",
                    message: format!("expected `step` or `switch` inside track, found {:?}", t.kind),
                    hint: None,
                    span: t.span,
                });
            }
        }
        self.expect_tok(TokKind::RBrace, "`}`")?;

        Ok(TrackDecl { name, version, budget_cents, ttl_hours, max_rounds, params, nodes, span })
    }

    fn parse_step(&mut self) -> Result<StepNode, Diagnostic> {
        let span = self.bump().span; // `step`
        let (name, _) = self.expect_ident("step name")?;
        let mut output_type = None;
        if self.peek().kind == TokKind::Colon {
            self.bump();
            output_type = Some(self.parse_proof_type()?);
        }

        self.expect_tok(TokKind::LBrace, "`{`")?;
        let mut service = String::new();
        let mut op = String::new();
        let mut arg_refs = Vec::new();
        let mut using_seal = None;
        let mut auth_secret = None;
        let mut checks = Vec::new();
        let mut satisfies = Vec::new();
        let mut undo = None;
        let mut on_check_fail_loop = None;
        let mut explicit_mutates = None;
        let mut explicit_sanitizer = None;
        let mut explicit_cost_cents = None;
        let mut requires_signed_by = BTreeSet::new();

        while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
            let (k, kspan) = self.expect_ident("step clause")?;
            match k.as_str() {
                "do" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    let (svc, _) = self.expect_ident("service name")?;
                    service = svc;
                    if self.peek().kind == TokKind::Dot {
                        self.bump();
                        op = self.expect_ident("operation name")?.0;
                    }
                    if self.peek().kind == TokKind::LParen {
                        self.bump();
                        while self.peek().kind != TokKind::RParen && self.peek().kind != TokKind::Eof {
                            let t = self.bump();
                            if let TokKind::Ident(arg) = t.kind {
                                if self.peek().kind == TokKind::Colon {
                                    self.bump();
                                    let v = self.bump();
                                    if let TokKind::Ident(vref) = v.kind { arg_refs.push(vref); }
                                } else {
                                    arg_refs.push(arg);
                                }
                            }
                            if self.peek().kind == TokKind::Comma { self.bump(); }
                        }
                        self.expect_tok(TokKind::RParen, "`)`")?;
                    }
                }
                "using" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    using_seal = Some(self.expect_ident("seal name")?.0);
                }
                "auth" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    auth_secret = Some(self.expect_ident("secret seal")?.0);
                }
                "cost" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    let t = self.bump();
                    if let TokKind::Dollar(d) = t.kind {
                        explicit_cost_cents = Some(parse_dollars_to_cents(&d, t.span)?);
                    } else {
                        return Err(Diagnostic { code: "E004", message: "expected `$amount` for `cost`".into(), hint: None, span: t.span });
                    }
                }
                "mutates" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    explicit_mutates = Some(self.expect_bool("mutates")?);
                }
                "sanitizer" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    explicit_sanitizer = Some(self.expect_bool("sanitizer")?);
                }
                "requires_signed_by" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    requires_signed_by = self.parse_str_list()?.into_iter().collect();
                }
                "check" => {
                    let (body, cspan) = self.parse_raw_brace_block()?;
                    if body.trim().is_empty() {
                        return Err(Diagnostic {
                            code: "E603",
                            message: "empty `check {}` block is forbidden".into(),
                            hint: Some("provide a concrete check predicate".into()),
                            span: cspan,
                        });
                    }
                    checks.push(body);
                }
                "satisfies" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    let (cname, cspan) = self.expect_ident("contract name")?;
                    self.expect_tok(TokKind::LParen, "`(`")?;
                    let mut args = Vec::new();
                    while self.peek().kind != TokKind::RParen && self.peek().kind != TokKind::Eof {
                        args.push(self.expect_ident("contract arg")?.0);
                        if self.peek().kind == TokKind::Comma {
                            self.bump();
                        }
                    }
                    self.expect_tok(TokKind::RParen, "`)`")?;
                    satisfies.push(SatisfiesCall { contract: cname, args, span: cspan });
                }
                "undo" => {
                    undo = Some(self.parse_undo_block()?);
                }
                "on_check_fail" => {
                    self.expect_tok(TokKind::Arrow, "`=>`")?;
                    let _ = self.eat_ident("loop");
                    on_check_fail_loop = Some(self.expect_ident("loop target step")?.0);
                }
                other => {
                    return Err(self.unknown_field(
                        "step",
                        other,
                        "do, using, auth, cost, mutates, sanitizer, requires_signed_by, check, satisfies, undo, on_check_fail",
                        kspan,
                    ));
                }
            }
            if self.peek().kind == TokKind::Comma { self.bump(); }
        }
        self.expect_tok(TokKind::RBrace, "`}`")?;

        Ok(StepNode {
            name,
            output_type,
            service,
            op,
            arg_refs,
            using_seal,
            auth_secret,
            checks,
            satisfies,
            undo,
            on_check_fail_loop,
            explicit_mutates,
            explicit_sanitizer,
            explicit_cost_cents,
            mutates_external: explicit_mutates.unwrap_or(false),
            is_sanitizer: explicit_sanitizer.unwrap_or(false),
            requires_signed_by,
            cost_cents: explicit_cost_cents.unwrap_or(0),
            span,
        })
    }

    fn parse_park(&mut self) -> Result<ParkNode, Diagnostic> {
        let span = self.bump().span; // `switch`
        let (name, _) = self.expect_ident("switch name")?;
        let mut output_type = None;
        if self.peek().kind == TokKind::Colon {
            self.bump();
            output_type = Some(self.parse_proof_type()?);
        }

        self.expect_tok(TokKind::LBrace, "`{`")?;
        let mut actors = Vec::new();
        let mut quorum = 1u32;
        let mut target_var = String::new();
        let mut surface = "default_card".to_string();
        let mut sms_text = None;
        let mut on_stale = None;
        let mut graduate = None;
        let mut default_pass_after_mins = None;
        let mut outcomes = Vec::new();

        while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
            let (k, kspan) = self.expect_ident("switch clause")?;
            match k.as_str() {
                "actor" | "actors" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    if self.peek().kind == TokKind::LBracket {
                        actors = self.parse_str_list()?;
                    } else {
                        actors.push(self.expect_ident("actor name")?.0);
                    }
                }
                "quorum" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    let t = self.bump();
                    if let TokKind::Num(n) = t.kind { quorum = n.parse().unwrap_or(1); }
                    else { return Err(Diagnostic { code: "E012", message: "expected integer for `quorum`".into(), hint: None, span: t.span }); }
                }
                "on" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    target_var = self.expect_ident("target variable")?.0;
                }
                "surface" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    surface = self.expect_str("surface spec")?.0;
                }
                "sms_text" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    sms_text = Some(self.expect_str("sms text")?.0);
                }
                "on_stale" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    on_stale = Some(self.expect_ident("on_stale strategy")?.0);
                }
                "default_pass_after" => {
                    self.expect_tok(TokKind::Colon, "`:`")?;
                    let t = self.bump();
                    if let TokKind::Num(n) = t.kind { default_pass_after_mins = Some(parse_duration_mins(&n, t.span)?); }
                    else { return Err(Diagnostic { code: "E005", message: "expected duration for `default_pass_after`".into(), hint: None, span: t.span }); }
                }
                "graduate" => {
                    self.expect_tok(TokKind::LBrace, "`{`")?;
                    let mut min_match_pct = 96;
                    let mut window_runs = 40;
                    let mut veto_mins = 30;
                    let mut demote_on_veto_streak = 2;
                    while self.peek().kind != TokKind::RBrace && self.peek().kind != TokKind::Eof {
                        let (gk, gkspan) = self.expect_ident("graduate field")?;
                        self.expect_tok(TokKind::Colon, "`:`")?;
                        let t = self.bump();
                        if let TokKind::Num(n) = t.kind {
                            let clean = n.trim_end_matches('%');
                            match gk.as_str() {
                                "match_pct" => min_match_pct = clean.parse().unwrap_or(96),
                                "window" => window_runs = clean.parse().unwrap_or(40),
                                "veto_after" => veto_mins = parse_duration_mins(&n, t.span)?,
                                "demote_streak" => demote_on_veto_streak = clean.parse().unwrap_or(2),
                                other => return Err(self.unknown_field("graduate", other, "match_pct, window, veto_after, demote_streak", gkspan)),
                            }
                        } else {
                            return Err(Diagnostic { code: "E012", message: format!("expected numeric value for `{gk}`"), hint: None, span: t.span });
                        }
                        if self.peek().kind == TokKind::Comma { self.bump(); }
                    }
                    self.expect_tok(TokKind::RBrace, "`}`")?;
                    graduate = Some(GraduateRule { min_match_pct, window_runs, veto_mins, demote_on_veto_streak });
                }
                "when" => {
                    let (trigger, _) = self.expect_ident("outcome trigger")?;
                    self.expect_tok(TokKind::Arrow, "`=>`")?;
                    let (act_kw, act_span) = self.expect_ident("outcome action")?;
                    let action = match act_kw.as_str() {
                        "pass" => ParkAction::Pass,
                        "unwind" => ParkAction::Unwind,
                        "loop" => ParkAction::Loop(self.expect_ident("loop step")?.0),
                        "escalate" => ParkAction::Escalate(self.expect_ident("escalate actor")?.0),
                        other => return Err(Diagnostic {
                            code: "E021",
                            message: format!("unknown switch action `{other}`"),
                            hint: Some("use: pass, unwind, loop <step>, escalate <actor>".into()),
                            span: act_span,
                        }),
                    };
                    outcomes.push(ParkOutcome { trigger, action });
                }
                other => {
                    return Err(self.unknown_field(
                        "switch",
                        other,
                        "actor, actors, quorum, on, surface, sms_text, on_stale, default_pass_after, graduate, when",
                        kspan,
                    ));
                }
            }
            if self.peek().kind == TokKind::Comma { self.bump(); }
        }
        self.expect_tok(TokKind::RBrace, "`}`")?;

        Ok(ParkNode {
            name, output_type, actors, quorum, target_var, surface, sms_text, on_stale, graduate, default_pass_after_mins, outcomes, span,
        })
    }
}

pub fn parse(src: &str) -> Result<Program, Diagnostic> {
    let toks = tokenize(src)?;
    let mut p = Parser { toks, pos: 0 };
    p.parse_program()
}
