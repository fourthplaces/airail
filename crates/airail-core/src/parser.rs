//! Recursive-descent parser for `.rail` v0.1.

use crate::ast::*;
use crate::lexer::{tokenize, TokKind, Token};
use std::collections::BTreeMap;

pub fn parse_rail(src: &str) -> Result<RailFile, String> {
    let tokens = tokenize(src)?;
    let mut p = Parser { tokens, pos: 0 };
    let file = p.parse_file()?;
    if !matches!(p.peek().kind, TokKind::Eof) {
        let tok = p.peek();
        return Err(format!(
            "{}:{}: unexpected trailing token {:?}",
            tok.span.line, tok.span.col, tok.kind
        ));
    }
    Ok(file)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn is_ident(&self, kw: &str) -> bool {
        matches!(&self.peek().kind, TokKind::Ident(s) if s == kw)
    }

    fn expect_ident(&mut self) -> Result<(String, Span), String> {
        let tok = self.bump();
        match tok.kind {
            TokKind::Ident(s) => Ok((s, tok.span)),
            other => Err(format!("{}:{}: expected identifier, got {:?}", tok.span.line, tok.span.col, other)),
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<Span, String> {
        let (s, span) = self.expect_ident()?;
        if s == kw {
            Ok(span)
        } else {
            Err(format!("{}:{}: expected keyword '{kw}', got '{s}'", span.line, span.col))
        }
    }

    fn expect_str(&mut self) -> Result<(String, Span), String> {
        let tok = self.bump();
        match tok.kind {
            TokKind::Str(s) => Ok((s, tok.span)),
            other => Err(format!("{}:{}: expected string literal, got {:?}", tok.span.line, tok.span.col, other)),
        }
    }

    fn expect_tok(&mut self, expected: TokKind) -> Result<Span, String> {
        let tok = self.bump();
        if tok.kind == expected {
            Ok(tok.span)
        } else {
            Err(format!(
                "{}:{}: expected {:?}, got {:?}",
                tok.span.line, tok.span.col, expected, tok.kind
            ))
        }
    }

    fn eat_comma(&mut self) {
        if matches!(self.peek().kind, TokKind::Comma) {
            self.bump();
        }
    }

    fn parse_file(&mut self) -> Result<RailFile, String> {
        let span = self.expect_kw("rail")?;
        let (name, _) = self.expect_ident()?;
        let attrs = if matches!(self.peek().kind, TokKind::LParen) {
            self.parse_paren_attrs()?
        } else {
            BTreeMap::new()
        };

        let version = attrs
            .get("version")
            .and_then(Value::as_ident_or_str)
            .unwrap_or("v1")
            .to_string();
        let host = attrs
            .get("host")
            .and_then(Value::as_ident_or_str)
            .unwrap_or("default/v1")
            .to_string();
        let mode = match attrs.get("mode").and_then(Value::as_ident_or_str) {
            Some("advisory") => RailMode::Advisory,
            Some("ratchet") => RailMode::Ratchet,
            Some("closed") | None => RailMode::Closed,
            Some(other) => {
                return Err(format!(
                    "{}:{}: invalid rail mode '{other}' (expected advisory | ratchet | closed)",
                    span.line, span.col
                ));
            }
        };

        self.expect_tok(TokKind::LBrace)?;
        let mut layers = Vec::new();
        let mut caps = Vec::new();
        let mut organs = Vec::new();
        let mut sockets = Vec::new();
        let mut routes = Vec::new();
        let mut mounts = Vec::new();
        let mut always = Vec::new();
        let mut includes = Vec::new();

        while !matches!(self.peek().kind, TokKind::RBrace | TokKind::Eof) {
            if self.is_ident("layers") {
                self.bump();
                layers = self.parse_ident_list()?;
            } else if self.is_ident("include") {
                self.bump();
                let (path, _) = self.expect_str()?;
                includes.push(path);
            } else if self.is_ident("cap") {
                caps.extend(self.parse_cap_block()?);
            } else if self.is_ident("organ")
                || self.is_ident("pub")
                || self.is_ident("app")
                || self.is_ident("dev")
            {
                organs.push(self.parse_organ()?);
            } else if self.is_ident("socket") {
                sockets.push(self.parse_socket()?);
            } else if self.is_ident("routes") {
                routes.push(self.parse_routes_block()?);
            } else if self.is_ident("mount") {
                mounts.push(self.parse_mount_block()?);
            } else if self.is_ident("expect") {
                let tok = self.peek();
                return Err(format!(
                    "{}:{}: `expect` blocks are not part of `.rail` (behavioral scenario tests belong in `.machine` / your test harness, not the static boundary schematic)",
                    tok.span.line, tok.span.col
                ));
            } else if self.is_ident("always") {
                always.push(self.parse_always_block()?);
            } else {
                let tok = self.peek();
                return Err(format!(
                    "{}:{}: unexpected item {:?} inside rail '{}'",
                    tok.span.line, tok.span.col, tok.kind, name
                ));
            }
        }
        self.expect_tok(TokKind::RBrace)?;

        Ok(RailFile {
            name,
            version,
            host,
            mode,
            attrs,
            layers,
            caps,
            organs,
            sockets,
            routes,
            mounts,
            always,
            includes,
            span,
        })
    }

    fn parse_cap_block(&mut self) -> Result<Vec<CapItem>, String> {
        self.expect_kw("cap")?;
        self.expect_tok(TokKind::LBrace)?;
        let mut items = Vec::new();
        while !matches!(self.peek().kind, TokKind::RBrace | TokKind::Eof) {
            let (kw, span) = self.expect_ident()?;
            match kw.as_str() {
                "taint" => {
                    let (label, _) = self.expect_ident()?;
                    self.expect_tok(TokKind::Colon)?;
                    let paths = self.parse_path_list()?;
                    items.push(CapItem::Taint { label, paths, span });
                }
                "classify" => {
                    let (lvl, lspan) = self.expect_ident()?;
                    let level = match lvl.as_str() {
                        "secret" => ClassifyLevel::Secret,
                        "pii" => ClassifyLevel::Pii,
                        other => {
                            return Err(format!(
                                "{}:{}: invalid classify level '{other}' (expected secret | pii)",
                                lspan.line, lspan.col
                            ));
                        }
                    };
                    self.expect_tok(TokKind::Colon)?;
                    let paths = self.parse_path_list()?;
                    items.push(CapItem::Classify { level, paths, span });
                }
                "forbid" => {
                    let subject = self.parse_path_string()?;
                    self.expect_kw("inside")?;
                    let inside = self.parse_path_string()?;
                    items.push(CapItem::Forbid { subject, inside, span });
                }
                _ => {
                    let name = if matches!(self.peek().kind, TokKind::Ident(_))
                        && !matches!(self.peek_at(1).kind, TokKind::Colon)
                    {
                        let (n, _) = self.expect_ident()?;
                        Some(n)
                    } else {
                        None
                    };
                    let attrs = if matches!(self.peek().kind, TokKind::LParen) {
                        self.parse_paren_attrs()?
                    } else if matches!(self.peek().kind, TokKind::Colon) {
                        self.bump();
                        let val = self.parse_value()?;
                        let mut m = BTreeMap::new();
                        m.insert("value".to_string(), val);
                        m
                    } else {
                        BTreeMap::new()
                    };
                    items.push(CapItem::Resource { kind: kw, name, attrs, span });
                }
            }
            self.eat_comma();
        }
        self.expect_tok(TokKind::RBrace)?;
        Ok(items)
    }

    fn parse_organ(&mut self) -> Result<OrganDecl, String> {
        let (first, span) = self.expect_ident()?;
        let modifier = match first.as_str() {
            "organ" => OrganMod::Default,
            "pub" => {
                self.expect_kw("organ")?;
                OrganMod::Pub
            }
            "app" => {
                self.expect_kw("organ")?;
                OrganMod::App
            }
            "dev" => {
                self.expect_kw("organ")?;
                OrganMod::Dev
            }
            other => {
                return Err(format!("{}:{}: expected organ declaration, got '{other}'", span.line, span.col));
            }
        };
        let (name, _) = self.expect_ident()?;
        let attrs = if matches!(self.peek().kind, TokKind::LParen) {
            self.parse_paren_attrs()?
        } else {
            BTreeMap::new()
        };

        let mut in_type = None;
        let mut out_type = None;
        let mut emits = Vec::new();

        if matches!(self.peek().kind, TokKind::LBrace) {
            self.bump();
            while !matches!(self.peek().kind, TokKind::RBrace | TokKind::Eof) {
                let (item_kw, ispan) = self.expect_ident()?;
                match item_kw.as_str() {
                    "in" => in_type = Some(self.parse_path_string()?),
                    "out" => out_type = Some(self.parse_path_string()?),
                    "emits" => emits = self.parse_ident_list()?,
                    "fixtures" | "grade" | "shadow" => {
                        return Err(format!(
                            "{}:{}: `{item_kw}` is not part of `.rail` (benchmark/eval harnesses belong in CI tooling, not the boundary schematic)",
                            ispan.line, ispan.col
                        ));
                    }
                    other => {
                        return Err(format!(
                            "{}:{}: unknown item '{other}' inside organ '{name}'",
                            ispan.line, ispan.col
                        ));
                    }
                }
                self.eat_comma();
            }
            self.expect_tok(TokKind::RBrace)?;
        }

        Ok(OrganDecl {
            modifier,
            name,
            attrs,
            in_type,
            out_type,
            emits,
            span,
        })
    }

    fn parse_socket(&mut self) -> Result<SocketDecl, String> {
        let span = self.expect_kw("socket")?;
        let (name, _) = self.expect_ident()?;
        let attrs = self.parse_paren_attrs()?;
        Ok(SocketDecl { name, attrs, span })
    }

    fn parse_routes_block(&mut self) -> Result<RoutesBlock, String> {
        let span = self.expect_kw("routes")?;
        let attrs = if matches!(self.peek().kind, TokKind::LParen) {
            self.parse_paren_attrs()?
        } else {
            BTreeMap::new()
        };
        self.expect_tok(TokKind::LBrace)?;
        let mut rules = Vec::new();
        while !matches!(self.peek().kind, TokKind::RBrace | TokKind::Eof) {
            let rspan = self.peek().span;
            let kind = if self.is_ident("on") {
                self.bump();
                let fact = self.parse_path_string()?;
                self.expect_tok(TokKind::Arrow)?;
                let targets = if matches!(self.peek().kind, TokKind::LBracket) {
                    self.parse_path_list()?
                } else {
                    vec![self.parse_path_string()?]
                };
                RouteKind::Cascade { fact, targets }
            } else {
                let from = self.parse_endpoint()?;
                self.expect_tok(TokKind::Arrow)?;
                let to = self.parse_endpoint()?;
                RouteKind::Seam { from, to }
            };

            let mut rule_attrs = BTreeMap::new();
            let mut map_entries = Vec::new();
            let mut taint = None;
            loop {
                if matches!(self.peek().kind, TokKind::LParen) {
                    let more = self.parse_paren_attrs()?;
                    rule_attrs.extend(more);
                } else if self.is_ident("map") {
                    self.bump();
                    self.expect_tok(TokKind::LBrace)?;
                    while !matches!(self.peek().kind, TokKind::RBrace | TokKind::Eof) {
                        let (k, _) = self.expect_ident()?;
                        self.expect_tok(TokKind::Colon)?;
                        let v = self.parse_path_string()?;
                        map_entries.push((k, v));
                        self.eat_comma();
                    }
                    self.expect_tok(TokKind::RBrace)?;
                } else if self.is_ident("taint") {
                    self.bump();
                    let (act, aspan) = self.expect_ident()?;
                    taint = Some(match act.as_str() {
                        "propagate" => TaintAction::Propagate,
                        "block" => TaintAction::Block,
                        "require_approval" => TaintAction::RequireApproval,
                        other => {
                            return Err(format!(
                                "{}:{}: invalid taint action '{other}'",
                                aspan.line, aspan.col
                            ));
                        }
                    });
                } else {
                    break;
                }
            }
            self.eat_comma();
            rules.push(RouteRule {
                kind,
                attrs: rule_attrs,
                map_entries,
                taint,
                span: rspan,
            });
        }
        self.expect_tok(TokKind::RBrace)?;
        Ok(RoutesBlock { attrs, rules, span })
    }

    fn parse_endpoint(&mut self) -> Result<String, String> {
        if self.is_ident("external") {
            self.bump();
            self.expect_tok(TokKind::LParen)?;
            let (s, _) = self.expect_str()?;
            self.expect_tok(TokKind::RParen)?;
            Ok(format!("external(\"{s}\")"))
        } else {
            self.parse_path_string()
        }
    }

    fn parse_mount_block(&mut self) -> Result<MountBlock, String> {
        self.parse_mount_block_inner(true, None)
    }

    fn parse_mount_block_inner(
        &mut self,
        require_source: bool,
        inherited_at: Option<String>,
    ) -> Result<MountBlock, String> {
        let span = self.expect_kw("mount")?;
        let (component, _) = self.expect_ident()?;
        let at = if self.is_ident("at") {
            self.bump();
            let (p, _) = self.expect_ident()?;
            Some(p)
        } else {
            inherited_at
        };
        let mut machines = Vec::new();
        if self.is_ident("to") {
            self.bump();
            machines.push(self.parse_path_string()?);
            while matches!(self.peek().kind, TokKind::Comma) {
                self.bump();
                machines.push(self.parse_path_string()?);
            }
        } else if require_source {
            return Err(format!(
                "{}:{}: top-level `mount {component}` requires `to <source>`",
                span.line, span.col
            ));
        }

        let mut items = Vec::new();
        if matches!(self.peek().kind, TokKind::LBrace) {
            self.bump();
            while !matches!(self.peek().kind, TokKind::RBrace | TokKind::Eof) {
                // Any `<port> <- <path>` binding comes first so port names never collide with keywords
                if matches!(self.peek().kind, TokKind::Ident(_))
                    && matches!(self.peek_at(1).kind, TokKind::BackArrow)
                {
                    let (port, ispan) = self.expect_ident()?;
                    self.expect_tok(TokKind::BackArrow)?;
                    let from = self.parse_path_string()?;
                    items.push(MountItem::Binding { port, from, span: ispan });
                    self.eat_comma();
                    continue;
                }

                if self.is_ident("mount") {
                    let sub = self.parse_mount_block_inner(false, None)?;
                    items.push(MountItem::SubMount(sub));
                } else if self.is_ident("when") {
                    let ispan = self.bump().span;
                    let from = self.parse_path_string()?;
                    let sub = self.parse_mount_block_inner(false, None)?;
                    if sub.at.is_none() {
                        return Err(format!(
                            "{}:{}: `when {from} mount {}` requires `at <port>`",
                            ispan.line, ispan.col, sub.component
                        ));
                    }
                    items.push(MountItem::WhenMount { from, mount: sub, span: ispan });
                } else if self.is_ident("match") {
                    let ispan = self.bump().span;
                    let from = self.parse_path_string()?;
                    self.expect_kw("at")?;
                    let (at_port, _) = self.expect_ident()?;
                    self.expect_tok(TokKind::LBrace)?;
                    let mut cases = Vec::new();
                    while !matches!(self.peek().kind, TokKind::RBrace | TokKind::Eof) {
                        let (tag, tspan) = self.expect_ident()?;
                        self.expect_tok(TokKind::FatArrow)?;
                        let sub = self.parse_mount_block_inner(false, Some(at_port.clone()))?;
                        cases.push(MatchCase { tag, mount: sub, span: tspan });
                        self.eat_comma();
                    }
                    self.expect_tok(TokKind::RBrace)?;
                    if cases.is_empty() {
                        return Err(format!(
                            "{}:{}: `match {from} at {at_port}` must declare at least one arm",
                            ispan.line, ispan.col
                        ));
                    }
                    items.push(MountItem::MatchMount { from, at: at_port, cases, span: ispan });
                } else if self.is_ident("each") {
                    let ispan = self.bump().span;
                    let (port, _) = self.expect_ident()?;
                    self.expect_tok(TokKind::BackArrow)?;
                    let from = self.parse_path_string()?;
                    let attrs = self.parse_paren_attrs()?;
                    let key = attrs
                        .get("key")
                        .and_then(Value::as_ident_or_str)
                        .ok_or_else(|| {
                            format!("{}:{}: `each {port}` requires `(key: <field>)`", ispan.line, ispan.col)
                        })?
                        .to_string();

                    let (match_field, arms) = if self.is_ident("as") {
                        self.bump();
                        let (target, tspan) = self.expect_ident()?;
                        let body = if matches!(self.peek().kind, TokKind::LBrace) {
                            self.parse_item_block()?
                        } else {
                            ItemBlock::default()
                        };
                        (None, vec![EachArm { tag: None, target, body, span: tspan }])
                    } else if self.is_ident("match") {
                        self.bump();
                        let (field, _) = self.expect_ident()?;
                        self.expect_tok(TokKind::LBrace)?;
                        let mut arms = Vec::new();
                        while !matches!(self.peek().kind, TokKind::RBrace | TokKind::Eof) {
                            let (tag, tspan) = self.expect_ident()?;
                            self.expect_tok(TokKind::FatArrow)?;
                            let (target, _) = self.expect_ident()?;
                            let body = if matches!(self.peek().kind, TokKind::LBrace) {
                                self.parse_item_block()?
                            } else {
                                ItemBlock::default()
                            };
                            arms.push(EachArm { tag: Some(tag), target, body, span: tspan });
                            self.eat_comma();
                        }
                        self.expect_tok(TokKind::RBrace)?;
                        if arms.is_empty() {
                            return Err(format!(
                                "{}:{}: `each {port} ... match {field}` must declare at least one arm",
                                ispan.line, ispan.col
                            ));
                        }
                        (Some(field), arms)
                    } else {
                        let tok = self.peek();
                        return Err(format!(
                            "{}:{}: expected `as <Target>` or `match <field>` after `each {port} ... (key: {key})`, got {:?}",
                            tok.span.line, tok.span.col, tok.kind
                        ));
                    };

                    items.push(MountItem::Each {
                        port,
                        from,
                        key,
                        match_field,
                        arms,
                        span: ispan,
                    });
                } else if self.is_ident("on") {
                    let ispan = self.bump().span;
                    let signal = self.parse_mount_signal(ispan)?;
                    self.expect_tok(TokKind::Arrow)?;
                    let call = self.parse_fact_call()?;
                    let always_enabled = if self.is_ident("always_enabled") {
                        self.bump();
                        true
                    } else {
                        false
                    };
                    items.push(MountItem::Signal {
                        signal,
                        call,
                        always_enabled,
                        span: ispan,
                    });
                } else {
                    let (other, ospan) = self.expect_ident()?;
                    if matches!(other.as_str(), "variant" | "slot" | "surface" | "list" | "input") {
                        return Err(format!(
                            "{}:{}: `{other}` is a UI-specific keyword removed from `.rail`; use platform-agnostic `port <- path`, `each port <- path (key: id) as Target`, or `on signal -> fact`",
                            ospan.line, ospan.col
                        ));
                    }
                    return Err(format!(
                        "{}:{}: unexpected mount item '{other}'",
                        ospan.line, ospan.col
                    ));
                }
                self.eat_comma();
            }
            self.expect_tok(TokKind::RBrace)?;
        }

        Ok(MountBlock { component, at, machines, items, span })
    }

    fn parse_item_block(&mut self) -> Result<ItemBlock, String> {
        self.expect_tok(TokKind::LBrace)?;
        let mut block = ItemBlock::default();
        while !matches!(self.peek().kind, TokKind::RBrace | TokKind::Eof) {
            if matches!(self.peek().kind, TokKind::Ident(_))
                && matches!(self.peek_at(1).kind, TokKind::BackArrow)
            {
                let (port, ispan) = self.expect_ident()?;
                self.expect_tok(TokKind::BackArrow)?;
                let from = self.parse_path_string()?;
                block.bindings.push(ItemBinding { port, from, span: ispan });
            } else if self.is_ident("on") {
                let ispan = self.bump().span;
                let signal = self.parse_mount_signal(ispan)?;
                self.expect_tok(TokKind::Arrow)?;
                let call = self.parse_fact_call()?;
                let always_enabled = if self.is_ident("always_enabled") {
                    self.bump();
                    true
                } else {
                    false
                };
                block.signals.push(ItemSignal {
                    signal,
                    call,
                    always_enabled,
                    span: ispan,
                });
            } else if self.is_ident("each") {
                let tok = self.peek();
                return Err(format!(
                    "{}:{}: nested `each` inside `each` is forbidden (flatten trees/2D groups in your `.machine` view using a `depth` field + `each ... match`)",
                    tok.span.line, tok.span.col
                ));
            } else {
                let tok = self.peek();
                return Err(format!(
                    "{}:{}: only `port <- item.field` and `on signal -> fact(...)` are allowed inside an `each` item block, got {:?}",
                    tok.span.line, tok.span.col, tok.kind
                ));
            }
            self.eat_comma();
        }
        self.expect_tok(TokKind::RBrace)?;
        Ok(block)
    }

    fn parse_mount_signal(&mut self, span: Span) -> Result<String, String> {
        let full = self.parse_path_string()?;
        if full.contains('.') {
            return Err(format!(
                "{}:{}: `on {full}` reaches into component internals; `.rail` mounts require encapsulated 1-segment `on <signal> -> <fact>` declared via `signal` on the component",
                span.line, span.col
            ));
        }
        Ok(full)
    }

    fn parse_fact_call(&mut self) -> Result<FactCall, String> {
        let span = self.peek().span;
        let fact = self.parse_path_string()?;
        if fact.matches('.').count() > 1 {
            return Err(format!(
                "{}:{}: expected `<fact>` or `<context>.<fact>`, got '{fact}'",
                span.line, span.col
            ));
        }
        let mut args = Vec::new();
        if matches!(self.peek().kind, TokKind::LParen) {
            self.bump();
            while !matches!(self.peek().kind, TokKind::RParen | TokKind::Eof) {
                if matches!(self.peek().kind, TokKind::Ident(_))
                    && matches!(self.peek_at(1).kind, TokKind::Colon)
                {
                    let (arg_name, _) = self.expect_ident()?;
                    self.expect_tok(TokKind::Colon)?;
                    let value = match self.peek().kind.clone() {
                        TokKind::Str(s) => {
                            self.bump();
                            FactArgValue::Str(s)
                        }
                        TokKind::Int(n) => {
                            self.bump();
                            FactArgValue::Int(n)
                        }
                        TokKind::Float(f) => {
                            self.bump();
                            FactArgValue::Float(f)
                        }
                        TokKind::Ident(ref b)
                            if (b == "true" || b == "false")
                                && !matches!(self.peek_at(1).kind, TokKind::Dot) =>
                        {
                            let bv = b == "true";
                            self.bump();
                            FactArgValue::Bool(bv)
                        }
                        _ => FactArgValue::Path(self.parse_path_string()?),
                    };
                    args.push(FactArg {
                        name: Some(arg_name),
                        value,
                    });
                } else {
                    let arg = self.parse_path_string()?;
                    args.push(FactArg {
                        name: None,
                        value: FactArgValue::Path(arg),
                    });
                }
                self.eat_comma();
            }
            self.expect_tok(TokKind::RParen)?;
        }
        Ok(FactCall { fact, args, span })
    }

    fn parse_always_block(&mut self) -> Result<AlwaysBlock, String> {
        let span = self.expect_kw("always")?;
        let (description, _) = self.expect_str()?;
        self.expect_tok(TokKind::LBrace)?;
        let pred = self.parse_pred()?;
        self.expect_tok(TokKind::RBrace)?;
        Ok(AlwaysBlock { description, pred, span })
    }

    fn parse_pred(&mut self) -> Result<Pred, String> {
        self.parse_pred_or()
    }

    fn parse_pred_or(&mut self) -> Result<Pred, String> {
        let mut left = self.parse_pred_and()?;
        loop {
            if self.is_ident("or") {
                self.bump();
                let right = self.parse_pred_and()?;
                left = Pred::Or(Box::new(left), Box::new(right));
            } else if matches!(self.peek().kind, TokKind::FatArrow) {
                self.bump();
                let right = self.parse_pred_and()?;
                left = Pred::Implies(Box::new(left), Box::new(right));
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_pred_and(&mut self) -> Result<Pred, String> {
        let mut left = self.parse_pred_unary()?;
        while self.is_ident("and") {
            self.bump();
            let right = self.parse_pred_unary()?;
            left = Pred::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_pred_unary(&mut self) -> Result<Pred, String> {
        if matches!(self.peek().kind, TokKind::LParen) {
            self.bump();
            let inner = self.parse_pred()?;
            self.expect_tok(TokKind::RParen)?;
            return Ok(inner);
        }
        if self.is_ident("not") {
            self.bump();
            let inner = self.parse_pred_unary()?;
            return Ok(Pred::Not(Box::new(inner)));
        }
        if self.is_ident("forall") {
            let tok = self.peek();
            return Err(format!(
                "{}:{}: `forall` runtime quantifiers belong in `.machine` `property` checks, not `.rail`",
                tok.span.line, tok.span.col
            ));
        }
        if self.is_ident("tainted_by") {
            self.bump();
            self.expect_tok(TokKind::LParen)?;
            let path = self.parse_path_string()?;
            self.expect_tok(TokKind::Comma)?;
            let (label, _) = self.expect_ident()?;
            self.expect_tok(TokKind::RParen)?;
            return Ok(Pred::TaintedBy { path, label });
        }
        if matches!(
            &self.peek().kind,
            TokKind::Ident(s) if matches!(s.as_str(), "once" | "since" | "never_before" | "within" | "rolling_sum")
        ) && matches!(self.peek_at(1).kind, TokKind::LParen)
        {
            let tok = self.peek();
            let op = if let TokKind::Ident(s) = &tok.kind { s.as_str() } else { "" };
            return Err(format!(
                "{}:{}: runtime temporal operator `{op}(...)` belongs in `.machine` `property` / trace verification, not `.rail`",
                tok.span.line, tok.span.col
            ));
        }

        let left = self.parse_value()?;
        let op = match self.peek().kind {
            TokKind::EqEq => Some(CmpOp::Eq),
            TokKind::NotEq => Some(CmpOp::Ne),
            TokKind::Lt => Some(CmpOp::Lt),
            TokKind::Le => Some(CmpOp::Le),
            TokKind::Gt => Some(CmpOp::Gt),
            TokKind::Ge => Some(CmpOp::Ge),
            _ => None,
        };
        if let Some(op) = op {
            self.bump();
            let right = self.parse_value()?;
            Ok(Pred::Compare { left, op, right })
        } else {
            Ok(Pred::Atom(left))
        }
    }

    fn parse_paren_attrs(&mut self) -> Result<BTreeMap<String, Value>, String> {
        self.expect_tok(TokKind::LParen)?;
        let mut map = BTreeMap::new();
        while !matches!(self.peek().kind, TokKind::RParen | TokKind::Eof) {
            let (k, _) = self.expect_ident()?;
            self.expect_tok(TokKind::Colon)?;
            let v = self.parse_value()?;
            map.insert(k, v);
            self.eat_comma();
        }
        self.expect_tok(TokKind::RParen)?;
        Ok(map)
    }

    fn parse_call_args(&mut self) -> Result<Vec<(Option<String>, Value)>, String> {
        self.expect_tok(TokKind::LParen)?;
        let mut args = Vec::new();
        while !matches!(self.peek().kind, TokKind::RParen | TokKind::Eof) {
            if matches!(self.peek().kind, TokKind::Ident(_))
                && matches!(self.peek_at(1).kind, TokKind::Colon)
            {
                let (k, _) = self.expect_ident()?;
                self.bump(); // :
                let v = self.parse_value()?;
                args.push((Some(k), v));
            } else {
                let v = self.parse_value()?;
                args.push((None, v));
            }
            self.eat_comma();
        }
        self.expect_tok(TokKind::RParen)?;
        Ok(args)
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        let tok = self.peek().clone();
        match tok.kind {
            TokKind::Str(s) => {
                self.bump();
                Ok(Value::Str(s))
            }
            TokKind::Int(n) => {
                self.bump();
                Ok(Value::Int(n))
            }
            TokKind::Float(f) => {
                self.bump();
                Ok(Value::Float(f))
            }
            TokKind::Money { amount_micro_usd, period, raw } => {
                self.bump();
                Ok(Value::Money { amount_micro_usd, period, raw })
            }
            TokKind::Duration { ms, raw } => {
                self.bump();
                Ok(Value::Duration { ms, raw })
            }
            TokKind::LBracket => {
                self.bump();
                let mut items = Vec::new();
                while !matches!(self.peek().kind, TokKind::RBracket | TokKind::Eof) {
                    items.push(self.parse_value()?);
                    self.eat_comma();
                }
                self.expect_tok(TokKind::RBracket)?;
                Ok(Value::List(items))
            }
            TokKind::Ident(s) => {
                self.bump();
                if s == "true" {
                    return Ok(Value::Bool(true));
                }
                if s == "false" {
                    return Ok(Value::Bool(false));
                }
                if matches!(self.peek().kind, TokKind::LParen) {
                    let args = self.parse_call_args()?;
                    return Ok(Value::Call { name: s, args });
                }
                if matches!(self.peek().kind, TokKind::Dot) {
                    let mut segs = vec![s];
                    while matches!(self.peek().kind, TokKind::Dot) {
                        self.bump();
                        let (seg, _) = self.expect_ident()?;
                        segs.push(seg);
                    }
                    return Ok(Value::Path(segs));
                }
                Ok(Value::Ident(s))
            }
            other => Err(format!(
                "{}:{}: expected value, got {:?}",
                tok.span.line, tok.span.col, other
            )),
        }
    }

    fn parse_ident_list(&mut self) -> Result<Vec<String>, String> {
        self.expect_tok(TokKind::LBracket)?;
        let mut items = Vec::new();
        while !matches!(self.peek().kind, TokKind::RBracket | TokKind::Eof) {
            let (s, _) = self.expect_ident()?;
            items.push(s);
            self.eat_comma();
        }
        self.expect_tok(TokKind::RBracket)?;
        Ok(items)
    }

    fn parse_path_list(&mut self) -> Result<Vec<String>, String> {
        self.expect_tok(TokKind::LBracket)?;
        let mut items = Vec::new();
        while !matches!(self.peek().kind, TokKind::RBracket | TokKind::Eof) {
            items.push(self.parse_path_string()?);
            self.eat_comma();
        }
        self.expect_tok(TokKind::RBracket)?;
        Ok(items)
    }

    fn parse_path_string(&mut self) -> Result<String, String> {
        let (first, _) = self.expect_ident()?;
        let mut parts = vec![first];
        while matches!(self.peek().kind, TokKind::Dot) {
            self.bump();
            let (seg, _) = self.expect_ident()?;
            parts.push(seg);
        }
        Ok(parts.join("."))
    }
}
