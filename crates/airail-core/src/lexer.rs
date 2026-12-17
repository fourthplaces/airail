//! Zero-dependency lexer for `.rail` v0.1.

use crate::ast::Span;

#[derive(Debug, Clone, PartialEq)]
pub enum TokKind {
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
    Money { amount_micro_usd: u64, period: Option<String>, raw: String },
    Duration { ms: u64, raw: String },
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Dot,
    Arrow,     // ->
    BackArrow, // <-
    FatArrow,  // =>
    EqEq,      // ==
    NotEq,     // !=
    Lt,        // <
    Le,        // <=
    Gt,        // >
    Ge,        // >=
    Slash,     // /
    Eof,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokKind,
    pub span: Span,
}

pub fn tokenize(src: &str) -> Result<Vec<Token>, String> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut out = Vec::new();

    while i < len {
        let ch = bytes[i] as char;
        if ch == ' ' || ch == '\t' || ch == '\r' {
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
        // Line comment //
        if ch == '/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment /* ... */
        if ch == '/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            col += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    col += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            if !closed {
                return Err(format!("{line}:{col}: unterminated block comment"));
            }
            continue;
        }

        let span = Span { line, col };

        // String literal
        if ch == '"' {
            i += 1;
            col += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < len {
                let c = bytes[i] as char;
                if c == '"' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == '\\' && i + 1 < len {
                    i += 1;
                    col += 1;
                    let esc = bytes[i] as char;
                    match esc {
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        other => s.push(other),
                    }
                    i += 1;
                    col += 1;
                    continue;
                }
                if c == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                s.push(c);
                i += 1;
            }
            if !closed {
                return Err(format!("{}:{}: unterminated string literal", span.line, span.col));
            }
            out.push(Token { kind: TokKind::Str(s), span });
            continue;
        }

        // Money literal: $0.25/day or $500
        if ch == '$' {
            let start = i;
            i += 1;
            col += 1;
            let num_start = i;
            while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
                col += 1;
            }
            let num_str = &src[num_start..i];
            let usd: f64 = num_str.parse().map_err(|_| {
                format!("{}:{}: invalid money literal '${num_str}'", span.line, span.col)
            })?;
            let mut period = None;
            if i < len && bytes[i] == b'/' {
                let save_i = i;
                let save_col = col;
                i += 1;
                col += 1;
                let p_start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                    col += 1;
                }
                if i > p_start {
                    period = Some(src[p_start..i].to_string());
                } else {
                    i = save_i;
                    col = save_col;
                }
            }
            let raw = src[start..i].to_string();
            let amount_micro_usd = (usd * 1_000_000.0).round() as u64;
            out.push(Token {
                kind: TokKind::Money { amount_micro_usd, period, raw },
                span,
            });
            continue;
        }

        // Two-char operators
        if i + 1 < len {
            let two = &src[i..i + 2];
            let kind = match two {
                "->" => Some(TokKind::Arrow),
                "<-" => Some(TokKind::BackArrow),
                "=>" => Some(TokKind::FatArrow),
                "==" => Some(TokKind::EqEq),
                "!=" => Some(TokKind::NotEq),
                "<=" => Some(TokKind::Le),
                ">=" => Some(TokKind::Ge),
                _ => None,
            };
            if let Some(k) = kind {
                out.push(Token { kind: k, span });
                i += 2;
                col += 2;
                continue;
            }
        }

        // Single-char punctuation
        let single = match ch {
            '{' => Some(TokKind::LBrace),
            '}' => Some(TokKind::RBrace),
            '(' => Some(TokKind::LParen),
            ')' => Some(TokKind::RParen),
            '[' => Some(TokKind::LBracket),
            ']' => Some(TokKind::RBracket),
            ':' => Some(TokKind::Colon),
            ',' => Some(TokKind::Comma),
            '.' => Some(TokKind::Dot),
            '<' => Some(TokKind::Lt),
            '>' => Some(TokKind::Gt),
            '/' => Some(TokKind::Slash),
            _ => None,
        };
        if let Some(k) = single {
            out.push(Token { kind: k, span });
            i += 1;
            col += 1;
            continue;
        }

        // Number / Duration / Rate literal (e.g. 500ms, 15s, 24h, 60/min, -10)
        if ch.is_ascii_digit() || (ch == '-' && i + 1 < len && bytes[i + 1].is_ascii_digit()) {
            let start = i;
            if ch == '-' {
                i += 1;
                col += 1;
            }
            while i < len && bytes[i].is_ascii_digit() {
                i += 1;
                col += 1;
            }
            let mut is_float = false;
            if i + 1 < len && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                is_float = true;
                i += 1;
                col += 1;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                    col += 1;
                }
            }
            let num_end = i;
            // Check duration suffix: ms | s | m | h | d
            let suf_start = i;
            while i < len && bytes[i].is_ascii_alphabetic() {
                i += 1;
                col += 1;
            }
            if i > suf_start {
                let unit = &src[suf_start..i];
                let num: f64 = src[start..num_end].parse().map_err(|_| {
                    format!("{}:{}: invalid numeric duration", span.line, span.col)
                })?;
                let mult = match unit {
                    "ms" => Some(1.0),
                    "s" => Some(1_000.0),
                    "m" | "min" => Some(60_000.0),
                    "h" => Some(3_600_000.0),
                    "d" => Some(86_400_000.0),
                    _ => None,
                };
                if let Some(m) = mult {
                    let ms = (num * m).round() as u64;
                    let raw = src[start..i].to_string();
                    out.push(Token { kind: TokKind::Duration { ms, raw }, span });
                    continue;
                } else {
                    return Err(format!("{}:{}: unknown numeric suffix '{unit}'", span.line, span.col));
                }
            }
            // Check rate literal: e.g. 120/min
            if i < len && bytes[i] == b'/' && !is_float {
                let save_i = i;
                let save_col = col;
                i += 1;
                col += 1;
                let u_start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                    col += 1;
                }
                if i > u_start {
                    let raw = src[start..i].to_string();
                    out.push(Token { kind: TokKind::Ident(raw), span });
                    continue;
                } else {
                    i = save_i;
                    col = save_col;
                }
            }
            let raw_num = &src[start..num_end];
            if is_float {
                let f: f64 = raw_num.parse().map_err(|_| format!("{}:{}: bad float", span.line, span.col))?;
                out.push(Token { kind: TokKind::Float(f), span });
            } else {
                let n: i64 = raw_num.parse().map_err(|_| format!("{}:{}: bad int", span.line, span.col))?;
                out.push(Token { kind: TokKind::Int(n), span });
            }
            continue;
        }

        // Identifiers (allow letters, digits, `_`, `-` inside identifiers only when preceded by ident)
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            out.push(Token { kind: TokKind::Ident(src[start..i].to_string()), span });
            continue;
        }

        return Err(format!("{}:{}: unexpected character '{ch}'", span.line, span.col));
    }

    out.push(Token { kind: TokKind::Eof, span: Span { line, col } });
    Ok(out)
}
