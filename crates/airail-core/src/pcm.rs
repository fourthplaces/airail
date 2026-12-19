//! Minimal, zero-dependency, zero-I/O top-level `.pcm` (Paperclip Mount) declaration classifier
//! for Air Rail closed-mode provenance verification.
//!
//! Deliberately parses ONLY the 3-keyword top-level envelope of `.pcm` files:
//! - `import "<relative-path>" as <alias>`
//! - `submount <name> [: <Component>] [to <dotted> (, <dotted>)*] { <balanced> }`
//! - `mount <Component> [at <slot>] [(to|<-) <dotted> (, <dotted>)*] [at <slot>] { <balanced> }`
//!
//! Mount bodies (`{ ... }`) are skipped as brace-balanced blocks (respecting `//`, `/* ... */`,
//! and double-quoted string literals) so Air Rail stays completely decoupled from `.pcm` module
//! loading, expressions, and codegen while still enforcing fail-closed root-vs-fragment separation.

use std::path::Path;

/// Returns `true` if `path` has a `.pcm` extension (ASCII case-insensitive to prevent
/// case-spoofing on case-insensitive filesystems such as macOS APFS / Windows NTFS).
pub fn is_pcm_path(path: &str) -> bool {
    is_pcm_file_path(Path::new(path))
}

/// Returns `true` if `path` has a `.pcm` extension (ASCII case-insensitive).
pub fn is_pcm_file_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("pcm"))
        .unwrap_or(false)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PcmTopLevel {
    pub submount_count: usize,
    pub mount_count: usize,
}

impl PcmTopLevel {
    /// True iff this `.pcm` file is strictly fragment-only: declares at least one top-level
    /// `submount` and zero top-level `mount` roots.
    pub fn is_fragment_only(&self) -> bool {
        self.submount_count > 0 && self.mount_count == 0
    }
}

struct PcmScanner<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> PcmScanner<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
            if self.pos + 1 < self.bytes.len() && self.bytes[self.pos] == b'/' {
                if self.bytes[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    continue;
                }
                if self.bytes[self.pos + 1] == b'*' {
                    self.pos += 2;
                    let mut closed = false;
                    while self.pos + 1 < self.bytes.len() {
                        if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                            self.pos += 2;
                            closed = true;
                            break;
                        }
                        self.pos += 1;
                    }
                    if !closed {
                        return Err("unterminated block comment".into());
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn peek_ident(&mut self) -> Result<Option<&'a str>, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        if start < self.bytes.len()
            && (self.bytes[start].is_ascii_alphabetic() || self.bytes[start] == b'_')
        {
            let mut end = start + 1;
            while end < self.bytes.len()
                && (self.bytes[end].is_ascii_alphanumeric() || self.bytes[end] == b'_')
            {
                end += 1;
            }
            Ok(Some(&self.src[start..end]))
        } else {
            Ok(None)
        }
    }

    fn read_ident(&mut self) -> Result<Option<&'a str>, String> {
        let Some(ident) = self.peek_ident()? else {
            return Ok(None);
        };
        self.pos += ident.len();
        Ok(Some(ident))
    }

    fn expect_ident(&mut self, what: &str) -> Result<&'a str, String> {
        self.read_ident()?
            .ok_or_else(|| format!("expected {what} near byte {}", self.pos))
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), String> {
        let got = self.expect_ident(kw)?;
        if got == kw {
            Ok(())
        } else {
            Err(format!("expected keyword '{kw}', got '{got}'"))
        }
    }

    fn eat_kw(&mut self, kw: &str) -> Result<bool, String> {
        if self.peek_ident()? == Some(kw) {
            self.pos += kw.len();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn eat_byte(&mut self, b: u8) -> Result<bool, String> {
        self.skip_ws_and_comments()?;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b {
            self.pos += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn eat_bytes(&mut self, lit: &[u8]) -> Result<bool, String> {
        self.skip_ws_and_comments()?;
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn read_dotted_path(&mut self) -> Result<(), String> {
        self.expect_ident("identifier path")?;
        while self.eat_byte(b'.')? {
            self.expect_ident("path segment")?;
        }
        Ok(())
    }

    fn skip_string(&mut self) -> Result<(), String> {
        self.skip_ws_and_comments()?;
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err(format!("expected string literal near byte {}", self.pos));
        }
        self.pos += 1;
        while self.pos < self.bytes.len() {
            let ch = self.src[self.pos..].chars().next().unwrap();
            if ch == '\\' {
                self.pos += 1;
                let Some(next) = self.src[self.pos..].chars().next() else {
                    return Err("unterminated escape sequence in string literal".into());
                };
                if next == '\n' {
                    return Err("unterminated string literal".into());
                }
                self.pos += next.len_utf8();
                continue;
            }
            if ch == '"' {
                self.pos += 1;
                return Ok(());
            }
            if ch == '\n' {
                return Err("unterminated string literal".into());
            }
            self.pos += ch.len_utf8();
        }
        Err("unterminated string literal".into())
    }

    fn skip_balanced_braces(&mut self) -> Result<(), String> {
        self.skip_ws_and_comments()?;
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'{' {
            return Err(format!("expected '{{' near byte {}", self.pos));
        }
        self.pos += 1;
        let mut depth = 1usize;
        while depth > 0 {
            self.skip_ws_and_comments()?;
            if self.pos >= self.bytes.len() {
                return Err("unterminated '{' block".into());
            }
            match self.bytes[self.pos] {
                b'{' => {
                    depth += 1;
                    self.pos += 1;
                }
                b'}' => {
                    depth -= 1;
                    self.pos += 1;
                }
                b'"' => {
                    self.skip_string()?;
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Ok(())
    }
}

/// Parses the top-level declaration envelope of a `.pcm` file, failing closed on unterminated
/// comments/strings, unbalanced braces, or unexpected top-level syntax.
pub fn parse_pcm_top_level(src: &str) -> Result<PcmTopLevel, String> {
    let mut sc = PcmScanner::new(src);
    let mut out = PcmTopLevel::default();
    loop {
        sc.skip_ws_and_comments()?;
        if sc.is_eof() {
            break;
        }
        let kw = sc
            .read_ident()?
            .ok_or_else(|| format!("unexpected top-level token near byte {}", sc.pos))?;
        match kw {
            "import" => {
                sc.skip_string()?;
                sc.expect_kw("as")?;
                sc.expect_ident("import alias")?;
            }
            "submount" => {
                sc.expect_ident("submount name")?;
                if sc.eat_byte(b':')? {
                    sc.expect_ident("component name")?;
                }
                if sc.eat_kw("to")? {
                    sc.read_dotted_path()?;
                    while sc.eat_byte(b',')? {
                        sc.read_dotted_path()?;
                    }
                }
                sc.skip_balanced_braces()?;
                out.submount_count += 1;
            }
            "mount" => {
                sc.expect_ident("component name")?;
                let mut saw_at = false;
                if sc.eat_kw("at")? {
                    sc.expect_ident("slot name")?;
                    saw_at = true;
                }
                if sc.eat_kw("to")? || sc.eat_bytes(b"<-")? {
                    sc.read_dotted_path()?;
                    while sc.eat_byte(b',')? {
                        sc.read_dotted_path()?;
                    }
                }
                if !saw_at && sc.eat_kw("at")? {
                    sc.expect_ident("slot name")?;
                }
                sc.skip_balanced_braces()?;
                out.mount_count += 1;
            }
            other => {
                return Err(format!("unexpected top-level declaration '{other}'"));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_top_level_distinguishes_fragments_roots_and_tricky_headers() {
        let frag = r#"
            // mount FakeRoot to app.flow {}
            /* mount FakeBlock to app.flow {} */
            import "./leaf.pcm" as mount
            submount ChatPanel: ZenChatColumn to mount.flow, zen.workspace {
                title <- "mount FakeString { }"
                note <- "unclosed } inside string"
                // } fake closing brace in comment
                /* } fake closing brace in block comment */
                mount ChildRow at rowSlot {
                    label <- "open { inside string"
                }
            }
        "#;
        let parsed = parse_pcm_top_level(frag).unwrap();
        assert_eq!(parsed.submount_count, 1);
        assert_eq!(parsed.mount_count, 0);
        assert!(parsed.is_fragment_only());

        let hybrid = r#"
            submount SharedRow: Row { title <- item.title }
            mount RootScreen to app.flow { bind ui.* }
        "#;
        let parsed_hybrid = parse_pcm_top_level(hybrid).unwrap();
        assert_eq!(parsed_hybrid.submount_count, 1);
        assert_eq!(parsed_hybrid.mount_count, 1);
        assert!(!parsed_hybrid.is_fragment_only());

        let legacy_root = "mount FormA <- app {}\nmount BannerA <- app {}\n";
        let parsed_legacy = parse_pcm_top_level(legacy_root).unwrap();
        assert_eq!(parsed_legacy.mount_count, 2);
        assert_eq!(parsed_legacy.submount_count, 0);
        assert!(!parsed_legacy.is_fragment_only());

        // Empty / comment-only / import-only files are NOT fragment-only.
        assert!(!parse_pcm_top_level("// empty\n").unwrap().is_fragment_only());
        assert!(
            !parse_pcm_top_level("import \"./a.pcm\" as A\n")
                .unwrap()
                .is_fragment_only()
        );
    }

    #[test]
    fn parse_top_level_fails_closed_on_malformed_input() {
        // Unclosed `{` trying to hide a top-level `mount` inside a `submount`
        assert!(parse_pcm_top_level(
            "submount S: C { title <- ui.t\nmount Secret to app.flow {}"
        )
        .is_err());
        // Unterminated block comment
        assert!(parse_pcm_top_level("/* unterminated\nsubmount S: C {}").is_err());
        // `/*/` is NOT a closed block comment
        assert!(parse_pcm_top_level("/*/ submount S: C {}").is_err());
        // Unterminated string literal
        assert!(parse_pcm_top_level("submount S: C { a <- \"unterminated\n }").is_err());
        // Unexpected top-level keyword
        assert!(parse_pcm_top_level("bogus Foo {}").is_err());
        // Stray closing brace
        assert!(parse_pcm_top_level("submount S: C {} }").is_err());
    }
}
