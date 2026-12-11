//! `airail-core` (v0.2 Hardened): Pure, zero-I/O Air Rail compiler,
//! proof-carrying typechecker, Host Catalog enforcer, and tamper-checked Trust Contract ratchet.

pub mod ast;
pub mod checker;
pub mod contract;
pub mod migrate;
pub mod parser;
pub mod sha256;

use ast::Diagnostic;
use checker::VerifiedProgram;

pub fn compile(source: &str) -> Result<VerifiedProgram, Vec<Diagnostic>> {
    let program = parser::parse(source).map_err(|e| vec![e])?;
    checker::check(program)
}

/// Strict AI-authorable compilation mode:
/// `catalog_source` is host-owned & read-only; `track_source` is AI-authored
/// and cannot redefine capabilities or override host costs/mutates/sanitizers.
pub fn compile_with_catalog(
    catalog_source: &str,
    track_source: &str,
) -> Result<VerifiedProgram, Vec<Diagnostic>> {
    let catalog = parser::parse(catalog_source).map_err(|e| vec![e])?;
    let track = parser::parse(track_source).map_err(|e| vec![e])?;
    checker::check_with_catalog(catalog, track)
}
