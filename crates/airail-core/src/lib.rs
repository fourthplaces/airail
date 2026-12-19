#![forbid(unsafe_code)]

//! Air Rail (`.rail`) v0.2 — Zero-dependency declarative boundary verifier,
//! schematic viewer, semantic diff ratchet, shrinking baseline engine, and canonical policy/topology emitter.

pub mod ast;
pub mod baseline;
pub mod checker;
pub mod diff;
pub mod emit;
pub mod json;
pub mod laws;
pub mod lexer;
pub mod parser;
pub mod pcm;
pub mod sha256;
pub mod view;
pub mod workspace;
