//! The part of qrpscan that knows no algorithm, no library and no file format of a product: it walks a tree and accounts
//! for every file, turns bytes into lines, runs patterns that end, and reads DER.
//!
//! The rules are not here. A change of a rule never changes this crate, and its version says so.

pub mod der;
pub mod nesting;
pub mod pyre;
pub mod text;
pub mod walk;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
