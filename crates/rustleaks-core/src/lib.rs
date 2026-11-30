#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]
//!
//! ## Modules
//!
//! - [`config`]: load and compile configurations.
//! - [`model`]: fragments, scan options and findings.
//! - [`session`]: fingerprints, ignore files and baselines across fragments.

pub mod config;
mod decoder;
mod engine;
mod go_unicode;
pub mod model;
mod native;
mod regex;
pub mod session;

pub use engine::{
    Engine, EngineBuilder, ScanBudget, ScanBudgetKind, ScanCancellation, ScanControl, ScanError,
    ScanOutcome, ScanScratch, ScanTermination, ScanUsage,
};

// The rule file tests compile rule file text, which only this crate can do.
// They name the crate `rustleaks_core`, as the integration tests do.
#[cfg(test)]
extern crate self as rustleaks_core;
#[cfg(test)]
#[path = "../tests/rule_files/mod.rs"]
#[allow(
    clippy::doc_markdown,
    clippy::similar_names,
    reason = "file docs name expectation files without backticks; `loaded` and `loader` are both in use"
)]
mod rule_files;
