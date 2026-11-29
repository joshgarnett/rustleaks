//! Compiles and runs the Rust examples in the `rustleaks-core` guides under
//! `docs/user/` as doc tests. Only Bazel builds this crate; it is not part of
//! the published package.

#![forbid(unsafe_code)]

/// The examples in `docs/user/library.md`.
#[doc = include_str!("../../../docs/user/library.md")]
pub struct LibraryGuide;

/// The examples in `docs/user/review-records.md`.
#[doc = include_str!("../../../docs/user/review-records.md")]
pub struct ReviewRecordsGuide;
