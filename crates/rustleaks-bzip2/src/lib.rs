//! `rustleaks_bzip2` is a pure Rust bzip2 decoder.
//!
//! [`DecoderReader`] wraps a [`Read`](std::io::Read) of compressed bytes and
//! yields the decoded bytes of every stream in the input.
//!
//! ## Usage
//!
//! ```rust,no_run
//! use std::fs::File;
//! use std::io;
//! use rustleaks_bzip2::DecoderReader;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut compressed_file = File::open("input.bz2")?;
//! let mut decompressed_output = File::create("output")?;
//!
//! let mut reader = DecoderReader::new(compressed_file);
//! io::copy(&mut reader, &mut decompressed_output)?;
//! # Ok(())
//! # }
//! ```

#![allow(
    clippy::pedantic,
    reason = "the code stays close to bzip2-rs, so the fork changes stay small and easy to compare"
)]
// The upstream lint list comes after the allow, so it still denies the two
// pedantic lints that it names.
#![deny(
    trivial_casts,
    trivial_numeric_casts,
    rust_2018_idioms,
    clippy::cast_lossless,
    clippy::doc_markdown,
    missing_docs
)]
#![deny(rustdoc::broken_intra_doc_links)]
#![forbid(unsafe_code)]

pub use self::decoder::DecoderReader;

mod bitreader;
mod block;
mod crc;
mod decoder;
mod header;
mod huffman;
mod move_to_front;

/// Capacity of the fixed arrays that hold one entry per Huffman symbol.
/// A block uses at most 258 symbols. 512 is the smallest array size above
/// that which `tinyvec` supports without its const-generics feature.
const MAX_SYMBOLS: usize = 512;
