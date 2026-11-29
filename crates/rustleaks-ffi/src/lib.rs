//! A small, private C ABI over `rustleaks-core` for the Go and Python
//! bindings in this repository, and with the `node` feature the Node-API
//! addon of the Node.js package.
//!
//! The ABI is not a public interface. A wrapper always ships with a library
//! of the same version and checks the exact ABI number. The functions and
//! types are declared in `include/rustleaks.h`, and a unit test checks that
//! the header matches the exports. [`exports`] states the pointer rules.
//!
//! This is the only crate in the repository that allows unsafe Rust. Every
//! unsafe block has a `SAFETY:` comment. The exports only check and read the
//! pointers that a C caller passes, write out parameters and turn handles
//! into boxes and back; the hidden `harness` module is a safe Rust client of
//! the exports for the tests and the fuzz target. The `node` module calls
//! Node-API functions and is called back by Node; its unsafe code is
//! limited in the same way and listed there, and only its `sys` module
//! declares foreign functions. Detection runs in safe `rustleaks-core`
//! code.
//!
//! The library builds each engine on its own thread and, by default, runs
//! scans on threads that the engine owns, each with an 8 MiB stack, because
//! callers can have much smaller stacks than pattern compilation needs.
//!
//! The Node addon sets the caller-thread option, so its engine builds and
//! scans run on Node's own thread pool and the crate starts no threads for
//! it.
#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::undocumented_unsafe_blocks,
    clippy::missing_safety_doc
)]
#![warn(missing_docs)]

// The exports catch panics so that a bug cannot unwind into a C caller or
// abort the host process. That needs unwinding.
#[cfg(not(panic = "unwind"))]
compile_error!("rustleaks-ffi requires panic=unwind; it catches panics at the C boundary");

pub mod abi;
pub mod cancel;
pub mod exports;
pub mod handles;
#[doc(hidden)]
pub mod harness;
// Without the `node` feature, the module holds only its safe option
// reader, result packer and fuzz harness, for the tests and fuzz targets.
#[cfg_attr(not(feature = "node"), doc(hidden))]
pub mod node;
mod threads;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod header_tests;
