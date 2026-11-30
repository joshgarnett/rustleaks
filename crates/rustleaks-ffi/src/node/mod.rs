//! The native layer of the Node.js package: a Node-API addon built from
//! this crate with the `node` feature.
//!
//! The TypeScript code of the package is the only caller. It checks every
//! option first and passes only numbers, strings, typed arrays and handles.
//! Engine builds and scans run on Node's own thread pool, one pool thread
//! each, and the addon starts no threads.
//!
//! `sys` declares the Node-API functions and the system functions for
//! the image pin and the Windows lookup. `glue` registers the addon and
//! holds the native functions and the work callbacks. `pack` and
//! `options` are safe Rust and also build without the feature, so their
//! tests and Miri run in plain test builds. The hidden `harness` module,
//! also safe Rust, reads packed results back and drives both for the
//! tests and the `node_options` and `node_pack` fuzz targets.
//!
//! Unsafe code here does only this: call the declared Node-API functions on
//! the thread Node called on, copy bytes out of a typed array and into a
//! new `ArrayBuffer`, turn job and handle pointers into boxes and back in
//! the callbacks Node invokes, pin the addon's own image on macOS and
//! Windows, and on Windows look up the Node-API functions in the host
//! process.

#[cfg(feature = "node")]
mod glue;
#[cfg(feature = "node-test-hooks")]
pub(crate) use glue::test_poll;
#[doc(hidden)]
pub mod harness;
pub mod options;
pub mod pack;
#[cfg(feature = "node")]
pub mod sys;

#[cfg(test)]
mod tests {
    /// The names of the functions in the `node_api!` block of `sys.rs`.
    fn declared() -> Vec<String> {
        let source = include_str!("sys.rs");
        let block = source
            .split("\nnode_api! {\n")
            .nth(1)
            .and_then(|tail| tail.split("\n}\n").next())
            .expect("sys.rs has a node_api! block");
        let mut names: Vec<String> = block
            .lines()
            .filter_map(|line| line.trim().strip_prefix("fn "))
            .map(|line| line.split('(').next().unwrap_or_default().to_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_macos_link_list_names_every_declared_function() {
        let listed: Vec<String> = include_str!("../../node_api.bzl")
            .lines()
            .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix("\","))
            .map(str::to_owned)
            .collect();
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(listed, sorted, "node_api.bzl is not sorted");
        assert_eq!(listed, declared());
        assert!(listed.iter().all(|name| name.starts_with("napi_")));
    }
}
