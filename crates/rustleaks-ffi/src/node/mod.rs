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
#[doc(hidden)]
pub mod harness;
pub mod options;
pub mod pack;
#[cfg(feature = "node")]
pub mod sys;

/// The module that the Windows lookup of the Node-API functions uses. It
/// takes the loaded modules in search order, each with how many of the
/// functions it exports and the first one it lacks. It keeps the first
/// module that lacks none, and reads no module after it, or else the one
/// that exports the most, the earlier one on a tie. It returns that module
/// with the function it lacks, or `None` when no module is loaded. The
/// choice is safe code, so the unit tests check it on every system.
#[cfg(any(all(windows, feature = "node"), test))]
fn best_module<M>(
    loaded: impl IntoIterator<Item = (M, usize, Option<&'static str>)>,
) -> Option<(M, Option<&'static str>)> {
    let mut best: Option<(M, usize, &'static str)> = None;
    for (module, found, missing) in loaded {
        let Some(missing) = missing else {
            return Some((module, None));
        };
        match &best {
            Some((_, most, _)) if *most >= found => {}
            _ => best = Some((module, found, missing)),
        }
    }
    best.map(|(module, _, missing)| (module, Some(missing)))
}

#[cfg(test)]
mod tests {
    use super::best_module;

    #[test]
    fn the_windows_lookup_keeps_the_module_with_the_most_functions() {
        // The first complete module wins, and the later ones are not read.
        let mut read = Vec::new();
        let loaded = [
            ("exe", 1, Some("b")),
            ("node.dll", 4, None),
            ("libnode.dll", 4, None),
        ];
        let chosen = best_module(
            loaded
                .into_iter()
                .inspect(|(module, _, _)| read.push(*module)),
        );
        assert_eq!(chosen, Some(("node.dll", None)));
        assert_eq!(read, ["exe", "node.dll"]);
        // With no complete module, the one with the most functions, and
        // the first function that it lacks.
        assert_eq!(
            best_module([
                ("exe", 1, Some("a")),
                ("node.dll", 3, Some("d")),
                ("libnode.dll", 2, Some("c"))
            ]),
            Some(("node.dll", Some("d")))
        );
        assert_eq!(
            best_module([("exe", 3, Some("d")), ("libnode.dll", 2, Some("a"))]),
            Some(("exe", Some("d")))
        );
        // A tie keeps the earlier module.
        assert_eq!(
            best_module([("exe", 2, Some("a")), ("node.dll", 2, Some("b"))]),
            Some(("exe", Some("a")))
        );
        assert_eq!(
            best_module([("node.dll", 0, Some("a"))]),
            Some(("node.dll", Some("a")))
        );
        assert_eq!(best_module::<&str>([]), None);
    }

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
