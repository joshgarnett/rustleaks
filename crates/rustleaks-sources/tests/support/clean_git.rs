//! The Git environment of the opt-in archive scale driver and the
//! performance workloads in `rustleaks-eval`, which include this file.

use std::ffi::OsString;
use std::path::Path;

/// Returns the environment of a Git process that reads no system or global
/// configuration or attributes, runs no hooks, keeps line endings, never
/// prompts and takes no optional locks. `root` holds an empty file
/// `empty-config` and an empty folder `empty`. The C locale and UTC keep the
/// output the same on every host.
pub(crate) fn git_environment(root: &Path) -> Vec<(OsString, OsString)> {
    let text = OsString::from;
    vec![
        (text("GIT_CONFIG_NOSYSTEM"), text("1")),
        (
            text("GIT_CONFIG_SYSTEM"),
            root.join("empty-config").into_os_string(),
        ),
        (
            text("GIT_CONFIG_GLOBAL"),
            root.join("empty-config").into_os_string(),
        ),
        (text("GIT_CONFIG_COUNT"), text("3")),
        (text("GIT_CONFIG_KEY_0"), text("core.hooksPath")),
        (
            text("GIT_CONFIG_VALUE_0"),
            root.join("empty").into_os_string(),
        ),
        (text("GIT_CONFIG_KEY_1"), text("core.attributesFile")),
        (
            text("GIT_CONFIG_VALUE_1"),
            root.join("empty-config").into_os_string(),
        ),
        (text("GIT_CONFIG_KEY_2"), text("core.autocrlf")),
        (text("GIT_CONFIG_VALUE_2"), text("false")),
        (text("GIT_TERMINAL_PROMPT"), text("0")),
        (text("GIT_OPTIONAL_LOCKS"), text("0")),
        (text("LC_ALL"), text("C")),
        (text("TZ"), text("UTC")),
    ]
}
