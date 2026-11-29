//! Helpers for the unit tests of this crate.

use std::path::PathBuf;

/// Creates a new, empty folder for one test. `name` keeps the folders of
/// different tests apart.
pub(crate) fn temporary_directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "rustleaks-cli-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&path).unwrap();
    path
}
