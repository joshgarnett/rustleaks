//! `cargo xtask fmt`: formats the Rust sources with the rustfmt that
//! `//:format` checks with.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use toml::Value;

use crate::tooling::{read_toml, slash_path};

/// The folders whose Rust files are formatted.
const FOLDERS: &[&str] = &["bazel", "crates"];

/// Files per rustfmt run, which keeps a Windows command line short.
const BATCH: usize = 64;

/// Formats every Rust file in [`FOLDERS`] in place, each with the edition
/// of the Cargo package that holds it, with the pinned rustfmt of the
/// `rules_rust` toolchain. `//:format` reaches some files only through a
/// filegroup or a `#[path]` module, and the fuzz targets are in no Bazel
/// target, so the files are found on disk, not through Bazel.
pub(crate) fn run(root: &Path) -> Result<(), String> {
    let workspace = read_toml(&root.join("Cargo.toml"))?;
    let mut files = Vec::new();
    for folder in FOLDERS {
        rust_files(&root.join(folder), &mut files)?;
    }
    let mut editions = BTreeMap::<String, Vec<String>>::new();
    for file in files {
        let edition = edition_of(root, &workspace, &file)?;
        let relative = file
            .strip_prefix(root)
            .map_err(|_| format!("{} is outside the checkout", file.display()))?;
        editions
            .entry(edition)
            .or_default()
            .push(slash_path(relative));
    }
    for (edition, files) in &editions {
        for batch in files.chunks(BATCH) {
            let status = Command::new("bazelisk")
                .current_dir(root)
                .args([
                    "run",
                    "@rules_rust//tools/upstream_wrapper:rustfmt",
                    "--",
                    "--edition",
                    edition,
                    "--config",
                    "skip_children=true",
                ])
                .args(batch)
                .status()
                .map_err(|error| format!("cannot run bazelisk: {error}"))?;
            if !status.success() {
                return Err(format!("rustfmt failed for edition {edition}: {status}"));
            }
        }
        println!("formatted {} Rust files of edition {edition}", files.len());
    }
    Ok(())
}

/// Collects the `.rs` files below `directory`, without build output.
fn rust_files(directory: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|error| format!("cannot read {}: {error}", directory.display()))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if kind.is_dir() {
            if entry.file_name() != "target" {
                rust_files(&path, files)?;
            }
        } else if kind.is_file() && path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    Ok(())
}

/// The edition of the nearest Cargo package above `file`, or the workspace
/// edition for a file in no package.
fn edition_of(root: &Path, workspace: &Value, file: &Path) -> Result<String, String> {
    let mut directory = file.parent();
    while let Some(current) = directory.filter(|current| current.starts_with(root)) {
        let manifest = current.join("Cargo.toml");
        if manifest.is_file()
            && let Some(edition) = package_edition(&read_toml(&manifest)?, workspace)?
        {
            return Ok(edition);
        }
        directory = current.parent();
    }
    workspace_edition(workspace).ok_or_else(|| "the workspace sets no edition".to_owned())
}

/// The edition of the `[package]` of `manifest`, or `None` without one.
fn package_edition(manifest: &Value, workspace: &Value) -> Result<Option<String>, String> {
    let Some(package) = manifest.get("package") else {
        return Ok(None);
    };
    match package.get("edition") {
        Some(Value::String(edition)) => Ok(Some(edition.clone())),
        Some(Value::Table(table))
            if table.get("workspace").and_then(Value::as_bool) == Some(true) =>
        {
            workspace_edition(workspace)
                .map(Some)
                .ok_or_else(|| "the workspace sets no edition to inherit".to_owned())
        }
        Some(_) => Err("a package edition is neither a string nor inherited".to_owned()),
        None => Ok(Some("2015".to_owned())),
    }
}

fn workspace_edition(workspace: &Value) -> Option<String> {
    workspace
        .get("workspace")?
        .get("package")?
        .get("edition")?
        .as_str()
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::{edition_of, package_edition};

    #[test]
    fn editions_come_from_the_package_or_the_workspace() {
        let workspace: toml::Value =
            toml::from_str("[workspace.package]\nedition = \"2024\"\n").unwrap();
        for (manifest, expected) in [
            ("[package]\nedition = \"2018\"\n", Some("2018")),
            ("[package]\nedition.workspace = true\n", Some("2024")),
            ("[package]\nname = \"old\"\n", Some("2015")),
            ("[workspace]\nmembers = []\n", None),
        ] {
            let manifest: toml::Value = toml::from_str(manifest).unwrap();
            assert_eq!(
                package_edition(&manifest, &workspace).unwrap().as_deref(),
                expected
            );
        }
    }

    #[test]
    fn repository_files_get_the_edition_of_their_package() {
        let root = crate::workspace_root().unwrap();
        let workspace = crate::tooling::read_toml(&root.join("Cargo.toml")).unwrap();
        for (file, expected) in [
            ("crates/rustleaks-bzip2/src/lib.rs", "2018"),
            ("crates/rustleaks-rar-codec/src/lib.rs", "2021"),
            ("crates/rustleaks-core/tests/support/corpus.rs", "2024"),
            ("crates/rustleaks-core/fuzz/fuzz_targets/config.rs", "2024"),
            ("bazel/doctest_path_mapper.rs", "2024"),
        ] {
            let edition = edition_of(&root, &workspace, &root.join(file)).unwrap();
            assert_eq!(edition, expected, "{file}");
        }
    }
}
