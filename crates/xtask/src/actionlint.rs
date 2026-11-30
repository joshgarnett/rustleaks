//! `cargo xtask actionlint`: checks the workflows with the pinned
//! actionlint, which runs the pinned ShellCheck on their `run:` blocks, and
//! checks the shell scripts with the same ShellCheck.
//!
//! Both tools are downloaded from their GitHub releases into
//! `target/xtask-tools/` and run only after their SHA-256 matches the table
//! below. `cargo xtask pins` lists and checks the pins.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::tooling::{command_output, sha256_file, slash_path};

/// The pinned actionlint release.
pub(crate) const ACTIONLINT_VERSION: &str = "1.7.12";
/// The pinned ShellCheck release.
pub(crate) const SHELLCHECK_VERSION: &str = "0.11.0";

/// One release archive: the host it runs on, as `std::env::consts` names
/// it, its file name and its SHA-256.
pub(crate) struct Asset {
    os: &'static str,
    arch: &'static str,
    pub(crate) file: &'static str,
    sha256: &'static str,
}

/// From `actionlint_1.7.12_checksums.txt` of the release.
pub(crate) const ACTIONLINT_ASSETS: &[Asset] = &[
    Asset {
        os: "linux",
        arch: "x86_64",
        file: "actionlint_1.7.12_linux_amd64.tar.gz",
        sha256: "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
    },
    Asset {
        os: "linux",
        arch: "aarch64",
        file: "actionlint_1.7.12_linux_arm64.tar.gz",
        sha256: "325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6",
    },
    Asset {
        os: "macos",
        arch: "x86_64",
        file: "actionlint_1.7.12_darwin_amd64.tar.gz",
        sha256: "5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644",
    },
    Asset {
        os: "macos",
        arch: "aarch64",
        file: "actionlint_1.7.12_darwin_arm64.tar.gz",
        sha256: "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f",
    },
    Asset {
        os: "windows",
        arch: "x86_64",
        file: "actionlint_1.7.12_windows_amd64.zip",
        sha256: "6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9",
    },
];

/// ShellCheck publishes no checksum file, so these are the SHA-256 digests
/// that GitHub lists for the release assets.
pub(crate) const SHELLCHECK_ASSETS: &[Asset] = &[
    Asset {
        os: "linux",
        arch: "x86_64",
        file: "shellcheck-v0.11.0.linux.x86_64.tar.gz",
        sha256: "b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6",
    },
    Asset {
        os: "linux",
        arch: "aarch64",
        file: "shellcheck-v0.11.0.linux.aarch64.tar.gz",
        sha256: "68a8133197a50beb8803f8d42f9908d1af1c5540d4bb05fdfca8c1fa47decefc",
    },
    Asset {
        os: "macos",
        arch: "x86_64",
        file: "shellcheck-v0.11.0.darwin.x86_64.tar.gz",
        sha256: "c2c15e08df0e8fbc374c335b230a7ee958c313fa5714817a59aa59f1aa594f51",
    },
    Asset {
        os: "macos",
        arch: "aarch64",
        file: "shellcheck-v0.11.0.darwin.aarch64.tar.gz",
        sha256: "339b930feb1ea764467013cc1f72d09cd6b869ebf1013296ba9055ab2ffbd26f",
    },
    Asset {
        os: "windows",
        arch: "x86_64",
        file: "shellcheck-v0.11.0.zip",
        sha256: "8a4e35ab0b331c85d73567b12f2a444df187f483e5079ceffa6bda1faa2e740e",
    },
];

/// The release download URL of an actionlint archive.
pub(crate) fn actionlint_url(file: &str) -> String {
    format!("https://github.com/rhysd/actionlint/releases/download/v{ACTIONLINT_VERSION}/{file}")
}

/// The release download URL of a ShellCheck archive.
pub(crate) fn shellcheck_url(file: &str) -> String {
    format!("https://github.com/koalaman/shellcheck/releases/download/v{SHELLCHECK_VERSION}/{file}")
}

/// The folders whose shell scripts ShellCheck checks.
const SCRIPT_FOLDERS: &[&str] = &["bazel", "benchmarks", "bindings", "crates", "release"];

/// The curl options of a download that is safe to repeat; see "Download
/// retries" in `docs/dev/dependencies.md`.
const CURL: &[&str] = &[
    "--fail",
    "--show-error",
    "--silent",
    "--location",
    "--proto",
    "=https",
    "--proto-redir",
    "=https",
    "--retry",
    "5",
    "--retry-all-errors",
    "--retry-max-time",
    "300",
    "--connect-timeout",
    "30",
];

pub(crate) fn run(root: &Path) -> Result<(), String> {
    let tools = root.join("target").join("xtask-tools");
    let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
    let actionlint = tool(
        &tools.join(format!("actionlint-{ACTIONLINT_VERSION}")),
        host_asset(ACTIONLINT_ASSETS, os, arch)?,
        &actionlint_url,
        "actionlint",
    )?;
    let shellcheck = tool(
        &tools.join(format!("shellcheck-{SHELLCHECK_VERSION}")),
        host_asset(SHELLCHECK_ASSETS, os, arch)?,
        &shellcheck_url,
        "shellcheck",
    )?;
    let workflows = Command::new(&actionlint)
        .current_dir(root)
        .arg("-shellcheck")
        .arg(&shellcheck)
        .status()
        .map_err(|error| format!("cannot run {}: {error}", actionlint.display()))?;
    let mut scripts = Vec::new();
    for folder in SCRIPT_FOLDERS {
        shell_scripts(root, &root.join(folder), &mut scripts)?;
    }
    scripts.sort();
    let shell = Command::new(&shellcheck)
        .current_dir(root)
        .args(&scripts)
        .status()
        .map_err(|error| format!("cannot run {}: {error}", shellcheck.display()))?;
    match (workflows.success(), shell.success()) {
        (true, true) => {
            println!(
                "actionlint {ACTIONLINT_VERSION} and ShellCheck {SHELLCHECK_VERSION} found no problem in the workflows and {} shell scripts",
                scripts.len()
            );
            Ok(())
        }
        (false, _) => Err("actionlint found problems in the workflows".into()),
        (true, false) => Err("ShellCheck found problems in the shell scripts".into()),
    }
}

/// The asset of `assets` for the host.
fn host_asset<'a>(assets: &'a [Asset], os: &str, arch: &str) -> Result<&'a Asset, String> {
    assets
        .iter()
        .find(|asset| asset.os == os && asset.arch == arch)
        .ok_or_else(|| format!("no pinned actionlint or ShellCheck for {os} {arch}"))
}

/// Downloads `asset` into `directory` unless a copy with its SHA-256 is
/// there, extracts it again and returns the path of the executable `name`.
fn tool(
    directory: &Path,
    asset: &Asset,
    url: &dyn Fn(&str) -> String,
    name: &str,
) -> Result<PathBuf, String> {
    fs::create_dir_all(directory)
        .map_err(|error| format!("cannot create {}: {error}", directory.display()))?;
    let archive = directory.join(asset.file);
    if !archive.is_file() || sha256_file(&archive)? != asset.sha256 {
        let partial = directory.join(format!("{}.partial", asset.file));
        command_output(
            Command::new("curl")
                .args(CURL)
                .arg("--output")
                .arg(&partial)
                .arg(url(asset.file)),
        )?;
        let actual = sha256_file(&partial)?;
        if actual != asset.sha256 {
            return Err(format!(
                "{} has SHA-256 {actual}, not the pinned {}",
                asset.file, asset.sha256
            ));
        }
        fs::rename(&partial, &archive)
            .map_err(|error| format!("cannot move {}: {error}", partial.display()))?;
    }
    let extracted = directory.join("extracted");
    if extracted.exists() {
        fs::remove_dir_all(&extracted)
            .map_err(|error| format!("cannot remove {}: {error}", extracted.display()))?;
    }
    fs::create_dir_all(&extracted)
        .map_err(|error| format!("cannot create {}: {error}", extracted.display()))?;
    // tar reads gzip and, on Windows, ZIP archives.
    command_output(
        Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(&extracted),
    )?;
    let executable = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    find_file(&extracted, &executable)?
        .ok_or_else(|| format!("{} holds no {executable}", asset.file))
}

/// The first file named `name` below `directory`.
fn find_file(directory: &Path, name: &str) -> Result<Option<PathBuf>, String> {
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|error| format!("cannot read {}: {error}", directory.display()))?
            .path();
        if path.is_dir() {
            if let Some(found) = find_file(&path, name)? {
                return Ok(Some(found));
            }
        } else if path.file_name().is_some_and(|file| file == name) {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// Collects the `.sh` files below `directory` as paths relative to `root`,
/// without build output.
fn shell_scripts(root: &Path, directory: &Path, scripts: &mut Vec<String>) -> Result<(), String> {
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|error| format!("cannot read {}: {error}", directory.display()))?;
        let kind = entry
            .file_type()
            .map_err(|error| format!("cannot read {}: {error}", entry.path().display()))?;
        let path = entry.path();
        if kind.is_dir() && entry.file_name() != "target" && entry.file_name() != "node_modules" {
            shell_scripts(root, &path, scripts)?;
        } else if kind.is_file() && path.extension().is_some_and(|extension| extension == "sh") {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| format!("{} is outside the checkout", path.display()))?;
            scripts.push(slash_path(relative));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ACTIONLINT_ASSETS, ACTIONLINT_VERSION, SHELLCHECK_ASSETS, SHELLCHECK_VERSION, host_asset,
    };

    #[test]
    fn every_host_has_one_asset_of_each_pinned_release() {
        for (os, arch) in [
            ("linux", "x86_64"),
            ("linux", "aarch64"),
            ("macos", "x86_64"),
            ("macos", "aarch64"),
            ("windows", "x86_64"),
        ] {
            for (assets, version) in [
                (ACTIONLINT_ASSETS, ACTIONLINT_VERSION),
                (SHELLCHECK_ASSETS, SHELLCHECK_VERSION),
            ] {
                let asset = host_asset(assets, os, arch).unwrap();
                assert!(asset.file.contains(version), "{}", asset.file);
                assert_eq!(
                    assets
                        .iter()
                        .filter(|other| other.os == os && other.arch == arch)
                        .count(),
                    1
                );
                assert_eq!(asset.sha256.len(), 64);
                assert!(
                    asset
                        .sha256
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                );
            }
        }
        assert!(host_asset(ACTIONLINT_ASSETS, "windows", "aarch64").is_err());
    }
}
