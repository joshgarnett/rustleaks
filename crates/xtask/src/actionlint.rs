//! `cargo xtask actionlint`: checks the workflows with the pinned
//! actionlint, which runs the pinned ShellCheck on their `run:` blocks, and
//! checks the shell scripts and the bash `run:` blocks of the local actions
//! with the same ShellCheck. actionlint does not read local actions.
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
    let action_scripts = write_action_scripts(root, &tools.join("action-scripts"))?;
    let actions = Command::new(&shellcheck)
        .current_dir(root)
        .args(ACTION_SHELLCHECK_ARGUMENTS)
        .args(&action_scripts)
        .status()
        .map_err(|error| format!("cannot run {}: {error}", shellcheck.display()))?;
    if !workflows.success() {
        return Err("actionlint found problems in the workflows".into());
    }
    if !shell.success() {
        return Err("ShellCheck found problems in the shell scripts".into());
    }
    if !actions.success() {
        return Err(format!(
            "ShellCheck found problems in the run: blocks of the local actions; each file in {} is named after its action and the line of its run: key",
            tools.join("action-scripts").display()
        ));
    }
    println!(
        "actionlint {ACTIONLINT_VERSION} and ShellCheck {SHELLCHECK_VERSION} found no problem in the workflows, {} shell scripts and {} bash steps of the local actions",
        scripts.len(),
        action_scripts.len()
    );
    Ok(())
}

/// The local actions, whose bash steps ShellCheck checks.
const ACTIONS: &str = ".github/actions";

/// The options with which actionlint runs ShellCheck on a `run:` block: no
/// rc file, bash, and without the checks that a workflow expression or an
/// `env:` variable of the step sets off.
const ACTION_SHELLCHECK_ARGUMENTS: &[&str] = &[
    "--norc",
    "--shell=bash",
    "--exclude=SC1091,SC2050,SC2154,SC2157,SC2194",
];

/// A `run:` block of a local action step that runs in bash.
#[derive(Debug, PartialEq, Eq)]
struct ActionScript {
    /// The 1-based line of its `run:` key.
    line: usize,
    /// The script, with each `${{ ... }}` expression replaced by as many
    /// underscores, as actionlint does.
    script: String,
}

/// Writes the bash `run:` blocks of every local action into `directory`,
/// one file each, named after the action folder and the line of the `run:`
/// key, and returns their paths.
fn write_action_scripts(root: &Path, directory: &Path) -> Result<Vec<PathBuf>, String> {
    if directory.exists() {
        fs::remove_dir_all(directory)
            .map_err(|error| format!("cannot remove {}: {error}", directory.display()))?;
    }
    fs::create_dir_all(directory)
        .map_err(|error| format!("cannot create {}: {error}", directory.display()))?;
    let actions = root.join(ACTIONS);
    let mut folders = fs::read_dir(&actions)
        .map_err(|error| format!("cannot read {}: {error}", actions.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("cannot read {}: {error}", actions.display()))?;
    folders.sort();
    let mut written = Vec::new();
    for folder in folders {
        let Some(name) = folder.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        for file in ["action.yml", "action.yaml"] {
            let path = folder.join(file);
            if !path.is_file() {
                continue;
            }
            let source = fs::read_to_string(&path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            for script in
                action_scripts(&source).map_err(|error| format!("{}: {error}", path.display()))?
            {
                let output = directory.join(format!("{name}-{file}-line-{}.sh", script.line));
                fs::write(&output, &script.script)
                    .map_err(|error| format!("cannot write {}: {error}", output.display()))?;
                written.push(output);
            }
        }
    }
    if written.is_empty() {
        return Err(format!("{ACTIONS} holds no bash step"));
    }
    Ok(written)
}

/// The number of leading spaces of `line`.
fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// The key and value of `line` when it holds a mapping key at column
/// `column`, either alone or as the first key of a sequence item.
fn key_at(line: &str, column: usize) -> Option<(&str, &str)> {
    let rest = if indent(line) == column {
        line.trim_start()
    } else if column >= 2 && indent(line) == column - 2 {
        line.trim_start().strip_prefix("- ")?
    } else {
        return None;
    };
    let (key, value) = rest.split_once(':')?;
    (!key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'))
    .then_some((key, value.trim()))
}

/// Finds the `run:` blocks of the steps of a composite action whose
/// `shell:` is `bash`. Only the YAML forms that the local actions use are
/// read: block mappings, and `run:` as a literal block (`|`) or a plain
/// one-line value.
fn action_scripts(source: &str) -> Result<Vec<ActionScript>, String> {
    let lines = source.lines().collect::<Vec<_>>();
    let mut scripts = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let column = if line.trim_start().starts_with("- ") {
            indent(line) + 2
        } else {
            indent(line)
        };
        let Some(("run", value)) = key_at(line, column) else {
            continue;
        };
        let (body, end) = if let Some(style) = value.strip_prefix('|') {
            if !matches!(style, "" | "-" | "+") {
                return Err(format!("line {}: run: {value} is not read", index + 1));
            }
            let mut end = index + 1;
            while end < lines.len() && (lines[end].trim().is_empty() || indent(lines[end]) > column)
            {
                end += 1;
            }
            let block = &lines[index + 1..end];
            let margin = block
                .iter()
                .filter(|line| !line.trim().is_empty())
                .map(|line| indent(line))
                .min()
                .unwrap_or(0);
            let text = block
                .iter()
                .map(|line| line.get(margin..).unwrap_or(""))
                .collect::<Vec<_>>()
                .join("\n");
            (format!("{}\n", text.trim_end()), end)
        } else if value.starts_with('>') {
            return Err(format!(
                "line {}: a folded run: block is not read",
                index + 1
            ));
        } else {
            (format!("{value}\n"), index + 1)
        };
        // The step's keys sit at `column`, from its `- ` line to the line
        // before the next item or a line left of the step.
        let mut start = index;
        while start > 0
            && !(indent(lines[start]) + 2 == column && lines[start].trim_start().starts_with("- "))
        {
            start -= 1;
        }
        let mut stop = end;
        while stop < lines.len() && (lines[stop].trim().is_empty() || indent(lines[stop]) >= column)
        {
            stop += 1;
        }
        let shell = lines[start..stop]
            .iter()
            .filter_map(|line| key_at(line, column))
            .find_map(|(key, value)| (key == "shell").then_some(value));
        if shell == Some("bash") {
            scripts.push(ActionScript {
                line: index + 1,
                script: without_expressions(&body),
            });
        }
    }
    Ok(scripts)
}

/// Replaces each `${{ ... }}` expression with as many underscores, so that
/// ShellCheck sees a word of the same length.
fn without_expressions(script: &str) -> String {
    let mut output = String::with_capacity(script.len());
    let mut rest = script;
    while let Some(start) = rest.find("${{") {
        let Some(length) = rest[start..].find("}}").map(|end| end + 2) else {
            break;
        };
        output.push_str(&rest[..start]);
        output.push_str(&"_".repeat(length));
        rest = &rest[start + length..];
    }
    output.push_str(rest);
    output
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
        ACTIONLINT_ASSETS, ACTIONLINT_VERSION, ACTIONS, ActionScript, SHELLCHECK_ASSETS,
        SHELLCHECK_VERSION, action_scripts, host_asset,
    };

    #[test]
    fn action_scripts_are_the_bash_run_blocks_of_each_step() {
        let source = "\
runs:
  using: composite
  steps:
    - name: One
      shell: bash
      env:
        VALUE: ${{ inputs.value }}
      run: |
        set -euo pipefail

        echo \"${VALUE}\" ${{ github.sha }}
    - name: Two
      if: runner.os == 'Windows'
      shell: pwsh
      run: |
        Write-Output one
    - run: echo two
      shell: bash
    - shell: bash
      run: |-
          indented
            more
";
        assert_eq!(
            action_scripts(source).unwrap(),
            [
                ActionScript {
                    line: 8,
                    script: format!(
                        "set -euo pipefail\n\necho \"${{VALUE}}\" {}\n",
                        "_".repeat("${{ github.sha }}".len())
                    ),
                },
                ActionScript {
                    line: 17,
                    script: "echo two\n".into(),
                },
                ActionScript {
                    line: 20,
                    script: "indented\n  more\n".into(),
                },
            ]
        );
        for unread in [
            "      run: >\n        echo\n",
            "      run: |2\n        echo\n",
        ] {
            let source = format!("    - shell: bash\n{unread}");
            assert!(action_scripts(&source).is_err(), "{unread}");
        }
    }

    #[test]
    fn every_local_action_bash_step_is_checked() {
        let root = crate::workspace_root().unwrap();
        let mut steps = 0;
        let mut found = 0;
        for name in ["check-release", "fetch", "setup"] {
            let source =
                std::fs::read_to_string(root.join(ACTIONS).join(name).join("action.yml")).unwrap();
            steps += source
                .lines()
                .filter(|line| line.trim() == "shell: bash")
                .count();
            found += action_scripts(&source).unwrap().len();
        }
        assert!(steps >= 12, "{steps} bash steps");
        assert_eq!(found, steps);
    }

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
