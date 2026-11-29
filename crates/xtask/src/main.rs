#![forbid(unsafe_code)]
//! Stable repository validation commands.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

mod bindings;
mod build_system;
mod cargo_lock;
mod comparison;
mod comparison_quality;
mod comparison_workloads;
mod docs_check;
mod embedded_python;
mod fuzzing;
mod package;
mod performance;
mod pins;
mod qualify;
mod release_artifact;
mod security;
mod security_deep;
mod tooling;
// The workflow policy runs as a unit test of the repository files.
#[cfg(test)]
mod workflows;

use tooling::command_output;

/// SHA-256 of the shipped default rules, `crates/rustleaks-core/default/gitleaks.toml`.
/// It equals `rustleaks_core::config::DEFAULT_CONFIG_SHA256`.
const DEFAULT_RULES_SHA256: &str =
    "35c17b31383953534b7e5769082564aab30a52606f32a310a217e99b341280b8";
const RELEASE_VERSION: &str = env!("CARGO_PKG_VERSION");
/// The eight required targets. See `docs/dev/testing.md#platforms`.
pub(crate) const REQUIRED_TARGETS: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
];

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match dispatch(COMMANDS, &args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Runs a command with the arguments after its name.
type Handler = fn(&[String]) -> Result<(), String>;

/// The top-level commands, in usage order. The usage text and the
/// documentation command check read this table.
pub(crate) const COMMANDS: &[(&str, Handler)] = &[
    ("qualify", |arguments| {
        no_arguments(arguments, qualify::qualify)
    }),
    ("public-api-check", |arguments| {
        no_arguments(arguments, qualify::public_api_check)
    }),
    ("build-system-check", |arguments| {
        no_arguments(arguments, || build_system::check(&workspace_root()?))
    }),
    ("package-check", |arguments| {
        no_arguments(arguments, package::package_check)
    }),
    ("release-dry-run", |arguments| {
        no_arguments(arguments, package::release_dry_run)
    }),
    ("release-artifact", |arguments| {
        run_subcommand(
            "release-artifact",
            release_artifact::COMMANDS,
            &workspace_root()?,
            arguments,
        )
    }),
    ("bindings", |arguments| {
        run_subcommand(
            "bindings",
            bindings::COMMANDS,
            &workspace_root()?,
            arguments,
        )
    }),
    ("security-check", |arguments| {
        no_arguments(arguments, security::security_check)
    }),
    ("security-deep", |arguments| {
        security_deep::run(&workspace_root()?, arguments)
    }),
    ("docs-check", |arguments| {
        no_arguments(arguments, || docs_check::run(&workspace_root()?))
    }),
    ("pins", |arguments| pins::run(&workspace_root()?, arguments)),
    ("fuzz-build", |arguments| {
        no_arguments(arguments, || fuzzing::build_targets(&workspace_root()?))
    }),
    ("fuzz-smoke", |arguments| {
        no_arguments(arguments, || fuzzing::smoke(&workspace_root()?))
    }),
    ("fuzz", |arguments| {
        fuzzing::run(&workspace_root()?, arguments)
    }),
    ("generate", |arguments| {
        tooling::run_generate(&workspace_root()?, arguments)
    }),
    ("perf", |arguments| dispatch(PERF_COMMANDS, arguments)),
    ("compare", |arguments| {
        comparison::run(&workspace_root()?, arguments)
    }),
    ("compare-quality", |arguments| {
        comparison_quality::run(&workspace_root()?, arguments)
    }),
    ("compare-workloads", |arguments| {
        comparison_workloads::run(&workspace_root()?, arguments)
    }),
];

/// The subcommands of `perf`.
pub(crate) const PERF_COMMANDS: &[(&str, Handler)] = &[
    ("run", performance::run),
    ("check", |arguments| {
        no_arguments(arguments, performance::check)
    }),
    ("fixtures", performance::fixtures),
    ("representative", performance::representative),
    ("profile", performance::profile),
    ("calibrate", performance::calibrate),
    ("report", performance::report),
];

/// Returns the names of a command table.
pub(crate) fn command_names(commands: &[(&'static str, Handler)]) -> Vec<&'static str> {
    commands.iter().map(|(name, _)| *name).collect()
}

/// Runs the command of `commands` that `arguments` names.
fn dispatch(commands: &[(&str, Handler)], arguments: &[String]) -> Result<(), String> {
    let (name, rest) = arguments.split_first().ok_or_else(usage)?;
    let (_, run) = commands
        .iter()
        .find(|(command, _)| command == name)
        .ok_or_else(usage)?;
    run(rest)
}

/// Runs a subcommand of `bindings` or `release-artifact` with the
/// repository root and its arguments. `None` means the arguments do not fit
/// the subcommand.
pub(crate) type Subcommand = fn(&Path, &[String]) -> Option<Result<(), String>>;

/// Runs the entry of `table` that `arguments` names with the arguments after
/// it, or returns the usage of `command`. Each entry has a name, the usage
/// of its arguments and its handler.
pub(crate) fn run_subcommand(
    command: &str,
    table: &[(&str, &str, Subcommand)],
    root: &Path,
    arguments: &[String],
) -> Result<(), String> {
    let usage = || subcommand_usage(command, table);
    let (name, rest) = arguments.split_first().ok_or_else(usage)?;
    let (_, _, run) = table
        .iter()
        .find(|(entry, _, _)| entry == name)
        .ok_or_else(usage)?;
    run(root, rest).unwrap_or_else(|| Err(usage()))
}

/// The usage of `command`, with a line for each entry of `table`.
pub(crate) fn subcommand_usage(command: &str, table: &[(&str, &str, Subcommand)]) -> String {
    let names = table.iter().map(|(name, _, _)| *name).collect::<Vec<_>>();
    let lines = table
        .iter()
        .map(|(name, arguments, _)| format!("       cargo xtask {command} {name} {arguments}"))
        .collect::<Vec<_>>();
    format!(
        "usage: cargo xtask {command} <{}> [ARGS]\n{}",
        names.join("|"),
        lines.join("\n")
    )
}

/// Runs a command that takes no arguments.
fn no_arguments(arguments: &[String], run: fn() -> Result<(), String>) -> Result<(), String> {
    if arguments.is_empty() {
        run()
    } else {
        Err(usage())
    }
}

fn usage() -> String {
    let commands = COMMANDS
        .iter()
        .map(|(command, _)| match *command {
            "release-artifact" | "bindings" | "security-deep" | "fuzz" | "generate"
            | "compare-quality" | "compare-workloads" => {
                format!("{command} [ARGS]")
            }
            "perf" => format!("perf <{}> [ARGS]", command_names(PERF_COMMANDS).join("|")),
            "pins" => format!("pins <{}>", pins::PINS_SUBCOMMANDS.join("|")),
            "compare" => format!(
                "compare <{}> [ARGS]",
                comparison::COMPARE_SUBCOMMANDS.join("|")
            ),
            _ => (*command).to_owned(),
        })
        .collect::<Vec<_>>();
    format!("usage: cargo xtask {{{}}}", commands.join("|"))
}

fn workspace_root() -> Result<PathBuf, String> {
    if let Some(root) = env::var_os("BUILD_WORKSPACE_DIRECTORY").filter(|root| !root.is_empty()) {
        return Ok(PathBuf::from(root));
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate workspace root".to_owned())?;
    if root.as_os_str().is_empty() {
        Ok(PathBuf::from("."))
    } else {
        Ok(root)
    }
}

fn require_exact_tool_version(
    command: &mut Command,
    expected: &str,
    label: &str,
) -> Result<(), String> {
    let actual = command_output(command)?;
    if actual != expected {
        return Err(format!(
            "{label} version mismatch: expected `{expected}`, got `{actual}`"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn usage_names_every_command() {
        let usage = super::usage();
        for (command, _) in super::COMMANDS.iter().chain(super::PERF_COMMANDS) {
            assert!(usage.contains(command), "usage omits {command}");
        }
        assert!(super::dispatch(super::COMMANDS, &["unknown".into()]).is_err());
        assert!(super::dispatch(super::COMMANDS, &["qualify".into(), "extra".into()]).is_err());
    }
}
