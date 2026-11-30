#![forbid(unsafe_code)]
//! Stable repository validation commands.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

mod actionlint;
mod bindings;
mod build_system;
mod cargo_lock;
mod docs_check;
mod format;
mod fuzzing;
mod package;
mod pins;
mod qualify;
#[allow(
    clippy::case_sensitive_file_extension_comparisons,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::format_collect,
    clippy::if_not_else,
    clippy::similar_names,
    reason = "the release artifact code is not yet clean under these pedantic lints"
)]
mod release_artifact;
mod security;
mod security_deep;
mod tooling;
// The workflow policy runs as a unit test of the repository files.
#[cfg(test)]
mod workflows;

use tooling::command_output;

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

/// What the usage text shows after the name of a command.
pub(crate) enum Usage {
    /// Nothing: the command takes no arguments.
    Plain,
    /// `[ARGS]`: the command reads its own arguments.
    Arguments,
    /// `<a|b>`: one of these subcommands.
    OneOf(&'static [&'static str]),
}

/// The top-level commands, in usage order, with their usage and handler.
/// The usage text and the documentation command check read this table.
pub(crate) const COMMANDS: &[(&str, Usage, Handler)] = &[
    ("qualify", Usage::Plain, |arguments| {
        no_arguments(arguments, qualify::qualify)
    }),
    ("public-api-check", Usage::Plain, |arguments| {
        no_arguments(arguments, qualify::public_api_check)
    }),
    ("build-system-check", Usage::Plain, |arguments| {
        no_arguments(arguments, || build_system::check(&workspace_root()?))
    }),
    ("package-check", Usage::Plain, |arguments| {
        no_arguments(arguments, package::package_check)
    }),
    ("release-dry-run", Usage::Plain, |arguments| {
        no_arguments(arguments, package::release_dry_run)
    }),
    ("release-artifact", Usage::Arguments, |arguments| {
        run_subcommand(
            "release-artifact",
            release_artifact::COMMANDS,
            &workspace_root()?,
            arguments,
        )
    }),
    ("bindings", Usage::Arguments, |arguments| {
        run_subcommand(
            "bindings",
            bindings::COMMANDS,
            &workspace_root()?,
            arguments,
        )
    }),
    ("security-check", Usage::Plain, |arguments| {
        no_arguments(arguments, security::security_check)
    }),
    ("security-deep", Usage::Arguments, |arguments| {
        security_deep::run(&workspace_root()?, arguments)
    }),
    ("actionlint", Usage::Plain, |arguments| {
        no_arguments(arguments, || actionlint::run(&workspace_root()?))
    }),
    ("docs-check", Usage::Plain, |arguments| {
        no_arguments(arguments, || docs_check::run(&workspace_root()?))
    }),
    ("fmt", Usage::Plain, |arguments| {
        no_arguments(arguments, || format::run(&workspace_root()?))
    }),
    ("pins", Usage::OneOf(pins::PINS_SUBCOMMANDS), |arguments| {
        pins::run(&workspace_root()?, arguments)
    }),
    ("fuzz-build", Usage::Plain, |arguments| {
        no_arguments(arguments, || fuzzing::build_targets(&workspace_root()?))
    }),
    ("fuzz-smoke", Usage::Plain, |arguments| {
        no_arguments(arguments, || fuzzing::smoke(&workspace_root()?))
    }),
    ("fuzz", Usage::Arguments, |arguments| {
        fuzzing::run(&workspace_root()?, arguments)
    }),
    ("generate", Usage::Arguments, |arguments| {
        tooling::run_generate(&workspace_root()?, arguments)
    }),
];

/// Returns the names of a command table.
pub(crate) fn command_names(commands: &[(&'static str, Usage, Handler)]) -> Vec<&'static str> {
    commands.iter().map(|(name, _, _)| *name).collect()
}

/// Runs the command of `commands` that `arguments` names.
fn dispatch(commands: &[(&str, Usage, Handler)], arguments: &[String]) -> Result<(), String> {
    let (name, rest) = arguments.split_first().ok_or_else(usage)?;
    let (_, _, run) = commands
        .iter()
        .find(|(command, _, _)| command == name)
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
        .map(|(command, usage, _)| match usage {
            Usage::Plain => (*command).to_owned(),
            Usage::Arguments => format!("{command} [ARGS]"),
            Usage::OneOf(subcommands) => format!("{command} <{}>", subcommands.join("|")),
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
        for (command, _, _) in super::COMMANDS {
            assert!(usage.contains(command), "usage omits {command}");
        }
        for form in [
            "usage: cargo xtask {qualify|",
            "|bindings [ARGS]|",
            "|pins <list|check>|",
            "|fuzz-smoke|fuzz [ARGS]|",
            "|generate [ARGS]}",
        ] {
            assert!(usage.contains(form), "{usage}");
        }
        assert!(super::dispatch(super::COMMANDS, &["unknown".into()]).is_err());
        assert!(super::dispatch(super::COMMANDS, &["qualify".into(), "extra".into()]).is_err());
    }
}
