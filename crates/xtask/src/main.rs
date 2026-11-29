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
mod files;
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
        release_artifact::run(&workspace_root()?, arguments)
    }),
    ("bindings", |arguments| {
        bindings::run(&workspace_root()?, arguments)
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
    use std::time::Duration;

    use crate::tooling::{TimeoutChild, diagnostic_tail, wait_for_child_with_timeout};

    #[test]
    fn subprocess_diagnostics_preserve_bounded_output_tails() {
        assert_eq!(diagnostic_tail(b"", 4), "<empty>");
        assert_eq!(diagnostic_tail(b" full output \n", 32), "full output");
        assert_eq!(
            diagnostic_tail(b"prefix-failure detail\n", 15),
            "... 7 bytes omitted ...\nfailure detail"
        );
    }

    #[derive(Default)]
    struct TimeoutLifecycleProbe {
        killed: bool,
        reaped: bool,
        fail_reap: bool,
    }

    impl TimeoutChild for TimeoutLifecycleProbe {
        fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
            Ok(None)
        }

        fn kill(&mut self) -> std::io::Result<()> {
            self.killed = true;
            Ok(())
        }

        fn reap(&mut self) -> std::io::Result<()> {
            assert!(self.killed, "child must be killed before it is reaped");
            self.reaped = true;
            if self.fail_reap {
                Err(std::io::Error::other("injected reap failure"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn timeout_lifecycle_requires_kill_and_reap() {
        let mut child = TimeoutLifecycleProbe::default();
        let error = wait_for_child_with_timeout(
            &mut child,
            Duration::ZERO,
            "lifecycle probe",
            "injected child",
        )
        .unwrap_err();
        assert!(error.contains("exceeded its external 0 second deadline"));
        assert!(child.killed, "timeout did not terminate the child");
        assert!(child.reaped, "timeout did not reap the terminated child");
    }

    #[test]
    fn timeout_lifecycle_fails_closed_when_reap_fails() {
        let mut child = TimeoutLifecycleProbe {
            fail_reap: true,
            ..TimeoutLifecycleProbe::default()
        };
        let error = wait_for_child_with_timeout(
            &mut child,
            Duration::ZERO,
            "lifecycle probe",
            "injected child",
        )
        .unwrap_err();
        assert!(error.contains("failed to reap timed-out lifecycle probe"));
        assert!(child.killed);
        assert!(child.reaped);
    }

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
