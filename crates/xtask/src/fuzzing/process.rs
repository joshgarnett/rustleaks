//! Fuzz children: a fixed environment and umask, with bounded private logs
//! from [`crate::tooling::private`].

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::tooling::private::{self, Outcome};

pub(crate) const LOG_LIMIT: u64 = 4 * 1024 * 1024;

pub(crate) fn command(root: &Path, program: &str, arguments: &[String]) -> Command {
    // Command::pre_exec would require unsafe Rust. A fixed shell wrapper sets
    // umask before exec without interpreting program names or argument bytes.
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        "umask 077; exec \"$@\"",
        "rustleaks-private-fuzz",
        program,
    ]);
    command.args(arguments).current_dir(root).env_clear();
    for name in ["PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.env("CARGO_NET_OFFLINE", "true");
    command.env("LC_ALL", "C");
    command
}

pub(crate) fn run(
    command: &mut Command,
    directory: &Path,
    timeout: Duration,
    limit: u64,
) -> Result<Outcome, String> {
    run_monitored(command, directory, timeout, limit, || Ok(()))
}

/// Runs `command` with its output in `stdout.log` and `stderr.log` of
/// `directory`.
pub(crate) fn run_monitored(
    command: &mut Command,
    directory: &Path,
    timeout: Duration,
    limit: u64,
    monitor: impl FnMut() -> Result<(), String>,
) -> Result<Outcome, String> {
    let stdout = private::file(&directory.join("stdout.log"))?;
    let stderr = private::file(&directory.join("stderr.log"))?;
    private::run_with_files(command, stdout, stderr, timeout, limit, monitor)
}
