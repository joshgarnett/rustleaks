//! Finds a Bazel runfile, such as an executable that a test or tool runs.
//!
//! The CLI and source tests, the CLI corpus replay in `xtask` and the perf
//! runner in `rustleaks-eval` include this file with `#[path]`. It uses only
//! the standard library, so it adds no dependency.

use std::fs;
use std::path::{Path, PathBuf};

/// What to return for the runfile path `git` when no runfile matches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitFallback {
    /// Nothing.
    None,
    /// The path `git`, which starting a process looks up on `PATH`.
    CommandName,
    /// On Windows, the first `git.exe` on `PATH`, as `PATH` gives it.
    /// Nothing on other systems.
    WindowsPath,
    /// On Windows, the first `git.exe` on `PATH`, canonicalized. Nothing on
    /// other systems.
    WindowsCanonicalPath,
}

/// The file for the runfile path `runfile`, as `$(rlocationpath ...)` gives
/// it. An absolute path is returned as it is. Otherwise the file is looked
/// up under `RUNFILES_DIR`, `TEST_SRCDIR` and the `.runfiles` folder beside
/// the running executable, as `runfile` and as `_main/runfile`, and then in
/// `RUNFILES_MANIFEST_FILE` and the `.runfiles_manifest` beside the
/// executable, under `runfile`, `_main/runfile`, and without the `../` of an
/// external repository path. `git` returns what `git` says when nothing
/// matches.
pub fn resolve_runfile(runfile: &Path, git: GitFallback) -> Result<PathBuf, String> {
    if runfile.is_absolute() {
        return Ok(runfile.to_path_buf());
    }
    let executable = std::env::current_exe().ok();
    let beside = |suffix: &str| {
        executable.as_ref().map(|executable| {
            let mut path = executable.clone().into_os_string();
            path.push(suffix);
            PathBuf::from(path)
        })
    };
    let roots = ["RUNFILES_DIR", "TEST_SRCDIR"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .chain(beside(".runfiles"));
    for root in roots {
        for candidate in [root.join(runfile), root.join("_main").join(runfile)] {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    let key = runfile.to_string_lossy();
    let workspace_key = format!("_main/{key}");
    let external_key = key.strip_prefix("../");
    let manifests = std::env::var_os("RUNFILES_MANIFEST_FILE")
        .map(PathBuf::from)
        .into_iter()
        .chain(beside(".runfiles_manifest"))
        .filter(|manifest| manifest.is_file());
    for manifest in manifests {
        let contents = fs::read_to_string(&manifest).map_err(|error| {
            format!(
                "cannot read runfiles manifest {}: {error}",
                manifest.display()
            )
        })?;
        if let Some(resolved) = contents.lines().find_map(|line| {
            let (entry, resolved) = line.split_once(' ')?;
            (entry == key || entry == workspace_key || external_key == Some(entry))
                .then_some(resolved)
        }) {
            return Ok(PathBuf::from(resolved));
        }
    }
    if runfile == Path::new("git") {
        match git {
            GitFallback::CommandName => return Ok(runfile.to_path_buf()),
            GitFallback::WindowsPath | GitFallback::WindowsCanonicalPath if cfg!(windows) => {
                let path = std::env::var_os("PATH").unwrap_or_default();
                for parent in std::env::split_paths(&path) {
                    let candidate = parent.join("git.exe");
                    if !candidate.is_file() {
                        continue;
                    }
                    if git == GitFallback::WindowsPath {
                        return Ok(candidate);
                    }
                    return fs::canonicalize(&candidate).map_err(|error| {
                        format!("cannot resolve {}: {error}", candidate.display())
                    });
                }
            }
            GitFallback::WindowsPath | GitFallback::WindowsCanonicalPath | GitFallback::None => {}
        }
    }
    Err(format!("cannot resolve runfile {}", runfile.display()))
}
