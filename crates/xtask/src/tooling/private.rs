//! Owner-only local output: folders with mode 0700, files with mode 0600,
//! and bounded child processes that write into them. Local tools use it for
//! evidence that can hold local paths or planted values. It needs Linux or
//! macOS, and has no Windows access-control fallback.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

mod process;

pub(crate) use process::{Outcome, run_with_files};

pub(crate) fn supported() -> Result<(), String> {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        Ok(())
    } else {
        Err("private output is unsupported on this host; Linux/macOS permission and process-group support is required".into())
    }
}

pub(crate) fn directory(path: &Path) -> Result<(), String> {
    supported()?;
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    builder
        .create(path)
        .map_err(|error| format!("cannot create private directory: {error}"))
}

pub(crate) fn file(path: &Path) -> Result<File, String> {
    supported()?;
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|error| format!("cannot create private file: {error}"))
}

pub(crate) fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    file(path)?
        .write_all(bytes)
        .map_err(|error| format!("cannot write private file: {error}"))
}

pub(crate) fn json(path: &Path, value: &Value) -> Result<(), String> {
    // The destination directory is private and owned by this process. A new
    // file and atomic rename preserve the previous complete record on errors.
    let temporary = path.with_extension(format!("{}.tmp", nonce()?));
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| format!("cannot encode private JSON: {error}"))?;
    write(&temporary, &bytes)?;
    fs::rename(temporary, path).map_err(|error| format!("cannot replace private file: {error}"))
}

/// Reads a JSON file of at most 16 MiB. A parse error gives the file name,
/// line and column, but not the parser's message, which can quote private
/// content.
pub(crate) fn read_json(path: &Path) -> Result<Value, String> {
    regular_file(path, 16 * 1024 * 1024)?;
    let bytes = fs::read(path).map_err(|error| format!("cannot read private file: {error}"))?;
    serde_json::from_slice(&bytes).map_err(|error| {
        format!(
            "invalid private JSON in {} at line {} column {}",
            path.file_name().unwrap_or_default().to_string_lossy(),
            error.line(),
            error.column()
        )
    })
}

/// Reject traversal and symlinks in every user-supplied path component.
/// Callers on macOS should use /private/tmp instead of its /tmp symlink.
pub(crate) fn checked_path(path: &Path) -> Result<PathBuf, String> {
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("cannot resolve the current folder: {error}"))?
            .join(path)
    };
    let mut inspected = PathBuf::new();
    for component in path.components() {
        if matches!(component, Component::ParentDir | Component::CurDir) {
            return Err("path traversal is forbidden".into());
        }
        inspected.push(component);
        let metadata = fs::symlink_metadata(&inspected)
            .map_err(|error| format!("cannot inspect private path: {error}"))?;
        if metadata.file_type().is_symlink() {
            return Err("symlinks are forbidden in private paths".into());
        }
    }
    Ok(path)
}

pub(crate) fn regular_file(path: &Path, maximum: u64) -> Result<(), String> {
    checked_path(path)?;
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect private file: {error}"))?;
    if !metadata.is_file() || metadata.len() > maximum {
        return Err("private input is not a bounded regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.nlink() != 1 {
            return Err("hard-linked private inputs are forbidden".into());
        }
    }
    Ok(())
}

fn nonce() -> Result<String, String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock is before the Unix epoch: {error}"))?
        .as_nanos();
    Ok(format!(
        "{}-{time}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// A new private folder that is kept when its work fails. Without an
/// explicit output path it is `rustleaks-private-<id>` in the system
/// temporary folder, and it is removed after success unless
/// [`Bundle::retaining_success`] keeps it.
pub(crate) struct Bundle {
    pub(crate) path: PathBuf,
    pub(crate) id: String,
    keep_success: bool,
}

impl Bundle {
    pub(crate) fn new(output: Option<&Path>) -> Result<Self, String> {
        supported()?;
        let id = nonce()?;
        let path = if let Some(output) = output {
            let parent = output
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent = fs::canonicalize(parent)
                .map_err(|error| format!("cannot resolve the output parent: {error}"))?;
            checked_path(&parent)?;
            parent.join(output.file_name().ok_or("output has no file name")?)
        } else {
            fs::canonicalize(std::env::temp_dir())
                .map_err(|error| format!("cannot resolve the temporary folder: {error}"))?
                .join(format!("rustleaks-private-{id}"))
        };
        directory(&path)?;
        Ok(Self {
            path,
            id,
            keep_success: output.is_some(),
        })
    }

    /// Keeps the folder after success, also when it is in the temporary
    /// folder.
    pub(crate) fn retaining_success(mut self) -> Self {
        self.keep_success = true;
        self
    }

    // No Drop cleanup: unexpected returns and unwinding must retain evidence.
    pub(crate) fn finish_named(
        self,
        result: Result<(), String>,
        label: &str,
    ) -> Result<(), String> {
        match result {
            Ok(()) => {
                if self.keep_success {
                    println!("{label}: success; private bundle {} retained", self.id);
                } else {
                    fs::remove_dir_all(&self.path).map_err(|error| {
                        format!(
                            "{label}: cleanup-failure ({}); private bundle {} retained",
                            error.kind(),
                            self.id
                        )
                    })?;
                    println!("{label}: success; private scratch bundle cleaned");
                }
                Ok(())
            }
            Err(error) => {
                let _ = write(&self.path.join("failure.txt"), error.as_bytes());
                let mut manifest = read_json(&self.path.join("bundle.json"))
                    .unwrap_or_else(|_| serde_json::json!({"schema_version": 1, "id": self.id}));
                manifest["state"] = serde_json::json!("failure");
                let _ = json(&self.path.join("bundle.json"), &manifest);
                Err(format!(
                    "{label}: failure; private bundle {} retained; inspect its manifest locally",
                    self.id
                ))
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::process::Command;
    use std::time::Duration;

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn bundle_folders_and_files_are_owner_only() {
        let bundle = Bundle::new(None).unwrap();
        let name = bundle.path.file_name().unwrap().to_str().unwrap();
        assert_eq!(name, format!("rustleaks-private-{}", bundle.id));
        directory(&bundle.path.join("nested")).unwrap();
        write(&bundle.path.join("raw"), b"synthetic").unwrap();
        json(
            &bundle.path.join("record.json"),
            &serde_json::json!({"a": 1}),
        )
        .unwrap();
        assert_eq!(mode(&bundle.path), 0o700);
        assert_eq!(mode(&bundle.path.join("nested")), 0o700);
        assert_eq!(mode(&bundle.path.join("raw")), 0o600);
        assert_eq!(mode(&bundle.path.join("record.json")), 0o600);
        assert_eq!(read_json(&bundle.path.join("record.json")).unwrap()["a"], 1);
        assert!(write(&bundle.path.join("raw"), b"again").is_err());
        let path = bundle.path.clone();
        bundle.finish_named(Ok(()), "unit").unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn failed_bundles_keep_their_evidence() {
        let bundle = Bundle::new(None).unwrap();
        let path = bundle.path.clone();
        let error = bundle
            .finish_named(Err("synthetic detail".into()), "unit")
            .unwrap_err();
        assert!(!error.contains("synthetic detail"));
        assert!(error.contains("retained"), "{error}");
        assert_eq!(
            fs::read_to_string(path.join("failure.txt")).unwrap(),
            "synthetic detail"
        );
        assert_eq!(
            read_json(&path.join("bundle.json")).unwrap()["state"],
            "failure"
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn success_keeps_only_an_explicit_or_retained_folder() {
        let parent = Bundle::new(None).unwrap();
        let explicit = Bundle::new(Some(&parent.path.join("explicit"))).unwrap();
        let path = explicit.path.clone();
        explicit.finish_named(Ok(()), "unit").unwrap();
        assert!(path.is_dir());
        let retained = Bundle::new(None).unwrap().retaining_success();
        let path = retained.path.clone();
        retained.finish_named(Ok(()), "unit").unwrap();
        assert!(path.is_dir());
        fs::remove_dir_all(path).unwrap();
        fs::remove_dir_all(&parent.path).unwrap();
    }

    #[test]
    fn invalid_json_errors_give_the_position_but_no_content() {
        const SENTINEL: &str = "SYNTHETIC_PRIVATE_JSON_SENTINEL";
        let bundle = Bundle::new(None).unwrap();
        let path = bundle.path.join("record.json");
        write(
            &path,
            format!("{{\"{SENTINEL}\": \"{SENTINEL}\"\n\"{SENTINEL}\"}}").as_bytes(),
        )
        .unwrap();
        let error = read_json(&path).unwrap_err();
        assert!(!error.contains(SENTINEL), "{error}");
        assert_eq!(
            error,
            "invalid private JSON in record.json at line 2 column 1"
        );
        fs::remove_dir_all(&bundle.path).unwrap();
    }

    #[test]
    fn checked_inputs_reject_traversal_links_and_unbounded_files() {
        let bundle = Bundle::new(None).unwrap();
        let input = bundle.path.join("input");
        write(&input, &[0; 16]).unwrap();
        regular_file(&input, 16).unwrap();
        assert!(regular_file(&input, 15).is_err());
        assert!(regular_file(&bundle.path, 16).is_err());
        assert!(checked_path(&bundle.path.join("../input")).is_err());
        symlink(&bundle.path, bundle.path.join("alias")).unwrap();
        assert!(checked_path(&bundle.path.join("alias/input")).is_err());
        fs::hard_link(&input, bundle.path.join("hard-link")).unwrap();
        assert!(regular_file(&input, 16).is_err());
        let path = bundle.path.clone();
        bundle.finish_named(Ok(()), "unit").unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn child_output_is_bounded_and_the_outcome_is_named() {
        let bundle = Bundle::new(None).unwrap();
        let run = |script: &str, name: &str, limit: u64| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            run_with_files(
                &mut command,
                file(&bundle.path.join(format!("{name}-stdout"))).unwrap(),
                file(&bundle.path.join(format!("{name}-stderr"))).unwrap(),
                Duration::from_secs(5),
                limit,
                || Ok(()),
            )
            .unwrap()
        };
        assert_eq!(run("printf synthetic", "ok", 64), Outcome::Success);
        assert_eq!(
            fs::read(bundle.path.join("ok-stdout")).unwrap(),
            b"synthetic"
        );
        assert_eq!(run("exit 3", "exit", 64), Outcome::ExitFailure);
        let outcome = run("while :; do printf x; done", "limit", 8);
        assert_eq!(outcome, Outcome::OutputLimit);
        assert_eq!(outcome.name(), "output-limit");
        assert_eq!(fs::read(bundle.path.join("limit-stdout")).unwrap().len(), 8);
        // One budget covers both streams, also when the child exits at once.
        let outcome = run("printf '%01024d' 0; printf '%01024d' 0 >&2", "both", 128);
        assert_eq!(outcome, Outcome::OutputLimit);
        let length = fs::metadata(bundle.path.join("both-stdout")).unwrap().len()
            + fs::metadata(bundle.path.join("both-stderr")).unwrap().len();
        assert_eq!(length, 128);
        let path = bundle.path.clone();
        bundle.finish_named(Ok(()), "unit").unwrap();
        assert!(!path.exists());
    }
}
