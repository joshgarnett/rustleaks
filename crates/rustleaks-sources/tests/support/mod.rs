//! Helpers shared by the integration tests: temporary trees, fixture paths,
//! the Git runfile and event collection.
#![allow(
    dead_code,
    reason = "each integration binary uses a different subset of these helpers"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustleaks_core::model::Fragment;
use rustleaks_sources::{
    Cancellation, CancellationToken, GitSource, RemoteMetadata, ScmError, ScmPlatform, Source,
    SourceControl, SourceEvent, SourceIssueKind,
};

#[path = "../../../../bazel/runfiles.rs"]
mod runfiles;

use runfiles::GitFallback;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// A new folder in the system temporary folder, removed with its contents
/// when dropped.
pub struct TempTree(PathBuf);

impl TempTree {
    /// Creates a folder whose name holds `label`, the process and a counter.
    pub fn new(label: &str) -> Self {
        let unique = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustleaks-sources-{label}-{}-{unique}",
            std::process::id()
        ));
        // A run that ended early can leave a folder with the same name.
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temporary tree");
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Writes `bytes` to the file at `relative`, with its parent folders.
    pub fn write(&self, relative: &str, bytes: impl AsRef<[u8]>) {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().expect("file parent")).expect("create parent folders");
        fs::write(path, bytes).expect("write temporary file");
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        // Tests can leave entries unreadable; restore access to remove them.
        #[cfg(unix)]
        restore_permissions(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn restore_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    let mode = if metadata.is_dir() { 0o700 } else { 0o600 };
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    if metadata.is_dir()
        && let Ok(entries) = fs::read_dir(path)
    {
        for entry in entries.flatten() {
            restore_permissions(&entry.path());
        }
    }
}

/// The repository root.
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The files copied from Gitleaks.
pub fn fixture_root() -> PathBuf {
    workspace_root().join("testdata/fixtures/upstream")
}

/// The configuration that a corpus case names in `config_fixture`.
///
/// The copied `simple.toml` has two `google` rules, so it fails to load.
/// Cases that name it use the Rustleaks copy in `testdata/configs/`, which
/// leaves out the first one, as Gitleaks did when it loaded the file.
pub fn config_fixture(name: &str) -> PathBuf {
    if name == "simple.toml" {
        workspace_root().join("testdata/configs/simple.toml")
    } else {
        fixture_root().join("testdata/config").join(name)
    }
}

/// Copies the folder `source` and its files to `destination`.
pub fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).expect("create copied folder");
    for entry in fs::read_dir(source).expect("read fixture folder") {
        let entry = entry.expect("fixture entry");
        let target = destination.join(entry.file_name());
        if entry.file_type().expect("fixture entry type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy fixture file");
        }
    }
}

/// Writes `contents` to `path` as an executable script, and returns `path`
/// once the script can start.
///
/// On Linux, starting a file fails with "Text file busy" (`ETXTBSY`) while
/// any process holds it open for writing. When another test thread forks
/// while this file is open for writing, the child holds that descriptor
/// until it starts its own program. So the script is started once here,
/// with no arguments, no input and its output discarded, and only that
/// failure is retried, at most 100 times, 10 ms apart. Once the script has
/// started, no process can hold the descriptor, so the test's own start
/// cannot fail this way.
#[cfg(unix)]
pub fn write_script(path: &Path, contents: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Command, Stdio};

    fs::write(path, contents).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("make script executable");
    for attempt in 1..=100 {
        let started = Command::new(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match started {
            Ok(_) => return path.to_path_buf(),
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 100 =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => panic!("cannot start the script {}: {error}", path.display()),
        }
    }
    unreachable!("the last attempt returns or panics")
}

/// Visits `source` and returns its fragments and the kinds of its issues.
pub fn collect(source: &mut dyn Source) -> (Vec<Fragment>, Vec<SourceIssueKind>) {
    let mut fragments = Vec::new();
    let mut issues = Vec::new();
    source
        .visit(&CancellationToken::new(), &mut |event| {
            match event {
                SourceEvent::Fragment { fragment, issue } => {
                    fragments.push(*fragment);
                    issues.extend(issue.map(|issue| issue.kind()));
                }
                SourceEvent::Issue(issue) => issues.push(issue.kind()),
                _ => panic!("unexpected source event"),
            }
            Ok(SourceControl::Continue)
        })
        .expect("source visit succeeds");
    (fragments, issues)
}

pub fn git_executable() -> PathBuf {
    let runfile = PathBuf::from(
        std::env::var_os("RUSTLEAKS_TEST_GIT_RUNFILE").unwrap_or_else(|| "git".into()),
    );
    runfiles::resolve_runfile(&runfile, GitFallback::CommandName)
        .unwrap_or_else(|error| panic!("cannot resolve the declared Git runfile: {error}"))
}

pub fn git_source(repository: impl Into<PathBuf>) -> GitSource {
    GitSource::new(repository).executable(git_executable())
}

pub fn discover_remote(
    platform: ScmPlatform,
    repository: impl AsRef<Path>,
    cancellation: &dyn Cancellation,
) -> Result<RemoteMetadata, ScmError> {
    RemoteMetadata::discover_with_executable(
        platform,
        repository,
        git_executable().as_os_str(),
        cancellation,
    )
}

pub fn command() -> std::process::Command {
    std::process::Command::new(git_executable())
}
