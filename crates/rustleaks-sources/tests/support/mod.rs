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
    if runfile.is_absolute() {
        return runfile;
    }
    for root in ["RUNFILES_DIR", "TEST_SRCDIR"] {
        if let Some(root) = std::env::var_os(root) {
            let root = PathBuf::from(root);
            for candidate in [root.join(&runfile), root.join("_main").join(&runfile)] {
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    if let Some(manifest) = std::env::var_os("RUNFILES_MANIFEST_FILE") {
        let key = runfile.to_string_lossy();
        let contents = std::fs::read_to_string(manifest).expect("read Bazel runfiles manifest");
        let external_key = key.strip_prefix("../");
        if let Some(resolved) = contents.lines().find_map(|line| {
            let (entry, resolved) = line.split_once(' ')?;
            (entry == key || external_key == Some(entry)).then_some(resolved)
        }) {
            return PathBuf::from(resolved);
        }
    }
    if runfile == Path::new("git") {
        return runfile;
    }
    panic!("cannot resolve declared Git runfile {}", runfile.display());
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
