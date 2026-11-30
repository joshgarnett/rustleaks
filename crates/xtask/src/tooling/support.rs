//! File, hash and child process helpers that several commands share.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Component, Path, PathBuf};
#[cfg(windows)]
use std::process::Stdio;
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};

/// Encodes bytes as lowercase hexadecimal.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

pub(crate) fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path)
        .map_err(|error| format!("cannot read {} for SHA-256: {error}", path.display()))?;
    Ok(sha256_bytes(&bytes))
}

pub(crate) fn command_output(command: &mut Command) -> Result<String, String> {
    const DIAGNOSTIC_LIMIT: usize = 16 * 1024;

    let display = format!("{command:?}");
    let output = command
        .output()
        .map_err(|error| format!("failed to run {display}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{display} exited {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            diagnostic_tail(&output.stdout, DIAGNOSTIC_LIMIT),
            diagnostic_tail(&output.stderr, DIAGNOSTIC_LIMIT),
        ));
    }
    String::from_utf8(output.stdout)
        .map(|value| value.trim().to_owned())
        .map_err(|error| format!("{display} returned non-UTF-8 output: {error}"))
}

pub(crate) fn diagnostic_tail(output: &[u8], limit: usize) -> String {
    if output.is_empty() {
        return "<empty>".into();
    }
    if output.len() <= limit {
        return String::from_utf8_lossy(output).trim().to_owned();
    }

    let omitted = output.len() - limit;
    format!(
        "... {omitted} bytes omitted ...\n{}",
        String::from_utf8_lossy(&output[omitted..]).trim()
    )
}

pub(crate) fn command_status_with_timeout(
    command: &mut Command,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    let display = format!("{command:?}");
    let mut child = command
        .spawn()
        .map_err(|error| format!("failed to run {label} ({display}): {error}"))?;
    wait_for_child_with_timeout(&mut child, timeout, label, &display)
}

#[cfg(unix)]
mod process_cleanup;

pub(crate) fn terminate_process_tree(
    child: &mut Child,
    label: &str,
    deadline: Instant,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        let group = format!("-{}", child.id());
        let mut command = Command::new("/bin/kill");
        command.args(["-KILL", "--", &group]);
        // The private runner owns this process group. Signal it only once:
        // retrying a numeric group after its members exit risks PID reuse.
        let _ = process_cleanup::bounded_output(&mut command, deadline);
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let mut observation_error: Option<String> = None;
    wait_for_cleanup(deadline, label, || {
        let reaped = child
            .try_wait()
            .map_err(|error| format!("failed to reap {label}: {error}"))?
            .is_some();
        #[cfg(unix)]
        let quiescent = if observation_error.is_none() {
            match process_cleanup::group_quiescent(child.id(), deadline) {
                Ok(quiescent) => quiescent,
                Err(error) => {
                    observation_error = Some(error);
                    false
                }
            }
        } else {
            false
        };
        #[cfg(not(unix))]
        let quiescent = true;
        if reaped && let Some(error) = observation_error.take() {
            return Err(format!(
                "cannot verify {label} process-group cleanup: {error}"
            ));
        }
        Ok(reaped && quiescent)
    })
}

fn wait_for_cleanup(
    deadline: Instant,
    label: &str,
    mut poll: impl FnMut() -> Result<bool, String>,
) -> Result<(), String> {
    loop {
        // Poll once even at expiry so the direct child can still be reaped.
        let complete = poll()?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "{label} did not finish bounded process-group cleanup"
            ));
        }
        if complete {
            return Ok(());
        }
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

pub(crate) trait TimeoutChild {
    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>>;
    fn kill(&mut self) -> std::io::Result<()>;
    fn reap(&mut self) -> std::io::Result<()>;
}

impl TimeoutChild for Child {
    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        Child::try_wait(self)
    }

    fn kill(&mut self) -> std::io::Result<()> {
        Child::kill(self)
    }

    fn reap(&mut self) -> std::io::Result<()> {
        Child::wait(self).map(|_| ())
    }
}

/// Waits for `child` to exit and fails unless it exits successfully within
/// `timeout`.
pub(crate) fn wait_for_child_with_timeout(
    child: &mut impl TimeoutChild,
    timeout: Duration,
    label: &str,
    display: &str,
) -> Result<(), String> {
    match wait_with_deadline(child, timeout, label, display)? {
        Some(status) if status.success() => Ok(()),
        Some(status) => Err(format!("{label} ({display}) exited {status}")),
        None => Err(format!(
            "{label} exceeded its external {} second deadline",
            timeout.as_secs()
        )),
    }
}

/// Waits for `child` to exit. After `timeout`, kills and reaps the child and
/// returns `Ok(None)`.
fn wait_with_deadline(
    child: &mut impl TimeoutChild,
    timeout: Duration,
    label: &str,
    display: &str,
) -> Result<Option<ExitStatus>, String> {
    let started = Instant::now();
    loop {
        match child
            .try_wait()
            .map_err(|error| format!("failed to poll {label} ({display}): {error}"))?
        {
            Some(status) => return Ok(Some(status)),
            None if started.elapsed() >= timeout => {
                child
                    .kill()
                    .map_err(|error| format!("failed to terminate timed-out {label}: {error}"))?;
                child
                    .reap()
                    .map_err(|error| format!("failed to reap timed-out {label}: {error}"))?;
                return Ok(None);
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// A uniquely named directory under the system temporary directory that is
/// removed on drop. Removal only applies to paths named `rustleaks-*` directly
/// under the temporary directory.
pub(crate) struct ScopedTempDir {
    pub(crate) path: PathBuf,
}

impl ScopedTempDir {
    pub(crate) fn new(label: &str) -> Result<Self, String> {
        static NEXT_TEMP_DIR: AtomicU64 = AtomicU64::new(0);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| format!("system clock is before the Unix epoch: {error}"))?
            .as_nanos();
        let sequence = NEXT_TEMP_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustleaks-{label}-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).map_err(|error| {
            format!(
                "cannot create temporary directory {}: {error}",
                path.display()
            )
        })?;
        Ok(Self { path })
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let is_scoped = self.path.parent() == Some(std::env::temp_dir().as_path())
            && self
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("rustleaks-"));
        if is_scoped {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

pub(crate) fn read_toml(path: &Path) -> Result<toml::Value, String> {
    let source = fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    toml::from_str(&source).map_err(|error| format!("cannot parse {}: {error}", path.display()))
}

/// Returns the offset of the first byte where `expected` and `actual` differ,
/// or the length of the shorter one when it is a prefix of the other.
pub(crate) fn first_difference(expected: &[u8], actual: &[u8]) -> usize {
    expected
        .iter()
        .zip(actual)
        .position(|(left, right)| left != right)
        .unwrap_or(expected.len().min(actual.len()))
}

/// Reports whether `path` is `root` or a place below it. `path` need not
/// exist. Its nearest existing ancestor is resolved with
/// [`fs::canonicalize`] and compared with the resolved `root`, so a symbolic
/// link into `root`, or a differently cased spelling on a case-insensitive
/// file system, counts as inside.
///
/// # Errors
///
/// Fails when `path` has a `..` component, or when `root` or an existing
/// ancestor of `path` cannot be resolved, for example a dangling symbolic
/// link.
pub(crate) fn is_inside(path: &Path, root: &Path) -> Result<bool, String> {
    // Check the path as given: on Windows, `absolute` removes `..` parts.
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(format!("{} must not contain `..`", path.display()));
    }
    let root = fs::canonicalize(root)
        .map_err(|error| format!("cannot resolve {}: {error}", root.display()))?;
    let path = std::path::absolute(path)
        .map_err(|error| format!("cannot resolve {}: {error}", path.display()))?;
    let mut existing = path.as_path();
    let mut missing = Vec::new();
    while let Err(error) = fs::symlink_metadata(existing) {
        if error.kind() != io::ErrorKind::NotFound {
            return Err(format!("cannot inspect {}: {error}", existing.display()));
        }
        let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
            return Err(format!("{} has no existing ancestor", path.display()));
        };
        missing.push(name);
        existing = parent;
    }
    let mut resolved = fs::canonicalize(existing)
        .map_err(|error| format!("cannot resolve {}: {error}", existing.display()))?;
    resolved.extend(missing.iter().rev());
    Ok(resolved.starts_with(root))
}

/// Reads the regular file at `path`, which must not be a symlink and must
/// hold at most `limit` bytes. The read stops after `limit + 1` bytes, so a
/// file that grows while it is read is rejected too.
pub(crate) fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if metadata.len() > limit {
        return Err(format!(
            "{} has {} bytes, more than its limit of {limit}",
            path.display(),
            metadata.len()
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!(
            "{} grew beyond its limit of {limit} bytes while it was read",
            path.display()
        ));
    }
    Ok(bytes)
}

/// The folder that holds the GitHub workflows.
pub(crate) const WORKFLOWS: &str = ".github/workflows";

/// Lists the workflow files under `root`, sorted: the `.yml` and `.yaml`
/// files of [`WORKFLOWS`], which are the extensions GitHub reads.
pub(crate) fn workflow_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let directory = root.join(WORKFLOWS);
    let mut files = fs::read_dir(&directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("cannot inspect {}: {error}", directory.display()))?;
    files.retain(|path| {
        path.extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| matches!(extension, "yml" | "yaml"))
    });
    files.sort();
    Ok(files)
}

/// Formats a relative path with `/` between its parts on every system.
pub(crate) fn slash_path(relative: &Path) -> String {
    relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Resolves a path to an absolute one. On Windows it drops the `\\?\`
/// prefix that `canonicalize` adds before a drive letter, because Go does
/// not match `go:embed` patterns under such a path.
pub(crate) fn absolute_path(path: &Path) -> Result<PathBuf, String> {
    let absolute = fs::canonicalize(path)
        .map_err(|error| format!("cannot resolve {}: {error}", path.display()))?;
    let text = absolute.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => Ok(PathBuf::from(rest)),
        _ => Ok(absolute),
    }
}

/// Turns a local path into a `file://` URL that Go and Cargo accept on
/// every system. Bytes other than letters, digits and `/:-._~` are
/// percent-encoded.
pub(crate) fn file_url(path: &Path) -> Result<String, String> {
    let absolute = absolute_path(path)?;
    let text = absolute.to_string_lossy().replace('\\', "/");
    let text = text.strip_prefix("//?/").unwrap_or(&text);
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            write!(encoded, "%{byte:02x}").expect("writing to a String cannot fail");
        }
    }
    if encoded.starts_with('/') {
        Ok(format!("file://{encoded}"))
    } else {
        Ok(format!("file:///{encoded}"))
    }
}

/// Returns a gzip writer with a fixed header: no file name, modification
/// time 0 and operating system 255 (unknown). The output then depends only
/// on the input.
pub(crate) fn deterministic_gzip<W: io::Write>(writer: W) -> GzEncoder<W> {
    flate2::GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(writer, Compression::best())
}

/// Returns the `N` bytes at `offset`, or `None` when `bytes` is too short.
fn field<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    bytes.get(offset..end)?.try_into().ok()
}

/// Returns the little-endian `u16` at `offset`.
pub(crate) fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    field(bytes, offset).map(u16::from_le_bytes)
}

/// Returns the little-endian `u32` at `offset`.
pub(crate) fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    field(bytes, offset).map(u32::from_le_bytes)
}

/// Returns the little-endian `u64` at `offset`.
pub(crate) fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    field(bytes, offset).map(u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::*;

    #[test]
    fn bounded_reads_reject_large_files_and_links() {
        let directory = ScopedTempDir::new("files-bounded").unwrap();
        let path = directory.path.join("data.bin");
        fs::write(&path, b"12345").unwrap();
        assert_eq!(read_bounded(&path, 5).unwrap(), b"12345");
        assert!(read_bounded(&path, 4).unwrap_err().contains("limit of 4"));
        assert!(
            read_bounded(&directory.path, 5)
                .unwrap_err()
                .contains("not a regular file")
        );
        #[cfg(unix)]
        {
            let link = directory.path.join("link.bin");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(
                read_bounded(&link, 5)
                    .unwrap_err()
                    .contains("not a regular file")
            );
        }
    }

    #[test]
    fn workflow_files_are_the_sorted_yaml_files() {
        let directory = ScopedTempDir::new("files-workflows").unwrap();
        let workflows = directory.path.join(WORKFLOWS);
        fs::create_dir_all(&workflows).unwrap();
        for name in ["b.yaml", "a.yml", "notes.md", "c.json"] {
            fs::write(workflows.join(name), "").unwrap();
        }
        let names = workflow_files(&directory.path)
            .unwrap()
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(names, ["a.yml", "b.yaml"]);
    }

    #[test]
    fn slash_paths_and_file_urls() {
        assert_eq!(slash_path(Path::new("a").join("b").as_path()), "a/b");
        let directory = ScopedTempDir::new("files url").unwrap();
        let url = file_url(&directory.path).unwrap();
        assert!(url.starts_with("file:///"), "{url}");
        assert!(url.contains("files%20url"), "{url}");
        assert!(!url.contains(' '), "{url}");
    }

    #[test]
    fn deterministic_gzip_depends_only_on_the_input() {
        let compress = || {
            let mut encoder = deterministic_gzip(Vec::new());
            encoder.write_all(b"same input").unwrap();
            encoder.finish().unwrap()
        };
        let first = compress();
        assert_eq!(first, compress());
        // The header has modification time 0 and operating system 255.
        assert_eq!(&first[4..8], &[0, 0, 0, 0]);
        assert_eq!(first[9], 255);
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(first.as_slice())
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, b"same input");
    }

    #[test]
    fn little_endian_fields_check_their_bounds() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(le_u16(&bytes, 0), Some(0x0201));
        assert_eq!(le_u32(&bytes, 4), Some(0x0807_0605));
        assert_eq!(le_u64(&bytes, 0), Some(0x0807_0605_0403_0201));
        assert_eq!(le_u16(&bytes, 7), None);
        assert_eq!(le_u32(&bytes, usize::MAX), None);
    }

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
        fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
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
    fn inside_check_resolves_the_nearest_existing_ancestor() {
        let scratch = ScopedTempDir::new("inside-check").unwrap();
        let root = scratch.path.join("checkout");
        fs::create_dir_all(root.join("existing")).unwrap();
        fs::create_dir(scratch.path.join("outside")).unwrap();
        assert!(is_inside(&root, &root).unwrap());
        assert!(is_inside(&root.join("existing"), &root).unwrap());
        assert!(is_inside(&root.join("new/deeper"), &root).unwrap());
        assert!(!is_inside(&scratch.path.join("outside/new"), &root).unwrap());
        assert!(!is_inside(&scratch.path.join("checkout-sibling"), &root).unwrap());
        assert!(is_inside(&root.join("existing/../new"), &root).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn inside_check_follows_symbolic_links_into_the_root() {
        let scratch = ScopedTempDir::new("inside-check-link").unwrap();
        let root = scratch.path.join("checkout");
        fs::create_dir(&root).unwrap();
        let link = scratch.path.join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        assert!(is_inside(&link, &root).unwrap());
        assert!(is_inside(&link.join("new"), &root).unwrap());
        let dangling = scratch.path.join("dangling");
        std::os::unix::fs::symlink(root.join("missing"), &dangling).unwrap();
        assert!(is_inside(&dangling, &root).is_err());
    }

    #[test]
    fn inside_check_matches_a_differently_cased_root() {
        let scratch = ScopedTempDir::new("inside-check-case").unwrap();
        let root = scratch.path.join("Checkout");
        fs::create_dir(&root).unwrap();
        let swapped = scratch.path.join("cHECKOUT");
        if fs::symlink_metadata(&swapped).is_err() {
            // A case-sensitive file system: the swapped name is another path.
            assert!(!is_inside(&swapped.join("new"), &root).unwrap());
            return;
        }
        assert!(is_inside(&swapped, &root).unwrap());
        assert!(is_inside(&swapped.join("new"), &root).unwrap());
    }
}
