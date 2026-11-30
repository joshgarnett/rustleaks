//! Source-control remote discovery and platform-specific finding links.

use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::str::FromStr;
use std::thread;

use rustleaks_core::model::{ByteText, Finding};

use crate::{Cancellation, INNER_PATH_SEPARATOR};

const OUTPUT_LIMIT: usize = 1024 * 1024;
const NO_REMOTE_MESSAGE: &[u8] = b"No remote configured";

/// Supported source-control hosting platforms.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum ScmPlatform {
    /// Infer a known platform from the normalized remote hostname.
    #[default]
    Unknown,
    /// Disable source-control discovery and link generation.
    NoPlatform,
    /// GitHub.
    GitHub,
    /// GitLab.
    GitLab,
    /// Azure DevOps.
    AzureDevOps,
    /// Gitea or Forgejo.
    Gitea,
    /// Bitbucket Cloud.
    Bitbucket,
}

impl ScmPlatform {
    /// Returns the name that `--platform` accepts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::NoPlatform => "none",
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::AzureDevOps => "azuredevops",
            Self::Gitea => "gitea",
            Self::Bitbucket => "bitbucket",
        }
    }
}

impl fmt::Display for ScmPlatform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ScmPlatform {
    type Err = ScmError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty() || value.eq_ignore_ascii_case("unknown") {
            Ok(Self::Unknown)
        } else if value.eq_ignore_ascii_case("none") {
            Ok(Self::NoPlatform)
        } else if value.eq_ignore_ascii_case("github") {
            Ok(Self::GitHub)
        } else if value.eq_ignore_ascii_case("gitlab") {
            Ok(Self::GitLab)
        } else if value.eq_ignore_ascii_case("azuredevops") {
            Ok(Self::AzureDevOps)
        } else if value.eq_ignore_ascii_case("gitea") {
            Ok(Self::Gitea)
        } else if value.eq_ignore_ascii_case("bitbucket") {
            Ok(Self::Bitbucket)
        } else {
            Err(ScmError::new(
                ScmErrorKind::InvalidPlatform,
                format!("invalid source-control platform: {value}"),
            ))
        }
    }
}

/// Stable categories for source-control discovery and link errors.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ScmErrorKind {
    /// A platform name was not recognized.
    InvalidPlatform,
    /// The caller cancelled discovery.
    Cancelled,
    /// The Git child could not be started.
    Spawn,
    /// A child output stream could not be read or joined.
    ChildOutput,
    /// The child produced more output than the retained safety limit.
    OutputLimit,
    /// Git exited unsuccessfully for a reason other than an absent remote.
    GitExit,
    /// Git returned a remote that could not be parsed safely.
    InvalidRemote,
    /// The child could not be killed or reaped cleanly.
    Cleanup,
    /// Link allocation exceeded the process resource boundary.
    Allocation,
}

/// A recoverable source-control discovery or link-construction failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScmError {
    kind: ScmErrorKind,
    message: String,
    stderr: ByteText,
}

impl ScmError {
    fn new(kind: ScmErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            stderr: ByteText::default(),
        }
    }

    fn git_exit(status: ExitStatus, stderr: Vec<u8>) -> Self {
        let code = status
            .code()
            .map_or_else(|| "signal".to_owned(), |code| code.to_string());
        Self {
            kind: ScmErrorKind::GitExit,
            message: format!("git remote discovery exited with status {code}"),
            stderr: ByteText::new(stderr),
        }
    }

    /// Returns the stable error category.
    #[must_use]
    pub const fn kind(&self) -> ScmErrorKind {
        self.kind
    }

    /// Returns captured Git standard error, when applicable.
    #[must_use]
    pub const fn stderr(&self) -> &ByteText {
        &self.stderr
    }
}

impl fmt::Display for ScmError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)?;
        if !self.stderr.is_empty() {
            write!(formatter, ": {}", self.stderr.to_string_lossy())?;
        }
        Ok(())
    }
}

impl Error for ScmError {}

/// A normalized repository remote and its resolved hosting platform.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteMetadata {
    platform: ScmPlatform,
    url: ByteText,
}

impl RemoteMetadata {
    /// Creates metadata from an already normalized remote URL.
    #[must_use]
    pub fn new(platform: ScmPlatform, url: impl Into<ByteText>) -> Self {
        Self {
            platform,
            url: url.into(),
        }
    }

    /// Discovers and normalizes the first configured Git remote.
    ///
    /// `NoPlatform` returns immediately without spawning Git. An absent remote
    /// is represented by successful `NoPlatform` metadata; all other failures
    /// are returned explicitly.
    ///
    /// # Errors
    ///
    /// Returns a [`ScmError`] for cancellation, child-process failures,
    /// excessive output, or an invalid remote URL.
    pub fn discover(
        platform: ScmPlatform,
        repository: impl AsRef<Path>,
        cancellation: &dyn Cancellation,
    ) -> Result<Self, ScmError> {
        Self::discover_with_executable(platform, repository, OsStr::new("git"), cancellation)
    }

    /// Discovers a remote using an explicitly selected Git executable.
    ///
    /// This is useful for embedding applications with a configured Git path.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`RemoteMetadata::discover`].
    pub fn discover_with_executable(
        platform: ScmPlatform,
        repository: impl AsRef<Path>,
        executable: impl AsRef<OsStr>,
        cancellation: &dyn Cancellation,
    ) -> Result<Self, ScmError> {
        if platform == ScmPlatform::NoPlatform {
            return Ok(Self::new(ScmPlatform::NoPlatform, ByteText::default()));
        }
        if cancellation.is_cancelled() {
            return Err(ScmError::new(
                ScmErrorKind::Cancelled,
                "git remote discovery cancelled before spawn",
            ));
        }

        let output = run_git_remote(executable.as_ref(), repository.as_ref(), cancellation)?;
        if !output.status.success() {
            if memchr::memmem::find(&output.stderr, NO_REMOTE_MESSAGE).is_some() {
                return Ok(Self::new(ScmPlatform::NoPlatform, ByteText::default()));
            }
            return Err(ScmError::git_exit(output.status, output.stderr));
        }

        let remote = trim_remote_space(&output.stdout);
        let parsed = normalize_remote(remote)?;
        let resolved_platform = if platform == ScmPlatform::Unknown {
            platform_for_host(parsed.hostname.as_deref().unwrap_or_default())
        } else {
            platform
        };
        Ok(Self::new(resolved_platform, parsed.url))
    }

    /// Returns the selected or inferred platform.
    #[must_use]
    pub const fn platform(&self) -> ScmPlatform {
        self.platform
    }

    /// Returns the normalized, credential-free remote URL.
    #[must_use]
    pub const fn url(&self) -> &ByteText {
        &self.url
    }

    /// Returns the host of the remote URL in lowercase, without a user,
    /// port or IPv6 brackets, as discovery reads it to infer the platform.
    /// `None` when the URL has no host, such as a local path, or its host
    /// cannot be read.
    #[must_use]
    pub fn host(&self) -> Option<ByteText> {
        let url = self.url.as_bytes();
        let range = authority_range(url).ok()??;
        authority_host(&url[range]).ok()?.map(ByteText::new)
    }

    /// Computes the exact link byte length without allocating.
    ///
    /// `None` has the same not-applicable meaning as [`Self::link_for`].
    /// A caller can admit per-link and aggregate bytes before construction.
    ///
    /// # Errors
    ///
    /// Returns [`ScmErrorKind::Allocation`] on checked length overflow.
    pub fn link_length(&self, finding: &Finding) -> Result<Option<usize>, ScmError> {
        let mut length = LinkLength(0);
        Ok(self.write_link(finding, &mut length)?.then_some(length.0))
    }

    /// Constructs this platform's source link for a finding.
    ///
    /// No link is returned for an unknown or disabled platform, an empty
    /// commit, or an absent remote URL. Archive member paths use the outer
    /// archive path and intentionally omit all line anchors and display flags.
    ///
    /// # Errors
    ///
    /// Returns [`ScmErrorKind::Allocation`] when link storage cannot be
    /// reserved.
    pub fn link_for(&self, finding: &Finding) -> Result<Option<ByteText>, ScmError> {
        let Some(capacity) = self.link_length(finding)? else {
            return Ok(None);
        };
        let mut link = Vec::new();
        try_reserve(&mut link, capacity, "source-control link")?;
        self.write_link(finding, &mut link)?;
        Ok(Some(ByteText::new(link)))
    }

    /// Writes the link for `finding` to `output`. Returns false, having
    /// written nothing, when no link applies; see [`Self::link_for`].
    fn write_link(&self, finding: &Finding, output: &mut dyn LinkOutput) -> Result<bool, ScmError> {
        if self.url.is_empty() || finding.commit().is_empty() {
            return Ok(false);
        }
        // The path prefix, then the start and end parts of the line range.
        let (prefix, start, end): (&[u8], &[u8], &[u8]) = match self.platform {
            ScmPlatform::GitHub => (b"/blob/", b"#L", b"-L"),
            ScmPlatform::GitLab => (b"/blob/", b"#L", b"-"),
            ScmPlatform::AzureDevOps => (b"/commit/", b"&line=", b"&lineEnd="),
            ScmPlatform::Gitea => (b"/src/commit/", b"#L", b"-L"),
            ScmPlatform::Bitbucket => (b"/src/", b"#lines-", b":"),
            ScmPlatform::Unknown | ScmPlatform::NoPlatform => return Ok(false),
        };
        let file = finding.file().as_bytes();
        let member = memchr::memmem::find(file, INNER_PATH_SEPARATOR.as_bytes());
        let outer_file = member.map_or(file, |index| &file[..index]);
        output.put(self.url.as_bytes())?;
        output.put(prefix)?;
        output.put(finding.commit().as_bytes())?;
        output.put(if self.platform == ScmPlatform::AzureDevOps {
            b"?path=/"
        } else {
            b"/"
        })?;
        put_escaped(output, outer_file)?;
        if member.is_some() {
            return Ok(true);
        }
        if has_markdown_extension(outer_file) {
            match self.platform {
                ScmPlatform::GitHub => output.put(b"?plain=1")?,
                ScmPlatform::Gitea => output.put(b"?display=source")?,
                _ => {}
            }
        }
        let location = finding.location();
        if location.start_line() != 0 {
            output.put(start)?;
            put_number(output, location.start_line())?;
        }
        if location.end_line() != location.start_line() {
            output.put(end)?;
            put_number(output, location.end_line())?;
        }
        if self.platform == ScmPlatform::AzureDevOps {
            output.put(
                b"&lineStartColumn=1&lineEndColumn=10000000&type=2&lineStyle=plain&_a=files",
            )?;
        }
        Ok(true)
    }
}

struct ChildOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[derive(Debug)]
struct RetainedOutput {
    bytes: Vec<u8>,
    exceeded_limit: bool,
    retention_failed: bool,
}

fn run_git_remote(
    executable: &OsStr,
    repository: &Path,
    cancellation: &dyn Cancellation,
) -> Result<ChildOutput, ScmError> {
    let mut command = Command::new(executable);
    crate::process::untranslated_git_messages(&mut command)
        .args(["ls-remote", "--quiet", "--get-url"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if repository != Path::new(".") {
        command.current_dir(repository);
    }

    let mut child = crate::process::spawn(&mut command).map_err(|error| {
        ScmError::new(
            ScmErrorKind::Spawn,
            format!("failed to spawn git remote discovery: {error}"),
        )
    })?;
    let Some(stdout) = child.stdout.take() else {
        return cleanup_after_pipe_failure(child, "stdout pipe was unavailable");
    };
    let Some(stderr) = child.stderr.take() else {
        return cleanup_after_pipe_failure(child, "stderr pipe was unavailable");
    };

    thread::scope(|scope| {
        let stdout_reader = scope.spawn(move || read_remote_output(stdout));
        let stderr_reader = scope.spawn(move || read_remote_output(stderr));

        let status = loop {
            if cancellation.is_cancelled() {
                let kill_error = child.kill().err();
                let wait_result = child.wait();
                let stdout_result = join_reader(stdout_reader, "stdout");
                let stderr_result = join_reader(stderr_reader, "stderr");
                if let Some(error) = kill_error.filter(|error| {
                    !matches!(
                        error.kind(),
                        io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
                    )
                }) {
                    return Err(ScmError::new(
                        ScmErrorKind::Cleanup,
                        format!("failed to kill cancelled git remote discovery: {error}"),
                    ));
                }
                wait_result.map_err(|error| {
                    ScmError::new(
                        ScmErrorKind::Cleanup,
                        format!("failed to reap cancelled git remote discovery: {error}"),
                    )
                })?;
                stdout_result?;
                stderr_result?;
                return Err(ScmError::new(
                    ScmErrorKind::Cancelled,
                    "git remote discovery cancelled",
                ));
            }

            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => thread::sleep(crate::process::CHILD_POLL),
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = join_reader(stdout_reader, "stdout");
                    let _ = join_reader(stderr_reader, "stderr");
                    return Err(ScmError::new(
                        ScmErrorKind::Cleanup,
                        format!("failed while waiting for git remote discovery: {error}"),
                    ));
                }
            }
        };

        let stdout = join_reader(stdout_reader, "stdout")?;
        let stderr = join_reader(stderr_reader, "stderr")?;
        if stdout.retention_failed || stderr.retention_failed {
            return Err(ScmError::new(
                ScmErrorKind::Allocation,
                "failed to retain bounded git remote discovery output",
            ));
        }
        if stdout.exceeded_limit || stderr.exceeded_limit {
            return Err(ScmError::new(
                ScmErrorKind::OutputLimit,
                format!("git remote discovery exceeded the {OUTPUT_LIMIT}-byte output limit"),
            ));
        }
        Ok(ChildOutput {
            status,
            stdout: stdout.bytes,
            stderr: stderr.bytes,
        })
    })
}

fn cleanup_after_pipe_failure(
    mut child: std::process::Child,
    message: &'static str,
) -> Result<ChildOutput, ScmError> {
    let kill_error = child.kill().err();
    let wait_error = child.wait().err();
    let detail = match (kill_error, wait_error) {
        (None, None) => message.to_owned(),
        (kill, wait) => format!("{message}; kill={kill:?}; wait={wait:?}"),
    };
    Err(ScmError::new(ScmErrorKind::Cleanup, detail))
}

fn read_remote_output(mut reader: impl Read) -> io::Result<RetainedOutput> {
    let mut retained = Vec::new();
    let mut exceeded_limit = false;
    let mut retention_failed = false;
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let available = OUTPUT_LIMIT.saturating_sub(retained.len());
        let keep = count.min(available);
        if keep != 0 && !retention_failed {
            if retained.try_reserve(keep).is_err() {
                retention_failed = true;
                continue;
            }
            retained.extend_from_slice(&buffer[..keep]);
        }
        exceeded_limit |= keep != count;
    }
    Ok(RetainedOutput {
        bytes: retained,
        exceeded_limit,
        retention_failed,
    })
}

fn join_reader(
    handle: thread::ScopedJoinHandle<'_, io::Result<RetainedOutput>>,
    stream: &'static str,
) -> Result<RetainedOutput, ScmError> {
    match handle.join() {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(error)) => Err(ScmError::new(
            ScmErrorKind::ChildOutput,
            format!("failed to read git {stream}: {error}"),
        )),
        Err(_) => Err(ScmError::new(
            ScmErrorKind::ChildOutput,
            format!("git {stream} reader panicked"),
        )),
    }
}

struct ParsedRemote {
    url: Vec<u8>,
    hostname: Option<Vec<u8>>,
}

fn normalize_remote(remote: &[u8]) -> Result<ParsedRemote, ScmError> {
    let mut normalized = if let Some(rewritten) = rewrite_scp_remote(remote)? {
        rewritten
    } else {
        let mut copied = Vec::new();
        try_reserve(&mut copied, remote.len(), "normalized remote URL")?;
        copied.extend_from_slice(remote);
        copied
    };
    if normalized.ends_with(b".git") {
        normalized.truncate(normalized.len() - 4);
    }
    validate_remote_bytes(&normalized)?;

    let authority = authority_range(&normalized)?;
    let hostname = authority
        .as_ref()
        .map_or(Ok(None), |range| authority_host(&normalized[range.clone()]))?;

    if let Some(range) = authority
        && let Some(at) = normalized[range.clone()]
            .iter()
            .rposition(|byte| *byte == b'@')
    {
        normalized.drain(range.start..=range.start + at);
    }

    Ok(ParsedRemote {
        url: normalized,
        hostname,
    })
}

fn rewrite_scp_remote(remote: &[u8]) -> Result<Option<Vec<u8>>, ScmError> {
    let Some(remainder) = remote.strip_prefix(b"git@") else {
        return Ok(None);
    };
    let Some(colon) = remainder.iter().position(|byte| *byte == b':') else {
        return Ok(None);
    };
    let host = &remainder[..colon];
    let mut path = &remainder[colon + 1..];
    if host.is_empty()
        || !host
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        || path.is_empty()
        || !path
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'/' | b'.' | b'-'))
    {
        return Ok(None);
    }

    if let Some(slash) = path.iter().position(|byte| *byte == b'/') {
        let possible_port = &path[..slash];
        if (1..=5).contains(&possible_port.len()) && possible_port.iter().all(u8::is_ascii_digit) {
            path = &path[slash + 1..];
        }
    }
    if path.ends_with(b".git") {
        path = &path[..path.len() - 4];
    }
    if path.is_empty() {
        return Ok(None);
    }

    let mut rewritten = Vec::new();
    let capacity = 8_usize
        .checked_add(host.len())
        .and_then(|length| length.checked_add(path.len()))
        .ok_or_else(|| allocation_error("SCP-style remote URL"))?;
    try_reserve(&mut rewritten, capacity, "SCP-style remote URL")?;
    rewritten.extend_from_slice(b"https://");
    rewritten.extend_from_slice(host);
    rewritten.push(b'/');
    rewritten.extend_from_slice(path);
    Ok(Some(rewritten))
}

fn validate_remote_bytes(remote: &[u8]) -> Result<(), ScmError> {
    if remote.is_empty() {
        return Err(ScmError::new(
            ScmErrorKind::InvalidRemote,
            "git returned an empty remote URL",
        ));
    }
    if std::str::from_utf8(remote).is_err() {
        return Err(ScmError::new(
            ScmErrorKind::InvalidRemote,
            "git returned a non-UTF-8 remote URL",
        ));
    }
    for (index, byte) in remote.iter().copied().enumerate() {
        if byte.is_ascii_control() {
            return Err(ScmError::new(
                ScmErrorKind::InvalidRemote,
                "git returned a remote URL containing a control byte",
            ));
        }
        if byte == b'%'
            && (index + 2 >= remote.len()
                || !remote[index + 1].is_ascii_hexdigit()
                || !remote[index + 2].is_ascii_hexdigit())
        {
            return Err(ScmError::new(
                ScmErrorKind::InvalidRemote,
                "git returned a remote URL with an invalid percent escape",
            ));
        }
    }
    Ok(())
}

fn authority_range(remote: &[u8]) -> Result<Option<std::ops::Range<usize>>, ScmError> {
    let Some(scheme_end) = remote.iter().position(|byte| *byte == b':') else {
        return Ok(None);
    };
    if remote[..scheme_end]
        .iter()
        .any(|byte| matches!(byte, b'/' | b'?' | b'#'))
    {
        return Ok(None);
    }
    let scheme = &remote[..scheme_end];
    if scheme.is_empty()
        || !scheme[0].is_ascii_alphabetic()
        || !scheme[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return Err(ScmError::new(
            ScmErrorKind::InvalidRemote,
            "git returned a remote URL with an invalid scheme",
        ));
    }
    if remote.get(scheme_end + 1..scheme_end + 3) != Some(&b"//"[..]) {
        return Ok(None);
    }
    let start = scheme_end + 3;
    let end = remote[start..]
        .iter()
        .position(|byte| matches!(byte, b'/' | b'?' | b'#'))
        .map_or(remote.len(), |offset| start + offset);
    if remote[start..end]
        .iter()
        .any(|byte| matches!(byte, b' ' | b'\\'))
    {
        return Err(ScmError::new(
            ScmErrorKind::InvalidRemote,
            "git returned a remote URL with an invalid host",
        ));
    }
    Ok(Some(start..end))
}

/// The lowercase host of a URL authority, after any user part.
fn authority_host(authority: &[u8]) -> Result<Option<Vec<u8>>, ScmError> {
    let without_user = authority
        .iter()
        .rposition(|byte| *byte == b'@')
        .map_or(authority, |index| &authority[index + 1..]);
    remote_hostname(without_user)
}

fn remote_hostname(authority: &[u8]) -> Result<Option<Vec<u8>>, ScmError> {
    if authority.is_empty() {
        return Ok(None);
    }
    let host = if authority.starts_with(b"[") {
        let Some(end) = authority.iter().position(|byte| *byte == b']') else {
            return Err(ScmError::new(
                ScmErrorKind::InvalidRemote,
                "git returned a remote URL with an unterminated IPv6 host",
            ));
        };
        let suffix = &authority[end + 1..];
        if !suffix.is_empty()
            && (!suffix.starts_with(b":")
                || suffix.len() == 1
                || !suffix[1..].iter().all(u8::is_ascii_digit))
        {
            return Err(ScmError::new(
                ScmErrorKind::InvalidRemote,
                "git returned a remote URL with an invalid port",
            ));
        }
        &authority[1..end]
    } else if let Some(colon) = authority.iter().rposition(|byte| *byte == b':') {
        let port = &authority[colon + 1..];
        if port.is_empty() || !port.iter().all(u8::is_ascii_digit) {
            return Err(ScmError::new(
                ScmErrorKind::InvalidRemote,
                "git returned a remote URL with an invalid port",
            ));
        }
        &authority[..colon]
    } else {
        authority
    };
    let mut lowercase = Vec::new();
    try_reserve(&mut lowercase, host.len(), "normalized remote hostname")?;
    lowercase.extend(host.iter().map(u8::to_ascii_lowercase));
    Ok(Some(lowercase))
}

fn platform_for_host(hostname: &[u8]) -> ScmPlatform {
    match hostname {
        b"github.com" => ScmPlatform::GitHub,
        b"gitlab.com" => ScmPlatform::GitLab,
        b"dev.azure.com" | b"visualstudio.com" => ScmPlatform::AzureDevOps,
        b"gitea.com" | b"code.forgejo.org" | b"codeberg.org" => ScmPlatform::Gitea,
        b"bitbucket.org" => ScmPlatform::Bitbucket,
        _ => ScmPlatform::Unknown,
    }
}

/// Where [`RemoteMetadata::write_link`] puts a link: its bytes, or only
/// their count, so that the length and the link use one spelling.
trait LinkOutput {
    fn put(&mut self, bytes: &[u8]) -> Result<(), ScmError>;
}

/// Counts link bytes with checked addition.
struct LinkLength(usize);

impl LinkOutput for LinkLength {
    fn put(&mut self, bytes: &[u8]) -> Result<(), ScmError> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or_else(|| allocation_error("source-control link"))?;
        Ok(())
    }
}

/// Holds link bytes, after the counted length was reserved.
impl LinkOutput for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), ScmError> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

/// Puts `path` with each space and percent sign escaped.
fn put_escaped(output: &mut dyn LinkOutput, path: &[u8]) -> Result<(), ScmError> {
    for part in path.split_inclusive(|byte| matches!(byte, b' ' | b'%')) {
        match part.split_last() {
            Some((b' ', rest)) => {
                output.put(rest)?;
                output.put(b"%20")?;
            }
            Some((b'%', rest)) => {
                output.put(rest)?;
                output.put(b"%25")?;
            }
            _ => output.put(part)?,
        }
    }
    Ok(())
}

/// Puts the decimal digits of `number`.
fn put_number(output: &mut dyn LinkOutput, number: usize) -> Result<(), ScmError> {
    use std::io::Write as _;
    let mut digits = [0_u8; 20];
    let unused = {
        let mut rest = &mut digits[..];
        write!(rest, "{number}").expect("a usize has at most 20 digits");
        rest.len()
    };
    output.put(&digits[..digits.len() - unused])
}

fn has_markdown_extension(file: &[u8]) -> bool {
    let extension = file
        .iter()
        .rposition(|byte| *byte == b'.')
        .map_or(&[][..], |index| &file[index..]);
    extension.eq_ignore_ascii_case(b".md") || extension.eq_ignore_ascii_case(b".ipynb")
}

fn trim_remote_space(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |index| index + 1);
    &bytes[start..end]
}

fn try_reserve(output: &mut Vec<u8>, additional: usize, context: &str) -> Result<(), ScmError> {
    output
        .try_reserve(additional)
        .map_err(|error| ScmError::new(ScmErrorKind::Allocation, format!("{context}: {error}")))
}

fn allocation_error(context: &str) -> ScmError {
    ScmError::new(
        ScmErrorKind::Allocation,
        format!("{context} length overflow"),
    )
}

#[cfg(test)]
mod link_length_tests {
    use rustleaks_core::model::Location;

    use super::*;

    #[test]
    fn preflight_matches_independently_spelled_links_for_every_platform() {
        let finding = Finding::builder()
            .rule_id("synthetic")
            .commit("abc")
            .file("a %b.md")
            .location(Location::new(9, 12, 0, 0).unwrap())
            .build()
            .unwrap();
        for (platform, expected) in [
            (
                ScmPlatform::GitHub,
                "https://example.invalid/r/blob/abc/a%20%25b.md?plain=1#L9-L12",
            ),
            (
                ScmPlatform::GitLab,
                "https://example.invalid/r/blob/abc/a%20%25b.md#L9-12",
            ),
            (
                ScmPlatform::Gitea,
                "https://example.invalid/r/src/commit/abc/a%20%25b.md?display=source#L9-L12",
            ),
            (
                ScmPlatform::Bitbucket,
                "https://example.invalid/r/src/abc/a%20%25b.md#lines-9:12",
            ),
            (
                ScmPlatform::AzureDevOps,
                "https://example.invalid/r/commit/abc?path=/a%20%25b.md&line=9&lineEnd=12&lineStartColumn=1&lineEndColumn=10000000&type=2&lineStyle=plain&_a=files",
            ),
        ] {
            let remote = RemoteMetadata::new(platform, "https://example.invalid/r");
            assert_eq!(remote.link_length(&finding).unwrap(), Some(expected.len()));
            assert_eq!(
                remote.link_for(&finding).unwrap().unwrap().as_bytes(),
                expected.as_bytes()
            );
        }
    }

    #[test]
    fn preflight_omits_archive_anchors_and_preserves_not_applicable_states() {
        let finding = Finding::builder()
            .rule_id("synthetic")
            .commit("abc")
            .file(format!("outer %.md{INNER_PATH_SEPARATOR}member"))
            .location(Location::new(usize::MAX, usize::MAX, 0, 0).unwrap())
            .build()
            .unwrap();
        let remote = RemoteMetadata::new(ScmPlatform::GitHub, "https://example.invalid/r");
        let expected = b"https://example.invalid/r/blob/abc/outer%20%25.md";
        assert_eq!(remote.link_length(&finding).unwrap(), Some(expected.len()));
        assert_eq!(
            remote.link_for(&finding).unwrap().unwrap().as_bytes(),
            expected
        );
        for remote in [
            RemoteMetadata::new(ScmPlatform::Unknown, "url"),
            RemoteMetadata::new(ScmPlatform::NoPlatform, "url"),
            RemoteMetadata::new(ScmPlatform::GitHub, ""),
        ] {
            assert_eq!(remote.link_length(&finding).unwrap(), None);
        }
        let no_commit = Finding::builder()
            .rule_id("synthetic")
            .file("a")
            .location(Location::new(0, 0, 0, 0).unwrap())
            .build()
            .unwrap();
        assert_eq!(remote.link_length(&no_commit).unwrap(), None);
        for (start, end) in [(0, 0), (1, 1), (0, usize::MAX), (usize::MAX, usize::MAX)] {
            let finding = Finding::builder()
                .rule_id("synthetic")
                .commit("abc")
                .file("a")
                .location(Location::new(start, end, 0, 0).unwrap())
                .build()
                .unwrap();
            let expected_length = b"https://example.invalid/r/blob/abc/a".len()
                + if start == 0 {
                    0
                } else {
                    2 + start.to_string().len()
                }
                + if end == start {
                    0
                } else {
                    2 + end.to_string().len()
                };
            assert_eq!(remote.link_length(&finding).unwrap(), Some(expected_length));
        }
    }
}
