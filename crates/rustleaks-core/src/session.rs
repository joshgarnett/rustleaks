//! Cross-fragment filtering and scheduler-free result collection.
//!
//! Session policy is immutable and can be shared between threads. Callers own
//! mutable batches, choose their own scheduling strategy, and merge accepted
//! findings without the core creating threads or requiring an async runtime.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use thiserror::Error;

use crate::go_unicode::{decode_last_rune, decode_rune};
use crate::model::{ByteText, CommitMetadata, Finding, Fragment, RequiredFinding};

const GO_SCANNER_TOKEN_LIMIT: usize = 64 * 1024;

/// A normalized opaque Rustleaks fingerprint-ignore set.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IgnoreSet {
    entries: BTreeSet<ByteText>,
}

impl IgnoreSet {
    /// Parses one complete `.rustleaksignore` byte stream.
    ///
    /// A `.gitleaksignore` file uses the same format.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> IgnoreParseOutcome {
        let mut ignores = Self::default();
        let issues = ignores.extend(bytes);
        IgnoreParseOutcome { ignores, issues }
    }

    /// The old name of [`IgnoreSet::parse`].
    #[deprecated(since = "0.5.0", note = "use `IgnoreSet::parse`")]
    #[must_use]
    pub fn parse_go_compatible(bytes: &[u8]) -> IgnoreParseOutcome {
        Self::parse(bytes)
    }

    /// The old name of [`IgnoreSet::extend`].
    #[deprecated(since = "0.5.0", note = "use `IgnoreSet::extend`")]
    pub fn extend_go_compatible(&mut self, bytes: &[u8]) -> Vec<IgnoreIssue> {
        self.extend(bytes)
    }

    /// Adds entries from another complete ignore-file byte stream.
    ///
    /// Existing entries remain installed and duplicates collapse. As in
    /// Gitleaks, an overlong token stops this input after keeping the entries
    /// parsed before it.
    pub fn extend(&mut self, bytes: &[u8]) -> Vec<IgnoreIssue> {
        let mut issues = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            let remaining = &bytes[offset..];
            let newline = remaining.iter().position(|byte| *byte == b'\n');
            let consumed = newline.map_or(remaining.len(), |index| index + 1);
            let mut token = &remaining[..newline.unwrap_or(remaining.len())];
            if token.len() >= GO_SCANNER_TOKEN_LIMIT {
                issues.push(IgnoreIssue::TokenTooLong { offset });
                break;
            }
            if token.last() == Some(&b'\r') {
                token = &token[..token.len() - 1];
            }
            let token = trim_go_space(token);
            if !token.is_empty() && !token.starts_with(b"#") {
                let field_count = token.split(|byte| *byte == b':').count();
                match field_count {
                    3 | 4 => {}
                    fields => issues.push(IgnoreIssue::InvalidFieldCount {
                        entry: token.into(),
                        fields,
                    }),
                }
                let normalized = normalize_ignore_entry(token);
                self.entries.insert(normalized.into());
            }
            offset += consumed;
        }
        issues
    }

    /// Returns whether the exact normalized fingerprint is installed.
    #[must_use]
    pub fn contains(&self, fingerprint: &[u8]) -> bool {
        self.entries.contains(fingerprint)
    }

    /// Returns the number of distinct installed fingerprints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates normalized keys in deterministic byte order.
    pub fn iter(&self) -> impl Iterator<Item = &ByteText> {
        self.entries.iter()
    }
}

/// Result of parsing an ignore byte stream.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct IgnoreParseOutcome {
    /// The exact normalized membership set.
    pub ignores: IgnoreSet,
    /// Problems found while parsing. They do not fail the parse.
    pub issues: Vec<IgnoreIssue>,
}

/// A nonfatal condition observed while parsing an ignore byte stream.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum IgnoreIssue {
    /// An entry had an arity other than the recognized global or commit form.
    InvalidFieldCount {
        /// The trimmed entry, retained in the ignore set unchanged.
        entry: ByteText,
        /// The number of colon-separated fields.
        fields: usize,
    },
    /// The default Go scanner token limit stopped parsing this input.
    TokenTooLong {
        /// Byte offset at which the rejected token started.
        offset: usize,
    },
}

fn normalize_ignore_entry(entry: &[u8]) -> Vec<u8> {
    let fields = entry.split(|byte| *byte == b':').collect::<Vec<_>>();
    let normalized_index = match fields.len() {
        3 => Some(0),
        4 => Some(1),
        _ => None,
    };
    let mut result = Vec::with_capacity(entry.len());
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            result.push(b':');
        }
        if normalized_index == Some(index) {
            result.extend(
                field
                    .iter()
                    .map(|byte| if *byte == b'\\' { b'/' } else { *byte }),
            );
        } else {
            result.extend_from_slice(field);
        }
    }
    result
}

// Go's `unicode.IsSpace` set is the Unicode White_Space property, which is
// what `char::is_whitespace` checks.
fn trim_go_space(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end {
        let (value, width) = decode_rune(&bytes[start..end]);
        if !value.is_whitespace() {
            break;
        }
        start += width;
    }
    while start < end {
        let (value, width) = decode_last_rune(&bytes[start..end]);
        if !value.is_whitespace() {
            break;
        }
        end -= width;
    }
    &bytes[start..end]
}

/// A permissive report entry read from a baseline in the Gitleaks JSON
/// report format.
#[derive(Clone, Default, PartialEq)]
pub struct BaselineFinding {
    rule_id: ByteText,
    description: ByteText,
    start_line: i128,
    end_line: i128,
    start_column: i128,
    end_column: i128,
    match_text: ByteText,
    secret: ByteText,
    file: ByteText,
    symlink_file: ByteText,
    commit: ByteText,
    link: ByteText,
    entropy: f32,
    author: ByteText,
    email: ByteText,
    date: ByteText,
    message: ByteText,
    tags: Vec<ByteText>,
    fingerprint: ByteText,
}

impl fmt::Debug for BaselineFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BaselineFinding")
            .field("rule_id_len", &self.rule_id.len())
            .field("description_len", &self.description.len())
            .field("start_line", &self.start_line)
            .field("end_line", &self.end_line)
            .field("start_column", &self.start_column)
            .field("end_column", &self.end_column)
            .field("match_len", &self.match_text.len())
            .field("secret_len", &self.secret.len())
            .field("file_len", &self.file.len())
            .field("symlink_file_len", &self.symlink_file.len())
            .field("commit_len", &self.commit.len())
            .field("link_len", &self.link.len())
            .field("entropy", &self.entropy)
            .field("author_len", &self.author.len())
            .field("email_len", &self.email.len())
            .field("date_len", &self.date.len())
            .field("message_len", &self.message.len())
            .field("tag_count", &self.tags.len())
            .field("fingerprint_len", &self.fingerprint.len())
            .finish()
    }
}

impl BaselineFinding {
    fn from_finding(finding: &Finding) -> Self {
        let location = finding.location();
        Self {
            rule_id: finding.rule_id().clone(),
            description: finding.description().clone(),
            start_line: usize_to_i128(location.start_line()),
            end_line: usize_to_i128(location.end_line()),
            start_column: usize_to_i128(location.start_column()),
            end_column: usize_to_i128(location.end_column()),
            match_text: finding.match_text().clone(),
            secret: finding.secret().clone(),
            file: finding.file().clone(),
            symlink_file: finding.symlink_file().clone(),
            commit: finding.commit().clone(),
            link: finding.link().clone(),
            entropy: finding.entropy(),
            author: finding.author().clone(),
            email: finding.email().clone(),
            date: finding.date().clone(),
            message: finding.message().clone(),
            tags: finding.tags().to_vec(),
            fingerprint: finding.fingerprint().clone(),
        }
    }

    /// Returns the matched rule ID.
    #[must_use]
    pub const fn rule_id(&self) -> &ByteText {
        &self.rule_id
    }
    /// Returns the rule description.
    #[must_use]
    pub const fn description(&self) -> &ByteText {
        &self.description
    }
    /// Returns the signed baseline start line.
    #[must_use]
    pub fn start_line(&self) -> i64 {
        saturating_i64(self.start_line)
    }
    /// Returns the signed baseline end line.
    #[must_use]
    pub fn end_line(&self) -> i64 {
        saturating_i64(self.end_line)
    }
    /// Returns the signed baseline start column.
    #[must_use]
    pub fn start_column(&self) -> i64 {
        saturating_i64(self.start_column)
    }
    /// Returns the signed baseline end column.
    #[must_use]
    pub fn end_column(&self) -> i64 {
        saturating_i64(self.end_column)
    }
    /// Returns the baseline match bytes.
    #[must_use]
    pub const fn match_text(&self) -> &ByteText {
        &self.match_text
    }
    /// Returns the baseline secret bytes.
    #[must_use]
    pub const fn secret(&self) -> &ByteText {
        &self.secret
    }
    /// Returns the baseline file bytes.
    #[must_use]
    pub const fn file(&self) -> &ByteText {
        &self.file
    }
    /// Returns the ignored symlink-file bytes retained from the report.
    #[must_use]
    pub const fn symlink_file(&self) -> &ByteText {
        &self.symlink_file
    }
    /// Returns the commit bytes.
    #[must_use]
    pub const fn commit(&self) -> &ByteText {
        &self.commit
    }
    /// Returns the ignored link bytes retained from the report.
    #[must_use]
    pub const fn link(&self) -> &ByteText {
        &self.link
    }
    /// Returns the entropy as `f32`, as Gitleaks reports store it.
    #[must_use]
    pub const fn entropy(&self) -> f32 {
        self.entropy
    }
    /// Returns the author bytes.
    #[must_use]
    pub const fn author(&self) -> &ByteText {
        &self.author
    }
    /// Returns the email bytes.
    #[must_use]
    pub const fn email(&self) -> &ByteText {
        &self.email
    }
    /// Returns the date bytes.
    #[must_use]
    pub const fn date(&self) -> &ByteText {
        &self.date
    }
    /// Returns the message bytes.
    #[must_use]
    pub const fn message(&self) -> &ByteText {
        &self.message
    }
    /// Returns ignored tags retained in report order.
    #[must_use]
    pub fn tags(&self) -> &[ByteText] {
        &self.tags
    }
    /// Returns the ignored baseline fingerprint.
    #[must_use]
    pub const fn fingerprint(&self) -> &ByteText {
        &self.fingerprint
    }
}

/// An immutable collection loaded from a baseline report.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Baseline {
    entries: Vec<BaselineFinding>,
    was_null: bool,
}

impl Baseline {
    /// Builds a baseline from already validated findings.
    #[must_use]
    pub fn from_findings(findings: &[Finding]) -> Self {
        Self {
            entries: findings.iter().map(BaselineFinding::from_finding).collect(),
            was_null: false,
        }
    }

    /// Parses a Gitleaks or Rustleaks JSON report from bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BaselineParseError`] for malformed JSON, a non-array root, a
    /// wrong known field type, or a number outside the Go type of its field
    /// (`int` or `float32`).
    pub fn from_json(bytes: &[u8]) -> Result<Self, BaselineParseError> {
        let normalized = normalize_go_json(bytes);
        let decoded = serde_json::from_str::<Option<Vec<BaselineFindingWire>>>(&normalized)
            .map_err(|source| BaselineParseError::Json(BaselineJsonError(Box::new(source))))?;
        Ok(match decoded {
            Some(entries) => Self {
                entries: entries.into_iter().map(Into::into).collect(),
                was_null: false,
            },
            None => Self {
                entries: Vec::new(),
                was_null: true,
            },
        })
    }

    /// Reads and parses a named baseline report.
    ///
    /// This is a convenience wrapper that reads the whole file and calls
    /// [`Baseline::from_json`]. It is one of two core functions that read
    /// files. Programs that read their own input, such as the Rustleaks CLI,
    /// call [`Baseline::from_json`] with the bytes instead.
    ///
    /// # Errors
    ///
    /// Returns a structured I/O or JSON error without platform-dependent
    /// presentation text.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, BaselineLoadError> {
        let path = path.as_ref();
        let bytes = fs::read(path).map_err(|source| BaselineLoadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_json(&bytes).map_err(|source| BaselineLoadError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// The old name of [`Baseline::from_json`].
    ///
    /// # Errors
    ///
    /// As [`Baseline::from_json`].
    #[deprecated(since = "0.5.0", note = "use `Baseline::from_json`")]
    pub fn from_go_json(bytes: &[u8]) -> Result<Self, BaselineParseError> {
        Self::from_json(bytes)
    }

    /// The old name of [`Baseline::load`].
    ///
    /// # Errors
    ///
    /// As [`Baseline::load`].
    #[deprecated(since = "0.5.0", note = "use `Baseline::load`")]
    pub fn load_go_json(path: impl AsRef<Path>) -> Result<Self, BaselineLoadError> {
        Self::load(path)
    }

    /// Returns retained baseline entries in file order, including duplicates.
    #[must_use]
    pub fn entries(&self) -> &[BaselineFinding] {
        &self.entries
    }
    /// Returns the retained entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// Returns whether the retained list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Returns whether the top-level report value was JSON `null`.
    #[must_use]
    pub const fn was_null(&self) -> bool {
        self.was_null
    }

    /// Returns whether no baseline entry equals the finding.
    #[must_use]
    pub fn is_new(&self, finding: &Finding, redaction_percent: usize) -> bool {
        self.entries
            .iter()
            .all(|entry| !baseline_equal(entry, finding, redaction_percent))
    }
}

// Fields that `baseline_equal` compares exactly in every mode: start line, rule
// ID, and file. Match and secret are skipped under redaction, and entropy uses
// float equality, so none of them can bucket entries.
type BaselineKey<'a> = (i128, &'a [u8], &'a [u8]);

fn entry_key(entry: &BaselineFinding) -> BaselineKey<'_> {
    (
        entry.start_line,
        entry.rule_id.as_bytes(),
        entry.file.as_bytes(),
    )
}

fn finding_key(finding: &Finding) -> BaselineKey<'_> {
    (
        usize_to_i128(finding.location().start_line()),
        finding.rule_id().as_bytes(),
        finding.file().as_bytes(),
    )
}

/// A structured baseline JSON parse failure.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BaselineParseError {
    /// The input did not decode as a JSON report.
    #[error("unsupported baseline JSON: {0}")]
    Json(#[source] BaselineJsonError),
}

/// Why a baseline did not decode as a JSON report.
///
/// `Display` gives the error of the JSON parser with its place. It can
/// quote a value from the input.
#[derive(Debug)]
pub struct BaselineJsonError(Box<serde_json::Error>);

impl BaselineJsonError {
    /// Returns the 1-based line of the error in the input.
    #[must_use]
    pub fn line(&self) -> usize {
        self.0.line()
    }

    /// Returns the 1-based column of the error in its line, counted in
    /// bytes.
    #[must_use]
    pub fn column(&self) -> usize {
        self.0.column()
    }
}

impl fmt::Display for BaselineJsonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for BaselineJsonError {}

/// A structured baseline file load failure.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BaselineLoadError {
    /// Reading the named file failed.
    #[error("could not read baseline {path}: {source}")]
    Io {
        /// The requested path.
        path: PathBuf,
        /// The underlying portable standard-library error.
        #[source]
        source: std::io::Error,
    },
    /// The file was read but its report shape was unsupported.
    #[error("could not parse baseline {path}: {source}")]
    Parse {
        /// The requested path.
        path: PathBuf,
        /// The structured parser error.
        #[source]
        source: BaselineParseError,
    },
}

#[expect(
    clippy::float_cmp,
    reason = "baseline equality compares float32 entropy with exact `==`"
)]
fn baseline_equal(entry: &BaselineFinding, finding: &Finding, redact: usize) -> bool {
    let location = finding.location();
    entry.rule_id == *finding.rule_id()
        && entry.description == *finding.description()
        && entry.start_line == usize_to_i128(location.start_line())
        && entry.end_line == usize_to_i128(location.end_line())
        && entry.start_column == usize_to_i128(location.start_column())
        && entry.end_column == usize_to_i128(location.end_column())
        && (redact > 0
            || (entry.match_text == *finding.match_text() && entry.secret == *finding.secret()))
        && entry.file == *finding.file()
        && entry.commit == *finding.commit()
        && entry.author == *finding.author()
        && entry.email == *finding.email()
        && entry.date == *finding.date()
        && entry.message == *finding.message()
        && entry.entropy == finding.entropy()
}

fn usize_to_i128(value: usize) -> i128 {
    i128::try_from(value).unwrap_or(i128::MAX)
}

// Entries read from JSON hold `i64` values. Only an entry built from a
// finding with a larger number saturates.
fn saturating_i64(value: i128) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Builds the global `file:rule:start-line` fingerprint.
#[must_use]
pub fn global_fingerprint(finding: &Finding) -> ByteText {
    let mut bytes = Vec::with_capacity(finding.file().len() + finding.rule_id().len() + 22);
    bytes.extend_from_slice(finding.file().as_bytes());
    bytes.push(b':');
    bytes.extend_from_slice(finding.rule_id().as_bytes());
    bytes.push(b':');
    bytes.extend_from_slice(finding.location().start_line().to_string().as_bytes());
    bytes.into()
}

/// Builds the commit-qualified fingerprint, or the global form for no commit.
#[must_use]
pub fn qualified_fingerprint(finding: &Finding) -> ByteText {
    let global = global_fingerprint(finding);
    if finding.commit().is_empty() {
        return global;
    }
    let mut bytes = Vec::with_capacity(finding.commit().len() + global.len() + 1);
    bytes.extend_from_slice(finding.commit().as_bytes());
    bytes.push(b':');
    bytes.extend_from_slice(global.as_bytes());
    bytes.into()
}

/// Why an assigned finding was not collected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SuppressionReason {
    /// Its global fingerprint appeared in an ignore file.
    GlobalIgnore,
    /// Its commit-qualified fingerprint appeared in an ignore file.
    CommitIgnore,
    /// It was equal to an entry in the configured baseline.
    Baseline,
}

/// The result of assigning and filtering one finding.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum AddOutcome {
    /// The finding was retained under this assigned fingerprint.
    Accepted {
        /// The fingerprint assigned before collection.
        fingerprint: ByteText,
    },
    /// The finding was rejected under this assigned fingerprint.
    Suppressed {
        /// The fingerprint assigned before suppression.
        fingerprint: ByteText,
        /// The first matching suppression stage.
        reason: SuppressionReason,
    },
}

impl fmt::Debug for AddOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accepted { fingerprint } => formatter
                .debug_struct("Accepted")
                .field("fingerprint_len", &fingerprint.len())
                .finish(),
            Self::Suppressed {
                fingerprint,
                reason,
            } => formatter
                .debug_struct("Suppressed")
                .field("fingerprint_len", &fingerprint.len())
                .field("reason", reason)
                .finish(),
        }
    }
}

impl AddOutcome {
    /// Returns the assigned fingerprint for either disposition.
    #[must_use]
    pub const fn fingerprint(&self) -> &ByteText {
        match self {
            Self::Accepted { fingerprint } | Self::Suppressed { fingerprint, .. } => fingerprint,
        }
    }

    /// Returns the suppression reason, if any.
    #[must_use]
    pub const fn suppression_reason(&self) -> Option<SuppressionReason> {
        match self {
            Self::Accepted { .. } => None,
            Self::Suppressed { reason, .. } => Some(*reason),
        }
    }

    /// Returns whether the finding was accepted.
    #[must_use]
    pub const fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted { .. })
    }
}

#[derive(Clone, Default)]
struct PolicyData {
    // Shared, so that `SessionPolicy::with_redaction_percent` copies no
    // entries.
    filters: Arc<Filters>,
    redaction_percent: usize,
}

#[derive(Clone, Default)]
struct Filters {
    ignores: IgnoreSet,
    baseline: Option<Baseline>,
    // Positions in the baseline's entries ordered by `BaselineKey`. It lives
    // here because it is derived from `baseline`, and a field on the public
    // type would force hand-written impls into the public API.
    baseline_index: Vec<usize>,
}

// The derived index is not part of the observable Debug output.
impl fmt::Debug for PolicyData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PolicyData")
            .field("ignores", &self.filters.ignores)
            .field("baseline", &self.filters.baseline)
            .field("redaction_percent", &self.redaction_percent)
            .finish()
    }
}

impl PolicyData {
    fn baseline_contains(&self, finding: &Finding) -> bool {
        let filters = &*self.filters;
        let Some(baseline) = &filters.baseline else {
            return false;
        };
        // `baseline_equal` requires every key field to match, so an entry
        // outside the finding's bucket cannot equal it.
        let key = finding_key(finding);
        let bucket = filters
            .baseline_index
            .partition_point(|&position| entry_key(&baseline.entries[position]) < key);
        filters.baseline_index[bucket..]
            .iter()
            .map(|&position| &baseline.entries[position])
            .take_while(|entry| entry_key(entry) == key)
            .any(|entry| baseline_equal(entry, finding, self.redaction_percent))
    }
}

fn baseline_index(baseline: &Baseline) -> Vec<usize> {
    let mut index = (0..baseline.entries.len()).collect::<Vec<_>>();
    index.sort_unstable_by_key(|&position| entry_key(&baseline.entries[position]));
    index
}

/// Immutable filtering policy shared by owned scan batches.
#[derive(Clone, Debug, Default)]
pub struct SessionPolicy(Arc<PolicyData>);

impl SessionPolicy {
    /// Starts a policy builder.
    #[must_use]
    pub fn builder() -> SessionPolicyBuilder {
        SessionPolicyBuilder::default()
    }

    /// Assigns a fingerprint and classifies an owned finding.
    #[must_use]
    pub fn classify(&self, mut finding: Finding) -> ClassifiedFinding {
        let global = global_fingerprint(&finding);
        let qualified = qualified_fingerprint(&finding);
        finding.assign_fingerprint(qualified.clone());
        let ignores = &self.0.filters.ignores;
        let reason = if ignores.contains(global.as_bytes()) {
            Some(SuppressionReason::GlobalIgnore)
        } else if !finding.commit().is_empty() && ignores.contains(qualified.as_bytes()) {
            Some(SuppressionReason::CommitIgnore)
        } else if self.0.baseline_contains(&finding) {
            Some(SuppressionReason::Baseline)
        } else {
            None
        };
        let outcome = match reason {
            Some(reason) => AddOutcome::Suppressed {
                fingerprint: qualified,
                reason,
            },
            None => AddOutcome::Accepted {
                fingerprint: qualified,
            },
        };
        ClassifiedFinding { finding, outcome }
    }

    /// Returns a policy with the same ignore set and baseline and another
    /// comparison redaction mode, as
    /// [`SessionPolicyBuilder::redaction_percent`] sets it. The two
    /// policies share the ignore set and the baseline, so this copies no
    /// entries. The new policy is a different identity for
    /// [`ScanSession::merge`].
    #[must_use]
    pub fn with_redaction_percent(&self, percent: usize) -> Self {
        Self(Arc::new(PolicyData {
            filters: Arc::clone(&self.0.filters),
            redaction_percent: percent,
        }))
    }

    /// Creates an empty owned batch using this exact policy identity.
    #[must_use]
    pub fn new_batch(&self) -> SessionBatch {
        SessionBatch {
            policy: self.clone(),
            findings: Vec::new(),
        }
    }
}

/// Builder for an immutable [`SessionPolicy`].
#[derive(Clone, Debug, Default)]
pub struct SessionPolicyBuilder {
    data: PolicyData,
}

impl SessionPolicyBuilder {
    /// Installs an immutable ignore set.
    #[must_use]
    pub fn ignores(mut self, ignores: IgnoreSet) -> Self {
        Arc::make_mut(&mut self.data.filters).ignores = ignores;
        self
    }
    /// Installs a baseline. An empty baseline remains configured.
    #[must_use]
    pub fn baseline(mut self, baseline: Baseline) -> Self {
        let filters = Arc::make_mut(&mut self.data.filters);
        filters.baseline_index = baseline_index(&baseline);
        filters.baseline = Some(baseline);
        self
    }
    /// Sets the comparison redaction mode; any nonzero value omits match/secret.
    #[must_use]
    pub const fn redaction_percent(mut self, percent: usize) -> Self {
        self.data.redaction_percent = percent;
        self
    }
    /// Finishes the immutable policy.
    #[must_use]
    pub fn build(self) -> SessionPolicy {
        SessionPolicy(Arc::new(self.data))
    }
}

/// An owned finding together with its assigned session disposition.
#[derive(Clone, Debug)]
pub struct ClassifiedFinding {
    finding: Finding,
    outcome: AddOutcome,
}

impl ClassifiedFinding {
    /// Returns the assigned finding, including a fingerprint when suppressed.
    #[must_use]
    pub const fn finding(&self) -> &Finding {
        &self.finding
    }
    /// Returns the classification outcome.
    #[must_use]
    pub const fn outcome(&self) -> &AddOutcome {
        &self.outcome
    }
    /// Consumes the classification into its parts.
    #[must_use]
    pub fn into_parts(self) -> (Finding, AddOutcome) {
        (self.finding, self.outcome)
    }
}

/// A mutable, scheduler-free collection using one immutable policy.
#[derive(Clone, Debug)]
pub struct SessionBatch {
    policy: SessionPolicy,
    findings: Vec<Finding>,
}

impl SessionBatch {
    /// Assigns, filters, and conditionally retains one owned finding.
    pub fn add_finding(&mut self, finding: Finding) -> AddOutcome {
        let classified = self.policy.classify(finding);
        let (finding, outcome) = classified.into_parts();
        if outcome.is_accepted() {
            self.findings.push(finding);
        }
        outcome
    }

    /// Returns accepted findings in batch insertion order.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }
    /// Consumes the batch and returns its accepted findings.
    #[must_use]
    pub fn into_findings(self) -> Vec<Finding> {
        self.findings
    }
}

/// A session coordinator that owns merged findings without choosing a scheduler.
#[derive(Clone, Debug)]
pub struct ScanSession {
    policy: SessionPolicy,
    findings: Vec<Finding>,
}

impl ScanSession {
    /// Creates an empty session under an immutable policy.
    #[must_use]
    pub fn new(policy: SessionPolicy) -> Self {
        Self {
            policy,
            findings: Vec::new(),
        }
    }
    /// Returns the immutable filtering policy.
    #[must_use]
    pub const fn policy(&self) -> &SessionPolicy {
        &self.policy
    }
    /// Creates an independently mutable batch suitable for caller-owned work.
    #[must_use]
    pub fn new_batch(&self) -> SessionBatch {
        self.policy.new_batch()
    }
    /// Assigns, filters, and conditionally retains one owned finding.
    pub fn add_finding(&mut self, finding: Finding) -> AddOutcome {
        let mut batch = self.new_batch();
        let outcome = batch.add_finding(finding);
        self.findings.extend(batch.findings);
        outcome
    }
    /// Merges a batch created from this exact immutable policy.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyMismatch`] without changing the session when the batch
    /// came from another policy instance.
    pub fn merge(&mut self, batch: SessionBatch) -> Result<(), PolicyMismatch> {
        if !Arc::ptr_eq(&self.policy.0, &batch.policy.0) {
            return Err(PolicyMismatch);
        }
        self.findings.extend(batch.findings);
        Ok(())
    }
    /// Returns accepted findings in insertion/merge order.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }
    /// Returns an owned snapshot that cannot alias session storage.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Finding> {
        self.findings.clone()
    }
    /// Consumes the session and returns accepted findings.
    #[must_use]
    pub fn into_findings(self) -> Vec<Finding> {
        self.findings
    }
}

/// A batch came from a different immutable policy identity.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[error("session batch was created from a different policy")]
pub struct PolicyMismatch;

/// Stably sorts findings by every retained raw field without deduplication.
pub fn sort_findings_canonical(findings: &mut [Finding]) {
    findings.sort_by(canonical_finding_cmp);
}

/// Compares every retained raw field in the versioned canonical order.
#[must_use]
pub fn canonical_finding_cmp(left: &Finding, right: &Finding) -> Ordering {
    let ll = left.location();
    let rl = right.location();
    left.rule_id()
        .cmp(right.rule_id())
        .then_with(|| left.description().cmp(right.description()))
        .then_with(|| ll.start_line().cmp(&rl.start_line()))
        .then_with(|| ll.end_line().cmp(&rl.end_line()))
        .then_with(|| ll.start_column().cmp(&rl.start_column()))
        .then_with(|| ll.end_column().cmp(&rl.end_column()))
        .then_with(|| left.line().cmp(right.line()))
        .then_with(|| left.match_text().cmp(right.match_text()))
        .then_with(|| left.secret().cmp(right.secret()))
        .then_with(|| left.file().cmp(right.file()))
        .then_with(|| left.symlink_file().cmp(right.symlink_file()))
        .then_with(|| left.commit().cmp(right.commit()))
        .then_with(|| left.link().cmp(right.link()))
        .then_with(|| left.entropy().to_bits().cmp(&right.entropy().to_bits()))
        .then_with(|| left.author().cmp(right.author()))
        .then_with(|| left.email().cmp(right.email()))
        .then_with(|| left.date().cmp(right.date()))
        .then_with(|| left.message().cmp(right.message()))
        .then_with(|| left.tags().cmp(right.tags()))
        .then_with(|| left.fingerprint().cmp(right.fingerprint()))
        .then_with(|| compare_optional_fragment(left.fragment(), right.fragment()))
        .then_with(|| compare_required_slices(left.required_findings(), right.required_findings()))
}

fn compare_optional_fragment(left: Option<&Fragment>, right: Option<&Fragment>) -> Ordering {
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(left), Some(right)) => compare_fragment(left, right),
    }
}

fn compare_fragment(left: &Fragment, right: &Fragment) -> Ordering {
    left.content()
        .cmp(right.content())
        .then_with(|| left.file_path().cmp(right.file_path()))
        .then_with(|| left.symlink_file().cmp(right.symlink_file()))
        .then_with(|| left.windows_file_path().cmp(right.windows_file_path()))
        .then_with(|| left.commit().cmp(right.commit()))
        .then_with(|| left.start_line().cmp(&right.start_line()))
        .then_with(|| compare_optional_commit(left.commit_metadata(), right.commit_metadata()))
        .then_with(|| {
            left.inherited_from_finding()
                .cmp(&right.inherited_from_finding())
        })
}

fn compare_optional_commit(
    left: Option<&CommitMetadata>,
    right: Option<&CommitMetadata>,
) -> Ordering {
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(left), Some(right)) => left
            .author_email()
            .cmp(right.author_email())
            .then_with(|| left.author_name().cmp(right.author_name()))
            .then_with(|| left.date().cmp(right.date()))
            .then_with(|| left.message().cmp(right.message()))
            .then_with(|| left.sha().cmp(right.sha())),
    }
}

fn compare_required_slices(left: &[RequiredFinding], right: &[RequiredFinding]) -> Ordering {
    for (left, right) in left.iter().zip(right) {
        let order = compare_required(left, right);
        if order != Ordering::Equal {
            return order;
        }
    }
    left.len().cmp(&right.len())
}

fn compare_required(left: &RequiredFinding, right: &RequiredFinding) -> Ordering {
    let ll = left.location();
    let rl = right.location();
    left.rule_id()
        .cmp(right.rule_id())
        .then_with(|| ll.start_line().cmp(&rl.start_line()))
        .then_with(|| ll.end_line().cmp(&rl.end_line()))
        .then_with(|| ll.start_column().cmp(&rl.start_column()))
        .then_with(|| ll.end_column().cmp(&rl.end_column()))
        .then_with(|| left.line().cmp(right.line()))
        .then_with(|| left.match_text().cmp(right.match_text()))
        .then_with(|| left.secret().cmp(right.secret()))
}

// Keeps `Deserialize` off the public `BaselineFinding`.
#[derive(Default)]
struct BaselineFindingWire(BaselineFinding);

impl From<BaselineFindingWire> for BaselineFinding {
    fn from(value: BaselineFindingWire) -> Self {
        value.0
    }
}

fn go_json_key_eq(key: &str, field: &str) -> bool {
    if key == field {
        return true;
    }
    let mut key_runes = key.chars();
    for field_byte in field.bytes() {
        let Some(key_rune) = key_runes.next() else {
            return false;
        };
        let folded = match key_rune {
            'A'..='Z' => key_rune.to_ascii_lowercase(),
            '\u{017f}' => 's', // LATIN SMALL LETTER LONG S
            '\u{212a}' => 'k', // KELVIN SIGN
            value => value,
        };
        if folded != char::from(field_byte.to_ascii_lowercase()) {
            return false;
        }
    }
    key_runes.next().is_none()
}

impl<'de> Deserialize<'de> for BaselineFindingWire {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(BaselineFindingVisitor)
    }
}

struct BaselineFindingVisitor;

impl<'de> Visitor<'de> for BaselineFindingVisitor {
    type Value = BaselineFindingWire;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a finding object from a JSON report, or null")
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(BaselineFindingWire::default())
    }
    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(BaselineFindingWire::default())
    }
    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut value = BaselineFinding::default();
        while let Some(key) = map.next_key::<String>()? {
            macro_rules! scalar {
                ($field:ident, $type:ty) => {{
                    if let Some(next) = map.next_value::<Option<$type>>()? {
                        value.$field = next.into();
                    }
                }};
            }
            if go_json_key_eq(&key, "RuleID") {
                scalar!(rule_id, String);
            } else if go_json_key_eq(&key, "Description") {
                scalar!(description, String);
            } else if go_json_key_eq(&key, "StartLine") {
                if let Some(next) = map.next_value::<Option<i64>>()? {
                    value.start_line = i128::from(next);
                }
            } else if go_json_key_eq(&key, "EndLine") {
                if let Some(next) = map.next_value::<Option<i64>>()? {
                    value.end_line = i128::from(next);
                }
            } else if go_json_key_eq(&key, "StartColumn") {
                if let Some(next) = map.next_value::<Option<i64>>()? {
                    value.start_column = i128::from(next);
                }
            } else if go_json_key_eq(&key, "EndColumn") {
                if let Some(next) = map.next_value::<Option<i64>>()? {
                    value.end_column = i128::from(next);
                }
            } else if go_json_key_eq(&key, "Match") {
                scalar!(match_text, String);
            } else if go_json_key_eq(&key, "Secret") {
                scalar!(secret, String);
            } else if go_json_key_eq(&key, "File") {
                scalar!(file, String);
            } else if go_json_key_eq(&key, "SymlinkFile") {
                scalar!(symlink_file, String);
            } else if go_json_key_eq(&key, "Commit") {
                scalar!(commit, String);
            } else if go_json_key_eq(&key, "Link") {
                scalar!(link, String);
            } else if go_json_key_eq(&key, "Entropy") {
                if let Some(next) = map.next_value::<Option<f32>>()? {
                    if !next.is_finite() {
                        return Err(de::Error::custom("number overflows float32"));
                    }
                    value.entropy = next;
                }
            } else if go_json_key_eq(&key, "Author") {
                scalar!(author, String);
            } else if go_json_key_eq(&key, "Email") {
                scalar!(email, String);
            } else if go_json_key_eq(&key, "Date") {
                scalar!(date, String);
            } else if go_json_key_eq(&key, "Message") {
                scalar!(message, String);
            } else if go_json_key_eq(&key, "Tags") {
                if let Some(next) = map.next_value::<Option<Vec<String>>>()? {
                    value.tags = next.into_iter().map(Into::into).collect();
                } else {
                    value.tags.clear();
                }
            } else if go_json_key_eq(&key, "Fingerprint") {
                scalar!(fingerprint, String);
            } else if go_json_key_eq(&key, "Fragment") {
                let _: Option<ValidatedFragment> = map.next_value()?;
            } else {
                let _: IgnoredAny = map.next_value()?;
            }
        }
        Ok(BaselineFindingWire(value))
    }
}

struct ValidatedFragment;
impl<'de> Deserialize<'de> for ValidatedFragment {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ValidatedFragment;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a fragment object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_key_eq(&key, "Raw")
                        || go_json_key_eq(&key, "FilePath")
                        || go_json_key_eq(&key, "SymlinkFile")
                        || go_json_key_eq(&key, "CommitSHA")
                    {
                        let _: Option<String> = map.next_value()?;
                    } else if go_json_key_eq(&key, "Bytes") {
                        if let Some(encoded) = map.next_value::<Option<String>>()? {
                            validate_go_base64(&encoded).map_err(de::Error::custom)?;
                        }
                    } else if go_json_key_eq(&key, "StartLine") {
                        let _: Option<i64> = map.next_value()?;
                    } else if go_json_key_eq(&key, "InheritedFromFinding") {
                        let _: Option<bool> = map.next_value()?;
                    } else if go_json_key_eq(&key, "CommitInfo") {
                        let _: Option<ValidatedCommitInfo> = map.next_value()?;
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(ValidatedFragment)
            }
        }
        deserializer.deserialize_map(V)
    }
}

fn validate_go_base64(encoded: &str) -> Result<(), base64::DecodeError> {
    use base64::alphabet::STANDARD;
    use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};

    let without_newlines = encoded
        .bytes()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect::<Vec<_>>();
    GeneralPurpose::new(
        &STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    )
    .decode(without_newlines)
    .map(|_| ())
}

struct ValidatedCommitInfo;
impl<'de> Deserialize<'de> for ValidatedCommitInfo {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ValidatedCommitInfo;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a commit-info object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_key_eq(&key, "AuthorEmail")
                        || go_json_key_eq(&key, "AuthorName")
                        || go_json_key_eq(&key, "Date")
                        || go_json_key_eq(&key, "Message")
                        || go_json_key_eq(&key, "SHA")
                    {
                        let _: Option<String> = map.next_value()?;
                    } else if go_json_key_eq(&key, "Remote") {
                        let _: Option<ValidatedRemoteInfo> = map.next_value()?;
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(ValidatedCommitInfo)
            }
        }
        deserializer.deserialize_map(V)
    }
}

struct ValidatedRemoteInfo;
impl<'de> Deserialize<'de> for ValidatedRemoteInfo {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ValidatedRemoteInfo;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a remote-info object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_key_eq(&key, "Platform") {
                        let _: Option<i64> = map.next_value()?;
                    } else if go_json_key_eq(&key, "Url") {
                        let _: Option<String> = map.next_value()?;
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(ValidatedRemoteInfo)
            }
        }
        deserializer.deserialize_map(V)
    }
}

fn normalize_go_json(bytes: &[u8]) -> String {
    let utf8 = crate::go_unicode::utf8_lossy(bytes);
    replace_lone_surrogates(&utf8)
}

fn replace_lone_surrogates(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    let mut in_string = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'"' {
            in_string = !in_string;
            output.push(byte);
            index += 1;
            continue;
        }
        if in_string && byte == b'\\' && index + 1 < bytes.len() {
            if bytes[index + 1] == b'\\' {
                output.extend_from_slice(&bytes[index..index + 2]);
                index += 2;
                continue;
            }
            if bytes[index + 1] == b'u'
                && index + 6 <= bytes.len()
                && let Some(code) = four_hex(&bytes[index + 2..index + 6])
            {
                if (0xd800..=0xdbff).contains(&code) {
                    let paired = index + 12 <= bytes.len()
                        && bytes[index + 6] == b'\\'
                        && bytes[index + 7] == b'u'
                        && four_hex(&bytes[index + 8..index + 12])
                            .is_some_and(|low| (0xdc00..=0xdfff).contains(&low));
                    if paired {
                        output.extend_from_slice(&bytes[index..index + 12]);
                        index += 12;
                        continue;
                    }
                    output.extend_from_slice(b"\\ufffd");
                    index += 6;
                    continue;
                }
                if (0xdc00..=0xdfff).contains(&code) {
                    output.extend_from_slice(b"\\ufffd");
                    index += 6;
                    continue;
                }
            }
            output.extend_from_slice(&bytes[index..index + 2]);
            index += 2;
            continue;
        }
        output.push(byte);
        index += 1;
    }
    String::from_utf8(output).unwrap_or_else(|_| input.to_owned())
}

fn four_hex(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 4 {
        return None;
    }
    bytes.iter().try_fold(0_u16, |value, byte| {
        let digit = match byte {
            b'0'..=b'9' => u16::from(*byte - b'0'),
            b'a'..=b'f' => u16::from(*byte - b'a' + 10),
            b'A'..=b'F' => u16::from(*byte - b'A' + 10),
            _ => return None,
        };
        Some((value << 4) | digit)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FindingBuilder, Location};

    fn base_finding() -> FindingBuilder {
        Finding::builder()
            .rule_id("rule")
            .description("description")
            .location(Location::new(7, 8, 3, 15).unwrap())
            .line("line MATCH=secret")
            .match_text("MATCH=secret")
            .secret("secret")
            .file("src/secret.txt")
            .commit("commit-a")
            .entropy(3.25)
            .author("author")
            .email("email@example.invalid")
            .date("2025-01-02")
            .message("message")
    }

    fn finding() -> Finding {
        base_finding().build().unwrap()
    }

    fn located(start_line: usize, end_line: usize, start: usize, end: usize) -> FindingBuilder {
        base_finding().location(Location::new(start_line, end_line, start, end).unwrap())
    }

    /// Restates the compared fields through public accessors only, so the index
    /// is checked against a definition it does not share.
    #[expect(
        clippy::float_cmp,
        reason = "baseline equality compares float32 with `==`"
    )]
    fn oracle_equal(entry: &BaselineFinding, candidate: &Finding, redact: usize) -> bool {
        let location = candidate.location();
        let same_match = redact > 0
            || (entry.match_text().as_bytes() == candidate.match_text().as_bytes()
                && entry.secret().as_bytes() == candidate.secret().as_bytes());
        same_match
            && entry.rule_id().as_bytes() == candidate.rule_id().as_bytes()
            && entry.description().as_bytes() == candidate.description().as_bytes()
            && usize::try_from(entry.start_line()).is_ok_and(|value| value == location.start_line())
            && usize::try_from(entry.end_line()).is_ok_and(|value| value == location.end_line())
            && usize::try_from(entry.start_column())
                .is_ok_and(|value| value == location.start_column())
            && usize::try_from(entry.end_column()).is_ok_and(|value| value == location.end_column())
            && entry.file().as_bytes() == candidate.file().as_bytes()
            && entry.commit().as_bytes() == candidate.commit().as_bytes()
            && entry.author().as_bytes() == candidate.author().as_bytes()
            && entry.email().as_bytes() == candidate.email().as_bytes()
            && entry.date().as_bytes() == candidate.date().as_bytes()
            && entry.message().as_bytes() == candidate.message().as_bytes()
            && entry.entropy() == candidate.entropy()
    }

    fn linear_is_new(baseline: &Baseline, candidate: &Finding, redact: usize) -> bool {
        !baseline
            .entries()
            .iter()
            .any(|entry| oracle_equal(entry, candidate, redact))
    }

    /// A baseline paired with one policy per redaction mode, so each decision
    /// is taken through both the linear [`Baseline::is_new`] and the index that
    /// [`SessionPolicy::classify`] uses.
    struct BaselineProbe {
        baseline: Baseline,
        policies: [(usize, SessionPolicy); 3],
    }

    impl BaselineProbe {
        fn new(baseline: Baseline) -> Self {
            let policies = [0, 1, 100].map(|redact| {
                let policy = SessionPolicy::builder()
                    .baseline(baseline.clone())
                    .redaction_percent(redact)
                    .build();
                (redact, policy)
            });
            Self { baseline, policies }
        }

        fn of(findings: &[Finding]) -> Self {
            Self::new(Baseline::from_findings(findings))
        }

        /// Returns the decision after checking that both paths agree on it.
        /// The policies have no ignores, so only the baseline can suppress.
        fn is_new(&self, candidate: &Finding, redact: usize) -> bool {
            let (_, policy) = self
                .policies
                .iter()
                .find(|(mode, _)| *mode == redact)
                .unwrap();
            let scanned = self.baseline.is_new(candidate, redact);
            assert_eq!(
                policy
                    .classify(candidate.clone())
                    .outcome()
                    .suppression_reason(),
                (!scanned).then_some(SuppressionReason::Baseline),
                "redact {redact}, {} entries",
                self.baseline.len()
            );
            scanned
        }

        fn assert_matches_linear_scan(&self, candidate: &Finding) {
            for (redact, _) in &self.policies {
                assert_eq!(
                    self.is_new(candidate, *redact),
                    linear_is_new(&self.baseline, candidate, *redact),
                    "redact {redact}, {} entries",
                    self.baseline.len()
                );
            }
        }
    }

    /// Each row changes one field of [`finding`]. The flags state whether the
    /// variant is new against a baseline holding only [`finding`], unredacted
    /// and redacted.
    fn near_misses() -> Vec<(&'static str, Finding, bool, bool)> {
        let row = |name, builder: FindingBuilder, plain, redacted| {
            (name, builder.build().unwrap(), plain, redacted)
        };
        vec![
            row("identical", base_finding(), false, false),
            row("rule", base_finding().rule_id("rule2"), true, true),
            row("rule prefix", base_finding().rule_id("rul"), true, true),
            row("description", base_finding().description("d"), true, true),
            row("start line", located(6, 8, 3, 15), true, true),
            row("end line", located(7, 9, 3, 15), true, true),
            row("start column", located(7, 8, 2, 15), true, true),
            row("end column", located(7, 8, 3, 16), true, true),
            row("match", base_finding().match_text("other"), true, false),
            row("secret", base_finding().secret("other"), true, false),
            row("file", base_finding().file("src/secret.txt2"), true, true),
            row("commit", base_finding().commit("commit-b"), true, true),
            row("author", base_finding().author("other"), true, true),
            row("email", base_finding().email("other"), true, true),
            row("date", base_finding().date("other"), true, true),
            row("message", base_finding().message("other"), true, true),
            row("entropy", base_finding().entropy(3.5), true, true),
            row(
                "entropy next",
                base_finding().entropy(3.25_f32.next_up()),
                true,
                true,
            ),
            row("line text", base_finding().line("other"), false, false),
            row(
                "symlink",
                base_finding().symlink_file("other"),
                false,
                false,
            ),
            row("link", base_finding().link("other"), false, false),
            row("tags", base_finding().tags(["other"]), false, false),
            row(
                "fingerprint",
                base_finding().fingerprint("other"),
                false,
                false,
            ),
        ]
    }

    #[test]
    fn baseline_index_decides_each_near_miss_by_the_compared_fields() {
        let probe = BaselineProbe::of(&[finding()]);
        for (name, candidate, plain, redacted) in near_misses() {
            assert_eq!(probe.is_new(&candidate, 0), plain, "{name}");
            assert_eq!(probe.is_new(&candidate, 1), redacted, "{name}");
            assert_eq!(probe.is_new(&candidate, 100), redacted, "{name}");
            probe.assert_matches_linear_scan(&candidate);
        }
    }

    #[test]
    fn baseline_index_matches_a_linear_scan_across_near_miss_pairs() {
        let rows = near_misses();
        let candidates = rows.iter().map(|row| row.1.clone()).collect::<Vec<_>>();
        for (index, first) in candidates.iter().enumerate() {
            for second in &candidates[index..] {
                let probe = BaselineProbe::of(&[first.clone(), second.clone()]);
                for candidate in &candidates {
                    probe.assert_matches_linear_scan(candidate);
                }
            }
        }
        let every = BaselineProbe::of(&candidates);
        for candidate in &candidates {
            assert!(!every.is_new(candidate, 0));
            every.assert_matches_linear_scan(candidate);
        }
    }

    #[test]
    fn baseline_index_scans_the_whole_bucket() {
        let first = base_finding().message("first").build().unwrap();
        let middle = base_finding().message("middle").build().unwrap();
        let last = base_finding().message("last").build().unwrap();
        let probe = BaselineProbe::of(&[first.clone(), middle.clone(), last.clone()]);
        for present in [&first, &middle, &last] {
            assert!(!probe.is_new(present, 0));
        }
        let absent = base_finding().message("absent").build().unwrap();
        assert!(probe.is_new(&absent, 0));
        assert!(probe.is_new(&absent, 1));
    }

    #[test]
    fn baseline_index_does_not_merge_neighbouring_keys() {
        let keys: [(&[u8], &[u8]); 8] = [
            (b"ab", b"c"),
            (b"a", b"bc"),
            (b"abc", b""),
            (b"", b"abc"),
            (b"ab\x00", b"c"),
            (b"ab", b"c\x00"),
            (b"\xff", b"c"),
            (b"ab", b"\xff"),
        ];
        let mut findings = Vec::new();
        for line in [6, 7, 8] {
            for (rule, file) in keys {
                let location = Location::new(line, line, 1, 1).unwrap();
                let built = Finding::builder()
                    .rule_id(rule)
                    .file(file)
                    .location(location);
                findings.push(built.build().unwrap());
            }
        }
        let complete = BaselineProbe::of(&findings);
        for candidate in &findings {
            assert!(!complete.is_new(candidate, 0));
        }
        for (removed, _) in findings.iter().enumerate() {
            let mut remaining = findings.clone();
            remaining.remove(removed);
            let probe = BaselineProbe::of(&remaining);
            for (index, candidate) in findings.iter().enumerate() {
                assert_eq!(probe.is_new(candidate, 0), index == removed);
                probe.assert_matches_linear_scan(candidate);
            }
        }
    }

    #[test]
    fn baseline_index_compares_signed_report_lines_with_finding_lines() {
        let entries = [i64::MIN, -1, 0, 7, i64::MAX]
            .iter()
            .map(|line| {
                format!(r#"{{"RuleID":"r","File":"f","StartLine":{line},"EndLine":{line}}}"#)
            })
            .collect::<Vec<_>>();
        let probe = BaselineProbe::new(
            Baseline::from_json(format!("[{}]", entries.join(",")).as_bytes()).unwrap(),
        );
        let cases = [
            (0, false),
            (1, true),
            (7, false),
            (usize::try_from(i64::MAX).unwrap(), false),
            (usize::MAX, true),
        ];
        for (line, expected) in cases {
            let candidate = Finding::builder()
                .rule_id("r")
                .file("f")
                .location(Location::new(line, line, 0, 0).unwrap())
                .build()
                .unwrap();
            assert_eq!(probe.is_new(&candidate, 0), expected, "{line}");
            probe.assert_matches_linear_scan(&candidate);
        }
    }

    fn sweep_universe() -> Vec<Finding> {
        let mut universe = Vec::new();
        for rule in [&b"r"[..], b"r2", b"rr"] {
            for file in [&b"f"[..], b"f\x00", b"\xff"] {
                for line in [1, 2, 3] {
                    for (commit, secret) in [("", "s"), ("c", "s"), ("", "t"), ("c", "t")] {
                        for matched in ["m", "n"] {
                            for entropy in [0.0, -0.0, 1.5, f32::NAN] {
                                let location = Location::new(line, line, 1, 2).unwrap();
                                universe.push(
                                    Finding::builder()
                                        .rule_id(rule)
                                        .file(file)
                                        .location(location)
                                        .commit(commit)
                                        .secret(secret)
                                        .match_text(matched)
                                        .entropy(entropy)
                                        .build()
                                        .unwrap(),
                                );
                            }
                        }
                    }
                }
            }
        }
        universe
    }

    #[test]
    fn baseline_index_matches_a_linear_scan_across_seeded_baselines() {
        let universe = sweep_universe();
        let mut state = 0x2545_f491_u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as usize
        };
        for _ in 0..12 {
            let size = 1 + next() % 120;
            let entries = (0..size)
                .map(|_| universe[next() % universe.len()].clone())
                .collect::<Vec<_>>();
            let probe = BaselineProbe::of(&entries);
            for candidate in &universe {
                probe.assert_matches_linear_scan(candidate);
            }
        }
    }

    #[test]
    fn baseline_keeps_report_order_duplicates_and_empty_decisions() {
        let later = base_finding().rule_id("z").build().unwrap();
        let earlier = base_finding().rule_id("a").build().unwrap();
        let baseline = Baseline::from_findings(&[later.clone(), earlier, later]);
        let rules = baseline
            .entries()
            .iter()
            .map(|entry| entry.rule_id().as_bytes())
            .collect::<Vec<_>>();
        assert_eq!(rules, [b"z".as_slice(), b"a", b"z"]);
        assert_eq!(baseline.len(), 3);

        for empty in [
            Baseline::default(),
            Baseline::from_findings(&[]),
            Baseline::from_json(b"[]").unwrap(),
            Baseline::from_json(b"null").unwrap(),
        ] {
            let probe = BaselineProbe::new(empty);
            assert!(probe.is_new(&finding(), 0));
            assert!(probe.is_new(&finding(), 100));
        }
    }

    #[test]
    fn replacing_a_policy_baseline_rebuilds_its_index() {
        let one = [base_finding().rule_id("only").build().unwrap()];
        let three = [
            base_finding().rule_id("a").build().unwrap(),
            base_finding().rule_id("b").build().unwrap(),
            finding(),
        ];
        for (replaced, installed) in [(&one[..], &three[..]), (&three[..], &one[..])] {
            let policy = SessionPolicy::builder()
                .baseline(Baseline::from_findings(replaced))
                .baseline(Baseline::from_findings(installed))
                .build();
            let reason = |candidate: &Finding| {
                policy
                    .classify(candidate.clone())
                    .outcome()
                    .suppression_reason()
            };
            for candidate in installed {
                assert_eq!(reason(candidate), Some(SuppressionReason::Baseline));
            }
            for candidate in replaced {
                assert_eq!(reason(candidate), None);
            }
        }
    }

    #[test]
    fn session_policy_debug_omits_the_baseline_index() {
        assert_eq!(
            format!("{:?}", SessionPolicy::default()),
            "SessionPolicy(PolicyData { ignores: IgnoreSet { entries: {} }, baseline: None, \
             redaction_percent: 0 })"
        );
        assert_eq!(
            format!("{:#?}", SessionPolicy::default()),
            concat!(
                "SessionPolicy(\n",
                "    PolicyData {\n",
                "        ignores: IgnoreSet {\n",
                "            entries: {},\n",
                "        },\n",
                "        baseline: None,\n",
                "        redaction_percent: 0,\n",
                "    },\n",
                ")",
            )
        );
        assert_eq!(
            format!("{:?}", SessionPolicy::builder()),
            "SessionPolicyBuilder { data: PolicyData { ignores: IgnoreSet { entries: {} }, \
             baseline: None, redaction_percent: 0 } }"
        );

        let with_null_baseline = SessionPolicy::builder()
            .baseline(Baseline::from_json(b"null").unwrap())
            .build();
        assert_eq!(
            format!("{with_null_baseline:?}"),
            "SessionPolicy(PolicyData { ignores: IgnoreSet { entries: {} }, baseline: \
             Some(Baseline { entries: [], was_null: true }), redaction_percent: 0 })"
        );

        let with_entry = SessionPolicy::builder()
            .ignores(IgnoreSet::parse(b"a:b:1").ignores)
            .baseline(Baseline::from_findings(&[finding()]))
            .redaction_percent(100)
            .build();
        assert_eq!(
            format!("{with_entry:?}"),
            "SessionPolicy(PolicyData { ignores: IgnoreSet { entries: \
             {ByteText([97, 58, 98, 58, 49])} }, baseline: Some(Baseline { entries: \
             [BaselineFinding { rule_id_len: 4, description_len: 11, start_line: 7, end_line: 8, \
             start_column: 3, end_column: 15, match_len: 12, secret_len: 6, file_len: 14, \
             symlink_file_len: 0, commit_len: 8, link_len: 0, entropy: 3.25, author_len: 6, \
             email_len: 21, date_len: 10, message_len: 7, tag_count: 0, fingerprint_len: 0 }], \
             was_null: false }), redaction_percent: 100 })"
        );
    }

    #[test]
    fn baseline_debug_and_equality_cover_entries_and_null_state() {
        assert_eq!(
            format!("{:?}", Baseline::default()),
            "Baseline { entries: [], was_null: false }"
        );
        assert_eq!(
            format!("{:?}", Baseline::from_json(b"null").unwrap()),
            "Baseline { entries: [], was_null: true }"
        );
        let first = finding();
        let second = base_finding().rule_id("a").build().unwrap();
        let forward = Baseline::from_findings(&[first.clone(), second.clone()]);
        assert_eq!(
            format!("{forward:?}"),
            format!(
                "Baseline {{ entries: {:?}, was_null: false }}",
                forward.entries()
            )
        );
        assert_eq!(forward, forward.clone());
        assert_ne!(forward, Baseline::from_findings(&[second, first]));
        assert_eq!(
            Baseline::from_json(b"[]").unwrap(),
            Baseline::from_findings(&[])
        );
        assert_ne!(
            Baseline::from_json(b"null").unwrap(),
            Baseline::from_findings(&[])
        );

        let nan = base_finding().entropy(f32::NAN).build().unwrap();
        let unequal = Baseline::from_findings(&[nan]);
        assert_ne!(unequal, unequal.clone());
    }

    #[test]
    fn ignore_parser_preserves_opaque_go_behavior() {
        let parsed = IgnoreSet::parse(
            "\u{3000}# comment\u{3000}\r\n C:\\dir\\file.txt:rule:7 \n a:b:c:d:5 \n".as_bytes(),
        );
        let entries = parsed
            .ignores
            .iter()
            .map(ByteText::as_bytes)
            .collect::<Vec<_>>();
        assert_eq!(
            entries,
            [b"C:/dir/file.txt:rule:7".as_slice(), b"a:b:c:d:5"]
        );
        assert_eq!(parsed.issues.len(), 1);
    }

    #[test]
    fn ignore_parser_stops_at_the_go_scanner_limit() {
        let before = b"before:r:1\n";
        let mut input = before.to_vec();
        input.extend(std::iter::repeat_n(b'x', 65_536));
        input.extend_from_slice(b"\nafter:r:2\n");
        let parsed = IgnoreSet::parse(&input);
        assert!(parsed.ignores.contains(b"before:r:1"));
        assert!(!parsed.ignores.contains(b"after:r:2"));
        assert!(matches!(
            parsed.issues.as_slice(),
            [IgnoreIssue::TokenTooLong { .. }]
        ));

        let accepted = IgnoreSet::parse(&vec![b'x'; 65_535]);
        assert_eq!(accepted.ignores.len(), 1);
        assert!(
            !accepted
                .issues
                .iter()
                .any(|issue| matches!(issue, IgnoreIssue::TokenTooLong { .. }))
        );
    }

    #[test]
    fn baseline_parser_matches_go_scalar_and_unicode_edges() {
        let input = b"[{\"ruleid\":\"first\",\"RULEID\":null,\"RuleID\":\"third\",\"StartLine\":-1,\"Entropy\":-0.0},{\"RuleID\":\"\xff\"},{\"RuleID\":\"\\uD800\"}]";
        let baseline = Baseline::from_json(input).unwrap();
        assert_eq!(baseline.len(), 3);
        assert_eq!(baseline.entries()[0].rule_id().as_bytes(), b"third");
        assert_eq!(baseline.entries()[0].start_line(), -1);
        assert_eq!(baseline.entries()[0].entropy().to_bits(), 0x8000_0000);
        assert_eq!(baseline.entries()[1].rule_id().as_bytes(), "�".as_bytes());
        assert_eq!(baseline.entries()[2].rule_id().as_bytes(), "�".as_bytes());
        assert!(Baseline::from_json(b"null").unwrap().was_null());
        assert_eq!(Baseline::from_json(b"[null]").unwrap().len(), 1);
        assert!(Baseline::from_json(b"{\"RuleID\":\"wrong root\"}").is_err());
        assert!(Baseline::from_json(b"[{\"StartLine\":\"wrong\"}]").is_err());
        assert!(Baseline::from_json(b"[{\"Entropy\":3.4028236e38}]").is_err());

        let long_s = char::from_u32(0x017f).unwrap();
        let kelvin = char::from_u32(0x212a).unwrap();
        let folded_json = format!(r#"[{{"De{long_s}cription":"folded","Lin{kelvin}":"kelvin"}}]"#);
        let folded = Baseline::from_json(folded_json.as_bytes()).unwrap();
        assert_eq!(folded.entries()[0].description().as_bytes(), b"folded");
        assert_eq!(folded.entries()[0].link().as_bytes(), b"kelvin");
    }

    #[test]
    fn malformed_baseline_element_names_the_expected_report_shape() {
        for input in [&b"[1]"[..], b"[\"finding\"]", b"[[]]", b"[true]"] {
            let error = Baseline::from_json(input).unwrap_err();
            let BaselineParseError::Json(json) = &error;
            let source = std::error::Error::source(&error).expect("the JSON error is the source");
            assert_eq!(source.to_string(), json.to_string());
            let error = error.to_string();
            assert!(error.starts_with("unsupported baseline JSON: "), "{error}");
            assert!(
                error.contains("expected a finding object from a JSON report, or null"),
                "{error}"
            );
            assert!(!error.contains("Gitleaks"), "{error}");
        }
    }

    #[test]
    fn baseline_uses_exact_go_float_and_redaction_equality() {
        let positive_zero = Finding::builder()
            .rule_id("rule")
            .location(Location::new(1, 1, 1, 1).unwrap())
            .match_text("old match")
            .secret("old secret")
            .entropy(0.0)
            .build()
            .unwrap();
        let negative_zero = Finding::builder()
            .rule_id("rule")
            .location(Location::new(1, 1, 1, 1).unwrap())
            .match_text("new match")
            .secret("new secret")
            .entropy(-0.0)
            .build()
            .unwrap();
        let baseline = Baseline::from_findings(std::slice::from_ref(&positive_zero));
        assert!(baseline.is_new(&negative_zero, 0));
        assert!(!baseline.is_new(&negative_zero, 1));

        let nan = Finding::builder()
            .rule_id("rule")
            .location(Location::new(1, 1, 1, 1).unwrap())
            .entropy(f32::from_bits(0x7fc0_0001))
            .build()
            .unwrap();
        let nan_baseline = Baseline::from_findings(std::slice::from_ref(&nan));
        assert!(nan_baseline.is_new(&nan, 100));
    }

    #[test]
    fn a_policy_with_another_redaction_percent_shares_its_filters() {
        let unredacted = finding();
        let redacted = base_finding().secret("REDACTED").build().unwrap();
        let baseline = Baseline::from_findings(std::slice::from_ref(&unredacted));
        let ignores = IgnoreSet::parse(b"src/other.txt:rule:7").ignores;
        let plain = SessionPolicy::builder()
            .ignores(ignores)
            .baseline(baseline)
            .build();
        let masked = plain.with_redaction_percent(100);
        assert!(Arc::ptr_eq(&plain.0.filters, &masked.0.filters));
        assert!(!Arc::ptr_eq(&plain.0, &masked.0));
        assert_eq!(masked.0.redaction_percent, 100);
        assert_eq!(plain.0.redaction_percent, 0);

        // Only the policy that skips the secret finds the redacted finding
        // in the baseline.
        assert!(plain.classify(redacted.clone()).outcome().is_accepted());
        assert_eq!(
            masked.classify(redacted).outcome().suppression_reason(),
            Some(SuppressionReason::Baseline)
        );
        assert_eq!(
            plain.classify(unredacted).outcome().suppression_reason(),
            Some(SuppressionReason::Baseline)
        );
        let mut session = ScanSession::new(plain);
        assert_eq!(session.merge(masked.new_batch()), Err(PolicyMismatch));
    }

    #[test]
    fn session_filters_in_upstream_order_and_preserves_duplicates() {
        let candidate = finding();
        let baseline = Baseline::from_findings(std::slice::from_ref(&candidate));
        let ignores = IgnoreSet::parse(b"src/secret.txt:rule:7").ignores;
        let policy = SessionPolicy::builder()
            .ignores(ignores)
            .baseline(baseline)
            .build();
        let mut session = ScanSession::new(policy);
        let outcome = session.add_finding(candidate);
        assert_eq!(
            outcome.suppression_reason(),
            Some(SuppressionReason::GlobalIgnore)
        );
        assert_eq!(
            outcome.fingerprint().as_bytes(),
            b"commit-a:src/secret.txt:rule:7"
        );
        assert!(session.findings().is_empty());

        let mut duplicates = ScanSession::new(SessionPolicy::default());
        duplicates.add_finding(finding());
        duplicates.add_finding(finding());
        assert_eq!(duplicates.findings().len(), 2);
    }

    #[test]
    fn batches_merge_only_under_the_same_policy() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SessionPolicy>();

        let policy = SessionPolicy::default();
        let mut session = ScanSession::new(policy.clone());
        let mut batch = policy.new_batch();
        batch.add_finding(finding());
        session.merge(batch).unwrap();
        assert_eq!(session.findings().len(), 1);

        let foreign = SessionPolicy::default().new_batch();
        assert_eq!(session.merge(foreign), Err(PolicyMismatch));
        assert_eq!(session.findings().len(), 1);
    }

    #[test]
    fn caller_scheduled_batches_preserve_the_exact_multiset() {
        let policy = SessionPolicy::default();
        let workers = (0..8)
            .map(|worker| {
                let policy = policy.clone();
                std::thread::spawn(move || {
                    let mut batch = policy.new_batch();
                    for index in 0..125 {
                        let value = format!("worker-{worker}-finding-{index}");
                        let finding = Finding::builder()
                            .rule_id(value.as_bytes())
                            .location(Location::new(index, index, 0, 0).unwrap())
                            .file(value.as_bytes())
                            .build()
                            .unwrap();
                        assert!(batch.add_finding(finding).is_accepted());
                    }
                    batch
                })
            })
            .collect::<Vec<_>>();
        let mut session = ScanSession::new(policy);
        for worker in workers {
            session.merge(worker.join().unwrap()).unwrap();
        }
        assert_eq!(session.findings().len(), 1_000);
        let mut snapshot = session.snapshot();
        sort_findings_canonical(&mut snapshot);
        assert_eq!(snapshot.len(), 1_000);
        assert_eq!(session.findings().len(), 1_000);
    }

    #[test]
    fn canonical_order_observes_raw_and_nested_state_without_deduplicating() {
        fn probe(
            line: &[u8],
            entropy: f32,
            tags: [&[u8]; 2],
            windows_path: &[u8],
            required_rule: &[u8],
        ) -> Finding {
            let fragment = Fragment::builder([0xff, b'r', b'a', b'w'])
                .file_path("fragment/file")
                .windows_file_path(windows_path)
                .start_line(4)
                .build();
            let required = RequiredFinding::builder()
                .rule_id(required_rule)
                .location(Location::new(2, 2, 3, 4).unwrap())
                .line("required line")
                .match_text("required match")
                .secret("required secret")
                .build()
                .unwrap();
            Finding::builder()
                .rule_id([0xff, b'r'])
                .description("description")
                .location(Location::new(1, 1, 1, 2).unwrap())
                .line(line)
                .match_text("match")
                .secret("secret")
                .file("file")
                .entropy(entropy)
                .tags(tags)
                .fingerprint("fingerprint")
                .fragment(fragment)
                .required_findings([required])
                .build()
                .unwrap()
        }

        let base = probe(b"line", 0.0, [b"a", b"b"], b"C:\\file", b"required");
        let variants = [
            probe(b"lin\xff", 0.0, [b"a", b"b"], b"C:\\file", b"required"),
            probe(b"line", -0.0, [b"a", b"b"], b"C:\\file", b"required"),
            probe(b"line", 0.0, [b"b", b"a"], b"C:\\file", b"required"),
            probe(b"line", 0.0, [b"a", b"b"], b"D:\\file", b"required"),
            probe(b"line", 0.0, [b"a", b"b"], b"C:\\file", b"required-2"),
        ];
        for variant in &variants {
            assert_ne!(canonical_finding_cmp(&base, variant), Ordering::Equal);
        }

        let mut findings = vec![base.clone(), variants[0].clone(), base.clone()];
        sort_findings_canonical(&mut findings);
        assert_eq!(findings.len(), 3);
        assert_eq!(
            findings.iter().filter(|finding| **finding == base).count(),
            2
        );
    }
}
