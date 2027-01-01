//! Byte-preserving values exchanged with the detection engine.
//!
//! Source data can contain arbitrary bytes, as Go strings in Gitleaks can.
//! The types in this module consequently do not require UTF-8 and expose
//! explicit UTF-8 and lossy-display conversions.

use std::borrow::{Borrow, Cow};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Range;
use std::str::Utf8Error;
use std::sync::Arc;

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

/// Owned, byte-preserving text.
///
/// `ByteText` is used for source-derived values, including paths and commit
/// metadata. Use [`ByteText::as_str`] when valid UTF-8 is required, or
/// [`ByteText::to_string_lossy`] for presentation only. Use
/// [`ByteText::from_shared`] when many values hold the same bytes, such as
/// the commit metadata of every fragment of one commit. The findings of a
/// fragment whose path was built this way share the path bytes too.
pub struct ByteText(ByteStorage);

enum ByteStorage {
    Owned(Vec<u8>),
    Shared(Arc<Vec<u8>>),
}

impl Clone for ByteText {
    fn clone(&self) -> Self {
        Self::new(self.as_bytes().to_vec())
    }
}

impl Default for ByteText {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl PartialEq for ByteText {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for ByteText {}

impl PartialOrd for ByteText {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ByteText {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl Hash for ByteText {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl ByteText {
    /// Creates byte text without validating or changing the bytes.
    #[must_use]
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(ByteStorage::Owned(bytes.into()))
    }

    /// Returns the original bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            ByteStorage::Owned(bytes) => bytes,
            ByteStorage::Shared(bytes) => bytes,
        }
    }

    /// Returns the text as UTF-8 without allocating.
    ///
    /// Invalid UTF-8 is reported rather than replaced, preserving the caller's
    /// ability to distinguish valid and invalid source data.
    ///
    /// # Errors
    ///
    /// Returns [`Utf8Error`] when the retained bytes are not valid UTF-8.
    pub fn as_str(&self) -> Result<&str, Utf8Error> {
        std::str::from_utf8(self.as_bytes())
    }

    /// Returns a display-oriented string, replacing invalid UTF-8 sequences.
    ///
    /// This conversion does not modify the bytes retained by this value.
    #[must_use]
    pub fn to_string_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(self.as_bytes())
    }

    /// Returns whether the value contains no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }

    /// Returns the byte length of the value.
    #[must_use]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Consumes the value and returns its original bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        match self.0 {
            ByteStorage::Owned(bytes) => bytes,
            ByteStorage::Shared(bytes) => Arc::unwrap_or_clone(bytes),
        }
    }

    /// Creates byte text that shares `bytes` with other holders instead of
    /// copying them.
    ///
    /// The bytes are not validated or changed. A value built this way behaves
    /// like one built with [`ByteText::new`]: [`Clone`] still returns an
    /// independent copy, and [`ByteText::into_bytes`] copies the bytes only
    /// while another holder keeps them.
    #[must_use]
    pub fn from_shared(bytes: Arc<Vec<u8>>) -> Self {
        Self(ByteStorage::Shared(bytes))
    }

    // Internal projections, and findings that hold the path of their
    // fragment, may share immutable context; public Clone remains
    // independently owned, including ScanSession snapshots.
    pub(crate) fn clone_shared(&self) -> Self {
        match &self.0 {
            ByteStorage::Owned(_) => self.clone(),
            ByteStorage::Shared(bytes) => Self::from_shared(Arc::clone(bytes)),
        }
    }
}

impl AsRef<[u8]> for ByteText {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Borrow<[u8]> for ByteText {
    fn borrow(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Vec<u8>> for ByteText {
    fn from(value: Vec<u8>) -> Self {
        Self::new(value)
    }
}

impl From<&[u8]> for ByteText {
    fn from(value: &[u8]) -> Self {
        Self::new(value.to_vec())
    }
}

impl<const N: usize> From<&[u8; N]> for ByteText {
    fn from(value: &[u8; N]) -> Self {
        Self::new(value.to_vec())
    }
}

impl<const N: usize> From<[u8; N]> for ByteText {
    fn from(value: [u8; N]) -> Self {
        Self::new(value.to_vec())
    }
}

impl From<String> for ByteText {
    fn from(value: String) -> Self {
        Self::new(value.into_bytes())
    }
}

impl From<&str> for ByteText {
    fn from(value: &str) -> Self {
        Self::new(value.as_bytes().to_vec())
    }
}

impl fmt::Debug for ByteText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ByteText")
            .field(&self.as_bytes())
            .finish()
    }
}

impl fmt::Display for ByteText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_string_lossy())
    }
}

impl Serialize for ByteText {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&crate::go_unicode::utf8_lossy(self.as_bytes()))
    }
}

/// A validated, half-open byte range (`start..end`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct ByteRange {
    start: usize,
    end: usize,
}

impl ByteRange {
    /// Constructs a range.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidByteRange`] when `end` precedes `start`.
    pub const fn new(start: usize, end: usize) -> Result<Self, ModelError> {
        if end < start {
            return Err(ModelError::InvalidByteRange { start, end });
        }
        Ok(Self { start, end })
    }

    /// Constructs a range from a start and byte length.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::ByteRangeOverflow`] when the resulting end offset
    /// cannot be represented by `usize`.
    pub fn from_start_len(start: usize, len: usize) -> Result<Self, ModelError> {
        let end = start
            .checked_add(len)
            .ok_or(ModelError::ByteRangeOverflow { start, len })?;
        Ok(Self { start, end })
    }

    /// Returns the inclusive start offset.
    #[must_use]
    pub const fn start(self) -> usize {
        self.start
    }

    /// Returns the exclusive end offset.
    #[must_use]
    pub const fn end(self) -> usize {
        self.end
    }

    /// Returns the number of bytes covered by this range.
    #[must_use]
    pub const fn len(self) -> usize {
        self.end - self.start
    }

    /// Returns whether the range covers no bytes.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }

    /// Returns the equivalent standard-library range.
    #[must_use]
    pub const fn as_range(self) -> Range<usize> {
        self.start..self.end
    }
}

impl TryFrom<Range<usize>> for ByteRange {
    type Error = ModelError;

    fn try_from(value: Range<usize>) -> Result<Self, Self::Error> {
        Self::new(value.start, value.end)
    }
}

impl From<ByteRange> for Range<usize> {
    fn from(value: ByteRange) -> Self {
        value.as_range()
    }
}

/// Exact mapping of a detected finding component into the original
/// [`Fragment`] content.
///
/// A mapping is unavailable when the finding does not originate in fragment
/// content or when a transform prevents one exact contiguous source range
/// from representing the detected component. Reporting redaction does not
/// change this original source mapping. Callers must never approximate an
/// unavailable mapping when rewriting source content.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum FindingRange {
    /// No exact contiguous range is available in the original fragment.
    #[default]
    Unavailable,
    /// The detected component maps exactly to this half-open fragment range.
    Exact(ByteRange),
}

impl FindingRange {
    /// Returns the exact range, or `None` when rewriting is unavailable.
    #[must_use]
    pub const fn exact(self) -> Option<ByteRange> {
        match self {
            Self::Exact(range) => Some(range),
            Self::Unavailable => None,
        }
    }

    /// Returns whether an exact contiguous source range is available.
    #[must_use]
    pub const fn is_exact(self) -> bool {
        matches!(self, Self::Exact(_))
    }
}

/// A finding's line and byte-column coordinates, as in Gitleaks reports.
///
/// Line numbers count from the fragment's start line, which is 1 unless the
/// fragment sets another line with [`FragmentBuilder::start_line`]. A finding
/// of a rule that has only a `path` pattern has line and column 0.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Location {
    start_line: usize,
    end_line: usize,
    start_column: usize,
    end_column: usize,
    last_line: usize,
    last_column: usize,
}

impl Location {
    pub(crate) const fn from_parts_unchecked(
        start_line: usize,
        end_line: usize,
        start_column: usize,
        end_column: usize,
    ) -> Self {
        Self {
            start_line,
            end_line,
            start_column,
            end_column,
            last_line: end_line,
            last_column: end_column,
        }
    }

    /// Sets where the match ends when that differs from the end line and
    /// column. See [`Self::last_line`].
    pub(crate) const fn with_last_unchecked(mut self, line: usize, column: usize) -> Self {
        self.last_line = line;
        self.last_column = column;
        self
    }

    /// Creates a location after validating its ordering.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::InvalidLineRange`] when the end line precedes the
    /// start line, or [`ModelError::InvalidColumnRange`] for reversed columns
    /// on a single line.
    pub const fn new(
        start_line: usize,
        end_line: usize,
        start_column: usize,
        end_column: usize,
    ) -> Result<Self, ModelError> {
        if end_line < start_line {
            return Err(ModelError::InvalidLineRange {
                start: start_line,
                end: end_line,
            });
        }
        if start_line == end_line && end_column < start_column {
            return Err(ModelError::InvalidColumnRange {
                start: start_column,
                end: end_column,
            });
        }
        Ok(Self::from_parts_unchecked(
            start_line,
            end_line,
            start_column,
            end_column,
        ))
    }

    /// Returns the start line.
    #[must_use]
    pub const fn start_line(self) -> usize {
        self.start_line
    }

    /// Returns the end line.
    #[must_use]
    pub const fn end_line(self) -> usize {
        self.end_line
    }

    /// Returns the start byte column.
    #[must_use]
    pub const fn start_column(self) -> usize {
        self.start_column
    }

    /// Returns the end byte column.
    #[must_use]
    pub const fn end_column(self) -> usize {
        self.end_column
    }

    /// Returns the line where the match ends.
    ///
    /// This is [`Self::end_line`], except for a match that starts before
    /// the last line break of its fragment and ends after it. For that
    /// match, the end line is the start line and the end column is 0, as in
    /// Gitleaks reports, and [`Self::last_line`] and [`Self::last_column`]
    /// give the line and column of its last byte. A location made with
    /// [`Self::new`] has the end line and column here.
    #[must_use]
    pub const fn last_line(self) -> usize {
        self.last_line
    }

    /// Returns the byte column where the match ends, counted as
    /// [`Self::end_column`] counts it. This is [`Self::end_column`], except
    /// for the match that [`Self::last_line`] describes.
    #[must_use]
    pub const fn last_column(self) -> usize {
        self.last_column
    }
}

/// Git commit metadata supplied by a source adapter.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct CommitMetadata {
    sha: ByteText,
    author_name: ByteText,
    author_email: ByteText,
    date: ByteText,
    message: ByteText,
}

impl fmt::Debug for CommitMetadata {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommitMetadata")
            .field("sha_len", &self.sha.len())
            .field("author_name_len", &self.author_name.len())
            .field("author_email_len", &self.author_email.len())
            .field("date_len", &self.date.len())
            .field("message_len", &self.message.len())
            .finish()
    }
}

impl CommitMetadata {
    /// Starts a commit metadata builder.
    #[must_use]
    pub fn builder() -> CommitMetadataBuilder {
        CommitMetadataBuilder::default()
    }

    /// Returns the commit SHA.
    #[must_use]
    pub const fn sha(&self) -> &ByteText {
        &self.sha
    }

    /// Returns the author's display name.
    #[must_use]
    pub const fn author_name(&self) -> &ByteText {
        &self.author_name
    }

    /// Returns the author's email address.
    #[must_use]
    pub const fn author_email(&self) -> &ByteText {
        &self.author_email
    }

    /// Returns the commit date text without interpreting it.
    #[must_use]
    pub const fn date(&self) -> &ByteText {
        &self.date
    }

    /// Returns the commit message.
    #[must_use]
    pub const fn message(&self) -> &ByteText {
        &self.message
    }
}

impl Serialize for CommitMetadata {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("CommitInfo", 6)?;
        state.serialize_field("AuthorEmail", &self.author_email)?;
        state.serialize_field("AuthorName", &self.author_name)?;
        state.serialize_field("Date", &self.date)?;
        state.serialize_field("Message", &self.message)?;
        state.serialize_field("Remote", &Option::<()>::None)?;
        state.serialize_field("SHA", &self.sha)?;
        state.end()
    }
}

/// Builder for [`CommitMetadata`].
#[derive(Clone, Debug, Default)]
pub struct CommitMetadataBuilder {
    metadata: CommitMetadata,
}

impl CommitMetadataBuilder {
    /// Sets the commit SHA.
    #[must_use]
    pub fn sha(mut self, value: impl Into<ByteText>) -> Self {
        self.metadata.sha = value.into();
        self
    }

    /// Sets the author's display name.
    #[must_use]
    pub fn author_name(mut self, value: impl Into<ByteText>) -> Self {
        self.metadata.author_name = value.into();
        self
    }

    /// Sets the author's email address.
    #[must_use]
    pub fn author_email(mut self, value: impl Into<ByteText>) -> Self {
        self.metadata.author_email = value.into();
        self
    }

    /// Sets the commit date text. It is not interpreted.
    #[must_use]
    pub fn date(mut self, value: impl Into<ByteText>) -> Self {
        self.metadata.date = value.into();
        self
    }

    /// Sets the commit message.
    #[must_use]
    pub fn message(mut self, value: impl Into<ByteText>) -> Self {
        self.metadata.message = value.into();
        self
    }

    /// Finishes the metadata value.
    #[must_use]
    pub fn build(self) -> CommitMetadata {
        self.metadata
    }
}

/// A byte fragment and optional source metadata presented to the engine.
///
/// A fragment starts at line 1 unless [`FragmentBuilder::start_line`] sets
/// another line, so findings number lines like the CLI.
#[derive(Clone, Eq, PartialEq)]
pub struct Fragment {
    content: ByteText,
    file_path: ByteText,
    symlink_file: ByteText,
    windows_file_path: ByteText,
    commit: ByteText,
    start_line: usize,
    continued_bytes: usize,
    commit_metadata: Option<CommitMetadata>,
    inherited_from_finding: bool,
}

impl Default for Fragment {
    fn default() -> Self {
        Self {
            content: ByteText::default(),
            file_path: ByteText::default(),
            symlink_file: ByteText::default(),
            windows_file_path: ByteText::default(),
            commit: ByteText::default(),
            start_line: 1,
            continued_bytes: 0,
            commit_metadata: None,
            inherited_from_finding: false,
        }
    }
}

impl fmt::Debug for Fragment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Fragment")
            .field("content_len", &self.content.len())
            .field("file_path_len", &self.file_path.len())
            .field("symlink_file_len", &self.symlink_file.len())
            .field("windows_file_path_len", &self.windows_file_path.len())
            .field("commit_len", &self.commit.len())
            .field("start_line", &self.start_line)
            .field("continued_bytes", &self.continued_bytes)
            .field("commit_metadata", &self.commit_metadata)
            .field("inherited_from_finding", &self.inherited_from_finding)
            .finish()
    }
}

impl Fragment {
    /// Creates a fragment containing the supplied bytes and no metadata.
    #[must_use]
    pub fn new(content: impl Into<ByteText>) -> Self {
        Self {
            content: content.into(),
            ..Self::default()
        }
    }

    /// Starts a fragment builder with the supplied bytes.
    #[must_use]
    pub fn builder(content: impl Into<ByteText>) -> FragmentBuilder {
        FragmentBuilder {
            fragment: Self::new(content),
        }
    }

    /// Replaces only the three source-path views while consuming the fragment.
    ///
    /// This preserves the existing content and source metadata allocations,
    /// which lets adapters translate paths without copying caller-sized input.
    #[must_use]
    pub fn with_source_paths(
        mut self,
        file_path: ByteText,
        symlink_file: ByteText,
        windows_file_path: ByteText,
    ) -> Self {
        self.file_path = file_path;
        self.symlink_file = symlink_file;
        self.windows_file_path = windows_file_path;
        self
    }

    /// Returns the exact fragment bytes.
    #[must_use]
    pub const fn content(&self) -> &ByteText {
        &self.content
    }

    /// Returns the normalized `/`-separated path, or an empty value.
    #[must_use]
    pub const fn file_path(&self) -> &ByteText {
        &self.file_path
    }

    /// Returns the symlink path, or an empty value.
    #[must_use]
    pub const fn symlink_file(&self) -> &ByteText {
        &self.symlink_file
    }

    /// Returns the original Windows path kept beside the normalized path, or
    /// an empty value.
    #[must_use]
    pub const fn windows_file_path(&self) -> &ByteText {
        &self.windows_file_path
    }

    /// Returns the fragment commit SHA, or an empty value.
    #[must_use]
    pub const fn commit(&self) -> &ByteText {
        &self.commit
    }

    /// Returns the line number of the first line. The default is 1.
    #[must_use]
    pub const fn start_line(&self) -> usize {
        self.start_line
    }

    /// Returns how many bytes at the end of this fragment also start the
    /// next fragment of the same input. The default is 0.
    ///
    /// A scan leaves a finding that starts in these bytes to the next
    /// fragment, which sees what follows them. So a source that splits an
    /// input into overlapping parts reports each finding once.
    #[must_use]
    pub const fn continued_bytes(&self) -> usize {
        self.continued_bytes
    }

    /// Returns extended commit metadata when supplied.
    #[must_use]
    pub const fn commit_metadata(&self) -> Option<&CommitMetadata> {
        self.commit_metadata.as_ref()
    }

    /// Returns whether this fragment was created for required-rule detection.
    #[must_use]
    pub const fn inherited_from_finding(&self) -> bool {
        self.inherited_from_finding
    }
}

impl Serialize for Fragment {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("Fragment", 8)?;
        state.serialize_field("Raw", &self.content)?;
        // Rust has one byte-first content representation. Report serialization
        // presents it through Go's Raw field and retains Go's nil Bytes shape.
        state.serialize_field("Bytes", &Option::<Vec<u8>>::None)?;
        state.serialize_field("FilePath", &self.file_path)?;
        state.serialize_field("SymlinkFile", &self.symlink_file)?;
        state.serialize_field("CommitSHA", &self.commit)?;
        state.serialize_field("StartLine", &self.start_line)?;
        state.serialize_field("CommitInfo", &self.commit_metadata)?;
        state.serialize_field("InheritedFromFinding", &self.inherited_from_finding)?;
        state.end()
    }
}

/// Builder for [`Fragment`].
#[derive(Clone, Debug)]
pub struct FragmentBuilder {
    fragment: Fragment,
}

impl FragmentBuilder {
    /// Sets the normalized `/`-separated path.
    #[must_use]
    pub fn file_path(mut self, value: impl Into<ByteText>) -> Self {
        self.fragment.file_path = value.into();
        self
    }

    /// Sets the path through which a symlink was reached.
    #[must_use]
    pub fn symlink_file(mut self, value: impl Into<ByteText>) -> Self {
        self.fragment.symlink_file = value.into();
        self
    }

    /// Sets the original Windows path retained alongside the normalized path.
    #[must_use]
    pub fn windows_file_path(mut self, value: impl Into<ByteText>) -> Self {
        self.fragment.windows_file_path = value.into();
        self
    }

    /// Sets the fragment commit SHA.
    #[must_use]
    pub fn commit(mut self, value: impl Into<ByteText>) -> Self {
        self.fragment.commit = value.into();
        self
    }

    /// Sets the line number of the first line. The default is 1.
    #[must_use]
    pub const fn start_line(mut self, value: usize) -> Self {
        self.fragment.start_line = value;
        self
    }

    /// Sets how many bytes at the end also start the next fragment of the
    /// same input; see [`Fragment::continued_bytes`]. A value larger than
    /// the content covers the whole content.
    #[must_use]
    pub const fn continued_bytes(mut self, value: usize) -> Self {
        self.fragment.continued_bytes = value;
        self
    }

    /// Sets extended commit metadata.
    #[must_use]
    pub fn commit_metadata(mut self, value: CommitMetadata) -> Self {
        self.fragment.commit_metadata = Some(value);
        self
    }

    /// Marks the fragment as originating from a primary finding.
    #[must_use]
    pub const fn inherited_from_finding(mut self, value: bool) -> Self {
        self.fragment.inherited_from_finding = value;
        self
    }

    /// Finishes the fragment.
    #[must_use]
    pub fn build(self) -> Fragment {
        self.fragment
    }
}

/// A required-rule match retained with a primary finding.
#[derive(Clone, PartialEq)]
pub struct RequiredFinding {
    rule_id: ByteText,
    location: Location,
    match_range: FindingRange,
    secret_range: FindingRange,
    line: ByteText,
    match_text: ByteText,
    secret: ByteText,
    // Whether the engine found it in decoded text. Its line then holds the
    // secret in encoded form, as the line of a finding with a `decoded:`
    // tag does.
    decoded: bool,
}

impl fmt::Debug for RequiredFinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequiredFinding")
            .field("rule_id_len", &self.rule_id.len())
            .field("location", &self.location)
            .field("match_range", &self.match_range)
            .field("secret_range", &self.secret_range)
            .field("line_len", &self.line.len())
            .field("match_len", &self.match_text.len())
            .field("secret_len", &self.secret.len())
            .field("decoded", &self.decoded)
            .finish()
    }
}

impl RequiredFinding {
    /// Starts a required-finding builder.
    #[must_use]
    pub fn builder() -> RequiredFindingBuilder {
        RequiredFindingBuilder::default()
    }

    /// Returns the secret masked as [`Self::redacted`] masks it, without
    /// copying the match or the line.
    #[must_use]
    pub fn redacted_secret(&self, percent: usize) -> ByteText {
        redacted_secret(self.secret.as_bytes(), percent).into()
    }

    /// Returns a copy with its secret masked as [`Finding::redacted`] masks
    /// the primary secret. Values at or above 100 replace the secret with
    /// `REDACTED`. The secret is also replaced in the match and the line.
    /// The whole line of a required finding that the engine found in decoded
    /// text is replaced, since it holds the secret in encoded form.
    #[must_use]
    pub fn redacted(mut self, percent: usize) -> Self {
        let replacement = redacted_secret(self.secret.as_bytes(), percent);
        self.line = if self.decoded {
            replacement.clone().into()
        } else {
            replace_all_bytes(self.line.as_bytes(), self.secret.as_bytes(), &replacement)
        };
        self.match_text = replace_all_bytes(
            self.match_text.as_bytes(),
            self.secret.as_bytes(),
            &replacement,
        );
        self.secret = replacement.into();
        self
    }

    /// Returns the matched rule ID.
    #[must_use]
    pub const fn rule_id(&self) -> &ByteText {
        &self.rule_id
    }

    /// Returns the source coordinates.
    #[must_use]
    pub const fn location(&self) -> Location {
        self.location
    }

    /// Returns the exact match mapping into the original fragment, if any.
    #[must_use]
    pub const fn match_range(&self) -> FindingRange {
        self.match_range
    }

    /// Returns the exact secret mapping into the original fragment, if any.
    #[must_use]
    pub const fn secret_range(&self) -> FindingRange {
        self.secret_range
    }

    /// Returns the source line bytes.
    ///
    /// The line is empty when the scan options set
    /// [`ScanOptions::keep_lines`] to `false`.
    #[must_use]
    pub const fn line(&self) -> &ByteText {
        &self.line
    }

    /// Returns the full matched bytes.
    #[must_use]
    pub const fn match_text(&self) -> &ByteText {
        &self.match_text
    }

    /// Returns the extracted secret bytes.
    #[must_use]
    pub const fn secret(&self) -> &ByteText {
        &self.secret
    }

    pub(crate) fn from_finding(finding: &Finding) -> Self {
        Self {
            rule_id: finding.rule_id.clone(),
            location: finding.location,
            match_range: finding.match_range,
            secret_range: finding.secret_range,
            line: finding.line.clone_shared(),
            match_text: finding.match_text.clone(),
            secret: finding.secret.clone(),
            decoded: has_decoded_tag(&finding.tags),
        }
    }
}

impl Serialize for RequiredFinding {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("RequiredFinding", 7)?;
        state.serialize_field("RuleID", &self.rule_id)?;
        state.serialize_field("StartLine", &self.location.start_line)?;
        state.serialize_field("EndLine", &self.location.end_line)?;
        state.serialize_field("StartColumn", &self.location.start_column)?;
        state.serialize_field("EndColumn", &self.location.end_column)?;
        state.serialize_field("Match", &self.match_text)?;
        state.serialize_field("Secret", &self.secret)?;
        state.end()
    }
}

/// Builder for [`RequiredFinding`].
#[derive(Clone, Default)]
pub struct RequiredFindingBuilder {
    rule_id: Option<ByteText>,
    location: Option<Location>,
    match_range: FindingRange,
    secret_range: FindingRange,
    line: ByteText,
    match_text: ByteText,
    secret: ByteText,
}

impl fmt::Debug for RequiredFindingBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequiredFindingBuilder")
            .field("rule_id_len", &self.rule_id.as_ref().map(ByteText::len))
            .field("location", &self.location)
            .field("match_range", &self.match_range)
            .field("secret_range", &self.secret_range)
            .field("line_len", &self.line.len())
            .field("match_len", &self.match_text.len())
            .field("secret_len", &self.secret.len())
            .finish()
    }
}

impl RequiredFindingBuilder {
    /// Sets the matched rule ID.
    #[must_use]
    pub fn rule_id(mut self, value: impl Into<ByteText>) -> Self {
        self.rule_id = Some(value.into());
        self
    }

    /// Sets the source coordinates.
    #[must_use]
    pub const fn location(mut self, value: Location) -> Self {
        self.location = Some(value);
        self
    }

    /// Sets the match mapping into the original fragment.
    #[must_use]
    pub const fn match_range(mut self, value: FindingRange) -> Self {
        self.match_range = value;
        self
    }

    /// Sets the secret mapping into the original fragment.
    #[must_use]
    pub const fn secret_range(mut self, value: FindingRange) -> Self {
        self.secret_range = value;
        self
    }

    /// Sets the source line bytes.
    #[must_use]
    pub fn line(mut self, value: impl Into<ByteText>) -> Self {
        self.line = value.into();
        self
    }

    /// Sets the full matched bytes.
    #[must_use]
    pub fn match_text(mut self, value: impl Into<ByteText>) -> Self {
        self.match_text = value.into();
        self
    }

    /// Sets the extracted secret bytes.
    #[must_use]
    pub fn secret(mut self, value: impl Into<ByteText>) -> Self {
        self.secret = value.into();
        self
    }

    /// Validates and builds the required finding.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::MissingField`] when `rule_id` or `location` was
    /// not supplied.
    pub fn build(self) -> Result<RequiredFinding, ModelError> {
        Ok(RequiredFinding {
            rule_id: self.rule_id.ok_or(ModelError::MissingField {
                model: "RequiredFinding",
                field: "rule_id",
            })?,
            location: self.location.ok_or(ModelError::MissingField {
                model: "RequiredFinding",
                field: "location",
            })?,
            match_range: self.match_range,
            secret_range: self.secret_range,
            line: self.line,
            match_text: self.match_text,
            secret: self.secret,
            decoded: false,
        })
    }
}

/// Required findings of one finding.
///
/// The engine can give many primary findings the same helper list. A shared
/// list is stored once and copied only when a caller changes it.
#[derive(Clone)]
enum RequiredList {
    Owned(Vec<RequiredFinding>),
    Shared(Arc<[RequiredFinding]>),
}

impl Default for RequiredList {
    fn default() -> Self {
        Self::Owned(Vec::new())
    }
}

impl RequiredList {
    fn as_slice(&self) -> &[RequiredFinding] {
        match self {
            Self::Owned(values) => values,
            Self::Shared(values) => values,
        }
    }

    fn into_vec(self) -> Vec<RequiredFinding> {
        match self {
            Self::Owned(values) => values,
            Self::Shared(values) => values.to_vec(),
        }
    }
}

impl PartialEq for RequiredList {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

/// A secret finding produced by the core engine.
///
/// Text and metadata remain byte-preserving. Entropy is stored as `f32` so
/// callers can compare [`f32::to_bits`] with Go `math.Float32bits` values
/// in Gitleaks reports.
#[derive(Clone, PartialEq)]
pub struct Finding {
    rule_id: ByteText,
    description: ByteText,
    location: Location,
    match_range: FindingRange,
    secret_range: FindingRange,
    line: ByteText,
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
    fragment: Option<Fragment>,
    required_findings: RequiredList,
}

impl fmt::Debug for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Finding")
            .field("rule_id_len", &self.rule_id.len())
            .field("description_len", &self.description.len())
            .field("location", &self.location)
            .field("match_range", &self.match_range)
            .field("secret_range", &self.secret_range)
            .field("line_len", &self.line.len())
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
            .field("has_fragment", &self.fragment.is_some())
            .field(
                "required_finding_count",
                &self.required_findings.as_slice().len(),
            )
            .finish()
    }
}

impl Finding {
    /// Starts a finding builder.
    #[must_use]
    pub fn builder() -> FindingBuilder {
        FindingBuilder::default()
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

    /// Returns the source coordinates.
    #[must_use]
    pub const fn location(&self) -> Location {
        self.location
    }

    /// Returns the exact match mapping into the original fragment, if any.
    #[must_use]
    pub const fn match_range(&self) -> FindingRange {
        self.match_range
    }

    /// Returns the exact secret mapping into the original fragment, if any.
    #[must_use]
    pub const fn secret_range(&self) -> FindingRange {
        self.secret_range
    }

    /// Returns the source line bytes.
    ///
    /// The line is empty when the scan options set
    /// [`ScanOptions::keep_lines`] to `false`.
    #[must_use]
    pub const fn line(&self) -> &ByteText {
        &self.line
    }

    /// Returns the full matched bytes.
    #[must_use]
    pub const fn match_text(&self) -> &ByteText {
        &self.match_text
    }

    /// Returns the extracted secret bytes.
    #[must_use]
    pub const fn secret(&self) -> &ByteText {
        &self.secret
    }

    /// Returns the normalized file path.
    #[must_use]
    pub const fn file(&self) -> &ByteText {
        &self.file
    }

    /// Returns the symlink path.
    #[must_use]
    pub const fn symlink_file(&self) -> &ByteText {
        &self.symlink_file
    }

    /// Returns the commit SHA.
    #[must_use]
    pub const fn commit(&self) -> &ByteText {
        &self.commit
    }

    /// Returns the source-control link.
    #[must_use]
    pub const fn link(&self) -> &ByteText {
        &self.link
    }

    /// Returns the finding with its source-control link set.
    #[must_use]
    pub fn with_link(mut self, value: impl Into<ByteText>) -> Self {
        self.link = value.into();
        self
    }

    /// Returns the entropy as `f32`, as Gitleaks reports store it.
    #[must_use]
    pub const fn entropy(&self) -> f32 {
        self.entropy
    }

    /// Returns the commit author's display name.
    #[must_use]
    pub const fn author(&self) -> &ByteText {
        &self.author
    }

    /// Returns the commit author's email address.
    #[must_use]
    pub const fn email(&self) -> &ByteText {
        &self.email
    }

    /// Returns the commit date text.
    #[must_use]
    pub const fn date(&self) -> &ByteText {
        &self.date
    }

    /// Returns the commit message.
    #[must_use]
    pub const fn message(&self) -> &ByteText {
        &self.message
    }

    /// Returns tags in insertion order, including duplicates.
    #[must_use]
    pub fn tags(&self) -> &[ByteText] {
        &self.tags
    }

    /// Returns the session-assigned fingerprint.
    #[must_use]
    pub const fn fingerprint(&self) -> &ByteText {
        &self.fingerprint
    }

    pub(crate) fn assign_fingerprint(&mut self, fingerprint: ByteText) {
        self.fingerprint = fingerprint;
    }

    /// Returns the originating fragment when retained.
    #[must_use]
    pub const fn fragment(&self) -> Option<&Fragment> {
        self.fragment.as_ref()
    }

    /// Returns required findings in insertion order, including duplicates.
    #[must_use]
    pub fn required_findings(&self) -> &[RequiredFinding] {
        self.required_findings.as_slice()
    }

    /// Appends required findings without sorting or deduplicating them.
    pub fn add_required_findings(&mut self, findings: impl IntoIterator<Item = RequiredFinding>) {
        let mut values = std::mem::take(&mut self.required_findings).into_vec();
        values.extend(findings);
        self.required_findings = RequiredList::Owned(values);
    }

    /// Sets a required-finding list that other findings can share.
    pub(crate) fn set_shared_required_findings(&mut self, findings: Arc<[RequiredFinding]>) {
        self.required_findings = RequiredList::Shared(findings);
    }

    /// Masks every secret in `secrets` in `line`, each as [`Self::redacted`]
    /// masks its own secret, longer secrets first. The engine gives the
    /// findings on one source line the one line that this returns, so that
    /// none of them shows another one's secret and the line is kept once.
    pub(crate) fn redacted_line(line: &[u8], secrets: &[&[u8]], percent: usize) -> ByteText {
        let mut secrets = secrets
            .iter()
            .copied()
            .filter(|secret| !secret.is_empty())
            .collect::<Vec<_>>();
        secrets.sort_by(|left, right| right.len().cmp(&left.len()).then(left.cmp(right)));
        secrets.dedup();
        let mut text: ByteText = line.into();
        for secret in secrets {
            text = replace_all_bytes(text.as_bytes(), secret, &redacted_secret(secret, percent));
        }
        text
    }

    /// [`Self::redacted`] with `line`, from [`Self::redacted_line`], in place
    /// of the line that it builds.
    #[must_use]
    pub(crate) fn redacted_with_line(mut self, percent: usize, line: ByteText) -> Self {
        let replacement = redacted_secret(self.secret.as_bytes(), percent);
        self.line = line;
        self.match_text = replace_all_bytes(
            self.match_text.as_bytes(),
            self.secret.as_bytes(),
            &replacement,
        );
        self.secret = replacement.into();
        self
    }

    /// Whether the engine found this finding in decoded text.
    pub(crate) fn is_decoded(&self) -> bool {
        has_decoded_tag(&self.tags)
    }

    /// Returns a copy with its primary secret masked using Go's byte-oriented
    /// round-to-even redaction behavior.
    ///
    /// Values at or above 100 replace the secret with `REDACTED`. The secret
    /// is replaced in the match and the line. The whole line of a decoded
    /// finding is replaced, since it holds the secret in encoded form.
    /// Required findings are left unchanged.
    #[must_use]
    pub fn redacted(mut self, percent: usize) -> Self {
        let replacement = redacted_secret(self.secret.as_bytes(), percent);
        // The line of a decoded finding holds the secret in encoded form, so
        // replacing the decoded bytes would leave it there. The whole line
        // is replaced instead.
        self.line = if has_decoded_tag(&self.tags) {
            replacement.clone().into()
        } else {
            replace_all_bytes(self.line.as_bytes(), self.secret.as_bytes(), &replacement)
        };
        self.match_text = replace_all_bytes(
            self.match_text.as_bytes(),
            self.secret.as_bytes(),
            &replacement,
        );
        self.secret = replacement.into();
        self
    }

    /// Removes every detected secret byte sequence from retained finding data.
    ///
    /// This transform recursively handles required findings and drops the
    /// optional originating fragment. It preserves coordinates, exact source
    /// mappings, entropy, and collection structure, but it does not establish
    /// that other source-derived metadata is safe to disclose. Use a
    /// caller-owned projection when only approved metadata may cross a trust
    /// boundary.
    #[must_use]
    pub fn without_detected_secrets(mut self) -> Self {
        let mut secrets = self
            .required_findings
            .as_slice()
            .iter()
            .map(|finding| finding.secret.as_bytes().to_vec())
            .chain(std::iter::once(self.secret.as_bytes().to_vec()))
            .filter(|secret| !secret.is_empty())
            .collect::<Vec<_>>();
        secrets.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
        secrets.dedup();

        for value in [
            &mut self.rule_id,
            &mut self.description,
            &mut self.line,
            &mut self.match_text,
            &mut self.secret,
            &mut self.file,
            &mut self.symlink_file,
            &mut self.commit,
            &mut self.link,
            &mut self.author,
            &mut self.email,
            &mut self.date,
            &mut self.message,
            &mut self.fingerprint,
        ] {
            remove_detected_secrets(value, &secrets);
        }
        for tag in &mut self.tags {
            remove_detected_secrets(tag, &secrets);
        }
        let mut required = std::mem::take(&mut self.required_findings).into_vec();
        for finding in &mut required {
            finding.remove_detected_secrets(&secrets);
        }
        self.required_findings = RequiredList::Owned(required);
        self.secret = ByteText::default();
        self.fragment = None;
        self
    }
}

/// A shared list of required findings and its copy without lines.
type SharedCopy = (Arc<[RequiredFinding]>, Arc<[RequiredFinding]>);

/// Empties the line of each finding and of its required findings, as
/// [`ScanOptions::keep_lines`] asks.
///
/// Findings can share one list of required findings. Such a list is copied
/// once without its lines, and the findings that shared it share the copy, so
/// memory and work do not grow with the number of findings that share it.
pub(crate) fn drop_finding_lines(findings: &mut [Finding]) {
    // Each shared list by address, with its copy without lines. The original
    // stays here until the end, so no other list can reuse its address.
    let mut copies: std::collections::BTreeMap<usize, SharedCopy> =
        std::collections::BTreeMap::new();
    for finding in findings {
        finding.line = ByteText::default();
        match &mut finding.required_findings {
            RequiredList::Owned(required) => {
                for required in required {
                    required.line = ByteText::default();
                }
            }
            RequiredList::Shared(shared) => {
                let (_, copy) = copies.entry(shared.as_ptr().addr()).or_insert_with(|| {
                    let copy = if shared.iter().all(|required| required.line.is_empty()) {
                        Arc::clone(shared)
                    } else {
                        shared.iter().map(RequiredFinding::without_line).collect()
                    };
                    (Arc::clone(shared), copy)
                });
                *shared = Arc::clone(copy);
            }
        }
    }
}

impl RequiredFinding {
    /// Returns a copy with an empty line. The line is not copied.
    fn without_line(&self) -> Self {
        Self {
            rule_id: self.rule_id.clone(),
            location: self.location,
            match_range: self.match_range,
            secret_range: self.secret_range,
            line: ByteText::default(),
            match_text: self.match_text.clone(),
            secret: self.secret.clone(),
            decoded: self.decoded,
        }
    }

    fn remove_detected_secrets(&mut self, secrets: &[Vec<u8>]) {
        for value in [
            &mut self.rule_id,
            &mut self.line,
            &mut self.match_text,
            &mut self.secret,
        ] {
            remove_detected_secrets(value, secrets);
        }
        self.secret = ByteText::default();
    }
}

fn remove_detected_secrets(value: &mut ByteText, secrets: &[Vec<u8>]) {
    let original_len = value.len();
    for secret in secrets {
        *value = replace_all_bytes(value.as_bytes(), secret, b"");
    }
    if value.len() == original_len
        || !secrets.iter().any(|secret| {
            !secret.is_empty() && memchr::memmem::find(value.as_bytes(), secret).is_some()
        })
    {
        return;
    }

    // Keep the established longest-first removal result when it is already
    // clean. Deletion can otherwise join bytes into a previously removed
    // sequence, including another occurrence of the same secret. A clean
    // prefix plus one byte can acquire a match only at its suffix; removing
    // that suffix restores a clean prefix. Each byte is pushed once, avoiding
    // repeated whole-buffer passes for nested joins such as a...ab...b.
    let mut output = Vec::with_capacity(value.len());
    for &byte in value.as_bytes() {
        output.push(byte);
        if let Some(secret) = secrets
            .iter()
            .find(|secret| !secret.is_empty() && output.ends_with(secret))
        {
            output.truncate(output.len() - secret.len());
        }
    }
    *value = output.into();
}

/// Whether `tags` hold a `decoded:` tag, which the engine gives a finding
/// in decoded text.
pub(crate) fn has_decoded_tag(tags: &[ByteText]) -> bool {
    tags.iter()
        .any(|tag| tag.as_bytes().starts_with(b"decoded:"))
}

/// Returns `content` with every secret of `findings` masked, for text that is
/// logged or stored after a scan.
///
/// `content` is the text that was scanned, and `first_line` the line number
/// of its first line, as [`Fragment::start_line`] gave it (1 by default).
/// For each finding and each of its [`Finding::required_findings`], the
/// exact secret range is masked. A finding without an exact secret range,
/// such as one in decoded text, has its whole lines masked, from its start
/// line through its end line, because its secret is not in `content` as
/// written. Overlapping and touching ranges are merged, and each merged
/// range is replaced as `redaction_percent` replaces a secret: at 100 or
/// more with `REDACTED`, below 100 with its first bytes and `...`. Ranges
/// outside `content` are ignored. The match of a finding can hold more of
/// a credential than its secret; this masks the secret, as `--redact` does.
#[must_use]
pub fn redact_text(
    content: &[u8],
    first_line: usize,
    findings: &[Finding],
    percent: usize,
) -> Vec<u8> {
    let newlines = memchr::memchr_iter(b'\n', content).collect::<Vec<_>>();
    // The byte range of lines `start` through `end`, without the last line
    // break.
    let lines = |start: usize, end: usize| -> Option<(usize, usize)> {
        let first = start.checked_sub(first_line)?;
        let last = end.max(start).checked_sub(first_line)?;
        let from = match first {
            0 => 0,
            index => *newlines.get(index - 1)? + 1,
        };
        let to = newlines.get(last).copied().unwrap_or(content.len());
        (from < to).then_some((from, to))
    };
    let mut ranges = Vec::new();
    let mut add = |secret: FindingRange, location: Location| match secret.exact() {
        Some(range) => ranges.push((
            range.start().min(content.len()),
            range.end().min(content.len()),
        )),
        None => {
            if let Some(range) = lines(location.start_line(), location.end_line()) {
                ranges.push(range);
            }
        }
    };
    for finding in findings {
        add(finding.secret_range(), finding.location());
        for required in finding.required_findings() {
            add(required.secret_range(), required.location());
        }
    }
    ranges.retain(|(start, end)| start < end);
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let mut output = Vec::with_capacity(content.len());
    let mut offset = 0;
    for (start, end) in merged {
        output.extend_from_slice(&content[offset..start]);
        output.extend_from_slice(&redacted_secret(&content[start..end], percent));
        offset = end;
    }
    output.extend_from_slice(&content[offset..]);
    output
}

/// The replacement of `secret` at `percent`: `REDACTED` at 100 and above,
/// else the masked secret.
fn redacted_secret(secret: &[u8], percent: usize) -> Vec<u8> {
    if percent >= 100 {
        b"REDACTED".to_vec()
    } else {
        mask_secret(secret, percent)
    }
}

fn mask_secret(secret: &[u8], percent: usize) -> Vec<u8> {
    if secret.is_empty() {
        return Vec::new();
    }
    let retained = go_redaction_retained_len(secret.len(), percent.min(100));
    let mut masked = secret[..retained].to_vec();
    masked.extend_from_slice(b"...");
    masked
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "the length is computed in binary64, as the comment below says"
)]
fn go_redaction_retained_len(byte_len: usize, percent: usize) -> usize {
    // The casts and binary64 arithmetic are intentional: Gitleaks converts
    // the byte length and percentage to float64 before math.RoundToEven.
    ((byte_len as f64) * f64::from(u32::try_from(100 - percent).unwrap_or(0)) / 100.0)
        .round_ties_even() as usize
}

fn replace_all_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> ByteText {
    if needle.is_empty() {
        if replacement.is_empty() {
            return haystack.into();
        }
        let mut output = Vec::with_capacity(
            haystack.len().saturating_add(
                replacement
                    .len()
                    .saturating_mul(haystack.len().saturating_add(1)),
            ),
        );
        output.extend_from_slice(replacement);
        let mut offset = 0;
        while offset < haystack.len() {
            let (_, width) = crate::go_unicode::decode_rune(&haystack[offset..]);
            output.extend_from_slice(&haystack[offset..offset + width]);
            output.extend_from_slice(replacement);
            offset += width;
        }
        return output.into();
    }
    let mut output = Vec::with_capacity(haystack.len());
    let mut offset = 0;
    // `find_iter` returns occurrences left to right without overlap, as
    // replacement needs.
    for start in memchr::memmem::find_iter(haystack, needle) {
        output.extend_from_slice(&haystack[offset..start]);
        output.extend_from_slice(replacement);
        offset = start + needle.len();
    }
    output.extend_from_slice(&haystack[offset..]);
    output.into()
}

#[cfg(test)]
mod redaction_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use base64::Engine as _;
    use serde_json::Value;

    use super::mask_secret;

    #[test]
    fn private_mask_helper_matches_the_pinned_assertions() {
        for (secret, percent, expected) in [
            (b"secret".as_slice(), 75, b"se...".as_slice()),
            (b"secret".as_slice(), 90, b"s...".as_slice()),
            (b"secret".as_slice(), 10, b"secre...".as_slice()),
            (b"secret".as_slice(), 1_000, b"...".as_slice()),
            (b"".as_slice(), 75, b"".as_slice()),
        ] {
            assert_eq!(mask_secret(secret, percent), expected);
        }
    }

    #[test]
    fn private_mask_helper_replays_every_composite_corpus_row() {
        let corpus =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/composite-corpus");
        let outcomes = json_lines(&corpus.join("outcomes-v1.jsonl"))
            .into_iter()
            .map(|value| (string(&value, "id").to_owned(), value))
            .collect::<BTreeMap<_, _>>();
        let mut replayed = BTreeSet::new();

        for request in json_lines(&corpus.join("requests-v1.jsonl")) {
            if string(&request, "operation") != "mask_secret" {
                continue;
            }
            let id = string(&request, "id");
            let response = outcomes.get(id).unwrap();
            let secret = decode(string(&request["redaction"], "secret_base64"));
            let percent = usize::try_from(request["redact_percent"].as_u64().unwrap()).unwrap();
            let expected = decode(string(response, "mask_secret_base64"));
            assert_eq!(mask_secret(&secret, percent), expected, "{id}");
            replayed.insert(id.to_owned());
        }

        assert_eq!(
            replayed,
            BTreeSet::from([
                "upstream-tm-0246-high-masking".to_owned(),
                "upstream-tm-0247-invalid-masking".to_owned(),
                "upstream-tm-0248-low-masking".to_owned(),
                "upstream-tm-0249-normal-masking".to_owned(),
            ])
        );
    }

    fn json_lines(path: &std::path::Path) -> Vec<Value> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn string<'a>(value: &'a Value, key: &str) -> &'a str {
        value[key].as_str().unwrap()
    }

    fn decode(encoded: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap()
    }
}

impl Serialize for Finding {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let field_count =
            18 + usize::from(!self.link.is_empty()) + usize::from(self.fragment.is_some());
        let mut state = serializer.serialize_struct("Finding", field_count)?;
        state.serialize_field("RuleID", &self.rule_id)?;
        state.serialize_field("Description", &self.description)?;
        state.serialize_field("StartLine", &self.location.start_line)?;
        state.serialize_field("EndLine", &self.location.end_line)?;
        state.serialize_field("StartColumn", &self.location.start_column)?;
        state.serialize_field("EndColumn", &self.location.end_column)?;
        state.serialize_field("Match", &self.match_text)?;
        state.serialize_field("Secret", &self.secret)?;
        state.serialize_field("File", &self.file)?;
        state.serialize_field("SymlinkFile", &self.symlink_file)?;
        state.serialize_field("Commit", &self.commit)?;
        if !self.link.is_empty() {
            state.serialize_field("Link", &self.link)?;
        }
        state.serialize_field("Entropy", &self.entropy)?;
        state.serialize_field("Author", &self.author)?;
        state.serialize_field("Email", &self.email)?;
        state.serialize_field("Date", &self.date)?;
        state.serialize_field("Message", &self.message)?;
        state.serialize_field("Tags", &self.tags)?;
        state.serialize_field("Fingerprint", &self.fingerprint)?;
        if let Some(fragment) = &self.fragment {
            state.serialize_field("Fragment", fragment)?;
        }
        state.end()
    }
}

/// Builder for [`Finding`].
#[derive(Clone, Default)]
pub struct FindingBuilder {
    rule_id: Option<ByteText>,
    description: ByteText,
    location: Option<Location>,
    match_range: FindingRange,
    secret_range: FindingRange,
    line: ByteText,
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
    fragment: Option<Fragment>,
    required_findings: Vec<RequiredFinding>,
}

impl fmt::Debug for FindingBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FindingBuilder")
            .field("rule_id_len", &self.rule_id.as_ref().map(ByteText::len))
            .field("description_len", &self.description.len())
            .field("location", &self.location)
            .field("match_range", &self.match_range)
            .field("secret_range", &self.secret_range)
            .field("line_len", &self.line.len())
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
            .field("has_fragment", &self.fragment.is_some())
            .field("required_finding_count", &self.required_findings.len())
            .finish()
    }
}

impl FindingBuilder {
    /// Sets the matched rule ID.
    #[must_use]
    pub fn rule_id(mut self, value: impl Into<ByteText>) -> Self {
        self.rule_id = Some(value.into());
        self
    }

    /// Sets the rule description.
    #[must_use]
    pub fn description(mut self, value: impl Into<ByteText>) -> Self {
        self.description = value.into();
        self
    }

    /// Sets the source coordinates.
    #[must_use]
    pub const fn location(mut self, value: Location) -> Self {
        self.location = Some(value);
        self
    }

    /// Sets the match mapping into the original fragment.
    #[must_use]
    pub const fn match_range(mut self, value: FindingRange) -> Self {
        self.match_range = value;
        self
    }

    /// Sets the secret mapping into the original fragment.
    #[must_use]
    pub const fn secret_range(mut self, value: FindingRange) -> Self {
        self.secret_range = value;
        self
    }

    /// Sets the source line bytes.
    #[must_use]
    pub fn line(mut self, value: impl Into<ByteText>) -> Self {
        self.line = value.into();
        self
    }

    /// Sets the full matched bytes.
    #[must_use]
    pub fn match_text(mut self, value: impl Into<ByteText>) -> Self {
        self.match_text = value.into();
        self
    }

    /// Sets the extracted secret bytes.
    #[must_use]
    pub fn secret(mut self, value: impl Into<ByteText>) -> Self {
        self.secret = value.into();
        self
    }

    /// Sets the normalized file path.
    #[must_use]
    pub fn file(mut self, value: impl Into<ByteText>) -> Self {
        self.file = value.into();
        self
    }

    /// Sets the symlink path.
    #[must_use]
    pub fn symlink_file(mut self, value: impl Into<ByteText>) -> Self {
        self.symlink_file = value.into();
        self
    }

    /// Sets the commit SHA.
    #[must_use]
    pub fn commit(mut self, value: impl Into<ByteText>) -> Self {
        self.commit = value.into();
        self
    }

    /// Sets the source-control link.
    #[must_use]
    pub fn link(mut self, value: impl Into<ByteText>) -> Self {
        self.link = value.into();
        self
    }

    /// Sets the `f32` entropy value.
    #[must_use]
    pub const fn entropy(mut self, value: f32) -> Self {
        self.entropy = value;
        self
    }

    /// Sets the commit author's display name.
    #[must_use]
    pub fn author(mut self, value: impl Into<ByteText>) -> Self {
        self.author = value.into();
        self
    }

    /// Sets the commit author's email address.
    #[must_use]
    pub fn email(mut self, value: impl Into<ByteText>) -> Self {
        self.email = value.into();
        self
    }

    /// Sets the commit date text.
    #[must_use]
    pub fn date(mut self, value: impl Into<ByteText>) -> Self {
        self.date = value.into();
        self
    }

    /// Sets the commit message.
    #[must_use]
    pub fn message(mut self, value: impl Into<ByteText>) -> Self {
        self.message = value.into();
        self
    }

    /// Replaces the ordered tags, preserving duplicates.
    #[must_use]
    pub fn tags(mut self, values: impl IntoIterator<Item = impl Into<ByteText>>) -> Self {
        self.tags = values.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the session-assigned fingerprint.
    #[must_use]
    pub fn fingerprint(mut self, value: impl Into<ByteText>) -> Self {
        self.fingerprint = value.into();
        self
    }

    /// Retains the originating fragment.
    #[must_use]
    pub fn fragment(mut self, value: Fragment) -> Self {
        self.fragment = Some(value);
        self
    }

    /// Replaces the ordered required findings, preserving duplicates.
    #[must_use]
    pub fn required_findings(mut self, values: impl IntoIterator<Item = RequiredFinding>) -> Self {
        self.required_findings = values.into_iter().collect();
        self
    }

    /// Validates and builds the finding.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::MissingField`] when `rule_id` or `location` was
    /// not supplied.
    pub fn build(self) -> Result<Finding, ModelError> {
        Ok(Finding {
            rule_id: self.rule_id.ok_or(ModelError::MissingField {
                model: "Finding",
                field: "rule_id",
            })?,
            description: self.description,
            location: self.location.ok_or(ModelError::MissingField {
                model: "Finding",
                field: "location",
            })?,
            match_range: self.match_range,
            secret_range: self.secret_range,
            line: self.line,
            match_text: self.match_text,
            secret: self.secret,
            file: self.file,
            symlink_file: self.symlink_file,
            commit: self.commit,
            link: self.link,
            entropy: self.entropy,
            author: self.author,
            email: self.email,
            date: self.date,
            message: self.message,
            tags: self.tags,
            fingerprint: self.fingerprint,
            fragment: self.fragment,
            required_findings: RequiredList::Owned(self.required_findings),
        })
    }
}

/// Base64 decoding policy for recursive fragment decoding.
///
/// Both modes retain the candidate minimum length, encoding precedence, and
/// digit or special-character heuristic. Candidate discovery may decode a
/// substring of a malformed carrier; this is not whole-carrier validation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum Base64Mode {
    /// Uses the Gitleaks base64 alphabets, padding rules and printable-byte
    /// filter.
    #[default]
    Compatible,
    /// Accepts standard or URL-safe base64 with canonical trailing bits,
    /// canonical padding or no padding, and arbitrary decoded bytes.
    Extended,
}

/// Per-fragment options that alter core detection behavior.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanOptions {
    base64_mode: Base64Mode,
    max_decode_depth: usize,
    max_target_bytes: Option<usize>,
    redaction_percent: usize,
    honor_allow_markers: bool,
    keep_lines: bool,
}

impl ScanOptions {
    /// Starts a scan-options builder.
    #[must_use]
    pub fn builder() -> ScanOptionsBuilder {
        ScanOptionsBuilder::default()
    }

    /// Returns the base64 policy used by recursive decoding.
    #[must_use]
    pub const fn base64_mode(self) -> Base64Mode {
        self.base64_mode
    }

    /// Returns the maximum number of recursive decode passes.
    ///
    /// This option is not an aggregate allocation limit. A
    /// controlled scan can additionally cap the cumulative successful decoded
    /// pass bytes with [`crate::ScanBudget::max_decoded_bytes`].
    #[must_use]
    pub const fn max_decode_depth(self) -> usize {
        self.max_decode_depth
    }

    /// Returns the inclusive, exact per-rule content-regexp input size, or
    /// `None`.
    ///
    /// A whole-megabyte limit `M > 0` that truncates before comparing, like
    /// the CLI's `--max-target-megabytes`, maps to `(M + 1) * 1_000_000 - 1`,
    /// with checked or saturating arithmetic.
    /// Keyword and path gates run first, and path-only rules bypass this value;
    /// it is not a fragment allocation or total-work limit.
    #[must_use]
    pub const fn max_target_bytes(self) -> Option<usize> {
        self.max_target_bytes
    }

    /// Returns the percentage of each secret to redact.
    #[must_use]
    pub const fn redaction_percent(self) -> usize {
        self.redaction_percent
    }

    /// Returns whether source lines containing a supported allow marker are honored.
    ///
    /// The markers are `rustleaks:allow` and the legacy `gitleaks:allow`.
    #[must_use]
    pub const fn honor_allow_markers(self) -> bool {
        self.honor_allow_markers
    }

    /// Returns whether findings keep their source lines.
    ///
    /// When this is `false`, [`Finding::line`] and the line of each required
    /// finding are empty. Detection, allowlists, allow markers and budgets
    /// still use the lines, so findings and budget use do not change.
    #[must_use]
    pub const fn keep_lines(self) -> bool {
        self.keep_lines
    }
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            base64_mode: Base64Mode::Compatible,
            // The library decodes nothing by default; the CLI sets 5.
            max_decode_depth: 0,
            max_target_bytes: None,
            redaction_percent: 0,
            honor_allow_markers: true,
            keep_lines: true,
        }
    }
}

/// Builder for [`ScanOptions`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ScanOptionsBuilder {
    options: ScanOptions,
}

impl ScanOptionsBuilder {
    /// Selects the base64 policy. Decoding still requires a nonzero depth.
    #[must_use]
    pub const fn base64_mode(mut self, value: Base64Mode) -> Self {
        self.options.base64_mode = value;
        self
    }

    /// Sets the maximum number of recursive decode passes.
    #[must_use]
    pub const fn max_decode_depth(mut self, value: usize) -> Self {
        self.options.max_decode_depth = value;
        self
    }

    /// Sets the inclusive, exact maximum input size in bytes.
    #[must_use]
    pub const fn max_target_bytes(mut self, value: Option<usize>) -> Self {
        self.options.max_target_bytes = value;
        self
    }

    /// Sets the requested redaction percentage.
    ///
    /// Values at or above 100 are retained here and mean full redaction at the
    /// reporting boundary, as in Gitleaks, which accepts any `uint`.
    #[must_use]
    pub const fn redaction_percent(mut self, value: usize) -> Self {
        self.options.redaction_percent = value;
        self
    }

    /// Selects whether source lines containing supported allow markers are honored.
    ///
    /// This controls both `rustleaks:allow` and the legacy `gitleaks:allow`.
    #[must_use]
    pub const fn honor_allow_markers(mut self, value: bool) -> Self {
        self.options.honor_allow_markers = value;
        self
    }

    /// Selects whether findings keep their source lines. The default is
    /// `true`.
    ///
    /// A finding on a long line, such as minified code, holds a copy of up
    /// to a whole fragment. Pass `false` when nothing reads
    /// [`Finding::line`], so that collected findings use less memory.
    #[must_use]
    pub const fn keep_lines(mut self, value: bool) -> Self {
        self.options.keep_lines = value;
        self
    }

    /// Builds the options.
    #[must_use]
    pub const fn build(self) -> ScanOptions {
        self.options
    }
}

/// Structured errors produced while constructing core model values.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ModelError {
    /// A byte range's end precedes its start.
    #[error("byte range end {end} precedes start {start}")]
    InvalidByteRange {
        /// Inclusive start offset.
        start: usize,
        /// Exclusive end offset.
        end: usize,
    },
    /// Adding a range's start and length overflowed `usize`.
    #[error("byte range start {start} plus length {len} overflows")]
    ByteRangeOverflow {
        /// Inclusive start offset.
        start: usize,
        /// Requested byte length.
        len: usize,
    },
    /// A location's end line precedes its start line.
    #[error("location end line {end} precedes start line {start}")]
    InvalidLineRange {
        /// Start line.
        start: usize,
        /// End line.
        end: usize,
    },
    /// A single-line location's end column precedes its start column.
    #[error("location end column {end} precedes start column {start}")]
    InvalidColumnRange {
        /// Start byte column.
        start: usize,
        /// End byte column.
        end: usize,
    },
    /// A required builder field was not supplied.
    #[error("{model} builder is missing required field `{field}`")]
    MissingField {
        /// Model being constructed.
        model: &'static str,
        /// Missing field name.
        field: &'static str,
    },
}

#[cfg(test)]
mod shared_text_tests {
    use super::*;
    use std::collections::{BTreeSet, HashSet};

    #[test]
    fn shared_text_preserves_value_traits_and_owned_conversions() {
        for bytes in [b"".as_slice(), b"abc", b"\xff\xc0\r\n"] {
            let shared = ByteText::from_shared(Arc::new(bytes.to_vec()));
            let owned = ByteText::new(bytes.to_vec());
            assert_eq!(shared, owned);
            assert_eq!(shared.cmp(&owned), std::cmp::Ordering::Equal);
            assert_eq!(format!("{shared:?}"), format!("{owned:?}"));
            assert_eq!(
                serde_json::to_string(&shared).unwrap(),
                serde_json::to_string(&owned).unwrap()
            );
            assert_eq!(shared.as_str(), owned.as_str());
            assert_eq!(shared.to_string_lossy(), owned.to_string_lossy());
            let mut hashed = HashSet::new();
            hashed.insert(shared.clone_shared());
            hashed.insert(owned.clone());
            assert_eq!(hashed.len(), 1);
            assert!(hashed.contains(bytes));
            let mut ordered = BTreeSet::new();
            ordered.insert(shared.clone_shared());
            ordered.insert(owned);
            assert_eq!(ordered.len(), 1);
            assert!(ordered.contains(bytes));
            assert_eq!(shared.into_bytes(), bytes);
        }
        let bytes = Arc::new(b"owned conversion".to_vec());
        let first = ByteText::from_shared(Arc::clone(&bytes));
        let second = first.clone_shared();
        assert_eq!(first.into_bytes(), b"owned conversion");
        assert_eq!(second.as_bytes(), b"owned conversion");
        drop(bytes);
        let pointer = second.as_bytes().as_ptr();
        let owned = second.into_bytes();
        assert_eq!(pointer, owned.as_ptr());
    }

    #[test]
    fn internal_projection_shares_but_public_clone_and_redaction_are_independent() {
        let backing = Arc::new(b"prefix SECRET suffix".to_vec());
        let finding = Finding::builder()
            .rule_id("r")
            .location(Location::new(1, 1, 8, 13).unwrap())
            .line(ByteText::from_shared(Arc::clone(&backing)))
            .match_text("SECRET")
            .secret("SECRET")
            .build()
            .unwrap();
        let projected = RequiredFinding::from_finding(&finding);
        assert_eq!(
            finding.line().as_bytes().as_ptr(),
            projected.line().as_bytes().as_ptr()
        );
        let cloned = finding.clone();
        assert_eq!(cloned, finding);
        assert_ne!(
            cloned.line().as_bytes().as_ptr(),
            finding.line().as_bytes().as_ptr()
        );
        let redacted = finding.redacted(100);
        assert_eq!(redacted.line().as_bytes(), b"prefix REDACTED suffix");
        assert_eq!(projected.line().as_bytes(), b"prefix SECRET suffix");
        assert_eq!(
            cloned.without_detected_secrets().line().as_bytes(),
            b"prefix  suffix"
        );
        assert_eq!(backing.as_slice(), b"prefix SECRET suffix");
    }

    #[test]
    fn redaction_replaces_a_line_that_holds_the_secret_in_another_form() {
        let finding = Finding::builder()
            .rule_id("r")
            .location(Location::new(1, 1, 8, 15).unwrap())
            .line("value U0VDUkVU end")
            .match_text("SECRET")
            .secret("SECRET")
            .tags(["decoded:base64", "decode-depth:1"])
            .build()
            .unwrap();
        assert_eq!(finding.clone().redacted(100).line().as_bytes(), b"REDACTED");
        let partial = finding.redacted(50);
        assert_eq!(partial.line(), partial.secret());
        assert!(!partial.line().as_bytes().windows(4).any(|w| w == b"U0VD"));
        // A line that also holds the decoded text is replaced as a whole.
        let both = Finding::builder()
            .rule_id("r")
            .location(Location::new(1, 1, 8, 15).unwrap())
            .line("SECRET U0VDUkVU")
            .secret("SECRET")
            .tags(["decoded:base64"])
            .build()
            .unwrap();
        assert_eq!(both.redacted(100).line().as_bytes(), b"REDACTED");
        let plain = Finding::builder()
            .rule_id("r")
            .location(Location::new(1, 1, 1, 4).unwrap())
            .line("unrelated line")
            .secret("SECRET")
            .build()
            .unwrap();
        assert_eq!(plain.redacted(100).line().as_bytes(), b"unrelated line");
    }

    #[test]
    fn shared_lines_do_not_alias_public_session_snapshots() {
        let finding = Finding::builder()
            .rule_id("r")
            .location(Location::new(1, 1, 6, 11).unwrap())
            .line(ByteText::from_shared(Arc::new(b"line SECRET".to_vec())))
            .secret("SECRET")
            .build()
            .unwrap();
        let mut session =
            crate::session::ScanSession::new(crate::session::SessionPolicy::builder().build());
        session.add_finding(finding);
        let snapshot = session.snapshot();
        assert_eq!(snapshot, session.findings());
        assert_ne!(
            snapshot[0].line().as_bytes().as_ptr(),
            session.findings()[0].line().as_bytes().as_ptr()
        );
    }
}
