use std::collections::TryReserveError;
use std::io::{self, Read};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use rustleaks_core::model::Fragment;

use crate::mime;
use crate::source::emit_event;
use crate::{
    CallbackError, Cancellation, LogicalPath, Source, SourceConfigError, SourceControl,
    SourceError, SourceEvent, SourceIssue, SourceIssueKind, SourceStage,
};

/// Default nominal file-fragment size in bytes.
pub const DEFAULT_CHUNK_SIZE: usize = 100_000;

/// Maximum number of bytes that a fragment holds past its nominal size while
/// it seeks a blank line.
pub const MAX_BOUNDARY_READ_AHEAD: usize = 25_000;

/// Default number of bytes at the end of a fragment that the next fragment of
/// the same input repeats, so that a secret across a fragment end is found.
pub const DEFAULT_PART_OVERLAP: usize = 8 * 1024;

/// Fixed prefix inspected for MIME eligibility in complete-target mode.
///
/// The prefix is assembled independently of reader partitions. A shorter target
/// is inspected through EOF. Bytes beyond this window do not affect eligibility.
pub const COMPLETE_MIME_WINDOW: usize = 100_000;

/// Status returned with bytes from a [`SourceReader`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReadStatus {
    /// More bytes may be available.
    Continue,
    /// End of input was observed with this read.
    Eof,
    /// A non-EOF read error was observed with this read.
    Error {
        /// Portable standard-library error category.
        kind: io::ErrorKind,
        /// Reader diagnostic.
        message: String,
    },
}

impl ReadStatus {
    /// Converts a standard I/O error into a read status.
    #[must_use]
    pub fn error(error: &io::Error) -> Self {
        Self::Error {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

/// One source-reader operation, including a read that returns bytes and an
/// error together.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadOutcome {
    count: usize,
    status: ReadStatus,
}

impl ReadOutcome {
    /// Creates an outcome for `count` initialized bytes in the supplied buffer.
    #[must_use]
    pub const fn new(count: usize, status: ReadStatus) -> Self {
        Self { count, status }
    }

    /// Returns the initialized byte count.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns the accompanying status.
    #[must_use]
    pub const fn status(&self) -> &ReadStatus {
        &self.status
    }
}

/// Read protocol capable of representing bytes and an error simultaneously.
///
/// Standard Rust readers can use [`FileSource::new`]. This lower-level
/// interface lets a caller report bytes and an error from one read, and lets
/// tests inject read faults.
///
/// A [`FileSource`] reads again after a short read, until it has the bytes
/// that a fragment needs. The first read that reports [`ReadStatus::Eof`] or
/// an error, or that returns no bytes, ends the input of that visit. The
/// bytes of that read count as read before its status.
pub trait SourceReader: Send {
    /// Fills at most `buffer.len()` bytes and reports their status.
    fn read_source(&mut self, buffer: &mut [u8]) -> ReadOutcome;
}

struct StandardReader<R>(R);

impl<R: Read + Send> SourceReader for StandardReader<R> {
    fn read_source(&mut self, buffer: &mut [u8]) -> ReadOutcome {
        standard_read(&mut self.0, buffer)
    }
}

fn standard_read(reader: &mut dyn Read, buffer: &mut [u8]) -> ReadOutcome {
    match reader.read(buffer) {
        Ok(0) => ReadOutcome::new(0, ReadStatus::Eof),
        Ok(count) => ReadOutcome::new(count, ReadStatus::Continue),
        Err(error) => ReadOutcome::new(0, ReadStatus::error(&error)),
    }
}

/// The read protocol behind [`ChunkReader`], without the `Send` bound, so
/// archive members can be read from borrowed decoders.
trait RawSource {
    fn read_source(&mut self, buffer: &mut [u8]) -> ReadOutcome;
}

impl RawSource for Box<dyn SourceReader> {
    fn read_source(&mut self, buffer: &mut [u8]) -> ReadOutcome {
        self.as_mut().read_source(buffer)
    }
}

/// A borrowed standard reader, such as one archive member stream.
#[cfg(feature = "archives")]
struct BorrowedReader<'a>(&'a mut dyn Read);

#[cfg(feature = "archives")]
impl RawSource for BorrowedReader<'_> {
    fn read_source(&mut self, buffer: &mut [u8]) -> ReadOutcome {
        standard_read(self.0, buffer)
    }
}

/// One reader with the state that outlives a fragment.
struct ChunkReader<I> {
    inner: I,
    /// The status of the read that ended the input: end of input or an
    /// error. It applies after every byte read before it.
    ended: Option<ReadStatus>,
    /// Bytes read and not emitted when a visit stopped. The next visit
    /// starts with them.
    unread: Vec<u8>,
    /// Whether the first fragment of the input is still to come. Only that
    /// fragment is checked for a binary format.
    at_start: bool,
    /// Bytes at the front of the next fragment that already repeat the end
    /// of the fragment before. They are never repeated again, so each byte
    /// is scanned at most twice.
    carried: usize,
    /// Where the next fragment starts in a run of Base64 characters, modulo
    /// 4: 0 when it starts at a run start or outside a run.
    run_phase: usize,
}

impl<I: RawSource> ChunkReader<I> {
    const fn new(inner: I) -> Self {
        Self {
            inner,
            ended: None,
            unread: Vec::new(),
            at_start: true,
            carried: 0,
            run_phase: 0,
        }
    }
}

/// Validated chunked-fragment or bounded complete-target options.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileOptions {
    chunk_size: NonZeroUsize,
    max_boundary_read_ahead: usize,
    part_overlap: usize,
    complete_target_bytes: Option<NonZeroUsize>,
}

impl FileOptions {
    /// Creates options with an exact positive nominal chunk size.
    ///
    /// # Errors
    ///
    /// Returns [`SourceConfigError`] when `chunk_size` is zero.
    pub fn new(chunk_size: usize) -> Result<Self, SourceConfigError> {
        let chunk_size = NonZeroUsize::new(chunk_size)
            .ok_or_else(|| SourceConfigError::positive("chunk_size"))?;
        Ok(Self {
            chunk_size,
            max_boundary_read_ahead: MAX_BOUNDARY_READ_AHEAD,
            part_overlap: DEFAULT_PART_OVERLAP,
            complete_target_bytes: None,
        })
    }

    /// Selects bounded complete-target assembly with an inclusive byte ceiling.
    ///
    /// The source emits one fragment only after clean EOF. An over-limit target,
    /// read error, zero-progress read, or cancellation emits no target fragment.
    /// MIME eligibility uses the first [`COMPLETE_MIME_WINDOW`] bytes, assembled
    /// independently of short reads, or the whole shorter target. The byte
    /// ceiling applies before MIME classification. Cancellation cannot interrupt
    /// a blocking reader call. This source ceiling does not bound engine memory;
    /// callers should also install finite [`crate::SourceBudget`] limits.
    ///
    /// # Errors
    ///
    /// Returns [`SourceConfigError`] when `maximum` is zero.
    pub fn complete(maximum: usize) -> Result<Self, SourceConfigError> {
        let maximum = NonZeroUsize::new(maximum)
            .ok_or_else(|| SourceConfigError::positive("complete_target_bytes"))?;
        Ok(Self {
            complete_target_bytes: Some(maximum),
            ..Self::default()
        })
    }

    /// Returns the complete-target byte ceiling, or `None` for chunked fragments.
    #[must_use]
    pub const fn complete_target_bytes(self) -> Option<usize> {
        match self.complete_target_bytes {
            Some(maximum) => Some(maximum.get()),
            None => None,
        }
    }

    /// Returns the exact nominal chunk size.
    #[must_use]
    pub const fn chunk_size(self) -> usize {
        self.chunk_size.get()
    }

    /// Sets the maximum bytes that a fragment holds past the chunk size while
    /// it seeks a blank line. A fragment is never longer than the chunk size
    /// plus this value.
    #[must_use]
    pub const fn max_boundary_read_ahead(mut self, maximum: usize) -> Self {
        self.max_boundary_read_ahead = maximum;
        self
    }

    /// Sets how many bytes at the end of a fragment the next fragment of the
    /// same input repeats, at most half the chunk size. The repeat starts
    /// after the first line feed in these bytes, or at their start when they
    /// hold none. The engine reports a finding that starts in the repeated
    /// bytes only from the later fragment; see
    /// [`Fragment::continued_bytes`]. 0 turns the overlap off.
    #[must_use]
    pub const fn part_overlap(mut self, bytes: usize) -> Self {
        self.part_overlap = bytes;
        self
    }

    /// Returns the part overlap that [`Self::part_overlap`] set.
    #[must_use]
    pub const fn overlap(self) -> usize {
        self.part_overlap
    }
}

impl Default for FileOptions {
    fn default() -> Self {
        Self {
            chunk_size: const { NonZeroUsize::new(DEFAULT_CHUNK_SIZE).unwrap() },
            max_boundary_read_ahead: MAX_BOUNDARY_READ_AHEAD,
            part_overlap: DEFAULT_PART_OVERLAP,
            complete_target_bytes: None,
        }
    }
}

/// One safe, synchronous reader-backed file source.
///
/// Without [`FileOptions::complete`], the source splits its input into
/// fragments. Where a fragment ends depends only on the bytes of the input,
/// not on how many bytes each read returns:
///
/// - A fragment starts where the fragment before it ended and takes
///   [`FileOptions::chunk_size`] bytes. It ends there when the input ends
///   within these bytes, or when they end with a blank line.
/// - Otherwise the fragment takes up to
///   [`FileOptions::max_boundary_read_ahead`] more bytes. It ends after the
///   first blank line that the search finds in them, or at the end of the
///   input.
/// - When the fragment reaches that size without a blank line, it ends after
///   its last line feed, and the bytes after that line feed start the next
///   fragment. A fragment without a line feed is emitted whole, so only a
///   line that is longer than a fragment is cut.
///
/// A blank line is two line feeds with only spaces, tabs and carriage returns
/// between them. The search starts at the last of the chunk-size bytes and
/// ends with the second line feed.
///
/// A read error, or a read without bytes before the end of the input, ends
/// the input. A fragment that still needs bytes is then not emitted: an empty
/// fragment at line 0 carries the issue.
pub struct FileSource {
    reader: ChunkReader<Box<dyn SourceReader>>,
    target: FileTarget,
    complete_consumed: bool,
}

/// Paths, options and fragment fields of one scanned file.
pub(crate) struct FileTarget {
    physical_path: PathBuf,
    logical_path: LogicalPath,
    symlink_path: Option<PathBuf>,
    options: FileOptions,
    /// Line feeds in the input before the first byte read, for content that
    /// starts inside an input, such as data after an archive.
    line_offset: usize,
    #[cfg(feature = "archives")]
    commit: Option<std::sync::Arc<crate::commit::FragmentCommit>>,
}

impl FileTarget {
    fn new(physical_path: PathBuf, options: FileOptions) -> Self {
        let logical_path = LogicalPath::from_native(&physical_path);
        Self {
            physical_path,
            logical_path,
            symlink_path: None,
            options,
            line_offset: 0,
            #[cfg(feature = "archives")]
            commit: None,
        }
    }

    /// Describes one archive member or decoded stream.
    #[cfg(feature = "archives")]
    pub(crate) fn member(
        physical_path: &Path,
        logical_path: &LogicalPath,
        symlink_path: Option<&PathBuf>,
        options: FileOptions,
        commit: Option<&std::sync::Arc<crate::commit::FragmentCommit>>,
    ) -> Self {
        Self {
            physical_path: physical_path.to_path_buf(),
            logical_path: logical_path.clone(),
            symlink_path: symlink_path.cloned(),
            options,
            line_offset: 0,
            commit: commit.cloned(),
        }
    }

    /// Counts lines from after `line_offset` line feeds of the input.
    #[cfg(feature = "archives")]
    pub(crate) const fn after_lines(mut self, line_offset: usize) -> Self {
        self.line_offset = line_offset;
        self
    }

    fn issue(
        &self,
        stage: SourceStage,
        kind: SourceIssueKind,
        message: impl Into<String>,
    ) -> SourceIssue {
        SourceIssue::new(stage, kind, Some(self.physical_path.clone()), message)
    }

    fn fragment(&self, bytes: Vec<u8>, start_line: usize, continued: usize) -> Fragment {
        let mut builder = Fragment::builder(bytes)
            .file_path(self.logical_path.normalized().clone())
            .start_line(start_line.saturating_add(self.line_offset))
            .continued_bytes(continued);
        if let Some(original) = self.logical_path.windows_original() {
            builder = builder.windows_file_path(original.clone());
        }
        if let Some(symlink) = &self.symlink_path {
            builder = builder.symlink_file(LogicalPath::from_native(symlink).normalized().clone());
        }
        self.with_commit(builder).build()
    }

    /// The empty fragment that reports a read error. It starts at line 0,
    /// as the recorded source corpus expects.
    fn error_fragment(&self) -> Fragment {
        let path = self
            .logical_path
            .windows_original()
            .unwrap_or_else(|| self.logical_path.normalized());
        self.with_commit(
            Fragment::builder(Vec::<u8>::new())
                .file_path(path.clone())
                .start_line(0),
        )
        .build()
    }

    #[cfg(feature = "archives")]
    fn with_commit(
        &self,
        builder: rustleaks_core::model::FragmentBuilder,
    ) -> rustleaks_core::model::FragmentBuilder {
        match &self.commit {
            Some(commit) => commit.apply(builder),
            None => builder,
        }
    }

    #[cfg(not(feature = "archives"))]
    #[expect(
        clippy::unused_self,
        reason = "matches the archive build, which reads the commit"
    )]
    const fn with_commit(
        &self,
        builder: rustleaks_core::model::FragmentBuilder,
    ) -> rustleaks_core::model::FragmentBuilder {
        builder
    }

    fn terminal(&self, stage: SourceStage, message: impl Into<String>) -> SourceError {
        SourceError::terminal(stage, Some(self.physical_path.clone()), message)
    }
}

impl FileSource {
    /// Creates a file source from a standard Rust reader using default options.
    #[must_use]
    pub fn new<R>(reader: R, path: impl Into<PathBuf>) -> Self
    where
        R: Read + Send + 'static,
    {
        Self::with_options(reader, path, FileOptions::default())
    }

    /// Creates a file source from a standard reader and validated options.
    #[must_use]
    pub fn with_options<R>(reader: R, path: impl Into<PathBuf>, options: FileOptions) -> Self
    where
        R: Read + Send + 'static,
    {
        Self::from_source_reader(Box::new(StandardReader(reader)), path, options)
    }

    /// Creates a source from a [`SourceReader`].
    #[must_use]
    pub fn from_source_reader(
        reader: Box<dyn SourceReader>,
        path: impl Into<PathBuf>,
        options: FileOptions,
    ) -> Self {
        Self {
            reader: ChunkReader::new(reader),
            target: FileTarget::new(path.into(), options),
            complete_consumed: false,
        }
    }

    /// Records the discovered symlink alias while retaining the target path as
    /// the fragment's file path.
    #[must_use]
    pub(crate) fn with_symlink_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.target.symlink_path = Some(path.into());
        self
    }
}

impl Source for FileSource {
    fn visit(
        &mut self,
        cancellation: &dyn Cancellation,
        emit: &mut dyn FnMut(SourceEvent) -> Result<SourceControl, CallbackError>,
    ) -> Result<SourceControl, SourceError> {
        self.visit_with_buffer(&mut Vec::new(), cancellation, emit)
    }
}

impl FileSource {
    /// Visits the file using a read buffer retained by the caller.
    ///
    /// Sources that visit many files keep one buffer across them. It holds
    /// the chunk size, and grows once to the chunk size plus the read-ahead
    /// when a fragment first reads ahead. The buffer is replaced and zeroed
    /// only when its length is neither of the two, so callers must pass
    /// readers that do not inspect the supplied bytes.
    pub(crate) fn visit_with_buffer(
        &mut self,
        buffer: &mut Vec<u8>,
        cancellation: &dyn Cancellation,
        emit: &mut dyn FnMut(SourceEvent) -> Result<SourceControl, CallbackError>,
    ) -> Result<SourceControl, SourceError> {
        if let Some(maximum) = self.target.options.complete_target_bytes() {
            if self.complete_consumed {
                return Err(self
                    .target
                    .terminal(SourceStage::Read, "complete source was already consumed"));
            }
            self.complete_consumed = true;
            return visit_complete(
                &self.target,
                &mut self.reader.inner,
                maximum,
                cancellation,
                emit,
            );
        }
        visit_chunked(&self.target, &mut self.reader, buffer, cancellation, emit)
    }
}

/// Scans one borrowed reader, such as an archive member, as one file.
///
/// Chunked fragments follow the rules of [`FileSource`], so a reader that
/// returns the same bytes gives the same fragments, whatever its read sizes.
#[cfg(feature = "archives")]
pub(crate) fn visit_borrowed(
    reader: &mut dyn Read,
    target: &FileTarget,
    buffer: &mut Vec<u8>,
    cancellation: &dyn Cancellation,
    emit: &mut dyn FnMut(SourceEvent) -> Result<SourceControl, CallbackError>,
) -> Result<SourceControl, SourceError> {
    let mut reader = ChunkReader::new(BorrowedReader(reader));
    if let Some(maximum) = target.options.complete_target_bytes() {
        return visit_complete(target, &mut reader.inner, maximum, cancellation, emit);
    }
    visit_chunked(target, &mut reader, buffer, cancellation, emit)
}

fn visit_chunked<I: RawSource>(
    target: &FileTarget,
    reader: &mut ChunkReader<I>,
    buffer: &mut Vec<u8>,
    cancellation: &dyn Cancellation,
    emit: &mut dyn FnMut(SourceEvent) -> Result<SourceControl, CallbackError>,
) -> Result<SourceControl, SourceError> {
    let chunk_size = target.options.chunk_size();
    let limit = chunk_size.saturating_add(target.options.max_boundary_read_ahead);
    if buffer.len() != chunk_size && buffer.len() != limit {
        *buffer = allocate_buffer(chunk_size, &target.physical_path)?;
    }
    let mut chunker = Chunker {
        target,
        reader,
        buffer,
        chunk_size,
        limit,
        held: 0,
        total_lines: 0,
    };
    let result = match chunker.restore() {
        Ok(()) => chunker.visit(cancellation, emit),
        Err(error) => Err(error),
    };
    chunker.keep_unread();
    result
}

/// The fragments of one file, assembled in the read buffer.
///
/// [`FileSource`] documents where a fragment ends. Each fragment is built at
/// the front of the buffer. The bytes that follow its end stay in the buffer
/// and move to the front for the next fragment, so they count toward its
/// chunk size and no fragment is longer than `limit`.
struct Chunker<'a, I> {
    target: &'a FileTarget,
    reader: &'a mut ChunkReader<I>,
    /// `chunk_size` bytes long, or `limit` bytes once a fragment read ahead.
    buffer: &'a mut Vec<u8>,
    chunk_size: usize,
    /// The chunk size plus the read-ahead: the most bytes of one fragment.
    limit: usize,
    /// Bytes at the front of `buffer` that are read and not emitted.
    held: usize,
    total_lines: usize,
}

impl<I: RawSource> Chunker<'_, I> {
    fn visit(
        &mut self,
        cancellation: &dyn Cancellation,
        emit: &mut dyn FnMut(SourceEvent) -> Result<SourceControl, CallbackError>,
    ) -> Result<SourceControl, SourceError> {
        loop {
            if cancellation.is_cancelled() {
                return Err(SourceError::Cancelled);
            }

            // Short reads are read again, so the bytes of a fragment do not
            // depend on how the reader delivers them.
            let mut stalled = false;
            while self.held < self.chunk_size && self.reader.ended.is_none() && !stalled {
                match self.read(self.chunk_size, cancellation)? {
                    Some(count) => stalled = count == 0 && self.reader.ended.is_none(),
                    None if self.held == 0 => {
                        return emit_event(SourceEvent::Issue(self.overreported()), emit);
                    }
                    None => return self.emit_failure(self.overreported(), emit),
                }
            }
            if self.held < self.chunk_size {
                return self.finish(stalled, emit);
            }

            if self.skips_binary(self.chunk_size) {
                return Ok(SourceControl::Continue);
            }
            let end = match self.find_end(cancellation)? {
                Ok(end) => end,
                Err(issue) => return self.emit_failure(issue, emit),
            };
            // A fragment that holds the rest of an ended input has no next
            // fragment to repeat its end.
            let more = end < self.held || self.reader.ended.is_none();
            if self.emit_fragment(end, more, None, emit)? == SourceControl::Stop {
                return Ok(SourceControl::Stop);
            }
        }
    }

    /// Checks cancellation, then reads once into the buffer after the held
    /// bytes, up to `end` held bytes. Returns the byte count, or `None` when
    /// the reader reports more bytes than it had room for.
    fn read(
        &mut self,
        end: usize,
        cancellation: &dyn Cancellation,
    ) -> Result<Option<usize>, SourceError> {
        if cancellation.is_cancelled() {
            return Err(SourceError::Cancelled);
        }
        let room = &mut self.buffer[self.held..end];
        let capacity = room.len();
        let outcome = self.reader.inner.read_source(room);
        if outcome.count > capacity {
            return Ok(None);
        }
        self.held += outcome.count;
        if !matches!(outcome.status, ReadStatus::Continue) {
            self.reader.ended = Some(outcome.status);
        }
        Ok(Some(outcome.count))
    }

    /// Checks the start of the input for a binary format, in the first
    /// `length` held bytes. Only the first fragment of an input is checked.
    /// A binary input ends here: its bytes are not emitted or read further.
    fn skips_binary(&mut self, length: usize) -> bool {
        if !std::mem::take(&mut self.reader.at_start)
            || !mime::is_application(&self.buffer[..length])
        {
            return false;
        }
        self.held = 0;
        self.reader.ended = Some(ReadStatus::Eof);
        true
    }

    fn overreported(&self) -> SourceIssue {
        self.target.issue(
            SourceStage::Limit,
            SourceIssueKind::Limit,
            "reader returned more bytes than the supplied buffer",
        )
    }

    /// Handles the bytes of an input that ended before a full chunk.
    ///
    /// At the end of the input they are the last fragment. After a read
    /// error, or after a read without bytes (`stalled`), they are a fragment
    /// that still needed bytes, as in a failed read-ahead: the issue comes
    /// with an empty fragment and the bytes are not emitted. Bytes that end
    /// with a blank line need no more bytes and are emitted, with the read
    /// error when there is one.
    fn finish(
        &mut self,
        stalled: bool,
        emit: &mut dyn FnMut(SourceEvent) -> Result<SourceControl, CallbackError>,
    ) -> Result<SourceControl, SourceError> {
        let error = match &self.reader.ended {
            Some(ReadStatus::Error { message, .. }) => Some(message.clone()),
            _ => None,
        };
        if error.is_some() {
            self.reader.ended = None;
        }
        let read_issue = |target: &FileTarget, message: String| {
            target.issue(SourceStage::Read, SourceIssueKind::Read, message)
        };
        if self.held == 0 {
            return match error {
                Some(message) => self.emit_failure(read_issue(self.target, message), emit),
                None => Ok(SourceControl::Continue),
            };
        }
        if self.skips_binary(self.held) {
            return Ok(SourceControl::Continue);
        }
        let ended = error.is_none() && !stalled;
        if ended || suffix_is_safe(&self.buffer[..self.held]) {
            let issue = error.map(|message| read_issue(self.target, message));
            return self.emit_fragment(self.held, false, issue, emit);
        }
        let message = error.unwrap_or_else(|| NO_PROGRESS.to_owned());
        self.emit_failure(self.boundary_issue(message), emit)
    }

    fn boundary_issue(&self, message: impl Into<String>) -> SourceIssue {
        self.target.issue(
            SourceStage::BoundaryRead,
            SourceIssueKind::BoundaryRead,
            message,
        )
    }

    /// Reports an issue with the empty fragment, without the held bytes.
    fn emit_failure(
        &mut self,
        issue: SourceIssue,
        emit: &mut dyn FnMut(SourceEvent) -> Result<SourceControl, CallbackError>,
    ) -> Result<SourceControl, SourceError> {
        self.held = 0;
        emit_event(
            SourceEvent::Fragment {
                fragment: Box::new(self.target.error_fragment()),
                issue: Some(issue),
            },
            emit,
        )
    }

    /// Finds where the fragment at the front of the buffer ends, reading
    /// ahead as far as needed. The buffer holds at least the chunk size.
    ///
    /// The inner error is the issue of a read-ahead that failed.
    fn find_end(
        &mut self,
        cancellation: &dyn Cancellation,
    ) -> Result<Result<usize, SourceIssue>, SourceError> {
        if suffix_is_safe(&self.buffer[..self.chunk_size]) {
            return Ok(Ok(self.chunk_size));
        }
        let mut newline_count = u8::from(self.buffer[self.chunk_size - 1] == b'\n');
        let mut scanned = self.chunk_size;
        loop {
            let (count, found) =
                scan_boundary(&self.buffer[scanned..self.held], &mut newline_count);
            scanned += count;
            if found {
                return Ok(Ok(scanned));
            }
            if self.held >= self.limit {
                // No blank line: end after the last line feed, and leave the
                // rest of that line for the next fragment. A fragment
                // without a line feed is one long line and is cut here.
                let held = &self.buffer[..self.held];
                return Ok(Ok(
                    memchr::memrchr(b'\n', held).map_or(self.held, |lf| lf + 1)
                ));
            }
            match &self.reader.ended {
                Some(ReadStatus::Error { message, .. }) => {
                    let issue = self.boundary_issue(message);
                    self.reader.ended = None;
                    return Ok(Err(issue));
                }
                Some(_) => return Ok(Ok(self.held)),
                None => {}
            }
            self.grow()?;
            match self.read(self.limit, cancellation)? {
                Some(0) if self.reader.ended.is_none() => {
                    return Ok(Err(self.boundary_issue(NO_PROGRESS)));
                }
                Some(_) => {}
                None => return Ok(Err(self.overreported())),
            }
        }
    }

    /// Makes the buffer hold a whole fragment with its read-ahead.
    fn grow(&mut self) -> Result<(), SourceError> {
        let missing = self.limit - self.buffer.len();
        if missing > 0 {
            self.buffer
                .try_reserve_exact(missing)
                .map_err(|error| fragment_allocation_error(&self.target.physical_path, &error))?;
            self.buffer.resize(self.limit, 0);
        }
        Ok(())
    }

    /// Emits the first `end` held bytes as one fragment and moves the rest
    /// to the front of the buffer. When `more` input may follow, the next
    /// fragment repeats the end of this one; see [`FileOptions::part_overlap`].
    fn emit_fragment(
        &mut self,
        end: usize,
        more: bool,
        issue: Option<SourceIssue>,
        emit: &mut dyn FnMut(SourceEvent) -> Result<SourceControl, CallbackError>,
    ) -> Result<SourceControl, SourceError> {
        let carried = self.reader.carried;
        let next = if more {
            let next = repeat_start(
                &self.buffer[..end],
                self.target.options.overlap().min(self.chunk_size / 2),
                self.reader.run_phase,
            );
            // Bytes that this fragment repeated stay out of the next repeat.
            next.max(carried).min(end)
        } else {
            end
        };
        self.reader.run_phase = run_phase_at(&self.buffer[..end], next, self.reader.run_phase);
        self.reader.carried = if next < end {
            end - next
        } else {
            carried.saturating_sub(end)
        };
        let start_line = self.total_lines.checked_add(1).ok_or_else(|| {
            self.target
                .terminal(SourceStage::Limit, "fragment start line overflow")
        })?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(end)
            .map_err(|error| fragment_allocation_error(&self.target.physical_path, &error))?;
        bytes.extend_from_slice(&self.buffer[..end]);
        self.total_lines = self
            .total_lines
            .checked_add(count_lf(&bytes[..next]))
            .ok_or_else(|| {
                self.target
                    .terminal(SourceStage::Limit, "line count overflow")
            })?;
        self.buffer.copy_within(next..self.held, 0);
        self.held -= next;
        let fragment = Box::new(self.target.fragment(bytes, start_line, end - next));
        emit_event(SourceEvent::Fragment { fragment, issue }, emit)
    }

    /// Starts with the bytes that an earlier visit read and did not emit.
    fn restore(&mut self) -> Result<(), SourceError> {
        if self.reader.unread.len() > self.buffer.len() {
            self.grow()?;
        }
        let unread = std::mem::take(&mut self.reader.unread);
        self.buffer[..unread.len()].copy_from_slice(&unread);
        self.held = unread.len();
        Ok(())
    }

    /// Keeps the bytes that this visit read and did not emit.
    fn keep_unread(&mut self) {
        self.reader
            .unread
            .extend_from_slice(&self.buffer[..self.held]);
    }
}

fn visit_complete<I: RawSource>(
    target: &FileTarget,
    reader: &mut I,
    maximum: usize,
    cancellation: &dyn Cancellation,
    emit: &mut dyn FnMut(SourceEvent) -> Result<SourceControl, CallbackError>,
) -> Result<SourceControl, SourceError> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 8_192];
    loop {
        if cancellation.is_cancelled() {
            return Err(SourceError::Cancelled);
        }
        // At most cap + 1 bytes are consumed, to tell an exact-cap target
        // from a longer one.
        let requested = maximum
            .saturating_sub(bytes.len())
            .saturating_add(1)
            .min(buffer.len());
        let outcome = reader.read_source(&mut buffer[..requested]);
        if cancellation.is_cancelled() {
            return Err(SourceError::Cancelled);
        }
        if outcome.count > requested {
            return Err(target.terminal(
                SourceStage::Limit,
                "reader returned more bytes than the supplied buffer",
            ));
        }
        if let ReadStatus::Error { message, .. } = outcome.status {
            return Err(target.terminal(SourceStage::Read, message));
        }
        if outcome.count > maximum - bytes.len() {
            return Err(target.terminal(
                SourceStage::Limit,
                "complete target exceeds maximum source bytes",
            ));
        }
        let needed = bytes.len() + outcome.count;
        if needed > bytes.capacity() {
            let capacity = bytes.capacity().saturating_mul(2).max(needed).min(maximum);
            bytes
                .try_reserve_exact(capacity - bytes.len())
                .map_err(|error| {
                    target.terminal(
                        SourceStage::Limit,
                        format!("could not allocate complete target: {error}"),
                    )
                })?;
        }
        bytes.extend_from_slice(&buffer[..outcome.count]);
        if matches!(outcome.status, ReadStatus::Eof) {
            let prefix = &bytes[..bytes.len().min(COMPLETE_MIME_WINDOW)];
            if mime::is_application(prefix) {
                return Ok(SourceControl::Continue);
            }
            return emit_event(SourceEvent::fragment(target.fragment(bytes, 1, 0)), emit);
        }
        if outcome.count == 0 {
            return Err(target.terminal(
                SourceStage::Read,
                "complete-target reader made no progress before EOF",
            ));
        }
    }
}

/// The issue message for a read that returns no bytes before the end of the
/// input, while a fragment still needs bytes.
const NO_PROGRESS: &str = "reader made no progress during boundary read";

fn allocate_buffer(size: usize, path: &Path) -> Result<Vec<u8>, SourceError> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(size).map_err(|error| {
        SourceError::terminal(
            SourceStage::Limit,
            Some(path.to_path_buf()),
            format!("could not allocate nominal chunk buffer: {error}"),
        )
    })?;
    buffer.resize(size, 0);
    Ok(buffer)
}

fn fragment_allocation_error(path: &Path, error: &TryReserveError) -> SourceError {
    SourceError::terminal(
        SourceStage::Limit,
        Some(path.to_path_buf()),
        format!("could not allocate fragment buffer: {error}"),
    )
}

/// Returns how many bytes of `window` were searched and whether they end at
/// a safe boundary: the second of two line feeds with only spaces, tabs and
/// carriage returns between them.
///
/// `newline_count` is 1 when the bytes searched before `window` end with a
/// line feed and such whitespace, and 0 otherwise. It carries that state to
/// the next window. Line feeds are found with `memchr`, so a part with long
/// lines costs little to search.
fn scan_boundary(window: &[u8], newline_count: &mut u8) -> (usize, bool) {
    let mut index = 0;
    loop {
        if *newline_count > 0 {
            while let Some(&byte) = window.get(index) {
                index += 1;
                if byte == b'\n' {
                    return (index, true);
                }
                if !is_boundary_whitespace(byte) {
                    *newline_count = 0;
                    break;
                }
            }
            if *newline_count > 0 {
                return (window.len(), false);
            }
        }
        match memchr::memchr(b'\n', &window[index..]) {
            Some(offset) => {
                index += offset + 1;
                *newline_count = 1;
            }
            None => return (window.len(), false),
        }
    }
}

fn suffix_is_safe(bytes: &[u8]) -> bool {
    if !bytes.last().copied().is_some_and(is_boundary_whitespace) {
        return false;
    }
    let mut newlines = 0_u8;
    for byte in bytes.iter().rev().copied() {
        if byte == b'\n' {
            newlines += 1;
            if newlines >= 2 {
                return true;
            }
        } else if !is_boundary_whitespace(byte) {
            break;
        }
    }
    false
}

const fn is_boundary_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn count_lf(bytes: &[u8]) -> usize {
    memchr::memchr_iter(b'\n', bytes).count()
}

/// Whether `byte` can be part of a run of standard or URL-safe Base64.
const fn base64_run_byte(byte: u8) -> bool {
    matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'-' | b'_')
}

/// Where `offset` of `fragment` is in its run of Base64 characters, modulo
/// 4, when the fragment starts `start_phase` characters into a run.
fn run_phase_at(fragment: &[u8], offset: usize, start_phase: usize) -> usize {
    let offset = offset.min(fragment.len());
    if offset < fragment.len() && !base64_run_byte(fragment[offset]) {
        return 0;
    }
    match fragment[..offset]
        .iter()
        .rposition(|byte| !base64_run_byte(*byte))
    {
        Some(before) => (offset - before - 1) % 4,
        None => (offset + start_phase) % 4,
    }
}

/// Where the fragment after `fragment` starts, so that it repeats at most
/// `overlap` of its last bytes: after the first line feed in them, or at
/// their start when they hold none. A start inside a line moves forward to
/// a multiple of 4 characters into its Base64 run, so that the next fragment
/// decodes the run as this one does; `start_phase` is where the fragment
/// starts in a run. A fragment that ends with a line longer than `overlap`
/// is not repeated, because no secret that starts before that line can
/// reach past it, and neither is a repeat of only spaces, tabs, carriage
/// returns and line feeds, such as the end of a blank line.
fn repeat_start(fragment: &[u8], overlap: usize, start_phase: usize) -> usize {
    let end = fragment.len();
    let window = end - overlap.min(end.saturating_sub(1));
    if window >= end {
        return end;
    }
    let start = match memchr::memchr(b'\n', &fragment[window..]) {
        Some(index) => window + index + 1,
        None => {
            let phase = run_phase_at(fragment, window, start_phase);
            window + (4 - phase) % 4
        }
    };
    if start >= end {
        return end;
    }
    if fragment[start..]
        .iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return end;
    }
    start
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::CancellationToken;

    struct OverreportingReader;

    impl SourceReader for OverreportingReader {
        fn read_source(&mut self, buffer: &mut [u8]) -> ReadOutcome {
            ReadOutcome::new(buffer.len().saturating_add(1), ReadStatus::Continue)
        }
    }

    fn fragments(mut source: FileSource) -> Vec<Fragment> {
        let mut result = Vec::new();
        source
            .visit(&CancellationToken::new(), &mut |event| {
                if let SourceEvent::Fragment { fragment, .. } = event {
                    result.push(*fragment);
                }
                Ok(SourceControl::Continue)
            })
            .expect("source visit succeeds");
        result
    }

    /// The bytes and start line of each fragment of `input`.
    fn split(input: &[u8], options: FileOptions) -> Vec<(Vec<u8>, usize)> {
        fragments(FileSource::with_options(
            io::Cursor::new(input.to_vec()),
            "input",
            options,
        ))
        .iter()
        .map(|fragment| {
            (
                fragment.content().as_bytes().to_vec(),
                fragment.start_line(),
            )
        })
        .collect()
    }

    fn options(chunk_size: usize, read_ahead: usize) -> FileOptions {
        FileOptions::new(chunk_size)
            .expect("positive")
            .part_overlap(0)
            .max_boundary_read_ahead(read_ahead)
    }

    fn part(bytes: &[u8], start_line: usize) -> (Vec<u8>, usize) {
        (bytes.to_vec(), start_line)
    }

    #[test]
    fn boundary_cases_match_expected_bytes() {
        let cases = [
            (
                b"abc\n\ndefghijklmnop\n\nqrstuvwxyz".as_slice(),
                b"abc\n\n".as_slice(),
            ),
            (
                b"a\r\n\r\nbcdefghijklmnop\n".as_slice(),
                b"a\r\n\r\n".as_slice(),
            ),
            (
                b"abcdefg\nhijklmnop\n\nqrstuvwxyz".as_slice(),
                b"abcdefg\nhijklmnop\n\n".as_slice(),
            ),
            (
                b"abcdefg\nhijklmnop\n\t  \t\nqrstuvwxyz".as_slice(),
                b"abcdefg\nhijklmnop\n\t  \t\n".as_slice(),
            ),
        ];
        for (input, expected) in cases {
            let options = FileOptions::new(5).expect("positive").part_overlap(0);
            let actual = fragments(FileSource::with_options(input, "input", options));
            assert_eq!(actual[0].content().as_bytes(), expected);
        }
    }

    #[test]
    fn a_fragment_without_a_blank_line_ends_after_its_last_line_feed() {
        // Chunk size 8 and read-ahead 4, so a fragment holds at most 12
        // bytes. The first 12 bytes are "ab\ncdefgh\nij": no blank line, and
        // the last line feed is byte 9, so the fragment is 10 bytes and "ij"
        // starts the next one. That one holds "ijklmnopqrst", 12 bytes of one
        // line, and is cut there. The input then ends inside the chunk size.
        assert_eq!(
            split(b"ab\ncdefgh\nijklmnopqrstuv\nwx", options(8, 4)),
            [
                part(b"ab\ncdefgh\n", 1),
                part(b"ijklmnopqrst", 3),
                part(b"uv\nwx", 3),
            ]
        );
    }

    #[test]
    fn carried_bytes_count_toward_the_chunk_size() {
        // Chunk size 8, read-ahead 4. The first fragment ends after byte 5,
        // the last line feed of "abcde\nfghijk", and carries "fghijk". The
        // second takes only two new bytes to reach the chunk size, then four
        // of read-ahead: "fghijklm" and "n\nop". It ends after its line feed.
        assert_eq!(
            split(b"abcde\nfghijklmn\nopqrstuvwxyz", options(8, 4)),
            [
                part(b"abcde\n", 1),
                part(b"fghijklmn\n", 2),
                part(b"opqrstuvwxyz", 3),
            ]
        );
    }

    /// The blank line search, one byte at a time.
    fn scan_bytes(window: &[u8], newline_count: &mut u8) -> (usize, bool) {
        for (index, byte) in window.iter().copied().enumerate() {
            if byte == b'\n' {
                *newline_count += 1;
                if *newline_count >= 2 {
                    return (index + 1, true);
                }
            } else if !is_boundary_whitespace(byte) {
                *newline_count = 0;
            }
        }
        (window.len(), false)
    }

    #[test]
    fn blank_line_search_matches_a_byte_by_byte_search_across_windows() {
        let alphabet = b"\n \t\rx";
        let mut state = 0x9e37_79b9_u32;
        let mut next = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as usize % bound
        };
        let mut checked = 0;
        for length in 0..40 {
            for _ in 0..200 {
                let window = (0..length)
                    .map(|_| alphabet[next(alphabet.len())])
                    .collect::<Vec<_>>();
                for start in [0_u8, 1] {
                    let mut expected_count = start;
                    let expected = scan_bytes(&window, &mut expected_count);
                    let mut count = start;
                    assert_eq!(scan_boundary(&window, &mut count), expected, "{window:?}");
                    // The search ends at a blank line, so only the state of a
                    // search that found none is used again.
                    if !expected.1 {
                        assert_eq!(count, expected_count, "{window:?}");
                    }
                    // The state carries across a split, as when the search
                    // continues after a read.
                    for split in 0..=window.len() {
                        let mut count = start;
                        let (first, found) = scan_boundary(&window[..split], &mut count);
                        let result = if found {
                            (first, true)
                        } else {
                            let (rest, found) = scan_boundary(&window[split..], &mut count);
                            (split + rest, found)
                        };
                        assert_eq!(result, expected, "{window:?} split at {split}");
                        if !result.1 {
                            assert_eq!(count, expected_count, "{window:?} split at {split}");
                        }
                        checked += 1;
                    }
                }
            }
        }
        assert!(checked > 100_000);
    }

    #[test]
    fn crlf_and_lone_lf_both_end_a_fragment_after_the_lf() {
        // The first 12 bytes are "ab\r\ncdef\r\ngh": the fragment ends after
        // the LF of the second CRLF and keeps its CR. A CR alone is not a
        // line break: "ab\rcdefgh\rij" has no LF and is cut at 12 bytes.
        assert_eq!(
            split(b"ab\r\ncdef\r\nghij\r\nkl", options(8, 4)),
            [part(b"ab\r\ncdef\r\n", 1), part(b"ghij\r\nkl", 3)]
        );
        assert_eq!(
            split(b"ab\ncdef\r\nghij\nkl", options(8, 4)),
            [part(b"ab\ncdef\r\n", 1), part(b"ghij\nkl", 3)]
        );
        assert_eq!(
            split(b"ab\rcdefgh\rijkl", options(8, 4)),
            [part(b"ab\rcdefgh\rij", 1), part(b"kl", 1)]
        );
        // The cut of a line that is longer than a fragment can fall between
        // a CR and its LF: the first 12 bytes end with the CR.
        assert_eq!(
            split(b"abcdefghijk\r\nlm", options(8, 4)),
            [part(b"abcdefghijk\r", 1), part(b"\nlm", 1)]
        );
    }

    #[test]
    fn a_blank_line_ends_a_fragment_only_where_the_search_sees_both_line_feeds() {
        // The 8 chunk bytes end with a blank line and one space of the next
        // line. The fragment ends there, so the next one starts inside a
        // line, after that space.
        assert_eq!(
            split(b"abcde\n\n fghi\njkl", options(8, 4)),
            [part(b"abcde\n\n ", 1), part(b"fghi\njkl", 3)]
        );
        // The blank line "\n \n" has its first LF before the last chunk
        // byte and its second LF after the chunk. The search starts at the
        // last chunk byte, the space, and sees one LF. So the fragment ends
        // after its last LF, which here is that second LF.
        assert_eq!(
            split(b"abcdef\n \nghijklm", options(8, 4)),
            [part(b"abcdef\n \n", 1), part(b"ghijklm", 3)]
        );
        // The same blank line before a later blank line: the fragment goes
        // on to the later one.
        assert_eq!(
            split(b"abcdef\n \ng\n\nhi", options(8, 4)),
            [part(b"abcdef\n \ng\n\n", 1), part(b"hi", 5)]
        );
    }

    #[test]
    fn the_next_fragment_repeats_the_end_from_a_line_start() {
        // No line feed in the last 4 bytes: repeat them all.
        assert_eq!(repeat_start(b"abcdefgh", 4, 0), 4);
        // After the first line feed in the last 4 bytes.
        assert_eq!(repeat_start(b"abcd\nfgh", 4, 0), 5);
        assert_eq!(repeat_start(b"abc\nefgh", 4, 0), 8 - 4);
        // A fragment that ends with a line longer than the overlap is not
        // repeated, and neither is a repeat of only whitespace.
        assert_eq!(repeat_start(b"abcdefg\n", 4, 0), 8);
        assert_eq!(repeat_start(b"abcdef\n\n", 4, 0), 8);
        assert_eq!(repeat_start(b"abcd\n \t\r\n", 5, 0), 9);
        // No overlap, and never the whole fragment.
        assert_eq!(repeat_start(b"abcdefgh", 0, 0), 8);
        // Inside a line, the start moves forward to a multiple of 4
        // characters into its Base64 run, here the run after "k=" and a run
        // that started 1 character before the fragment.
        assert_eq!(repeat_start(b"k=ABCDEFGHIJKL", 5, 0), 10);
        assert_eq!(repeat_start(b"ABCDEFGH", 3, 1), 7);
        assert_eq!(repeat_start(b"ab", 4, 0), 2);
    }

    #[test]
    fn overlapping_fragments_repeat_whole_lines_and_mark_them() {
        // Lines of 10 bytes, chunk size 40 and no read-ahead: each fragment
        // ends after its last line feed and the next one repeats its last
        // line when the overlap is 15 bytes.
        let input = b"123456789\n".repeat(10);
        let options = FileOptions::new(40)
            .unwrap()
            .max_boundary_read_ahead(0)
            .part_overlap(15);
        let actual = fragments(FileSource::with_options(
            io::Cursor::new(input.clone()),
            "input",
            options,
        ));
        let seen = actual
            .iter()
            .map(|fragment| {
                (
                    fragment.content().len(),
                    fragment.start_line(),
                    fragment.continued_bytes(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(seen, [(40, 1, 10), (40, 4, 10), (40, 7, 10), (10, 10, 0)]);
        // Without the repeated bytes, the fragments are the input.
        let mut joined = Vec::new();
        for fragment in &actual {
            let content = fragment.content().as_bytes();
            joined.extend_from_slice(&content[..content.len() - fragment.continued_bytes()]);
        }
        assert_eq!(joined, input);
    }

    #[test]
    fn repeated_bytes_are_never_repeated_again() {
        // Short lines, then a line longer than a fragment: a fragment can end
        // inside the lines that it repeats. Each byte is still scanned at
        // most twice.
        let mut input = Vec::new();
        for _ in 0..3 {
            input.extend(b"a\n".repeat(4_095));
            input.extend(std::iter::repeat_n(b'x', 125_001));
        }
        let actual = fragments(FileSource::new(io::Cursor::new(input.clone()), "input"));
        let scanned: usize = actual.iter().map(|fragment| fragment.content().len()).sum();
        assert!(
            scanned <= 2 * input.len(),
            "{scanned} bytes for {}",
            input.len()
        );
        let mut rebuilt = Vec::new();
        for fragment in &actual {
            let content = fragment.content().as_bytes();
            rebuilt.extend_from_slice(&content[..content.len() - fragment.continued_bytes()]);
        }
        assert_eq!(rebuilt, input);
    }

    #[test]
    fn a_cut_long_line_is_repeated_from_the_overlap() {
        let input = vec![b'a'; 3 * 125_000 + 5];
        let actual = fragments(FileSource::new(io::Cursor::new(input), "input"));
        let seen = actual
            .iter()
            .map(|fragment| (fragment.content().len(), fragment.continued_bytes()))
            .collect::<Vec<_>>();
        let overlap = DEFAULT_PART_OVERLAP;
        let last = 3 * 125_000 + 5 - 3 * (125_000 - overlap);
        assert_eq!(
            seen,
            [
                (125_000, overlap),
                (125_000, overlap),
                (125_000, overlap),
                (last, 0)
            ]
        );
        assert!(actual.iter().all(|fragment| fragment.start_line() == 1));
    }

    #[test]
    fn regular_blank_lines_give_full_fragments() {
        // Each paragraph is "abcdef\n\n", 8 bytes. With chunk size 16 every
        // fragment is two paragraphs and ends with their blank line.
        let input = b"abcdef\n\n".repeat(7);
        let expected = (0..4)
            .map(|index| {
                let paragraphs = if index == 3 { 1 } else { 2 };
                (b"abcdef\n\n".repeat(paragraphs), 1 + 4 * index)
            })
            .collect::<Vec<_>>();
        assert_eq!(split(&input, options(16, 8)), expected);

        // With chunk size 12 the blank line comes during the read-ahead, and
        // the bytes read after it start the next fragment at full size:
        // 16, 16, 16 and the last 8 bytes.
        assert_eq!(split(&input, options(12, 8)), expected);
    }

    #[test]
    fn a_line_longer_than_a_fragment_is_cut_at_the_limit() {
        let input = vec![b'a'; 3 * 125_000 + 5];
        let actual = fragments(FileSource::with_options(
            io::Cursor::new(input),
            "input",
            FileOptions::default().part_overlap(0),
        ));
        assert_eq!(
            actual
                .iter()
                .map(|fragment| fragment.content().len())
                .collect::<Vec<_>>(),
            [125_000, 125_000, 125_000, 5]
        );
        assert!(actual.iter().all(|fragment| fragment.start_line() == 1));
    }

    #[test]
    fn only_lf_advances_start_line() {
        // The first fragment holds "a\r\n" and 25,000 bytes of the next
        // line. It ends after its only LF, and the long line follows whole.
        let mut input = b"a\r\n".to_vec();
        input.extend(std::iter::repeat_n(b'x', MAX_BOUNDARY_READ_AHEAD));
        input.push(b'c');
        let actual = split(
            &input,
            FileOptions::new(3).expect("positive").part_overlap(0),
        );
        assert_eq!(actual, [part(b"a\r\n", 1), part(&input[3..], 2)]);
    }

    #[test]
    fn only_the_start_of_an_input_is_checked_for_a_binary_format() {
        // An input that starts like a PDF file is skipped, whether it fills
        // a chunk or ends before one.
        assert_eq!(split(b"%PDF-1.7 text", options(8, 4)), []);
        assert_eq!(split(b"%PDF-1.7 text", options(64, 4)), []);
        // The same bytes at the start of a later fragment are scanned. The
        // input has no line feed, so its fragments are cut after 12 bytes.
        assert_eq!(
            split(b"xxxxxxxxxxxx%PDF-1.7 text", options(8, 4)),
            [
                part(b"xxxxxxxxxxxx", 1),
                part(b"%PDF-1.7 tex", 1),
                part(b"t", 1),
            ]
        );
    }

    #[test]
    fn unread_bytes_survive_a_buffer_that_cannot_grow() {
        // A reader that holds more unread bytes than the chunk size needs the
        // larger buffer. The read-ahead is too large to allocate, so the
        // visit fails, and the unread bytes stay with the reader.
        let target = FileTarget::new("input".into(), options(4, usize::MAX));
        let mut reader =
            ChunkReader::new(Box::new(StandardReader(io::empty())) as Box<dyn SourceReader>);
        reader.unread = b"unread bytes".to_vec();
        let mut buffer = Vec::new();
        let result = visit_chunked(
            &target,
            &mut reader,
            &mut buffer,
            &CancellationToken::new(),
            &mut |_| panic!("no event is expected"),
        );
        assert!(matches!(
            result,
            Err(SourceError::Terminal {
                stage: SourceStage::Limit,
                ..
            })
        ));
        assert_eq!(reader.unread, b"unread bytes");
    }

    #[test]
    fn an_overreported_count_is_a_limit_issue() {
        let mut source =
            FileSource::from_source_reader(Box::new(OverreportingReader), "input", options(1, 0));
        let mut issues = Vec::new();
        source
            .visit(&CancellationToken::new(), &mut |event| {
                if let SourceEvent::Issue(issue) = event {
                    issues.push(issue);
                }
                Ok(SourceControl::Continue)
            })
            .expect("overreport is a recoverable issue");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].stage(), SourceStage::Limit);
        assert_eq!(issues[0].kind(), SourceIssueKind::Limit);
    }

    /// What ended the input of a [`ScriptedReader`].
    #[derive(Clone, Debug, Eq, PartialEq)]
    enum End {
        Eof,
        Error(String),
        /// A read without bytes that was not the end of the input.
        NoBytes,
        Overreport,
    }

    /// What a [`ScriptedReader`] did: the bytes it delivered before the read
    /// that ended the input, and that end.
    #[derive(Debug, Default)]
    struct Delivery {
        end: Option<(usize, End)>,
        calls_after_end: usize,
    }

    /// Reader whose calls, statuses and cancellation are fully scripted.
    struct ScriptedReader {
        data: Vec<u8>,
        position: usize,
        plan: Vec<(usize, ScriptedStatus)>,
        call: usize,
        cancel_on_call: Option<usize>,
        token: CancellationToken,
        delivery: Arc<Mutex<Delivery>>,
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum ScriptedStatus {
        Normal,
        Error,
        Overreport,
    }

    impl ScriptedReader {
        fn end(&self, end: End) {
            self.delivery.lock().unwrap().end = Some((self.position, end));
        }
    }

    impl SourceReader for ScriptedReader {
        fn read_source(&mut self, buffer: &mut [u8]) -> ReadOutcome {
            let call = self.call;
            self.call += 1;
            if self.delivery.lock().unwrap().end.is_some() {
                self.delivery.lock().unwrap().calls_after_end += 1;
            }
            if self.cancel_on_call == Some(call) {
                self.token.cancel();
            }
            let (requested, status) = self
                .plan
                .get(call)
                .copied()
                .unwrap_or((buffer.len(), ScriptedStatus::Normal));
            if status == ScriptedStatus::Overreport {
                self.end(End::Overreport);
                return ReadOutcome::new(buffer.len() + 1, ReadStatus::Continue);
            }
            let count = requested
                .min(buffer.len())
                .min(self.data.len() - self.position);
            buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
            self.position += count;
            let status = if status == ScriptedStatus::Error {
                let message = format!("injected failure at call {call}");
                self.end(End::Error(message.clone()));
                ReadStatus::Error {
                    kind: io::ErrorKind::InvalidData,
                    message,
                }
            } else if self.position == self.data.len() {
                self.end(End::Eof);
                ReadStatus::Eof
            } else {
                if count == 0 {
                    self.end(End::NoBytes);
                }
                ReadStatus::Continue
            };
            ReadOutcome::new(count, status)
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Recorded {
        Fragment {
            content: Vec<u8>,
            start_line: usize,
            issue: Option<(SourceStage, SourceIssueKind, String)>,
        },
        Issue(SourceStage, SourceIssueKind, String),
    }

    fn issue_parts(issue: &SourceIssue) -> (SourceStage, SourceIssueKind, String) {
        (issue.stage(), issue.kind(), issue.message().to_owned())
    }

    fn visit_recording(
        source: &mut FileSource,
        cancellation: &dyn Cancellation,
    ) -> (Vec<Recorded>, Result<SourceControl, SourceError>) {
        let mut events = Vec::new();
        let result = source.visit(cancellation, &mut |event| {
            events.push(match event {
                SourceEvent::Fragment { fragment, issue } => Recorded::Fragment {
                    content: fragment.content().as_bytes().to_vec(),
                    start_line: fragment.start_line(),
                    issue: issue.as_ref().map(issue_parts),
                },
                SourceEvent::Issue(issue) => {
                    let (stage, kind, message) = issue_parts(&issue);
                    Recorded::Issue(stage, kind, message)
                }
            });
            Ok(SourceControl::Continue)
        });
        (events, result)
    }

    fn scripted_with(
        data: &[u8],
        plan: Vec<(usize, ScriptedStatus)>,
        cancel_on_call: Option<usize>,
        token: &CancellationToken,
        delivery: &Arc<Mutex<Delivery>>,
    ) -> Box<dyn SourceReader> {
        Box::new(ScriptedReader {
            data: data.to_vec(),
            position: 0,
            plan,
            call: 0,
            cancel_on_call,
            token: token.clone(),
            delivery: Arc::clone(delivery),
        })
    }

    fn scripted(
        data: &[u8],
        plan: Vec<(usize, ScriptedStatus)>,
        cancel_on_call: Option<usize>,
        token: &CancellationToken,
    ) -> Box<dyn SourceReader> {
        scripted_with(data, plan, cancel_on_call, token, &Arc::default())
    }

    fn fragment_bytes(content: &[u8], start_line: usize) -> Recorded {
        Recorded::Fragment {
            content: content.to_vec(),
            start_line,
            issue: None,
        }
    }

    #[test]
    fn a_read_that_completes_a_fragment_emits_it_before_cancellation_is_seen() {
        // Cancellation is checked before each read and before each fragment.
        // The second read requests cancellation and returns the blank line
        // that ends the fragment, so the fragment is emitted first.
        for (data, first) in [
            (b"abcd\n\nrest".as_slice(), b"abcd\n\n".as_slice()),
            (b"ab\n\nrest".as_slice(), b"ab\n\n".as_slice()),
        ] {
            let token = CancellationToken::new();
            let plan = vec![(3, ScriptedStatus::Normal), (1_000, ScriptedStatus::Normal)];
            let mut source = FileSource::from_source_reader(
                scripted(data, plan, Some(1), &token),
                "input",
                FileOptions::new(3).unwrap().part_overlap(0),
            );
            let (events, result) = visit_recording(&mut source, &token);
            assert_eq!(events, [fragment_bytes(first, 1)]);
            assert_eq!(result, Err(SourceError::Cancelled));
        }
    }

    #[test]
    fn cancellation_before_a_needed_read_emits_no_fragment() {
        // The first read requests cancellation. Its bytes do not end a
        // fragment, and the next read is not made.
        for (chunk_size, first_read) in [(3, 3), (5, 3)] {
            let token = CancellationToken::new();
            let plan = vec![(first_read, ScriptedStatus::Normal)];
            let delivery = Arc::default();
            let mut source = FileSource::from_source_reader(
                scripted_with(b"abcdefgh", plan, Some(0), &token, &delivery),
                "input",
                FileOptions::new(chunk_size).unwrap().part_overlap(0),
            );
            let (events, result) = visit_recording(&mut source, &token);
            assert_eq!(events, []);
            assert_eq!(result, Err(SourceError::Cancelled));
            assert_eq!(delivery.lock().unwrap().end, None);
        }
    }

    #[test]
    fn boundary_search_stops_at_the_exact_byte_inside_one_read() {
        // Only the whitespace-separated second newline ends the read-ahead,
        // and a newline before the nominal end does not count toward it.
        // The bytes read after it are the next fragment.
        let input = b"ab\ncd \t\r\n \nrest";
        assert_eq!(
            split(input, FileOptions::new(4).unwrap().part_overlap(0)),
            [part(b"ab\ncd \t\r\n \n", 1), part(b"rest", 4)]
        );
    }

    #[test]
    fn data_plus_error_during_read_ahead_is_a_boundary_issue_after_its_bytes() {
        let token = CancellationToken::new();
        let plan = vec![(3, ScriptedStatus::Normal), (2, ScriptedStatus::Error)];
        let mut source = FileSource::from_source_reader(
            scripted(b"abcde", plan, None, &token),
            "input",
            FileOptions::new(3).unwrap().part_overlap(0),
        );
        let (events, result) = visit_recording(&mut source, &token);
        assert_eq!(
            events,
            [Recorded::Fragment {
                content: Vec::new(),
                start_line: 0,
                issue: Some((
                    SourceStage::BoundaryRead,
                    SourceIssueKind::BoundaryRead,
                    "injected failure at call 1".to_owned()
                )),
            }]
        );
        assert_eq!(result, Ok(SourceControl::Continue));
    }

    #[test]
    fn an_error_applies_after_the_bytes_read_before_it() {
        let token = CancellationToken::new();
        let events = |data: &[u8], plan: Vec<(usize, ScriptedStatus)>, options: FileOptions| {
            let mut source = FileSource::from_source_reader(
                scripted(data, plan, None, &token),
                "input",
                options,
            );
            let (events, result) = visit_recording(&mut source, &token);
            assert_eq!(result, Ok(SourceControl::Continue));
            events
        };
        let failure = |content: &[u8], start_line, stage, kind| Recorded::Fragment {
            content: content.to_vec(),
            start_line,
            issue: Some((stage, kind, "injected failure at call 1".to_owned())),
        };

        // The first read fills the chunk with "abc". The second, a read-ahead
        // with room for 8 bytes, returns "\n\nde" with an error. Its blank
        // line ends the first fragment, which is emitted without an issue.
        // The next fragment holds "de" and needs more bytes, so the error
        // fails it: the issue comes with an empty fragment at line 0.
        let plan = vec![(3, ScriptedStatus::Normal), (4, ScriptedStatus::Error)];
        assert_eq!(
            events(b"abc\n\ndefgh", plan, options(3, 8)),
            [
                fragment_bytes(b"abc\n\n", 1),
                failure(
                    b"",
                    0,
                    SourceStage::BoundaryRead,
                    SourceIssueKind::BoundaryRead
                ),
            ]
        );

        // Bytes that end with a blank line need no more bytes. They are
        // emitted with the read issue.
        let plan = vec![(4, ScriptedStatus::Normal), (5, ScriptedStatus::Error)];
        assert_eq!(
            events(b"abcd\n\ne\n\nfgh", plan, options(4, 8)),
            [
                fragment_bytes(b"abcd\n\n", 1),
                failure(b"e\n\n", 3, SourceStage::Read, SourceIssueKind::Read),
            ]
        );

        // An error at the start of a fragment is a read issue with the
        // empty fragment.
        let plan = vec![(5, ScriptedStatus::Normal), (0, ScriptedStatus::Error)];
        assert_eq!(
            events(b"abc\n\ndefgh", plan, options(5, 8)),
            [
                fragment_bytes(b"abc\n\n", 1),
                failure(b"", 0, SourceStage::Read, SourceIssueKind::Read),
            ]
        );
    }

    #[test]
    fn a_read_without_bytes_ends_the_visit() {
        let token = CancellationToken::new();
        let events = |data: &[u8], first_read: usize, options: FileOptions| {
            let plan = vec![
                (first_read, ScriptedStatus::Normal),
                (0, ScriptedStatus::Normal),
            ];
            let mut source = FileSource::from_source_reader(
                scripted(data, plan, None, &token),
                "input",
                options,
            );
            let (events, result) = visit_recording(&mut source, &token);
            assert_eq!(result, Ok(SourceControl::Continue));
            events
        };
        let no_progress = || Recorded::Fragment {
            content: Vec::new(),
            start_line: 0,
            issue: Some((
                SourceStage::BoundaryRead,
                SourceIssueKind::BoundaryRead,
                "reader made no progress during boundary read".to_owned(),
            )),
        };

        // At the start of a fragment the visit ends without an event.
        assert_eq!(events(b"abcdefgh", 0, options(5, 8)), []);
        // A fragment that still needs bytes fails, before a full chunk and
        // during the read-ahead.
        assert_eq!(events(b"abcdefgh", 2, options(5, 8)), [no_progress()]);
        assert_eq!(events(b"abcdefgh", 2, options(2, 8)), [no_progress()]);
        // Bytes that end with a blank line need no more bytes.
        assert_eq!(
            events(b"a\n\nbcdef", 3, options(5, 8)),
            [fragment_bytes(b"a\n\n", 1)]
        );
    }

    #[test]
    fn a_second_visit_starts_with_the_bytes_that_a_stop_left_unread() {
        // The first fragment ends after its blank line. The read-ahead also
        // read "rest of the input", which the stopped visit did not emit.
        let input = b"abc\n\nrest of the input";
        let mut source = FileSource::with_options(input.as_slice(), "input", options(4, 32));
        let mut contents = Vec::new();
        let control = source
            .visit(&CancellationToken::new(), &mut |event| {
                if let SourceEvent::Fragment { fragment, .. } = event {
                    contents.push(fragment.content().as_bytes().to_vec());
                }
                Ok(SourceControl::Stop)
            })
            .unwrap();
        assert_eq!(control, SourceControl::Stop);
        assert_eq!(contents, [b"abc\n\n".to_vec()]);
        let control = source
            .visit(&CancellationToken::new(), &mut |event| {
                if let SourceEvent::Fragment { fragment, .. } = event {
                    contents.push(fragment.content().as_bytes().to_vec());
                }
                Ok(SourceControl::Continue)
            })
            .unwrap();
        assert_eq!(control, SourceControl::Continue);
        assert_eq!(contents.concat(), input);
        assert_eq!(contents.len(), 2);
    }

    #[test]
    fn one_read_buffer_serves_successive_files_without_stale_bytes() {
        let options = FileOptions::new(8).unwrap().part_overlap(0);
        let mut buffer = Vec::new();
        let visit = |input: &'static [u8], options: FileOptions, buffer: &mut Vec<u8>| {
            let mut contents = Vec::new();
            FileSource::with_options(input, "input", options)
                .visit_with_buffer(buffer, &CancellationToken::new(), &mut |event| {
                    if let SourceEvent::Fragment { fragment, .. } = event {
                        contents.push(fragment.content().as_bytes().to_vec());
                    }
                    Ok(SourceControl::Continue)
                })
                .unwrap();
            contents
        };

        // Files within the chunk size keep a buffer of the chunk size.
        assert_eq!(visit(b"small", options, &mut buffer), [b"small".to_vec()]);
        assert_eq!(buffer.len(), 8);
        let pointer = buffer.as_ptr();
        assert_eq!(visit(b"b", options, &mut buffer), [b"b".to_vec()]);
        assert_eq!((buffer.as_ptr(), buffer.len()), (pointer, 8));

        // The first fragment that reads ahead grows the buffer once, to the
        // chunk size plus the read-ahead. Later files keep it.
        assert_eq!(
            visit(b"first file body", options, &mut buffer),
            [b"first file body".to_vec()]
        );
        assert_eq!(buffer.len(), 8 + MAX_BOUNDARY_READ_AHEAD);
        let pointer = buffer.as_ptr();
        assert_eq!(visit(b"b", options, &mut buffer), [b"b".to_vec()]);
        assert_eq!(
            visit(b"second file body", options, &mut buffer),
            [b"second file body".to_vec()]
        );
        assert_eq!(
            (buffer.as_ptr(), buffer.len()),
            (pointer, 8 + MAX_BOUNDARY_READ_AHEAD)
        );

        // Other options replace it.
        let larger = FileOptions::new(16).unwrap().part_overlap(0);
        assert_eq!(visit(b"c", larger, &mut buffer), [b"c".to_vec()]);
        assert_eq!(buffer.len(), 16);
    }

    #[test]
    fn fragments_do_not_depend_on_read_sizes() {
        // Lines of 1 to 40 bytes, with a blank line after every seventh.
        let mut input = Vec::new();
        for line in 0..400_usize {
            let letter = b"abcdefghijklmnopqrstuvwxyz"[line % 26];
            input.extend(std::iter::repeat_n(letter, line * 7 % 40));
            input.push(b'\n');
            if line % 7 == 6 {
                input.push(b'\n');
            }
        }
        let token = CancellationToken::new();
        for options in [options(64, 16), options(100, 300), options(1_000, 0)] {
            let whole = model::fragments(&input, &End::Eof, options);
            assert!(whole.len() > 3);
            for read_size in [1, 2, 7, 63, 64, 65, 1_000, usize::MAX] {
                let plan = vec![(read_size, ScriptedStatus::Normal); input.len() + 1];
                let mut source = FileSource::from_source_reader(
                    scripted(&input, plan, None, &token),
                    "input",
                    options,
                );
                let (events, result) = visit_recording(&mut source, &token);
                assert_eq!(events, whole, "read size {read_size}");
                assert_eq!(result, Ok(SourceControl::Continue));
            }
        }
    }

    #[test]
    fn overlapping_fragments_rebuild_the_input_for_every_read_size() {
        // Lines of 0 to 60 bytes, some longer than a fragment, and a blank
        // line after every eleventh.
        let mut input = Vec::new();
        for line in 0..600_usize {
            let length = if line % 97 == 0 { 700 } else { line * 13 % 61 };
            input.extend(std::iter::repeat_n(
                b'a' + u8::try_from(line % 26).unwrap(),
                length,
            ));
            input.push(b'\n');
            if line % 11 == 10 {
                input.push(b'\n');
            }
        }
        let token = CancellationToken::new();
        for (chunk, ahead, overlap) in [
            (64, 16, 8),
            (100, 300, 40),
            (256, 0, 1_000),
            (1_000, 50, 64),
        ] {
            let options = FileOptions::new(chunk)
                .unwrap()
                .max_boundary_read_ahead(ahead)
                .part_overlap(overlap);
            let mut whole = None;
            for read_size in [1, 7, 64, 65, 1_000, usize::MAX] {
                let plan = vec![(read_size, ScriptedStatus::Normal); input.len() + 1];
                let actual = fragments(FileSource::from_source_reader(
                    scripted(&input, plan, None, &token),
                    "input",
                    options,
                ));
                let mut rebuilt = Vec::new();
                let mut line = 1;
                for fragment in &actual {
                    let content = fragment.content().as_bytes();
                    let continued = fragment.continued_bytes();
                    assert!(continued <= overlap.min(chunk / 2), "{chunk}/{overlap}");
                    assert!(continued < content.len());
                    // A fragment starts on the line that the bytes before it
                    // end on, whether it repeats a line start or not.
                    assert_eq!(fragment.start_line(), line, "{chunk}/{overlap}/{read_size}");
                    let fresh = &content[..content.len() - continued];
                    line += count_lf(fresh);
                    rebuilt.extend_from_slice(fresh);
                }
                assert_eq!(rebuilt, input, "{chunk}/{overlap}/{read_size}");
                let seen = actual
                    .iter()
                    .map(|fragment| {
                        (
                            fragment.content().as_bytes().to_vec(),
                            fragment.continued_bytes(),
                        )
                    })
                    .collect::<Vec<_>>();
                match &whole {
                    None => whole = Some(seen),
                    Some(whole) => assert_eq!(&seen, whole, "read size {read_size}"),
                }
            }
        }
    }

    #[test]
    fn scripted_reads_match_the_whole_input_model() {
        for seed in 0..4_000_u64 {
            let scenario = model::Scenario::generate(seed);
            let token = CancellationToken::new();
            let delivery = Arc::default();
            let mut source = FileSource::from_source_reader(
                scripted_with(
                    &scenario.data,
                    scenario.plan.clone(),
                    None,
                    &token,
                    &delivery,
                ),
                "input",
                scenario.options,
            );
            let (events, result) = visit_recording(&mut source, &token);
            assert_eq!(result, Ok(SourceControl::Continue), "seed {seed}");

            // The events depend only on the bytes that the reader delivered
            // and on what ended them, not on the size of each read.
            let delivery = delivery.lock().unwrap();
            assert_eq!(delivery.calls_after_end, 0, "seed {seed}");
            let expected = match &delivery.end {
                Some((delivered, end)) => {
                    model::fragments(&scenario.data[..*delivered], end, scenario.options)
                }
                // Only a file that is skipped as binary stops before its end.
                None => Vec::new(),
            };
            assert_eq!(events, expected, "seed {seed}");
        }
    }

    /// The fragment rules as a function of a whole input, for the tests to
    /// compare with. It reads nothing and keeps no buffer.
    mod model {
        use super::{End, Recorded, ScriptedStatus};
        use crate::{FileOptions, SourceIssueKind, SourceStage, mime};

        pub(super) struct Scenario {
            pub(super) data: Vec<u8>,
            pub(super) plan: Vec<(usize, ScriptedStatus)>,
            pub(super) options: FileOptions,
        }

        struct Generator(u64);

        impl Generator {
            fn below(&mut self, bound: usize) -> usize {
                self.0 = self
                    .0
                    .wrapping_mul(0x5851_f42d_4c95_7f2d)
                    .wrapping_add(0x14_0577);
                let high = usize::try_from(self.0 >> 40).expect("24-bit value fits usize");
                high % bound
            }

            fn pick<T: Copy>(&mut self, values: &[T]) -> T {
                values[self.below(values.len())]
            }
        }

        impl Scenario {
            pub(super) fn generate(seed: u64) -> Self {
                let mut random = Generator(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
                for _ in 0..4 {
                    random.below(2);
                }
                let length = random.below(12_000);
                let alphabet: &[u8] = random.pick(&[
                    b"xx\n \t\r".as_slice(),
                    b"\n\n \n".as_slice(),
                    b"abcdefgh".as_slice(),
                    b"a\nb\r\n c\t\n".as_slice(),
                    b"abcdefghijklmnopqrstuvwxyz0123456789 \n".as_slice(),
                ]);
                let data = (0..length).map(|_| random.pick(alphabet)).collect();
                let steps = random.pick(&[0, 4, 16, 64]);
                let plan = (0..steps)
                    .map(|_| {
                        let requested =
                            random.pick(&[0, 1, 3, 64, 1_000, 4_095, 4_096, 5_000, 100_000]);
                        let status = random.pick(&[
                            ScriptedStatus::Normal,
                            ScriptedStatus::Normal,
                            ScriptedStatus::Normal,
                            ScriptedStatus::Normal,
                            ScriptedStatus::Normal,
                            ScriptedStatus::Normal,
                            ScriptedStatus::Error,
                            ScriptedStatus::Overreport,
                        ]);
                        (requested, status)
                    })
                    .collect();
                let chunk = random.pick(&[1, 2, 5, 16, 64, 1_024, 4_095, 4_096, 4_097, 5_000]);
                let ahead = random.pick(&[0, 1, 3, 16, 300, 5_000, 25_000]);
                let options = FileOptions::new(chunk)
                    .expect("positive")
                    .part_overlap(0)
                    .max_boundary_read_ahead(ahead);
                Self {
                    data,
                    plan,
                    options,
                }
            }
        }

        const fn blank(byte: u8) -> bool {
            matches!(byte, b' ' | b'\t' | b'\r')
        }

        fn line_feeds(bytes: &[u8]) -> usize {
            bytes.split(|byte| *byte == b'\n').count() - 1
        }

        /// Whether `bytes` end with a blank line: their last run of spaces,
        /// tabs, CR and LF holds two LF.
        fn ends_with_blank_line(bytes: &[u8]) -> bool {
            let run = bytes
                .iter()
                .rev()
                .take_while(|byte| blank(**byte) || **byte == b'\n')
                .copied()
                .collect::<Vec<_>>();
            line_feeds(&run) >= 2
        }

        /// The length through the first LF at or after `chunk` that follows
        /// another LF, at or after the last chunk byte, with only spaces,
        /// tabs and CR between them.
        fn first_blank_line(window: &[u8], chunk: usize) -> Option<usize> {
            (chunk..window.len()).find_map(|second| {
                if window[second] != b'\n' {
                    return None;
                }
                let first = window[chunk - 1..second]
                    .iter()
                    .rposition(|byte| !blank(*byte))?;
                (window[chunk - 1 + first] == b'\n').then_some(second + 1)
            })
        }

        fn issue(
            content: &[u8],
            start_line: usize,
            stage: SourceStage,
            kind: SourceIssueKind,
            message: &str,
        ) -> Recorded {
            Recorded::Fragment {
                content: content.to_vec(),
                start_line,
                issue: Some((stage, kind, message.to_owned())),
            }
        }

        /// The empty fragment and issue of a fragment that could not get
        /// the bytes it still needed.
        fn boundary(message: &str) -> Recorded {
            issue(
                b"",
                0,
                SourceStage::BoundaryRead,
                SourceIssueKind::BoundaryRead,
                message,
            )
        }

        const OVERREPORT: &str = "reader returned more bytes than the supplied buffer";
        const NO_PROGRESS: &str = "reader made no progress during boundary read";

        /// The events for an input of `stream` bytes that `end` ended.
        pub(super) fn fragments(stream: &[u8], end: &End, options: FileOptions) -> Vec<Recorded> {
            let chunk = options.chunk_size();
            let limit = chunk + options.max_boundary_read_ahead;
            let mut events = Vec::new();
            let mut start = 0;
            let mut lines = 0;
            loop {
                let rest = &stream[start..];
                // Only the start of the input is checked for a binary format.
                let binary = |bytes: &[u8]| start == 0 && mime::is_application(bytes);
                if rest.len() < chunk {
                    // The input ended before a full chunk.
                    let complete = ends_with_blank_line(rest);
                    match end {
                        End::Overreport if rest.is_empty() => events.push(Recorded::Issue(
                            SourceStage::Limit,
                            SourceIssueKind::Limit,
                            OVERREPORT.to_owned(),
                        )),
                        End::Overreport => events.push(issue(
                            b"",
                            0,
                            SourceStage::Limit,
                            SourceIssueKind::Limit,
                            OVERREPORT,
                        )),
                        End::Error(message) if rest.is_empty() => events.push(issue(
                            b"",
                            0,
                            SourceStage::Read,
                            SourceIssueKind::Read,
                            message,
                        )),
                        _ if rest.is_empty() || binary(rest) => {}
                        End::Error(message) if complete => events.push(issue(
                            rest,
                            lines + 1,
                            SourceStage::Read,
                            SourceIssueKind::Read,
                            message,
                        )),
                        End::Eof | End::NoBytes if matches!(end, End::Eof) || complete => {
                            events.push(Recorded::Fragment {
                                content: rest.to_vec(),
                                start_line: lines + 1,
                                issue: None,
                            });
                        }
                        // A fragment that still needed bytes.
                        End::Error(message) => events.push(boundary(message)),
                        End::Eof | End::NoBytes => events.push(boundary(NO_PROGRESS)),
                    }
                    return events;
                }
                if binary(&rest[..chunk]) {
                    return events;
                }
                let window = &rest[..rest.len().min(limit)];
                let length = if ends_with_blank_line(&window[..chunk]) {
                    chunk
                } else if let Some(length) = first_blank_line(window, chunk) {
                    length
                } else if window.len() == limit {
                    // No blank line in a full fragment: end after the last
                    // LF, or cut a fragment that has none.
                    window
                        .iter()
                        .rposition(|byte| *byte == b'\n')
                        .map_or(limit, |index| index + 1)
                } else {
                    // The input ended during the read-ahead.
                    events.push(match end {
                        End::Eof => Recorded::Fragment {
                            content: rest.to_vec(),
                            start_line: lines + 1,
                            issue: None,
                        },
                        End::Error(message) => boundary(message),
                        End::NoBytes => boundary(NO_PROGRESS),
                        End::Overreport => issue(
                            b"",
                            0,
                            SourceStage::Limit,
                            SourceIssueKind::Limit,
                            OVERREPORT,
                        ),
                    });
                    return events;
                };
                events.push(Recorded::Fragment {
                    content: rest[..length].to_vec(),
                    start_line: lines + 1,
                    issue: None,
                });
                lines += line_feeds(&rest[..length]);
                start += length;
            }
        }
    }

    #[test]
    fn zero_chunk_size_is_rejected() {
        assert_eq!(
            FileOptions::new(0).expect_err("zero fails").field(),
            "chunk_size"
        );
    }
}
