use std::collections::TryReserveError;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread;

use crate::process::CHILD_POLL;
use crate::{Cancellation, SourceControl, SourceError, SourceStage};

/// A pipe between this process and a Git child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Pipe {
    Stdin,
    Stdout,
    Stderr,
}

impl Pipe {
    const fn name(self) -> &'static str {
        match self {
            Self::Stdin => "stdin",
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// A failure to run a Git child or to move bytes through its pipes. The
/// Git source turns it into a [`SourceError`], and remote discovery into a
/// [`crate::ScmError`] that keeps it as its cause.
#[derive(Debug)]
pub(crate) enum ProcessError {
    /// Git could not be started.
    Spawn(io::Error),
    /// A pipe that the command needs was not set up.
    MissingPipe(Pipe),
    /// A pipe could not be read, or standard input could not be written.
    Pipe(Pipe, io::Error),
    /// The thread that reads or writes a pipe panicked.
    Panicked(Pipe),
    /// Memory for retained output could not be reserved.
    Allocation(TryReserveError),
    /// Waiting for Git to exit failed.
    Wait(io::Error),
    /// Git could not be stopped or reaped.
    Cleanup {
        context: &'static str,
        kill: Option<io::Error>,
        wait: Option<io::Error>,
    },
}

impl ProcessError {
    /// The terminal source error for this failure at `stage`.
    pub(crate) fn into_source_error(self, stage: SourceStage) -> SourceError {
        SourceError::terminal(stage, None, self.to_string())
    }
}

impl fmt::Display for ProcessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(error) => write!(formatter, "could not start Git: {error}"),
            Self::MissingPipe(pipe) => {
                let name = match pipe {
                    Pipe::Stdin => "input",
                    Pipe::Stdout => "output",
                    Pipe::Stderr => "error",
                };
                write!(formatter, "Git standard {name} pipe was unavailable")
            }
            Self::Pipe(Pipe::Stdin, error) => {
                write!(formatter, "could not write Git stdin: {error}")
            }
            Self::Pipe(pipe, error) => {
                write!(formatter, "could not read Git {}: {error}", pipe.name())
            }
            Self::Panicked(Pipe::Stdin) => formatter.write_str("Git stdin writer panicked"),
            Self::Panicked(pipe) => write!(formatter, "Git {} reader panicked", pipe.name()),
            Self::Allocation(error) => {
                write!(formatter, "could not reserve command output: {error}")
            }
            Self::Wait(error) => write!(formatter, "could not wait for Git: {error}"),
            Self::Cleanup {
                context,
                kill,
                wait,
            } => write!(
                formatter,
                "could not clean up Git {context}: kill={kill:?}; wait={wait:?}"
            ),
        }
    }
}

impl Error for ProcessError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Spawn(error) | Self::Pipe(_, error) | Self::Wait(error) => Some(error),
            Self::Allocation(error) => Some(error),
            Self::Cleanup { kill, wait, .. } => kill
                .as_ref()
                .or(wait.as_ref())
                .map(|error| error as &(dyn Error + 'static)),
            Self::MissingPipe(_) | Self::Panicked(_) => None,
        }
    }
}

/// Why a streamed command gave no output.
#[derive(Debug)]
pub(crate) enum StreamError {
    /// The caller cancelled the command; Git was stopped and reaped.
    Cancelled,
    /// The consumer of standard output failed.
    Consumer(SourceError),
    /// Git or one of its pipes failed.
    Process(ProcessError),
}

impl StreamError {
    /// The source error for this failure at `stage`.
    fn into_source_error(self, stage: SourceStage) -> SourceError {
        match self {
            Self::Cancelled => SourceError::Cancelled,
            Self::Consumer(error) => error,
            Self::Process(error) => error.into_source_error(stage),
        }
    }
}

impl From<ProcessError> for StreamError {
    fn from(error: ProcessError) -> Self {
        Self::Process(error)
    }
}

pub(super) const STDOUT_CHUNK_BYTES: usize = 64 * 1024;
const STDOUT_QUEUE_CHUNKS: usize = 16;
/// Filled buffers that can wait for the consumer. Each is large, and the
/// consumer accounts for a buffer only once it takes it.
const FILLED_QUEUE_CHUNKS: usize = 1;

/// Gives the standard output reader an empty buffer to fill.
pub(crate) type OutputBuffers<'a> = &'a (dyn Fn() -> Result<Vec<u8>, TryReserveError> + Sync);

/// What the standard output reader sends: a chunk of output, or the
/// failure that ended it.
pub(super) type StdoutMessage = Result<Vec<u8>, ProcessError>;

/// A started Git child with its output pipes, and its input pipe when the
/// command reads standard input.
struct GitChild {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stderr: ChildStderr,
}

/// Builds a Git command. Git prints its messages in English, unless
/// `environment`, the caller's command environment, sets the locale itself.
pub(super) fn git_command(
    program: &OsStr,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    clear_attribute_source: bool,
) -> Command {
    let mut command = Command::new(program);
    crate::process::untranslated_git_messages(&mut command);
    command.args(arguments).envs(environment.iter().cloned());
    if clear_attribute_source {
        command.env_remove("GIT_ATTR_SOURCE");
    }
    command
}

fn spawn_git(
    program: &OsStr,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    io: &CommandIo<'_>,
) -> Result<GitChild, ProcessError> {
    let with_input = io.input.is_some();
    let mut command = git_command(program, arguments, environment, io.clear_attribute_source);
    command
        .stdin(if with_input {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(directory) = io.directory {
        command.current_dir(directory);
    }
    let mut child = crate::process::spawn(&mut command).map_err(ProcessError::Spawn)?;
    let stdin = child.stdin.take();
    if with_input && stdin.is_none() {
        stop_and_reap(&mut child, "after a missing stdin pipe")?;
        return Err(ProcessError::MissingPipe(Pipe::Stdin));
    }
    let Some(stdout) = child.stdout.take() else {
        stop_and_reap(&mut child, "after a missing stdout pipe")?;
        return Err(ProcessError::MissingPipe(Pipe::Stdout));
    };
    let Some(stderr) = child.stderr.take() else {
        stop_and_reap(&mut child, "after a missing stderr pipe")?;
        return Err(ProcessError::MissingPipe(Pipe::Stderr));
    };
    Ok(GitChild {
        child,
        stdin,
        stdout,
        stderr,
    })
}

/// Output of a streamed Git command after its standard output closed.
pub(crate) struct StreamedOutput {
    pub(crate) stderr: Vec<u8>,
    pub(crate) stderr_limited: bool,
    /// The consumer stopped the stream; Git was stopped and reaped.
    pub(crate) stopped: bool,
    pub(crate) status: Option<ExitStatus>,
}

enum StreamEnd {
    Exited(ExitStatus),
    Stopped,
    Cancelled,
    StderrLimited,
    Failed(StreamError),
}

/// Runs Git and passes its standard output to `on_chunk` while Git runs.
///
/// A reader thread fills a small bounded queue, so Git waits while the
/// consumer is busy. Standard error keeps its own bounded reader. Every
/// early end stops and reaps Git before the reader threads are joined.
#[cfg(any(feature = "archives", test))]
pub(super) fn stream_command(
    program: &OsStr,
    arguments: &[OsString],
    stderr_limit: usize,
    environment: &[(OsString, OsString)],
    cancellation: &dyn Cancellation,
    stage: SourceStage,
    on_chunk: &mut dyn FnMut(&[u8]) -> Result<SourceControl, SourceError>,
) -> Result<StreamedOutput, SourceError> {
    stream_command_with(
        program,
        arguments,
        CommandIo {
            input: None,
            stderr: &OutputBudget::new(stderr_limit),
            clear_attribute_source: false,
            buffers: None,
            directory: None,
        },
        environment,
        cancellation,
        stage,
        &mut |chunk| on_chunk(&chunk),
    )
}

/// Standard input and the standard error budget of one streamed command.
#[derive(Clone, Copy)]
pub(crate) struct CommandIo<'a> {
    /// Bytes written to standard input, which is then closed. Without input,
    /// standard input is empty.
    pub(crate) input: Option<&'a [u8]>,
    /// Can be shared with other Git processes of the same scan.
    pub(crate) stderr: &'a OutputBudget,
    /// Removes `GIT_ATTR_SOURCE` from the environment of a command that sets
    /// `attr.tree`, since the variable takes precedence over the setting.
    pub(crate) clear_attribute_source: bool,
    /// With buffers, each chunk fills the capacity of one buffer unless the
    /// output ends first, so a consumer that only collects output takes
    /// fewer chunks. Without them, each chunk is the output of one read.
    pub(crate) buffers: Option<OutputBuffers<'a>>,
    /// The working folder of Git. Without one, Git runs in the current
    /// folder of this process.
    pub(crate) directory: Option<&'a Path>,
}

/// Runs Git like [`stream_command`], with optional standard input and a
/// standard error budget that several commands can share. `on_chunk` owns
/// each chunk.
pub(super) fn stream_command_with(
    program: &OsStr,
    arguments: &[OsString],
    io: CommandIo<'_>,
    environment: &[(OsString, OsString)],
    cancellation: &dyn Cancellation,
    stage: SourceStage,
    on_chunk: &mut dyn FnMut(Vec<u8>) -> Result<SourceControl, SourceError>,
) -> Result<StreamedOutput, SourceError> {
    run_command(program, arguments, io, environment, cancellation, on_chunk)
        .map_err(|error| error.into_source_error(stage))
}

/// Runs Git like [`stream_command_with`] and gives a typed error.
pub(crate) fn run_command(
    program: &OsStr,
    arguments: &[OsString],
    io: CommandIo<'_>,
    environment: &[(OsString, OsString)],
    cancellation: &dyn Cancellation,
    on_chunk: &mut dyn FnMut(Vec<u8>) -> Result<SourceControl, SourceError>,
) -> Result<StreamedOutput, StreamError> {
    let GitChild {
        mut child,
        stdin,
        stdout,
        stderr,
    } = spawn_git(program, arguments, environment, &io)?;
    let budget = io.stderr;
    thread::scope(|scope| {
        // A separate writer never blocks the stdout reader. Dropping the pipe
        // after the input ends it.
        let writer = io.input.zip(stdin).map(|(input, mut stdin)| {
            scope.spawn(move || stdin.write_all(input).and_then(|()| stdin.flush()))
        });
        let buffers = io.buffers;
        let queued = if buffers.is_some() {
            FILLED_QUEUE_CHUNKS
        } else {
            STDOUT_QUEUE_CHUNKS
        };
        let (sender, receiver) = mpsc::sync_channel(queued);
        let stdout_reader = scope.spawn(move || match buffers {
            Some(buffers) => fill_chunks(stdout, &sender, buffers),
            None => read_chunks(stdout, &sender),
        });
        let stderr_reader = scope.spawn(move || read_bounded_and_drain(stderr, budget));
        let end = drive_stream(&mut child, &receiver, budget, cancellation, on_chunk);
        // Dropping the receiver wakes a reader that waits on a full queue.
        drop(receiver);
        match &end {
            StreamEnd::Exited(_) => {}
            StreamEnd::Cancelled => stop_and_reap(&mut child, "after cancellation")?,
            StreamEnd::StderrLimited => stop_and_reap(&mut child, "after an output limit")?,
            StreamEnd::Stopped => stop_and_reap(&mut child, "after the consumer stopped")?,
            StreamEnd::Failed(_) => stop_and_reap(&mut child, "after a stream failure")?,
        }
        let written = writer.map(|writer| {
            writer
                .join()
                .map_err(|_| ProcessError::Panicked(Pipe::Stdin))
        });
        stdout_reader
            .join()
            .map_err(|_| ProcessError::Panicked(Pipe::Stdout))?;
        let (stderr, stderr_limited) = stderr_reader
            .join()
            .map_err(|_| ProcessError::Panicked(Pipe::Stderr))??;
        let (status, stopped) = match end {
            StreamEnd::Exited(status) => (Some(status), false),
            StreamEnd::Cancelled => return Err(StreamError::Cancelled),
            StreamEnd::Failed(error) => return Err(error),
            StreamEnd::StderrLimited => (None, false),
            StreamEnd::Stopped => (None, true),
        };
        // A Git that read only part of its input can still exit successfully,
        // so a failed write fails the command.
        if let Some(written) = written
            && status.is_some_and(|status| status.success())
        {
            written?.map_err(|error| ProcessError::Pipe(Pipe::Stdin, error))?;
        }
        Ok(StreamedOutput {
            stderr,
            stderr_limited,
            stopped,
            status,
        })
    })
}

fn drive_stream(
    child: &mut Child,
    receiver: &mpsc::Receiver<StdoutMessage>,
    stderr: &OutputBudget,
    cancellation: &dyn Cancellation,
    on_chunk: &mut dyn FnMut(Vec<u8>) -> Result<SourceControl, SourceError>,
) -> StreamEnd {
    loop {
        if cancellation.is_cancelled() {
            return StreamEnd::Cancelled;
        }
        if stderr.is_exceeded() {
            return StreamEnd::StderrLimited;
        }
        match receiver.recv_timeout(CHILD_POLL) {
            Ok(Ok(chunk)) => match on_chunk(chunk) {
                Ok(SourceControl::Continue) => {}
                Ok(SourceControl::Stop) => return StreamEnd::Stopped,
                Err(error) => return StreamEnd::Failed(StreamError::Consumer(error)),
            },
            Ok(Err(error)) => return StreamEnd::Failed(error.into()),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    loop {
        if cancellation.is_cancelled() {
            return StreamEnd::Cancelled;
        }
        if stderr.is_exceeded() {
            return StreamEnd::StderrLimited;
        }
        match child.try_wait() {
            Ok(Some(status)) => return StreamEnd::Exited(status),
            Ok(None) => thread::sleep(CHILD_POLL),
            Err(error) => return StreamEnd::Failed(ProcessError::Wait(error).into()),
        }
    }
}

/// Sends standard output in chunks until end of file, a read error, or a
/// closed receiver. Each chunk is the output of one read.
pub(super) fn read_chunks(mut reader: impl Read, sender: &SyncSender<StdoutMessage>) {
    let reserve = |chunk: &mut Vec<u8>, bytes| {
        chunk
            .try_reserve_exact(bytes)
            .map_err(ProcessError::Allocation)
    };
    // One read buffer is reused, and each chunk holds only the bytes read.
    let mut buffer = Vec::new();
    if let Err(error) = reserve(&mut buffer, STDOUT_CHUNK_BYTES) {
        let _ = sender.send(Err(error));
        return;
    }
    buffer.resize(STDOUT_CHUNK_BYTES, 0);
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return,
            Ok(read) => {
                let mut chunk = Vec::new();
                if let Err(error) = reserve(&mut chunk, read) {
                    let _ = sender.send(Err(error));
                    return;
                }
                chunk.extend_from_slice(&buffer[..read]);
                if sender.send(Ok(chunk)).is_err() {
                    return;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                let _ = sender.send(Err(ProcessError::Pipe(Pipe::Stdout, error)));
                return;
            }
        }
    }
}

/// Sends standard output in buffers from `buffers`, each filled to its
/// capacity unless output ends first, until end of file, a read error, or a
/// closed receiver. Bytes read before an error are sent before the error.
pub(super) fn fill_chunks(
    mut reader: impl Read,
    sender: &SyncSender<StdoutMessage>,
    buffers: OutputBuffers<'_>,
) {
    loop {
        let mut chunk = match buffers() {
            Ok(chunk) => chunk,
            Err(error) => {
                let _ = sender.send(Err(ProcessError::Allocation(error)));
                return;
            }
        };
        let room = chunk.capacity() - chunk.len();
        if room == 0 {
            let error = io::Error::other("command output buffer has no space");
            let _ = sender.send(Err(ProcessError::Pipe(Pipe::Stdout, error)));
            return;
        }
        // `read_to_end` reads into the spare capacity, so the buffer is not
        // cleared before each read. A chunk shorter than its capacity means
        // that output ended.
        let result = (&mut reader)
            .take(u64::try_from(room).unwrap_or(u64::MAX))
            .read_to_end(&mut chunk);
        let ended = result.is_err() || chunk.len() < chunk.capacity();
        if !chunk.is_empty() && sender.send(Ok(chunk)).is_err() {
            return;
        }
        if let Err(error) = result {
            let _ = sender.send(Err(ProcessError::Pipe(Pipe::Stdout, error)));
            return;
        }
        if ended {
            return;
        }
    }
}

pub(super) fn stop_and_reap(
    child: &mut impl GitChildLifecycle,
    context: &'static str,
) -> Result<(), ProcessError> {
    let kill_error = child.terminate().err().filter(|error| {
        !matches!(
            error.kind(),
            io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
        )
    });
    let wait_error = child.reap().err();
    match (kill_error, wait_error) {
        (None, None) => Ok(()),
        (kill, wait) => Err(ProcessError::Cleanup {
            context,
            kill,
            wait,
        }),
    }
}

pub(super) trait GitChildLifecycle {
    fn terminate(&mut self) -> io::Result<()>;
    fn reap(&mut self) -> io::Result<()>;
}

impl GitChildLifecycle for Child {
    fn terminate(&mut self) -> io::Result<()> {
        self.kill()
    }

    fn reap(&mut self) -> io::Result<()> {
        self.wait().map(|_| ())
    }
}

pub(super) fn git_exit_message(status: Option<ExitStatus>, stderr: &[u8]) -> String {
    let status = status.map_or_else(|| "terminated".to_owned(), |status| status.to_string());
    if stderr.is_empty() {
        format!("Git exited unsuccessfully ({status}) with empty stderr")
    } else {
        format!(
            "Git exited unsuccessfully ({status}); bounded stderr: {}",
            String::from_utf8_lossy(stderr)
        )
    }
}

/// Output bytes that one or more Git processes may still keep.
///
/// Readers take bytes from the budget as they read. Bytes beyond it are read
/// and dropped, and the budget is marked exceeded.
pub(crate) struct OutputBudget {
    remaining: AtomicUsize,
    exceeded: AtomicBool,
}

impl OutputBudget {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            remaining: AtomicUsize::new(limit),
            exceeded: AtomicBool::new(false),
        }
    }

    /// Takes up to `wanted` bytes and returns how many were taken.
    fn take(&self, wanted: usize) -> usize {
        let previous = self
            .remaining
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                Some(remaining - remaining.min(wanted))
            })
            .unwrap_or_else(|remaining| remaining);
        let taken = previous.min(wanted);
        if taken < wanted {
            self.exceeded.store(true, Ordering::Release);
        }
        taken
    }

    fn remaining(&self) -> usize {
        self.remaining.load(Ordering::Acquire)
    }

    pub(super) fn is_exceeded(&self) -> bool {
        self.exceeded.load(Ordering::Acquire)
    }
}

/// Reads standard error to its end, and keeps the bytes that `budget`
/// allows. Returns them and whether any were dropped.
pub(super) fn read_bounded_and_drain(
    mut reader: impl Read,
    budget: &OutputBudget,
) -> Result<(Vec<u8>, bool), ProcessError> {
    let mut retained = Vec::new();
    retained
        .try_reserve_exact(budget.remaining().min(64 * 1024))
        .map_err(ProcessError::Allocation)?;
    let mut buffer = [0_u8; 8192];
    let mut limited = false;
    loop {
        // An interrupted read is retried, as `Read::read_to_end` does.
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(ProcessError::Pipe(Pipe::Stderr, error)),
        };
        let keep = budget.take(read);
        if keep > 0 {
            retained
                .try_reserve(keep)
                .map_err(ProcessError::Allocation)?;
            retained.extend_from_slice(&buffer[..keep]);
        }
        limited |= keep < read;
    }
    Ok((retained, limited))
}

pub(super) fn first_non_ignored_stderr(stderr: &[u8]) -> Option<&[u8]> {
    if stderr.is_empty() {
        return None;
    }
    let mut start = 0;
    loop {
        let end = stderr[start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(stderr.len(), |relative| start + relative);
        let line = stderr[start..end]
            .strip_suffix(b"\r")
            .unwrap_or(&stderr[start..end]);
        let ignored = [
            b"exhaustive rename detection was skipped".as_slice(),
            b"inexact rename detection was skipped".as_slice(),
            b"you may want to set your diff.renameLimit".as_slice(),
            b"See \"git help gc\" for manual housekeeping".as_slice(),
            b"Auto packing the repository in background for optimum performance".as_slice(),
        ]
        .iter()
        .any(|needle| memchr::memmem::find(line, needle).is_some());
        if !ignored {
            return Some(line);
        }
        if end == stderr.len() || end + 1 == stderr.len() {
            return None;
        }
        start = end + 1;
    }
}
