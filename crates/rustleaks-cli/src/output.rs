use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustleaks_core::config::CompiledConfig;
use rustleaks_core::model::{ByteText, Finding, Location};
use rustleaks_report::{
    CsvReporter, JsonReporter, JunitReporter, ReportError, Reporter, SarifReporter, TemplateError,
    TemplateLimits, TemplateReporter,
};

use crate::args::Options;
use crate::config::{read_limited, resolve};
use crate::report_file;

const BANNER: &str = "\n    ○\n    │╲\n    │ ○\n    ○ ░\n    ░    rustleaks\n\n";
const STDOUT_REPORT_BUFFER_BYTES: usize = 64 * 1024;
/// The default capacity of `BufWriter`.
const FILE_REPORT_BUFFER_BYTES: usize = 8 * 1024;

pub(crate) fn parse_error(
    writer: &mut dyn Write,
    message: impl std::fmt::Display,
) -> io::Result<()> {
    writer.write_all(terminal_line("Error: ", &message.to_string()).as_bytes())
}

pub(crate) fn banner(writer: &mut dyn Write) -> io::Result<()> {
    writer.write_all(BANNER.as_bytes())
}
pub(crate) fn error(writer: &mut dyn Write, message: impl std::fmt::Display) -> io::Result<()> {
    diagnostic(writer, "error ", message)
}
pub(crate) fn fatal(writer: &mut dyn Write, message: impl std::fmt::Display) -> io::Result<()> {
    diagnostic(writer, "fatal ", message)
}
pub(crate) fn warn(writer: &mut dyn Write, message: impl std::fmt::Display) -> io::Result<()> {
    diagnostic(writer, "warn ", message)
}
pub(crate) fn info(writer: &mut dyn Write, message: impl std::fmt::Display) -> io::Result<()> {
    diagnostic(writer, "info ", message)
}

fn diagnostic(
    writer: &mut dyn Write,
    prefix: &str,
    message: impl std::fmt::Display,
) -> io::Result<()> {
    writer.write_all(terminal_line(prefix, &message.to_string()).as_bytes())
}

pub(crate) struct ReportPlan {
    target: ReportTarget,
    reporter: Box<dyn Reporter>,
    pub format: ReportFormat,
}

/// A report format that `--report-format` names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReportFormat {
    Json,
    Csv,
    Junit,
    Sarif,
    Template,
}

impl ReportFormat {
    /// Every format, in the order of `cli_spec::REPORT_FORMATS`.
    const ALL: [Self; 5] = [
        Self::Json,
        Self::Csv,
        Self::Junit,
        Self::Sarif,
        Self::Template,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Junit => "junit",
            Self::Sarif => "sarif",
            Self::Template => "template",
        }
    }

    fn from_name(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.name() == value)
    }
}

impl std::fmt::Display for ReportFormat {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

enum ReportTarget {
    Stdout,
    File(PathBuf),
}

impl ReportPlan {
    pub fn new(
        options: &Options,
        config: &CompiledConfig,
        cwd: &Path,
    ) -> Result<Option<Self>, String> {
        let Some(path) = options.report_path.as_ref() else {
            return Ok(None);
        };
        let target = if path == Path::new("-") {
            ReportTarget::Stdout
        } else {
            ReportTarget::File(resolve(cwd, path))
        };
        let normalized = options.report_format.as_deref().map(normalize_format);
        let format = match normalized.as_deref() {
            Some(value) if !value.is_empty() => ReportFormat::from_name(value)
                .ok_or_else(|| format!("unknown report format {value:?}"))?,
            _ => infer(path)?,
        };
        if options.report_template.is_some() && format != ReportFormat::Template {
            return Err(
                "report format must be template when --report-template is specified".to_owned(),
            );
        }
        let reporter: Box<dyn Reporter> = match format {
            ReportFormat::Json => Box::new(JsonReporter),
            ReportFormat::Csv => Box::new(CsvReporter),
            ReportFormat::Junit => Box::new(JunitReporter),
            ReportFormat::Sarif => {
                Box::new(SarifReporter::try_from_config(config).map_err(|error| error.to_string())?)
            }
            ReportFormat::Template => {
                let template = options
                    .report_template
                    .as_ref()
                    .ok_or_else(|| "template reports require --report-template".to_owned())?;
                let limits = TemplateLimits::default();
                let source = read_limited(
                    &resolve(cwd, template),
                    u64::try_from(limits.max_source_bytes).unwrap_or(u64::MAX),
                    "template",
                )
                .map_err(|error| {
                    format!("could not read template {}: {error}", template.display())
                })?;
                Box::new(
                    TemplateReporter::from_bytes(&source, limits)
                        .map_err(|error| error.to_string())?,
                )
            }
        };
        if let ReportTarget::File(path) = &target {
            report_file::check(path).map_err(|error| {
                format!("could not use report path {}: {error}", path.display())
            })?;
        }
        // A stream name, such as `/dev/stdout` or `NUL`, needs no folder.
        if let ReportTarget::File(path) = &target
            && !report_file::is_stream_name(path)
            && let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
        {
            let metadata = fs::metadata(parent).map_err(|error| {
                format!(
                    "could not inspect report parent {}: {error}",
                    parent.display()
                )
            })?;
            if !metadata.is_dir() {
                return Err(format!(
                    "report parent {} is not a directory",
                    parent.display()
                ));
            }
        }
        Ok(Some(Self {
            target,
            reporter,
            format,
        }))
    }

    pub fn write(&self, stdout: &mut dyn Write, findings: &[Finding]) -> Result<(), String> {
        match &self.target {
            ReportTarget::Stdout if self.format == ReportFormat::Template => {
                // Templates can fail after writing a prefix. Preserve their write
                // sequence and error precedence through caller-owned buffered sinks.
                self.reporter
                    .write(stdout, findings)
                    .map_err(|error| error.to_string())?;
                stdout
                    .flush()
                    .map_err(|error| format!("could not flush stdout report: {error}"))
            }
            ReportTarget::Stdout => {
                // Reporters emit small fields and newlines. Batch those writes
                // before stdout's shared line buffer, then flush stdout; neither
                // step may fail silently.
                let stdout = write_buffered(
                    &*self.reporter,
                    stdout,
                    STDOUT_REPORT_BUFFER_BYTES,
                    findings,
                    |error| ReportError::Io(error).to_string(),
                )?;
                stdout
                    .flush()
                    .map_err(|error| format!("could not flush stdout report: {error}"))
            }
            ReportTarget::File(path) => {
                let file = report_file::open(path).map_err(|error| {
                    format!("could not open report {}: {error}", path.display())
                })?;
                let flush_error = |error: io::Error| {
                    format!("could not flush report {}: {error}", path.display())
                };
                let mut file = write_buffered(
                    &*self.reporter,
                    file,
                    FILE_REPORT_BUFFER_BYTES,
                    findings,
                    flush_error,
                )?;
                file.flush().map_err(flush_error)
            }
        }
    }
}

/// Writes a report through a buffer of `capacity` bytes and returns
/// `destination` after the buffered bytes reach it. `drain_error` describes a
/// failure to write the buffered bytes.
///
/// When the destination rejects bytes, the buffered bytes are dropped, so a
/// destination that failed gets no second write when the buffer is dropped.
/// When the reporter fails for another reason, such as a template output
/// limit, the bytes rendered before the failure still reach the
/// destination, as they would without the buffer, and then the reporter's
/// error is returned. A failure to write those bytes comes first, as it
/// would without the buffer.
fn write_buffered<W: Write>(
    reporter: &dyn Reporter,
    destination: W,
    capacity: usize,
    findings: &[Finding],
    drain_error: impl FnOnce(io::Error) -> String,
) -> Result<W, String> {
    let mut writer = BufWriter::with_capacity(capacity, destination);
    let rendered = reporter.write(&mut writer, findings);
    if let Err(error) = &rendered
        && is_write_error(error)
    {
        let _ = writer.into_parts();
        return Err(error.to_string());
    }
    let destination = writer.into_inner().map_err(|error| {
        let (error, writer) = error.into_parts();
        let _ = writer.into_parts();
        drain_error(error)
    })?;
    rendered.map_err(|error| error.to_string())?;
    Ok(destination)
}

/// Whether a reporter failed because its destination rejected bytes.
const fn is_write_error(error: &ReportError) -> bool {
    matches!(
        error,
        ReportError::Io(_) | ReportError::Template(TemplateError::Io(_))
    )
}

fn infer(path: &Path) -> Result<ReportFormat, String> {
    if path == Path::new("-") {
        return Err("report format is required when report path is '-'".to_owned());
    }
    let extension = path
        .extension()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    match extension.as_str() {
        "json" => Ok(ReportFormat::Json),
        "csv" => Ok(ReportFormat::Csv),
        "sarif" => Ok(ReportFormat::Sarif),
        _ => Err(format!(
            "could not infer report format from {}",
            path.display()
        )),
    }
}

fn normalize_format(value: &str) -> String {
    value.trim().to_lowercase()
}

/// Prints each finding for `--verbose`. A `redact` percent above zero also
/// masks the helper values on `Required:` lines. The engine masks only the
/// primary secret of a finding.
pub(crate) fn verbose(
    writer: &mut dyn Write,
    findings: &[Finding],
    redact: usize,
) -> io::Result<()> {
    for finding in findings {
        verbose_finding(writer, finding, redact)?;
    }
    Ok(())
}

fn verbose_finding(writer: &mut dyn Write, finding: &Finding, redact: usize) -> io::Result<()> {
    label(writer, "Finding:", trim_bytes(finding.match_text()))?;
    label(writer, "Secret:", trim_bytes(finding.secret()))?;
    label(writer, "RuleID:", finding.rule_id().to_string_lossy())?;
    writeln!(writer, "{:<12} {:.6}", "Entropy:", finding.entropy())?;
    if finding.file().is_empty() {
        required(writer, finding, redact)?;
        return writeln!(writer);
    }
    if !finding.tags().is_empty() {
        write!(writer, "{:<12} [", "Tags:")?;
        for (index, tag) in finding.tags().iter().enumerate() {
            if index != 0 {
                writer.write_all(b" ")?;
            }
            write_terminal_bytes(writer, tag.as_bytes())?;
        }
        writer.write_all(b"]\n")?;
    }
    label(writer, "File:", finding.file().to_string_lossy())?;
    writeln!(
        writer,
        "{:<12} {}",
        "Line:",
        finding.location().start_line()
    )?;
    if finding.commit().is_empty() {
        label(
            writer,
            "Fingerprint:",
            finding.fingerprint().to_string_lossy(),
        )?;
        required(writer, finding, redact)?;
        return writeln!(writer);
    }
    label(writer, "Commit:", finding.commit().to_string_lossy())?;
    label(writer, "Author:", finding.author().to_string_lossy())?;
    label(writer, "Email:", finding.email().to_string_lossy())?;
    label(writer, "Date:", finding.date().to_string_lossy())?;
    label(
        writer,
        "Fingerprint:",
        finding.fingerprint().to_string_lossy(),
    )?;
    if !finding.link().is_empty() {
        label(writer, "Link:", finding.link().to_string_lossy())?;
    }
    required(writer, finding, redact)?;
    writeln!(writer)
}

fn required(writer: &mut dyn Write, finding: &Finding, redact: usize) -> io::Result<()> {
    for (index, value) in finding.required_findings().iter().enumerate() {
        let masked;
        let secret = if redact > 0 {
            masked = redact_secret(value.secret(), redact);
            masked.as_bytes()
        } else {
            value.secret().as_bytes()
        };
        let bytes = trim_raw(secret);
        let shown = if bytes.len() > 40 {
            [&bytes[..37], b"..."].concat()
        } else {
            bytes.to_vec()
        };
        let prefix = if index == 0 { "Required:" } else { "" };
        write!(writer, "{prefix:<12} ")?;
        write_terminal_bytes(writer, value.rule_id().as_bytes())?;
        write!(writer, ":{}:", value.location().start_line())?;
        write_terminal_bytes(writer, &shown)?;
        writer.write_all(b"\n")?;
    }
    Ok(())
}

/// Masks a helper value with the rule of `Finding::redacted`, so a helper
/// value and the primary secret are hidden the same way.
fn redact_secret(secret: &ByteText, percent: usize) -> ByteText {
    Finding::builder()
        .rule_id("")
        .location(Location::default())
        .secret(secret.clone())
        .build()
        .map_or_else(
            |_| ByteText::from("REDACTED"),
            |finding| finding.redacted(percent).secret().clone(),
        )
}

fn label(writer: &mut dyn Write, name: &str, value: impl std::fmt::Display) -> io::Result<()> {
    write!(writer, "{name:<12} ")?;
    write_terminal_text(writer, &value.to_string())?;
    writer.write_all(b"\n")
}
fn trim_bytes(value: &ByteText) -> String {
    String::from_utf8_lossy(trim_raw(value.as_bytes())).into_owned()
}

fn write_terminal_bytes(writer: &mut dyn Write, value: &[u8]) -> io::Result<()> {
    write_terminal_text(writer, &String::from_utf8_lossy(value))
}

fn write_terminal_text(writer: &mut dyn Write, value: &str) -> io::Result<()> {
    let mut escaped = String::with_capacity(value.len());
    escape_terminal_text(&mut escaped, value);
    writer.write_all(escaped.as_bytes())
}

fn terminal_line(prefix: &str, value: &str) -> String {
    let mut line = String::with_capacity(prefix.len() + value.len() + 1);
    line.push_str(prefix);
    escape_terminal_text(&mut line, value);
    line.push('\n');
    line
}

fn escape_terminal_text(output: &mut String, value: &str) {
    use std::fmt::Write as _;

    for character in value.chars() {
        match character {
            '\n' => output.push_str(r"\n"),
            '\r' => output.push_str(r"\r"),
            '\t' => output.push_str(r"\t"),
            character if character.is_ascii_control() => {
                // Writing to a String cannot fail.
                let _ = write!(output, "\\x{:02x}", u32::from(character));
            }
            character if character.is_control() || is_bidi_control(character) => {
                // Writing to a String cannot fail.
                let _ = write!(output, "\\u{{{:x}}}", u32::from(character));
            }
            character => output.push(character),
        }
    }
}

/// Reports the Unicode characters that change the order in which a terminal
/// shows text: the bidirectional marks, embeddings, overrides and isolates.
fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Trims Unicode white space from UTF-8 text. Other bytes stay as they are.
fn trim_raw(bytes: &[u8]) -> &[u8] {
    std::str::from_utf8(bytes).map_or(bytes, |value| value.trim().as_bytes())
}

pub(crate) fn summary(
    writer: &mut dyn Write,
    bytes: u64,
    elapsed: Duration,
    findings: usize,
    partial: bool,
    show_info: bool,
    show_warn: bool,
) -> io::Result<()> {
    if partial {
        if show_warn {
            warn(
                writer,
                format_args!("scanned ~{bytes} bytes ({})", human_bytes(bytes)),
            )?;
            warn(
                writer,
                format_args!("partial scan completed in {}", format_duration(elapsed)),
            )?;
            if findings == 0 {
                warn(writer, "no leaks found in partial scan")?;
            } else {
                warn(
                    writer,
                    format_args!("{findings} leaks found in partial scan"),
                )?;
            }
        }
    } else if show_info || show_warn && findings != 0 {
        if show_info {
            info(
                writer,
                format_args!(
                    "scanned ~{bytes} bytes ({}) in {}",
                    human_bytes(bytes),
                    format_duration(elapsed)
                ),
            )?;
        }
        if findings == 0 {
            if show_info {
                info(writer, "no leaks found")?;
            }
        } else if show_warn {
            warn(writer, format_args!("leaks found: {findings}"))?;
        }
    }
    Ok(())
}

#[allow(
    clippy::cast_precision_loss,
    reason = "byte units are rounded through f32, as in Gitleaks"
)]
fn human_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0".to_owned();
    }
    let (value, unit) = if bytes >= 1_000_000_000 {
        (bytes as f32 / 1_000_000_000_f32, "GB")
    } else if bytes >= 1_000_000 {
        (bytes as f32 / 1_000_000_f32, "MB")
    } else if bytes >= 1_000 {
        (bytes as f32 / 1_000_f32, "KB")
    } else {
        (bytes as f32, "bytes")
    };
    let mut rendered = format!("{value:.2}");
    if rendered.ends_with(".00") {
        rendered.truncate(rendered.len() - 3);
    }
    format!("{rendered} {unit}")
}

fn format_duration(duration: Duration) -> String {
    if duration.as_secs() >= 1 {
        format!("{:.2}s", duration.as_secs_f64())
    } else if duration.as_millis() >= 1 {
        format!("{}ms", duration.as_millis())
    } else {
        format!("{}µs", duration.as_micros())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FlushFailure(Vec<u8>);

    impl Write for FlushFailure {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("injected flush failure"))
        }
    }

    #[test]
    fn trimmed_white_space_is_the_unicode_white_space_set() {
        // The Unicode White_Space property, which Go's unicode.IsSpace uses.
        let table = |character: char| matches!(character as u32, 0x0009..=0x000d | 0x0020 | 0x0085 | 0x00a0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000);
        for character in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
            assert_eq!(character.is_whitespace(), table(character), "{character:?}");
        }
        assert_eq!(trim_raw("\u{3000} value\t\u{85}".as_bytes()), b"value");
        assert_eq!(trim_raw(b" \xff "), b" \xff ");
    }

    #[test]
    fn report_format_names_match_the_help_list() {
        assert_eq!(
            ReportFormat::ALL.map(ReportFormat::name).as_slice(),
            crate::cli_spec::REPORT_FORMATS
        );
    }

    #[test]
    fn byte_units_use_decimal_and_trim_only_dot_zero_zero() {
        assert_eq!(human_bytes(0), "0");
        assert_eq!(human_bytes(1_000), "1 KB");
        assert_eq!(human_bytes(1_250), "1.25 KB");
        assert_eq!(human_bytes(1_200), "1.20 KB");
    }

    #[test]
    fn helper_values_are_masked_like_the_primary_secret() {
        let secret = ByteText::from("helperclient42");
        for (percent, expected) in [
            (10, "helperclient4..."),
            (50, "helperc..."),
            (99, "..."),
            (100, "REDACTED"),
            (250, "REDACTED"),
        ] {
            assert_eq!(
                redact_secret(&secret, percent).as_bytes(),
                expected.as_bytes()
            );
        }
    }

    #[test]
    fn diagnostics_escape_terminal_control_characters() {
        let mut output = Vec::new();
        error(&mut output, "path\u{1b}[2J\nforged").unwrap();
        assert_eq!(output, b"error path\\x1b[2J\\nforged\n");
        assert!(!output.contains(&0x1b));
    }

    #[test]
    fn diagnostics_escape_bidirectional_controls() {
        let mut output = Vec::new();
        error(&mut output, "a\u{202e}txt.exe b\u{2066}c\u{200f}").unwrap();
        assert_eq!(output, b"error a\\u{202e}txt.exe b\\u{2066}c\\u{200f}\n");
        let mut kept = String::new();
        escape_terminal_text(&mut kept, "caf\u{e9} \u{200b} \u{5d0}");
        assert_eq!(kept, "caf\u{e9} \u{200b} \u{5d0}");
    }

    #[test]
    fn parse_errors_escape_terminal_control_characters() {
        let mut output = Vec::new();
        parse_error(&mut output, "invalid value \u{1b}[2J\nforged").unwrap();
        assert_eq!(output, b"Error: invalid value \\x1b[2J\\nforged\n");
        assert!(!output.contains(&0x1b));
    }

    #[derive(Default)]
    struct CountingWriter {
        bytes: Vec<u8>,
        writes: usize,
        flushes: usize,
    }

    impl Write for CountingWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            self.bytes.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    struct WriteFailure;

    impl Write for WriteFailure {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("injected write failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    // Every escape class plus multibyte text: LF, CR, TAB, C0 control, DEL,
    // C1 control, two-byte, three-byte, and four-byte UTF-8.
    const ESCAPE_INPUT: &str = "a\nb\rc\td\u{1}e\u{7f}f\u{85}g\u{e9}h\u{20ac}i\u{1f600}";
    const ESCAPE_OUTPUT: &str = "a\\nb\\rc\\td\\x01e\\x7ff\\u{85}g\u{e9}h\u{20ac}i\u{1f600}";

    #[test]
    fn each_diagnostic_is_one_write_with_exact_bytes() {
        type Diagnostic = fn(&mut dyn Write, &str) -> io::Result<()>;
        let cases: [(Diagnostic, &str); 5] = [
            (|writer, message| error(writer, message), "error "),
            (|writer, message| fatal(writer, message), "fatal "),
            (|writer, message| warn(writer, message), "warn "),
            (|writer, message| info(writer, message), "info "),
            (|writer, message| parse_error(writer, message), "Error: "),
        ];
        for (diagnostic, prefix) in cases {
            let mut writer = CountingWriter::default();
            diagnostic(&mut writer, ESCAPE_INPUT).unwrap();
            assert_eq!(writer.writes, 1, "{prefix}");
            assert_eq!(
                writer.bytes,
                format!("{prefix}{ESCAPE_OUTPUT}\n").into_bytes(),
                "{prefix}"
            );

            let mut empty = CountingWriter::default();
            diagnostic(&mut empty, "").unwrap();
            assert_eq!(empty.writes, 1, "{prefix}");
            assert_eq!(empty.bytes, format!("{prefix}\n").into_bytes(), "{prefix}");
        }
    }

    #[test]
    fn display_arguments_are_rendered_before_the_single_write() {
        let mut writer = CountingWriter::default();
        warn(&mut writer, format_args!("{} leaks\tfound", 3)).unwrap();
        assert_eq!(writer.writes, 1);
        assert_eq!(writer.bytes, b"warn 3 leaks\\tfound\n");
    }

    #[test]
    fn diagnostic_write_failures_are_returned() {
        let failure = error(&mut WriteFailure, "message").unwrap_err();
        assert_eq!(failure.to_string(), "injected write failure");
        let failure = parse_error(&mut WriteFailure, "message").unwrap_err();
        assert_eq!(failure.to_string(), "injected write failure");
    }

    #[test]
    fn verbose_labels_keep_exact_escaped_bytes() {
        let mut writer = CountingWriter::default();
        label(&mut writer, "Secret:", ESCAPE_INPUT).unwrap();
        assert_eq!(
            writer.bytes,
            format!("{:<12} {ESCAPE_OUTPUT}\n", "Secret:").into_bytes()
        );
    }

    #[test]
    fn verbose_findings_escape_terminal_control_characters() {
        let finding = Finding::builder()
            .rule_id(b"rule\x1b[31m".as_slice())
            .location(rustleaks_core::model::Location::new(1, 1, 1, 1).unwrap())
            .match_text(b"match\x1b[2J".as_slice())
            .secret(b"line1\nline2".as_slice())
            .file(b"file\rname".as_slice())
            .tags([b"tag\tvalue".as_slice()])
            .build()
            .unwrap();
        let mut output = Vec::new();
        verbose(&mut output, &[finding], 0).unwrap();
        assert!(!output.contains(&0x1b));
        assert!(
            output
                .windows(br"match\x1b[2J".len())
                .any(|part| part == br"match\x1b[2J")
        );
        assert!(
            output
                .windows(br"line1\nline2".len())
                .any(|part| part == br"line1\nline2")
        );
        assert!(
            output
                .windows(br"file\rname".len())
                .any(|part| part == br"file\rname")
        );
        assert!(
            output
                .windows(br"tag\tvalue".len())
                .any(|part| part == br"tag\tvalue")
        );
    }

    #[test]
    fn stdout_requires_explicit_format() {
        assert!(infer(Path::new("-")).is_err());
    }

    fn report_plans() -> [ReportPlan; 5] {
        let reporters: [(ReportFormat, Box<dyn Reporter>); 5] = [
            (ReportFormat::Json, Box::new(JsonReporter)),
            (ReportFormat::Csv, Box::new(CsvReporter)),
            (ReportFormat::Junit, Box::new(JunitReporter)),
            (ReportFormat::Sarif, Box::new(SarifReporter::default())),
            (
                ReportFormat::Template,
                Box::new(
                    TemplateReporter::from_str(
                        "{{range .}}{{.RuleID}}\t{{.Secret}}\n{{end}}tail",
                        TemplateLimits::default(),
                    )
                    .unwrap(),
                ),
            ),
        ];
        reporters.map(|(format, reporter)| ReportPlan {
            target: ReportTarget::Stdout,
            reporter,
            format,
        })
    }

    fn report_findings() -> Vec<Finding> {
        (1..=256)
            .map(|line| {
                Finding::builder()
                    .rule_id("synthetic-rule")
                    .description("synthetic report finding")
                    .location(rustleaks_core::model::Location::new(line, line, 1, 5).unwrap())
                    .match_text(b"synthetic <>&\"\n\\ value \xff".repeat(16))
                    .secret(b"synthetic <>&\"\n\\ value \xff".repeat(16))
                    .file("src/input.txt")
                    .tags(["decoded:base64", "decode-depth:1", "duplicate", "duplicate"])
                    .entropy(3.25)
                    .build()
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn stdout_reports_preserve_bytes_and_batch_line_buffered_writes() {
        let findings = report_findings();
        for report in report_plans() {
            for count in [0, 1, findings.len()] {
                let findings = &findings[..count];
                let mut expected = Vec::new();
                report.reporter.write(&mut expected, findings).unwrap();
                let mut sink = CountingWriter::default();
                {
                    // Model the process stdout handle, including its newline flushes.
                    let mut stdout = io::LineWriter::new(&mut sink);
                    report.write(&mut stdout, findings).unwrap();
                }
                assert_eq!(sink.bytes, expected, "{}: {count}", report.format);
                assert_eq!(sink.flushes, 1, "{}: {count}", report.format);
                // Require batching across many report lines without depending on
                // the exact buffer capacity or reporter's individual write calls.
                if report.format != ReportFormat::Template {
                    assert!(
                        sink.writes <= expected.len() / 1024 + 2,
                        "{}: {count}: {} writes for {} bytes",
                        report.format,
                        sink.writes,
                        expected.len()
                    );
                }
            }
        }
    }

    #[derive(Clone, Copy)]
    enum WriteFault {
        Injected,
        ZeroProgress,
        CustomWriteZero,
    }

    struct ShortWriter {
        bytes: Vec<u8>,
        fail_after: Option<usize>,
        fault: WriteFault,
        interrupted: bool,
        failed: bool,
        writes_after_failure: usize,
        flushes: usize,
    }

    impl ShortWriter {
        fn new(fail_after: Option<usize>, fault: WriteFault) -> Self {
            Self {
                bytes: Vec::new(),
                fail_after,
                fault,
                interrupted: false,
                failed: false,
                writes_after_failure: 0,
                flushes: 0,
            }
        }
    }

    impl Write for ShortWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let remaining = if self.failed {
                self.writes_after_failure += 1;
                usize::MAX
            } else {
                self.fail_after
                    .map_or(usize::MAX, |limit| limit.saturating_sub(self.bytes.len()))
            };
            if remaining == 0 {
                self.failed = true;
                return match self.fault {
                    WriteFault::Injected => Err(io::Error::other("injected late write failure")),
                    WriteFault::ZeroProgress => Ok(0),
                    WriteFault::CustomWriteZero => Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "injected custom zero-write failure",
                    )),
                };
            }
            let written = buffer.len().min(7).min(remaining);
            self.bytes.extend_from_slice(&buffer[..written]);
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn stdout_reports_handle_short_writes_and_surface_late_write_errors() {
        let findings = report_findings();
        for report in report_plans() {
            let mut expected = Vec::new();
            report.reporter.write(&mut expected, &findings).unwrap();
            // Fail both during a large report and at its final buffered byte.
            for fail_after in [None, Some(17), Some(expected.len() - 1)] {
                let mut sink = ShortWriter::new(fail_after, WriteFault::Injected);
                let result = report.write(&mut sink, &findings);
                if let Some(limit) = fail_after {
                    let error = result.expect_err("a write failure must be visible");
                    let prefix = if report.format == ReportFormat::Template {
                        "could not write template report"
                    } else {
                        "could not write report"
                    };
                    assert_eq!(error, format!("{prefix}: injected late write failure"));
                    assert_eq!(sink.bytes, expected[..limit], "{}", report.format);
                    assert_eq!(sink.writes_after_failure, 0, "{}", report.format);
                    assert_eq!(sink.flushes, 0, "{}", report.format);
                } else {
                    result.unwrap();
                    assert_eq!(sink.bytes, expected, "{}", report.format);
                    assert_eq!(sink.flushes, 1, "{}", report.format);
                }
            }
        }
    }

    fn limited_template(limit: usize) -> Box<dyn Reporter> {
        Box::new(
            TemplateReporter::from_str(
                "prefix{{range .}}tail{{end}}",
                TemplateLimits::new(1024, 100, limit),
            )
            .unwrap(),
        )
    }

    #[test]
    fn a_reporter_error_other_than_a_write_keeps_the_rendered_bytes() {
        // A template that fails after it rendered a prefix: the prefix
        // reaches the destination once, and the template error is returned.
        let mut sink = CountingWriter::default();
        let error = write_buffered(
            &*limited_template(6),
            &mut sink,
            FILE_REPORT_BUFFER_BYTES,
            &report_findings(),
            |error| format!("drain: {error}"),
        )
        .map(|_| ())
        .unwrap_err();
        assert_eq!(error, "template exceeded the 6-byte output limit");
        assert_eq!(sink.bytes, b"prefix");
        assert_eq!(sink.writes, 1);
        assert_eq!(sink.flushes, 0);

        // A destination that rejects the prefix gives its own error first.
        let mut sink = ShortWriter::new(Some(3), WriteFault::Injected);
        let error = write_buffered(
            &*limited_template(6),
            &mut sink,
            FILE_REPORT_BUFFER_BYTES,
            &report_findings(),
            |error| format!("drain: {error}"),
        )
        .map(|_| ())
        .unwrap_err();
        assert_eq!(error, "drain: injected late write failure");
        assert_eq!(sink.bytes, b"pre");
        assert_eq!(sink.writes_after_failure, 0);
    }

    #[test]
    fn a_template_error_keeps_the_rendered_prefix_in_a_report_file() {
        let directory = crate::test_support::temporary_directory("template-prefix");
        let path = directory.join("report.txt");
        let report = ReportPlan {
            target: ReportTarget::File(path.clone()),
            reporter: limited_template(6),
            format: ReportFormat::Template,
        };
        let error = report
            .write(&mut CountingWriter::default(), &report_findings())
            .unwrap_err();
        assert_eq!(error, "template exceeded the 6-byte output limit");
        assert_eq!(fs::read(&path).unwrap(), b"prefix");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_failed_buffered_report_write_is_not_retried_on_drop() {
        let findings = report_findings();
        for report in report_plans() {
            let mut expected = Vec::new();
            report.reporter.write(&mut expected, &findings).unwrap();
            // A small buffer fails while the report is written, and one larger
            // than the report fails when its bytes are drained at the end.
            for capacity in [FILE_REPORT_BUFFER_BYTES, expected.len() + 1] {
                for fail_after in [17, expected.len() - 1] {
                    let mut sink = ShortWriter::new(Some(fail_after), WriteFault::Injected);
                    let Err(error) = write_buffered(
                        &*report.reporter,
                        &mut sink,
                        capacity,
                        &findings,
                        |error| format!("drain: {error}"),
                    ) else {
                        panic!("a write failure must be visible");
                    };
                    let context = format!("{} with {capacity} bytes", report.format);
                    assert!(error.contains("injected late write failure"), "{context}");
                    // A buffer larger than the report fails only at the end.
                    if capacity > expected.len() {
                        assert_eq!(error, "drain: injected late write failure", "{context}");
                    }
                    assert_eq!(sink.bytes, expected[..fail_after], "{context}");
                    assert_eq!(sink.writes_after_failure, 0, "{context}");
                }
            }
        }
    }

    #[test]
    fn stdout_builtin_reports_surface_line_buffered_write_failures() {
        let findings = report_findings();
        for report in report_plans()
            .into_iter()
            .filter(|report| report.format != ReportFormat::Template)
        {
            for count in [0, findings.len()] {
                let findings = &findings[..count];
                let mut expected = Vec::new();
                report.reporter.write(&mut expected, findings).unwrap();
                if expected.is_empty() {
                    continue;
                }
                for limit in [2, expected.len() - 1] {
                    let sink = ShortWriter::new(Some(limit), WriteFault::Injected);
                    let mut stdout = io::LineWriter::with_capacity(1024, sink);
                    let error = report.write(&mut stdout, findings).unwrap_err();
                    assert!(error.contains("injected late write failure"), "{error}");
                    assert_eq!(
                        stdout.get_ref().bytes,
                        expected[..limit],
                        "{}",
                        report.format
                    );
                    // Inspect before dropping the caller-owned LineWriter, which
                    // retains its own independent buffer and drop behavior.
                    assert_eq!(
                        stdout.get_ref().writes_after_failure,
                        0,
                        "{}",
                        report.format
                    );
                    assert_eq!(stdout.get_ref().flushes, 0, "{}", report.format);
                }
            }
        }
    }

    #[test]
    fn stdout_builtin_reports_reject_zero_progress_and_preserve_custom_write_zero_errors() {
        let findings = report_findings();
        for report in report_plans()
            .into_iter()
            .filter(|report| report.format != ReportFormat::Template)
        {
            // A small report drains at completion; a large report also drains
            // during rendering. Empty CSV emits no bytes and cannot hit WriteZero.
            for count in [0, 1, findings.len()] {
                if count == 0 && report.format == ReportFormat::Csv {
                    continue;
                }
                for fault in [WriteFault::ZeroProgress, WriteFault::CustomWriteZero] {
                    let mut sink = ShortWriter::new(Some(0), fault);
                    let error = report.write(&mut sink, &findings[..count]).unwrap_err();
                    if matches!(fault, WriteFault::CustomWriteZero) {
                        assert!(
                            error.contains("injected custom zero-write failure"),
                            "{error}"
                        );
                    }
                    assert!(sink.bytes.is_empty());
                    assert_eq!(sink.writes_after_failure, 0, "{}", report.format);
                    assert_eq!(sink.flushes, 0, "{}", report.format);

                    let sink = ShortWriter::new(Some(0), fault);
                    let mut stdout = io::LineWriter::with_capacity(1024, sink);
                    let error = report.write(&mut stdout, &findings[..count]).unwrap_err();
                    if matches!(fault, WriteFault::CustomWriteZero) {
                        assert!(
                            error.contains("injected custom zero-write failure"),
                            "{error}"
                        );
                    }
                    assert!(stdout.get_ref().bytes.is_empty());
                    assert_eq!(
                        stdout.get_ref().writes_after_failure,
                        0,
                        "{}",
                        report.format
                    );
                    assert_eq!(stdout.get_ref().flushes, 0, "{}", report.format);
                }
            }
        }
    }

    #[test]
    fn stdout_template_errors_retain_the_rendered_prefix_without_flushing() {
        let report = ReportPlan {
            target: ReportTarget::Stdout,
            reporter: Box::new(
                TemplateReporter::from_str(
                    "prefix{{range .}}tail{{end}}",
                    TemplateLimits::new(1024, 100, 6),
                )
                .unwrap(),
            ),
            format: ReportFormat::Template,
        };
        let mut sink = CountingWriter::default();
        let error = report.write(&mut sink, &report_findings()).unwrap_err();
        assert_eq!(error, "template exceeded the 6-byte output limit");
        assert_eq!(sink.bytes, b"prefix");
        assert_eq!(sink.flushes, 0);

        let error = report
            .write(&mut WriteFailure, &report_findings())
            .unwrap_err();
        assert_eq!(
            error,
            "could not write template report: injected write failure"
        );
    }

    #[test]
    fn stdout_template_line_write_error_precedes_later_output_limit() {
        let report = ReportPlan {
            target: ReportTarget::Stdout,
            reporter: Box::new(
                TemplateReporter::from_str(
                    "prefix\n{{range .}}tail{{end}}",
                    TemplateLimits::new(1024, 100, 7),
                )
                .unwrap(),
            ),
            format: ReportFormat::Template,
        };
        let sink = ShortWriter::new(Some(2), WriteFault::Injected);
        let mut stdout = io::LineWriter::with_capacity(1024, sink);
        let error = report.write(&mut stdout, &report_findings()).unwrap_err();
        assert_eq!(
            error,
            "could not write template report: injected late write failure"
        );
        assert_eq!(stdout.get_ref().bytes, b"pr");
        assert_eq!(stdout.get_ref().flushes, 0);
    }

    #[test]
    fn stdout_template_limit_does_not_drain_the_callers_pending_line() {
        let report = ReportPlan {
            target: ReportTarget::Stdout,
            reporter: Box::new(
                TemplateReporter::from_str(
                    "{{range .}}x{{end}}!",
                    TemplateLimits::new(1024, 10_000, 1500),
                )
                .unwrap(),
            ),
            format: ReportFormat::Template,
        };
        let findings = vec![report_findings().remove(0); 1500];
        let sink = ShortWriter::new(Some(1100), WriteFault::Injected);
        let mut stdout = io::LineWriter::with_capacity(1024, sink);
        let error = report.write(&mut stdout, &findings).unwrap_err();
        assert_eq!(error, "template exceeded the 1500-byte output limit");
        assert_eq!(stdout.get_ref().bytes, vec![b'x'; 1024]);
        assert!(!stdout.get_ref().failed);
        assert_eq!(stdout.get_ref().flushes, 0);
    }

    #[test]
    fn stdout_report_flush_failures_are_returned() {
        let findings = report_findings();
        for report in report_plans() {
            for findings in [&[][..], findings.as_slice()] {
                let mut expected = Vec::new();
                report.reporter.write(&mut expected, findings).unwrap();
                let mut sink = FlushFailure(Vec::new());
                let error = report
                    .write(&mut sink, findings)
                    .expect_err("flush failure must be visible");
                assert!(error.contains("could not flush stdout report"), "{error}");
                assert!(error.contains("injected flush failure"), "{error}");
                assert_eq!(sink.0, expected, "{}", report.format);
            }
        }
    }
}
