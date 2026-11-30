use std::io::Write;

use rustleaks_core::config::{CompiledConfig, CompiledRule};
use rustleaks_core::model::{ByteText, Finding};

use crate::go_json::{write_indent, write_string, write_string_body};
use crate::{ReportError, Reporter, try_copy_str};

/// Rule metadata retained in `SARIF` configuration order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportRule {
    id: String,
    description: String,
}

impl ReportRule {
    /// Fallibly copies one `SARIF` rule descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError::Allocation`] if either caller-sized string
    /// cannot be reserved.
    pub fn try_new(id: &str, description: &str) -> Result<Self, ReportError> {
        Ok(Self {
            id: try_copy_str(id).map_err(ReportError::Allocation)?,
            description: try_copy_str(description).map_err(ReportError::Allocation)?,
        })
    }

    fn try_from_compiled(rule: &CompiledRule) -> Result<Self, ReportError> {
        Self::try_new(rule.id(), rule.description())
    }
}

/// `SARIF` 2.1.0 report writer.
#[derive(Clone, Debug, Default)]
pub struct SarifReporter {
    rules: Vec<ReportRule>,
}

impl SarifReporter {
    /// Creates a reporter with the supplied ordered rule metadata.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError::Allocation`] if the caller-sized rule vector
    /// cannot grow.
    pub fn try_new(rules: impl IntoIterator<Item = ReportRule>) -> Result<Self, ReportError> {
        let mut collected = Vec::new();
        for rule in rules {
            if collected.len() == collected.capacity() {
                collected.try_reserve(1).map_err(ReportError::Allocation)?;
            }
            collected.push(rule);
        }
        Ok(Self { rules: collected })
    }

    /// Copies rule metadata in report order (see
    /// [`CompiledConfig::ordered_rules`]).
    ///
    /// # Errors
    ///
    /// Returns [`ReportError::Allocation`] if caller-sized rule metadata
    /// cannot be copied or reserved.
    pub fn try_from_config(config: &CompiledConfig) -> Result<Self, ReportError> {
        let mut rules = Vec::new();
        for rule in config.ordered_rules() {
            if rules.len() == rules.capacity() {
                rules.try_reserve(1).map_err(ReportError::Allocation)?;
            }
            rules.push(ReportRule::try_from_compiled(rule)?);
        }
        Ok(Self { rules })
    }
}

impl Reporter for SarifReporter {
    fn write(&self, writer: &mut dyn Write, findings: &[Finding]) -> Result<(), ReportError> {
        writer.write_all(b"{")?;
        field(writer, 1, b"$schema")?;
        write_string(writer, b"https://json.schemastore.org/sarif-2.1.0.json")?;
        writer.write_all(b",")?;
        field(writer, 1, b"version")?;
        write_string(writer, b"2.1.0")?;
        writer.write_all(b",")?;
        field(writer, 1, b"runs")?;
        writer.write_all(b"[\n")?;
        write_indent(writer, b" ", 2)?;
        writer.write_all(b"{")?;
        field(writer, 3, b"tool")?;
        writer.write_all(b"{")?;
        field(writer, 4, b"driver")?;
        write_driver(writer, &self.rules)?;
        close_object(writer, 3, true)?;
        field(writer, 3, b"results")?;
        write_results(writer, findings)?;
        close_object(writer, 2, false)?;
        writer.write_all(b"\n ]\n}\n")?;
        Ok(())
    }
}

/// SARIF `tool.driver.name`.
const TOOL_NAME: &[u8] = b"rustleaks";
/// SARIF `tool.driver.semanticVersion`: the Rustleaks package version.
const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
/// SARIF `tool.driver.informationUri`.
const TOOL_URI: &[u8] = b"https://github.com/joshgarnett/rustleaks";

fn write_driver(writer: &mut dyn Write, rules: &[ReportRule]) -> Result<(), ReportError> {
    writer.write_all(b"{")?;
    text_member(writer, 5, b"name", TOOL_NAME, true)?;
    text_member(writer, 5, b"semanticVersion", TOOL_VERSION.as_bytes(), true)?;
    text_member(writer, 5, b"informationUri", TOOL_URI, true)?;
    field(writer, 5, b"rules")?;
    if rules.is_empty() {
        writer.write_all(b"[]")?;
    } else {
        writer.write_all(b"[\n")?;
        for (index, rule) in rules.iter().enumerate() {
            write_indent(writer, b" ", 6)?;
            writer.write_all(b"{")?;
            text_member(writer, 7, b"id", rule.id.as_bytes(), true)?;
            field(writer, 7, b"shortDescription")?;
            writer.write_all(b"{")?;
            text_member(writer, 8, b"text", rule.description.as_bytes(), false)?;
            close_object(writer, 7, false)?;
            close_object(writer, 6, index + 1 != rules.len())?;
            writer.write_all(b"\n")?;
        }
        write_indent(writer, b" ", 5)?;
        writer.write_all(b"]")?;
    }
    writer.write_all(b"\n")?;
    write_indent(writer, b" ", 4)?;
    writer.write_all(b"}")?;
    Ok(())
}

fn write_results(writer: &mut dyn Write, findings: &[Finding]) -> Result<(), ReportError> {
    if findings.is_empty() {
        writer.write_all(b"[]")?;
        return Ok(());
    }
    writer.write_all(b"[\n")?;
    for (index, finding) in findings.iter().enumerate() {
        write_indent(writer, b" ", 4)?;
        write_result(writer, finding)?;
        if index + 1 != findings.len() {
            writer.write_all(b",")?;
        }
        writer.write_all(b"\n")?;
    }
    write_indent(writer, b" ", 3)?;
    writer.write_all(b"]")?;
    Ok(())
}

fn write_result(writer: &mut dyn Write, finding: &Finding) -> Result<(), ReportError> {
    writer.write_all(b"{")?;
    field(writer, 5, b"message")?;
    writer.write_all(b"{")?;
    field(writer, 6, b"text")?;
    write_message(writer, finding)?;
    close_object(writer, 5, true)?;
    text_member(writer, 5, b"ruleId", finding.rule_id().as_bytes(), true)?;
    field(writer, 5, b"locations")?;
    write_location(writer, finding)?;
    writer.write_all(b",")?;
    field(writer, 5, b"partialFingerprints")?;
    write_partial_fingerprints(writer, finding)?;
    writer.write_all(b",")?;
    field(writer, 5, b"properties")?;
    write_properties(writer, finding.tags())?;
    writer.write_all(b"\n")?;
    write_indent(writer, b" ", 4)?;
    writer.write_all(b"}")?;
    Ok(())
}

fn write_message(writer: &mut dyn Write, finding: &Finding) -> Result<(), ReportError> {
    writer.write_all(b"\"")?;
    write_string_body(writer, finding.rule_id().as_bytes())?;
    writer.write_all(b" has detected secret for file ")?;
    write_string_body(writer, finding.file().as_bytes())?;
    if finding.commit().is_empty() {
        writer.write_all(b".\"")?;
    } else {
        writer.write_all(b" at commit ")?;
        write_string_body(writer, finding.commit().as_bytes())?;
        writer.write_all(b".\"")?;
    }
    Ok(())
}

fn write_location(writer: &mut dyn Write, finding: &Finding) -> Result<(), ReportError> {
    let location = finding.location();
    let uri = if finding.symlink_file().is_empty() {
        finding.file()
    } else {
        finding.symlink_file()
    };
    writer.write_all(b"[\n")?;
    write_indent(writer, b" ", 6)?;
    writer.write_all(b"{")?;
    field(writer, 7, b"physicalLocation")?;
    writer.write_all(b"{")?;
    field(writer, 8, b"artifactLocation")?;
    writer.write_all(b"{")?;
    text_member(writer, 9, b"uri", uri.as_bytes(), false)?;
    close_object(writer, 8, true)?;
    // A finding of a rule with only a `path` pattern has line and column 0.
    // SARIF 2.1.0 counts lines and columns from 1, and GitHub code scanning
    // requires all four region fields, so such a finding points at the start
    // of the file. A match that ends after the last line break of its
    // fragment has end column 0 in the other reports; its region ends where
    // the match ends.
    let (start_line, start_column, end_line, end_column) = if location.start_line() == 0 {
        (1, 1, 1, 1)
    } else {
        (
            location.start_line(),
            location.start_column(),
            location.last_line(),
            location.last_column(),
        )
    };
    field(writer, 8, b"region")?;
    writer.write_all(b"{")?;
    number_member(writer, 9, b"startLine", start_line, true)?;
    number_member(writer, 9, b"startColumn", start_column, true)?;
    number_member(writer, 9, b"endLine", end_line, true)?;
    number_member(writer, 9, b"endColumn", end_column, true)?;
    field(writer, 9, b"snippet")?;
    writer.write_all(b"{")?;
    text_member(writer, 10, b"text", finding.secret().as_bytes(), false)?;
    close_object(writer, 9, false)?;
    close_object(writer, 8, false)?;
    close_object(writer, 7, false)?;
    close_object(writer, 6, false)?;
    writer.write_all(b"\n")?;
    write_indent(writer, b" ", 5)?;
    writer.write_all(b"]")?;
    Ok(())
}

fn write_partial_fingerprints(
    writer: &mut dyn Write,
    finding: &Finding,
) -> Result<(), ReportError> {
    writer.write_all(b"{")?;
    text_member(writer, 6, b"commitSha", finding.commit().as_bytes(), true)?;
    text_member(writer, 6, b"email", finding.email().as_bytes(), true)?;
    text_member(writer, 6, b"author", finding.author().as_bytes(), true)?;
    text_member(writer, 6, b"date", finding.date().as_bytes(), true)?;
    text_member(
        writer,
        6,
        b"commitMessage",
        finding.message().as_bytes(),
        false,
    )?;
    writer.write_all(b"\n")?;
    write_indent(writer, b" ", 5)?;
    writer.write_all(b"}")?;
    Ok(())
}

fn write_properties(writer: &mut dyn Write, tags: &[ByteText]) -> Result<(), ReportError> {
    writer.write_all(b"{")?;
    field(writer, 6, b"tags")?;
    if tags.is_empty() {
        writer.write_all(b"[]")?;
    } else {
        writer.write_all(b"[\n")?;
        for (index, tag) in tags.iter().enumerate() {
            write_indent(writer, b" ", 7)?;
            write_string(writer, tag.as_bytes())?;
            if index + 1 != tags.len() {
                writer.write_all(b",")?;
            }
            writer.write_all(b"\n")?;
        }
        write_indent(writer, b" ", 6)?;
        writer.write_all(b"]")?;
    }
    writer.write_all(b"\n")?;
    write_indent(writer, b" ", 5)?;
    writer.write_all(b"}")?;
    Ok(())
}

fn field(writer: &mut dyn Write, depth: usize, name: &[u8]) -> Result<(), ReportError> {
    writer.write_all(b"\n")?;
    write_indent(writer, b" ", depth)?;
    write_string(writer, name)?;
    writer.write_all(b": ")?;
    Ok(())
}

fn text_member(
    writer: &mut dyn Write,
    depth: usize,
    name: &[u8],
    value: &[u8],
    comma: bool,
) -> Result<(), ReportError> {
    field(writer, depth, name)?;
    write_string(writer, value)?;
    if comma {
        writer.write_all(b",")?;
    }
    Ok(())
}

fn number_member(
    writer: &mut dyn Write,
    depth: usize,
    name: &[u8],
    value: usize,
    comma: bool,
) -> Result<(), ReportError> {
    field(writer, depth, name)?;
    write!(writer, "{value}")?;
    if comma {
        writer.write_all(b",")?;
    }
    Ok(())
}

fn close_object(writer: &mut dyn Write, depth: usize, comma: bool) -> Result<(), ReportError> {
    writer.write_all(b"\n")?;
    write_indent(writer, b" ", depth)?;
    writer.write_all(b"}")?;
    if comma {
        writer.write_all(b",")?;
    }
    Ok(())
}
