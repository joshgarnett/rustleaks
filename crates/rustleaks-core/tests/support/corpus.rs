//! Shared helpers for the tests that read the corpora under `testdata/`. The
//! core corpus tests include this file, and so do the Git and source corpus
//! tests of `rustleaks-sources`. The report corpus test of
//! `rustleaks-report` keeps its own small helpers, because this file needs
//! serde, which that crate does not have as a dev-dependency.
//!
//! `CanonicalFinding` is the finding record that the corpora store. Its
//! coordinates are `i64` because some composite-corpus records hold negative
//! lines; every other corpus holds only non-negative values. Some request
//! records leave out `fragment` and `required_findings`. The source and Git
//! corpora also record `bytes_nil`, and the Git corpus `commit_info`, in each
//! fragment.

use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustleaks_core::model::{CommitMetadata, Finding, Fragment, RequiredFinding};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalFinding {
    pub rule_id: String,
    pub description_base64: String,
    pub start_line: i64,
    pub end_line: i64,
    pub start_column: i64,
    pub end_column: i64,
    pub line_base64: String,
    pub match_base64: String,
    pub secret_base64: String,
    pub file_base64: String,
    pub symlink_file_base64: String,
    pub commit_base64: String,
    pub link_base64: String,
    pub entropy_bits: u32,
    pub author_base64: String,
    pub email_base64: String,
    pub date_base64: String,
    pub message_base64: String,
    pub tags_base64: Vec<String>,
    pub fingerprint_base64: String,
    #[serde(default)]
    pub fragment: Option<CanonicalFragment>,
    #[serde(default)]
    pub required_findings: Vec<CanonicalRequiredFinding>,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalFragment {
    pub raw_base64: String,
    pub bytes_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_nil: Option<bool>,
    pub file_base64: String,
    pub windows_file_base64: String,
    pub symlink_file_base64: String,
    pub commit_base64: String,
    pub start_line: i64,
    pub inherited_from_finding: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_info: Option<CanonicalCommitInfo>,
}

/// The commit of a Git corpus fragment. The recorded `remote` field is not
/// compared.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[allow(
    clippy::struct_field_names,
    reason = "the field names match the recorded JSON keys"
)]
pub struct CanonicalCommitInfo {
    pub author_name_base64: String,
    pub author_email_base64: String,
    pub date_base64: String,
    pub message_base64: String,
    pub sha_base64: String,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalRequiredFinding {
    pub rule_id: String,
    pub start_line: i64,
    pub end_line: i64,
    pub start_column: i64,
    pub end_column: i64,
    pub line_base64: String,
    pub match_base64: String,
    pub secret_base64: String,
}

fn coordinate(value: usize) -> i64 {
    i64::try_from(value).unwrap()
}

/// A recorded coordinate as `usize`.
pub fn unsigned(value: i64) -> usize {
    usize::try_from(value).unwrap()
}

pub fn canonical_finding(finding: &Finding) -> CanonicalFinding {
    CanonicalFinding {
        rule_id: finding.rule_id().to_string_lossy().into_owned(),
        description_base64: encode_base64(finding.description().as_bytes()),
        start_line: coordinate(finding.location().start_line()),
        end_line: coordinate(finding.location().end_line()),
        start_column: coordinate(finding.location().start_column()),
        end_column: coordinate(finding.location().end_column()),
        line_base64: encode_base64(finding.line().as_bytes()),
        match_base64: encode_base64(finding.match_text().as_bytes()),
        secret_base64: encode_base64(finding.secret().as_bytes()),
        file_base64: encode_base64(finding.file().as_bytes()),
        symlink_file_base64: encode_base64(finding.symlink_file().as_bytes()),
        commit_base64: encode_base64(finding.commit().as_bytes()),
        link_base64: encode_base64(finding.link().as_bytes()),
        entropy_bits: finding.entropy().to_bits(),
        author_base64: encode_base64(finding.author().as_bytes()),
        email_base64: encode_base64(finding.email().as_bytes()),
        date_base64: encode_base64(finding.date().as_bytes()),
        message_base64: encode_base64(finding.message().as_bytes()),
        tags_base64: finding
            .tags()
            .iter()
            .map(|tag| encode_base64(tag.as_bytes()))
            .collect(),
        fingerprint_base64: encode_base64(finding.fingerprint().as_bytes()),
        fragment: finding.fragment().map(canonical_fragment),
        required_findings: finding
            .required_findings()
            .iter()
            .map(canonical_required_finding)
            .collect(),
    }
}

/// The record of a fragment, with an empty `bytes_base64`: Rust has one
/// byte-first content representation, so the Go-compatible `Fragment.Bytes`
/// projection is always empty. The source and Git corpus tests set
/// `bytes_base64`, `bytes_nil` and `commit_info` as their corpus records them.
pub fn canonical_fragment(fragment: &Fragment) -> CanonicalFragment {
    CanonicalFragment {
        raw_base64: encode_base64(fragment.content().as_bytes()),
        bytes_base64: String::new(),
        bytes_nil: None,
        file_base64: encode_base64(fragment.file_path().as_bytes()),
        windows_file_base64: encode_base64(fragment.windows_file_path().as_bytes()),
        symlink_file_base64: encode_base64(fragment.symlink_file().as_bytes()),
        commit_base64: encode_base64(fragment.commit().as_bytes()),
        start_line: coordinate(fragment.start_line()),
        inherited_from_finding: fragment.inherited_from_finding(),
        commit_info: None,
    }
}

pub fn canonical_commit_info(metadata: &CommitMetadata) -> CanonicalCommitInfo {
    CanonicalCommitInfo {
        author_name_base64: encode_base64(metadata.author_name().as_bytes()),
        author_email_base64: encode_base64(metadata.author_email().as_bytes()),
        date_base64: encode_base64(metadata.date().as_bytes()),
        message_base64: encode_base64(metadata.message().as_bytes()),
        sha_base64: encode_base64(metadata.sha().as_bytes()),
    }
}

pub fn canonical_required_finding(finding: &RequiredFinding) -> CanonicalRequiredFinding {
    CanonicalRequiredFinding {
        rule_id: finding.rule_id().to_string_lossy().into_owned(),
        start_line: coordinate(finding.location().start_line()),
        end_line: coordinate(finding.location().end_line()),
        start_column: coordinate(finding.location().start_column()),
        end_column: coordinate(finding.location().end_column()),
        line_base64: encode_base64(finding.line().as_bytes()),
        match_base64: encode_base64(finding.match_text().as_bytes()),
        secret_base64: encode_base64(finding.secret().as_bytes()),
    }
}

/// The Windows form of a recorded file path: `/` becomes `\` in the member
/// after the last `!` archive separator. A path without a separator changes
/// only when `whole_path` is true, and then every `/` becomes `\`.
pub fn windows_archive_path(value: &[u8], whole_path: bool) -> Vec<u8> {
    let mut result = value.to_vec();
    let inner_start = result
        .iter()
        .rposition(|byte| *byte == b'!')
        .map_or(if whole_path { 0 } else { result.len() }, |index| index + 1);
    for byte in &mut result[inner_start..] {
        if *byte == b'/' {
            *byte = b'\\';
        }
    }
    result
}

/// Reads one JSON value per non-blank line.
pub fn json_lines<T: for<'de> Deserialize<'de>>(path: &Path) -> Vec<T> {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("decode a row of {}: {error}", path.display()))
        })
        .collect()
}

/// Reads one JSON value per non-blank line, keeping only the values with no
/// `operation` field or with `operation` equal to `operation`.
pub fn json_lines_with_operation<T: for<'de> Deserialize<'de>>(
    path: &Path,
    operation: &str,
) -> Vec<T> {
    json_lines::<serde_json::Value>(path)
        .into_iter()
        .filter(|value| {
            value
                .get("operation")
                .is_none_or(|value| value == operation)
        })
        .map(|value| serde_json::from_value(value).unwrap())
        .collect()
}

/// Decodes standard base64 with padding.
pub fn decode_base64(encoded: &str) -> Vec<u8> {
    STANDARD.decode(encoded).unwrap()
}

/// Encodes standard base64 with padding.
pub fn encode_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}
