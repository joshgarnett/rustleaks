//! The cases of the detection corpus and their recorded findings.
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use rustleaks_core::Engine;
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::{
    CommitMetadata, Finding, Fragment, Location, RequiredFinding, ScanOptions,
};
use serde::Deserialize;

#[allow(dead_code, reason = "each test uses part of the shared module")]
#[path = "support/corpus.rs"]
mod corpus;

use corpus::{
    CanonicalFinding, CanonicalFragment, CanonicalRequiredFinding, canonical_finding,
    decode_base64, encode_base64, json_lines_with_operation,
};

#[derive(Deserialize)]
struct Request {
    id: String,
    #[serde(default)]
    scope_disposition: String,
    #[serde(default)]
    config_base64: String,
    #[serde(default)]
    config_fixture: String,
    fragment: RequestFragment,
    options: RequestOptions,
}

#[derive(Deserialize)]
struct RequestFragment {
    content_base64: String,
    file_base64: String,
    windows_file_base64: String,
    symlink_file_base64: String,
    commit_base64: String,
    start_line: usize,
    author_base64: String,
    email_base64: String,
    date_base64: String,
    message_base64: String,
    inherited_from_finding: bool,
}

#[derive(Deserialize)]
struct RequestOptions {
    #[serde(default)]
    max_decode_depth: i64,
    max_target_megabytes: i64,
    ignore_allow_marker: bool,
}

#[derive(Deserialize)]
struct Response {
    id: String,
    findings: Vec<CanonicalFinding>,
    error: Option<serde_json::Value>,
}

#[test]
fn canonical_adapter_preserves_every_nested_protocol_field() {
    let fragment = Fragment::builder([0xff, b'r', b'a', b'w'])
        .file_path(b"path/file".to_vec())
        .windows_file_path(b"path\\file".to_vec())
        .symlink_file(b"link".to_vec())
        .commit(b"commit".to_vec())
        .start_line(17)
        .inherited_from_finding(true)
        .build();
    let required = RequiredFinding::builder()
        .rule_id(b"required".to_vec())
        .location(Location::new(3, 4, 5, 6).unwrap())
        .line([0xfe, b'l'])
        .match_text(b"match".to_vec())
        .secret(b"secret".to_vec())
        .build()
        .unwrap();
    let finding = Finding::builder()
        .rule_id(b"primary".to_vec())
        .location(Location::new(1, 1, 1, 1).unwrap())
        .fragment(fragment)
        .required_findings([required])
        .build()
        .unwrap();

    let canonical = canonical_finding(&finding);
    assert_eq!(
        canonical.fragment,
        Some(CanonicalFragment {
            raw_base64: encode_base64(&[0xff, b'r', b'a', b'w']),
            bytes_base64: String::new(),
            bytes_nil: None,
            file_base64: encode_base64(b"path/file"),
            windows_file_base64: encode_base64(b"path\\file"),
            symlink_file_base64: encode_base64(b"link"),
            commit_base64: encode_base64(b"commit"),
            start_line: 17,
            inherited_from_finding: true,
            commit_info: None,
        })
    );
    assert_eq!(
        canonical.required_findings,
        vec![CanonicalRequiredFinding {
            rule_id: "required".to_owned(),
            start_line: 3,
            end_line: 4,
            start_column: 5,
            end_column: 6,
            line_base64: encode_base64(&[0xfe, b'l']),
            match_base64: encode_base64(b"match"),
            secret_base64: encode_base64(b"secret"),
        }]
    );
}

#[test]
fn direct_detector_corpus_matches_expected_outcomes() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/detect-corpus");
    replay_detector_corpus(&corpus);
}

#[test]
fn decoder_detector_corpus_matches_expected_outcomes() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/decoder-corpus");
    replay_detector_corpus(&corpus);
}

fn replay_detector_corpus(corpus: &Path) {
    let requests =
        json_lines_with_operation::<Request>(&corpus.join("requests-v1.jsonl"), "detect");
    let responses =
        json_lines_with_operation::<Response>(&corpus.join("outcomes-v1.jsonl"), "detect");
    assert_eq!(requests.len(), responses.len());

    for (request, response) in requests.into_iter().zip(responses) {
        assert_eq!(request.id, response.id);
        if request.config_base64.is_empty() && request.config_fixture.is_empty() {
            continue;
        }
        assert!(
            !request.scope_disposition.contains("deferred"),
            "{}",
            request.id
        );
        if let Some(error) = &response.error {
            // A configuration that Rustleaks rejects, such as a NaN entropy.
            assert_eq!(error["class"], "config", "{}: recorded error", request.id);
            assert!(response.findings.is_empty(), "{}", request.id);
            let message = ConfigLoader::new()
                .load_toml(&config_text(&request))
                .unwrap_err()
                .to_string();
            assert_eq!(error["message"], message.as_str(), "{}", request.id);
            continue;
        }
        let mut actual = scan_detector_request(&request);
        actual.sort_by_cached_key(|finding| serde_json::to_string(finding).unwrap());
        let mut expected = response.findings;
        expected.sort_by_cached_key(|finding| serde_json::to_string(finding).unwrap());
        assert_eq!(actual, expected, "detector corpus case {}", request.id);
    }
}

/// The configuration of a case.
///
/// The copied `simple.toml` has two `google` rules, so it fails to load. A
/// case whose configuration is that file scans with the Rustleaks copy in
/// `testdata/configs/`, which leaves out the first one, as Gitleaks did when
/// it loaded the file.
fn config_text(request: &Request) -> String {
    let testdata = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let fixtures = testdata.join("fixtures/upstream/testdata/config");
    let mut config_bytes = if request.config_fixture.is_empty() {
        decode_base64(&request.config_base64)
    } else {
        fs::read(fixtures.join(&request.config_fixture)).unwrap()
    };
    if config_bytes == fs::read(fixtures.join("simple.toml")).unwrap() {
        config_bytes = fs::read(testdata.join("configs/simple.toml")).unwrap();
    }
    String::from_utf8(config_bytes).unwrap()
}

fn scan_detector_request(request: &Request) -> Vec<CanonicalFinding> {
    let config = ConfigLoader::new()
        .load_toml(&config_text(request))
        .unwrap();
    let engine = Engine::builder(config).build().unwrap();

    let content = decode_base64(&request.fragment.content_base64);
    let file = decode_base64(&request.fragment.file_base64);
    let windows_file = decode_base64(&request.fragment.windows_file_base64);
    let symlink_file = decode_base64(&request.fragment.symlink_file_base64);
    let commit = decode_base64(&request.fragment.commit_base64);
    let author = decode_base64(&request.fragment.author_base64);
    let email = decode_base64(&request.fragment.email_base64);
    let date = decode_base64(&request.fragment.date_base64);
    let message = decode_base64(&request.fragment.message_base64);
    let has_metadata = [&author, &email, &date, &message]
        .into_iter()
        .any(|value| !value.is_empty());
    let mut fragment = Fragment::builder(content)
        .file_path(file)
        .windows_file_path(windows_file)
        .symlink_file(symlink_file)
        .commit(commit)
        .start_line(request.fragment.start_line)
        .inherited_from_finding(request.fragment.inherited_from_finding);
    if has_metadata {
        fragment = fragment.commit_metadata(
            CommitMetadata::builder()
                .author_name(author)
                .author_email(email)
                .date(date)
                .message(message)
                .build(),
        );
    }

    // The corpus megabyte setting truncates len/1_000_000 before it compares.
    // Express that inclusive boundary in the exact-byte option.
    let maximum = (request.options.max_target_megabytes > 0).then(|| {
        usize::try_from(request.options.max_target_megabytes)
            .unwrap()
            .saturating_add(1)
            .saturating_mul(1_000_000)
            .saturating_sub(1)
    });
    let options = ScanOptions::builder()
        .max_decode_depth(canonical_decode_depth(request.options.max_decode_depth))
        .max_target_bytes(maximum)
        .honor_allow_markers(!request.options.ignore_allow_marker)
        .build();
    engine
        .scan_fragment(&fragment.build(), &options)
        .findings()
        .iter()
        .map(canonical_finding)
        .collect::<Vec<_>>()
}

#[test]
fn bootstrap_detector_rows_keep_exact_detection_fields() {
    let (requests, outcomes) = bootstrap_rows();
    for (request, response) in requests.into_iter().zip(outcomes).take(3) {
        assert_eq!(request["protocol_version"], 1);
        assert!(response["error"].is_null());
        let mut projected = request.clone();
        for field in [
            "file_base64",
            "windows_file_base64",
            "symlink_file_base64",
            "commit_base64",
            "author_base64",
            "email_base64",
            "date_base64",
            "message_base64",
        ] {
            projected["fragment"]
                .as_object_mut()
                .unwrap()
                .entry(field)
                .or_insert_with(|| serde_json::json!(""));
        }
        projected["fragment"]["inherited_from_finding"] = serde_json::json!(false);
        projected["options"]["max_target_megabytes"] = serde_json::json!(0);
        projected["options"]["ignore_allow_marker"] = serde_json::json!(false);
        let request: Request = serde_json::from_value(projected).unwrap();
        let actual = scan_detector_request(&request);
        let mut expected = response["findings"].as_array().unwrap().clone();
        for finding in &mut expected {
            finding["fragment"] = serde_json::Value::Null;
            finding["required_findings"] = serde_json::json!([]);
            // Remote metadata belongs to sources. The link is checked by
            // git_scm::bootstrap_source_link_matches_the_recorded_bytes.
            if request.id == "custom-basic" {
                assert_eq!(
                    decode_base64(finding["link_base64"].as_str().unwrap()),
                    b"https://github.com/acme/repo.git/blob/abcdef1234567890/src/example.txt#L1"
                );
            } else {
                assert_eq!(finding["link_base64"], "");
            }
            finding["link_base64"] = serde_json::json!("");
        }
        let expected = expected
            .into_iter()
            .map(|value| serde_json::from_value::<CanonicalFinding>(value).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(actual, expected, "bootstrap detector case {}", request.id);
    }
}

#[test]
fn a_malformed_regex_is_a_configuration_error() {
    let (requests, outcomes) = bootstrap_rows();
    let config = decode_base64(requests[3]["config_base64"].as_str().unwrap());
    // The recorded outcome is a panic. Rustleaks returns a structured error.
    assert_eq!(outcomes[3]["error"]["class"], "panic");
    assert!(matches!(
        ConfigLoader::new().load_toml(std::str::from_utf8(&config).unwrap()),
        Err(rustleaks_core::config::ConfigError::InvalidPattern { .. })
    ));
}

fn bootstrap_rows() -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/detect-corpus");
    let requests = json_lines_with_operation::<serde_json::Value>(
        &corpus.join("bootstrap-requests.jsonl"),
        "detect",
    );
    let outcomes = json_lines_with_operation::<serde_json::Value>(
        &corpus.join("bootstrap-outcomes.jsonl"),
        "detect",
    );
    let ids = [
        "custom-basic",
        "custom-invalid-utf8",
        "custom-allow-marker",
        "malformed-regex-panic",
    ];
    for rows in [&requests, &outcomes] {
        assert_eq!(rows.len(), ids.len());
        assert_eq!(
            rows.iter()
                .map(|row| row["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ids
        );
    }
    (requests, outcomes)
}

// The corpus records a signed depth; zero and negative depths mean no decoding.
fn canonical_decode_depth(depth: i64) -> usize {
    usize::try_from(depth).unwrap_or(0)
}
