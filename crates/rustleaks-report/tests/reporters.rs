//! Output of the JSON, CSV, JUnit and SARIF reporters.
#![forbid(unsafe_code)]

use rustleaks_core::model::{Finding, Location};
use rustleaks_report::{
    CsvReporter, JsonReporter, JunitReporter, ReportRule, Reporter, SarifReporter,
};

#[path = "support/tool_identity.rs"]
mod tool_identity;

use tool_identity::with_rustleaks_identity;

fn simple_finding(description: &str, start_line: usize, commit: &str) -> Finding {
    Finding::builder()
        .rule_id("test-rule")
        .description(description)
        .location(Location::new(start_line, start_line + 1, 1, 2).unwrap())
        .match_text("line containing secret")
        .secret("a secret")
        .file("auth.py")
        .commit(commit)
        .author(if commit.is_empty() { "" } else { "John Doe" })
        .email(if commit.is_empty() {
            ""
        } else {
            "johndoe@gmail.com"
        })
        .date(if commit.is_empty() { "" } else { "10-19-2003" })
        .message(if commit.is_empty() { "" } else { "opps" })
        .build()
        .unwrap()
}

fn render(reporter: &dyn Reporter, findings: &[Finding]) -> Vec<u8> {
    let mut bytes = Vec::new();
    reporter.write(&mut bytes, findings).unwrap();
    bytes
}

#[test]
fn json_matches_upstream_fixtures_byte_for_byte() {
    let finding = simple_finding("", 1, "0000000000000000");
    assert_eq!(
        render(&JsonReporter, &[finding]),
        include_bytes!(
            "../../../testdata/fixtures/upstream/testdata/expected/report/json_simple.json"
        )
    );
    assert_eq!(
        render(&JsonReporter, &[]),
        include_bytes!("../../../testdata/fixtures/upstream/testdata/expected/report/empty.json")
    );
}

#[test]
fn csv_matches_upstream_fixture_byte_for_byte() {
    let finding = Finding::builder()
        .rule_id("test-rule")
        .location(Location::new(1, 2, 1, 2).unwrap())
        .match_text("line containing secret")
        .secret("a secret")
        .file("auth.py")
        .commit("0000000000000000")
        .author("John Doe")
        .email("johndoe@gmail.com")
        .date("10-19-2003")
        .message("opps")
        .fingerprint("fingerprint")
        .tags(["tag1", "tag2", "tag3"])
        .build()
        .unwrap();
    assert_eq!(
        render(&CsvReporter, &[finding]),
        include_bytes!(
            "../../../testdata/fixtures/upstream/testdata/expected/report/csv_simple.csv"
        )
    );
    assert!(render(&CsvReporter, &[]).is_empty());
}

#[test]
fn junit_matches_upstream_fixtures_with_the_rustleaks_suite_name() {
    let findings = [
        simple_finding("Test Rule", 1, "0000000000000000"),
        simple_finding("Test Rule", 2, ""),
    ];
    assert_eq!(
        render(&JunitReporter, &findings),
        with_rustleaks_identity(
            "junit",
            include_bytes!(
                "../../../testdata/fixtures/upstream/testdata/expected/report/junit_simple.xml"
            )
        )
    );
    assert_eq!(
        render(&JunitReporter, &[]),
        with_rustleaks_identity(
            "junit",
            include_bytes!(
                "../../../testdata/fixtures/upstream/testdata/expected/report/junit_empty.xml"
            )
        )
    );
}

#[test]
fn sarif_matches_upstream_fixture_with_the_rustleaks_driver() {
    let finding = Finding::builder()
        .rule_id("test-rule")
        .description("A test rule")
        .location(Location::new(1, 2, 1, 2).unwrap())
        .match_text("line containing secret")
        .secret("a secret")
        .file("auth.py")
        .commit("0000000000000000")
        .author("John Doe")
        .email("johndoe@gmail.com")
        .date("10-19-2003")
        .message("opps")
        .tags(["tag1", "tag2", "tag3"])
        .build()
        .unwrap();
    let reporter = SarifReporter::try_new([
        ReportRule::try_new("aws-access-key", "AWS Access Key").unwrap(),
        ReportRule::try_new("pypi", "PyPI upload token").unwrap(),
    ])
    .unwrap();
    assert_eq!(
        render(&reporter, &[finding]),
        with_rustleaks_identity(
            "sarif",
            include_bytes!(
                "../../../testdata/fixtures/upstream/testdata/expected/report/sarif_simple.sarif"
            )
        )
    );
}

#[test]
fn sarif_driver_names_rustleaks_and_its_version() {
    let reporter = SarifReporter::try_new([]).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&render(&reporter, &[])).unwrap();
    let driver = &report["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "rustleaks");
    assert_eq!(driver["semanticVersion"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        driver["informationUri"],
        "https://github.com/joshgarnett/rustleaks"
    );
    assert!(
        !String::from_utf8(render(&reporter, &[]))
            .unwrap()
            .contains("gitleaks")
    );
}

#[test]
fn sarif_points_a_path_only_finding_at_line_one_column_one() {
    // A rule with only a `path` pattern reports line and column 0. SARIF
    // 2.1.0 counts region lines and columns from 1, and GitHub code scanning
    // requires all four region fields.
    let path_only = Finding::builder()
        .rule_id("pkcs12-file")
        .location(Location::new(0, 0, 0, 0).unwrap())
        .match_text("file detected: keys/store.p12")
        .file("keys/store.p12")
        .build()
        .unwrap();
    let with_line = simple_finding("", 3, "");
    let reporter = SarifReporter::try_new([]).unwrap();
    let report: serde_json::Value =
        serde_json::from_slice(&render(&reporter, &[path_only.clone(), with_line])).unwrap();
    let region = |index: usize| {
        report["runs"][0]["results"][index]["locations"][0]["physicalLocation"]["region"].clone()
    };
    assert_eq!(
        region(0),
        serde_json::json!({
            "startLine": 1,
            "startColumn": 1,
            "endLine": 1,
            "endColumn": 1,
            "snippet": {"text": ""}
        })
    );
    // A finding with a line keeps its own region.
    assert_eq!(
        region(1),
        serde_json::json!({
            "startLine": 3,
            "startColumn": 1,
            "endLine": 4,
            "endColumn": 2,
            "snippet": {"text": "a secret"}
        })
    );

    // JSON, CSV and JUnit keep line and column 0.
    let json: serde_json::Value =
        serde_json::from_slice(&render(&JsonReporter, std::slice::from_ref(&path_only))).unwrap();
    for field in ["StartLine", "EndLine", "StartColumn", "EndColumn"] {
        assert_eq!(json[0][field], 0, "{field}");
    }
    let csv = render(&CsvReporter, std::slice::from_ref(&path_only));
    let columns = b"file detected: keys/store.p12,0,0,0,0,";
    assert!(
        csv.windows(columns.len()).any(|window| window == columns),
        "{}",
        String::from_utf8_lossy(&csv)
    );
    let junit = String::from_utf8(render(&JunitReporter, &[path_only])).unwrap();
    for field in ["StartLine", "EndLine", "StartColumn", "EndColumn"] {
        assert!(junit.contains(&format!("&#34;{field}&#34;: 0,")), "{junit}");
    }
}

#[test]
fn csv_preserves_bytes_and_uses_first_finding_for_link_column() {
    let first = Finding::builder()
        .rule_id([0xff, b',', b'"'])
        .location(Location::new(1, 1, 1, 1).unwrap())
        .link("https://example.test/one")
        .tags(["a b", "c"])
        .build()
        .unwrap();
    let second = Finding::builder()
        .rule_id("second")
        .location(Location::new(2, 2, 1, 1).unwrap())
        .build()
        .unwrap();
    let output = render(&CsvReporter, &[first, second]);
    assert!(output.starts_with(b"RuleID,Commit,File,SymlinkFile"));
    assert!(
        output
            .windows(5)
            .any(|window| window == [b'"', 0xff, b',', b'"', b'"'])
    );
    assert!(output.ends_with(b",\n"));
}

#[test]
fn csv_quotes_tag_join_separators_when_the_first_tag_is_empty() {
    let cases: &[(&[&[u8]], &[u8])] = &[
        (&[b"", b"alpha"], b",\" alpha\"\n"),
        (&[b"", b"", b"alpha"], b",\"  alpha\"\n"),
        (&[b"", b""], b",\" \"\n"),
        (&[b"", &[0xff]], b",\" \xff\"\n"),
        (&[b""], b",\n"),
        (&[], b",\n"),
        (&[b"alpha", b""], b",alpha \n"),
        (&[br"\."], b",\"\\.\"\n"),
    ];
    for (index, (tags, expected_suffix)) in cases.iter().enumerate() {
        let finding = Finding::builder()
            .rule_id("tag-case")
            .location(Location::new(1, 1, 1, 1).unwrap())
            .tags(tags.iter().copied())
            .build()
            .unwrap();
        let output = render(&CsvReporter, &[finding]);
        assert!(
            output.ends_with(expected_suffix),
            "tag serialization case {index} must preserve the Go CSV field bytes"
        );
    }
}

#[test]
fn junit_escapes_complete_unicode_scalars_and_preserves_xml_legal_del() {
    let replacement = "\u{fffd}".as_bytes();
    let cases: &[(&[u8], &[u8])] = &[
        ("\u{fffe}".as_bytes(), replacement),
        ("\u{ffff}".as_bytes(), replacement),
        (b"\x7f", b"\x7f"),
        (&[0xff, 0xfe], "\u{fffd}\u{fffd}".as_bytes()),
        ("\u{0085}".as_bytes(), "\u{0085}".as_bytes()),
    ];
    for (index, (description, expected)) in cases.iter().enumerate() {
        let finding = Finding::builder()
            .rule_id("xml-case")
            .description(*description)
            .location(Location::new(1, 1, 1, 1).unwrap())
            .build()
            .unwrap();
        let output = render(&JunitReporter, &[finding]);
        for name in [b"classname".as_slice(), b"type".as_slice()] {
            let mut attribute = name.to_vec();
            attribute.extend_from_slice(b"=\"");
            attribute.extend_from_slice(expected);
            attribute.push(b'"');
            assert!(
                output
                    .windows(attribute.len())
                    .any(|bytes| bytes == attribute),
                "XML character case {index} must escape one whole Unicode scalar"
            );
        }
    }
}
