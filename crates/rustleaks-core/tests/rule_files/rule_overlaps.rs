//! Reviewed rule overlaps: when two rules report the same secret at the same
//! place, only one finding is reported. Covers the `[[overlaps]]` loader
//! checks, the engine filter, and each reviewed pair in the built-in rules.
#![forbid(unsafe_code)]

use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;

use rustleaks_core::config::{
    CONNECTION_RULES_V1, ConfigLoader, EXTRA_RULES_V1, PROVIDER_RULES_V1,
};
use rustleaks_core::model::{ByteRange, Finding, FindingRange, Fragment, ScanOptions};
use rustleaks_core::native::{self, RuleFileError};
use rustleaks_core::{Engine, ScanControl};

use super::{compile_rule_files, rule_file_engine};

const KEEP: &str = "rustleaks.example-keep";
const DROP: &str = "rustleaks.example-drop";

/// Two rules that accept the same token: `keep` needs a `use=` prefix.
const RULES: &str = r#"
[[rules]]
id = "rustleaks.example-keep"
regex = '''use=(tok_[A-Z0-9]{8})\b'''
secretGroup = 1
keywords = ["tok_"]

[[rules.allowlists]]
regexTarget = "secret"
regexes = ['''ALLOWED''']

[[rules]]
id = "rustleaks.example-drop"
regex = '''\b(tok_[A-Z0-9]{8})\b'''
secretGroup = 1
keywords = ["tok_"]
"#;

const OVERLAP: &str = r#"
[[overlaps]]
description = "The keep rule names the same token"
keep = "rustleaks.example-keep"
drop = "rustleaks.example-drop"
"#;

fn pack(extra: &str) -> String {
    format!("{RULES}{extra}")
}

fn engine(contents: &str) -> Engine {
    rule_file_engine(&[contents])
}

fn scan(engine: &Engine, input: &str) -> Vec<Finding> {
    let outcome = engine.scan_fragment(&Fragment::new(input.as_bytes()), &ScanOptions::default());
    assert!(outcome.is_complete());
    outcome.findings().to_vec()
}

fn exact(start: usize, end: usize) -> FindingRange {
    FindingRange::Exact(ByteRange::new(start, end).unwrap())
}

/// Rule ID, secret and secret range of each finding, in report order.
fn summary(findings: &[Finding]) -> Vec<(String, String, FindingRange)> {
    findings
        .iter()
        .map(|finding| {
            (
                String::from_utf8(finding.rule_id().as_bytes().to_vec()).unwrap(),
                String::from_utf8(finding.secret().as_bytes().to_vec()).unwrap(),
                finding.secret_range(),
            )
        })
        .collect()
}

fn found(rule: &str, secret: &str, start: usize) -> (String, String, FindingRange) {
    (
        rule.to_owned(),
        secret.to_owned(),
        exact(start, start + secret.len()),
    )
}

#[test]
fn without_an_overlap_both_rules_report_the_same_secret() {
    let findings = scan(&engine(&pack("")), "use=tok_AB12CD34");
    assert_eq!(
        summary(&findings),
        [
            found(DROP, "tok_AB12CD34", 4),
            found(KEEP, "tok_AB12CD34", 4)
        ]
    );
}

#[test]
fn an_overlap_keeps_one_finding_for_the_same_secret_at_the_same_place() {
    let engine = engine(&pack(OVERLAP));
    assert_eq!(
        summary(&scan(&engine, "use=tok_AB12CD34")),
        [found(KEEP, "tok_AB12CD34", 4)]
    );
    // Where only the dropped rule matches, it still reports.
    assert_eq!(
        summary(&scan(&engine, "tok_AB12CD34")),
        [found(DROP, "tok_AB12CD34", 0)]
    );
    // The same secret at another place is a separate occurrence.
    assert_eq!(
        summary(&scan(&engine, "use=tok_AB12CD34 tok_AB12CD34")),
        [
            found(DROP, "tok_AB12CD34", 17),
            found(KEEP, "tok_AB12CD34", 4)
        ]
    );
    // A cancellable scan that is not cancelled gives the same result.
    let cancel = AtomicBool::new(false);
    let outcome = engine.scan_fragment_controlled(
        &Fragment::new(b"use=tok_AB12CD34 tok_ZZ99YY88"),
        &ScanOptions::default(),
        &ScanControl::cancellable(&cancel),
    );
    assert!(outcome.is_complete());
    assert_eq!(
        summary(outcome.findings()),
        [
            found(DROP, "tok_ZZ99YY88", 17),
            found(KEEP, "tok_AB12CD34", 4)
        ]
    );
}

/// Rule ID, secret and start line and column of each finding in decoded
/// text at decode depth 1, in report order.
fn decoded_summary(engine: &Engine, input: &str) -> Vec<(String, String, usize, usize)> {
    let outcome = engine.scan_fragment(
        &Fragment::new(input.as_bytes()),
        &ScanOptions::builder().decode_depth(1).build(),
    );
    assert!(outcome.is_complete());
    outcome
        .findings()
        .iter()
        .inspect(|finding| assert!(!finding.secret_range().is_exact()))
        .map(|finding| {
            (
                String::from_utf8(finding.rule_id().as_bytes().to_vec()).unwrap(),
                String::from_utf8(finding.secret().as_bytes().to_vec()).unwrap(),
                finding.location().start_line(),
                finding.location().start_column(),
            )
        })
        .collect()
}

#[test]
fn an_overlap_applies_in_decoded_text_at_overlapping_locations() {
    use base64::Engine as _;
    let encode = |text: &str| base64::engine::general_purpose::STANDARD.encode(text);
    let with = engine(&pack(OVERLAP));
    let without = engine(&pack(""));
    // Both rules report the token in one encoded value: the findings have
    // no exact range, but the same secret, tags and location.
    let one = encode("use=tok_AB12CD34 end");
    assert_eq!(
        decoded_summary(&without, &one),
        [
            (DROP.to_owned(), "tok_AB12CD34".to_owned(), 1, 1),
            (KEEP.to_owned(), "tok_AB12CD34".to_owned(), 1, 1)
        ]
    );
    assert_eq!(
        decoded_summary(&with, &one),
        [(KEEP.to_owned(), "tok_AB12CD34".to_owned(), 1, 1)]
    );
    // The same token in another encoded value on the line is another
    // place, so its finding stays.
    let other = encode("tok_AB12CD34 end");
    let two = format!("{one} {other}");
    assert_eq!(
        decoded_summary(&with, &two),
        [
            (DROP.to_owned(), "tok_AB12CD34".to_owned(), 1, one.len() + 2),
            (KEEP.to_owned(), "tok_AB12CD34".to_owned(), 1, 1)
        ]
    );
    // A finding in decoded text does not drop one in the input as written,
    // or the other way round.
    let mixed = format!("tok_AB12CD34 {one}");
    let findings = with.scan_fragment(
        &Fragment::new(mixed.as_bytes()),
        &ScanOptions::builder().decode_depth(1).build(),
    );
    let rules = findings
        .findings()
        .iter()
        .map(|finding| {
            (
                String::from_utf8(finding.rule_id().as_bytes().to_vec()).unwrap(),
                finding.secret_range().is_exact(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(rules, [(DROP.to_owned(), true), (KEEP.to_owned(), false)]);
}

#[test]
fn an_overlap_never_hides_a_secret_that_the_kept_rule_does_not_report() {
    let engine = engine(&pack(OVERLAP));
    // The kept rule's allowlist drops its finding, so the other rule reports.
    assert_eq!(
        summary(&scan(&engine, "use=tok_ALLOWED1")),
        [found(DROP, "tok_ALLOWED1", 4)]
    );
    // A selection without the kept rule reports the dropped rule.
    let config = compile_rule_files(&[&pack(OVERLAP)]);
    let selected = Engine::new(config.select_rules([DROP]).unwrap()).unwrap();
    assert_eq!(
        summary(&scan(&selected, "use=tok_AB12CD34")),
        [found(DROP, "tok_AB12CD34", 4)]
    );
    // With redaction, the comparison still uses the original secrets.
    let outcome = engine.scan_fragment(
        &Fragment::new(b"use=tok_AB12CD34"),
        &ScanOptions::builder().redaction_percent(100).build(),
    );
    assert_eq!(outcome.findings().len(), 1);
    assert_eq!(outcome.findings()[0].rule_id().as_bytes(), KEEP.as_bytes());
}

#[test]
fn a_kept_rule_that_stays_only_as_a_helper_does_not_drop_findings() {
    // `parent` needs the kept rule. Selecting `parent` and the dropped rule
    // keeps the kept rule as a helper that does not report, so the dropped
    // rule's finding stays.
    const PARENT: &str = "rustleaks.example-parent";
    let parent = format!(
        r#"
[[rules]]
id = "{PARENT}"
regex = '''pair=([0-9]{{4}})'''
secretGroup = 1
keywords = ["pair="]
[rules.required]
contract = "buffer-v1"
edges = [{{ id = "{KEEP}", relation = "full-match-window", window = "0" }}]
"#
    );
    let config = compile_rule_files(&[&pack(&format!("{OVERLAP}{parent}"))]);
    let input = "pair=1234 use=tok_AB12CD34";
    let full = Engine::new(config.clone()).unwrap();
    assert_eq!(
        summary(&scan(&full, input)),
        [found(KEEP, "tok_AB12CD34", 14), found(PARENT, "1234", 5)]
    );
    let selected = config.select_rules([PARENT, DROP]).unwrap();
    assert!(selected.rule(KEEP).unwrap().skip_report());
    let selected = Engine::new(selected).unwrap();
    assert_eq!(
        summary(&scan(&selected, input)),
        [found(DROP, "tok_AB12CD34", 14), found(PARENT, "1234", 5)]
    );
}

#[test]
fn an_overlap_can_name_a_default_rule_and_needs_reporting_rules() {
    // `stripe-access-token` is a default rule.
    let stripe = r#"
[[rules]]
id = "rustleaks.example-issuer"
regex = '''issuer=(sk_live_[A-Za-z0-9]{24})\b'''
secretGroup = 1
keywords = ["issuer="]

[[overlaps]]
keep = "rustleaks.example-issuer"
drop = "stripe-access-token"
"#;
    // Built at run time so the source holds no key-shaped literal.
    let secret = &format!("sk_live_{}", body(24));
    let findings = scan(&engine(stripe), &format!("issuer={secret}\n"));
    assert_eq!(
        summary(&findings),
        [found("rustleaks.example-issuer", secret, 7)]
    );
    let findings = scan(&engine(stripe), &format!("other={secret}\n"));
    assert_eq!(
        summary(&findings),
        [found("stripe-access-token", secret, 6)]
    );

    let helper = r#"
[[rules]]
id = "rustleaks.example-helper"
regex = '''(tok_[A-Z0-9]{8})'''
skipReport = true
"#;
    let skipped = format!(
        "{RULES}{helper}\n[[overlaps]]\nkeep = \"rustleaks.example-helper\"\ndrop = \"{DROP}\"\n"
    );
    assert!(matches!(
        native::compile_rule_files(&[&skipped]),
        Err(RuleFileError::InvalidNativeOverlap)
    ));
}

#[test]
fn overlap_entries_are_checked_in_each_rule_file() {
    let add = |overlaps: &str| {
        // A top-level key must come before the first table header.
        let contents = if overlaps.starts_with("overlaps") {
            format!("{overlaps}{RULES}")
        } else {
            pack(overlaps)
        };
        native::compile_rule_files(&[&contents]).map(|_| ())
    };
    let entry = |body: &str| format!("\n[[overlaps]]\n{body}\n");
    for (overlaps, expected) in [
        (
            entry("keep = \"rustleaks.example-keep\""),
            RuleFileError::InvalidNativeOverlap,
        ),
        (
            entry("keep = \"rustleaks.example-keep\"\ndrop = \"rustleaks.example-keep\""),
            RuleFileError::InvalidNativeOverlap,
        ),
        (
            entry("keep = \"jwt\"\ndrop = \"stripe-access-token\""),
            RuleFileError::InvalidNativeOverlap,
        ),
        (
            entry("keep = 1\ndrop = \"rustleaks.example-drop\""),
            RuleFileError::InvalidNativeOverlap,
        ),
        (
            entry("keep = \"bad id\"\ndrop = \"rustleaks.example-drop\""),
            RuleFileError::InvalidNativeOverlap,
        ),
        // The generic filter could remove the kept finding, so a rule with
        // `generic` in its ID takes no part in an overlap.
        (
            entry("keep = \"rustleaks.Generic-keep\"\ndrop = \"rustleaks.example-drop\""),
            RuleFileError::InvalidNativeOverlap,
        ),
        (
            entry("keep = \"rustleaks.example-keep\"\ndrop = \"generic-api-key\""),
            RuleFileError::InvalidNativeOverlap,
        ),
        (
            format!("{OVERLAP}{OVERLAP}"),
            RuleFileError::InvalidNativeOverlap,
        ),
        (
            "overlaps = \"rustleaks.example-keep\"\n".to_owned(),
            RuleFileError::InvalidNativeOverlap,
        ),
        (
            entry(
                "keep = \"rustleaks.example-keep\"\ndrop = \"rustleaks.example-drop\"\nreason = \"x\"",
            ),
            RuleFileError::UnknownPackField,
        ),
        (
            entry(
                "keep = \"rustleaks.example-keep\"\nKeep = \"rustleaks.example-keep\"\ndrop = \"rustleaks.example-drop\"",
            ),
            RuleFileError::AmbiguousPackField,
        ),
    ] {
        let error = add(&overlaps).unwrap_err();
        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&expected),
            "{overlaps}"
        );
    }
    add(OVERLAP).unwrap();
}

#[test]
fn overlap_entries_are_checked_against_the_whole_composition() {
    let build = |overlaps: &str| native::compile_rule_files(&[&pack(overlaps)]).map(|_| ());
    // A rule that is not in the composition.
    assert!(matches!(
        build("\n[[overlaps]]\nkeep = \"rustleaks.missing\"\ndrop = \"rustleaks.example-drop\"\n"),
        Err(RuleFileError::InvalidNativeOverlap)
    ));
    // A dropped rule cannot keep its finding over a third rule.
    assert!(matches!(
        build(&format!(
            "{OVERLAP}\n[[overlaps]]\nkeep = \"rustleaks.example-drop\"\ndrop = \"jwt\"\n"
        )),
        Err(RuleFileError::InvalidNativeOverlap)
    ));
    // The same pair from two rule files, each holding one of the rules.
    let half = |id: &str| {
        format!("[[rules]]\nid = \"rustleaks.example-{id}\"\nregex = '''tok_{id}'''\n{OVERLAP}")
    };
    assert!(matches!(
        native::compile_rule_files(&[&half("keep"), &half("drop")]),
        Err(RuleFileError::InvalidNativeOverlap)
    ));
}

#[test]
fn a_disabled_kept_rule_takes_its_overlaps_with_it() {
    let secret = format!("eyJrIjoi{}", body(80));
    let input = format!("x {secret}\n");
    // A user rule reuses the ID of the disabled default rule.
    let config = ConfigLoader::new()
        .load_toml(
            r#"
[extend]
useDefault = true
disabledRules = ["grafana-api-key"]

[[rules]]
id = "grafana-api-key"
regex = '''\b(eyJrIjoi[A-Za-z0-9]{70,400})'''
secretGroup = 1
keywords = ["eyjrijoi"]
"#,
        )
        .unwrap();
    let engine = Engine::new(config).unwrap();
    assert_eq!(
        rules_at(&engine, &input, &secret),
        sorted(&["grafana-api-key", "rustleaks.grafana-api-key-base64"])
    );
}

#[test]
fn a_configuration_file_cannot_declare_overlaps() {
    // The configuration loader rejects the rule file field as an unknown key.
    let contents = format!(
        "{}{OVERLAP}",
        RULES.replace("rustleaks.example-", "example-")
    );
    let error = ConfigLoader::new().load_toml(&contents).unwrap_err();
    assert!(
        matches!(
            &error,
            rustleaks_core::config::ConfigError::UnknownKey { scope, key, .. }
                if scope == "config" && key == "overlaps"
        ),
        "{error:?}"
    );
}

fn builtin() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| Engine::new(ConfigLoader::new().load_default().unwrap()).unwrap())
}

/// The built-in rules with the `[[overlaps]]` of every rule file removed.
fn without_overlaps() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let [extra, providers, connections] =
            [EXTRA_RULES_V1, PROVIDER_RULES_V1, CONNECTION_RULES_V1].map(|text| {
                let mut file: toml::Value = toml::from_str(text).unwrap();
                assert!(file.as_table_mut().unwrap().remove("overlaps").is_some());
                toml::to_string(&file).unwrap()
            });
        rule_file_engine(&[&extra, &providers, &connections])
    })
}

/// The sorted rule IDs that report `secret` at its first place in `input`.
fn rules_at(engine: &Engine, input: &str, secret: &str) -> Vec<String> {
    let start = input.find(secret).unwrap();
    let mut rules: Vec<_> = summary(&scan(engine, input))
        .into_iter()
        .filter(|(_, found, range)| found == secret && *range == exact(start, start + secret.len()))
        .map(|(rule, _, _)| rule)
        .collect();
    rules.sort();
    rules
}

fn sorted(rules: &[&str]) -> Vec<String> {
    let mut rules: Vec<_> = rules.iter().map(|rule| (*rule).to_owned()).collect();
    rules.sort();
    rules
}

/// Checks that the built-in rules report `secret` at its first place in
/// `input` only from `kept`, and that without the reviewed overlaps
/// `dropped` also reports it there. Messages name rules, not input bytes.
fn assert_replaced(input: &str, secret: &str, kept: &[&str], dropped: &str) {
    assert_eq!(
        rules_at(builtin(), input, secret),
        sorted(kept),
        "kept {kept:?} over {dropped}"
    );
    let mut both = kept.to_vec();
    both.push(dropped);
    assert_eq!(
        rules_at(without_overlaps(), input, secret),
        sorted(&both),
        "without overlaps: {kept:?} and {dropped}"
    );
}

/// Checks that the built-in rules report `secret` at its first place in
/// `input` only from `rule`, with or without the reviewed overlaps.
fn assert_alone(input: &str, secret: &str, rule: &str) {
    for engine in [builtin(), without_overlaps()] {
        assert_eq!(rules_at(engine, input, secret), [rule], "only {rule}");
    }
}

fn body(length: usize) -> String {
    "H7q2M9v4R1x8B5n3T6z0DkWcYpSgJfUa"
        .chars()
        .cycle()
        .take(length)
        .collect()
}

fn lower(length: usize) -> String {
    "h7q2m9v4r1x8b5n3t6z0dkwcypsgjfua"
        .chars()
        .cycle()
        .take(length)
        .collect()
}

#[test]
fn the_default_rule_keeps_its_finding_for_the_same_credential() {
    let grafana = format!("eyJrIjoi{}", body(80));
    assert_replaced(
        &format!("x {grafana}\n"),
        &grafana,
        &["grafana-api-key"],
        "rustleaks.grafana-api-key-base64",
    );
    // `+` is outside the default rule's body.
    let grafana_plus = format!("eyJrIjoi{}+{}", body(40), body(39));
    assert_alone(
        &format!("x {grafana_plus}\n"),
        &grafana_plus,
        "rustleaks.grafana-api-key-base64",
    );

    let alibaba = format!("LTAI{}", body(20));
    assert_replaced(
        &format!("key={alibaba} "),
        &alibaba,
        &["alibaba-access-key-id"],
        "rustleaks.alibaba-access-key-id-boundary",
    );
    // The default rule needs exactly 20 bytes after `LTAI`.
    let alibaba_short = format!("LTAI{}", body(19));
    assert_alone(
        &format!("key={alibaba_short} "),
        &alibaba_short,
        "rustleaks.alibaba-access-key-id-boundary",
    );

    let planetscale = format!("pscale_tkn_{}", body(40));
    assert_replaced(
        &format!(
            "PLANETSCALE_USER={}\nPLANETSCALE_TOKEN={planetscale}\n",
            lower(12)
        ),
        &planetscale,
        &["planetscale-api-token"],
        "rustleaks.association.planetscale-api-token",
    );

    let artifactory = format!("AKCp{}", body(69));
    assert_replaced(
        &format!("url = https://acme.jfrog.io\napi = {artifactory}\n"),
        &artifactory,
        &["artifactory-api-key"],
        "rustleaks.association.artifactory-api-key",
    );
    // The default rule needs exactly 69 bytes after `AKCp`.
    let artifactory_70 = format!("AKCp{}", body(70));
    assert_alone(
        &format!("url = https://acme.jfrog.io\napi = {artifactory_70}\n"),
        &artifactory_70,
        "rustleaks.association.artifactory-api-key",
    );
    // The default JFrog rule takes 73 letters and digits after a JFrog name.
    // Both default rules then report the key; they are not a reviewed pair.
    let jfrog = format!("AKCp{}", lower(69));
    assert_replaced(
        &format!("url = https://acme.jfrog.io\njfrog_key = {jfrog}\n"),
        &jfrog,
        &["artifactory-api-key", "jfrog-api-key"],
        "rustleaks.association.artifactory-api-key",
    );

    let reference = format!("cmVmd{}", body(59));
    assert_replaced(
        &format!("url = https://acme.jfrog.io\ntoken = {reference}\n"),
        &reference,
        &["artifactory-reference-token"],
        "rustleaks.association.artifactory-reference-token",
    );
    let identity = format!("cmVmd{}", lower(59));
    assert_replaced(
        &format!("url = https://acme.jfrog.io\nartifactory_token = {identity}\n"),
        &identity,
        &["artifactory-reference-token", "jfrog-identity-token"],
        "rustleaks.association.artifactory-reference-token",
    );

    let incoming = format!("glimt-{}", lower(25));
    assert_replaced(
        &format!("reply to incoming+acme-42-{incoming}-issue@example.com\n"),
        &incoming,
        &["gitlab-incoming-mail-token"],
        "rustleaks.gitlab-incoming-mail-address-token",
    );

    let slack = format!("xoxe.xoxp-1-{}", body(166));
    assert_replaced(
        &format!("x {slack}\n"),
        &slack,
        &["slack-config-access-token"],
        "rustleaks.slack-config-access-token-166",
    );
    // The default rule allows one digit after `xoxp-`.
    let slack_two = format!("xoxe.xoxp-12-{}", body(166));
    assert_alone(
        &format!("x {slack_two}\n"),
        &slack_two,
        "rustleaks.slack-config-access-token-166",
    );

    let xai = format!("xai-{}", body(80));
    assert_replaced(
        &format!("key={xai};"),
        &xai,
        &["rustleaks.xai-api-key-delimiter"],
        "rustleaks.xai-api-key-80",
    );
}

#[test]
fn the_provider_rule_keeps_its_finding_over_a_broader_pattern() {
    let key = format!("sk_live_a2V5Xz{}", body(69));
    assert_replaced(
        &format!("WORKOS_API_KEY=\"{key}\"\n"),
        &key,
        &["rustleaks.workos-production-api-key"],
        "stripe-access-token",
    );
    assert_replaced(
        &format!("HIGHNOTE_SECRET_KEY=\"{key}\"\n"),
        &key,
        &["rustleaks.highnote-secret-live-key"],
        "stripe-access-token",
    );
    // Without the provider name, the Stripe rule still reports the key.
    assert_alone(
        &format!("OTHER_KEY=\"{key}\"\n"),
        &key,
        "stripe-access-token",
    );

    let clerk = format!("sk_live_{}", body(32));
    assert_replaced(
        &format!("CLERK_SECRET_KEY='{clerk}\\'\n"),
        &clerk,
        &["rustleaks.clerk-secret-key-delimiter"],
        "rustleaks.stripe-access-token-delimiter",
    );
    assert_alone(
        &format!("OTHER_KEY='{clerk}\\'\n"),
        &clerk,
        "rustleaks.stripe-access-token-delimiter",
    );

    // Base64url segments of a synthetic Temporal Cloud key.
    let temporal = [
        "eyJhbGciOiJFUzI1NiIsImtpZCI6Ikg3cTJNOXY0In0",
        ".eyJhY2NvdW50X2lkIjoiaDdxMm05IiwiaXNzIjoiInRlbXBvcmFsLmlvIiwia2V5X2lkIjoiSDdxMk05djRSMXg4QjVuMyJ9",
        ".H7q2M9v4R1x8B5n3T6z0DkWcYpSgJfUaH7q2M9v4R1x",
    ]
    .concat();
    assert_replaced(
        &format!("token: {temporal}\n"),
        &temporal,
        &["rustleaks.temporal-cloud-api-key"],
        "jwt",
    );

    let monday = [
        "eyJhbGciOiJIUzI1NiJ9",
        ".eyJ0aWQiOjQyLCJ1aWQiOjc3LCJpYWQiOiIyMDI2LTExLTIxVDAwOjAwOjAwWiIsInBlciI6Im1lOndyaXRlIn0",
        ".H7q2M9v4R1x8B5n3T6z0DkWcYpSgJfUaH7q2M9v4R1x",
    ]
    .concat();
    assert_replaced(
        &format!("MONDAY_API_TOKEN={monday}\n"),
        &monday,
        &["rustleaks.monday-api-token"],
        "jwt",
    );
    assert_alone(&format!("OTHER_TOKEN={monday}\n"), &monday, "jwt");
}

#[test]
fn the_host_first_rule_keeps_a_password_between_two_hosts() {
    let rule = |suffix: &str| format!("rustleaks.connection-string.password.{suffix}");
    let first_property_rule = rule("password-first");
    let password = ["Winter", "2026"].concat();
    for (form, before, after) in [
        ("unquoted", "", ""),
        ("double-quoted", "\"", "\""),
        ("single-quoted", "'", "'"),
        ("odbc-braced", "{", "}"),
    ] {
        assert_replaced(
            &format!("Server=a;Pwd={before}{password}{after};Host=b;"),
            &password,
            &[rule(form).as_str()],
            &first_property_rule,
        );
    }
    // Without a host property before it, only the password-first rule
    // reports the password, and each password on the line has a finding.
    let other = ["Summer", "2027"].concat();
    // One-letter names, so that the source line holds no braced value that
    // a connection rule accepts.
    let (a, b) = (&password, &other);
    let line = format!("Pwd={a};Server=db1; Pwd={b};Server=db2;");
    assert_alone(&line, &password, &first_property_rule);
    assert_replaced(
        &line,
        &other,
        &[rule("unquoted").as_str()],
        &first_property_rule,
    );
}

#[test]
fn the_gitleaks_curl_rule_keeps_the_same_credential() {
    let gitleaks = "curl-auth-user";
    let command = "rustleaks.curl-auth-user-command";
    let first = ["alice:", "Q7m2Z9v4", "L1c8R5s0"].concat();
    let second = ["bob:", "N6b3X2k4", "H3k8P1w6"].concat();
    // One command: both rules report the credential at the same bytes.
    let one = format!("curl -u {first} https://a.invalid\n");
    assert_replaced(&one, &first, &[gitleaks], command);
    // Two commands on one line: the Gitleaks-based rule reports only the
    // later credential, so the earlier one keeps the command rule's finding.
    let two = format!("curl -u {first} https://a.invalid && curl -u {second} https://b.invalid\n");
    assert_alone(&two, &first, command);
    assert_replaced(&two, &second, &[gitleaks], command);
}

#[test]
fn the_gitleaks_curl_header_rule_keeps_the_same_basic_credentials() {
    use base64::Engine as _;
    let password = ["Q7m2Z9v4", "L1c8R5s0"].concat();
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("svc-deploy:{password}"));
    let header = format!("curl -H \"Authorization: Basic {encoded}\" https://a.invalid\n");
    assert_replaced(
        &header,
        &encoded,
        &["curl-auth-header"],
        "rustleaks.basic-auth-credentials",
    );
    // Outside curl only the Basic rule reports the value.
    let code = format!("req.Header.Set(\"Authorization\", \"Basic {encoded}\")\n");
    assert_alone(&code, &encoded, "rustleaks.basic-auth-credentials");
    // In decoded text the curl header rule keeps the finding too.
    let wrapped = base64::engine::general_purpose::STANDARD.encode(&header);
    let outcome = builtin().scan_fragment(
        &Fragment::new(wrapped.as_bytes()),
        &ScanOptions::builder().decode_depth(1).build(),
    );
    assert!(outcome.is_complete());
    let rules = outcome
        .findings()
        .iter()
        .filter(|finding| finding.secret().as_bytes() == encoded.as_bytes())
        .map(|finding| String::from_utf8(finding.rule_id().as_bytes().to_vec()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rules, ["curl-auth-header"]);
}

/// The sorted rule IDs that report `secret` at its first place in `input`,
/// scanned as the file `path`.
fn rules_at_path(engine: &Engine, input: &str, secret: &str, path: &str) -> Vec<String> {
    let fragment = Fragment::builder(input.as_bytes().to_vec())
        .file_path(path)
        .build();
    let outcome = engine.scan_fragment(&fragment, &ScanOptions::default());
    assert!(outcome.is_complete());
    let start = input.find(secret).unwrap();
    let mut rules: Vec<_> = summary(outcome.findings())
        .into_iter()
        .filter(|(_, found, range)| found == secret && *range == exact(start, start + secret.len()))
        .map(|(rule, _, _)| rule)
        .collect();
    rules.sort();
    rules
}

#[test]
fn a_token_rule_keeps_a_token_used_as_a_netrc_password() {
    let netrc = "rustleaks.netrc-password";
    for (rule, token) in [
        ("github-pat", format!("ghp_{}", body(36))),
        (
            "github-fine-grained-pat",
            format!("github_pat_{}", body(82)),
        ),
        ("gitlab-pat", format!("glpat-{}", body(20))),
        ("github-oauth", format!("gho_{}", body(36))),
        ("github-app-token", format!("ghu_{}", body(36))),
        ("github-app-token", format!("ghs_{}", body(36))),
        ("github-refresh-token", format!("ghr_{}", body(36))),
        ("gitlab-ptt", format!("glptt-{}", lower_hex(40))),
        ("heroku-api-key-v2", format!("HRKU-AA{}", body(58))),
        ("npm-access-token", format!("npm_{}", lower(36))),
    ] {
        let input = format!("machine git.corp.internal login ci password {token}\n");
        assert_eq!(
            rules_at_path(builtin(), &input, &token, "home/.netrc"),
            [rule],
            "kept {rule}"
        );
        assert_eq!(
            rules_at_path(without_overlaps(), &input, &token, "home/.netrc"),
            sorted(&[rule, netrc]),
            "without overlaps: {rule}"
        );
    }
    // Any other password keeps the .netrc finding.
    let password = ["Winter", "2026", "Db"].concat();
    let input = format!("machine db.corp.internal login app password {password}\n");
    for engine in [builtin(), without_overlaps()] {
        assert_eq!(
            rules_at_path(engine, &input, &password, "home/.netrc"),
            [netrc]
        );
    }
}

fn lower_hex(length: usize) -> String {
    "7f3a9c1e5b2d8046".chars().cycle().take(length).collect()
}

#[test]
fn the_labeled_telegram_rules_keep_a_bot_token() {
    let token = format!("{}:{}{}", "8351947260", "AA", body(33));
    assert_replaced(
        &format!("TELEGRAM_TOKEN = \"{token}\"\n"),
        &token,
        &["telegram-bot-api-token"],
        "rustleaks.telegram-bot-token",
    );
    // The default rule does not end at an escaped quote; its companion does.
    assert_replaced(
        &format!("TELEGRAM_TOKEN={token}\\\"\n"),
        &token,
        &["rustleaks.telegram-bot-api-token-delimiter"],
        "rustleaks.telegram-bot-token",
    );
    // A vertical tab before the operator is not whitespace to the default
    // rule.
    assert_replaced(
        &format!("TELEGRAM_TOKEN\x0b= {token}\n"),
        &token,
        &["rustleaks.telegram-bot-api-token-context-vt"],
        "rustleaks.telegram-bot-token",
    );
    // Without a Telegram label only the unlabeled rule reports the token.
    assert_alone(
        &format!("BOT_TOKEN = \"{token}\"\n"),
        &token,
        "rustleaks.telegram-bot-token",
    );
}
