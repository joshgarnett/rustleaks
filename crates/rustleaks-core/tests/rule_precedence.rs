//! Every reviewed positive rule case keeps its exact finding when all
//! built-in rules are active.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustleaks_core::Engine;
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::config::{CONNECTION_RULES_V1, EXTRA_RULES_V1, PROVIDER_RULES_V1};
use rustleaks_core::model::{ByteRange, Finding, FindingRange, Fragment, ScanOptions};
use serde_json::Value;

// The hand-written pack tests share their authored cases through these
// modules; only `positives` is used here.
#[allow(dead_code)]
#[path = "support/connection_cases.rs"]
mod connection_cases;
#[allow(dead_code)]
#[path = "support/contextual_delta_cases.rs"]
mod contextual_delta_cases;
// The cases of the rule file coverage tests; only the primary cases and the
// Packagist cases are used here.
#[path = "support/coverage_cases/mod.rs"]
mod coverage_cases;
#[allow(dead_code)]
#[path = "support/extra_rule_cases.rs"]
mod extra_rule_cases;
#[allow(dead_code)]
#[path = "support/provider_rule_cases.rs"]
mod provider_rule_cases;
#[allow(dead_code)]
#[path = "support/shared_delta_cases.rs"]
mod shared_delta_cases;

struct Expected {
    rule: String,
    secret: Vec<u8>,
    matched: Option<Vec<u8>>,
    secret_range: Option<[usize; 2]>,
}

struct Positive {
    name: String,
    rule: String,
    input: Vec<u8>,
    path: Option<Vec<u8>>,
    decode_depth: usize,
    expected: Vec<Expected>,
}

/// The rules Rustleaks ships, in the order it loads them.
fn all_rules() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        Engine::builder(ConfigLoader::new().load_default().unwrap())
            .build()
            .unwrap()
    })
}

fn decode(text: &str) -> Vec<u8> {
    STANDARD.decode(text).unwrap()
}

fn default_positives() -> Vec<Positive> {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/generator-corpus/samples-v1.jsonl");
    fs::read_to_string(corpus)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|sample| {
            matches!(
                sample["polarity"].as_str().unwrap(),
                "ordinary_true" | "path_true"
            )
        })
        .map(|sample| {
            let rule = sample["rule_id"].as_str().unwrap().to_owned();
            Positive {
                name: sample["case_id"].as_str().unwrap().to_owned(),
                input: decode(sample["input_base64"].as_str().unwrap()),
                path: sample["path_base64"].as_str().map(decode),
                decode_depth: 0,
                expected: sample["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|finding| Expected {
                        rule: rule.clone(),
                        secret: decode(finding["secret_base64"].as_str().unwrap()),
                        matched: Some(decode(finding["match_base64"].as_str().unwrap())),
                        secret_range: None,
                    })
                    .collect(),
                rule,
            }
        })
        .collect()
}

/// A positive case of a coverage table, with the findings that it states.
/// A secret without a byte range, as for a decoded value, is checked
/// without its range.
fn table_positive(case: &coverage_cases::Case) -> Positive {
    Positive {
        name: case.name.to_owned(),
        rule: case.rule.to_owned(),
        input: case.bytes(),
        path: Some(case.path.as_bytes().to_vec()),
        decode_depth: case.depth,
        expected: case
            .expected()
            .into_iter()
            .map(|record| Expected {
                rule: record.rule,
                secret: record.secret.unwrap(),
                matched: record.matched,
                secret_range: match record.secret_range {
                    Some(FindingRange::Exact(range)) => Some([range.start(), range.end()]),
                    _ => None,
                },
            })
            .collect(),
    }
}

fn pack_positives() -> Vec<Positive> {
    use coverage_cases::{
        additional_coverage, association_coverage, format_coverage, remaining_verified_rules,
        special_coverage,
    };
    additional_coverage::PRIMARY
        .iter()
        .chain(format_coverage::PRIMARY)
        .chain(special_coverage::PRIMARY)
        .chain(association_coverage::PRIMARY)
        // Packagist roles have their own section; keep the cases that report
        // and use neither a custom allowlist nor finite budgets.
        .chain(association_coverage::PACKAGIST.iter().filter(|case| {
            !case.found.is_empty() && !case.custom_allowlist && !case.finite_budgets
        }))
        .chain(remaining_verified_rules::PRIMARY)
        .map(table_positive)
        .collect()
}

/// Positives authored in the hand-written pack tests, read from the support
/// modules those tests share.
fn authored_pack_positives() -> Vec<Positive> {
    provider_rule_cases::positives()
        .into_iter()
        .chain(shared_delta_cases::positives())
        .chain(contextual_delta_cases::positives())
        .chain(connection_cases::positives())
        .chain(extra_rule_cases::positives())
        .map(|(name, rule, input, path, secret, start)| Positive {
            name,
            input: input.into_bytes(),
            path: (!path.is_empty()).then(|| path.as_bytes().to_vec()),
            decode_depth: 0,
            expected: vec![Expected {
                rule: rule.clone(),
                secret_range: Some([start, start + secret.len()]),
                secret: secret.into_bytes(),
                matched: None,
            }],
            rule,
        })
        .collect()
}

fn exact(range: [usize; 2]) -> FindingRange {
    FindingRange::Exact(ByteRange::new(range[0], range[1]).unwrap())
}

fn satisfies(finding: &Finding, expected: &Expected) -> bool {
    finding.rule_id().as_bytes() == expected.rule.as_bytes()
        && finding.secret().as_bytes() == expected.secret.as_slice()
        && expected
            .matched
            .as_ref()
            .is_none_or(|matched| finding.match_text().as_bytes() == matched.as_slice())
        && expected
            .secret_range
            .is_none_or(|range| finding.secret_range() == exact(range))
}

fn scan(positive: &Positive) -> Vec<Finding> {
    let mut fragment = Fragment::builder(positive.input.clone());
    if let Some(path) = &positive.path {
        fragment = fragment.file_path(path.clone());
    }
    let outcome = all_rules().scan_fragment(
        &fragment.build(),
        &ScanOptions::builder()
            .max_decode_depth(positive.decode_depth)
            .build(),
    );
    assert!(outcome.is_complete(), "{}", positive.name);
    outcome.findings().to_vec()
}

/// Reviewed rule pairs that may both report on one positive case. The first
/// rule owns the case. The second rule adds its own finding next to the
/// owner's exact finding; it never replaces it.
const INTENDED_OVERLAPS: &[(&str, &str, &str)] = &[
    // Default rules whose patterns accept the same token shape.
    (
        "artifactory-api-key",
        "jfrog-api-key",
        "default rules for one JFrog key format",
    ),
    (
        "artifactory-reference-token",
        "jfrog-identity-token",
        "default rules for one JFrog token format",
    ),
    (
        "bittrex-access-key",
        "bittrex-secret-key",
        "identical default patterns",
    ),
    (
        "bittrex-secret-key",
        "bittrex-access-key",
        "identical default patterns",
    ),
    ("curl-auth-header", "jwt", "the header value is a JWT"),
    (
        "curl-auth-header",
        "openai-api-key",
        "the header value is an OpenAI key",
    ),
    (
        "curl-auth-header",
        "openshift-user-token",
        "the header value is an OpenShift token",
    ),
    (
        "flutterwave-secret-key",
        "flutterwave-encryption-key",
        "the encryption key pattern also accepts the secret key sample",
    ),
    (
        "generic-api-key",
        "clojars-api-token",
        "the generic sample value is a Clojars token",
    ),
    (
        "gitlab-pat-routable",
        "gitlab-pat",
        "a routable token starts with a classic token",
    ),
    (
        "gitlab-runner-authentication-token-routable",
        "gitlab-runner-authentication-token",
        "a routable token starts with a classic token",
    ),
    ("jwt", "curl-auth-header", "the JWT sample is a curl header"),
    // Rustleaks rules whose secret differs from the other rule's secret, so
    // both findings are kept.
    (
        "flyio-access-token",
        "rustleaks.flyio-flyv1",
        "pack rule for the FlyV1 form",
    ),
    (
        "rustleaks.association.aws-session-token",
        "aws-access-token",
        "the session token sample also holds an access key ID",
    ),
    (
        "rustleaks.curl-auth-user-command",
        "curl-auth-user",
        "the default rule reports the later of two curl commands",
    ),
    (
        "rustleaks.gitlab-pat-routable-versioned",
        "gitlab-pat",
        "a versioned token starts with a classic token",
    ),
    (
        "rustleaks.monday-api-token",
        "jwt",
        "before an escaped quote the JWT secret also takes the backslash",
    ),
    (
        "rustleaks.slack-config-refresh-token-147",
        "slack-config-refresh-token",
        "the default rule matches a prefix of the longer body",
    ),
];

/// Reviewed cases where another rule's finding replaces the owner's finding.
/// Rustleaks drops a finding of a rule whose ID contains `generic` when a
/// finding of a non-generic rule starts on the same line and its secret
/// contains the generic secret at the same place.
const INTENDED_OVERRIDES: &[(&str, &str)] = &[("generic-api-key", "clojars-api-token")];

/// Reviewed rule pairs `(drop, keep)` that can report the same secret at the
/// same place. When both report the same file, commit, secret and secret
/// range, only the `keep` finding is reported. The provider rule file lists
/// the same pairs in its `[[overlaps]]` entries.
const INTENDED_REPLACEMENTS: &[(&str, &str)] = &[
    // The same credential; the default rule keeps its ID.
    ("rustleaks.grafana-api-key-base64", "grafana-api-key"),
    (
        "rustleaks.alibaba-access-key-id-boundary",
        "alibaba-access-key-id",
    ),
    (
        "rustleaks.association.planetscale-api-token",
        "planetscale-api-token",
    ),
    (
        "rustleaks.association.artifactory-api-key",
        "artifactory-api-key",
    ),
    ("rustleaks.association.artifactory-api-key", "jfrog-api-key"),
    (
        "rustleaks.association.artifactory-reference-token",
        "artifactory-reference-token",
    ),
    (
        "rustleaks.association.artifactory-reference-token",
        "jfrog-identity-token",
    ),
    (
        "rustleaks.gitlab-incoming-mail-address-token",
        "gitlab-incoming-mail-token",
    ),
    (
        "rustleaks.slack-config-access-token-166",
        "slack-config-access-token",
    ),
    (
        "rustleaks.xai-api-key-80",
        "rustleaks.xai-api-key-delimiter",
    ),
    // A provider rule names the issuer of a key that a broader rule also accepts.
    ("stripe-access-token", "rustleaks.workos-production-api-key"),
    ("stripe-access-token", "rustleaks.highnote-secret-live-key"),
    (
        "rustleaks.stripe-access-token-delimiter",
        "rustleaks.clerk-secret-key-delimiter",
    ),
    ("jwt", "rustleaks.temporal-cloud-api-key"),
    ("jwt", "rustleaks.monday-api-token"),
    // The same curl credential; the default rule keeps its ID.
    ("rustleaks.curl-auth-user-command", "curl-auth-user"),
    // A password between two host properties belongs to the host-first rule.
    (
        "rustleaks.connection-string.password.password-first",
        "rustleaks.connection-string.password.double-quoted",
    ),
    (
        "rustleaks.connection-string.password.password-first",
        "rustleaks.connection-string.password.single-quoted",
    ),
    (
        "rustleaks.connection-string.password.password-first",
        "rustleaks.connection-string.password.odbc-braced",
    ),
    (
        "rustleaks.connection-string.password.password-first",
        "rustleaks.connection-string.password.unquoted",
    ),
];

// Reasons a generic finding sits next to the owner's finding. Rustleaks drops
// a generic finding only when a specific finding starts on the same line and
// its secret contains the generic secret at the same place.
/// Gitleaks XML sample `<nameToken>`, LF, indented secret, LF, closing tag:
/// the generic match starts on the tag line, the owner's match on the next.
const XML: &str = "XML sample: generic starts on the tag line";
/// A curl sample: the owner's match starts on the `curl` line, the generic
/// match on the header line below it.
const CURL: &str = "curl sample: owner starts on the curl line";
/// A Kubernetes secret: the owner's match starts at an earlier key, the
/// generic match at the `password` or `key` value.
const YAML: &str = "Kubernetes sample: owner starts at an earlier key";
/// An association sample with a second credential-like value that the owner
/// does not report.
const SECOND: &str = "association sample: a second value";
/// A sample whose other credential values repeat part of the owner's secret.
/// The owner's finding does not cover their places, so `generic-api-key`
/// reports them.
const REPEATED: &str = "sample: another value repeats part of the owner's secret";

/// Reviewed owners whose cases may also hold one `generic-api-key` finding,
/// or the number in `GENERIC_COFINDING_COUNTS`.
const GENERIC_COFINDINGS: &[(&str, &str)] = &[
    ("1password-secret-key", XML),
    ("airtable-personnal-access-token", XML),
    ("authress-service-client-access-key", XML),
    ("aws-access-token", XML),
    ("aws-amazon-bedrock-api-key-short-lived", XML),
    ("clickhouse-cloud-api-secret-key", XML),
    ("clojars-api-token", XML),
    ("curl-auth-header", CURL),
    ("databricks-api-token", XML),
    ("digitalocean-access-token", XML),
    ("digitalocean-pat", XML),
    ("digitalocean-refresh-token", XML),
    ("doppler-api-token", XML),
    ("duffel-api-token", XML),
    ("dynatrace-api-token", XML),
    ("easypost-api-token", XML),
    ("easypost-test-api-token", XML),
    ("flyio-access-token", XML),
    ("frameio-api-token", XML),
    ("gcp-api-key", XML),
    ("github-app-token", XML),
    ("github-oauth", XML),
    ("github-pat", XML),
    ("github-refresh-token", XML),
    ("gitlab-cicd-job-token", XML),
    ("gitlab-feature-flag-client-token", XML),
    ("gitlab-feed-token", XML),
    ("gitlab-incoming-mail-token", XML),
    ("gitlab-oauth-app-secret", XML),
    ("gitlab-pat", XML),
    ("gitlab-pat-routable", XML),
    ("gitlab-ptt", XML),
    ("gitlab-rrt", XML),
    ("gitlab-runner-authentication-token", XML),
    ("gitlab-runner-authentication-token-routable", XML),
    ("gitlab-scim-token", XML),
    ("grafana-api-key", XML),
    ("grafana-cloud-api-token", XML),
    ("grafana-service-account-token", XML),
    ("harness-api-key", XML),
    ("hashicorp-tf-api-token", XML),
    ("heroku-api-key-v2", XML),
    ("infracost-api-token", XML),
    ("jwt", XML),
    ("kubernetes-secret-yaml", YAML),
    ("linear-api-key", XML),
    ("maxmind-license-key", XML),
    ("npm-access-token", XML),
    ("openai-api-key", XML),
    ("perplexity-api-key", XML),
    ("planetscale-api-token", XML),
    ("planetscale-password", XML),
    ("postman-api-token", XML),
    ("prefect-api-token", XML),
    ("pulumi-api-token", XML),
    ("pypi-upload-token", XML),
    ("readme-api-token", XML),
    ("rubygems-api-token", XML),
    ("rustleaks.association.auth0-client-secret-v1", REPEATED),
    ("rustleaks.association.aws-session-token", REPEATED),
    ("rustleaks.association.mux-access-token-secret-v1", SECOND),
    ("rustleaks.association.ovh-application-secret", REPEATED),
    ("rustleaks.association.polymarket-api-key", SECOND),
    ("rustleaks.gcp-adc-refresh-token", REPEATED),
    ("scalingo-api-token", XML),
    ("sendgrid-api-token", XML),
    ("sendinblue-api-token", XML),
    ("sentry-user-token", XML),
    ("settlemint-application-access-token", XML),
    ("settlemint-personal-access-token", XML),
    ("settlemint-service-access-token", XML),
    ("shippo-api-token", XML),
    ("shopify-access-token", XML),
    ("shopify-custom-access-token", XML),
    ("shopify-private-app-access-token", XML),
    ("shopify-shared-secret", XML),
    ("slack-bot-token", XML),
    ("slack-legacy-bot-token", XML),
    ("slack-legacy-token", XML),
    ("slack-user-token", XML),
    ("square-access-token", XML),
    ("stripe-access-token", XML),
    ("twilio-api-key", XML),
    ("vault-batch-token", XML),
];

/// Reviewed owners whose cases hold more than one `generic-api-key` finding.
/// The OVH sample repeats the owner's secret in its application key and its
/// consumer key.
const GENERIC_COFINDING_COUNTS: &[(&str, usize)] =
    &[("rustleaks.association.ovh-application-secret", 2)];

fn is_generic(rule: &[u8]) -> bool {
    rule.to_ascii_lowercase()
        .windows(b"generic".len())
        .any(|window| window == b"generic")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// The generic suppression predicate, written from its definition: a
/// non-generic finding on the same start line whose secret contains the
/// generic secret and, when both have an exact range, whose range contains
/// the generic range. Two findings in decoded text, without an exact range,
/// need overlapping locations, and a finding with an exact range and one
/// without never suppress each other.
fn suppresses(specific: &Finding, generic: &Finding) -> bool {
    let ranges = match (
        generic.secret_range().exact(),
        specific.secret_range().exact(),
    ) {
        (Some(inner), Some(outer)) => outer.start() <= inner.start() && inner.end() <= outer.end(),
        (None, None) => {
            let decoded = |finding: &Finding| {
                finding
                    .tags()
                    .iter()
                    .any(|tag| tag.as_bytes().starts_with(b"decoded:"))
            };
            let (a, b) = (generic.location(), specific.location());
            let overlap = (a.start_line(), a.start_column()) <= (b.last_line(), b.last_column())
                && (b.start_line(), b.start_column()) <= (a.last_line(), a.last_column());
            !(decoded(generic) && decoded(specific)) || overlap
        }
        _ => false,
    };
    !is_generic(specific.rule_id().as_bytes())
        && specific.rule_id() != generic.rule_id()
        && specific.location().start_line() == generic.location().start_line()
        && contains(specific.secret().as_bytes(), generic.secret().as_bytes())
        && ranges
}

fn rule_text(finding: &Finding) -> String {
    String::from_utf8_lossy(finding.rule_id().as_bytes()).into_owned()
}

/// The `(drop, keep)` pairs of the `[[overlaps]]` of the rule files.
fn rule_file_overlaps() -> BTreeSet<(&'static str, &'static str)> {
    static PAIRS: OnceLock<Vec<(String, String)>> = OnceLock::new();
    PAIRS
        .get_or_init(|| {
            [EXTRA_RULES_V1, PROVIDER_RULES_V1, CONNECTION_RULES_V1]
                .into_iter()
                .flat_map(|text| {
                    let pack: toml::Value = toml::from_str(text).unwrap();
                    pack["overlaps"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|entry| {
                            (
                                entry["drop"].as_str().unwrap().to_owned(),
                                entry["keep"].as_str().unwrap().to_owned(),
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .collect()
        })
        .iter()
        .map(|(drop, keep)| (drop.as_str(), keep.as_str()))
        .collect()
}

/// The rule IDs of every packaged pack rule that reports findings. Rules
/// with `skipReport` only feed composite rules and never report alone.
fn reporting_pack_rules() -> BTreeSet<String> {
    let config = all_rules().config();
    config
        .rules()
        .iter()
        .filter(|(id, rule)| id.starts_with("rustleaks.") && !rule.skip_report())
        .map(|(id, _)| id.clone())
        .collect()
}

/// Checks one case and records which reviewed entries it used.
fn check_case(
    positive: &Positive,
    seen_overlaps: &mut BTreeSet<(String, String)>,
    seen_generic: &mut BTreeSet<String>,
    seen_overrides: &mut BTreeSet<String>,
    failures: &mut Vec<String>,
) {
    let findings = scan(positive);
    let mut claimed = vec![false; findings.len()];
    for expected in &positive.expected {
        if let Some(index) = (0..findings.len())
            .find(|index| !claimed[*index] && satisfies(&findings[*index], expected))
        {
            claimed[index] = true;
            continue;
        }
        // The owner's finding is absent. Accept only a reviewed override
        // whose replacement reports the same secret, or a reviewed
        // replacement with the same secret at the same range.
        let replacement = findings.iter().position(|finding| {
            INTENDED_OVERRIDES.contains(&(expected.rule.as_str(), rule_text(finding).as_str()))
                && finding.secret().as_bytes() == expected.secret.as_slice()
        });
        let replaced = findings.iter().position(|finding| {
            INTENDED_REPLACEMENTS.contains(&(expected.rule.as_str(), rule_text(finding).as_str()))
                && finding.secret().as_bytes() == expected.secret.as_slice()
                && expected
                    .secret_range
                    .is_none_or(|range| finding.secret_range() == exact(range))
        });
        match (replacement, replaced) {
            (Some(index), _) if is_generic(expected.rule.as_bytes()) => {
                claimed[index] = true;
                seen_overrides.insert(expected.rule.clone());
            }
            (_, Some(index)) if !claimed[index] => {
                claimed[index] = true;
            }
            _ => failures.push(format!(
                "{}: {} finding is missing",
                positive.name, expected.rule
            )),
        }
    }
    let mut others = BTreeMap::<String, usize>::new();
    for (index, finding) in findings.iter().enumerate() {
        let rule = rule_text(finding);
        // A generic rule reports beside specific rules unless the generic
        // suppression applies, which must have removed the finding.
        if is_generic(rule.as_bytes()) && findings.iter().any(|other| suppresses(other, finding)) {
            failures.push(format!(
                "{}: {rule} finding was not suppressed",
                positive.name
            ));
        }
        if !claimed[index] {
            *others.entry(rule).or_default() += 1;
        }
    }
    for (rule, count) in others {
        let reviewed = if is_generic(rule.as_bytes()) {
            GENERIC_COFINDINGS
                .iter()
                .any(|(owner, _)| *owner == positive.rule)
                .then(|| seen_generic.insert(positive.rule.clone()))
                .is_some()
        } else {
            INTENDED_OVERLAPS
                .iter()
                .any(|(owner, other, _)| *owner == positive.rule && *other == rule)
                .then(|| seen_overlaps.insert((positive.rule.clone(), rule.clone())))
                .is_some()
        };
        let expected = if is_generic(rule.as_bytes()) {
            GENERIC_COFINDING_COUNTS
                .iter()
                .find(|(owner, _)| *owner == positive.rule)
                .map_or(1, |(_, count)| *count)
        } else {
            1
        };
        if !reviewed {
            failures.push(format!("{}: unreviewed {rule} finding", positive.name));
        } else if count != expected {
            failures.push(format!(
                "{}: {count} {rule} findings, expected {expected}",
                positive.name
            ));
        }
    }
}

#[test]
fn every_positive_case_keeps_its_exact_finding_with_all_rules_active() {
    let defaults = default_positives();
    let packs = pack_positives();
    let authored = authored_pack_positives();
    assert_eq!(defaults.len(), 6_396);
    assert_eq!(packs.len(), 179 + 50);
    assert_eq!(
        INTENDED_OVERLAPS
            .iter()
            .map(|(owner, other, _)| (*owner, *other))
            .collect::<BTreeSet<_>>()
            .len(),
        INTENDED_OVERLAPS.len()
    );

    // Every reporting pack rule owns at least one case.
    let owners = packs
        .iter()
        .chain(&authored)
        .flat_map(|positive| {
            positive
                .expected
                .iter()
                .map(|expected| expected.rule.clone())
        })
        .collect::<BTreeSet<_>>();
    let uncovered = reporting_pack_rules()
        .into_iter()
        .filter(|rule| !owners.contains(rule))
        .collect::<Vec<_>>();
    assert!(uncovered.is_empty(), "{uncovered:#?}");

    let mut seen_overlaps = BTreeSet::new();
    let mut seen_generic = BTreeSet::new();
    let mut seen_overrides = BTreeSet::new();
    let mut failures = Vec::new();
    for positive in defaults.iter().chain(&packs).chain(&authored) {
        assert!(!positive.expected.is_empty(), "{}", positive.name);
        check_case(
            positive,
            &mut seen_overlaps,
            &mut seen_generic,
            &mut seen_overrides,
            &mut failures,
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(
        INTENDED_REPLACEMENTS
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        rule_file_overlaps()
    );
    // Every reviewed entry is still needed.
    assert_eq!(seen_overlaps.len(), INTENDED_OVERLAPS.len());
    assert_eq!(seen_generic.len(), GENERIC_COFINDINGS.len());
    assert_eq!(seen_overrides.len(), INTENDED_OVERRIDES.len());
}

/// The rule IDs and exact secret ranges of the findings of all built-in
/// rules on `input`, sorted.
fn ranges(input: &[u8], decode_depth: usize) -> Vec<(String, FindingRange)> {
    let outcome = all_rules().scan_fragment(
        &Fragment::new(input),
        &ScanOptions::builder()
            .max_decode_depth(decode_depth)
            .build(),
    );
    assert!(outcome.is_complete());
    let mut found = outcome
        .findings()
        .iter()
        .map(|finding| (rule_text(finding), finding.secret_range()))
        .collect::<Vec<_>>();
    found.sort_by_key(|(rule, range)| {
        (
            rule.clone(),
            range.exact().map(|range| (range.start(), range.end())),
        )
    });
    found
}

/// The byte range of the `nth` place of `needle` in `haystack`.
fn place(haystack: &str, needle: &str, nth: usize) -> FindingRange {
    let (start, _) = haystack.match_indices(needle).nth(nth).unwrap();
    exact([start, start + needle.len()])
}

#[test]
fn generic_findings_at_other_places_on_the_line_are_reported() {
    // A synthetic hex value, built at run time. It has no stopword of
    // `generic-api-key` and its entropy is above 3.5, also for its first 32
    // characters.
    let hex = ["7c3e9a1f5b0d8264", "e1b9d5f3a7c20846", "3f7b1d9e"].concat();
    assert_eq!(hex.len(), 40);
    let sendbird = "sendbird-access-token".to_owned();
    let generic = "generic-api-key".to_owned();

    // The same value twice on one line. `generic-api-key` also reports the
    // first place, where the Sendbird finding covers it, so only its second
    // finding stays.
    let line = format!("sendbird_token = \"{hex}\" password = \"{hex}\"");
    assert_eq!(
        ranges(line.as_bytes(), 0),
        [
            (generic.clone(), place(&line, &hex, 1)),
            (sendbird.clone(), place(&line, &hex, 0)),
        ]
    );

    // The same in one line of JSON.
    let json = format!("{{\"sendbird_token\":\"{hex}\",\"password\":\"{hex}\"}}");
    assert_eq!(
        ranges(json.as_bytes(), 0),
        [
            (generic.clone(), place(&json, &hex, 1)),
            (sendbird.clone(), place(&json, &hex, 0)),
        ]
    );

    // A generic value that is a part of the Sendbird secret.
    let part = &hex[..32];
    let substring = format!("sendbird_token = \"{hex}\" password = \"{part}\"");
    let part_start = substring.rfind(part).unwrap();
    assert_eq!(
        ranges(substring.as_bytes(), 0),
        [
            (
                generic.clone(),
                exact([part_start, part_start + part.len()])
            ),
            (sendbird.clone(), place(&substring, &hex, 0)),
        ]
    );

    // Control: on two lines, both were always reported.
    let lines = format!("sendbird_token = \"{hex}\"\npassword = \"{hex}\"");
    assert_eq!(
        ranges(lines.as_bytes(), 0),
        [
            (generic.clone(), place(&lines, &hex, 1)),
            (sendbird.clone(), place(&lines, &hex, 0)),
        ]
    );

    // A generic finding in decoded text has no exact range, so the Sendbird
    // finding in the raw text of the same line does not remove it.
    let encoded = STANDARD.encode(format!("password = \"{hex}\""));
    let mixed = format!("sendbird_token = \"{hex}\" {encoded}");
    assert_eq!(
        ranges(mixed.as_bytes(), 0),
        [(sendbird.clone(), place(&mixed, &hex, 0))]
    );
    assert_eq!(
        ranges(mixed.as_bytes(), 1),
        [
            (generic.clone(), FindingRange::Unavailable),
            (sendbird.clone(), place(&mixed, &hex, 0)),
        ]
    );

    // Two encoded values on one line: findings in decoded text have the
    // location of their own encoded value, so a Sendbird finding in one does
    // not remove the generic finding in the other. In the second value, the
    // generic finding for the Sendbird token has the same location and is
    // removed.
    let first_blob = STANDARD.encode(format!("password = \"{hex}\""));
    let second_blob = STANDARD.encode(format!("sendbird_token = \"{hex}\""));
    let blobs = format!("{first_blob} {second_blob}");
    assert_eq!(
        ranges(blobs.as_bytes(), 1),
        [
            (generic, FindingRange::Unavailable),
            (sendbird, FindingRange::Unavailable),
        ]
    );
}

/// The assignment operators of the rules that find a value after a keyword.
const ASSIGNMENT_OPERATORS: &str = r"(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)";

/// Operators that join a name to its value in every such rule.
const OPERATOR_SEPARATORS: [&str; 10] = [",", ", ", ":", ": ", ":=", ">", "=>", "||", "?=", "="];

/// The keyword rules that the probe reaches: their value can hold a word
/// that names it, and they have a positive case to build the probe from.
const PROBED_KEYWORD_RULES: usize = 105;

/// Scans `input` with one rule, at decode depth 0.
fn rule_scan(engine: &Engine, input: &[u8], path: Option<&Vec<u8>>) -> Vec<Finding> {
    let mut fragment = Fragment::builder(input.to_vec());
    if let Some(path) = path {
        fragment = fragment.file_path(path.clone());
    }
    let outcome = engine.scan_fragment(&fragment.build(), &ScanOptions::default());
    assert!(outcome.is_complete());
    outcome.findings().to_vec()
}

fn reports(findings: &[Finding], rule: &str, secret: &[u8]) -> bool {
    findings.iter().any(|finding| {
        finding.rule_id().as_bytes() == rule.as_bytes() && finding.secret().as_bytes() == secret
    })
}

/// Words that can name the value of a rule in `context`: the rule's
/// keywords and the runs of name characters in the context, and their parts
/// between `_`, `.` and `-`, each as written, in lowercase and in uppercase.
fn name_candidates(keywords: &[String], context: &[u8]) -> BTreeSet<Vec<u8>> {
    let mut words = keywords
        .iter()
        .map(|keyword| keyword.as_bytes().to_vec())
        .collect::<Vec<_>>();
    for run in context.split(|byte| !(byte.is_ascii_alphanumeric() || b"_.-".contains(byte))) {
        words.push(run.to_vec());
        words.extend(run.split(|byte| b"_.-".contains(byte)).map(<[u8]>::to_vec));
    }
    words
        .into_iter()
        .filter(|word| word.len() >= 2)
        .flat_map(|word| {
            [
                word.clone(),
                word.to_ascii_lowercase(),
                word.to_ascii_uppercase(),
            ]
        })
        .collect()
}

/// One probe: the rule reports VALUE in `<context><NAME><operator><VALUE>`.
/// Returns `None` when `word` does not name the value or NAME does not have
/// the shape of a value, so the probe does not apply.
fn probe_failures(
    engine: &Engine,
    id: &str,
    positive: &Positive,
    value: &[u8],
    start: usize,
    word: &[u8],
) -> Option<Vec<String>> {
    if word.len() >= value.len() {
        return None;
    }
    let prefix = &positive.input[..start];
    let suffix = &positive.input[start + value.len()..];
    let line_start = prefix
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |at| at + 1);
    let outer = &prefix[..line_start];
    let path = positive.path.as_ref();
    // The word names the value: the rule reports `<word>=<VALUE>`.
    let assignment = [outer, word, b"=", value, suffix].concat();
    if !reports(&rule_scan(engine, &assignment, path), id, value) {
        return None;
    }
    // NAME has the shape of a value: the rule reports it in the place of
    // the value.
    let name = [&value[..value.len() - word.len()], word].concat();
    let alone = [prefix, &name, suffix].concat();
    if name == value || !reports(&rule_scan(engine, &alone, path), id, &name) {
        return None;
    }
    Some(
        OPERATOR_SEPARATORS
            .iter()
            .filter(|separator| {
                let text = [prefix, &name, separator.as_bytes(), value, suffix].concat();
                !reports(&rule_scan(engine, &text, path), id, value)
            })
            .map(|separator| format!("{id}: {separator:?} after {}", positive.name))
            .collect(),
    )
}

#[test]
fn a_name_that_holds_the_keyword_does_not_hide_the_value_after_it() {
    // A rule that finds a value after a keyword and an assignment operator
    // must report the value in `<context><NAME><operator><VALUE>`, where NAME
    // has the shape of a value and ends with a word that names the value, so
    // that the word, the operator and VALUE also form an assignment. If the
    // rule ended NAME at the operator, it would report NAME, its match would
    // take the word, and VALUE would be lost. VALUE is the secret of a
    // positive case of the rule, and NAME is that secret with its end
    // replaced by the word, so both are built at run time.
    let config = ConfigLoader::new().load_default().unwrap();
    let positives = default_positives()
        .into_iter()
        .chain(pack_positives())
        .chain(authored_pack_positives())
        .filter(|positive| positive.decode_depth == 0)
        .collect::<Vec<_>>();
    let mut probed = BTreeSet::new();
    let mut failures = Vec::new();
    for (id, rule) in config.rules() {
        let is_keyword_rule = rule
            .regex()
            .is_some_and(|regex| regex.contains(ASSIGNMENT_OPERATORS));
        if !is_keyword_rule || rule.skip_report() || is_generic(id.as_bytes()) {
            continue;
        }
        let engine = Engine::builder(config.select_rules([id.as_str()]).unwrap())
            .build()
            .unwrap();
        'positives: for positive in positives.iter().filter(|positive| positive.rule == *id) {
            for expected in positive
                .expected
                .iter()
                .filter(|expected| expected.rule == *id)
            {
                let value = expected.secret.as_slice();
                let Some(start) = positive
                    .input
                    .windows(value.len().max(1))
                    .position(|window| window == value)
                else {
                    continue;
                };
                let line_start = positive.input[..start]
                    .iter()
                    .rposition(|byte| *byte == b'\n')
                    .map_or(0, |at| at + 1);
                let context = &positive.input[line_start..start];
                for word in name_candidates(rule.keywords(), context) {
                    if let Some(found) = probe_failures(&engine, id, positive, value, start, &word)
                    {
                        probed.insert(id.clone());
                        failures.extend(found);
                        break 'positives;
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    println!("{} keyword rules probed: {probed:?}", probed.len());
    assert!(probed.len() >= PROBED_KEYWORD_RULES, "{}", probed.len());
}
