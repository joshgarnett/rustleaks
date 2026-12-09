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

/// The text between NAME and VALUE in a probe. Each starts with an
/// assignment operator or a period. The periods are followed by what can
/// stand between a name and its operator: whitespace, a quote or nothing.
/// The vertical tabs are what the `-context-vt` rules need.
const SEPARATORS: [&str; 21] = [
    ",", ", ", ":", ": ", ":=", ">", "=>", "||", "?=", "=", "=\u{b}", ".=", ". = ", ".\t=",
    ".\u{b}=", ".\u{b}= ", ".\u{c}=", ".\r\n=", ".\"=", ". : ", ".\u{b}:",
];

/// Operator-safe rules that the probe cannot reach, because a value cannot
/// hold their keyword: a Miro client ID is digits and a Mux token ID is a
/// hexadecimal UUID, while each keyword of these rules has a letter after
/// `f`.
const UNPROBED_OPERATOR_SAFE_RULES: [&str; 2] = [
    "rustleaks.association.helper.miro-client-id",
    "rustleaks.association.helper.mux-access-token-id-v1",
];

/// Rules that read their keyword only where it starts a name: after a byte
/// that is not an ASCII letter or digit, or, for a camelCase name, one of
/// the listed spellings after an ASCII lowercase letter or digit. A word that
/// the probe writes into NAME at another place does not name VALUE for such
/// a rule, so the probe leaves out that place.
const WORD_START_RULES: [(&str, &[&[u8]]); 1] = [(
    "rustleaks.ibm-cloud-user-api-key",
    &[b"Ibm".as_slice(), b"IBM".as_slice()],
)];

/// Whether a rule of [`WORD_START_RULES`] reads `word` after `byte_before`.
fn starts_a_name(rule: &str, word: &[u8], byte_before: Option<&u8>) -> bool {
    let Some((_, camel)) = WORD_START_RULES.iter().find(|(id, _)| *id == rule) else {
        return true;
    };
    match byte_before {
        Some(byte) if byte.is_ascii_alphanumeric() => {
            (byte.is_ascii_lowercase() || byte.is_ascii_digit())
                && camel.iter().any(|spelling| word.starts_with(spelling))
        }
        _ => true,
    }
}

/// Keyword rules with the new endings whose keyword can run past a
/// delimiter, through a wildcard that `has_keyword_wildcard` finds. A name
/// that holds the first word of such a keyword could end at a new ending and
/// hide the value after it, so a rule is listed here only when its value
/// cannot start the keyword. These values are hexadecimal digits with fixed
/// separators, such as a UUID, `0x` and 64 digits, or 32 digits and `-us`,
/// so they cannot hold the first word of the keyword, and they are longer
/// than the wildcard can span.
const KEYWORD_WILDCARD_RULES: [&str; 6] = [
    "mailchimp-api-key",
    "rustleaks.association.polymarket-api-key",
    "rustleaks.fal-api-key",
    "rustleaks.mailchimp-api-key-context-vt",
    "rustleaks.polymarket-private-key",
    "rustleaks.scaleway-secret-key",
];

/// Characters that end a statement, an item or a call. A class that admits
/// more than half of them can run past a delimiter.
const DELIMITERS: &[u8] = b";,()[]{}<>&|!#%*@$^~?:=";

/// The ASCII bytes that a perl class such as `\w` admits, or `None` for any
/// other escape.
fn perl_class(letter: u8) -> Option<[bool; 128]> {
    let test: fn(u8) -> bool = match letter.to_ascii_lowercase() {
        b'd' => |byte| byte.is_ascii_digit(),
        b's' => |byte| b"\t\n\x0b\x0c\r ".contains(&byte),
        b'w' => |byte| byte.is_ascii_alphanumeric() || byte == b'_',
        _ => return None,
    };
    let negated = letter.is_ascii_uppercase();
    Some(std::array::from_fn(|byte| {
        test(u8::try_from(byte).unwrap()) != negated
    }))
}

/// One member of a class body at `at`: a byte, or a perl class. Returns the
/// member and the index after it.
fn class_member(body: &[u8], at: usize) -> (Result<u8, [bool; 128]>, usize) {
    if body[at] != b'\\' || at + 1 == body.len() {
        return (Ok(body[at]), at + 1);
    }
    let escaped = body[at + 1];
    if let Some(class) = perl_class(escaped) {
        return (Err(class), at + 2);
    }
    let byte = match escaped {
        b'x' => body
            .get(at + 2..at + 4)
            .and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok())
            .unwrap_or(b'x'),
        b't' => b'\t',
        b'n' => b'\n',
        b'r' => b'\r',
        b'f' => 0x0c,
        b'v' => 0x0b,
        other => other,
    };
    (Ok(byte), if escaped == b'x' { at + 4 } else { at + 2 })
}

/// The ASCII bytes that the body of a class, between `[` and `]`, admits.
fn class_bytes(body: &[u8]) -> [bool; 128] {
    let mut admitted = [false; 128];
    let mut at = 0;
    while at < body.len() {
        let (member, next) = class_member(body, at);
        at = next;
        match member {
            Err(class) => {
                for (byte, admits) in class.into_iter().enumerate() {
                    admitted[byte] |= admits;
                }
            }
            Ok(low) if body.get(at) == Some(&b'-') && at + 1 < body.len() => {
                let (high, next) = class_member(body, at + 1);
                at = next;
                let high = high.unwrap_or(low);
                for byte in low..=high.min(127) {
                    admitted[usize::from(byte)] = true;
                }
            }
            Ok(byte) => {
                if let Some(admits) = admitted.get_mut(usize::from(byte)) {
                    *admits = true;
                }
            }
        }
    }
    admitted
}

/// Whether the keyword part of a regex has a wildcard that can match a
/// delimiter: a `.` outside a class, `\S`, `\W` or `\D`, a negated class, or
/// a class that admits more than half of `DELIMITERS`.
fn has_keyword_wildcard(part: &str) -> bool {
    let bytes = part.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => {
                if bytes
                    .get(at + 1)
                    .is_some_and(|letter| b"SWD".contains(letter))
                {
                    return true;
                }
                at += 2;
            }
            b'[' => {
                let start = at + 1;
                if bytes.get(start) == Some(&b'^') {
                    return true;
                }
                // The class ends at the first `]` that is not escaped and
                // not its first member.
                let mut end = start + 1;
                while end < bytes.len() && bytes[end] != b']' {
                    end += if bytes[end] == b'\\' { 2 } else { 1 };
                }
                let admitted = class_bytes(&bytes[start..end.min(bytes.len())]);
                let delimiters = DELIMITERS
                    .iter()
                    .filter(|byte| admitted[usize::from(**byte)])
                    .count();
                if delimiters * 2 > DELIMITERS.len() {
                    return true;
                }
                at = end + 1;
            }
            b'.' => return true,
            _ => at += 1,
        }
    }
    false
}

/// Whether a rule's ending leaves out the assignment operators: its period
/// alternative does not accept `>`, `?`, `|` or whitespace.
fn is_operator_safe(regex: &str) -> bool {
    regex.match_indices(r"\.[^0-9A-Za-z_").any(|(at, _)| {
        regex[at..]
            .split_once(']')
            .is_some_and(|(class, _)| class.contains(r">?|\s"))
    })
}

/// Scans `input` with `engine`, at decode depth 0.
fn rule_scan(engine: &Engine, input: &[u8], path: Option<&Vec<u8>>) -> Vec<Finding> {
    let mut fragment = Fragment::builder(input.to_vec());
    if let Some(path) = path {
        fragment = fragment.file_path(path.clone());
    }
    let outcome = engine.scan_fragment(&fragment.build(), &ScanOptions::default());
    assert!(outcome.is_complete());
    outcome.findings().to_vec()
}

/// The secrets that `rule` reports, as findings or, for a helper that does
/// not report, as required findings of its association.
fn rule_secrets<'a>(findings: &'a [Finding], rule: &'a str) -> impl Iterator<Item = &'a [u8]> {
    findings.iter().flat_map(move |finding| {
        let own = (finding.rule_id().as_bytes() == rule.as_bytes())
            .then_some(finding.secret().as_bytes());
        own.into_iter().chain(
            finding
                .required_findings()
                .iter()
                .filter(move |required| required.rule_id().as_bytes() == rule.as_bytes())
                .map(|required| required.secret().as_bytes()),
        )
    })
}

fn reports(findings: &[Finding], rule: &str, secret: &[u8]) -> bool {
    rule_secrets(findings, rule).any(|found| found == secret)
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)
}

/// Words that can name the value of a rule in `context`: the rule's
/// keywords and the runs of name characters in the context, their parts
/// between `_`, `.` and `-`, the runs without these characters, and the
/// first and last parts joined, each as written, in lowercase and in
/// uppercase.
fn name_candidates(keywords: &[String], context: &[u8]) -> BTreeSet<Vec<u8>> {
    let mut words = keywords
        .iter()
        .map(|keyword| keyword.as_bytes().to_vec())
        .collect::<Vec<_>>();
    for run in context.split(|byte| !is_name_byte(*byte)) {
        words.push(run.to_vec());
        words.extend(run.split(|byte| b"_.-".contains(byte)).map(<[u8]>::to_vec));
        words.push(
            run.iter()
                .copied()
                .filter(u8::is_ascii_alphanumeric)
                .collect(),
        );
        let parts = run
            .split(|byte| b"_.-".contains(byte))
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>();
        if let [first, .., last] = parts.as_slice() {
            words.push([*first, *last].concat());
        }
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

/// A value of a rule in a positive case, and the engine that reports it.
struct ProbeSite<'a> {
    engine: &'a Engine,
    rule: &'a str,
    positive: &'a Positive,
    value: &'a [u8],
    start: usize,
}

impl ProbeSite<'_> {
    fn reports(&self, text: &[u8], secret: &[u8]) -> bool {
        reports(
            &rule_scan(self.engine, text, self.positive.path.as_ref()),
            self.rule,
            secret,
        )
    }

    /// Whether the rule reports a longer value that starts with `name` in
    /// `text`, as when the value can hold a period or `=`.
    fn continues(&self, text: &[u8], name: &[u8]) -> bool {
        let findings = rule_scan(self.engine, text, self.positive.path.as_ref());
        rule_secrets(&findings, self.rule)
            .any(|found| found.len() > name.len() && found.starts_with(name))
    }

    /// The text of the positive case before the value, after it, before the
    /// name that the value follows, and on the line of the value before it.
    fn parts(&self) -> (&[u8], &[u8], &[u8], &[u8]) {
        let input = &self.positive.input;
        let prefix = &input[..self.start];
        let line_start = prefix
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |at| at + 1);
        let operator = prefix
            .iter()
            .rposition(|byte| is_name_byte(*byte))
            .map_or(0, |at| at + 1);
        let name = prefix[..operator]
            .iter()
            .rposition(|byte| !is_name_byte(*byte))
            .map_or(0, |at| at + 1);
        (
            prefix,
            &input[self.start + self.value.len()..],
            &prefix[..name],
            &prefix[line_start..],
        )
    }

    /// Probes `<context><NAME><separator><VALUE>` for each separator, where
    /// NAME is `base` with `word` written over it at `at`, or after it when
    /// `at` is its length. A separator applies when the rule reports VALUE
    /// after the part of NAME from the word on and the separator, in the
    /// place of the name and operator that VALUE follows in the case, and
    /// when the separator does not continue NAME as a value. Returns `None`
    /// when NAME does not have the shape of a value or no separator applies.
    fn failures(&self, base: &[u8], word: &[u8], at: usize) -> Option<Vec<String>> {
        let (prefix, suffix, before_name, _) = self.parts();
        let byte_before = base[..at].last().or_else(|| prefix.last());
        if !starts_a_name(self.rule, word, byte_before) {
            return None;
        }
        let rest = base.get(at + word.len()..).unwrap_or_default();
        let name = [&base[..at], word, rest].concat();
        if name == self.value || !self.reports(&[prefix, &name, suffix].concat(), &name) {
            return None;
        }
        let mut applies = false;
        let mut failures = Vec::new();
        for separator in SEPARATORS {
            let separator = separator.as_bytes();
            let assignment = [before_name, &name[at..], separator, self.value, suffix].concat();
            if !self.reports(&assignment, self.value)
                || self.continues(&[prefix, &name, separator, suffix].concat(), &name)
            {
                continue;
            }
            applies = true;
            let text = [prefix, &name, separator, self.value, suffix].concat();
            if !self.reports(&text, self.value) {
                failures.push(format!(
                    "{}: {:?} after a name with a word at {at} in {}",
                    self.rule,
                    String::from_utf8_lossy(separator),
                    self.positive.name
                ));
            }
        }
        applies.then_some(failures)
    }

    /// Probes the word candidates of the value's context at the end of
    /// NAME, before its last four bytes, at its start and after the whole
    /// value, in the value and in the value without its `=` padding.
    /// Returns `None` when no probe applies.
    fn probe(&self, keywords: &[String]) -> Option<Vec<String>> {
        let (_, _, _, line) = self.parts();
        let mut result = None;
        let padding = self
            .value
            .iter()
            .rev()
            .take_while(|byte| **byte == b'=')
            .count();
        let unpadded = &self.value[..self.value.len() - padding];
        for base in BTreeSet::from([self.value, unpadded]) {
            for word in name_candidates(keywords, line) {
                let mut positions = BTreeSet::from([base.len()]);
                if let Some(end) = base.len().checked_sub(word.len()) {
                    positions.extend([end, end.saturating_sub(4), 0]);
                }
                for at in positions {
                    if let Some(found) = self.failures(base, &word, at) {
                        result.get_or_insert_with(Vec::new).extend(found);
                    }
                }
            }
        }
        result
    }
}

/// The Dropbox token rules have no generator sample. Their values are built
/// at run time.
fn dropbox_positives() -> Vec<Positive> {
    let run = |length: usize| {
        b"q7m2z9v4l1c8r5s0"
            .iter()
            .cycle()
            .take(length)
            .copied()
            .collect::<Vec<_>>()
    };
    [
        (
            "dropbox-short-lived-api-token",
            [b"sl.".as_slice(), &run(135)].concat(),
        ),
        (
            "dropbox-long-lived-api-token",
            [run(11).as_slice(), b"AAAAAAAAAA", &run(43)].concat(),
        ),
    ]
    .into_iter()
    .map(|(rule, value)| Positive {
        name: format!("{rule}/runtime"),
        rule: rule.to_owned(),
        input: [b"dropbox_token = ".as_slice(), &value, b"\n"].concat(),
        path: None,
        decode_depth: 0,
        expected: Vec::new(),
    })
    .collect()
}

#[test]
fn a_name_that_holds_the_keyword_does_not_hide_the_value_after_it() {
    // A rule that finds a value after a keyword and an assignment operator
    // must report the value in `<context><NAME><separator><VALUE>`, where
    // NAME has the shape of a value and holds a word that names the value,
    // so that the part of NAME from the word on, the separator and VALUE
    // also form an assignment. If the rule ended NAME at the separator, it
    // would report NAME, its match would take the word, and VALUE would be
    // lost. VALUE is the secret of a positive case of the rule, and NAME is
    // that secret with the word written over it or added after it, so both
    // are built at run time. A helper that does not report is probed through
    // the required findings of the association that needs it. Every
    // operator-safe rule is probed, except the rules that are listed with
    // the reason.
    let config = ConfigLoader::new().load_default().unwrap();
    let positives = default_positives()
        .into_iter()
        .chain(pack_positives())
        .chain(authored_pack_positives())
        .chain(dropbox_positives())
        .filter(|positive| positive.decode_depth == 0)
        .collect::<Vec<_>>();
    let engines = positives
        .iter()
        .map(|positive| positive.rule.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|id| config.rule(id).is_some())
        .map(|id| {
            let engine = Engine::builder(config.select_rules([id]).unwrap())
                .build()
                .unwrap();
            (id, engine)
        })
        .collect::<BTreeMap<_, _>>();
    // The sites of each rule: its own positive cases, and for a helper the
    // positive cases of an association whose finding requires it.
    let mut sites = BTreeMap::<&str, Vec<ProbeSite>>::new();
    for positive in &positives {
        let Some(engine) = engines.get(positive.rule.as_str()) else {
            continue;
        };
        let found = rule_scan(engine, &positive.input, positive.path.as_ref());
        let ranges = found
            .iter()
            .filter(|finding| finding.rule_id().as_bytes() == positive.rule.as_bytes())
            .flat_map(|finding| {
                std::iter::once((positive.rule.as_str(), finding.secret_range())).chain(
                    finding.required_findings().iter().filter_map(|required| {
                        let id = std::str::from_utf8(required.rule_id().as_bytes()).ok()?;
                        let (id, rule) = config.rules().get_key_value(id)?;
                        rule.skip_report()
                            .then_some((id.as_str(), required.secret_range()))
                    }),
                )
            })
            .filter_map(|(rule, range)| {
                let range = range.exact()?;
                Some((rule, range.start(), range.end()))
            })
            .collect::<BTreeSet<_>>();
        for (rule, start, end) in ranges {
            sites.entry(rule).or_default().push(ProbeSite {
                engine,
                rule,
                positive,
                value: &positive.input[start..end],
                start,
            });
        }
    }
    let mut operator_safe = BTreeSet::new();
    let mut probed = BTreeSet::new();
    let mut failures = Vec::new();
    for (id, rule) in config.rules() {
        let Some(regex) = rule.regex() else {
            continue;
        };
        if !regex.contains(ASSIGNMENT_OPERATORS) || is_generic(id.as_bytes()) {
            continue;
        }
        if is_operator_safe(regex) {
            operator_safe.insert(id.as_str());
        }
        for site in sites.get(id.as_str()).into_iter().flatten() {
            if let Some(found) = site.probe(rule.keywords()) {
                probed.insert(id.as_str());
                failures.extend(found);
                break;
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    let unprobed = operator_safe
        .difference(&probed)
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(unprobed, UNPROBED_OPERATOR_SAFE_RULES);
    println!(
        "{} keyword rules probed, {} of them operator-safe",
        probed.len(),
        operator_safe.len() - unprobed.len()
    );
}

#[test]
fn a_widened_keyword_does_not_run_past_a_delimiter() {
    // With the new endings, a keyword that can run past a delimiter lets a
    // name that holds its first word end at the delimiter, as in
    // `poly_secret = polypoly) secret = <value>`: the name is reported, its
    // match takes `poly`, and the value is lost. Rules with such a keyword
    // keep their old endings unless their value cannot start the keyword.
    for (part, wildcard) in [
        (r"(?:poly.{0,20}secret)", true),
        (r"(?:poly\S{0,20}secret)", true),
        (r"(?:poly\W?secret)", true),
        (r"(?:poly\D{0,20}secret)", true),
        (r"(?:poly[^a-z]{0,20}secret)", true),
        (r"(?:poly[\x00-\x09\x0b-\x7f]{0,20}secret)", true),
        (r"(?:poly[!-~]{0,20}secret)", true),
        (r"(?:poly[\s;,()&|#<>=!*]{0,20}secret)", true),
        (
            r#"(?:poly[_.-]?secret)(?:[ \t\w.-]{0,20})[\s'"]{0,3}"#,
            false,
        ),
        (
            r#"(?:[pP][oO][lL][yY][_. -]*[sS][eE][cC])[\x09-\x0d '"]{0,3}"#,
            false,
        ),
        (r"(?i)[\w.-]{0,50}?(?:poly\.secret)", false),
    ] {
        assert_eq!(has_keyword_wildcard(part), wildcard, "{part}");
    }
    let config = ConfigLoader::new().load_default().unwrap();
    let found = config
        .rules()
        .iter()
        .filter_map(|(id, rule)| {
            let regex = rule.regex()?;
            let keyword = &regex[..regex.find(ASSIGNMENT_OPERATORS)?];
            let widened = regex.contains(r"\.?[^0-9A-Za-z_") || is_operator_safe(regex);
            (widened && has_keyword_wildcard(keyword)).then_some(id.as_str())
        })
        .collect::<Vec<_>>();
    assert_eq!(found, KEYWORD_WILDCARD_RULES);
}
