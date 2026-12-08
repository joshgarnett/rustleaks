//! Loading, extending and validating configurations.
#![forbid(unsafe_code)]
#![expect(clippy::float_cmp, reason = "entropy values are compared exactly")]
#![expect(
    clippy::format_collect,
    reason = "the SHA-256 helper builds a short hex string"
)]
#![expect(
    clippy::many_single_char_names,
    reason = "the SHA-256 helper uses the standard names a to h"
)]
#![expect(
    clippy::too_many_lines,
    reason = "some tests check one corpus in one function"
)]
#![expect(
    clippy::unreadable_literal,
    reason = "SHA-256 constants are written as in the standard"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use rustleaks_core::Engine;
use rustleaks_core::config::{
    AllowlistSpec, BUILTIN_RULES_SHA256, CONNECTION_RULES_V1, CompiledAllowlist, CompiledConfig,
    Condition, ConfigError, ConfigExtension, ConfigLoader, ConfigOrigin, ConfigWarningKind,
    DEFAULT_CONFIG, DEFAULT_CONFIG_BYTES, DEFAULT_CONFIG_SHA256, EXTRA_RULES_V1,
    FileSystemResolver, PROVIDER_RULES_V1, RawConfig, RawGlobalAllowlist, RegexTarget,
    RequiredRuleSpec, ResolverError, RuleSpec, VirtualResolver,
};
use rustleaks_core::model::{Fragment, ScanOptions};

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/fixtures/upstream/testdata/config")
}

fn fixture(relative: &str) -> String {
    fs::read_to_string(fixture_root().join(relative)).unwrap()
}

fn fixture_resolver() -> VirtualResolver {
    let root = fixture_root();
    let mut resolver = VirtualResolver::new();
    let mut directories = vec![root.clone()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                directories.push(entry.path());
                continue;
            }
            let relative = entry
                .path()
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let contents = fs::read_to_string(entry.path()).unwrap();
            resolver.insert(relative.clone(), contents.clone());
            resolver.insert(format!("../testdata/config/{relative}"), contents);
        }
    }
    resolver
}

fn load_fixture(relative: &str) -> Result<CompiledConfig, String> {
    load_fixture_with(fixture_resolver(), relative)
}

fn load_fixture_with(resolver: VirtualResolver, relative: &str) -> Result<CompiledConfig, String> {
    ConfigLoader::new()
        .with_resolver(resolver)
        .load_toml_at(
            &fixture(relative),
            Some(ConfigOrigin::virtual_path(format!(
                "../testdata/config/{relative}"
            ))),
        )
        .map_err(|error| error.to_string())
}

/// The folder of the Rustleaks copy of the copied `simple.toml`.
fn rustleaks_configs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/configs")
}

/// The copied fixtures, with the Rustleaks copy of `simple.toml` in place of
/// the copied one. The copied one has two `google` rules, so it fails to
/// load; the copy leaves out the first, which the second replaced in
/// Gitleaks.
fn fixture_resolver_with_simple_copy() -> VirtualResolver {
    let simple = fs::read_to_string(rustleaks_configs().join("simple.toml")).unwrap();
    let mut resolver = fixture_resolver();
    resolver.insert("simple.toml", simple.clone());
    resolver.insert("../testdata/config/simple.toml", simple);
    resolver
}

/// The message of a duplicate rule ID error.
fn duplicate_message(id: &str, count: usize) -> String {
    format!(
        "{id}: rule ID is used by {count} [[rules]] entries, and only the last would take \
         effect. Give each rule its own ID, or remove the entries you do not want. To change a \
         rule of a base configuration, use [extend] and define the rule once. To turn one off, \
         list it in [extend] disabledRules."
    )
}

fn sha256_hex(input: &[u8]) -> String {
    const INITIAL: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    const ROUND: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let bit_len = (input.len() as u64) * 8;
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut hash = INITIAL;
    for block in padded.chunks_exact(64) {
        let mut words = [0_u32; 64];
        for (index, bytes) in block.chunks_exact(4).enumerate() {
            words[index] = u32::from_be_bytes(bytes.try_into().unwrap());
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = hash;
        for index in 0..64 {
            let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(big_s1)
                .wrapping_add(choose)
                .wrapping_add(ROUND[index])
                .wrapping_add(words[index]);
            let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = big_s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in hash.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    hash.iter().map(|word| format!("{word:08x}")).collect()
}

fn decode_base64(input: &str) -> Vec<u8> {
    let compact = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect::<Vec<_>>();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .unwrap()
}

fn canonical_allowlist(allowlist: &CompiledAllowlist) -> serde_json::Value {
    serde_json::json!({
        "description": allowlist.description(),
        "condition": allowlist.condition().to_string(),
        "commits": allowlist.commits().collect::<Vec<_>>(),
        "paths": allowlist.paths(),
        "regex_target": allowlist.regex_target().as_str(),
        "regexes": allowlist.regexes(),
        "stop_words": allowlist.stop_words().collect::<Vec<_>>(),
    })
}

fn canonical_config(config: &CompiledConfig) -> serde_json::Value {
    let mut duplicate_positions: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (position, id) in config.ordered_rule_ids().iter().enumerate() {
        duplicate_positions.entry(id).or_default().push(position);
    }
    let duplicate_rule_ids = duplicate_positions
        .into_iter()
        .filter(|(_, positions)| positions.len() > 1)
        .map(|(id, positions)| {
            serde_json::json!({"id": id, "count": positions.len(), "positions": positions})
        })
        .collect::<Vec<_>>();
    let rules = config
        .rules()
        .values()
        .map(|rule| {
            // A loaded configuration holds only finite entropy values.
            let entropy = if rule.entropy().fract() == 0.0
                && rule.entropy() >= -9_223_372_036_854_775_808.0
                && rule.entropy() < 9_223_372_036_854_775_808.0
            {
                serde_json::json!(rule.entropy().to_string().parse::<i64>().unwrap())
            } else {
                serde_json::json!(rule.entropy())
            };
            serde_json::json!({
                "id": rule.id(),
                "description": rule.description(),
                "path": rule.path(),
                "regex": rule.regex(),
                "secret_group": rule.secret_group(),
                "entropy": entropy,
                "entropy_bits": rule.entropy().to_bits(),
                "keywords": rule.keywords(),
                "tags": rule.tags(),
                "required": rule.required_rules().iter().map(|required| serde_json::json!({
                    "id": required.id,
                    "within_lines": required.within_lines,
                    "within_columns": required.within_columns,
                })).collect::<Vec<_>>(),
                "allowlists": rule.allowlists().iter().map(canonical_allowlist).collect::<Vec<_>>(),
                "skip_report": rule.skip_report(),
            })
        })
        .collect::<Vec<_>>();
    let path = match config.origin() {
        Some(ConfigOrigin::Path(path)) => path.to_string_lossy().into_owned(),
        Some(ConfigOrigin::Virtual(path)) => path.clone(),
        Some(ConfigOrigin::EmbeddedDefault) | None => String::new(),
        Some(origin) => panic!("unknown config origin {origin:?}"),
    };
    serde_json::json!({
        "title": config.title(),
        "description": config.description(),
        "path": path,
        "min_version": config.min_version(),
        "extend": {
            "path": config.extension().path,
            "url": config.extension().url,
            "use_default": config.extension().use_default,
            "disabled_rules": config.extension().disabled_rules,
        },
        "ordered_rule_ids": config.ordered_rule_ids(),
        "duplicate_rule_ids": duplicate_rule_ids,
        "rules": rules,
        "global_allowlists": config.allowlists().iter().map(canonical_allowlist).collect::<Vec<_>>(),
        "normalized_keywords": config.keywords().iter().collect::<Vec<_>>(),
    })
}

fn config_error_class(error: &ConfigError) -> &'static str {
    match error {
        ConfigError::Parse { .. } => "parse",
        ConfigError::Decode { .. } => "unmarshal",
        ConfigError::Resolve(_) | ConfigError::ConflictingExtension => "extension",
        ConfigError::Extended(source) => config_error_class(source),
        ConfigError::GlobalAllowlistConflict
        | ConfigError::RuleAllowlistConflict { .. }
        | ConfigError::EmptyAllowlist { .. }
        | ConfigError::InvalidAllowlistCondition { .. }
        | ConfigError::InvalidRegexTarget { .. }
        | ConfigError::MissingTargetRuleId { .. }
        | ConfigError::AllowlistMatchesEverything { .. } => "allowlist",
        ConfigError::EmptyRequiredRuleId { .. }
        | ConfigError::MissingRequiredRuleId { .. }
        | ConfigError::NegativeRequiredDistance { .. } => "required-rule",
        ConfigError::InvalidPattern { .. } => "panic",
        ConfigError::EmptyRuleId { .. }
        | ConfigError::MissingRulePattern { .. }
        | ConfigError::InvalidSecretGroup { .. }
        | ConfigError::NonFiniteEntropy { .. }
        | ConfigError::EmptyKeyword { .. }
        | ConfigError::UnrequiredSkipReportRule { .. }
        | ConfigError::DuplicateRuleId { .. }
        | ConfigError::UnreachableEntropy { .. } => "rule",
        ConfigError::InvalidMinVersion { .. } => "version",
        ConfigError::UnknownKey { .. } => "key",
        _ => panic!("no class for config error: {error}"),
    }
}

fn assert_canonical_config_eq(id: &str, actual: &serde_json::Value, expected: &serde_json::Value) {
    for field in [
        "title",
        "description",
        "path",
        "min_version",
        "extend",
        "ordered_rule_ids",
        "duplicate_rule_ids",
        "global_allowlists",
        "normalized_keywords",
    ] {
        assert_eq!(actual[field], expected[field], "{id}: effective.{field}");
    }
    let actual_rules = actual["rules"].as_array().unwrap();
    let expected_rules = expected["rules"].as_array().unwrap();
    assert_eq!(actual_rules.len(), expected_rules.len(), "{id}: rule count");
    for (actual_rule, expected_rule) in actual_rules.iter().zip(expected_rules) {
        let rule_id = expected_rule["id"].as_str().unwrap();
        for field in [
            "id",
            "description",
            "path",
            "regex",
            "secret_group",
            "entropy",
            "entropy_bits",
            "keywords",
            "tags",
            "required",
            "allowlists",
            "skip_report",
        ] {
            assert_eq!(
                actual_rule[field], expected_rule[field],
                "{id}: rule {rule_id}.{field}"
            );
        }
    }
}

#[test]
fn config_raw_is_constructible_permissive_and_serializable() {
    let text = r#"
        TITLE = "case insensitive"
        MinVERSION = "v8.25.0"
        [[RuLeS]]
        ID = "example"
        ReGeX = "(secret)"
        SecretGROUP = 1
        KeyWORDS = ["AWS"]
    "#;
    let loader = ConfigLoader::new();
    let raw = loader.parse_toml(text, None).unwrap();
    assert_eq!(raw.title, "case insensitive");
    assert_eq!(raw.min_version, "v8.25.0");
    assert_eq!(raw.rules[0].secret_group, 1);
    assert!(raw.rules[0].tags.is_empty());
    let serialized = toml::to_string(&raw).unwrap();
    let reparsed = loader.parse_toml(&serialized, None).unwrap();
    assert_eq!(raw, reparsed);

    let constructed = RawConfig {
        title: "constructed".into(),
        rules: vec![RuleSpec {
            id: "r".into(),
            path: ".rs".into(),
            ..RuleSpec::default()
        }],
        ..RawConfig::default()
    };
    assert_eq!(loader.compile(constructed).unwrap().rules().len(), 1);
}

#[test]
fn config_compile_validates_and_normalizes_rules() {
    let generic = load_fixture("generic.toml").unwrap();
    let rule = generic.rule("generic-api-key").unwrap();
    assert_eq!(rule.entropy(), 3.5);
    assert!(rule.tags().is_empty());
    assert!(generic.keywords().contains("api"));

    let entropy = load_fixture("valid/rule_entropy_group.toml").unwrap();
    assert_eq!(entropy.rule("discord-api-key").unwrap().secret_group(), 3);
    assert!(load_fixture("valid/rule_path_only.toml").is_ok());
    assert!(load_fixture("valid/rule_regex_escaped_character_group.toml").is_ok());

    let missing = load_fixture("invalid/rule_missing_id.toml").unwrap_err();
    assert!(missing.starts_with("rule |id| is missing or empty, description:"));
    assert_eq!(
        load_fixture("invalid/rule_no_regex_or_path.toml").unwrap_err(),
        "discord-api-key: both |regex| and |path| are empty, this rule will have no effect"
    );
    assert_eq!(
        load_fixture("invalid/rule_bad_entropy_group.toml").unwrap_err(),
        "discord-api-key: invalid regex secret group 5, max regex secret group 3"
    );

    let normalized = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![RuleSpec {
                id: "r".into(),
                regex: "x".into(),
                allowlists: vec![AllowlistSpec {
                    commits: vec![" CommitA ".into(), "commita".into()],
                    stop_words: vec!["StopWord".into(), "stopword".into()],
                    ..AllowlistSpec::default()
                }],
                ..RuleSpec::default()
            }],
            ..RawConfig::default()
        })
        .unwrap();
    let allowlist = &normalized.rule("r").unwrap().allowlists()[0];
    assert_eq!(allowlist.commits().collect::<Vec<_>>(), ["commita"]);
    assert_eq!(allowlist.stop_words().collect::<Vec<_>>(), ["stopword"]);

    let empty = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![RuleSpec {
                id: "empty-allowlist".into(),
                regex: "x".into(),
                allowlists: vec![AllowlistSpec::default()],
                ..RuleSpec::default()
            }],
            ..RawConfig::default()
        })
        .unwrap_err();
    assert_eq!(
        empty.to_string(),
        "empty-allowlist: [[rules.allowlists]] must contain at least one check for: commits, paths, regexes, or stopwords"
    );
}

#[test]
fn non_finite_entropy_fails_to_load_at_every_level() {
    use rustleaks_core::Engine;
    use rustleaks_core::model::{Fragment, ScanOptions};

    let rule = |entropy: &str| {
        format!("[[rules]]\nid = \"probe\"\nregex = 'x(.+)'\nentropy = {entropy}\n")
    };
    let assert_rejected = |error: ConfigError, context: &str| {
        assert!(
            matches!(&error, ConfigError::NonFiniteEntropy { rule_id } if rule_id == "probe"),
            "{context}: {error}"
        );
        assert_eq!(
            error.to_string(),
            "probe: |entropy| must be a finite number",
            "{context}"
        );
    };
    let loader = ConfigLoader::new();
    // TOML floats, and the strings that weak decoding reads as numbers.
    for entropy in [
        "inf",
        "+inf",
        "-inf",
        "nan",
        "+nan",
        "-nan",
        "\"NaN\"",
        "\"nan\"",
        "\"Inf\"",
        "\"+inf\"",
        "\"-inf\"",
        "\"Infinity\"",
        "\"-Infinity\"",
    ] {
        assert_rejected(loader.load_toml(&rule(entropy)).unwrap_err(), entropy);
    }
    // A configuration built in code.
    for entropy in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let error = loader
            .compile(RawConfig {
                rules: vec![RuleSpec {
                    id: "probe".into(),
                    regex: "x".into(),
                    entropy,
                    ..RuleSpec::default()
                }],
                ..RawConfig::default()
            })
            .unwrap_err();
        assert_rejected(error, &format!("{entropy}"));
    }
    // An `[extend] path` base, and an extending rule over a base rule or over
    // the built-in rules.
    let resolver = VirtualResolver::new()
        .with_file("base.toml", rule("inf"))
        .with_file("finite.toml", rule("3"));
    let extending = loader.clone().with_resolver(resolver);
    let ConfigError::Extended(error) = extending
        .load_toml("[extend]\npath = \"base.toml\"\n")
        .unwrap_err()
    else {
        panic!("the base error is not wrapped");
    };
    assert_rejected(*error, "base");
    assert_rejected(
        extending
            .load_toml(&format!(
                "[extend]\npath = \"finite.toml\"\n{}",
                rule("nan")
            ))
            .unwrap_err(),
        "extending",
    );
    assert_rejected(
        loader
            .load_toml(&format!("[extend]\nuseDefault = true\n{}", rule("-inf")))
            .unwrap_err(),
        "extending the built-in rules",
    );

    // Finite values still load. Zero and negative values turn the check
    // off, so a secret with one repeated byte (entropy zero) is reported.
    let findings = |entropy: &str, input: &str| {
        let config = loader.load_toml(&rule(entropy)).unwrap();
        let engine = Engine::builder(config).build().unwrap();
        let outcome =
            engine.scan_fragment(&Fragment::new(input.as_bytes()), &ScanOptions::default());
        assert!(outcome.is_complete());
        outcome.findings().len()
    };
    for entropy in ["0", "-1", "-1e300", "\"-2.5\""] {
        assert_eq!(findings(entropy, "xaaaa"), 1, "{entropy}");
    }
    assert_eq!(findings("1", "xaaaa"), 0);
    // Large finite values below 7.5 load too. The 95 printable ASCII
    // characters, each once, have an entropy of log2(95), about 6.57. A value
    // of 7.5 or more fails as unreachable.
    let printable = (0x20_u8..0x7f).map(char::from).collect::<String>();
    assert_eq!(findings("6.5", &format!("x{printable}")), 1);
    assert_eq!(findings("6.6", &format!("x{printable}")), 0);
    assert!(matches!(
        loader.load_toml(&rule("1e300")),
        Err(ConfigError::UnreachableEntropy { .. })
    ));
}

#[test]
fn config_compile_handles_required_and_targeted_allowlists() {
    let config = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![
                RuleSpec {
                    id: "base".into(),
                    regex: "base".into(),
                    ..RuleSpec::default()
                },
                RuleSpec {
                    id: "dependent".into(),
                    regex: "dependent".into(),
                    required: vec![RequiredRuleSpec {
                        id: "base".into(),
                        within_lines: Some(2),
                        within_columns: None,
                    }],
                    ..RuleSpec::default()
                },
            ],
            allowlists: vec![RawGlobalAllowlist {
                target_rules: vec!["dependent".into()],
                allowlist: AllowlistSpec {
                    regexes: vec!["fake".into()],
                    regex_target: RegexTarget::Match,
                    ..AllowlistSpec::default()
                },
            }],
            ..RawConfig::default()
        })
        .unwrap();
    assert_eq!(config.rule("dependent").unwrap().allowlists().len(), 1);
    assert_eq!(
        config.rule("dependent").unwrap().required_rules()[0].within_lines,
        Some(2)
    );

    let error = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![RuleSpec {
                id: "dependent".into(),
                regex: "x".into(),
                required: vec![RequiredRuleSpec {
                    id: "missing".into(),
                    ..RequiredRuleSpec::default()
                }],
                ..RuleSpec::default()
            }],
            ..RawConfig::default()
        })
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("rule ID 'missing' does not exist")
    );
}

/// A source skips a file by its path, before reading it, only when the path
/// alone hides every finding of the file: a `paths` match of a global
/// allowlist without `targetRules` under OR, or under AND when `paths` is
/// its only criterion. Under AND beside another criterion the file is read,
/// and the scan decides for each finding.
#[test]
fn source_path_pruning_follows_the_condition_of_global_allowlists() {
    let global = |allowlist: AllowlistSpec| RawGlobalAllowlist {
        target_rules: Vec::new(),
        allowlist,
    };
    let config = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![RuleSpec {
                id: "rule".into(),
                regex: "secret".into(),
                ..RuleSpec::default()
            }],
            allowlists: vec![
                // OR: a path match is enough, also beside other criteria.
                global(AllowlistSpec {
                    paths: vec![r"(^|/)generated/".into(), r"\\vendor\\".into()],
                    stop_words: vec!["generated".into()],
                    ..AllowlistSpec::default()
                }),
                // AND with `paths` alone.
                global(AllowlistSpec {
                    condition: Condition::And,
                    paths: vec![r"(^|/)build/".into()],
                    ..AllowlistSpec::default()
                }),
                // AND beside a stopword, a regex and a commit: the path
                // does not decide.
                global(AllowlistSpec {
                    condition: Condition::And,
                    paths: vec![r"(^|/)fixtures/".into()],
                    stop_words: vec!["example".into()],
                    ..AllowlistSpec::default()
                }),
                global(AllowlistSpec {
                    condition: Condition::And,
                    paths: vec![r"(^|/)samples/".into()],
                    regexes: vec!["EXAMPLE".into()],
                    ..AllowlistSpec::default()
                }),
                global(AllowlistSpec {
                    condition: Condition::And,
                    paths: vec![r"(^|/)history/".into()],
                    commits: vec!["abc123".into()],
                    ..AllowlistSpec::default()
                }),
                // An allowlist with `targetRules` never skips a file.
                RawGlobalAllowlist {
                    target_rules: vec!["rule".into()],
                    allowlist: AllowlistSpec {
                        paths: vec![r"(^|/)targeted/".into()],
                        ..AllowlistSpec::default()
                    },
                },
            ],
            ..RawConfig::default()
        })
        .unwrap();

    assert!(config.source_path_allowed(b"src/generated/file.txt", None));
    assert!(config.source_path_allowed(
        b"C:/work/vendor/file.txt",
        Some(br"C:\work\vendor\file.txt")
    ));
    assert!(config.source_path_allowed(b"out/build/file.txt", None));
    for read in [
        "test/fixtures/file.txt",
        "docs/samples/file.txt",
        "old/history/file.txt",
        "src/targeted/file.txt",
        "src/main.rs",
    ] {
        assert!(!config.source_path_allowed(read.as_bytes(), None), "{read}");
    }
}

#[test]
fn config_allowlist_fixtures_match_error_categories() {
    for relative in [
        "valid/allowlist_global_multiple.toml",
        "valid/allowlist_global_old_compat.toml",
        "valid/allowlist_global_regex.toml",
        "valid/allowlist_global_target_rules.toml",
        "valid/allowlist_rule_commit.toml",
        "valid/allowlist_rule_old_compat.toml",
        "valid/allowlist_rule_path.toml",
        "valid/allowlist_rule_regex.toml",
    ] {
        assert!(load_fixture(relative).is_ok(), "{relative}");
    }
    let invalid = [
        (
            "invalid/allowlist_global_empty.toml",
            "must contain at least one check",
        ),
        (
            "invalid/allowlist_global_old_and_new.toml",
            "[allowlist] is deprecated",
        ),
        (
            "invalid/allowlist_global_regextarget.toml",
            "unknown allowlist |regexTarget| 'mtach'",
        ),
        (
            "invalid/allowlist_global_target_rule_id.toml",
            "target rule ID 'github-pat' does not exist",
        ),
        (
            "invalid/allowlist_rule_empty.toml",
            "must contain at least one check",
        ),
        (
            "invalid/allowlist_rule_old_and_new.toml",
            "[rules.allowlist] is deprecated",
        ),
        (
            "invalid/allowlist_rule_regextarget.toml",
            "unknown allowlist |regexTarget| 'mtach'",
        ),
    ];
    for (relative, message) in invalid {
        let error = load_fixture(relative).unwrap_err();
        assert!(error.contains(message), "{relative}: {error}");
    }
}

fn pattern_allowlist_config(local: bool, paths: Vec<String>, regexes: Vec<String>) -> RawConfig {
    let allowlist = AllowlistSpec {
        paths,
        regexes,
        ..AllowlistSpec::default()
    };
    if local {
        RawConfig {
            rules: vec![RuleSpec {
                id: "r".into(),
                regex: "token".into(),
                allowlists: vec![allowlist],
                ..RuleSpec::default()
            }],
            ..RawConfig::default()
        }
    } else {
        RawConfig {
            allowlists: vec![RawGlobalAllowlist {
                allowlist,
                ..RawGlobalAllowlist::default()
            }],
            ..RawConfig::default()
        }
    }
}

fn assert_allowlist_pattern_error(
    raw: RawConfig,
    expected_scope: &str,
    expected_field: &str,
    expected_pattern: &str,
    expected_message: &str,
) {
    let error = ConfigLoader::new().compile(raw).unwrap_err();
    let ConfigError::InvalidPattern {
        scope,
        field,
        pattern,
        message,
    } = error
    else {
        panic!("unexpected configuration error: {error}");
    };
    assert_eq!(scope, expected_scope);
    assert_eq!(field, expected_field);
    assert_eq!(pattern, expected_pattern);
    assert_eq!(message, expected_message);
}

#[test]
fn allowlist_pattern_errors_preserve_scope_source_and_validation_order() {
    for (local, scope) in [(false, "[[allowlists]]"), (true, "r: [[rules.allowlists]]")] {
        assert_allowlist_pattern_error(
            pattern_allowlist_config(local, vec!["(".into()], vec!["\\".into()]),
            scope,
            "path",
            "(",
            "regexp compile error: error parsing regex",
        );
        assert_allowlist_pattern_error(
            pattern_allowlist_config(local, vec!["valid".into()], vec!["\\".into()]),
            scope,
            "regex",
            "\\",
            "regexp syntax error at byte 0: trailing backslash",
        );
    }
}

#[test]
fn standalone_regex_error_precedes_joined_path_nesting_error() {
    // Each source is accepted at the inclusive parser nesting limit. Joining
    // adds one noncapturing group, which must still be compiled and rejected.
    let path = "(?:".repeat(4_096) + "a" + &")".repeat(4_096);
    let joined = format!("(?:{path})");
    for (local, scope) in [(false, "[[allowlists]]"), (true, "r: [[rules.allowlists]]")] {
        assert_allowlist_pattern_error(
            pattern_allowlist_config(local, vec![path.clone()], vec!["\\".into()]),
            scope,
            "regex",
            "\\",
            "regexp syntax error at byte 0: trailing backslash",
        );
        assert_allowlist_pattern_error(
            pattern_allowlist_config(local, vec![path.clone()], Vec::new()),
            scope,
            "path",
            &joined,
            "regexp compile error: error parsing regex",
        );
    }
}

#[test]
fn allowlist_validation_preserves_singleton_and_duplicate_sources() {
    for local in [false, true] {
        for sources in [vec!["same"], vec!["same", "same"]] {
            let sources = sources.into_iter().map(str::to_owned).collect::<Vec<_>>();
            let raw = pattern_allowlist_config(local, sources.clone(), sources.clone());
            let config = ConfigLoader::new().compile(raw).unwrap();
            let allowlist = if local {
                &config.rule("r").unwrap().allowlists()[0]
            } else {
                &config.allowlists()[0]
            };
            assert_eq!(allowlist.paths(), sources.as_slice());
            assert_eq!(allowlist.regexes(), sources.as_slice());
        }
    }
}

#[test]
fn config_extend_matches_merge_matrix_and_is_reentrant() {
    let extended = load_fixture("valid/extend.toml").unwrap();
    assert_eq!(extended.rules().len(), 3);
    assert_eq!(
        extended.ordered_rule_ids(),
        ["aws-access-key", "aws-secret-key", "aws-secret-key-again"]
    );
    assert!(extended.rule("aws-secret-key-again-again").is_none());

    let disabled = load_fixture("valid/extend_disabled.toml").unwrap();
    assert!(disabled.rule("custom-rule1").is_none());
    assert!(disabled.rule("aws-secret-key").is_some());

    // The override fixtures extend the copied `simple.toml`, which has two
    // `google` rules, so they fail as copied. With the Rustleaks copy of
    // `simple.toml` as their base, they show how an extending rule changes
    // `aws-access-key`.
    let overrides = [
        "valid/extend_rule_override_description.toml",
        "valid/extend_rule_override_entropy.toml",
        "valid/extend_rule_override_keywords.toml",
        "valid/extend_rule_override_path.toml",
        "valid/extend_rule_override_regex.toml",
        "valid/extend_rule_override_secret_group.toml",
        "valid/extend_rule_override_tags.toml",
    ];
    for relative in overrides {
        assert_eq!(
            load_fixture(relative).unwrap_err(),
            format!(
                "failed to load extended config, err: {}",
                duplicate_message("google", 2)
            ),
            "{relative}"
        );
    }
    let load_override = |relative| load_fixture_with(fixture_resolver_with_simple_copy(), relative);
    // The copied entropy override sets 999, which no secret reaches, so it
    // fails over the Rustleaks copy too. A Rustleaks-written variant with a
    // reachable value shows the override.
    assert_eq!(
        load_override("valid/extend_rule_override_entropy.toml").unwrap_err(),
        entropy_message("aws-access-key", "999")
    );
    let entropy = ConfigLoader::new()
        .with_resolver(fixture_resolver_with_simple_copy())
        .load_toml_at(
            "title = \"override a built-in rule's entropy\"\n\n[extend]\n\
             path = \"../testdata/config/simple.toml\"\n\n[[rules]]\n\
             id = \"aws-access-key\"\nentropy = 4.5\n",
            Some(ConfigOrigin::virtual_path(
                "../testdata/config/valid/rustleaks_override_entropy.toml",
            )),
        )
        .unwrap();
    let rule = entropy.rule("aws-access-key").unwrap();
    assert_eq!(rule.entropy(), 4.5);
    assert_eq!(rule.description(), "AWS Access Key");
    assert_eq!(rule.secret_group(), 0);
    let cases = [
        (
            "valid/extend_rule_override_description.toml",
            "Puppy Doggy",
            None,
            0.0,
            0,
        ),
        (
            "valid/extend_rule_override_path.toml",
            "AWS Access Key",
            Some("(?:puppy)"),
            0.0,
            0,
        ),
        (
            "valid/extend_rule_override_secret_group.toml",
            "AWS Access Key",
            None,
            0.0,
            2,
        ),
    ];
    for (relative, description, path, entropy, group) in cases {
        let config = load_override(relative).unwrap();
        let rule = config.rule("aws-access-key").unwrap();
        assert_eq!(rule.description(), description, "{relative}");
        assert_eq!(rule.path(), path, "{relative}");
        assert_eq!(rule.entropy(), entropy, "{relative}");
        assert_eq!(rule.secret_group(), group, "{relative}");
    }
    assert_eq!(
        load_override("valid/extend_rule_override_regex.toml")
            .unwrap()
            .rule("aws-access-key")
            .unwrap()
            .regex(),
        Some("(?:a)")
    );
    let keywords = load_override("valid/extend_rule_override_keywords.toml").unwrap();
    assert_eq!(
        keywords.rule("aws-access-key").unwrap().keywords(),
        ["puppy"]
    );
    let tags = load_override("valid/extend_rule_override_tags.toml").unwrap();
    assert_eq!(
        tags.rule("aws-access-key").unwrap().tags(),
        ["key", "AWS", "puppy"]
    );
    for relative in [
        "valid/extend_rule_allowlist_and.toml",
        "valid/extend_rule_allowlist_or.toml",
    ] {
        assert_eq!(
            load_fixture(relative)
                .unwrap()
                .rule("aws-secret-key-again-again")
                .unwrap()
                .allowlists()
                .len(),
            2
        );
    }
    assert!(load_fixture("valid/extend_rule_no_regexpath.toml").is_ok());

    let loader = ConfigLoader::new().with_resolver(fixture_resolver());
    let text = fixture("valid/extend.toml");
    for _ in 0..4 {
        assert_eq!(
            loader
                .load_toml_at(
                    &text,
                    Some(ConfigOrigin::virtual_path(
                        "../testdata/config/valid/extend.toml",
                    )),
                )
                .unwrap()
                .rules()
                .len(),
            3
        );
    }
    assert!(
        load_fixture("invalid/extend_invalid_ruleid.toml")
            .unwrap_err()
            .contains("rule |id| is missing or empty")
    );
}

#[test]
fn config_extend_rejects_conflicts_and_missing_paths_but_retains_urls() {
    let conflict = RawConfig {
        extend: ConfigExtension {
            path: "base.toml".into(),
            use_default: true,
            ..ConfigExtension::default()
        },
        ..RawConfig::default()
    };
    assert_eq!(
        ConfigLoader::new()
            .compile(conflict)
            .unwrap_err()
            .to_string(),
        "unable to load config due to extend.path and extend.useDefault being set"
    );
    let url = RawConfig {
        extend: ConfigExtension {
            url: "https://example.invalid/config.toml".into(),
            ..ConfigExtension::default()
        },
        ..RawConfig::default()
    };
    let url = ConfigLoader::new().compile(url).unwrap();
    assert_eq!(url.extension().url, "https://example.invalid/config.toml");
    assert!(
        load_fixture("invalid/extend_invalid_base.toml")
            .unwrap_err()
            .contains("virtual config was not found")
    );
}

#[test]
fn config_extend_resolvers_are_explicit_and_origin_aware() {
    let extending = "[extend]\npath='simple.toml'\n";
    let no_io_error = ConfigLoader::new().load_toml(extending).unwrap_err();
    assert!(
        no_io_error
            .to_string()
            .contains("external configuration I/O is disabled")
    );

    // The path is relative to the folder of the extending config. The
    // copied `simple.toml` fails for its two `google` rules; the Rustleaks
    // copy loads.
    let error = ConfigLoader::new()
        .with_resolver(FileSystemResolver::new())
        .load_toml_at(
            extending,
            Some(ConfigOrigin::path(
                fixture_root().join("in-memory-top.toml"),
            )),
        )
        .unwrap_err();
    assert!(
        matches!(&error, ConfigError::Extended(inner)
            if matches!(**inner, ConfigError::DuplicateRuleId { .. })),
        "{error:?}"
    );
    let origin = rustleaks_configs().join("in-memory-top.toml");
    let config = ConfigLoader::new()
        .with_resolver(FileSystemResolver::new())
        .load_toml_at(extending, Some(ConfigOrigin::path(origin)))
        .unwrap();
    assert!(config.rule("aws-access-key").is_some());

    let resolver = VirtualResolver::new()
        .with_file("base.toml", "[[rules]]\nid='root'\nregex='root'\n")
        .with_file(
            "dir/base.toml",
            "[[rules]]\nid='relative'\nregex='relative'\n",
        );
    let config = ConfigLoader::new()
        .with_resolver(resolver)
        .load_toml_at(
            "[extend]\npath='base.toml'\n",
            Some(ConfigOrigin::virtual_path("dir/root.toml")),
        )
        .unwrap();
    assert!(config.rule("relative").is_some());
    assert!(config.rule("root").is_none());

    let parent_resolver = VirtualResolver::new()
        .with_file("base.toml", "[[rules]]\nid='wrong'\nregex='wrong'\n")
        .with_file("../base.toml", "[[rules]]\nid='parent'\nregex='parent'\n");
    let parent = ConfigLoader::new()
        .with_resolver(parent_resolver)
        .load_toml_at(
            "[extend]\npath='../base.toml'\n",
            Some(ConfigOrigin::virtual_path("../dir/root.toml")),
        )
        .unwrap();
    assert!(parent.rule("parent").is_some());
    assert!(parent.rule("wrong").is_none());

    let separator_resolver = VirtualResolver::new()
        .with_file("base.toml", "[[rules]]\nid='wrong'\nregex='wrong'\n")
        .with_file(
            "dir/base.toml",
            "[[rules]]\nid='portable'\nregex='portable'\n",
        );
    let portable = ConfigLoader::new()
        .with_resolver(separator_resolver)
        .load_toml_at(
            "[extend]\npath='base.toml'\n",
            Some(ConfigOrigin::virtual_path(r"dir\root.toml")),
        )
        .unwrap();
    assert!(portable.rule("portable").is_some());
    assert!(portable.rule("wrong").is_none());

    let unc_resolver = VirtualResolver::new()
        .with_file("base.toml", "[[rules]]\nid='wrong'\nregex='wrong'\n")
        .with_file(
            "//server/share/dir/base.toml",
            "[[rules]]\nid='unc'\nregex='unc'\n",
        );
    let unc = ConfigLoader::new()
        .with_resolver(unc_resolver)
        .load_toml_at(
            "[extend]\npath='base.toml'\n",
            Some(ConfigOrigin::virtual_path("//server/share/dir/root.toml")),
        )
        .unwrap();
    assert!(unc.rule("unc").is_some());
    assert!(unc.rule("wrong").is_none());

    let colon_resolver = VirtualResolver::new()
        .with_file("1:/base.toml", "[[rules]]\nid='wrong'\nregex='wrong'\n")
        .with_file(
            "dir/1:/base.toml",
            "[[rules]]\nid='relative-colon'\nregex='relative-colon'\n",
        );
    let relative_colon = ConfigLoader::new()
        .with_resolver(colon_resolver)
        .load_toml_at(
            "[extend]\npath='1:/base.toml'\n",
            Some(ConfigOrigin::virtual_path("dir/root.toml")),
        )
        .unwrap();
    assert!(relative_colon.rule("relative-colon").is_some());
    assert!(relative_colon.rule("wrong").is_none());

    let registered_backslash = VirtualResolver::new()
        .with_file("base.toml", "[[rules]]\nid='wrong'\nregex='wrong'\n")
        .with_file(
            r"dir\base.toml",
            "[[rules]]\nid='registered-backslash'\nregex='registered-backslash'\n",
        )
        .with_file(
            r"\\server\share\dir\base.toml",
            "[[rules]]\nid='registered-unc'\nregex='registered-unc'\n",
        );
    let ordinary_registration = ConfigLoader::new()
        .with_resolver(registered_backslash.clone())
        .load_toml_at(
            "[extend]\npath='base.toml'\n",
            Some(ConfigOrigin::virtual_path(r"dir\root.toml")),
        )
        .unwrap();
    assert!(ordinary_registration.rule("registered-backslash").is_some());
    let unc_registration = ConfigLoader::new()
        .with_resolver(registered_backslash)
        .load_toml_at(
            "[extend]\npath='base.toml'\n",
            Some(ConfigOrigin::virtual_path(r"\\server\share\dir\root.toml")),
        )
        .unwrap();
    assert!(unc_registration.rule("registered-unc").is_some());
}

/// The default configuration that the configuration cases in
/// `testdata/config-corpus/` were written for: the Gitleaks default
/// configuration that the shipped default rules started from.
fn corpus_default() -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/config-corpus/default-gitleaks.toml"),
    )
    .unwrap()
}

#[test]
fn the_corpus_default_is_the_unchanged_gitleaks_file() {
    // The configuration cases were written for these exact bytes.
    assert_eq!(
        sha256_hex(corpus_default().as_bytes()),
        "e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf"
    );
}

#[test]
fn builtin_rules_digest_covers_every_rule_file() {
    let mut input = Vec::new();
    for text in [
        DEFAULT_CONFIG,
        EXTRA_RULES_V1,
        PROVIDER_RULES_V1,
        CONNECTION_RULES_V1,
    ] {
        assert!(!text.contains('\0'));
        input.extend_from_slice(text.as_bytes());
        input.push(0);
    }
    assert_eq!(sha256_hex(&input), BUILTIN_RULES_SHA256);
    assert_ne!(BUILTIN_RULES_SHA256, DEFAULT_CONFIG_SHA256);
    assert_eq!(BUILTIN_RULES_SHA256.len(), 64);
    assert!(
        BUILTIN_RULES_SHA256
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
}

#[test]
fn default_config_is_exact_and_effective() {
    assert_eq!(DEFAULT_CONFIG.as_bytes(), DEFAULT_CONFIG_BYTES);
    assert_eq!(sha256_hex(DEFAULT_CONFIG_BYTES), DEFAULT_CONFIG_SHA256);
    let default = ConfigLoader::new()
        .with_default_config(DEFAULT_CONFIG)
        .load_default()
        .unwrap();
    assert_eq!(default.rules().len(), 222);
    assert_eq!(default.ordered_rule_ids().len(), 222);
    assert_eq!(default.keywords().len(), 244);
    assert_eq!(default.min_version(), "v8.25.0");

    // The library default adds the 4 extra, 303 provider and 19 connection
    // rules from the built-in rule files.
    let builtin = ConfigLoader::new().load_default().unwrap();
    assert_eq!(builtin.rules().len(), 222 + 4 + 303 + 19);
    assert_eq!(builtin.min_version(), "v8.25.0");
}

#[test]
fn the_builtin_default_checks_min_version_against_the_current_version() {
    // Both defaults declare minVersion v8.25.0.
    for (current, newer) in [("8.0.0", true), ("8.25.0", false), ("8.30.0", false)] {
        let loader = ConfigLoader::new().with_current_version(current).unwrap();
        assert_eq!(
            loader.load_default().unwrap().requires_newer_version(),
            newer,
            "{current}"
        );
        let alone = loader.clone().with_default_config(DEFAULT_CONFIG);
        assert_eq!(
            alone.load_default().unwrap().requires_newer_version(),
            newer,
            "{current}"
        );
    }
    assert!(
        !ConfigLoader::new()
            .load_default()
            .unwrap()
            .requires_newer_version()
    );
}

#[test]
fn all_copied_config_fixtures_are_exercised() {
    let root = fixture_root();
    let top_level_valid = [
        "archives.toml",
        "composite.toml",
        "encoded.toml",
        "generic.toml",
        "generic_with_py_path.toml",
    ];
    for relative in top_level_valid {
        assert!(load_fixture(relative).is_ok(), "{relative}");
    }
    // It has two `google` rules. The Rustleaks copy without the first loads,
    // and has the rules that took effect in Gitleaks.
    assert_eq!(
        load_fixture("simple.toml").unwrap_err(),
        duplicate_message("google", 2)
    );
    let simple = ConfigLoader::new()
        .load_toml(&fs::read_to_string(rustleaks_configs().join("simple.toml")).unwrap())
        .unwrap();
    assert_eq!(simple.rules().len(), 36);
    assert_eq!(
        simple.rule("google").unwrap().description(),
        "Google (GCP) Service Account"
    );
    let mut count = 0;
    let mut directories = vec![root];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                directories.push(entry.path());
            } else if entry.path().extension().and_then(|value| value.to_str()) == Some("toml") {
                count += 1;
                let contents = fs::read_to_string(entry.path()).unwrap();
                ConfigLoader::new()
                    .parse_toml(&contents, None)
                    .unwrap_or_else(|error| panic!("{}: {error}", entry.path().display()));
            }
        }
    }
    assert_eq!(count, 50);
}

#[test]
fn config_corpus_matches_all_112_expected_outcomes() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/config-corpus");
    let mut resolver = VirtualResolver::new();
    for line in fs::read_to_string(corpus.join("inputs-v1.jsonl"))
        .unwrap()
        .lines()
    {
        let input: serde_json::Value = serde_json::from_str(line).unwrap();
        let path = input["path"].as_str().unwrap();
        let contents =
            String::from_utf8(decode_base64(input["config_base64"].as_str().unwrap())).unwrap();
        resolver.insert(path, contents.clone());
        resolver.insert(format!("../testdata/config/{path}"), contents);
    }
    // The expected outcomes were written for the Gitleaks default
    // configuration, so the loader uses it as its default here.
    let loader = ConfigLoader::new()
        .with_resolver(resolver)
        .with_default_config(corpus_default());
    let outcomes = fs::read_to_string(corpus.join("outcomes-v1.jsonl"))
        .unwrap()
        .lines()
        .map(|line| {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            (value["id"].as_str().unwrap().to_owned(), value)
        })
        .collect::<BTreeMap<_, _>>();

    let mut checked = 0;
    for line in fs::read_to_string(corpus.join("requests-v1.jsonl"))
        .unwrap()
        .lines()
    {
        let request: serde_json::Value = serde_json::from_str(line).unwrap();
        let id = request["id"].as_str().unwrap();
        let expected = &outcomes[id];
        let source = &request["source"];
        let kind = source["kind"].as_str().unwrap();
        let result = if kind == "default" {
            loader.load_default()
        } else {
            let contents =
                String::from_utf8(decode_base64(source["config_base64"].as_str().unwrap()))
                    .unwrap();
            match kind {
                "inline" => loader.load_toml(&contents),
                "origin" => loader.load_toml_at(
                    &contents,
                    Some(ConfigOrigin::virtual_path(
                        source["origin"].as_str().unwrap(),
                    )),
                ),
                "path" => loader.load_toml_at(
                    &contents,
                    Some(ConfigOrigin::virtual_path(source["path"].as_str().unwrap())),
                ),
                other => panic!("unexpected corpus source kind {other}"),
            }
        };

        if expected["error"].is_null() {
            let config = result.unwrap_or_else(|error| panic!("{id}: {error}"));
            assert_canonical_config_eq(id, &canonical_config(&config), &expected["effective"]);
        } else {
            let Err(error) = result else {
                panic!("{id}: expected an error");
            };
            let expected_class = expected["error"]["class"].as_str().unwrap();
            assert_eq!(config_error_class(&error), expected_class, "{id}: {error}");
            if matches!(
                expected_class,
                "allowlist" | "key" | "rule" | "required-rule"
            ) || id == "focused/extend-default-path-conflict"
            {
                assert_eq!(
                    error.to_string(),
                    expected["error"]["message"].as_str().unwrap(),
                    "{id}"
                );
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 112);
}

#[test]
fn compiled_configuration_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CompiledConfig>();
    assert_send_sync::<ConfigLoader>();
}

#[test]
fn selected_rules_preserve_requested_order_and_rebuild_effective_indexes() {
    let config = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![
                RuleSpec {
                    id: "alpha".into(),
                    regex: "alpha".into(),
                    keywords: vec!["alpha-keyword".into()],
                    ..RuleSpec::default()
                },
                RuleSpec {
                    id: "beta".into(),
                    regex: "beta".into(),
                    keywords: vec!["beta-keyword".into()],
                    ..RuleSpec::default()
                },
            ],
            allowlists: vec![RawGlobalAllowlist {
                target_rules: vec!["beta".into()],
                allowlist: AllowlistSpec {
                    regexes: vec!["allowed".into()],
                    ..AllowlistSpec::default()
                },
            }],
            ..RawConfig::default()
        })
        .unwrap();

    let selected = config.select_rules(["beta", "beta"]).unwrap();
    assert_eq!(selected.rules().len(), 1);
    assert!(selected.rule("alpha").is_none());
    assert_eq!(selected.ordered_rule_ids(), ["beta", "beta"]);
    assert_eq!(
        selected
            .ordered_rules()
            .map(rustleaks_core::config::CompiledRule::id)
            .collect::<Vec<_>>(),
        ["beta", "beta"]
    );
    assert_eq!(
        selected.keywords().iter().collect::<Vec<_>>(),
        ["beta-keyword"]
    );
    assert_eq!(selected.rule("beta").unwrap().allowlists().len(), 1);

    let error = config.select_rules(["missing", "alpha"]).unwrap_err();
    assert_eq!(error.rule_id(), "missing");
    assert_eq!(
        error.to_string(),
        "requested rule missing not found in rules"
    );

    let error = config
        .select_rules(std::iter::repeat_n(
            "beta",
            CompiledConfig::MAX_SELECTED_RULES + 1,
        ))
        .unwrap_err();
    assert_eq!(error.rule_id(), "");
    assert!(error.to_string().contains("4096-item safety limit"));
}

#[test]
fn min_version_is_structured_and_advisory() {
    let raw = RawConfig {
        min_version: "v99.0.0".into(),
        rules: vec![RuleSpec {
            id: "r".into(),
            regex: "r".into(),
            ..RuleSpec::default()
        }],
        ..RawConfig::default()
    };
    let loader = ConfigLoader::new().with_current_version("v8.25.0").unwrap();
    assert!(loader.compile(raw).unwrap().requires_newer_version());
    for (current, required, newer) in [
        ("8.25.0", "v8.25.0+meta", false),
        ("8.25.0+build.7", "v8.25.0", false),
        ("8.25.0+build.7", "v8.25.0+other", false),
        ("8.25.0", "v8.25.1+meta", true),
    ] {
        let raw = RawConfig {
            min_version: required.into(),
            ..RawConfig::default()
        };
        let loader = ConfigLoader::new().with_current_version(current).unwrap();
        assert_eq!(
            loader.compile(raw).unwrap().requires_newer_version(),
            newer,
            "{current} {required}"
        );
    }
    let invalid = RawConfig {
        min_version: "not semver".into(),
        ..RawConfig::default()
    };
    assert_eq!(
        ConfigLoader::new()
            .compile(invalid.clone())
            .unwrap()
            .min_version(),
        "not semver"
    );
    assert!(
        loader
            .compile(invalid)
            .unwrap_err()
            .to_string()
            .starts_with("invalid minVersion 'not semver':")
    );
}

#[test]
fn rule_selection_rejects_a_caller_sized_projection_before_clone_growth() {
    let config = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![RuleSpec {
                id: "large".into(),
                description: "x".repeat(CompiledConfig::MAX_SELECTED_BYTES + 1),
                regex: "large".into(),
                ..RuleSpec::default()
            }],
            ..RawConfig::default()
        })
        .unwrap();
    let error = config.select_rules(["large"]).unwrap_err();
    assert!(error.to_string().contains("byte safety limit"));
}

#[test]
fn condition_aliases_normalize() {
    let loader = ConfigLoader::new();
    for (source, expected) in [
        ("and", Condition::And),
        ("&&", Condition::And),
        ("or", Condition::Or),
        ("||", Condition::Or),
    ] {
        let raw = loader
            .parse_toml(
                &format!("[[allowlists]]\ncondition='{source}'\ncommits=['a']\n"),
                None,
            )
            .unwrap();
        assert_eq!(raw.allowlists[0].allowlist.condition, expected);
    }
    let invalid = loader
        .load_toml("[[allowlists]]\ncondition='xor'\ncommits=['a']\n")
        .unwrap_err();
    assert!(
        invalid
            .to_string()
            .contains("unknown allowlist |condition| 'xor'")
    );
}

/// The line and column of a parse error are those of the first character
/// that the TOML grammar does not allow there. Columns count characters.
#[test]
fn parse_errors_give_the_line_and_column_of_the_error() {
    let loader = ConfigLoader::new();
    for (text, line, column) in [
        // A value must follow `=`.
        ("a = 1\nb = ]\n", 2, 5),
        ("a = 1\r\nb = ]\r\n", 2, 5),
        ("]\n", 1, 1),
        // After a value only a comment or the end of the line may follow.
        // `é` is one character and two bytes.
        ("title = 'é' ]\n", 1, 13),
    ] {
        let Err(ConfigError::Parse { source, .. }) = loader.load_toml(text) else {
            panic!("{text:?} parses");
        };
        assert_eq!(
            (source.line(), source.column()),
            (Some(line), Some(column)),
            "{text:?}"
        );
        assert!(!source.message().is_empty());
        assert!(source.to_string().contains(source.message()));
        assert_eq!(source.clone(), source);
        // `Display` already gives the `toml` error, so it is not also the
        // source: an error chain shows its text once.
        assert!(std::error::Error::source(&source).is_none());
    }

    // A file read through `[extend]` gives the place in its own text. After
    // the key `first`, only `=` or `.` may follow.
    let extended = ConfigLoader::new()
        .with_resolver(VirtualResolver::new().with_file("base.toml", "first line\n"))
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap_err();
    let ConfigError::Extended(inner) = extended else {
        panic!("not an extension error: {extended}");
    };
    let ConfigError::Parse { at, source } = *inner else {
        panic!("not a parse error: {inner}");
    };
    assert_eq!(at, " at base.toml");
    assert_eq!((source.line(), source.column()), (Some(1), Some(7)));

    // A decode error has no place: the decoded value has no spans.
    let Err(ConfigError::Decode { source, .. }) = loader.load_toml("title = ['x']\n") else {
        panic!("a list title decodes");
    };
    assert_eq!((source.line(), source.column()), (None, None));
    assert!(!source.message().is_empty());
    assert!(std::error::Error::source(&source).is_none());
}

/// An array or inline table where an inline table needs a key is a parse
/// error, and it does not lower the depth that the TOML parser counts for
/// its nesting limit. Otherwise the deep array after it would overflow the
/// stack and abort the process instead of failing to load.
#[test]
fn misplaced_containers_do_not_raise_the_nesting_limit() {
    let loader = ConfigLoader::new();
    let levels = 100_000;
    for misplaced in ["[]", "{}"] {
        let text = format!(
            "v = {{{}}}\nw = {}{}\n",
            misplaced.repeat(levels),
            "[".repeat(levels),
            "]".repeat(levels),
        );
        let Err(ConfigError::Parse { .. }) = loader.load_toml(&text) else {
            panic!("{misplaced} repeated in an inline table is not a parse error");
        };
    }
}

/// A path that the resolver cannot give is a `Resolve` error for the path
/// given to `load_resolved` and for an `[extend] path`. Only the second says
/// "extended config".
#[test]
fn resolve_errors_say_whether_the_config_was_extended() {
    let loader = ConfigLoader::new().with_resolver(VirtualResolver::new());
    let top_level = loader.load_resolved("missing.toml").unwrap_err();
    assert!(
        matches!(top_level, ConfigError::Resolve(_)),
        "{top_level:?}"
    );
    assert_eq!(
        top_level.to_string(),
        "failed to load config, err: unable to resolve config path 'missing.toml' \
         from <memory>: virtual config was not found"
    );
    let extended = loader
        .load_toml("[extend]\npath = 'missing.toml'\n")
        .unwrap_err();
    assert!(matches!(extended, ConfigError::Resolve(_)), "{extended:?}");
    assert_eq!(
        extended.to_string(),
        "failed to load extended config, err: unable to resolve config path \
         'missing.toml' from <memory>: virtual config was not found"
    );

    // The resolver errors have the same path, origin and message, but the one
    // for the `[extend] path` is a different error.
    let same = ResolverError::new("missing.toml", "<memory>", "virtual config was not found");
    let (ConfigError::Resolve(top_level), ConfigError::Resolve(extended)) = (top_level, extended)
    else {
        unreachable!("both are resolve errors");
    };
    assert_eq!(top_level, same);
    assert_ne!(extended, same);
    assert!(format!("{extended:?}").contains("extension: true"));
}

// Values that load in Gitleaks but turn detection off without a sign. Each
// group below covers one check and its error.

fn load_error(text: &str) -> ConfigError {
    ConfigLoader::new().load_toml(text).unwrap_err()
}

/// Every key that Gitleaks reads at b58d3f1 and Rustleaks documents, in
/// every table, with `case` applied to each key and table name.
fn every_key_config(case: fn(&str) -> String) -> String {
    let text = r#"
title = "every key"
description = "d"
minVersion = "v8.25.0"

[extend]
path = ""
url = "https://example.invalid/base.toml"
useDefault = false
disabledRules = []

[[rules]]
id = "primary"
description = "p"
path = '''\.env$'''
regex = '''token=([a-z]{8})'''
secretGroup = 1
entropy = 1.0
keywords = ["token"]
tags = ["t"]
skipReport = false

[[rules.allowlists]]
description = "a"
condition = "AND"
commits = ["c0ffee"]
paths = ['''^vendor/''']
regexTarget = "match"
regexes = ['''example''']
stopwords = ["example"]

[[rules.required]]
id = "helper"
withinLines = 1
withinColumns = 2

[[rules]]
id = "helper"
regex = '''user=([a-z]+)'''
skipReport = true

[rules.allowlist]
paths = ['''^test/''']

[[allowlists]]
description = "g"
targetRules = ["primary"]
condition = "OR"
commits = ["abc"]
paths = ['''^docs/''']
regexTarget = "line"
regexes = ['''sample''']
stopwords = ["sample"]
"#;
    text.lines()
        .map(|line| {
            if line.starts_with('[') {
                case(line)
            } else if let Some((key, value)) = line.split_once(" = ") {
                format!("{} = {value}", case(key))
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn every_documented_key_loads_in_any_ascii_case() {
    let cases: [fn(&str) -> String; 3] = [
        str::to_owned,
        str::to_ascii_lowercase,
        str::to_ascii_uppercase,
    ];
    for case in cases {
        let text = every_key_config(case);
        let config = ConfigLoader::new()
            .load_toml(&text)
            .unwrap_or_else(|error| panic!("{error}\n{text}"));
        assert_eq!(config.title(), "every key");
        assert_eq!(config.extension().url, "https://example.invalid/base.toml");
        let primary = config.rule("primary").unwrap();
        assert_eq!(primary.secret_group(), 1);
        assert_eq!(primary.entropy(), 1.0);
        assert_eq!(primary.keywords(), ["token"]);
        assert_eq!(primary.tags(), ["t"]);
        assert_eq!(primary.required_rules()[0].within_lines, Some(1));
        assert_eq!(primary.required_rules()[0].within_columns, Some(2));
        // Its own allowlist and the targeted global allowlist.
        assert_eq!(primary.allowlists().len(), 2);
        assert_eq!(primary.allowlists()[0].condition(), &Condition::And);
        assert_eq!(primary.allowlists()[0].regex_target(), &RegexTarget::Match);
        assert_eq!(
            primary.allowlists()[1].stop_words().collect::<Vec<_>>(),
            ["sample"]
        );
        let helper = config.rule("helper").unwrap();
        assert!(helper.skip_report());
        assert_eq!(helper.allowlists()[0].paths(), ["^test/"]);
    }

    // The singular global allowlist.
    let config = ConfigLoader::new()
        .load_toml(
            "[[rules]]\nid = 'r'\nregex = 'x'\n[allowlist]\ndescription = 'd'\n\
             condition = 'OR'\ncommits = ['abc']\npaths = ['^docs/']\n\
             regexTarget = 'secret'\nregexes = ['sample']\nstopwords = ['sample']\n\
             targetRules = ['r']\n",
        )
        .unwrap();
    assert_eq!(config.rule("r").unwrap().allowlists().len(), 1);
}

#[test]
fn unknown_keys_are_rejected_with_a_suggestion() {
    for (text, message) in [
        (
            "[[rule]]\nid = 'r'\nregex = 'x'\n",
            "config has unknown key 'rule' (did you mean 'rules'?)",
        ),
        (
            "title = 't'\nseverity = 'high'\n",
            "config has unknown key 'severity'",
        ),
        (
            "[extend]\nuseDefaults = true\n",
            "[extend] has unknown key 'useDefaults' (did you mean 'useDefault'?)",
        ),
        (
            "[[rules]]\nid = 'r'\nregex = 'x'\nsecret_group = 1\n",
            "r: [[rules]] has unknown key 'secret_group' (did you mean 'secretGroup'?)",
        ),
        (
            "[[rules]]\nregex = 'a'\n[[rules]]\nregex = 'x'\nkeyword = ['x']\n",
            "[[rules]] entry 2 has unknown key 'keyword' (did you mean 'keywords'?)",
        ),
        (
            "[[rules]]\n\"\u{131}d\" = 'r'\nregex = 'x'\n",
            "[[rules]] entry 1 has unknown key '\u{131}d' (did you mean 'id'?)",
        ),
        (
            "[[rules]]\nid = 'r'\nregex = 'x'\n[[rules.allowlists]]\nstopword = ['x']\n",
            "r: [[rules.allowlists]] has unknown key 'stopword' (did you mean 'stopwords'?)",
        ),
        (
            "[[rules]]\nid = 'r'\nregex = 'x'\n[rules.allowlist]\nregex = ['x']\n",
            "r: [rules.allowlist] has unknown key 'regex' (did you mean 'regexes'?)",
        ),
        (
            "[[rules]]\nid = 'p'\nregex = 'x'\n[[rules.required]]\nid = 'h'\n\
             within_lines = 1\n[[rules]]\nid = 'h'\nregex = 'y'\nskipReport = true\n",
            "p: [[rules.required]] has unknown key 'within_lines' (did you mean 'withinLines'?)",
        ),
        (
            "[[rules]]\nid = 'r'\nregex = 'x'\n[[allowlists]]\ntargetRule = ['r']\n\
             paths = ['a']\n",
            "[[allowlists]] has unknown key 'targetRule' (did you mean 'targetRules'?)",
        ),
        (
            "[allowlist]\npath = ['a']\n",
            "[allowlist] has unknown key 'path' (did you mean 'paths'?)",
        ),
    ] {
        let error = load_error(text);
        assert!(matches!(error, ConfigError::UnknownKey { .. }), "{error:?}");
        assert_eq!(error.to_string(), message, "{text}");
    }

    let error = load_error("[[rule]]\nid = 'r'\nregex = 'x'\n");
    let ConfigError::UnknownKey {
        scope,
        key,
        suggestion,
        note,
    } = error
    else {
        unreachable!("an unknown key");
    };
    assert_eq!(
        (scope.as_str(), key.as_str(), suggestion.as_deref(), note),
        ("config", "rule", Some("rules"), None)
    );

    // A key in an extended config, which names a key but never a value.
    let error = ConfigLoader::new()
        .with_resolver(VirtualResolver::new().with_file("base.toml", "token = 'value'\n"))
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap_err();
    assert!(matches!(error, ConfigError::Extended(_)), "{error:?}");
    assert_eq!(
        error.to_string(),
        "failed to load extended config, err: config has unknown key 'token'"
    );
}

#[test]
fn keys_from_other_tools_and_other_tables_get_fixed_hints() {
    let rule = "[[rules]]\nid = 'r'\nregex = 'x'\n";
    let off = "to turn a rule off, remove it or list its ID in [extend] disabledRules";
    for (text, message, suggestion, note) in [
        (
            "disabledRules = ['r']\n".to_owned(),
            "config has unknown key 'disabledRules'; it belongs in [extend]",
            None,
            Some("it belongs in [extend]"),
        ),
        (
            "[whitelist]\npaths = ['a']\n".to_owned(),
            "config has unknown key 'whitelist' (did you mean 'allowlist'?)",
            Some("allowlist"),
            None,
        ),
        (
            "[[whitelists]]\npaths = ['a']\n".to_owned(),
            "config has unknown key 'whitelists' (did you mean 'allowlists'?)",
            Some("allowlists"),
            None,
        ),
        (
            format!("{rule}[rules.whitelist]\npaths = ['a']\n"),
            "r: [[rules]] has unknown key 'whitelist' (did you mean 'allowlist'?)",
            Some("allowlist"),
            None,
        ),
        (
            format!("{rule}[[allowlists]]\nrules = ['r']\npaths = ['a']\n"),
            "[[allowlists]] has unknown key 'rules' (did you mean 'targetRules'?)",
            Some("targetRules"),
            None,
        ),
        (
            format!("{rule}[[allowlists]]\ntargets = ['r']\npaths = ['a']\n"),
            "[[allowlists]] has unknown key 'targets' (did you mean 'targetRules'?)",
            Some("targetRules"),
            None,
        ),
        (
            format!("{rule}[[rules.allowlists]]\ntargetRules = ['r']\npaths = ['a']\n"),
            "r: [[rules.allowlists]] has unknown key 'targetRules'; targetRules belongs in \
             [[allowlists]]",
            None,
            Some("targetRules belongs in [[allowlists]]"),
        ),
        (
            format!("{rule}[[rules.allowlists]]\nrules = ['r']\npaths = ['a']\n"),
            "r: [[rules.allowlists]] has unknown key 'rules'; targetRules belongs in \
             [[allowlists]]",
            None,
            Some("targetRules belongs in [[allowlists]]"),
        ),
        (
            "[allowlist]\nmatchCondition = 'AND'\npaths = ['a']\n".to_owned(),
            "[allowlist] has unknown key 'matchCondition' (did you mean 'condition'?)",
            Some("condition"),
            None,
        ),
        (
            format!("{rule}[[rules.allowlists]]\nfiles = ['a']\n"),
            "r: [[rules.allowlists]] has unknown key 'files' (did you mean 'paths'?)",
            Some("paths"),
            None,
        ),
        (
            "[[allowlists]]\nfile = 'a'\n".to_owned(),
            "[[allowlists]] has unknown key 'file' (did you mean 'paths'?)",
            Some("paths"),
            None,
        ),
        (
            "[[rules]]\nid = 'r'\nfile = 'a'\n".to_owned(),
            "r: [[rules]] has unknown key 'file' (did you mean 'path'?)",
            Some("path"),
            None,
        ),
        (
            format!("{rule}stopwords = ['example']\n"),
            "r: [[rules]] has unknown key 'stopwords'; it belongs in [[rules.allowlists]]",
            None,
            Some("it belongs in [[rules.allowlists]]"),
        ),
        (
            format!("{rule}requires = []\n"),
            "r: [[rules]] has unknown key 'requires' (did you mean 'required'?)",
            Some("required"),
            None,
        ),
        (
            format!("{rule}enabled = false\n"),
            "r: [[rules]] has unknown key 'enabled'; to turn a rule off, remove it or list \
             its ID in [extend] disabledRules",
            None,
            Some(off),
        ),
        (
            format!("{rule}Disabled = true\n"),
            "r: [[rules]] has unknown key 'Disabled'; to turn a rule off, remove it or list \
             its ID in [extend] disabledRules",
            None,
            Some(off),
        ),
    ] {
        let error = load_error(&text);
        let ConfigError::UnknownKey {
            suggestion: found_suggestion,
            note: found_note,
            ..
        } = &error
        else {
            panic!("{text}: {error:?}");
        };
        assert_eq!(found_suggestion.as_deref(), suggestion, "{text}");
        assert_eq!(found_note.as_deref(), note, "{text}");
        assert_eq!(error.to_string(), message, "{text}");
    }
}

#[test]
fn a_top_level_schema_key_loads_and_is_ignored() {
    let config = ConfigLoader::new()
        .load_toml(
            "\"$schema\" = 'https://json.schemastore.org/gitleaks.json'\n\
             [[rules]]\nid = 'r'\nregex = 'x'\n",
        )
        .unwrap();
    assert_eq!(config.ordered_rule_ids(), ["r"]);
    // Only at the top level.
    let error = load_error("[[rules]]\nid = 'r'\nregex = 'x'\n\"$schema\" = 'x'\n");
    assert_eq!(error.to_string(), "r: [[rules]] has unknown key '$schema'");
}

#[test]
fn unknown_keys_come_after_decode_errors_and_before_rule_errors() {
    let error = load_error("title = []\nunknown = 1\n");
    assert!(matches!(error, ConfigError::Decode { .. }), "{error:?}");
    // The unknown key comes before the error for the missing rule ID.
    let error = load_error("[[rules]]\nrule_id = 'r'\nregex = 'x'\n");
    assert!(matches!(error, ConfigError::UnknownKey { .. }), "{error:?}");
}

#[test]
fn kelvin_sign_long_s_and_dotted_i_keys_load_and_stay_ignored() {
    // Gitleaks reads these spellings as the key, through Go lowercasing and
    // case folding. Rustleaks loads them and ignores their values.
    let config = ConfigLoader::new()
        .load_toml(
            "\"T\u{130}TLE\" = 'dotted'\n[[rules]]\nid = 'r'\nregex = 'x'\n\
             \"\u{212A}eywords\" = ['kw']\n\"\u{17F}kipReport\" = true\n\
             \"Entropy\" = 3.0\n\"Descr\u{130}ption\" = 'dotted'\n",
        )
        .unwrap();
    assert_eq!(config.title(), "");
    let rule = config.rule("r").unwrap();
    assert!(rule.keywords().is_empty());
    assert!(!rule.skip_report());
    assert_eq!(rule.entropy(), 3.0);
    assert_eq!(rule.description(), "");
}

#[test]
fn rules_with_only_empty_keywords_are_rejected() {
    let message = "r: |keywords| has only empty keywords, which never match, so the rule never \
                   runs; remove |keywords| to run the rule on all input, or add a keyword that \
                   is not empty";
    for keywords in ["['']", "['', '']", "','"] {
        let error = load_error(&format!(
            "[[rules]]\nid = 'r'\nregex = 'x'\nkeywords = {keywords}\n"
        ));
        assert!(
            matches!(&error, ConfigError::EmptyKeyword { rule_id } if rule_id == "r"),
            "{error:?}"
        );
        assert_eq!(error.to_string(), message, "{keywords}");
    }

    // In an extended config.
    let error = ConfigLoader::new()
        .with_resolver(VirtualResolver::new().with_file(
            "base.toml",
            "[[rules]]\nid = 'r'\nregex = 'x'\nkeywords = ['']\n",
        ))
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("failed to load extended config, err: {message}")
    );
    // A constructed configuration.
    let error = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![RuleSpec {
                id: "r".into(),
                regex: "x".into(),
                keywords: vec![String::new()],
                ..RuleSpec::default()
            }],
            ..RawConfig::default()
        })
        .unwrap_err();
    assert!(
        matches!(error, ConfigError::EmptyKeyword { .. }),
        "{error:?}"
    );
}

#[test]
fn keywords_with_a_nonempty_entry_and_absent_keywords_still_load() {
    for (keywords, expected) in [
        ("[' ']", vec![" "]),
        ("[]", vec![]),
        ("''", vec![]),
        ("'token'", vec!["token"]),
        // An empty keyword beside a real one does no harm.
        ("['token', '']", vec!["token", ""]),
        ("'token,'", vec!["token", ""]),
        ("'token,,other'", vec!["token", "", "other"]),
    ] {
        let config = ConfigLoader::new()
            .load_toml(&format!(
                "[[rules]]\nid = 'r'\nregex = 'x'\nkeywords = {keywords}\n"
            ))
            .unwrap();
        assert_eq!(config.rule("r").unwrap().keywords(), expected.as_slice());
    }
}

fn everything_message(scope: &str, field: &str, pattern: &str) -> String {
    format!(
        "{scope} {field} pattern '{pattern}' matches everything, so the allowlist hides every \
         finding it is checked against; remove it or make it more specific, and to turn off a \
         rule, remove the rule or list its ID in [extend] disabledRules"
    )
}

#[test]
fn allowlist_patterns_that_match_everything_are_rejected() {
    let rule = "[[rules]]\nid = 'r'\nregex = 'x'\n";
    for (allowlist, scope, field, pattern) in [
        (
            "[[rules.allowlists]]\nregexes = ['''(example|test|)''']\n",
            "r: [[rules.allowlists]]",
            "regex",
            "(example|test|)",
        ),
        (
            "[rules.allowlist]\npaths = ['a*']\n",
            "r: [[rules.allowlists]]",
            "path",
            "a*",
        ),
        (
            "[[allowlists]]\nregexes = ['']\n",
            "[[allowlists]]",
            "regex",
            "",
        ),
        (
            "[allowlist]\npaths = ['^']\n",
            "[[allowlists]]",
            "path",
            "^",
        ),
        (
            "[[allowlists]]\npaths = ['ok/', '$']\n",
            "[[allowlists]]",
            "path",
            "$",
        ),
        (
            "[[allowlists]]\nregexTarget = 'line'\nregexes = ['(?m)^']\n",
            "[[allowlists]]",
            "regex",
            "(?m)^",
        ),
        (
            "[[allowlists]]\ntargetRules = ['r']\nregexes = ['.*']\n",
            "[[allowlists]]",
            "regex",
            ".*",
        ),
        // Under AND, when every criterion matches everything.
        (
            "[[allowlists]]\ncondition = 'AND'\npaths = ['''^(docs/)?''']\n\
             regexes = ['', 'example']\n",
            "[[allowlists]]",
            "path",
            "^(docs/)?",
        ),
        (
            "[[allowlists]]\ncondition = 'AND'\nregexes = ['.*']\n",
            "[[allowlists]]",
            "regex",
            ".*",
        ),
    ] {
        let error = load_error(&format!("{rule}{allowlist}"));
        assert!(
            matches!(error, ConfigError::AllowlistMatchesEverything { .. }),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            everything_message(scope, field, pattern),
            "{allowlist}"
        );
    }

    let error = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![RuleSpec {
                id: "r".into(),
                regex: "x".into(),
                ..RuleSpec::default()
            }],
            allowlists: vec![RawGlobalAllowlist {
                target_rules: Vec::new(),
                allowlist: AllowlistSpec {
                    paths: vec![String::new()],
                    ..AllowlistSpec::default()
                },
            }],
            ..RawConfig::default()
        })
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        everything_message("[[allowlists]]", "path", "")
    );
}

#[test]
fn allowlist_patterns_that_can_fail_still_load() {
    for pattern in [
        "^$",
        r"\btest\b",
        r"\b",
        "(?i)example",
        "^[^0-9]*$",
        ".+",
        "(?:^|/)vendor/",
    ] {
        ConfigLoader::new()
            .load_toml(&format!(
                "[[rules]]\nid = 'r'\nregex = 'x'\n[[allowlists]]\nregexes = ['''{pattern}''']\n\
                 paths = ['''{pattern}''']\n"
            ))
            .unwrap_or_else(|error| panic!("{pattern}: {error}"));
    }
    // Under AND, a pattern that matches everything beside a criterion that
    // does not leaves the allowlist useful.
    for allowlist in [
        "condition = 'AND'\npaths = ['.*']\nregexes = ['zzz']\n",
        "condition = 'AND'\nregexes = ['']\nstopwords = ['example']\n",
        "condition = 'AND'\npaths = ['^']\ncommits = ['abc']\n",
    ] {
        ConfigLoader::new()
            .load_toml(&format!(
                "[[rules]]\nid = 'r'\nregex = 'x'\n[[allowlists]]\n{allowlist}"
            ))
            .unwrap_or_else(|error| panic!("{allowlist}: {error}"));
    }
    // An empty commit or stopword never matches, so it is not rejected.
    let config = ConfigLoader::new()
        .load_toml(
            "[[rules]]\nid = 'r'\nregex = 'x'\n[[allowlists]]\ncommits = ['']\nstopwords = ['']\n",
        )
        .unwrap();
    assert_eq!(config.allowlists().len(), 1);
    // The built-in rules and the Gitleaks-based rules on their own.
    ConfigLoader::new().load_default().unwrap();
    ConfigLoader::new()
        .load_toml("[extend]\nuseDefault = true\n")
        .unwrap();
    ConfigLoader::new()
        .with_default_config(DEFAULT_CONFIG)
        .load_default()
        .unwrap();
}

fn distance_message(field: &str, value: &str) -> String {
    format!(
        "p: [[rules.required]] rule ID 'h' has a negative |{field}| {value}, so the rule \
         never reports; use 0 or more, or leave |{field}| out to allow any distance"
    )
}

fn required_config(distances: &str) -> String {
    format!(
        "[[rules]]\nid = 'p'\nregex = 'x'\n[[rules.required]]\nid = 'h'\n{distances}\n\
         [[rules]]\nid = 'h'\nregex = 'y'\nskipReport = true\n"
    )
}

#[test]
fn negative_required_distances_are_rejected() {
    for (distance, field, value) in [
        ("withinLines = -1", "withinLines", "-1"),
        ("withinLines = '-2'", "withinLines", "-2"),
        (
            "withinLines = -9223372036854775808",
            "withinLines",
            "-9223372036854775808",
        ),
        ("withinColumns = -1", "withinColumns", "-1"),
        ("withinColumns = '-3'", "withinColumns", "-3"),
        ("withinLines = 2\nwithinColumns = -4", "withinColumns", "-4"),
        // The first negative field is named.
        ("withinLines = -5\nwithinColumns = -6", "withinLines", "-5"),
    ] {
        let error = load_error(&required_config(distance));
        assert!(
            matches!(
                &error,
                ConfigError::NegativeRequiredDistance { field: found, .. } if *found == field
            ),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            distance_message(field, value),
            "{distance}"
        );
    }
}

#[test]
fn other_required_distances_still_load() {
    for distances in [
        "",
        "withinLines = 0",
        "withinLines = 3\nwithinColumns = 0",
        "withinColumns = 5",
    ] {
        ConfigLoader::new()
            .load_toml(&required_config(distances))
            .unwrap_or_else(|error| panic!("{distances}: {error}"));
    }
}

fn skip_message(id: &str) -> String {
    format!(
        "{id}: |skipReport| is true but no other rule lists it in [[rules.required]], so the \
         rule has no effect; delete the rule, or, to turn off a rule of a base config, list \
         its ID in [extend] disabledRules"
    )
}

#[test]
fn skip_report_rules_that_no_rule_requires_are_rejected() {
    for text in [
        "[[rules]]\nid = 'h'\nregex = 'y'\nskipReport = true\n",
        "[[rules]]\nid = 'h'\nregex = 'y'\nskipReport = true\n[[rules.required]]\nid = 'h'\n",
        // `p` requires `h`, but nothing requires `p`.
        "[[rules]]\nid = 'p'\nregex = 'x'\nskipReport = true\n[[rules.required]]\nid = 'h'\n\
         [[rules]]\nid = 'h'\nregex = 'y'\nskipReport = true\n",
    ] {
        let error = load_error(text);
        assert!(
            matches!(error, ConfigError::UnrequiredSkipReportRule { .. }),
            "{error:?}"
        );
        let id = if text.contains("id = 'p'") { "p" } else { "h" };
        assert_eq!(error.to_string(), skip_message(id), "{text}");
    }

    // A helper of a base config that the extending config does not require.
    let error = ConfigLoader::new()
        .with_resolver(VirtualResolver::new().with_file(
            "base.toml",
            "[[rules]]\nid = 'h'\nregex = 'y'\nskipReport = true\n",
        ))
        .load_toml("[extend]\npath = 'base.toml'\n[[rules]]\nid = 'r'\nregex = 'x'\n")
        .unwrap_err();
    assert_eq!(error.to_string(), skip_message("h"));

    let error = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![RuleSpec {
                id: "h".into(),
                regex: "y".into(),
                skip_report: true,
                ..RuleSpec::default()
            }],
            ..RawConfig::default()
        })
        .unwrap_err();
    assert_eq!(error.to_string(), skip_message("h"));
}

#[test]
fn the_skip_report_error_names_an_ignored_required_list() {
    // An override keeps the `[[rules.required]]` of the base rule, so the
    // helper that the override lists is left with no rule that requires it.
    let error = ConfigLoader::new()
        .with_resolver(
            VirtualResolver::new()
                .with_file("base.toml", "[[rules]]\nid = 'primary'\nregex = 'x'\n"),
        )
        .load_toml(
            "[extend]\npath = 'base.toml'\n[[rules]]\nid = 'primary'\n\
             [[rules.required]]\nid = 'helper'\n[[rules]]\nid = 'helper'\nregex = 'y'\n\
             skipReport = true\n",
        )
        .unwrap_err();
    assert!(
        matches!(
            &error,
            ConfigError::UnrequiredSkipReportRule { rule_id, ignored_required_on: Some(on) }
                if rule_id == "helper" && on == "primary"
        ),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        format!(
            "{}; [[rules.required]] on 'primary' is ignored, because 'primary' overrides a \
             rule of a base config",
            skip_message("helper")
        )
    );
}

#[test]
fn skip_report_rules_are_checked_on_the_merged_config() {
    let base = "[[rules]]\nid = 'h'\nregex = 'y'\nskipReport = true\n";
    let resolver = VirtualResolver::new()
        .with_file("helper.toml", base)
        .with_file(
            "composite.toml",
            "[[rules]]\nid = 'p'\nregex = 'x'\n[[rules.required]]\nid = 'h'\n\
             [[rules]]\nid = 'h'\nregex = 'y'\nskipReport = true\n",
        );
    let loader = ConfigLoader::new().with_resolver(resolver);
    // The base alone has a helper that nothing requires.
    assert_eq!(
        loader.load_resolved("helper.toml").unwrap_err().to_string(),
        skip_message("h")
    );
    // The extending config requires the helper of its base.
    let config = loader
        .load_toml(
            "[extend]\npath = 'helper.toml'\n[[rules]]\nid = 'h'\n[[rules]]\nid = 'p'\n\
             regex = 'x'\n[[rules.required]]\nid = 'h'\n",
        )
        .unwrap();
    assert!(config.rule("h").unwrap().skip_report());
    // The rule that required the helper is disabled.
    let config = loader
        .load_toml("[extend]\npath = 'composite.toml'\ndisabledRules = ['p']\n")
        .unwrap();
    assert!(config.rule("p").is_none());
    // The same for a built-in rule and its built-in helper.
    let config = ConfigLoader::new()
        .load_toml(
            "[extend]\nuseDefault = true\n\
             disabledRules = ['rustleaks.association.aikido-client-secret']\n",
        )
        .unwrap();
    assert!(
        config
            .rule("rustleaks.association.aikido-client-secret")
            .is_none()
    );
    assert!(
        config
            .rule("rustleaks.association.helper.aikido-client-id")
            .unwrap()
            .skip_report()
    );
}

/// The TOML blocks of the user guides load as written.
#[test]
fn the_configuration_examples_of_the_guides_load() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/user");
    let mut examples = 0;
    for guide in ["built-in-rules.md", "configuration.md"] {
        let text = fs::read_to_string(docs.join(guide)).unwrap();
        for block in text.split("```toml\n").skip(1) {
            let example = block.split("```").next().unwrap();
            ConfigLoader::new()
                .load_toml(example)
                .unwrap_or_else(|error| panic!("{guide}: {error}\n{example}"));
            examples += 1;
        }
    }
    assert_eq!(examples, 2);
}

/// The corpus case `focused/weak-numeric-and-pointer-fields` fails for its
/// `skipReport` rule that nothing requires. The same weak values, with
/// `skipReport` on the required rule, decode.
#[test]
fn weak_values_decode_in_a_composite_rule() {
    let config = ConfigLoader::new()
        .load_toml(
            r#"
[[rules]]
id = "primary"
regex = "(a)(b)"
secretGroup = 1.9
entropy = "2.5"
[[rules.required]]
id = 123
withinLines = true
withinColumns = "0x2"
[[rules]]
id = 123
regex = 123
skipReport = "1"
"#,
        )
        .unwrap();
    let primary = config.rule("primary").unwrap();
    assert_eq!(primary.secret_group(), 1);
    assert_eq!(primary.entropy(), 2.5);
    assert!(!primary.skip_report());
    assert_eq!(
        primary.required_rules(),
        [RequiredRuleSpec {
            id: "123".into(),
            within_lines: Some(1),
            within_columns: Some(2),
        }]
    );
    let helper = config.rule("123").unwrap();
    assert_eq!(helper.regex(), Some("123"));
    assert!(helper.skip_report());
}

#[test]
fn duplicate_rule_ids_in_one_config_are_rejected() {
    for text in [
        "[[rules]]\nid = 'same'\nregex = 'first'\n[[rules]]\nid = 'same'\nregex = 'second'\n",
        "[[rules]]\nid = 'same'\nregex = 'x'\n[[rules]]\nid = 'other'\nregex = 'y'\n\
         [[rules]]\nid = 'same'\npath = 'z'\n[[rules]]\nid = 'same'\npath = 'w'\n",
        // Also when the config extends a base.
        "[extend]\nuseDefault = true\n[[rules]]\nid = 'same'\nregex = 'x'\n\
         [[rules]]\nid = 'same'\nregex = 'y'\n",
    ] {
        let count = text.matches("id = 'same'").count();
        let error = load_error(text);
        assert!(
            matches!(
                &error,
                ConfigError::DuplicateRuleId { rule_id, count: found }
                    if rule_id == "same" && *found == count
            ),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            duplicate_message("same", count),
            "{text}"
        );
    }
    // The first duplicate ID in rule order.
    let error = load_error(
        "[[rules]]\nid = 'b'\nregex = 'x'\n[[rules]]\nid = 'a'\nregex = 'x'\n\
         [[rules]]\nid = 'a'\nregex = 'y'\n[[rules]]\nid = 'b'\nregex = 'y'\n",
    );
    assert_eq!(error.to_string(), duplicate_message("b", 2));
    let error = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![
                RuleSpec {
                    id: "same".into(),
                    regex: "first".into(),
                    ..RuleSpec::default()
                },
                RuleSpec {
                    id: "same".into(),
                    regex: "second".into(),
                    ..RuleSpec::default()
                },
            ],
            ..RawConfig::default()
        })
        .unwrap_err();
    assert_eq!(error.to_string(), duplicate_message("same", 2));
}

#[test]
fn a_rule_with_the_id_of_a_base_rule_still_replaces_it() {
    let config = ConfigLoader::new()
        .with_resolver(VirtualResolver::new().with_file(
            "base.toml",
            "[[rules]]\nid = 'same'\nregex = 'base'\ndescription = 'base'\n",
        ))
        .load_toml("[extend]\npath = 'base.toml'\n[[rules]]\nid = 'same'\nregex = 'override'\n")
        .unwrap();
    assert_eq!(config.rule("same").unwrap().regex(), Some("override"));
    assert_eq!(config.rule("same").unwrap().description(), "base");
    // A built-in rule.
    ConfigLoader::new()
        .load_toml("[extend]\nuseDefault = true\n[[rules]]\nid = 'aws-access-token'\nkeywords = ['akia']\n")
        .unwrap();
    // Rules without an ID fail for the missing ID, not as duplicates.
    let error = load_error("[[rules]]\nregex = 'x'\n[[rules]]\nregex = 'y'\n");
    assert!(
        matches!(error, ConfigError::EmptyRuleId { .. }),
        "{error:?}"
    );
}

fn entropy_message(id: &str, value: &str) -> String {
    format!(
        "{id}: |entropy| is {value}, which is above the highest entropy any secret can reach \
         (about 7.41), so the rule would never report. Use a value below 7 (typical values are \
         2 to 5), or 0 for no check. To turn the rule off, remove it or list it in [extend] \
         disabledRules."
    )
}

#[test]
fn unreachable_entropy_thresholds_are_rejected() {
    for (entropy, value) in [
        ("7.5", "7.5"),
        ("999", "999"),
        ("8", "8"),
        ("'7.75'", "7.75"),
        ("1e10", "1e10"),
        ("1e308", "1e308"),
        ("'1234567.5'", "1.2345675e6"),
        ("999999", "999999"),
    ] {
        let error = load_error(&format!(
            "[[rules]]\nid = 'r'\nregex = 'x'\nentropy = {entropy}\n"
        ));
        assert!(
            matches!(error, ConfigError::UnreachableEntropy { .. }),
            "{error:?}"
        );
        assert_eq!(error.to_string(), entropy_message("r", value), "{entropy}");
    }
    // An override of a built-in rule.
    let error = load_error(
        "[extend]\nuseDefault = true\n[[rules]]\nid = 'aws-access-token'\nentropy = 999\n",
    );
    assert_eq!(
        error.to_string(),
        entropy_message("aws-access-token", "999")
    );
    // In an extended config.
    let error = ConfigLoader::new()
        .with_resolver(VirtualResolver::new().with_file(
            "base.toml",
            "[[rules]]\nid = 'r'\nregex = 'x'\nentropy = 7.5\n",
        ))
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "failed to load extended config, err: {}",
            entropy_message("r", "7.5")
        )
    );
    // A constructed configuration.
    let error = ConfigLoader::new()
        .compile(RawConfig {
            rules: vec![RuleSpec {
                id: "r".into(),
                regex: "x".into(),
                entropy: 7.5,
                ..RuleSpec::default()
            }],
            ..RawConfig::default()
        })
        .unwrap_err();
    assert_eq!(error.to_string(), entropy_message("r", "7.5"));
}

#[test]
fn reachable_entropy_thresholds_still_load() {
    for (entropy, value) in [
        ("7.49", 7.49),
        ("7.4", 7.4),
        ("7", 7.0),
        ("4.5", 4.5),
        ("0", 0.0),
        ("-1", -1.0),
        ("'-2.5'", -2.5),
    ] {
        let config = ConfigLoader::new()
            .load_toml(&format!(
                "[[rules]]\nid = 'r'\nregex = 'x'\nentropy = {entropy}\n"
            ))
            .unwrap_or_else(|error| panic!("{entropy}: {error}"));
        assert_eq!(config.rule("r").unwrap().entropy(), value, "{entropy}");
    }
}

#[test]
fn long_keys_and_patterns_are_shortened_in_messages() {
    let key = format!("k{}", "e".repeat(99));
    let error = load_error(&format!("{key} = 1\n"));
    let ConfigError::UnknownKey { key: full, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(full, &key);
    assert_eq!(
        error.to_string(),
        format!("config has unknown key '{}\u{2026}'", &key[..64])
    );

    let pattern = format!("({}|)", "\u{e9}".repeat(70));
    let error = load_error(&format!(
        "[[rules]]\nid = 'r'\nregex = 'x'\n[[allowlists]]\nregexes = ['{pattern}']\n"
    ));
    let shown = pattern.chars().take(64).collect::<String>();
    assert_eq!(
        error.to_string(),
        everything_message("[[allowlists]]", "regex", &format!("{shown}\u{2026}"))
    );
    // A key of exactly 64 characters is shown whole.
    let key = "x".repeat(64);
    assert_eq!(
        load_error(&format!("{key} = 1\n")).to_string(),
        format!("config has unknown key '{key}'")
    );
}

/// A loader whose `base.toml` has `rule` and whose `deeper.toml` extends it.
fn base_loader(rule: &str) -> ConfigLoader {
    ConfigLoader::new().with_resolver(
        VirtualResolver::new()
            .with_file("base.toml", rule)
            .with_file("deeper.toml", "[extend]\npath = 'base.toml'\n"),
    )
}

#[test]
fn a_base_value_that_the_extending_file_turns_off_or_replaces_loads() {
    let entropy = "[[rules]]\nid = 'x'\nregex = 'x(.+)'\nentropy = 999\n";
    let keywords = "[[rules]]\nid = 'x'\nregex = 'x'\nkeywords = ['']\n";
    let distance = "[[rules]]\nid = 'x'\nregex = 'x'\n[[rules.required]]\nid = 'h'\n\
                    withinLines = -1\n[[rules]]\nid = 'h'\nregex = 'y'\nskipReport = true\n";
    let allowlist = "[[rules]]\nid = 'x'\nregex = 'x'\n[[rules.allowlists]]\nregexes = ['.*']\n";
    for base in [entropy, keywords, distance, allowlist] {
        // Turned off.
        let config = base_loader(base)
            .load_toml("[extend]\npath = 'base.toml'\ndisabledRules = ['x']\n")
            .unwrap_or_else(|error| panic!("{base}: {error}"));
        assert!(config.rule("x").is_none(), "{base}");
    }
    // Replaced.
    let config = base_loader(entropy)
        .load_toml("[extend]\npath = 'base.toml'\n[[rules]]\nid = 'x'\nentropy = 1.5\n")
        .unwrap();
    assert_eq!(config.rule("x").unwrap().entropy(), 1.5);
    let config = base_loader(keywords)
        .load_toml("[extend]\npath = 'base.toml'\n[[rules]]\nid = 'x'\nkeywords = ['xx']\n")
        .unwrap();
    assert_eq!(config.rule("x").unwrap().keywords(), ["", "xx"]);
    // Only empty keywords added to a built-in rule, which has keywords.
    ConfigLoader::new()
        .load_toml(
            "[extend]\nuseDefault = true\n[[rules]]\nid = 'aws-access-token'\nkeywords = ['']\n",
        )
        .unwrap();
}

#[test]
fn a_base_value_in_effect_fails_as_an_extended_config_error() {
    let base = "[[rules]]\nid = 'x'\nregex = 'x(.+)'\nentropy = 999\n";
    let message = entropy_message("x", "999");
    let error = base_loader(base)
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap_err();
    assert!(matches!(&error, ConfigError::Extended(_)), "{error:?}");
    assert_eq!(
        error.to_string(),
        format!("failed to load extended config, err: {message}")
    );
    // Two levels down.
    let error = base_loader(base)
        .load_toml("[extend]\npath = 'deeper.toml'\n")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "failed to load extended config, err: failed to load extended config, err: \
             {message}"
        )
    );
    // An override that adds a regex to a path-only base rule puts the base
    // entropy in effect.
    let error = base_loader("[[rules]]\nid = 'x'\npath = 'a'\nentropy = 999\n")
        .load_toml("[extend]\npath = 'base.toml'\n[[rules]]\nid = 'x'\nregex = 'x(.+)'\n")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("failed to load extended config, err: {message}")
    );
    // A value of the extending file comes first.
    let error = base_loader(base)
        .load_toml("[extend]\npath = 'base.toml'\n[[rules]]\nid = 'x'\nentropy = 8\n")
        .unwrap_err();
    assert_eq!(error.to_string(), entropy_message("x", "8"));
}

#[test]
fn rule_errors_come_before_errors_for_values_that_turn_detection_off() {
    for (text, expected) in [
        (
            "[[rules]]\nid = ' '\nregex = 'x'\nentropy = 999\n",
            "rule |id| is missing or empty",
        ),
        (
            "[[rules]]\nid = 'r'\nkeywords = ['']\n",
            "r: both |regex| and |path| are empty",
        ),
        (
            "[[rules]]\nid = 'r'\nregex = 'x'\nsecretGroup = 3\nentropy = 999\n",
            "r: invalid regex secret group 3",
        ),
    ] {
        let error = load_error(text);
        assert!(error.to_string().starts_with(expected), "{text}: {error}");
    }
}

#[test]
fn entropy_and_distances_of_path_only_rules_are_not_checked() {
    // A rule without a regex reports the file: it has no entropy check and
    // does not enforce `[[rules.required]]`.
    let config = ConfigLoader::new()
        .load_toml(
            "[[rules]]\nid = 'p'\npath = '''\\.pem$'''\nentropy = 999\n\
             [[rules.required]]\nid = 'h'\nwithinLines = -1\nwithinColumns = -2\n\
             [[rules]]\nid = 'h'\nregex = 'y'\nskipReport = true\n",
        )
        .unwrap();
    assert_eq!(config.rule("p").unwrap().entropy(), 999.0);
    // With a regex, both fail.
    let error = load_error("[[rules]]\nid = 'p'\npath = 'a'\nregex = 'x'\nentropy = 999\n");
    assert_eq!(error.to_string(), entropy_message("p", "999"));
    let error = load_error(&required_config("withinLines = -1"));
    assert!(
        matches!(error, ConfigError::NegativeRequiredDistance { .. }),
        "{error:?}"
    );
}

#[test]
fn an_infinite_entropy_fails_as_non_finite_not_as_unreachable() {
    for entropy in ["inf", "'+Inf'"] {
        let error = load_error(&format!(
            "[[rules]]\nid = 'r'\nregex = 'x'\nentropy = {entropy}\n"
        ));
        assert!(
            matches!(error, ConfigError::NonFiniteEntropy { .. }),
            "{entropy}: {error:?}"
        );
    }
}

#[test]
fn allowlists_that_are_not_in_effect_or_hide_nothing_load() {
    let base_rule_allowlist = "[[rules]]\nid = 'ok'\nregex = 'user=([a-z]+)'\n\
                               [[rules]]\nid = 'x'\nregex = 'token=([a-z]{8})'\n\
                               [[rules.allowlists]]\nregexes = ['.*']\n";
    // (a) The extending file turns the base rule off and defines its own
    // rule with the same ID, without the allowlist.
    let config = base_loader(base_rule_allowlist)
        .load_toml(
            "[extend]\npath = 'base.toml'\ndisabledRules = ['x']\n\
             [[rules]]\nid = 'x'\nregex = 'token=([a-z]{8})'\n",
        )
        .unwrap();
    assert!(config.rule("x").unwrap().allowlists().is_empty());
    // Without its own rule, the base allowlist is in effect.
    let error = base_loader(base_rule_allowlist)
        .load_toml("[extend]\npath = 'base.toml'\n[[rules]]\nid = 'x'\nentropy = 1.0\n")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "failed to load extended config, err: {}",
            everything_message("x: [[rules.allowlists]]", "regex", ".*")
        )
    );

    // (b) A targeted global allowlist of a base whose rule is turned off.
    // The merge skips the target, so it loads, also when the extending file
    // defines a rule with the same ID.
    let base_targeted = "[[rules]]\nid = 'ok'\nregex = 'user=([a-z]+)'\n\
                         [[rules]]\nid = 'x'\nregex = 'token=([a-z]{8})'\n\
                         [[allowlists]]\ntargetRules = ['x']\nregexes = ['.*']\n";
    for top in [
        "[extend]\npath = 'base.toml'\ndisabledRules = ['x']\n",
        "[extend]\npath = 'base.toml'\ndisabledRules = ['x']\n\
         [[rules]]\nid = 'x'\nregex = 'token=([a-z]{8})'\n",
    ] {
        let config = base_loader(base_targeted)
            .load_toml(top)
            .unwrap_or_else(|error| panic!("{top}: {error}"));
        assert!(
            config
                .rule("x")
                .is_none_or(|rule| rule.allowlists().is_empty()),
            "{top}"
        );
    }
    // When the rule is kept, the allowlist applies to it, as in the top
    // file.
    let error = base_loader(base_targeted)
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        extended_message(&everything_message("[[allowlists]]", "regex", ".*"))
    );
    let error = load_error(base_targeted);
    assert_eq!(
        error.to_string(),
        everything_message("[[allowlists]]", "regex", ".*")
    );

    // (c) A rule without a regex reports the file. Regex and stopword checks
    // do not apply to its findings, so an allowlist that needs a `regexes`
    // match hides nothing: on the rule, or global with or without
    // `targetRules`.
    let path_only = "[[rules]]\nid = 'po'\npath = '''in\\.txt$'''\n";
    for allowlist in [
        "[[rules.allowlists]]\nregexes = ['.*']\n",
        "[[rules.allowlists]]\nregexTarget = 'match'\nregexes = ['']\n",
        "[[rules.allowlists]]\ncondition = 'AND'\nregexes = ['.*']\n",
        "[[rules.allowlists]]\ncondition = 'AND'\npaths = ['.*']\nregexes = ['.*']\n",
        "[[allowlists]]\ntargetRules = ['po']\nregexes = ['.*']\n",
        "[[allowlists]]\nregexes = ['.*']\n",
        "[allowlist]\nregexes = ['']\n",
        "[[allowlists]]\ncondition = 'AND'\nregexes = ['.*']\n",
        "[[allowlists]]\ncondition = 'AND'\npaths = ['.*']\nregexes = ['.*']\n",
        "[[allowlists]]\ntargetRules = ['po']\ncondition = 'AND'\npaths = ['.*']\nregexes = ['.*']\n",
    ] {
        let config = ConfigLoader::new()
            .load_toml(&format!("{path_only}{allowlist}"))
            .unwrap_or_else(|error| panic!("{allowlist}: {error}"));
        // A source does not skip the file either, so a directory scan
        // reports it too.
        assert!(
            !config.source_path_allowed(b"src/in.txt", None),
            "{allowlist}"
        );
        assert_eq!(
            reported_rules(config, "src/in.txt", "text\n"),
            ["po"],
            "{allowlist}"
        );
    }
    // A path pattern that matches everything hides its findings.
    for (allowlist, scope) in [
        (
            "[[rules.allowlists]]\npaths = ['.*']\n",
            "po: [[rules.allowlists]]",
        ),
        (
            "[[rules.allowlists]]\ncondition = 'AND'\npaths = ['.*']\n",
            "po: [[rules.allowlists]]",
        ),
        (
            "[[allowlists]]\ntargetRules = ['po']\npaths = ['.*']\n",
            "[[allowlists]]",
        ),
        ("[[allowlists]]\npaths = ['.*']\n", "[[allowlists]]"),
        (
            "[[allowlists]]\ncondition = 'AND'\npaths = ['.*']\n",
            "[[allowlists]]",
        ),
    ] {
        let error = load_error(&format!("{path_only}{allowlist}"));
        assert_eq!(
            error.to_string(),
            everything_message(scope, "path", ".*"),
            "{allowlist}"
        );
    }
}

/// The IDs of the rules that report `content` in a file at `path`.
fn reported_rules(config: CompiledConfig, path: &str, content: &str) -> Vec<String> {
    let engine = Engine::builder(config).build().unwrap();
    let fragment = Fragment::builder(content).file_path(path).build();
    let outcome = engine.scan_fragment(&fragment, &ScanOptions::default());
    assert!(outcome.is_complete());
    outcome
        .findings()
        .iter()
        .map(|finding| finding.rule_id().to_string_lossy().into_owned())
        .collect()
}

/// The message of an error with `message` in a file read through `[extend]`.
fn extended_message(message: &str) -> String {
    format!("failed to load extended config, err: {message}")
}

#[test]
fn a_base_allowlist_is_checked_as_the_merged_rule_has_it() {
    let rule = "[[rules]]\nid = 'r'\nregex = 'mark:([a-z]{4})'\n";
    // The base allowlist hides every finding of its rule.
    let base = format!("{rule}[[rules.allowlists]]\nregexes = ['.*']\n");
    let hidden = everything_message("r: [[rules.allowlists]]", "regex", ".*");
    // This allowlist has the same pattern, but hides a finding only in a
    // file under `vendor/`.
    let narrow = format!(
        "{rule}[[rules.allowlists]]\ncondition = 'AND'\nregexes = ['.*']\npaths = ['vendor/']\n"
    );

    // The rule with the narrow allowlist loads on its own, and as the rule
    // of an extending file that turns the base rule off.
    let replaced = format!("[extend]\npath = 'base.toml'\ndisabledRules = ['r']\n{narrow}");
    for (name, config) in [
        ("alone", ConfigLoader::new().load_toml(&narrow)),
        ("replaced", base_loader(&base).load_toml(&replaced)),
    ] {
        let config = config.unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(config.rule("r").unwrap().allowlists().len(), 1, "{name}");
        assert_eq!(
            reported_rules(config.clone(), "src/in.txt", "mark:abcd\n"),
            ["r"],
            "{name}"
        );
        assert!(
            reported_rules(config, "vendor/in.txt", "mark:abcd\n").is_empty(),
            "{name}"
        );
    }

    // A rule that replaces the base rule and has an allowlist that hides
    // everything fails for its own allowlist, not as an extended config.
    let error = base_loader(&base)
        .load_toml(&format!(
            "[extend]\npath = 'base.toml'\ndisabledRules = ['r']\n{base}"
        ))
        .unwrap_err();
    assert_eq!(error.to_string(), hidden);

    // Without `disabledRules`, the rule of the extending file changes the
    // base rule, which keeps the base allowlist.
    let error = base_loader(&base)
        .load_toml(&format!("[extend]\npath = 'base.toml'\n{narrow}"))
        .unwrap_err();
    assert_eq!(error.to_string(), extended_message(&hidden));

    // A rule without a regex. The base allowlist hides its findings by
    // path. The allowlist of the rule that replaces it has the same path
    // pattern, but under AND with `regexes`, which no finding of such a rule
    // matches.
    let path_only = "[[rules]]\nid = 'po'\npath = '''in\\.txt$'''\n";
    let base = format!("{path_only}[[rules.allowlists]]\npaths = ['.*']\n");
    let hidden = everything_message("po: [[rules.allowlists]]", "path", ".*");
    let error = base_loader(&base)
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap_err();
    assert_eq!(error.to_string(), extended_message(&hidden));
    let config = base_loader(&base)
        .load_toml(&format!(
            "[extend]\npath = 'base.toml'\ndisabledRules = ['po']\n{path_only}\
             [[rules.allowlists]]\ncondition = 'AND'\npaths = ['.*']\nregexes = ['.*']\n"
        ))
        .unwrap();
    assert_eq!(reported_rules(config, "src/in.txt", "text\n"), ["po"]);

    // A base `regexes` allowlist on a rule without a regex hides nothing,
    // until an extending file gives the rule a regex.
    let base = format!("{path_only}[[rules.allowlists]]\nregexes = ['.*']\n");
    let hidden = everything_message("po: [[rules.allowlists]]", "regex", ".*");
    let config = base_loader(&base)
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap();
    assert_eq!(reported_rules(config, "src/in.txt", "text\n"), ["po"]);
    let error = base_loader(&base)
        .load_toml("[extend]\npath = 'base.toml'\n[[rules]]\nid = 'po'\nregex = 'mark'\n")
        .unwrap_err();
    assert_eq!(error.to_string(), extended_message(&hidden));
}

#[test]
fn a_global_allowlist_without_target_rules_is_checked_against_every_merged_rule() {
    let path_only = "[[rules]]\nid = 'po'\npath = '''in\\.txt$'''\n";
    let with_regex = "[[rules]]\nid = 'r'\nregex = 'mark:([a-z]{4})'\n";
    let regexes = "[[allowlists]]\nregexes = ['.*']\n";
    let hidden = everything_message("[[allowlists]]", "regex", ".*");

    // It hides every finding of a rule with a regex, also beside a rule
    // without one, and of the built-in rules.
    for rules in [
        with_regex.to_owned(),
        format!("{path_only}{with_regex}"),
        "[extend]\nuseDefault = true\n".to_owned(),
        format!("[extend]\nuseDefault = true\n{path_only}"),
    ] {
        let error = load_error(&format!("{rules}{regexes}"));
        assert_eq!(error.to_string(), hidden, "{rules}");
    }

    // In a base, it applies to the rules of the extending file, at any
    // depth. It hides nothing while no merged rule has a regex.
    let base = format!("{path_only}{regexes}");
    for (top, levels) in [("base.toml", 1), ("deeper.toml", 2)] {
        let extend = format!("[extend]\npath = '{top}'\n");
        let config = base_loader(&base)
            .load_toml(&extend)
            .unwrap_or_else(|error| panic!("{top}: {error}"));
        assert_eq!(config.allowlists().len(), 1, "{top}");
        assert_eq!(
            reported_rules(config, "src/in.txt", "mark:abcd\n"),
            ["po"],
            "{top}"
        );
        let error = base_loader(&base)
            .load_toml(&format!("{extend}{with_regex}"))
            .unwrap_err();
        let expected = (0..levels).fold(hidden.clone(), |message, _| extended_message(&message));
        assert_eq!(error.to_string(), expected, "{top}");
    }
    // The allowlist of the extending file hides a base rule.
    let error = base_loader(with_regex)
        .load_toml(&format!("[extend]\npath = 'base.toml'\n{regexes}"))
        .unwrap_err();
    assert_eq!(error.to_string(), hidden);

    // A configuration without rules has no finding to hide.
    for allowlist in [regexes, "[[allowlists]]\npaths = ['.*']\n"] {
        let config = ConfigLoader::new()
            .load_toml(allowlist)
            .unwrap_or_else(|error| panic!("{allowlist}: {error}"));
        assert!(config.rules().is_empty(), "{allowlist}");
        assert_eq!(config.allowlists().len(), 1, "{allowlist}");
    }
}

/// A loader that resolves each path of `files` to its text.
fn files_loader(files: &[(&str, &str)]) -> ConfigLoader {
    let mut resolver = VirtualResolver::new();
    for (path, text) in files {
        resolver.insert(*path, *text);
    }
    ConfigLoader::new().with_resolver(resolver)
}

/// The kind, rule ID and origin of each warning of `config`, in order.
fn warnings_of(config: &CompiledConfig) -> Vec<(ConfigWarningKind, &str, Option<String>)> {
    config
        .warnings()
        .iter()
        .map(|warning| {
            (
                warning.kind(),
                warning.rule_id(),
                warning.origin().map(ToString::to_string),
            )
        })
        .collect()
}

/// The IDs of the rules that report `content` in a file at `path`, sorted.
fn sorted_reported_rules(config: &CompiledConfig, path: &str, content: &str) -> Vec<String> {
    let mut rules = reported_rules(config.clone(), path, content);
    rules.sort();
    rules
}

/// A rule that reports `mark:` and four letters.
const MARK_RULE: &str = "[[rules]]\nid = 'r'\nregex = 'mark:([a-z]{4})'\n";

/// A global allowlist for `r` that hides its findings under `fixtures/`.
const FIXTURES_FOR_R: &str = "[[allowlists]]\ntargetRules = ['r']\npaths = ['(^|/)fixtures/']\n";

#[test]
fn a_target_rules_allowlist_of_a_base_applies_to_its_rules_at_every_level() {
    let base = format!("{MARK_RULE}{FIXTURES_FOR_R}");
    let middle = format!("[extend]\npath = 'plain.toml'\n{FIXTURES_FOR_R}");
    let loader = files_loader(&[
        ("base.toml", &base),
        ("deeper.toml", "[extend]\npath = 'base.toml'\n"),
        ("plain.toml", MARK_RULE),
        ("middle.toml", &middle),
    ]);
    for (name, config) in [
        ("alone", loader.load_resolved("base.toml")),
        (
            "one level",
            loader.load_toml("[extend]\npath = 'base.toml'\n"),
        ),
        (
            "two levels",
            loader.load_toml("[extend]\npath = 'deeper.toml'\n"),
        ),
        // The allowlist of a middle file names a rule of its own base.
        (
            "middle file",
            loader.load_toml("[extend]\npath = 'middle.toml'\n"),
        ),
        // A rule with the ID of the base rule keeps the allowlists of the
        // base rule.
        (
            "same ID",
            loader.load_toml("[extend]\npath = 'base.toml'\n[[rules]]\nid = 'r'\ntags = ['t']\n"),
        ),
        (
            "useDefault",
            ConfigLoader::new()
                .with_default_config(base.clone())
                .load_toml("[extend]\nuseDefault = true\n"),
        ),
    ] {
        let config = config.unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(
            config.warnings().is_empty(),
            "{name}: {:?}",
            config.warnings()
        );
        assert_eq!(config.rule("r").unwrap().allowlists().len(), 1, "{name}");
        assert_eq!(
            sorted_reported_rules(&config, "src/in.txt", "mark:abcd\n"),
            ["r"],
            "{name}"
        );
        assert!(
            sorted_reported_rules(&config, "fixtures/in.txt", "mark:abcd\n").is_empty(),
            "{name}"
        );
    }
    // It applies only to the rules that it names, not to a rule of the
    // extending file.
    let config = loader
        .load_toml(
            "[extend]\npath = 'base.toml'\n[[rules]]\nid = 'other'\nregex = 'mark:([a-z]{4})'\n",
        )
        .unwrap();
    assert_eq!(
        sorted_reported_rules(&config, "fixtures/in.txt", "mark:abcd\n"),
        ["other"]
    );
}

#[test]
fn a_target_that_the_merge_cannot_apply_is_skipped_with_a_warning() {
    // `p` needs `h`, so `h` stays as a helper when it is turned off.
    let base = "[[rules]]\nid = 'r'\nregex = 'mark:([a-z]{4})'\n\
                [[rules]]\nid = 's'\nregex = 'sign:([a-z]{4})'\n\
                [[rules]]\nid = 'p'\nregex = 'pair:([a-z]{4})'\n[[rules.required]]\nid = 'h'\n\
                [[rules]]\nid = 'h'\nregex = 'help:([a-z]{4})'\n\
                [[allowlists]]\ntargetRules = ['r', 's', 'h', 'absent', 'r']\n\
                paths = ['(^|/)fixtures/']\n";
    let extending = "[extend]\npath = 'base.toml'\ndisabledRules = ['r', 'h']\n\
                     [[rules]]\nid = 'r'\nregex = 'mark:([a-z]{4})'\n";
    let loader = files_loader(&[("base.toml", base), ("deeper.toml", extending)]);
    // On its own, the base fails for the unknown target.
    let error = loader.load_resolved("base.toml").unwrap_err();
    assert!(
        matches!(&error, ConfigError::MissingTargetRuleId { rule_id } if rule_id == "absent"),
        "{error:?}"
    );

    let base_origin = Some("base.toml".to_owned());
    let expected = [
        (
            ConfigWarningKind::DisabledTargetRuleId,
            "r",
            base_origin.clone(),
        ),
        (
            ConfigWarningKind::DisabledTargetRuleId,
            "h",
            base_origin.clone(),
        ),
        (
            ConfigWarningKind::MissingTargetRuleId,
            "absent",
            base_origin,
        ),
    ];
    // The extending file turns off `r` and defines it again, and turns off
    // `h`. Each level is checked against its own base, so two levels give
    // the warnings of `deeper.toml` and its base.
    for (name, text) in [
        ("one level", extending),
        ("two levels", "[extend]\npath = 'deeper.toml'\n"),
    ] {
        let config = loader
            .load_toml(text)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(warnings_of(&config), expected, "{name}");
        // The new `r` and the helper `h` do not have the allowlist; `s`
        // does.
        assert!(config.rule("r").unwrap().allowlists().is_empty(), "{name}");
        let helper = config.rule("h").unwrap();
        assert!(
            helper.skip_report() && helper.allowlists().is_empty(),
            "{name}"
        );
        assert_eq!(config.rule("s").unwrap().allowlists().len(), 1, "{name}");
        let content = "mark:abcd\nsign:abcd\npair:abcd\nhelp:abcd\n";
        assert_eq!(
            sorted_reported_rules(&config, "src/in.txt", content),
            ["p", "r", "s"],
            "{name}"
        );
        assert_eq!(
            sorted_reported_rules(&config, "fixtures/in.txt", content),
            ["p", "r"],
            "{name}"
        );
    }

    let config = loader
        .load_toml("[extend]\npath = 'deeper.toml'\n")
        .unwrap();
    let messages = config
        .warnings()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    assert_eq!(
        messages,
        [
            "[[allowlists]] target rule ID 'r' of this extended config is turned off by [extend] \
             disabledRules of a config that extends it, so the allowlist does not apply to it",
            "[[allowlists]] target rule ID 'h' of this extended config is turned off by [extend] \
             disabledRules of a config that extends it, so the allowlist does not apply to it",
            "[[allowlists]] target rule ID 'absent' does not exist in this extended config, so \
             the allowlist does not apply to it",
        ]
    );
    // A warning holds no pattern of the configuration.
    for warning in config.warnings() {
        assert!(!format!("{warning:?}").contains("fixtures"), "{warning:?}");
    }
}

#[test]
fn a_target_rules_allowlist_of_a_base_that_hides_everything_fails_to_load() {
    let dead = "[[allowlists]]\ntargetRules = ['r']\nregexes = ['.*']\n";
    let base = format!("{MARK_RULE}{dead}");
    let hidden = everything_message("[[allowlists]]", "regex", ".*");
    let middle = format!("[extend]\npath = 'plain.toml'\n{dead}");
    let loader = files_loader(&[
        ("base.toml", &base),
        ("deeper.toml", "[extend]\npath = 'base.toml'\n"),
        ("plain.toml", MARK_RULE),
        ("middle.toml", &middle),
    ]);
    for (top, levels) in [("base.toml", 1), ("deeper.toml", 2), ("middle.toml", 1)] {
        // Also when a rule with the same ID keeps the base allowlist.
        for rule in ["", "[[rules]]\nid = 'r'\ntags = ['t']\n"] {
            let error = loader
                .load_toml(&format!("[extend]\npath = '{top}'\n{rule}"))
                .unwrap_err();
            let expected =
                (0..levels).fold(hidden.clone(), |message, _| extended_message(&message));
            assert_eq!(error.to_string(), expected, "{top}: {rule}");
        }
    }
    let error = loader
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap_err();
    assert!(
        matches!(
            &error,
            ConfigError::Extended(inner)
                if matches!(**inner, ConfigError::AllowlistMatchesEverything { .. })
        ),
        "{error:?}"
    );

    // It loads when the merge skips the target: when the extending file
    // turns the rule off, also when it defines a rule with the same ID.
    for (name, text) in [
        (
            "turned off",
            "[extend]\npath = 'base.toml'\ndisabledRules = ['r']\n\
             [[rules]]\nid = 'q'\nregex = 'mark:([a-z]{4})'\n",
        ),
        (
            "defined again",
            "[extend]\npath = 'base.toml'\ndisabledRules = ['r']\n\
             [[rules]]\nid = 'r'\nregex = 'mark:([a-z]{4})'\n",
        ),
    ] {
        let config = loader
            .load_toml(text)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            warnings_of(&config),
            [(
                ConfigWarningKind::DisabledTargetRuleId,
                "r",
                Some("base.toml".to_owned())
            )],
            "{name}"
        );
        assert_eq!(
            sorted_reported_rules(&config, "src/in.txt", "mark:abcd\n").len(),
            1,
            "{name}"
        );
    }
    // And when the target names no rule of the base.
    let unknown =
        format!("{MARK_RULE}[[allowlists]]\ntargetRules = ['absent']\nregexes = ['.*']\n");
    let config = base_loader(&unknown)
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap();
    assert_eq!(
        sorted_reported_rules(&config, "src/in.txt", "mark:abcd\n"),
        ["r"]
    );
}

#[test]
fn a_disabled_rules_id_that_names_no_rule_of_the_base_gives_a_warning() {
    let config = ConfigLoader::new()
        .load_toml(
            "[extend]\nuseDefault = true\n\
             disabledRules = ['github-pats', 'github-pat', 'github-pats']\n",
        )
        .unwrap();
    assert_eq!(
        warnings_of(&config),
        [(
            ConfigWarningKind::MissingDisabledRuleId,
            "github-pats",
            None
        )]
    );
    assert_eq!(
        config.warnings()[0].to_string(),
        "[extend] disabledRules ID 'github-pats' names no rule of the base config, so it turns \
         nothing off"
    );
    assert!(config.rule("github-pat").is_none());

    // An ID that names a base rule gives no warning, also a built-in helper.
    let config = ConfigLoader::new()
        .load_toml(
            "[extend]\nuseDefault = true\n\
             disabledRules = ['github-pat', 'rustleaks.association.helper.aikido-client-id']\n",
        )
        .unwrap();
    assert!(config.warnings().is_empty(), "{:?}", config.warnings());

    // `p` needs `h`, so `h` stays as a helper when it is turned off.
    let base = "[[rules]]\nid = 'p'\nregex = 'pair'\n[[rules.required]]\nid = 'h'\n\
                [[rules]]\nid = 'h'\nregex = 'help'\n[[rules]]\nid = 'x'\nregex = 'x'\n";
    let loader = files_loader(&[
        ("base.toml", base),
        (
            "middle.toml",
            "[extend]\npath = 'base.toml'\ndisabledRules = ['x', 'typo', 'h']\n",
        ),
        (
            "deepest.toml",
            "[extend]\npath = 'base.toml'\ndisabledRules = ['nothing']\n\
             [[rules]]\nid = 'd'\nregex = 'd'\n",
        ),
        ("third.toml", "[extend]\npath = 'deepest.toml'\n"),
    ]);
    let config = loader
        .load_toml("[extend]\npath = 'base.toml'\ndisabledRules = ['h']\n")
        .unwrap();
    assert!(config.rule("h").unwrap().skip_report());
    assert!(config.warnings().is_empty(), "{:?}", config.warnings());

    // Each level is checked against its own base. The base of the top file
    // is `middle.toml` with its base, which no longer has `x` but still has
    // `h` as a helper.
    let config = loader
        .load_toml_at(
            "[extend]\npath = 'middle.toml'\ndisabledRules = ['x', 'h', 'p']\n",
            Some(ConfigOrigin::virtual_path("top.toml")),
        )
        .unwrap();
    assert_eq!(
        warnings_of(&config),
        [
            (
                ConfigWarningKind::MissingDisabledRuleId,
                "x",
                Some("top.toml".to_owned())
            ),
            (
                ConfigWarningKind::MissingDisabledRuleId,
                "typo",
                Some("middle.toml".to_owned())
            ),
        ]
    );
    // The `[extend]` of a third file is ignored, without a warning.
    let config = loader.load_toml("[extend]\npath = 'third.toml'\n").unwrap();
    assert!(config.rule("d").is_some());
    assert!(config.warnings().is_empty(), "{:?}", config.warnings());

    // A file without a base.
    for text in [
        "[extend]\ndisabledRules = ['github-pat', 'github-pat']\n\
         [[rules]]\nid = 'r'\nregex = 'r'\n",
        "[extend]\nurl = 'https://example.invalid/base.toml'\ndisabledRules = ['github-pat']\n\
         [[rules]]\nid = 'r'\nregex = 'r'\n",
    ] {
        let config = ConfigLoader::new().load_toml(text).unwrap();
        assert_eq!(
            warnings_of(&config),
            [(
                ConfigWarningKind::DisabledRuleIdWithoutBase,
                "github-pat",
                None
            )],
            "{text}"
        );
        assert_eq!(
            config.warnings()[0].to_string(),
            "[extend] disabledRules ID 'github-pat' turns nothing off, because the config has no \
             base; set useDefault = true or path in [extend]"
        );
    }
}

#[test]
fn skip_report_and_required_of_a_rule_that_overrides_a_base_rule_give_a_warning() {
    let base = "[[rules]]\nid = 'demo-token'\nregex = 'demo_([a-z0-9]{8})'\n\
                keywords = ['demo_']\n\
                [[rules]]\nid = 'demo-host'\nregex = 'host=([a-z]+)'\nkeywords = ['host=']\n";
    let skip = "[extend]\npath = 'base.toml'\n[[rules]]\nid = 'demo-token'\nskipReport = true\n";
    let required = "[extend]\npath = 'base.toml'\n[[rules]]\nid = 'demo-token'\n\
                    [[rules.required]]\nid = 'demo-host'\nwithinLines = 0\n\
                    [[rules]]\nid = 'demo-host'\n";
    let loader = files_loader(&[("base.toml", base), ("skip.toml", skip)]);
    let at = |name: &str| Some(ConfigOrigin::virtual_path(name));

    // The merged rule keeps the values of the base rule, so it still
    // reports, also without the required rule nearby.
    let config = loader.load_toml_at(skip, at("skip.toml")).unwrap();
    assert_eq!(
        warnings_of(&config),
        [(
            ConfigWarningKind::IgnoredSkipReport,
            "demo-token",
            Some("skip.toml".to_owned())
        )]
    );
    assert_eq!(
        config.warnings()[0].to_string(),
        "demo-token: |skipReport| is ignored, because 'demo-token' overrides a rule of a base \
         config; to change it, list 'demo-token' in [extend] disabledRules and define the rule \
         again in full"
    );
    assert_eq!(
        sorted_reported_rules(&config, "a.txt", "demo_abcd1234\n"),
        ["demo-token"]
    );
    let config = loader.load_toml_at(required, at("required.toml")).unwrap();
    assert_eq!(
        warnings_of(&config),
        [(
            ConfigWarningKind::IgnoredRequired,
            "demo-token",
            Some("required.toml".to_owned())
        )]
    );
    assert_eq!(
        config.warnings()[0].to_string(),
        "demo-token: [[rules.required]] is ignored, because 'demo-token' overrides a rule of a \
         base config; to change it, list 'demo-token' in [extend] disabledRules and define the \
         rule again in full"
    );
    assert!(
        config
            .rule("demo-token")
            .unwrap()
            .required_rules()
            .is_empty()
    );
    assert_eq!(
        sorted_reported_rules(&config, "a.txt", "demo_abcd1234\n"),
        ["demo-token"]
    );
    // A file that extends `skip.toml` is checked against it, and the
    // warning of `skip.toml` stays.
    let config = loader
        .load_toml("[extend]\npath = 'skip.toml'\n[[rules]]\nid = 'demo-token'\n")
        .unwrap();
    assert_eq!(
        warnings_of(&config),
        [(
            ConfigWarningKind::IgnoredSkipReport,
            "demo-token",
            Some("skip.toml".to_owned())
        )]
    );

    // An override whose list differs from the list of the base rule.
    let composite = "[[rules]]\nid = 'p'\nregex = 'pair'\n\
                     [[rules.required]]\nid = 'a'\nwithinLines = 1\n\
                     [[rules.required]]\nid = 'b'\n\
                     [[rules]]\nid = 'a'\nregex = 'aa'\n[[rules]]\nid = 'b'\nregex = 'bb'\n\
                     [[rules]]\nid = 'h'\nregex = 'help'\nskipReport = true\n\
                     [[rules]]\nid = 'q'\nregex = 'qq'\n[[rules.required]]\nid = 'h'\n";
    let loader = files_loader(&[("base.toml", composite)]);
    let ab = "[[rules]]\nid = 'a'\n[[rules]]\nid = 'b'\n";
    for list in [
        "[[rules.required]]\nid = 'a'\nwithinLines = 2\n[[rules.required]]\nid = 'b'\n",
        "[[rules.required]]\nid = 'b'\n",
        "[[rules.required]]\nid = 'a'\nwithinLines = 1\n[[rules.required]]\nid = 'b'\n\
         [[rules.required]]\nid = 'a'\nwithinColumns = 3\n",
    ] {
        let config = loader
            .load_toml(&format!(
                "[extend]\npath = 'base.toml'\n[[rules]]\nid = 'p'\n{list}{ab}"
            ))
            .unwrap_or_else(|error| panic!("{list}: {error}"));
        assert_eq!(
            warnings_of(&config),
            [(ConfigWarningKind::IgnoredRequired, "p", None)],
            "{list}"
        );
    }

    // No warning when the override repeats the values of the base rule, in
    // any order, or leaves them out.
    for top in [
        format!(
            "[[rules]]\nid = 'p'\n[[rules.required]]\nid = 'b'\n\
             [[rules.required]]\nid = 'a'\nwithinLines = 1\n{ab}"
        ),
        // `skipReport = true` on a helper that has it.
        "[[rules]]\nid = 'h'\nskipReport = true\n".to_owned(),
        // A helper without `skipReport`, and a rule without a list.
        "[[rules]]\nid = 'h'\n[[rules]]\nid = 'q'\ntags = ['t']\n".to_owned(),
    ] {
        let config = loader
            .load_toml(&format!("[extend]\npath = 'base.toml'\n{top}"))
            .unwrap_or_else(|error| panic!("{top}: {error}"));
        assert!(
            config.warnings().is_empty(),
            "{top}: {:?}",
            config.warnings()
        );
    }
    // The same for a built-in rule with a built-in helper.
    let config = ConfigLoader::new()
        .load_toml(
            "[extend]\nuseDefault = true\n\
             [[rules]]\nid = 'rustleaks.association.aikido-client-secret'\n\
             [[rules.required]]\nid = 'rustleaks.association.helper.aikido-client-id'\n\
             [[rules]]\nid = 'rustleaks.association.helper.aikido-client-id'\n",
        )
        .unwrap();
    assert!(config.warnings().is_empty(), "{:?}", config.warnings());
}

#[test]
fn warnings_follow_the_extend_levels_and_stay_after_rule_selection() {
    let loader = files_loader(&[
        (
            "base.toml",
            "[[rules]]\nid = 'demo-token'\nregex = 'demo_([a-z0-9]{8})'\n\
             [[rules]]\nid = 'demo-host'\nregex = 'host=([a-z]+)'\n\
             [[allowlists]]\ntargetRules = ['gone']\npaths = ['y/']\n",
        ),
        (
            "middle.toml",
            "[extend]\npath = 'base.toml'\ndisabledRules = ['typo']\n\
             [[rules]]\nid = 'demo-token'\nskipReport = true\n\
             [[allowlists]]\ntargetRules = ['absent']\npaths = ['x/']\n",
        ),
    ]);
    let config = loader
        .load_toml_at(
            "[extend]\npath = 'middle.toml'\ndisabledRules = ['nope']\n\
             [[rules]]\nid = 'demo-host'\nskipReport = true\n",
            Some(ConfigOrigin::virtual_path("top.toml")),
        )
        .unwrap();
    let top = Some("top.toml".to_owned());
    let middle = Some("middle.toml".to_owned());
    let expected = [
        (
            ConfigWarningKind::MissingDisabledRuleId,
            "nope",
            top.clone(),
        ),
        (ConfigWarningKind::IgnoredSkipReport, "demo-host", top),
        (
            ConfigWarningKind::MissingTargetRuleId,
            "absent",
            middle.clone(),
        ),
        (
            ConfigWarningKind::MissingDisabledRuleId,
            "typo",
            middle.clone(),
        ),
        (ConfigWarningKind::IgnoredSkipReport, "demo-token", middle),
        (
            ConfigWarningKind::MissingTargetRuleId,
            "gone",
            Some("base.toml".to_owned()),
        ),
    ];
    assert_eq!(warnings_of(&config), expected);
    let selected = config.select_rules(["demo-token"]).unwrap();
    assert_eq!(selected.warnings(), config.warnings());
}

/// Rules `p` and `h`, where `p` needs `h`, and `s`.
const PAIR_RULES: &str = "[[rules]]\nid = 'p'\nregex = 'pair:([a-z]{4})'\n\
                          [[rules.required]]\nid = 'h'\n\
                          [[rules]]\nid = 'h'\nregex = 'help:([a-z]{4})'\n\
                          [[rules]]\nid = 's'\nregex = 'sign:([a-z]{4})'\n";

/// A global allowlist for `h` and `s` with `paths`.
fn allowlist_for_h_and_s(paths: &str) -> String {
    format!("[[allowlists]]\ntargetRules = ['h', 's']\npaths = ['{paths}']\n")
}

#[test]
fn a_target_that_any_higher_level_turns_off_is_skipped_at_every_depth() {
    let fixtures = allowlist_for_h_and_s("(^|/)fixtures/");
    let base = format!("{PAIR_RULES}{fixtures}");
    let middle_allowlist = format!("[extend]\npath = 'plain.toml'\n{fixtures}");
    let loader = files_loader(&[
        ("base.toml", &base),
        ("mid.toml", "[extend]\npath = 'base.toml'\n"),
        (
            "mid-off.toml",
            "[extend]\npath = 'base.toml'\ndisabledRules = ['h']\n",
        ),
        ("plain.toml", PAIR_RULES),
        ("mid-allowlist.toml", &middle_allowlist),
    ]);
    let content = "pair:abcd help:wxyz\nsign:abcd\n";
    // The file that turns `h` off is one or two levels above the file with
    // the allowlist. `p` still needs `h`, so `h` stays as a helper, without
    // the allowlist. `s` keeps it.
    for (name, top, origin) in [
        (
            "one level",
            "[extend]\npath = 'base.toml'\ndisabledRules = ['h']\n",
            "base.toml",
        ),
        (
            "two levels",
            "[extend]\npath = 'mid.toml'\ndisabledRules = ['h']\n",
            "base.toml",
        ),
        (
            "middle file",
            "[extend]\npath = 'mid-off.toml'\n",
            "base.toml",
        ),
        (
            "allowlist of the middle file",
            "[extend]\npath = 'mid-allowlist.toml'\ndisabledRules = ['h']\n",
            "mid-allowlist.toml",
        ),
    ] {
        let config = loader
            .load_toml(top)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            warnings_of(&config),
            [(
                ConfigWarningKind::DisabledTargetRuleId,
                "h",
                Some(origin.to_owned())
            )],
            "{name}"
        );
        let helper = config.rule("h").unwrap();
        assert!(
            helper.skip_report() && helper.allowlists().is_empty(),
            "{name}"
        );
        assert_eq!(config.rule("s").unwrap().allowlists().len(), 1, "{name}");
        assert_eq!(
            sorted_reported_rules(&config, "fixtures/in.txt", content),
            ["p"],
            "{name}"
        );
        assert_eq!(
            sorted_reported_rules(&config, "src/in.txt", content),
            ["p", "s"],
            "{name}"
        );
    }

    // Without a rule that needs it, `h` is gone, and the warning is the
    // same at every depth.
    let loader = files_loader(&[
        ("base.toml", &base),
        ("mid.toml", "[extend]\npath = 'base.toml'\n"),
    ]);
    for top in [
        "[extend]\npath = 'base.toml'\ndisabledRules = ['h', 'p']\n",
        "[extend]\npath = 'mid.toml'\ndisabledRules = ['h', 'p']\n",
    ] {
        let config = loader
            .load_toml(top)
            .unwrap_or_else(|error| panic!("{top}: {error}"));
        assert_eq!(
            warnings_of(&config),
            [(
                ConfigWarningKind::DisabledTargetRuleId,
                "h",
                Some("base.toml".to_owned())
            )],
            "{top}"
        );
        assert!(config.rule("h").is_none(), "{top}");
        assert!(
            sorted_reported_rules(&config, "fixtures/in.txt", content).is_empty(),
            "{top}"
        );
    }
}

#[test]
fn a_skipped_target_that_matches_everything_loads_at_every_depth() {
    let base = format!("{PAIR_RULES}{}", allowlist_for_h_and_s(".*"));
    let loader = files_loader(&[
        ("base.toml", &base),
        ("mid.toml", "[extend]\npath = 'base.toml'\n"),
    ]);
    let content = "pair:abcd help:wxyz\nsign:abcd\n";
    // `s` keeps the allowlist, which hides every finding of `s`.
    let hidden = everything_message("[[allowlists]]", "path", ".*");
    for (top, levels) in [("base.toml", 1), ("mid.toml", 2)] {
        let error = loader
            .load_toml(&format!(
                "[extend]\npath = '{top}'\ndisabledRules = ['h']\n"
            ))
            .unwrap_err();
        let expected = (0..levels).fold(hidden.clone(), |message, _| extended_message(&message));
        assert_eq!(error.to_string(), expected, "{top}");
        // With `s` turned off too, the allowlist applies to no rule that
        // remains, also not to the helper `h`.
        let config = loader
            .load_toml(&format!(
                "[extend]\npath = '{top}'\ndisabledRules = ['h', 's']\n"
            ))
            .unwrap_or_else(|error| panic!("{top}: {error}"));
        assert_eq!(
            warnings_of(&config),
            [
                (
                    ConfigWarningKind::DisabledTargetRuleId,
                    "h",
                    Some("base.toml".to_owned())
                ),
                (
                    ConfigWarningKind::DisabledTargetRuleId,
                    "s",
                    Some("base.toml".to_owned())
                ),
            ],
            "{top}"
        );
        assert_eq!(
            sorted_reported_rules(&config, "fixtures/in.txt", content),
            ["p"],
            "{top}"
        );
    }
}

#[test]
fn warnings_are_capped_and_the_rest_are_counted() {
    let ids = |prefix: &str, count: usize| {
        (0..count)
            .map(|index| format!("'{prefix}{index:03}'"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    // Repeated IDs give one warning.
    let top = format!(
        "[extend]\npath = 'base.toml'\ndisabledRules = [{}, {}]\n",
        ids("t", 150),
        ids("t", 150)
    );
    let config = base_loader(MARK_RULE).load_toml(&top).unwrap();
    assert_eq!(CompiledConfig::MAX_WARNINGS, 100);
    assert_eq!(config.warnings().len(), 100);
    assert_eq!(config.warnings()[0].rule_id(), "t000");
    assert_eq!(config.warnings()[99].rule_id(), "t099");
    assert_eq!(config.warnings_omitted(), 50);

    // The same without a base, and for the targets of a base allowlist.
    let config = ConfigLoader::new()
        .load_toml(&format!(
            "[extend]\ndisabledRules = [{}, {}]\n{MARK_RULE}",
            ids("t", 150),
            ids("t", 150)
        ))
        .unwrap();
    assert_eq!(config.warnings().len(), 100);
    assert_eq!(config.warnings_omitted(), 50);
    let base = format!(
        "{MARK_RULE}[[allowlists]]\ntargetRules = [{}, {}]\npaths = ['x/']\n",
        ids("t", 120),
        ids("t", 120)
    );
    let config = base_loader(&base)
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap();
    assert_eq!(config.warnings().len(), 100);
    assert!(
        config
            .warnings()
            .iter()
            .all(|warning| warning.kind() == ConfigWarningKind::MissingTargetRuleId)
    );
    assert_eq!(config.warnings_omitted(), 20);
    // A repeated target of a base allowlist adds it to the rule once.
    let base =
        format!("{MARK_RULE}[[allowlists]]\ntargetRules = ['r', 'r', 'r']\npaths = ['x/']\n");
    let config = base_loader(&base)
        .load_toml("[extend]\npath = 'base.toml'\n")
        .unwrap();
    assert_eq!(config.rule("r").unwrap().allowlists().len(), 1);

    // The warnings of the top file come first.
    let middle = format!(
        "[extend]\npath = 'base.toml'\ndisabledRules = [{}]\n",
        ids("m", 80)
    );
    let loader = files_loader(&[("base.toml", MARK_RULE), ("middle.toml", &middle)]);
    let config = loader
        .load_toml(&format!(
            "[extend]\npath = 'middle.toml'\ndisabledRules = [{}]\n",
            ids("t", 80)
        ))
        .unwrap();
    let kept = config
        .warnings()
        .iter()
        .map(|warning| warning.rule_id().to_owned())
        .collect::<Vec<_>>();
    let expected = (0..80)
        .map(|index| format!("t{index:03}"))
        .chain((0..20).map(|index| format!("m{index:03}")))
        .collect::<Vec<_>>();
    assert_eq!(kept, expected);
    assert_eq!(config.warnings_omitted(), 60);
    let selected = config.select_rules(["r"]).unwrap();
    assert_eq!(selected.warnings(), config.warnings());
    assert_eq!(selected.warnings_omitted(), 60);
}

#[test]
fn warnings_do_not_count_toward_the_rule_selection_limit() {
    // Nine `disabledRules` IDs of 1 MiB each in a middle file give nine
    // warnings with 9 MiB of IDs, more than the 8 MiB selection limit.
    let long = (0..9)
        .map(|index| format!("'{}{index}'", "x".repeat(1024 * 1024)))
        .collect::<Vec<_>>()
        .join(", ");
    let middle = format!("[extend]\npath = 'base.toml'\ndisabledRules = [{long}]\n");
    let loader = files_loader(&[("base.toml", MARK_RULE), ("middle.toml", &middle)]);
    let config = loader
        .load_toml("[extend]\npath = 'middle.toml'\n")
        .unwrap();
    assert_eq!(config.warnings().len(), 9);
    let selected = config.select_rules(["r"]).unwrap();
    assert_eq!(selected.warnings().len(), 9);
}
