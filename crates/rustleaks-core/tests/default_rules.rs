//! The allowlists that Rustleaks adds to the default rules.
//!
//! `default/gitleaks.toml` started from the Gitleaks default configuration.
//! Rustleaks adds five allowlists to `generic-api-key` and one global
//! allowlist, and narrows two line allowlists of `generic-api-key`. The
//! first test names them. The other tests check what they do.
//! Each case is a line that the default rules report when the added
//! allowlists are removed, so the rule's keywords, regex and entropy check
//! accept the value before any added allowlist applies. The expectation
//! comes from the allowlist definitions:
//! - a filtered case is reported without the added allowlists and hidden by
//!   the default rules;
//! - a kept case gives the same findings with and without them;
//! - a reported case is a kept case that `generic-api-key` reports.
//!
//! Values are built at run time from a seeded generator or from pieces, so
//! this source file holds no credential-shaped string.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use rustleaks_core::config::{
    CompiledConfig, ConfigLoader, DEFAULT_CONFIG, EXTRA_RULES_V1, RawConfig,
};
use rustleaks_core::model::{Fragment, ScanOptions};
use rustleaks_core::{Engine, ScanControl};

const GENERIC: &str = "generic-api-key";

struct Values(u64);

impl Values {
    fn next(&mut self) -> u64 {
        // SplitMix64, so the values are fixed for a given seed.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    fn from(&mut self, alphabet: &[u8], length: usize) -> String {
        let modulus = u64::try_from(alphabet.len()).unwrap();
        (0..length)
            .map(|_| {
                let index = usize::try_from(self.next() % modulus).unwrap();
                char::from(alphabet[index])
            })
            .collect()
    }

    fn hex(&mut self, length: usize) -> String {
        self.from(b"0123456789abcdef", length)
    }

    fn base62(&mut self, length: usize) -> String {
        self.from(
            b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            length,
        )
    }

    fn uuid(&mut self) -> String {
        [8, 4, 4, 4, 12].map(|length| self.hex(length)).join("-")
    }
}

fn engine(config: CompiledConfig) -> Engine {
    Engine::builder(config).build().unwrap()
}

/// Descriptions of the allowlists that Rustleaks adds to `generic-api-key`.
const GENERIC_ADDITIONS: [&str; 5] = [
    "Hex digests assigned to hash-like names",
    "Git object IDs assigned to commit or revision names",
    "Subresource Integrity values",
    "Stripe publishable keys, which Stripe documents as safe to expose",
    "UUIDs assigned to identifier names. Names that contain secret, such as secret_id, are not matched.",
];

/// Descriptions of the global allowlists that Rustleaks adds.
const GLOBAL_ADDITIONS: [&str; 1] = ["Published vendor documentation examples"];

/// The default rules as written, parsed.
fn shipped() -> RawConfig {
    ConfigLoader::new()
        .parse_toml(DEFAULT_CONFIG, None)
        .unwrap()
}

/// The default rules without the allowlists that Rustleaks adds.
fn without_additions() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let mut raw = shipped();
        let generic = raw
            .rules
            .iter_mut()
            .find(|rule| rule.id == GENERIC)
            .unwrap();
        generic
            .allowlists
            .retain(|allowlist| !GENERIC_ADDITIONS.contains(&allowlist.description.as_str()));
        raw.allowlists.retain(|allowlist| {
            !GLOBAL_ADDITIONS.contains(&allowlist.allowlist.description.as_str())
        });
        engine(ConfigLoader::new().compile(raw).unwrap())
    })
}

#[test]
fn the_default_rules_have_the_added_allowlists() {
    let shipped = shipped();
    let generic = shipped
        .rules
        .iter()
        .find(|rule| rule.id == GENERIC)
        .unwrap();
    let descriptions = generic
        .allowlists
        .iter()
        .map(|allowlist| allowlist.description.as_str())
        .collect::<Vec<_>>();
    // The first allowlists came with the rule. Rustleaks split its line
    // exclusions into the two described ones and narrowed them; two others
    // have no description.
    let mut expected = vec![
        "",
        "Allowlist for Generic API Keys",
        "Options of a Docker BuildKit secret mount",
        "Names in a JavaScript import statement",
        "",
    ];
    expected.extend(GENERIC_ADDITIONS);
    assert_eq!(descriptions, expected);
    let globals = shipped
        .allowlists
        .iter()
        .map(|allowlist| allowlist.allowlist.description.as_str())
        .collect::<Vec<_>>();
    let mut expected = vec!["global allow lists"];
    expected.extend(GLOBAL_ADDITIONS);
    assert_eq!(globals, expected);
    assert!(
        shipped
            .allowlists
            .iter()
            .all(|allowlist| allowlist.target_rules.is_empty())
    );
    assert_eq!(shipped.rules.len(), 222);
}

fn default_rules() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        engine(
            ConfigLoader::new()
                .with_default_config(DEFAULT_CONFIG)
                .load_default()
                .unwrap(),
        )
    })
}

fn options() -> ScanOptions {
    ScanOptions::builder().max_decode_depth(5).build()
}

fn findings(engine: &Engine, line: &str) -> BTreeSet<(String, String)> {
    let outcome = engine.scan_fragment(&Fragment::new(line.as_bytes()), &options());
    assert!(outcome.is_complete());
    outcome
        .findings()
        .iter()
        .map(|finding| {
            (
                finding.rule_id().to_string_lossy().into_owned(),
                finding.secret().to_string_lossy().into_owned(),
            )
        })
        .collect()
}

/// Draws values until the rules without the added allowlists report one, so
/// that each case starts from a reported finding. Random values can fall below the entropy check or
/// contain a stopword. Returns the line and the secret.
fn draw(case: &str, mut make: impl FnMut() -> String, template: &str) -> (String, String) {
    let without = without_additions();
    for _ in 0..64 {
        let secret = make();
        let line = template.replace("{}", &secret);
        if findings(without, &line)
            .iter()
            .any(|(_, value)| *value == secret)
        {
            return (line, secret);
        }
    }
    panic!("{case}: the rules without the added allowlists report no drawn value");
}

/// Asserts that the rules without the added allowlists report `secret` under
/// `rule` and that the default rules report the same findings without it. Messages name the case,
/// never the synthetic value.
fn assert_filtered(case: &str, make: impl FnMut() -> String, template: &str, rule: &str) {
    let (line, secret) = draw(case, make, template);
    let mut expected = findings(without_additions(), &line);
    assert!(
        expected.remove(&(rule.to_owned(), secret)),
        "{case}: the rules without the added allowlists must report the value under {rule}"
    );
    assert_eq!(findings(default_rules(), &line), expected, "{case}");
}

fn assert_kept(case: &str, make: impl FnMut() -> String, template: &str) {
    let (line, _) = draw(case, make, template);
    assert_eq!(
        findings(default_rules(), &line),
        findings(without_additions(), &line),
        "{case}"
    );
}

/// Asserts a kept case that the default rules report under `generic-api-key`.
fn assert_reported(case: &str, make: impl FnMut() -> String, template: &str) {
    let (line, secret) = draw(case, make, template);
    let shown = findings(default_rules(), &line);
    assert!(
        shown.contains(&(GENERIC.to_owned(), secret)),
        "{case}: the default rules must report the value under {GENERIC}"
    );
    assert_eq!(shown, findings(without_additions(), &line), "{case}");
}

/// The forms of a name and a value in the hex digest and Git object ID
/// cases: an assignment, a JSON member and a YAML entry, each on a line
/// inside a short document. `<name>` stands for the name and `{}` for the
/// value.
const FORMS: [(&str, &str); 3] = [
    ("assignment", "# settings\n<name>={}\nmode=1\n"),
    ("json", "{\n  \"<name>\": \"{}\",\n  \"mode\": 1\n}\n"),
    ("yaml", "settings:\n  <name>: {}\n  mode: 1\n"),
];

/// Runs `check` for each form of `name` with a hex value of each length.
fn each_form(
    values: &mut Values,
    names: &[&str],
    lengths: &[usize],
    mut check: impl FnMut(&str, &mut dyn FnMut() -> String, &str),
) {
    for name in names {
        for &length in lengths {
            for (form, template) in FORMS {
                let case = format!("{name}, {length} hex, {form}");
                check(
                    &case,
                    &mut || values.hex(length),
                    &template.replace("<name>", name),
                );
            }
        }
    }
}

#[test]
fn hex_digests_under_hash_like_names_are_hidden() {
    let mut values = Values(1);
    for (case, length, template) in [
        ("md5 snake case", 32, "token_md5 = {}"),
        ("sha256 constant", 64, "export const TOKEN_SHA256 = \"{}\";"),
        ("dotted fingerprint", 64, "api.key.fingerprint={}"),
        ("sha1 checksum", 40, "token_checksum: '{}'"),
        ("sha512 digest", 128, "\"token_digest\": \"{}\""),
        ("php array", 64, "'api_key_hash' => '{}',"),
        ("go short assignment", 40, "auth_sha1 := \"{}\""),
        ("kebab hex suffix", 64, "secret-sha256-hex: {}"),
        ("spaced name", 64, "Token SHA256: {}"),
    ] {
        assert_filtered(case, || values.hex(length), template, GENERIC);
    }
}

#[test]
fn hex_digests_under_names_that_end_in_a_hash_word_are_hidden() {
    let mut values = Values(12);
    each_form(
        &mut values,
        &[
            "api_key_sha",
            "token_sha256",
            "secret_sha256",
            "api_commit_sha",
            "api_key_hash",
            "secret_hash",
            "key_digest",
            "secret_content_digest",
            "token_checksum",
            "auth_etag",
            "key_md5sum",
        ],
        &[32, 40, 64],
        |case, make, template| assert_filtered(case, make, template, GENERIC),
    );
}

#[test]
fn hex_values_under_names_that_only_contain_a_hash_word_are_reported() {
    let mut values = Values(13);
    // A hash word inside a longer word, at the start or in the middle of
    // the name, or after a lowercase letter as in camelCase.
    each_form(
        &mut values,
        &[
            "SHARED_SECRET",
            "webhook_shared_secret",
            "HMAC_SHA256_KEY",
            "sharepoint_client_secret",
            "marshal_token",
            "hash_secret",
            "sha_secret",
            "github_sha_token",
            "apiKeySha256",
            "tokenDigest",
        ],
        &[32, 40, 64],
        |case, make, template| assert_reported(case, make, template),
    );
}

#[test]
fn hex_values_under_other_names_are_still_reported() {
    let mut values = Values(2);
    for (case, length, template) in [
        ("api token", 64, "api_token = \"{}\""),
        ("secret key", 40, "secret_key = {}"),
        ("digest length 48", 48, "token_sha256 = {}"),
        ("secret version", 40, "secret_version = \"{}\""),
        ("other suffix", 64, "token_sha256_old = {}"),
    ] {
        assert_reported(case, || values.hex(length), template);
    }
    // A hash-like name inside the value is not the name of the value. The
    // rule has stopwords for some hash words, such as sha256, but not for
    // digest.
    assert_reported(
        "hash name in the value",
        || format!("x.digest={}", values.hex(64)),
        "api_key={}",
    );
    // The allowlists end at the value and an optional quote. A carriage
    // return or an escaped newline that the rule's match takes in stays
    // reported.
    for (case, template) in [
        ("carriage return", "token_sha256 = {}\r\nmode=1\r\n"),
        ("escaped newline", "{\"env\": \"token_sha256={}\\nmode=1\"}"),
    ] {
        assert_reported(case, || values.hex(64), template);
    }
}

#[test]
fn git_object_ids_under_commit_or_revision_names_are_hidden() {
    let mut values = Values(3);
    for (case, template) in [
        ("commit", "token_commit = \"{}\""),
        ("revision", "AUTH_REVISION={}"),
    ] {
        assert_filtered(case, || values.hex(40), template, GENERIC);
    }
    each_form(
        &mut values,
        &["auth_commit", "auth_revision"],
        &[40],
        |case, make, template| assert_filtered(case, make, template, GENERIC),
    );
}

#[test]
fn hex_values_under_names_that_only_contain_a_commit_word_are_reported() {
    let mut values = Values(14);
    // `rev` is not a revision name: it ends `prev` and starts `reverse`.
    each_form(
        &mut values,
        &[
            "SESSION_SECRET_PREV",
            "token_rev",
            "api_rev",
            "secret_commit_id",
        ],
        &[40],
        |case, make, template| assert_reported(case, make, template),
    );
}

#[test]
fn subresource_integrity_values_are_hidden() {
    let mut values = Values(4);
    // The generic rule reports Base64 values only when they hold no `+` or
    // `/`, so the drawn digests use letters and digits.
    for (case, length) in [("sha384", 64), ("sha512", 86)] {
        assert_filtered(
            case,
            || format!("{case}-{}", values.base62(length)),
            "export const AUTH_SDK_INTEGRITY = \"{}\";",
            GENERIC,
        );
    }
}

#[test]
fn stripe_publishable_keys_are_hidden_and_secret_keys_are_not() {
    let mut values = Values(5);
    for mode in ["live", "test"] {
        assert_filtered(
            mode,
            || format!("pk_{mode}_{}", values.base62(30)),
            "const publishableKey = '{}';",
            GENERIC,
        );
    }
    assert_kept(
        "secret key",
        || format!("sk_{}_{}", "live", values.base62(24)),
        "stripe_key = \"{}\"",
    );
}

#[test]
fn uuids_under_identifier_names_are_hidden() {
    let mut values = Values(6);
    for (case, template) in [
        ("snake token id", "token_id = {}"),
        ("upper token id", "TOKEN_ID: {}"),
        ("php token id", "'token_id' => '{}',"),
        ("camel token id", "\"tokenId\": \"{}\","),
        ("dotted client id", "keycloak.client-id: {}"),
    ] {
        assert_filtered(case, || values.uuid(), template, GENERIC);
    }
}

#[test]
fn uuids_under_secret_or_key_names_are_still_reported() {
    let mut values = Values(7);
    for (case, template) in [
        ("vault approle secret id", "secret_id: {}"),
        ("secret version id", "'secret_version_id' => '{}',"),
        ("uuid api key", "api_key = \"{}\""),
        ("uuid auth token", "auth_token={}"),
    ] {
        assert_kept(case, || values.uuid(), template);
    }
}

#[test]
fn github_tokens_are_still_reported() {
    let mut values = Values(8);
    assert_kept(
        "ghp token",
        || format!("gh{}_{}", "p", values.base62(36)),
        "github_token = \"{}\"",
    );
}

fn vendor_examples() -> [(&'static str, String); 5] {
    [
        (
            "discord",
            [
                "MTk4Nj", "IyNDgz", "NDcxOT", "I1MjQ4", ".Cl2FM", "Q.ZnCj", "m1XVW7", "vRze4b",
                "7Cq4se", "7kKWs",
            ]
            .concat(),
        ),
        (
            "azurite",
            [
                "Eby8vd", "M02xNO", "cqFlqU", "wJPLlm", "EtlCDX", "J1OUzF", "T50uSR", "Z6IFsu",
                "Fq2UVE", "rCz4I6", "tq/K1S", "ZFPTOt", "r/KBHB", "eksoGM", "Gw==",
            ]
            .concat(),
        ),
        (
            "telegram",
            [
                "123456", ":ABC-D", "EF1234", "ghIkl-", "zyx57W", "2v1u12", "3ew11",
            ]
            .concat(),
        ),
        (
            "slack",
            [
                "xoxp-1", "11-222", "-333-d", "6bc768", "406e5c", "2e6958", "cfc399", "b43800", "4",
            ]
            .concat(),
        ),
        (
            "google",
            [
                "AIzaSy", "DaGmWK", "a4JsXZ", "-HjGw7", "ISLn_3", "namBGe", "wQe",
            ]
            .concat(),
        ),
    ]
}

#[test]
fn published_vendor_examples_are_hidden_from_every_rule() {
    for (case, example) in vendor_examples() {
        let line = format!("{case}_token = \"{example}\"");
        // No rule reports the Telegram example in this form; the
        // allowlist still covers it where a rule would.
        assert!(
            case == "telegram" || !findings(without_additions(), &line).is_empty(),
            "{case}: the rules without the added allowlists must report the example"
        );
        let shown = findings(default_rules(), &line);
        assert!(shown.is_empty(), "{case}: {} findings remain", shown.len());
    }
}

#[test]
fn values_that_differ_from_a_vendor_example_are_still_reported() {
    for (case, example) in vendor_examples() {
        if case == "slack" || case == "telegram" {
            // These examples have no rule that reports a changed copy.
            continue;
        }
        let mut changed = example.clone();
        changed.replace_range(8..9, if &example[8..9] == "Q" { "R" } else { "Q" });
        let line = format!("{case}_token = \"{changed}\"");
        let expected = findings(without_additions(), &line);
        assert!(
            !expected.is_empty(),
            "{case}: the rules without the added allowlists must report the value"
        );
        assert_eq!(findings(default_rules(), &line), expected, "{case}");
    }
}

#[test]
fn extending_the_default_gets_the_allowlists() {
    let mut values = Values(9);
    let (line, secret) = draw("extend", || values.hex(32), "token_md5 = {}");
    let extended = engine(
        ConfigLoader::new()
            .load_toml("[extend]\nuseDefault = true\n")
            .unwrap(),
    );
    assert!(findings(without_additions(), &line).contains(&(GENERIC.to_owned(), secret)));
    assert!(findings(&extended, &line).is_empty());
}

#[test]
fn disabling_the_generic_rule_still_loads() {
    let config = ConfigLoader::new()
        .load_toml("[extend]\nuseDefault = true\ndisabledRules = [\"generic-api-key\"]\n")
        .unwrap();
    assert!(!config.rules().contains_key(GENERIC));
}

/// A configuration with only a `generic-api-key` rule and no allowlists.
const STANDALONE: &str = "[[rules]]\nid = \"generic-api-key\"\nregex = '''token_md5 = ([0-9a-f]{32})'''\nsecretGroup = 1\n";

#[test]
fn a_replaced_default_and_a_standalone_config_are_unchanged() {
    let mut values = Values(10);
    let (line, secret) = draw("replaced", || values.hex(32), "token_md5 = {}");
    let expected = BTreeSet::from([(GENERIC.to_owned(), secret.clone())]);
    // A caller-supplied default without the allowlists is used as given.
    let replaced = engine(
        ConfigLoader::new()
            .with_default_config(STANDALONE)
            .load_toml("[extend]\nuseDefault = true\n")
            .unwrap(),
    );
    assert_eq!(findings(&replaced, &line), expected);
    // A configuration that does not extend the default gets no allowlists.
    let standalone = engine(ConfigLoader::new().load_toml(STANDALONE).unwrap());
    assert_eq!(findings(&standalone, &line), expected);
}

#[test]
fn rule_files_on_the_default_use_the_allowlists() {
    let mut values = Values(11);
    let (line, secret) = draw("native", || values.hex(32), "token_md5 = {}");
    // The default rules and the rules of the extra rule file, as the
    // built-in rules compose them.
    let default = ConfigLoader::new()
        .with_default_config(DEFAULT_CONFIG)
        .load_default()
        .unwrap();
    let extra: toml::Value = toml::from_str(EXTRA_RULES_V1).unwrap();
    let extra_ids = extra["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap());
    let config = ConfigLoader::new()
        .load_default()
        .unwrap()
        .select_rules(
            default
                .ordered_rule_ids()
                .iter()
                .map(String::as_str)
                .chain(extra_ids),
        )
        .unwrap();
    let outcome = engine(config).scan_fragment_controlled(
        &Fragment::new(line.as_bytes()),
        &options(),
        &ScanControl::unlimited(),
    );
    assert!(outcome.is_complete());
    assert!(outcome.findings().is_empty());
    assert!(findings(without_additions(), &line).contains(&(GENERIC.to_owned(), secret)));
}

/// The `generic-api-key` findings of the default rules on `line`.
fn generic_secrets(line: &str) -> BTreeSet<String> {
    findings(default_rules(), line)
        .into_iter()
        .filter(|(rule, _)| rule == GENERIC)
        .map(|(_, secret)| secret)
        .collect()
}

#[test]
fn a_buildkit_secret_mount_hides_only_its_options() {
    // Synthetic values, built from pieces.
    let id = ["Q7m2Z9v4", "L1c8R5s0"].concat();
    let token = ["H3k8P1w6", "X9d4T7n2", "B5c0"].concat();
    let option = format!("id={id}");
    // Without a secret mount, the same text is reported.
    assert_eq!(
        generic_secrets(&format!("RUN echo secret,{option} make\n")),
        BTreeSet::from([option.clone()])
    );
    // The mount option is hidden.
    assert!(generic_secrets(&format!("RUN --mount=type=secret,{option} make\n")).is_empty());
    // An assignment on the same line is reported.
    assert_eq!(
        generic_secrets(&format!(
            "RUN --mount=type=secret,{option} API_TOKEN={token} make\n"
        )),
        BTreeSet::from([token.clone()])
    );
    assert_eq!(
        generic_secrets(&format!(
            "RUN API_TOKEN={token} --mount=type=secret,id=npm make\n"
        )),
        BTreeSet::from([token])
    );
}

#[test]
fn an_import_statement_hides_its_names_only_when_it_is_the_whole_line() {
    let name = ["Q7m2Z9v4", "L1c8R5s0"].concat();
    let token = ["H3k8P1w6", "X9d4T7n2", "B5c0"].concat();
    // Outside an import statement the name after `apiKey,` is reported.
    assert_eq!(
        generic_secrets(&format!("const {{ apiKey, {name} }} = config\n")),
        BTreeSet::from([name.clone()])
    );
    for (index, line) in [
        format!("import {{ apiKey, {name} }} from \"./config\"\n"),
        format!("  import {{ apiKey, {name} }} from './config';\n"),
        format!("x\nimport {{ apiKey, {name} }} from \"./config\";\r\n"),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(generic_secrets(&line).is_empty(), "import line {index}");
    }
    // Another statement on the same line is reported, and so is the import
    // statement before it.
    assert_eq!(
        generic_secrets(&format!(
            "import {{ apiKey, {name} }} from \"./config\"; const token = \"{token}\";\n"
        )),
        BTreeSet::from([name, token])
    );
}
