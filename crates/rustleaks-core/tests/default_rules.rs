//! The allowlists that Rustleaks adds to the default rules.
//!
//! `default/gitleaks.toml` started from the Gitleaks default configuration.
//! Rustleaks adds six allowlists to `generic-api-key`, one global
//! allowlist and one allowlist for documentation tokens marked `EXAMPLE` to
//! each of seven token rules, and narrows two line allowlists of
//! `generic-api-key`. The first test names them. The other tests check what
//! they do.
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
use rustleaks_core::model::{ByteRange, FindingRange, Fragment, Location, ScanOptions};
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
const GENERIC_ADDITIONS: [&str; 6] = [
    "Hex digests assigned to hash-like names",
    "Git object IDs assigned to commit or revision names",
    "Subresource Integrity values",
    "Stripe publishable keys, which Stripe documents as safe to expose",
    "UUIDs assigned to identifier names. Names that contain secret, such as secret_id, are not matched.",
    "Padded Base64 values on consecutive lines",
];

/// Descriptions of the global allowlists that Rustleaks adds.
const GLOBAL_ADDITIONS: [&str; 1] = ["Published vendor documentation examples"];

/// The description of the allowlist that Rustleaks adds to each rule of
/// [`EXAMPLE_RULES`].
const EXAMPLE_ADDITION: &str = "Documentation tokens marked EXAMPLE";

/// The rules that hide documentation tokens marked `EXAMPLE`.
const EXAMPLE_RULES: [&str; 7] = [
    "curl-auth-header",
    "github-app-token",
    "github-fine-grained-pat",
    "github-oauth",
    "github-pat",
    "github-refresh-token",
    "stripe-access-token",
];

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
        for rule in &mut raw.rules {
            rule.allowlists
                .retain(|allowlist| allowlist.description != EXAMPLE_ADDITION);
        }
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
    let marked = shipped
        .rules
        .iter()
        .filter(|rule| {
            rule.allowlists
                .iter()
                .any(|allowlist| allowlist.description == EXAMPLE_ADDITION)
        })
        .map(|rule| rule.id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(marked, EXAMPLE_RULES);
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

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The Base64 and Base64url alphabets without `+` and without the letters
/// of `key`, so a text drawn from one holds no `+` and no spelling of
/// `key`.
const PLAIN64: &[u8] = b"ABCDFGHIJLMNOPQRSTUVWXZabcdfghijlmnopqrstuvwxz0123456789/";
const PLAIN64URL: &[u8] = b"ABCDFGHIJLMNOPQRSTUVWXZabcdfghijlmnopqrstuvwxz0123456789-_";

/// A value of `length` characters and `padding`, as a Base64 encoder writes
/// it. The last character of a padded value has its unused bits at 0, so it
/// is one of `AQgw` before `==` and one of `AEIMQUYcgkosw048` before `=`.
/// The value starts with a letter or digit, as the second alternative of
/// the rule's capture needs.
fn padded_value(values: &mut Values, alphabet: &[u8], length: usize, padding: &str) -> String {
    let last: &[u8] = match padding {
        "==" => b"AQgw",
        "=" => b"AEIMQUYcgkosw048",
        _ => alphabet,
    };
    format!(
        "{}{}{}{padding}",
        values.from(BASE62, 1),
        values.from(alphabet, length - 2),
        values.from(last, 1)
    )
}

/// A padded value that the rule reads as a name: `head`, then characters
/// drawn from `alphabet`, then `keyword`, a spelling of a keyword of the
/// rule followed by name characters, then `last`. Only name characters
/// stand between the keyword and the padding. The value is `length`
/// characters before `padding`. An encoder can write `Q` before `=` and
/// before `==`.
fn first_value(
    values: &mut Values,
    alphabet: &[u8],
    head: &str,
    keyword: &str,
    length: usize,
    last: char,
    padding: &str,
) -> String {
    format!(
        "{head}{}{keyword}{last}{padding}",
        values.from(alphabet, length - head.len() - keyword.len() - 1)
    )
}

/// Draws a text of `first` on one line and a drawn value on the next line
/// until the rules without the added allowlists report the value under
/// `generic-api-key`. Returns the text and the value.
fn draw_pair(
    case: &str,
    mut first: impl FnMut() -> String,
    mut value: impl FnMut() -> String,
    template: &str,
) -> (String, String) {
    for _ in 0..64 {
        let secret = value();
        let text = template
            .replace("<first>", &first())
            .replace("<value>", &secret);
        if findings(without_additions(), &text).contains(&(GENERIC.to_owned(), secret.clone())) {
            return (text, secret);
        }
    }
    panic!("{case}: the rules without the added allowlists report no drawn value");
}

/// Asserts that the added allowlists hide the value and nothing else.
fn assert_pair_hidden(case: &str, text: &str, secret: String) {
    let mut expected = findings(without_additions(), text);
    assert!(expected.remove(&(GENERIC.to_owned(), secret)), "{case}");
    assert_eq!(findings(default_rules(), text), expected, "{case}");
}

/// Asserts that the default rules report the value under `generic-api-key`
/// and report what the rules without the added allowlists report.
fn assert_pair_reported(case: &str, text: &str, secret: String) {
    let shown = findings(default_rules(), text);
    assert!(shown.contains(&(GENERIC.to_owned(), secret)), "{case}");
    assert_eq!(shown, findings(without_additions(), text), "{case}");
}

/// Layouts of a first value, the reported value and two other values of a
/// list. A list of quoted values is not here: see
/// `a_quoted_list_of_padded_values_is_not_read_across_lines`.
const LIST_LAYOUTS: [(&str, &str); 5] = [
    ("bare", "<other>\n<first>\n<value>\n<other>\n"),
    ("indented", "  <other>\n  <first>\n  <value>\n  <other>\n"),
    ("crlf", "<other>\r\n<first>\r\n<value>\r\n<other>\r\n"),
    ("first lines", "<first>\n<value>\n<other>\n"),
    (
        "last lines, no final line break",
        "<other>\n<first>\n<value>",
    ),
];

#[test]
fn a_value_after_a_value_that_ends_in_two_padding_characters_is_hidden() {
    let mut values = Values(15);
    let mut names = Values(16);
    // A list of values of 16 and 64 encoded bytes. One holds a keyword as a
    // name writes it, with letters and digits around it. A name before one
    // `=` cannot end in `==`.
    for (alphabet_name, alphabet, plain) in [
        ("base64", BASE64, PLAIN64),
        ("base64url", BASE64URL, PLAIN64URL),
    ] {
        for (length, keyword) in [
            (22, "KeyZx7"),
            (22, "ApiZx7"),
            (86, "KEYZX7"),
            (86, "authZ7"),
        ] {
            for (layout, template) in LIST_LAYOUTS {
                let case = format!("{alphabet_name}, {length} characters, {keyword}, {layout}");
                let other = padded_value(&mut values, alphabet, length, "==");
                let template = template.replace("<other>", &other);
                let (text, secret) = draw_pair(
                    &case,
                    || first_value(&mut names, plain, "Qw", keyword, length, 'Q', "=="),
                    || padded_value(&mut values, alphabet, length, "=="),
                    &template,
                );
                assert_pair_hidden(&case, &text, secret);
            }
        }
    }
}

#[test]
fn a_value_after_a_value_with_a_plus_is_hidden() {
    let mut values = Values(23);
    let mut names = Values(24);
    // First values of 19, 27 and 43 characters before one `=`, with a `+`
    // at each place of each four-character group and a keyword after it:
    // `KeyZx7Q` or `ApiZx7Q`, or `KEY` or `API` right before the padding.
    // The rule reads a keyword before the `=` padding, so the `+` that
    // matters comes before the keyword. The first layout of each place
    // is bare; the second place of the first group is tried in every
    // layout.
    for length in [19, 27, 43] {
        for at in 0..length - 3 {
            for keyword in ["KeyZx7Q", "ApiZx7Q", "KEY", "API"] {
                if at + 1 + keyword.len() > length {
                    continue;
                }
                let layouts = if at == 1 {
                    &LIST_LAYOUTS[..]
                } else {
                    &LIST_LAYOUTS[..1]
                };
                for (layout, template) in layouts {
                    let case = format!("{length} characters, a plus at {at}, {keyword}, {layout}");
                    let other = padded_value(&mut values, BASE64, length, "=");
                    let template = template.replace("<other>", &other);
                    let (text, secret) = draw_pair(
                        &case,
                        || {
                            let mut first = names.from(PLAIN64, length - keyword.len()) + keyword;
                            first.replace_range(at..=at, "+");
                            format!("{first}=")
                        },
                        || padded_value(&mut values, BASE64, length, "="),
                        &template,
                    );
                    assert_pair_hidden(&case, &text, secret);
                }
            }
        }
    }
}

#[test]
fn a_value_after_a_value_that_could_be_a_name_is_still_reported() {
    let mut values = Values(26);
    let mut names = Values(27);
    // First values of 20 and 32 encoded bytes that end in one `=` and hold
    // no `+`. A name can write a keyword in any mix of cases, so each
    // spelling here is still read as a name: `key`, `api` and `auth` as
    // names write them, and `keY`, `kEye`, `KEye`, `KEy`, `kEY`, `KeY` and
    // `kEy`, also before a digit and at the padding.
    for (alphabet_name, plain) in [("base64", PLAIN64), ("base64url", PLAIN64URL)] {
        for length in [27, 43] {
            for tail in [
                "keyZx7Q", "KeyZx7Q", "KEYZX7Q", "apiZx7Q", "ApiZx7Q", "APIZX7Q", "authZ7Q",
                "AuthZ7Q", "keYZx7Q", "kEyex7Q", "KEyex7Q", "KEyZx7Q", "KEy7x7Q", "kEYZx7Q",
                "KeYZx7Q", "kEyZx7Q", "kEy7x7Q", "kEY", "KeY",
            ] {
                let case = format!("{alphabet_name}, {length} characters, {tail}");
                let (keyword, last) = tail.split_at(tail.len() - 1);
                let last = last.chars().next().unwrap();
                let (text, secret) = draw_pair(
                    &case,
                    || first_value(&mut names, plain, "Qw7", keyword, length, last, "="),
                    || padded_value(&mut values, BASE64, length, "="),
                    "<first>\n<value>\n",
                );
                assert_pair_reported(&case, &text, secret);
            }
        }
    }
}

/// The `generic-api-key` findings of `engine` in `text`.
fn generic_findings(engine: &Engine, text: &str) -> BTreeSet<(String, String)> {
    findings(engine, text)
        .into_iter()
        .filter(|(rule, _)| rule == GENERIC)
        .collect()
}

#[test]
fn a_list_of_values_that_end_in_two_padding_characters_has_no_generic_finding() {
    // Sixty values of 16 encoded bytes. Every third one holds the keyword
    // as a name writes it.
    let mut values = Values(17);
    let lines = (0..60)
        .map(|index| {
            if index % 3 == 1 {
                first_value(&mut values, PLAIN64, "Qw", "KeyZx7", 22, 'Q', "==")
            } else {
                padded_value(&mut values, BASE64, 22, "==")
            }
        })
        .collect::<Vec<_>>();
    let text = format!("{}\n", lines.join("\n"));
    // The rules without the added allowlists report most of the 20 values
    // that follow a keyword line. A drawn value can hold a stopword.
    assert!(generic_findings(without_additions(), &text).len() >= 10);
    assert!(generic_findings(default_rules(), &text).is_empty());
}

#[test]
fn a_list_of_values_that_end_in_one_padding_character_hides_only_the_values_after_a_plus() {
    // Sixty values of 32 encoded bytes. Every third one holds a keyword,
    // in turn after a `+` and without one; the other values hold no `+`.
    // The value after a line with a `+` is hidden. The value after a line
    // without one is reported, because that line could be a name.
    let mut values = Values(28);
    let mut lines = Vec::new();
    let mut after_a_plus = BTreeSet::new();
    let mut after_a_name_like_value = BTreeSet::new();
    for index in 0..60 {
        if index % 3 == 1 {
            let head = if index % 2 == 0 { "Q+" } else { "Qw" };
            lines.push(first_value(
                &mut values,
                PLAIN64,
                head,
                "KeyZx7",
                43,
                'Q',
                "=",
            ));
        } else {
            let value = padded_value(&mut values, PLAIN64, 43, "=");
            if index % 3 == 2 {
                let after = if index % 2 == 1 {
                    &mut after_a_plus
                } else {
                    &mut after_a_name_like_value
                };
                after.insert((GENERIC.to_owned(), value.clone()));
            }
            lines.push(value);
        }
    }
    let text = format!("{}\n", lines.join("\n"));
    let without = generic_findings(without_additions(), &text);
    let reported = generic_findings(default_rules(), &text);
    assert!(without.intersection(&after_a_plus).count() >= 5);
    assert!(reported.intersection(&after_a_name_like_value).count() >= 5);
    let expected = without
        .difference(&after_a_plus)
        .cloned()
        .collect::<BTreeSet<_>>();
    assert_eq!(reported, expected);
}

#[test]
fn a_quoted_list_of_padded_values_is_not_read_across_lines() {
    // Between the `=` padding of a quoted value and the next quoted value
    // are a quote, a line break and a quote. `generic-api-key` takes no line
    // break after two quotes there, so it reads no value on the next line,
    // also without the added allowlists.
    let mut values = Values(29);
    let mut names = Values(30);
    for (length, padding, head) in [(22, "==", "Qw"), (43, "=", "Q+")] {
        let lines = [
            padded_value(&mut values, BASE64, length, padding),
            first_value(&mut names, PLAIN64, head, "KeyZx7", length, 'Q', padding),
            padded_value(&mut values, BASE64, length, padding),
            padded_value(&mut values, BASE64, length, padding),
        ];
        let text = format!("\"{}\"\n", lines.join("\"\n\""));
        assert!(
            generic_findings(without_additions(), &text).is_empty(),
            "{padding}"
        );
        assert!(
            generic_findings(default_rules(), &text).is_empty(),
            "{padding}"
        );
    }
}

/// The secret, match range, secret range and location of the single
/// `generic-api-key` finding of the default rules in `text`.
fn generic_finding(case: &str, text: &str) -> (String, FindingRange, FindingRange, Location) {
    let outcome = default_rules().scan_fragment(&Fragment::new(text.as_bytes()), &options());
    assert!(outcome.is_complete(), "{case}");
    let found = outcome
        .findings()
        .iter()
        .filter(|finding| finding.rule_id().as_bytes() == GENERIC.as_bytes())
        .collect::<Vec<_>>();
    let [finding] = found[..] else {
        panic!("{case}: {} generic findings", found.len());
    };
    (
        finding.secret().to_string_lossy().into_owned(),
        finding.match_range(),
        finding.secret_range(),
        finding.location(),
    )
}

#[test]
fn a_value_on_the_line_after_its_name_is_still_reported() {
    let mut values = Values(18);
    // `name` ends in the operator. The value is alone on the next line,
    // after `indent`. The cases from the fifth on are near misses of the
    // allowlist for padded Base64 lists: their values are padded Base64 as
    // an encoder writes it, and each name line fails one condition.
    for (case, name, indent, padded) in [
        ("short name", "API_KEY=", "", false),
        ("space before the operator", "password =", "", false),
        ("yaml", "secret:", "  ", false),
        ("long name", "AWS_SECRET_ACCESS_KEY=", "", false),
        // 24 characters, a multiple of four, and `Y` can end an encoded
        // value. One `=` and no `+`.
        ("uppercase name", "SERVICE_ACCOUNT_API_KEY=", "", true),
        // 28 characters, and `s` can end an encoded value. One `=` and no
        // `+`.
        ("lowercase name", "backend_service_credentials=", "", true),
        // 24 characters. `2` cannot end an encoded value.
        ("camelCase name", "clientSecretAccessKeyV2=", "", true),
        // `s` can end an encoded value. 26 characters, not a multiple of
        // four.
        (
            "camelCase name of another length",
            "paymentGatewayCredentials=",
            "",
            true,
        ),
        // 8 characters, and `4` can end an encoded value. Shorter than 20
        // characters.
        ("short camelCase name", "apiKey4=", "", true),
        // 29 characters with the space, so the line is not one value.
        (
            "camelCase name and a space",
            "myCompanyBackendCredentials =",
            "",
            true,
        ),
    ] {
        let mut make = || {
            if padded {
                format!("{}Q=", values.base62(42))
            } else {
                values.base62(32)
            }
        };
        let template = format!("# settings\n{name}\n{indent}{{}}\nmode=1\n");
        let (text, secret) = draw(case, &mut make, &template);
        // The match starts at the name, at the start of line 2, and ends
        // with the value on line 3. The line break after the value is not
        // part of the match.
        let match_start = "# settings\n".len();
        let secret_start = match_start + name.len() + 1 + indent.len();
        let secret_end = secret_start + secret.len();
        // On a line after the first, the column is the position plus 1.
        let location = Location::new(2, 3, 2, indent.len() + secret.len() + 1).unwrap();
        assert_eq!(
            generic_finding(case, &text),
            (
                secret,
                FindingRange::Exact(ByteRange::new(match_start, secret_end).unwrap()),
                FindingRange::Exact(ByteRange::new(secret_start, secret_end).unwrap()),
                location,
            ),
            "{case}"
        );
        assert_eq!(
            findings(default_rules(), &text),
            findings(without_additions(), &text),
            "{case}"
        );
    }
}

#[test]
fn a_quoted_value_on_the_line_after_its_name_is_still_reported() {
    let mut values = Values(19);
    let (text, secret) = draw(
        "quoted",
        || values.base62(32),
        "# settings\nclient_secret =\n\"{}\"\nmode=1\n",
    );
    let (found, match_range, secret_range, location) = generic_finding("quoted", &text);
    assert_eq!(found, secret);
    // The value starts after the comment line, the name line and the quote.
    let start = "# settings\nclient_secret =\n\"".len();
    assert_eq!(
        secret_range,
        FindingRange::Exact(ByteRange::new(start, start + 32).unwrap())
    );
    // The match starts at the name and ends with the closing quote, one of
    // the delimiters of the rule.
    let name = "# settings\n".len();
    assert_eq!(
        match_range,
        FindingRange::Exact(ByteRange::new(name, start + 33).unwrap())
    );
    // On a line after the first, the column counts from the LF before the
    // line, so the closing quote, 34 bytes after that LF, is column 35.
    assert_eq!(location, Location::new(2, 3, 2, 35).unwrap());
}

/// The second line of a near miss, which the rule reports.
#[derive(Clone, Copy)]
enum Second {
    Padded,
    /// 43 characters and `=`, ending in `B`, which no encoder writes there.
    NotEncoderOutput,
    Unpadded,
    Assignment,
}

#[test]
fn lines_that_are_not_two_padded_base64_values_are_still_reported() {
    let mut values = Values(20);
    let mut names = Values(21);
    let two_lines = "<first>\n<value>\n";
    // Each first value holds a `+`, so the allowlist would apply to it as
    // one padded value of this length before one `=` that ends in this
    // character. Each case breaks one other condition.
    for (case, length, last, second, template) in [
        // The next line's own assignment is reported, with its value as
        // the secret.
        (
            "an assignment follows",
            43,
            'Q',
            Second::Assignment,
            "<first>\nSECRET_KEY=<value>\n",
        ),
        (
            "an unpadded value follows",
            43,
            'Q',
            Second::Unpadded,
            two_lines,
        ),
        (
            "the second value does not end as an encoder writes",
            43,
            'Q',
            Second::NotEncoderOutput,
            two_lines,
        ),
        (
            "a blank line between",
            43,
            'Q',
            Second::Padded,
            "<first>\n\n<value>\n",
        ),
        (
            "text before the first value",
            43,
            'Q',
            Second::Padded,
            "pkg-1.2.tar.gz <first>\n<value>\n",
        ),
        (
            "text after the second value",
            43,
            'Q',
            Second::Padded,
            "<first>\n<value> pkg-1.2.tar.gz\n",
        ),
        // 42 characters and one `=`: not a multiple of four.
        (
            "first value of another length",
            42,
            'Q',
            Second::Padded,
            two_lines,
        ),
        // 15 characters and one `=`: a multiple of four, under 20.
        ("short first value", 15, 'Q', Second::Padded, two_lines),
        // `R` follows `Q` in the alphabet, so its unused bits are not 0.
        (
            "the first value does not end as an encoder writes",
            43,
            'R',
            Second::Padded,
            two_lines,
        ),
    ] {
        let (text, secret) = draw_pair(
            case,
            || first_value(&mut names, PLAIN64, "Q+", "KeyZx7", length, last, "="),
            || match second {
                Second::Padded => padded_value(&mut values, BASE64, 43, "="),
                Second::NotEncoderOutput => format!("{}B=", values.base62(42)),
                Second::Unpadded => padded_value(&mut values, BASE64, 43, ""),
                Second::Assignment => values.base62(24),
            },
            template,
        );
        assert_pair_reported(case, &text, secret);
    }
    // First values without a `+`. A `+` in the second value, a `/`, or `-`
    // and `_` are not signs of a value.
    for (case, alphabet, head, plus_in_second) in [
        ("a plus only in the second value", PLAIN64, "Qw", true),
        ("a slash and no plus", PLAIN64, "Q/", false),
        (
            "a hyphen, an underscore and no plus",
            PLAIN64URL,
            "Q-_",
            false,
        ),
    ] {
        let (text, secret) = draw_pair(
            case,
            || first_value(&mut names, alphabet, head, "KeyZx7", 43, 'Q', "="),
            || {
                if plus_in_second {
                    format!("Q+{}Q=", values.base62(40))
                } else {
                    padded_value(&mut values, BASE64, 43, "=")
                }
            },
            two_lines,
        );
        assert_pair_reported(case, &text, secret);
    }
}

/// Is `line` one padded Base64 value by its form: characters of Base64 or
/// Base64url, one `=`, at least 20 characters and a multiple of four long,
/// and a last character that an encoder writes before one `=`?
fn reads_as_a_padded_value(line: &str) -> bool {
    let Some(body) = line.strip_suffix('=') else {
        return false;
    };
    line.len() >= 20
        && line.len().is_multiple_of(4)
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/-_".contains(&byte))
        && body
            .bytes()
            .last()
            .is_some_and(|byte| b"AEIMQUYcgkosw048".contains(&byte))
}

#[test]
fn a_mixed_case_name_with_digits_is_still_a_name() {
    // Each name line is one padded Base64 value by its form: with the
    // operator it is a multiple of four long and ends in a character that
    // an encoder writes before one `=`. Each name has a lowercase letter
    // next to an uppercase letter and one, two or three parts with digits.
    // None ends in `==` or holds a `+`, so the value alone on the next line
    // is reported: a padded value of 32 encoded bytes, and a padded value as
    // long as the name line.
    let mut values = Values(22);
    for name in [
        "paymentGatewayV2Credentials=",
        "x509Sha256TokenKeys=",
        "x509Sha256V2ApiKeys=",
        "aes256GcmSecretKeys=",
        "ed25519SigningKeyV4=",
        "k8sServiceAccountTokens=",
        "Service-Account-V2-Api-Keys=",
        "Oauth2_Client_Secret_Key_V4=",
    ] {
        assert!(reads_as_a_padded_value(name), "{name}");
        let template = format!("{name}\n{{}}\n");
        for length in [43, name.len() - 1] {
            let case = format!("{name}, value of {length} characters and the padding");
            let (text, secret) = draw(
                &case,
                || format!("{}Q=", values.base62(length - 1)),
                &template,
            );
            assert_pair_reported(&case, &text, secret);
        }
    }
    // Names of other lengths, which were never read as values.
    for name in [
        "x509Sha256Keys=",
        "apiKeyV2=",
        "hmacSha256SigningKeyBase64=",
    ] {
        assert!(!reads_as_a_padded_value(name), "{name}");
        let template = format!("{name}\n{{}}\n");
        let (text, secret) = draw(name, || format!("{}Q=", values.base62(42)), &template);
        assert_pair_reported(name, &text, secret);
    }
}

#[test]
fn a_mixed_case_name_of_letters_is_still_a_name() {
    // Each name is 27 characters with a lowercase letter next to an
    // uppercase letter and ends in `s`, so with the operator it is one
    // padded Base64 value by its form. It ends in one `=` and holds no `+`,
    // so the value alone on the next line is reported.
    let mut values = Values(25);
    for name in [
        "myCompanyBackendCredentials=",
        "MyCompanyBackendCredentials=",
        "Service-Account-Credentials=",
        "Third_Party_Crm_Credentials=",
    ] {
        let template = format!("{name}\n{{}}\n");
        let (text, secret) = draw(name, || format!("{}Q=", values.base62(42)), &template);
        assert_pair_reported(name, &text, secret);
    }
}

#[test]
fn a_name_with_an_acronym_before_eye_is_still_a_name() {
    // An acronym that ends in `K` before a word that starts with `Eye`
    // writes `KEye`, and a word that ends in `k` before it writes `kEye`.
    // Each name line is one padded Base64 value by its form. It ends in one
    // `=` and holds no `+`, so the value alone on the next line is
    // reported.
    let mut values = Values(29);
    for name in [
        "SDKEyeTrackerSecretKeys=",
        "JDKEyeballServiceTokens=",
        "sdkEyeTrackerSecretKeys=",
    ] {
        assert!(reads_as_a_padded_value(name), "{name}");
        let template = format!("{name}\n{{}}\n");
        let (text, secret) = draw(name, || format!("{}Q=", values.base62(42)), &template);
        assert_pair_reported(name, &text, secret);
    }
}

#[test]
fn a_name_that_joins_words_in_any_mix_of_cases_is_still_a_name() {
    // A name can join words and acronyms so that `key` comes out in any
    // mix of cases, as `checkEYSCredentials` and `NIKEyamlCredentials` do.
    // Each name line is one padded Base64 value by its form. It ends in one
    // `=` and holds no `+`, so the value alone on the next line is
    // reported: a padded value of 32 encoded bytes, and a padded value as
    // long as the name line.
    let mut values = Values(30);
    for name in [
        "checkEYSCredentials=",
        "bankEyreCredentials=",
        "NIKEyamlCredentials=",
        "mySDKEyreAccessKeys=",
        "ClientKeYubikeyKeys=",
        "mockEYApiAccessKeys=",
        "memberNetworkEYKeys=",
        "mTaskEyAccessTokens=",
        "kEyStoreSigningKeys=",
        "healthcheckEYAuthTokens=",
        "GKEyamlAccessTokens=",
        "ServiceAccountTokenKEys=",
        "backendSecretAccessKeYs=",
        "apiKEyForBackendCredentials=",
    ] {
        assert!(reads_as_a_padded_value(name), "{name}");
        let template = format!("{name}\n{{}}\n");
        for length in [43, name.len() - 1] {
            let case = format!("{name}, value of {length} characters and the padding");
            let (text, secret) = draw(
                &case,
                || format!("{}Q=", values.base62(length - 1)),
                &template,
            );
            assert_pair_reported(&case, &text, secret);
        }
    }
}

#[test]
fn a_name_with_a_plus_or_two_equals_signs_is_read_as_a_value() {
    // The known limits of the allowlist. Each line is one padded Base64
    // value by its form and has what the allowlist takes as the sign of a
    // value: a `+`, or `==` at the end, as in a comparison that continues
    // on the next line. With a padded Base64 value alone on the next line,
    // the value is not reported.
    let mut values = Values(25);
    for name in ["backend+service+credentials=", "backendSecretKeyConfig=="] {
        let template = format!("{name}\n{{}}\n");
        let (text, secret) = draw(name, || format!("{}Q=", values.base62(42)), &template);
        assert_pair_hidden(name, &text, secret);
        // The same line with a value that has no padding is reported.
        let case = format!("{name}, value without padding");
        let (text, secret) = draw(&case, || values.base62(40), &template);
        assert_pair_reported(&case, &text, secret);
    }
}

fn vendor_examples() -> [(&'static str, String); 11] {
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
        (
            "jwt",
            [
                "eyJhbG", "ciOiJI", "UzI1Ni", "IsInR5", "cCI6Ik", "pXVCJ9", ".eyJzd", "WIiOiI",
                "xMjM0N", "TY3ODk", "wIiwib", "mFtZSI", "6IkpvaG", "4gRG9lI", "iwiaWF0", "IjoxNT",
                "E2MjM5", "MDIyfQ", ".SflKx", "wRJSMe", "KKF2QT", "4fwpMe", "Jf36PO", "k6yJV_",
                "adQssw", "5c",
            ]
            .concat(),
        ),
        (
            "slack_webhook",
            format!(
                "https://hooks.slack.com/services/T{}/B{}/{}",
                "0".repeat(8),
                "0".repeat(8),
                "X".repeat(24)
            ),
        ),
        (
            "recaptcha_site",
            [
                "6LeIxA", "cTAAAA", "AJcZVR", "qyHh71", "UMIEGN", "Q_MXji", "ZKhI",
            ]
            .concat(),
        ),
        (
            "recaptcha_secret",
            [
                "6LeIxA", "cTAAAA", "AGG-vF", "I1TnRW", "xMZNFu", "ojJ4Wi", "fJWe",
            ]
            .concat(),
        ),
        (
            "aws_access_key_id",
            ["AKIAIO", "SFODNN", "7EXAMP", "LE"].concat(),
        ),
        (
            "aws_secret_access_key",
            [
                "wJalrX", "UtnFEM", "I/K7MD", "ENG/bP", "xRfiCY", "EXAMPL", "EKEY",
            ]
            .concat(),
        ),
    ]
}

#[test]
fn published_vendor_examples_are_hidden_from_every_rule() {
    for (case, example) in vendor_examples() {
        // The AWS rules have their own allowlist for the AWS examples, so
        // the curl rule is the one that reports them without the global one.
        let line = if case.starts_with("aws") {
            format!("curl -H \"Authorization: Bearer {example}\" https://api.invalid/v1")
        } else {
            format!("{case}_token = \"{example}\"")
        };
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
        if matches!(
            case,
            "slack" | "telegram" | "slack_webhook" | "aws_access_key_id" | "aws_secret_access_key"
        ) {
            // These examples have no rule that reports a changed copy, or
            // the changed copy still holds the marker of another allowlist.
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

/// Lines with a token of each rule of [`EXAMPLE_RULES`]. `{}` stands for the
/// part of the token after its prefix, which the case draws at run time.
fn example_forms() -> [(&'static str, &'static str, String); 8] {
    [
        (
            "stripe-access-token",
            "sk_live_",
            "STRIPE_KEY=\"{}\"".into(),
        ),
        ("github-pat", "ghp_", "GH_TOKEN=\"{}\"".into()),
        ("github-oauth", "gho_", "GH_TOKEN=\"{}\"".into()),
        ("github-app-token", "ghs_", "GH_TOKEN=\"{}\"".into()),
        ("github-refresh-token", "ghr_", "GH_TOKEN=\"{}\"".into()),
        (
            "github-fine-grained-pat",
            "github_pat_",
            "GH_TOKEN=\"{}\"".into(),
        ),
        // Prefixes that no token rule reads, so only the curl rule reports
        // the value.
        (
            "curl-auth-header",
            "acme_live_",
            "curl -H \"Authorization: Bearer {}\" https://api.invalid/v1".into(),
        ),
        (
            "curl-auth-header",
            "tok-",
            "curl -H \"Authorization: Bearer {}\" https://api.invalid/v1".into(),
        ),
    ]
}

/// The body length of a token with `prefix`, as its rule reads it.
fn body_length(prefix: &str) -> usize {
    match prefix {
        "github_pat_" => 82,
        "sk_live_" | "acme_live_" | "tok-" => 24,
        _ => 36,
    }
}

#[test]
fn tokens_marked_example_are_hidden_from_their_rules() {
    let mut values = Values(21);
    for (rule, prefix, template) in example_forms() {
        let length = body_length(prefix);
        let case = format!("{rule} {prefix}");
        assert_filtered(
            &case,
            || format!("{prefix}EXAMPLE{}", values.base62(length - 7)),
            &template,
            rule,
        );
        if rule != "curl-auth-header" {
            // The marker can be anywhere in a token of a provider prefix.
            assert_filtered(
                &case,
                || format!("{prefix}{}EXAMPLE", values.base62(length - 7)),
                &template,
                rule,
            );
        }
    }
}

#[test]
fn tokens_without_the_upper_case_marker_are_still_reported() {
    let mut values = Values(22);
    for (rule, prefix, template) in example_forms() {
        let length = body_length(prefix);
        let case = format!("{rule} {prefix}");
        for marker in ["example", "Example", "EXAMPLF", ""] {
            let (line, secret) = draw(
                &case,
                || format!("{prefix}{marker}{}", values.base62(length - marker.len())),
                &template,
            );
            let shown = findings(default_rules(), &line);
            assert!(
                shown.contains(&(rule.to_owned(), secret)),
                "{case}: the default rules must still report the token"
            );
            assert_eq!(shown, findings(without_additions(), &line), "{case}");
        }
    }
}

#[test]
fn a_curl_credential_with_example_after_other_text_is_still_reported() {
    let mut values = Values(23);
    let template = "curl -H \"Authorization: Bearer {}\" https://api.invalid/v1";
    // The curl allowlist needs a lower-case provider prefix, or `SG.`, right
    // before the marker, so these values stay findings.
    let (line, secret) = draw(
        "curl marker after other text",
        || format!("Qz7{}EXAMPLE{}", values.base62(6), values.base62(8)),
        template,
    );
    assert!(findings(default_rules(), &line).contains(&("curl-auth-header".to_owned(), secret)));
    let (line, secret) = draw(
        "curl uppercase prefix",
        || format!("SK_LIVE_EXAMPLE{}", values.base62(20)),
        template,
    );
    assert!(findings(default_rules(), &line).contains(&("curl-auth-header".to_owned(), secret)));
}
