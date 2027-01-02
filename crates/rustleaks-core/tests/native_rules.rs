//! Cases for the rules in rustleaks-extra-v1.toml.
#![forbid(unsafe_code)]

use base64::Engine as _;
use rustleaks_core::config::{ConfigLoader, RawConfig};
use rustleaks_core::model::{ByteRange, Finding, FindingRange, Fragment, Location, ScanOptions};
use rustleaks_core::{Engine, ScanControl};

#[allow(dead_code, reason = "`positives` serves the all-rules precedence test")]
#[path = "support/extra_rule_cases.rs"]
mod extra_rule_cases;
use extra_rule_cases::{
    KEY, MONGODB_URIS, azure_fields, basic_credentials, command_password, curl_commands,
};

const PACK: &str = rustleaks_core::config::EXTRA_RULES_V1;

/// The rule file as an ordinary configuration. The ordinary loader rejects
/// the rule file fields `overlaps` and `joins` as unknown keys, and the
/// byte regex and predicate of the Basic rule, so these are left out.
fn ordinary_pack() -> String {
    let mut value: toml::Value = toml::from_str(PACK).unwrap();
    let table = value.as_table_mut().unwrap();
    table.remove("overlaps");
    table.remove("joins");
    table["rules"].as_array_mut().unwrap().retain(|rule| {
        let rule = rule.as_table().unwrap();
        rule["regex"].is_str()
            && !["required", "predicate", "skipReport"]
                .iter()
                .any(|key| rule.contains_key(*key))
    });
    toml::to_string(&value).unwrap()
}

fn engine() -> Engine {
    Engine::new(ConfigLoader::new().load_toml(&ordinary_pack()).unwrap()).unwrap()
}

fn scan(engine: &Engine, bytes: &[u8]) -> Vec<Finding> {
    let outcome = engine.scan_fragment(
        &Fragment::builder(bytes).start_line(1).build(),
        &ScanOptions::default(),
    );
    assert!(outcome.is_complete());
    outcome.findings().to_vec()
}

fn assert_secret(finding: &Finding, input: &[u8], expected: &[u8], rule: &str) {
    let offset = input
        .windows(expected.len())
        .position(|value| value == expected)
        .unwrap();
    assert_eq!(finding.rule_id().as_bytes(), rule.as_bytes());
    assert_eq!(finding.secret().as_bytes(), expected);
    assert_eq!(
        finding.secret_range(),
        FindingRange::Exact(ByteRange::new(offset, offset + expected.len()).unwrap())
    );
    assert_eq!(finding.location().start_line(), 1);
    assert_eq!(finding.location().end_line(), 1);
}

#[test]
fn azure_field_order_preserves_only_the_key_capture() {
    let engine = engine();
    for (rule, fields) in azure_fields() {
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let input = format!(
                "{};{};{}",
                fields[order[0]], fields[order[1]], fields[order[2]]
            );
            let findings = scan(&engine, input.as_bytes());
            assert_eq!(findings.len(), 1, "rule {rule}, order {order:?}");
            assert_secret(&findings[0], input.as_bytes(), KEY.as_bytes(), rule);
            assert_eq!(findings[0].match_text().as_bytes(), input.as_bytes());
            assert_eq!(
                findings[0].location(),
                Location::new(1, 1, 1, input.len()).unwrap()
            );
        }
    }
}

#[test]
fn mongodb_extracts_password_without_user_or_host_and_retains_percent_bytes() {
    let engine = engine();
    for (uri, password) in MONGODB_URIS {
        let findings = scan(&engine, uri.as_bytes());
        assert_eq!(findings.len(), 1);
        assert_secret(
            &findings[0],
            uri.as_bytes(),
            password.as_bytes(),
            "rustleaks.mongodb-password",
        );
        assert_eq!(findings[0].match_text().as_bytes(), uri.as_bytes());
        assert_eq!(
            findings[0].location(),
            Location::new(1, 1, 1, uri.len()).unwrap()
        );
    }
}

#[test]
fn pack_rejects_context_and_boundary_near_misses() {
    let engine = engine();
    for value in [
        format!(
            "Endpoint=sb://synthetic.example.invalid/;SharedAccessKeyName=policy;SharedAccessKey={KEY}"
        ),
        format!(
            "Endpoint=sb://synthetic.servicebus.windows.net/;SharedAccessKeyName=policy;SharedAccessKey={KEY}A"
        ),
        format!("Endpoint=sb://synthetic.servicebus.windows.net/;SharedAccessKey={KEY}"),
        format!("Endpoint=https://synthetic.example.invalid;Id=synthetic;Secret={KEY}"),
        format!("Endpoint=https://synthetic.azconfig.io;Id=;Secret={KEY}"),
        format!("Endpoint=https://synthetic.azconfig.io;Id=synthetic;Secret={KEY}_"),
        "mongodb://synthetic:@db.example.invalid/".into(),
        "mongodb://synthetic:bad%ZZ@db.example.invalid/".into(),
        "mongodb://synthetic:raw@at@db.example.invalid/".into(),
        "mongodb://synthetic:raw:colon@db.example.invalid/".into(),
        "mongodb+srv://synthetic:placeholder@db.example.invalid:27017/".into(),
        "mongodb+srv://synthetic:placeholder@one.example.invalid,two.example.invalid/".into(),
        "mongodb://${USER}:${PASSWORD}@db.example.invalid/".into(),
        "mongodb+srv://<user>:<password>@cluster.example.invalid/".into(),
    ] {
        assert!(scan(&engine, value.as_bytes()).is_empty());
    }
}

#[test]
fn invalid_bytes_keep_ranges_and_decoded_findings_have_no_ranges() {
    let engine = engine();
    let uri = b"mongodb://synthetic:m7!@db.example.invalid/";
    let input = [b"\xff\0\"".as_slice(), uri, b"\"\xfe"].concat();
    let findings = scan(&engine, &input);
    assert_eq!(findings.len(), 1);
    assert_secret(&findings[0], &input, b"m7!", "rustleaks.mongodb-password");
    let encoded: Vec<u8> = uri
        .iter()
        .flat_map(|byte| format!("%{byte:02X}").into_bytes())
        .collect();
    let outcome = engine.scan_fragment(
        &Fragment::new(encoded),
        &ScanOptions::builder().decode_depth(1).build(),
    );
    assert!(outcome.is_complete());
    assert_eq!(outcome.findings().len(), 1);
    assert_eq!(outcome.findings()[0].secret().as_bytes(), b"m7!");
    assert_eq!(
        outcome.findings()[0].secret_range(),
        FindingRange::Unavailable
    );
    assert_eq!(
        outcome.findings()[0].match_range(),
        FindingRange::Unavailable
    );
}

#[test]
fn explicit_rule_and_global_allowlists_apply_without_default_mutation() {
    for (rule, text, secret) in [
        (
            "rustleaks.mongodb-password",
            "mongodb://synthetic:m7!@db.example.invalid/".to_owned(),
            "m7!",
        ),
        (
            "rustleaks.azure-servicebus-key",
            format!(
                "Endpoint=sb://synthetic.servicebus.windows.net/;SharedAccessKeyName=synthetic;SharedAccessKey={KEY}"
            ),
            KEY,
        ),
        (
            "rustleaks.azure-app-configuration-key",
            format!("Endpoint=https://synthetic.azconfig.io;Id=synthetic;Secret={KEY}"),
            KEY,
        ),
    ] {
        for global in [false, true] {
            for (condition_kind, condition) in [
                ("stopwords", format!("stopwords = ['{secret}']")),
                ("regexes", format!("regexes = ['^{secret}$']")),
                ("paths", "paths = ['^allowed[.]conf$']".into()),
                ("commits", "commits = ['synthetic-commit']".into()),
            ] {
                let mut raw: RawConfig = toml::from_str(&ordinary_pack()).unwrap();
                if global {
                    let entry = format!("[[allowlists]]\nregexTarget = 'secret'\n{condition}\n");
                    let extra: RawConfig = toml::from_str(&entry).unwrap();
                    raw.allowlists = extra.allowlists;
                } else {
                    let entry = format!(
                        "[[rules]]\nid = 'allowlist-source'\n[[rules.allowlists]]\nregexTarget = 'secret'\n{condition}\n"
                    );
                    let extra: RawConfig = toml::from_str(&entry).unwrap();
                    raw.rules
                        .iter_mut()
                        .find(|value| value.id == rule)
                        .unwrap()
                        .allowlists = extra.rules[0].allowlists.clone();
                }
                let engine = Engine::new(ConfigLoader::new().compile(raw).unwrap()).unwrap();
                let fragment = Fragment::builder(text.as_bytes())
                    .file_path("allowed.conf")
                    .commit("synthetic-commit")
                    .build();
                assert!(
                    engine
                        .scan_fragment(&fragment, &ScanOptions::default())
                        .findings()
                        .is_empty(),
                    "{rule}: {condition_kind}, global={global}"
                );
            }
        }
    }
}

#[test]
fn targeted_global_allowlist_does_not_suppress_other_native_rules() {
    let input = format!(
        "Endpoint=sb://synthetic.servicebus.windows.net/;SharedAccessKeyName=synthetic;SharedAccessKey={KEY}\nmongodb://synthetic:m7!@db.example.invalid/"
    );
    let mut raw: RawConfig = toml::from_str(&ordinary_pack()).unwrap();
    let extra: RawConfig = toml::from_str("[[allowlists]]\ntargetRules = ['rustleaks.azure-servicebus-key']\npaths = ['^allowed[.]conf$']\n").unwrap();
    raw.allowlists = extra.allowlists;
    let engine = Engine::new(ConfigLoader::new().compile(raw).unwrap()).unwrap();
    let fragment = Fragment::builder(input.into_bytes())
        .file_path("allowed.conf")
        .build();
    let outcome = engine.scan_fragment(&fragment, &ScanOptions::default());
    assert!(outcome.is_complete());
    assert_eq!(outcome.findings().len(), 1);
    assert_eq!(
        outcome.findings()[0].rule_id().as_bytes(),
        b"rustleaks.mongodb-password"
    );
}

#[test]
fn the_default_rules_alone_miss_what_the_extra_rules_find() {
    let fragment = Fragment::new(b"mongodb://synthetic:m7!@db.example.invalid/".as_slice());
    let default = Engine::new(
        ConfigLoader::new()
            .with_default_config(rustleaks_core::config::GITLEAKS_RULES)
            .load_default()
            .unwrap(),
    )
    .unwrap();
    assert!(
        default
            .scan_fragment(&fragment, &ScanOptions::default())
            .findings()
            .is_empty()
    );
    // The default rules, with their global allowlists, and then the rules of
    // the extra rule file, as the built-in rules compose them.
    let extra: toml::Value = toml::from_str(PACK).unwrap();
    let ids = default
        .config()
        .ordered_rule_ids()
        .iter()
        .map(String::as_str)
        .chain(
            extra["rules"]
                .as_array()
                .unwrap()
                .iter()
                .map(|rule| rule["id"].as_str().unwrap()),
        )
        .collect::<Vec<_>>();
    let composed = ConfigLoader::new()
        .load_default()
        .unwrap()
        .select_rules(ids)
        .unwrap();
    assert_eq!(composed.allowlists(), default.config().allowlists());
    let findings = Engine::new(composed)
        .unwrap()
        .scan_fragment_controlled(
            &fragment,
            &ScanOptions::default(),
            &ScanControl::unlimited(),
        )
        .findings()
        .to_vec();
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].rule_id().as_bytes(),
        b"rustleaks.mongodb-password"
    );
}

const CURL_GITLEAKS: &str = "curl-auth-user";
const CURL_COMMAND: &str = "rustleaks.curl-auth-user-command";

/// The rule IDs and exact secret ranges of the findings of `curl-auth-user`
/// and the command rule, which are selected together so that their overlap
/// applies.
fn curl_findings(input: &str, depth: usize) -> Vec<(String, FindingRange)> {
    let config = ConfigLoader::new()
        .load_default()
        .unwrap()
        .select_rules([CURL_GITLEAKS, CURL_COMMAND])
        .unwrap();
    let outcome = Engine::new(config).unwrap().scan_fragment(
        &Fragment::new(input.as_bytes()),
        &ScanOptions::builder().decode_depth(depth).build(),
    );
    assert!(outcome.is_complete());
    outcome
        .findings()
        .iter()
        .map(|finding| {
            (
                String::from_utf8(finding.rule_id().as_bytes().to_vec()).unwrap(),
                finding.secret_range(),
            )
        })
        .collect()
}

/// The exact range of the first place of `value` in `input`.
fn place(input: &str, value: &str) -> FindingRange {
    let start = input.find(value).unwrap();
    FindingRange::Exact(ByteRange::new(start, start + value.len()).unwrap())
}

#[test]
fn curl_command_rule_reports_each_command_once() {
    let (two, first, second) = curl_commands();
    // The default rule's match runs from the first command to the last
    // `-u`, so the command rule reports the first credential.
    assert_eq!(
        curl_findings(&two, 0),
        [
            (CURL_GITLEAKS.to_owned(), place(&two, &second)),
            (CURL_COMMAND.to_owned(), place(&two, &first)),
        ]
    );
    // On two lines the default rule reports both; the overlap drops the
    // command rule's findings at the same bytes.
    let lines = format!("curl -u {first} https://a.invalid\ncurl --user {second}\n");
    assert_eq!(
        curl_findings(&lines, 0),
        [
            (CURL_GITLEAKS.to_owned(), place(&lines, &first)),
            (CURL_GITLEAKS.to_owned(), place(&lines, &second)),
        ]
    );
    // `curl` inside a longer word does not start a command, and within one
    // command both rules report the last `-u`.
    for input in [
        format!("curl -A libcurl/8 -u {first} https://a.invalid\n"),
        format!("curl -u {second} -u {first} https://a.invalid\n"),
    ] {
        assert_eq!(
            curl_findings(&input, 0),
            [(CURL_GITLEAKS.to_owned(), place(&input, &first))]
        );
    }
    // The word `curl` inside an earlier credential ends the command rule's
    // match there; the default rule still reports the last `-u`.
    let inner = ["admin", ":curl"].concat();
    let word = format!("curl -u {inner} -u {first} https://a.invalid\n");
    assert_eq!(
        curl_findings(&word, 0),
        [
            (CURL_GITLEAKS.to_owned(), place(&word, &first)),
            (CURL_COMMAND.to_owned(), place(&word, &inner)),
        ]
    );
    // In decoded text no finding has an exact range. Both findings hold the
    // same credential at overlapping locations, so the overlap drops the
    // command rule's finding there too.
    let encoded = base64::engine::general_purpose::STANDARD
        .encode(format!("curl -u {first} https://a.invalid"));
    assert_eq!(
        curl_findings(&encoded, 1),
        [(CURL_GITLEAKS.to_owned(), FindingRange::Unavailable)]
    );
    // Near miss: `-u` without a curl command.
    assert!(curl_findings(&format!("wget -u {first} https://a.invalid\n"), 0).is_empty());
}

/// The command rule's match stays inside one curl command, so a `-u` of
/// another command between two curl commands is not a curl credential. In
/// each input the first curl command has no `-u`: only the later curl
/// credential is reported, by `curl-auth-user`, whose match runs to the last
/// `-u`.
#[test]
fn curl_command_rule_does_not_report_the_option_of_another_command() {
    let (_, first, second) = curl_commands();
    // A user and group, as `docker run -u` takes them.
    let group = ["appuser", ":appgroup"].concat();
    let later = |input: &str| [(CURL_GITLEAKS.to_owned(), place(input, &second))];
    // `;`, `|`, `||`, `&&`, `&` and a line break (LF, CRLF or CR) end a
    // command.
    for separator in [" ; ", " | ", " || ", " && ", " & ", "\n", "\r\n", "\r"] {
        let input = format!(
            "curl https://a.invalid{separator}docker run -u {group} image{separator}curl -u {second} https://b.invalid\n"
        );
        assert_eq!(curl_findings(&input, 0), later(&input), "{separator:?}");
    }
    for input in [
        // The end of a command substitution.
        format!(
            "echo $(curl -s https://a.invalid) -u {group} ; curl -u {second} https://b.invalid\n"
        ),
        // The other command continues over a line break.
        format!(
            "curl https://a.invalid\ndocker run \\\n  -u {group} image\ncurl -u {second} https://b.invalid\n"
        ),
        // Items of a YAML list: `- ` does not start an option.
        format!(
            "- curl https://a.invalid\n- docker run -u {group} image\n- curl -u {second} https://b.invalid\n"
        ),
        // A backtick ends a command: inline code in Markdown, and a
        // command substitution.
        format!(
            "Run `curl https://a.invalid` then `docker run -u {group} image` and `curl -u {second} https://b.invalid`\n"
        ),
        format!(
            "docker run -e T=`curl -s https://a.invalid` -u {group} image && curl -u {second} https://b.invalid\n"
        ),
        // A backtick right after other text at a line end closes a command
        // substitution or inline code. It does not continue the line.
        format!(
            "T=`curl -s https://a.invalid`\ndocker run -u {group} image\ncurl -u {second} https://b.invalid\n"
        ),
        format!(
            "1. Use `curl https://a.invalid`\r\n   then docker run -u {group} image\r\n2. `curl -u {second} https://b.invalid`\n"
        ),
        // So does a caret without a space before it.
        format!(
            "curl https://a.invalid/x^\ndocker run -u {group} image\ncurl -u {second} https://b.invalid\n"
        ),
    ] {
        assert_eq!(curl_findings(&input, 0), later(&input), "{input:?}");
    }
    // With a credential on both curl commands, each is reported once and
    // the pair of the other command is not.
    let both = format!(
        "curl -u {first} https://a.invalid && docker run -u {group} image && curl -u {second} https://b.invalid\n"
    );
    assert_eq!(
        curl_findings(&both, 0),
        [
            (CURL_GITLEAKS.to_owned(), place(&both, &second)),
            (CURL_COMMAND.to_owned(), place(&both, &first)),
        ]
    );
    // When the later curl credential is a placeholder that both rules
    // exclude, nothing is reported.
    let placeholder = ["worker", ":password"].concat();
    let input = format!(
        "curl https://a.invalid && docker run -u {group} image && curl -u {placeholder} https://b.invalid\n"
    );
    assert!(curl_findings(&input, 0).is_empty());
}

/// Quoted text, an escaped character and a continued line belong to the
/// command. Each input has `-u` after such text in the first of two curl
/// commands, so the command rule reports the first credential and
/// `curl-auth-user` the second.
#[test]
fn curl_command_rule_follows_one_command_over_quotes_and_line_breaks() {
    let (_, first, second) = curl_commands();
    for before in [
        // `;`, `|` and `&` inside quotes.
        " -H \"Accept: a/b;q=0.9\" ",
        " \"https://a.invalid/?x=1&&y=2\" ",
        " -d 'x|y;z&w' ",
        // A backslash and the character after it are text: an escaped
        // quote and an escaped separator.
        " -H \\\"X-Id: 7\\\" ",
        " https://a.invalid/x\\;y ",
        // A backslash before the line break, with LF and with CRLF.
        " https://a.invalid \\\n  -H \"X-Id: 7\" \\\n  ",
        " https://a.invalid \\\r\n  ",
        // A backslash before a lone CR.
        " https://a.invalid \\\r  ",
        // A next line that starts with an option, without a backslash.
        " https://a.invalid\n  -H \"X-Id: 7\"\n  ",
        // A cmd caret and a PowerShell backtick after a space, before the
        // line break, also before a next line that does not start with an
        // option.
        " ^\r\n  https://a.invalid ^\r\n  ",
        " `\n  https://a.invalid `\n  ",
    ] {
        let input = format!(
            "curl{before}-u {first} https://a.invalid && curl -u {second} https://b.invalid\n"
        );
        assert_eq!(
            curl_findings(&input, 0),
            [
                (CURL_GITLEAKS.to_owned(), place(&input, &second)),
                (CURL_COMMAND.to_owned(), place(&input, &first)),
            ],
            "{before:?}"
        );
    }
    // When `-u` is the first text of the next line, `curl-auth-user` takes
    // the line break as the whitespace before it and reports the first
    // credential too, so the overlap drops the command rule's finding.
    for before in [" https://a.invalid \\\n", " https://a.invalid\n"] {
        let input = format!(
            "curl{before}-u {first} https://a.invalid && curl -u {second} https://b.invalid\n"
        );
        assert_eq!(
            curl_findings(&input, 0),
            [
                (CURL_GITLEAKS.to_owned(), place(&input, &first)),
                (CURL_GITLEAKS.to_owned(), place(&input, &second)),
            ],
            "{before:?}"
        );
    }
    // A quoted credential is reported with its quotes.
    let double = format!("\"{first}\"");
    let single = format!("'{second}'");
    let quoted =
        format!("curl -u {double} https://a.invalid && curl --user {single} https://b.invalid\n");
    assert_eq!(
        curl_findings(&quoted, 0),
        [
            (CURL_GITLEAKS.to_owned(), place(&quoted, &single)),
            (CURL_COMMAND.to_owned(), place(&quoted, &double)),
        ]
    );
    // The command can continue over 5 line breaks, and `-u` can start the
    // line after them. One more continued line is outside the rule, as it
    // is outside `curl-auth-user`.
    let lines = |count: usize| {
        let options = " \\\n  -H a".repeat(count);
        format!("curl https://a.invalid{options} \\\n  -u {first}\n")
    };
    assert_eq!(
        curl_findings(&lines(5), 0),
        [(CURL_COMMAND.to_owned(), place(&lines(5), &first))]
    );
    assert!(curl_findings(&lines(6), 0).is_empty());
}

/// Text that the command rule does not follow is left to `curl-auth-user`,
/// which still reports the last `-u`: an `&` outside quotes, a quote that
/// does not close on its line, and a quoted value over several lines.
#[test]
fn curl_auth_user_still_reports_what_the_command_rule_leaves() {
    let (_, first, second) = curl_commands();
    // A limit of the command rule, not a goal: with such text before the
    // `-u` of the first of two commands, only the later credential is
    // reported, as by `curl-auth-user` alone.
    let two = format!(
        "curl https://a.invalid/?x=1&y=2 -u {first} && curl -u {second} https://b.invalid\n"
    );
    assert_eq!(
        curl_findings(&two, 0),
        [(CURL_GITLEAKS.to_owned(), place(&two, &second))]
    );
    for input in [
        format!("curl https://a.invalid/?x=1&y=2 -u {first}\n"),
        format!("curl https://a.invalid/it's -u {first}\n"),
        format!("curl https://a.invalid -d '{{\n  \"x\": 1\n}}' -u {first}\n"),
    ] {
        assert_eq!(
            curl_findings(&input, 0),
            [(CURL_GITLEAKS.to_owned(), place(&input, &first))],
            "{input:?}"
        );
    }
}

/// The exact secret ranges of the findings of one curl rule alone, for the
/// credential `credential` after `curl -u`.
fn curl_rule_ranges(rule: &str, credential: &str) -> (String, Vec<FindingRange>) {
    let input = format!("curl -u {credential} https://api.example.test/\n");
    let config = ConfigLoader::new()
        .load_default()
        .unwrap()
        .select_rules([rule])
        .unwrap();
    let outcome = Engine::new(config)
        .unwrap()
        .scan_fragment(&Fragment::new(input.as_bytes()), &ScanOptions::default());
    assert!(outcome.is_complete());
    let ranges = outcome
        .findings()
        .iter()
        .map(Finding::secret_range)
        .collect();
    (input, ranges)
}

/// Shannon entropy of the characters of `text`, as the rules' entropy check
/// counts it.
fn shannon(text: &str) -> f64 {
    let mut counts = std::collections::BTreeMap::new();
    for character in text.chars() {
        *counts.entry(character).or_insert(0_u32) += 1;
    }
    let length = f64::from(u32::try_from(text.chars().count()).unwrap());
    counts
        .values()
        .map(|&count| {
            let frequency = f64::from(count) / length;
            -frequency * frequency.log2()
        })
        .sum()
}

/// The placeholder allowlists of both curl rules hide a credential only when
/// its whole password is a placeholder. A password that only starts with a
/// placeholder word, `x`, `*`, a bracket or a variable is reported.
#[test]
fn curl_placeholder_allowlists_hide_only_whole_placeholders() {
    let reported = [
        // A listed word with more text after it.
        "admin:changeitQ7m2Z9v4",
        "admin:changemeQ7m2Z9v4",
        "admin:passQ7m2Z9v4L1c8",
        "admin:passwdQ7m2Z9v4",
        "admin:password123",
        "admin:pwdQ7m2Z9v4L1c8",
        "admin:testQ7m2Z9v4L1c8",
        "admin:testing",
        "admin:tokenQ7m2Z9v4L1c8",
        // The words are case sensitive.
        "admin:Tokenq7m2Z9v4L1c8",
        "admin:PASSWORD",
        // `x` or `*` with more text after it, also after a later `:`.
        "admin:xQ7m2Z9v4L1c8Hk",
        "admin:xxxx1234",
        "admin:xylophoneQ7m2Z9",
        "\"admin:**Q7m2Z9v4L1c8\"",
        "\"admin:Q7m2:tokenZ9v4L1c8\"",
        "\"admin:Q7m2:xZ9v4L1c8\"",
        // A bracketed placeholder with more text after it.
        "'admin:[Q7m2]Z9v4L1c8'",
        // A variable with more text after it.
        "'admin:$HOME/Q7m2Z9v4'",
        "admin:$5Q7m2Z9v4",
        "\"admin:${HOME}Q7m2Z9v4\"",
        // `x-oauth-basic` after a user that is not a variable: the user can
        // be a token.
        "Q7m2Z9v4L1c8R5s0:x-oauth-basic",
        // A quote after `:` is not a placeholder password.
        "\"admin\":\"password\"",
        "\"admin\":\"changeit\"",
    ];
    let hidden = [
        "admin:changeit",
        "admin:changeme",
        "admin:pass",
        "admin:passwd",
        "admin:password",
        "admin:pwd",
        "admin:test",
        "admin:token",
        "\"admin:password\"",
        "'admin:pwd'",
        // Masks: runs of `x` or `*`, also joined by `-`, `.` or `_`.
        "admin:x",
        "admin:xxxxxxxx",
        "admin:xxxx-xxxx",
        "admin:xx.xx_xx",
        "\"admin:********\"",
        "\"admin:**-**\"",
        "\"admin:x*x*\"",
        "'admin:[password]'",
        // One shell variable as the password.
        "admin:$1",
        "admin:$12",
        "admin:$PASSWORD",
        "admin:${PASSWORD}",
        "admin:${1}",
        "\"$USER\":\"$PASS\"",
        // A variable user with `x-oauth-basic`, also a positional one.
        "$GITHUB_TOKEN:x-oauth-basic",
        "\"${GITHUB_TOKEN}:x-oauth-basic\"",
        "\"$GITHUB_TOKEN\":x-oauth-basic",
        "$1:x-oauth-basic",
        "\"${1}:x-oauth-basic\"",
        "\"$12\":x-oauth-basic",
    ];
    for rule in [CURL_GITLEAKS, CURL_COMMAND] {
        for credential in reported {
            let (input, ranges) = curl_rule_ranges(rule, credential);
            assert_eq!(ranges, [place(&input, credential)], "{rule} {credential}");
        }
        for credential in hidden {
            // Above the entropy floor of 2, so only an allowlist hides it.
            assert!(shannon(credential) > 2.0, "{credential}");
            let (_, ranges) = curl_rule_ranges(rule, credential);
            assert!(ranges.is_empty(), "{rule} {credential}");
        }
    }
}

/// Checks that two values are equal without printing them, since they can
/// hold synthetic secrets. The message names only the case.
macro_rules! assert_same {
    ($left:expr, $right:expr, $($message:tt)+) => {{
        let same = $left == $right;
        assert!(same, $($message)+);
    }};
}

const XML_ELEMENT: &str = "rustleaks.generic-xml-element";
const XML_ATTRIBUTE: &str = "rustleaks.generic-xml-attribute";

/// A synthetic value with Shannon entropy above 3.5 and no stopword.
fn xml_value() -> String {
    ["Tq8v", "Lm2R", "k4pX", "w9Zb", "7Nc3"].concat()
}

/// The rule, secret, secret range and match range of each finding.
fn xml_findings(input: &str) -> Vec<(String, String, FindingRange, FindingRange)> {
    scan(&engine(), input.as_bytes())
        .iter()
        .map(|finding| {
            (
                String::from_utf8(finding.rule_id().as_bytes().to_vec()).unwrap(),
                String::from_utf8(finding.secret().as_bytes().to_vec()).unwrap(),
                finding.secret_range(),
                finding.match_range(),
            )
        })
        .collect()
}

fn range(start: usize, end: usize) -> FindingRange {
    FindingRange::Exact(ByteRange::new(start, end).unwrap())
}

#[test]
fn xml_element_rule_reports_one_line_elements_named_with_a_keyword() {
    let value = xml_value();
    // (text before the element, opening tag, closing tag). The match runs
    // from the `<` of the opening tag to the `>` of the closing tag.
    for (case, (before, open, close)) in [
        ("<config>\n  ", "<apiKey>", "</apiKey>"),
        ("", "<password>", "</password>"),
        ("", "<client_secret>", "</client_secret>"),
        ("", "<ns:clientSecret>", "</ns:clientSecret>"),
        ("  ", "<secret encrypted=\"false\">", "</secret>"),
        ("", "<apiKey> ", "</apiKey>"),
        ("", "<string name=\"google_api_key\">", "</string>"),
        ("", "<entry key='password'>", "</entry>"),
        (
            "",
            "<setting name=\"AuthToken\" serializeAs=\"String\">",
            "</setting>",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let input = format!("{before}{open}{value}{close}\n");
        let start = before.len();
        let secret_start = start + open.len();
        let end = secret_start + value.len() + close.len();
        assert_same!(
            xml_findings(&input),
            [(
                XML_ELEMENT.to_owned(),
                value.clone(),
                range(secret_start, secret_start + value.len()),
                range(start, end),
            )],
            "case {case}"
        );
    }
    let digits = "4711";
    for (case, input) in [
        // Placeholders: letters only, a stopword, low entropy.
        "<apiKey>YOUR_API_KEY</apiKey>".to_owned(),
        format!("<apiKey>your-api-key-{digits}</apiKey>"),
        format!("<apiKey>example{value}</apiKey>"),
        "<password>changeme123</password>".to_owned(),
        // The plist key element, and names that are not secret names.
        format!("<key>{value}</key>"),
        format!("<keyId>{value}</keyId>"),
        format!("<apiVersion>{value}</apiVersion>"),
        format!("<string name=\"api_key_name\">{value}</string>"),
        format!("<string name=\"oauth_client_id\">{value}</string>"),
        // No keyword in the name or in a name or key attribute.
        format!("<title>{value}</title>"),
        format!("<span class=\"token\">{value}</span>"),
        // A space before the closing tag, where `generic-api-key` reads the
        // value, and an element over three lines.
        format!("<apiKey>{value} </apiKey>"),
        format!("<apiKey>\n  {value}\n</apiKey>"),
        // No closing tag after the value.
        format!("<apiKey>{value}<br/>"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_same!(xml_findings(&input), [], "case {case}");
    }
}

#[test]
fn xml_attribute_rule_reports_the_value_of_a_key_or_name_with_a_keyword() {
    let value = xml_value();
    for (case, (before, after)) in [
        ("<add key=\"ApiKey\" value=\"", "\" />"),
        ("  <add key='ApiToken' value='", "'/>"),
        ("<property name=\"apiSecret\" value=\"", "\"/>"),
        (
            "<add key=\"Stripe:SecretKey\" serializeAs=\"String\" value=\"",
            "\" />",
        ),
        ("<param name=\"db.password\"  value=\"", "\">"),
    ]
    .into_iter()
    .enumerate()
    {
        let input = format!("{before}{value}{after}\n");
        let start = before.find('<').unwrap();
        let secret_start = before.len();
        let secret_end = secret_start + value.len();
        assert_same!(
            xml_findings(&input),
            [(
                XML_ATTRIBUTE.to_owned(),
                value.clone(),
                range(secret_start, secret_end),
                range(start, secret_end + 1),
            )],
            "case {case}"
        );
    }
    for (case, input) in [
        format!("<add key=\"Title\" value=\"{value}\" />"),
        format!("<add key=\"KeyVaultName\" value=\"{value}\" />"),
        format!("<add key=\"OauthClientId\" value=\"{value}\" />"),
        format!("<input name=\"authenticity_token\" type=\"hidden\" value=\"{value}\"/>"),
        format!("<input type=\"hidden\" name=\"_token\" value=\"{value}\">"),
        "<add key=\"ApiKey\" value=\"${API_KEY}\" />".to_owned(),
        "<add key=\"ApiKey\" value=\"YOUR_API_KEY\" />".to_owned(),
        // The value attribute on another line, and before the key.
        format!("<add key=\"ApiKey\"\n     value=\"{value}\" />"),
        format!("<add value=\"{value}\" key=\"ApiKey\" />"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_same!(xml_findings(&input), [], "case {case}");
    }
}

/// The findings of all built-in rules, as rule ID and exact secret range.
fn builtin_findings(input: &str) -> Vec<(String, FindingRange)> {
    static ENGINE: std::sync::OnceLock<Engine> = std::sync::OnceLock::new();
    let engine =
        ENGINE.get_or_init(|| Engine::new(ConfigLoader::new().load_default().unwrap()).unwrap());
    let outcome = engine.scan_fragment(&Fragment::new(input.as_bytes()), &ScanOptions::default());
    assert!(outcome.is_complete());
    outcome
        .findings()
        .iter()
        .map(|finding| {
            (
                String::from_utf8(finding.rule_id().as_bytes().to_vec()).unwrap(),
                finding.secret_range(),
            )
        })
        .collect()
}

const MYSQL: &str = "rustleaks.mysql-password-command";
const VARIABLE: &str = "rustleaks.database-password-variable";
const REDIS: &str = "rustleaks.redis-cli-password-command";
const SSHPASS: &str = "rustleaks.sshpass-password-command";

/// Each password of the table in #294 is reported once, by its command
/// rule, with the password alone as the secret. `generic-api-key` also
/// accepts some of these values; its finding is dropped for the same
/// secret.
#[test]
fn command_line_passwords_are_reported_once() {
    let host = "db1.corp.internal";
    for password in [
        command_password(),
        // Entropy 3.42, below the floor of `generic-api-key`.
        ["Winter", "2026", "Db"].concat(),
        // A symbol that `generic-api-key` does not accept.
        ["Tq8vLm2", "Rk4p!Xw9"].concat(),
    ] {
        let p = &password;
        for (case, (rule, input)) in [
            (MYSQL, format!("mysql -u root -p{p} -h {host} app")),
            (
                MYSQL,
                format!("mysql --user=root --password={p} --host={host} app"),
            ),
            (
                MYSQL,
                format!("mysqldump -uroot --password={p} app > dump.sql"),
            ),
            (
                VARIABLE,
                format!("PGPASSWORD={p} psql -h {host} -U app app"),
            ),
            (VARIABLE, format!("export PGPASSWORD={p}")),
            (REDIS, format!("redis-cli -h {host} -a {p} ping")),
            (REDIS, format!("redis-cli -h {host} --pass {p} ping")),
            (SSHPASS, format!("sshpass -p {p} ssh app@{host}")),
            (SSHPASS, format!("sshpass -p '{p}' ssh app@{host}")),
        ]
        .into_iter()
        .enumerate()
        {
            let input = format!("{input}\n");
            assert_eq!(
                builtin_findings(&input),
                [(rule.to_owned(), place(&input, p))],
                "case {case}"
            );
        }
    }
    // Other spellings: quotes, MYSQL_PWD, MariaDB and Windows names,
    // `sshpass` options before `-p`, and a continued line.
    let p = &command_password();
    for (case, (rule, input)) in [
        (MYSQL, format!("mysql -uroot -p'{p}' app")),
        (MYSQL, format!("mysql -uroot -p\"{p}\" app")),
        (MYSQL, format!("mariadb-dump --password=\"{p}\" app")),
        (MYSQL, format!("mysqladmin.exe -uroot -p{p} status")),
        (MYSQL, format!("mysql -u root \\\n  -p{p} \\\n  app")),
        (MYSQL, format!("mysql -e \"select 1\" -p{p}")),
        (VARIABLE, format!("MYSQL_PWD='{p}' mysql -uroot app")),
        (VARIABLE, format!("export MYSQL_PWD=\"{p}\"")),
        (VARIABLE, format!("ENV PGPASSWORD={p}")),
        (VARIABLE, format!("  - \"PGPASSWORD={p}\"")),
        (REDIS, format!("redis-cli --pass \"{p}\" -n 2 ping")),
        (
            SSHPASS,
            format!("sshpass -v -P assphrase -p{p} ssh app@{host}"),
        ),
        (SSHPASS, format!("sshpass -p \"{p}\" scp a app@{host}:b")),
    ]
    .into_iter()
    .enumerate()
    {
        let input = format!("{input}\n");
        assert_eq!(
            builtin_findings(&input),
            [(rule.to_owned(), place(&input, p))],
            "case {case}"
        );
    }
    // A password of digits, and a value with a colon that is not a port
    // mapping, are still reported.
    let digits = ["123", "456"].concat();
    let colon = format!("{p}:3306");
    for (case, (input, secret)) in [
        (format!("mysql -uroot -p{digits} app\n"), &digits),
        (format!("mysql -uroot -p{colon} app\n"), &colon),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            builtin_findings(&input),
            [(MYSQL.to_owned(), place(&input, secret))],
            "case {case}"
        );
    }
    // The match starts at the command and ends after the password.
    let input = format!("echo x; mysql -u root -p{p} app\n");
    let config = ConfigLoader::new()
        .load_default()
        .unwrap()
        .select_rules([MYSQL])
        .unwrap();
    let outcome = Engine::new(config)
        .unwrap()
        .scan_fragment(&Fragment::new(input.as_bytes()), &ScanOptions::default());
    let finding = &outcome.findings()[0];
    assert_same!(
        finding.match_text().as_bytes(),
        format!("mysql -u root -p{p} ").as_bytes(),
        "the command through the password"
    );
    assert_eq!(finding.location(), Location::new(1, 1, 9, 39).unwrap());
}

/// Near misses of the command line rules: a `-p` that prompts, variables,
/// substitutions, placeholders, options of other commands and text after
/// the end of a command.
#[test]
fn command_line_password_near_misses_are_not_reported() {
    let p = &command_password();
    let rules = [MYSQL, VARIABLE, REDIS, SSHPASS];
    for (case, input) in [
        // `-p` with a space prompts; the next word is a database.
        format!("mysql -u root -p {p}"),
        "mysql -u root -p app".to_owned(),
        // `--password` without `=` prompts too.
        format!("mysql --password {p}"),
        // Shell variables and substitutions.
        "mysql -uroot -p$MYSQL_PASSWORD app".to_owned(),
        "mysql -uroot -p\"$MYSQL_PASSWORD\" app".to_owned(),
        "mysql -uroot -p${MYSQL_PASSWORD} app".to_owned(),
        "mysql -uroot -p$(cat /run/secrets/db) app".to_owned(),
        "mysql -uroot -p\"`cat /run/secrets/db`\" app".to_owned(),
        "PGPASSWORD=$DB_PASS psql".to_owned(),
        "PGPASSWORD=\"${DB_PASS}\" psql".to_owned(),
        "export PGPASSWORD=$(vault read -field=password secret/db)".to_owned(),
        "redis-cli -a $REDIS_PASSWORD ping".to_owned(),
        "redis-cli -a \"$REDIS_PASSWORD\" ping".to_owned(),
        "sshpass -p \"$SSHPASS\" ssh app@host".to_owned(),
        // Placeholders, masks and example words.
        "mysql -uroot -p<password> app".to_owned(),
        "mysql -uroot -p[password] app".to_owned(),
        "mysql -uroot -pYOUR_PASSWORD app".to_owned(),
        "mysql -uroot -p******** app".to_owned(),
        "docker exec db mysql -uroot -pmy-secret-pw".to_owned(),
        "PGPASSWORD=postgres psql -h localhost -U postgres".to_owned(),
        "PGPASSWORD={{ db_password }} psql".to_owned(),
        // Interpolation in Ruby, Python and templates.
        "cmd = \"PGPASSWORD=#{password} psql -h #{host}\"".to_owned(),
        "cmd = 'mysql -uroot -p%(password)s app' % args".to_owned(),
        "cmd = `redis-cli -a pre${suffix} ping`".to_owned(),
        "mysql -uroot -p%{password} app".to_owned(),
        // Letters that end in a password word.
        "mysql -uroot -pharborpassword app".to_owned(),
        "sshpass -p Root_Pass ssh app@host".to_owned(),
        "redis-cli -a <password> ping".to_owned(),
        "sshpass -p 'your_password' ssh app@host".to_owned(),
        // Values at or below the entropy floor of 2.
        "mysql -uroot -proot app".to_owned(),
        "sshpass -p 1234 ssh app@host".to_owned(),
        // `-p` and `-a` of other commands, also after a command ends.
        format!("mkdir -p {p}"),
        format!("ssh -p 2222 app@host; tar -a {p}"),
        "sshpass -f pwfile ssh -p 2222 app@host".to_owned(),
        format!("mysql -u root app; grep -p{p} x"),
        format!("mysql -u root app | nc -p{p}"),
        format!("mysql -u root app\nfoo -p{p}"),
        format!("redis-cli -h host ping && nc -a {p}"),
        format!("mysql-client -p{p}"),
        // A name that only ends in PGPASSWORD, and other operators.
        format!("MY_PGPASSWORD={p}"),
        format!("PGPASSWORD: {p}"),
        // Docker port mappings after a container named mysql or mariadb.
        "docker run --name mysql -p127.0.0.1:3306:3306 -d mysql:8".to_owned(),
        "docker run --name mysql -p3307:3306 -d mysql:8".to_owned(),
        "docker run --name mariadb -p13306:3306 mariadb".to_owned(),
        "docker run --name some-mysql -p0.0.0.0:3306:3306/tcp mysql".to_owned(),
        "docker run --name mysql -p3306-3310:3306-3310 mysql".to_owned(),
        "docker run --name mysql -p[::1]:3306:3306 mysql".to_owned(),
        // More placeholders: the redis.conf example, double underscores,
        // REPLACE_ME and CHANGE_ME, example words and bind variables.
        "redis-cli -a foobared ping".to_owned(),
        "PGPASSWORD=__PASSWORD__ psql".to_owned(),
        "MYSQL_PWD=REPLACE_ME mysql".to_owned(),
        "sshpass -p CHANGE_ME ssh app@host".to_owned(),
        "mysql -uroot -pexample_pw app".to_owned(),
        "mysql -uroot -p:password app".to_owned(),
        "redis-cli -a @password ping".to_owned(),
    ]
    .into_iter()
    .enumerate()
    {
        let input = format!("{input}\n");
        let found = builtin_findings(&input)
            .into_iter()
            .filter(|(rule, _)| rules.contains(&rule.as_str()))
            .collect::<Vec<_>>();
        assert!(found.is_empty(), "case {case}");
    }
}

const BASIC: &str = "rustleaks.basic-auth-credentials";

/// `Basic` and base64 text that decodes to `user:password` is reported
/// outside curl, in code, configuration and logs.
#[test]
fn basic_credentials_are_reported_outside_curl() {
    let password = command_password();
    let encoded = basic_credentials("svc-deploy", &password);
    for (case, input) in [
        format!("auth_header: \"Basic {encoded}\""),
        format!("req.Header.Set(\"Authorization\", \"Basic {encoded}\")"),
        format!("ENV AUTHORIZATION Basic {encoded}"),
        format!("2026-04-11T06:24:48Z DEBUG http.client > Authorization: Basic {encoded}"),
        format!("const AUTHORIZATION: &str = \"BASIC {encoded}\";"),
        format!("authorization: basic\t{encoded}"),
    ]
    .into_iter()
    .enumerate()
    {
        let input = format!("{input}\n");
        assert_eq!(
            builtin_findings(&input),
            [(BASIC.to_owned(), place(&input, &encoded))],
            "case {case}"
        );
    }
    // Without padding, with a password that holds `:` and symbols, with
    // a non-ASCII password, and with a token user and no password.
    for (case, (user, secret)) in [
        ("deploy", ["Q7m2Z9v4", "L1c8R5"].concat()),
        ("deploy", ["Q7m2:Z9v4", "!L1c8R5@"].concat()),
        ("deploy", ["Q7m2Z9v4", "L1c8R5\u{e9}"].concat()),
        (
            ["sk_", "Q7m2Z9v4L1c8R5s0H3k8"].concat().as_str(),
            String::new(),
        ),
        // No user and a token as the password, as an Azure DevOps personal
        // access token is sent.
        ("", ["q7m2z9v4l1c8r5s0h3k8", "b6n1x4w7t2"].concat()),
    ]
    .into_iter()
    .enumerate()
    {
        let encoded = basic_credentials(user, &secret);
        for value in [encoded.as_str(), encoded.trim_end_matches('=')] {
            let input = format!("Authorization: Basic {value}\n");
            assert_eq!(
                builtin_findings(&input),
                [(BASIC.to_owned(), place(&input, value))],
                "case {case}"
            );
        }
    }
}

/// Base64 that is not `user:password` text, placeholders and the examples
/// of RFC 7617 are not reported.
#[test]
fn basic_near_misses_are_not_reported() {
    use base64::engine::general_purpose::STANDARD;
    let password = command_password();
    let digest: Vec<u8> = (0_u8..32)
        .map(|byte| byte.wrapping_mul(37) ^ 0xa5)
        .collect();
    let mut inputs = vec![
        // A digest, and text without `:`.
        STANDARD.encode(&digest),
        STANDARD.encode(format!("svc-deploy{password}")),
        // An empty user or password, and a short user with no password.
        STANDARD.encode(format!(":{password}")),
        STANDARD.encode("svc-deploy:"),
        // Control characters.
        STANDARD.encode(format!("svc\n:{password}")),
        // Placeholders.
        STANDARD.encode("username:password"),
        STANDARD.encode("svc-deploy:password"),
        STANDARD.encode("svc-deploy:<password>"),
        STANDARD.encode("${USER}:${PASS}"),
        STANDARD.encode("admin:admin"),
        STANDARD.encode("foo:bar"),
        STANDARD.encode("harborusername:harborpassword"),
        STANDARD.encode("testuser:testpass"),
        STANDARD.encode("oauth2:token"),
        STANDARD.encode("my_account:my_password"),
        // A JSON object, such as the header of a JWT.
        STANDARD.encode("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"),
        // RFC 7617, also in another spelling.
        STANDARD.encode("Aladdin:open sesame"),
        STANDARD.encode("aladdin:opensesame"),
        STANDARD.encode("test:123\u{a3}"),
        // Common example pairs, a placeholder password with digits, printf
        // placeholders and masks.
        STANDARD.encode("root:root"),
        STANDARD.encode("guest:guest"),
        STANDARD.encode("api:key"),
        STANDARD.encode("username:password1"),
        STANDARD.encode("user:123456"),
        STANDARD.encode("%s:%s"),
        STANDARD.encode(format!("{}:", "x".repeat(24))),
        STANDARD.encode(format!(":{}", "x".repeat(24))),
        // No user and a password that is too short for a token.
        STANDARD.encode(":q7m2z9v4l1c8"),
    ];
    // Base64 of `user:password` with nonzero unused bits: 20 bytes leave 2
    // unused bits in the last character.
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = basic_credentials("svc-a", &password);
    assert!(bits.ends_with('=') && !bits.ends_with("=="));
    bits.truncate(bits.len() - 1);
    let index = alphabet.find(bits.pop().unwrap()).unwrap();
    assert_eq!(index & 3, 0);
    bits.push(char::from(alphabet.as_bytes()[index | 1]));
    inputs.push(bits);
    for (case, value) in inputs.into_iter().enumerate() {
        let input = format!("Authorization: Basic {value}\n");
        let found = builtin_findings(&input)
            .into_iter()
            .any(|(rule, _)| rule == BASIC);
        assert!(!found, "case {case}");
    }
    for (case, input) in [
        "Basic authentication is used for the API",
        "WWW-Authenticate: Basic realm=\"api\"",
        "a basic dXNlcjpwYXNz_more text",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(builtin_findings(input).is_empty(), "case {case}");
    }
}
