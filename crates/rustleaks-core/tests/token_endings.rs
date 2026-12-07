//! Where the built-in token rules start and end a token.
//!
//! Most built-in token rules need a delimiter after the token. They accept
//! the delimiters that they always had: a quote, a backtick, whitespace,
//! `;`, a literal `\n` or `\r` and the end of the input. They also accept
//! one character that cannot continue a token, which is any character other
//! than an ASCII letter, a digit, `_`, `+`, `/`, `=`, `.`, `-`, `(`, `[` and
//! `{`, and a period that such a character or the end of the input follows.
//! The tests check each kind of ending with three rules: a Gitleaks-based
//! rule, a Rustleaks provider rule in the Go dialect and a Rustleaks
//! provider rule in the `bytes-v1` dialect. In the Go dialect the delimiter
//! is one whole character, and in `bytes-v1` it is one byte.
//!
//! Eight rules that random Base64 text matched have a boundary instead: the
//! GitHub token rules, `rustleaks.xai-api-key-80`,
//! `rustleaks.deno-organization-token` and
//! `rustleaks.postman-collection-token` start at a word boundary or after a
//! literal, percent, ANSI or quoted-printable escape, the last two
//! also end at a word
//! boundary, and `rustleaks.brave-search-api-key` ends before a byte that
//! Base64 text cannot hold. The expected values follow from the rule
//! expressions, these endings and these boundaries.
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use rustleaks_core::Engine;
use rustleaks_core::config::{CompiledConfig, ConfigLoader};
use rustleaks_core::model::{ByteRange, Finding, FindingRange, Fragment, Location, ScanOptions};

fn default_config() -> &'static CompiledConfig {
    static CONFIG: OnceLock<CompiledConfig> = OnceLock::new();
    CONFIG.get_or_init(|| ConfigLoader::new().load_default().unwrap())
}

fn single_rule(rule: &str) -> Engine {
    Engine::builder(default_config().select_rules([rule]).unwrap())
        .build()
        .unwrap()
}

/// Scans `input` as a fragment that starts at line 1.
fn scan(engine: &Engine, input: &[u8]) -> Vec<Finding> {
    let outcome = engine.scan_fragment(&Fragment::new(input), &ScanOptions::default());
    assert!(outcome.is_complete());
    outcome.findings().to_vec()
}

fn exact(start: usize, end: usize) -> FindingRange {
    FindingRange::Exact(ByteRange::new(start, end).unwrap())
}

fn cycle(alphabet: &str, length: usize) -> String {
    alphabet.chars().cycle().take(length).collect()
}

/// How a rule reads the text after a token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Dialect {
    /// One character, of one to four bytes, or one invalid byte.
    Go,
    /// One byte.
    Bytes,
}

/// A rule that ends in the shared delimiter group, and a synthetic token
/// that it reports.
struct Token {
    rule: &'static str,
    secret: String,
    dialect: Dialect,
}

/// The three rules of these tests. The tokens are built at run time, so no
/// line of this file holds one.
fn tokens() -> [Token; 3] {
    [
        // `\b(sntryu_[a-f0-9]{64})`, entropy 3.5.
        Token {
            rule: "sentry-user-token",
            secret: format!("sntryu_{}", cycle("3f9a1c7e5b2d8046", 64)),
            dialect: Dialect::Go,
        },
        // `\b(rnd_[A-Za-z0-9]{28})`, byte entropy 3.5.
        Token {
            rule: "rustleaks.render-api-key",
            secret: format!("rnd_{}", cycle("Q7m2Z9v4L1c8R5s0N6b3X", 28)),
            dialect: Dialect::Go,
        },
        // `(?i)\b(vck_[A-Za-z0-9_-]{56})` in `bytes-v1`, with the cl100k
        // ratio predicate, which this mixed-case body passes.
        Token {
            rule: "rustleaks.vercel-ai-gateway-key",
            secret: format!(
                "vck_{}",
                [
                    "Z9q7M2r5", "N8t4P6w3", "R1x0T9y8", "V7z6K5a4", "B3c2D1e0", "F9g8H7j6",
                    "L5m4N3p2",
                ]
                .concat()
            ),
            dialect: Dialect::Bytes,
        },
    ]
}

/// Scans `x <token><after>` with the rule alone and checks its one finding:
/// the secret is the token, from byte 2, and the match is the token and the
/// first `consumed` bytes of `after`. The match is on the first line, so a
/// column is the byte position counted from 1, and the end column is the
/// column of the last byte of the match.
fn assert_ends(engine: &Engine, token: &Token, after: &[u8], consumed: usize) {
    let mut text = format!("x {}", token.secret).into_bytes();
    text.extend_from_slice(after);
    let label = format!("{} {:?}", token.rule, String::from_utf8_lossy(after));
    let findings = scan(engine, &text);
    assert_eq!(findings.len(), 1, "{label}");
    let finding = &findings[0];
    let start = 2;
    let secret_end = start + token.secret.len();
    let match_end = secret_end + consumed;
    assert_eq!(finding.rule_id().as_bytes(), token.rule.as_bytes());
    assert_eq!(
        finding.secret().as_bytes(),
        token.secret.as_bytes(),
        "{label}"
    );
    assert_eq!(finding.secret_range(), exact(start, secret_end), "{label}");
    assert_eq!(finding.match_range(), exact(start, match_end), "{label}");
    assert_eq!(
        finding.match_text().as_bytes(),
        &text[start..match_end],
        "{label}"
    );
    assert_eq!(
        finding.location(),
        Location::new(1, 1, start + 1, match_end).unwrap(),
        "{label}"
    );
}

fn assert_not_reported(engine: &Engine, token: &Token, after: &str) {
    let text = format!("x {}{after}", token.secret);
    assert!(
        scan(engine, text.as_bytes()).is_empty(),
        "{} {after:?}",
        token.rule
    );
}

#[test]
fn the_endings_that_the_rules_always_had_still_end_a_token() {
    for token in tokens() {
        let engine = single_rule(token.rule);
        for (after, consumed) in [
            ("\" next", 1),
            ("' next", 1),
            ("` next", 1),
            (" next", 1),
            ("\tnext", 1),
            ("; next", 1),
            ("\\n next", 2),
            ("\\r next", 2),
            ("", 0),
        ] {
            assert_ends(&engine, &token, after.as_bytes(), consumed);
        }
    }
}

#[test]
fn ascii_punctuation_ends_a_token() {
    for token in tokens() {
        let engine = single_rule(token.rule);
        for delimiter in [
            ",", ")", "]", "}", "&", ":", "<", ">", "|", "*", "!", "?", "#", "%", "@", "$", "^",
            "~", "\\",
        ] {
            // `word` and not `next`, so that a backslash does not start a
            // `\n` escape.
            for tail in ["", " word", "word"] {
                let after = format!("{delimiter}{tail}");
                assert_ends(&engine, &token, after.as_bytes(), 1);
            }
        }
    }
}

#[test]
fn a_query_string_and_a_bracketed_list_end_a_token() {
    for token in tokens() {
        let engine = single_rule(token.rule);
        // `https://h/cb?key=<token>&next=1`: the match starts at the token,
        // because the rules start at a word boundary.
        let text = format!("https://h/cb?key={}&next=1", token.secret);
        let findings = scan(&engine, text.as_bytes());
        assert_eq!(findings.len(), 1, "{}", token.rule);
        let start = "https://h/cb?key=".len();
        let end = start + token.secret.len();
        assert_eq!(findings[0].secret_range(), exact(start, end));
        assert_eq!(findings[0].match_range(), exact(start, end + 1));
        // `[<token>, <token>]`: each token of the list is reported.
        let text = format!("[{0}, {0}]", token.secret);
        let findings = scan(&engine, text.as_bytes());
        assert_eq!(findings.len(), 2, "{}", token.rule);
        let second = token.secret.len() + 3;
        assert_eq!(findings[0].secret_range(), exact(1, 1 + token.secret.len()));
        assert_eq!(
            findings[1].secret_range(),
            exact(second, second + token.secret.len())
        );
    }
}

#[test]
fn non_ascii_text_ends_a_token() {
    for token in tokens() {
        let engine = single_rule(token.rule);
        // A no-break space, a CJK full stop, a full-width comma and a right
        // double quotation mark: two or three bytes in UTF-8.
        for delimiter in ['\u{a0}', '\u{3002}', '\u{ff0c}', '\u{201d}'] {
            let consumed = match token.dialect {
                Dialect::Go => delimiter.len_utf8(),
                Dialect::Bytes => 1,
            };
            for tail in ["", " next", "next"] {
                let after = format!("{delimiter}{tail}");
                assert_ends(&engine, &token, after.as_bytes(), consumed);
            }
        }
        // An invalid UTF-8 byte is one character in the Go dialect too.
        assert_ends(&engine, &token, b"\xff next", 1);
    }
}

#[test]
fn a_period_ends_a_token_only_before_a_delimiter_or_the_end() {
    for token in tokens() {
        let engine = single_rule(token.rule);
        for (after, consumed) in [
            (". Next", 2),
            (".", 1),
            (".)", 2),
            (".\"", 2),
            (".,", 2),
            // The LF belongs to the expression match, but the reported match
            // leaves out a line break at its end.
            (".\nnext", 1),
        ] {
            assert_ends(&engine, &token, after.as_bytes(), consumed);
        }
        // A period and more text can be a file name or a longer value.
        for after in [".next", ".txt", ".5", ".-"] {
            assert_not_reported(&engine, &token, after);
        }
    }
}

#[test]
fn characters_that_can_continue_a_token_do_not_end_it() {
    for token in tokens() {
        let engine = single_rule(token.rule);
        for after in ["/", "-", "_", "+", "=", "(", "[", "{", "a", "Z", "7"] {
            assert_not_reported(&engine, &token, after);
            assert_not_reported(&engine, &token, &format!("{after} next"));
        }
    }
}

#[test]
fn a_token_on_a_later_line_has_its_line_and_column() {
    for token in tokens() {
        let engine = single_rule(token.rule);
        let text = format!("lead\r\nkeys: {}, next\n", token.secret);
        let findings = scan(&engine, text.as_bytes());
        assert_eq!(findings.len(), 1, "{}", token.rule);
        let start = "lead\r\nkeys: ".len();
        let end = start + token.secret.len();
        assert_eq!(findings[0].secret_range(), exact(start, end));
        assert_eq!(findings[0].match_range(), exact(start, end + 1));
        // The token is on line 2. On a line after the first, columns count
        // from the LF before the line, so the LF at byte 5 is column 1.
        assert_eq!(
            findings[0].location(),
            Location::new(2, 2, start - 5 + 1, end + 1 - 5).unwrap(),
            "{}",
            token.rule
        );
    }
}

/// Two synthetic Stripe keys. `stripe-access-token` leaves an escaped quote
/// to its companion, so it accepts a backslash only before the end of the
/// input or a character that cannot begin or continue a token.
fn stripe_keys() -> (String, String) {
    (
        format!("sk_live_{}", cycle("Q7m2Z9v4L1c8R5s0N6b3", 24)),
        format!("sk_live_{}", cycle("H3k8P1w6X9d4T7n2B5c0", 24)),
    )
}

#[test]
fn a_backslash_never_takes_the_first_byte_of_a_next_token() {
    let engine = single_rule("stripe-access-token");
    let (first, second) = stripe_keys();
    // `<first>\<second>"`: the backslash before a letter does not end the
    // first key, so the second key keeps its first byte and is reported.
    for text in [
        format!("{first}\\{second}\""),
        format!("x {first}\\{second}\" next"),
    ] {
        let findings = scan(&engine, text.as_bytes());
        assert_eq!(findings.len(), 1, "{text:?}");
        let start = text.find(&second).unwrap();
        assert_eq!(findings[0].secret().as_bytes(), second.as_bytes());
        assert_eq!(
            findings[0].secret_range(),
            exact(start, start + second.len())
        );
        assert_eq!(
            findings[0].match_range(),
            exact(start, start + second.len() + 1)
        );
    }
}

#[test]
fn a_backslash_ends_a_token_before_a_byte_that_cannot_continue_it() {
    let engine = single_rule("stripe-access-token");
    let (first, _) = stripe_keys();
    let token = Token {
        rule: "stripe-access-token",
        secret: first,
        dialect: Dialect::Go,
    };
    // The backslash and the byte after it belong to the match. A backslash at
    // the end of the input is the last byte of the match.
    for (after, consumed) in [
        ("\\ next", 2),
        ("\\, next", 2),
        ("\\\\", 2),
        ("\\)", 2),
        ("\\", 1),
    ] {
        assert_ends(&engine, &token, after.as_bytes(), consumed);
    }
    // A literal `\n` keeps its old match. An escaped quote goes to the
    // companion rule, and a backslash before a letter or a digit ends nothing.
    assert_ends(&engine, &token, b"\\nnext", 2);
    for after in ["\\\"", "\\'", "\\x", "\\7", "\\_"] {
        assert_not_reported(&engine, &token, after);
    }
}

#[test]
fn an_xai_key_before_a_new_ending_moves_to_the_delimiter_rule() {
    // `rustleaks.xai-api-key-80` reports the first 84 bytes of a key without
    // a delimiter. `rustleaks.xai-api-key-delimiter` now also reports the key
    // before `,`, `)`, `&` or a final period, and the reviewed overlap keeps
    // its finding for the same bytes.
    let engine = Engine::builder(default_config().clone()).build().unwrap();
    let key = format!("xai-{}", cycle("Q7m2Z9v4L1c8R5s0N6b3XaYkWpEdTf", 80));
    for after in [",", ")", "&next=1", "."] {
        let text = format!("x {key}{after}");
        let findings = scan(&engine, text.as_bytes());
        assert_eq!(findings.len(), 1, "{after:?}");
        assert_eq!(
            findings[0].rule_id().as_bytes(),
            b"rustleaks.xai-api-key-delimiter"
        );
        assert_eq!(findings[0].secret_range(), exact(2, 2 + key.len()));
        assert_eq!(findings[0].match_range(), exact(2, 2 + key.len() + 1));
    }
}

/// The `jwt` expression before the new endings. Its delimiters are the
/// Gitleaks ones.
const OLD_JWT: &str = r#"
[[rules]]
id = "jwt"
regex = '''\b(ey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9\/\\_-]{17,}\.(?:[a-zA-Z0-9\/\\_-]{10,}={0,2})?)(?:[\x60'"\s;]|\\[nr]|$)'''
entropy = 3
keywords = ["ey"]
"#;

/// A synthetic JWT: a header, a payload and a signature.
fn jwt() -> String {
    format!(
        "ey{}.ey{}.{}",
        ["JhbGciOiJIUzI1NiIs", "InR5cCI6IkpXVCJ9"].concat(),
        ["JzdWIiOiIxMjM0NTY3", "ODkwIiwibmFtZSI6InggeSJ9"].concat(),
        ["KCkqKywtLi8wMTIz", "NDU2Nzg5Ojs8PT4_QEFCQ0RFRkc"].concat()
    )
}

#[test]
fn jwt_keeps_its_old_match_before_an_escaped_line_break() {
    // The body of a JWT accepts a backslash, so in an escaped HTTP dump the
    // old expression reads the token and the `\n` escape after it. The first
    // branch of `jwt` is the old expression, so the finding is the one that
    // the old expression gives, and the new endings, which would let the
    // body run on to `Accept:`, do not change it.
    let token = jwt();
    let text = format!(
        "{{\"request\":\"GET / HTTP/1.1\\nAuthorization: Bearer {token}\\nAccept: */*\\nHost: x\"}}"
    );
    let findings = scan(&single_rule("jwt"), text.as_bytes());
    let old = Engine::builder(ConfigLoader::new().load_toml(OLD_JWT).unwrap())
        .build()
        .unwrap();
    let old_findings = scan(&old, text.as_bytes());
    assert_eq!(findings.len(), 1);
    assert_eq!(old_findings.len(), 1);
    let start = text.find(&token).unwrap();
    // The match is the token and the `\n` escape.
    assert_eq!(
        findings[0].match_range(),
        exact(start, start + token.len() + 2)
    );
    assert_eq!(findings[0].match_range(), old_findings[0].match_range());
    assert_eq!(findings[0].secret(), old_findings[0].secret());
    assert_eq!(findings[0].secret_range(), old_findings[0].secret_range());
    assert_eq!(findings[0].location(), old_findings[0].location());
}

#[test]
fn jwt_ends_at_the_new_endings_in_its_second_branch() {
    let token = jwt();
    let engine = single_rule("jwt");
    for (before, after, consumed) in [
        ("token: ", ", next", 1),
        ("https://h/cb?id_token=", "&state=1", 1),
        ("The token is ", ". Next sentence.", 2),
        ("(", ")", 1),
    ] {
        let text = format!("{before}{token}{after}");
        let findings = scan(&engine, text.as_bytes());
        assert_eq!(findings.len(), 1, "{after:?}");
        let start = before.len();
        let end = start + token.len();
        assert_eq!(findings[0].secret().as_bytes(), token.as_bytes());
        assert_eq!(findings[0].secret_range(), exact(start, end));
        assert_eq!(findings[0].match_range(), exact(start, end + consumed));
    }
    // A JWT followed by `+`, `(` or `=` and a letter can be part of a
    // longer value.
    for after in ["+", "(", "=x"] {
        let text = format!("token: {token}{after}");
        assert!(scan(&engine, text.as_bytes()).is_empty(), "{after:?}");
    }
}

/// A token of a rule that random Base64 or base64url text used to match:
/// its prefix and body, built at run time.
struct Bounded {
    rule: &'static str,
    secret: String,
    /// Whether the rule also needs the token to end at a word boundary.
    end_boundary: bool,
}

fn bounded() -> [Bounded; 8] {
    let alnum = "Q7m2Z9v4L1c8R5s0N6b3XaYkWpEdTfUgHj";
    [
        // `(ghp_[0-9a-zA-Z]{36})` and the other GitHub forms, entropy 3.
        Bounded {
            rule: "github-pat",
            secret: format!("ghp_{}", cycle(alnum, 36)),
            end_boundary: false,
        },
        Bounded {
            rule: "github-oauth",
            secret: format!("gho_{}", cycle(alnum, 36)),
            end_boundary: false,
        },
        Bounded {
            rule: "github-app-token",
            secret: format!("ghs_{}", cycle(alnum, 36)),
            end_boundary: false,
        },
        Bounded {
            rule: "github-refresh-token",
            secret: format!("ghr_{}", cycle(alnum, 36)),
            end_boundary: false,
        },
        // `(xai-[A-Za-z0-9]{80})`, no keywords.
        Bounded {
            rule: "rustleaks.xai-api-key-80",
            secret: format!("xai-{}", cycle(alnum, 80)),
            end_boundary: false,
        },
        // `(ddo_[A-Za-z0-9]{36})\b` and `(PMAT-[A-Za-z0-9]{26})\b`.
        Bounded {
            rule: "rustleaks.deno-organization-token",
            secret: format!("ddo_{}", cycle(alnum, 36)),
            end_boundary: true,
        },
        Bounded {
            rule: "rustleaks.postman-collection-token",
            secret: format!("PMAT-{}", cycle(alnum, 26)),
            end_boundary: true,
        },
        // `\b(BSA[A-Za-z0-9_-]{24,40})` and its end guard. The body has the
        // longest length, so a letter after it cannot be part of the key.
        Bounded {
            rule: "rustleaks.brave-search-api-key",
            secret: format!("BSA{}", cycle(alnum, 40)),
            end_boundary: true,
        },
    ]
}

#[test]
fn bounded_rules_report_a_token_after_a_boundary_or_an_escape() {
    for token in bounded() {
        let engine = single_rule(token.rule);
        // (text before the token, bytes of it that the match holds). After
        // a space, a quote or `-` the token starts at a word boundary. An
        // escape that ends in a letter or a digit has no word boundary after
        // it; the escape then belongs to the match, not to the secret. The
        // escapes are:
        // - a backslash and one letter, as in the JSON escapes `\n`, `\r`,
        //   `\t`, `\b` and `\f` and the C escapes `\v`, `\a` and `\e`;
        // - a backslash and 1 to 3 digits, `\uXXXX`, `\UXXXXXXXX` and `\xNN`;
        // - a backtick and one of `0abefnrtv`, the PowerShell escapes;
        // - a percent escape and a quoted-printable escape, with hex digits
        //   of either case;
        // - an ANSI control sequence: `[`, parameter bytes `0` to `?`,
        //   intermediate bytes space to `/` and a final letter. It can follow
        //   its escape byte, raw or written as `\u001b`, `\x1b`, `\033`,
        //   `\e`, `\E` or `^[`, and then the match holds that too. It can
        //   also stand without one, as in a log from which the escape byte
        //   was removed or replaced;
        // - another escape sequence: the raw escape byte, intermediate
        //   bytes and a final letter or digit, such as `ESC(B`.
        // Base64 text holds no backslash, backtick, `%`, `[`, `^` or escape
        // byte, and `=` only as padding at its end. Each escape ends in a
        // letter or a digit, so where the token starts at a word boundary,
        // as after `]` or `~`, the match is the token alone. Brave starts
        // only at a word boundary, so it reports none of these.
        let brave = token.rule == "rustleaks.brave-search-api-key";
        for (before, escape) in [
            ("key ", 0),
            ("key=\"", 0),
            ("a-", 0),
            // Brackets and sequences that end at a word boundary.
            ("[12:34:56]", 0),
            ("tokens[0]", 0),
            ("[[", 0),
            ("\u{1b}[1~", 0),
            ("\u{1b}=", 0),
            ("{\"a\":\"line\\n", 2),
            ("{\"a\":\"line\\r", 2),
            ("{\"a\":\"cell\\t", 2),
            ("{\"a\":\"x\\b", 2),
            ("{\"a\":\"page\\f", 2),
            ("printf 'x\\v", 2),
            ("printf '\\a", 2),
            ("printf '\\e", 2),
            ("printf 'x\\0", 2),
            ("printf 'x\\040", 4),
            ("printf 'x\\012", 4),
            ("print('\\U0001F511", 10),
            ("{\"a\":\"x\\u0026", 6),
            ("https://h/p%2F", 3),
            ("https://h/p?q=%3d", 3),
            ("{\"a\":\"x\\x22", 4),
            ("\u{1b}[1;32m", 7),
            ("\u{1b}[0m", 4),
            ("\u{1b}[K", 3),
            ("{\"line\":\"\\u001b[32m", 10),
            ("{\"line\":\"\\u001B[1m", 9),
            ("printf '\\x1b[1m", 7),
            ("echo -e '\\033[0;31m", 10),
            ("echo -e '\\e[K", 4),
            ("echo -e '\\E[0m", 5),
            ("^[[32m", 6),
            // Private parameters, colon parameters and an intermediate byte.
            ("\u{1b}[?25l", 6),
            ("\u{1b}[38:2:255:100:0m", 17),
            ("\u{1b}[>4;2m", 7),
            ("\u{1b}[2 q", 5),
            ("{\"line\":\"\\u001b[?2004h", 13),
            ("printf '\\x1B[38:5:1m", 12),
            ("Subject: =3D", 3),
            ("Subject: =3d", 3),
            ("Write-Host \"x`n", 2),
            ("Write-Host \"x`t", 2),
            // A control sequence without its escape byte, and after
            // spellings of the escape byte that the rule does not name.
            ("INFO [32m", 4),
            ("[0m", 3),
            ("?[?25l", 5),
            ("\u{fffd}[1m", 3),
            ("printf '\\u{1b}[32m", 4),
            ("%1B[32m", 4),
            // Other escape sequences that start with the escape byte.
            ("\u{1b}[m\u{1b}(B", 3),
            ("\u{1b}7", 2),
        ] {
            let text = format!("{before}{} next", token.secret);
            let findings = scan(&engine, text.as_bytes());
            let label = format!("{} after {before:?}", token.rule);
            if brave && escape > 0 {
                assert!(findings.is_empty(), "{label}");
                continue;
            }
            assert_eq!(findings.len(), 1, "{label}");
            let start = before.len();
            let end = start + token.secret.len();
            // The Brave end guard holds the space after the token.
            let match_end = end + usize::from(brave);
            assert_eq!(
                findings[0].secret().as_bytes(),
                token.secret.as_bytes(),
                "{label}"
            );
            assert_eq!(findings[0].secret_range(), exact(start, end), "{label}");
            assert_eq!(
                findings[0].match_range(),
                exact(start - escape, match_end),
                "{label}"
            );
        }
    }
}

#[test]
fn bounded_rules_do_not_report_a_token_inside_a_longer_run() {
    for token in bounded() {
        let engine = single_rule(token.rule);
        // Random base64url text: a letter, a digit or `_` directly before the
        // token. Then text that is not a whole escape, so the token still
        // follows a letter or a digit: four digits or two letters after a
        // backslash, two letters or a letter that is no PowerShell escape
        // after a backtick, short `\u`, `\U` and `\x`
        // escapes, a percent escape and a quoted-printable escape with a
        // character that is not a hex digit, an escape without its
        // backslash, and the end of a control sequence or of `ESC(B` without
        // its `[` or its escape byte.
        for before in [
            "9",
            "x",
            "Ab3_",
            "QUJD+abc",
            "\\1234",
            "\\ab",
            "`ab",
            "`x",
            "\\u00G",
            "\\U0001F60G",
            "\\xG",
            "%2G",
            "=3G",
            "u0026",
            "x22",
            "0m",
            "32m",
            "(B",
        ] {
            let text = format!("{before}{}x9", token.secret);
            assert!(
                scan(&engine, text.as_bytes()).is_empty(),
                "{} after {before:?}",
                token.rule
            );
        }
        // A letter or a digit after the token. The GitHub rules and xAI have
        // no end boundary, so they still report the start of a longer token.
        for after in ["x", "7"] {
            let text = format!("key {}{after}", token.secret);
            let findings = scan(&engine, text.as_bytes());
            assert_eq!(
                findings.len(),
                usize::from(!token.end_boundary),
                "{} before {after:?}",
                token.rule
            );
            if let Some(finding) = findings.first() {
                assert_eq!(finding.secret().as_bytes(), token.secret.as_bytes());
            }
        }
    }
}

/// Every built-in rule together, as a scan uses them, reports a token that
/// starts a JSON string value after an escape. The text is what a JSON
/// encoder writes for a value that starts with a backspace, a form feed, a
/// line feed, a carriage return, a tab, a bell or a colour sequence. With
/// decoding off the token has one finding. At the decode depth that the CLI
/// uses, a decoder can add a finding in decoded text, which has no exact
/// range; the finding in the input as written stays.
#[test]
fn default_rules_report_a_bounded_token_after_a_json_escape() {
    let engine = Engine::builder(default_config().clone()).build().unwrap();
    for token in bounded() {
        if token.rule == "rustleaks.brave-search-api-key" {
            continue;
        }
        for escape in ["\\b", "\\f", "\\n", "\\r", "\\t", "\\u0007", "\\u001b[1m"] {
            let before = format!("{{\"line\":\"{escape}");
            let text = format!("{before}{}\"}}", token.secret);
            let start = before.len();
            let end = start + token.secret.len();
            for depth in [0, 5] {
                let options = ScanOptions::builder().max_decode_depth(depth).build();
                let outcome = engine.scan_fragment(&Fragment::new(text.as_bytes()), &options);
                assert!(outcome.is_complete());
                let label = format!("{} after {escape:?} at depth {depth}", token.rule);
                let written = outcome
                    .findings()
                    .iter()
                    .filter(|finding| finding.secret_range().exact().is_some())
                    .collect::<Vec<_>>();
                assert_eq!(written.len(), 1, "{label}");
                assert_eq!(written[0].rule_id().as_bytes(), token.rule.as_bytes());
                assert_eq!(written[0].secret().as_bytes(), token.secret.as_bytes());
                assert_eq!(written[0].secret_range(), exact(start, end), "{label}");
                if depth == 0 {
                    assert_eq!(outcome.findings().len(), 1, "{label}");
                }
            }
        }
    }
}

#[test]
fn brave_keys_end_before_a_byte_that_base64_text_cannot_hold() {
    let token = &bounded()[7];
    assert_eq!(token.rule, "rustleaks.brave-search-api-key");
    let engine = single_rule(token.rule);
    // `+` and `/` continue Base64 text, so the key is not reported.
    for after in ["+", "/", "+abc"] {
        let text = format!("key {}{after}", token.secret);
        assert!(scan(&engine, text.as_bytes()).is_empty(), "{after:?}");
    }
    // Base64 padding, punctuation and the end of the input end the key. The
    // byte after the key belongs to the match.
    for (after, consumed) in [("=", 1), (",", 1), ("\"", 1), ("", 0)] {
        let text = format!("key {}{after}", token.secret);
        let findings = scan(&engine, text.as_bytes());
        assert_eq!(findings.len(), 1, "{after:?}");
        let end = 4 + token.secret.len();
        assert_eq!(findings[0].secret_range(), exact(4, end));
        assert_eq!(findings[0].match_range(), exact(4, end + consumed));
    }
}
