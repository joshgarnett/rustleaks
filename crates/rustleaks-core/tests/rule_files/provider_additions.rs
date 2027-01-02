//! Cases for the provider rules that detect Discord webhook URLs, the
//! fixed-prefix tokens of eleven providers and Telegram bot tokens without a
//! label, with the cases in `support/provider_addition_cases.rs`.
//!
//! The expected values follow from the token formats in
//! `rustleaks-providers-v1.md`: the prefix, the body bytes and length, the
//! ending and the entropy floor of each rule. They were written before the
//! tests ran.
#![forbid(unsafe_code)]

use rustleaks_core::Engine;
use rustleaks_core::model::{Finding, Fragment, Location, ScanOptions};

use super::native_harness::{rule_tables, selected, shipped, without_rules};
use super::one_rule_engine;
use super::provider_addition_cases::{
    ANTHROPIC, BITBUCKET, CIRCLECI, CLOUDFLARE, CONTENTFUL, DISCORD, GOOGLE, LEAD, RULES, SQUARE,
    TELEGRAM, VERCEL, WANDB, WHSEC, alnum, base64, digits, discord_url, hex, positives, same,
    secrets, telegram_token, url_safe, word,
};
use super::rule_scan::{byte_entropy, exact};

/// Scans `input` as a fragment that starts at line 1.
fn scan(engine: &Engine, input: &str) -> Vec<Finding> {
    let outcome = engine.scan_fragment(
        &Fragment::builder(input.as_bytes()).start_line(1).build(),
        &ScanOptions::default(),
    );
    assert!(outcome.is_complete());
    outcome.findings().to_vec()
}

/// `(rule, secret)` of each finding, in scan order.
fn summary(findings: &[Finding]) -> Vec<(String, String)> {
    findings
        .iter()
        .map(|finding| {
            (
                finding.rule_id().to_string_lossy().into_owned(),
                finding.secret().to_string_lossy().into_owned(),
            )
        })
        .collect()
}

fn secret_of(rule: &str) -> String {
    secrets().into_iter().find(|(id, _)| *id == rule).unwrap().1
}

/// Asserts that `rule` alone reports `secret` once in `input`.
fn assert_reports(rule: &str, input: &str, secret: &str, label: &str) {
    // The messages name the case, never the secret.
    let reported =
        summary(&scan(&selected([rule]), input)) == [(rule.to_owned(), secret.to_owned())];
    assert!(reported, "{rule}: {label}");
}

/// Asserts that `rule` alone reports nothing in `input`.
fn assert_silent(rule: &str, input: &str, label: &str) {
    assert!(
        scan(&selected([rule]), input).is_empty(),
        "{rule}: {label} must not be reported"
    );
}

#[test]
fn each_positive_has_its_exact_secret_match_and_location() {
    let cases = positives();
    assert_eq!(cases.len(), RULES.len());
    for (name, rule, input, _, secret, start) in cases {
        let findings = scan(&selected([rule.as_str()]), &input);
        assert_eq!(findings.len(), 1, "{name}");
        let finding = &findings[0];
        assert_eq!(finding.rule_id().as_bytes(), rule.as_bytes(), "{name}");
        assert_eq!(finding.secret().as_bytes(), secret.as_bytes(), "{name}");
        let end = start + secret.len();
        assert_eq!(finding.secret_range(), exact(start, end), "{name}");
        // The closing quote ends the token and belongs to the match.
        assert_eq!(finding.match_range(), exact(start, end + 1), "{name}");
        assert_eq!(
            finding.match_text().as_bytes(),
            &input.as_bytes()[start..=end],
            "{name}"
        );
        // As in Gitleaks, a column on a line after the first is the byte
        // position after the line feed plus one.
        let line_feed = LEAD.find('\n').unwrap();
        assert_eq!(
            finding.location(),
            Location::new(2, 2, start - line_feed + 1, end + 1 - line_feed).unwrap(),
            "{name}"
        );
    }
}

#[test]
fn with_every_rule_each_positive_has_only_its_own_finding() {
    let others = without_rules(RULES);
    for (name, rule, input, _, secret, _) in positives() {
        assert!(scan(&others, &input).is_empty(), "{name}");
        assert_eq!(
            summary(&scan(shipped(), &input)),
            [(rule, secret)],
            "{name}"
        );
    }
}

#[test]
fn a_token_under_a_secret_name_has_the_provider_finding_not_the_generic_one() {
    for rule in RULES {
        let secret = secret_of(rule);
        let input = format!("client_secret = \"{secret}\"\n");
        let reported = summary(&scan(shipped(), &input)) == [(rule.to_owned(), secret.clone())];
        assert!(reported, "{rule}");
    }
    // Before these rules, the generic rule reported the same Google secret.
    let secret = secret_of(GOOGLE);
    let input = format!("client_secret = \"{secret}\"\n");
    assert_eq!(
        summary(&scan(&without_rules(RULES), &input)),
        [("generic-api-key".to_owned(), secret)]
    );
}

#[test]
fn tokens_end_at_a_byte_that_cannot_continue_them() {
    for rule in RULES {
        let secret = secret_of(rule);
        for ending in ["'", "`", " ", "\t", ";", ",", ")", "\\n", "\\\"", "!"] {
            assert_reports(
                rule,
                &format!("k {secret}{ending}"),
                &secret,
                &format!("ending {ending:?}"),
            );
        }
        assert_reports(rule, &format!("k {secret}"), &secret, "end of input");
        assert_reports(rule, &format!("k {secret}.\n"), &secret, "sentence end");
        // A word byte before the token is part of a longer word.
        assert_silent(rule, &format!("k x{secret} "), "a word byte before");
    }
}

#[test]
fn fixed_length_tokens_need_their_exact_body_length() {
    // (rule, prefix, body alphabet, body length)
    type Body = fn(usize) -> String;
    let cases: [(&str, String, Body, usize); 6] = [
        (GOOGLE, ["GOCSPX", "-"].concat(), url_safe, 28),
        (CONTENTFUL, ["CFPAT", "-"].concat(), url_safe, 43),
        (SQUARE, ["sq0csp", "-"].concat(), url_safe, 43),
        (VERCEL, ["vcp", "_"].concat(), url_safe, 56),
        (WANDB, ["wandb", "_v1_"].concat(), word, 77),
        // The 8 hexadecimal bytes after the 40 letters and digits.
        (CLOUDFLARE, ["cfat_", &alnum(40)].concat(), hex, 8),
    ];
    for (rule, prefix, body, length) in cases {
        let exact_token = format!("{prefix}{}", body(length));
        assert_reports(rule, &format!("k {exact_token} "), &exact_token, "exact");
        assert_silent(rule, &format!("k {prefix}{} ", body(length - 1)), "short");
        assert_silent(rule, &format!("k {prefix}{} ", body(length + 1)), "long");
    }
    let ccipat = |left: usize, right: usize| format!("{}_{}_{}", "CCIPAT", alnum(left), hex(right));
    assert_silent(CIRCLECI, &format!("k {} ", ccipat(21, 40)), "short left");
    assert_silent(CIRCLECI, &format!("k {} ", ccipat(22, 39)), "short right");
    assert_silent(CIRCLECI, &format!("k {} ", ccipat(22, 41)), "long right");
    // Cloudflare tokens end with 8 lowercase hexadecimal bytes.
    let upper = format!("{}_{}{}", "cfut", alnum(40), hex(8).to_uppercase());
    assert_silent(CLOUDFLARE, &format!("k {upper} "), "upper-case checksum");
}

#[test]
fn cloudflare_accepts_user_account_and_global_key_prefixes() {
    // User API tokens, account API tokens and Global API Keys share one
    // body: 40 letters or digits and an 8-byte lowercase hexadecimal
    // checksum.
    for prefix in ["cfut", "cfat", "cfk"] {
        let token = format!("{prefix}_{}{}", alnum(40), hex(8));
        let input = format!("CLOUDFLARE_KEY={token}\n");
        assert_reports(CLOUDFLARE, &input, &token, prefix);
        assert_eq!(
            summary(&scan(shipped(), &input)),
            [(CLOUDFLARE.to_owned(), token.clone())],
            "{prefix} with every rule"
        );
    }
    let global = ["cfk_", &alnum(40)].concat();
    assert_silent(
        CLOUDFLARE,
        &format!("k {global}{} ", hex(7)),
        "short checksum",
    );
    assert_silent(
        CLOUDFLARE,
        &format!("k {global}{} ", hex(9)),
        "long checksum",
    );
    let upper = format!("{global}{}", hex(8).to_uppercase());
    assert_silent(CLOUDFLARE, &format!("k {upper} "), "upper-case checksum");
    // Other letters in place of `ut`, `at` or `k` are not Cloudflare prefixes.
    for prefix in ["cft", "cfkt", "cfxt"] {
        let token = format!("{prefix}_{}{}", alnum(40), hex(8));
        assert_silent(CLOUDFLARE, &format!("k {token} "), prefix);
    }
    let repeated = format!("{}_{}{}", "cfk", same('x', 40), same('0', 8));
    assert_silent(CLOUDFLARE, &format!("k {repeated} "), "a repeated body");
}

#[test]
fn ranged_tokens_accept_their_whole_length_range() {
    for length in [32, 64, 88] {
        let token = format!("{}_{}", "whsec", alnum(length));
        assert_reports(WHSEC, &format!("k {token} "), &token, "length");
    }
    // The Stripe CLI form holds 64 hexadecimal digits, and a Svix secret is
    // Base64 with `+`, `/` and padding.
    let cli = format!("{}_{}", "whsec", hex(64));
    assert_reports(WHSEC, &format!("k {cli} "), &cli, "Stripe CLI");
    let svix = format!("{}_{}=", "whsec", base64(43));
    assert_reports(WHSEC, &format!("k {svix} "), &svix, "Svix");
    assert_silent(WHSEC, &format!("k {}_{} ", "whsec", alnum(31)), "short");
    assert_silent(WHSEC, &format!("k {}_{} ", "whsec", alnum(89)), "long");

    for length in [40, 93, 200] {
        for kind in ["oat01", "ort01"] {
            let token = format!("{}-{kind}-{}", "sk-ant", url_safe(length));
            assert_reports(ANTHROPIC, &format!("k {token} "), &token, kind);
        }
    }
    let short = format!("{}-{}-{}", "sk-ant", "oat01", url_safe(39));
    assert_silent(ANTHROPIC, &format!("k {short} "), "short");
    let other = format!("{}-{}-{}", "sk-ant", "oat02", url_safe(93));
    assert_silent(ANTHROPIC, &format!("k {other} "), "another version");

    for length in [32, 120] {
        let token = format!("{}-{}", "BBDC", base64(length));
        assert_reports(BITBUCKET, &format!("k {token} "), &token, "length");
    }
    let padded = format!("{}-{}==", "BBDC", base64(42));
    assert_reports(BITBUCKET, &format!("k {padded} "), &padded, "padding");
    assert_silent(BITBUCKET, &format!("k {}-{} ", "BBDC", base64(31)), "short");
    assert_silent(BITBUCKET, &format!("k {}-{} ", "BBDC", base64(121)), "long");
}

#[test]
fn prefixes_keep_their_case() {
    // Case-sensitive prefixes: an ASCII case change is not reported.
    for (rule, changed) in [
        (GOOGLE, format!("{}-{}", "gocspx", url_safe(28))),
        (CONTENTFUL, format!("{}-{}", "cfpat", url_safe(43))),
        (WHSEC, format!("{}_{}", "WHSEC", alnum(32))),
        (SQUARE, format!("{}-{}", "SQ0CSP", url_safe(43))),
        (
            ANTHROPIC,
            format!("{}-{}-{}", "SK-ANT", "OAT01", url_safe(93)),
        ),
        (BITBUCKET, format!("{}-{}", "bbdc", base64(44))),
        (CIRCLECI, format!("{}_{}_{}", "ccipat", alnum(22), hex(40))),
        (CLOUDFLARE, format!("{}_{}{}", "CFUT", alnum(40), hex(8))),
        (CLOUDFLARE, format!("{}_{}{}", "CFK", alnum(40), hex(8))),
        (TELEGRAM, format!("{}:{}{}", digits(10), "aa", url_safe(33))),
    ] {
        assert_silent(rule, &format!("k {changed} "), "another case");
    }
    // Vercel and Weights & Biases prefixes accept ASCII case variants.
    for token in [
        format!("{}_{}", "VCP", url_safe(56)),
        format!("{}_{}", "Vca", url_safe(56)),
        format!("{}_{}", "vcR", url_safe(56)),
        format!("{}_{}", "vcI", url_safe(56)),
    ] {
        assert_reports(VERCEL, &format!("k {token} "), &token, "case variant");
    }
    let wandb = format!("{}_{}_{}", "WANDB", "V1", word(77));
    assert_reports(WANDB, &format!("k {wandb} "), &wandb, "case variant");
    // The Vercel AI Gateway type has its own rule.
    assert_silent(VERCEL, &format!("k {}_{} ", "vck", url_safe(56)), "vck");
}

#[test]
fn repeated_bodies_fall_below_the_entropy_floor() {
    for (rule, token) in [
        (GOOGLE, format!("{}-{}", "GOCSPX", same('x', 28))),
        (CONTENTFUL, format!("{}-{}", "CFPAT", same('x', 43))),
        (WHSEC, format!("{}_{}", "whsec", same('x', 32))),
        (SQUARE, format!("{}-{}", "sq0csp", same('x', 43))),
        (
            ANTHROPIC,
            format!("{}-{}-{}", "sk-ant", "oat01", same('x', 93)),
        ),
        (
            TELEGRAM,
            format!("{}:{}{}", same('1', 10), "AA", same('A', 33)),
        ),
        (VERCEL, format!("{}_{}", "vcp", same('x', 56))),
        (BITBUCKET, format!("{}-{}", "BBDC", same('x', 44))),
        (
            CIRCLECI,
            format!("{}_{}_{}", "CCIPAT", same('x', 22), same('0', 40)),
        ),
        (
            CLOUDFLARE,
            format!("{}_{}{}", "cfut", same('x', 40), same('0', 8)),
        ),
        (WANDB, format!("{}_{}_{}", "wandb", "v1", same('x', 77))),
    ] {
        assert_silent(rule, &format!("k {token} "), "a repeated body");
    }
}

#[test]
fn each_entropy_floor_rejects_below_its_threshold_only() {
    for rule in RULES {
        let secret = secret_of(rule);
        let table = rule_tables(&[rule]).remove(0);
        if rule == DISCORD {
            assert!(table.get("entropy").is_none());
            continue;
        }
        let expected = if rule == CLOUDFLARE { 3.0 } else { 3.5 };
        assert_eq!(
            table["entropy"]["threshold"].as_float(),
            Some(expected),
            "{rule}"
        );
        assert_eq!(table["entropy"]["reject"].as_str(), Some("lt"), "{rule}");
        let entropy = byte_entropy(secret.as_bytes());
        assert!(entropy >= expected, "{rule}");
        let input = format!("k {secret} ");
        for (threshold, count) in [
            (entropy.next_down(), 1),
            (entropy, 1),
            (entropy.next_up(), 0),
        ] {
            let mut changed = table.clone();
            changed["entropy"]["threshold"] = toml::Value::Float(threshold);
            assert_eq!(
                scan(&one_rule_engine(changed), &input).len(),
                count,
                "{rule} {threshold}"
            );
        }
    }
}

#[test]
fn each_rule_runs_only_with_one_of_its_keywords() {
    for rule in RULES {
        let secret = secret_of(rule);
        let input = format!("k {secret} ");
        let mut changed = rule_tables(&[rule]).remove(0);
        changed["keywords"] = toml::Value::Array(vec![toml::Value::String(
            "missing-synthetic-keyword".into(),
        )]);
        assert!(scan(&one_rule_engine(changed), &input).is_empty(), "{rule}");
    }
}

#[test]
fn discord_webhooks_accept_each_host_and_api_version() {
    let token = url_safe(68);
    for (host, version) in [
        ("discord.com", ""),
        ("discordapp.com", ""),
        ("ptb.discord.com", ""),
        ("canary.discordapp.com", ""),
        ("discord.com", "v10/"),
        ("DISCORD.COM", "v9/"),
    ] {
        let url = discord_url(host, version, &token);
        assert_reports(DISCORD, &format!("hook: {url}\n"), &url, host);
        let plain = url.replacen("https", "http", 1);
        assert_reports(DISCORD, &format!("hook: {plain}\n"), &plain, host);
    }
    // The Slack- and GitHub-compatible endpoints add a path after the token.
    let url = discord_url("discord.com", "", &token);
    assert_reports(DISCORD, &format!("hook: {url}/slack\n"), &url, "slack path");
    assert_reports(DISCORD, &format!("hook: {url}?wait=true\n"), &url, "query");
    for length in [60, 72] {
        let url = discord_url("discord.com", "", &url_safe(length));
        assert_reports(DISCORD, &format!("hook: {url}\n"), &url, "length");
    }
}

#[test]
fn discord_near_misses_are_not_reported() {
    let token = url_safe(68);
    for (label, url) in [
        ("short token", discord_url("discord.com", "", &url_safe(59))),
        ("long token", discord_url("discord.com", "", &url_safe(73))),
        ("other host", discord_url("discord.example", "", &token)),
        (
            "other subdomain",
            discord_url("www.discord.com", "", &token),
        ),
        (
            "short ID",
            format!(
                "https://discord.com/api/{}/{}/{token}",
                "webhooks",
                digits(16)
            ),
        ),
        (
            "long ID",
            format!(
                "https://discord.com/api/{}/{}/{token}",
                "webhooks",
                digits(21)
            ),
        ),
        (
            "no API path",
            format!("https://discord.com/{}/{}/{token}", "webhooks", digits(19)),
        ),
    ] {
        assert_silent(DISCORD, &format!("hook: {url}\n"), label);
    }
}

#[test]
fn discord_placeholder_tokens_are_hidden() {
    for byte in ['X', 'x', '0', '*'] {
        let url = format!(
            "https://discord.com/api/{}/{}/{}",
            "webhooks",
            digits(19),
            same(byte, 68)
        );
        // `*` is not a token byte, so that URL does not match at all.
        assert_silent(DISCORD, &format!("hook: {url}\n"), "placeholder");
    }
    let almost = format!(
        "https://discord.com/api/{}/{}/{}Y",
        "webhooks",
        digits(19),
        same('X', 67)
    );
    assert_reports(
        DISCORD,
        &format!("hook: {almost}\n"),
        &almost,
        "one other byte",
    );
}

#[test]
fn telegram_tokens_need_no_label() {
    let token = secret_of(TELEGRAM);
    for input in [
        format!("BOT_TOKEN = \"{token}\"\n"),
        format!("tg_token: {token}\n"),
        format!("config.bot_token = '{token}'\n"),
    ] {
        assert_reports(TELEGRAM, &input, &token, "label");
    }
    // In a Bot API URL the token follows the letters `bot`.
    let input = format!("GET https://api.telegram.org/bot{token}/sendMessage\n");
    let findings = scan(&selected([TELEGRAM]), &input);
    assert_eq!(summary(&findings), [(TELEGRAM.to_owned(), token.clone())]);
    let start = input.find(&token).unwrap();
    assert_eq!(
        findings[0].secret_range(),
        exact(start, start + token.len())
    );
    assert_eq!(
        findings[0].match_range(),
        exact(start - 3, start + token.len() + 1)
    );
    for length in [8, 12] {
        let token = format!("{}:{}{}", digits(length), "AA", url_safe(33));
        assert_reports(TELEGRAM, &format!("k {token} "), &token, "ID length");
    }
    // `bot` that starts a word, in any case, may come right before the token.
    for lead in ["bot", "BOT", "Bot"] {
        let input = format!("k {lead}{token} ");
        assert_reports(TELEGRAM, &input, &token, lead);
        let findings = scan(&selected([TELEGRAM]), &input);
        assert_eq!(findings[0].match_text().as_bytes()[..3], *lead.as_bytes());
    }
    let bare = format!("k {token} ");
    let findings = scan(&selected([TELEGRAM]), &bare);
    assert_eq!(summary(&findings), [(TELEGRAM.to_owned(), token.clone())]);
    assert_eq!(findings[0].match_range(), exact(2, 2 + token.len() + 1));
}

#[test]
fn telegram_tokens_after_a_word_that_ends_in_bot_are_not_reported() {
    let token = secret_of(TELEGRAM);
    for word in ["robot", "ROBOT", "chatbot", "x_bot", "2bot"] {
        assert_silent(TELEGRAM, &format!("k {word}{token} "), word);
        assert!(
            scan(shipped(), &format!("k {word}{token} ")).is_empty(),
            "{word} with every rule"
        );
    }
}

#[test]
fn telegram_near_misses_are_not_reported() {
    for (label, token) in [
        (
            "short ID",
            format!("{}:{}{}", digits(7), "AA", url_safe(33)),
        ),
        (
            "long ID",
            format!("{}:{}{}", digits(13), "AA", url_safe(33)),
        ),
        ("one A", format!("{}:{}{}", digits(10), "AB", url_safe(33))),
        ("short body", telegram_token(&url_safe(32))),
        ("long body", telegram_token(&url_safe(34))),
    ] {
        assert_silent(TELEGRAM, &format!("k {token} "), label);
    }
    // The Telegram documentation example has a 6-digit ID.
    let example = [
        "123456", ":ABC-D", "EF1234", "ghIkl-", "zyx57W", "2v1u12", "3ew11",
    ]
    .concat();
    assert_silent(TELEGRAM, &format!("k {example} "), "documentation example");
}

#[test]
fn vercel_tokens_keep_the_token_ratio_predicate() {
    let table = rule_tables(&[VERCEL]).remove(0);
    assert_eq!(
        table["predicate"]["algorithm"].as_str(),
        Some("vercel-cl100k-ratio-v1")
    );
    // A body of whole words is few cl100k tokens. Without the entropy floor
    // the predicate alone rejects it, and without the predicate it is
    // reported.
    let words: String = "Password".repeat(7);
    let token = format!("{}_{words}", "vci");
    let input = format!("k {token} ");
    let mut no_entropy = table.clone();
    no_entropy.as_table_mut().unwrap().remove("entropy");
    assert!(scan(&one_rule_engine(no_entropy.clone()), &input).is_empty());
    no_entropy.as_table_mut().unwrap().remove("predicate");
    assert_eq!(scan(&one_rule_engine(no_entropy), &input).len(), 1);
}

#[test]
fn stripe_companion_hides_tokens_marked_example() {
    let rule = "rustleaks.stripe-access-token-delimiter";
    let marked = format!("{}_{}_{}{}", "sk", "live", "EXAMPLE", alnum(20));
    assert_silent(rule, &format!("k = \\\"{marked}\\\""), "marked");
    let plain = format!("{}_{}_{}", "sk", "live", alnum(27));
    assert_reports(rule, &format!("k = \\\"{plain}\\\""), &plain, "unmarked");
}
