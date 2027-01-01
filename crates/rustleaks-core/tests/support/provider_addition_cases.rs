//! Authored positive cases for the provider rules that detect Discord
//! webhooks, fixed-prefix tokens and Telegram bot tokens without a label.
//! `rule_files/provider_additions.rs` and the all-rules precedence test share
//! them.
//!
//! The values are synthetic. Each is built at run time from a prefix split
//! into parts and a body that repeats a fixed alphabet, so no line of this
//! file holds a whole value that looks like a credential. The bounds are the
//! token formats that the rules document, not values read from the rules.

/// Letters and digits, 21 distinct bytes.
pub fn alnum(length: usize) -> String {
    cycle("Q7m2Z9v4L1c8R5s0N6b3X", length)
}

/// Letters, digits, `-` and `_`, as URL-safe Base64 uses them.
pub fn url_safe(length: usize) -> String {
    cycle("Q7m2-Z9v4_L1c8R5s0N6b3X", length)
}

/// Letters, digits, `+` and `/`, as standard Base64 uses them.
pub fn base64(length: usize) -> String {
    cycle("Q7m2Z9v4L1c8+R5s0N6b3X/", length)
}

/// Letters, digits and `_`.
pub fn word(length: usize) -> String {
    cycle("Q7m2Z9v4_L1c8R5s0N6b3X", length)
}

/// Lowercase hexadecimal digits.
pub fn hex(length: usize) -> String {
    cycle("3f9a0c71e5b2d846", length)
}

/// Decimal digits.
pub fn digits(length: usize) -> String {
    cycle("8351947260", length)
}

/// One byte repeated.
pub fn same(byte: char, length: usize) -> String {
    std::iter::repeat_n(byte, length).collect()
}

fn cycle(alphabet: &str, length: usize) -> String {
    alphabet.chars().cycle().take(length).collect()
}

pub const DISCORD: &str = "rustleaks.discord-webhook-url";
pub const GOOGLE: &str = "rustleaks.google-oauth-client-secret";
pub const CONTENTFUL: &str = "rustleaks.contentful-personal-access-token";
pub const WHSEC: &str = "rustleaks.whsec-webhook-signing-secret";
pub const SQUARE: &str = "rustleaks.square-oauth-secret";
pub const ANTHROPIC: &str = "rustleaks.anthropic-oauth-token";
pub const TELEGRAM: &str = "rustleaks.telegram-bot-token";
pub const VERCEL: &str = "rustleaks.vercel-access-token";
pub const BITBUCKET: &str = "rustleaks.bitbucket-data-center-token";
pub const CIRCLECI: &str = "rustleaks.circleci-personal-token";
pub const CLOUDFLARE: &str = "rustleaks.cloudflare-api-token-v2";
pub const CONFIGCAT: &str = "rustleaks.configcat-sdk-key";
pub const WANDB: &str = "rustleaks.wandb-api-key-v1";

/// Every rule of these cases.
pub const RULES: [&str; 13] = [
    DISCORD, GOOGLE, CONTENTFUL, WHSEC, SQUARE, ANTHROPIC, TELEGRAM, VERCEL, BITBUCKET, CIRCLECI,
    CLOUDFLARE, CONFIGCAT, WANDB,
];

/// A Discord webhook URL with a 19-digit ID and a 68-byte token.
pub fn discord_url(host: &str, version: &str, token: &str) -> String {
    format!(
        "https://{host}/api/{version}{}/{}/{token}",
        "webhooks",
        digits(19)
    )
}

/// A Telegram bot token with a 10-digit bot ID.
pub fn telegram_token(body: &str) -> String {
    format!("{}:{}{body}", digits(10), "AA")
}

/// One secret for each rule, in the order of [`RULES`].
pub fn secrets() -> Vec<(&'static str, String)> {
    vec![
        (DISCORD, discord_url("discord.com", "", &url_safe(68))),
        (GOOGLE, format!("{}-{}", "GOCSPX", url_safe(28))),
        (CONTENTFUL, format!("{}-{}", "CFPAT", url_safe(43))),
        (WHSEC, format!("{}_{}", "whsec", alnum(32))),
        (SQUARE, format!("{}-{}", "sq0csp", url_safe(43))),
        (
            ANTHROPIC,
            format!("{}-{}-{}AA", "sk-ant", "oat01", url_safe(93)),
        ),
        (TELEGRAM, telegram_token(&url_safe(33))),
        (VERCEL, format!("{}_{}", "vcp", url_safe(56))),
        (BITBUCKET, format!("{}-{}", "BBDC", base64(44))),
        (CIRCLECI, format!("{}_{}_{}", "CCIPAT", alnum(22), hex(40))),
        (CLOUDFLARE, format!("{}_{}{}", "cfut", alnum(40), hex(8))),
        (
            CONFIGCAT,
            format!("{}/{}/{}", "configcat-sdk-1", url_safe(22), url_safe(22)),
        ),
        (WANDB, format!("{}_{}_{}", "wandb", "v1", word(77))),
    ]
}

/// The text before the secret in [`positives`].
pub const LEAD: &str = "lead\nx_value: \"";

/// `(name, rule, input, path, secret, secret start)`, as the precedence test
/// reads positive cases.
pub type Positive = (String, String, String, &'static str, String, usize);

/// One positive for each rule: `lead`, then `x_value: "<secret>"` on the
/// second line. No other rule reads the name `x_value`.
pub fn positives() -> Vec<Positive> {
    secrets()
        .into_iter()
        .enumerate()
        .map(|(index, (rule, secret))| {
            (
                format!("{rule}/{index}"),
                rule.to_owned(),
                format!("{LEAD}{secret}\"\n"),
                "",
                secret,
                LEAD.len(),
            )
        })
        .collect()
}
