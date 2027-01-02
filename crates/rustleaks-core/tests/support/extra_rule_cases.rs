//! Authored positive cases for `rustleaks-extra-v1` rules, shared by
//! `native_rules.rs` and the all-rules precedence test.

pub const KEY: &str = "B7p4K9x2N6v1Q8s3T5w0Y4z7A2c6D9f1G8h3J5k0L4M=";

/// Each Azure rule with its three connection-string fields; the key field
/// holds [`KEY`].
pub fn azure_fields() -> [(&'static str, [String; 3]); 2] {
    [
        (
            "rustleaks.azure-servicebus-key",
            [
                "Endpoint=sb://synthetic.servicebus.windows.net/".to_owned(),
                "SharedAccessKeyName=synthetic".to_owned(),
                format!("SharedAccessKey={KEY}"),
            ],
        ),
        (
            "rustleaks.azure-app-configuration-key",
            [
                "Endpoint=https://synthetic.azconfig.io".to_owned(),
                "Id=synthetic-id".to_owned(),
                format!("Secret={KEY}"),
            ],
        ),
    ]
}

/// (URI, password) pairs for `rustleaks.mongodb-password`.
pub const MONGODB_URIS: [(&str, &str); 3] = [
    ("mongodb://synthetic:m7!@db.example.invalid/", "m7!"),
    (
        "mongodb+srv://synthetic:p8%40Q%3A9@cluster.example.invalid/",
        "p8%40Q%3A9",
    ),
    (
        "mongodb://synthetic:p8-Q9@one.example.invalid:27017,two.example.invalid:27018/",
        "p8-Q9",
    ),
];

/// Two curl commands on one line, with the credential of each: the input,
/// the first credential at byte 8, and the second.
pub fn curl_commands() -> (String, String, String) {
    let first = ["alice:", "Q7m2Z9v4", "L1c8R5s0"].concat();
    let second = ["bob:", "N6b3X2k4", "H3k8P1w6"].concat();
    let input = format!("curl -u {first} https://a.invalid && curl -u {second} https://b.invalid");
    (input, first, second)
}

/// A synthetic password with 14 letters and digits, above every entropy
/// floor of the command line rules.
pub fn command_password() -> String {
    ["Tq8", "vLm2", "Rk4pXw9"].concat()
}

/// (rule, input) pairs for the command line password rules. Each input
/// holds [`command_password`] once.
pub fn command_lines() -> Vec<(&'static str, String)> {
    let password = command_password();
    vec![
        (
            "rustleaks.mysql-password-command",
            format!("mysql -u root -p{password} -h db1.corp.internal app"),
        ),
        (
            "rustleaks.database-password-variable",
            format!("PGPASSWORD={password} psql -h db1.corp.internal -U app app"),
        ),
        (
            "rustleaks.redis-cli-password-command",
            format!("redis-cli -h db1.corp.internal -a {password} ping"),
        ),
        (
            "rustleaks.sshpass-password-command",
            format!("sshpass -p '{password}' ssh app@db1.corp.internal"),
        ),
    ]
}

/// The base64 text of `user:password`, built at run time.
pub fn basic_credentials(user: &str, password: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
}

/// One positive case: name, owning rule, input, file path, secret, and the
/// byte offset of the secret in the input.
pub type Positive = (String, String, String, &'static str, String, usize);

/// Each Azure rule with its fields in source order, and each `MongoDB` URI.
pub fn positives() -> Vec<Positive> {
    let mut positives = Vec::new();
    for (rule, fields) in azure_fields() {
        let input = fields.join(";");
        let start = input.len() - KEY.len();
        positives.push((
            format!("{rule}/fields"),
            rule.to_owned(),
            input,
            "",
            KEY.to_owned(),
            start,
        ));
    }
    // Two curl commands on one line: the command rule owns the first
    // credential; `curl-auth-user` reports the second.
    let (input, first, _) = curl_commands();
    positives.push((
        "rustleaks.curl-auth-user-command/two-commands".to_owned(),
        "rustleaks.curl-auth-user-command".to_owned(),
        input,
        "",
        first,
        8,
    ));
    for (rule, input) in command_lines() {
        let password = command_password();
        let start = input.find(&password).unwrap();
        positives.push((
            format!("{rule}/command"),
            rule.to_owned(),
            input,
            "",
            password,
            start,
        ));
    }
    let header = basic_credentials("svc-deploy", &command_password());
    let input = format!("auth_header: \"Basic {header}\"");
    positives.push((
        "rustleaks.basic-auth-credentials/yaml".to_owned(),
        "rustleaks.basic-auth-credentials".to_owned(),
        input,
        "",
        header,
        20,
    ));
    // One-line XML forms that `generic-api-key` does not read.
    let value = ["Tq8v", "Lm2R", "k4pX", "w9Zb", "7Nc3"].concat();
    for (rule, before, after) in [
        ("rustleaks.generic-xml-element", "<apiKey>", "</apiKey>"),
        (
            "rustleaks.generic-xml-attribute",
            "<add key=\"ApiKey\" value=\"",
            "\" />",
        ),
    ] {
        positives.push((
            format!("{rule}/one-line"),
            rule.to_owned(),
            format!("{before}{value}{after}"),
            "",
            value.clone(),
            before.len(),
        ));
    }
    for (index, (uri, password)) in MONGODB_URIS.into_iter().enumerate() {
        positives.push((
            format!("rustleaks.mongodb-password/{index}"),
            "rustleaks.mongodb-password".to_owned(),
            uri.to_owned(),
            "",
            password.to_owned(),
            uri.find(password).unwrap(),
        ));
    }
    positives
}
