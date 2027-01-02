# Changelog

## [Unreleased]

- When Rustleaks opens a RAR file, it now also scans the data before the
  RAR signature, such as a self-extracting program or script, as a ZIP
  prefix is scanned. It is scanned under the RAR's own path, from line 1,
  with ordinary file limits and the binary check. Before, a secret there was found with
  `--max-archive-depth 0` and lost at a higher depth. (#284)
- When Rustleaks opens a ZIP or RAR file, it now also scans the data after
  the end of the archive, such as appended text, and for ZIP the archive
  comment, under the archive's own path and after the members. Line
  numbers count from the start of the file; columns on the first of those
  lines count from the end of the archive. Expect new findings in such
  files. (#285)
- Without `--complete-profile`, each part of a large file or of standard
  input now repeats up to the last 8 KiB of the part before it, and a
  finding there is reported once. So a secret of at most 8 KiB is no longer
  missed when a part ends inside it. This holds for a secret of several
  lines, such as a private key, and for one across the cut of a line
  longer than 125,000 bytes. Some findings near the start of a part get
  other columns, those of a scan of the whole file. In the library,
  `Fragment::continued_bytes` says how many bytes at the end of a fragment
  the next one repeats, and `FileOptions::part_overlap` sets the repeat, 0
  to turn it off. (#252)
- After each match of a rule, the search also looks from that match's
  secret for another match on the same line, up to 8 times in a row and
  only where a rule keyword follows. So a value after a quoted name that
  holds the rule's keyword is found, as in
  `["auth", "access_token", "<value>"]` and
  `["discord", "<name>", "<value>"]`. So is the second of two connection
  strings that the first one's path swallows. (#258)
- A `generic-api-key` finding, or one of another rule with `generic` in its
  ID, is dropped when another rule reports the same secret at the same
  bytes. This now holds also when the two matches start on different
  lines, such as a name on one line and its value on the next. Its
  fingerprint no longer appears; the other rule's finding stays. (#259)
- A finding in decoded text no longer ends after the line break that
  follows its encoded text: its end line and column are those of the
  encoded text. (#286)
- `--disable-rule ID` leaves the named rules out of one scan, whatever the
  configuration source, as `disabledRules` does in a file. It takes IDs as
  `--enable-rule` does and applies after it. An unknown ID is an error.
  (#264)
- The npm release moves the `next` dist-tag to a stable version when it
  gets `latest` and `next` names an older version, for `rustleaks` and
  every `@rustleaks/binding-*` package, so `npm install rustleaks@next`
  never installs a version older than `latest`. (#289)
- With `--redact`, or a redaction percent above 0 in the library and the Go,
  Python and Node.js packages, the `Line` of a finding now masks every
  secret that the scan reports on that line. It masks each secret where it
  is, not only the finding's own secret by its value. This includes the secrets of findings that span several
  lines and of required findings. Before, a template report that prints
  `{{.Line}}` showed the other secrets of a line in full. Secrets that
  overlap or touch are masked as one; below 100 percent the mask keeps at
  most the start of the first secret, up to the next secret and to a whole
  UTF-8 character. The `Line` of a finding in decoded text now keeps the
  rest of the line, and the encoded text of a decoded secret is replaced
  with `REDACTED` at any percent, also in the `Line` of other findings on
  that line. Before, a decoded finding's `Line` was its masked secret, and
  another finding's `Line` showed the encoded text. The findings on one
  line share one masked copy of it, so memory no longer grows with the
  number of findings times the line length. (#282, #283)
- A redaction helper masks the secrets of findings in the scanned text,
  for text that you log or store: `rustleaks_core::model::redact_text` in
  the library, `RedactText` in Go, `redact_text` in Python and `redactText`
  in Node.js. It masks each secret where it is, with the rules of the
  redacted `Line`: an exact secret range, or for a finding without one,
  such as a finding in decoded text, the span of its location. The percent
  must be from 1 to 100: `redact_text` in Rust returns
  `RedactError::InvalidPercent`, `RedactText` returns an error that wraps
  `ErrInvalidOption`, Python raises `ValueError` and Node.js throws
  `RangeError`. Python and Node.js default to 100, which hides every
  secret.
- The collected-span count in a scan's usage counts each whole match once.
  When a rule's literal-anchored search ran past its attempt budget, it
  also counted the matches it had found before the full search found them
  again. A scan with a collected-span limit is unchanged.
- Rules in the built-in rule files can use the `base64-go-regex-v1`
  predicate, which decodes a base64 secret and checks the decoded text. A
  configuration file cannot use it.
- A reviewed `[[overlaps]]` pair of the built-in rule files now also
  applies in decoded text. When both rules report the same secret there,
  with the same tags, on the same start line and at overlapping locations,
  only the finding of the rule that the pair keeps is reported. Before,
  both were reported, because a finding in decoded text has no exact secret
  range. Most such findings are of `rustleaks.grafana-api-key-base64` next
  to `grafana-api-key`; others are of `rustleaks.curl-auth-user-command`
  next to `curl-auth-user` and of
  `rustleaks.alibaba-access-key-id-boundary` next to
  `alibaba-access-key-id`. The dropped finding's fingerprint no longer
  appears; the kept finding holds the same secret, so no secret is lost.

### Library and bindings

- Breaking: `Finding`, `RequiredFinding`, `Fragment`, `CommitMetadata` and
  `ByteText` in `rustleaks-core` no longer implement `serde::Serialize`.
  The JSON it wrote held the secret, the match and, for a kept fragment,
  the whole scanned text, while the Go and Node.js JSON forms leave them
  out. To write findings as JSON, copy the fields you need into your own
  type.
- Breaking: `rustleaks-core` names now match the Go, Python and Node.js
  packages and say what they do. The old names still work in 0.5.0 and
  are deprecated:
  - `Engine::new(config)` replaces `Engine::builder(config).build()`, and
    `EngineError` replaces `ScanError`. The builder had no settings, and
    the error comes only from building an engine.
  - `ScanOptionsBuilder::decode_depth` and `allow_comments`, and the
    `ScanOptions` methods of the same names, replace `max_decode_depth` and
    `honor_allow_markers`.
  - `Baseline::from_json` and `Baseline::load` replace `from_go_json` and
    `load_go_json`, and `IgnoreSet::parse` and `IgnoreSet::extend` replace
    `parse_go_compatible` and `extend_go_compatible`.
  - `config::GITLEAKS_RULES` replaces `config::DEFAULT_CONFIG`.
- `config::DEFAULT_CONFIG_BYTES` and `config::DEFAULT_CONFIG_SHA256` are
  deprecated; use `GITLEAKS_RULES.as_bytes()`, or `BUILTIN_RULES_SHA256`
  to notice changed rules. `EXTRA_RULES_V1`, `PROVIDER_RULES_V1` and `CONNECTION_RULES_V1`
  are no longer part of the documented API, since `ConfigLoader` rejects
  their text.
- Breaking: `BaselineParseError::Json` holds a `BaselineJsonError`, with
  `line()` and `column()`, instead of a `serde_json::Error`, so the
  `serde_json` version is not part of the API. The line and column methods
  of `BaselineFinding` return `i64` instead of `i128`.
- Breaking: the raw configuration types `RawConfig`, `ConfigExtension`,
  `RuleSpec`, `RequiredRuleSpec`, `AllowlistSpec` and `RawGlobalAllowlist`,
  the `IgnoreParseOutcome` struct, and the `RegexTarget`,
  `SuppressionReason` and `AddOutcome` enums are `#[non_exhaustive]`, so
  later releases can add a configuration key or a variant. Build the
  structs from `default()` and set their fields, and give a `match` on the
  enums a `_` arm.
- The Go, Python and Node.js packages now return the required findings of
  a finding, for rules with `[[rules.required]]`, as `Finding.Required`,
  `Finding.required` and `finding.required`. Each has the rule ID, secret,
  match, line, location and secret and match ranges, like
  `RequiredFinding` in Rust. Some rules keep a real secret only there, such
  as the AWS secret access key of `rustleaks.association.aws-session-token`.
  `RedactText`, `redact_text` and `redactText` now mask those secrets too,
  as `redact_text` in Rust does, and with the redaction option the secrets
  of the required findings are masked in the results. Their string, log and
  JSON forms leave the secrets out, as for findings.
- A scan with `redaction_percent` above 0 now also masks the required
  findings of each finding. Their secret is masked as
  `RequiredFinding::redacted` masks it, and their line and match mask
  every secret that the scan reports there, by position, as the line of a
  finding does. Before, they kept
  the secret in full, so a redacted scan still held the secret of a rule
  such as `rustleaks.association.aws-session-token` in its required
  findings. `Finding::redacted`, called on one finding, still leaves them
  unchanged.
- The Go, Python and Node.js packages now give each finding its
  fingerprint, the value that the `rustleaks` command reports and that
  ignore files and baselines use: `Finding.Fingerprint`,
  `Finding.fingerprint` and `finding.fingerprint`, such as
  `app/.env:aws-access-token:3`. In Python and Node.js it is bytes for a
  bytes path. They also give where a match ends, as `LastLine` and
  `LastColumn`, `last_line` and `last_column`, and `lastLine` and
  `lastColumn`, on findings and required findings, like
  `Location::last_line` and `last_column` in Rust. These differ from the
  end line and column only for a match that crosses the last line break of
  the input, whose report fields keep the start line and end column 0.
- The Go, Python and Node.js packages can leave out the findings that
  ignore files and a baseline cover, with the rules of the command:
  `WithIgnoreFile` and `WithBaseline` in Go, `ignore_files` and `baseline`
  in Python, and `ignoreFiles` and `baseline` in Node.js. They take the
  contents of `.rustleaksignore` or `.gitleaksignore` files and of a JSON
  report; the packages read no files. With a redaction percent above 0 a
  baseline entry matches without its match and secret, as with
  `--redact`. A report that does not parse is a configuration error:
  `ConfigError` of kind `ConfigLoad` in Go and of kind `"config"` in
  Python and Node.js. Its message gives the line and column and quotes
  nothing of the report.
- `SessionPolicy::with_redaction_percent` in `rustleaks-core` returns a
  policy with the same ignore set and baseline and another redaction
  percent, without copying them.
- Breaking, for code that calls the C library directly: the C ABI of
  `rustleaks-ffi` is version 5. `rustleaks_finding_view` has new
  `required_count`, `fingerprint`, `last_line` and `last_column` fields,
  `rustleaks_required_view` has new `last_line` and `last_column` fields,
  and `rustleaks_result_required` returns each required finding.
  `rustleaks_options_add_ignore_file` and `rustleaks_options_set_baseline`
  set ignore files and a baseline. The Node.js result buffer is format 2,
  and the interface of the Node.js addon is version 3. The Go, Python and
  Node.js packages check these numbers, so each package needs the library
  of its own version, as before.
- Breaking, for Python code that builds a `Finding` or a
  `RequiredFinding` itself, such as for `redact_text`: they have the new
  fields `last_line` and `last_column`, and a `Finding` also has
  `fingerprint`, with no default.
- `ScanOutcome::content_skipped()` returns `true` when a content rule did
  not search a fragment, or a decoded pass of it, because it is longer than
  `ScanOptions::max_target_bytes`. Such a scan stays complete, as before,
  so check this flag before you treat its result as clean. The Go, Python
  and Node.js packages are not affected: they never set this limit, so
  their content rules search the whole input. Their own input size limit
  fails a larger input with an input-too-large error before the scan, and
  with that limit off any size is scanned.
- With `--redact`, or a redaction percent above 0 in the library and the
  Go, Python and Node.js packages, the `Match` of a finding now masks every
  secret that the scan reports inside it. It masks them where they are,
  not only the finding's own secret. Before, a match that held the secret of another
  finding, such as a helper of a composite rule, showed that secret. A
  match without an exact range, as in decoded text, still has only the
  copies of its own secret replaced.
- The `Debug` output of a `Finding` and of a `RequiredFinding` now shows
  the rule ID and, for a finding, the file path as text, as the Go, Python
  and Node.js forms do. It still shows only the lengths of the secret, the
  match, the line and the other source text.

### Default rule changes

- `jwt-base64`: the match ends at the first line break, as the secret does,
  so a report that hides the secret shows no line of a wrapped token. A
  token that a Base64 encoder wraps at 60, 64 or 76 bytes is one finding
  again: its match and secret run to the last line of the token, so
  redacting the secret or match range hides the whole token. The later
  lines of a token wrapped at another width are not part of the finding. A
  new `[[joins]]` entry in `rustleaks-extra-v1` declares this. A payload
  line that was its own finding before is now part of the joined finding
  that starts on the line above. An ignore-file or baseline entry for the
  first line now also covers it, and an entry for the payload line no
  longer matches. (#260)
- `generic-api-key` and the 100 other keyword rules of `gitleaks.toml`,
  the rules that read a value after a keyword and an assignment operator,
  such as `fastly-api-token`, `discord-client-secret` and `heroku-api-key`:
  they no longer take the next line's assignment as the value. After an
  operator at the end of a line, such as `TOKEN=`, `token:` or the `>` of
  `<YOUR_TOKEN_HERE>`, they read the next line only as a value by itself.
  The rules other than `generic-api-key` do the same after an empty quoted
  value at the end of a line, such as `TOKEN=""`, so a UUID alone on the
  line after `HEROKU_API_KEY=""` is still reported. `generic-api-key` still
  does not read the next line after an empty quoted value, and reads no `=`
  inside a value on the next line. The other rules whose value can hold `=`
  read one there only on an indented line. So `token:` followed by
  `APIKEY=false` gives no finding. `TOKEN=` or `TOKEN=""` followed by
  `API_KEY=<value>` gives one finding on the second line with only
  `<value>` as its secret. Before, the whole second line was the secret of
  a finding that started on the first line. (#287, #288)
- `generic-api-key` now also reads a value after a string type
  annotation, such as `const API_KEY: &str = "<value>"`,
  `const apiKey: string = "<value>"`, `val apiKey: String = "<value>"` and
  `api_key: str = "<value>"`: the type `str`, `&str` or `string` in any
  case, with at most one space or tab on each side. Longer annotations,
  such as `&'static str`, `String?` or `Optional[str]`, are not read.
  It also reads a value after a subscript whose key holds a keyword:
  any value after a quoted key, as in `config["api_secret"] = <value>` or
  `ENV['API_TOKEN'] ||= <value>`. After a bare or symbol key, the operator
  must be `=`, `||=` or `??=` and a quote must follow it, as in
  `config[:api_key] = "<value>"`, so `cache[cache_key] = value` is not
  read. Expect new findings in Rust, TypeScript, Kotlin, Swift, Python,
  PHP and Ruby code. The other 100 keyword rules do not read these forms,
  so a provider value in them is reported by `generic-api-key` when its
  name holds one of its keywords.
- `generic-api-key` allowlists for hex digests under hash-like names, Git
  object IDs under commit or revision names, and UUIDs under identifier
  names: they also hide these values after a type annotation, a subscript
  or `||=`, as in `const TOKEN_MD5: &str = "<digest>"`.
- `sonar-api-token`: the keyword part no longer captures, and the rule has
  no `secretGroup`; the secret is the first capture that takes part, as for
  the other keyword rules. Its findings do not change.
- New rules `rustleaks.generic-xml-element` and
  `rustleaks.generic-xml-attribute` in `rustleaks-extra-v1`: they report a
  generic secret in a one-line XML element, such as
  `<apiKey><value></apiKey>` or `<string name="api_key"><value></string>`,
  and in the `value` attribute after a `key` or `name` attribute, such as
  `<add key="ApiKey" value="<value>" />` in .NET configuration files. The
  name must hold a keyword of `generic-api-key`; values of only letters,
  placeholders, the property list `<key>` element and names such as
  `keyId`, `apiVersion` or `authenticity_token` are not reported. (#295)
- New provider rules report credentials by their own form, without a name
  nearby. Where `generic-api-key` reported such a value under a name, the
  new rule's finding replaces it. The rules are:
  - `rustleaks.discord-webhook-url`: Discord webhook URLs;
  - `rustleaks.google-oauth-client-secret`: `GOCSPX-`;
  - `rustleaks.contentful-personal-access-token`: `CFPAT-`;
  - `rustleaks.whsec-webhook-signing-secret`: Stripe and Svix `whsec_`;
  - `rustleaks.square-oauth-secret`: `sq0csp-`;
  - `rustleaks.anthropic-oauth-token`: `sk-ant-oat01-` and `sk-ant-ort01-`;
  - `rustleaks.vercel-access-token`: `vcp_`, `vca_`, `vcr_` and `vci_`;
  - `rustleaks.bitbucket-data-center-token`: `BBDC-`;
  - `rustleaks.circleci-personal-token`: `CCIPAT_`;
  - `rustleaks.cloudflare-api-token-v2`: `cfut_`, `cfat_` and Global API
    Key `cfk_`; and
  - `rustleaks.wandb-api-key-v1`: `wandb_v1_`.
- `rustleaks.telegram-bot-token` reports a Telegram bot token without the
  word Telegram nearby, such as under `BOT_TOKEN` or in a Bot API URL. It
  does not report a token right after `robot` or another word that ends in
  `bot`. Where `telegram-bot-api-token` or one of its companions reports the
  same token, only that finding is reported.
- `doppler-api-token` also reports Doppler CLI (`dp.ct.`), service
  (`dp.st.`), service account (`dp.sa.`), SCIM (`dp.scim.`) and audit
  (`dp.audit.`) tokens. Personal tokens keep their findings.
- The global allowlist of published documentation examples also hides the
  jwt.io sample token, the Slack documentation webhook URL with zero team
  and channel IDs, the reCAPTCHA v2 test keys and the AWS documentation
  access key pair, from every rule.
- `stripe-access-token`, `rustleaks.stripe-access-token-delimiter`,
  `github-pat`, `github-oauth`, `github-app-token`, `github-refresh-token`
  and `github-fine-grained-pat` no longer report a token that holds the
  upper-case word `EXAMPLE`. `curl-auth-header` no longer reports a
  credential that starts with a lower-case prefix or `SG.` directly followed
  by `EXAMPLE`, such as `sk_live_EXAMPLE...`. Other credentials stay
  reported.
- The "Local development host with a development password" allowlists of
  the connection rules and `rustleaks.mongodb-password` also hide an
  all-caps placeholder at a local host. Such a placeholder has up to 4
  digits after capital words joined by `_`, such as `DB_PASS` or
  `CHANGE_ME`, after a capital word that holds `PASS`, `PWD` or `SECRET`,
  such as `PASSWORD`, or after `CHANGEME`, `ADMIN`, `ROOT`, `POSTGRES` or
  `MYSQL`. The
  same values at another host, and other capital values such as a random
  `QWRTZKXBVNML`, are still reported. (#290)
- New rule `rustleaks.connection-string.password.go-mysql-dsn` reports the
  password of a Go MySQL driver DSN such as `user:<password>@tcp(host)/db`,
  with `tcp`, `tcp4`, `tcp6` or `unix`. New rule
  `rustleaks.connection-string.password.oracle-ezconnect` reports the
  password of an Oracle `user/<password>@` login after `sqlplus`, `rman`,
  `expdp`, `impdp` or `sqlldr`, or before an EZConnect `//host/service` or
  `host:port/service` identifier. (#291)
- `rustleaks.connection-string.password.jdbc-query` also reads the
  `password=` option of Redshift, Snowflake, Trino, Presto and ClickHouse
  JDBC URLs. `rustleaks.connection-string.password.unquoted` and
  `rustleaks.connection-string.password.odbc-braced` also read `PWD=` or
  `password=` after a `jdbc:redshift://` or `jdbc:db2://` prefix.
  `rustleaks.connection-string.password.other-database-uri` also reads
  `redshift://`, `snowflake://`, `trino://`, `presto://` and `db2://` URIs.
  Passwords that `generic-api-key` did not report there, such as weak ones
  or ones followed by `&`, are now found. (#292)
- New rule `rustleaks.jaas-password` reports the quoted `password` option
  of a JAAS login module entry, such as a Kafka `sasl.jaas.config` value or
  a JAAS file, also for weak passwords and passwords with symbols. (#293)
- New rule `rustleaks.sql-statement-password` reports the password in a SQL
  `CREATE` or `ALTER` `USER`, `ROLE` or `LOGIN` statement with `PASSWORD`
  or `IDENTIFIED BY`. New rules `rustleaks.sql-grant-password` and
  `rustleaks.sql-set-password` report it in `GRANT ... IDENTIFIED BY` and
  in `SET PASSWORD`. They skip password hashes, templates and placeholders.
- New rules `rustleaks.netrc-password` and `rustleaks.pgpass-password`
  report the password of a `.netrc` or `_netrc` file and of a `.pgpass` or
  `pgpass.conf` line. A GitHub, GitLab, Heroku or npm token in a `.netrc`
  file keeps the finding of its token rule: `github-pat`,
  `github-fine-grained-pat`, `github-oauth`, `github-app-token`,
  `github-refresh-token`, `gitlab-pat`, `gitlab-ptt`, `heroku-api-key-v2`
  or `npm-access-token`.
- Some passwords that `generic-api-key` reported before now come from the
  connection rules above, with a new rule ID and fingerprint. They are a
  Redshift or DB2 JDBC `password=` value, a Kafka JAAS `password` option
  and the password of a SQL Server `CREATE LOGIN` statement. Baseline and ignore
  entries for the old findings no longer match them. A JAAS entry over
  several lines is reported on the line of its `LoginModule` class, not on
  the line of the password.
- New rules report passwords on command lines:
  `rustleaks.mysql-password-command` for `mysql`, `mysqldump`,
  `mysqladmin` and the MariaDB clients with `-p<password>` or
  `--password=`, `rustleaks.database-password-variable` for `PGPASSWORD=`
  and `MYSQL_PWD=`, `rustleaks.redis-cli-password-command` for
  `redis-cli -a` and `--pass`, and `rustleaks.sshpass-password-command` for
  `sshpass -p`. Passwords with symbols or low entropy that
  `generic-api-key` missed are now reported; where `generic-api-key`
  reported the same password, its finding is replaced. Baseline and ignore
  entries for the old findings no longer match them. Shell variables,
  placeholders, example words and Docker port mappings such as
  `docker run --name mysql -p3306:3306` are not reported. (#294)
- New rule `rustleaks.basic-auth-credentials` reports `Basic` followed by
  base64 text that decodes to `user:password`, outside curl too, such as in
  code, YAML, Dockerfiles and logs. It also reports a token sent as the
  user with no password, or with no user as the password, such as an Azure
  DevOps personal access token. Placeholders, masks and common example
  pairs such as `root:root` are not reported. Inside a curl header
  `curl-auth-header` keeps reporting it.

## [0.4.0] - 2026-12-09

0.4.0 checks configurations more strictly and reports more secrets with the
built-in rules. Some configurations that loaded in 0.3.1 now fail to load,
because a value in them turned detection off without a sign; the first list
below says what fails and how to fix it. Other configuration changes give
other findings without an error, such as these two: `dir` scans follow
`condition = "AND"` on a global allowlist, and a `targetRules` allowlist of
an `[extend]` base now applies. Expect new findings with the built-in rules,
which a baseline or ignore file does not cover. Make your baselines again,
because the secret, match or columns of some findings change, such as those
of `jwt-base64` and `microsoft-teams-webhook` and findings in inputs larger
than 100,000 bytes. Some findings of 0.3.1 are no longer reported:
`jwt-base64` and `microsoft-teams-webhook` findings that hold a global
stopword, some tokens inside random Base64 text, and `generic-api-key`
values in lists of padded Base64 values. Some findings in inputs larger than
100,000 bytes are lost too, such as secrets over several lines. The same
holds for values after IBM names that run into other letters, such as
`myibmkey=` or `IBM_CLOUD_PROD_SBX_API_KEY=`, and for findings that a
`targetRules` allowlist of a base now hides. The connection rules no longer
report a development password, such as `app`, at a local host such as
`localhost`, and `generic-api-key` no longer reads the line after an empty
value such as `TOKEN=""`. In `dir` scans of six large
source trees, 0.4.0 took about the same time as 0.3.1 or less, with up to
about 7 percent more peak memory. A scan of a few large files can take more
memory; the entry on parts below gives numbers. The library adds APIs and
removes none, and the Go, Python and Node.js packages keep their APIs.

Some configurations that loaded before now fail to load, because a value in
them turned detection off without a sign. The CLI exits with 1, and the
library and the Go, Python and Node.js packages return a configuration
error. Most errors name the rule or allowlist and the value, and say how
to fix it. Unknown keys, duplicate rule IDs and an `entropy` that is not a
finite number fail in the file that has them. The other values are checked
after `[extend]`, so a value of a base configuration that the extending
file turns off with `disabledRules` or replaces does not fail. See [Values
that fail to load](docs/user/configuration.md#values-that-fail-to-load).

- A key that the configuration format does not have is an error, at any
  level (`ConfigError::UnknownKey`). Before, Rustleaks ignored it, so a
  typo such as `[[rule]]` for `[[rules]]` gave a configuration with no
  rules. The error suggests a similar key. Keys are still compared without
  ASCII case. A key that a newer Gitleaks added also fails to load now,
  even with a newer `minVersion`.
- A copy of the `rustleaks-extra-v1` rule file (`EXTRA_RULES_V1`) no
  longer loads as a configuration, because its `[[overlaps]]` is an
  unknown key there, like the other two Rustleaks rule files, which already
  failed. Use `useDefault = true`, or `select_rules` in the library.
- A top-level `$schema` key, which editors use for the JSON Schema of the
  format, loads and is ignored. The unknown key error says what to use
  instead of some keys from other tools or in the wrong table, such as a
  top-level `disabledRules`, `whitelist`, `matchCondition`, `files`, or a
  rule's `enabled`.
- Two or more `[[rules]]` entries with the same ID in one configuration
  are an error (`ConfigError::DuplicateRuleId`). Before, only the last one
  took effect. A rule with the ID of a rule in an `[extend]` base still
  changes that rule.
- A rule whose `keywords` are all empty is an error
  (`ConfigError::EmptyKeyword`). An empty keyword never matched, so the
  rule never ran. An empty keyword beside one that is not empty still
  loads.
- A rule `entropy` of 7.5 or more is an error
  (`ConfigError::UnreachableEntropy`). No secret reaches that entropy: an
  ASCII secret reaches at most 7, and no secret goes above about 7.41. The
  rule never reported. Values below 7.5 still load, and so does any value
  on a rule without a `regex`, which has no entropy check.
- A rule `entropy` that is not a finite number, such as `inf`, `-inf`,
  `nan` or the string `"NaN"`, is an error
  (`ConfigError::NonFiniteEntropy`), which names the rule. Before, `inf`
  hid every finding of the rule. Finite values, also negative ones, load as
  before.
- An allowlist that hides every finding because of a `regexes` or `paths`
  pattern that matches every value, such as `''`, `a*`,
  `(test|example|)` or `^` alone, is an error
  (`ConfigError::AllowlistMatchesEverything`). That is so under the
  default `OR` condition, and under `AND` when every criterion of the
  allowlist has such a pattern. Under `AND` beside a criterion that can
  fail, the allowlist still loads. A `regexes` pattern does not check the
  findings of a rule without a `regex`, so it loads on such a rule. A global
  allowlist without `targetRules` fails when it hides every finding of at
  least one rule, so a global `regexes` pattern loads when no rule has a
  `regex`. An allowlist of a base rule loads when the extending file turns
  the rule off with `disabledRules`, also when that file defines a rule with
  the same ID. Without `disabledRules`, a rule with the same ID keeps the
  allowlists of the base rule, so such an allowlist still fails. The same
  holds for a global allowlist with `targetRules` in a base, which now
  applies to the base rules that it names (see below). Empty `commits` and
  `stopwords` entries still load.
- A negative `withinLines` in `[[rules.required]]` is an error
  (`ConfigError::NegativeRequiredDistance`). Its rule never reported. A
  rule without a `regex` does not use `[[rules.required]]` and is not
  checked.
- A negative `withinColumns` in `[[rules.required]]` is an error too
  (`ConfigError::NegativeRequiredDistance`). Its rule never reported. A
  library caller that scanned a fragment marked with
  `inherited_from_finding` got findings from a rule with a negative
  distance; its configuration now fails to load.
- A rule with `skipReport = true` that no other rule of the configuration
  requires is an error (`ConfigError::UnrequiredSkipReportRule`). It never
  reported. The check runs after `[extend]`, and skips the built-in rules
  and the helpers of rules that `disabledRules` turns off. When an
  extending rule that changes a base rule lists the helper in
  `[[rules.required]]`, the error says that this list is ignored. A library
  caller that scanned a fragment marked with `inherited_from_finding` got
  findings from such a rule; its configuration now fails to load.
Configuration warnings and messages:

- The CLI logs a warning for each setting that `[extend]` ignores. A
  `disabledRules` ID that names no rule of the base turns nothing off, and
  so does any `disabledRules` ID in a file without a base. A rule with the
  ID of a base rule keeps the `skipReport` and `[[rules.required]]` of the
  base rule, so its own `skipReport = true` or other list has no effect.
  A `targetRules` ID of a base that is skipped also gives a warning (see
  below). The warning names the rule ID, the setting and the configuration
  file. The CLI logs at most 100 such warnings and then the number of the
  others. Findings and exit codes do not change. The library records the
  warnings on the compiled configuration (`CompiledConfig::warnings`,
  `CompiledConfig::warnings_omitted`, `ConfigWarning`). The Go, Python and
  Node.js packages do not report them.
- The CLI logs a warning when the configuration has no rules and does not
  extend the built-in rules, for example a `.gitleaks.toml` with only an
  allowlist. Such a scan finds nothing. Set `useDefault = true` in
  `[extend]` to scan with the built-in rules.
- The CLI shows the message of a configuration error in
  `RUSTLEAKS_CONFIG_TOML` or `GITLEAKS_CONFIG_TOML`, as it does for a
  `--config` file, instead of only "validation error". Parse and decode
  errors still show only their kind and position. For a file read through
  `[extend]`, the new errors leave out the key, pattern or value of that
  file.

These changes give other findings with some configurations:

- A `dir` scan, and a scan of the first level of an archive, follow
  `condition = "AND"` on a global allowlist without `targetRules`. Before,
  they skipped every file whose path matched its `paths`, without reading
  it, also when `regexes`, `stopwords` or `commits` did not match, as
  Gitleaks does. So a global allowlist such as `condition = "AND"`,
  `paths = ['vendor/']` and `regexes = ['EXAMPLE']` hid every secret under
  `vendor/`, and one with `paths = ['.*']` made the scan read no file. Such
  files are now read, and the allowlist hides only findings that match
  every field, as in a `git` scan and in the library. A scan with such an
  allowlist can report new findings and take longer. To skip a folder
  unread, use a global allowlist with only `paths`. An allowlist under
  `OR`, or under `AND` with only `paths`, still skips files unread.
- A global allowlist with `targetRules` in a base configuration, read
  through `[extend] path` or `useDefault`, now applies to the base rules
  that it names and that remain after the merge, at every `[extend]` level,
  as [Extending a
  configuration](docs/user/configuration.md#extending-a-configuration)
  says. Before, the merge dropped it. Such configurations can report fewer
  findings than before: the findings that the base hides when you use it on
  its own. A rule of the extending file with the ID of a base rule keeps
  the allowlist. A target that names no rule of the base is skipped, and so
  is a rule that a file at any level above the base turns off with
  `disabledRules`, also when the rule stays because another rule needs it.
  The CLI logs a warning for each. Such an allowlist that hides every
  finding of a rule that it applies to now fails to load
  (`ConfigError::AllowlistMatchesEverything`).
  The built-in rules have no such allowlists.
- If you turn off `curl-auth-user` with `disabledRules`, or hide some of its
  findings with a `targetRules = ["curl-auth-user"]` allowlist or with a rule
  allowlist in an extending configuration, do the same for the new rule
  `rustleaks.curl-auth-user-command`. Otherwise it reports those
  credentials.

Other changes:

- Scans can report more findings, so that more secret occurrences have a
  finding with their exact range. A baseline or ignore file does not cover
  the new findings. Default rule changes below lists the rule changes.
- Findings of `jwt-base64` and `microsoft-teams-webhook` change. The secret
  of a `jwt-base64` finding is now the token up to its first line break, or
  the whole match when that line holds fewer than 40 body bytes, and the
  secret of a `microsoft-teams-webhook` finding is the whole URL. Their
  `Secret`, `Entropy` and secret range change. The match, lines and columns
  of `microsoft-teams-webhook` findings stay the same. The match of a
  `jwt-base64` token without `=` padding now takes a line break only when
  more token text follows it, and not before a line that starts with
  `ZXlK`. So its `Match`, `EndLine` and `EndColumn` change in these cases:
  - Tokens on consecutive lines each get their own finding. Before, one
    finding covered them all, and its secret was a part of the first token.
    The other tokens were only in its `Match`, so `--redact` did not hide
    them. With `--max-decode-depth 0` and in the library, they had no
    finding of their own.
  - With CRLF line breaks, the `\r` after the token and the blank lines
    after it are no longer in its `Match`. Its `EndColumn` is 1 less, or
    its `EndLine` is the line of the token.
  - A next line of `=` padding, or a next line that is only `Z`, `ZX` or
    `ZXl`, is no longer in its `Match`.

  A token whose first line holds fewer than 40 body bytes keeps its old
  match, which still runs on over the next lines, tokens included.
  A baseline made with an earlier version no longer matches these findings,
  so make the baseline again. Ignore file entries keep working, because a
  fingerprint holds the file, rule and line, not the secret.
- Stopwords and secret allowlists now read the token or URL of these two
  rules, as they read the secret of every other rule. This holds for the
  global ones and for allowlists that you add. A token or URL that holds one
  of the two global stopwords, `abcdefghijklmnopqrstuvwxyz` or the UUID
  `014df517-39d1-4453-b7b3-9930c563627c`, is no longer reported, and an
  allowlist of yours can now hide a finding that it did not hide before.
- Scans report curl credentials whose password only starts with a
  placeholder word, `x`, `*`, a value in square brackets or a shell
  variable. Examples are `admin:tokenQ7m2Z9v4`, `admin:password123`,
  `admin:testing`, `admin:xxxx1234`, `"admin:**Q7m2Z9v4"`,
  `'admin:[x]Q7m2'`, `'admin:$HOME/Q7m2'` and `admin:$5Q7m2`, also after a
  later `:` in a quoted credential. They also report the password
  `x-oauth-basic` after a user that is not a shell variable, such as a
  token. `curl-auth-user` used to hide all of these as placeholders. A
  password that is all placeholder, such as `admin:password`,
  `admin:xxxxxxxx` or `admin:$PASS`, is still hidden. A baseline or ignore
  file does not cover the new findings.
- `rustleaks.ibm-cloud-user-api-key` no longer reports a value after `ibm`,
  `ibmcloud` or `bx` inside a longer word, so a `bx` near the end of a
  random test value in a list no longer makes the next value a finding.
  These names are no longer read:
  - `ibm` or `bx` after an ASCII letter or digit in a run-together name, such
    as `myibmkey=<value>`, `MYIBMKEY=<value>`, `xbx_key=<value>`,
    `abx = "<value>"` or `myBxKey=<value>`;
  - a name that was reported only through a `bx` inside a later word, such
    as `IBM_CLOUD_PROD_SBX_API_KEY=<value>`. Its name after `IBM` is longer
    than the 20 characters that the rule reads, so only the `BX` of `SBX`
    matched.

  A name that starts with these words, such as `IBMCLOUD_API_KEY=`,
  `TF_VAR_ibmcloud_api_key=`, `ibmApiKey:` or `bx_api_key=`, is still
  reported, and so is a camelCase name with `Ibm` or `IBM` after a lowercase
  letter or digit, such as `defaultIbmCloudApiKey:` or `myIBMKey=`. When the
  word follows `_`, as in `TF_VAR_ibmcloud_api_key=`, or is a camelCase
  `Ibm` or `IBM`, the match now starts one byte earlier, at the `_`, letter
  or digit. Its start column is then 1 less and its baseline entry no
  longer matches. Ignore file entries keep working.
- When a newly reported `azure-ad-client-secret` finding comes right before
  one that earlier versions reported, the match of the finding that earlier
  versions reported no longer starts with the delimiter between them. Its
  start column grows by 1, so its baseline entry no longer matches.
- A `generic-api-key` finding (or one of another rule with `generic` in its
  ID) is now dropped only when another rule's secret covers the same bytes.
  Before, it was dropped when another secret on the same line held the same
  text anywhere, so a password that repeated a token on the same line had
  no finding. A generic finding in decoded text and a finding in the input
  as written no longer drop each other. Two findings in decoded text drop
  each other only when their locations overlap, as for findings from the
  same encoded value.
- When a scan is cancelled while findings are filtered, a generic finding
  whose dropping finding is not returned stays in the partial result.
- [Using rustleaks-core](docs/user/library.md#redacting-or-rewriting-scanned-text)
  lists what to check when a program removes secrets from text.
- Scans with the built-in rules report tokens that are followed by
  punctuation or by a non-ASCII character. 128 built-in rules that find a
  token by its own form needed a quote, a backtick, whitespace, a
  semicolon, a literal `\n` or `\r` or the end of the input after a token.
  So a key written as `<key>,`, `(<key>)`, `?key=<key>&next=1`, `<key>.` at
  the end of a sentence, or `<key>` before a no-break space gave no
  finding. These rules now also accept such endings. A baseline or ignore
  file does not cover the new findings.
- 189 more built-in rules, which find a value after a keyword and an
  assignment operator, such as `discord_secret = <value>`, also accept these
  endings, with one difference. When the value of such a rule can hold its
  keyword, `,`, `:`, `>`, `|` and `?` do not end it. These are also assignment
  operators, so a name that holds the keyword could otherwise end at one of
  them and hide the value after it, as in
  `discord,<name with discord>,<value>`. A period then ends the value only
  before a character other than whitespace, a quote, a backtick or an
  operator.
- With the new endings and start boundaries, a finding that earlier
  versions reported keeps its rule ID, secret and match, with these
  exceptions. Their baseline entries no longer match.
  When the rule ID changes, as in the second and third cases, the
  fingerprint changes too, so an ignore file entry for the finding no
  longer matches either.
  - `jwt` at the end of a sentence reported a wrong part of the token: the
    payload, the signature and the period. It now reports the whole token.
  - An 84-byte xAI key before one of the new endings is now reported by
    `rustleaks.xai-api-key-delimiter` instead of `rustleaks.xai-api-key-80`.
  - A value that `generic-api-key` reported can now be reported by the
    specific rule of its keyword instead. Examples are a value before a
    literal `\N` or `\R`, as for `rustleaks.ngrok-api-key` and
    `rustleaks.telnyx-api-v2-key`, and a Terraform password in a `.tf` or
    `.hcl` file whose closing quote is followed by `)`, `]` or `}`.
    `hashicorp-tf-password` reports such a password with its quotes.
  - A `rustleaks.brave-search-api-key` match now holds the byte after the key,
    when there is one, so its end column grows by 1.
  - A `github-pat`, `github-oauth`, `github-app-token`,
    `github-refresh-token`, `rustleaks.xai-api-key-80`,
    `rustleaks.deno-organization-token` or
    `rustleaks.postman-collection-token` token right after an escape, such as
    a literal `\n`, `%2F` or `ESC[0m`, has the escape in its match. Its start
    column is the column of the escape.
- Eight rules report fewer tokens inside random Base64 and base64url text.
  `github-pat`, `github-oauth`, `github-app-token`, `github-refresh-token`,
  `rustleaks.deno-organization-token`, `rustleaks.postman-collection-token`
  and `rustleaks.xai-api-key-80` had no boundary before the token, so
  random Base64 and base64url text gave findings. A token that directly
  follows a letter, a digit or `_` is no longer reported, unless that
  character ends an escape that Default rule changes below lists.
  `rustleaks.brave-search-api-key` no longer reports a token that is
  directly followed by `+` or `/`, or a part of a longer run of letters,
  digits, `_` and `-`. Before you upgrade, check that you do not rely on
  such a finding.
- `generic-api-key` reports fewer values in a list of padded Base64 values,
  one on each line, such as digests or public keys. When a value held `key`,
  `api` or `auth` by chance, the rule read its `=` padding as an assignment
  and reported the next value. That value is no longer reported when the value
  before it ends in `==` or holds a `+`. So a list of values that end in `==`
  gives no such finding, and a list of Base64 values that end in one `=` gives
  fewer. A Base64url list of values that end in one `=` gives the same
  findings as before. A value on the line after a name such as `API_KEY=`,
  `myCompanyBackendCredentials=` or `paymentGatewayV2Credentials=` is still
  reported. A name alone on its line that has one of these signs, such as
  `backend+service+credentials=`, is read as a value, and a padded value on
  the next line is then not reported. So is the left side of a comparison that
  ends in `==` on its own line.
- Scans no longer miss a secret because a large input was cut in the middle
  of its line. A file, standard input or an archive member larger than
  100,000 bytes is scanned in parts. This holds for `dir` and `stdin` scans,
  and for archive members in `git` scans with `--max-archive-depth` of 1 or
  more. The added lines of Git history are not split and do not change. A
  part with no blank line near its end was cut after a fixed number of
  bytes, wherever that fell, and a secret across the cut was missed. A part
  now ends after its last line break, and the rest of that line starts the
  next part. In a 2,150,000-byte file with one GitHub token on each of its
  50,000 lines, 63 tokens were missed before. A baseline or ignore file does
  not cover the new findings. See [Parts of a
  file](docs/user/resource-limits.md#parts-of-a-file).
- The parts of an input no longer depend on how its bytes arrive. Before,
  standard input from a pipe was cut where a read ended, so the same bytes
  could give other findings than a file, and other findings from run to
  run. The check that skips binary input also sees the same first bytes on
  every run now. A 7z archive member is split like a file with the same
  bytes. Rustleaks now scans a part of standard input only when the part is
  full or the input ends. So a scan that `--timeout` stops while a program
  still writes its output reports nothing from the part that was being
  read, up to 125,000 bytes.
- Every part now takes 100,000 bytes before it looks for its end. Before,
  the parts after the first part of a file were under 30,000 bytes, and
  often only 4,000 to 7,000 bytes in a file with regular blank lines. A
  rule with `keywords` scans a part only when the part holds one of its
  keywords. So in a large input, a rule whose pattern does not need its
  keyword can now report a value that is far from the keyword. The entry
  on lost findings below names such rules and gives numbers. The larger
  parts take more memory while they wait to be scanned. With the default
  number of detection threads, the peak memory of a `dir` scan of one 16
  MiB file with one long line went from about 34 MiB to about 45 MiB. For
  one 4 MiB JSON file, it went from about 30 MiB to about 36 MiB.
- In a file without a line break, only the start of the file is checked for
  a binary format. Before, the start of each part was checked, and the rest
  of the file was skipped when a part happened to start like a binary file,
  for example with `MZ`. The rest of such a file is now scanned.
- Because the parts of an input larger than 100,000 bytes end in other
  places, some findings in such inputs change once:
  - `StartLine` and the fingerprint of a finding do not change, so ignore
    file entries keep working.
  - `StartColumn` and `EndColumn` change by 1 for a finding on a line that
    was the first line of a part and no longer is, or that now is one.
    Columns on the first line of a part are 1 lower than on later lines; see
    [Line and column
    numbers](docs/user/reports.md#line-and-column-numbers). For a finding
    on a line that was cut, the columns counted from the cut. They now count
    from the start of the line.
  - `EndLine` and `EndColumn` change for a match that ran past the last
    line break of its part, or that now does. For such a match, `EndLine`
    is `StartLine` and `EndColumn` is 0.
  - A baseline entry matches only when the columns are equal, so such a
    finding comes back as new. Make the baseline again.
- For the same reason, an input larger than 100,000 bytes can lose a finding
  that an earlier version reported. There are three ways:
  - A secret that takes several lines, such as a private key, when a part
    now ends at one of its line breaks. In a test file of 3,000 key blocks
    without blank lines, 35 blocks that were found are now missed, and 169
    that were missed are now found.
  - A secret on a line longer than 125,000 bytes, when that line is now cut
    inside the secret. Such a line is cut every 125,000 bytes, about four
    times less often than before.
  - A value that is on another line than the keyword of its rule, when the
    keyword is now in another part. This affects rules where one form of
    the value needs no keyword, such as `rustleaks.ibm-cloud-user-api-key`
    and `sourcegraph-access-token`. In 15 public repositories, 19
    `sourcegraph-access-token` findings came in this way. The
    `rustleaks.ibm-cloud-user-api-key` findings that came or went this way
    were all in test data, and that rule no longer reports them (see
    above).

  A scan in parts can miss these three kinds of finding in any version. A
  scan with `--complete-profile` reads each file as one part.
- Findings keep their source line only for a `template` report, the only
  report that shows it, in its `Line` field. With the larger parts above, a
  finding on a long line, such as in minified code, would otherwise hold a
  copy of that line, up to 125,000 bytes, until the report was written.
  Take a 128 MiB folder of minified JavaScript with 246 findings. With
  0.3.1, the peak memory of a `dir` scan of it was about 76 MiB with 12
  detection threads and about 44 MiB with one. It is now about 76 MiB and
  about 37 MiB. If findings kept their lines, it would be about 105 MiB and
  about 68 MiB. Findings, reports and `--complete-profile` limits do not
  change. The library has the same choice:
  `ScanOptions::builder().keep_lines(false)` leaves `Finding::line` empty,
  and the default keeps the lines.
- With the larger parts above, a rule would search a whole part whenever
  the part held one of its keywords or required literals anywhere. More
  rules now start their searches only near such a literal: the connection
  password rules of `rustleaks-connections-v1`, which have no keywords, and
  rules whose literal is not one of their keywords, such as `lob-api-key`
  and `typeform-api-token`. A `dir` scan of the GitLab source tree took
  about 10, 8 and 6 percent less time than with 0.3.1 with one, two and
  four detection threads, and about 15 percent less with 12. Findings,
  reports and exit codes do not change. Loading the built-in rules takes
  about 5 percent more CPU instructions than with 0.3.1, for the longer
  patterns of the new token endings and for the analysis that finds these
  searches. A library caller that reads `ScanUsage::collected_spans`
  without a collected-span limit can see other values for these rules, as
  for the rules that already searched this way.
- `serde_json` is updated from 1.0.154 to 1.0.157 in the lockfiles, so the
  released binaries and packages are built with it. Version 1.0.157 fixes
  RUSTSEC-2026-0649 and RUSTSEC-2026-0650. Both need the `raw_value` feature
  of `serde_json`, which Rustleaks does not turn on, so Rustleaks was not
  affected. Findings, reports and baselines do not change. An application
  that uses the library resolves its own `serde_json` version, and
  `rustleaks-core` still accepts any 1.x version. The audit is in
  `docs/dependency-audits/serde_json-1.0.157.md`.
- A configuration file with many arrays or inline tables where an inline
  table needs a key, followed by deep nesting, could stop Rustleaks with a
  stack overflow instead of a parse error. A configuration can come from the
  scanned folder, as `.rustleaks.toml` or `.gitleaks.toml`, so a file in a
  scanned repository could stop the scan. Such a file now fails to load with
  a parse error (`ConfigError::Parse`), like other malformed TOML. The fix is
  in `toml_parser` 1.1.6; this update brings 1.1.7 with `toml` 1.2.3.
- The lockfiles update `brotli-decompressor` to 6.4.2, `lzma-rust2` to
  0.26.0, `toml` to 1.2.3, `toml_parser` to 1.1.7, `rawzip` to 0.5.3, `sha2`
  to 0.11.3 and `compcol` to 0.8.1. The RAR2 code that Rustleaks compiles
  from `compcol` is unchanged. Findings can change for two kinds of
  archive. A file named as a ZIP archive, in the zip64 format, with other
  data in front of it, such as a script, now opens; the next entry says
  how such a file is scanned. A Brotli stream with more than 2^24 commands
  that write nothing now decodes instead of failing. An XZ or 7z stream
  with an LZMA2 chunk that may not follow the one before it still fails,
  but the message of its issue can differ. The audits are in
  `docs/dependency-audits/maintenance-2026-12-07.md`.
- With `--max-archive-depth` above 0, a ZIP scan also scans the data in
  front of the first member as plain text, also in a zip64 file. This can
  add findings under the path of the ZIP, with lines and columns counted
  from the start of the ZIP. File limits and the binary check apply to this
  data. Rustleaks scans it only when it can find where the first member
  starts within the archive entry limit. When the search fails, the archive
  gets an issue, also when its members can still be read. At the archive
  depth limit, a ZIP or RAR file with other data before its signature is now
  scanned whole as a plain file, as with `--max-archive-depth 0`, and then
  gives the `skipping archive: exceeds maximum archive depth` warning for
  its members. This finds secrets in the data in front, and in members
  stored without compression. Version 0.3.1 skipped such a file at the
  limit, unless it was a zip64 file that did not open. In a complete scan,
  such a file larger than the `target_bytes` of the profile is not scanned
  and gives only the warning, which does not make the scan incomplete. See
  [Archives](docs/user/configuration.md#archives).
- `serde`, `serde_core` and `serde_derive` are updated from 1.0.229 to
  1.0.230 in the lockfiles, so the released binaries and packages are built
  with them. Version 1.0.229 of all three was yanked from crates.io, so
  Cargo no longer selects it for a new lockfile. No advisory names these
  crates. Version 1.0.230 removes code for Rust versions before 1.71, which
  Rustleaks did not compile. Findings, reports and baselines do not change.
  An application that uses the library resolves its own `serde` version,
  and `rustleaks-core` still accepts any 1.x version. The audit is in
  `docs/dependency-audits/serde-1.0.230.md`.

### Default rule changes

- Global allowlist of `gitleaks.toml`, and its copies in the rule
  allowlists of `rustleaks-providers-v1` and `rustleaks-connections-v1`:
  the `true`, `false` and `null` regex is now `(?i)^(?:true|false|null)$`
  and hides only these whole values. It used to hide every secret that
  starts with `true`, contains `false` or ends with `null`.
- `generic-api-key`: the line allowlist for `--mount=type=secret,` now also
  needs the secret to hold a Docker BuildKit mount option: `id=`, `target=`,
  `dst=`, `destination=`, `required=`, `mode=` or `env=`. The line allowlist
  for `import { ... } from "..."` needs the whole line to be the import
  statement. They used to hide every finding on such a line.
- New rule `rustleaks.curl-auth-user-command` in `rustleaks-extra-v1`. It
  starts from `curl-auth-user`, but the text between `curl` and `-u` or
  `--user` stays inside one curl command. That text cannot hold the word
  `curl`, or `;`, `|`, `&`, `)` or a backtick outside quotes. It continues
  over a line break only after a backslash, after a caret or a backtick
  that follows a space, or when the next line starts with an option such as
  `-H`. So the rule reports the credential of an earlier curl command too,
  and not the `-u` value of another command, such as
  `docker run -u user:group`, after one of these ends. It also reports a
  `-u` that starts an indented line after 5 continued lines. The match of
  `curl-auth-user` is unchanged, so it reports only the credential of the
  later command when two are on one line. A reviewed overlap drops the new
  rule's finding when `curl-auth-user` reports the same credential at the
  same bytes. In decoded text both rules can report the same credential.
- `curl-auth-user` and `rustleaks.curl-auth-user-command`: three entries of
  the placeholder allowlist now read the whole credential, with optional
  quotes around it. They hide a credential only when all of its password is
  a placeholder. The placeholders are `changeit`, `changeme`, `pass`,
  `passwd`, `password`, `pwd`, `test` and `token`, runs of `x` or `*`
  joined by `-`, `.` or `_`, a value in square brackets, and one shell
  variable such as `$1`, `$PASS` or `${PASS}`. A shell variable user with
  the password `x-oauth-basic` is hidden too. Before, they hid every
  credential with one of these starts after any `:`, and any credential
  with `:$` and a variable. Nothing that was reported before is hidden now.
  The other three entries are unchanged.
- `azure-ad-client-secret`: `;` can come before the secret, and `^` and `$`
  match at line ends. A secret can also start where a previous match used
  the delimiter: at a word boundary when it starts with a letter, digit or
  `_`, and after another non-word byte when it starts with `~` or `.`. Each
  secret of a list separated by single spaces, commas or line breaks is
  reported; every second one was missed.
- `sidekiq-sensitive-url`: the host can end at any byte that cannot
  continue a host name, also a line break, a quote or a space. A URL at the
  end of a line was missed.
- `jwt-base64`: the secret is the token up to its first line break, or the
  whole match when the first line holds fewer than 40 body bytes. It used
  to be the encoded header name. The match still runs over line breaks, but
  the match of a token without padding whose first line holds 40 or more
  body bytes now takes a line break only before a body byte. It ends before
  a line that starts with `ZXlK`, as the next token does, or that is only
  `Z`, `ZX` or `ZXl`. So each such token on consecutive lines, with LF or
  CRLF line breaks, has its own finding. A line that starts with another
  case of `ZXlK` still continues the match. A token whose first line holds
  fewer than 40 body bytes keeps the match it had, which can run on over
  the tokens on the next lines. The rule no longer has an
  entropy check: the check read the header name, whose entropy is always
  above 2.5, so it never rejected a match.
- `microsoft-teams-webhook`: the secret is the whole URL. It used to be one
  group of the webhook ID. Its groups are now non-capturing.
- `rustleaks.connection-string.password.password-first`: the line
  exclusion for a password between two host properties is replaced by four
  reviewed overlaps with `rustleaks.connection-string.password.double-quoted`,
  `single-quoted`, `odbc-braced` and `unquoted`. The password-first finding
  is dropped only when one of them reports the same password at the same
  bytes. When a line holds two connection strings that each start with the
  password, the first password is now reported too. In decoded text both
  rules can report the same password.
- 48 rules in `gitleaks.toml` and 80 rules in `rustleaks-providers-v1`,
  listed below, end in the shared delimiter group and find a token by its
  own form. After a token each of them also accepts one character other
  than an ASCII letter, a digit, `_`, `+`, `/`, `=`, `.`, `-`, `(`, `[` or
  `{`. It also accepts a period that is followed by such a character or by
  the end of the input. The old endings come first, so a match that they
  accept keeps its bytes. The rule still does not report a token that is
  followed by one of the listed characters, or by a period and more text.
  A rule with a companion rule for escaped quotes, a vertical tab or `,`,
  `]`, `)` and `}` leaves those endings to the companion. Such a
  Gitleaks-based rule accepts a backslash only before the end of the input
  or before a character that cannot begin or continue a token. A rule also
  leaves out a character that its own token can hold. The [provider rule
  reference](crates/rustleaks-core/default/rustleaks-providers-v1.md#shared-boundaries)
  lists these details. The rules in `gitleaks.toml`:
  - `adobe-client-secret`, `anthropic-admin-api-key`, `anthropic-api-key`,
    `authress-service-client-access-key`,
    `aws-amazon-bedrock-api-key-long-lived`
  - `cloudflare-origin-ca-key`
  - `databricks-api-token`, `digitalocean-access-token`, `digitalocean-pat`,
    `digitalocean-refresh-token`
  - `facebook-access-token`, `facebook-page-access-token`,
    `flyio-access-token`
  - `gcp-api-key`, `grafana-api-key`, `grafana-cloud-api-token`,
    `grafana-service-account-token`
  - `heroku-api-key-v2`, `huggingface-access-token`,
    `huggingface-organization-api-token`
  - `infracost-api-token`, `intra42-client-secret`
  - `jwt`
  - `maxmind-license-key`
  - `notion-api-token`, `npm-access-token`
  - `octopus-deploy-api-key`, `openai-api-key`
  - `planetscale-api-token`, `planetscale-oauth-token`,
    `planetscale-password`, `postman-api-token`, `prefect-api-token`,
    `pulumi-api-token`
  - `readme-api-token`, `rubygems-api-token`
  - `scalingo-api-token`, `sendgrid-api-token`, `sendinblue-api-token`,
    `sentry-user-token`, `settlemint-application-access-token`,
    `settlemint-personal-access-token`, `settlemint-service-access-token`,
    `shippo-api-token`, `square-access-token`, `stripe-access-token`
  - `vault-batch-token`, `vault-service-token`
  The rules in `rustleaks-providers-v1`:
  - `rustleaks.association.aikido-client-secret`,
    `rustleaks.association.exoscale-api-key`,
    `rustleaks.association.helper.aikido-client-id`,
    `rustleaks.association.helper.auth0-domain-v1`,
    `rustleaks.association.helper.langfuse-public-key-v1`,
    `rustleaks.association.helper.mongodb-atlas-service-account-id`,
    `rustleaks.association.helper.ramp-client-id`,
    `rustleaks.association.helper.razorpay-key-id-v1`,
    `rustleaks.association.helper.upstash-redis-rest-url-v1`,
    `rustleaks.association.langfuse-secret-key-v1`,
    `rustleaks.association.mongodb-atlas-service-account-secret`,
    `rustleaks.association.planetscale-api-token`,
    `rustleaks.association.ramp-client-secret`,
    `rustleaks.association.salesforce-access-token-v1`,
    `rustleaks.association.supabase-project-api-key`
  - `rustleaks.cartesia-api-key`, `rustleaks.cerebras-api-key`,
    `rustleaks.cloudsmith-api-key`
  - `rustleaks.deno-account-token`, `rustleaks.devin-personal-api-key`,
    `rustleaks.devin-service-api-key`, `rustleaks.devin-service-user-token`,
    `rustleaks.dockerhub-organization-access-token`,
    `rustleaks.dockerhub-personal-access-token`
  - `rustleaks.elastic-cloud-api-key`
  - `rustleaks.figma-personal-access-token`, `rustleaks.flyio-flyv1`
  - `rustleaks.gcp-gemini-api`, `rustleaks.grafana-api-key-base64`,
    `rustleaks.groq-api-key`
  - `rustleaks.ionic-personal-access-token`
  - `rustleaks.labelbox-api-key`, `rustleaks.labelbox-recursion-api-key`,
    `rustleaks.lichess-personal-access-token`, `rustleaks.llama-cloud-api-key`
  - `rustleaks.mailersend-api-token`,
    `rustleaks.mercury-production-api-token`,
    `rustleaks.mergify-application-key`, `rustleaks.minimax-api-key`,
    `rustleaks.miro-access-token`
  - `rustleaks.neon-api-key`, `rustleaks.nuget-api-key`,
    `rustleaks.nvidia-api-key`, `rustleaks.nylas-api-key`
  - `rustleaks.onesignal-rich-authentication-token`,
    `rustleaks.onfido-live-api-token-ca`,
    `rustleaks.onfido-live-api-token-eu`,
    `rustleaks.onfido-live-api-token-us`,
    `rustleaks.openai-api-key-20-segment`, `rustleaks.openrouter-api-key`
  - `rustleaks.paddle-live-api-key`, `rustleaks.persona-production-api-key`,
    `rustleaks.pinecone-api-key-pcsk`, `rustleaks.pinterest-access-token`,
    `rustleaks.polar-oauth-access-token`,
    `rustleaks.polar-organization-access-token`,
    `rustleaks.polar-personal-access-token`,
    `rustleaks.posthog-personal-api-key`,
    `rustleaks.proof-full-access-api-key`
  - `rustleaks.redirect-pizza-api-token`, `rustleaks.render-api-key`,
    `rustleaks.replicate-api-token`, `rustleaks.resend-api-key`,
    `rustleaks.rootly-api-key`, `rustleaks.runpod-api-key`
  - `rustleaks.samsara-api-token`, `rustleaks.segment-public-api-token`,
    `rustleaks.supabase-management-token`
  - `rustleaks.temporal-cloud-api-key`, `rustleaks.thunderstore-api-token`,
    `rustleaks.togetherai-api-key`
  - `rustleaks.unkey-root-key`, `rustleaks.upcloud-api-token`
  - `rustleaks.val-town-api-token`, `rustleaks.vercel-ai-gateway-key`
  - `rustleaks.wakatime-api-key-prefixed`,
    `rustleaks.workato-developer-api-token`
  - `rustleaks.xai-api-key-delimiter`, `rustleaks.xendit-production-api-key`
  - `rustleaks.zuplo-consumer-api-key`
- `jwt`: the same endings, as a second branch of the expression. The first
  branch is the old expression, so a token before a literal `\n` keeps its
  match.
- 72 rules in `gitleaks.toml` and 53 rules in `rustleaks-providers-v1` find a
  value after a keyword and an assignment operator, and their value can hold
  the keyword. Two of them are in this group to be safe, although their value
  cannot hold it: `rustleaks.association.helper.miro-client-id`, whose value
  is digits, and `rustleaks.association.helper.mux-access-token-id-v1`, whose
  value is hexadecimal. These rules get the endings of the rules above, except
  that `,`, `:`, `>`, `|` and `?` do not end a value. These are also
  assignment operators, so a name that holds the keyword could otherwise hide
  the value after it. A period ends a value only before a character other than
  whitespace, a quote, a backtick or an operator. The rules in
  `gitleaks.toml`:
  - `adafruit-api-key`, `airtable-api-key`, `algolia-api-key`,
    `alibaba-secret-key`, `asana-client-secret`, `atlassian-api-token`
  - `beamer-api-token`, `bitbucket-client-id`, `bitbucket-client-secret`,
    `bittrex-access-key`, `bittrex-secret-key`
  - `cloudflare-api-key`, `codecov-access-token`, `cohere-api-token`,
    `coinbase-access-token`, `confluent-access-token`, `confluent-secret-key`,
    `contentful-delivery-api-token`
  - `datadog-access-token`, `defined-networking-api-token`,
    `discord-client-secret`, `droneci-access-token`, `dropbox-api-token`,
    `dropbox-long-lived-api-token`, `dropbox-short-lived-api-token`
  - `etsy-access-token`
  - `fastly-api-token`, `finicity-client-secret`, `finnhub-access-token`,
    `flickr-access-token`, `freshbooks-access-token`
  - `gitter-access-token`, `gocardless-api-token`
  - `hashicorp-tf-password`
  - `intercom-api-key`
  - `jfrog-api-key`, `jfrog-identity-token`
  - `kraken-access-token`
  - `launchdarkly-access-token`, `linkedin-client-id`,
    `linkedin-client-secret`, `looker-client-id`, `looker-client-secret`
  - `mapbox-api-token`, `mattermost-access-token`, `messagebird-api-token`
  - `netlify-access-token`, `new-relic-insert-key`, `new-relic-user-api-id`,
    `new-relic-user-api-key`, `nytimes-access-token`
  - `okta-access-token`
  - `plaid-client-id`, `plaid-secret-key`, `privateai-api-token`
  - `rapidapi-access-token`
  - `sonar-api-token`, `sumologic-access-id`, `sumologic-access-token`
  - `telegram-bot-api-token`, `travisci-access-token`, `twitch-api-token`,
    `twitter-access-secret`, `twitter-access-token`, `twitter-api-key`,
    `twitter-api-secret`, `twitter-bearer-token`, `typeform-api-token`
  - `yandex-access-token`, `yandex-api-key`, `yandex-aws-access-token`
  - `zendesk-secret-key`
  The rules in `rustleaks-providers-v1`:
  - `rustleaks.association.auth0-client-secret-v1`,
    `rustleaks.association.browserstack-access-key-v1`,
    `rustleaks.association.helper.auth0-client-id-v1`,
    `rustleaks.association.helper.aws-secret-access-key`,
    `rustleaks.association.helper.browserstack-username-v1`,
    `rustleaks.association.helper.exoscale-api-secret`,
    `rustleaks.association.helper.miro-client-id`,
    `rustleaks.association.helper.mux-access-token-id-v1`,
    `rustleaks.association.helper.ovh-application-key`,
    `rustleaks.association.helper.ovh-consumer-key`,
    `rustleaks.association.helper.paypal-client-id-v1`,
    `rustleaks.association.helper.tableau-personal-access-token-name-v1`,
    `rustleaks.association.helper.wiz-client-id-v1`,
    `rustleaks.association.helper.zoho-client-id-v1`,
    `rustleaks.association.miro-client-secret`,
    `rustleaks.association.mux-access-token-secret-v1`,
    `rustleaks.association.ovh-application-secret`,
    `rustleaks.association.paypal-client-secret-v1`,
    `rustleaks.association.razorpay-key-secret-v1`,
    `rustleaks.association.upstash-redis-rest-token-v1`,
    `rustleaks.association.wiz-client-secret-v1`
  - `rustleaks.beamer-api-token-context-vt`
  - `rustleaks.clickup-personal-api-token`, `rustleaks.crates-io-api-key`
  - `rustleaks.databento-api-key`,
    `rustleaks.defined-networking-api-token-context-vt`
  - `rustleaks.endorlabs-api-key`, `rustleaks.endorlabs-api-secret`,
    `rustleaks.etsy-open-api-key`
  - `rustleaks.fullstory-api-key`
  - `rustleaks.hashicorp-tf-password-context-vt`,
    `rustleaks.highnote-secret-live-key`
  - `rustleaks.kagi-api-key`, `rustleaks.kimi-api-key`,
    `rustleaks.klaviyo-api-key`
  - `rustleaks.mem0-api-key`, `rustleaks.midtrans-production-server-key`,
    `rustleaks.monday-api-token`
  - `rustleaks.ngrok-api-key`
  - `rustleaks.okta-access-token-context-vt`, `rustleaks.ollama-api-key`
  - `rustleaks.pagerduty-authorization-token`
  - `rustleaks.sonar-api-token-context-vt`, `rustleaks.stability-ai-api-key`
  - `rustleaks.telegram-bot-api-token-context-vt`,
    `rustleaks.telnyx-api-v2-key`, `rustleaks.typeform-api-token-context-vt`
  - `rustleaks.voyageai-api-key`
  - `rustleaks.workos-production-api-key`
  - `rustleaks.yandex-access-token-context-vt`,
    `rustleaks.yandex-api-key-context-vt`,
    `rustleaks.yandex-aws-access-token-context-vt`
  - `rustleaks.zai-api-key`
- 28 rules in `gitleaks.toml` and 36 rules in `rustleaks-providers-v1` find a
  value after a keyword and an assignment operator, and their value cannot
  hold the keyword. They get the endings of the rules above.
  `rustleaks.instantly-api-key` is one of them although its value can hold the
  keyword: the value ends in `==`, and the rule does not accept `=` between
  the keyword and the operator. The rules in `gitleaks.toml`:
  - `adobe-client-id`, `asana-client-id`
  - `cisco-meraki-api-key`, `cloudflare-global-api-key`
  - `discord-api-token`, `discord-client-id`
  - `facebook-secret`, `finicity-api-token`
  - `heroku-api-key`, `hubspot-api-key`
  - `kucoin-access-token`, `kucoin-secret-key`
  - `linear-client-secret`, `lob-api-key`, `lob-pub-api-key`
  - `mailchimp-api-key`, `mailgun-private-api-token`, `mailgun-pub-key`,
    `mailgun-signing-key`, `messagebird-client-id`
  - `new-relic-browser-api-token`
  - `plaid-api-token`
  - `sendbird-access-id`, `sendbird-access-token`, `sentry-access-token`,
    `sidekiq-secret`, `snyk-api-token`, `squarespace-access-token`
  The rules in `rustleaks-providers-v1`:
  - `rustleaks.abuseipdb-api-key`
  - `rustleaks.association.ebay-client-secret`,
    `rustleaks.association.polymarket-api-key`,
    `rustleaks.association.zoho-client-secret-v1`
  - `rustleaks.checkout-secret-key`, `rustleaks.cursor-api-key`
  - `rustleaks.datadog-api-key`, `rustleaks.deepseek-api-key`
  - `rustleaks.elevenlabs-api-key`
  - `rustleaks.fal-api-key`, `rustleaks.figma-personal-access-header-token`
  - `rustleaks.heroku-api-key-context-vt`,
    `rustleaks.hubspot-api-key-context-vt`, `rustleaks.hunter-api-key`
  - `rustleaks.instantly-api-key`
  - `rustleaks.lob-api-key-context-vt`
  - `rustleaks.mailchimp-api-key-context-vt`,
    `rustleaks.mailgun-private-api-token-context-vt`,
    `rustleaks.mailgun-signing-key-context-vt`
  - `rustleaks.opsgenie-api-key`
  - `rustleaks.pinecone-api-key-uuid`, `rustleaks.plaid-api-token-context-vt`,
    `rustleaks.polymarket-private-key`, `rustleaks.postmark-api-token`
  - `rustleaks.rainforest-pay-production-api-key`, `rustleaks.retell-api-key`
  - `rustleaks.scaleway-secret-key`, `rustleaks.sidekiq-secret-context-vt`,
    `rustleaks.snyk-api-token-context-vt`,
    `rustleaks.squarespace-access-token-context-vt`
  - `rustleaks.virustotal-api-key`, `rustleaks.vultr-api-key`
  - `rustleaks.wakatime-api-key-uuid`, `rustleaks.woocommerce-consumer-secret`
  - `rustleaks.zoho-oauth-token`, `rustleaks.zoho-zapi-key`
- `rustleaks.ibm-cloud-user-api-key`,
  `rustleaks.association.helper.polymarket-api-secret` and
  `rustleaks.association.helper.polymarket-passphrase` keep the endings that
  they always had. The keyword of the two Polymarket helpers, `poly` and up to
  20 of any character before `secret` or `passphrase`, can run past a
  delimiter. With a new ending, a name that holds `poly` could end there and
  hide the value after it.
- `github-pat`, `github-oauth`, `github-app-token`, `github-refresh-token`,
  `rustleaks.deno-organization-token`, `rustleaks.postman-collection-token`
  and `rustleaks.xai-api-key-80`: the token must start at an ASCII word
  boundary, or right after an escape that ends in a letter or a digit. Such an
  escape is a backslash and one letter, such as `\n`, `\t`, `\b` or `\f`, or
  a backslash and 1 to 3 digits, such as `\0` or `\040`. It can be a
  `\uXXXX`, `\UXXXXXXXX` or `\xNN` escape, a PowerShell escape such as
  `` `n ``, a percent escape such as `%20`, or a quoted-printable escape such
  as `=3D`. It can also be an ANSI control sequence such as `[32m`, `[K`,
  `[?25l` or `[38:5:1m`, with or without the escape byte before it, so a
  token is still reported in a log from which a tool removed that byte. The
  escape byte can also be written as `\u001b`, `\x1b`, `\033`, `\e`, `\E`
  or `^[`. Another sequence that starts with the escape byte, such as
  `ESC(B`, counts too. So a token at the start of a JSON string value after
  `\b` or `\f` is reported. The escape is part of the match and not of the
  secret.
  `rustleaks.deno-organization-token` and
  `rustleaks.postman-collection-token` must also end at an ASCII word
  boundary. The GitHub rules and `rustleaks.xai-api-key-80` have no end
  boundary, so they still report the start of a longer token.
- `rustleaks.brave-search-api-key`: the token must be followed by the end of
  the input or by a character other than an ASCII letter, a digit, `_`, `-`,
  `+` or `/`. That character is part of the match and not of the secret. The
  rule used to end at a word boundary.
- `rustleaks.ibm-cloud-user-api-key`: `ibm`, `ibmcloud` or `bx` must start
  the input or follow a character other than an ASCII letter or digit.
  `Ibm` or `IBM`, with a capital `I`, can also follow an ASCII lowercase
  letter or digit, as in a camelCase name. When the character before the
  word is `_`, a lowercase letter or a digit, it is part of the match and
  not of the secret. The rule used to start a match at these words
  anywhere, also inside a longer word or a random value.
- `generic-api-key`, new allowlist "Padded Base64 values on consecutive
  lines": it hides a finding whose match is two lines that each hold one
  padded Base64 or base64url value and nothing else, apart from indentation
  and quotes. Each value is at least 20 characters and a multiple of four long
  and ends as an encoder writes it. The first one also ends in `==` or holds a
  `+`. A name before `=` does neither, in whatever mix of cases it writes its
  words. A name on its own line is read as a value only when it has one of
  these two signs, as `backend+service+credentials=` does, so a padded Base64
  value alone on the next line is not reported.
- `generic-api-key`: between the operator and the value, a line break can no
  longer follow two quote characters. So an empty quoted value, such as
  `TOKEN=""`, does not take the next line as its value, and the next line's
  own assignment is reported instead, with its own secret. Before, a line
  such as `API_KEY=false` or `API_KEY=from-env` after `TOKEN=""` was
  reported as one secret. A value on the line after a name, such as
  `api_key:` and then the value on the next line, is still reported, also
  in quotes.
- The connection rules of `rustleaks-connections-v1` and
  `rustleaks.mongodb-password` no longer report a development password at a
  local host. A new full-match allowlist hides the finding when both hold.
  Every host of the match is `localhost`, a `.localhost` name, an address
  from `127.0.0.0` to `127.255.255.255`, `[::1]` or `0.0.0.0`; the semicolon
  forms also accept `(local)`, `.` and `(localdb)`, and the libpq forms a
  socket directory. The password is 1 to 16 lowercase letters followed by up
  to 4 digits, or `yourStrong(!)Password`. Any other password at a
  local host is still reported, because a tunnel or port forward can reach a
  real database through `localhost`. The 3 Git credential URL rules and the
  MongoDB comma rule have no such allowlist.
- `rustleaks.service-uri-password` and `rustleaks.other-service-uri-password`
  now report a password at `localhost` or a `.localhost` name when it is not
  a development password. They used to hide every password at these hosts.
  A development password at `127.0.0.1` or `0.0.0.0` is now hidden.
- `rustleaks.other-service-uri-password` also matches `valkey://`,
  `valkeys://` and `sftp://` URIs.

## [0.3.1] - 2026-12-02

0.3.1 reports secrets that four built-in allowlists hid, and adds a way to
notice changes to the built-in rules. If you upgrade from 0.3.0, expect new
findings with the built-in rules; Default rule changes below lists the
causes. No finding of 0.3.0 is lost. The library and the Go, Python and
Node.js packages add to their APIs and change nothing that exists.

- Scans with the built-in rules can report more findings. Two
  `generic-api-key` allowlists for hex digests and Git object IDs matched
  hash and revision words inside longer names, so they hid hex secrets under
  names such as `SHARED_SECRET`, `HMAC_SHA256_KEY`, `marshal_token`,
  `hash_secret` or `SESSION_SECRET_PREV`. Rustleaks reports these values
  again, and it also reports hex values under camelCase hash names, such as
  `apiKeySha256`, which it hid before. Two Rustleaks rules also report
  more: some Vault service tokens in escaped strings, and service URI
  passwords in files such as `site-specific.env`. No finding is lost.
  Default rule changes below lists the changed allowlists. A baseline or
  ignore file does not cover the new findings.
- Each release now lists every added, removed or changed built-in rule and
  allowlist under Default rule changes.
- To notice a change of the built-in rules when you upgrade, compare the
  SHA-256 of the built-in rules with a value that you recorded:
  `config::BUILTIN_RULES_SHA256` in `rustleaks-core`,
  `rustleaks.BuiltinRulesSHA256()` in Go,
  `rustleaks.builtin_rules_sha256()` in Python and
  `builtinRulesSha256()` in Node.js. The value changes whenever the text of
  a built-in rule changes, including its regex, entropy, keywords and
  allowlists.
- The native library of the Go, Python and Node.js packages has ABI number
  4, and the Node.js addon has native ABI 2, so a package works only with
  the library of its own release.

### Default rule changes

- `generic-api-key`, allowlist "Hex digests assigned to hash-like names".
  The hash word is md5, sha, sha1, sha224, sha256, sha384, sha512, digest,
  checksum, fingerprint, hash or etag. It must start the name or follow
  `_`, `.`, `-`, a space or a tab, and it must end the name, with an
  optional hex, sum or value suffix. The allowlist used to match the word anywhere in the name and
  inside longer words. Digests under names such as `api_key_sha`,
  `token_sha256`, `secret_hash` or `key_md5sum` are still not reported.
  Hex values under `SHARED_SECRET`, `webhook_shared_secret`,
  `HMAC_SHA256_KEY`, `sharepoint_client_secret`, `marshal_token`,
  `hash_secret`, `sha_secret`, `github_sha_token` and camelCase names such
  as `apiKeySha256` are reported.
- `generic-api-key`, allowlist "Git object IDs assigned to commit or
  revision names". Commit or revision must end the name with the same
  boundary, and `rev` is no longer a revision name, because it also ends
  `prev` and starts `reverse`. Object IDs under names such as
  `auth_commit` and `auth_revision` are still not reported. Hex values
  under `SESSION_SECRET_PREV`, `token_rev` and `api_rev` are reported.
- `rustleaks.vault-service-token-delimiter`: the exclusion of a letters-only
  legacy `s.` token reads the whole secret. It used to match the `s.` inside
  an `hvs.` token whose first 24 characters after the prefix are letters,
  and hid that token.
- `rustleaks.service-uri-password` and
  `rustleaks.other-service-uri-password`: the path exclusion for spec files
  needs `spec` or `specs` as a whole part of the file name, as in
  `app.spec.ts`, `app_spec.rb` or `spec_helper.rb`. It used to hide
  findings in files such as `site-specific.env` or `app.special.yml`.

## [0.3.0] - 2026-11-30

0.3.0 adds three packages that scan text and bytes for secrets inside your
program, with the same engine and built-in rules as the `rustleaks`
command. They are the Go module `github.com/joshgarnett/rustleaks-go`, the
Python package `rustleaks` on PyPI and the Node.js package `rustleaks` on
npm. See
[Using the Go package](docs/user/go.md), [Using Rustleaks from
Python](docs/user/python.md) and [Using Rustleaks from
Node.js](docs/user/node.md). Homebrew and Scoop install 0.3.0. Scans use
less CPU time than with 0.2.0. Peak memory is lower for some inputs and
higher for others, depending on the input and the number of detection
threads; the 0.3.0-alpha.1 section gives examples.

This section lists the changes since 0.3.0-alpha.3. If you upgrade from
0.2.0, also read the sections of 0.3.0-alpha.1, 0.3.0-alpha.2 and
0.3.0-alpha.3 in
[CHANGELOG.md](https://github.com/joshgarnett/rustleaks/blob/main/CHANGELOG.md).
From those sections, check these changes before you upgrade from 0.2.0:

- Rustleaks finds secrets on the last line of a file that does not end
  with a newline when an earlier line has an allow comment. Scans of such
  files can report new findings.
- In `rustleaks-core`, a `Fragment` starts at line 1 unless you set another
  start line. Line numbers and fingerprints of findings from such fragments
  are 1 higher, so a baseline recorded from them no longer matches. The
  `rustleaks` command's findings do not change.

Check these changes before you upgrade from 0.2.0 or from a 0.3.0
pre-release:

- `rustleaks-core` needs Rust 1.97 or later. Release builds use Rust
  1.97.1.
- The native library of the Go, Python and Node.js packages has ABI number
  3, so a package works only with the library of its own release. More
  than 4,096 rule IDs still give a rule selection error
  (`ConfigRuleSelection` in Go, `kind == "rule_selection"` in Python and
  `kind` `"ruleSelection"` in Node.js). Its message now comes from the
  engine and is the same in all three packages: "rule selection exceeds
  the 4096-item safety limit".
- Breaking change in the Go package: the `ConfigErrorKind` constants are
  named after their type, like the other kind constants. Replace
  `rustleaks.KindConfig` with `rustleaks.ConfigLoad` and
  `rustleaks.KindRuleSelection` with `rustleaks.ConfigRuleSelection`. The
  values and their `String` names do not change.
- Breaking change in the Python package: `Engine.rules` is a property that
  returns a tuple of `Rule` values. Replace `engine.rules()` with
  `engine.rules`.
- Breaking change in the Python package: `TextEncodingError` has a `field`
  attribute that names the argument with the text that cannot be encoded:
  `"text"`, `"path"`, `"config"` or `"rules[N]"` for the rule ID at index
  N. Its constructor takes `field` as a third argument:
  `TextEncodingError(message, position, field)`.
- Breaking change in the Node.js package: the error constructors no longer
  take a code or a termination. Use `new RustleaksError(message, options)`
  and `new IncompleteScanError(message, details)`. Each class sets its own
  `code`, and each `IncompleteScanError` class its `termination`.
  `RustleaksError.code` has the new exported type `RustleaksErrorCode`
  instead of `string`.
- Breaking change in `rustleaks-core`: the rule file composition, scan
  explanation, review record and offline validation API is removed: the
  `native`, `explanation`, `triage` and `validation` modules, with
  `NativePolicy`, `NativeEngine`, `NativeScanOutcome`,
  `NativePolicyIdentity`, `NativeExtension`, `NativePolicyError` and its
  kinds, and `NATIVE_POLICY_VERSION`. No Rustleaks command or package used
  it. To scan with every built-in rule, use
  `ConfigLoader::new().load_default()` and `Engine::builder`. To scan with
  some of them, call `select_rules` on the loaded configuration. A caller
  can no longer add a rule file of its own with the fields that only the
  built-in rule files use (`bytes-v1` regexes, byte entropy tables,
  `buffer-v1` relations, secret predicates and `[[overlaps]]`). Its own
  rules stay possible in the Gitleaks configuration format, alone or on top
  of the built-in rules with `[extend] useDefault = true`. The rule file
  texts are now `config::EXTRA_RULES_V1`, `config::PROVIDER_RULES_V1` and
  `config::CONNECTION_RULES_V1`, and the `*_RULES_V1_SHA256` constants are
  removed. Findings do not change.
- Breaking change in `rustleaks-core`: the `source` field of
  `ConfigError::Parse` and `ConfigError::Decode` is a `config::TomlError`
  instead of a `toml::de::Error`. Its `line()` and `column()` give the
  1-based place of a parse error in the text, also for a file read through
  `[extend]`, and its `message()` gives the error without the place or the
  quoted text. `Display` does not change, and `source()` returns `None`,
  since `Display` already gives the `toml` error. A decode error has no
  line or column. Like `toml::de::Error`,
  `TomlError` implements `Clone`, `PartialEq` and `Eq`.
- Breaking change in `rustleaks-core`: public items that nothing used are
  removed. Use `config::AllowlistSpec` instead of `config::RawAllowlist`,
  `config::Condition` instead of `config::AllowlistCondition`, and
  `rustleaks_core::model::Base64Mode` instead of
  `rustleaks_core::Base64Mode`.
- Breaking change in `rustleaks-core`: `ConfigError`, `ConfigOrigin`,
  `BaselineParseError`, `BaselineLoadError`, `IgnoreIssue` and `Base64Mode`
  are `#[non_exhaustive]`, so a later release can add a variant. A `match`
  on them outside the crate needs a wildcard arm. Their variants do not
  change.
- TAR members whose path is in a PAX extended header, such as paths longer
  than 100 bytes or paths that are not ASCII, are reported under their full
  path. Python's `tarfile`, bsdtar and Go write such paths. The file path
  and fingerprint of findings in such members change, so baseline and
  ignore file entries for them need the new fingerprint. A PAX `size`
  record sets the size of the member. A GNU long link (`K`) entry holds the
  target of a link, and is no longer scanned as a file.
- With `--max-archive-depth` above 0, a file whose name contains an
  archive or compressed-file suffix, but whose content does not start like
  that format, is scanned as a plain file at every archive depth. Examples
  are `deploy.target.yml`, `docker-compose.branch.yml` and a file under
  `site.brand/` in a ZIP archive. Before, such a file gave a corrupt
  archive or decode warning and was not scanned, and a complete scan was
  incomplete. So scans can report more findings. A file that starts like
  its format and is damaged later still gives a warning. An empty file
  with an archive name no longer gives a warning. Brotli has no signature,
  so a `.br` file is read as Brotli when its first 512 bytes decode and no
  other bytes follow a stream that ends in them. Other bytes after a longer
  Brotli stream give a decode warning. Before, they were skipped without
  one. See [Archives](docs/user/configuration.md#archives).

- A rule `entropy` written as a TOML string with more than 800 significant
  digits is read as the correctly rounded number. Before, it was read as
  Go's `strconv.ParseFloat` reads it, which can differ: `1` followed by 801
  zeros and `e-801` gave 0.01 instead of 1. Shorter values, hexadecimal
  values, `inf` and `nan` read as before.
- A 7z archive that cannot be read gives a read warning with the system
  error, and a cancelled scan of one stops as cancelled. Before, both gave
  a corrupt archive warning. An LZ4 file that cannot be read also gives a
  read warning with the system error, instead of a decode warning.
- Other bytes after the end of a zlib stream, such as in a `.zz` file, give
  a decode warning. Before, they were skipped without one. The decoded
  bytes are still scanned and their findings reported, also in a
  `--complete-profile` scan, which the warning makes incomplete. The
  warning for other bytes after a Brotli stream works the same way.
  DEFLATE data in ZIP members does not change.
- A TAR member size in the GNU base-256 form, which GNU tar writes for
  members of 8 GiB or more, is read. Before, it was read as 0, and the
  member body gave an invalid TAR header checksum warning. Such a member is
  above the default 4 GiB member limit, so it gives a limit warning, unless
  a complete profile sets a larger `archive_member_bytes`.
- In a `--complete-profile` scan with an `operation_issues` limit, the
  warning for a worker panic is no longer dropped when source warnings fill
  the limit.
- `RequiredFinding::redacted` in `rustleaks-core` masks the secret of a
  required finding as `Finding::redacted` masks the primary secret, also in
  its match and line. For a required finding from decoded text, it replaces
  the whole line, which holds the secret in encoded form.
  `RequiredFinding::redacted_secret` returns only the masked secret.
  `Finding::redacted` still leaves required findings unchanged.
- `config::MAX_CONFIG_FILE_BYTES` in `rustleaks-core` is the 16 MiB size
  limit of `FileSystemResolver`, for a caller that reads configuration
  files itself. The CLI uses it.
- When `ConfigLoader::load_resolved` in `rustleaks-core` cannot resolve its
  path, the `ConfigError::Resolve` message starts with "failed to load
  config" instead of "failed to load extended config". An `[extend] path`
  that cannot be resolved keeps "failed to load extended config". The kind
  does not change. The loader marks the `ResolverError` of an
  `[extend] path`, so it is no longer equal to a `ResolverError::new` with
  the same path, origin and message, and its `Debug` output shows
  `extension: true`.
- `ResolverError::io_kind` in `rustleaks-core` returns the
  `std::io::ErrorKind` of the I/O error that caused the error, and
  `ResolverError::with_io_kind` sets it. `FileSystemResolver` and the CLI
  set it, so a caller can tell a missing file from a permission error.
- `BaselineParseError::Json` in `rustleaks-core` returns the JSON error
  from `source()`. `ScanBudgetKind` implements `Display`, and
  `ScanTermination` messages name the budget in words, such as "fragment
  scan work units budget exceeded".
- Report templates that use `now` or `date` fail when the template is
  read, before the scan, like other unsupported functions. Templates have
  no clock. Before, `{{ now | date "2006-01-02" }}` failed only after the
  scan, and `{{ if now }}` was true.
- `--report-format` ignores letter case and surrounding spaces also with
  `--report-template`. Before, `-f TEMPLATE --report-template report.tmpl`
  failed with "report format must be template".
- A `--report-path` that names a folder fails before the scan starts, with
  exit code 1. Before, it failed after the whole scan.
- When a write to the `--report-path` file fails, the CLI no longer tries
  to write the rest of the buffered report to the file again before it
  reports the error. Writes to standard output already worked this way.
  When a template fails for another reason, such as its output limit, the
  part that it rendered stays in the file, as on standard output.
- In a SARIF report, a finding of a rule that has only a `path` pattern,
  such as `pkcs12-file`, has `startLine`, `startColumn`, `endLine` and
  `endColumn` set to 1. Before, they were 0, which SARIF 2.1.0 does not
  allow. JSON, CSV, JUnit and template reports still give line and column
  0. See [SARIF](docs/user/reports.md#sarif).
- In a SARIF report, `endLine` and `endColumn` give where the match ends
  for a match that starts before the last line break of a file or other
  piece and ends after it. An example is a private key at the end of a file
  without a final line break. Before, `endLine` was the start line and
  `endColumn` was 0, which SARIF 2.1.0 does not allow. JSON, CSV, JUnit and
  template reports and baselines keep `EndColumn` 0 for such a match. In
  `rustleaks-core`, the new `Location::last_line` and
  `Location::last_column` give the end of such a match.
- Clearer CLI errors. A template that cannot be read names the file and
  the reason (`could not read template report.tmpl: ...`), and a template
  over 1 MiB fails with `template file is larger than the 1 MiB limit`. An
  unsupported template function reads `template does not support "env" at
  byte 3`. A complete profile that cannot be opened names the file and the
  reason. With `--complete-profile`, a source link that cannot be sized
  logs the same warning as a link that cannot be built.
- The Go package's error for a bad option value, such as a negative decode
  depth or a path over 32,768 bytes, wraps the new
  `rustleaks.ErrInvalidOption`, so `errors.Is(err,
  rustleaks.ErrInvalidOption)` tells it apart from other errors. The
  message does not change.
- When the native library rejects a call as an invalid argument, the
  Python package raises `LibraryError` with `kind == "engine"`, as the Go
  and Node.js packages do, instead of the base `Error`.
- In the Go and Python packages, a scan whose context, token or timeout
  stops it while it waits for a scan thread of the native library does not
  start. It stops as cancelled or past its deadline, with no findings and
  zero usage, as in the Node.js package. Before, it started and ran until
  the engine's first check.
- After a failed addon load, the next `createEngine()` of the Node.js
  package tries to load the addon again, so a program can recover after
  the platform package is installed.
- In the Node.js package, a waiting scan whose `AbortSignal` has a
  `reason` getter that throws rejects with the thrown value. Before, it
  could stop the scans that waited behind it, or throw from the abort
  listener.
- With libuv 1.52 or later, a `UV_THREADPOOL_SIZE` with invalid UTF-8
  could let the Node.js package accept more workers than Node's thread
  pool had. The package now never reads a larger pool size than libuv.
- On Windows, when no loaded module exports every Node-API function that
  the Node.js addon needs, the error names a missing function of the first
  module that exports any of them, not of an executable that exports none.
- The npm packages of a stable release older than the version that the
  `latest` dist-tag names are published with the dist-tag
  `latest-MAJOR.MINOR`, such as `latest-0.3`, so `npm install rustleaks`
  keeps giving the newest stable release. Pre-releases still go to
  `next`, except a pre-release older than the one that `next` names,
  which gets `next-MAJOR.MINOR`, so `npm install rustleaks@next` keeps
  giving the newest pre-release.
- In `licenses/index.json` of the GNU Linux release archives, each glibc
  notice records `linking_exception` in its `origin`: whether its source
  file grants glibc's linking exception. The [corresponding source
  instructions](release/corresponding-source/README.md#glibc-objects-in-the-python-library-and-the-nodejs-addon)
  list the glibc objects in the library of the `manylinux_2_28` wheels and
  in the GNU Linux Node.js addon. Each is built from a source with the
  exception.

## [0.3.0-alpha.3] - 2026-11-29

- A Node.js package, `rustleaks` on npm, scans text and bytes for secrets
  inside your program, with the built-in rules, a rule selection or your
  own TOML configuration. It needs Node 24 or later and installs a prebuilt
  addon for each of the eight supported systems from a
  `@rustleaks/binding-*` optional dependency, with no install script.
  `createEngine()` builds an engine; `scanText` and `scanBytes` run on
  Node's thread pool and resolve with `{ findings, usage }`. Scans take an
  `AbortSignal`, a `timeoutMs` and budgets. One signal cancels every scan
  that uses it, even when another listener stops the abort event. The
  package ships TypeScript declarations. Findings keep the secret, match
  and line out of `console.log`, `JSON.stringify` and spread, and cannot
  be cloned. Install pre-releases with `npm install rustleaks@next`. See
  [Using Rustleaks from Node.js](docs/user/node.md).
- `rustleaks-bindings-VERSION.SHA256SUMS` and its attestation bundle on each
  GitHub release also list the nine npm tarballs, so you can check a
  tarball from the registry with `gh attestation verify`. Each platform
  package holds one `THIRD_PARTY_NOTICES.txt` that lists only the
  components of its addon. See [Checking the Go, Python and Node.js
  package files](docs/user/verifying-releases.md#go-python-and-nodejs-package-files).
- Breaking change in the Python package: `Engine.scan` and
  `Engine.scan_text` return a frozen `rustleaks.ScanResult` instead of a
  list. `result.findings` is a tuple of the findings, and `result.usage` is
  a `Usage` with what the scan used. Replace `for f in engine.scan(data)`
  with `for f in engine.scan(data).findings`, and compare with `()` instead
  of `[]`. A `ScanResult` has no truth value: `if engine.scan(data):` and
  `bool(result)` raise `TypeError`, instead of being true for every scan.
  Test `result.findings`.
- The Python `path` argument also takes `bytes` and `os.PathLike[bytes]`,
  so path rules and path allowlists work for file names that are not valid
  UTF-8. Findings report such a path as `bytes`, so the type of
  `Finding.path` is now `str | bytes | None`. A `str` path is still
  encoded as strict UTF-8.
- The Python package raises `ConfigError` with `kind == "rule_selection"`
  when `rules` names more than 4,096 IDs, as the Go package does, instead of
  `rustleaks.Error`.
- A Python scan whose `timeout` has already passed raises
  `ScanTimeoutError` before it takes a worker, after the checks for a
  closed engine and a cancelled token, as the Go package does. So
  `timeout=0` always raises before the scan starts, with a `usage` of all
  zeros.
- Breaking change in the Go package: `Engine.ScanString` and
  `Engine.ScanBytes` return `(Result, error)` instead of
  `([]Finding, error)`. `Result.Findings` holds the findings, and
  `Result.Usage` says what a finished scan used. Replace
  `findings, err := engine.ScanString(...)` with
  `result, err := engine.ScanString(...)` and read `result.Findings`.
- Breaking change in the Go package: `Finding.Redacted` is removed. Use the
  `WithRedaction` option, which masks the secret in the same way.
- The Go package returns an `*InputTooLargeError`, with the input `Size`
  and the `Limit`, for an input over the input limit. It wraps
  `ErrInputTooLarge`, so `errors.Is` checks keep working.
  `Engine.MaxInputBytes` returns the limit.
- A Go scan now checks whether the engine is closed before it checks the
  context, so a closed engine returns `ErrClosed` even when the context is
  done. The scan checks its options, the input size, a closed engine, a
  cancelled context and a passed deadline in that order, as the Python
  package does.
- Breaking change in the Go and Python packages: a scan path longer than
  32,768 bytes is rejected before the scan starts. Go returns an error
  from the scan, and Python raises `ValueError`. The native library
  rejects such a path too, and its ABI number is now 2, so a package works
  only with the library of its own release. The findings of one scan
  share one copy of the path.
- In `rustleaks-core`, the findings of a fragment whose path is a
  `ByteText::from_shared` value share that one copy of the path instead of
  each holding its own. Git scans of the `rustleaks` command build paths
  this way, so a file with many findings uses less memory. Findings,
  spans and fingerprints do not change.

## [0.3.0-alpha.2] - 2026-11-28

- The Go package's README is its full user guide, on GitHub, on pkg.go.dev
  and in the module cache. `docs/user/go.md` now points to it. The module
  also publishes its examples, so pkg.go.dev and `go doc` show them and
  `go test github.com/joshgarnett/rustleaks-go` runs them. The package
  documentation has an overview with headings and links.
- On Linux and macOS, a Go build with `CGO_ENABLED=0` now fails with
  `undefined: rustleaks_needs_cgo_on_linux_and_macos_set_CGO_ENABLED_1`
  instead of `build constraints exclude all Go files`. On Linux, a build
  with a musl C compiler and without `-tags musl`, or with a glibc C
  compiler and `-tags musl`, now stops in the C compiler with a message
  that names the fix, instead of failing to link.
- Each `lib/<platform>` Go module now holds one `THIRD_PARTY_NOTICES.txt`
  instead of a `licenses/` folder. It lists only the components of that
  module's native library, gives each license text once and writes the
  Rust standard library notices as text. `go mod vendor` copies it, so a
  vendored program keeps the notices. The full catalog stays in the
  `licenses/` folder of each release archive.
- The Linux Go archives no longer carry libc++ and libc++abi objects, which
  the Rust code does not use. The archives are about 3 MB smaller.
- macOS Go builds no longer print `ld: warning: ignoring duplicate
  libraries: '-lSystem'`.
- On Windows, the Go package sets the read-only mode of the DLL it writes
  to the user cache folder through the open file, and changes no other
  file mode in that folder.
- The `rustleaks-go` repository has a `SECURITY.md` that points to the
  Rustleaks security policy.
- The PyPI page of the Python package, and the long description in each
  wheel's metadata, hold the full Python guide. The guide adds scanning
  files and folders, an asyncio example, common mistakes, the oldest glibc,
  musl and macOS versions that the wheels support, and what to do when pip
  finds no wheel. `bindings/python/examples/` has six example programs.
- The Python package exports the type aliases `Base64Mode`, `BudgetName`,
  `ConfigErrorKind`, `LibraryKind` and `Termination`, so you can annotate
  options and error attributes with them. The docstrings give the default,
  range and meaning of every option and the errors that `scan` raises.
- A `LibraryError` that the Python package raises when its native library
  is missing, cannot load or has another version names the interpreter,
  the platform and the next step to take.
- The PyPI metadata of the Python package adds a `Security Policy` link and
  more classifiers and keywords.
- Each GitHub release has `rustleaks-bindings-VERSION.SHA256SUMS`, with the
  checksums of the eight Python wheels and of the native library in each Go
  platform module, and `rustleaks-bindings-VERSION.attestation.jsonl`, a
  GitHub build provenance attestation that names each of those files. Check
  a wheel or a library from the Go module cache with `gh attestation verify
  FILE --repo joshgarnett/rustleaks`. See [Checking the Go, Python and
  Node.js package files](docs/user/verifying-releases.md#go-python-and-nodejs-package-files).
- The Python wheels are uploaded to PyPI with PEP 740 attestations, so PyPI
  shows that `publish-python.yml` in this repository published them. Check
  one with `pypi-attestations verify pypi`. The 0.3.0a1 wheels have none.

## [0.3.0-alpha.1] - 2026-11-27

- A Go package, `github.com/joshgarnett/rustleaks-go`, scans bytes for
  secrets in process with every built-in rule, a selection of them, or your
  own configuration. It has engine and scan options, budgets, context
  deadlines and cancellation, and findings whose printed, logged and JSON
  forms leave out the secret. It uses cgo on Linux and macOS and loads a DLL
  without cgo on Windows. Its defaults are those of `rustleaks-core`: decode
  depth 0 and allow comments honored. See [Using the Go
  package](docs/user/go.md).
- New Python package `rustleaks` for CPython 3.12 and later. It scans bytes
  and text in process with the same engine and built-in rules as the
  `rustleaks` command, and can select rules, extend them or replace them
  with a TOML configuration. It supports budgets, timeouts, cancellation and
  scans on many threads. Its defaults are those of `rustleaks-core`: no
  decoding and allow comments honored. See
  [Using Rustleaks from Python](docs/user/python.md).
- The Python package uses the PEP 440 form of the Rustleaks version, which
  pip compares: 0.3.0-alpha.1 is the package version 0.3.0a1, so install it
  with `python -m pip install rustleaks==0.3.0a1`. The Go module uses the
  version itself, `v0.3.0-alpha.1`. Homebrew and Scoop keep 0.2.0, because
  a pre-release is not added to the tap or the bucket.
- In `rustleaks-core`, a `Fragment` starts at line 1 unless you set
  another start line, so findings from direct scans number lines like the
  `rustleaks` command. Before, the default was 0. `Fragment::new`,
  `Fragment::builder` and `Fragment::default` all start at line 1. Line
  numbers in findings, and the fingerprints that sessions build from them,
  are 1 higher for fragments that did not set a start line. A baseline
  recorded from such findings matches by start line, so its entries no
  longer match until you record it again. Call
  `FragmentBuilder::start_line(0)` to keep the old numbers. A finding of a
  rule that has only a `path` pattern still has line 0. The `rustleaks`
  command already set the start line of every fragment, so its findings,
  reports, baselines and exit codes do not change.
- Rustleaks finds secrets on the last line of a file that does not end with
  a newline when an earlier line has an allow comment (`gitleaks:allow` or
  `rustleaks:allow`). Before, the line of such a finding started at the
  start of the scanned piece, so an allow comment on any earlier line hid it.
  The same applies to the last line of any scanned piece of input without a
  final newline. The template `Line` field of these findings now holds only
  the last line, starting with the newline before it, as on other lines, and
  line allowlists (`regexTarget = "line"`) match against that line. Line
  and column numbers and fingerprints do not change. Scans of such files can
  report new findings; add an allow comment on the line of the secret or an
  ignore entry where a finding is not a secret.
- Git history scans with several detection threads finish sooner. The first
  `git log` batches start while `git rev-list` still lists the commits, and
  their results wait until the list is complete. On the rails history with 12
  detection threads, a scan took about 9 percent less time and peaked about
  30 MB higher. Findings, reports and exit codes do not change.
- The Linux and macOS release binaries are 25 to 30 percent smaller, and
  start with about 10 percent fewer instructions. They are built with
  link-time optimization. Scan speed does not change.
- The macOS release binaries have a Mach-O UUID (`LC_UUID`). They are
  linked against a newer macOS SDK, and dyld on recent macOS refuses to
  start such a binary without a UUID. Earlier releases left the UUID out.
- Scans use less CPU time, and scans of large folder trees with many
  detection threads use less memory. Each detection thread now keeps its own
  pattern search caches. All threads together keep an estimated 128 MiB of
  them, and each thread at least 8 MiB. A thread frees the caches it used
  least recently when it reaches its share. Before, each pattern kept caches
  for every thread that searched it and never freed them. Scans also skip
  rules whose keywords do not occur without visiting them, allocate less in
  the decoder and in commit and stop word checks, and check for cancellation
  less often. The decoder skips bytes that cannot start an encoded value.
  Git history scans keep one copy of each commit's metadata for all of its
  fragments, hand Git output to the parser in larger pieces, and allocate
  each hunk once. Lowercasing text that is not all ASCII copies each run of
  ASCII bytes at once, and searches for line ends and substrings use
  `memchr`. `rustleaks-core` and `rustleaks-sources` now depend on `memchr`
  directly; it was already in their dependency graph. These numbers compare
  with 0.2.0 on an Apple M5 Ultra with 12 detection threads. A folder scan
  of the gitlab tree peaked at 208 MB instead of 318 MB and used 14 percent
  less CPU time. A folder scan of the Linux tree used 24 percent less CPU
  time. Git history scans of
  rails and django used 15 and 19 percent less CPU time and up to 7 percent
  more memory. Findings, reports and exit codes do not change.
- In `rustleaks-core`, `ScanScratch` and `Engine::scan_fragment_with_scratch`
  let a thread that scans many fragments reuse search caches and buffers,
  with a limit on the caches. The outcome is the same as with
  `Engine::scan_fragment_controlled`. The new
  `ScanCancellation::reads_state_only` method lets the engine poll a signal
  that only reads a flag once for a run of work units instead of once per
  unit. It returns false by default and true for `AtomicBool`, and the
  `rustleaks` command's scan threads use it too. A scan cancelled through
  such a signal can stop at a later checkpoint and report more work units
  than before.
- In `rustleaks-core`, `ByteText::from_shared` is public. It wraps shared
  bytes without copying them. Cloning a `ByteText` still copies its bytes.

## [0.2.0] - 2026-11-24

0.2.0 is the first Rustleaks release that is not a pre-release. It can be
installed with Homebrew, Scoop, or the new `.deb` and `.rpm` packages.
Rustleaks no longer tracks a Gitleaks revision. Gitleaks configuration files,
ignore files, baselines, allow comments and the legacy Gitleaks names keep
working.

Check these changes before you upgrade:

- SARIF reports name the tool `rustleaks` and JUnit reports name the suite
  `rustleaks`. GitHub code scanning opens new alerts for existing findings
  once.
- In `rustleaks-core`, the default configuration has every built-in rule, as
  the CLI does. `ConfigLoader::with_builtin_rules`,
  `honor_gitleaks_allow`, `UPSTREAM_REVISION` and `DEFAULT_CONFIG_REVISION`
  are removed.
- When two built-in rules report the same secret, one finding is reported.
  Baseline and ignore entries for the dropped findings no longer match.
- Git history scans now read files that `.gitattributes` marks as binary, and
  can report more findings.

- On Unix, a new `--report-path` file is created with mode `0600`, so only
  its owner can read it. Before, it got the default mode from the umask. An
  existing file keeps its owner and mode.
- A symbolic link at `--report-path` is refused: the scan fails with exit
  code 1 before it starts, and the file that the link points to is not
  changed. Before, Rustleaks followed the link and replaced that file. On
  Unix, `/dev/stdout`, `/dev/stderr` and `/dev/fd/N` still work. On
  Windows, `NUL` and the other DOS device names still work. `-` still
  writes to standard output.
- A `--baseline-path` file larger than 256 MiB is not loaded. As with a
  baseline that cannot be read, Rustleaks logs an error and scans without
  the baseline. Before, a baseline file of any size was read into memory.
- A RAR3 member compressed with PPMd that sets a model larger than 64 MiB is
  skipped with a limit warning, together with the rest of its RAR archive.
  The RAR format allows models of up to 256 MiB, and Rustleaks used to build
  them, which could take more than 2 GB of memory for one small archive.
  Members with a model of 64 MiB or less decode as before.
- A normal scan now reads a file whose name ends in `.tgz` as a
  gzip-compressed TAR archive, as a complete scan already did. Before, a
  normal scan skipped such a file as binary, so secrets inside it were
  missed. A `.tgz` file that does not start with the gzip magic bytes is
  read as its other suffixes name it, such as `x.tar.tgz` as a TAR, and
  otherwise as a plain file. In a normal scan, a gzip `x.gz.tgz` is read as
  a gzip stream of one file. Before, a complete scan reported such files as
  a decode issue.
- Git runs with `LC_ALL=C` and without `LANGUAGE` during scans and remote
  discovery, unless the caller's command environment sets them. With a
  translated Git, harmless rename-limit and auto-gc warnings were reported
  as Git errors, a repository without a remote failed discovery, and a
  complete scan could end incomplete.
- bzip2 input whose blocks hold random or already compressed data, such as
  a `.tar.bz2` of JAR files or images, now decodes. Before, decoding stopped
  with `huffman bitstream truncated` and the rest of the input was not
  scanned. The decoder also no longer keeps the whole compressed input in
  memory.
- bzip2 files with several streams, as written by `pbzip2` or joined with
  `cat`, are decoded in full. Before, only the first stream was scanned, with
  no warning. Data after the last stream that is not a bzip2 stream gives a
  decode issue.
- 7z archives with many Zstandard members no longer allocate and zero the
  whole 7z memory limit for each block. One buffer is reused from block to
  block, and a block without Zstandard frees it.
- A 7z LZMA coder with fewer than 5 property bytes gives the decode issue
  `LZMA properties too short` instead of `7z decoder panicked on untrusted
  input`. Other 7z decode and limit issues show a plain message instead of
  Rust debug text.
- `ReviewPolicy::for_builtin` works when the policy has two or more
  built-in rule files, including every built-in rule as the CLI uses them.
  It returned `ReviewError::InvalidReference` because policy references did
  not allow the `,` that the built-in reference uses. Policy references now
  allow `,`.
- The `rustleaks-core` crate package no longer includes
  `data/cl100k_base.tiktoken`, which only tests use.
- `CompiledRule` equality no longer depends on whether the rule came from a
  rule file added with `NativePolicy::with_pack`.

- `git` history scans and `--staged` scans now report secrets in text files
  that the repository's `.gitattributes` marks as binary, such as with
  `*.env -diff` or `*.lock binary`. Git showed no patch for these files, so
  Rustleaks skipped them without a warning, and a complete scan still
  counted as complete. `git log` and `git diff --staged` now pass
  `-c attr.tree=` with the empty tree of the repository's object format and
  run without `GIT_ATTR_SOURCE`, so Git decides from the content alone.
  Rustleaks runs `git rev-parse --show-object-format` once before these
  scans to choose the tree. This needs Git 2.43 or later; earlier versions
  ignore the setting. Because the content decides, a file with a NUL byte
  near its start that `.gitattributes` marks as text (`diff`) is now
  skipped as binary in these scans; before, Rustleaks scanned it. Attributes
  from `.git/info/attributes` and `core.attributesFile` still apply.
  `--pre-commit` keeps the attributes, because it needs the clean filters
  that they name. History scans of repositories that mark large text files
  as binary read more data and can report more findings. A `GIT_ATTR_SOURCE`
  value that Git rejects no longer makes history and `--staged` scans fail.
- Git history and diff scans no longer run the textconv, external diff,
  fsmonitor or signature programs that the scanned repository's
  configuration names. Every `git log` and `git diff` passes
  `--no-textconv`, `--no-ext-diff`, `--no-color` and `-c core.fsmonitor=`,
  and `git log` also passes `--no-show-signature`. A repository's
  `.gitattributes` and `.git/config` could set a textconv filter, which Git
  ran during the scan and whose output replaced the file content, so a
  secret could be hidden. Scans now see the raw content. A file that a
  textconv filter used to turn into text, such as a document converted by a
  driver you set up, is now shown as binary and scanned only when it is an
  archive. `--log-opts` values come after these options and can turn them
  back on. `color.ui=always` in a Git configuration no longer makes history
  scans fail. `--pre-commit` still applies the repository's clean filters
  (`filter.<driver>.clean` and `.process`), as `git add` does.
- A rule in an extending configuration with the ID of a built-in rule that
  depends on helper rules, such as `rustleaks.azure-servicebus-key-comma`,
  now reports matches of its own `regex`. Before, it reported nothing.
  Keywords added to such a rule without a `regex` now also let it run.
- When `disabledRules` or `--enable-rule` leaves out a rule that a remaining
  rule needs, through `[[rules.required]]` or a built-in helper, Rustleaks
  keeps the needed rule without reporting its findings. Before, the
  remaining rule reported nothing, and with `--enable-rule` Rustleaks logged
  an error for each missing required rule.
- 7z header parsing no longer allocates the decoded header, the file table or
  the block table by sizes the archive declares beyond its limits. Other
  header tables are still bounded only by the header length. An encoded header
  must decode to no more than the 7z memory limit (64 MiB, or the member limit
  if lower), or the archive is skipped with a limit warning. An archive that
  declares more entries, or more blocks, than the entry limit is skipped
  before its file or block table is built, with the same warning as for too
  many entries. 7z members compressed with Zstandard are decoded as a stream,
  so memory no longer grows with the member size. A Zstandard member whose
  compressed size is above the memory limit is now scanned instead of skipped.
- A configuration file that fails to parse or decode no longer prints its
  text. The error names the kind of error and the file, and for a parse error
  the line and column. A configuration in the scanned folder can name any
  readable file in `[extend]` or through a symbolic link, so the old message
  could print lines of a file outside the scan, even with `--redact`. Inline
  configuration errors already showed only the kind of error.
- With `--redact`, a finding of a decoded secret now has its whole `Line`
  replaced by the redacted secret. The line held the secret in encoded form,
  so replacing the decoded bytes left it unchanged, and a report template
  that prints `{{.Line}}` showed the encoded secret. `Finding::redacted`
  does the same in the library. Other findings and the JSON, CSV, JUnit and
  SARIF reports do not change.
- Diagnostics and verbose output escape the Unicode bidirectional controls
  (U+061C, U+200E, U+200F, U+202A to U+202E and U+2066 to U+2069) as they
  already escape control characters, so a path cannot change the order in
  which a terminal shows the line.
- Regex updates: `regex-syntax` 0.8.12 and `regex-automata` 0.4.19. An
  alternation whose branches share a repetition prefix, such as `ab*b|ab*c`,
  now reports the leftmost-first match, as Go does. A regex search no longer
  panics when the bounded backtracker cannot take any input. The regex cache
  pool uses 8 shards instead of one per CPU. Applications that use the
  library get these changes when they resolve these versions or later. No
  built-in rule's findings change. The audits are in
  `docs/dependency-audits/maintenance-2026-11-23.md`.
- Install Rustleaks with Homebrew (`brew install joshgarnett/tap/rustleaks`)
  on macOS and Linux, with Scoop on Windows, or from the new `.deb` and
  `.rpm` packages for Linux x86_64 and ARM64 with glibc 2.28 or later. All
  channels install the program from the release archives. The packages
  install `/usr/bin/rustleaks` and the archive's documents under
  `/usr/share/doc/rustleaks`, and are covered by each glibc target's
  checksums and signed attestation. A release now has 67 assets. The new
  `Update Package Managers` workflow writes the formula and manifest from
  a published release, checks each install, and pushes them after
  approval. The tap and bucket never move from a stable release to a
  pre-release. A version without a pre-release suffix is published as a
  GitHub release instead of a pre-release.
- Scans with all built-in rules use less CPU time and memory. Findings, their
  order, reports and exit codes do not change. A rule's regular expression is
  no longer searched when the text lacks a literal that every match must
  contain, and more rules use literal-anchored searches. The keyword search
  also finds the literals of native rules, so a native rule whose literals are
  absent costs no further work. The decoder finds candidate encoded values
  with a byte scanner instead of a regular expression, rejects base64 values
  whose first bytes would not decode to printable text, and caches only values
  it accepts. Most regular expressions build their matcher at their first
  search instead of at load. The figures below compare with the code before
  this change on an Apple M5 Ultra Mac (36 logical CPUs, macOS 27.2.1), with 12
  threads and the median of three runs. Folder scans of 13 public repositories
  used 17 to 46 percent less CPU time (linux 19.7 s to 10.7 s) and 20 to 33
  percent less peak memory (linux 263 MB to 202 MB). They finished up to 18
  percent sooner. Git history scans of 9 repositories used 3 to 17 percent
  less CPU time and finished in about the same time; peak memory was 8 to 32
  percent lower, except ruby, which reached 284 MB against 271 MB. On 1 GiB
  synthetic inputs, CPU time fell by 12 to 46 percent. An empty scan takes
  about 39 ms and 31 MB of peak memory, against 44 ms and 39 MB. Each added
  detection thread costs about 23 MB of peak memory on a folder scan of
  gitlab, against about 33 MB. `ScanUsage::normalization_bytes` can be lower
  for the same input: it no longer counts the decoder's candidate search or
  searches that a missing literal skips, so a
  `ScanBudget::max_normalization_bytes` limit stops fewer scans. See
  `docs/dev/engine-internals.md#startup-memory-of-the-built-in-rules` for
  where startup memory goes.
- Fix composite rules in custom native packs
  (`NativePolicy::with_pack`) when explanations are off: a
  `[[rules.required]]` rule is now gated by its own keywords and literals, as
  it already was with explanations. It used the primary rule's keyword data,
  which could drop or add a composite finding. Built-in rules and CLI
  configurations were not affected.
- When a Rustleaks rule and another built-in rule report the same secret at
  the same bytes of the same file and commit, only one finding is reported.
  15 reviewed rule pairs do this, listed in
  `docs/user/built-in-rules.md#findings-from-two-rules`. Where both rules name
  the same provider, the default rule's finding stays and the Rustleaks rule's
  finding is no longer reported: `rustleaks.grafana-api-key-base64`,
  `rustleaks.alibaba-access-key-id-boundary`,
  `rustleaks.association.planetscale-api-token`,
  `rustleaks.association.artifactory-api-key`,
  `rustleaks.association.artifactory-reference-token`,
  `rustleaks.gitlab-incoming-mail-address-token` and
  `rustleaks.slack-config-access-token-166`. `rustleaks.xai-api-key-80` gives
  way to `rustleaks.xai-api-key-delimiter`. Where a provider rule names the
  issuer of a key that a broader rule also accepts, the provider rule's
  finding stays. `stripe-access-token` is no longer reported for WorkOS and
  Highnote keys. `rustleaks.stripe-access-token-delimiter` is no longer
  reported for Clerk keys, and `jwt` for Temporal Cloud and Monday tokens. No secret is lost: each
  dropped finding has a reported finding with the same secret, and each rule
  still reports secrets that the other rule does not. Fewer findings means
  fewer fingerprints; baseline and ignore entries for the dropped findings no
  longer match anything. An ignore or baseline entry for the reported finding
  now also hides the secret, since the dropped finding is no longer reported
  next to it. The pairs are listed in new `[[overlaps]]` entries
  in `rustleaks-providers-v1.toml`.
  `NativePolicyError::InvalidNativeOverlap` reports a malformed entry.
- In `rustleaks-core`, `ConfigLoader::load_default` and
  `[extend] useDefault = true` now give every built-in rule, as the CLI does:
  the default rules plus the `rustleaks-extra-v1`, `rustleaks-providers-v1`
  and `rustleaks-connections-v1` rules. Library scans that use the default
  can report more findings, with rule IDs that start with `rustleaks.`.
  `ConfigLoader::with_builtin_rules` is removed, since its behavior is now
  the default. `ConfigLoader::with_default_config` replaces the whole
  default, without the Rustleaks rules; pass `config::DEFAULT_CONFIG` to it
  for the default rules alone. The CLI already used every built-in rule.
- The built-in review reference and `NativePolicyIdentity` change, so review
  records made with 0.1.0-alpha.12 are reported as stale. The causes are the
  new `[[overlaps]]` entries, comments in the rule files that no longer
  describe them as opt-in, and a new header in the default rules file, which
  no longer names a Gitleaks commit. `DEFAULT_CONFIG_SHA256`,
  `EXTRA_RULES_V1_SHA256` and `PROVIDER_RULES_V1_SHA256` change. Only the
  overlap entries change which findings are reported.
- SARIF reports name the tool `rustleaks`, with the Rustleaks version as
  `semanticVersion` and the Rustleaks repository as `informationUri`. They
  named the tool `gitleaks`, with the fixed version `v8.0.0` and the
  Gitleaks project page. GitHub code scanning tracks alerts by tool name, so
  after this change, findings that already have alerts get new alerts under
  `rustleaks` once. JUnit reports name the test suite `rustleaks` instead of
  `gitleaks`. Update any CI step that looks for the old name. Findings,
  other report content and exit codes do not change.
- The Gitleaks names `GITLEAKS_CONFIG`, `GITLEAKS_CONFIG_TOML`,
  `.gitleaks.toml`, `.gitleaksignore`, `gitleaks:allow`,
  `--gitleaks-ignore-path`, `--ignore-gitleaks-allow` and `--no-color` are
  now documented as legacy names. They keep working, with no warning. Help
  lists `--no-color` with the legacy flag names. A new guide,
  `docs/user/moving-from-gitleaks.md`, lists what keeps working and the
  Rustleaks names to use and the differences from Gitleaks. It replaces
  `docs/user/gitleaks-differences.md`. The default rule allowlists are
  described in `docs/user/built-in-rules.md`.
- Help and the `minVersion` warning no longer describe Rustleaks as an
  implementation of Gitleaks. The warning now reads `config minVersion
  <version> is newer than Gitleaks 8.30.0, the newest configuration version
  that Rustleaks supports, so some settings may not be supported`. The
  `--base64-mode` help and documentation now say which Base64 forms each
  mode decodes.
- `ScanOptions::honor_gitleaks_allow` and
  `ScanOptionsBuilder::honor_gitleaks_allow` are removed. Use
  `honor_allow_markers`, which has the same meaning.
- Rustleaks no longer tracks a Gitleaks revision. The public constants
  `rustleaks_core::UPSTREAM_REVISION` and
  `rustleaks_core::config::DEFAULT_CONFIG_REVISION` are removed. Findings,
  report fields and exit codes do not change.

## [0.1.0-alpha.12] - 2026-11-21

- Every scan uses all built-in rules. Without a configuration, and with
  `[extend] useDefault = true`, Rustleaks now adds its own rules for
  provider tokens and connection strings to the Gitleaks-derived default
  rules. Their IDs start with `rustleaks.`. Scans can report more findings
  than before and than Gitleaks, and a scan that passed can now exit with
  code 1. On the two held-out test sets, recall rose from 0.834 to 0.848 and
  from 0.724 to 0.787, and precision stayed within 0.002. On one Apple
  silicon Mac, folder scans of five public repositories took 2% to 21% more
  wall time and 49% to 70% more peak memory than with the Gitleaks-derived
  rules alone. A configuration that does not extend the default is used as
  written. See `docs/user/built-in-rules.md`.
- The connection rules find more forms. They find `Password=` or `Pwd=`
  before the server or host property, Oracle
  `jdbc:oracle:thin:user/password@host` URLs, and the `password=` option of
  Oracle and SQLite JDBC URLs. They also find passwords in `mssql`,
  `sqlserver`, `oracle`, `clickhouse`, `cockroachdb`, `couchdb`, `influxdb`,
  `cassandra`, `neo4j` and `bolt` URIs, in `+driver` forms such as
  `postgresql+psycopg2://`, and in `nats`, `mqtt`, `mqtts`, `memcached` and
  `memcache` URIs. `https://user:password@host` is still not covered.
- The `--native-pack` flag is removed, since the rules it selected are now
  always used. The rule files keep their IDs inside Rustleaks.
  `ConfigLoader::with_builtin_rules` gives library users the same rules as
  the CLI. `ConfigLoader::load_default` without it is unchanged.
- Startup is faster. On one Apple silicon Mac, an empty scan with all
  built-in rules takes about 44 ms; 0.1.0-alpha.11 took 69 ms with the same
  rule files. A configuration that does not extend the default takes about
  27 ms, as before, because the built-in rules compile only when used. The
  embedded rules skip a temporary size check that a test runs on them
  instead, and each rule file is parsed and validated once instead of twice.
  Custom configurations keep the full check.
- Fix `--redact` with `--verbose`: the `Required:` lines of composite rules
  (`[[rules.required]]`) printed helper values, such as client IDs, in full.
  They are now masked with the same percent as the main secret. Reports did
  not include these values and do not change.
- A 7z archive that needs more memory than its limit is now reported as a
  limit warning, like other limits. It was reported as a decode error, which
  looked like a broken archive. Findings and exit codes do not change.
- The error for a missing required rule no longer shows the rule ID after
  `config path=`. Some other CLI messages use plainer words.
- `ScanOptions::honor_gitleaks_allow` and
  `ScanOptionsBuilder::honor_gitleaks_allow` are deprecated. Use
  `honor_allow_markers`, which has the same meaning.
- The `rustleaks-core` package no longer includes the test suite, which
  needed files outside the package. The crate documentation on docs.rs now
  starts with the README.
- The 7z, bzip2 and RAR decoder forks keep only the code that
  `rustleaks-sources` uses. Decoding does not change.
- Maintainer tools: `cargo xtask qualify` now checks only a clean candidate
  tree, the bounded composite resource tests, the public API snapshot and the
  minimum Rust version, since other gates run the rest. The performance
  budgets for one host class are removed; releases compare the previous
  release with the candidate using the scanner comparison instead. Eleven
  unused `cargo xtask` commands and checks that repeated hash-pinned evidence
  checks are removed. The CredData comparison workload scores findings on
  unlabeled lines as unknown, not as false positives. `default_rules_test`
  now runs with the other tests.
- Archive codec updates: `brotli-decompressor` 6.3.2, `lz4_flex` 0.14.2 and
  `compcol` 0.8.0. The RAR2 decoder in `compcol` 0.8.0 streams output from a
  fixed window instead of holding the whole member in memory. Findings do
  not change. `toml` 1.2.1 and `flate2` 1.1.11 are also updated. The audits
  are in `docs/dependency-audits/maintenance-2026-11-20.md`.
- The documentation separates user guides from developer guides, describes
  the current compatibility policy and lists the developer docs in
  `docs/dev/README.md`.
- `rustleaks-sources` removes the unused `SourceStage::ArchiveIdentify`,
  `SourceStage::Spool` and `SourceStage::Callback` stages and the unused
  `SourceIssueKind::GitParse` and `SourceIssueKind::GitCommand` issue kinds.
  No source produced them. Code that names them no longer compiles.

## [0.1.0-alpha.11] - 2026-11-20

- Use less CPU with several detection threads. Idle threads used to queue on
  one lock to receive the next piece of input. Now they park until a piece
  arrives, and the scheduling thread checks a full queue without a lock. On
  a 36-CPU macOS host with 12 threads, a Git history scan of mongo used 30
  percent less CPU and finished 11 percent sooner, and folder scans of mongo
  and linux used 7 to 9 percent less CPU. With one or four threads, scans
  take the same time as before. Findings, their order, reports and exit
  codes do not change.
- The default rules are now Rustleaks-owned, based on the Gitleaks default
  configuration at the same pin. The unchanged upstream copy stays in
  `compat/config-corpus/default-gitleaks.toml`, and
  `config::DEFAULT_CONFIG_SHA256` is now the SHA-256 of the shipped rules.
  Each change is listed in Differences from Gitleaks under Default rules.
- Hide more values that are clearly not secrets in the default rules, so they
  are not reported. `generic-api-key` no longer reports hex digests under hash
  names such as `token_md5`, Git object IDs under commit or revision names,
  Subresource Integrity values, Stripe publishable keys, and UUIDs under
  identifier names such as `token_id` or `client_id`. No rule reports the
  exact documentation examples that Discord, Azurite, Telegram, Slack and
  Google publish. The default rules still have 222 rules. On the 2026-11-19
  comparison sets, findings on non-secret values fell from 114 to 13 on the
  generated set used to design the changes and from 213 to 184 on an
  independent held-out set, with the same secrets found. UUIDs under
  `client_id` style names, such as Keycloak client IDs, are no longer
  reported.

## [0.1.0-alpha.10] - 2026-11-19

- Windows release builds accept the reviewed MSVC toolset, 14.51.36231, or a
  newer MSVC 14 toolset from the same Visual Studio edition. Hosted runners
  update MSVC on their own schedule, and the ARM64 runner moved to
  14.52.37025. For a newer toolset, the release manifest and
  `licenses/index.json` record the toolset version and the actual hash and
  size of each MSVC file. The Microsoft scope notice says so. Windows SDK
  files stay pinned.
- Document that with `--max-archive-depth 0`, the default, Rustleaks reads
  files whose names look like archives, such as `docker-compose.branch.yml`
  or `notes.zipper.txt`, as plain text, while Gitleaks skips them unread.
  Rustleaks behaves as in 0.1.0-alpha.9, and a test now covers it.
- Read `git` history with several `git log` processes at the same time: one
  for each detection thread, up to 6. One `git log` process uses about one
  CPU, so before, more detection threads did not make history scans faster.
  Rustleaks lists the commits with `git rev-list`, shows batches of 250
  commits with separate `git log` processes, and reads their output in list
  order, so it reads the same text as from one process. Findings, their
  order, reports, warnings and exit codes do not change, also when Git fails
  or a commit reaches a limit. Only the Git error text in the log can differ.
  On a 36-CPU host with the default thread count, history scans of mongo,
  typescript and rails took about a third of the time. `--jobs 1`,
  `--log-opts`, `--staged`, `--pre-commit`, a configured `format.pretty`,
  error output from `git rev-list`, and histories of one batch use one
  process. Up to 132 MiB of Git output waits for the parser, and the
  `git_stderr_bytes` limit counts the error output of all processes together.
  `rustleaks-sources` adds `GitSource::history_processes` and
  `GitSource::history_batch_commits`; the default is still one process.
- Scan with one detection thread for each CPU that Rustleaks may use, up to
  12. Before, a scan used one thread unless a `--complete-profile` file set
  `workers`. On Linux the CPU count follows CPU affinity and cgroup CPU
  quotas. Add
  `--jobs N` (`-j N`) to set the number of threads. It has no fixed maximum
  and replaces `workers` in a profile. Findings, their order, reports,
  warnings and exit codes do not depend on the number of threads. Memory
  grows with the number of threads, so use a lower `--jobs` value to use less
  memory. Without a profile, up to one piece of input for each thread waits
  for a thread, but never more than 1,024. `--log-level debug` prints the
  thread count. `SourceRunner::default` in `rustleaks-sources` still uses one
  worker.
- Make `dir` scans of folders with many small files faster. With two or more
  detection threads, one thread walks the folder and two threads open and
  read the files that it finds. Before, one thread did all of this, and
  opening each file was the slowest step. The walk still makes every path,
  size and symbolic link decision, and archives are still read one at a
  time. Pieces and warnings reach the detection threads in walk order, so
  findings, their order, reports, warnings and exit codes do not change. The
  reading threads hold at most 18 more pieces of input and two read buffers
  of 100,000 bytes. On a 36-CPU macOS host, a folder of 100,000 files of 64
  bytes took about 1.2 s instead of 1.9 s, and a large public
  repository 2.2 to 2.4 s instead of 2.9 to 3.2 s. With `--jobs 1`, files
  are read as before. `DirectoryOptions::read_threads` in
  `rustleaks-sources` sets the number of reading threads; the default is 1.
- Fix archive scans that skipped large archives. With `--max-archive-depth`,
  a whole archive had to fit in 64 MiB and each member in 64 MiB, so a 200 MB
  `release.tar.gz` or a 1 GB `backup.zip` was skipped. Rustleaks now reads
  archives as streams and scans each member while it decompresses it. ZIP and
  7z files found by `dir` are read in place. Other ZIP, 7z, Zstandard and LZ4
  input, such as a ZIP inside a TAR or an archive from Git, is copied to
  memory up to 1 MiB. Larger copies go to an anonymous temporary file that
  only the owner can read and that is removed on every path. RAR members,
  Snappy and MinLZ streams and some headers stay in memory, up to 64 MiB. The
  new defaults for one archive are 1,000,000 entries, 4 GiB for one member,
  16 GiB in total and 1 GiB of temporary storage. One archive file from Git
  can have 1 GiB. Findings do not change for members that scanned before.
  Members before a damaged part or a limit are now scanned before the
  warning. This includes the bytes of a member whose CRC check fails at its
  end. A compressed file over the member limit is scanned up to the limit.
  An archive file from Git over its limit is skipped with a warning instead
  of stopping the scan with exit code 1.
- Fix `git` scans that stopped with exit code 1 on long histories, such as
  those of Rails or Django, because the whole `git log` output had to fit in
  256 MiB and 2,000,000 lines. Rustleaks now reads Git output while Git runs
  and parses one changed file at a time, so memory follows the largest change
  instead of the whole history. The patch byte, patch line, file, hunk and
  metadata limits now apply to each commit. The `--complete-profile` keys
  `git_patch_bytes`, `git_patch_lines`, `git_files`, `git_hunks` and
  `git_metadata_bytes` have the same meaning. The default limits for one commit
  are 1 GiB and 16,000,000 lines. The limit on distinct commits rises from
  1,000,000 to 100,000,000. Findings do not change for histories that scanned
  before. When Git fails, or a later commit reaches a limit or cannot be read,
  the scan still exits with code 1. Its report can now hold findings from the
  commits before that point, and a log line can come later than before.
- Adopt a standalone compatibility policy. Help, usage and error wording, log
  and banner lines, and the order of JSON keys and CSV columns are no longer
  compatibility guarantees and can change. Findings, configuration meaning,
  report fields, exit codes, and supported Gitleaks commands, flags and
  environment variables stay compatible with the pinned Gitleaks revision.
- Read `.gitleaksignore` and `.rustleaksignore` files one line at a time.
  Rustleaks loads these files from the scanned folder, so the scanned
  repository controls their size. Before, Rustleaks read the whole file into
  memory before it checked the 64 KiB line limit. Entries, warnings and
  errors do not change.
- Limit each configuration file to 16 MiB. A configuration can come from
  the scanned folder, and Rustleaks read it whole with no limit. A larger
  file now fails to load before Rustleaks reads more than 16 MiB, and the
  scan exits with 1. This applies to `--config`, the configuration
  environment variables that name a file, `.gitleaks.toml` and
  `.rustleaks.toml` in the scanned folder, `[extend]` files, and
  `FileSystemResolver` in `rustleaks-core`, where the error is a
  `ConfigError::Resolve`. The largest packaged configuration is under 1 MiB.
- Remove the 64 MiB limit on template report output. A template report
  larger than 64 MiB stopped the scan with exit code 1, and Gitleaks has no
  such limit. Rustleaks writes the report while it renders, so the report
  size does not change memory use. The 1,000,000-action limit still bounds
  the work of rendering. `TemplateLimits::default()` in `rustleaks-report`
  now sets `max_output_bytes` to `TemplateLimits::NO_OUTPUT_LIMIT`.
- Let the template action limit grow with the number of findings. A
  template report stopped with exit code 1 after 1,000,000 actions, so a
  normal template that uses about 30 actions for each finding failed at
  about 33,000 findings. Gitleaks has no such limit. The limit is now
  1,000,000 actions plus 1,000 for each finding. A template whose work grows
  faster than the number of findings still stops with exit code 1.
  `TemplateLimits` in `rustleaks-report` has a new `actions_per_finding`
  field, which `TemplateLimits::new` sets to 0.
- Read the `--baseline-path` file in the CLI and parse it with
  `Baseline::from_go_json`, so the core engine no longer reads it.
  `Baseline::load_go_json` stays as a wrapper for library users. Baseline
  matches, warnings and errors do not change.
- Keep at most 10,000 source warnings and errors, such as unreadable or
  skipped files, in a scan without `--complete-profile`. Before, Rustleaks
  kept every one in memory until the end of the scan. Later ones are
  counted, and one log line, such as "15000 more source warnings and errors
  were not shown", gives their number. The scan, its exit code and its
  report do not change.
- Add the `help [command]` command, which prints the same help as
  `<command> --help`, and the `completion <shell>` command, which prints a
  completion script for bash, zsh, fish or PowerShell. `completion` accepts
  and ignores the Gitleaks `--no-descriptions` flag.
- Change the CLI help. It now lists every flag, including `--native-pack`,
  `--complete-profile` and `--base64-mode`, and groups flags by topic. Parser
  usage blocks are shorter and point to `rustleaks help <command>`. Argument
  count, `--exit-code` value, unknown command, `version` argument and
  misplaced `--version` errors are reworded.
- Change the baseline error for a report element that is not a finding to
  say that it expects "a finding object from a JSON report, or null".
- Fix a false "config requires a newer Gitleaks version" warning on every scan
  with the default configuration. Rustleaks now compares the config
  `minVersion` with the implemented Gitleaks version, 8.30.0, instead of its
  own package version, and ignores semantic version build metadata. When a
  config needs a newer version, the warning now says which Gitleaks version it
  requires and which one Rustleaks implements.
- Fix a repeated warning for an invalid ignore file entry when the ignore path
  and the scanned folder are the same folder. An ignore file reached by two
  paths, such as the default ignore path and the scanned folder, a relative
  path or a symlink, is now read once. The warning for an entry with the wrong
  number of fields gives the field count, file and line in plain text instead
  of Rust debug output. The warning for a line of 64 KiB or longer also gives
  the file and line.
- Fix truncated `.lz4` files that were scanned in part without a warning,
  and that a complete scan counted as complete. An LZ4 stream that ends
  after its header, inside a block size, before its end mark or before a
  checksum that its header declares now gives a decode warning, like other
  damaged compressed files, and makes a complete scan incomplete.
- Remove quadratic work in decoding, native rule line numbers and the
  cancellable generic finding filter. Decoding now charges work only for the
  earlier decoded segments that a candidate overlaps. Native rules count line
  numbers once per rule and input instead of once per match. Work for many
  encoded values or dense native matches now grows linearly with the input.
  Findings and reports do not change. The `work_units` value in the
  `--complete-profile` status line is lower for such inputs, so more input
  fits a given work budget.
- Speed up scans with native rule packs. One keyword search over each
  buffer now answers the keyword checks of every native rule, instead of one
  search for each rule keyword. Pack rules without keywords now skip their
  expression on a buffer that lacks every literal the expression requires.
  Findings and reports do not change. The `work_units` value in the
  `--complete-profile` status line is lower for such scans, so more input
  fits a given work budget.
- Start faster with native rule packs. Allowlist patterns that many rules
  repeat are now validated and compiled once for each configuration. Each
  rule's regular expression is still checked when the configuration loads,
  but its matcher is built when a scan first uses it, so rules whose
  keywords never appear do not pay that cost.
- Add three forms to the opt-in `rustleaks-providers-v1` pack. They are
  Alibaba Cloud AccessKey IDs with 17 to 21 byte bodies, Slack configuration
  access tokens with 1 to 10 digit segments, and xAI API keys with 70 to 120
  byte bodies before a delimiter. The pack now has 303 rules.
- Fix the opt-in `rustleaks-connections-v1` semicolon connection rules so
  adjacent connections that share one semicolon each give a finding. In
  `Host=one;Pwd=R7!q;Host=two;Pwd=T8!w;` both passwords are now reported. A
  host key can also start after other ASCII punctuation, a control byte or a
  non-ASCII byte, and the match then starts at the key.
- Add opt-in complete-target scanning with `--complete-profile FILE`. Eligible
  file and archive targets are read to the end under explicit limits. Each
  such scan writes one final `rustleaks_scan_status` line to standard error,
  and an incomplete scan exits with code 2.
- Add the `--native-pack` CLI option and the opt-in native rule packs
  `rustleaks-providers-v1` and `rustleaks-connections-v1`. Select packs with
  `NativePolicy` or `--native-pack`; `rustleaks-extra-v1` can be selected the
  same way.
- Add the `bytes-v1` native regex dialect and `buffer-v1` rule associations.
  An associated helper rule binds only to a primary match from the same
  decoded buffer.
- Add bounded local checks for Mapbox secret tokens and Vercel AI Gateway
  tokens. The `rustleaks-core` package now includes the static token table
  and licenses for the Vercel check.
- Recognize a final `.tgz` suffix as a gzip-compressed TAR archive in
  complete-target scans, including nested archives, directories and Git blobs.
- Share retained source lines of 4 KiB or more between findings with the same
  original byte range, which reduces memory for dense findings on long lines.
- Add opt-in extended Base64 decoding with `Base64Mode::Extended` through
  `ScanOptions::builder().base64_mode(...)` and `--base64-mode extended`.
  Extended mode decodes candidates to arbitrary bytes with standard or
  URL-safe alphabets, with or without padding. `Base64Mode::Compatible`
  remains the default.
- Add libpq keyword password rules for quoted and unquoted values to
  `rustleaks-connections-v1`, which now has 14 rule definitions.
- Add archive regression tests for verified TAR members before truncation,
  corrupt gzip input, and archive-depth exclusions.
- Add the opt-in `--scan-git-metadata` flag for `dir` and
  `DirectoryOptions::scan_git_metadata`. A `.git` folder that a path
  allowlist would skip is entered, and only its text metadata files are
  scanned: `config`, `config.worktree`, `HEAD`, `FETCH_HEAD`, `ORIG_HEAD`,
  `description`, `packed-refs`, `.git-credentials`, `credentials`, the files
  in `hooks`, `info` and `logs`, and submodule `config` files. Objects, the
  index, pack files and lock files are never read. Path allowlists, size
  limits and symlink rules still apply to each file. Without the flag, `dir`
  skips `.git` folders that a path allowlist matches, as before. The default
  configuration matches folders named exactly `.git` below the scan path.
- Fix `dir --follow-symlinks` so a symbolic link to a FIFO, socket or device,
  such as `/dev/zero`, is skipped instead of opened. Before, such a link could
  block the scan or make it read without end. Links to regular files are
  scanned as before.
- Fix quadratic time and memory for native pack association rules on input
  with many credential pairs. A rule whose helpers have no line limit now
  builds one helper list per input buffer and shares it across its findings
  in that buffer. A rule with a line window or a `same-candidate` relation
  looks up the helpers that can relate to a finding instead of checking all
  of them. Findings and their required findings do not change. Work-unit and
  finding-record counts for these rules are lower.
- Document that report lines and columns describe the whole match, and that a
  match ending after the last line break of a file has `EndLine` equal to
  `StartLine` and `EndColumn` 0, as in Gitleaks. Document the location and
  decoded findings of the `rustleaks.kubernetes-secret-yaml-long-context`
  rule. Detection and report values do not change.

The pinned default configuration and default detection behavior are unchanged.

## [0.1.0-alpha.9] - 2026-11-12

- Buffer built-in CLI reports written to standard output and preserve rendering,
  drain and flush error reporting.
- Avoid constructing discarded regex search engines during allowlist validation
  while retaining syntax, size and working-set checks.
- Defer decoder setup until a decode pass is admitted and skip newline-free
  blocks when indexing original fragment locations.
- Reduce directory and Git metadata allocations and bound source queue retries
  before waiting for worker progress.
- Add regression coverage for output failures, regex validation, byte locations,
  source paths, queue notifications, cancellation and worker cleanup.
- Include indexed license and attribution texts in native archives and provide
  GNU corresponding-source materials with native relink evidence.

## [0.1.0-alpha.8] - 2026-11-10

- Anchor eligible default-rule searches at keyword hits and precompute keyword
  indexes, with bounded configuration analysis and exact-match fallbacks.
- Reduce repeated filtering, normalization, decoding, generic suppression and
  baseline lookup work while preserving findings, spans and cancellation checks.
- Reduce report and diagnostic write overhead, reuse file buffers, and improve
  archive checksum and zstd history handling.
- Return complete multi-worker source findings in producer order.
- Add regression coverage and performance measurements against alpha.6 and
  alpha.7, including configuration, startup and process-memory costs.

## [0.1.0-alpha.7] - 2026-11-09

- Use pooled meta regex searches and capture-free whole-match enumeration.
- Reuse normalized fragment bytes, original newline indexes and compiled
  capture metadata while retaining finding and budget behavior.
- Add large-fragment throughput workloads, backend differential regressions
  and documented cache, compile-time and memory limits.
- Verify downloaded published CLI archives on all eight native targets.

## [0.1.0-alpha.6] - 2026-11-06

- Add explicit native policy composition with bounded rule packs, collision checks,
  exact policy identity, and bounded source-omitting explanations.
- Add opt-in Azure Service Bus/Event Hubs, Azure App Configuration, and MongoDB
  credential rules with an independent synthetic quality comparison.
- Add offline historical GitHub token-layout annotations with explicit unknown
  checksum status and no finding suppression.
- Add bounded review records with expiry and stale policy/source/options checks,
  occurrence-preserving grouping, and JSON persistence.
- Add per-fragment and aggregate source scan budgets with explicit partial outcomes,
  cancellation cleanup, and conservative accounting after worker failure.
- Reject invalid 7z coder graphs and overflowing stream counts; add an opt-in
  strict member-length policy while preserving the default early-EOF behavior.
- Correct recursive detected-secret removal, CSV/XML escaping, Git path/hunk
  handling, worker termination, and archive cancellation.
- Add optional bounded fuzz, deep-security, profiling, quality-evaluation, and
  private performance-report workflows with explicit evidence limitations.
- Retire the live Go oracle and preserve historical evidence with Rust regression
  replay and integrity checks.

## [0.1.0-alpha.5] - 2026-11-05

- Require Rust 1.95 and align Cargo, Bazel, CI, package consumers, and release
  tooling on Rust 1.95.0.
- Update the optional RAR2 decoder to `compcol 0.7.8`, including corrected
  repeated-match offset history and bounded speculative output reservation.

## [0.1.0-alpha.4] - 2026-11-04

- Bound estimated PikeVM search working sets before cache allocation and
  return a structured compile error when the configured limits exceed the
  supported working-set ceiling.
- Validate combined bzip2 stream checksums, reject large-window Brotli streams,
  and handle overflowing Git commit dates without panicking.
- Update Rust dependencies while retaining Rust 1.88 and compatible public
  dependency ranges. Update the unpublished oracle toolchain to Go 1.26.10.
- Update pinned GitHub Actions, repair platform provenance checks and the
  Linux fixture race, and exercise newest allowed registry dependencies.

## [0.1.0-alpha.3] - 2026-08-27

- Require Rust 1.88 and use that toolchain consistently in Cargo, Bazel, CI,
  package, and release validation.
- Update the optional RAR2 implementation to `compcol 0.6.10` after auditing
  its dependency, unsafe-code, build-script, native-code, and resource-limit
  boundaries.
- Update maintained GitHub Actions to reviewed immutable revisions.
- Run nonpublishing release qualification without an environment approval,
  execute independent compatibility, security, fuzz, and self-scan gates in
  parallel, and reuse the verified artifacts in protected crates.io and GitHub
  release workflows.

## [0.1.0-alpha.2] - 2026-08-27

- Permit `regex-automata ^0.4.12` and `regex-syntax ^0.8.5` so downstream
  applications can resolve the maintained dependency lines without conflicting
  with Rustleaks exact pins.
- Accept post-Unicode-15 property and case-fold additions from compatible regex
  backend releases while retaining the Go property namespace and generated
  lowercase helpers.

## [0.1.0-alpha.1] - 2026-08-26

- Add the publishable `rustleaks-core` package with a synchronous, byte-first
  configuration and detection API.
- Package the pinned upstream default configuration and implement custom rules,
  extension merging, selection, required rules, allowlists, decoding,
  composites, redaction, fingerprints, baselines, ignores, and sessions.
- Add controlled scans with cooperative cancellation and explicit work,
  decoded-byte, and finding-record budgets.
- Add exact or explicitly unavailable finding ranges, content-omitting debug
  output, and recursive detected-secret removal for embedding callers.
- Add unpublished Rust source, archive, Git, report, CLI, compatibility, and
  codec workspace crates.
- Add native Rustleaks config, ignore, flag, environment, and allow-marker
  names while retaining the upstream spellings for backward compatibility.
- Differentially test the pinned compatibility profile against a bounded Go
  oracle and committed corpora.
- Add exact-candidate package, docs.rs, compatibility, security, fuzz, and
  eight-target release dry runs with twice-built native archives, checksums,
  target CycloneDX SBOMs, Cargo-to-Bazel reconciliation, and dry-run
  provenance plus GitHub-native signed attestations.

Hosted native workflows cover the declared Linux, Windows, macOS, and musl
target matrix. The crates.io package and GitHub release identify the published
version and exact source commit.

[Unreleased]: https://github.com/joshgarnett/rustleaks/compare/v0.4.0...HEAD
[0.1.0-alpha.1]: https://crates.io/crates/rustleaks-core/0.1.0-alpha.1
[0.1.0-alpha.2]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.1.0-alpha.2
[0.1.0-alpha.3]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.1.0-alpha.3
[0.1.0-alpha.4]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.1.0-alpha.4
[0.1.0-alpha.5]: https://crates.io/crates/rustleaks-core/0.1.0-alpha.5
[0.1.0-alpha.6]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.1.0-alpha.6
[0.1.0-alpha.7]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.1.0-alpha.7
[0.1.0-alpha.8]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.1.0-alpha.8
[0.1.0-alpha.9]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.1.0-alpha.9
[0.1.0-alpha.10]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.1.0-alpha.10
[0.1.0-alpha.11]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.1.0-alpha.11
[0.1.0-alpha.12]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.1.0-alpha.12
[0.2.0]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.2.0
[0.3.0-alpha.1]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.3.0-alpha.1
[0.3.0-alpha.2]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.3.0-alpha.2
[0.3.0-alpha.3]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.3.0-alpha.3
[0.3.0]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.3.0
[0.3.1]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.3.1
[0.4.0]: https://github.com/joshgarnett/rustleaks/releases/tag/v0.4.0
