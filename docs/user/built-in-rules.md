# Built-in rules

This guide is for people who want to know which rules a Rustleaks scan uses.

## What a scan uses

Rustleaks has 575 built-in rules. The default configuration loads all of
them; a custom configuration or `--enable-rule` can change the selection.
See [Configuration](configuration.md). The count includes helper rules
that other rules depend on. Helpers do not report findings by themselves.

The built-in rules are:

- the [Gitleaks-based rules](#gitleaks-based-rules), 222 rules that started
  from the Gitleaks default configuration; and
- the Rustleaks rules, which add more service providers and connection
  strings.

| Rules | What they find |
| --- | --- |
| Gitleaks-based rules | API keys, tokens and private keys for many services, and generic secrets such as `api_key = "..."` |
| Rustleaks extra rules | Azure Service Bus and Event Hubs keys, Azure App Configuration secrets, MongoDB URI passwords, the credentials of each curl command, passwords on `mysql`, `redis-cli` and `sshpass` command lines and in `PGPASSWORD` and `MYSQL_PWD`, base64 `user:password` text after `Basic`, and generic secrets in one-line XML elements and XML key and value attributes |
| Rustleaks provider rules | API keys and tokens for many more service providers, such as Groq, NVIDIA, Figma, Slack session tokens, Mapbox and Vercel, Discord webhook URLs, and Telegram bot tokens without a Telegram name nearby |
| Rustleaks connection rules | Passwords in database connection strings, JDBC and ODBC URLs, libpq keyword strings, Go MySQL DSNs, Oracle logins, Kafka JAAS entries, SQL user statements, `.netrc` and `.pgpass` files, service URIs and Git URLs with credentials |

The rules are kept in four files so that each file keeps its source and
license. The default configuration uses all four. Maintainers
can read the reference page of each Rustleaks rule file:
[extra](../../crates/rustleaks-core/default/rustleaks-extra-v1.md),
[providers](../../crates/rustleaks-core/default/rustleaks-providers-v1.md) and
[connections](../../crates/rustleaks-core/default/rustleaks-connections-v1.md).

The connection rules and the MongoDB rule do not report a development
password at a local host, such as `postgres://app:app@localhost/app` or
`Server=(localdb)\MSSQLLocalDB;...;Password=dev`. A local host is
`localhost`, a name that ends in `.localhost`, an address from `127.0.0.0`
to `127.255.255.255`, `[::1]` or `0.0.0.0`. SQL Server forms also accept
`(local)`, `.` and `(localdb)`, libpq and `.pgpass` a socket directory such
as `/var/run/postgresql`, and Go MySQL DSNs a `unix(...)` socket. A
development password is 1 to 16 lowercase letters, optionally followed by
up to 4 digits, or `yourStrong(!)Password`, the example password of the SQL
Server container documentation. So is an all-caps placeholder with up to 4
digits after it. It is capital words joined by `_`, such as `DB_PASS` or
`CHANGE_ME`, a capital word that holds `PASS`, `PWD` or `SECRET`, such as
`PASSWORD123`, or one of `CHANGEME`, `ADMIN`, `ROOT`, `POSTGRES` and
`MYSQL`. Any
other password at a local host is reported, such as a random value in
capitals, because a tunnel or port forward can reach a real database
through `localhost`. Private addresses and service names such as `db` are
not local hosts.

All Rustleaks rule IDs start with `rustleaks.`, for example
`rustleaks.groq-api-key`. This keeps them apart from the Gitleaks-based rule
IDs. `--enable-rule` can select any built-in rule by ID.

For a few reviewed pairs of rules that find the same secret, Rustleaks
reports only one of the two findings. See [Findings from two
rules](#findings-from-two-rules).

The rules work only on the bytes they scan. They do not contact a provider,
and they do not check whether a credential is active.

## Gitleaks-based rules

The Gitleaks-based rules are in
[`gitleaks.toml`](../../crates/rustleaks-core/default/gitleaks.toml). They
started from the Gitleaks default configuration at the commit named in
[Moving from Gitleaks](moving-from-gitleaks.md), and Rustleaks changes them
in its own releases. Rustleaks has added these allowlists:

- `generic-api-key` does not report:
  - hex digests of 32, 40, 64 or 128 characters under a name that ends in
    md5, sha, sha1, sha256 or another SHA size, digest, checksum,
    fingerprint, hash or etag, such as `token_md5` or `api_key_sha256`. The
    word must start the name or follow `_`, `.`, `-`, a space or a tab, and
    it can end in hex, sum or value, as in `key_md5sum`. Names that only
    contain such a word, such as `SHARED_SECRET`, `HMAC_SHA256_KEY` or
    `hash_secret`, and camelCase names such as `apiKeySha256` are still
    reported;
  - 40-character Git object IDs under a name that ends in commit or
    revision in the same way, such as `token_commit`. Names such as
    `SESSION_SECRET_PREV`, `token_rev` or `secret_commit_id` are still
    reported;
  - Subresource Integrity values such as `sha384-` and a Base64 digest;
  - Stripe publishable keys (`pk_live_` and `pk_test_`), which Stripe
    documents as safe to expose;
  - UUIDs under identifier names such as `token_id`, `client_id` or
    `keycloak.client-id`. Names that contain `secret`, such as `secret_id`,
    and key names such as `api_key` are not affected. Some tools treat these
    identifiers as secrets; Rustleaks does not;
  - a padded Base64 value on the line after another padded Base64 value, as in
    a list of digests or public keys with one value on each line. In such a
    list, a value can hold `key`, `api` or `auth` by chance, and the rule then
    reads its `=` padding as an assignment to the next line. Each of the two
    lines must hold one value and nothing else, apart from indentation and
    quotes. A value is Base64 or Base64url text that ends in `=` or `==`, is
    at least 20 characters and a multiple of four long with its padding, and
    ends in a character that an encoder writes there. The first value must
    also have one of two signs that a name before `=` does not have: it ends
    in `==`, or it holds a `+`. A value on the line after a name, such as
    `API_KEY=`, `AWS_SECRET_ACCESS_KEY=`, `myCompanyBackendCredentials=` or
    `paymentGatewayV2Credentials=`, is still reported. A list value that ends
    in one `=` and holds no `+` cannot be told apart from a name, so the value
    after it is also still reported. A list of values that end in `==`
    therefore gives no such finding, and a list of Base64 values that end in
    one `=` gives fewer. A Base64url list of values that end in one `=` gives
    the same findings as before, because Base64url has no `+`. A line is read
    as a value when it is alone on its line and has one of the two signs, as
    `backend+service+credentials=` does; a padded Base64 value alone on the
    next line is then not reported.
- A global allowlist hides, from every rule, the exact example values that
  Discord, Azurite, Telegram, Slack and Google publish in their
  documentation. It also hides the sample token of jwt.io, the Slack
  documentation webhook URL with zero team and channel IDs, the reCAPTCHA
  v2 test site key and test secret key, and the AWS documentation access key
  ID and secret access key.
- `stripe-access-token`, `github-pat`, `github-oauth`, `github-app-token`,
  `github-refresh-token` and `github-fine-grained-pat` do not report a token
  that holds the upper-case word `EXAMPLE`, such as a documentation token
  that starts `ghp_EXAMPLE`. A random token of these rules holds that word
  with a chance below one in 10^10. `curl-auth-header` does
  not report a credential that starts with a lower-case prefix, such as
  `sk_live_` or `ghp_`, or `SG.`, directly followed by `EXAMPLE`. Other
  credentials that hold the word, such as `Qz7EXAMPLE9`, are still reported.
- `doppler-api-token` also reports Doppler CLI (`dp.ct.`), service
  (`dp.st.`, with an optional config name such as `dp.st.prd.`), service
  account (`dp.sa.`), SCIM (`dp.scim.`) and audit (`dp.audit.`) tokens with
  40 to 44 letters or digits. Personal tokens (`dp.pt.`) keep their 43-byte
  secret.

Rustleaks has also changed these rules and allowlists, so that each secret
gets a finding at its own place:

- The global allowlist for `true`, `false` and `null` hides only these whole
  values, in any case. In Gitleaks it hides every secret that starts with
  `true`, contains `false` or ends with `null`.
- `generic-api-key` has two line allowlists from Gitleaks. The one for
  Docker BuildKit secret mounts (`--mount=type=secret,`) hides a finding only
  when its secret holds a mount option such as `id=`. The one for JavaScript
  import statements hides findings only on a line that is one import
  statement. In Gitleaks they hide every finding on such a line.
- `microsoft-teams-webhook` reports the whole URL as the secret, and
  `jwt-base64` the token up to its first line break. In Gitleaks the secret
  is a short part of it. Stopwords and secret allowlists read that value.
  `jwt-base64` has no entropy check; in Gitleaks the check read the short
  part and never rejected a match.
- `jwt-base64` reports each token on consecutive lines. The match of a
  token ends at its first line break, as its secret does, so a report that
  hides the secret shows no part of the token. A token that a Base64
  encoder wraps at 60, 64 or 76 bytes is one finding: its match and its
  secret run from the first line to the last line of the token, line
  breaks included. A later line is part of the token when it is Base64 of
  JWT text, no longer than the first line, and follows a full line without
  `=` padding. A line that starts with `ZXlK` starts the next token, unless
  the token so far decodes to a header and its `.`. A token wrapped at
  another width, or with indented lines, is reported by its first line. In
  Gitleaks the match runs over the lines after a token while they hold only
  Base64 characters, and one match covers all of the tokens. A token whose
  first line holds fewer than 40 body bytes still runs on over the next
  lines, tokens included, as in Gitleaks, and that whole match is its
  secret.
- `azure-ad-client-secret` reports each secret of a list separated by single
  spaces, commas or line breaks, and a secret after `;`.
- `sidekiq-sensitive-url` reports a URL that is followed by a line break, a
  quote or a space.
- `generic-api-key` and the other rules that find a value after a keyword
  and an assignment operator, such as `fastly-api-token`, do not take the
  next line's assignment as the value. After an operator at the end of a
  line, such as `TOKEN=`, `token:`, `token =>` or the `>` of a placeholder
  such as `<YOUR_TOKEN_HERE>`, the next line is read only as a value by
  itself. The rules other than `generic-api-key` do the same after an empty
  quoted value at the end of a line, such as `TOKEN=""` or `TOKEN=''`. The
  quotes, the line break and the indentation of the value may take at most
  five bytes. `generic-api-key` does not read the next line after an empty
  quoted value, and does not read an `=` inside a value on the next line.
  The other rules whose value can hold `=` read one there only on an
  indented line, as in an XML element over three lines. So an assignment on
  the next line, such as `API_KEY=...`, is reported by itself on its own
  line, with only its value as the secret. In Gitleaks these rules report
  the whole next line as the value, so `APIKEY=false` after `token:` is a
  secret. A value alone on the line after a name, such as `api_key:` and
  then the value, is still reported, also with `=` padding. For the rules
  other than `generic-api-key`, so is a value alone on the line after an
  empty quoted value, such as a UUID after `HEROKU_API_KEY=""`.
- `generic-api-key` also reads a value after a string type annotation, as
  in `const API_KEY: &str = "..."`, `const apiKey: string = "..."`,
  `val apiKey: String = "..."` and `api_key: str = "..."`. The annotation
  is `str`, `&str` or `string` in any case, with at most one space or tab
  between `:` and the type and between the type and `=`. Longer
  annotations, such as `&'static str`, `String?`, `Optional[str]`,
  `Final` and `str | None`, other types, and a call after `=`, as in
  `String::from("...")`, are not read.
- `generic-api-key` also reads a value after a subscript whose key holds
  a keyword. After a quoted key, as in `config["api_secret"] = ...` or
  `ENV['API_TOKEN'] ||= ...`, any value is read. After a bare or symbol
  key, as in `config[:api_key] = "..."` or `config[api_key] = '...'`, the
  operator must be `=`, `||=` or `??=`, and a quote must follow it, after
  at most one space. So `self._cache[cache_key] = some_value` is not
  reported.
- The other keyword rules, such as `fastly-api-token`, do not read the type
  annotation and subscript forms, because the longer pattern would cost
  compile and search time in each of them. `generic-api-key` reports such
  a value when its name holds one of its keywords, such as `token` in
  `const FASTLY_API_TOKEN: &str = "..."`.
- The `generic-api-key` allowlists for hex digests, Git object IDs and
  UUIDs above also apply to these forms, so
  `const TOKEN_MD5: &str = "<hex digest>"` is not reported.
- `curl-auth-user` hides a credential as a placeholder only when its whole
  password is one. The placeholders are `changeit`, `changeme`, `pass`,
  `passwd`, `password`, `pwd`, `test`, `token`, runs of `x` or `*` joined by
  `-`, `.` or `_`, a value in square brackets, and one shell variable such
  as `$1`, `$PASS` or `${PASS}`. A variable user with the password
  `x-oauth-basic` is hidden too. In Gitleaks it also hides a credential
  whose password only starts with one of these words, `x`, `*`, a bracket
  or a variable, such as `admin:tokenQ7m2Z9v4` or `admin:xQ7m2Z9v4`.
  `rustleaks.curl-auth-user-command` has the same placeholder allowlist.

The match of `curl-auth-user` is unchanged: when two curl commands are on
one line, it reports only the credential of the later one. The Rustleaks rule
`rustleaks.curl-auth-user-command` reports the credential of each command.
Its match stays inside one curl command. It ends at `;`, `|`, `&`, `)` or a
backtick outside quotes, and at a line break that does not continue the
command. So it does not report the `-u` value of another command, such as
`docker run -u user:group`, that follows one of these ends between two curl
commands. The [rule file
notes](../../crates/rustleaks-core/default/rustleaks-extra-v1.md) say what
continues a command and what the rule leaves to `curl-auth-user`.

The extra rules also report passwords given on a command line:
`mysql`, `mysqldump`, `mysqladmin` and the MariaDB clients with
`-p<password>` or `--password=<password>`, `redis-cli` with `-a` or
`--pass`, `sshpass` with `-p`, and a `PGPASSWORD=` or `MYSQL_PWD=`
assignment. A `-p` followed by a space is not read, because the tool then
asks for the password. Shell variables, substitutions, placeholders in
brackets, masks and example words such as `password`, `changeme` or
`my-secret-pw` are not reported, and neither is a Docker port mapping such
as the `-p3306:3306` of `docker run --name mysql`.

`rustleaks.basic-auth-credentials` reports `Basic` followed by base64 text
that decodes to `user:password`, in any file, such as a header in code, YAML
or a log. Base64 that decodes to other text, placeholder credentials such as
`username:password` and the examples of RFC 7617 are not reported.

Two Rustleaks rules report generic secrets in XML forms that
`generic-api-key` does not read, because no assignment operator joins the
name and the value, or because `<` follows the value:

- `rustleaks.generic-xml-element` reports the text of an element on one
  line, such as `<apiKey>...</apiKey>`, `<password>...</password>` or
  `<string name="api_key">...</string>`, when the element name, or its
  `name` or `key` attribute, holds a keyword of `generic-api-key`. A closing
  tag must follow the value right away. With a space before the closing tag,
  or with the value on its own line, `generic-api-key` reports it.
- `rustleaks.generic-xml-attribute` reports the `value` attribute of an
  element whose `key` or `name` attribute holds such a keyword, on the same
  line and after it, as in `<add key="ApiKey" value="..." />` of a .NET
  configuration file or `<property name="password" value="..."/>`.

Both rules read the value shape of `generic-api-key` and need the same
entropy. They do not report a value of only letters, or a value with
`example`, `sample`, `placeholder`, `changeme`, `dummy`, `redacted`,
`xxxxx` or `your_`. They skip the `<key>` element of a property list, and
names that are not secret names, such as `keyId`, `apiVersion`,
`KeyVaultName`, `clientId` and the form fields `authenticity_token` and
`_token`. A finding of either rule is dropped when another rule reports the
same secret, as for `generic-api-key`.

Rustleaks has also changed where a token can end, for the rules that need a
delimiter after the token:

- They accept a quote, a backtick, whitespace, a semicolon, a literal `\n`
  or `\r` and the end of the input, as before.
- They also accept any other character that cannot be part of a token.
  Examples are `,`, `)`, `]`, `}`, `&`, `:`, `<`, `>`, `|`, `*`, `!`, `?`,
  `#`, `%`, `@` and a backslash, and a non-ASCII character such as a
  no-break space, a curly quote or a full-width comma.
- They accept a period only at the end of a sentence: when a delimiter or
  the end of the input follows it.
- They do not report a token that is followed by a letter, a digit, `_`, `+`,
  `/`, `=`, `-`, `(`, `[` or `{`, or by a period and more text. Such a value
  can be part of a longer token, a Base64 value, a file name or a name in
  source code.

This applies to the rules that find a token by its own form, such as a prefix
like `sk_live_`, and to the rules that find a value after a keyword and an
assignment operator, such as `discord-client-secret` in
`discord_secret = <value>`. When the value of such a rule can hold its
keyword, as for `discord-client-secret`, `,`, `:`, `>`, `|` and `?` do not end
the value. These characters are also assignment operators: in
`discord,<name with discord>,<value>` the name would otherwise end at the
comma and hide the value. A period then ends the value only before a character
other than whitespace, a quote, a backtick or an operator. `generic-api-key`,
`sourcegraph-access-token`, `alibaba-access-key-id` and `perplexity-api-key`
are not changed. The [provider rule
reference](../../crates/rustleaks-core/default/rustleaks-providers-v1.md#shared-boundaries)
lists the rules that leave some endings to a companion rule.

`github-pat`, `github-oauth`, `github-app-token` and `github-refresh-token`
report a token only at a word boundary, or right after an escape that ends in
a letter or a digit. Such an escape is a backslash and one letter, such as
`\n`, `\t`, `\b` or `\f`, or a backslash and 1 to 3 digits, such as `\0` or
`\040`. It can be a `\uXXXX`, `\UXXXXXXXX` or `\xNN` escape, a PowerShell
escape such as `` `n ``, a percent escape such as `%20`, or a
quoted-printable escape such as `=3D`. It can also be an ANSI control
sequence such as `[32m`, `[K`, `[?25l` or `[38:5:1m`, with or without the
escape byte before it. A log can hold the sequence without that byte when a
tool removed it. The escape byte can also be written as `\u001b`, `\x1b`,
`\033`, `\e`, `\E` or `^[`. Another sequence that starts with the escape
byte, such as `ESC(B`, counts too. A token that directly follows a letter, a
digit or `_` in any other text is not reported, because random Base64 text
holds such runs. The token can still be followed by any character.

## With a configuration file

A configuration file replaces the built-in rules. To keep them and add your
own rules, extend the built-in rules:

```toml
[extend]
useDefault = true

[[rules]]
id = "my-token"
regex = '''my_token_[0-9a-f]{32}'''
```

`useDefault = true` gives every built-in rule. `disabledRules` can turn off
any of them by ID. A rule in your file with the same ID as a built-in rule
changes it. If you set `entropy` on a Rustleaks rule, your value replaces its
entropy check. If you set `regex` on a Rustleaks rule, your regex replaces the
built-in pattern and removes its built-in required helpers. The rule still
applies its other gates and filters, such as keywords, entropy and allowlists.

To scan with the Gitleaks-based rules only, pass a configuration that does
not extend the built-in rules, such as a copy of
[`gitleaks.toml`](../../crates/rustleaks-core/default/gitleaks.toml).

See [Configuration](configuration.md) for where Rustleaks looks for a
configuration.

## Copying a Rustleaks rule file

The Rustleaks rule files use fields that only the built-in loader reads,
such as byte-based entropy checks and `[[overlaps]]`. If you pass a copy of
one with `--config`, a configuration variable or an `extend` path, loading
fails. Use `useDefault = true` instead.

## Built-in rules in the library

For the library, see [Using rustleaks-core](library.md#built-in-rules).

## Changes between versions

A release can add, remove or change a built-in rule or allowlist. A changed
rule keeps its ID, so a list of rule IDs does not show the change. The
[changelog](../../CHANGELOG.md) lists every such change of a release under
Default rule changes.

To notice a change in a program that uses the built-in rules, record the
SHA-256 of the built-in rules and compare it after each upgrade. It is
`config::BUILTIN_RULES_SHA256` in `rustleaks-core`,
`rustleaks.BuiltinRulesSHA256()` in Go, `rustleaks.builtin_rules_sha256()`
in Python and `builtinRulesSha256()` in Node.js. It changes whenever the
text of a built-in rule file changes, and not when only the engine changes.

## Findings from two rules

Two built-in rules can match the same secret. Two filters keep some of these
to one finding.

For rules with `generic` in their ID, such as `generic-api-key`, a filter
drops a finding only when all of these are true:

- another rule finds a secret in the same commit;
- that rule has no `generic` in its ID;
- its secret contains the generic secret; and
- both secrets are at the same place: the other secret's bytes in the input
  cover the generic secret's bytes, on whatever line each match starts, such
  as a name on one line and its value on the next. Two findings in decoded
  text, which have no exact place in the input, must start on the same line
  and have overlapping locations, as findings from the same encoded value
  have. A finding in decoded text never drops a finding in the input as
  written, or the other way round.

So the same value at another place on the line, such as a password that
repeats a token, keeps its `generic-api-key` finding.

Rustleaks rule IDs do not contain `generic`, so a Rustleaks rule can replace a
`generic-api-key` finding in this way.

The second filter covers reviewed pairs of built-in rules. When both rules of
a pair report the same secret at the same bytes of the same file and commit,
only one finding is reported. In decoded text, where a finding has no byte
range, the same holds when both findings have the same tags, start on the
same line and have overlapping locations, as findings from the same encoded
value have:

| Reported | Not reported | Why |
| --- | --- | --- |
| `grafana-api-key` | `rustleaks.grafana-api-key-base64` | Same Grafana key |
| `alibaba-access-key-id` | `rustleaks.alibaba-access-key-id-boundary` | Same Alibaba Cloud AccessKey ID |
| `planetscale-api-token` | `rustleaks.association.planetscale-api-token` | Same PlanetScale token |
| `artifactory-api-key` or `jfrog-api-key` | `rustleaks.association.artifactory-api-key` | Same JFrog API key |
| `artifactory-reference-token` or `jfrog-identity-token` | `rustleaks.association.artifactory-reference-token` | Same JFrog reference token |
| `gitlab-incoming-mail-token` | `rustleaks.gitlab-incoming-mail-address-token` | Same GitLab incoming mail token |
| `slack-config-access-token` | `rustleaks.slack-config-access-token-166` | Same Slack configuration token |
| `rustleaks.xai-api-key-delimiter` | `rustleaks.xai-api-key-80` | Same xAI key |
| `rustleaks.workos-production-api-key` | `stripe-access-token` | A WorkOS key also fits the Stripe pattern |
| `rustleaks.highnote-secret-live-key` | `stripe-access-token` | A Highnote key also fits the Stripe pattern |
| `rustleaks.clerk-secret-key-delimiter` | `rustleaks.stripe-access-token-delimiter` | A Clerk key also fits the Stripe pattern |
| `rustleaks.temporal-cloud-api-key` | `jwt` | A Temporal Cloud key is a JWT |
| `rustleaks.monday-api-token` | `jwt` | A Monday token is a JWT |
| `rustleaks.connection-string.password.double-quoted`, `single-quoted`, `odbc-braced` or `unquoted` | `rustleaks.connection-string.password.password-first` | A password between two host properties belongs to the connection before it |
| `curl-auth-user` | `rustleaks.curl-auth-user-command` | Same curl credential |
| `curl-auth-header` | `rustleaks.basic-auth-credentials` | Same Basic credentials in a curl header |
| `github-pat`, `github-fine-grained-pat`, `github-oauth`, `github-app-token`, `github-refresh-token`, `gitlab-pat`, `gitlab-ptt`, `heroku-api-key-v2` or `npm-access-token` | `rustleaks.netrc-password` | A GitHub, GitLab, Heroku or npm token as the password of a `.netrc` file |
| `telegram-bot-api-token`, `rustleaks.telegram-bot-api-token-delimiter` or `rustleaks.telegram-bot-api-token-context-vt` | `rustleaks.telegram-bot-token` | Same Telegram bot token; the rule that reads the Telegram name keeps its ID |

The secret is always reported. A rule that is not reported for one secret
still reports every secret that the other rule does not, for example a
Stripe key without a WorkOS name nearby. If an allowlist, an `--enable-rule`
selection or `disabledRules` removes the reported rule's finding, the other
finding stays. Ignore files and baselines apply after this filter, so an
entry for the reported finding also hides the secret. A configuration file
cannot add pairs.

In all other cases, both findings are reported. For example,
`curl-auth-header` reports the token in a curl `Authorization` header next to
the rule for that token. `rustleaks.endorlabs-api-key` and
`rustleaks.endorlabs-api-secret` both report a value whose name says only
`endor`, since either part of the credential can have that name.
