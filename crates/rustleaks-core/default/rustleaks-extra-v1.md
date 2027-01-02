# Rustleaks extra rules v1

This file is the reference for maintainers of the `rustleaks-extra-v1`
rules. For the rules a scan uses, see [Built-in
rules](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/built-in-rules.md).

This rule file adds 6 namespaced rules. They find Azure Service Bus and
Event Hubs keys, Azure App Configuration keys, MongoDB URI passwords, the
credentials of each curl command, and generic secrets in one-line XML
elements and XML key and value attributes. It has no hidden helper rules.
Every scan uses these rules unless a configuration replaces the built-in
rules. They run locally. They do not contact a provider or check whether a
credential is active. They use the normal matching, allowlist, overlap
filtering and decoding behavior.

## Loading the rule file

- The rule file uses no native-only rule fields. Its one `[[overlaps]]`
  entry and its one `[[joins]]` entry work only in the built-in rules. The
  normal configuration loader (`ConfigLoader`, `--config`, inline
  configuration or joined TOML files) rejects the file, because `overlaps`
  and `joins` are unknown keys there.
- The `[[joins]]` entry applies `base64-jwt-lines-v1` to the Gitleaks-based
  rule `jwt-base64`. Its regex stops at the first line break, and the join
  extends the match and the secret over the later lines of a token that a
  Base64 encoder wrapped at 60, 64 or 76 bytes. See [Matches over wrapped
  lines](https://github.com/joshgarnett/rustleaks/blob/main/docs/dev/rule-authoring.md#matches-over-wrapped-lines).
- `ConfigLoader::load_default` adds its rules after the rules of
  `gitleaks.toml`. Its text is `rustleaks_core::config::EXTRA_RULES_V1`.

See [Using
rustleaks-core](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/library.md#built-in-rules)
for the library and [Rule
authoring](https://github.com/joshgarnett/rustleaks/blob/main/docs/dev/rule-authoring.md)
for contributors.

## Rules

Rule IDs in the table leave out the `rustleaks.` prefix. Entropy is Shannon
entropy of the secret. "Above N" means that values at or below N are
rejected.

| Rule ID | Matches | Secret | Entropy or predicate |
| --- | --- | --- | --- |
| `azure-servicebus-key` | Public cloud `sb://` endpoint, a nonempty `SharedAccessKeyName` and a `SharedAccessKey` of 43 base64 characters plus padding, in any of the 6 orders of the 3 core fields, with an optional `EntityPath` between fields | Key value, including padding | Shannon entropy above 3.5 |
| `azure-app-configuration-key` | Public cloud `https://` endpoint, a nonempty `Id` and a base64 `Secret`, in any of the 6 field orders | Secret value, including padding | Shannon entropy above 3.5 |
| `mongodb-password` | Standard or SRV URI with a nonempty ASCII or percent-encoded user name and password. Standard URIs take a DNS or IPv4 host list; SRV URIs take one DNS host without a port | Password bytes as written, including percent escapes | None; an allowlist for template values |
| `curl-auth-user-command` | `curl`, then within the same command `-u` or `--user` and a `user:password` value, as in the Gitleaks-based `curl-auth-user`, but the text before `-u` stays inside one curl command, as the curl notes say | The credential, with its quotes when it is quoted | Shannon entropy above 2; the 6 placeholder exclusions of `curl-auth-user` |
| `generic-xml-element` | An XML element on one line whose name, or whose `name` or `key` attribute, holds a keyword of `generic-api-key`, with a value of the `generic-api-key` shape followed right away by a closing tag | The element text, without leading spaces or tabs | Shannon entropy above 3.5; the XML exclusions below |
| `generic-xml-attribute` | An XML element on one line with a `key` or `name` attribute that holds a keyword of `generic-api-key`, then any other attributes, then a `value` attribute with a value of the `generic-api-key` shape | The `value` attribute, without its quotes | Shannon entropy above 3.5; the XML exclusions below |

Azure notes:

- Field names are case-insensitive. Spaces and tabs around separators are
  accepted. The first `=` separates a field name from its value.
- The first capture that takes part in the match is the secret. This selects
  the secret across the field order alternatives.
- The key name, credential ID and endpoint are never part of the secret
  range.
- Microsoft describes Service Bus signing keys as 256-bit base64 values. App
  Configuration has no published length for secrets, so the rule accepts
  complete base64 groups with 16 to 131 characters before padding. This bound
  is a detection choice, not an issuer rule.
- The entropy floor removes repeated-value placeholders. It is not an issuer
  check and can miss credentials with low entropy.

curl notes:

- The Gitleaks-based rule `curl-auth-user` lets `.*` run to the last `-u`
  within 5 lines, so when two curl commands are on one line or on nearby
  lines, it reports only the credential of the later one. It also reports
  the `-u` value of another command after a curl command, such as
  `docker run -u user:group`. This rule keeps each match inside one curl
  command, as far as the ends below tell where a command stops. So it
  reports the credential of an earlier command too, and not the `-u` of
  another command that follows one of these ends. Within one command, both
  rules report the last `-u`.
- The text between `curl` and `-u` ends at the next word `curl`, at `;`,
  `|`, `&`, `)` or a backtick outside quotes, and at a line break (LF, CRLF
  or CR). A quoted string that closes on its line and a backslash with the
  character after it are part of the command, so `;` in a quoted header
  does not end it.
- A line break continues the command after a backslash, or when the next
  line starts with an option, such as `-H` or `--data`. It also continues
  after a caret or a backtick that follows a space or a tab, as cmd and
  PowerShell write a continued line. A backtick right after other text
  closes a command substitution or inline code, so it ends the command. A
  line that starts with `- `, as an item of a YAML list does, is not an
  option. The command can continue over 5 line breaks, and `-u` can start
  the line after them, also when it is indented. `curl-auth-user` reports a
  `-u` on that line only without indentation.
- The rule does not follow the forms below before `-u`. For a command with
  one of them, `curl-auth-user` alone decides and reports only the last
  `-u` within its 5 lines.
  - `;`, `|`, `&`, a closing parenthesis or a backtick outside quotes in
    the command's own arguments, as in a URL that is not quoted, in
    `$(date)` or in a backtick substitution.
  - A quote that does not close on its line, such as a lone apostrophe,
    and a quoted value over several lines.
  - A separator inside quotes that are written as `\"`, as in a JSON
    string.
  - A next line that starts with other text than an option and has no
    continuation character before the line break.
- So the credential of the earlier of two curl commands is not reported
  when its command has one of these forms and `curl-auth-user` runs past
  it. That happens when the two commands are on one line, or when the
  earlier one continues over lines with `-u` on a later line.
  When the later command's `-u` holds a variable or a placeholder that the
  allowlists hide, such as `"$USER:$PASS"`, nothing is reported for the
  pair. Commands on separate lines with `-u` on the `curl` line are each
  reported by `curl-auth-user`.
- The rule can still report the `-u` of another command where none of
  these ends comes between the two commands. That happens in a sentence
  without them and after a separator written as an escape such as
  `\u0026`. It also happens on a line that starts with `-`, as a removed
  line of a diff does, also before a removed `-curl` line.
- `curl-auth-user` itself still reports the `-u` of another command after
  a curl command when it is the last `-u` within its 5 lines, such as the
  user and group of a `docker run` command after `&&`.
- An `[[overlaps]]` entry drops this rule's finding when `curl-auth-user`
  reports the same credential at the same bytes, so a credential is
  reported once. An overlap needs exact ranges: in decoded text both rules
  can report the same credential.
- `curl` inside a longer word, such as `libcurl`, does not end a command.
- The 6 placeholder exclusions are those of `curl-auth-user`. They read the
  whole credential with its quotes. Three of them hide a credential only
  when all of its password is a placeholder. The placeholders are
  `changeit`, `changeme`, `pass`, `passwd`, `password`, `pwd`, `test`,
  `token`, runs of `x` or `*` joined by `-`, `.` or `_`, a value in square
  brackets, and one shell variable. They
  also hide a variable user with the password `x-oauth-basic`. A password
  that only starts with one of these, such as `password123`, `testing` or
  `xQ7m2`, is reported. The other three hide values in angle brackets,
  `$(...)` on both sides and `{{...}}` templates.

XML notes:

- `generic-api-key` reads a value only before a quote, whitespace, `;`, an
  escaped line break or the end of the line, and only after an assignment
  operator. So it misses `<apiKey>value</apiKey>`, where `<` follows the
  value, and `<add key="ApiKey" value="value" />`, where no operator joins
  the name and the value. These two rules cover those forms. They use the
  keywords of `generic-api-key`: `access`, `auth`, `api` (case-sensitive
  `api`, `Api` or `API`), `credential`, `creds`, `key`, `passwd`,
  `password`, `secret` and `token`. They also use its value shape:
  `[\w.=-]{10,150}`, or a Base64 value of at least 12 characters with up
  to three `=`.
- The element rule needs a closing tag right after the value. A value
  followed by spaces and a closing tag, or on its own line between the
  tags, is left to `generic-api-key`, so the two rules do not report the
  same value. The closing tag is not checked against the opening tag,
  because the regex dialect has no back-references.
- The attribute rule reads one line. A `value` attribute on another line,
  or before the `key` attribute, is not read.
- The rules do not report a value of only letters, `_`, `.` and `-`. They
  do not report a value that holds `example`, `sample`, `placeholder`,
  `changeme`, `change_me`, `change-me`, `dummy`, `redacted`, `xxxxx`,
  `your_`, `your-`, `yourapi`, `yourkey`, `yoursecret`, `yourtoken` or
  `yourpass`. They skip the property list `<key>` element, whose text is a
  key name. They skip names that are not secret names: identifiers such as
  `keyId`, `clientId`, `apiVersion`, `apiUrl`, `KeyVaultName`, `secretName`
  and `authType`, and the CSRF form fields `authenticity_token`, `_token`,
  `csrf...` and `__RequestVerificationToken`.
- The rule keywords are `</` and `value=`, which every match holds, so the
  rules run only on text with a closing tag or a `value=` attribute. The
  name keywords above are required parts of the regex.
- The IDs hold `generic`, so a finding is dropped when another rule reports
  the same secret at the same bytes, as a provider token in an XML element
  is.

MongoDB notes:

- Passwords are chosen by users, so the rule has no entropy floor.
- The rule allowlist accepts only these percent-encoded template spellings:
  `<password>`, `<your_password>`, `${PASSWORD}` and `{{password}}`.
- Escaped reserved URI characters stay escaped in raw findings.
- A development password at a local host is not reported, as in the
  connection rules. See [Local development
  hosts](https://github.com/joshgarnett/rustleaks/blob/main/crates/rustleaks-core/default/rustleaks-connections-v1.md#local-development-hosts).

## Shared boundaries

- Input byte ranges and the original spelling are kept.
- The optional decoding pass can find a whole encoded URI or connection
  string. The source range of such a finding is unavailable.
- Escaping in source languages needs a decoding pass that the caller selects.
  The rules do not guess unknown escapes or decide validity from a partial
  match.
- The rules are not a complete connection string parser.
- Known gaps for Azure: sovereign cloud endpoints, custom hosts, new fields
  between App Configuration fields, Unicode whitespace around fields and
  strings outside the size bounds.
- Known gaps for MongoDB: IPv6 addresses, Unix sockets, literal non-ASCII user
  information, more than 4 standard hosts and very long credentials.
- The Gitleaks-based generic rules can still find key values in these gaps. A
  missing finding never shows that an input has no credentials.
- These rules do not suppress or replace existing provider rules. When a
  MongoDB password also has the shape of a provider token, both rules can
  report the same occurrence.

## Provenance and license

The Azure, MongoDB and XML rules and fixtures were written for Rustleaks.
The Azure and MongoDB rules follow the primary format references below. No
third-party pattern, code or fixture was copied for them.
`curl-auth-user-command` adapts the pattern and allowlists of the
`curl-auth-user` rule in `gitleaks.toml`, and the XML rules use the keywords
and value shape of its `generic-api-key` rule. `gitleaks.toml` started from
the Gitleaks default configuration (MIT, see
[NOTICE](https://github.com/joshgarnett/rustleaks/blob/main/NOTICE)). The
rules are covered by the repository's MIT license.

References:

- [Service Bus connection string properties](https://learn.microsoft.com/en-us/javascript/api/@azure/service-bus/servicebusconnectionstringproperties?view=azure-node-latest):
  endpoint, policy name and key, and optional entity path.
- [Service Bus shared access signatures](https://learn.microsoft.com/en-us/azure/service-bus-messaging/service-bus-sas):
  the 256-bit base64 key form.
- [Event Hubs connection strings](https://learn.microsoft.com/en-us/azure/event-hubs/event-hubs-get-connection-string):
  the shared endpoint, policy and key form, and entity path.
- [App Configuration connection setup](https://learn.microsoft.com/en-us/azure/service-connector/how-to-integrate-app-configuration):
  the `Endpoint`, `Id` and `Secret` fields.
- [App Configuration HMAC authentication](https://learn.microsoft.com/en-us/azure/azure-app-configuration/rest-api-authentication-hmac):
  base64 decoding of the access key value.
- [Azure SDK connection string parser](https://github.com/Azure/azure-sdk-for-net/blob/main/sdk/core/Azure.Core/src/Shared/ConnectionString.cs):
  any field order, case-insensitive names, trimmed whitespace and the first
  `=` as separator. No parser code was copied.
- [MongoDB connection string formats](https://www.mongodb.com/docs/manual/reference/connection-string-formats/):
  credentials, percent encoding of reserved characters, standard host lists,
  and one SRV host without a port.
