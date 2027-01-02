# Rustleaks connection rules v1

This file is the reference for maintainers of the `rustleaks-connections-v1`
rules. For the rules a scan uses, see [Built-in
rules](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/built-in-rules.md).

This rule file adds 27 namespaced rules for passwords in connection strings,
credential URLs, client logins, SQL statements and credential files: 23
password rules, 3 Git credential URL rules and 1 hidden helper rule. Every scan uses these rules unless a configuration
replaces the built-in rules. They run locally.
They add no parser, dependency, expression interpreter, validator or client
connection. They do not check whether a credential is active.

## Loading the rule file

- The rule file uses native byte entropy and `buffer-v1` association tables.
  The normal configuration loader (`ConfigLoader`, `--config`, inline
  configuration or joined TOML files) rejects these tables.
- `ConfigLoader::load_default` adds its rules after the rules of the
  provider rule file. Its text is
  `rustleaks_core::config::CONNECTION_RULES_V1`.

See [Using
rustleaks-core](https://github.com/joshgarnett/rustleaks/blob/main/docs/user/library.md#built-in-rules)
for the library and [Rule
authoring](https://github.com/joshgarnett/rustleaks/blob/main/docs/dev/rule-authoring.md)
for contributors.

## Rules

Rule IDs in the tables leave out the `rustleaks.` prefix. Unless a table
says otherwise, the secret is capture 1. Entropy is Shannon entropy of the
secret. "Above N" means that values at or below N are rejected. "Byte
Shannon entropy" is the native `byte-shannon-f64-v1` table, which counts
bytes.

### Connection string passwords (6 rules)

| Rule ID | Matches | Secret | Entropy or predicate |
| --- | --- | --- | --- |
| `connection-string.password.double-quoted` | Semicolon form with a host property | Double-quoted password, 4 to 128 bytes | None; 27 stopwords |
| `connection-string.password.single-quoted` | Semicolon form with a host property | Single-quoted password, 4 to 128 bytes | None; 27 stopwords |
| `connection-string.password.odbc-braced` | Semicolon form with a host property, or a JDBC SQL Server, Redshift or DB2 prefix | Braced password, 4 to 128 units | None; 27 stopwords |
| `connection-string.password.unquoted` | Semicolon form with a host property, or a JDBC SQL Server, Redshift or DB2 prefix | Unquoted password, 4 to 128 bytes | None; 43 stopwords |
| `connection-string.password.jdbc-query` | PostgreSQL, MariaDB, MySQL, Redshift, Snowflake, Trino, Presto or ClickHouse JDBC URL | Lowercase `password=` query value, 4 to 128 bytes | None; 43 stopwords |
| `connection-string.password.database-uri` | `postgres`, `postgresql`, `mysql` or `mariadb` URI | User information password, 1 to 256 bytes | None; 31 regex exclusions, 2 stopwords, 2 full-match exclusions |

Semicolon forms:

- A nonempty `Server`, `Host`, `Data Source` or `DSN` must come before
  `Password` or `Pwd` on the same line. Field names accept ASCII case
  variants.
- The host key starts at the start of the input, after one consumed
  semicolon, ASCII whitespace (tab, line feed, vertical tab, form feed,
  carriage return or space), quote, `=` or `(`, or at an ASCII word
  boundary. Other punctuation, other control bytes and non-ASCII bytes
  before the key are not consumed, and the match starts at the key. A
  letter, digit or underscore before the key blocks the match, so
  `ProxyServer=` is not a host key, but `Proxy-Server=` is.
- The host value is at most 128 bytes, before optional trailing spaces or
  tabs. Spaces and tabs around separators have no separate length limit.
- One optional segment between the host and the password is at most 200
  bytes before its closing semicolon.
- Quotes and braces are not allowed in the host or in the middle segment.
- Quotes and braces around the password are not part of the secret. A
  doubled ODBC closing brace counts as one unit and keeps both source bytes,
  so a braced secret can hold up to 256 source bytes.
- The `password-first` rule matches password-first order (see [Added
  connection forms](#added-connection-forms-5-rules)).

JDBC forms:

- The SQL Server (`jdbc:sqlserver://`), Redshift (`jdbc:redshift://` or
  `jdbc:redshift:iam://`) and DB2 (`jdbc:db2://`) JDBC prefixes are accepted
  only for unquoted and braced passwords. The text before the first
  semicolon is the host value, such as `host:5439/dev` or the DB2
  `host:50000/SAMPLE:user=app`, so `PWD=` or `password=` in a later
  property is read.
- The `jdbc-query` rule also accepts the MySQL `loadbalance` and
  `replication` prefixes, and the `redshift`, `redshift:iam`, `snowflake`,
  `trino`, `presto`, `clickhouse` and `ch` dialects, the last two also
  with `:http` or `:https`, as in `jdbc:ch:https://host/db?password=...`. The authority is at most 256 bytes and the
  optional path at most 200 bytes.
- Up to 16 options can come before it, with keys of 1 to 64 bytes and
  optional values of at most 200 bytes. Bare options and `&amp;` separators
  are accepted.
- The `password` key is case-sensitive, even when the dialect and the
  option names before it use other ASCII cases.
- The `jdbc-oracle` and `jdbc-query-oracle-sqlite` rules match Oracle and
  SQLite JDBC URLs (see [Added connection
  forms](#added-connection-forms-5-rules)).

Database URIs:

- Scheme names accept ASCII case variants.
- The user name is empty or up to 128 bytes. The password is 1 to 256 raw
  bytes. The first colon separates them; later colons belong to the
  password.
- Neither field can contain a slash, at sign, ASCII whitespace, quote or
  backtick. The user name also cannot contain a colon. Other ASCII control
  bytes stay literal.
- Host labels are 1 to 253 bytes and ports are 1 to 5 digits. Bracketed
  hexadecimal address bodies, comma-separated host lists and the optional
  path and query have no length limit.
- The `other-database-uri` rule matches more schemes (see [Added
  connection forms](#added-connection-forms-5-rules)). HTTPS credential URLs
  and values outside ASCII are not matched.
- Detection uses the generated Kingfisher byte regex whitespace: bytes 09 to
  0d and 20, including vertical tab. Rejection rules use Go whitespace: bytes
  09, 0a, 0c, 0d and 20, without vertical tab. So a synthetic URI that ends
  directly in a vertical tab can be reported where one that ends in a space
  is rejected.

Percent escapes stay raw text in all six rules, including malformed or
placeholder-shaped escapes. The rules do not percent-decode passwords or
check that a client would accept them.

### Libpq keyword passwords (2 rules)

| Rule ID | Matches | Secret | Entropy or predicate |
| --- | --- | --- | --- |
| `connection-string.password.libpq-quoted` | [PostgreSQL keyword and value syntax](https://www.postgresql.org/docs/18/libpq-connect.html#LIBPQ-CONNSTRING) with a single-quoted password | Password inside the quotes, 1 to 128 units | None; 27 placeholder stopwords |
| `connection-string.password.libpq-unquoted` | Same syntax with an unquoted password | Password, 1 to 128 units | None; 27 placeholder stopwords |

- These rules were written for Rustleaks. They are not imported from another
  scanner.
- Lowercase `host` or `hostaddr` must come before lowercase `password` on the
  same line. The host value has 1 to 128 ASCII letters, digits or `._:/-`.
- Up to 7 `user`, `dbname`, `port`, `sslmode`, `application_name` or
  `connect_timeout` assignments can appear between them, with the same value
  alphabet and limit. Spaces and tabs separate assignments and can surround
  `=`.
- A password unit is one printable ASCII byte, or a backslash followed by one
  printable ASCII byte. A raw capture can therefore hold up to 256 bytes.
- The quotes are not part of the capture. Unquoted values cannot contain bare
  spaces or quotes. Bare backslashes are not allowed in either form. Escaped
  spaces, quotes and backslashes keep their source spelling, as do percent
  sequences.
- A value must end at a space, tab or line end. Incomplete quotes, trailing
  escapes and values that are too long do not give a shortened capture.
- The `host` key starts at an ASCII word boundary. A letter, digit or
  underscore before it prevents a match; punctuation and non-ASCII bytes do
  not. The byte before it is never consumed. Matching consumes the space or
  tab after the password, but a next connection after one space or tab still
  has its host boundary.
- Not matched: password-first order, quoted or escaped host and middle
  values, unknown middle properties, multiline connections and Unicode
  password bytes. The rules do not parse all of libpq.

### MongoDB and service URIs (3 rules, 1 hidden)

| Rule ID | Matches | Secret | Entropy or predicate |
| --- | --- | --- | --- |
| `mongodb-password-comma` | Lowercase single-host `mongodb://` or `mongodb+srv://` URI that ends with a comma and a space or tab | Password, 3 to 88 bytes (capture 2); user name 3 to 50 bytes | `buffer-v1` `same-candidate` relation to the helper |
| `mongodb-password-comma-tuple` | Hidden helper (`skipReport = true`) for the whole URI | None reported | Byte Shannon entropy above 4.0; the source global secret regexes, 2 stopwords, the source path prefilter, and the example and interpolation exclusions |
| `service-uri-password` | `redis`, `rediss`, `amqp`, `amqps`, `ldap`, `ldaps`, `smtp`, `smtps`, `ftp`, `ftps` or `ssh` URI | Password, 1 to 256 bytes; user name empty or up to 128 bytes | Source exclusions and the medium-confidence domain |

- Both reporting rules accept only the ASCII URI unreserved alphabet in user
  names and passwords.
- MongoDB comma: paths, options, percent escapes and multiple hosts are not
  matched. The helper keeps the source's whole-URI entropy floor and its
  example and interpolation exclusions.
- The `same-candidate` relation needs the same detection input and the same
  start and end of the whole match. Each raw or decoded input is separate,
  so a match in one input cannot satisfy the helper in another. The helper
  attaches to its parent and never gives its own finding.
- Service URI: the rule keeps the source DNS host, port, path and suffix
  grammar. HTTP and HTTPS, database and MongoDB schemes, percent escapes,
  reserved characters in user information, IPv6 and multiple hosts are not
  matched.
- Service URI: the source rejection rules stay as local allowlists. The 4
  source confidence-reduction categories become local exclusions too:
  example values, synthetic tuples, test or documentation paths, and
  low-confidence hosts. The low-confidence hosts are `.invalid`, `.test` and
  example domains. The source also counts `localhost`; here a local host
  hides only a development password, as in every rule of the file (see
  [Local development hosts](#local-development-hosts)). No global confidence
  mode is added. An ordinary weak password at another host can still be
  reported. This is narrower than the confidence domain of `database-uri`.
- Service URI: a file is a spec file only when `spec` or `specs` is a whole
  part of its name, such as `app.spec.ts` or `spec_helper.rb`. The source
  pattern also matched names such as `site-specific.env`.

### Git credential URLs (3 rules)

| Rule ID | Matches | Secret | Entropy or predicate |
| --- | --- | --- | --- |
| `bitbucket-git-credentials` | HTTPS URL with user name and password for `bitbucket.org` | The full URL | Path ends with `.git/config`, `.git-credentials` or `_history` |
| `codecatalyst-git-credentials` | HTTPS URL with user name and password for CodeCatalyst | The full URL | Same path condition |
| `codecommit-git-credentials` | HTTPS URL with user name and password for CodeCommit | The full URL | Same path condition |

- The path suffixes are case-sensitive and come from the upstream rule. A
  file name with another prefix before the suffix also matches.
- User name and password are nonempty, unescaped ASCII, at most 64 and 128
  bytes. The repository path is bounded. These limits keep the matches
  within what the upstream URL parser accepts, without adding a URL parser.
- Percent-encoded, Unicode, malformed-percent and longer credentials are not
  matched. The rules have no keyword gate, because the source has none.
- The match ends at end of input or one ASCII whitespace byte. Bitbucket
  accepts a vertical tab there; CodeCatalyst and CodeCommit do not, to keep
  the source URL parser rule. The engine trims a consumed LF, so two commands
  on separate lines give two exact findings.
- A direct core scan of `repo/.git/config` can match. The global path
  allowlist of `gitleaks.toml` matches a path ending in `.git`, not files
  under it. A directory source can still skip the `.git` folder. Source
  traversal rules and core fragment detection are separate. The CLI `dir`
  command skips `.git` folders unless `--scan-git-metadata` is given.

### Added connection forms (5 rules)

| Rule ID | Matches | Secret | Entropy or predicate |
| --- | --- | --- | --- |
| `connection-string.password.password-first` | Semicolon form with `Password` or `Pwd` before a host property | Double-quoted, single-quoted, braced or unquoted password, 4 to 128 bytes or units; the first capture that takes part | None; 43 stopwords, 18 secret regex exclusions; reviewed overlaps with the four host-first semicolon rules |
| `connection-string.password.jdbc-oracle` | `jdbc:oracle:thin:` or `jdbc:oracle:oci:` URL with `user/password@` and a host | Password, 1 to 128 bytes | None; 43 stopwords, the 31 `database-uri` secret regex exclusions and 2 stopwords, 2 full-match exclusions |
| `connection-string.password.jdbc-query-oracle-sqlite` | Oracle JDBC URL with a host, or SQLite JDBC URL with a path, and a query | Lowercase `password=` query value, 4 to 128 bytes | None; 43 stopwords, 18 secret regex exclusions |
| `connection-string.password.other-database-uri` | `mssql`, `sqlserver`, `oracle`, `clickhouse`, `cockroachdb`, `couchdb`, `influxdb`, `cassandra`, `neo4j`, `bolt`, `redshift`, `snowflake`, `trino`, `presto` or `db2` URI with an optional `+driver` suffix, or `postgres`, `postgresql`, `mysql` or `mariadb` with a `+driver` suffix | User information password, 1 to 256 bytes | The `database-uri` exclusions |
| `other-service-uri-password` | `nats`, `mqtt`, `mqtts`, `memcached`, `memcache`, `valkey`, `valkeys` or `sftp` URI | Password, 1 to 256 bytes; user name empty or up to 128 bytes | The `service-uri-password` exclusions |

- These rules were written for Rustleaks. They reuse byte classes and
  exclusions from the rules above and are not imported from another scanner.
- Scheme names, JDBC prefixes and property keys accept ASCII case variants,
  except the case-sensitive `password=` query key.

Password-first semicolon forms:

- `Password` or `Pwd` must come before a nonempty `Server`, `Host`,
  `Data Source` or `DSN` property on the same line. The key start, the
  password alphabets and bounds, the optional middle segment of at most 200
  bytes and the host value of at most 128 bytes are the same as in the
  host-first semicolon forms.
- The host value ends at a semicolon, a quote, a line break or the end of
  the input.
- The 43 stopwords of the unquoted rule apply to every quoting style. The 18
  placeholder and non-literal exclusions of `service-uri-password` also
  apply, so values such as `$DB_PASSWORD`, `%DB_PASSWORD%` and `<password>`
  are not reported.
- A password between two host properties, as in `Host=one;Pwd=R7!q;Host=two;`,
  belongs to the host-first rules. Four `[[overlaps]]` entries drop the
  password-first finding when a host-first semicolon rule (`double-quoted`,
  `single-quoted`, `odbc-braced` or `unquoted`) reports the same password at
  the same bytes. Every other password on the line keeps its own finding, so
  in `Password=Winter2026;Server=db1; Password=Summer2027;Server=db2;` the
  first password is a password-first finding and the second a host-first
  one. When no host-first rule reports the password, the password-first
  finding stays: for example when more than 200 bytes of other properties
  come between the first host property and the password, which is more than
  the host-first middle segment allows. In decoded text the overlap drops
  the password-first finding when a host-first rule reports the same
  password at an overlapping location.

Oracle and SQLite JDBC URLs:

- `jdbc-oracle`: the user is 1 to 128 ASCII letters, digits or `._$#-`. The
  password cannot contain a slash, at sign, ASCII whitespace, quote or
  backtick. After the at sign come an optional `//` and a host, TNS alias or
  bracketed address with an optional port and the `database-uri` tail, or a
  `(DESCRIPTION=` or `(ADDRESS=` descriptor. For a descriptor the match ends
  after its first key.
- `jdbc-oracle` drops `scott/tiger` and the example tuples of the URI rules,
  such as `user/password`, and the hosts `example`, `example.com`,
  `example.org` and `example.net` and their subdomains.
- `jdbc-query-oracle-sqlite`: the Oracle authority is at most 256 bytes and
  the service path at most 200 bytes. The SQLite path is 1 to 256 bytes of
  ASCII letters, digits or `._~/\:%+-`. Up to 1,000 bytes of options can
  come before `password=`, and the last `password=` option is reported.
  `&amp;` separators are accepted. The value alphabet is the `jdbc-query`
  alphabet.
- A URL with both `user/password@` and a `password=` option gives two
  findings, one from each rule.

More URI schemes:

- `other-database-uri` uses the `database-uri` grammar, except that the user
  name and password cannot contain a semicolon. A JDBC SQL Server property
  list such as `jdbc:sqlserver://host:1433;user=app;password=...;` is then not
  read as user information; the unquoted semicolon rule reports it.
- `other-service-uri-password` uses the `service-uri-password` grammar and
  exclusions without change, including the test and documentation path
  exclusions, the low-confidence hosts `.invalid` and `.test`, and the local
  development host exclusion.
- The schemes do not overlap those of `database-uri`, `service-uri-password`,
  the MongoDB rules or the Git credential URL rules, so one URI password
  gives one connection finding. `database-uri` does not match
  `postgresql+psycopg2://`, so the `+driver` forms belong to
  `other-database-uri`.
- Not matched: the Redshift query keys `UID` and `PWD` (`jdbc-query` reads
  only `password=`), other JDBC drivers such as `jdbc:vertica:`, HTTP and
  HTTPS credential URLs, `rabbitmq://` (RabbitMQ
  clients use `amqp://`, which `service-uri-password` matches),
  `couchbase://`, the semicolon form `sqlserver://host;user=...;password=...`,
  and other schemes. A general HTTPS rule would overlap the provider token
  rules for tokens in Git URLs and match many documentation URLs, so the rule
  file has none.

### Client logins, statements and credential files (8 rules)

| Rule ID | Matches | Secret | Entropy or predicate |
| --- | --- | --- | --- |
| `connection-string.password.go-mysql-dsn` | [Go MySQL driver DSN](https://github.com/go-sql-driver/mysql#dsn-data-source-name) `user:password@tcp(address)/` with `tcp`, `tcp4`, `tcp6` or `unix` | Password, 1 to 128 bytes | None; 43 stopwords, the 31 `database-uri` secret regex exclusions and 2 stopwords, example tuples and hosts |
| `connection-string.password.oracle-ezconnect` | Oracle `user/password@` after `sqlplus`, `rman`, `expdp`, `impdp` or `sqlldr`, or before an EZConnect `//host[:port][/service]` or `host:port/service` | Password, 1 to 128 bytes; the first capture that takes part | None; the `jdbc-oracle` exclusions |
| `jaas-password` | JAAS login module entry, such as a Kafka `sasl.jaas.config` value | Quoted `password` option value, 1 to 256 bytes; the first capture that takes part | None; 27 stopwords, the `database-uri` secret exclusions, 4 Kafka documentation examples |
| `sql-statement-password` | SQL `CREATE` or `ALTER` `USER`, `ROLE` or `LOGIN` with `PASSWORD` or `IDENTIFIED BY` | Password, 4 to 128 bytes or units; the first capture that takes part | None; 43 stopwords, the `database-uri` secret exclusions, hash, template and placeholder exclusions |
| `sql-grant-password` | SQL `GRANT ... IDENTIFIED BY` | Single-quoted password, 4 to 128 units | None; the `sql-statement-password` exclusions except the ClickHouse one |
| `sql-set-password` | SQL `SET PASSWORD` | Single-quoted password, 4 to 128 units | None; the `sql-statement-password` exclusions except the ClickHouse one |
| `netrc-password` | `password` token in a file named `.netrc` or `_netrc` | Bare or double-quoted value, 1 to 256 bytes or units; the first capture that takes part | None; 27 stopwords, the `database-uri` secret exclusions |
| `pgpass-password` | [PostgreSQL password file](https://www.postgresql.org/docs/18/libpq-pgpass.html) line in a file named `.pgpass` or `pgpass.conf` | Password field, 1 to 256 units | None; 27 stopwords, the `database-uri` secret exclusions, example tuples |

- These rules were written for Rustleaks. They reuse the stopwords and
  exclusions of the rules above and are not imported from another scanner.
- Go MySQL DSN: the user name is up to 128 ASCII letters, digits or `_$.-`
  and the match starts at its first byte. The password cannot hold a
  space, quote, backtick, slash or at sign; the first colon ends the user
  name. The network name is lowercase, and the address in parentheses and
  the slash after it are required, so `user@host` text and a `mysql://`
  URI do not match. The user and password `user:password`, `foo:bar` and
  the other example tuples, and `example` hosts, are dropped. A `unix`
  socket and an empty `tcp()` address count as local hosts.
- Oracle: the user name is ASCII letters, digits or `_$#` and starts with a
  letter. Only the password has a length limit; the user name, host and
  service have none, which keeps the compiled pattern small. Without a command name, the user name must follow
  the start of the input, ASCII whitespace, a quote, a backtick, `=`, `(`,
  a comma, a semicolon or `>`, and the connect identifier must be
  `//host[:port][/service]` or `host:port/service`. A colon or slash
  before the user name blocks the match, so `jdbc:oracle:thin:` URLs stay
  with `jdbc-oracle`, and paths and package specifications such as
  `src/app@1.2.3` do not match. The rule runs only on input that holds
  `@//`, `oracle`, `sqlplus`, `rman target`, `rman catalog`,
  `rman auxiliary`, `expdp`, `impdp`, `sqlldr`, `:1521/`, `:1522/` or
  `:2484/`, so a bare `host:port/service` form in a file with none of
  these is not read. Without a command name, a match at port 80, 443,
  8000, 8080 or 8443 is dropped, so paths and media types such as
  `docs/intro@host:8080/path` and `text/plain@srv:80/x` do not match.
- JAAS: a class name that ends in `LoginModule`, then `required`,
  `requisite`, `sufficient` or `optional`, then up to 8 options before the
  `password` option. Options can be on later lines, after a properties
  line continuation, or in a JSON string with escaped quotes. Values in
  double quotes, single quotes or escaped double quotes are read;
  `${...}` references such as `${file:...}` and `${env:...}` are dropped,
  and so are the Kafka documentation passwords `admin-secret`,
  `alice-secret`, `bob-secret` and `client-secret`. `user_<name>` options
  of a broker entry are not read.
- SQL: `CREATE` and `ALTER` statements, `GRANT ... IDENTIFIED BY` and
  `SET PASSWORD` are three rules, so that each pattern starts with its
  statement keyword and the search can look for that keyword first. Each
  statement gives one finding, from its own rule. ASCII case-insensitive
  keywords; names, values and other text are matched with their case. Only
  the password has a length limit. After the name come an optional
  ClickHouse `ON CLUSTER` and `HOST` clause. Between them and `PASSWORD`
  only the PostgreSQL role options, such as `WITH`, `LOGIN`, `ENCRYPTED`,
  `CONNECTION LIMIT n` and `VALID UNTIL '...'`, are accepted. `PASSWORD`
  takes a single-quoted value, optionally after `=` or with an `N` prefix;
  `IDENTIFIED BY` also takes a double-quoted value or an Oracle bare word.
  A quoted value does not start or end with a space, and a single-quoted
  value holds no double quote, so a statement that code joins from
  several strings, as in `"... PASSWORD '", password, "'"`, does not
  match. A value that starts and ends with `+`, `.` or `||`, as in
  `"... IDENTIFIED BY "+pass+";"`, is dropped. The closing quote can be
  followed by whitespace, `;`, `,`, `)`, a quote, a backtick or a
  backslash, so a statement inside a code string is read.
  These are dropped: MySQL `IDENTIFIED BY PASSWORD '<hash>'`, Oracle
  `IDENTIFIED BY VALUES`, ClickHouse `IDENTIFIED WITH <name>_hash BY`, and
  md5, SCRAM-SHA-256, MySQL and Redshift `sha256|<digest>|<salt>` hashes.
  A Redshift `sha256|<text>` value without a 64-digit digest and salt is a
  clear-text password and is reported, and so are values after the
  `_password` methods such as `sha256_password BY`. So are
  `%s`, `%(name)s` and other templates, string concatenation, all-caps
  names with underscores such as `PASSWORD_HERE`, text in angle brackets,
  values that end in `...`, and words such as `mypassword` and `secret`.
  `GRANT` text before `IDENTIFIED BY` holds no semicolon or line break, and
  `GRANT` and `SET PASSWORD` take only a single-quoted value. The keywords
  need one space. `sql-statement-password` runs only on input that holds
  `create user`, `create role`, `create login`, `alter user`, `alter role`,
  `alter login`, `identified by` or `identified with`. `sql-grant-password`
  runs only on input that holds `identified by`, and `sql-set-password`
  only on input that holds `set password`.
- `.netrc`: the path must end in `.netrc` or `_netrc`. A value cannot start
  with a quote, colon or equals sign, so `password = value` lines of other
  formats do not match. The key must start a line after optional spaces or
  tabs, or follow a space or tab after a byte other than `#`, so comment
  lines such as `# password x` do not match. An email address, the
  anonymous FTP password convention, is dropped. A GitHub, GitLab, Heroku
  or npm token that its own rule reports at the same bytes keeps that
  rule's finding (see [Shared boundaries](#shared-boundaries)).
- `.pgpass`: the path must end in `.pgpass` or `pgpass.conf`. Each field
  keeps backslash escapes, and the password ends at an unescaped colon or
  the end of the line. The port is digits or `*`; lines that start with
  `#` are comments. The example line `hostname:port:database:username:password`
  does not match, and the tuples `user:password` and the like are dropped.
- None of the 8 rules has an entropy floor. The SQL and `.netrc` rules
  apply no local host allowlist: a SQL account host such as
  `'app'@'localhost'` is not where the client connects, and a `.netrc`
  entry names its machine apart from the password.

## Shared boundaries

ASCII scope:

- In the 6 connection string rules, the 5 added rules and the 8 client,
  statement and file rules, every consumed match byte is ASCII, including
  allowed ASCII control bytes. The surrounding fragment can contain any
  bytes. No text normalization runs.
- Unicode and invalid-byte connection values are out of scope. A comparison
  with another tool must use raw ASCII input and account for each tool's own
  source, finding and match rules.

Exclusions:

- No rule in the file has an entropy or character complexity floor, except
  the MongoDB comma helper.
- The quoted and braced rules keep all 27 source `ignore_if_contains` markers
  as case-insensitive secret stopwords. The unquoted and `jdbc-query` rules
  keep the same 27 markers and 16 more for environment, configuration and
  function markers. A quoted literal that looks like code, such as
  `"process.env.DB_PASSWORD"`, can still be reported.
- The `database-uri` rule keeps 13 source global and 18 URI-local secret regex
  exclusions and the 2 source global case-insensitive substring markers. It
  also keeps 2 full-match exclusions: one for synthetic tuples on example
  hosts and one for lists of ignored example hosts. Each predicate is scoped
  before the native regex array joins them, so each keeps its own flags and
  precedence.
- Example: these rules alone keep `%B`, `%D` and `%S` but reject `%b`, `%d`
  and `%s` as source formatting placeholders. A normal scan, with every
  built-in rule, also applies the global allowlist of `gitleaks.toml`, whose
  regex flags also reject the uppercase forms. `%Z` and `%B0` stay reportable
  in both cases. These are raw detector examples, not claims that a client
  accepts the URI.
- Repeated letters and listed placeholders can be suppressed. Weak numeric
  and common default passwords are not, except at a local host (see
  [Local development hosts](#local-development-hosts)). Source examples that
  only lower confidence, and test or documentation paths, are not hard
  exclusions in `database-uri`.
- The generated Kingfisher Git path override needs an HTTPS URI capture, so
  it cannot match any of the 4 `database-uri` schemes.
- A real password that contains a listed marker can be suppressed. Unlisted
  markers and percent-encoded forms can still be reported. There is no switch
  to turn off only these exclusions.
- With the other built-in rules loaded, the global allowlists, path rules,
  inline allow comments, decoding and resource controls still apply.

Findings and overlap:

- Raw findings keep exact half-open secret and match ranges. Consumed
  separators, quotes and braces are part of the match, not the secret. Match
  trimming removes leading or trailing LF bytes and keeps CR. Do not convert
  these ranges to another tool's match geometry.
- Optional decoding can give separate decoded findings. This does not change
  the literal percent handling of libpq passwords or the raw capture.
- Nine `[[overlaps]]` entries drop the `netrc-password` finding when
  `github-pat`, `github-fine-grained-pat`, `github-oauth`,
  `github-app-token`, `github-refresh-token`, `gitlab-pat`, `gitlab-ptt`,
  `heroku-api-key-v2` or `npm-access-token` reports the same token at the
  same bytes of a `.netrc` file.
- The generic filter drops a generic finding whose secret lies inside the
  connection finding's secret, at the same bytes. Findings from specific
  provider rules stay next to connection findings for the same password.
  Count exact occurrences apart from rule attribution and duplicates.
- Adjacent connections that share one semicolon each give a finding. In
  `Host=one;Pwd=R7!q;Host=two;Pwd=T8!w;` the first match consumes the shared
  semicolon, and the second match starts at the next host key.
- Known gap: the URI rule keeps the greedy path match of the source. A
  semicolon followed by another URI can belong to the first URI's path, so
  only the first password is reported. Whitespace, quotes or a closing
  parenthesis separate the URIs.
- The rules find content only. An allowed punctuation boundary can expose a
  JDBC substring inside a larger malformed prefix. The rules do not interpret
  doubled quotes as escapes, quoted extra fields, duplicate properties or
  strings built from several literals.

Resources:

- URI host lists, address bodies and paths have no length limit of their
  own. Callers must bound the source input, and combine collected-span,
  finding-payload, work and finding-record budgets with cancellation.
- A scan stopped by a budget is reported as incomplete. `max_target_bytes`
  skips a target; it does not mark a result incomplete.
- One regex search cannot be interrupted. The tests cover long tails, many
  hosts, dense matches and negative inputs. They do not prove a time or
  memory limit.

## Local development hosts

17 of the 26 reporting rules of the file have a full-match allowlist for a
development password at a local host, and so does
`rustleaks.mongodb-password` of `rustleaks-extra-v1`. The 3 Git credential
URL rules, the MongoDB comma rule, whose passwords always hold a comma, and
the JAAS, 3 SQL statement and `.netrc` rules, whose matches hold no host, do
not. The allowlist hides a finding only when both hold:

- Every host of the match is local: `localhost` or a name that ends in
  `.localhost` (ASCII case-insensitive, with an optional trailing dot), an
  IPv4 address that starts with `127.`, `[::1]` or `0.0.0.0`, with an
  optional port. The semicolon forms also accept `::1`, `(local)`, `.` and
  `(localdb)`, an optional `tcp:` or `lpc:` prefix, a `\instance` name and a
  `,port` or `:port`. The libpq forms also accept a socket directory that
  starts with `/`, the Go MySQL DSN form a `unix(...)` socket or an empty
  `tcp()` address, and the `.pgpass` form `\:\:1` or a socket directory.
- The password is one of these:
  - 1 to 16 lowercase ASCII letters followed by up to 4 ASCII digits;
  - exactly `yourStrong(!)Password`. That is the one literal example
    password in the Microsoft SQL Server and Azure SQL Edge container
    documentation; the other examples there are placeholders in angle
    brackets; or
  - an all-caps placeholder followed by up to 4 ASCII digits. It is 2 to 4
    groups of 1 to 16 capital letters joined by `_`, such as `DB_PASS`,
    `CHANGE_ME` or `YOUR_PASSWORD`, or up to 12 capital letters before and
    after `PASS`, `PWD` or `SECRET`, such as `PASSWORD` or `PASSWORD123`.
    It can also be exactly `CHANGEME`, `ADMIN`, `ROOT`, `POSTGRES` or
    `MYSQL`. A value
    in capitals without `_` or one of these words, such as a random
    `QWRTZKXBVNML`, is still reported, and so is a mixed-case value such
    as `Password`.

A strong password at a local host is still reported: SSH tunnels, port
forwards and database proxies reach real databases through `localhost`.
Private addresses, `.local` names, `host.docker.internal` and service names
such as `db` are not local hosts, because they can name other machines. A
host list with one other host is not local. The patterns are anchored at both
ends of the match, so the host and password are the ones the rule reported.

## Provenance and license

| Rules | Source | License |
| --- | --- | --- |
| `connection-string.password.` `double-quoted`, `single-quoted`, `odbc-braced`, `unquoted` and `jdbc-query` | 5 first-party rules in Kingfisher commit `01e7b817376f`, file `crates/kingfisher-rules/data/kingfisher-rules.yml`, SHA-256 `12a5b53962fdcb8572a22d9b320531d6b7cec604f9c54cdca5239edcd833d192` | Apache-2.0, `LICENSE.kingfisher` |
| `connection-string.password.database-uri` | `generic-credential-uri` in Betterleaks commit `8f376ff9c31e`, file `config/betterleaks.toml`, SHA-256 `7c305ade42d5dbad4650b97cca0299f9c16d152ec555ae47bd6f321f049f82e5`, password bound 256 bytes | MIT, `LICENSE.betterleaks` |
| `mongodb-password-comma`, `mongodb-password-comma-tuple`, `service-uri-password` | The same pinned Betterleaks configuration | MIT, `LICENSE.betterleaks` |
| 3 Git credential URL rules | Apache-2.0 Veles (OSV-SCALIBR) sources, as recorded per rule | Apache-2.0, `LICENSE.veles` |
| `connection-string.password.libpq-quoted` and `connection-string.password.libpq-unquoted` | Written for Rustleaks from the PostgreSQL documentation | MIT, repository license |
| `connection-string.password.` `password-first`, `jdbc-oracle`, `jdbc-query-oracle-sqlite`, `other-database-uri`, `go-mysql-dsn` and `oracle-ezconnect`, and `other-service-uri-password`, `jaas-password`, `sql-statement-password`, `sql-grant-password`, `sql-set-password`, `netrc-password` and `pgpass-password` | Written for Rustleaks. Byte classes come from the Kingfisher rules and exclusions from the Betterleaks rules above | MIT, repository license; the copied parts keep the licenses above |

The table shows 12-character commits. The provenance JSON records the full
commit IDs.

The adjacent [NOTICE](NOTICE) keeps the attribution for each source,
including the MongoDB attribution for Kingfisher.
`rustleaks-connections-v1.provenance.json` records, for each imported rule,
the original patterns, all detection requirements, source order, source file
hashes, path predicates, parser limits, the exact translation and the license
identity. For `database-uri` it also keeps the original global and local
filters, the generated overlay and how confidence, specificity and source path
rules were handled. No downloaded scanner code runs or ships with the rules.

Changes made:

- IDs are namespaced and descriptions are factual.
- Extended-mode formatting is removed after review. ASCII case alternatives
  are written out. Negated source byte classes are limited to ASCII ranges.
- The JDBC option repetition, which has no capture, is unrolled into 16
  greedy optional groups. This keeps the 0 to 16 bound without raising the
  nested repeat limit.
- The 5 Kingfisher rules keep empty keyword lists, because the source has
  none. `database-uri` keeps its 4 scheme keywords.
- Greedy and lazy choices, capture selection, delimiter consumption, the
  stopword target and substring matching are kept within the ASCII
  translation.
- The 4 semicolon forms add an ASCII word boundary as a last way for the host
  key to start. A semicolon consumed by one match then does not hide the next
  connection.
- `unquoted` and `odbc-braced` also accept the Redshift and DB2 JDBC
  prefixes, and `jdbc-query` the Redshift, Snowflake, Trino, Presto and
  ClickHouse dialects. The source rules read only the SQL Server prefix and
  the PostgreSQL, MariaDB and MySQL dialects.

The rule file does not claim to match the full source rules or the Kingfisher
scanner. It finds local candidates and does not show that a remote service
accepts a URL or credential.

References:

- [Pinned Kingfisher rule definitions](https://github.com/mongodb/kingfisher/blob/01e7b817376fbf2272be8f162bd32309bf97ee1f/crates/kingfisher-rules/data/kingfisher-rules.yml)
- [Pinned Kingfisher scope and syntax references](https://github.com/mongodb/kingfisher/blob/01e7b817376fbf2272be8f162bd32309bf97ee1f/crates/kingfisher-rules/data/kingfisher-rules.md)
- [Pinned Kingfisher regression tests](https://github.com/mongodb/kingfisher/blob/01e7b817376fbf2272be8f162bd32309bf97ee1f/tests/connection_string_password.rs)
- [Pinned Betterleaks URI source](https://github.com/betterleaks/betterleaks/blob/8f376ff9c31ed5309ac448fe601c5dd21b376155/config/betterleaks.toml#L5521)
- [Pinned generated URI override](https://github.com/mongodb/kingfisher/blob/01e7b817376fbf2272be8f162bd32309bf97ee1f/crates/kingfisher-rules/data/imported-rules-capabilities.yml#L31)
- [PostgreSQL connection strings](https://www.postgresql.org/docs/18/libpq-connect.html#LIBPQ-CONNSTRING)
