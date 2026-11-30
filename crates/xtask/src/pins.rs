//! Inventory of the pinned external inputs, and an online check that their
//! URLs still resolve and whether newer releases exist.
//!
//! `pins list` reads the pins from the files that hold them and needs no
//! network. `pins check` first checks, offline, that the copies of each
//! pinned version agree ([`check_copies`], which a unit test also runs on
//! every pull request), then sends a HEAD request to every pinned URL and
//! reads the public release indexes of each family. With `--stale-report
//! FILE` it also writes the pins that have a newer release to `FILE`, for
//! the weekly issue. It reports and never edits a pin.
//! `build-system-check` calls [`check_module_downloads`], so a new download
//! in `MODULE.bazel` cannot skip the inventory.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;

use semver::{Version, VersionReq};
use serde_json::Value;

use crate::tooling::command_output;

/// Subcommands accepted after `pins`.
pub(crate) const PINS_SUBCOMMANDS: &[&str] = &["list", "check"];

const MODULE: &str = "MODULE.bazel";
const SETUP_ACTION: &str = ".github/actions/setup/action.yml";
const RELEASE_SOURCE: &str = "crates/xtask/src/release_artifact/corresponding_source.rs";

/// URL prefixes, without the scheme, that `MODULE.bazel` may download from.
/// Each belongs to a family that [`inventory`] reads. Go SDK archives come
/// from the `rules_go` default, `dl.google.com`, and need no entry here.
const MODULE_DOWNLOAD_PREFIXES: &[(&str, Family)] = &[
    ("nodejs.org/dist/", Family::Node),
    (
        "unofficial-builds.nodejs.org/download/release/",
        Family::Node,
    ),
    ("registry.npmjs.org/", Family::Npm),
    ("dl-cdn.alpinelinux.org/alpine/", Family::Alpine),
    ("mirrors.edge.kernel.org/alpine/", Family::Alpine),
    (
        "github.com/astral-sh/python-build-standalone/releases/download/",
        Family::CPython,
    ),
];

/// Repository rules and module calls that download files.
const DOWNLOAD_CALLS: &[&str] = &[
    "http_archive",
    "http_file",
    "python.single_version_platform_override",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Family {
    Bazel,
    BazelModule,
    Rust,
    RustNightly,
    GoSdk,
    CPython,
    Node,
    Npm,
    Alpine,
    Bazelisk,
    LintTool,
    CargoTool,
    ContainerImage,
    ScoopInstaller,
    ReleaseSource,
}

impl Family {
    fn name(self) -> &'static str {
        match self {
            Self::Bazel => "Bazel",
            Self::BazelModule => "Bazel module",
            Self::Rust => "Rust toolchain",
            Self::RustNightly => "Rust nightly",
            Self::GoSdk => "Go SDK",
            Self::CPython => "CPython",
            Self::Node => "Node",
            Self::Npm => "npm package",
            Self::Alpine => "Alpine package",
            Self::Bazelisk => "Bazelisk",
            Self::LintTool => "Lint tool",
            Self::CargoTool => "Cargo tool",
            Self::ContainerImage => "Container image",
            Self::ScoopInstaller => "Scoop installer",
            Self::ReleaseSource => "Corresponding source",
        }
    }
}

#[derive(Debug)]
struct Pin {
    family: Family,
    name: String,
    version: String,
    file: String,
    urls: Vec<String>,
}

impl Pin {
    fn new(
        family: Family,
        name: impl Into<String>,
        version: impl Into<String>,
        file: &str,
    ) -> Self {
        Self {
            family,
            name: name.into(),
            version: version.into(),
            file: file.to_owned(),
            urls: Vec::new(),
        }
    }

    fn with_urls(mut self, urls: Vec<String>) -> Self {
        self.urls = urls;
        self
    }
}

pub(crate) fn run(root: &Path, args: &[String]) -> Result<(), String> {
    match args {
        [command] if command == "list" => {
            print!("{}", render_list(&inventory(root)?));
            Ok(())
        }
        [command] if command == "check" => check(root, None),
        [command, flag, report] if command == "check" && flag == "--stale-report" => {
            check(root, Some(Path::new(report)))
        }
        _ => Err(format!(
            "usage: cargo xtask pins <{}> (check takes --stale-report FILE)",
            PINS_SUBCOMMANDS.join("|")
        )),
    }
}

fn read(root: &Path, path: &str) -> Result<String, String> {
    fs::read_to_string(root.join(path)).map_err(|error| format!("cannot read {path}: {error}"))
}

fn inventory(root: &Path) -> Result<Vec<Pin>, String> {
    let module = read(root, MODULE)?;
    let tokens = lex(&module)?;
    let mut pins = Vec::new();
    pins.push(bazel_pin(read(root, ".bazelversion")?.trim()));
    pins.extend(bazel_modules(&tokens)?);
    pins.push(rust_pin(&read(root, "rust-toolchain.toml")?)?);
    let setup = read(root, SETUP_ACTION)?;
    pins.push(nightly_pin(&setup)?);
    pins.push(go_pin(&tokens)?);
    pins.extend(cpython_pins(&tokens)?);
    pins.extend(node_pins(&tokens)?);
    pins.extend(npm_pins(&tokens)?);
    pins.extend(alpine_pins(&tokens)?);
    pins.push(bazelisk_pin(&setup)?);
    pins.extend(lint_tool_pins());
    let mut workflows = vec![(SETUP_ACTION.to_owned(), setup)];
    for file in crate::tooling::workflow_files(root)? {
        let relative = file.strip_prefix(root).map_err(|error| error.to_string())?;
        let path = crate::tooling::slash_path(relative);
        let source = read(root, &path)?;
        workflows.push((path, source));
    }
    pins.extend(cargo_tool_pins(&workflows)?);
    pins.extend(container_pins(&workflows));
    pins.push(scoop_pin(&workflows)?);
    pins.push(release_source_pin());
    Ok(pins)
}

// --- Starlark tokens -------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Str(String),
    Ident(String),
    Punct(char),
}

/// Splits Starlark source into string literals, identifiers and single
/// punctuation characters. Comments and whitespace are dropped. This is
/// enough for the literal tables in `MODULE.bazel`; it is not a parser.
fn lex(source: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut chars = source.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '#' => {
                for next in chars.by_ref() {
                    if next == '\n' {
                        break;
                    }
                }
            }
            '"' | '\'' => {
                let quote = character;
                let mut value = String::new();
                loop {
                    match chars.next() {
                        None | Some('\n') => {
                            return Err(format!("unterminated string literal {value:?}"));
                        }
                        Some('\\') => match chars.next() {
                            Some('n') => value.push('\n'),
                            Some(escaped) => value.push(escaped),
                            None => return Err("unterminated string escape".into()),
                        },
                        Some(next) if next == quote => break,
                        Some(next) => value.push(next),
                    }
                }
                tokens.push(Token::Str(value));
            }
            character if character.is_ascii_alphanumeric() || character == '_' => {
                let mut value = character.to_string();
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_alphanumeric() || next == '_' {
                        value.push(next);
                        chars.next();
                    } else {
                        break;
                    }
                }
                tokens.push(Token::Ident(value));
            }
            character if character.is_whitespace() => {}
            character => tokens.push(Token::Punct(character)),
        }
    }
    Ok(tokens)
}

/// Returns the index of the token that closes the bracket at `open`.
fn closing(tokens: &[Token], open: usize) -> Result<usize, String> {
    let (start, end) = match tokens.get(open) {
        Some(Token::Punct('(')) => ('(', ')'),
        Some(Token::Punct('[')) => ('[', ']'),
        Some(Token::Punct('{')) => ('{', '}'),
        _ => return Err("expected an opening bracket".into()),
    };
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        if *token == Token::Punct(start) {
            depth += 1;
        } else if *token == Token::Punct(end) {
            depth -= 1;
            if depth == 0 {
                return Ok(index);
            }
        }
    }
    Err(format!("unbalanced {start}"))
}

/// Returns the token ranges of every call to `function`, which may be a
/// dotted name such as `go_sdk.download`. The range covers the arguments.
fn calls(tokens: &[Token], function: &str) -> Result<Vec<(usize, usize)>, String> {
    let mut parts = Vec::new();
    for (index, part) in function.split('.').enumerate() {
        if index > 0 {
            parts.push(Token::Punct('.'));
        }
        parts.push(Token::Ident(part.to_owned()));
    }
    let mut found = Vec::new();
    let mut index = 0;
    while index + parts.len() < tokens.len() {
        let preceded_by_dot = index > 0 && tokens[index - 1] == Token::Punct('.');
        if !preceded_by_dot
            && tokens[index..index + parts.len()] == parts[..]
            && tokens[index + parts.len()] == Token::Punct('(')
        {
            let open = index + parts.len();
            let close = closing(tokens, open)?;
            found.push((open + 1, close));
            index = close;
        }
        index += 1;
    }
    Ok(found)
}

fn strings(tokens: &[Token]) -> impl Iterator<Item = &str> {
    tokens.iter().filter_map(|token| match token {
        Token::Str(value) => Some(value.as_str()),
        _ => None,
    })
}

/// Returns the string value of `key = "..."` among call arguments.
fn keyword<'a>(arguments: &'a [Token], key: &str) -> Option<&'a str> {
    arguments.windows(3).find_map(|window| match window {
        [Token::Ident(name), Token::Punct('='), Token::Str(value)] if name == key => {
            Some(value.as_str())
        }
        _ => None,
    })
}

/// A list comprehension `[call(...) for ... in [tuples]]`: the arguments of
/// the call whose strings contain `anchor`, and the string tuples it runs
/// over.
struct Comprehension<'a> {
    arguments: &'a [Token],
    rows: Vec<Vec<String>>,
}

impl Comprehension<'_> {
    /// The one `https://` template among the call's strings.
    fn template(&self) -> Result<&str, String> {
        match self.templates()[..] {
            [template] => Ok(template),
            ref templates => Err(format!("expected one URL template, found {templates:?}")),
        }
    }

    /// The `https://` templates among the call's strings: the URL and its
    /// mirrors.
    fn templates(&self) -> Vec<&str> {
        strings(self.arguments)
            .filter(|value| value.starts_with("https://"))
            .collect()
    }

    fn rows(&self, width: usize, context: &str) -> Result<&[Vec<String>], String> {
        if self.rows.is_empty() || self.rows.iter().any(|row| row.len() != width) {
            return Err(format!(
                "MODULE.bazel {context} table must have rows of {width} strings"
            ));
        }
        Ok(&self.rows)
    }
}

fn comprehension<'a>(
    tokens: &'a [Token],
    function: &str,
    anchor: &str,
) -> Result<Comprehension<'a>, String> {
    let matches = calls(tokens, function)?
        .into_iter()
        .filter(|&(start, end)| strings(&tokens[start..end]).any(|value| value.contains(anchor)))
        .collect::<Vec<_>>();
    let [(start, end)] = matches[..] else {
        return Err(format!(
            "MODULE.bazel must have one {function} table with {anchor:?}, found {}",
            matches.len()
        ));
    };
    let rest = &tokens[end + 1..];
    if rest.first() != Some(&Token::Ident("for".into())) {
        return Err(format!(
            "{function} with {anchor:?} is not a list comprehension"
        ));
    }
    let open = rest
        .iter()
        .position(|token| *token == Token::Ident("in".into()))
        .map(|index| index + 1)
        .filter(|&index| rest.get(index) == Some(&Token::Punct('[')))
        .ok_or_else(|| format!("{function} with {anchor:?} does not run over a literal list"))?;
    let close = closing(rest, open)?;
    let mut rows = Vec::new();
    let mut index = open + 1;
    while index < close {
        match &rest[index] {
            Token::Punct('(') => {
                let end = closing(rest, index)?;
                let mut row = Vec::new();
                for token in &rest[index + 1..end] {
                    match token {
                        Token::Str(value) => row.push(value.clone()),
                        Token::Punct(',') => {}
                        other => {
                            return Err(format!(
                                "{function} with {anchor:?} has a non-string value {other:?}"
                            ));
                        }
                    }
                }
                rows.push(row);
                index = end + 1;
            }
            Token::Punct(',') => index += 1,
            other => {
                return Err(format!(
                    "{function} with {anchor:?} has a non-tuple row {other:?}"
                ));
            }
        }
    }
    Ok(Comprehension {
        arguments: &tokens[start..end],
        rows,
    })
}

/// Replaces each `{}` of a `str.format` template with the next argument.
fn fill(template: &str, arguments: &[&str]) -> Result<String, String> {
    let pieces = template.split("{}").collect::<Vec<_>>();
    if pieces.len() != arguments.len() + 1 {
        return Err(format!(
            "template {template:?} takes {} values, not {}",
            pieces.len() - 1,
            arguments.len()
        ));
    }
    let mut output = pieces[0].to_owned();
    for (argument, piece) in arguments.iter().zip(&pieces[1..]) {
        output.push_str(argument);
        output.push_str(piece);
    }
    Ok(output)
}

/// Returns the host and path of a URL literal or a bare `host/path` string.
/// `None` means the string is not a download location.
fn location(value: &str) -> Option<&str> {
    if let Some(rest) = value.strip_prefix("https://") {
        return Some(rest);
    }
    if value.starts_with("http://") {
        return Some(value);
    }
    let (host, _) = value.split_once('/')?;
    let plain = !value.contains(char::is_whitespace) && !value.contains(['{', '@', ':']);
    (plain && host.contains('.') && host.split('.').all(|label| !label.is_empty())).then_some(value)
}

/// Checks that every download in `MODULE.bazel` comes from a location that
/// a pin family covers.
pub(crate) fn check_module_downloads(module: &str) -> Result<(), String> {
    let tokens = lex(module)?;
    for (start, end) in calls(&tokens, "use_repo_rule")? {
        let arguments = strings(&tokens[start..end]).collect::<Vec<_>>();
        if !matches!(
            arguments[..],
            [
                "@bazel_tools//tools/build_defs/repo:http.bzl",
                "http_archive" | "http_file"
            ]
        ) {
            return Err(format!(
                "MODULE.bazel uses the repository rule {arguments:?}; only http_archive and http_file from http.bzl are in the pin inventory"
            ));
        }
    }
    for &function in DOWNLOAD_CALLS {
        for (start, end) in calls(&tokens, function)? {
            let arguments = &tokens[start..end];
            let name = keyword(arguments, "name").unwrap_or(function);
            let locations = strings(arguments).filter_map(location).collect::<Vec<_>>();
            if locations.is_empty() {
                return Err(format!(
                    "MODULE.bazel {function} {name:?} has no literal download URL"
                ));
            }
            let mut placeholder = false;
            let mut concrete = false;
            for location in locations {
                if location.starts_with("http://") {
                    return Err(format!(
                        "MODULE.bazel {function} {name:?} downloads over plain HTTP: {location}"
                    ));
                }
                if location.starts_with('{') {
                    placeholder = true;
                    continue;
                }
                concrete = true;
                if !MODULE_DOWNLOAD_PREFIXES.iter().any(|(prefix, _)| {
                    location.starts_with(prefix) || format!("{location}/").starts_with(prefix)
                }) {
                    return Err(format!(
                        "MODULE.bazel {function} {name:?} downloads from {location}, which no pin family covers; add it to the inventory in crates/xtask/src/pins.rs"
                    ));
                }
            }
            if placeholder && !concrete {
                return Err(format!(
                    "MODULE.bazel {function} {name:?} builds its host from a value that is not a literal"
                ));
            }
        }
    }
    for (start, end) in calls(&tokens, "go_sdk.download")? {
        if keyword(&tokens[start..end], "urls").is_some()
            || tokens[start..end].contains(&Token::Ident("urls".into()))
        {
            return Err(
                "MODULE.bazel go_sdk.download sets urls; the pin inventory expects dl.google.com"
                    .into(),
            );
        }
    }
    Ok(())
}

// --- Families --------------------------------------------------------------

const BAZEL_PLATFORMS: &[&str] = &[
    "darwin-arm64",
    "darwin-x86_64",
    "linux-arm64",
    "linux-x86_64",
    "windows-arm64.exe",
    "windows-x86_64.exe",
];

fn bazel_pin(version: &str) -> Pin {
    Pin::new(Family::Bazel, "bazel", version, ".bazelversion").with_urls(
        BAZEL_PLATFORMS
            .iter()
            .map(|platform| {
                format!("https://releases.bazel.build/{version}/release/bazel-{version}-{platform}")
            })
            .collect(),
    )
}

fn bazel_modules(tokens: &[Token]) -> Result<Vec<Pin>, String> {
    calls(tokens, "bazel_dep")?
        .into_iter()
        .map(|(start, end)| {
            let arguments = &tokens[start..end];
            let name = keyword(arguments, "name").ok_or("bazel_dep without a name")?;
            let version = keyword(arguments, "version")
                .ok_or_else(|| format!("bazel_dep {name} without a version"))?;
            Ok(
                Pin::new(Family::BazelModule, name, version, MODULE).with_urls(vec![format!(
                    "https://bcr.bazel.build/modules/{name}/{version}/MODULE.bazel"
                )]),
            )
        })
        .collect()
}

/// Returns the version of each `bazel_dep` in `MODULE.bazel` source, by
/// module name.
pub(crate) fn module_versions(module: &str) -> Result<BTreeMap<String, String>, String> {
    Ok(bazel_modules(&lex(module)?)?
        .into_iter()
        .map(|pin| (pin.name, pin.version))
        .collect())
}

/// Returns the Rust version of the Bazel toolchains: the one
/// `RUST_VERSION = "..."` constant of `MODULE.bazel` source. The
/// `rust.toolchain` call and every `rust.repository_set` call that names
/// versions must name `[RUST_VERSION]`.
pub(crate) fn module_rust_version(module: &str) -> Result<String, String> {
    let tokens = lex(module)?;
    let values = tokens
        .windows(3)
        .filter_map(|window| match window {
            [Token::Ident(name), Token::Punct('='), Token::Str(value)]
                if name == "RUST_VERSION" =>
            {
                Some(value.clone())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let [version] = &values[..] else {
        return Err(format!(
            "MODULE.bazel must set RUST_VERSION once, not {} times",
            values.len()
        ));
    };
    let constant = [
        Token::Ident("versions".into()),
        Token::Punct('='),
        Token::Punct('['),
        Token::Ident("RUST_VERSION".into()),
        Token::Punct(']'),
    ];
    for function in ["rust.toolchain", "rust.repository_set"] {
        let found = calls(&tokens, function)?;
        if function == "rust.toolchain" && found.len() != 1 {
            return Err("MODULE.bazel must have one rust.toolchain call".into());
        }
        for (start, end) in found {
            let arguments = &tokens[start..end];
            let named = arguments
                .iter()
                .filter(|token| **token == Token::Ident("versions".into()))
                .count();
            let uses = arguments
                .windows(constant.len())
                .filter(|window| *window == constant)
                .count();
            if named != uses || (function == "rust.toolchain" && uses != 1) {
                return Err(format!(
                    "every {function} in MODULE.bazel that names versions must use versions = [RUST_VERSION]"
                ));
            }
        }
    }
    Ok(version.clone())
}

/// Returns the `toolchain.channel` of `rust-toolchain.toml` source.
pub(crate) fn rust_channel(source: &str) -> Result<String, String> {
    let value = toml::from_str::<toml::Value>(source)
        .map_err(|error| format!("cannot parse rust-toolchain.toml: {error}"))?;
    value
        .get("toolchain")
        .and_then(|toolchain| toolchain.get("channel"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "rust-toolchain.toml omits toolchain.channel".to_owned())
}

fn rust_pin(source: &str) -> Result<Pin, String> {
    let channel = rust_channel(source)?;
    Ok(
        Pin::new(Family::Rust, "rust", &channel, "rust-toolchain.toml").with_urls(vec![format!(
            "https://static.rust-lang.org/dist/channel-rust-{channel}.toml.sha256"
        )]),
    )
}

fn nightly_pin(setup: &str) -> Result<Pin, String> {
    let date = setup
        .lines()
        .find_map(|line| line.trim().strip_prefix("default: nightly-"))
        .ok_or("setup action omits the nightly toolchain default")?;
    Ok(Pin::new(
        Family::RustNightly,
        "rust nightly",
        format!("nightly-{date}"),
        SETUP_ACTION,
    )
    .with_urls(vec![format!(
        "https://static.rust-lang.org/dist/{date}/channel-rust-nightly.toml.sha256"
    )]))
}

fn go_pin(tokens: &[Token]) -> Result<Pin, String> {
    let [(start, end)] = calls(tokens, "go_sdk.download")?[..] else {
        return Err("MODULE.bazel must have one go_sdk.download".into());
    };
    let arguments = &tokens[start..end];
    let version = keyword(arguments, "version").ok_or("go_sdk.download omits its version")?;
    let prefix = format!("go{version}.");
    let urls = strings(arguments)
        .filter(|value| value.starts_with(&prefix))
        .map(|file| format!("https://dl.google.com/go/{file}"))
        .collect::<Vec<_>>();
    if urls.is_empty() {
        return Err("go_sdk.download lists no archives".into());
    }
    Ok(Pin::new(Family::GoSdk, "go", version, MODULE).with_urls(urls))
}

fn cpython_pins(tokens: &[Token]) -> Result<Vec<Pin>, String> {
    let lines = calls(tokens, "python.toolchain")?
        .into_iter()
        .filter_map(|(start, end)| keyword(&tokens[start..end], "python_version"))
        .collect::<BTreeSet<_>>();
    let table = comprehension(
        tokens,
        "python.single_version_platform_override",
        "python-build-standalone",
    )?;
    let template = table.template()?;
    let mut pins = Vec::new();
    for row in table.rows(2, "CPython override")? {
        let version = &row[0];
        let line = version
            .rsplit_once('.')
            .map_or(version.as_str(), |(line, _)| line);
        if !lines.contains(line) {
            return Err(format!(
                "CPython override {version} has no python.toolchain for {line}"
            ));
        }
        pins.push(
            Pin::new(
                Family::CPython,
                format!("cpython {line} aarch64 musl"),
                version.as_str(),
                MODULE,
            )
            .with_urls(vec![fill(template, &[version])?]),
        );
    }
    if pins.len() != lines.len() {
        return Err("every python.toolchain needs an aarch64 musl override row".into());
    }
    Ok(pins)
}

/// Checks the aarch64 musl CPython override of `MODULE.bazel` against the
/// pinned `rules_python`, which declares no aarch64 musl interpreter: each
/// override row must be the CPython release that `MINOR_MAPPING` of
/// `python/versions.bzl` gives its minor version, from the
/// python-build-standalone release that the runtime manifest of
/// `python/private/runtimes_manifest.bzl` lists for that version on the
/// other Linux platforms, with the manifest's SHA-256.
pub(crate) fn check_cpython_override(
    module: &str,
    versions: &str,
    manifest: &str,
) -> Result<(), String> {
    let mapping = versions
        .split_once("MINOR_MAPPING = {")
        .and_then(|(_, rest)| rest.split_once('}'))
        .map(|(block, _)| block)
        .ok_or("rules_python's versions.bzl has no MINOR_MAPPING")?
        .lines()
        .filter_map(|line| {
            let (minor, full) = line.trim().trim_end_matches(',').split_once(": ")?;
            Some((minor.trim_matches('"'), full.trim_matches('"')))
        })
        .collect::<BTreeMap<_, _>>();
    // Manifest lines are `SHA256  TAG/cpython-VERSION+TAG-PLATFORM-FLAVOR.tar.gz`.
    let entries = manifest
        .lines()
        .filter_map(|line| line.split_once("  "))
        .collect::<Vec<_>>();
    let tokens = lex(module)?;
    cpython_pins(&tokens)?;
    let table = comprehension(
        &tokens,
        "python.single_version_platform_override",
        "python-build-standalone",
    )?;
    let template = table.template()?;
    let tag = template
        .split_once("/releases/download/")
        .and_then(|(_, rest)| rest.split_once('/'))
        .map(|(tag, _)| tag)
        .ok_or("the CPython override URL names no release tag")?;
    for row in table.rows(2, "CPython override")? {
        let (version, sha256) = (row[0].as_str(), row[1].as_str());
        let minor = version.rsplit_once('.').map_or(version, |(minor, _)| minor);
        if mapping.get(minor) != Some(&version) {
            return Err(format!(
                "the CPython override pins {version}, but the pinned rules_python gives {minor} as {:?}",
                mapping.get(minor)
            ));
        }
        let newest_tag = entries
            .iter()
            .filter_map(|(_, path)| {
                let (tag, file) = path.split_once('/')?;
                (file
                    == format!(
                        "cpython-{version}+{tag}-x86_64-unknown-linux-gnu-install_only.tar.gz"
                    ))
                .then_some(tag)
            })
            .max();
        if newest_tag != Some(tag) {
            return Err(format!(
                "the CPython override downloads {version} from release {tag}, but rules_python uses {newest_tag:?} for the other Linux platforms"
            ));
        }
        let file =
            format!("{tag}/cpython-{version}+{tag}-aarch64-unknown-linux-musl-install_only.tar.gz");
        if !entries.contains(&(sha256, file.as_str())) {
            return Err(format!(
                "the runtime manifest of rules_python does not list {file} with the SHA-256 {sha256}"
            ));
        }
    }
    Ok(())
}

const NODE_TEMPLATE: &str = "https://{}/v{}/node-v{}-{}.{}";
const NODE_HOST_CHOICE: [&str; 2] = [
    "unofficial-builds.nodejs.org/download/release",
    "nodejs.org/dist",
];

fn node_pins(tokens: &[Token]) -> Result<Vec<Pin>, String> {
    let archives = comprehension(tokens, "http_archive", "/node-v{}-{}.")?;
    if archives.template()? != NODE_TEMPLATE
        || !strings(archives.arguments).any(|value| value == "linux-arm64-musl")
        || NODE_HOST_CHOICE
            .iter()
            .any(|host| !strings(archives.arguments).any(|value| value == *host))
    {
        return Err(
            "the Node archive URL format in MODULE.bazel changed; update crates/xtask/src/pins.rs"
                .into(),
        );
    }
    let mut lines = BTreeMap::<(String, String), Vec<String>>::new();
    for row in archives.rows(4, "Node archive")? {
        let (line, version, platform) = (&row[0], &row[1], &row[2]);
        let host = if platform == "linux-arm64-musl" {
            NODE_HOST_CHOICE[0]
        } else {
            NODE_HOST_CHOICE[1]
        };
        let extension = if platform.starts_with("win-") {
            "zip"
        } else {
            "tar.xz"
        };
        lines
            .entry((line.clone(), version.clone()))
            .or_default()
            .push(fill(
                NODE_TEMPLATE,
                &[host, version, version, platform, extension],
            )?);
    }
    let headers = comprehension(tokens, "http_archive", "-headers.tar.gz")?;
    let template = headers.template()?;
    for row in headers.rows(3, "Node headers")? {
        let urls = lines
            .get_mut(&(row[0].clone(), row[1].clone()))
            .ok_or_else(|| format!("Node headers {} {} have no archives", row[0], row[1]))?;
        urls.push(fill(template, &[&row[1], &row[1]])?);
    }
    Ok(lines
        .into_iter()
        .map(|((line, version), urls)| {
            Pin::new(Family::Node, format!("node {line}"), version, MODULE).with_urls(urls)
        })
        .collect())
}

fn npm_pins(tokens: &[Token]) -> Result<Vec<Pin>, String> {
    let table = comprehension(tokens, "http_archive", "registry.npmjs.org")?;
    let template = table.template()?;
    table
        .rows(6, "npm package")?
        .iter()
        .map(|row| {
            let (package, tarball) = (&row[1], &row[2]);
            let version = tarball
                .strip_suffix(".tgz")
                .and_then(|stem| stem.rsplit_once('-'))
                .map(|(_, version)| version)
                .ok_or_else(|| format!("npm tarball {tarball} has no version"))?;
            Ok(Pin::new(Family::Npm, package.as_str(), version, MODULE)
                .with_urls(vec![fill(template, &[package, tarball])?]))
        })
        .collect()
}

fn alpine_pins(tokens: &[Token]) -> Result<Vec<Pin>, String> {
    let table = comprehension(tokens, "http_archive", "alpinelinux.org")?;
    let templates = table.templates();
    let mut release = None;
    for template in &templates {
        let branch = template
            .split('/')
            .find(|part| part.starts_with('v') && part[1..].contains('.'))
            .ok_or("the Alpine URL template names no branch")?;
        let revision = template
            .rsplit_once("{}-")
            .and_then(|(_, rest)| rest.strip_suffix(".apk"))
            .ok_or("the Alpine URL template names no package revision")?;
        let path = template
            .split_once("/alpine/")
            .map(|(_, path)| path)
            .ok_or("the Alpine URL template has no /alpine/ path")?;
        // A mirror must serve the same branch, revision and path.
        match release {
            None => release = Some((branch, revision, path)),
            Some(first) if first == (branch, revision, path) => {}
            Some(_) => {
                return Err(format!(
                    "the Alpine URL templates {templates:?} name different files"
                ));
            }
        }
    }
    let (branch, revision, _) = release.ok_or("the Alpine table has no URL template")?;
    let mut packages = BTreeMap::<String, Vec<String>>::new();
    for row in table.rows(3, "Alpine package")? {
        for template in &templates {
            packages
                .entry(row[1].clone())
                .or_default()
                .push(fill(template, &[&row[0], &row[1]])?);
        }
    }
    Ok(packages
        .into_iter()
        .map(|(package, urls)| {
            Pin::new(
                Family::Alpine,
                package,
                format!("{branch} {revision}"),
                MODULE,
            )
            .with_urls(urls)
        })
        .collect())
}

fn bazelisk_pin(setup: &str) -> Result<Pin, String> {
    let marker = "bazelbuild/bazelisk/releases/download/v";
    let version = setup
        .split_once(marker)
        .and_then(|(_, rest)| rest.split_once('/'))
        .map(|(version, _)| version)
        .ok_or("setup action omits the Bazelisk download")?;
    let urls = setup
        .lines()
        .filter_map(|line| line.trim().strip_prefix("asset="))
        .map(|asset| format!("https://github.com/{marker}{version}/{asset}"))
        .collect::<Vec<_>>();
    if urls.is_empty() {
        return Err("setup action lists no Bazelisk assets".into());
    }
    Ok(Pin::new(Family::Bazelisk, "bazelisk", version, SETUP_ACTION).with_urls(urls))
}

/// actionlint and ShellCheck, which `cargo xtask actionlint` downloads.
fn lint_tool_pins() -> [Pin; 2] {
    use crate::actionlint::{
        ACTIONLINT_ASSETS, ACTIONLINT_VERSION, SHELLCHECK_ASSETS, SHELLCHECK_VERSION,
        actionlint_url, shellcheck_url,
    };
    const FILE: &str = "crates/xtask/src/actionlint.rs";
    [
        Pin::new(Family::LintTool, "actionlint", ACTIONLINT_VERSION, FILE).with_urls(
            ACTIONLINT_ASSETS
                .iter()
                .map(|asset| actionlint_url(asset.file))
                .collect(),
        ),
        Pin::new(Family::LintTool, "shellcheck", SHELLCHECK_VERSION, FILE).with_urls(
            SHELLCHECK_ASSETS
                .iter()
                .map(|asset| shellcheck_url(asset.file))
                .collect(),
        ),
    ]
}

/// Finds `cargo install <name> --locked --version <version>` commands.
fn cargo_installs(source: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for line in source.lines() {
        let words = line.split_whitespace().collect::<Vec<_>>();
        for window in words.windows(5) {
            if let ["install", name, "--locked", "--version", version] = window {
                found.push(((*name).to_owned(), version.trim_matches('"').to_owned()));
            }
        }
    }
    found
}

fn cargo_tool_pins(files: &[(String, String)]) -> Result<Vec<Pin>, String> {
    let mut tools = BTreeMap::<(String, String), String>::new();
    for (path, source) in files {
        for key in cargo_installs(source) {
            tools.entry(key).or_insert_with(|| path.clone());
        }
    }
    if tools.is_empty() {
        return Err("no cargo install pins found in the workflows".into());
    }
    Ok(tools
        .into_iter()
        .map(|((name, version), file)| {
            let url = format!("https://static.crates.io/crates/{name}/{name}-{version}.crate");
            Pin::new(Family::CargoTool, name, version, &file).with_urls(vec![url])
        })
        .collect())
}

/// Finds `image:tag@sha256:<digest>` references.
fn container_references(source: &str) -> Vec<(String, String, String)> {
    let mut found = Vec::new();
    for word in source.split(|character: char| character.is_whitespace() || character == '"') {
        let Some((image, digest)) = word.split_once("@sha256:") else {
            continue;
        };
        let Some((name, tag)) = image.split_once(':') else {
            continue;
        };
        if digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            found.push((name.to_owned(), tag.to_owned(), digest.to_owned()));
        }
    }
    found
}

fn container_pins(files: &[(String, String)]) -> Vec<Pin> {
    let mut images = BTreeMap::<(String, String, String), String>::new();
    for (path, source) in files {
        for key in container_references(source) {
            images.entry(key).or_insert_with(|| path.clone());
        }
    }
    images
        .into_iter()
        .map(|((name, tag, digest), file)| {
            let repository = if name.contains('/') {
                name.clone()
            } else {
                format!("library/{name}")
            };
            Pin::new(
                Family::ContainerImage,
                format!("{name}:{tag}"),
                format!("sha256:{}", &digest[..12]),
                &file,
            )
            .with_urls(vec![format!(
                "https://registry-1.docker.io/v2/{repository}/manifests/sha256:{digest}"
            )])
        })
        .collect()
}

fn scoop_pin(files: &[(String, String)]) -> Result<Pin, String> {
    let marker = "https://raw.githubusercontent.com/ScoopInstaller/Install/";
    for (path, source) in files {
        if let Some((_, rest)) = source.split_once(marker) {
            let end = rest.find(['\'', '"', ' ']).unwrap_or(rest.len());
            let tail = &rest[..end];
            let commit = tail.split('/').next().unwrap_or_default();
            return Ok(Pin::new(
                Family::ScoopInstaller,
                "install.ps1",
                commit.get(..12).unwrap_or(commit),
                path,
            )
            .with_urls(vec![format!("{marker}{tail}")]));
        }
    }
    Err("no workflow downloads the Scoop installer".into())
}

fn release_source_pin() -> Pin {
    let urls = crate::release_artifact::source_input_urls()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let version = urls
        .iter()
        .find_map(|url| {
            url.split_once("hermetic-llvm/releases/download/v")
                .and_then(|(_, rest)| rest.split_once('/'))
                .map(|(version, _)| format!("llvm {version}"))
        })
        .unwrap_or_default();
    Pin::new(
        Family::ReleaseSource,
        "release source inputs",
        version,
        RELEASE_SOURCE,
    )
    .with_urls(urls)
}

// --- Output ----------------------------------------------------------------

fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split('/').next().unwrap_or(rest)
}

fn render_list(pins: &[Pin]) -> String {
    let mut output =
        String::from("| Family | Input | Version | Source hosts | URLs | Pinned in |\n");
    output.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for pin in pins {
        let hosts = pin
            .urls
            .iter()
            .map(|url| host(url))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            output,
            "| {} | {} | {} | {hosts} | {} | `{}` |",
            pin.family.name(),
            pin.name,
            pin.version,
            pin.urls.len(),
            pin.file
        );
    }
    output
}

// --- Online check ----------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Status {
    Current,
    Newer(String),
    Failure(String),
    Note(String),
}

const CURL: &[&str] = &[
    "--silent",
    "--show-error",
    "--fail",
    "--location",
    "--proto",
    "=https",
    "--proto-redir",
    "=https",
    "--tlsv1.2",
    "--retry",
    "3",
    "--retry-all-errors",
    "--connect-timeout",
    "30",
    "--max-time",
    "120",
];

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

fn fetch(url: &str, accept: Option<&str>) -> Result<String, String> {
    let mut command = Command::new("curl");
    command.args(CURL);
    if let Some(accept) = accept {
        command.arg("--header").arg(format!("Accept: {accept}"));
    }
    command_output(command.arg(url))
}

fn json(url: &str, accept: Option<&str>) -> Result<Value, String> {
    serde_json::from_str(&fetch(url, accept)?)
        .map_err(|error| format!("{url} returned invalid JSON: {error}"))
}

/// Follows a GitHub `releases/latest` redirect and returns the tag.
fn latest_github_tag(repository: &str) -> Result<String, String> {
    let url = format!("https://github.com/{repository}/releases/latest");
    let effective = command_output(
        Command::new("curl")
            .args(CURL)
            .args([
                "--head",
                "--output",
                null_device(),
                "--write-out",
                "%{url_effective}",
            ])
            .arg(&url),
    )?;
    effective
        .rsplit_once("/releases/tag/")
        .map(|(_, tag)| tag.to_owned())
        .ok_or_else(|| format!("{url} did not redirect to a release tag"))
}

fn head(url: &str) -> Result<(), String> {
    if let Some(rest) = url.strip_prefix("https://registry-1.docker.io/v2/") {
        return head_container(url, rest);
    }
    command_output(
        Command::new("curl")
            .args(CURL)
            .args(["--head", "--output", null_device()])
            .arg(url),
    )
    .map(drop)
}

/// Docker Hub needs an anonymous token even for a HEAD request. The token
/// goes to curl on standard input, not on the command line.
fn head_container(url: &str, rest: &str) -> Result<(), String> {
    let repository = rest
        .split_once("/manifests/")
        .map(|(repository, _)| repository)
        .ok_or_else(|| format!("{url} is not a manifest URL"))?;
    let token = json(
        &format!(
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repository}:pull"
        ),
        None,
    )?["token"]
        .as_str()
        .ok_or("Docker Hub returned no token")?
        .to_owned();
    let mut child = Command::new("curl")
        .args(CURL)
        .args(["--head", "--output", null_device(), "--header", "@-"])
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("failed to run curl: {error}"))?;
    let headers = format!(
        "Authorization: Bearer {token}\nAccept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json\n"
    );
    child
        .stdin
        .take()
        .ok_or("curl has no standard input")?
        .write_all(headers.as_bytes())
        .map_err(|error| format!("cannot write curl headers: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("curl failed: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "curl {url} exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn dead_urls(pins: &[Pin]) -> Vec<String> {
    let urls = pins
        .iter()
        .flat_map(|pin| pin.urls.iter().map(String::as_str))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    failed_urls(&urls, head)
}

/// The URLs that `check` fails for, eight at a time, each with its error.
/// A check that panics counts as a failure, so no URL goes unchecked.
fn failed_urls(urls: &[&str], check: impl Fn(&str) -> Result<(), String> + Sync) -> Vec<String> {
    let check = &check;
    let mut dead = Vec::new();
    for chunk in urls.chunks(8) {
        thread::scope(|scope| {
            let handles = chunk
                .iter()
                .map(|url| (*url, scope.spawn(move || check(url))))
                .collect::<Vec<_>>();
            for (url, handle) in handles {
                match handle.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => dead.push(format!("{url}: {error}")),
                    Err(_) => dead.push(format!("{url}: the check panicked")),
                }
            }
        });
    }
    dead
}

/// Checks that the copies of each pinned version outside the file that
/// holds the pin agree with it. `read` returns a repository file by its
/// path.
#[expect(clippy::too_many_lines, reason = "one list of every copied pin")]
pub(crate) fn check_copies(read: &dyn Fn(&str) -> Result<String, String>) -> Result<(), String> {
    let module = read(MODULE)?;
    let setup = read(SETUP_ACTION)?;
    let require = |file: &str, text: &str, needle: &str, pin: &str| {
        if text.contains(needle) {
            Ok(())
        } else {
            Err(format!("{file} must name {pin} as {needle:?}"))
        }
    };
    // The Node that publishes the npm packages is the Linux x86_64 build
    // of Node 24 that the tests use.
    let publish = read(".github/workflows/publish-node.yml")?;
    let env = |key: &str| {
        publish
            .lines()
            .find_map(|line| line.strip_prefix(&format!("  {key}: ")))
            .ok_or_else(|| format!(".github/workflows/publish-node.yml has no {key}"))
    };
    let node = format!(
        "(\"24\", \"{}\", \"linux-x64\", \"{}\")",
        env("NODE_VERSION")?,
        env("NODE_SHA256")?
    );
    require(MODULE, &module, &node, "the Node of publish-node.yml")?;
    // Bazelisk: its download, folder and version check.
    let bazelisk = bazelisk_pin(&setup)?.version;
    for needle in [
        format!("official v{bazelisk} assets"),
        format!("rustleaks-bazelisk-{bazelisk}"),
        format!("Bazelisk version: v{bazelisk}"),
    ] {
        require(SETUP_ACTION, &setup, &needle, "the Bazelisk version")?;
    }
    // The nightly of the fuzz, Miri and public API commands.
    let nightly = nightly_pin(&setup)?.version;
    if nightly != crate::fuzzing::FUZZ_TOOLCHAIN {
        return Err(format!(
            "{SETUP_ACTION} installs {nightly}, but FUZZ_TOOLCHAIN in crates/xtask/src/fuzzing.rs is {}",
            crate::fuzzing::FUZZ_TOOLCHAIN
        ));
    }
    for file in [
        "testdata/public-api/README.md",
        "docs/dev/security-checks.md",
    ] {
        let text = read(file)?;
        for (index, _) in text.match_indices("nightly-") {
            let rest = &text[index..];
            if !rest["nightly-".len()..].starts_with(|c: char| c.is_ascii_digit()) {
                continue;
            }
            let named = rest
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .next();
            if named != Some(nightly.as_str()) {
                return Err(format!("{file} names {named:?}, not the pinned {nightly}"));
            }
        }
    }
    // Cargo tools that xtask checks the version of.
    let installs = cargo_installs(&setup)
        .into_iter()
        .chain(cargo_installs(&read(
            ".github/workflows/release-dry-run.yml",
        )?))
        .collect::<BTreeMap<_, _>>();
    let installed = |name: &str| {
        installs
            .get(name)
            .map(|version| format!("{name} {version}"))
            .ok_or_else(|| format!("no workflow installs {name}"))
    };
    for (name, expected, file) in [
        (
            "cargo-fuzz",
            crate::fuzzing::CARGO_FUZZ_VERSION,
            "crates/xtask/src/fuzzing.rs",
        ),
        (
            "cargo-public-api",
            crate::qualify::CARGO_PUBLIC_API_VERSION,
            "crates/xtask/src/qualify.rs",
        ),
    ] {
        let version = installed(name)?;
        if version != expected {
            return Err(format!(
                "the workflows install {version}, but {file} expects {expected}"
            ));
        }
    }
    let security_checks = read("docs/dev/security-checks.md")?;
    let fuzz = installed("cargo-fuzz")?;
    require(
        "docs/dev/security-checks.md",
        &security_checks,
        &format!("`{fuzz}`"),
        "cargo-fuzz",
    )?;
    // The security tools: `security.rs` holds the `--version` output of
    // each, which for cargo-audit has a different name.
    for (name, expected) in [
        ("cargo-audit", crate::security::CARGO_AUDIT_VERSION),
        ("cargo-deny", crate::security::CARGO_DENY_VERSION),
        ("cargo-geiger", crate::security::CARGO_GEIGER_VERSION),
        ("cargo-vet", crate::security::CARGO_VET_VERSION),
    ] {
        let version = installed(name)?;
        if version.rsplit_once(' ').map(|(_, number)| number)
            != expected.rsplit_once(' ').map(|(_, number)| number)
        {
            return Err(format!(
                "the workflows install {version}, but crates/xtask/src/security.rs expects {expected}"
            ));
        }
        for needle in [&version, expected] {
            require(
                "docs/dev/security-checks.md",
                &security_checks,
                &format!("`{needle}`"),
                name,
            )?;
        }
    }
    let public_api = installed("cargo-public-api")?;
    let public_api = public_api.replacen("cargo-public-api", "`cargo-public-api`", 1);
    require(
        "testdata/public-api/README.md",
        &read("testdata/public-api/README.md")?,
        &public_api,
        "cargo-public-api",
    )?;
    let just = installed("just")?;
    require(
        SETUP_ACTION,
        &setup,
        &format!("\"{just}\""),
        "the Just version check",
    )?;
    let just = just.replacen("just", "Just", 1);
    require("CONTRIBUTING.md", &read("CONTRIBUTING.md")?, &just, "Just")?;
    // The Rust toolchain of Cargo and of Bazel, and the MSRV.
    let channel = rust_channel(&read("rust-toolchain.toml")?)?;
    let bazel_rust = module_rust_version(&module)?;
    if bazel_rust != channel {
        return Err(format!(
            "rust-toolchain.toml pins Rust {channel}, but RUST_VERSION in MODULE.bazel is {bazel_rust}"
        ));
    }
    let msrv = channel
        .rsplit_once('.')
        .map_or(channel.as_str(), |(minor, _)| minor);
    require(
        "Cargo.toml",
        &read("Cargo.toml")?,
        &format!("rust-version = \"{msrv}\""),
        "the MSRV",
    )?;
    // The llvm module of the corresponding source.
    let llvm = module_versions(&module)?
        .remove("llvm")
        .ok_or("MODULE.bazel has no llvm module")?;
    if release_source_pin().version != format!("llvm {llvm}") {
        return Err(format!(
            "{RELEASE_SOURCE} downloads {}, but MODULE.bazel pins llvm {llvm}",
            release_source_pin().version
        ));
    }
    require(
        "release/corresponding-source/README.md",
        &read("release/corresponding-source/README.md")?,
        &format!("| Hermetic LLVM Bazel module | {llvm},"),
        "the llvm module",
    )
}

/// The pins that have a newer release, as the body of the weekly issue.
/// Each cell is a code span of plain characters, so that text from the
/// release indexes cannot mention a user or format the issue.
fn stale_report(pins: &[Pin], statuses: &[Status]) -> String {
    let plain = |text: &str| {
        text.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || " .+-_@;,:()/".contains(c) {
                    c
                } else {
                    '?'
                }
            })
            .collect::<String>()
    };
    let rows = pins
        .iter()
        .zip(statuses)
        .filter_map(|(pin, status)| match status {
            Status::Newer(text) => Some(format!(
                "| {} | `{}` | `{}` | `{}` |\n",
                pin.family.name(),
                plain(&pin.name),
                plain(&pin.version),
                plain(text)
            )),
            _ => None,
        })
        .collect::<String>();
    if rows.is_empty() {
        return String::new();
    }
    format!(
        "The weekly `cargo xtask pins check` found a newer release of these pinned inputs. [Refreshing pins](https://github.com/joshgarnett/rustleaks/blob/main/docs/dev/dependencies.md#refreshing-pins) says how to update them. The workflow updates this issue each week and closes it when no pin is stale.\n\n| Family | Input | Pinned | Status |\n| --- | --- | --- | --- |\n{rows}"
    )
}

/// Writes `text` to `report`, with the folders that it needs.
fn write_report(report: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = report
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    fs::write(report, text).map_err(|error| format!("cannot write {}: {error}", report.display()))
}

fn check(root: &Path, stale: Option<&Path>) -> Result<(), String> {
    check_copies(&|path| read(root, path))?;
    let pins = inventory(root)?;
    let mut statuses = Vec::new();
    let mut lookups = Lookups {
        types_node: pins
            .iter()
            .find(|pin| pin.family == Family::Npm && pin.name == "@types/node")
            .map(|pin| pin.version.clone()),
        ..Lookups::default()
    };
    for pin in &pins {
        let status = lookups.status(pin).unwrap_or_else(|error| {
            Status::Failure(format!("cannot read the newest version: {error}"))
        });
        statuses.push(status);
    }
    let dead = dead_urls(&pins);
    let mut output =
        String::from("| Family | Input | Pinned | Status |\n| --- | --- | --- | --- |\n");
    let mut failures = Vec::new();
    for (pin, status) in pins.iter().zip(&statuses) {
        let text = match status {
            Status::Current => "current".to_owned(),
            Status::Newer(text) | Status::Note(text) => text.clone(),
            Status::Failure(text) => {
                failures.push(format!("{} {}: {text}", pin.family.name(), pin.name));
                format!("**{text}**")
            }
        };
        let _ = writeln!(
            output,
            "| {} | {} | {} | {text} |",
            pin.family.name(),
            pin.name,
            pin.version
        );
    }
    let url_count = pins.iter().map(|pin| pin.urls.len()).sum::<usize>();
    let _ = writeln!(
        output,
        "\nChecked {url_count} pinned URLs of {} inputs; {} failed.",
        pins.len(),
        dead.len()
    );
    for url in &dead {
        let _ = writeln!(output, "- dead: {url}");
    }
    print!("{output}");
    if let Some(report) = stale {
        write_report(report, &stale_report(&pins, &statuses))?;
    }
    failures.extend(dead.into_iter().map(|url| format!("dead URL {url}")));
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "pins check found {} problems:\n{}",
            failures.len(),
            failures.join("\n")
        ))
    }
}

/// Release indexes, each fetched at most once.
#[derive(Default)]
struct Lookups {
    node: Option<Value>,
    node_unofficial: Option<Value>,
    go: Option<Value>,
    cpython: Option<(String, String)>,
    /// The pinned `@types/node` version, whose dependency range bounds
    /// `undici-types`.
    types_node: Option<String>,
}

impl Lookups {
    /// npm: `undici-types` is bounded by the range that the pinned
    /// `@types/node` accepts.
    fn npm(&self, pin: &Pin) -> Result<Status, String> {
        let document = json(
            &format!(
                "https://registry.npmjs.org/{}",
                pin.name.replace('/', "%2F")
            ),
            Some("application/vnd.npm.install-v1+json"),
        )?;
        let allowed = match (pin.name.as_str(), &self.types_node) {
            ("undici-types", Some(types_node)) => {
                let version = json(
                    &format!("https://registry.npmjs.org/@types%2Fnode/{types_node}"),
                    None,
                )?;
                let range = version["dependencies"]["undici-types"]
                    .as_str()
                    .ok_or("@types/node names no undici-types range")?;
                Some(npm_range(range)?)
            }
            _ => None,
        };
        Ok(npm_status(
            &document,
            &pin.name,
            &pin.version,
            allowed.as_ref(),
        ))
    }

    /// Node also notes when the newest release of a line has no ARM64 musl
    /// build yet, which would hold back a refresh on that platform.
    fn node(&mut self, pin: &Pin) -> Result<Status, String> {
        if self.node.is_none() {
            self.node = Some(json("https://nodejs.org/dist/index.json", None)?);
            self.node_unofficial = Some(json(
                "https://unofficial-builds.nodejs.org/download/release/index.json",
                None,
            )?);
        }
        let index = self.node.as_ref().ok_or("no Node index")?;
        let line = pin.name.trim_start_matches("node ");
        let (mut status, newest) = node_status(index, line, &pin.version)?;
        if let (Status::Newer(text) | Status::Failure(text), Some(newest)) = (&mut status, newest)
            && !unofficial_has_musl(
                self.node_unofficial.as_ref().unwrap_or(&Value::Null),
                &newest.to_string(),
            )
        {
            text.push_str("; no linux-arm64-musl build of it yet");
        }
        Ok(status)
    }

    fn status(&mut self, pin: &Pin) -> Result<Status, String> {
        match pin.family {
            Family::Node => self.node(pin),
            Family::GoSdk => {
                if self.go.is_none() {
                    self.go = Some(json("https://go.dev/dl/?mode=json", None)?);
                }
                go_status(self.go.as_ref().unwrap_or(&Value::Null), &pin.version)
            }
            Family::CPython => {
                if self.cpython.is_none() {
                    let tag = latest_github_tag("astral-sh/python-build-standalone")?;
                    let sums = fetch(
                        &format!(
                            "https://github.com/astral-sh/python-build-standalone/releases/download/{tag}/SHA256SUMS"
                        ),
                        None,
                    )?;
                    self.cpython = Some((tag, sums));
                }
                let (tag, sums) = self.cpython.as_ref().ok_or("no CPython index")?;
                Ok(newer_or_current(
                    &pin.version,
                    cpython_newest(sums, &pin.version).as_deref(),
                    &format!(" in python-build-standalone {tag}"),
                ))
            }
            Family::Npm => self.npm(pin),
            Family::BazelModule => {
                let metadata = json(
                    &format!("https://bcr.bazel.build/modules/{}/metadata.json", pin.name),
                    None,
                )?;
                Ok(newer_or_current(
                    &pin.version,
                    bcr_newest(&metadata).as_deref(),
                    "",
                ))
            }
            Family::Bazel => {
                let tag = latest_github_tag("bazelbuild/bazel")?;
                Ok(newer_or_current(&pin.version, Some(&tag), ""))
            }
            Family::Bazelisk => {
                let tag = latest_github_tag("bazelbuild/bazelisk")?;
                Ok(newer_or_current(
                    &pin.version,
                    Some(tag.trim_start_matches('v')),
                    "",
                ))
            }
            Family::LintTool => {
                let repository = match pin.name.as_str() {
                    "actionlint" => "rhysd/actionlint",
                    _ => "koalaman/shellcheck",
                };
                let tag = latest_github_tag(repository)?;
                Ok(newer_or_current(
                    &pin.version,
                    Some(tag.trim_start_matches('v')),
                    "",
                ))
            }
            Family::CargoTool => {
                let index = fetch(&sparse_index_url(&pin.name), None)?;
                Ok(newer_or_current(
                    &pin.version,
                    crate_newest(&index).as_deref(),
                    "",
                ))
            }
            Family::Rust => {
                let manifest = fetch(
                    "https://static.rust-lang.org/dist/channel-rust-stable.toml",
                    None,
                )?;
                let stable = rust_stable(&manifest)?;
                Ok(match newer_or_current(&pin.version, Some(&stable), "") {
                    Status::Newer(text) => Status::Note(format!("{text}; pinned on purpose")),
                    other => other,
                })
            }
            Family::RustNightly
            | Family::Alpine
            | Family::ContainerImage
            | Family::ScoopInstaller
            | Family::ReleaseSource => Ok(Status::Note("URLs only; fixed on purpose".into())),
        }
    }
}

fn parse_version(value: &str) -> Option<Version> {
    let value = value.trim_start_matches('v');
    Version::parse(value).ok().or_else(|| {
        let parts = value.split('.').count();
        (parts == 2)
            .then(|| Version::parse(&format!("{value}.0")).ok())
            .flatten()
    })
}

/// Compares versions as semver where both parse, and by text otherwise.
/// Every family that calls it has releases, so finding none is a failure:
/// the index changed its format or dropped the pinned line.
fn newer_or_current(pinned: &str, newest: Option<&str>, suffix: &str) -> Status {
    let Some(newest) = newest else {
        return Status::Failure(format!("no release found{suffix}"));
    };
    let newer = match (parse_version(pinned), parse_version(newest)) {
        (Some(pinned), Some(newest)) => newest > pinned,
        _ => pinned != newest,
    };
    if newer {
        Status::Newer(format!("newer {newest}{suffix}"))
    } else {
        Status::Current
    }
}

/// Node: a newer release of the pinned major line. A newer security
/// release is a failure.
fn node_status(
    index: &Value,
    line: &str,
    pinned: &str,
) -> Result<(Status, Option<Version>), String> {
    let pinned_version =
        parse_version(pinned).ok_or_else(|| format!("bad Node version {pinned}"))?;
    let releases = index.as_array().ok_or("Node index is not a list")?;
    let mut newest = None::<Version>;
    let mut security = Vec::new();
    for release in releases {
        let Some(version) = release["version"].as_str().and_then(parse_version) else {
            continue;
        };
        if version.major.to_string() != line || version <= pinned_version {
            continue;
        }
        if release["security"].as_bool() == Some(true) {
            security.push(version.to_string());
        }
        if newest.as_ref().is_none_or(|current| version > *current) {
            newest = Some(version);
        }
    }
    let status = match &newest {
        None => Status::Current,
        Some(newest) if !security.is_empty() => Status::Failure(format!(
            "newer {newest}; security releases {}",
            security.join(", ")
        )),
        Some(newest) => Status::Newer(format!("newer {newest}")),
    };
    Ok((status, newest))
}

fn unofficial_has_musl(index: &Value, version: &str) -> bool {
    index.as_array().is_some_and(|releases| {
        releases.iter().any(|release| {
            release["version"].as_str() == Some(&format!("v{version}"))
                && release["files"]
                    .as_array()
                    .is_some_and(|files| files.iter().any(|file| file == "linux-arm64-musl"))
        })
    })
}

/// Go: go.dev lists the supported stable releases. A newer patch of the
/// pinned minor line is a failure, because Go patch releases carry security
/// fixes as a rule. So is a pinned line that is no longer listed.
fn go_status(index: &Value, pinned: &str) -> Result<Status, String> {
    let pinned_version = parse_version(pinned).ok_or_else(|| format!("bad Go version {pinned}"))?;
    let releases = index.as_array().ok_or("Go index is not a list")?;
    let stable = releases
        .iter()
        .filter(|release| release["stable"].as_bool() == Some(true))
        .filter_map(|release| release["version"].as_str()?.strip_prefix("go"))
        .filter_map(parse_version)
        .collect::<Vec<_>>();
    let same_line = |version: &&Version| {
        version.major == pinned_version.major && version.minor == pinned_version.minor
    };
    let newest_overall = stable
        .iter()
        .max()
        .ok_or("Go index has no stable release")?;
    let Some(newest_in_line) = stable.iter().filter(same_line).max() else {
        return Ok(Status::Failure(format!(
            "Go {}.{} is no longer supported; newest {newest_overall}",
            pinned_version.major, pinned_version.minor
        )));
    };
    Ok(if *newest_in_line > pinned_version {
        Status::Failure(format!("newer patch {newest_in_line}"))
    } else if *newest_overall > pinned_version {
        Status::Newer(format!("newer line {newest_overall}"))
    } else {
        Status::Current
    })
}

/// The newest patch of a Python minor line in a `python-build-standalone`
/// `SHA256SUMS` file, for the aarch64 musl install-only build.
fn cpython_newest(sums: &str, pinned: &str) -> Option<String> {
    let pinned_version = parse_version(pinned)?;
    sums.lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .filter(|file| file.ends_with("-aarch64-unknown-linux-musl-install_only.tar.gz"))
        .filter_map(|file| file.strip_prefix("cpython-")?.split_once('+'))
        .filter_map(|(version, _)| parse_version(version))
        .filter(|version| {
            version.major == pinned_version.major
                && version.minor == pinned_version.minor
                && version.pre.is_empty()
        })
        .max()
        .map(|version| version.to_string())
}

/// npm: the newest release of the pinned line (major for @types/node, which
/// follows Node, and major.minor otherwise) and the latest tag.
/// Converts an npm range such as `>=7.24.0 <7.24.7` to a semver
/// requirement. npm separates comparators with spaces, semver with commas.
fn npm_range(range: &str) -> Result<VersionReq, String> {
    VersionReq::parse(&range.split_whitespace().collect::<Vec<_>>().join(", "))
        .map_err(|error| format!("cannot read npm range {range:?}: {error}"))
}

/// With `allowed`, the line is the versions that the requirement accepts.
fn npm_status(
    document: &Value,
    package: &str,
    pinned: &str,
    allowed: Option<&VersionReq>,
) -> Status {
    let Some(pinned_version) = parse_version(pinned) else {
        return Status::Failure(format!("bad npm version {pinned}"));
    };
    let by_major = package == "@types/node";
    let newest_in_line = document["versions"]
        .as_object()
        .into_iter()
        .flat_map(|versions| versions.keys())
        .filter_map(|version| Version::parse(version).ok())
        .filter(|version| {
            version.pre.is_empty()
                && allowed.map_or(
                    version.major == pinned_version.major
                        && (by_major || version.minor == pinned_version.minor),
                    |allowed| allowed.matches(version),
                )
        })
        .max();
    let latest = document["dist-tags"]["latest"].as_str().unwrap_or_default();
    let mut notes = Vec::new();
    if let Some(newest) = newest_in_line.filter(|newest| *newest > pinned_version) {
        notes.push(format!("newer {newest} in its line"));
    }
    if parse_version(latest).is_some_and(|latest| latest > pinned_version) {
        notes.push(format!("latest {latest}"));
    }
    if notes.is_empty() {
        Status::Current
    } else {
        Status::Newer(notes.join("; "))
    }
}

fn bcr_newest(metadata: &Value) -> Option<String> {
    let yanked = metadata["yanked_versions"].as_object();
    metadata["versions"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .rev()
        .find(|version| yanked.is_none_or(|yanked| !yanked.contains_key(*version)))
        .map(str::to_owned)
}

/// The crates.io sparse index path of a crate name.
fn sparse_index_url(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    let path = match name.len() {
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    };
    format!("https://index.crates.io/{path}")
}

fn crate_newest(index: &str) -> Option<String> {
    index
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry["yanked"].as_bool() != Some(true))
        .filter_map(|entry| Version::parse(entry["vers"].as_str()?).ok())
        .filter(|version| version.pre.is_empty())
        .max()
        .map(|version| version.to_string())
}

fn rust_stable(manifest: &str) -> Result<String, String> {
    let value = toml::from_str::<toml::Value>(manifest)
        .map_err(|error| format!("cannot parse the Rust stable manifest: {error}"))?;
    value
        .get("pkg")
        .and_then(|pkg| pkg.get("rust"))
        .and_then(|rust| rust.get("version"))
        .and_then(toml::Value::as_str)
        .and_then(|version| version.split_whitespace().next())
        .map(str::to_owned)
        .ok_or_else(|| "the Rust stable manifest has no pkg.rust.version".into())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;

    use super::{
        Family, Pin, SETUP_ACTION, Status, bcr_newest, cargo_installs, check_copies,
        check_cpython_override, check_module_downloads, comprehension, container_references,
        cpython_newest, crate_newest, fill, go_status, inventory, lex, newer_or_current,
        node_status, npm_range, npm_status, read, render_list, rust_stable, sparse_index_url,
        stale_report, unofficial_has_musl, write_report,
    };

    const MODULE: &str = r#"
bazel_dep(name = "rules_cc", version = "0.2.25")
http_archive = use_repo_rule("@bazel_tools//tools/build_defs/repo:http.bzl", "http_archive")

# A comment with "quotes" and https://example.com/ignored.
[
    http_archive(
        name = "alpine_{}_{}".format(package.replace("+", "x"), arch),
        build_file_content = 'filegroup(name = "libs", srcs = glob(["usr/lib/*.so*"]))\n',
        sha256 = sha256,
        urls = ["https://dl-cdn.alpinelinux.org/alpine/v3.21/main/{}/{}-14.2.0-r4.apk".format(arch, package)],
    )
    for arch, package, sha256 in [
        ("aarch64", "libgcc", "aa"),
        ("x86_64", "libstdc++", "bb"),
    ]
]
"#;

    #[test]
    fn lexer_reads_both_quote_styles_and_skips_comments() {
        let tokens = lex("x = 'a \"b\"' # \"c\"\ny = \"d\\\"e\"\n").unwrap();
        let strings = super::strings(&tokens).collect::<Vec<_>>();
        assert_eq!(strings, ["a \"b\"", "d\"e"]);
        assert!(lex("x = \"open\n").is_err());
    }

    #[test]
    fn comprehension_returns_the_template_and_rows() {
        let tokens = lex(MODULE).unwrap();
        let table = comprehension(&tokens, "http_archive", "alpinelinux.org").unwrap();
        assert_eq!(
            table.template().unwrap(),
            "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/{}/{}-14.2.0-r4.apk"
        );
        assert_eq!(table.rows.len(), 2);
        assert_eq!(table.rows[1], ["x86_64", "libstdc++", "bb"]);
        assert!(table.rows(4, "test").is_err());
        assert!(comprehension(&tokens, "http_archive", "nodejs.org").is_err());
        assert_eq!(
            fill(table.template().unwrap(), &["x86_64", "libgcc"]).unwrap(),
            "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64/libgcc-14.2.0-r4.apk"
        );
        assert!(fill("{}/{}", &["one"]).is_err());
    }

    #[test]
    fn module_downloads_must_come_from_a_known_family() {
        check_module_downloads(MODULE).unwrap();
        let node = "http_archive(name = \"n\", urls = [\"https://{}/v{}\".format(\"nodejs.org/dist\" if a else \"unofficial-builds.nodejs.org/download/release\", v)])\n";
        check_module_downloads(node).unwrap();

        let unknown = MODULE.replace("dl-cdn.alpinelinux.org", "mirror.example.org");
        let error = check_module_downloads(&unknown).unwrap_err();
        assert!(error.contains("mirror.example.org"), "{error}");

        let added = format!(
            "{MODULE}\nhttp_file(name = \"tool\", urls = [\"https://example.com/tool\"], sha256 = \"cc\")\n"
        );
        assert!(
            check_module_downloads(&added)
                .unwrap_err()
                .contains("example.com")
        );

        let plain = MODULE.replace("https://dl-cdn", "http://dl-cdn");
        assert!(
            check_module_downloads(&plain)
                .unwrap_err()
                .contains("plain HTTP")
        );

        let no_url = "http_archive(name = \"x\", url = some_variable)\n";
        assert!(
            check_module_downloads(no_url)
                .unwrap_err()
                .contains("no literal")
        );

        let computed = "http_archive(name = \"x\", urls = [\"https://{}/a\".format(host)])\n";
        assert!(
            check_module_downloads(computed)
                .unwrap_err()
                .contains("not a literal")
        );

        let rule =
            "jar = use_repo_rule(\"@bazel_tools//tools/build_defs/repo:http.bzl\", \"http_jar\")\n";
        assert!(
            check_module_downloads(rule)
                .unwrap_err()
                .contains("http_jar")
        );

        let go = "go_sdk.download(name = \"go_sdk\", urls = [\"https://example.com/{}\"], version = \"1.27.4\")\n";
        assert!(check_module_downloads(go).is_err());
    }

    #[test]
    fn workflow_scanners_find_tool_and_image_pins() {
        let source = "        cargo install cargo-deny --locked --version 0.19.9\n        cargo +\"${NIGHTLY}\" install cargo-fuzz --locked --version 0.13.2\n      run: cargo install cargo-vet --locked\n";
        assert_eq!(
            cargo_installs(source),
            [
                ("cargo-deny".to_owned(), "0.19.9".to_owned()),
                ("cargo-fuzz".to_owned(), "0.13.2".to_owned())
            ]
        );
        let digest = "a".repeat(64);
        let images = container_references(&format!(
            "  docker run debian:10@sha256:{digest} \\\n  x@sha256:short\n"
        ));
        assert_eq!(images, [("debian".into(), "10".into(), digest)]);
    }

    #[test]
    fn repository_inventory_covers_every_family_and_module_download() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap();
        let root = if root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            root
        };
        let pins = inventory(root).unwrap();
        let families = pins.iter().map(|pin| pin.family).collect::<Vec<_>>();
        for family in [
            Family::Bazel,
            Family::BazelModule,
            Family::Rust,
            Family::RustNightly,
            Family::GoSdk,
            Family::CPython,
            Family::Node,
            Family::Npm,
            Family::Alpine,
            Family::Bazelisk,
            Family::LintTool,
            Family::CargoTool,
            Family::ContainerImage,
            Family::ScoopInstaller,
            Family::ReleaseSource,
        ] {
            assert!(families.contains(&family), "inventory omits {family:?}");
        }
        assert!(
            pins.iter()
                .all(|pin| !pin.version.is_empty() && !pin.urls.is_empty())
        );
        assert!(
            pins.iter()
                .flat_map(|pin| &pin.urls)
                .all(|url| url.starts_with("https://") && !url.contains("{}"))
        );
        let node = pins
            .iter()
            .filter(|pin| pin.family == Family::Node)
            .collect::<Vec<_>>();
        assert!(node.len() >= 2 && node.iter().all(|pin| pin.urls.len() == 9));
        let alpine = pins
            .iter()
            .filter(|pin| pin.family == Family::Alpine)
            .map(|pin| pin.urls.len())
            .sum::<usize>();
        // Six packages, each from the Alpine CDN and the kernel.org mirror.
        assert_eq!(alpine, 12);
        let module = std::fs::read_to_string(root.join("MODULE.bazel")).unwrap();
        check_module_downloads(&module).unwrap();
        let list = render_list(&pins);
        assert_eq!(list.lines().count(), pins.len() + 2);
        assert!(list.contains(
            "| Alpine package | libgcc | v3.21 14.2.0-r4 | dl-cdn.alpinelinux.org, mirrors.edge.kernel.org | 4 |"
        ));
    }

    #[test]
    fn cpython_override_follows_rules_python() {
        let module = r#"
python.toolchain(python_version = "3.12")
[
    python.single_version_platform_override(
        sha256 = sha256,
        urls = ["https://github.com/astral-sh/python-build-standalone/releases/download/20261026/cpython-{}+20261026-aarch64-unknown-linux-musl-install_only.tar.gz".format(version)],
    )
    for version, sha256 in [
        ("3.12.16", "aaaa"),
    ]
]
"#;
        let versions =
            "MINOR_MAPPING = {\n    \"3.11\": \"3.11.18\",\n    \"3.12\": \"3.12.16\",\n}\n";
        let manifest = "bbbb  20261009/cpython-3.12.15+20261009-x86_64-unknown-linux-gnu-install_only.tar.gz\ncccc  20261026/cpython-3.12.16+20261026-x86_64-unknown-linux-gnu-install_only.tar.gz\naaaa  20261026/cpython-3.12.16+20261026-aarch64-unknown-linux-musl-install_only.tar.gz\n";
        check_cpython_override(module, versions, manifest).unwrap();
        let newer = versions.replace("3.12.16", "3.12.17");
        assert!(check_cpython_override(module, &newer, manifest).is_err());
        let rebuilt = format!(
            "{manifest}dddd  20261101/cpython-3.12.16+20261101-x86_64-unknown-linux-gnu-install_only.tar.gz\n"
        );
        assert!(check_cpython_override(module, versions, &rebuilt).is_err());
        let other_hash = manifest.replace("aaaa", "eeee");
        assert!(check_cpython_override(module, versions, &other_hash).is_err());
    }

    #[test]
    fn repository_pin_copies_agree() {
        let root = crate::workspace_root().unwrap();
        check_copies(&|path| read(&root, path)).unwrap();
    }

    #[test]
    fn pin_copies_must_agree() {
        let root = crate::workspace_root().unwrap();
        for (file, from, to) in [
            (
                ".github/workflows/publish-node.yml",
                "  NODE_VERSION: 24.",
                "  NODE_VERSION: 99.",
            ),
            (SETUP_ACTION, "Bazelisk version: v", "Bazelisk version: v9"),
            ("CONTRIBUTING.md", "Just 1.", "Just 9."),
            ("testdata/public-api/README.md", "nightly-20", "nightly-19"),
            ("Cargo.toml", "rust-version = \"1.", "rust-version = \"9."),
            (
                SETUP_ACTION,
                "cargo-vet --locked --version 0.",
                "cargo-vet --locked --version 9.",
            ),
            (
                "docs/dev/security-checks.md",
                "`cargo-deny 0.",
                "`cargo-deny 9.",
            ),
            (
                "docs/dev/security-checks.md",
                "`cargo-audit-audit 0.",
                "`cargo-audit-audit 9.",
            ),
            ("MODULE.bazel", "RUST_VERSION = \"1.", "RUST_VERSION = \"9."),
            (
                "MODULE.bazel",
                "versions = [RUST_VERSION],\n)",
                "versions = [\"1.97.1\"],\n)",
            ),
        ] {
            let changed = |path: &str| {
                let text = read(&root, path)?;
                if path == file {
                    assert!(text.contains(from), "{file} has no {from:?}");
                    Ok(text.replacen(from, to, 1))
                } else {
                    Ok(text)
                }
            };
            assert!(check_copies(&changed).is_err(), "{file}: {from:?}");
        }
    }

    #[test]
    fn the_stale_report_creates_its_folders() {
        let directory = crate::tooling::ScopedTempDir::new("stale-pins-report").unwrap();
        let report = directory.path.join("missing/nested/stale-pins.md");
        write_report(&report, "| a |\n").unwrap();
        assert_eq!(std::fs::read_to_string(&report).unwrap(), "| a |\n");
    }

    #[test]
    fn the_stale_report_lists_only_newer_releases_in_plain_text() {
        let pins = [
            Pin::new(Family::Node, "24", "24.22.3", MODULE),
            Pin::new(Family::GoSdk, "go", "1.27.4", MODULE),
        ];
        let statuses = [
            Status::Newer("newer 24.22.4 @someone <b>".into()),
            Status::Current,
        ];
        let report = stale_report(&pins, &statuses);
        assert!(
            report.contains("| Node | `24` | `24.22.3` | `newer 24.22.4 @someone ?b?` |\n"),
            "{report}"
        );
        assert!(!report.contains("Go SDK"), "{report}");
        assert_eq!(stale_report(&pins[1..], &statuses[1..]), "");
    }

    #[test]
    fn node_reports_newer_security_releases_as_failures() {
        let index = json!([
            {"version": "v26.14.0", "security": false, "files": []},
            {"version": "v26.13.2", "security": true, "files": []},
            {"version": "v26.13.1", "security": true, "files": []},
            {"version": "v24.22.4", "security": false, "files": []},
            {"version": "v24.22.3", "security": false, "files": []},
        ]);
        assert_eq!(
            node_status(&index, "26", "26.13.1").unwrap().0,
            Status::Failure("newer 26.14.0; security releases 26.13.2".into())
        );
        assert_eq!(
            node_status(&index, "24", "24.22.3").unwrap().0,
            Status::Newer("newer 24.22.4".into())
        );
        assert_eq!(
            node_status(&index, "26", "26.14.0").unwrap().0,
            Status::Current
        );
        let unofficial = json!([{"version": "v24.22.4", "files": ["linux-arm64-musl"]}]);
        assert!(unofficial_has_musl(&unofficial, "24.22.4"));
        assert!(!unofficial_has_musl(&unofficial, "26.14.0"));
    }

    #[test]
    fn go_fails_on_a_newer_patch_or_an_unsupported_line() {
        let index = json!([
            {"version": "go1.28.1", "stable": true},
            {"version": "go1.27.5", "stable": true},
            {"version": "go1.29rc1", "stable": false},
        ]);
        assert_eq!(
            go_status(&index, "1.27.4").unwrap(),
            Status::Failure("newer patch 1.27.5".into())
        );
        assert_eq!(
            go_status(&index, "1.27.5").unwrap(),
            Status::Newer("newer line 1.28.1".into())
        );
        assert_eq!(go_status(&index, "1.28.1").unwrap(), Status::Current);
        assert!(matches!(
            go_status(&index, "1.26.9").unwrap(),
            Status::Failure(_)
        ));
    }

    #[test]
    fn index_parsers_find_the_newest_release() {
        let sums = concat!(
            "aa  cpython-3.12.16+20261124-aarch64-unknown-linux-musl-install_only.tar.gz\n",
            "bb  cpython-3.12.17+20261124-aarch64-unknown-linux-musl-install_only.tar.gz\n",
            "cc  cpython-3.12.18+20261124-x86_64-unknown-linux-gnu-install_only.tar.gz\n",
            "dd  cpython-3.13.18+20261124-aarch64-unknown-linux-musl-install_only.tar.gz\n",
        );
        assert_eq!(cpython_newest(sums, "3.12.16").as_deref(), Some("3.12.17"));
        assert_eq!(cpython_newest(sums, "3.15.2"), None);

        let npm = json!({
            "dist-tags": {"latest": "7.0.2"},
            "versions": {"5.7.3": {}, "5.7.4": {}, "5.8.1": {}, "7.0.2": {}, "7.1.0-beta": {}}
        });
        assert_eq!(
            npm_status(&npm, "typescript", "5.7.3", None),
            Status::Newer("newer 5.7.4 in its line; latest 7.0.2".into())
        );
        assert_eq!(
            npm_status(&npm, "typescript", "7.0.2", None),
            Status::Current
        );
        let types = json!({"dist-tags": {"latest": "26.1.0"}, "versions": {"24.19.4": {}, "24.20.0": {}, "26.1.0": {}}});
        assert_eq!(
            npm_status(&types, "@types/node", "24.19.4", None),
            Status::Newer("newer 24.20.0 in its line; latest 26.1.0".into())
        );

        let undici = json!({"dist-tags": {"latest": "8.14.0"}, "versions": {"7.24.6": {}, "7.24.8": {}, "8.14.0": {}}});
        let allowed = npm_range(">=7.24.0 <7.24.7").unwrap();
        assert_eq!(
            npm_status(&undici, "undici-types", "7.24.6", Some(&allowed)),
            Status::Newer("latest 8.14.0".into())
        );
        assert!(npm_range("not a range").is_err());

        let bcr = json!({"versions": ["2.55.0", "2.55.0.bcr.1", "2.56.0"], "yanked_versions": {"2.56.0": "broken"}});
        assert_eq!(bcr_newest(&bcr).as_deref(), Some("2.55.0.bcr.1"));
        assert_eq!(
            newer_or_current("2.55.0", Some("2.55.0.bcr.1"), ""),
            Status::Newer("newer 2.55.0.bcr.1".into())
        );

        let crates = "{\"name\":\"just\",\"vers\":\"1.53.0\",\"yanked\":false}\n{\"name\":\"just\",\"vers\":\"1.60.0\",\"yanked\":true}\n{\"name\":\"just\",\"vers\":\"1.59.0\",\"yanked\":false}\n{\"name\":\"just\",\"vers\":\"2.0.0-rc.1\",\"yanked\":false}\n";
        assert_eq!(crate_newest(crates).as_deref(), Some("1.59.0"));
        assert_eq!(
            sparse_index_url("just"),
            "https://index.crates.io/ju/st/just"
        );
        assert_eq!(sparse_index_url("cc"), "https://index.crates.io/2/cc");
        assert_eq!(sparse_index_url("syn"), "https://index.crates.io/3/s/syn");

        let rust = "[pkg.rust]\nversion = \"1.100.1 (abc 2026-11-01)\"\n";
        assert_eq!(rust_stable(rust).unwrap(), "1.100.1");
        assert_eq!(
            newer_or_current("1.29.0", Some("1.29.0"), ""),
            Status::Current
        );
        assert_eq!(
            newer_or_current("9.2.0", Some("9.10.0"), ""),
            Status::Newer("newer 9.10.0".into())
        );
        assert_eq!(
            newer_or_current("3.12.16", None, " in python-build-standalone x"),
            Status::Failure("no release found in python-build-standalone x".into())
        );
    }

    #[test]
    fn a_url_check_that_fails_or_panics_counts_as_dead() {
        let urls = (0..10)
            .map(|index| format!("https://example.test/{index}"))
            .collect::<Vec<_>>();
        let urls = urls.iter().map(String::as_str).collect::<Vec<_>>();
        let dead = super::failed_urls(&urls, |url| match url.rsplit('/').next() {
            Some("3") => Err("HTTP 404".into()),
            Some("9") => panic!("synthetic panic"),
            _ => Ok(()),
        });
        assert_eq!(
            dead,
            [
                "https://example.test/3: HTTP 404",
                "https://example.test/9: the check panicked"
            ]
        );
    }
}
