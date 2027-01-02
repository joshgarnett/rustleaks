use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use semver::{BuildMetadata, Version};
use thiserror::Error;

use crate::go_unicode::lowercase as go_lowercase;
use crate::native::{NativeKeyword, compile_builtin_rules};
use crate::regex::{GoRegex, NativeByteRegex, PatternCheck};

use super::checks::{self, MergeNotes};
use super::compiled::{CompiledAllowlist, CompiledConfig, CompiledRule, StopwordMatcher};
use super::raw::{
    AllowlistSpec, Condition, RawConfig, RawGlobalAllowlist, RegexTarget, RequiredRuleSpec,
    RuleSpec,
};
use super::warning::WarningList;
use super::{ConfigExtension, ConfigWarning, ConfigWarningKind, DEFAULT_CONFIG};

const MAX_EXTEND_DEPTH: usize = 2;

/// Stable identity for diagnostics and relative extension resolution.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ConfigOrigin {
    /// Filesystem path.
    Path(PathBuf),
    /// Resolver-defined virtual path.
    Virtual(String),
    /// The embedded default: the built-in rules, or the text set with
    /// [`ConfigLoader::with_default_config`].
    EmbeddedDefault,
}

impl ConfigOrigin {
    /// Creates a filesystem origin.
    #[must_use]
    pub fn path(path: impl Into<PathBuf>) -> Self {
        Self::Path(path.into())
    }

    /// Creates a resolver-defined virtual origin.
    #[must_use]
    pub fn virtual_path(path: impl Into<String>) -> Self {
        Self::Virtual(path.into())
    }
}

impl fmt::Display for ConfigOrigin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(path) => path.display().fmt(formatter),
            Self::Virtual(path) => formatter.write_str(path),
            Self::EmbeddedDefault => formatter.write_str("<embedded-default>"),
        }
    }
}

/// Text returned by an injected extension resolver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedConfig {
    contents: String,
    origin: ConfigOrigin,
}

impl ResolvedConfig {
    /// Creates resolved text with its stable origin.
    #[must_use]
    pub fn new(contents: impl Into<String>, origin: ConfigOrigin) -> Self {
        Self {
            contents: contents.into(),
            origin,
        }
    }

    /// Returns the resolved TOML text.
    #[must_use]
    pub fn contents(&self) -> &str {
        &self.contents
    }

    /// Returns the stable source origin.
    #[must_use]
    pub fn origin(&self) -> &ConfigOrigin {
        &self.origin
    }
}

/// Error from a configuration resolver.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("unable to resolve config path '{path}' from {from}: {message}")]
pub struct ResolverError {
    path: String,
    from: String,
    message: String,
    io_kind: Option<io::ErrorKind>,
    // Whether the path came from `[extend] path`. Only the loader sets it.
    // It takes part in equality: the error of an `[extend] path` and that of
    // a top-level path are different errors with different messages.
    extension: bool,
}

impl ResolverError {
    /// Creates a contextual resolver error.
    #[must_use]
    pub fn new(
        path: impl Into<String>,
        from: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            from: from.into(),
            message: message.into(),
            io_kind: None,
            extension: false,
        }
    }

    /// Marks the error as one for an `[extend] path`.
    const fn for_extension(mut self) -> Self {
        self.extension = true;
        self
    }

    /// Names what failed to load, for [`ConfigError::Resolve`].
    const fn loaded(&self) -> &'static str {
        if self.extension {
            "extended config"
        } else {
            "config"
        }
    }

    /// Records the kind of the I/O error that caused this error.
    #[must_use]
    pub const fn with_io_kind(mut self, kind: io::ErrorKind) -> Self {
        self.io_kind = Some(kind);
        self
    }

    /// Returns the originally requested path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the kind of the I/O error that caused this error, such as
    /// [`io::ErrorKind::NotFound`], or `None` when no I/O error caused it.
    ///
    /// [`FileSystemResolver`] sets it. A file that is too large or is not
    /// UTF-8 gives [`io::ErrorKind::InvalidData`].
    ///
    /// Load a configuration file, and use the default rules when the file
    /// does not exist. Any other error, such as a file that cannot be read,
    /// stays an error:
    ///
    /// ```
    /// use std::io;
    ///
    /// use rustleaks_core::config::{ConfigError, ConfigLoader, FileSystemResolver};
    ///
    /// let loader = ConfigLoader::new().with_resolver(FileSystemResolver::new());
    /// let config = match loader.load_resolved("no-such-folder/.rustleaks.toml") {
    ///     Err(ConfigError::Resolve(error)) if error.io_kind() == Some(io::ErrorKind::NotFound) => {
    ///         loader.load_default()?
    ///     }
    ///     result => result?,
    /// };
    /// assert!(config.rule("aws-access-token").is_some());
    /// # Ok::<(), ConfigError>(())
    /// ```
    #[must_use]
    pub const fn io_kind(&self) -> Option<io::ErrorKind> {
        self.io_kind
    }
}

/// Injected, synchronous configuration text resolver.
pub trait ConfigResolver: Send + Sync {
    /// Resolves `path`, relative to `origin` when applicable.
    ///
    /// # Errors
    ///
    /// Returns [`ResolverError`] when the requested source cannot be read.
    fn resolve(
        &self,
        origin: Option<&ConfigOrigin>,
        path: &str,
    ) -> Result<ResolvedConfig, ResolverError>;
}

/// Resolver used by default. It guarantees that loading a string performs no I/O.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoIoResolver;

impl ConfigResolver for NoIoResolver {
    fn resolve(
        &self,
        origin: Option<&ConfigOrigin>,
        path: &str,
    ) -> Result<ResolvedConfig, ResolverError> {
        Err(ResolverError::new(
            path,
            display_origin(origin),
            "external configuration I/O is disabled",
        ))
    }
}

/// Explicit filesystem-backed resolver.
///
/// It accepts files of at most [`MAX_CONFIG_FILE_BYTES`] (16 MiB), reading at
/// most one extra byte to detect a larger file. An oversized file gives a [`ResolverError`], which
/// loading reports as [`ConfigError::Resolve`].
#[derive(Clone, Debug, Default)]
pub struct FileSystemResolver {
    base_directory: Option<PathBuf>,
}

impl FileSystemResolver {
    /// Creates a filesystem resolver rooted at the process working directory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a filesystem resolver with an explicit fallback base directory.
    #[must_use]
    pub fn with_base_directory(path: impl Into<PathBuf>) -> Self {
        Self {
            base_directory: Some(path.into()),
        }
    }

    fn resolve_path(&self, origin: Option<&ConfigOrigin>, requested: &Path) -> PathBuf {
        if requested.is_absolute() {
            return requested.to_owned();
        }
        match origin {
            Some(ConfigOrigin::Path(path)) => path
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .join(requested),
            _ => self
                .base_directory
                .as_deref()
                .unwrap_or_else(|| Path::new(""))
                .join(requested),
        }
    }
}

impl ConfigResolver for FileSystemResolver {
    fn resolve(
        &self,
        origin: Option<&ConfigOrigin>,
        path: &str,
    ) -> Result<ResolvedConfig, ResolverError> {
        let resolved_path = self.resolve_path(origin, Path::new(path));
        let contents = read_config_file(&resolved_path).map_err(|error| {
            ResolverError::new(path, display_origin(origin), error.to_string())
                .with_io_kind(error.kind())
        })?;
        Ok(ResolvedConfig::new(
            contents,
            ConfigOrigin::Path(resolved_path),
        ))
    }
}

/// Largest configuration file, in bytes, that [`FileSystemResolver`] accepts:
/// 16 MiB.
///
/// The largest built-in configuration is under 1 MiB. A configuration can
/// come from the scanned folder. Reading at most one extra byte detects an
/// oversized file before parsing. A caller that reads configuration files
/// itself can use the same limit.
pub const MAX_CONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Reads a UTF-8 configuration file of at most [`MAX_CONFIG_FILE_BYTES`].
fn read_config_file(path: &Path) -> io::Result<String> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration file is larger than the 16 MiB limit",
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        )
    })
}

/// Deterministic in-memory resolver suitable for embedders and tests.
#[derive(Clone, Debug, Default)]
pub struct VirtualResolver {
    files: BTreeMap<String, String>,
}

impl VirtualResolver {
    /// Creates an empty virtual resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one virtual file and returns the resolver.
    ///
    /// The path is normalized to the resolver's stable `/`-separated grammar.
    #[must_use]
    pub fn with_file(mut self, path: impl Into<String>, contents: impl Into<String>) -> Self {
        self.files
            .insert(normalize_virtual_path(&path.into()), contents.into());
        self
    }

    /// Adds or replaces one virtual file after stable path normalization.
    pub fn insert(&mut self, path: impl Into<String>, contents: impl Into<String>) {
        self.files
            .insert(normalize_virtual_path(&path.into()), contents.into());
    }

    fn candidates(origin: Option<&ConfigOrigin>, path: &str) -> Vec<String> {
        let mut candidates = Vec::new();
        if let Some(ConfigOrigin::Virtual(origin)) = origin {
            let origin = normalize_virtual_path(origin);
            let parent = origin.rsplit_once('/').map_or("", |(parent, _)| parent);
            let joined = if virtual_path_is_absolute(path) || parent.is_empty() {
                normalize_virtual_path(path)
            } else {
                normalize_virtual_path(&format!("{parent}/{path}"))
            };
            candidates.push(joined);
        }
        let normalized = normalize_virtual_path(path);
        if !candidates.iter().any(|candidate| candidate == &normalized) {
            candidates.push(normalized);
        }
        candidates
    }
}

fn virtual_path_is_absolute(path: &str) -> bool {
    let path = path.replace('\\', "/");
    path.starts_with('/')
        || path
            .as_bytes()
            .get(..3)
            .is_some_and(|prefix| prefix[0].is_ascii_alphabetic() && &prefix[1..] == b":/")
}

fn normalize_virtual_path(path: &str) -> String {
    let path = path.replace('\\', "/");
    let absolute = virtual_path_is_absolute(&path);
    let unc = path.starts_with("//") && !path.starts_with("///");
    let prefix = if path
        .as_bytes()
        .get(..2)
        .is_some_and(|prefix| prefix[0].is_ascii_alphabetic() && prefix[1] == b':')
    {
        Some(&path[..2])
    } else {
        None
    };
    let body = prefix.map_or(path.as_str(), |prefix| &path[prefix.len()..]);
    let mut components = Vec::new();
    let protected_components = if unc { 2 } else { 0 };
    for component in body.split('/') {
        match component {
            ".." if components.len() > protected_components
                && components.last().is_some_and(|last| *last != "..") =>
            {
                components.pop();
            }
            ".." if !absolute => components.push(component),
            "" | "." | ".." => {}
            _ => components.push(component),
        }
    }
    let joined = components.join("/");
    match (prefix, absolute, unc, joined.is_empty()) {
        (None, true, true, false) => format!("//{joined}"),
        (None, true, true, true) => "//".to_owned(),
        (Some(prefix), true, false, false) => format!("{prefix}/{joined}"),
        (Some(prefix), true, false, true) => format!("{prefix}/"),
        (None, true, false, false) => format!("/{joined}"),
        (None, true, false, true) => "/".to_owned(),
        (Some(prefix), false, false, false) => format!("{prefix}{joined}"),
        (_, _, _, _) => joined,
    }
}

impl ConfigResolver for VirtualResolver {
    fn resolve(
        &self,
        origin: Option<&ConfigOrigin>,
        path: &str,
    ) -> Result<ResolvedConfig, ResolverError> {
        for candidate in Self::candidates(origin, path) {
            if let Some(contents) = self.files.get(&candidate) {
                return Ok(ResolvedConfig::new(
                    contents.clone(),
                    ConfigOrigin::Virtual(candidate),
                ));
            }
        }
        Err(ResolverError::new(
            path,
            display_origin(origin),
            "virtual config was not found",
        ))
    }
}

/// A TOML parse or decode error, with its place in the text when known.
///
/// `Display` gives the whole error of the `toml` crate, which can quote the
/// text. [`std::error::Error::source`] returns `None`, so that an error chain
/// does not show the same text twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TomlError {
    // Boxed, so that a `ConfigError` stays small.
    source: Box<toml::de::Error>,
    position: Option<(usize, usize)>,
}

impl TomlError {
    /// Wraps `source` and finds its place in `text`, the text it came from.
    pub(crate) fn new(source: toml::de::Error, text: Option<&str>) -> Self {
        let position = text
            .zip(source.span())
            .map(|(text, span)| line_and_column(text, span.start));
        Self {
            source: Box::new(source),
            position,
        }
    }

    /// Returns what went wrong, without the place or the quoted text.
    #[must_use]
    pub fn message(&self) -> &str {
        self.source.message()
    }

    /// Returns the 1-based line of the error in the text, or `None` when the
    /// place is not known. A decode error has no place.
    #[must_use]
    pub fn line(&self) -> Option<usize> {
        self.position.map(|(line, _)| line)
    }

    /// Returns the 1-based column of the error in its line, counted in
    /// characters, or `None` when the place is not known.
    #[must_use]
    pub fn column(&self) -> Option<usize> {
        self.position.map(|(_, column)| column)
    }
}

impl fmt::Display for TomlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for TomlError {}

/// Returns the 1-based line and column of byte `offset` in `text`. Lines end
/// at a line feed, and columns count characters. An offset past the end is
/// the end of the text.
fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
    let offset = offset.min(text.len());
    let before = &text.as_bytes()[..offset];
    let line_start = memchr::memrchr(b'\n', before).map_or(0, |index| index + 1);
    let line = 1 + memchr::memchr_iter(b'\n', before).count();
    let column = 1 + text
        .get(line_start..offset)
        .map_or(offset - line_start, |line| line.chars().count());
    (line, column)
}

/// Structured configuration loading and validation failures.
///
/// Parse and decode errors can quote the configuration text. The other
/// messages can include rule IDs, allowlist scopes and patterns.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The text is not valid TOML.
    #[error("failed to parse config{at}: {source}")]
    Parse {
        /// ` at <origin>` when the configuration has an origin, else empty.
        at: String,
        /// The TOML parse error, with its line and column.
        #[source]
        source: TomlError,
    },
    /// The TOML does not decode as a configuration, for example because a
    /// value has the wrong type.
    #[error("failed to decode config{at}: {source}")]
    Decode {
        /// ` at <origin>` when the configuration has an origin, else empty.
        at: String,
        /// The TOML decode error. It has no line or column.
        #[source]
        source: TomlError,
    },
    /// The resolver could not give the text of a path, either an
    /// `[extend] path` or the path given to [`ConfigLoader::load_resolved`].
    /// The message says "extended config" only for an `[extend] path`.
    #[error("failed to load {loaded}, err: {0}", loaded = .0.loaded())]
    Resolve(#[source] ResolverError),
    /// A configuration named by `[extend]` failed to load.
    #[error("failed to load extended config, err: {0}")]
    Extended(#[source] Box<ConfigError>),
    /// `[extend]` sets both `path` and `useDefault`.
    #[error("unable to load config due to extend.path and extend.useDefault being set")]
    ConflictingExtension,
    /// The configuration has both `[allowlist]` and `[[allowlists]]`.
    #[error("[allowlist] is deprecated, it cannot be used alongside [[allowlists]]")]
    GlobalAllowlistConflict,
    /// A rule has both `[rules.allowlist]` and `[[rules.allowlists]]`.
    #[error(
        "{rule_id}: [rules.allowlist] is deprecated, it cannot be used alongside [[rules.allowlist]]"
    )]
    RuleAllowlistConflict {
        /// The rule ID.
        rule_id: String,
    },
    /// A rule has no ID, or only white space.
    #[error("rule |id| is missing or empty{context}")]
    EmptyRuleId {
        /// The rule's description, regex and path, when set, each after
        /// `, <name>: `.
        context: String,
    },
    /// A rule has neither `regex` nor `path`.
    #[error("{rule_id}: both |regex| and |path| are empty, this rule will have no effect")]
    MissingRulePattern {
        /// The rule ID.
        rule_id: String,
    },
    /// A rule's `secretGroup` is larger than the number of groups in its
    /// regex.
    #[error("{rule_id}: invalid regex secret group {group}, max regex secret group {max}")]
    InvalidSecretGroup {
        /// The rule ID.
        rule_id: String,
        /// The configured secret group.
        group: i64,
        /// The number of groups in the regex.
        max: usize,
    },
    /// A rule's `entropy` is not a finite number, such as `inf`, `-inf` or
    /// `nan`, or a string such as `"NaN"` or `"-Infinity"`. A finite value
    /// loads, and a value of zero or below turns the check off.
    #[error("{rule_id}: |entropy| must be a finite number")]
    NonFiniteEntropy {
        /// The rule ID.
        rule_id: String,
    },
    /// A `[[rules.required]]` entry has an empty `id`.
    #[error("{rule_id}: [[rules.required]] rule ID is empty")]
    EmptyRequiredRuleId {
        /// The ID of the rule with the entry.
        rule_id: String,
    },
    /// A `[[rules.required]]` entry names a rule that does not exist.
    #[error("{rule_id}: [[rules.required]] rule ID '{required_id}' does not exist")]
    MissingRequiredRuleId {
        /// The ID of the rule with the entry.
        rule_id: String,
        /// The missing rule ID.
        required_id: String,
    },
    /// An allowlist has no commits, paths, regexes or stop words.
    #[error("{scope} must contain at least one check for: commits, paths, regexes, or stopwords")]
    EmptyAllowlist {
        /// The allowlist, such as `[[allowlists]]` or
        /// `<rule ID>: [[rules.allowlists]]`.
        scope: String,
    },
    /// An allowlist `condition` is not `AND`, `OR`, `&&` or `||`.
    #[error("{scope} unknown allowlist |condition| '{value}' (expected 'and', 'or')")]
    InvalidAllowlistCondition {
        /// The allowlist, as in [`ConfigError::EmptyAllowlist`].
        scope: String,
        /// The configured condition.
        value: String,
    },
    /// An allowlist `regexTarget` is not `secret`, `match` or `line`.
    #[error("{scope} unknown allowlist |regexTarget| '{value}' (expected 'match', 'line')")]
    InvalidRegexTarget {
        /// The allowlist, as in [`ConfigError::EmptyAllowlist`].
        scope: String,
        /// The configured target.
        value: String,
    },
    /// A rule or allowlist pattern does not compile.
    #[error("{scope} invalid {field} pattern '{pattern}': {message}")]
    InvalidPattern {
        /// The rule ID, or the allowlist as in
        /// [`ConfigError::EmptyAllowlist`].
        scope: String,
        /// The field with the pattern: `regex`, `path` or `stopword`.
        field: &'static str,
        /// The pattern.
        pattern: String,
        /// Why the pattern does not compile.
        message: String,
    },
    /// A global allowlist's `targetRules` names a rule that does not exist.
    #[error("[[allowlists]] target rule ID '{rule_id}' does not exist")]
    MissingTargetRuleId {
        /// The missing rule ID.
        rule_id: String,
    },
    /// `minVersion` is not a semantic version.
    #[error("invalid minVersion '{value}': {message}")]
    InvalidMinVersion {
        /// The configured value.
        value: String,
        /// Why the value is not a version.
        message: String,
    },
    /// A table has a key that the configuration format does not have, such
    /// as `[[rule]]` for `[[rules]]`. Keys are compared without ASCII case.
    #[error(
        "{scope} has unknown key '{}'{}{}",
        shown(.key),
        did_you_mean(.suggestion.as_deref()),
        note_suffix(.note.as_deref())
    )]
    UnknownKey {
        /// The table: `config` for the top level, `[extend]`, `[allowlist]`,
        /// `[[allowlists]]`, or `<rule ID>: ` followed by `[[rules]]`,
        /// `[rules.allowlist]`, `[[rules.allowlists]]` or
        /// `[[rules.required]]`. A rule without an ID is named
        /// `[[rules]] entry <n>`, counted from 1.
        scope: String,
        /// The key as written. The message shows at most its first 64
        /// characters.
        key: String,
        /// A known key with a similar name, or the key that has the meaning
        /// of a key from another tool, in its documented spelling.
        suggestion: Option<String>,
        /// What to do instead when the key belongs in another table or has
        /// no key of its own, such as `it belongs in [extend]` for a top-level
        /// `disabledRules`.
        note: Option<String>,
    },
    /// Two or more `[[rules]]` tables in one configuration have the same ID.
    /// Only the last would take effect.
    #[error(
        "{rule_id}: rule ID is used by {count} [[rules]] entries, and only the last would \
         take effect. Give each rule its own ID, or remove the entries you do not want. To \
         change a rule of a base configuration, use [extend] and define the rule once. To \
         turn one off, list it in [extend] disabledRules."
    )]
    DuplicateRuleId {
        /// The rule ID.
        rule_id: String,
        /// The number of `[[rules]]` entries with the ID.
        count: usize,
    },
    /// Every keyword of a rule is empty. An empty keyword never matches, so
    /// the rule never runs.
    #[error(
        "{rule_id}: |keywords| has only empty keywords, which never match, so the rule \
         never runs; remove |keywords| to run the rule on all input, or add a keyword that \
         is not empty"
    )]
    EmptyKeyword {
        /// The rule ID.
        rule_id: String,
    },
    /// An allowlist `paths` or `regexes` pattern matches every input, such as
    /// `''`, `a*`, `(test|example|)` or `^` alone, so the allowlist hides
    /// every finding that it is checked against: under the default OR
    /// condition, or under AND when each of its criteria has such a pattern.
    #[error(
        "{scope} {field} pattern '{}' matches everything, so the allowlist hides every \
         finding it is checked against; remove it or make it more specific, and to turn off \
         a rule, remove the rule or list its ID in [extend] disabledRules",
        shown(.pattern)
    )]
    AllowlistMatchesEverything {
        /// The allowlist, as in [`ConfigError::EmptyAllowlist`].
        scope: String,
        /// The field with the pattern: `path` or `regex`.
        field: &'static str,
        /// The pattern. The message shows at most its first 64 characters.
        pattern: String,
    },
    /// A rule's `entropy` is 7.5 or more. No secret reaches an entropy that
    /// high, so the rule never reports.
    #[error(
        "{rule_id}: |entropy| is {}, which is above the highest entropy any secret can \
         reach (about 7.41), so the rule would never report. Use a value below 7 (typical \
         values are 2 to 5), or 0 for no check. To turn the rule off, remove it or list it \
         in [extend] disabledRules.",
        shown_number(*.value)
    )]
    UnreachableEntropy {
        /// The rule ID.
        rule_id: String,
        /// The configured threshold. The message shows a value of a million
        /// or more in exponent form, such as `1e308`.
        value: f64,
    },
    /// A `[[rules.required]]` distance, `withinLines` or `withinColumns`, is
    /// negative, so the rule never reports.
    #[error(
        "{rule_id}: [[rules.required]] rule ID '{required_id}' has a negative |{field}| \
         {value}, so the rule never reports; use 0 or more, or leave |{field}| out to \
         allow any distance"
    )]
    NegativeRequiredDistance {
        /// The ID of the rule with the entry.
        rule_id: String,
        /// The required rule ID.
        required_id: String,
        /// The field: `withinLines` or `withinColumns`.
        field: &'static str,
        /// The configured distance.
        value: i64,
    },
    /// A rule with `skipReport = true` that no other rule of the final
    /// configuration lists in `[[rules.required]]`, so it never has an
    /// effect. The built-in rules are not checked, nor a rule that only a
    /// rule removed by `[extend] disabledRules` required.
    #[error(
        "{rule_id}: |skipReport| is true but no other rule lists it in [[rules.required]], \
         so the rule has no effect; delete the rule, or, to turn off a rule of a base \
         config, list its ID in [extend] disabledRules{}",
        ignored_required_note(.ignored_required_on.as_deref())
    )]
    UnrequiredSkipReportRule {
        /// The rule ID.
        rule_id: String,
        /// A rule that lists this rule in `[[rules.required]]` but overrides
        /// a rule of a base configuration. An override keeps the
        /// `[[rules.required]]` of the base rule and ignores its own.
        ignored_required_on: Option<String>,
    },
}

fn ignored_required_note(rule: Option<&str>) -> String {
    rule.map(|rule| {
        format!(
            "; [[rules.required]] on '{rule}' is ignored, because '{rule}' overrides a rule \
             of a base config"
        )
    })
    .unwrap_or_default()
}

fn did_you_mean(suggestion: Option<&str>) -> String {
    suggestion
        .map(|suggestion| format!(" (did you mean '{suggestion}'?)"))
        .unwrap_or_default()
}

/// Characters of a key or pattern that the new errors show, and of a rule
/// ID that a warning shows.
const SHOWN_CHARS: usize = 64;

/// `text`, or its first [`SHOWN_CHARS`] characters and an ellipsis.
pub(super) fn shown(text: &str) -> std::borrow::Cow<'_, str> {
    match text.char_indices().nth(SHOWN_CHARS) {
        Some((end, _)) => format!("{}\u{2026}", &text[..end]).into(),
        None => text.into(),
    }
}

/// `value` as written, or in exponent form from a million on, so that a
/// value such as `1e308` does not print 309 digits.
fn shown_number(value: f64) -> String {
    if value.abs() >= 1e6 {
        format!("{value:e}")
    } else {
        value.to_string()
    }
}

fn note_suffix(note: Option<&str>) -> String {
    note.map(|note| format!("; {note}")).unwrap_or_default()
}

/// Reentrant configuration loader. It owns no mutable process-global state.
#[derive(Clone)]
pub struct ConfigLoader {
    resolver: Arc<dyn ConfigResolver>,
    default_config: Arc<str>,
    current_version: Option<Version>,
    builtin_rules: Option<Arc<OnceLock<CompiledConfig>>>,
}

impl fmt::Debug for ConfigLoader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfigLoader")
            .field("default_config_len", &self.default_config.len())
            .field("current_version", &self.current_version)
            .field("builtin_rules", &self.builtin_rules.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for ConfigLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigLoader {
    /// Creates a no-I/O loader that uses every built-in rule as the default.
    ///
    /// [`Self::load_default`] and `[extend] useDefault = true` give the
    /// default rules in [`DEFAULT_CONFIG`] plus all rules in the built-in rule
    /// files ([`super::EXTRA_RULES_V1`], [`super::PROVIDER_RULES_V1`] and
    /// [`super::CONNECTION_RULES_V1`]), as the CLI does.
    ///
    /// The rules compile on first use and are shared by clones of this
    /// loader, so a configuration that does not extend the default does not
    /// pay for them.
    #[must_use]
    pub fn new() -> Self {
        Self {
            resolver: Arc::new(NoIoResolver),
            default_config: Arc::from(DEFAULT_CONFIG),
            current_version: None,
            builtin_rules: Some(Arc::new(OnceLock::new())),
        }
    }

    #[cfg(test)]
    pub(crate) fn builtin_rules_for_test(&mut self, config: CompiledConfig) {
        self.builtin_rules = Some(Arc::new(OnceLock::from(config)));
    }

    // The composed built-in rules, unless the default text was replaced.
    // They compile without this loader's current version, so the
    // `minVersion` check runs here.
    fn builtin_default(&self) -> Result<Option<CompiledConfig>, ConfigError> {
        let Some(builtin) = self.builtin_rules.as_ref() else {
            return Ok(None);
        };
        let mut config = CompiledConfig::clone(builtin.get_or_init(compile_builtin_rules));
        config.origin = Some(ConfigOrigin::EmbeddedDefault);
        config.requires_newer_version = self.requires_newer_version(&config.min_version)?;
        Ok(Some(config))
    }

    // Without `current_version`, minVersion is not parsed. Supplying it
    // opts into the parse and warning branch.
    fn requires_newer_version(&self, min_version: &str) -> Result<bool, ConfigError> {
        if min_version.is_empty() {
            return Ok(false);
        }
        let Some(current) = &self.current_version else {
            return Ok(false);
        };
        // Semantic versioning gives build metadata no precedence.
        Ok(without_build(current) < without_build(&parse_version(min_version)?))
    }

    /// Replaces the injected extension resolver.
    #[must_use]
    pub fn with_resolver(mut self, resolver: impl ConfigResolver + 'static) -> Self {
        self.resolver = Arc::new(resolver);
        self
    }

    /// Replaces the default with `contents` alone.
    ///
    /// [`Self::load_default`] and `[extend] useDefault = true` then use this
    /// text unchanged, without the built-in rule files. Pass
    /// [`DEFAULT_CONFIG`] to use the default rules without the Rustleaks
    /// rule files.
    #[must_use]
    pub fn with_default_config(mut self, contents: impl Into<Arc<str>>) -> Self {
        self.default_config = contents.into();
        self.builtin_rules = None;
        self
    }

    /// Configures a current version for advisory `minVersion` comparison.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidMinVersion`] for invalid semantic versions.
    pub fn with_current_version(mut self, version: &str) -> Result<Self, ConfigError> {
        self.current_version = Some(parse_version(version)?);
        Ok(self)
    }

    /// Decodes raw TOML without compiling it. Keys are compared without
    /// ASCII case, and values are weakly typed.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Parse`] for malformed TOML,
    /// [`ConfigError::Decode`] for incompatible weakly decoded values, and
    /// [`ConfigError::UnknownKey`] for a key that the configuration format
    /// does not have.
    pub fn parse_toml(
        &self,
        contents: &str,
        origin: Option<&ConfigOrigin>,
    ) -> Result<RawConfig, ConfigError> {
        let value =
            toml::from_str::<toml::Value>(contents).map_err(|source| ConfigError::Parse {
                at: origin_suffix(origin),
                source: TomlError::new(source, Some(contents)),
            })?;
        // A decode error comes before an unknown key.
        let keys = checks::check_keys(&value);
        let raw = Self::parse_value(value, origin)?;
        keys?;
        Ok(raw)
    }

    /// Decodes an already parsed TOML document like [`Self::parse_toml`].
    pub(crate) fn parse_value(
        mut value: toml::Value,
        origin: Option<&ConfigOrigin>,
    ) -> Result<RawConfig, ConfigError> {
        normalize_table_keys(&mut value);
        normalize_weak_types(&mut value);
        value.try_into().map_err(|source| ConfigError::Decode {
            at: origin_suffix(origin),
            source: TomlError::new(source, None),
        })
    }

    /// Parses and compiles in-memory TOML without a source origin.
    ///
    /// # Errors
    ///
    /// Returns a structured parse, resolution, or validation error.
    pub fn load_toml(&self, contents: &str) -> Result<CompiledConfig, ConfigError> {
        self.load_toml_at(contents, None)
    }

    /// Parses and compiles TOML with an origin for relative extension paths.
    ///
    /// # Errors
    ///
    /// Returns a structured parse, resolution, or validation error.
    pub fn load_toml_at(
        &self,
        contents: &str,
        origin: Option<ConfigOrigin>,
    ) -> Result<CompiledConfig, ConfigError> {
        let raw = self.parse_toml(contents, origin.as_ref())?;
        self.compile_at(raw, origin)
    }

    /// Compiles a programmatically constructed raw configuration.
    ///
    /// # Errors
    ///
    /// Returns a structured resolution or validation error.
    pub fn compile(&self, raw: RawConfig) -> Result<CompiledConfig, ConfigError> {
        self.compile_at(raw, None)
    }

    /// Compiles a raw configuration with an explicit origin.
    ///
    /// # Errors
    ///
    /// Returns a structured resolution or validation error.
    pub fn compile_at(
        &self,
        raw: RawConfig,
        origin: Option<ConfigOrigin>,
    ) -> Result<CompiledConfig, ConfigError> {
        self.compile_checked(raw, origin, PatternCheck::Full)
    }

    fn compile_checked(
        &self,
        raw: RawConfig,
        origin: Option<ConfigOrigin>,
        check: PatternCheck,
    ) -> Result<CompiledConfig, ConfigError> {
        let mut notes = MergeNotes::default();
        let mut config = self.compile_level(raw, origin, 0, check, &mut notes)?;
        attach_base_allowlists(&mut config, std::mem::take(&mut notes.base_allowlists));
        validate_effective_rules(&config.rules)?;
        checks::check_candidates(&config.rules, std::mem::take(&mut notes.candidates))?;
        attach_targeted_allowlists(&mut config)?;
        checks::check_skip_report(&config.rules, &notes)?;
        let warnings = std::mem::take(&mut notes.warnings);
        config.warnings = warnings.kept;
        config.warnings_omitted = warnings.omitted;
        Ok(config)
    }

    /// Loads the default: every built-in rule, or the text set with
    /// [`Self::with_default_config`].
    ///
    /// # Errors
    ///
    /// Returns a structured parse or validation error.
    pub fn load_default(&self) -> Result<CompiledConfig, ConfigError> {
        if let Some(config) = self.builtin_default()? {
            return Ok(config);
        }
        let origin = Some(ConfigOrigin::EmbeddedDefault);
        let raw = self.parse_toml(&self.default_config, origin.as_ref())?;
        self.compile_checked(raw, origin, self.default_check())
    }

    // The embedded default rules are checked in full by a test, so their
    // patterns skip the temporary load-time NFA. Replaced text is checked.
    fn default_check(&self) -> PatternCheck {
        if *self.default_config == *DEFAULT_CONFIG {
            PatternCheck::BuiltIn
        } else {
            PatternCheck::Full
        }
    }

    /// Resolves and loads a top-level path through the injected resolver.
    ///
    /// # Errors
    ///
    /// Returns a structured resolution, parse, or validation error.
    pub fn load_resolved(&self, path: &str) -> Result<CompiledConfig, ConfigError> {
        let resolved = self
            .resolver
            .resolve(None, path)
            .map_err(ConfigError::Resolve)?;
        self.load_toml_at(&resolved.contents, Some(resolved.origin))
    }

    // The rule file compiler has already combined and validated the rule
    // files. This seam compiles each selected dialect directly, with one
    // content matcher.
    pub(crate) fn compile_native(
        &self,
        raw: RawConfig,
        byte_rules: &BTreeSet<String>,
        check: PatternCheck,
    ) -> Result<CompiledConfig, ConfigError> {
        debug_assert_eq!(raw.extend, ConfigExtension::default());
        let mut config = self.compile_local(raw, None, Some(byte_rules), check)?;
        validate_effective_rules(&config.rules)?;
        attach_targeted_allowlists(&mut config)?;
        Ok(config)
    }

    // `notes` collects what the merge of bases tells the checks of the
    // merged rules, and the settings that the merge ignores.
    fn compile_level(
        &self,
        raw: RawConfig,
        origin: Option<ConfigOrigin>,
        depth: usize,
        check: PatternCheck,
        notes: &mut MergeNotes,
    ) -> Result<CompiledConfig, ConfigError> {
        // A duplicate rule ID fails here, after the errors of compiling the
        // file. The values that would turn detection off are checked on the
        // merged rules, in `compile_checked`.
        let duplicates = checks::check_duplicate_rule_ids(&raw);
        notes
            .candidates
            .extend(checks::value_candidates(&raw, depth));
        let mut config = self.compile_local(raw, origin, None, check)?;
        duplicates?;
        if depth < MAX_EXTEND_DEPTH {
            if !config.extension.path.is_empty() && config.extension.use_default {
                return Err(ConfigError::ConflictingExtension);
            }
            let builtin = if config.extension.use_default {
                self.builtin_default()
                    .map_err(|error| ConfigError::Extended(Box::new(error)))?
            } else {
                None
            };
            if let Some(builtin) = &builtin {
                notes
                    .exempt_skip_report
                    .extend(builtin.rules.keys().cloned());
            }
            let base = if builtin.is_some() {
                builtin
            } else if config.extension.use_default {
                let raw = self
                    .parse_toml(&self.default_config, Some(&ConfigOrigin::EmbeddedDefault))
                    .map_err(|error| ConfigError::Extended(Box::new(error)))?;
                Some(
                    self.compile_level(
                        raw,
                        Some(ConfigOrigin::EmbeddedDefault),
                        depth + 1,
                        self.default_check(),
                        notes,
                    )
                    .map_err(|error| ConfigError::Extended(Box::new(error)))?,
                )
            } else if !config.extension.path.is_empty() {
                let resolved = self
                    .resolver
                    .resolve(config.origin.as_ref(), &config.extension.path)
                    .map_err(|error| ConfigError::Resolve(error.for_extension()))?;
                let raw = self
                    .parse_toml(&resolved.contents, Some(&resolved.origin))
                    .map_err(|error| ConfigError::Extended(Box::new(error)))?;
                Some(
                    self.compile_level(
                        raw,
                        Some(resolved.origin),
                        depth + 1,
                        PatternCheck::Full,
                        notes,
                    )
                    .map_err(|error| ConfigError::Extended(Box::new(error)))?,
                )
            } else {
                None
            };
            // Deeper levels have already added their warnings. Those of this
            // level go before them.
            let mut warnings = if let Some(base) = base {
                merge_extension(&mut config, base, notes)
            } else {
                disabled_rules_without_base(&config)
            };
            warnings.append(std::mem::take(&mut notes.warnings));
            notes.warnings = warnings;
        }
        Ok(config)
    }

    fn compile_local(
        &self,
        mut raw: RawConfig,
        origin: Option<ConfigOrigin>,
        byte_rules: Option<&BTreeSet<String>>,
        check: PatternCheck,
    ) -> Result<CompiledConfig, ConfigError> {
        if raw.allowlist.is_some() && !raw.allowlists.is_empty() {
            return Err(ConfigError::GlobalAllowlistConflict);
        }
        if let Some(allowlist) = raw.allowlist.take() {
            raw.allowlists.push(allowlist);
        }

        let requires_newer_version = self.requires_newer_version(&raw.min_version)?;

        let mut rules = BTreeMap::new();
        let mut keywords = BTreeSet::new();
        let mut ordered_rule_ids = Vec::with_capacity(raw.rules.len());
        let mut cache = AllowlistCache::default();
        for rule in raw.rules {
            let bytes = byte_rules.is_some_and(|rules| rules.contains(&rule.id));
            let compiled = compile_rule(rule, bytes, &mut cache, check)?;
            keywords.extend(compiled.keywords.iter().cloned());
            ordered_rule_ids.push(compiled.id.clone());
            rules.insert(compiled.id.clone(), compiled);
        }
        validate_required_ids(&rules)?;

        let mut allowlists = Vec::new();
        let mut targeted_allowlists = Vec::new();
        for raw_allowlist in raw.allowlists {
            compile_global_allowlist(
                raw_allowlist,
                &mut allowlists,
                &mut targeted_allowlists,
                &mut cache,
                check,
            )?;
        }

        let config = CompiledConfig {
            title: raw.title,
            description: raw.description,
            extension: raw.extend,
            origin,
            rules,
            ordered_rule_ids,
            keywords,
            allowlists,
            min_version: raw.min_version,
            requires_newer_version,
            targeted_allowlists,
            warnings: Vec::new(),
            warnings_omitted: 0,
        };
        Ok(config)
    }
}

/// Reuses compiled allowlist parts within one configuration compile.
///
/// Rule files repeat the same allowlist patterns across many rules. A pattern
/// that already validated, and a joined pattern or stopword set that already
/// compiled, are reused instead of being built again. Compilation runs in
/// configuration order, so an invalid pattern fails at its first occurrence
/// with that occurrence's scope.
#[derive(Default)]
struct AllowlistCache {
    validated: BTreeSet<String>,
    joined: BTreeMap<String, GoRegex>,
    stop_words: BTreeMap<Vec<String>, StopwordMatcher>,
}

fn compile_rule(
    mut rule: RuleSpec,
    bytes: bool,
    cache: &mut AllowlistCache,
    check: PatternCheck,
) -> Result<CompiledRule, ConfigError> {
    if rule.allowlist.is_some() && !rule.allowlists.is_empty() {
        return Err(ConfigError::RuleAllowlistConflict {
            rule_id: rule.id.clone(),
        });
    }
    // `inf` would hide every finding of the rule, and `-inf` and `nan` are no
    // threshold. Every configuration level, a raw configuration built in code
    // and the built-in rules pass through here.
    if !rule.entropy.is_finite() {
        return Err(ConfigError::NonFiniteEntropy {
            rule_id: rule.id.clone(),
        });
    }
    if let Some(allowlist) = rule.allowlist.take() {
        rule.allowlists.push(allowlist);
    }

    let mut allowlists = Vec::with_capacity(rule.allowlists.len());
    for allowlist in rule.allowlists {
        let scope = format!("{}: [[rules.allowlists]]", rule.id);
        allowlists.push(compile_allowlist(allowlist, &scope, cache, check)?);
    }

    for required in &rule.required {
        if required.id.is_empty() {
            return Err(ConfigError::EmptyRequiredRuleId {
                rule_id: rule.id.clone(),
            });
        }
    }

    let (path, path_matcher) = nonempty_pattern(rule.path, &rule.id, "path", check)?;
    let (regex, regex_matcher, native_byte_matcher) = if bytes {
        let compiled = NativeByteRegex::compile_checked(&rule.regex, check)
            .map_err(|error| invalid_pattern(&rule.id, "regex", &rule.regex, error))?;
        (Some(rule.regex), None, Some(compiled))
    } else if rule.regex.is_empty() {
        (None, None, None)
    } else {
        let compiled = GoRegex::compile_checked(&rule.regex, check)
            .map_err(|error| invalid_pattern(&rule.id, "regex", &rule.regex, error))?;
        (Some(rule.regex), Some(compiled), None)
    };

    Ok(CompiledRule {
        id: rule.id,
        description: rule.description,
        path,
        regex,
        path_matcher,
        regex_matcher,
        secret_group: rule.secret_group,
        entropy: rule.entropy,
        native_entropy: None,
        native_predicate: None,
        native_required: None,
        native_byte_matcher,
        native_keywords: None,
        keywords: rule
            .keywords
            .into_iter()
            .map(|keyword| go_lowercase(&keyword))
            .collect(),
        tags: rule.tags,
        allowlists,
        required: rule.required,
        skip_report: rule.skip_report,
        native_replaced_by: Vec::new(),
        native_join: None,
    })
}

fn compile_global_allowlist(
    raw: RawGlobalAllowlist,
    global: &mut Vec<CompiledAllowlist>,
    targeted: &mut Vec<(Vec<String>, CompiledAllowlist)>,
    cache: &mut AllowlistCache,
    check: PatternCheck,
) -> Result<(), ConfigError> {
    let allowlist = compile_allowlist(raw.allowlist, "[[allowlists]]", cache, check)?;
    if raw.target_rules.is_empty() {
        global.push(allowlist);
    } else {
        targeted.push((raw.target_rules, allowlist));
    }
    Ok(())
}

fn compile_allowlist(
    raw: AllowlistSpec,
    scope: &str,
    cache: &mut AllowlistCache,
    check: PatternCheck,
) -> Result<CompiledAllowlist, ConfigError> {
    let condition = match raw.condition {
        Condition::Unknown(value) => {
            return Err(ConfigError::InvalidAllowlistCondition {
                scope: scope.to_owned(),
                value,
            });
        }
        condition => condition,
    };
    let regex_target = match raw.regex_target {
        RegexTarget::Unknown(value) => {
            return Err(ConfigError::InvalidRegexTarget {
                scope: scope.to_owned(),
                value,
            });
        }
        target => target,
    };
    if raw.commits.is_empty()
        && raw.paths.is_empty()
        && raw.regexes.is_empty()
        && raw.stop_words.is_empty()
    {
        return Err(ConfigError::EmptyAllowlist {
            scope: scope.to_owned(),
        });
    }
    // Built-in text needs no per-pattern check: the joined matcher below
    // parses every pattern, and the full check runs in a test.
    let individual = if check == PatternCheck::Full {
        vec![(&raw.paths, "path"), (&raw.regexes, "regex")]
    } else {
        Vec::new()
    };
    for (patterns, field) in individual {
        for pattern in patterns {
            if cache.validated.contains(pattern) {
                continue;
            }
            GoRegex::validate(pattern)
                .map_err(|error| invalid_pattern(scope, field, pattern, error))?;
            cache.validated.insert(pattern.clone());
        }
    }
    let path_matcher = compile_joined_allowlist_patterns(&raw.paths, scope, "path", cache, check)?;
    let regex_matcher =
        compile_joined_allowlist_patterns(&raw.regexes, scope, "regex", cache, check)?;
    let normalized_stop_words = raw
        .stop_words
        .into_iter()
        .map(|word| go_lowercase(&word))
        .collect::<BTreeSet<_>>();
    let nonempty_stop_words = normalized_stop_words
        .iter()
        .filter(|word| !word.is_empty())
        .map(String::as_str)
        .collect::<Vec<_>>();
    let stopword_matcher = if nonempty_stop_words.is_empty() {
        None
    } else {
        let key = nonempty_stop_words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>();
        if let Some(matcher) = cache.stop_words.get(&key) {
            Some(matcher.clone())
        } else {
            let matcher = match check {
                // `builtin_rules_pass_full_pattern_checks` builds every
                // built-in matcher with the full check.
                PatternCheck::BuiltIn => StopwordMatcher::deferred(key.clone()),
                PatternCheck::Full => StopwordMatcher::build(key.clone()).map_err(|error| {
                    invalid_pattern(scope, "stopword", "<normalized stopwords>", error)
                })?,
            };
            cache.stop_words.insert(key, matcher.clone());
            Some(matcher)
        }
    };
    Ok(CompiledAllowlist {
        description: raw.description,
        condition,
        commits: raw
            .commits
            .into_iter()
            .map(|commit| go_lowercase(commit.trim()))
            .collect(),
        paths: raw.paths,
        regex_target,
        regexes: raw.regexes,
        stop_words: normalized_stop_words,
        path_matcher,
        regex_matcher,
        stopword_matcher,
    })
}

fn compile_joined_allowlist_patterns(
    patterns: &[String],
    scope: &str,
    field: &'static str,
    cache: &mut AllowlistCache,
    check: PatternCheck,
) -> Result<Option<GoRegex>, ConfigError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut joined = String::from("(?:");
    for (index, pattern) in patterns.iter().enumerate() {
        if index != 0 {
            joined.push('|');
        }
        joined.push_str(pattern);
    }
    joined.push(')');
    if let Some(regex) = cache.joined.get(&joined) {
        return Ok(Some(regex.clone()));
    }
    let regex = GoRegex::compile_without_literals(&joined, check)
        .map_err(|error| invalid_pattern(scope, field, &joined, error))?;
    cache.joined.insert(joined, regex.clone());
    Ok(Some(regex))
}

fn nonempty_pattern(
    pattern: String,
    scope: &str,
    field: &'static str,
    check: PatternCheck,
) -> Result<(Option<String>, Option<GoRegex>), ConfigError> {
    if pattern.is_empty() {
        return Ok((None, None));
    }
    let compiled = GoRegex::compile_without_literals(&pattern, check)
        .map_err(|error| invalid_pattern(scope, field, &pattern, error))?;
    Ok((Some(pattern), Some(compiled)))
}

fn invalid_pattern(
    scope: &str,
    field: &'static str,
    pattern: &str,
    error: impl fmt::Display,
) -> ConfigError {
    ConfigError::InvalidPattern {
        scope: scope.to_owned(),
        field,
        pattern: pattern.to_owned(),
        message: error.to_string(),
    }
}

fn validate_effective_rules(rules: &BTreeMap<String, CompiledRule>) -> Result<(), ConfigError> {
    for rule in rules.values() {
        if rule.id.trim().is_empty() {
            let mut context = String::new();
            if !rule.description.is_empty() {
                context.push_str(", description: ");
                context.push_str(&rule.description);
            }
            if let Some(regex) = &rule.regex {
                context.push_str(", regex: ");
                context.push_str(regex);
            }
            if let Some(path) = &rule.path {
                context.push_str(", path: ");
                context.push_str(path);
            }
            return Err(ConfigError::EmptyRuleId { context });
        }
        if rule.regex.is_none() && rule.path.is_none() {
            return Err(ConfigError::MissingRulePattern {
                rule_id: rule.id.clone(),
            });
        }
        if let Some(captures) = rule
            .native_byte_matcher
            .as_ref()
            .map(NativeByteRegex::capture_count)
            .or_else(|| rule.regex_matcher.as_ref().map(GoRegex::capture_count))
        {
            // Reuse the selected executable dialect for group validation.
            if rule.secret_group > i64::try_from(captures).unwrap_or(i64::MAX) {
                return Err(ConfigError::InvalidSecretGroup {
                    rule_id: rule.id.clone(),
                    group: rule.secret_group,
                    max: captures,
                });
            }
        }
    }
    Ok(())
}

fn validate_required_ids(rules: &BTreeMap<String, CompiledRule>) -> Result<(), ConfigError> {
    for rule in rules.values() {
        for required in &rule.required {
            if !rules.contains_key(&required.id) {
                return Err(ConfigError::MissingRequiredRuleId {
                    rule_id: rule.id.clone(),
                    required_id: required.id.clone(),
                });
            }
        }
    }
    Ok(())
}

fn attach_targeted_allowlists(config: &mut CompiledConfig) -> Result<(), ConfigError> {
    for (ids, allowlist) in std::mem::take(&mut config.targeted_allowlists) {
        for id in ids {
            let rule =
                config
                    .rules
                    .get_mut(&id)
                    .ok_or_else(|| ConfigError::MissingTargetRuleId {
                        rule_id: id.clone(),
                    })?;
            rule.allowlists.push(allowlist.clone());
        }
    }
    Ok(())
}

/// One warning for each distinct `disabledRules` ID of a file without a
/// base.
fn disabled_rules_without_base(config: &CompiledConfig) -> WarningList {
    let origin = config.origin.clone().map(Arc::new);
    let ids = config
        .extension
        .disabled_rules
        .iter()
        .map(|id| (id.as_str(), ConfigWarningKind::DisabledRuleIdWithoutBase))
        .collect::<Vec<_>>();
    let mut warnings = WarningList::default();
    push_distinct(&ids, origin.as_ref(), &mut warnings);
    warnings
}

/// Adds a warning for each distinct ID of `ids`, in order, while there is
/// room, and counts the distinct IDs that are left. Sorting counts them in
/// `O(n log n)` without a set of every ID.
fn push_distinct(
    ids: &[(&str, ConfigWarningKind)],
    origin: Option<&Arc<ConfigOrigin>>,
    warnings: &mut WarningList,
) {
    let mut seen = BTreeSet::new();
    let mut rest: &[(&str, ConfigWarningKind)] = &[];
    for (index, &(id, kind)) in ids.iter().enumerate() {
        if warnings.is_full() {
            rest = &ids[index..];
            break;
        }
        if seen.insert(id) {
            warnings.push(|| ConfigWarning::new(kind, id, origin));
        }
    }
    if !rest.is_empty() {
        let mut left = rest
            .iter()
            .map(|&(id, _)| id)
            .filter(|id| !seen.contains(id))
            .collect::<Vec<_>>();
        left.sort_unstable();
        left.dedup();
        warnings.omit(left.len());
    }
}

/// A global allowlist with `targetRules` of a base, for one rule that it
/// names, from the merge of its base until the top file attaches it.
pub(super) struct BaseAllowlist {
    target: String,
    allowlist: CompiledAllowlist,
    /// The file with the allowlist.
    origin: Option<Arc<ConfigOrigin>>,
}

/// Records the `targetRules` allowlists of `base`, the base of a file whose
/// `disabledRules` are `disabled`, in `pending`, one for each rule that it
/// names, and drops those of deeper bases that name a rule in `disabled`.
/// The top file attaches the pending allowlists to the merged rules, so an
/// allowlist applies to the base rules that remain, as when the base is
/// used on its own. A target that names no rule of the base, or a rule that
/// a file at any level above the base turns off, is skipped with a
/// warning, also when the rule stays as a helper.
fn record_base_allowlists(
    base: &mut CompiledConfig,
    disabled: &BTreeSet<&str>,
    pending: &mut Vec<BaseAllowlist>,
    warnings: &mut WarningList,
) {
    let mut dropped = BTreeSet::new();
    for entry in pending
        .iter()
        .filter(|entry| disabled.contains(entry.target.as_str()))
    {
        if dropped.insert((entry.target.as_str(), entry.origin.as_deref())) {
            warnings.push(|| {
                ConfigWarning::new(
                    ConfigWarningKind::DisabledTargetRuleId,
                    &entry.target,
                    entry.origin.as_ref(),
                )
            });
        }
    }
    pending.retain(|entry| !disabled.contains(entry.target.as_str()));
    let origin = base.origin.clone().map(Arc::new);
    let targeted = std::mem::take(&mut base.targeted_allowlists);
    let mut skipped = Vec::new();
    for (ids, allowlist) in &targeted {
        // The rules that the allowlist is recorded for. A repeated target
        // adds nothing.
        let mut recorded = BTreeSet::new();
        for id in ids {
            let kind = if !base.rules.contains_key(id) {
                ConfigWarningKind::MissingTargetRuleId
            } else if disabled.contains(id.as_str()) {
                ConfigWarningKind::DisabledTargetRuleId
            } else {
                if !recorded.insert(id.as_str()) {
                    continue;
                }
                pending.push(BaseAllowlist {
                    target: id.clone(),
                    allowlist: allowlist.clone(),
                    origin: origin.clone(),
                });
                continue;
            };
            skipped.push((id.as_str(), kind));
        }
    }
    push_distinct(&skipped, origin.as_ref(), warnings);
}

/// Attaches the `targetRules` allowlists of the bases that remain after the
/// merge of every level to the rules that they name.
fn attach_base_allowlists(config: &mut CompiledConfig, pending: Vec<BaseAllowlist>) {
    for entry in pending {
        // Only `disabledRules` removes a base rule, and it also drops the
        // allowlists for the rule, so the rule is there.
        if let Some(rule) = config.rules.get_mut(&entry.target) {
            rule.allowlists.push(entry.allowlist);
        }
    }
}

/// One warning for each distinct `disabledRules` ID of `current`, which are
/// `disabled`, that names no rule of `base`. Any rule of the base counts,
/// also one that it keeps only as a helper. The IDs are read in the order
/// of the file only until the warnings are full; the others are counted
/// through the base rules.
fn unknown_disabled_rules(
    current: &CompiledConfig,
    disabled: &BTreeSet<&str>,
    base: &CompiledConfig,
    origin: Option<&Arc<ConfigOrigin>>,
    warnings: &mut WarningList,
) {
    let known = base
        .rules
        .keys()
        .filter(|id| disabled.contains(id.as_str()))
        .count();
    let unknown = disabled.len().saturating_sub(known);
    let mut seen = BTreeSet::new();
    for id in &current.extension.disabled_rules {
        if warnings.is_full() {
            break;
        }
        if !base.rules.contains_key(id.as_str()) && seen.insert(id.as_str()) {
            warnings
                .push(|| ConfigWarning::new(ConfigWarningKind::MissingDisabledRuleId, id, origin));
        }
    }
    warnings.omit(unknown.saturating_sub(seen.len()));
}

/// Warnings for the `skipReport` and `[[rules.required]]` of a rule of an
/// extending file, `skip_report` and `required`, that the merge into the
/// base rule ignores. `merged` is the merged rule, which keeps the values of
/// the base rule. `false` and an empty list are also what a rule without the
/// setting has, so only other values are ignored.
fn ignored_override_settings(
    merged: &CompiledRule,
    skip_report: bool,
    required: &[RequiredRuleSpec],
    origin: Option<&Arc<ConfigOrigin>>,
    notes: &mut MergeNotes,
    warnings: &mut WarningList,
) {
    if skip_report && !merged.skip_report {
        warnings
            .push(|| ConfigWarning::new(ConfigWarningKind::IgnoredSkipReport, &merged.id, origin));
    }
    // A new regex can drop the `buffer-v1` helpers of a built-in rule, so
    // this compares with the list that the merged rule has.
    if !required.is_empty() && required_set(required) != required_set(&merged.required) {
        for entry in required {
            if !merged.helper_ids().any(|kept| kept == entry.id) {
                notes
                    .ignored_required
                    .entry(entry.id.clone())
                    .or_insert_with(|| merged.id.clone());
            }
        }
        warnings
            .push(|| ConfigWarning::new(ConfigWarningKind::IgnoredRequired, &merged.id, origin));
    }
}

/// The `[[rules.required]]` entries of `list`, without their order.
fn required_set(list: &[RequiredRuleSpec]) -> BTreeSet<(&str, Option<i64>, Option<i64>)> {
    list.iter()
        .map(|required| {
            (
                required.id.as_str(),
                required.within_lines,
                required.within_columns,
            )
        })
        .collect()
}

/// Merges `base` into `current`, the file that extends it. Returns a
/// warning for each setting that the merge ignores: a `disabledRules` ID
/// of `current` that names no rule of `base`, `skipReport` or
/// `[[rules.required]]` on a rule of `current` that overrides a base rule,
/// and a skipped `targetRules` ID of `base` or of a deeper base.
fn merge_extension(
    current: &mut CompiledConfig,
    mut base: CompiledConfig,
    notes: &mut MergeNotes,
) -> WarningList {
    let disabled: BTreeSet<&str> = current
        .extension
        .disabled_rules
        .iter()
        .map(String::as_str)
        .collect();
    let origin = current.origin.clone().map(Arc::new);
    let mut warnings = WarningList::default();
    unknown_disabled_rules(current, &disabled, &base, origin.as_ref(), &mut warnings);
    let mut target_warnings = WarningList::default();
    record_base_allowlists(
        &mut base,
        &disabled,
        &mut notes.base_allowlists,
        &mut target_warnings,
    );
    // A base rule kept only as a helper is not listed, at any level.
    let listed: BTreeSet<String> = std::mem::take(&mut base.ordered_rule_ids)
        .into_iter()
        .collect();
    let mut disabled_rules = BTreeMap::new();
    for (id, mut base_rule) in std::mem::take(&mut base.rules) {
        if disabled.contains(id.as_str()) {
            // A helper of a disabled rule can be left with no rule that
            // needs it. That is the effect of `disabledRules`, not a mistake.
            notes
                .exempt_skip_report
                .extend(base_rule.helper_ids().map(str::to_owned));
            disabled_rules.insert(id, base_rule);
            continue;
        }
        // A disabled rule takes its reviewed overlaps with it, even when the
        // extending configuration defines a rule with the same ID.
        base_rule
            .native_replaced_by
            .retain(|keeper| !disabled.contains(keeper.as_str()));
        if let Some(current_rule) = current.rules.remove(&id) {
            if !current_rule.description.is_empty() {
                base_rule.description = current_rule.description;
            }
            if current_rule.entropy != 0.0 {
                base_rule.entropy = current_rule.entropy;
                // A Gitleaks-format entropy replaces a built-in byte predicate.
                base_rule.native_entropy = None;
            }
            if current_rule.secret_group != 0 {
                base_rule.secret_group = current_rule.secret_group;
            }
            if current_rule.regex.is_some() {
                base_rule.regex = current_rule.regex;
                base_rule.regex_matcher = current_rule.regex_matcher;
                // A Gitleaks-format regex replaces a built-in `bytes-v1` regex
                // and makes a `buffer-v1` rule a plain rule: its helpers match
                // the built-in regex, and its keywords are the merged ones.
                base_rule.native_byte_matcher = None;
                // A join reads the lines after a match of the built-in regex.
                base_rule.native_join = None;
                if base_rule.native_required.take().is_some() {
                    base_rule.required.clear();
                }
                base_rule.native_keywords = None;
            } else if let Some(native) = &mut base_rule.native_keywords {
                // Added keywords reach the native keyword check too. They are
                // already Go-lowercased.
                native.extend(current_rule.keywords.iter().map(|k| NativeKeyword::new(k)));
            }
            if current_rule.path.is_some() {
                base_rule.path = current_rule.path;
                base_rule.path_matcher = current_rule.path_matcher;
            }
            base_rule.tags.extend(current_rule.tags);
            base_rule.keywords.extend(current_rule.keywords);
            base_rule.allowlists.extend(current_rule.allowlists);
            ignored_override_settings(
                &base_rule,
                current_rule.skip_report,
                &current_rule.required,
                origin.as_ref(),
                notes,
                &mut warnings,
            );
            current.keywords.extend(base_rule.keywords.iter().cloned());
            current.rules.insert(id, base_rule);
        } else {
            if listed.contains(&id) {
                current.ordered_rule_ids.push(id.clone());
            }
            current.keywords.extend(base_rule.keywords.iter().cloned());
            current.rules.insert(id, base_rule);
        }
    }
    // A disabled rule that a kept, reporting rule needs stays as a helper
    // that does not report, so the kept rule still works. Like a helper that
    // a rule selection adds, it is not in the ordered rule IDs.
    let needed = current
        .rules
        .values()
        .filter(|rule| !rule.skip_report)
        .flat_map(CompiledRule::helper_ids)
        .filter(|id| !current.rules.contains_key(*id))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    for id in needed {
        if let Some(rule) = disabled_rules.remove(&id) {
            current.keywords.extend(rule.keywords.iter().cloned());
            current.rules.insert(id, rule.into_helper());
        }
    }
    current.allowlists.extend(base.allowlists);
    current.ordered_rule_ids.sort_unstable();
    warnings.append(target_warnings);
    warnings
}

fn without_build(version: &Version) -> Version {
    Version {
        build: BuildMetadata::EMPTY,
        ..version.clone()
    }
}

fn parse_version(value: &str) -> Result<Version, ConfigError> {
    Version::parse(value.strip_prefix('v').unwrap_or(value)).map_err(|error| {
        ConfigError::InvalidMinVersion {
            value: value.to_owned(),
            message: error.to_string(),
        }
    })
}

fn normalize_table_keys(value: &mut toml::Value) {
    match value {
        toml::Value::Table(table) => {
            let old = std::mem::take(table);
            for (key, mut value) in old {
                normalize_table_keys(&mut value);
                table.insert(key.to_ascii_lowercase(), value);
            }
        }
        toml::Value::Array(values) => {
            for value in values {
                normalize_table_keys(value);
            }
        }
        _ => {}
    }
}

fn normalize_weak_types(value: &mut toml::Value) {
    let toml::Value::Table(table) = value else {
        return;
    };
    for (key, value) in table.iter_mut() {
        match value {
            toml::Value::Table(_) => normalize_weak_types(value),
            toml::Value::Array(values) => {
                for element in values {
                    normalize_weak_types(element);
                }
            }
            _ => {}
        }
        match key.as_str() {
            "title" | "description" | "minversion" | "path" | "url" | "id" | "regex"
            | "condition" | "regextarget" => weak_string(value),
            "disabledrules" | "keywords" | "tags" | "commits" | "paths" | "regexes"
            | "stopwords" | "targetrules" => weak_string_slice(value),
            "secretgroup" | "withinlines" | "withincolumns" => weak_integer(value),
            "entropy" => weak_float(value),
            "usedefault" | "skipreport" => weak_bool(value),
            "rules" | "allowlists" | "required" => weak_struct_slice(value),
            "extend" | "allowlist" => require_weak_struct(value),
            _ => {}
        }
    }
}

fn weak_string(value: &mut toml::Value) {
    let converted = match value {
        toml::Value::Boolean(value) => Some(if *value { "1" } else { "0" }.to_owned()),
        toml::Value::Integer(value) => Some(value.to_string()),
        toml::Value::Float(value) => Some(format_weak_float(*value)),
        _ => None,
    };
    if let Some(converted) = converted {
        *value = toml::Value::String(converted);
    }
}

fn weak_string_slice(value: &mut toml::Value) {
    if matches!(value, toml::Value::Table(table) if table.is_empty()) {
        *value = toml::Value::Array(Vec::new());
        return;
    }
    if let toml::Value::String(string) = value {
        let values = if string.is_empty() {
            Vec::new()
        } else {
            string
                .split(',')
                .map(|part| toml::Value::String(part.to_owned()))
                .collect()
        };
        *value = toml::Value::Array(values);
        return;
    }
    if !matches!(value, toml::Value::Array(_)) {
        let scalar = std::mem::replace(value, toml::Value::Array(Vec::new()));
        *value = toml::Value::Array(vec![scalar]);
    }
    if let toml::Value::Array(values) = value {
        for element in values {
            weak_string(element);
        }
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "viper weak decoding truncates float64 toward zero"
)]
fn weak_integer(value: &mut toml::Value) {
    let converted = match value {
        toml::Value::Float(value) => Some(*value as i64),
        toml::Value::Boolean(value) => Some(i64::from(*value)),
        toml::Value::String(value) => parse_weak_integer(value),
        _ => None,
    };
    if let Some(converted) = converted {
        *value = toml::Value::Integer(converted);
    }
}

fn parse_weak_integer(value: &str) -> Option<i64> {
    if value.is_empty() {
        return Some(0);
    }
    let (negative, unsigned) = if let Some(rest) = value.strip_prefix('-') {
        (true, rest)
    } else {
        (false, value.strip_prefix('+').unwrap_or(value))
    };
    let (radix, digits, prefix_underscore) = if let Some(digits) = unsigned.strip_prefix("0x") {
        (16, digits, true)
    } else if let Some(digits) = unsigned.strip_prefix("0X") {
        (16, digits, true)
    } else if let Some(digits) = unsigned.strip_prefix("0o") {
        (8, digits, true)
    } else if let Some(digits) = unsigned.strip_prefix("0O") {
        (8, digits, true)
    } else if let Some(digits) = unsigned.strip_prefix("0b") {
        (2, digits, true)
    } else if let Some(digits) = unsigned.strip_prefix("0B") {
        (2, digits, true)
    } else if unsigned.starts_with('0') && unsigned.len() > 1 {
        (8, unsigned, false)
    } else {
        (10, unsigned, false)
    };
    let digits = clean_integer_digits(digits, radix, prefix_underscore)?;
    let magnitude = u64::from_str_radix(&digits, radix).ok()?;
    if negative {
        if magnitude == (1_u64 << 63) {
            Some(i64::MIN)
        } else {
            i64::try_from(magnitude).ok()?.checked_neg()
        }
    } else {
        i64::try_from(magnitude).ok()
    }
}

fn clean_integer_digits(value: &str, radix: u32, prefix_underscore: bool) -> Option<String> {
    let bytes = value.as_bytes();
    let mut cleaned = String::with_capacity(value.len());
    for (index, character) in value.char_indices() {
        if character == '_' {
            let previous_is_digit = index > 0
                && value[..index]
                    .chars()
                    .next_back()
                    .is_some_and(|candidate| candidate.is_digit(radix));
            let next_is_digit = bytes
                .get(index + 1)
                .copied()
                .map(char::from)
                .is_some_and(|candidate| candidate.is_digit(radix));
            if !(next_is_digit && (previous_is_digit || (prefix_underscore && index == 0))) {
                return None;
            }
        } else if character.is_digit(radix) {
            cleaned.push(character);
        } else {
            return None;
        }
    }
    (!cleaned.is_empty()).then_some(cleaned)
}

#[expect(
    clippy::cast_precision_loss,
    reason = "viper weak decoding converts signed integers to float64"
)]
fn weak_float(value: &mut toml::Value) {
    let converted = match value {
        toml::Value::Float(value) if value.is_nan() => Some(go_nan()),
        toml::Value::Integer(value) => Some(*value as f64),
        toml::Value::Boolean(value) => Some(if *value { 1.0 } else { 0.0 }),
        toml::Value::String(value) => parse_weak_float(value),
        _ => None,
    };
    if let Some(converted) = converted {
        *value = toml::Value::Float(converted);
    }
}

fn parse_weak_float(value: &str) -> Option<f64> {
    if value.is_empty() {
        return Some(0.0);
    }
    let (negative, signed, unsigned) = if let Some(rest) = value.strip_prefix('-') {
        (true, true, rest)
    } else if let Some(rest) = value.strip_prefix('+') {
        (false, true, rest)
    } else {
        (false, false, value)
    };
    match unsigned.to_ascii_lowercase().as_str() {
        "nan" => return (!signed).then_some(go_nan()),
        "inf" | "infinity" => {
            return Some(if negative {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            });
        }
        _ => {}
    }

    let parsed = if unsigned.starts_with("0x") || unsigned.starts_with("0X") {
        parse_hex_float(unsigned)?
    } else {
        parse_go_decimal_float(unsigned)?
    };
    let parsed = if negative { -parsed } else { parsed };
    if parsed.is_infinite() {
        None
    } else {
        Some(parsed)
    }
}

// Adapted from `readFloat` in Go's strconv package (BSD-3-Clause); see
// NOTICE.
fn parse_hex_float(value: &str) -> Option<f64> {
    fn consume_digit(
        digit: u32,
        significand: &mut u64,
        significant_digits: &mut i64,
        stored_digits: &mut i64,
        binary_point: &mut i64,
        truncated: &mut bool,
    ) {
        if digit == 0 && *significant_digits == 0 {
            *binary_point = binary_point.saturating_sub(1);
            return;
        }
        *significant_digits = significant_digits.saturating_add(1);
        if *stored_digits < 16 {
            *significand = significand.wrapping_mul(16).wrapping_add(u64::from(digit));
            *stored_digits += 1;
        } else if digit != 0 {
            *truncated = true;
        }
    }

    let unsigned = value.get(2..)?;
    let (mantissa, exponent) = unsigned.split_once(['p', 'P'])?;
    if exponent.contains(['p', 'P']) {
        return None;
    }
    let mantissa = clean_float_underscores(mantissa, 16, true)?;
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((&mantissa, ""));
    if integer.is_empty() && fraction.is_empty() {
        return None;
    }
    let explicit_exponent = parse_capped_go_exponent(exponent)?;
    let mut significand = 0_u64;
    let mut significant_digits = 0_i64;
    let mut stored_digits = 0_i64;
    let mut binary_point = 0_i64;
    let mut truncated = false;

    for digit in integer.chars() {
        consume_digit(
            digit.to_digit(16)?,
            &mut significand,
            &mut significant_digits,
            &mut stored_digits,
            &mut binary_point,
            &mut truncated,
        );
    }
    if mantissa.contains('.') {
        binary_point = significant_digits;
    }
    for digit in fraction.chars() {
        consume_digit(
            digit.to_digit(16)?,
            &mut significand,
            &mut significant_digits,
            &mut stored_digits,
            &mut binary_point,
            &mut truncated,
        );
    }
    if !mantissa.contains('.') {
        binary_point = significant_digits;
    }
    binary_point = binary_point
        .saturating_mul(4)
        .saturating_add(explicit_exponent);
    stored_digits = stored_digits.saturating_mul(4);
    let exponent = if significand == 0 {
        0
    } else {
        binary_point.saturating_sub(stored_digits)
    };
    go_atof_hex(significand, exponent, truncated)
}

fn parse_capped_go_exponent(value: &str) -> Option<i64> {
    let (negative, unsigned) = if let Some(rest) = value.strip_prefix('-') {
        (true, rest)
    } else {
        (false, value.strip_prefix('+').unwrap_or(value))
    };
    let digits = clean_integer_digits(unsigned, 10, false)?;
    let mut exponent = 0_i64;
    for digit in digits.bytes() {
        if exponent < 10_000 {
            exponent = exponent * 10 + i64::from(digit - b'0');
        }
    }
    Some(if negative { -exponent } else { exponent })
}

fn parse_go_decimal_float(value: &str) -> Option<f64> {
    let cleaned = clean_float_underscores(value, 10, false)?;
    let (mantissa, explicit_exponent) = match cleaned.find(['e', 'E']) {
        Some(index) => {
            let mantissa = &cleaned[..index];
            let exponent = &cleaned[index + 1..];
            if exponent.contains(['e', 'E']) {
                return None;
            }
            (mantissa, parse_capped_go_exponent(exponent)?)
        }
        None => (cleaned.as_str(), 0),
    };
    // Go's grammar: decimal digits with at most one point, and at least one
    // digit.
    let mut saw_dot = false;
    let mut saw_digit = false;
    for byte in mantissa.bytes() {
        match byte {
            b'.' if !saw_dot => saw_dot = true,
            b'0'..=b'9' => saw_digit = true,
            _ => return None,
        }
    }
    if !saw_digit {
        return None;
    }
    // `str::parse` rounds correctly for any number of digits.
    let parsed = format!("{mantissa}e{explicit_exponent}")
        .parse::<f64>()
        .ok()?;
    (!parsed.is_infinite()).then_some(parsed)
}

// Adapted from `atofHex` in Go's strconv package (BSD-3-Clause); see
// NOTICE.
fn go_atof_hex(mut significand: u64, mut exponent: i64, truncated: bool) -> Option<f64> {
    const MANTISSA_BITS: u32 = 52;
    const BIAS: i64 = -1023;
    const MIN_EXPONENT: i64 = BIAS + 1;
    const MAX_EXPONENT: i64 = (1_i64 << 11) + BIAS - 2;

    exponent = exponent.saturating_add(i64::from(MANTISSA_BITS));
    while significand != 0 && significand >> (MANTISSA_BITS + 2) == 0 {
        significand <<= 1;
        exponent = exponent.saturating_sub(1);
    }
    if truncated {
        significand |= 1;
    }
    while significand >> (1 + MANTISSA_BITS + 2) != 0 {
        significand = (significand >> 1) | (significand & 1);
        exponent = exponent.saturating_add(1);
    }
    while significand > 1 && exponent < MIN_EXPONENT - 2 {
        significand = (significand >> 1) | (significand & 1);
        exponent = exponent.saturating_add(1);
    }

    let mut round = significand & 3;
    significand >>= 2;
    round |= significand & 1;
    exponent = exponent.saturating_add(2);
    if round == 3 {
        significand += 1;
        if significand == 1 << (1 + MANTISSA_BITS) {
            significand >>= 1;
            exponent = exponent.saturating_add(1);
        }
    }
    if significand >> MANTISSA_BITS == 0 {
        exponent = BIAS;
    }
    if exponent > MAX_EXPONENT {
        return None;
    }
    let fraction = significand & ((1 << MANTISSA_BITS) - 1);
    let exponent_bits = u64::try_from(exponent - BIAS).ok()? & ((1 << 11) - 1);
    Some(f64::from_bits(fraction | (exponent_bits << MANTISSA_BITS)))
}

fn clean_float_underscores(
    value: &str,
    radix: u32,
    allow_prefix_underscore: bool,
) -> Option<String> {
    let mut cleaned = String::with_capacity(value.len());
    let characters = value.chars().collect::<Vec<_>>();
    for (index, character) in characters.iter().copied().enumerate() {
        if character == '_' {
            let previous_is_digit = index > 0 && characters[index - 1].is_digit(radix);
            let next_is_digit = characters
                .get(index + 1)
                .is_some_and(|candidate| candidate.is_digit(radix));
            if !(next_is_digit && (previous_is_digit || (allow_prefix_underscore && index == 0))) {
                return None;
            }
        } else {
            cleaned.push(character);
        }
    }
    Some(cleaned)
}

fn go_nan() -> f64 {
    f64::from_bits(0x7ff8_0000_0000_0001)
}

fn format_weak_float(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else if value == f64::INFINITY {
        "+Inf".to_owned()
    } else if value == f64::NEG_INFINITY {
        "-Inf".to_owned()
    } else {
        value.to_string()
    }
}

fn weak_bool(value: &mut toml::Value) {
    let converted = match value {
        toml::Value::Integer(value) => Some(*value != 0),
        toml::Value::Float(value) => Some(*value != 0.0),
        toml::Value::String(value) if value.is_empty() => Some(false),
        toml::Value::String(value) => match value.as_str() {
            "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
            "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
            _ => None,
        },
        _ => None,
    };
    if let Some(converted) = converted {
        *value = toml::Value::Boolean(converted);
    }
}

fn weak_struct_slice(value: &mut toml::Value) {
    if let toml::Value::Table(table) = value {
        *value = if table.is_empty() {
            toml::Value::Array(Vec::new())
        } else {
            toml::Value::Array(vec![toml::Value::Table(std::mem::take(table))])
        };
    }
}

fn require_weak_struct(value: &mut toml::Value) {
    if matches!(value, toml::Value::Array(_)) {
        // Serde permits sequences for structs and an empty sequence can therefore
        // become a default-valued struct. Viper's weak decoder requires a map for
        // these singular struct destinations, so force the ordinary type error.
        *value = toml::Value::Boolean(false);
    }
}

fn display_origin(origin: Option<&ConfigOrigin>) -> String {
    origin.map_or_else(|| "<memory>".to_owned(), ToString::to_string)
}

fn origin_suffix(origin: Option<&ConfigOrigin>) -> String {
    origin
        .map(|origin| format!(" at {origin}"))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{
        ConfigError, ConfigLoader, ConfigOrigin, ConfigResolver, FileSystemResolver,
        MAX_CONFIG_FILE_BYTES, normalize_virtual_path, parse_weak_float, parse_weak_integer,
        virtual_path_is_absolute,
    };
    use crate::regex::GoRegex;

    #[test]
    fn file_system_resolver_reads_at_most_16_mib() {
        let directory = std::env::temp_dir().join(format!(
            "rustleaks-core-config-cap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let limit = usize::try_from(MAX_CONFIG_FILE_BYTES).unwrap();
        assert_eq!(limit, 16 * 1024 * 1024);
        let mut contents = b"title = 'at limit'\n".to_vec();
        contents.resize(limit, b'#');
        std::fs::write(directory.join("at.toml"), &contents).unwrap();
        contents.push(b'#');
        std::fs::write(directory.join("over.toml"), &contents).unwrap();
        std::fs::write(directory.join("invalid.toml"), b"title = '\xff'\n").unwrap();

        let resolver = FileSystemResolver::with_base_directory(&directory);
        let at = resolver.resolve(None, "at.toml").unwrap();
        assert_eq!(at.contents().len(), limit);
        assert_eq!(at.origin(), &ConfigOrigin::path(directory.join("at.toml")));
        let over = resolver.resolve(None, "over.toml").unwrap_err();
        assert_eq!(over.path(), "over.toml");
        assert_eq!(over.io_kind(), Some(std::io::ErrorKind::InvalidData));
        assert_eq!(
            over.to_string(),
            "unable to resolve config path 'over.toml' from <memory>: \
             configuration file is larger than the 16 MiB limit"
        );
        // Invalid UTF-8 keeps the message of `fs::read_to_string`.
        let invalid = resolver.resolve(None, "invalid.toml").unwrap_err();
        let standard = std::fs::read_to_string(directory.join("invalid.toml")).unwrap_err();
        assert_eq!(standard.to_string(), "stream did not contain valid UTF-8");
        assert_eq!(
            invalid.to_string(),
            "unable to resolve config path 'invalid.toml' from <memory>: \
             stream did not contain valid UTF-8"
        );
        assert_eq!(invalid.io_kind(), Some(std::io::ErrorKind::InvalidData));
        let missing = resolver.resolve(None, "missing.toml").unwrap_err();
        assert_eq!(missing.io_kind(), Some(std::io::ErrorKind::NotFound));
        assert_eq!(
            super::NoIoResolver
                .resolve(None, "at.toml")
                .unwrap_err()
                .io_kind(),
            None
        );

        let loader = ConfigLoader::new().with_resolver(resolver);
        let origin = Some(ConfigOrigin::path(directory.join("root.toml")));
        let error = loader
            .load_toml_at("[extend]\npath = 'over.toml'\n", origin.clone())
            .unwrap_err();
        assert!(matches!(error, ConfigError::Resolve(_)), "{error:?}");
        loader
            .load_toml_at("[extend]\npath = 'at.toml'\n", origin)
            .unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn go_regex_validation_counts_go_groups() {
        assert_eq!(GoRegex::validate(r"(?:x)(a)(?P<n>b)(?i:c)").unwrap(), 2);
        assert_eq!(GoRegex::validate(r"a{01}").unwrap(), 0);
        assert!(GoRegex::validate(r"\p{Age:3.0}").is_err());
        assert!(GoRegex::validate("(").is_err());
        assert!(GoRegex::validate("[abc").is_err());
    }

    #[test]
    fn weak_numeric_boundaries_follow_strconv() {
        assert_eq!(parse_weak_integer("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse_weak_integer("9223372036854775807"), Some(i64::MAX));
        assert_eq!(parse_weak_integer("9223372036854775808"), None);
        assert_eq!(parse_weak_integer("0x_2"), Some(2));
        assert_eq!(parse_weak_integer("1__2"), None);

        assert_eq!(parse_weak_float("1e999"), None);
        assert_eq!(parse_weak_float("1e-999"), Some(0.0));
        // 10^801 * 10^-801 is exactly one.
        let long_one = format!("1{}e-801", "0".repeat(801));
        assert_eq!(
            parse_weak_float(&long_one).unwrap().to_bits(),
            1.0_f64.to_bits()
        );
        // 1 + 2^-53 lies halfway between one and the next binary64 value, so
        // it rounds to even, which is one. A nonzero digit after more than
        // 800 significant digits puts it above halfway, so it rounds up.
        let halfway = "1.00000000000000011102230246251565404236316680908203125";
        assert_eq!(
            parse_weak_float(halfway).unwrap().to_bits(),
            1.0_f64.to_bits()
        );
        let above_halfway = format!("{halfway}{}1", "0".repeat(800));
        assert_eq!(
            parse_weak_float(&above_halfway).unwrap().to_bits(),
            0x3ff0_0000_0000_0001
        );
        let certified_decimal = format!("{}e-800", "1".repeat(801));
        assert_eq!(
            parse_weak_float(&certified_decimal).unwrap().to_bits(),
            0x3ff1_c71c_71c7_1c72
        );
        assert_eq!(parse_weak_float("0x1p2"), Some(4.0));
        assert_eq!(parse_weak_float("0x1p-1074").unwrap().to_bits(), 1);
        assert_eq!(
            parse_weak_float("0x1.0000000000000800000000000001p0")
                .unwrap()
                .to_bits(),
            0x3ff0_0000_0000_0001
        );
        assert_eq!(parse_weak_float("0x0p999999999999999999999999"), Some(0.0));
        let capped_overflow = format!("0x1{}p-100000", "0".repeat(25_000));
        assert_eq!(parse_weak_float(&capped_overflow), None);
        let capped_underflow = format!("0x0.{}1p100000", "0".repeat(24_999));
        assert_eq!(parse_weak_float(&capped_underflow), Some(0.0));
        let long_negative_zero = format!("-0{}e100000", "0".repeat(200_000));
        assert_eq!(
            parse_weak_float(&long_negative_zero).unwrap().to_bits(),
            (-0.0_f64).to_bits()
        );
        assert_eq!(parse_weak_float("+inf"), Some(f64::INFINITY));
        assert_eq!(parse_weak_float("-Infinity"), Some(f64::NEG_INFINITY));
        assert_eq!(
            parse_weak_float("NaN").unwrap().to_bits(),
            0x7ff8_0000_0000_0001
        );
        assert!(parse_weak_float("-NaN").is_none());
    }

    #[test]
    fn virtual_paths_are_host_independent_and_preserve_parents() {
        assert_eq!(
            normalize_virtual_path(r"dir\sub\..\base.toml"),
            "dir/base.toml"
        );
        assert_eq!(
            normalize_virtual_path("../dir/../base.toml"),
            "../base.toml"
        );
        assert_eq!(normalize_virtual_path("../../base.toml"), "../../base.toml");
        assert_eq!(normalize_virtual_path("/../../base.toml"), "/base.toml");
        assert_eq!(normalize_virtual_path("1:/base.toml"), "1:/base.toml");
        assert!(!virtual_path_is_absolute("_:/base.toml"));
        assert!(virtual_path_is_absolute("C:/base.toml"));
        assert_eq!(
            normalize_virtual_path(r"\\server\share\dir\..\base.toml"),
            "//server/share/base.toml"
        );
    }
}
