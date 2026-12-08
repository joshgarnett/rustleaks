//! Checks that reject configuration values that load but turn detection off
//! without a sign, such as an unknown key or a duplicate rule ID.
//!
//! Each check is its own function with its own [`ConfigError`] kind. They
//! run on configuration text and [`RawConfig`] values that callers give the
//! loader, never on the built-in rules.

use std::collections::{BTreeMap, BTreeSet};

use crate::regex::GoRegex;

use super::compiled::{CompiledAllowlist, CompiledRule};
use super::loader::BaseAllowlist;
use super::loader::ConfigError;
use super::raw::{AllowlistSpec, Condition, RawConfig, RequiredRuleSpec};
use super::warning::WarningList;

/// The keys of each table, in their documented spelling. They are the keys
/// that Gitleaks reads at commit b58d3f1, and the keys that Rustleaks
/// documents.
const TOP_LEVEL_KEYS: &[&str] = &[
    "title",
    "description",
    "minVersion",
    "extend",
    "rules",
    "allowlist",
    "allowlists",
    // The JSON Schema of editors, as in the SchemaStore schema for Gitleaks
    // configurations. The loader ignores it.
    "$schema",
];
const EXTEND_KEYS: &[&str] = &["path", "url", "useDefault", "disabledRules"];
const RULE_KEYS: &[&str] = &[
    "id",
    "description",
    "path",
    "regex",
    "secretGroup",
    "entropy",
    "keywords",
    "tags",
    "allowlist",
    "allowlists",
    "required",
    "skipReport",
];
const ALLOWLIST_KEYS: &[&str] = &[
    "description",
    "condition",
    "commits",
    "paths",
    "regexTarget",
    "regexes",
    "stopwords",
];
const GLOBAL_ALLOWLIST_KEYS: &[&str] = &[
    "description",
    "condition",
    "commits",
    "paths",
    "regexTarget",
    "regexes",
    "stopwords",
    "targetRules",
];
const REQUIRED_KEYS: &[&str] = &["id", "withinLines", "withinColumns"];

/// A table of the configuration format.
#[derive(Clone, Copy)]
enum Table {
    Top,
    Extend,
    Rule,
    RuleAllowlist,
    GlobalAllowlist,
    Required,
}

/// A fixed hint for a key that people use in the wrong place or from another
/// tool.
enum Hint {
    /// The key to use instead.
    Key(&'static str),
    /// What to do instead.
    Note(&'static str),
}

impl Table {
    fn keys(self) -> &'static [&'static str] {
        match self {
            Self::Top => TOP_LEVEL_KEYS,
            Self::Extend => EXTEND_KEYS,
            Self::Rule => RULE_KEYS,
            Self::RuleAllowlist => ALLOWLIST_KEYS,
            Self::GlobalAllowlist => GLOBAL_ALLOWLIST_KEYS,
            Self::Required => REQUIRED_KEYS,
        }
    }

    /// The fixed hint for `key`, compared without ASCII case.
    fn hint(self, key: &str) -> Option<Hint> {
        let key = key.to_ascii_lowercase();
        Some(match (self, key.as_str()) {
            (Self::Top, "disabledrules") => Hint::Note("it belongs in [extend]"),
            (Self::Top | Self::Rule, "whitelist") => Hint::Key("allowlist"),
            (Self::Top | Self::Rule, "whitelists") => Hint::Key("allowlists"),
            (Self::GlobalAllowlist, "rules" | "targets") => Hint::Key("targetRules"),
            (Self::RuleAllowlist, "rules" | "targets" | "targetrules") => {
                Hint::Note("targetRules belongs in [[allowlists]]")
            }
            (Self::RuleAllowlist | Self::GlobalAllowlist, "matchcondition") => {
                Hint::Key("condition")
            }
            (Self::RuleAllowlist | Self::GlobalAllowlist, "files" | "file") => Hint::Key("paths"),
            (Self::Rule, "files" | "file") => Hint::Key("path"),
            (Self::Rule, "stopwords") => Hint::Note("it belongs in [[rules.allowlists]]"),
            (Self::Rule, "requires") => Hint::Key("required"),
            (Self::Rule, "enabled" | "disabled") => {
                Hint::Note("to turn a rule off, remove it or list its ID in [extend] disabledRules")
            }
            _ => return None,
        })
    }
}

/// Longest key, in characters, for which a similar known key is looked for.
const MAX_SUGGESTED_KEY_CHARS: usize = 64;

/// How a key relates to the keys of its table.
enum KeyMatch {
    /// The key, ignoring ASCII case. The loader reads its value.
    Known(&'static str),
    /// The key with a Kelvin sign for `k`, a long s for `s` or a capital I
    /// with a dot for `i`. Gitleaks reads these spellings as the key, through
    /// Go lowercasing and case folding. The loader loads them and ignores
    /// their values.
    Ignored,
    /// No key of the table.
    Unknown,
}

fn match_key(key: &str, known: &[&'static str]) -> KeyMatch {
    if let Some(name) = known.iter().find(|name| name.eq_ignore_ascii_case(key)) {
        KeyMatch::Known(name)
    } else if known.iter().any(|name| go_folds_to(key, name)) {
        KeyMatch::Ignored
    } else {
        KeyMatch::Unknown
    }
}

/// Whether `key` equals the ASCII `name` as Gitleaks compares keys: viper
/// lowercases them with Go's `strings.ToLower`, which maps the Kelvin sign
/// to `k` and the capital I with a dot to `i`, and mapstructure compares the
/// result with Go's case folding, which matches the long s with `s`.
fn go_folds_to(key: &str, name: &str) -> bool {
    let mut characters = key.chars();
    for expected in name.chars() {
        let folded = match characters.next() {
            Some('\u{212A}') => 'k',
            Some('\u{017F}') => 's',
            Some('\u{0130}') => 'i',
            Some(character) => character.to_ascii_lowercase(),
            None => return false,
        };
        if folded != expected.to_ascii_lowercase() {
            return false;
        }
    }
    characters.next().is_none()
}

/// Rejects a key that no table of the configuration format has.
///
/// `document` is the parsed TOML before the loader lowercases its keys, so
/// the error quotes the key as written.
pub(super) fn check_keys(document: &toml::Value) -> Result<(), ConfigError> {
    let Some(table) = document.as_table() else {
        return Ok(());
    };
    for (key, value) in table {
        match match_key(key, TOP_LEVEL_KEYS) {
            KeyMatch::Unknown => return Err(unknown_key("config", key, Table::Top)),
            KeyMatch::Known("extend") => check_table(value, "[extend]", Table::Extend)?,
            KeyMatch::Known("rules") => {
                for (index, rule) in tables(value).enumerate() {
                    check_rule_keys(rule, index)?;
                }
            }
            KeyMatch::Known("allowlist") => {
                check_table(value, "[allowlist]", Table::GlobalAllowlist)?;
            }
            KeyMatch::Known("allowlists") => {
                for allowlist in tables(value) {
                    check_table(allowlist, "[[allowlists]]", Table::GlobalAllowlist)?;
                }
            }
            KeyMatch::Known(_) | KeyMatch::Ignored => {}
        }
    }
    Ok(())
}

fn check_rule_keys(rule: &toml::Value, index: usize) -> Result<(), ConfigError> {
    let Some(table) = rule.as_table() else {
        return Ok(());
    };
    let id = table
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("id"))
        .and_then(|(_, id)| match id {
            toml::Value::String(id) if !id.trim().is_empty() => Some(id.clone()),
            toml::Value::Integer(id) => Some(id.to_string()),
            _ => None,
        });
    let (scope, prefix) = if let Some(id) = id {
        (format!("{id}: [[rules]]"), format!("{id}: "))
    } else {
        let entry = format!("[[rules]] entry {}", index + 1);
        (entry.clone(), format!("{entry}: "))
    };
    for (key, value) in table {
        match match_key(key, RULE_KEYS) {
            KeyMatch::Unknown => return Err(unknown_key(&scope, key, Table::Rule)),
            KeyMatch::Known("allowlist") => {
                let scope = format!("{prefix}[rules.allowlist]");
                check_table(value, &scope, Table::RuleAllowlist)?;
            }
            KeyMatch::Known("allowlists") => {
                let scope = format!("{prefix}[[rules.allowlists]]");
                for allowlist in tables(value) {
                    check_table(allowlist, &scope, Table::RuleAllowlist)?;
                }
            }
            KeyMatch::Known("required") => {
                let scope = format!("{prefix}[[rules.required]]");
                for required in tables(value) {
                    check_table(required, &scope, Table::Required)?;
                }
            }
            KeyMatch::Known(_) | KeyMatch::Ignored => {}
        }
    }
    Ok(())
}

fn check_table(value: &toml::Value, scope: &str, kind: Table) -> Result<(), ConfigError> {
    let Some(table) = value.as_table() else {
        return Ok(());
    };
    for key in table.keys() {
        if matches!(match_key(key, kind.keys()), KeyMatch::Unknown) {
            return Err(unknown_key(scope, key, kind));
        }
    }
    Ok(())
}

/// The tables of an array of tables. A single table stands for an array of
/// one, as the loader reads it.
fn tables(value: &toml::Value) -> impl Iterator<Item = &toml::Value> {
    let values = match value {
        toml::Value::Array(values) => values.as_slice(),
        value => std::slice::from_ref(value),
    };
    values.iter().filter(|value| value.is_table())
}

fn unknown_key(scope: &str, key: &str, kind: Table) -> ConfigError {
    let (suggestion, note) = match kind.hint(key) {
        Some(Hint::Key(suggestion)) => (Some(suggestion), None),
        Some(Hint::Note(note)) => (None, Some(note)),
        None => (suggest_key(key, kind.keys()), None),
    };
    ConfigError::UnknownKey {
        scope: scope.to_owned(),
        key: key.to_owned(),
        suggestion: suggestion.map(str::to_owned),
        note: note.map(str::to_owned),
    }
}

/// A known key that `key` was probably meant to be: the same key in another
/// case, with `_`, `-` or spaces, in the singular or plural, or with one or
/// two letters wrong.
fn suggest_key(key: &str, known: &[&'static str]) -> Option<&'static str> {
    if key.chars().count() > MAX_SUGGESTED_KEY_CHARS {
        return None;
    }
    if let Some(name) = known.iter().find(|name| {
        key.to_lowercase() == name.to_lowercase() || key.to_uppercase() == name.to_uppercase()
    }) {
        return Some(name);
    }
    let plain = key
        .to_lowercase()
        .chars()
        .filter(|character| !matches!(character, '_' | '-' | ' ' | '.'))
        .collect::<String>();
    if let Some(name) = known.iter().find(|name| name.eq_ignore_ascii_case(&plain)) {
        return Some(name);
    }
    if let Some(name) = known.iter().find(|name| {
        let name = name.to_ascii_lowercase();
        [format!("{plain}s"), format!("{plain}es")].contains(&name)
            || [format!("{name}s"), format!("{name}es")].contains(&plain)
    }) {
        return Some(name);
    }
    let mut best: Option<(usize, &'static str)> = None;
    for name in known {
        let distance = edit_distance(&plain, &name.to_ascii_lowercase());
        if distance <= name.len() / 3 && best.is_none_or(|(least, _)| distance < least) {
            best = Some((distance, name));
        }
    }
    best.map(|(_, name)| name)
}

/// Levenshtein distance in characters.
fn edit_distance(left: &str, right: &str) -> usize {
    let right = right.chars().collect::<Vec<_>>();
    let mut previous = (0..=right.len()).collect::<Vec<_>>();
    let mut current = vec![0; right.len() + 1];
    for (row, left_character) in left.chars().enumerate() {
        current[0] = row + 1;
        for (column, right_character) in right.iter().enumerate() {
            let substitution = previous[column] + usize::from(left_character != *right_character);
            current[column + 1] = substitution
                .min(previous[column + 1] + 1)
                .min(current[column] + 1);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[right.len()]
}

/// Rejects two or more `[[rules]]` tables with the same ID in one
/// configuration. Without the check, the last table replaces the others.
///
/// The error names the first such ID in rule order. A blank ID is left to
/// [`ConfigError::EmptyRuleId`].
pub(super) fn check_duplicate_rule_ids(raw: &RawConfig) -> Result<(), ConfigError> {
    let mut counts = BTreeMap::<&str, usize>::new();
    for rule in &raw.rules {
        if !rule.id.trim().is_empty() {
            *counts.entry(rule.id.as_str()).or_default() += 1;
        }
    }
    for rule in &raw.rules {
        if let Some(&count) = counts.get(rule.id.as_str()).filter(|count| **count > 1) {
            return Err(ConfigError::DuplicateRuleId {
                rule_id: rule.id.clone(),
                count,
            });
        }
    }
    Ok(())
}

/// A value of one configuration file that would turn detection off. The
/// loader records these for each file and checks them on the rules after
/// the merge of `[extend]` bases, so that a base value that the extending
/// file turns off with `disabledRules` or replaces does not fail.
pub(super) struct Candidate {
    /// The number of `[extend]` levels between the file and the top.
    depth: usize,
    /// The rule with the value, or `None` for a global allowlist.
    rule_id: Option<String>,
    value: Value,
    error: ConfigError,
}

enum Value {
    EmptyKeywords,
    Entropy(f64),
    Distance {
        required_id: String,
        field: &'static str,
        value: i64,
    },
    /// An allowlist that hides every finding that it is checked against,
    /// with the `targetRules` of a global allowlist.
    Allowlist {
        dead: DeadAllowlist,
        targets: Vec<String>,
    },
}

/// The parts of an allowlist that decide whether it hides every finding
/// that it is checked against. They come from an allowlist of a file, or
/// from one that a rule has after the merge; see [`DeadAllowlist::of`].
struct Criteria<'a> {
    and: bool,
    /// Whether it has `commits` or `stopwords`. Neither matches everything.
    has_commits_or_stopwords: bool,
    paths: &'a [String],
    regexes: &'a [String],
}

impl<'a> From<&'a AllowlistSpec> for Criteria<'a> {
    fn from(allowlist: &'a AllowlistSpec) -> Self {
        Self {
            and: matches!(allowlist.condition, Condition::And),
            has_commits_or_stopwords: !(allowlist.commits.is_empty()
                && allowlist.stop_words.is_empty()),
            paths: &allowlist.paths,
            regexes: &allowlist.regexes,
        }
    }
}

impl<'a> From<&'a CompiledAllowlist> for Criteria<'a> {
    fn from(allowlist: &'a CompiledAllowlist) -> Self {
        Self {
            and: matches!(allowlist.condition, Condition::And),
            has_commits_or_stopwords: !(allowlist.commits.is_empty()
                && allowlist.stop_words.is_empty()),
            paths: &allowlist.paths,
            regexes: &allowlist.regexes,
        }
    }
}

/// What makes an allowlist hide every finding that it is checked against.
struct DeadAllowlist {
    /// The field, `path` or `regex`, and the pattern that the error names.
    field: &'static str,
    pattern: String,
    /// Whether the allowlist also hides the findings of a rule without a
    /// regex. Such a rule reports the file, and only `commits` and `paths`
    /// are checked against its findings. So `paths` must have a pattern
    /// that matches everything, and under AND the allowlist must have no
    /// `regexes`, which no such finding matches.
    hides_file_findings: bool,
}

impl DeadAllowlist {
    /// Returns what makes `allowlist` hide every finding that it is checked
    /// against, or `None` when a finding can pass it. The allowlist is one
    /// of a file, or one that a rule has after the merge.
    ///
    /// Under OR, one `paths` or `regexes` pattern that matches every input
    /// is enough; see [`GoRegex::matches_every_input`]. Under AND, the
    /// allowlist matches only when each criterion that it has matches, and
    /// commits and stopwords never match everything.
    fn of<'a>(allowlist: impl Into<Criteria<'a>>) -> Option<Self> {
        let criteria = allowlist.into();
        let everything = |patterns: &[String]| {
            patterns
                .iter()
                .find(|pattern| GoRegex::matches_every_input(pattern))
                .cloned()
        };
        let paths = everything(criteria.paths);
        let regexes = everything(criteria.regexes);
        if criteria.and
            && (criteria.has_commits_or_stopwords
                || (paths.is_none() && !criteria.paths.is_empty())
                || (regexes.is_none() && !criteria.regexes.is_empty()))
        {
            return None;
        }
        let hides_file_findings = paths.is_some() && (!criteria.and || criteria.regexes.is_empty());
        let (field, pattern) = paths
            .map(|pattern| ("path", pattern))
            .or_else(|| regexes.map(|pattern| ("regex", pattern)))?;
        Some(Self {
            field,
            pattern,
            hides_file_findings,
        })
    }

    fn error(&self, scope: &str) -> ConfigError {
        ConfigError::AllowlistMatchesEverything {
            scope: scope.to_owned(),
            field: self.field,
            pattern: self.pattern.clone(),
        }
    }

    /// Whether the allowlist hides every finding of `rule`.
    fn hides_everything_of(&self, rule: &CompiledRule) -> bool {
        has_regex(rule) || self.hides_file_findings
    }

    /// Whether `rule` has, after the merge, an allowlist with the pattern
    /// that hides every finding of the rule.
    ///
    /// The allowlists on the merged rule decide, not the allowlist that the
    /// file has. An extending file can turn the base rule off and define
    /// its own rule with the same ID. That rule lacks the base allowlist,
    /// but one of its own allowlists can hold the same pattern beside a
    /// criterion that can fail.
    fn is_in_effect_on(&self, rule: &CompiledRule) -> bool {
        rule.allowlists.iter().any(|allowlist| {
            let patterns = if self.field == "path" {
                &allowlist.paths
            } else {
                &allowlist.regexes
            };
            patterns.contains(&self.pattern)
                && Self::of(allowlist).is_some_and(|dead| dead.hides_everything_of(rule))
        })
    }
}

/// Whether `rule` matches content. A rule without a regex reports the file.
fn has_regex(rule: &CompiledRule) -> bool {
    rule.regex.is_some() || rule.native_byte_matcher.is_some()
}

impl Candidate {
    /// Whether the value is in effect in the merged `rules`.
    fn survives(&self, rules: &BTreeMap<String, CompiledRule>) -> bool {
        let Some(rule_id) = &self.rule_id else {
            return self.global_allowlist_survives(rules);
        };
        // A rule turned off with `disabledRules` is gone.
        let Some(rule) = rules.get(rule_id) else {
            return false;
        };
        // A rule without a regex reports the file. It has no entropy check
        // and does not enforce `[[rules.required]]`.
        let has_regex = has_regex(rule);
        match &self.value {
            Value::EmptyKeywords => {
                !rule.keywords.is_empty() && rule.keywords.iter().all(String::is_empty)
            }
            Value::Entropy(value) => has_regex && rule.entropy.to_bits() == value.to_bits(),
            Value::Distance {
                required_id,
                field,
                value,
            } => {
                has_regex
                    && rule.required.iter().any(|required| {
                        required.id == *required_id
                            && checked_distances(required)
                                .into_iter()
                                .any(|(name, distance)| name == *field && distance == Some(*value))
                    })
            }
            Value::Allowlist { dead, .. } => dead.is_in_effect_on(rule),
        }
    }

    /// Whether a global allowlist is in effect: whether it hides every
    /// finding of a merged rule that it applies to.
    ///
    /// Without `targetRules` it applies to every rule, from a file at any
    /// depth, because the merge keeps such allowlists of a base. With
    /// `targetRules` it applies to the rules that it names. The loader
    /// attaches such an allowlist of the top file to the merged rules after
    /// this check, so every named rule that remains counts. It attaches one
    /// of a base before this check, except to a rule that a file above the
    /// base turns off. A rule that remains with the same ID can then be a
    /// helper or a rule of another file without it, so the allowlists that
    /// the merged rule has decide, as for an allowlist of a rule.
    fn global_allowlist_survives(&self, rules: &BTreeMap<String, CompiledRule>) -> bool {
        let Value::Allowlist { dead, targets } = &self.value else {
            return true;
        };
        if targets.is_empty() {
            return rules.values().any(|rule| dead.hides_everything_of(rule));
        }
        let mut named = targets.iter().filter_map(|target| rules.get(target));
        if self.depth == 0 {
            named.any(|rule| dead.hides_everything_of(rule))
        } else {
            named.any(|rule| dead.is_in_effect_on(rule))
        }
    }

    /// The error, wrapped once for each `[extend]` level.
    fn into_error(self) -> ConfigError {
        (0..self.depth).fold(self.error, |error, _| {
            ConfigError::Extended(Box::new(error))
        })
    }
}

/// The values of `raw`, a file `depth` levels below the top, that would turn
/// detection off, in the order of the checks below.
pub(super) fn value_candidates(raw: &RawConfig, depth: usize) -> Vec<Candidate> {
    let mut found = Vec::new();
    empty_keywords(raw, depth, &mut found);
    negative_distances(raw, depth, &mut found);
    unreachable_entropy(raw, depth, &mut found);
    allowlists_that_match_everything(raw, depth, &mut found);
    found
}

/// Returns the error of the first candidate whose value is in effect in the
/// merged `rules`.
pub(super) fn check_candidates(
    rules: &BTreeMap<String, CompiledRule>,
    candidates: Vec<Candidate>,
) -> Result<(), ConfigError> {
    match candidates
        .into_iter()
        .find(|candidate| candidate.survives(rules))
    {
        Some(candidate) => Err(candidate.into_error()),
        None => Ok(()),
    }
}

/// A rule whose keywords are all empty. An empty keyword never matches, so
/// such a rule never runs. An empty keyword beside one that is not empty
/// does no harm.
fn empty_keywords(raw: &RawConfig, depth: usize, found: &mut Vec<Candidate>) {
    for rule in &raw.rules {
        if !rule.keywords.is_empty() && rule.keywords.iter().all(String::is_empty) {
            found.push(Candidate {
                depth,
                rule_id: Some(rule.id.clone()),
                value: Value::EmptyKeywords,
                error: ConfigError::EmptyKeyword {
                    rule_id: rule.id.clone(),
                },
            });
        }
    }
}

/// A negative `[[rules.required]]` distance. No finding is a negative
/// distance away, so the rule never reports.
fn negative_distances(raw: &RawConfig, depth: usize, found: &mut Vec<Candidate>) {
    for rule in &raw.rules {
        for required in &rule.required {
            for (field, value) in checked_distances(required) {
                if let Some(value) = value.filter(|value| value.is_negative()) {
                    found.push(Candidate {
                        depth,
                        rule_id: Some(rule.id.clone()),
                        value: Value::Distance {
                            required_id: required.id.clone(),
                            field,
                            value,
                        },
                        error: ConfigError::NegativeRequiredDistance {
                            rule_id: rule.id.clone(),
                            required_id: required.id.clone(),
                            field,
                            value,
                        },
                    });
                }
            }
        }
    }
}

/// The distances that [`negative_distances`] checks, with their
/// configuration names.
fn checked_distances(required: &RequiredRuleSpec) -> Vec<(&'static str, Option<i64>)> {
    vec![
        ("withinLines", required.within_lines),
        ("withinColumns", required.within_columns),
    ]
}

/// The lowest `entropy` threshold that no secret can pass. The scan drops a
/// finding whose secret has an entropy at or below the threshold.
///
/// The entropy of a secret counts runes but divides by its length in bytes:
/// `H = -sum(p_r * log2(p_r))` with `p_r = count_r / bytes`. An ASCII secret
/// reaches at most 7, with all 128 bytes equally often, but a mix with many
/// distinct multi-byte runes goes higher: the 128 ASCII bytes 30 times each
/// and the 1,920 two-byte runes once each give about 7.23. The supremum,
/// from the Lagrange condition `p_r = 2^(-mu * len_r) / e` under
/// `sum(p_r * len_r) = 1` with 128, 1,920, 61,440 and 1,048,576 runes of 1
/// to 4 bytes, is about 7.4074, or 7.4141 if invalid bytes count as one
/// more one-byte symbol. No string reaches it, so 7.5 can never pass.
const UNREACHABLE_ENTROPY: f64 = 7.5;

/// A rule `entropy` of [`UNREACHABLE_ENTROPY`] or more, which no secret
/// passes, so the rule never reports. A value that is not finite fails
/// earlier, as [`ConfigError::NonFiniteEntropy`].
fn unreachable_entropy(raw: &RawConfig, depth: usize, found: &mut Vec<Candidate>) {
    for rule in &raw.rules {
        if rule.entropy.is_finite() && rule.entropy >= UNREACHABLE_ENTROPY {
            found.push(Candidate {
                depth,
                rule_id: Some(rule.id.clone()),
                value: Value::Entropy(rule.entropy),
                error: ConfigError::UnreachableEntropy {
                    rule_id: rule.id.clone(),
                    value: rule.entropy,
                },
            });
        }
    }
}

/// An allowlist that hides every finding it is checked against because of a
/// `regexes` or `paths` pattern that matches every input, such as `''`, `a*`
/// or `(test|example|)`. See [`DeadAllowlist::of`].
fn allowlists_that_match_everything(raw: &RawConfig, depth: usize, found: &mut Vec<Candidate>) {
    for rule in &raw.rules {
        let scope = format!("{}: [[rules.allowlists]]", rule.id);
        for allowlist in rule.allowlist.iter().chain(&rule.allowlists) {
            if let Some(dead) = DeadAllowlist::of(allowlist) {
                found.push(Candidate {
                    depth,
                    rule_id: Some(rule.id.clone()),
                    error: dead.error(&scope),
                    value: Value::Allowlist {
                        dead,
                        targets: Vec::new(),
                    },
                });
            }
        }
    }
    for allowlist in raw.allowlist.iter().chain(&raw.allowlists) {
        if let Some(dead) = DeadAllowlist::of(&allowlist.allowlist) {
            found.push(Candidate {
                depth,
                rule_id: None,
                error: dead.error("[[allowlists]]"),
                value: Value::Allowlist {
                    dead,
                    targets: allowlist.target_rules.clone(),
                },
            });
        }
    }
}

/// What the loader learns while it compiles each file and merges `[extend]`
/// bases, for the checks of the merged rules.
#[derive(Default)]
pub(super) struct MergeNotes {
    /// The values of each file that would turn detection off, top file first.
    pub(super) candidates: Vec<Candidate>,
    /// Rules that the check skips: the built-in rules, and the rules that a
    /// rule removed by `[extend] disabledRules` required.
    pub(super) exempt_skip_report: BTreeSet<String>,
    /// For a rule that an overriding rule lists in `[[rules.required]]` but
    /// the merged rule does not require, the ID of the first such overriding
    /// rule. An override keeps the `[[rules.required]]` of the base rule and
    /// ignores its own.
    pub(super) ignored_required: BTreeMap<String, String>,
    /// The settings that the merge ignores, in the order of
    /// [`super::CompiledConfig::warnings`].
    pub(super) warnings: WarningList,
    /// The `targetRules` allowlists of the bases merged so far, which the
    /// top file attaches.
    pub(super) base_allowlists: Vec<BaseAllowlist>,
}

/// Rejects a `skipReport` rule that no other rule of the final configuration
/// requires, because it never reports.
///
/// `exempt` lists the built-in rules and the rules that a rule removed by
/// `[extend] disabledRules` required.
pub(super) fn check_skip_report(
    rules: &BTreeMap<String, CompiledRule>,
    notes: &MergeNotes,
) -> Result<(), ConfigError> {
    let required = rules
        .values()
        .flat_map(|rule| rule.helper_ids().filter(move |id| *id != rule.id))
        .collect::<BTreeSet<_>>();
    for rule in rules.values() {
        if rule.skip_report
            && !required.contains(rule.id.as_str())
            && !notes.exempt_skip_report.contains(&rule.id)
        {
            return Err(ConfigError::UnrequiredSkipReportRule {
                rule_id: rule.id.clone(),
                ignored_required_on: notes.ignored_required.get(&rule.id).cloned(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CompiledRule, edit_distance, go_folds_to, suggest_key};
    use super::{GLOBAL_ALLOWLIST_KEYS, REQUIRED_KEYS, RULE_KEYS, TOP_LEVEL_KEYS};
    use crate::native::compile_builtin_rules;
    use crate::regex::GoRegex;

    #[test]
    fn go_folding_maps_only_the_kelvin_sign_long_s_and_dotted_i_to_ascii() {
        assert!(go_folds_to("\u{212A}eywords", "keywords"));
        assert!(go_folds_to("\u{017F}topword\u{017F}", "stopwords"));
        assert!(go_folds_to("T\u{0130}TLE", "title"));
        assert!(go_folds_to("\u{0130}d", "id"));
        assert!(go_folds_to("SecretGroup", "secretGroup"));
        assert!(!go_folds_to("\u{0131}d", "id"));
        assert!(!go_folds_to("keyword", "keywords"));
        assert!(!go_folds_to("keywordss", "keywords"));
    }

    #[test]
    fn suggestions_name_the_documented_spelling() {
        for (key, known, expected) in [
            ("rule", TOP_LEVEL_KEYS, Some("rules")),
            ("allow_lists", TOP_LEVEL_KEYS, Some("allowlists")),
            ("min_version", TOP_LEVEL_KEYS, Some("minVersion")),
            ("secret_group", RULE_KEYS, Some("secretGroup")),
            ("skip-report", RULE_KEYS, Some("skipReport")),
            ("keyword", RULE_KEYS, Some("keywords")),
            ("entrophy", RULE_KEYS, Some("entropy")),
            ("regexs", RULE_KEYS, Some("regex")),
            ("\u{0131}d", RULE_KEYS, Some("id")),
            ("regex", GLOBAL_ALLOWLIST_KEYS, Some("regexes")),
            ("stop_words", GLOBAL_ALLOWLIST_KEYS, Some("stopwords")),
            ("targetRule", GLOBAL_ALLOWLIST_KEYS, Some("targetRules")),
            ("within_lines", REQUIRED_KEYS, Some("withinLines")),
            ("severity", RULE_KEYS, None),
            ("x", RULE_KEYS, None),
            ("ids", TOP_LEVEL_KEYS, None),
        ] {
            assert_eq!(suggest_key(key, known), expected, "{key}");
        }
        let long = "k".repeat(65);
        assert_eq!(suggest_key(&long, RULE_KEYS), None);
    }

    #[test]
    fn edit_distance_counts_insertions_deletions_and_substitutions() {
        assert_eq!(edit_distance("", ""), 0);
        assert_eq!(edit_distance("abc", ""), 3);
        assert_eq!(edit_distance("entrophy", "entropy"), 1);
        assert_eq!(edit_distance("kewords", "keywords"), 1);
        assert_eq!(edit_distance("regxe", "regex"), 2);
    }

    /// Inputs that every flagged pattern must match.
    const SAMPLES: [&[u8]; 7] = [b"", b"a", b"abc", b"\n", b"x\ny", b" ", b"\xff"];

    #[test]
    fn patterns_that_match_every_input_are_flagged() {
        for pattern in [
            "",
            "a*",
            "(example|test|)",
            "(?:)",
            ".*",
            "(?i)(?:foo)?",
            "^",
            "$",
            r"\A",
            r"\z",
            "(?m)^",
            "(?m)$",
            "^a*",
            "x?$",
            "(^|x)",
            "^(?:a|)",
            "^^",
        ] {
            assert!(GoRegex::matches_every_input(pattern), "{pattern:?}");
            let regex = GoRegex::compile(pattern).unwrap();
            for sample in SAMPLES {
                assert!(regex.is_match(sample), "{pattern:?} on {sample:?}");
            }
        }
    }

    #[test]
    fn patterns_that_can_fail_are_not_flagged() {
        for pattern in [
            "^$",
            r"\b",
            r"\B",
            r"\bfoo",
            r"\btest\b",
            r"^\b",
            "a",
            "a+",
            "^a",
            "a$",
            "(?i)example",
            "(example|test)",
            "[^\\x00-\\x{10FFFF}]",
            "^[^0-9]*$",
            "(",
            r"\",
        ] {
            assert!(!GoRegex::matches_every_input(pattern), "{pattern:?}");
        }
        // Not flagged, although it matches every input: the check uses the
        // look-around set of the whole pattern.
        assert!(!GoRegex::matches_every_input("^|$"));
    }

    #[test]
    fn no_builtin_allowlist_pattern_is_flagged() {
        let config = compile_builtin_rules();
        let mut checked = 0;
        let allowlists = config
            .rules()
            .values()
            .flat_map(CompiledRule::allowlists)
            .chain(config.allowlists());
        for allowlist in allowlists {
            for pattern in allowlist.paths().iter().chain(allowlist.regexes()) {
                assert!(!GoRegex::matches_every_input(pattern), "{pattern:?}");
                checked += 1;
            }
        }
        assert!(checked > 1_000, "{checked}");
    }
}
