//! The compiler of the Rustleaks rule files.
//!
//! The built-in rules are the rules in [`DEFAULT_CONFIG`] followed by the
//! rules of [`EXTRA_RULES_V1`], [`PROVIDER_RULES_V1`] and
//! [`CONNECTION_RULES_V1`], in that order. A rule file uses the
//! configuration format plus fields that only rule files can use: typed byte
//! regexes, byte entropy predicates, `buffer-v1` relations, secret
//! predicates, reviewed `[[overlaps]]` and `[[joins]]`. [`ConfigLoader`]
//! rejects those
//! fields. `docs/dev/rule-authoring.md` describes them.
//!
//! A rule file cannot replace a rule of [`DEFAULT_CONFIG`] or of another
//! rule file, and cannot set `[extend]`, global allowlists or `minVersion`.
//! Its rule IDs start with `rustleaks.`. Unknown fields and field names that
//! differ only in ASCII case are rejected before the [`ConfigLoader`] parser
//! could drop or merge them.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{
    CONNECTION_RULES_V1, CompiledConfig, ConfigError, ConfigExtension, ConfigLoader,
    DEFAULT_CONFIG, EXTRA_RULES_V1, PROVIDER_RULES_V1, RawConfig, TomlError,
};
use crate::regex::PatternCheck;

pub(crate) mod join;
pub(crate) mod predicate;

/// The built-in rule files, in the order that [`ConfigLoader`] adds them to
/// the default rules.
const BUILTIN_RULE_FILES: [&str; 3] = [EXTRA_RULES_V1, PROVIDER_RULES_V1, CONNECTION_RULES_V1];

/// Compiles the built-in rules: [`DEFAULT_CONFIG`] and every built-in rule
/// file.
///
/// The built-in rule text is fixed at compile time, and
/// `builtin_rules_pass_full_pattern_checks` compiles exactly this
/// composition with the full pattern check. The only other failure, the
/// start of the helper thread for a deeply nested pattern, cannot happen:
/// `builtin_patterns_never_need_the_compile_thread` checks that no built-in
/// pattern needs it. So this cannot fail at run time.
pub(crate) fn compile_builtin_rules() -> CompiledConfig {
    compile_with(&BUILTIN_RULE_FILES, PatternCheck::BuiltIn).expect("built-in rules compile")
}

/// Compiles [`DEFAULT_CONFIG`] followed by `files`, each the text of a rule
/// file, in order.
///
/// Built-in rule text skips the temporary load-time NFA, as in
/// [`compile_builtin_rules`]. Any other text gets the full pattern check.
#[cfg(test)]
pub(crate) fn compile_rule_files(files: &[&str]) -> Result<CompiledConfig, RuleFileError> {
    let check = if files.iter().all(|file| BUILTIN_RULE_FILES.contains(file)) {
        PatternCheck::BuiltIn
    } else {
        PatternCheck::Full
    };
    compile_with(files, check)
}

fn compile_with(files: &[&str], check: PatternCheck) -> Result<CompiledConfig, RuleFileError> {
    let loader = ConfigLoader::new();
    let mut raw = loader.parse_toml(DEFAULT_CONFIG, None)?;
    let mut ids = raw
        .rules
        .iter()
        .map(|rule| rule.id.clone())
        .collect::<BTreeSet<_>>();
    let mut native_entropy = BTreeMap::new();
    let mut native_predicates = BTreeMap::new();
    let mut native_required = BTreeMap::new();
    let mut native_bytes = BTreeSet::new();
    let mut overlaps = Vec::new();
    let mut joins = Vec::new();
    for contents in files {
        let file = validate_rule_file(contents)?;
        for rule in &file.raw.rules {
            if !ids.insert(rule.id.clone()) {
                return Err(RuleFileError::RuleCollision);
            }
        }
        native_entropy.extend(file.native_entropy);
        native_predicates.extend(file.native_predicates);
        native_required.extend(file.native_required);
        native_bytes.extend(file.native_bytes);
        overlaps.extend(file.overlaps);
        joins.extend(file.joins);
        raw.rules.extend(file.raw.rules);
    }
    // Classify original keywords before `ConfigLoader` compilation applies
    // Go lowercase. A Unicode keyword can lowercase to ASCII (for example
    // Kelvin sign), so its original category cannot be recovered later.
    let mut keyword_rules = native_bytes.clone();
    for (id, required) in &native_required {
        keyword_rules.insert(id.clone());
        keyword_rules.extend(required.edges.iter().map(|edge| edge.id.clone()));
    }
    let mut native_keywords = BTreeMap::new();
    for rule in &raw.rules {
        if keyword_rules.contains(&rule.id) {
            native_keywords.insert(
                rule.id.clone(),
                rule.keywords
                    .iter()
                    .map(|keyword| NativeKeyword::new(keyword))
                    .collect(),
            );
        }
    }
    let mut config = loader.compile_native(raw, &native_bytes, check)?;
    for (id, keywords) in native_keywords {
        if let Some(rule) = config.rules.get_mut(&id) {
            rule.native_keywords = Some(keywords);
        }
    }
    for (id, predicate) in native_entropy {
        let rule = config
            .rules
            .get_mut(&id)
            .ok_or(RuleFileError::InvalidNativeEntropy)?;
        if rule.id != id || rule.entropy != 0.0 || rule.native_entropy.is_some() {
            return Err(RuleFileError::InvalidNativeEntropy);
        }
        rule.native_entropy = Some(predicate);
    }
    for (id, relations) in native_required {
        let rule = config
            .rules
            .get_mut(&id)
            .ok_or(RuleFileError::InvalidNativeRequired)?;
        rule.native_required = Some(relations);
    }
    for (id, predicate) in native_predicates {
        let rule = config
            .rules
            .get_mut(&id)
            .ok_or(RuleFileError::invalid_predicate())?;
        rule.native_predicate = Some(predicate);
    }
    attach_native_overlaps(&mut config, overlaps)?;
    attach_native_joins(&mut config, joins)?;
    Ok(config)
}

fn valid_identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

struct ValidatedRuleFile {
    raw: RawConfig,
    native_entropy: BTreeMap<String, NativeEntropy>,
    native_predicates: BTreeMap<String, predicate::NativePredicate>,
    native_required: BTreeMap<String, NativeRequired>,
    native_bytes: BTreeSet<String>,
    overlaps: Vec<NativeOverlap>,
    joins: Vec<NativeJoinEntry>,
}

fn validate_rule_file(contents: &str) -> Result<ValidatedRuleFile, RuleFileError> {
    let mut value =
        toml::from_str::<toml::Value>(contents).map_err(|source| ConfigError::Parse {
            at: String::new(),
            source: TomlError::new(source, Some(contents)),
        })?;
    validate_pack_table(&value, PackTable::Config)?;
    // These transforms keep the rule file fields outside the `ConfigLoader`
    // raw structs.
    let predicates = extract_native_entropy(&mut value)?;
    let relations = extract_native_required(&mut value)?;
    let structural = predicate::extract(&mut value)?;
    let byte_regexes = extract_native_regexes(&mut value)?;
    let overlaps = extract_native_overlaps(&mut value)?;
    let joins = extract_native_joins(&mut value)?;
    // The transformed document is decoded directly. Writing it back to TOML
    // and parsing that text would give the same value.
    let raw = ConfigLoader::parse_value(value, None)?;
    if raw.rules.len() != predicates.len() {
        return Err(RuleFileError::InvalidPackStructure);
    }
    if raw.extend != ConfigExtension::default()
        || raw.allowlist.is_some()
        || !raw.allowlists.is_empty()
        || !raw.min_version.is_empty()
    {
        return Err(RuleFileError::UnsupportedPackDirective);
    }
    for rule in &raw.rules {
        if !rule.id.starts_with("rustleaks.")
            || rule.id.len() == "rustleaks.".len()
            || !valid_identifier(&rule.id)
        {
            return Err(RuleFileError::InvalidRuleId);
        }
    }
    let native_bytes = raw
        .rules
        .iter()
        .zip(byte_regexes)
        .filter(|(_, bytes)| *bytes)
        .map(|(rule, _)| rule.id.clone())
        .collect::<BTreeSet<_>>();
    let mut native_entropy = BTreeMap::new();
    for (rule, predicate) in raw.rules.iter().zip(predicates) {
        if let Some(predicate) = predicate {
            if rule.regex.is_empty() && !native_bytes.contains(&rule.id) {
                return Err(RuleFileError::InvalidNativeEntropy);
            }
            if native_entropy.insert(rule.id.clone(), predicate).is_some() {
                return Err(RuleFileError::RuleCollision);
            }
        }
    }
    let mut native_required = BTreeMap::new();
    for (rule, relations) in raw.rules.iter().zip(relations) {
        if let Some(relations) = relations {
            if rule.regex.is_empty() && !native_bytes.contains(&rule.id) {
                return Err(RuleFileError::InvalidNativeRequired);
            }
            if native_required.insert(rule.id.clone(), relations).is_some() {
                return Err(RuleFileError::RuleCollision);
            }
        }
    }
    let mut native_predicates = BTreeMap::new();
    for (rule, predicate) in raw.rules.iter().zip(structural) {
        if let Some(predicate) = predicate
            && native_predicates
                .insert(rule.id.clone(), predicate)
                .is_some()
        {
            return Err(RuleFileError::RuleCollision);
        }
    }
    let overlaps = overlaps.unwrap_or_default();
    let own = raw
        .rules
        .iter()
        .map(|rule| rule.id.as_str())
        .collect::<BTreeSet<_>>();
    let mut pairs = BTreeSet::new();
    for overlap in &overlaps {
        if !(own.contains(overlap.keep.as_str()) || own.contains(overlap.drop.as_str()))
            || !pairs.insert((overlap.keep.as_str(), overlap.drop.as_str()))
        {
            return Err(RuleFileError::InvalidNativeOverlap);
        }
    }
    Ok(ValidatedRuleFile {
        raw,
        native_entropy,
        native_predicates,
        native_required,
        native_bytes,
        overlaps,
        joins,
    })
}

// This is deliberately separate from the permissive `ConfigLoader` parser.
// The scope transitions bound traversal depth to Config -> Rule -> Allowlist
// or Required; arrays must contain tables, never positional struct sequences.
#[derive(Clone, Copy)]
enum PackTable {
    Config,
    Rule,
    Required,
    Allowlist,
    GlobalAllowlist,
    Extension,
}

fn validate_pack_table(value: &toml::Value, scope: PackTable) -> Result<(), RuleFileError> {
    let table = value
        .as_table()
        .ok_or(RuleFileError::InvalidPackStructure)?;
    let mut names = BTreeSet::new();
    for (key, value) in table {
        let key = key.to_ascii_lowercase();
        if !names.insert(key.clone()) {
            return Err(RuleFileError::AmbiguousPackField);
        }
        match (scope, key.as_str()) {
            (PackTable::Rule, "regex") if value.is_table() => {
                parse_native_regex(value)?;
            }
            // `overlaps` and `joins` entries are checked by
            // `extract_native_overlaps` and `extract_native_joins`.
            (PackTable::Config, "title" | "description" | "minversion" | "overlaps" | "joins")
            | (
                PackTable::Rule,
                "id" | "description" | "path" | "regex" | "secretgroup" | "entropy" | "keywords"
                | "tags" | "skipreport" | "predicate",
            )
            | (PackTable::Required, "id" | "withinlines" | "withincolumns")
            | (
                PackTable::Allowlist | PackTable::GlobalAllowlist,
                "description" | "condition" | "commits" | "paths" | "regextarget" | "regexes"
                | "stopwords",
            )
            | (PackTable::GlobalAllowlist, "targetrules")
            | (PackTable::Extension, "path" | "url" | "usedefault" | "disabledrules") => {}
            (PackTable::Config, "rules") => validate_pack_tables(value, PackTable::Rule)?,
            (PackTable::Config, "extend") => validate_pack_table(value, PackTable::Extension)?,
            (PackTable::Config, "allowlist") => {
                validate_pack_table(value, PackTable::GlobalAllowlist)?;
            }
            (PackTable::Config, "allowlists") => {
                validate_pack_tables(value, PackTable::GlobalAllowlist)?;
            }
            (PackTable::Rule, "allowlist") => validate_pack_table(value, PackTable::Allowlist)?,
            (PackTable::Rule, "allowlists") => validate_pack_tables(value, PackTable::Allowlist)?,
            (PackTable::Rule, "required") if native_required_table(value) => {
                parse_native_required(value)?;
            }
            (PackTable::Rule, "required") => validate_pack_tables(value, PackTable::Required)?,
            _ => return Err(RuleFileError::UnknownPackField),
        }
    }
    Ok(())
}

fn validate_pack_tables(value: &toml::Value, scope: PackTable) -> Result<(), RuleFileError> {
    if let toml::Value::Array(values) = value {
        for value in values {
            validate_pack_table(value, scope)?;
        }
        Ok(())
    } else {
        // Keep the `ConfigLoader` named single-table shorthand.
        validate_pack_table(value, scope)
    }
}

// Keep classification separate from the lowercased keyword text that
// `ConfigLoader` compiles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NativeKeyword {
    Empty,
    Ascii(String),
    UnicodeLower(String),
}

impl NativeKeyword {
    pub(crate) fn new(keyword: &str) -> Self {
        if keyword.is_empty() {
            Self::Empty
        } else if keyword.is_ascii() {
            Self::Ascii(keyword.to_owned())
        } else {
            Self::UnicodeLower(keyword.to_lowercase())
        }
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        1 + match self {
            Self::Empty => 0,
            Self::Ascii(text) | Self::UnicodeLower(text) => text.len(),
        }
    }
}

fn parse_native_regex(value: &toml::Value) -> Result<&str, RuleFileError> {
    let fields = native_fields(value, &["dialect", "pattern"])?;
    if fields.get("dialect").and_then(|value| value.as_str()) != Some("bytes-v1") {
        return Err(RuleFileError::InvalidNativeRegex);
    }
    fields
        .get("pattern")
        .and_then(|value| value.as_str())
        .ok_or(RuleFileError::InvalidNativeRegex)
}

/// Calls `rule` on each rule table of a rule file, in order: each entry of a
/// `rules` array, or a single `rules` table. A rule file without `rules`, or with
/// an empty `rules` table, has no rules.
///
/// Returns `InvalidPackStructure` when the rule file or a rule is not a table,
/// or the first error from `rule`.
fn map_pack_rules<T>(
    value: &mut toml::Value,
    mut rule: impl FnMut(&mut toml::Table) -> Result<T, RuleFileError>,
) -> Result<Vec<T>, RuleFileError> {
    let mut apply = |value: &mut toml::Value| {
        rule(
            value
                .as_table_mut()
                .ok_or(RuleFileError::InvalidPackStructure)?,
        )
    };
    let table = value
        .as_table_mut()
        .ok_or(RuleFileError::InvalidPackStructure)?;
    match field_mut(table, "rules") {
        None => Ok(Vec::new()),
        Some(toml::Value::Array(rules)) => rules.iter_mut().map(apply).collect(),
        Some(toml::Value::Table(rule)) if rule.is_empty() => Ok(Vec::new()),
        Some(rule) => Ok(vec![apply(rule)?]),
    }
}

/// Returns the value of the first key that equals `name`, ignoring ASCII
/// case.
fn field_mut<'a>(table: &'a mut toml::Table, name: &str) -> Option<&'a mut toml::Value> {
    table
        .iter_mut()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn extract_native_regexes(value: &mut toml::Value) -> Result<Vec<bool>, RuleFileError> {
    map_pack_rules(value, |table| {
        let Some(regex) = field_mut(table, "regex") else {
            return Ok(false);
        };
        if !regex.is_table() {
            return Ok(false);
        }
        let source = parse_native_regex(regex)?.to_owned();
        *regex = toml::Value::String(source);
        Ok(true)
    })
}

// The enclosing contract opts the primary and its helper evaluations into
// raw-fragment / individual-decoded-buffer coordinates. Ordinary required
// arrays keep the behavior of the default rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeRequired {
    pub(crate) edges: Vec<NativeRequiredEdge>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeRequiredEdge {
    pub(crate) id: String,
    pub(crate) relation: NativeRelation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeRelation {
    SameCandidate,
    // None means unlimited; Some stores the source N-1 expansion.
    FullMatchWindow(Option<usize>),
}

fn native_fields<'a>(
    value: &'a toml::Value,
    permitted: &[&str],
) -> Result<BTreeMap<String, &'a toml::Value>, RuleFileError> {
    let table = value
        .as_table()
        .ok_or(RuleFileError::InvalidNativeRequired)?;
    let mut fields = BTreeMap::new();
    for (key, value) in table {
        let key = key.to_ascii_lowercase();
        if !permitted.contains(&key.as_str()) {
            return Err(RuleFileError::UnknownPackField);
        }
        if fields.insert(key, value).is_some() {
            return Err(RuleFileError::AmbiguousPackField);
        }
    }
    Ok(fields)
}

fn native_required_table(value: &toml::Value) -> bool {
    value.as_table().is_some_and(|table| {
        table
            .keys()
            .any(|key| key.eq_ignore_ascii_case("contract") || key.eq_ignore_ascii_case("edges"))
    })
}

fn parse_native_required(value: &toml::Value) -> Result<NativeRequired, RuleFileError> {
    let fields = native_fields(value, &["contract", "edges"])?;
    if fields.get("contract").and_then(|value| value.as_str()) != Some("buffer-v1") {
        return Err(RuleFileError::InvalidNativeRequired);
    }
    let edges = fields
        .get("edges")
        .and_then(|value| value.as_array())
        .filter(|edges| !edges.is_empty())
        .ok_or(RuleFileError::InvalidNativeRequired)?;
    let mut ids = BTreeSet::new();
    let mut compiled = Vec::new();
    for edge in edges {
        let fields = native_fields(edge, &["id", "relation", "window"])?;
        let id = fields
            .get("id")
            .and_then(|value| value.as_str())
            .filter(|id| !id.is_empty())
            .ok_or(RuleFileError::InvalidNativeRequired)?;
        if !ids.insert(id) {
            return Err(RuleFileError::InvalidNativeRequired);
        }
        let relation = match fields.get("relation").and_then(|value| value.as_str()) {
            Some("same-candidate") if !fields.contains_key("window") => {
                NativeRelation::SameCandidate
            }
            Some("full-match-window") => {
                let window = fields
                    .get("window")
                    .and_then(|value| value.as_str())
                    .ok_or(RuleFileError::InvalidNativeRequired)?;
                let expansion = if window == "0" {
                    None
                } else {
                    let digits = window
                        .strip_suffix('L')
                        .filter(|digits| {
                            !digits.is_empty()
                                && !digits.starts_with('0')
                                && digits.bytes().all(|byte| byte.is_ascii_digit())
                        })
                        .ok_or(RuleFileError::InvalidNativeRequired)?;
                    Some(
                        digits
                            .parse::<usize>()
                            .ok()
                            .and_then(|lines| lines.checked_sub(1))
                            .ok_or(RuleFileError::InvalidNativeRequired)?,
                    )
                };
                NativeRelation::FullMatchWindow(expansion)
            }
            _ => return Err(RuleFileError::InvalidNativeRequired),
        };
        compiled.push(NativeRequiredEdge {
            id: id.to_owned(),
            relation,
        });
    }
    Ok(NativeRequired { edges: compiled })
}

fn extract_native_required(
    value: &mut toml::Value,
) -> Result<Vec<Option<NativeRequired>>, RuleFileError> {
    map_pack_rules(value, extract_rule_required)
}

fn extract_rule_required(table: &mut toml::Table) -> Result<Option<NativeRequired>, RuleFileError> {
    let Some(required) = field_mut(table, "required") else {
        return Ok(None);
    };
    if !native_required_table(required) {
        return Ok(None);
    }
    let native = parse_native_required(required)?;
    *required = toml::Value::Array(
        native
            .edges
            .iter()
            .map(|edge| {
                let mut table = toml::map::Map::new();
                table.insert("id".to_owned(), toml::Value::String(edge.id.clone()));
                toml::Value::Table(table)
            })
            .collect(),
    );
    Ok(Some(native))
}

/// One reviewed pair of rules that can report the same secret at the same
/// place. When both report it, only the finding of `keep` is reported.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NativeOverlap {
    keep: String,
    drop: String,
}

/// Removes the top-level `overlaps` array from a rule file and parses it.
/// Returns `None` when the rule file has no such key.
fn extract_native_overlaps(
    value: &mut toml::Value,
) -> Result<Option<Vec<NativeOverlap>>, RuleFileError> {
    let table = value
        .as_table_mut()
        .ok_or(RuleFileError::InvalidPackStructure)?;
    let Some(key) = table
        .keys()
        .find(|key| key.eq_ignore_ascii_case("overlaps"))
        .cloned()
    else {
        return Ok(None);
    };
    let Some(toml::Value::Array(entries)) = table.remove(&key) else {
        return Err(RuleFileError::InvalidNativeOverlap);
    };
    entries
        .iter()
        .map(parse_native_overlap)
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn parse_native_overlap(value: &toml::Value) -> Result<NativeOverlap, RuleFileError> {
    let table = value
        .as_table()
        .ok_or(RuleFileError::InvalidNativeOverlap)?;
    let mut names = BTreeSet::new();
    let mut keep = None;
    let mut drop = None;
    let mut description = None;
    for (key, value) in table {
        let key = key.to_ascii_lowercase();
        let slot = match key.as_str() {
            "keep" => &mut keep,
            "drop" => &mut drop,
            "description" => &mut description,
            _ => return Err(RuleFileError::UnknownPackField),
        };
        if !names.insert(key) {
            return Err(RuleFileError::AmbiguousPackField);
        }
        *slot = Some(value.as_str().ok_or(RuleFileError::InvalidNativeOverlap)?);
    }
    match (keep, drop) {
        (Some(keep), Some(drop))
            if keep != drop
                && [keep, drop].iter().all(|id| {
                    valid_identifier(id) && !id.to_ascii_lowercase().contains("generic")
                }) =>
        {
            Ok(NativeOverlap {
                keep: keep.to_owned(),
                drop: drop.to_owned(),
            })
        }
        _ => Err(RuleFileError::InvalidNativeOverlap),
    }
}

/// Records each overlap on its `drop` rule. Both rules must exist and report
/// findings, a pair is listed once, and no rule both keeps and drops, so a
/// dropped finding always has a kept finding with the same secret.
fn attach_native_overlaps(
    config: &mut CompiledConfig,
    overlaps: Vec<NativeOverlap>,
) -> Result<(), RuleFileError> {
    let mut pairs = BTreeSet::new();
    for overlap in &overlaps {
        if !pairs.insert((overlap.keep.as_str(), overlap.drop.as_str())) {
            return Err(RuleFileError::InvalidNativeOverlap);
        }
    }
    let kept = overlaps
        .iter()
        .map(|overlap| overlap.keep.as_str())
        .collect::<BTreeSet<_>>();
    for overlap in &overlaps {
        let reports = |id: &str| config.rules.get(id).is_some_and(|rule| !rule.skip_report);
        if kept.contains(overlap.drop.as_str())
            || !reports(&overlap.keep)
            || !reports(&overlap.drop)
        {
            return Err(RuleFileError::InvalidNativeOverlap);
        }
    }
    for overlap in overlaps {
        if let Some(rule) = config.rules.get_mut(&overlap.drop) {
            rule.native_replaced_by.push(overlap.keep);
        }
    }
    Ok(())
}

/// One `[[joins]]` entry: the rule whose matches the algorithm extends over
/// the lines that continue them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NativeJoinEntry {
    rule: String,
    join: join::NativeJoin,
}

/// Removes the top-level `joins` array from a rule file and parses it.
fn extract_native_joins(value: &mut toml::Value) -> Result<Vec<NativeJoinEntry>, RuleFileError> {
    let table = value
        .as_table_mut()
        .ok_or(RuleFileError::InvalidPackStructure)?;
    let Some(key) = table
        .keys()
        .find(|key| key.eq_ignore_ascii_case("joins"))
        .cloned()
    else {
        return Ok(Vec::new());
    };
    let Some(toml::Value::Array(entries)) = table.remove(&key) else {
        return Err(RuleFileError::InvalidNativeJoin);
    };
    entries.iter().map(parse_native_join).collect()
}

fn parse_native_join(value: &toml::Value) -> Result<NativeJoinEntry, RuleFileError> {
    let table = value.as_table().ok_or(RuleFileError::InvalidNativeJoin)?;
    let mut names = BTreeSet::new();
    let mut rule = None;
    let mut algorithm = None;
    let mut description = None;
    for (key, value) in table {
        let key = key.to_ascii_lowercase();
        let slot = match key.as_str() {
            "rule" => &mut rule,
            "algorithm" => &mut algorithm,
            "description" => &mut description,
            _ => return Err(RuleFileError::UnknownPackField),
        };
        if !names.insert(key) {
            return Err(RuleFileError::AmbiguousPackField);
        }
        *slot = Some(value.as_str().ok_or(RuleFileError::InvalidNativeJoin)?);
    }
    match (rule, algorithm) {
        (Some(rule), Some(algorithm)) if valid_identifier(rule) => Ok(NativeJoinEntry {
            rule: rule.to_owned(),
            join: join::NativeJoin::parse(algorithm)?,
        }),
        _ => Err(RuleFileError::InvalidNativeJoin),
    }
}

/// Records each join on its rule. The rule must exist and have a Go regex,
/// and a rule has at most one join.
fn attach_native_joins(
    config: &mut CompiledConfig,
    joins: Vec<NativeJoinEntry>,
) -> Result<(), RuleFileError> {
    for entry in joins {
        let rule = config
            .rules
            .get_mut(&entry.rule)
            .ok_or(RuleFileError::InvalidNativeJoin)?;
        if rule.regex_matcher.is_none() || rule.native_join.is_some() {
            return Err(RuleFileError::InvalidNativeJoin);
        }
        rule.native_join = Some(entry.join);
    }
    Ok(())
}

// This private type is the versioned byte-shannon-f64-v1 algorithm. Its fixed
// histogram and ascending accumulation order are part of that contract.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct NativeEntropy {
    reject: EntropyRejection,
    threshold: f64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntropyRejection {
    Less,
    LessOrEqual,
}

impl NativeEntropy {
    pub(crate) fn metadata(self) -> (&'static str, &'static str, f64) {
        (
            "byte-shannon-f64-v1",
            match self.reject {
                EntropyRejection::Less => "lt",
                EntropyRejection::LessOrEqual => "le",
            },
            self.threshold,
        )
    }

    pub(crate) fn rejects(self, entropy: f64) -> bool {
        match self.reject {
            EntropyRejection::Less => entropy < self.threshold,
            EntropyRejection::LessOrEqual => entropy <= self.threshold,
        }
    }

    #[expect(
        clippy::cast_precision_loss,
        clippy::unused_self,
        reason = "the private policy type fixes the binary64 algorithm contract"
    )]
    pub(crate) fn calculate(self, bytes: &[u8]) -> f64 {
        if bytes.is_empty() {
            return 0.0;
        }
        let mut counts = [0_usize; 256];
        for &byte in bytes {
            counts[usize::from(byte)] += 1;
        }
        let length = bytes.len() as f64;
        counts
            .into_iter()
            .filter(|count| *count != 0)
            .fold(0.0, |entropy, count| {
                let frequency = count as f64 / length;
                entropy - frequency * frequency.log2()
            })
    }
}

fn parse_native_entropy(value: &toml::Value) -> Result<NativeEntropy, RuleFileError> {
    let table = value
        .as_table()
        .ok_or(RuleFileError::InvalidNativeEntropy)?;
    let mut names = BTreeSet::new();
    for key in table.keys() {
        if !names.insert(key.to_ascii_lowercase()) {
            return Err(RuleFileError::AmbiguousPackField);
        }
    }
    if table
        .keys()
        .any(|key| !matches!(key.as_str(), "algorithm" | "reject" | "threshold"))
    {
        return Err(RuleFileError::InvalidNativeEntropy);
    }
    if table.len() != 3
        || table.get("algorithm").and_then(toml::Value::as_str) != Some("byte-shannon-f64-v1")
    {
        return Err(RuleFileError::InvalidNativeEntropy);
    }
    let reject = match table.get("reject").and_then(toml::Value::as_str) {
        Some("lt") => EntropyRejection::Less,
        Some("le") => EntropyRejection::LessOrEqual,
        _ => return Err(RuleFileError::InvalidNativeEntropy),
    };
    let threshold = match table.get("threshold") {
        Some(toml::Value::Float(value)) => *value,
        // Byte entropy cannot exceed eight; range-check before converting.
        Some(toml::Value::Integer(value)) if (0..=8).contains(value) => {
            f64::from(u8::try_from(*value).map_err(|_| RuleFileError::InvalidNativeEntropy)?)
        }
        _ => return Err(RuleFileError::InvalidNativeEntropy),
    };
    if !threshold.is_finite() || !(0.0..=8.0).contains(&threshold) {
        return Err(RuleFileError::InvalidNativeEntropy);
    }
    Ok(NativeEntropy { reject, threshold })
}

fn extract_native_entropy(
    value: &mut toml::Value,
) -> Result<Vec<Option<NativeEntropy>>, RuleFileError> {
    map_pack_rules(value, extract_rule_entropy)
}

fn extract_rule_entropy(table: &mut toml::Table) -> Result<Option<NativeEntropy>, RuleFileError> {
    let Some(entropy) = field_mut(table, "entropy") else {
        return Ok(None);
    };
    if !entropy.is_table() {
        return Ok(None);
    }
    let predicate = parse_native_entropy(entropy)?;
    *entropy = toml::Value::Float(0.0);
    Ok(Some(predicate))
}

/// Why a rule file does not compile.
///
/// Only the built-in rule files are compiled, and they compile, so these
/// errors reach only rule authors and tests.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RuleFileError {
    /// A rule lacks the `rustleaks.` namespace or the bounded ASCII grammar.
    #[error("invalid native rule identifier")]
    InvalidRuleId,
    /// Two definitions claim the same rule ID.
    #[error("native rule identifier collision")]
    RuleCollision,
    /// A rule file sets a directive that could change the default rules.
    #[error("unsupported rule file composition directive")]
    UnsupportedPackDirective,
    /// A table contains an unsupported field. The name and value are left
    /// out, like configuration text in the other messages.
    #[error("unknown rule file field")]
    UnknownPackField,
    /// Two field spellings collide under the loader's ASCII case
    /// normalization.
    #[error("ambiguous rule file field spelling")]
    AmbiguousPackField,
    /// A struct destination is not a named TOML table.
    #[error("invalid rule file table structure")]
    InvalidPackStructure,
    /// A byte entropy predicate has invalid fields, values or a missing
    /// content pattern.
    #[error("invalid native entropy predicate")]
    InvalidNativeEntropy,
    /// A typed regex has invalid fields or an unknown dialect.
    #[error("invalid native regex dialect")]
    InvalidNativeRegex,
    /// A `buffer-v1` contract, relation or window is malformed.
    #[error("invalid native required relation")]
    InvalidNativeRequired,
    /// A secret predicate has malformed or unsupported parameters, or lacks
    /// the required nonempty typed byte regex.
    #[error("invalid native predicate")]
    InvalidNativePredicate {
        /// The regex error when the predicate's own regex did not compile,
        /// or `None`. Its message gives a byte offset and a reason, not the
        /// pattern.
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// An `[[overlaps]]` entry is malformed, repeated, names no rule of its
    /// file, names a rule with `generic` in its ID, names a missing or
    /// non-reporting rule, or chains with another entry.
    #[error("invalid native rule overlap")]
    InvalidNativeOverlap,
    /// A `[[joins]]` entry is malformed, names an unknown algorithm, names a
    /// missing rule or one without a Go regex, or repeats a rule.
    #[error("invalid native rule join")]
    InvalidNativeJoin,
    /// A configuration parse or compile error.
    #[error(transparent)]
    Config(#[from] ConfigError),
}

impl RuleFileError {
    /// An invalid predicate without a regex error.
    pub(crate) const fn invalid_predicate() -> Self {
        Self::InvalidNativePredicate { source: None }
    }
}

#[cfg(test)]
mod byte_entropy_arithmetic {
    use super::{EntropyRejection, NativeEntropy};

    #[test]
    fn named_algorithm_has_independently_specified_histogram_values() {
        let policy = NativeEntropy {
            reject: EntropyRejection::Less,
            threshold: 3.5,
        };
        for (bytes, expected) in [
            (vec![], 0.0_f64),
            (vec![255; 37], 0.0),
            (b"ABCDEFGHIIJJKKLL".to_vec(), 3.5),
            ((0_u8..=255).collect(), 8.0),
            ("éé".as_bytes().to_vec(), 1.0),
            (vec![255, 254, 255, 254], 1.0),
        ] {
            assert_eq!(policy.calculate(&bytes).to_bits(), expected.to_bits());
        }
        for (counts, expected) in [
            (vec![49; 8], 3.0_f64),
            ([vec![49; 8], vec![98; 4]].concat(), 3.5),
        ] {
            let bytes: Vec<u8> = (b'A'..)
                .zip(counts)
                .flat_map(|(byte, count)| std::iter::repeat_n(byte, count))
                .collect();
            assert_eq!(policy.calculate(&bytes).to_bits(), expected.to_bits());
        }
    }
}

#[cfg(test)]
mod native_metadata_tests {
    use super::*;
    use crate::Engine;

    #[test]
    fn original_keywords_cover_helpers_of_other_files_and_the_base_after_selection() {
        let parent = "
[[rules]]
id='rustleaks.parent'
regex={dialect='bytes-v1',pattern='(A)'}
keywords=['\u{212a}ey']
[rules.required]
contract='buffer-v1'
edges=[{id='github-pat',relation='full-match-window',window='0'}, {id='rustleaks.helper',relation='same-candidate'}]
";
        let helper =
            "[[rules]]\nid='rustleaks.helper'\nregex='(A)'\nkeywords=['', 'accesskey', 'İ']\n";
        let config = compile_rule_files(&[parent, helper]).unwrap();
        let selected = config
            .clone()
            .select_rules(["rustleaks.parent", "github-pat", "rustleaks.helper"])
            .unwrap();
        assert_eq!(
            selected.rule("github-pat").unwrap().native_keywords,
            Some(vec![NativeKeyword::Ascii("ghp_".to_owned())])
        );
        assert_eq!(
            selected.rule("rustleaks.parent").unwrap().native_keywords,
            Some(vec![NativeKeyword::UnicodeLower("key".to_owned())])
        );
        assert_eq!(
            selected.rule("rustleaks.helper").unwrap().native_keywords,
            Some(vec![
                NativeKeyword::Empty,
                NativeKeyword::Ascii("accesskey".to_owned()),
                NativeKeyword::UnicodeLower("i\u{307}".to_owned())
            ])
        );
        assert!(
            config
                .rule("aws-access-token")
                .unwrap()
                .native_keywords
                .is_none()
        );
        let engine = Engine::builder(selected.clone()).build().unwrap();
        assert_eq!(engine.config(), &selected);
        assert!(
            engine
                .config()
                .rule("rustleaks.parent")
                .unwrap()
                .regex_matcher
                .is_none()
        );
        assert!(
            engine
                .config()
                .rule("rustleaks.parent")
                .unwrap()
                .native_byte_matcher
                .is_some()
        );
    }

    #[test]
    fn an_extending_rule_adds_native_keywords_or_replaces_the_relation() {
        const PARENT: &str = "rustleaks.azure-servicebus-key-comma";
        const HELPER: &str = "rustleaks.azure-servicebus-key-comma-tuple";
        let builtin = ConfigLoader::new().load_default().unwrap();
        let original = builtin.rule(PARENT).unwrap();
        assert!(original.native_required.is_some());
        let mut keywords = original.native_keywords.clone().unwrap();

        // Added keywords reach the native keyword check, and the relation stays.
        let added = ConfigLoader::new()
            .load_toml(&format!(
                "[extend]\nuseDefault = true\n[[rules]]\nid = '{PARENT}'\n\
                 keywords = ['MyBusKey', 'b\u{fc}s']\n"
            ))
            .unwrap();
        keywords.extend([
            NativeKeyword::Ascii("mybuskey".to_owned()),
            NativeKeyword::UnicodeLower("b\u{fc}s".to_owned()),
        ]);
        let rule = added.rule(PARENT).unwrap();
        assert_eq!(rule.native_keywords, Some(keywords));
        assert_eq!(rule.native_required, original.native_required);
        assert_eq!(
            rule.keywords.len(),
            rule.native_keywords.as_ref().unwrap().len()
        );

        // A regex makes the rule a plain rule with the merged keywords.
        let replaced = ConfigLoader::new()
            .load_toml(&format!(
                "[extend]\nuseDefault = true\n[[rules]]\nid = '{PARENT}'\n\
                 regex = '''mybuskey=([A-Za-z0-9]{{32}})'''\nsecretGroup = 1\n\
                 keywords = ['mybuskey']\n"
            ))
            .unwrap();
        let rule = replaced.rule(PARENT).unwrap();
        assert!(rule.native_required.is_none());
        assert!(rule.native_keywords.is_none());
        assert!(rule.native_byte_matcher.is_none());
        assert!(rule.keywords.contains(&"mybuskey".to_owned()));
        assert!(rule.required.is_empty());
        // The helper is unchanged.
        assert_eq!(replaced.rule(HELPER), builtin.rule(HELPER));
    }
}

#[cfg(test)]
mod builtin_pattern_checks {
    use super::*;
    use crate::model::{Fragment, ScanOptions};

    // Built-in rule text skips the temporary load-time NFA. This runs the
    // full check on all of it, so the skip cannot hide a pattern over a limit.
    #[test]
    fn builtin_rules_pass_full_pattern_checks() {
        let full_default = ConfigLoader::new()
            .load_toml(DEFAULT_CONFIG)
            .expect("default rules pass the full pattern check");
        let default = ConfigLoader::new()
            .with_default_config(DEFAULT_CONFIG)
            .load_default()
            .unwrap();
        assert_eq!(full_default.rules, default.rules);
        assert_eq!(full_default.allowlists, default.allowlists);

        let full = compile_with(&BUILTIN_RULE_FILES, PatternCheck::Full)
            .expect("built-in rule files pass the full pattern check");
        assert_eq!(full, compile_builtin_rules());
    }

    // A pattern with more `(` than the threshold compiles on a helper thread,
    // whose start can fail at run time. No built-in pattern may need it, so
    // `compile_builtin_rules` cannot fail. The record counts each pattern as
    // it is compiled, a Go pattern after its translation: rule regexes and
    // paths, joined allowlists and predicate matchers, with and without the
    // full check.
    #[test]
    fn builtin_patterns_never_need_the_compile_thread() {
        use crate::regex::compile_stack_record::{THRESHOLD, measure};

        for check in [PatternCheck::BuiltIn, PatternCheck::Full] {
            let (patterns, largest) = measure(|| {
                compile_with(&BUILTIN_RULE_FILES, check).unwrap();
            });
            assert!(patterns > 500, "{check:?}: {patterns} patterns");
            assert!(largest < THRESHOLD, "{check:?}: {largest}");
        }
        // The joined global path allowlist is counted. Translation only adds
        // groups, so its source count is a lower bound.
        let default: toml::Value = toml::from_str(DEFAULT_CONFIG).unwrap();
        let paths = default["allowlists"][0]["paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|path| path.as_str().unwrap())
            .collect::<Vec<_>>();
        let joined = format!("(?:{})", paths.join("|"));
        let joined_groups = joined.bytes().filter(|byte| *byte == b'(').count();
        let (_, largest) = measure(|| drop(compile_builtin_rules()));
        assert!(largest >= joined_groups, "{largest} < {joined_groups}");
    }

    // Ten `\pL{1000}` in a row parse, but exceed the PikeVM working-set limit.
    fn over_limit_rule(id: &str) -> String {
        format!(
            "[[rules]]\nid = \"{id}\"\nregex = '''{}'''\n",
            r"\pL{1000}".repeat(10)
        )
    }

    #[test]
    fn other_rule_files_keep_the_full_pattern_check() {
        let error = compile_rule_files(&[&over_limit_rule("rustleaks.over-limit")]).unwrap_err();
        assert!(error.to_string().contains("working set"), "{error}");
    }

    #[test]
    fn replaced_default_rules_keep_the_full_pattern_check() {
        let loader = ConfigLoader::new().with_default_config(over_limit_rule("over-limit"));
        let error = loader.load_default().unwrap_err();
        assert!(error.to_string().contains("working set"), "{error}");
        let extended = loader
            .load_toml("[extend]\nuseDefault = true\n")
            .unwrap_err();
        assert!(extended.to_string().contains("working set"), "{extended:?}");
    }

    #[test]
    fn an_extending_rule_replaces_a_builtin_bytes_regex() {
        let pack = "[[rules]]\nid = \"rustleaks.bytes-sample\"\n\
                    regex = { dialect = \"bytes-v1\", pattern = \"marker=([A-Z]{8})\" }\n\
                    keywords = [\"marker=\"]\n";
        let base = compile_rule_files(&[pack]).unwrap();
        assert!(
            base.rules["rustleaks.bytes-sample"]
                .native_byte_matcher
                .is_some()
        );
        let mut loader = ConfigLoader::new();
        loader.builtin_rules_for_test(base);
        let config = loader
            .load_toml(
                "[extend]\nuseDefault = true\n[[rules]]\nid = \"rustleaks.bytes-sample\"\n\
                 regex = '''other=([a-z]{8})'''\nkeywords = [\"other=\"]\n",
            )
            .unwrap();
        let rule = &config.rules["rustleaks.bytes-sample"];
        assert!(rule.native_byte_matcher.is_none());
        assert!(rule.regex_matcher.is_some());
        let engine = crate::Engine::builder(config).build().unwrap();
        let found = |input: &[u8]| {
            engine
                .scan_fragment(&Fragment::new(input), &ScanOptions::default())
                .findings()
                .len()
        };
        assert_eq!(found(b"other=abcdefgh"), 1);
        assert_eq!(found(b"marker=ABCDEFGH"), 0);
    }
}
