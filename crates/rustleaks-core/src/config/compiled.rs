use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, OnceLock};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

use crate::go_unicode::lowercase_bytes as go_lowercase_bytes;
use crate::native::join::NativeJoin;
use crate::native::predicate::NativePredicate;
use crate::native::{NativeEntropy, NativeKeyword, NativeRequired};
use crate::regex::{GoRegex, NativeByteRegex};

use super::{
    Condition, ConfigExtension, ConfigOrigin, ConfigWarning, RegexTarget, RequiredRuleSpec,
};

/// A validated, normalized allowlist. Pattern strings remain inspectable while
/// executable matcher state is immutable and private.
#[derive(Clone)]
pub struct CompiledAllowlist {
    pub(crate) description: String,
    pub(crate) condition: Condition,
    pub(crate) commits: BTreeSet<String>,
    pub(crate) paths: Vec<String>,
    pub(crate) regex_target: RegexTarget,
    pub(crate) regexes: Vec<String>,
    pub(crate) stop_words: BTreeSet<String>,
    pub(crate) path_matcher: Option<GoRegex>,
    pub(crate) regex_matcher: Option<GoRegex>,
    pub(crate) stopword_matcher: Option<StopwordMatcher>,
}

/// A matcher for the nonempty lowercased stop words of an allowlist, shared
/// by the allowlists that have the same words.
///
/// Built-in allowlists build it on first use, because most scans never check
/// a stop word. Others build it when they load, so that an error is a load
/// error.
#[derive(Clone)]
pub(crate) struct StopwordMatcher(Arc<StopwordState>);

struct StopwordState {
    words: Box<[String]>,
    built: OnceLock<AhoCorasick>,
}

impl StopwordMatcher {
    /// Builds the matcher now.
    pub(crate) fn build(words: Vec<String>) -> Result<Self, aho_corasick::BuildError> {
        let matcher = Self::builder().build(&words)?;
        Ok(Self(Arc::new(StopwordState {
            words: words.into_boxed_slice(),
            built: OnceLock::from(matcher),
        })))
    }

    /// Defers the build to the first search. The words must be ones that
    /// [`Self::build`] accepts.
    pub(crate) fn deferred(words: Vec<String>) -> Self {
        Self(Arc::new(StopwordState {
            words: words.into_boxed_slice(),
            built: OnceLock::new(),
        }))
    }

    fn builder() -> AhoCorasickBuilder {
        let mut builder = AhoCorasickBuilder::new();
        // `contains_stop_word` relies on ASCII case being ignored.
        builder
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(true);
        builder
    }

    fn get(&self) -> &AhoCorasick {
        self.0.built.get_or_init(|| {
            Self::builder()
                .build(&self.0.words)
                .expect("built-in stop words build their matcher")
        })
    }
}

impl CompiledAllowlist {
    /// Returns the human-readable description.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Returns the normalized criterion combination condition.
    #[must_use]
    pub fn condition(&self) -> &Condition {
        &self.condition
    }

    /// Iterates normalized, deduplicated commit identifiers.
    #[must_use]
    pub fn commits(&self) -> impl ExactSizeIterator<Item = &str> {
        self.commits.iter().map(String::as_str)
    }

    /// Returns path pattern source strings.
    #[must_use]
    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    /// Returns the normalized content-pattern target.
    #[must_use]
    pub fn regex_target(&self) -> &RegexTarget {
        &self.regex_target
    }

    /// Returns content pattern source strings.
    #[must_use]
    pub fn regexes(&self) -> &[String] {
        &self.regexes
    }

    /// Iterates normalized, deduplicated stop words.
    #[must_use]
    pub fn stop_words(&self) -> impl ExactSizeIterator<Item = &str> {
        self.stop_words.iter().map(String::as_str)
    }

    /// Whether a stored commit equals `commit` lowercased like Go.
    pub(crate) fn commit_allowed(&self, commit: &[u8]) -> bool {
        if commit.is_empty() || self.commits.is_empty() {
            return false;
        }
        if commit.is_ascii() {
            // Go lowercases ASCII byte by byte, so this compares with the
            // lowercased commit without building it.
            return self.commits.iter().any(|stored| {
                stored.len() == commit.len()
                    && stored
                        .bytes()
                        .zip(commit)
                        .all(|(stored, byte)| stored == byte.to_ascii_lowercase())
            });
        }
        let normalized = go_lowercase_bytes(commit);
        self.commits
            .iter()
            .any(|stored| stored.as_bytes() == normalized)
    }

    /// Whether a `paths` match is enough for this allowlist to hide every
    /// finding of a file, whatever the commit and the content are.
    fn path_alone_decides(&self) -> bool {
        match self.condition {
            Condition::Or => true,
            Condition::And => {
                self.commits.is_empty() && self.regexes.is_empty() && self.stop_words.is_empty()
            }
            Condition::Unknown(_) => false,
        }
    }

    pub(crate) fn path_allowed(&self, path: &[u8]) -> bool {
        !path.is_empty()
            && self
                .path_matcher
                .as_ref()
                .is_some_and(|matcher| matcher.is_match(path))
    }

    // Unbudgeted version used by the allowlist tests as a reference.
    #[cfg(test)]
    pub(crate) fn regex_allowed(&self, target: &[u8]) -> bool {
        !target.is_empty()
            && self
                .regex_matcher
                .as_ref()
                .is_some_and(|matcher| matcher.is_match(target))
    }

    pub(crate) fn contains_stop_word(&self, secret: &[u8]) -> bool {
        if secret.is_empty() {
            return false;
        }
        let Some(matcher) = self.stopword_matcher.as_ref().map(StopwordMatcher::get) else {
            return false;
        };
        // The stop words are lowercased, so they hold no ASCII capital, and
        // the matcher ignores ASCII case. Go lowercases ASCII byte by byte,
        // so an ASCII secret matches as it is. A lowercased secret holds no
        // ASCII capital either, so ignoring ASCII case changes nothing there.
        if secret.is_ascii() {
            return matcher.is_match(secret);
        }
        let normalized = go_lowercase_bytes(secret);
        matcher.is_match(&normalized)
    }
}

impl fmt::Debug for CompiledAllowlist {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompiledAllowlist")
            .field("description", &self.description)
            .field("condition", &self.condition)
            .field("commits", &self.commits)
            .field("paths", &self.paths)
            .field("regex_target", &self.regex_target)
            .field("regexes", &self.regexes)
            .field("stop_words", &self.stop_words)
            .finish_non_exhaustive()
    }
}

impl PartialEq for CompiledAllowlist {
    fn eq(&self, other: &Self) -> bool {
        self.description == other.description
            && self.condition == other.condition
            && self.commits == other.commits
            && self.paths == other.paths
            && self.regex_target == other.regex_target
            && self.regexes == other.regexes
            && self.stop_words == other.stop_words
    }
}

impl Eq for CompiledAllowlist {}

/// An immutable, configuration-validated rule with inspectable pattern text.
/// Executable regex dialects and native metadata remain private.
#[derive(Clone, Debug, PartialEq)]
pub struct CompiledRule {
    pub(crate) id: String,
    pub(crate) description: String,
    pub(crate) path: Option<String>,
    pub(crate) regex: Option<String>,
    pub(crate) path_matcher: Option<GoRegex>,
    pub(crate) regex_matcher: Option<GoRegex>,
    pub(crate) secret_group: i64,
    pub(crate) entropy: f64,
    pub(crate) native_entropy: Option<NativeEntropy>,
    pub(crate) native_predicate: Option<NativePredicate>,
    pub(crate) native_required: Option<NativeRequired>,
    pub(crate) native_byte_matcher: Option<NativeByteRegex>,
    pub(crate) native_keywords: Option<Vec<NativeKeyword>>,
    pub(crate) keywords: Vec<String>,
    pub(crate) tags: Vec<String>,
    pub(crate) allowlists: Vec<CompiledAllowlist>,
    pub(crate) required: Vec<RequiredRuleSpec>,
    pub(crate) skip_report: bool,
    /// IDs of the rules whose finding replaces a finding of this rule with
    /// the same file, commit, secret and exact secret range. Set only from
    /// the reviewed `[[overlaps]]` entries of the built-in rule files.
    pub(crate) native_replaced_by: Vec<String>,
    /// The join that extends a match over the lines that continue it. Set
    /// only from the `[[joins]]` entries of the built-in rule files.
    pub(crate) native_join: Option<NativeJoin>,
}

impl CompiledRule {
    /// Returns the stable rule ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the human-readable description.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Returns the optional path pattern source.
    #[must_use]
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// Returns the optional content pattern source.
    #[must_use]
    pub fn regex(&self) -> Option<&str> {
        self.regex.as_deref()
    }

    /// Returns the configured secret capture group.
    #[must_use]
    pub fn secret_group(&self) -> i64 {
        self.secret_group
    }

    /// Returns the configured scalar minimum entropy.
    ///
    /// This is zero for a native byte-entropy predicate. Inspect
    /// [`Self::native_entropy`] for that predicate's complete metadata.
    #[must_use]
    pub fn entropy(&self) -> f64 {
        self.entropy
    }

    /// Returns a native predicate's algorithm, rejection comparator and threshold.
    ///
    /// `byte-shannon-f64-v1` counts bytes in ascending order and divides each
    /// count by the byte length in binary64. `lt` rejects entropy below the
    /// threshold; `le` also rejects equality. Zero remains an active threshold.
    /// Native metadata survives cloning, rule selection and engine construction.
    #[must_use]
    pub fn native_entropy(&self) -> Option<(&'static str, &'static str, f64)> {
        self.native_entropy.map(NativeEntropy::metadata)
    }

    /// Returns the versioned bounded predicate algorithm, when configured.
    #[must_use]
    pub fn native_predicate_algorithm(&self) -> Option<&'static str> {
        self.native_predicate
            .as_ref()
            .map(NativePredicate::algorithm)
    }

    /// Returns normalized pre-filter keywords in effective rule order.
    #[must_use]
    pub fn keywords(&self) -> &[String] {
        &self.keywords
    }

    /// Returns reporting tags in effective rule order.
    #[must_use]
    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    /// Returns validated allowlist data.
    #[must_use]
    pub fn allowlists(&self) -> &[CompiledAllowlist] {
        &self.allowlists
    }

    /// Returns composite-rule dependencies.
    #[must_use]
    pub fn required_rules(&self) -> &[RequiredRuleSpec] {
        &self.required
    }

    /// Returns whether reporting is suppressed for this rule.
    #[must_use]
    pub fn skip_report(&self) -> bool {
        self.skip_report
    }

    /// IDs of the rules that this rule needs before it reports. The required
    /// rules also list the helpers of a `buffer-v1` relation.
    pub(crate) fn helper_ids(&self) -> impl Iterator<Item = &str> {
        self.required.iter().map(|required| required.id.as_str())
    }

    /// Makes a rule that is kept only for another rule a helper that does
    /// not report and keeps no overlaps.
    pub(crate) fn into_helper(mut self) -> Self {
        self.skip_report = true;
        self.native_replaced_by.clear();
        self
    }
}

/// Immutable, shareable effective configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct CompiledConfig {
    pub(crate) title: String,
    pub(crate) description: String,
    pub(crate) extension: ConfigExtension,
    pub(crate) origin: Option<ConfigOrigin>,
    pub(crate) rules: BTreeMap<String, CompiledRule>,
    pub(crate) ordered_rule_ids: Vec<String>,
    pub(crate) keywords: BTreeSet<String>,
    pub(crate) allowlists: Vec<CompiledAllowlist>,
    pub(crate) min_version: String,
    pub(crate) requires_newer_version: bool,
    pub(crate) targeted_allowlists: Vec<(Vec<String>, CompiledAllowlist)>,
    pub(crate) warnings: Vec<ConfigWarning>,
    pub(crate) warnings_omitted: usize,
}

impl CompiledConfig {
    /// Maximum rule IDs, distinct keywords, and targeted allowlist entries in
    /// one projected configuration.
    pub const MAX_SELECTED_RULES: usize = 4_096;
    /// Maximum inspectable source text copied into one rule projection.
    pub const MAX_SELECTED_BYTES: usize = 8 * 1_024 * 1_024;
    /// Maximum warnings kept in [`Self::warnings`].
    pub const MAX_WARNINGS: usize = 100;

    /// Returns the top-level title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the top-level description.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Returns the original top-level extension directive.
    #[must_use]
    pub fn extension(&self) -> &ConfigExtension {
        &self.extension
    }

    /// Returns the source origin, when supplied.
    #[must_use]
    pub fn origin(&self) -> Option<&ConfigOrigin> {
        self.origin.as_ref()
    }

    /// Returns final rules by ID. Duplicate source IDs use the last value.
    #[must_use]
    pub fn rules(&self) -> &BTreeMap<String, CompiledRule> {
        &self.rules
    }

    /// Looks up a final rule by ID.
    #[must_use]
    pub fn rule(&self, id: &str) -> Option<&CompiledRule> {
        self.rules.get(id)
    }

    /// IDs in the order that findings are reported. Duplicate IDs remain
    /// duplicate.
    #[must_use]
    pub fn ordered_rule_ids(&self) -> &[String] {
        &self.ordered_rule_ids
    }

    /// Rules in report order. As in Go, duplicate IDs resolve to the final
    /// map entry and therefore may yield the same rule more than once.
    #[must_use]
    pub fn ordered_rules(&self) -> impl ExactSizeIterator<Item = &CompiledRule> {
        self.ordered_rule_ids
            .iter()
            .map(|id| &self.rules[id.as_str()])
    }

    /// Returns an immutable configuration containing only the requested
    /// effective rules, preserving request order and duplicates for reports.
    ///
    /// The rules that a selected, reporting rule needs (required rules and
    /// `buffer-v1` helpers) stay in the projection as rules that do not
    /// report, even when they are not selected. They are not in
    /// [`Self::ordered_rule_ids`].
    ///
    /// # Errors
    ///
    /// Returns [`RuleSelectionError`] for the first unknown rule ID.
    pub fn select_rules<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, RuleSelectionError> {
        let mut selected_ids = Vec::new();
        for id in ids {
            if selected_ids.len() == Self::MAX_SELECTED_RULES {
                return Err(RuleSelectionError::limit(Self::MAX_SELECTED_RULES));
            }
            selected_ids
                .try_reserve(1)
                .map_err(|_| RuleSelectionError::allocation())?;
            selected_ids.push(try_copy_selection_string(id)?);
        }
        let helper_ids = self.selection_helpers(&selected_ids);
        self.validate_selection(&selected_ids, &helper_ids)?;
        let mut rules = BTreeMap::new();
        let mut keywords = BTreeSet::new();
        for id in &selected_ids {
            let Some(rule) = self.rules.get(id) else {
                return Err(RuleSelectionError::not_found(try_copy_selection_string(
                    id,
                )?));
            };
            let mut rule = rule.clone();
            // Like required rules, a reviewed overlap applies only within the
            // selected rules.
            rule.native_replaced_by
                .retain(|keeper| selected_ids.contains(keeper));
            for keyword in &rule.keywords {
                if keywords.len() == Self::MAX_SELECTED_RULES
                    && !keywords.contains(keyword.as_str())
                {
                    return Err(RuleSelectionError::limit(Self::MAX_SELECTED_RULES));
                }
                keywords.insert(try_copy_selection_string(keyword)?);
            }
            rules.insert(try_copy_selection_string(id)?, rule);
        }
        for id in helper_ids {
            let rule = self.rules[id].clone().into_helper();
            for keyword in &rule.keywords {
                if keywords.len() == Self::MAX_SELECTED_RULES
                    && !keywords.contains(keyword.as_str())
                {
                    return Err(RuleSelectionError::limit(Self::MAX_SELECTED_RULES));
                }
                keywords.insert(try_copy_selection_string(keyword)?);
            }
            rules.insert(try_copy_selection_string(id)?, rule);
        }
        let mut targeted_allowlists = Vec::new();
        for (targets, allowlist) in &self.targeted_allowlists {
            let mut selected = Vec::new();
            for target in targets
                .iter()
                .filter(|target| rules.contains_key(target.as_str()))
            {
                if selected.len() == Self::MAX_SELECTED_RULES {
                    return Err(RuleSelectionError::limit(Self::MAX_SELECTED_RULES));
                }
                selected
                    .try_reserve(1)
                    .map_err(|_| RuleSelectionError::allocation())?;
                selected.push(try_copy_selection_string(target)?);
            }
            if !selected.is_empty() {
                if targeted_allowlists.len() == Self::MAX_SELECTED_RULES {
                    return Err(RuleSelectionError::limit(Self::MAX_SELECTED_RULES));
                }
                targeted_allowlists
                    .try_reserve(1)
                    .map_err(|_| RuleSelectionError::allocation())?;
                targeted_allowlists.push((selected, allowlist.clone()));
            }
        }
        Ok(Self {
            title: self.title.clone(),
            description: self.description.clone(),
            min_version: self.min_version.clone(),
            requires_newer_version: self.requires_newer_version,
            origin: self.origin.clone(),
            rules,
            ordered_rule_ids: selected_ids,
            keywords,
            allowlists: self.allowlists.clone(),
            extension: self.extension.clone(),
            targeted_allowlists,
            warnings: self.warnings.clone(),
            warnings_omitted: self.warnings_omitted,
        })
    }

    /// IDs of the rules, not selected, that a selected reporting rule needs.
    fn selection_helpers(&self, selected_ids: &[String]) -> Vec<&str> {
        let selected = selected_ids
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        selected
            .iter()
            .filter_map(|id| self.rules.get(*id))
            .filter(|rule| !rule.skip_report)
            .flat_map(CompiledRule::helper_ids)
            .filter(|id| !selected.contains(id) && self.rules.contains_key(*id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn validate_selection(
        &self,
        selected_ids: &[String],
        helper_ids: &[&str],
    ) -> Result<(), RuleSelectionError> {
        let mut selected_bytes = self
            .title
            .len()
            .checked_add(self.description.len())
            .and_then(|size| size.checked_add(self.min_version.len()))
            .ok_or_else(RuleSelectionError::size_limit)?;
        selected_bytes = checked_selection_size(selected_bytes, self.extension.path.len())?;
        selected_bytes = checked_selection_size(selected_bytes, self.extension.url.len())?;
        for id in &self.extension.disabled_rules {
            selected_bytes = checked_selection_size(selected_bytes, id.len())?;
        }
        if let Some(origin) = &self.origin {
            let length = match origin {
                ConfigOrigin::Path(path) => path.as_os_str().as_encoded_bytes().len(),
                ConfigOrigin::Virtual(value) => value.len(),
                ConfigOrigin::EmbeddedDefault => 0,
            };
            selected_bytes = checked_selection_size(selected_bytes, length)?;
        }
        for allowlist in &self.allowlists {
            selected_bytes = add_allowlist_size(selected_bytes, allowlist)?;
        }
        for id in selected_ids {
            // A rule that `disabledRules` turned off but another rule still
            // needs is compiled without being listed. Selecting it by ID
            // gives an unknown-rule error.
            let listed = self.ordered_rule_ids.iter().any(|listed| listed == id);
            let Some(rule) = self.rules.get(id).filter(|_| listed) else {
                return Err(RuleSelectionError::not_found(try_copy_selection_string(
                    id,
                )?));
            };
            selected_bytes = add_rule_size(selected_bytes, rule)?;
        }
        for id in helper_ids {
            selected_bytes = add_rule_size(selected_bytes, &self.rules[*id])?;
        }
        for (targets, allowlist) in &self.targeted_allowlists {
            if targets
                .iter()
                .any(|target| selected_ids.iter().any(|id| id == target))
            {
                selected_bytes = add_allowlist_size(selected_bytes, allowlist)?;
                for target in targets {
                    selected_bytes = checked_selection_size(selected_bytes, target.len())?;
                }
            }
        }
        if selected_bytes > Self::MAX_SELECTED_BYTES {
            return Err(RuleSelectionError::size_limit());
        }
        Ok(())
    }

    /// Returns the normalized global keyword set.
    #[must_use]
    pub fn keywords(&self) -> &BTreeSet<String> {
        &self.keywords
    }

    /// Returns global allowlists not targeted to individual rules.
    #[must_use]
    pub fn allowlists(&self) -> &[CompiledAllowlist] {
        &self.allowlists
    }

    /// Returns whether a source adapter can skip a file by its path, before
    /// it reads the file.
    ///
    /// The answer is `true` when the path alone hides every finding of the
    /// file: a global allowlist without `targetRules` matches it with a
    /// `paths` expression and needs nothing else. That is so under `OR`,
    /// and under `AND` when `paths` is the only criterion of the allowlist.
    /// Under `AND` beside `commits`, `regexes` or `stopwords`, the file is
    /// not skipped, and the scan decides for each finding. `windows_path`
    /// is the original native spelling used by Windows in addition to the
    /// slash-normalized logical path.
    #[must_use]
    pub fn source_path_allowed(&self, path: &[u8], windows_path: Option<&[u8]>) -> bool {
        self.allowlists.iter().any(|allowlist| {
            allowlist.path_alone_decides()
                && (allowlist.path_allowed(path)
                    || windows_path.is_some_and(|candidate| allowlist.path_allowed(candidate)))
        })
    }

    /// Returns the source `minVersion` spelling.
    #[must_use]
    pub fn min_version(&self) -> &str {
        &self.min_version
    }

    /// Whether an explicitly configured current version is below minVersion.
    #[must_use]
    pub fn requires_newer_version(&self) -> bool {
        self.requires_newer_version
    }

    /// Settings of this configuration, or of a configuration that it
    /// extends, that have no effect because of how `[extend]` merges a base.
    ///
    /// The warnings follow the `[extend]` levels, from the top file down.
    /// At most [`Self::MAX_WARNINGS`] are kept; [`Self::warnings_omitted`]
    /// counts the others. The loader logs nothing; the CLI logs each
    /// warning. See [`ConfigWarning`].
    #[must_use]
    pub fn warnings(&self) -> &[ConfigWarning] {
        &self.warnings
    }

    /// The number of warnings left out of [`Self::warnings`] after the
    /// first [`Self::MAX_WARNINGS`].
    #[must_use]
    pub fn warnings_omitted(&self) -> usize {
        self.warnings_omitted
    }
}

/// A rule selection failed.
///
/// A requested rule ID is unknown, the selection exceeds a count or size
/// limit, or memory for the selected rules cannot be reserved.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error(transparent)]
pub struct RuleSelectionError {
    kind: RuleSelectionErrorKind,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
enum RuleSelectionErrorKind {
    #[error("requested rule {0} not found in rules")]
    NotFound(String),
    #[error("rule selection exceeds the {maximum}-item safety limit")]
    Limit { maximum: usize },
    #[error("could not allocate projected rule selection")]
    Allocation,
    #[error(
        "rule selection exceeds the {}-byte safety limit",
        CompiledConfig::MAX_SELECTED_BYTES
    )]
    SizeLimit,
}

impl RuleSelectionError {
    const fn not_found(rule_id: String) -> Self {
        Self {
            kind: RuleSelectionErrorKind::NotFound(rule_id),
        }
    }

    const fn limit(maximum: usize) -> Self {
        Self {
            kind: RuleSelectionErrorKind::Limit { maximum },
        }
    }

    const fn allocation() -> Self {
        Self {
            kind: RuleSelectionErrorKind::Allocation,
        }
    }

    const fn size_limit() -> Self {
        Self {
            kind: RuleSelectionErrorKind::SizeLimit,
        }
    }

    /// Returns the unknown rule ID, or an empty string when a limit or an
    /// allocation failed.
    #[must_use]
    pub fn rule_id(&self) -> &str {
        match &self.kind {
            RuleSelectionErrorKind::NotFound(rule_id) => rule_id,
            _ => "",
        }
    }
}

fn try_copy_selection_string(value: &str) -> Result<String, RuleSelectionError> {
    let mut copied = String::new();
    copied
        .try_reserve_exact(value.len())
        .map_err(|_| RuleSelectionError::allocation())?;
    copied.push_str(value);
    Ok(copied)
}

fn checked_selection_size(current: usize, additional: usize) -> Result<usize, RuleSelectionError> {
    current
        .checked_add(additional)
        .filter(|size| *size <= CompiledConfig::MAX_SELECTED_BYTES)
        .ok_or_else(RuleSelectionError::size_limit)
}

fn add_rule_size(current: usize, rule: &CompiledRule) -> Result<usize, RuleSelectionError> {
    let mut size = checked_selection_size(current, rule.id.len())?;
    size = checked_selection_size(size, rule.description.len())?;
    for value in rule
        .path
        .iter()
        .chain(rule.regex.iter())
        .chain(rule.keywords.iter())
        .chain(rule.tags.iter())
        .chain(rule.required.iter().map(|required| &required.id))
    {
        size = checked_selection_size(size, value.len())?;
    }
    if rule.native_byte_matcher.is_some() {
        size = checked_selection_size(size, "bytes-v1".len())?;
    }
    if let Some(predicate) = &rule.native_predicate {
        size = checked_selection_size(size, predicate.retained_bytes())?;
    }
    if let Some(join) = rule.native_join {
        size = checked_selection_size(size, join.algorithm().len())?;
    }
    if let Some(keywords) = &rule.native_keywords {
        for keyword in keywords {
            size = checked_selection_size(size, keyword.retained_bytes())?;
        }
    }
    for allowlist in &rule.allowlists {
        size = add_allowlist_size(size, allowlist)?;
    }
    Ok(size)
}

fn add_allowlist_size(
    current: usize,
    allowlist: &CompiledAllowlist,
) -> Result<usize, RuleSelectionError> {
    let mut size = checked_selection_size(current, allowlist.description.len())?;
    for value in allowlist
        .commits
        .iter()
        .chain(allowlist.paths.iter())
        .chain(allowlist.regexes.iter())
        .chain(allowlist.stop_words.iter())
    {
        size = checked_selection_size(size, value.len())?;
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::CompiledAllowlist;
    use crate::config::ConfigLoader;
    use crate::go_unicode::lowercase_bytes;

    /// Inputs for comparing the allowlist checks with their definitions:
    /// mixed ASCII case, runes that lowercase to ASCII or change length, and
    /// invalid bytes.
    const MIXED_INPUTS: &[&[u8]] = &[
        b"",
        b"a",
        b"A",
        b"ABCdef0123",
        b"abcdef0123",
        b"ABCDEF0123",
        b"abcdef012",
        b"abcdef01234",
        b"prefix FAKE suffix",
        b"FaKe",
        b"fak",
        b"KX",
        b"kx",
        "\u{212a}X".as_bytes(),
        "\u{212a}x".as_bytes(),
        "İX".as_bytes(),
        "ÉCOLE".as_bytes(),
        "école".as_bytes(),
        "E\u{301}COLE".as_bytes(),
        "Ⱥ".as_bytes(),
        "ⱥ".as_bytes(),
        b"\xff\x80",
        b"x\xffX",
        b"\xe2\x82",
    ];

    fn allowlist(specification: &str) -> CompiledAllowlist {
        let config = ConfigLoader::new()
            .load_toml(&format!(
                "[[rules]]\nid = \"probe\"\nregex = \".+\"\n\n[[allowlists]]\n{specification}\n"
            ))
            .unwrap();
        config.allowlists.into_iter().next().unwrap()
    }

    #[test]
    fn stopword_presence_handles_ascii_overlaps_and_empty_input() {
        let compiled = allowlist(r#"stopwords = ["he", "she", "FaKe"]"#);
        for (input, expected) in [
            (b"she".as_slice(), true),
            (b"SHE".as_slice(), true),
            (b"prefix FAKE suffix".as_slice(), true),
            (b"real".as_slice(), false),
            (b"".as_slice(), false),
        ] {
            assert_eq!(compiled.contains_stop_word(input), expected, "{input:?}");
        }

        let overlapping = allowlist(r#"stopwords = ["a", "aa", "aaa", "aaaa"]"#);
        assert!(overlapping.contains_stop_word(b"aaaaaaaaaaaaaaaa"));
        assert!(!overlapping.contains_stop_word(b"bbbbbbbbbbbbbbbb"));
    }

    #[test]
    fn absent_and_empty_stopword_matchers_never_match() {
        for specification in [r"paths = ['never']", r#"stopwords = [""]"#] {
            let compiled = allowlist(specification);
            assert!(compiled.stopword_matcher.is_none());
            for input in [
                b"".as_slice(),
                b"nonempty".as_slice(),
                b"\xff\x80".as_slice(),
            ] {
                assert!(!compiled.contains_stop_word(input), "{input:?}");
            }
        }
    }

    #[test]
    fn stopword_presence_uses_go_simple_lowercase_without_normalization() {
        let compiled = allowlist(r#"stopwords = ["IX", "ÉCOLE"]"#);
        for (input, expected) in [
            ("İX", true),
            ("ix", true),
            ("ÉCOLE", true),
            ("école", true),
            ("i\u{307}x", false),
            ("E\u{301}COLE", false),
            ("other", false),
        ] {
            assert_eq!(
                compiled.contains_stop_word(input.as_bytes()),
                expected,
                "{input:?}"
            );
        }
    }

    #[test]
    fn stopword_presence_preserves_each_invalid_byte_as_one_rune_error() {
        let compiled = allowlist(r#"stopwords = ["��"]"#);
        for (input, expected) in [
            (b"\xff\x80".as_slice(), true),
            (b"\xe2\x82".as_slice(), true),
            (b"\xff".as_slice(), false),
            ("�".as_bytes(), false),
            ("é".as_bytes(), false),
            (b"".as_slice(), false),
        ] {
            assert_eq!(compiled.contains_stop_word(input), expected, "{input:?}");
        }
    }

    #[test]
    fn commit_checks_equal_the_lowercased_commit() {
        let compiled = allowlist(r#"commits = ["ABCdef0123", " KX ", "É", "Ⱥ", "x\uFFFDX"]"#);
        for commit in MIXED_INPUTS {
            let lowered = lowercase_bytes(commit);
            let expected = !commit.is_empty()
                && compiled
                    .commits
                    .iter()
                    .any(|stored| stored.as_bytes() == lowered);
            assert_eq!(compiled.commit_allowed(commit), expected, "{commit:?}");
        }
        for (commit, expected) in [
            (b"ABCDEF0123".as_slice(), true),
            (b"abcdef012".as_slice(), false),
            ("\u{212a}X".as_bytes(), true),
            ("é".as_bytes(), true),
            ("ⱥ".as_bytes(), true),
            (b"e".as_slice(), false),
            (b"".as_slice(), false),
        ] {
            assert_eq!(compiled.commit_allowed(commit), expected, "{commit:?}");
        }

        let without_commits = allowlist(r"paths = ['never']");
        for commit in MIXED_INPUTS {
            assert!(!without_commits.commit_allowed(commit), "{commit:?}");
        }
    }

    #[test]
    fn stopword_checks_equal_a_search_of_the_lowercased_secret() {
        let compiled = allowlist(
            r#"stopwords = ["FaKe", "kx", "ÉCOLE", "ⱥ", "\uFFFD\uFFFD", "x\uFFFDx", "b_C"]"#,
        );
        let words = compiled
            .stop_words
            .iter()
            .filter(|word| !word.is_empty())
            .map(String::as_bytes)
            .collect::<Vec<_>>();
        let mut inputs = MIXED_INPUTS.to_vec();
        inputs.extend([b"ab_cd".as_slice(), b"AB_CD", b"ab-cd"]);
        for (index, input) in inputs.into_iter().enumerate() {
            let lowered = lowercase_bytes(input);
            let expected = !input.is_empty()
                && words
                    .iter()
                    .any(|word| lowered.windows(word.len()).any(|window| window == *word));
            assert_eq!(
                compiled.contains_stop_word(input),
                expected,
                "input {index}"
            );
        }
        assert!(compiled.contains_stop_word(b"AB_CD"));
        assert!(compiled.contains_stop_word("\u{212a}X".as_bytes()));
        assert!(!compiled.contains_stop_word(b"ab-cd"));
    }
}
