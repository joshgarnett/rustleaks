//! The detection engine.

use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::{Bound, Range};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};

use crate::config::{
    CompiledAllowlist, CompiledConfig, CompiledRule, Condition, RegexTarget, RequiredRuleSpec,
};
use crate::decoder::{
    DecodeCheckpoint, Decoder, EncodedSegment, adjust_match_index, current_line,
    segments_with_decoded_overlap, tags as decoder_tags,
};
use crate::go_unicode::{chars as go_chars, lowercase_bytes as go_lowercase_bytes, lowercase_into};
use crate::model::{
    ByteRange, ByteText, Finding, FindingBuilder, FindingRange, Fragment, Location,
    RequiredFinding, ScanOptions, has_decoded_tag,
};
use crate::native::{NativeKeyword, NativeRelation, NativeRequired};
use crate::regex::{
    ATTEMPT_COST_FLOOR, AnchorBranch, ByteSpan, Caches, CaptureScratch, GoRegex, LiteralSet,
    MIN_BOUNDED_LITERAL_LEN, NativeByteRegex, NormalizedHaystack, RegexCaches,
};

/// Largest total keyword length that receives a full DFA prefilter.
///
/// States are bounded by keyword bytes and a full table can reach one
/// kilobyte per state, so this cap keeps the table at about 17 MiB. Larger
/// keyword sets keep the automaton kind chosen by the builder.
const KEYWORD_DFA_BYTE_LIMIT: usize = 16 * 1024;
/// Largest summed length of all keyword prefixes that receives a full DFA.
///
/// Building a state's row follows a failure chain for each byte class the
/// state has no transition on, and that chain is no longer than the state's
/// depth. Every state is a keyword prefix, so this sum bounds the summed
/// depths, and a long keyword counts quadratically. Larger sums keep the
/// automaton kind chosen by the builder.
const KEYWORD_DFA_PREFIX_LIMIT: usize = 64 * 1024;
const ALLOW_SIGNATURE: &[u8] = b"gitleaks:allow";
const RUSTLEAKS_ALLOW_SIGNATURE: &[u8] = b"rustleaks:allow";

/// A synchronous, runtime-independent cancellation signal for one scan.
///
/// The engine polls this signal between bounded units of owned work. A regular
/// expression search and one individual encoding transform are indivisible.
/// Without a collected-span limit, whole-rule enumeration is also indivisible.
/// A collected-span limit adds a cancellation poll before each span append.
/// Candidate work checkpoints follow eager enumeration; decoder candidate
/// loops are checkpointed between transforms.
/// Cancellation requested inside an indivisible operation is observed at the
/// next checkpoint.
pub trait ScanCancellation: Send + Sync {
    /// Returns whether the current scan should stop.
    fn is_cancelled(&self) -> bool;

    /// Returns whether a poll only reads the signal's current state, such as
    /// a flag, so that polls with no work between them give the same answer.
    ///
    /// When this is true, the engine polls once for a run of work units that
    /// it charges together, such as one unit per byte of an input, instead of
    /// once per unit. Cancellation that arrives during such a run is then
    /// seen at a later checkpoint, so a cancelled scan can report more work
    /// units than with one poll per unit, never fewer. The default is false.
    fn reads_state_only(&self) -> bool {
        false
    }
}

impl ScanCancellation for AtomicBool {
    fn is_cancelled(&self) -> bool {
        self.load(Ordering::Acquire)
    }

    fn reads_state_only(&self) -> bool {
        true
    }
}

impl<F> ScanCancellation for F
where
    F: Fn() -> bool + Send + Sync,
{
    fn is_cancelled(&self) -> bool {
        self()
    }
}

/// Inclusive aggregate limits for one controlled fragment scan.
///
/// All limits are optional. `decoded_bytes` counts the byte length of every
/// successful decoded pass before that pass is scanned. `work_units` counts
/// explicit engine checkpoints: scan-pass starts, decode attempts, emitted
/// keyword matches, decoder matches/candidates/segments and predecessor
/// comparisons, rule evaluations, content-match candidates, required-rule
/// specifications, required-to-primary proximity comparisons, bounded native
/// predicate transforms and decoded-pattern checks, and tokenizer pieces and
/// merge iterations. Predicate transforms do not consume `decoded_bytes`. An admitted
/// `finding_record` is a primary finding, an auxiliary finding candidate, or a
/// projected required finding. These units are defensive resource controls,
/// not stable performance measurements. Finding payload, collected spans and
/// regex normalization have separate preallocation admission limits. These
/// count logical payload, not allocator capacities or total process memory.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScanBudget {
    decoded_bytes: Option<usize>,
    work_units: Option<usize>,
    finding_records: Option<usize>,
    finding_payload_bytes: Option<usize>,
    collected_spans: Option<usize>,
    normalization_bytes: Option<usize>,
}

impl ScanBudget {
    /// Returns an unlimited budget.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            decoded_bytes: None,
            work_units: None,
            finding_records: None,
            finding_payload_bytes: None,
            collected_spans: None,
            normalization_bytes: None,
        }
    }

    /// Sets the inclusive cumulative decoded-byte limit.
    #[must_use]
    pub const fn max_decoded_bytes(mut self, maximum: usize) -> Self {
        self.decoded_bytes = Some(maximum);
        self
    }

    /// Sets the inclusive engine work-unit limit.
    #[must_use]
    pub const fn max_work_units(mut self, maximum: usize) -> Self {
        self.work_units = Some(maximum);
        self
    }

    /// Sets the inclusive admitted finding-record limit.
    #[must_use]
    pub const fn max_finding_records(mut self, maximum: usize) -> Self {
        self.finding_records = Some(maximum);
        self
    }

    /// Limits cumulative owned finding byte fields, admitted before copying.
    ///
    /// Counts primary, auxiliary and projected fields even if later discarded.
    /// Excludes capacities, record overhead, session decoration and redaction.
    #[must_use]
    pub const fn max_finding_payload_bytes(mut self, maximum: usize) -> Self {
        self.finding_payload_bytes = Some(maximum);
        self
    }

    /// Limits cumulative whole-match spans collected for rules and decoding.
    ///
    /// Admission precedes each append. Decoder candidate and filtered vectors
    /// have at most one entry per admitted decoder span. This is not a heap cap.
    #[must_use]
    pub const fn max_collected_spans(mut self, maximum: usize) -> Self {
        self.collected_spans = Some(maximum);
        self
    }

    /// Limits cumulative regex normalization bytes and offset-map payload.
    ///
    /// Valid UTF-8 is borrowed and costs zero. Each invalid source byte costs
    /// three normalized bytes and one `usize` map entry, plus valid bytes copied
    /// into that normalization. Admission precedes allocation. Capacities,
    /// lowercase buffers, regex caches and other scratch are excluded.
    #[must_use]
    pub const fn max_normalization_bytes(mut self, maximum: usize) -> Self {
        self.normalization_bytes = Some(maximum);
        self
    }

    /// Returns the cumulative finding byte-field limit, or `None`.
    #[must_use]
    pub const fn finding_payload_bytes(self) -> Option<usize> {
        self.finding_payload_bytes
    }

    /// Returns the cumulative collected whole-match span limit, or `None`.
    #[must_use]
    pub const fn collected_spans(self) -> Option<usize> {
        self.collected_spans
    }

    /// Returns the cumulative regex normalization payload limit, or `None`.
    #[must_use]
    pub const fn normalization_bytes(self) -> Option<usize> {
        self.normalization_bytes
    }

    /// Returns the cumulative decoded-byte limit, or `None`.
    #[must_use]
    pub const fn decoded_bytes(self) -> Option<usize> {
        self.decoded_bytes
    }

    /// Returns the engine work-unit limit, or `None`.
    #[must_use]
    pub const fn work_units(self) -> Option<usize> {
        self.work_units
    }

    /// Returns the admitted finding-record limit, or `None`.
    #[must_use]
    pub const fn finding_records(self) -> Option<usize> {
        self.finding_records
    }
}

/// Caller-provided controls for one synchronous fragment scan.
///
/// A control borrows an optional cancellation signal and owns a copyable
/// budget. It creates no thread, timer, or runtime dependency. Callers that
/// need a deadline can update their signal from their own scheduler.
#[derive(Clone, Copy)]
pub struct ScanControl<'a> {
    cancellation: Option<&'a dyn ScanCancellation>,
    budget: ScanBudget,
}

impl ScanControl<'static> {
    /// Creates a non-cancellable control with unlimited budgets.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            cancellation: None,
            budget: ScanBudget::unlimited(),
        }
    }
}

impl<'a> ScanControl<'a> {
    /// Creates an unlimited control that polls `cancellation`.
    #[must_use]
    pub fn cancellable(cancellation: &'a dyn ScanCancellation) -> Self {
        Self {
            cancellation: Some(cancellation),
            budget: ScanBudget::unlimited(),
        }
    }

    /// Replaces the aggregate budget.
    #[must_use]
    pub const fn with_budget(mut self, budget: ScanBudget) -> Self {
        self.budget = budget;
        self
    }

    /// Returns the aggregate budget.
    #[must_use]
    pub const fn budget(self) -> ScanBudget {
        self.budget
    }

    fn is_cancelled(self) -> bool {
        self.cancellation
            .is_some_and(ScanCancellation::is_cancelled)
    }
}

impl fmt::Debug for ScanControl<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScanControl")
            .field("cancellable", &self.cancellation.is_some())
            .field("budget", &self.budget)
            .finish()
    }
}

/// Aggregate resources consumed by one scan.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScanUsage {
    decoded_bytes: usize,
    work_units: usize,
    finding_records: usize,
    finding_payload_bytes: usize,
    collected_spans: usize,
    normalization_bytes: usize,
}

impl ScanUsage {
    /// Returns cumulative bytes in successful decoded passes.
    #[must_use]
    pub const fn decoded_bytes(self) -> usize {
        self.decoded_bytes
    }

    /// Returns consumed engine work units.
    #[must_use]
    pub const fn work_units(self) -> usize {
        self.work_units
    }

    /// Returns admitted finding records, including auxiliary records.
    #[must_use]
    pub const fn finding_records(self) -> usize {
        self.finding_records
    }
    /// Returns cumulative admitted owned finding byte-field lengths.
    #[must_use]
    pub const fn finding_payload_bytes(self) -> usize {
        self.finding_payload_bytes
    }

    /// Returns cumulative collected rule and decoder whole-match spans.
    #[must_use]
    pub const fn collected_spans(self) -> usize {
        self.collected_spans
    }

    /// Returns cumulative regex normalization byte and offset-map payload.
    #[must_use]
    pub const fn normalization_bytes(self) -> usize {
        self.normalization_bytes
    }
}

/// The aggregate resource whose inclusive limit stopped a scan.
///
/// `Display` names the resource in words, such as `work units`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ScanBudgetKind {
    /// Cumulative bytes in successful decoded passes.
    DecodedBytes,
    /// Explicit engine work checkpoints.
    WorkUnits,
    /// Admitted primary, auxiliary, and projected finding records.
    FindingRecords,
    /// Owned finding byte-field lengths, including auxiliary projections.
    FindingPayloadBytes,
    /// Collected rule and decoder whole-match spans.
    CollectedSpans,
    /// Regex normalized bytes and replacement offset-map payload.
    NormalizationBytes,
}

impl fmt::Display for ScanBudgetKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DecodedBytes => "decoded bytes",
            Self::WorkUnits => "work units",
            Self::FindingRecords => "finding records",
            Self::FindingPayloadBytes => "finding payload bytes",
            Self::CollectedSpans => "collected spans",
            Self::NormalizationBytes => "normalization bytes",
        })
    }
}

/// Why a controlled scan returned a partial outcome.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ScanTermination {
    /// The caller's synchronous signal requested cancellation.
    #[error("fragment scan cancelled")]
    Cancelled,
    /// Starting one more aggregate unit would exceed an inclusive limit.
    #[error(
        "fragment scan {kind} budget exceeded: limit {limit}, consumed {consumed}, requested {requested}"
    )]
    BudgetExceeded {
        /// The exceeded resource.
        kind: ScanBudgetKind,
        /// The configured inclusive maximum.
        limit: usize,
        /// Units consumed before the rejected operation.
        consumed: usize,
        /// Units requested by the rejected operation.
        requested: usize,
    },
}

/// Immutable, shareable detector state.
///
/// `Engine` is `Send + Sync`. Scanning is synchronous and stateless: callers
/// own scheduling and can supply runtime-independent cancellation and aggregate
/// budgets through [`ScanControl`]. Session APIs own only cross-fragment
/// baseline, ignore, fingerprint, and collection policy. Raw source and finding
/// text remain byte-preserving.
#[derive(Clone, Debug)]
pub struct Engine {
    config: CompiledConfig,
    /// Keywords, then the native patterns that are not keywords.
    prefilter: Option<AhoCorasick>,
    /// Number of keyword patterns at the start of the prefilter.
    keyword_count: usize,
    /// Native pattern ID of each prefilter pattern, if it is one.
    prefilter_native: Box<[Option<u32>]>,
    /// Whether the prefilter finds every native pattern.
    native_from_prefilter: bool,
    /// Prefilter pattern indexes of each rule, aligned with `config.rules`.
    rule_keyword_indexes: Vec<Box<[usize]>>,
    /// Literal-anchored search plan of each rule, aligned with `config.rules`.
    rule_literal_anchors: Vec<Option<RuleLiteralAnchor>>,
    /// For each rule, aligned with `config.rules`, an ASCII case-insensitive
    /// automaton over its keywords, built for the rule's first search after a
    /// match. `None` inside when a keyword is not ASCII.
    rule_keyword_windows: Box<[OnceLock<Option<AhoCorasick>>]>,
    /// Prefilter patterns whose occurrences some plan consumes, indexed by
    /// prefilter pattern; empty if none.
    recorded_patterns: Vec<bool>,
    /// One ASCII case-insensitive automaton over every native ASCII keyword.
    native_keyword_matcher: Option<AhoCorasick>,
    /// Native keyword pattern IDs of each rule, aligned with `config.rules`
    /// and with each rule's `native_keywords`. `None` marks a keyword that
    /// the automaton does not cover.
    native_keyword_patterns: Vec<Option<Box<[Option<u32>]>>>,
    /// For each rule, aligned with `config.rules`, sets of pattern IDs such
    /// that every match contains a literal of each set.
    native_required_patterns: Vec<Option<RequiredPatterns>>,
    /// For each native rule whose keyword gate is answered by native patterns
    /// alone, aligned with `config.rules`: its keywords' pattern IDs in order.
    /// See [`ScanContext::native_patterns_absent`].
    native_fast_gates: Vec<Option<Box<[u32]>>>,
    /// Which rules a pass visits. See [`RuleIndex`].
    rule_index: RuleIndex,
    /// ID of each rule, aligned with `config.rules`, to seek past a long run
    /// of skipped rules.
    rule_ids: Box<[Box<str>]>,
    /// Rules whose findings a reviewed rule overlap can replace.
    replaced_by: ReplacedBy,
}

/// The rules a pass must visit, by rule ordinal in `config.rules` order.
///
/// A rule that a pass skips would find nothing, except a native fast-gate
/// rule whose keywords are all absent. That rule charges what [`ScanContext::charge_native_keyword_miss`]
/// charges, and a pass charges the same units in the same order without
/// visiting it. Rules always run in ordinal order, so findings, usage and the
/// point where a budget or cancellation stops a scan stay the same.
#[derive(Clone, Debug, Default)]
struct RuleIndex {
    /// Rules that every pass visits: rules without keywords and native rules
    /// without a fast gate.
    always: Box<[u64]>,
    /// Native rules with a fast gate (`Engine::native_fast_gates`).
    native_gated: Box<[u64]>,
    /// For each prefilter keyword, the rules that are not native and have it.
    by_keyword: Box<[Box<[u32]>]>,
    /// For each native pattern ID, the native fast-gate rules with a keyword
    /// of that pattern.
    by_native_pattern: Box<[Box<[u32]>]>,
}

/// Skipped rules after which a pass searches the rule map for the next rule
/// instead of stepping over them.
const RULE_SEEK_GAP: usize = 32;

/// The rule ordinals a pass walks, in order, each with whether the pass
/// visits it. With a [`RuleIndex`] selection these are the selected rules and
/// every native fast-gate rule, which a pass that skips it must still charge.
/// Without one, every rule is visited.
struct RuleCandidates<'a> {
    visit: Option<&'a [u64]>,
    native_gated: &'a [u64],
    rule_count: usize,
    /// Next ordinal without a selection, or the index of `word` with one.
    position: usize,
    /// Candidates not yet returned in word `position`.
    word: u64,
}

impl<'a> RuleCandidates<'a> {
    fn new(visit: Option<&'a [u64]>, native_gated: &'a [u64], rule_count: usize) -> Self {
        let word = visit
            .and_then(|visit| Some(visit.first()? | native_gated.first()?))
            .unwrap_or(0);
        Self {
            visit,
            native_gated,
            rule_count,
            position: 0,
            word,
        }
    }
}

impl Iterator for RuleCandidates<'_> {
    type Item = (usize, bool);

    fn next(&mut self) -> Option<Self::Item> {
        let Some(visit) = self.visit else {
            let ordinal = self.position;
            if ordinal >= self.rule_count {
                return None;
            }
            self.position += 1;
            return Some((ordinal, true));
        };
        loop {
            if self.word != 0 {
                let bit = self.word.trailing_zeros();
                self.word &= self.word - 1;
                let ordinal = self.position * 64 + bit as usize;
                return Some((ordinal, visit[self.position] & (1 << bit) != 0));
            }
            self.position += 1;
            self.word = visit.get(self.position)? | self.native_gated[self.position];
        }
    }
}

impl RuleIndex {
    fn new(
        config: &CompiledConfig,
        rule_keyword_indexes: &[Box<[usize]>],
        keyword_count: usize,
        native_fast_gates: &[Option<Box<[u32]>>],
        native_pattern_count: usize,
    ) -> Self {
        let words = config.rules.len().div_ceil(64);
        let mut always = vec![0_u64; words];
        let mut native_gated = vec![0_u64; words];
        let mut by_keyword = vec![Vec::new(); keyword_count];
        let mut by_native_pattern = vec![Vec::new(); native_pattern_count];
        for (ordinal, ((rule, keyword_indexes), fast_gate)) in config
            .rules
            .values()
            .zip(rule_keyword_indexes)
            .zip(native_fast_gates)
            .enumerate()
        {
            let bit = 1_u64 << (ordinal % 64);
            let ordinal32 = u32::try_from(ordinal).expect("rule count fits in u32");
            if rule.native_required.is_some() || rule.native_byte_matcher.is_some() {
                if let Some(patterns) = fast_gate {
                    native_gated[ordinal / 64] |= bit;
                    for &pattern in patterns {
                        by_native_pattern[pattern as usize].push(ordinal32);
                    }
                } else {
                    always[ordinal / 64] |= bit;
                }
            } else if rule.keywords.is_empty() {
                always[ordinal / 64] |= bit;
            } else {
                for &keyword in keyword_indexes {
                    by_keyword[keyword].push(ordinal32);
                }
            }
        }
        Self {
            always: always.into_boxed_slice(),
            native_gated: native_gated.into_boxed_slice(),
            by_keyword: by_keyword.into_iter().map(Vec::into_boxed_slice).collect(),
            by_native_pattern: by_native_pattern
                .into_iter()
                .map(Vec::into_boxed_slice)
                .collect(),
        }
    }

    /// Fills `visit` with the rules a pass visits, given the keywords it
    /// found and, when the fast gate applies, the native patterns it found.
    fn select(
        &self,
        visit: &mut Vec<u64>,
        matched_keywords: &[usize],
        native_words: Option<&[u64]>,
    ) {
        visit.clear();
        visit.extend_from_slice(&self.always);
        let mut set = |ordinals: &[u32]| {
            for &ordinal in ordinals {
                let ordinal = ordinal as usize;
                visit[ordinal / 64] |= 1 << (ordinal % 64);
            }
        };
        for &keyword in matched_keywords {
            set(&self.by_keyword[keyword]);
        }
        match native_words {
            Some(words) => {
                for (index, &word) in words.iter().enumerate() {
                    let mut word = word;
                    while word != 0 {
                        let pattern = index * 64 + word.trailing_zeros() as usize;
                        word &= word - 1;
                        if let Some(ordinals) = self.by_native_pattern.get(pattern) {
                            set(ordinals);
                        }
                    }
                }
            }
            None => {
                for (visit, gated) in visit.iter_mut().zip(&self.native_gated) {
                    *visit |= gated;
                }
            }
        }
    }
}

/// For each rule with reviewed `[[overlaps]]` entries, the IDs of the rules
/// whose finding replaces its finding of the same secret at the same place.
/// Empty for configurations without the built-in rule files.
#[derive(Clone, Debug, Default)]
struct ReplacedBy {
    keepers: BTreeMap<RuleIdBytes, Box<[RuleIdBytes]>>,
    /// Every rule named as a keeper in `keepers`.
    kept: BTreeSet<RuleIdBytes>,
}

/// The bytes of a rule ID.
type RuleIdBytes = Box<[u8]>;

/// File, commit, secret range start and end, and secret of a finding.
type Occurrence<'a> = (&'a [u8], &'a [u8], usize, usize, &'a [u8]);

impl ReplacedBy {
    fn new(config: &CompiledConfig) -> Self {
        let keepers: BTreeMap<RuleIdBytes, Box<[RuleIdBytes]>> = config
            .rules
            .values()
            .filter(|rule| !rule.native_replaced_by.is_empty())
            .map(|rule| {
                (
                    rule.id.as_bytes().into(),
                    rule.native_replaced_by
                        .iter()
                        .map(|id| id.as_bytes().into())
                        .collect(),
                )
            })
            .collect();
        let kept = keepers.values().flatten().cloned().collect();
        Self { keepers, kept }
    }

    fn keepers(&self, rule_id: &[u8]) -> Option<&[RuleIdBytes]> {
        self.keepers.get(rule_id).map(AsRef::as_ref)
    }

    /// For each finding whose rule lists the rule of another finding with
    /// the same file, commit, secret and exact secret range, returns the
    /// lowest index of such a keeper finding. A finding in decoded text,
    /// which has no exact secret range, is replaced by a keeper finding in
    /// decoded text with the same file, commit, start line, secret and tags
    /// whose location overlaps its own. Any other finding without an exact secret
    /// range is never replaced. Only findings of keeper rules are indexed.
    /// Calls `cancelled` before each finding of a keeper rule is indexed and
    /// before each finding is checked, and returns `None` as soon as it
    /// reports cancellation.
    fn replaced(
        &self,
        findings: &[Finding],
        mut cancelled: impl FnMut() -> bool,
    ) -> Option<Vec<Option<usize>>> {
        let mut replaced = vec![None; findings.len()];
        if self.keepers.is_empty()
            || !findings
                .iter()
                .any(|finding| self.keepers(finding.rule_id().as_bytes()).is_some())
        {
            return Some(replaced);
        }
        let mut by_occurrence = BTreeMap::<_, Vec<usize>>::new();
        let mut by_decoded = BTreeMap::<_, Vec<usize>>::new();
        for (index, finding) in findings.iter().enumerate() {
            if !self.kept.contains(finding.rule_id().as_bytes()) {
                continue;
            }
            if cancelled() {
                return None;
            }
            if let Some(key) = occurrence(finding) {
                by_occurrence.entry(key).or_default().push(index);
            } else if let Some(key) = decoded_occurrence(finding) {
                by_decoded.entry(key).or_default().push(index);
            }
        }
        for (index, finding) in findings.iter().enumerate() {
            if cancelled() {
                return None;
            }
            let Some(keepers) = self.keepers(finding.rule_id().as_bytes()) else {
                continue;
            };
            let is_keeper = |other: usize| {
                keepers
                    .iter()
                    .any(|keeper| keeper.as_ref() == findings[other].rule_id().as_bytes())
            };
            replaced[index] = if let Some(key) = occurrence(finding) {
                by_occurrence.get(&key).and_then(|candidates| {
                    candidates.iter().copied().find(|&other| is_keeper(other))
                })
            } else if let Some(key) = decoded_occurrence(finding) {
                by_decoded.get(&key).and_then(|candidates| {
                    candidates.iter().copied().find(|&other| {
                        is_keeper(other)
                            && locations_overlap(finding.location(), findings[other].location())
                    })
                })
            } else {
                None
            };
        }
        Some(replaced)
    }
}

/// The occurrence of a finding, when its secret range is exact.
fn occurrence(finding: &Finding) -> Option<Occurrence<'_>> {
    let range = finding.secret_range().exact()?;
    Some((
        finding.file().as_bytes(),
        finding.commit().as_bytes(),
        range.start(),
        range.end(),
        finding.secret().as_bytes(),
    ))
}

/// File, commit, start line, secret and tags of a finding in decoded text.
type DecodedOccurrence<'a> = (&'a [u8], &'a [u8], usize, &'a [u8], &'a [ByteText]);

/// The occurrence of a finding in decoded text, which has no exact secret
/// range. Its location covers the encoded text that holds it.
fn decoded_occurrence(finding: &Finding) -> Option<DecodedOccurrence<'_>> {
    (!finding.secret_range().is_exact() && has_decoded_tag(finding.tags())).then(|| {
        (
            finding.file().as_bytes(),
            finding.commit().as_bytes(),
            finding.location().start_line(),
            finding.secret().as_bytes(),
            finding.tags(),
        )
    })
}

/// Where one rule's literal-anchored search takes its occurrences from.
#[derive(Clone, Debug)]
struct RuleLiteralAnchor {
    /// One plan for each branch of the regex's literal-anchor shape, in
    /// order.
    branches: Box<[BranchLiteralAnchor]>,
}

/// Where the search of one branch takes its occurrences from.
#[derive(Clone, Debug)]
struct BranchLiteralAnchor {
    /// Index into the branch's literal-node candidates.
    candidate: usize,
    /// Prefilter patterns covering every literal of that candidate: keywords,
    /// or other patterns that the keyword automaton finds. A pattern covers
    /// a literal that it equals or, in a bounded branch of an alternation,
    /// starts.
    pattern_indexes: Box<[usize]>,
}

/// Pattern start offsets recorded by one keyword pass whose lowercasing keeps
/// offsets (see `LoweredFlags::same_offsets`), such as any pure-ASCII pass.
/// The patterns are those of the keyword automaton: the keywords and the
/// other patterns that it finds in the same search.
///
/// Offsets index the raw haystack, which is also the normalized one. A
/// saturated pattern is too dense for anchored search, so its rules use the
/// unanchored path. Limits only choose a path and never change results.
#[derive(Default)]
struct KeywordOccurrences {
    active: bool,
    pattern_count: usize,
    /// For each pattern, one more than the index of its entry in `entries`,
    /// or 0 when this pass recorded nothing for it. Allocated on the first
    /// record of a fragment.
    slots: Vec<u32>,
    /// Entries of the patterns this pass recorded, in first-record order.
    /// Entries past `used` keep their allocations for later passes.
    entries: Vec<KeywordStarts>,
    used: usize,
    per_pattern_limit: usize,
    remaining: usize,
}

/// One pattern's recorded starts in one pass.
#[derive(Default)]
struct KeywordStarts {
    pattern: usize,
    starts: Vec<usize>,
    saturated: bool,
}

impl KeywordOccurrences {
    /// Recorded offsets whose storage is kept for the next fragment.
    const KEPT_STARTS: usize = 1 << 13;

    /// Starts a pass; `ascii_len` is `None` unless occurrences are usable.
    fn begin_pass(&mut self, ascii_len: Option<usize>, pattern_count: usize) {
        for entry in &mut self.entries[..self.used] {
            self.slots[entry.pattern] = 0;
            entry.starts.clear();
            entry.saturated = false;
        }
        self.used = 0;
        if self.slots.len() != pattern_count {
            // Slots from a scan with another engine; `record` sizes them.
            self.slots.clear();
        }
        self.active = ascii_len.is_some();
        self.pattern_count = pattern_count;
        let length = ascii_len.unwrap_or(0);
        self.per_pattern_limit = length / ATTEMPT_COST_FLOOR + 1;
        self.remaining = length / 16 + 1;
    }

    /// Frees offset storage that one large fragment needed.
    fn trim(&mut self) {
        let kept: usize = self
            .entries
            .iter()
            .map(|entry| entry.starts.capacity())
            .sum();
        if kept > Self::KEPT_STARTS {
            *self = Self::default();
        }
    }

    fn entry(&self, pattern: usize) -> Option<&KeywordStarts> {
        let slot = *self.slots.get(pattern)? as usize;
        slot.checked_sub(1).map(|index| &self.entries[index])
    }

    fn record(&mut self, pattern: usize, start: usize) {
        if self.slots.is_empty() {
            self.slots.resize(self.pattern_count, 0);
        }
        let index = match self.slots[pattern] {
            0 => {
                let index = self.used;
                if index == self.entries.len() {
                    self.entries.push(KeywordStarts::default());
                }
                self.entries[index].pattern = pattern;
                self.used += 1;
                self.slots[pattern] = u32::try_from(self.used).expect("pattern count fits in u32");
                index
            }
            slot => slot as usize - 1,
        };
        let entry = &mut self.entries[index];
        if entry.starts.len() >= self.per_pattern_limit || self.remaining == 0 {
            entry.saturated = true;
            return;
        }
        entry.starts.push(start);
        self.remaining -= 1;
    }

    /// Returns sorted unique occurrences of `indexes`, or `None` if unusable.
    fn rule_starts(&self, indexes: &[usize]) -> Option<Cow<'_, [usize]>> {
        if !self.active {
            return None;
        }
        if indexes
            .iter()
            .any(|&index| self.entry(index).is_some_and(|entry| entry.saturated))
        {
            return None;
        }
        if let [index] = indexes {
            return Some(Cow::Borrowed(
                self.entry(*index)
                    .map_or(&[], |entry| entry.starts.as_slice()),
            ));
        }
        let mut merged = indexes
            .iter()
            .filter_map(|&index| self.entry(index))
            .flat_map(|entry| entry.starts.iter())
            .copied()
            .collect::<Vec<_>>();
        merged.sort_unstable();
        merged.dedup();
        Some(Cow::Owned(merged))
    }
}

/// Original-source helpers live for one fragment, including its decoded passes.
#[derive(Default)]
struct OriginalFragmentContext {
    newlines: OnceCell<Vec<usize>>,
    marker: Cell<Option<(usize, usize, bool)>>,
    tail: Cell<Option<(usize, usize)>>,
    line: RefCell<Option<SharedLine>>,
}

struct SharedLine {
    start: usize,
    end: usize,
    bytes: Weak<Vec<u8>>,
}

impl OriginalFragmentContext {
    // Call only after full logical finding admission. One weak entry cannot
    // retain line bytes after all admitted findings have been dropped.
    fn admitted_line(&self, line: &[u8], start: usize, end: usize) -> ByteText {
        if line.len() < 4096 {
            return line.into();
        }
        let mut previous = self.line.borrow_mut();
        if let Some(entry) = previous.as_ref()
            && entry.start == start
            && entry.end == end
            && let Some(bytes) = entry.bytes.upgrade()
        {
            return ByteText::from_shared(bytes);
        }
        let bytes = Arc::new(line.to_vec());
        *previous = Some(SharedLine {
            start,
            end,
            bytes: Arc::downgrade(&bytes),
        });
        ByteText::from_shared(bytes)
    }

    fn has_allow_marker(&self, line: &[u8], start: usize, end: usize) -> bool {
        if let Some((previous_start, previous_end, matched)) = self.marker.get()
            && previous_start == start
            && previous_end == end
        {
            return matched;
        }
        let matched = contains_bytes(line, RUSTLEAKS_ALLOW_SIGNATURE)
            || contains_bytes(line, ALLOW_SIGNATURE);
        self.marker.set(Some((start, end, matched)));
        matched
    }
}

#[derive(Clone, Copy)]
struct LineRegexResult<'a> {
    allowlist: &'a CompiledAllowlist,
    line: &'a [u8],
    matched: bool,
}

/// Only the last line regex result per allowlist is retained within one rule pass.
#[derive(Default)]
struct LineAllowlistMemo<'a> {
    global: Vec<Option<LineRegexResult<'a>>>,
    rule: Vec<Option<LineRegexResult<'a>>>,
}

#[derive(Clone, Copy)]
struct DetectionPass<'a> {
    current_raw: &'a [u8],
    encoded_segments: &'a [EncodedSegment],
    original: &'a OriginalFragmentContext,
}

#[derive(Clone, Copy)]
struct RulePass<'a> {
    current_raw: &'a [u8],
    normalized: &'a OnceCell<NormalizedHaystack<'a>>,
    original: &'a OriginalFragmentContext,
    encoded_segments: &'a [EncodedSegment],
    inherited_from_finding: bool,
    rule_ordinal: usize,
    decoded_pass: usize,
    literal_anchor: Option<&'a RuleLiteralAnchor>,
    keyword_occurrences: &'a KeywordOccurrences,
}

impl RulePass<'_> {
    /// Reports whether a commit or path allowlist of `rule` matches the
    /// fragment.
    #[expect(
        clippy::unused_self,
        reason = "keeps the rule checks of a pass together"
    )]
    fn allowlisted(
        self,
        fragment: &Fragment,
        rule: &CompiledRule,
        context: &mut ScanContext<'_>,
    ) -> Result<bool, ScanTermination> {
        commit_or_path_allowed(fragment, &rule.allowlists, context)
    }

    /// Reports whether `path` matches the fragment's file path or its Windows
    /// spelling.
    #[expect(
        clippy::unused_self,
        reason = "keeps the rule checks of a pass together"
    )]
    fn path_matches(
        self,
        path: &GoRegex,
        fragment: &Fragment,
        context: &mut ScanContext<'_>,
    ) -> Result<bool, ScanTermination> {
        Ok(context.is_match(path, fragment.file_path().as_bytes())?
            || (!fragment.windows_file_path().is_empty()
                && context.is_match(path, fragment.windows_file_path().as_bytes())?))
    }
}

/// A native match with the input and lines that relations compare.
struct NativeCandidate {
    finding: Finding,
    input: NativeInputId,
    whole: ByteSpan,
    start_line: usize,
    end_line: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct NativeInputId {
    pass: usize,
    segment: Option<usize>,
}

/// Identifies one native input buffer within one fragment scan.
///
/// The address and length guard against a decoded pass buffer that a later
/// pass could reuse; pass and segment numbers alone are already unique.
#[derive(Clone, Copy, PartialEq, Eq)]
struct NativeHitKey {
    input: NativeInputId,
    address: usize,
    length: usize,
}

impl NativeHitKey {
    /// The key of a whole pass, before it is split into decoded segments.
    fn whole_pass(pass: usize, bytes: &[u8]) -> Self {
        Self {
            input: NativeInputId {
                pass,
                segment: None,
            },
            address: bytes.as_ptr() as usize,
            length: bytes.len(),
        }
    }

    fn new(input: &NativeInput<'_>) -> Self {
        Self {
            input: input.id,
            address: input.bytes.as_ptr() as usize,
            length: input.bytes.len(),
        }
    }
}

/// How a native rule's ASCII keywords are answered.
#[derive(Clone, Copy)]
struct NativeKeywordLookup<'a> {
    matcher: Option<&'a AhoCorasick>,
    patterns: Option<&'a [Option<u32>]>,
    input: Option<NativeHitKey>,
}

impl NativeKeywordLookup<'_> {
    /// Searches each keyword on its own, without a shared automaton.
    #[cfg(test)]
    const UNSHARED: Self = Self {
        matcher: None,
        patterns: None,
        input: None,
    };
}

#[derive(Clone, Copy)]
struct NativeInput<'a> {
    id: NativeInputId,
    bytes: &'a [u8],
    pass_offset: usize,
}

/// Search caches and buffers that one thread reuses from fragment to fragment.
///
/// Without a scratch value, each pattern keeps a shared pool of search caches
/// that grows with the number of threads and is never freed. A scratch value
/// holds the caches for the patterns its thread has searched and frees the
/// least recently used ones when their estimated size passes
/// [`ScanScratch::DEFAULT_CACHE_LIMIT`]. Scan results do not depend on it.
///
/// A scratch value can be used with any engine. It keeps the patterns it
/// holds caches for alive until it drops their caches.
///
/// ```
/// use rustleaks_core::config::ConfigLoader;
/// use rustleaks_core::model::{Fragment, ScanOptions};
/// use rustleaks_core::{Engine, ScanControl, ScanScratch};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let engine = Engine::new(ConfigLoader::new().load_default()?)?;
/// let mut scratch = ScanScratch::new();
/// for input in [&b"first"[..], &b"second"[..]] {
///     let outcome = engine.scan_fragment_with_scratch(
///         &Fragment::new(input),
///         &ScanOptions::default(),
///         &ScanControl::unlimited(),
///         &mut scratch,
///     );
///     assert!(outcome.is_complete());
/// }
/// # Ok(())
/// # }
/// ```
pub struct ScanScratch {
    regex_caches: RegexCaches,
    buffers: ScanBuffers,
}

/// Buffers that one fragment scan fills and the next one can reuse.
#[derive(Default)]
struct ScanBuffers {
    /// The lowercased pass for the keyword automaton.
    lowered: Vec<u8>,
    /// Whether each keyword occurs in the current pass.
    matched_keywords: Vec<bool>,
    keyword_occurrences: KeywordOccurrences,
}

impl ScanBuffers {
    /// Largest lowercased pass whose storage is kept for the next fragment.
    const KEPT_LOWERED_BYTES: usize = 256 << 10;

    /// Frees storage that one large fragment needed, so that a thread does
    /// not hold it while it scans small ones.
    fn trim(&mut self) {
        if self.lowered.capacity() > Self::KEPT_LOWERED_BYTES {
            self.lowered = Vec::new();
        }
        self.keyword_occurrences.trim();
    }
}

impl ScanScratch {
    /// Estimated search cache bytes kept by [`ScanScratch::new`].
    pub const DEFAULT_CACHE_LIMIT: usize = 16 << 20;

    /// Creates an empty scratch value with the default cache limit.
    #[must_use]
    pub fn new() -> Self {
        Self::with_cache_limit(Self::DEFAULT_CACHE_LIMIT)
    }

    /// Creates an empty scratch value that keeps about `bytes` of search
    /// caches. A smaller limit uses less memory and more CPU time.
    #[must_use]
    pub fn with_cache_limit(bytes: usize) -> Self {
        Self {
            regex_caches: RegexCaches::with_limit(bytes),
            buffers: ScanBuffers::default(),
        }
    }
}

impl Default for ScanScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ScanScratch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScanScratch")
            .finish_non_exhaustive()
    }
}

struct ScanContext<'a> {
    control: ScanControl<'a>,
    usage: ScanUsage,
    /// Native patterns found in each native input of the current decode
    /// pass, by slot: 0 for the whole pass and `segment + 1` for a decoded
    /// segment. Rules run pass by pass, so a new pass clears the slots.
    native_keyword_hits: Vec<Option<NativeKeywordHits>>,
    /// Decode pass that `native_keyword_hits` belongs to.
    native_keyword_pass: usize,
    /// The caller's search caches, or `None` for each expression's pool.
    regex_caches: Caches<'a>,
    /// Whether a content rule skipped bytes longer than `max_target_bytes`.
    content_skipped: bool,
    /// Makes every pass visit every rule, so tests can compare the
    /// [`RuleIndex`] path with it.
    #[cfg(test)]
    visit_every_rule: bool,
    /// Makes every native rule take its detection path instead of ending at
    /// its fast keyword gate, so tests can compare the gate with that path.
    #[cfg(test)]
    skip_native_fast_gates: bool,
}

/// Native patterns found in one native input.
struct NativeKeywordHits {
    /// The input these results belong to.
    key: NativeHitKey,
    /// Bit set indexed by pattern ID.
    words: Box<[u64]>,
    /// Whether a keyword check already charged this input's length.
    input_charged: bool,
}

/// Runs the shared native automaton once over `bytes`.
fn native_keyword_words(matcher: &AhoCorasick, bytes: &[u8]) -> Box<[u64]> {
    let count = matcher.patterns_len();
    let mut words = vec![0_u64; count.div_ceil(64)];
    let mut remaining = count;
    for found in matcher.find_overlapping_iter(bytes) {
        let index = found.pattern().as_usize();
        let bit = 1_u64 << (index % 64);
        if words[index / 64] & bit == 0 {
            words[index / 64] |= bit;
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
    }
    words.into_boxed_slice()
}

impl<'a> ScanContext<'a> {
    fn new(control: ScanControl<'a>) -> Self {
        Self {
            control,
            usage: ScanUsage::default(),
            native_keyword_hits: Vec::new(),
            native_keyword_pass: 0,
            regex_caches: None,
            content_skipped: false,
            #[cfg(test)]
            visit_every_rule: false,
            #[cfg(test)]
            skip_native_fast_gates: false,
        }
    }

    /// Runs `search` with the caller's caches lent out, so that a search
    /// can also charge this context.
    fn with_caches<R>(&mut self, search: impl FnOnce(&mut Self, Caches<'_>) -> R) -> R {
        let mut caches = self.regex_caches.take();
        let result = search(self, caches.as_deref_mut());
        self.regex_caches = caches;
        result
    }

    /// Whether a pass may visit only the rules that [`RuleIndex`] selects.
    #[cfg_attr(
        not(test),
        expect(clippy::unused_self, reason = "only test builds can visit every rule")
    )]
    fn uses_rule_index(&self) -> bool {
        #[cfg(test)]
        if self.visit_every_rule {
            return false;
        }
        true
    }

    /// Whether a native rule may end at its fast keyword gate.
    #[cfg_attr(
        not(test),
        expect(clippy::unused_self, reason = "only test builds can skip the gates")
    )]
    fn uses_native_fast_gates(&self) -> bool {
        #[cfg(test)]
        if self.skip_native_fast_gates {
            return false;
        }
        true
    }

    /// Returns whether native pattern `pattern` occurs in this input.
    ///
    /// The first lookup for an input runs the shared automaton once over the
    /// whole input and keeps the result for the fragment. Like one regex
    /// search, the pass is indivisible and stops once every pattern has been
    /// seen. With `charge_input`, as for a keyword check, the input length is
    /// charged once per input before the result is first read, whether or not
    /// an earlier uncharged lookup already ran the pass.
    fn native_keyword_hit(
        &mut self,
        key: NativeHitKey,
        matcher: &AhoCorasick,
        bytes: &[u8],
        pattern: u32,
        charge_input: bool,
    ) -> Result<bool, ScanTermination> {
        if key.input.pass != self.native_keyword_pass {
            self.native_keyword_hits.clear();
            self.native_keyword_pass = key.input.pass;
        }
        let slot = key
            .input
            .segment
            .map_or(0, |segment| segment.saturating_add(1));
        if self.native_keyword_hits.len() <= slot {
            self.native_keyword_hits.resize_with(slot + 1, || None);
        }
        let charged = self.native_keyword_hits[slot]
            .as_ref()
            .is_some_and(|hits| hits.key == key && hits.input_charged);
        if charge_input && !charged {
            self.work_many(bytes.len())?;
        }
        let entry = &mut self.native_keyword_hits[slot];
        if entry.as_ref().is_none_or(|hits| hits.key != key) {
            *entry = Some(NativeKeywordHits {
                key,
                words: native_keyword_words(matcher, bytes),
                input_charged: false,
            });
        }
        let hits = entry.as_mut().expect("the slot holds this input's results");
        hits.input_charged |= charge_input;
        let index = usize::try_from(pattern).unwrap_or(usize::MAX);
        Ok(hits
            .words
            .get(index / 64)
            .is_some_and(|word| word & (1_u64 << (index % 64)) != 0))
    }

    /// Returns whether the whole-pass input `key` is known to contain none of
    /// `patterns`. It is `false` when that pass's native patterns are not
    /// known yet.
    fn native_patterns_absent(&self, key: NativeHitKey, patterns: &[u32]) -> bool {
        if key.input.pass != self.native_keyword_pass {
            return false;
        }
        let Some(Some(hits)) = self.native_keyword_hits.first() else {
            return false;
        };
        hits.key == key
            && patterns.iter().all(|&pattern| {
                let index = pattern as usize;
                hits.words
                    .get(index / 64)
                    .is_none_or(|word| word & (1_u64 << (index % 64)) == 0)
            })
    }

    /// Charges what `native_candidates` charges when none of `keywords`
    /// ASCII keywords occur in the whole-pass input, in the same order: one
    /// unit, one unit for the first keyword, the input length once per
    /// input, then one unit for each other keyword. Call it only after
    /// [`Self::native_patterns_absent`] returned `true`.
    fn charge_native_keyword_miss(
        &mut self,
        keywords: usize,
        input_len: usize,
    ) -> Result<(), ScanTermination> {
        self.work()?;
        self.work()?;
        let charged = self
            .native_keyword_hits
            .first()
            .and_then(Option::as_ref)
            .is_some_and(|hits| hits.input_charged);
        if !charged {
            self.work_many(input_len)?;
            if let Some(Some(hits)) = self.native_keyword_hits.first_mut() {
                hits.input_charged = true;
            }
        }
        for _ in 1..keywords {
            self.work()?;
        }
        Ok(())
    }

    /// Charges what [`Self::charge_native_keyword_miss`] charges for a run of
    /// consecutive native fast-gate rules whose keywords are all absent from
    /// the whole pass, in the same order. `units` is the sum of one more than
    /// each rule's keyword count. Each rule's charges are unit checkpoints, so
    /// the run is `units` checkpoints plus the input length when no keyword
    /// check has charged it yet. Call it only after the prefilter seeded the
    /// pass's native patterns.
    fn charge_native_keyword_misses(
        &mut self,
        units: usize,
        input_len: usize,
    ) -> Result<(), ScanTermination> {
        let charged = self
            .native_keyword_hits
            .first()
            .and_then(Option::as_ref)
            .is_some_and(|hits| hits.input_charged);
        self.work_many(if charged {
            units
        } else {
            units.saturating_add(input_len)
        })?;
        if let Some(Some(hits)) = self.native_keyword_hits.first_mut() {
            hits.input_charged = true;
        }
        Ok(())
    }

    /// Stores the native patterns that the prefilter found in the whole pass,
    /// so the first native lookup for it does not search again.
    fn seed_native_keyword_hits(&mut self, key: NativeHitKey, words: Box<[u64]>) {
        if key.input.pass != self.native_keyword_pass {
            self.native_keyword_hits.clear();
            self.native_keyword_pass = key.input.pass;
        }
        if self.native_keyword_hits.is_empty() {
            self.native_keyword_hits.push(None);
        }
        self.native_keyword_hits[0] = Some(NativeKeywordHits {
            key,
            words,
            input_charged: false,
        });
    }

    fn check_cancelled(&self) -> Result<(), ScanTermination> {
        if self.control.is_cancelled() {
            Err(ScanTermination::Cancelled)
        } else {
            Ok(())
        }
    }

    fn work(&mut self) -> Result<(), ScanTermination> {
        self.check_cancelled()?;
        charge_counter(
            &mut self.usage.work_units,
            1,
            self.control.budget.work_units,
            ScanBudgetKind::WorkUnits,
        )
    }

    /// Charges `units` consecutive work checkpoints with the observable
    /// effect of `units` calls to [`Self::work`].
    ///
    /// Each call polls the signal, if any, and then adds one to the counter.
    /// The units that fit in the budget are polled in turn and added at once,
    /// or up to the poll that sees cancellation. A signal that only reads its
    /// state (see [`ScanCancellation::reads_state_only`]) is polled once for
    /// all of them, as if it changed just before or just after them. The
    /// first unit that does not fit is one call to [`Self::work`], which
    /// polls and then stops the scan at the same checkpoint.
    fn work_many(&mut self, units: usize) -> Result<(), ScanTermination> {
        let capacity = self.control.budget.work_units.unwrap_or(usize::MAX);
        let fit = units.min(capacity.saturating_sub(self.usage.work_units));
        if let Some(cancellation) = self.control.cancellation {
            if cancellation.reads_state_only() {
                if fit > 0 && cancellation.is_cancelled() {
                    return Err(ScanTermination::Cancelled);
                }
            } else {
                for polled in 0..fit {
                    if cancellation.is_cancelled() {
                        self.usage.work_units += polled;
                        return Err(ScanTermination::Cancelled);
                    }
                }
            }
        }
        self.usage.work_units += fit;
        if fit < units {
            return self.work();
        }
        Ok(())
    }

    fn decoded_bytes(&mut self, amount: usize) -> Result<(), ScanTermination> {
        self.check_cancelled()?;
        charge_counter(
            &mut self.usage.decoded_bytes,
            amount,
            self.control.budget.decoded_bytes,
            ScanBudgetKind::DecodedBytes,
        )
    }

    fn collected_spans(&mut self, amount: usize) -> Result<(), ScanTermination> {
        if self.control.budget.collected_spans.is_some() {
            self.check_cancelled()?;
        }
        charge_counter(
            &mut self.usage.collected_spans,
            amount,
            self.control.budget.collected_spans,
            ScanBudgetKind::CollectedSpans,
        )
    }

    fn normalization_bytes(&mut self, amount: Option<usize>) -> Result<(), ScanTermination> {
        if self.control.budget.normalization_bytes.is_some() {
            self.check_cancelled()?;
        }
        let amount = amount.ok_or(ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::NormalizationBytes,
            limit: self
                .control
                .budget
                .normalization_bytes
                .unwrap_or(usize::MAX),
            consumed: self.usage.normalization_bytes,
            requested: usize::MAX,
        })?;
        charge_counter(
            &mut self.usage.normalization_bytes,
            amount,
            self.control.budget.normalization_bytes,
            ScanBudgetKind::NormalizationBytes,
        )
    }

    fn normalize<'b>(
        &mut self,
        bytes: &'b [u8],
    ) -> Result<NormalizedHaystack<'b>, ScanTermination> {
        if self.control.budget.normalization_bytes.is_some() {
            self.normalization_bytes(NormalizedHaystack::required_owned_bytes(bytes))?;
            Ok(NormalizedHaystack::new(bytes))
        } else {
            let normalized = NormalizedHaystack::new(bytes);
            self.normalization_bytes(Some(normalized.owned_bytes()))?;
            Ok(normalized)
        }
    }

    fn is_match(&mut self, regex: &GoRegex, bytes: &[u8]) -> Result<bool, ScanTermination> {
        let normalized = self.normalize(bytes)?;
        Ok(regex.is_match_normalized(&normalized, self.regex_caches.as_deref_mut()))
    }

    fn admit_finding(
        &mut self,
        fields: impl IntoIterator<Item = usize>,
    ) -> Result<(), ScanTermination> {
        // Poll for cancellation once per finding record. Commit both
        // reservations only when the whole record is admitted.
        self.check_cancelled()?;
        let mut records = self.usage.finding_records;
        charge_counter(
            &mut records,
            1,
            self.control.budget.finding_records,
            ScanBudgetKind::FindingRecords,
        )?;
        let requested = fields
            .into_iter()
            .try_fold(0usize, usize::checked_add)
            .ok_or(ScanTermination::BudgetExceeded {
                kind: ScanBudgetKind::FindingPayloadBytes,
                limit: self
                    .control
                    .budget
                    .finding_payload_bytes
                    .unwrap_or(usize::MAX),
                consumed: self.usage.finding_payload_bytes,
                requested: usize::MAX,
            })?;
        charge_counter(
            &mut self.usage.finding_payload_bytes,
            requested,
            self.control.budget.finding_payload_bytes,
            ScanBudgetKind::FindingPayloadBytes,
        )?;
        self.usage.finding_records = records;
        Ok(())
    }
}

fn charge_counter(
    consumed: &mut usize,
    requested: usize,
    limit: Option<usize>,
    kind: ScanBudgetKind,
) -> Result<(), ScanTermination> {
    let Some(next) = consumed.checked_add(requested) else {
        return Err(ScanTermination::BudgetExceeded {
            kind,
            limit: limit.unwrap_or(usize::MAX),
            consumed: *consumed,
            requested,
        });
    };
    if limit.is_some_and(|maximum| next > maximum) {
        return Err(ScanTermination::BudgetExceeded {
            kind,
            limit: limit.unwrap_or(usize::MAX),
            consumed: *consumed,
            requested,
        });
    }
    *consumed = next;
    Ok(())
}

/// Drops the composite findings that the next fragment reports: those whose
/// match and required matches all start in the bytes that it repeats. One
/// that needs a match before them stays with this fragment.
fn keep_composites_across_the_repeat(fragment: &Fragment, findings: &mut Vec<Finding>) {
    if fragment.continued_bytes() == 0 {
        return;
    }
    findings.retain(|finding| {
        !in_continued_bytes(fragment, finding.match_range(), finding.location())
            || finding.required_findings().iter().any(|required| {
                !in_continued_bytes(fragment, required.match_range(), required.location())
            })
    });
}

/// Whether a match starts in the bytes that the next fragment repeats: by
/// its exact range, or, for one without, such as in decoded text, by its
/// start line when the repeated bytes start a line or cover the whole
/// content. A match that cannot be placed is kept with this fragment.
fn in_continued_bytes(fragment: &Fragment, range: FindingRange, location: Location) -> bool {
    let content = fragment.content().as_bytes();
    let cut = content.len().saturating_sub(fragment.continued_bytes());
    if let Some(range) = range.exact() {
        return range.start() >= cut;
    }
    if cut > 0 && content[cut - 1] != b'\n' {
        return false;
    }
    let cut_line = fragment.start_line() + memchr::memchr_iter(b'\n', &content[..cut]).count();
    location.start_line() >= cut_line
}

/// The search after a match from the start of its secret: the first match
/// that starts there and ends before `next_start`, on the line where
/// `current` ends and within [`RESTART_WINDOW`] bytes after it. A rule with
/// keywords needs one in that window; `keyword_window` is the rule's entry of
/// `Engine::rule_keyword_windows`.
fn next_match_after(
    regex: &GoRegex,
    (rule, keyword_window): (&CompiledRule, &OnceLock<Option<AhoCorasick>>),
    rule_pass: RulePass<'_>,
    current: ByteSpan,
    secret: ByteSpan,
    next_start: usize,
    context: &mut ScanContext<'_>,
) -> Option<ByteSpan> {
    let raw = rule_pass.current_raw;
    let bound = next_start.min(current.end.saturating_add(RESTART_WINDOW));
    // The new match ends on the line where this one ends, or with its line
    // feed. Only a line feed before `bound` can lower the limit, so the
    // search for it stops there: on a long line it would otherwise read to
    // the end of the line after every match.
    let line_end = raw
        .get(current.end..bound.min(raw.len()))
        .and_then(|rest| memchr::memchr(b'\n', rest))
        .map_or(raw.len(), |offset| current.end + offset + 1);
    let limit = bound.min(line_end);
    // Keywords gate the whole fragment, but a keyword rule's match almost
    // always holds one, so a window without any is not searched. This bounds
    // the cost; a rule whose matches hold no keyword gets no search after a
    // match.
    if rule.native_keywords.is_none()
        && !rule.keywords.is_empty()
        && !window_has_keyword(
            raw.get(secret.start..limit.min(raw.len()))
                .unwrap_or_default(),
            &rule.keywords,
            keyword_window,
        )
    {
        return None;
    }
    let normalized = rule_pass.normalized.get()?;
    regex.find_in_normalized(
        normalized,
        secret.start,
        limit,
        context.regex_caches.as_deref_mut(),
    )
}

/// The first match that starts at or after `resume_at`, the end of a joined
/// match, and before `next_start`.
fn match_after_join(
    regex: &GoRegex,
    rule_pass: RulePass<'_>,
    resume_at: usize,
    next_start: usize,
    context: &mut ScanContext<'_>,
) -> Result<Option<ByteSpan>, ScanTermination> {
    context.work()?;
    let Some(normalized) = rule_pass.normalized.get() else {
        return Ok(None);
    };
    let found = regex.find_in_normalized(
        normalized,
        resume_at,
        next_start,
        context.regex_caches.as_deref_mut(),
    );
    if found.is_some() {
        context.collected_spans(1)?;
    }
    Ok(found)
}

/// Whether `window` holds one of the lowercase `keywords`, ignoring case.
/// A keyword outside ASCII is compared with the window's Unicode lowercase
/// form, as keywords are lowercased.
///
/// When every keyword is ASCII, `matcher` holds an automaton that ignores
/// ASCII case, built on first use. A lowercase ASCII keyword occurs in the
/// ASCII-lowercased window exactly where the automaton finds it in the
/// window, so no lowercased copy is made.
fn window_has_keyword(
    window: &[u8],
    keywords: &[String],
    matcher: &OnceLock<Option<AhoCorasick>>,
) -> bool {
    let matcher = matcher.get_or_init(|| {
        keywords
            .iter()
            .all(|keyword| keyword.is_ascii())
            .then(|| {
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(keywords)
                    .ok()
            })
            .flatten()
    });
    if let Some(matcher) = matcher {
        return matcher.is_match(window);
    }
    let lower = if keywords.iter().all(|keyword| keyword.is_ascii()) {
        window.to_ascii_lowercase()
    } else {
        String::from_utf8_lossy(window).to_lowercase().into_bytes()
    };
    keywords
        .iter()
        .any(|keyword| memchr::memmem::find(&lower, keyword.as_bytes()).is_some())
}

/// The most searches after one match that start from its secret; see
/// [`Engine::detect_rule`].
const MAX_RESTARTS: usize = 8;
/// How far past a match the search from its secret may end.
const RESTART_WINDOW: usize = 4096;

impl Engine {
    /// Starts an engine builder from a validated configuration.
    #[deprecated(since = "0.5.0", note = "use `Engine::new`")]
    #[expect(deprecated, reason = "the deprecated builder names its type")]
    #[must_use]
    pub fn builder(config: CompiledConfig) -> EngineBuilder {
        EngineBuilder { config }
    }

    /// Returns the immutable effective configuration.
    #[must_use]
    pub const fn config(&self) -> &CompiledConfig {
        &self.config
    }

    /// Scans one fragment without retaining cross-fragment state.
    ///
    /// This allocates a Go-compatible lowercase view for keyword filtering and
    /// an outcome vector. `max_target_bytes` is checked before content-regexp
    /// matching, after the keyword and path gates; path-only rules bypass it.
    /// It has no aggregate budgets and cannot be cancelled. Use
    /// [`Engine::scan_fragment_controlled`] for defensive embedding limits.
    #[must_use]
    pub fn scan_fragment(&self, fragment: &Fragment, options: &ScanOptions) -> ScanOutcome {
        self.scan_fragment_controlled(fragment, options, &ScanControl::unlimited())
    }

    /// Scans one fragment under synchronous cancellation and aggregate limits.
    ///
    /// A partial outcome contains only findings from top-level rules completed
    /// before termination. A composite top-level rule is committed only after
    /// all of its required-rule projection completes. Generic suppression and
    /// redaction are then applied to that committed prefix. If cancellation is
    /// first observed during final filtering, only the already finalized prefix
    /// is returned. Inspect [`ScanOutcome::termination`] before treating the
    /// findings as a complete scan.
    ///
    /// Cancellation is cooperative. The signal is polled between the work
    /// units documented by [`ScanBudget`], including inside decoder candidate
    /// loops. A collected-span limit additionally polls before each rule or
    /// decoder span append; without it, enumeration stays indivisible. Each
    /// regex search, individual encoding transform, admitted finding copy and
    /// redaction of one finding remain indivisible.
    #[must_use]
    pub fn scan_fragment_controlled(
        &self,
        fragment: &Fragment,
        options: &ScanOptions,
        control: &ScanControl<'_>,
    ) -> ScanOutcome {
        self.scan_fragment_with_context(
            fragment,
            options,
            &mut ScanContext::new(*control),
            &mut ScanBuffers::default(),
        )
    }

    /// Scans one fragment like [`Engine::scan_fragment_controlled`], reusing
    /// the search caches and buffers in `scratch`.
    ///
    /// The outcome, including its usage, is the same as without `scratch`.
    /// Keep one [`ScanScratch`] for each thread that scans many fragments.
    #[must_use]
    pub fn scan_fragment_with_scratch(
        &self,
        fragment: &Fragment,
        options: &ScanOptions,
        control: &ScanControl<'_>,
        scratch: &mut ScanScratch,
    ) -> ScanOutcome {
        let mut context = ScanContext::new(*control);
        context.regex_caches = Some(&mut scratch.regex_caches);
        let outcome =
            self.scan_fragment_with_context(fragment, options, &mut context, &mut scratch.buffers);
        drop(context);
        scratch.regex_caches.end_unit();
        scratch.buffers.trim();
        outcome
    }

    fn scan_fragment_with_context(
        &self,
        fragment: &Fragment,
        options: &ScanOptions,
        context: &mut ScanContext<'_>,
        buffers: &mut ScanBuffers,
    ) -> ScanOutcome {
        if let Err(termination) = context.check_cancelled() {
            return ScanOutcome::partial(Vec::new(), context.usage, termination);
        }
        let allowed = match commit_or_path_allowed(fragment, &self.config.allowlists, context) {
            Ok(allowed) => allowed,
            Err(termination) => {
                return ScanOutcome::partial(Vec::new(), context.usage, termination);
            }
        };
        if allowed {
            return ScanOutcome::complete(Vec::new(), context.usage);
        }

        let mut findings = Vec::new();
        let mut outcome = match self.scan_passes(fragment, options, context, buffers, &mut findings)
        {
            Ok(()) => finish_complete(findings, fragment, &self.replaced_by, options, context),
            Err(termination) => finish_partial(
                findings,
                fragment,
                &self.replaced_by,
                options,
                context.usage,
                termination,
            ),
        };
        outcome.content_skipped = context.content_skipped;
        outcome
    }

    /// Scans the fragment and then each decoded pass, adding findings in rule
    /// order. On a termination, `findings` holds those of the completed rules.
    #[expect(
        clippy::too_many_lines,
        reason = "keep pass ordering and accounting in one auditable flow"
    )]
    fn scan_passes(
        &self,
        fragment: &Fragment,
        options: &ScanOptions,
        context: &mut ScanContext<'_>,
        buffers: &mut ScanBuffers,
        findings: &mut Vec<Finding>,
    ) -> Result<(), ScanTermination> {
        let mut current_raw = Cow::Borrowed(fragment.content().as_bytes());
        let original = OriginalFragmentContext::default();
        let mut encoded_segments = Vec::new();
        let mut decoder = None;
        let mut decode_depth = 0;
        let ScanBuffers {
            lowered: lowered_buffer,
            matched_keywords,
            keyword_occurrences,
        } = buffers;
        matched_keywords.clear();
        matched_keywords.resize(self.keyword_count, false);
        let mut matched_keyword_list = Vec::new();
        let mut visit = Vec::new();
        loop {
            context.work()?;
            matched_keywords.fill(false);
            matched_keyword_list.clear();
            let mut native_words = self.empty_native_words();
            // A case-insensitive automaton over the raw pass would avoid this
            // copy, but its larger DFA made scans slower.
            let lowered = self
                .prefilter
                .as_ref()
                .filter(|_| self.keyword_count > 0 || native_words.is_some())
                .map(|prefilter| (prefilter, lowercase_into(&current_raw, lowered_buffer)));
            // Literal-anchored search needs pattern offsets that are raw
            // offsets, where only ASCII bytes can match an ASCII letter.
            let record_occurrences = context.control.budget.collected_spans.is_none()
                && !self.recorded_patterns.is_empty()
                && lowered
                    .as_ref()
                    .is_some_and(|(_, lowered)| lowered.same_offsets);
            keyword_occurrences.begin_pass(
                record_occurrences.then_some(current_raw.len()),
                self.recorded_patterns.len(),
            );
            if let Some((prefilter, lowered)) = lowered {
                if !lowered.kept_ascii {
                    native_words = None;
                }
                for found in prefilter.find_overlapping_iter(lowered_buffer.as_slice()) {
                    let pattern = found.pattern().as_usize();
                    if let Some(words) = native_words.as_mut() {
                        self.record_prefilter_native(words, pattern);
                    }
                    let recorded = record_occurrences && self.recorded_patterns[pattern];
                    if pattern >= self.keyword_count {
                        // A pattern that is not a keyword charges no work.
                        if recorded {
                            keyword_occurrences.record(pattern, found.start());
                        }
                        continue;
                    }
                    context.work()?;
                    if !matched_keywords[pattern] {
                        matched_keywords[pattern] = true;
                        matched_keyword_list.push(pattern);
                    }
                    if recorded {
                        keyword_occurrences.record(pattern, found.start());
                    }
                }
            }
            let use_rule_index = context.uses_rule_index();
            if use_rule_index {
                // The fast gate needs the native patterns of the whole pass.
                let fast_gate_words = native_words
                    .as_deref()
                    .filter(|_| encoded_segments.is_empty());
                self.rule_index
                    .select(&mut visit, &matched_keyword_list, fast_gate_words);
            }
            if let Some(words) = native_words {
                context.seed_native_keyword_hits(
                    NativeHitKey::whole_pass(decode_depth, &current_raw),
                    words.into_boxed_slice(),
                );
            }

            {
                let regex_haystack = OnceCell::new();
                let mut rules = self.config.rules.range::<str, _>(..);
                // Ordinal of the rule that `rules` yields next.
                let mut next_ordinal = 0;
                // Units owed by skipped native fast-gate rules since the
                // last visited rule.
                let mut skipped_native_units = 0_usize;
                for (rule_ordinal, visited) in RuleCandidates::new(
                    use_rule_index.then_some(visit.as_slice()),
                    &self.rule_index.native_gated,
                    self.config.rules.len(),
                ) {
                    if !visited {
                        // A native fast-gate rule whose keywords are all
                        // absent from the whole pass.
                        skipped_native_units += self.native_fast_gates[rule_ordinal]
                            .as_ref()
                            .map_or(0, |patterns| patterns.len() + 1);
                        continue;
                    }
                    if skipped_native_units > 0 {
                        let units = std::mem::take(&mut skipped_native_units);
                        context.charge_native_keyword_misses(units, current_raw.len())?;
                    }
                    let gap = rule_ordinal - next_ordinal;
                    if gap > RULE_SEEK_GAP {
                        // One search costs less than stepping over many rules.
                        rules = self.config.rules.range::<str, _>((
                            Bound::Included(&*self.rule_ids[rule_ordinal]),
                            Bound::Unbounded,
                        ));
                    } else if gap > 0 {
                        rules.nth(gap - 1);
                    }
                    let (_, rule) = rules.next().expect("rule ordinals are in range");
                    next_ordinal = rule_ordinal + 1;
                    let keyword_indexes = &self.rule_keyword_indexes[rule_ordinal];
                    let literal_anchor = &self.rule_literal_anchors[rule_ordinal];
                    if rule.native_required.is_some() || rule.native_byte_matcher.is_some() {
                        // A keyword miss on the whole pass ends the rule here
                        // with the same charges as its detection path, which
                        // would find nothing.
                        if encoded_segments.is_empty()
                            && context.uses_native_fast_gates()
                            && let Some(patterns) = &self.native_fast_gates[rule_ordinal]
                        {
                            let key = NativeHitKey::whole_pass(decode_depth, &current_raw);
                            if context.native_patterns_absent(key, patterns) {
                                context.charge_native_keyword_miss(
                                    patterns.len(),
                                    current_raw.len(),
                                )?;
                                continue;
                            }
                        }
                        findings.extend(self.detect_native_rule(
                            fragment,
                            options,
                            rule,
                            rule.native_required.as_ref(),
                            false,
                            RulePass {
                                current_raw: &current_raw,
                                normalized: &regex_haystack,
                                original: &original,
                                encoded_segments: &encoded_segments,
                                inherited_from_finding: fragment.inherited_from_finding(),
                                rule_ordinal,
                                decoded_pass: decode_depth,
                                literal_anchor: None,
                                keyword_occurrences,
                            },
                            context,
                        )?);
                        continue;
                    }
                    if !keyword_gate_open(rule, keyword_indexes, matched_keywords) {
                        continue;
                    }
                    findings.extend(self.detect_rule(
                        fragment,
                        options,
                        rule,
                        RulePass {
                            current_raw: &current_raw,
                            normalized: &regex_haystack,
                            original: &original,
                            encoded_segments: &encoded_segments,
                            inherited_from_finding: fragment.inherited_from_finding(),
                            rule_ordinal,
                            decoded_pass: decode_depth,
                            literal_anchor: literal_anchor.as_ref(),
                            keyword_occurrences,
                        },
                        context,
                    )?);
                }
                if skipped_native_units > 0 {
                    context
                        .charge_native_keyword_misses(skipped_native_units, current_raw.len())?;
                }
            } // Drop the normalized pass before replacing decoded content.
            decode_depth += 1;
            if decode_depth > options.decode_depth() {
                break;
            }
            context.work()?;
            let bounded_spans = context.control.budget.collected_spans.is_some();
            let (decoded_output, segments) = decoder
                .get_or_insert_with(|| Decoder::with_base64_mode(options.base64_mode()))
                .decode_with_resources(&current_raw, &encoded_segments, bounded_spans, |event| {
                    match event {
                        DecodeCheckpoint::Work(units) => context.work_many(units),
                        DecodeCheckpoint::CollectedSpans(spans) => context.collected_spans(spans),
                    }
                })?;
            context.check_cancelled()?;
            if segments.is_empty() {
                break;
            }
            context.decoded_bytes(decoded_output.len())?;
            current_raw = Cow::Owned(decoded_output);
            encoded_segments = segments;
        }
        Ok(())
    }

    fn detect_rule<'a>(
        &'a self,
        fragment: &'a Fragment,
        options: &ScanOptions,
        rule: &'a CompiledRule,
        rule_pass: RulePass<'a>,
        context: &mut ScanContext<'_>,
    ) -> Result<Vec<Finding>, ScanTermination> {
        if rule.native_byte_matcher.is_some() {
            return self.detect_native_rule(
                fragment,
                options,
                rule,
                None,
                rule_pass.inherited_from_finding,
                rule_pass,
                context,
            );
        }
        context.work()?;
        if (rule.skip_report && !rule_pass.inherited_from_finding)
            || rule_pass.allowlisted(fragment, rule, context)?
        {
            return Ok(Vec::new());
        }

        if let Some(path) = &rule.path_matcher {
            let path_matches = rule_pass.path_matches(path, fragment, context)?;
            if rule.regex_matcher.is_none() {
                if !(rule_pass.encoded_segments.is_empty() && path_matches) {
                    return Ok(Vec::new());
                }
                context.admit_finding(finding_base_payload(fragment, rule).chain([
                    b"file detected: ".len(),
                    fragment.file_path().as_bytes().len(),
                ]))?;
                return Ok(path_finding(fragment, rule).into_iter().collect());
            }
            if !path_matches {
                return Ok(Vec::new());
            }
        }

        let Some(regex) = &rule.regex_matcher else {
            return Ok(Vec::new());
        };
        if !self.content_gates_open(
            rule_pass,
            options,
            NativeHitKey::whole_pass(rule_pass.decoded_pass, rule_pass.current_raw),
            rule_pass.current_raw,
            context,
        )? {
            return Ok(Vec::new());
        }

        let mut findings = Vec::new();
        let mut line_allowlists = LineAllowlistMemo::default();
        // One rule pass searches only this rule's expression.
        let mut capture_scratch = None;
        let spans = Self::content_match_spans(regex, rule_pass, context)?;
        // A joined match ends at `resume_at`, and the search goes on after it.
        let mut resume_at = 0;
        let mut index = 0;
        let mut resumed = None;
        while let Some(span) = resumed.take().or_else(|| {
            index += 1;
            spans.get(index - 1).copied()
        }) {
            let next_start = spans.get(index).map_or(usize::MAX, |next| next.start);
            if span.start < resume_at {
                // A match that starts in the lines of a joined match is not
                // reported; one that starts after them may start where it
                // ends.
                if span.end > resume_at {
                    resumed = match_after_join(regex, rule_pass, resume_at, next_start, context)?;
                }
                continue;
            }
            if let Some(end) = self.report_match(
                fragment,
                options,
                rule,
                rule_pass,
                (span, next_start),
                (&mut line_allowlists, &mut capture_scratch),
                &mut findings,
                context,
            )? {
                resume_at = end;
            }
        }
        if rule_pass.inherited_from_finding || rule.required.is_empty() || findings.is_empty() {
            return Ok(findings);
        }

        let mut findings =
            self.project_required_findings(fragment, options, rule, rule_pass, findings, context)?;
        keep_composites_across_the_repeat(fragment, &mut findings);
        Ok(findings)
    }

    /// The entropy, predicate and allowlist checks of a candidate with the
    /// match, secret and line in `texts`. Returns `None` when a check rejects
    /// it.
    fn admitted_entropy<'a>(
        &'a self,
        fragment: &Fragment,
        rule: &'a CompiledRule,
        (matched, secret, line): (&[u8], &[u8], &'a [u8]),
        line_allowlists: &mut LineAllowlistMemo<'a>,
        context: &mut ScanContext<'_>,
    ) -> Result<Option<Admitted>, ScanTermination> {
        // Native predicates remain on the compiled rule through projections.
        // A scalar `entropy` of zero defers the calculation until finding
        // construction.
        let threshold_entropy = rule.native_entropy.map_or_else(
            || (rule.entropy != 0.0).then(|| shannon_entropy(secret)),
            |policy| Some(policy.calculate(secret)),
        );
        if threshold_entropy.is_some_and(|entropy| match rule.native_entropy {
            Some(policy) => policy.rejects(entropy),
            None => entropy <= rule.entropy,
        }) {
            return Ok(None);
        }
        if let Some(predicate) = &rule.native_predicate {
            use crate::native::predicate::{
                MAX_DECODED_BYTES, MAX_TEXT_DECODED_BYTES, NativePredicate, vercel,
            };
            let accepted = match predicate {
                NativePredicate::Base64UrlSegment(predicate) => {
                    context.work()?;
                    let mut output = [0_u8; MAX_DECODED_BYTES];
                    if let Some(decoded) = predicate.decode(secret, &mut output) {
                        context.work()?;
                        context.is_match(&predicate.matcher, decoded)?
                    } else {
                        false
                    }
                }
                NativePredicate::Base64Text(predicate) => {
                    context.work()?;
                    let mut output = [0_u8; MAX_TEXT_DECODED_BYTES];
                    if let Some(decoded) = predicate.decode(secret, &mut output) {
                        context.work()?;
                        context.is_match(&predicate.matcher, decoded)?
                            && !context.is_match(&predicate.reject, decoded)?
                    } else {
                        false
                    }
                }
                NativePredicate::VercelCl100kRatio => {
                    vercel::accepts(secret, &mut || context.work())?
                }
            };
            if !accepted {
                return Ok(None);
            }
        }
        if finding_allowed_controlled(
            fragment,
            matched,
            secret,
            line,
            &self.config.allowlists,
            &mut line_allowlists.global,
            context,
        )? || finding_allowed_controlled(
            fragment,
            matched,
            secret,
            line,
            &rule.allowlists,
            &mut line_allowlists.rule,
            context,
        )? {
            return Ok(None);
        }
        Ok(Some(Admitted { threshold_entropy }))
    }

    /// Reports the finding of the match `span` of `rule`, and of each match
    /// that the search from its secret finds before `next_start` (see
    /// [`next_match_after`]). Returns the end of the match when a join
    /// extended it.
    #[expect(
        clippy::too_many_arguments,
        reason = "the caller keeps the memos and the findings across matches"
    )]
    fn report_match<'a>(
        &'a self,
        fragment: &'a Fragment,
        options: &ScanOptions,
        rule: &'a CompiledRule,
        rule_pass: RulePass<'a>,
        (span, next_start): (ByteSpan, usize),
        (line_allowlists, capture_scratch): (
            &mut LineAllowlistMemo<'a>,
            &mut Option<CaptureScratch>,
        ),
        findings: &mut Vec<Finding>,
        context: &mut ScanContext<'_>,
    ) -> Result<Option<usize>, ScanTermination> {
        let pass = DetectionPass {
            current_raw: rule_pass.current_raw,
            encoded_segments: rule_pass.encoded_segments,
            original: rule_pass.original,
        };
        let Some(regex) = &rule.regex_matcher else {
            return Ok(None);
        };
        // A match can end with the start of another, as in `auth", "token",
        // "<value>"`, so search again from each secret (next_match_after).
        let mut current = span;
        let mut reported_end = 0;
        for _ in 0..=MAX_RESTARTS {
            context.work()?;
            let joined_end = match rule.native_join {
                Some(join) if rule_pass.encoded_segments.is_empty() => join.joined_end(
                    rule_pass.current_raw,
                    current.start,
                    current.end,
                    // The next fragment repeats the end of a continued one,
                    // so its end is not the end of the input.
                    fragment.continued_bytes() == 0,
                    &mut || context.work(),
                )?,
                _ => None,
            };
            let mut secret = None;
            if let Some(finding) = self.content_finding(
                fragment,
                options,
                rule,
                pass,
                current,
                line_allowlists,
                capture_scratch,
                None,
                // Required matches stay; a composite primary is decided once
                // they are attached.
                !rule_pass.inherited_from_finding && rule.required.is_empty(),
                joined_end,
                &mut secret,
                context,
            )? {
                // A later match never reports a value inside one that an
                // earlier match of the same place reported.
                if secret.is_none_or(|secret| secret.start >= reported_end) {
                    reported_end = secret.map_or(reported_end, |secret| secret.end);
                    // Only a reported joined finding hides the matches that
                    // start in its lines. When the first line was reported
                    // alone, or nothing was, they are searched as usual.
                    if let Some(end) = joined_end
                        && finding
                            .match_range()
                            .exact()
                            .is_some_and(|range| range.end() == end)
                    {
                        findings.push(finding);
                        return Ok(Some(end));
                    }
                    findings.push(finding);
                }
            }
            let Some(secret) =
                secret.filter(|secret| current.start < secret.start && secret.start < current.end)
            else {
                break;
            };
            let Some(next) = next_match_after(
                regex,
                (rule, &self.rule_keyword_windows[rule_pass.rule_ordinal]),
                rule_pass,
                current,
                secret,
                next_start,
                context,
            ) else {
                break;
            };
            context.collected_spans(1)?;
            current = next;
        }
        Ok(None)
    }

    /// Returns the ordinal and the rule with this ID.
    fn rule_by_id(&self, id: &str) -> Option<(usize, &CompiledRule)> {
        let ordinal = self
            .rule_ids
            .binary_search_by(|candidate| (**candidate).cmp(id))
            .ok()?;
        self.config.rules.get(id).map(|rule| (ordinal, rule))
    }

    /// An empty native pattern set for one prefilter pass, when the prefilter
    /// finds every native pattern.
    fn empty_native_words(&self) -> Option<Vec<u64>> {
        self.native_keyword_matcher
            .as_ref()
            .filter(|_| self.native_from_prefilter)
            .map(|matcher| vec![0_u64; matcher.patterns_len().div_ceil(64)])
    }

    /// Marks the native pattern of prefilter pattern `pattern`, if any.
    fn record_prefilter_native(&self, words: &mut [u64], pattern: usize) {
        if let Some(Some(native)) = self.prefilter_native.get(pattern) {
            let native = *native as usize;
            words[native / 64] |= 1 << (native % 64);
        }
    }

    /// Reports whether a rule's content regex must search `bytes`: they are
    /// within `max_target_bytes` and hold the literals that every match
    /// needs. Records the gate that closed.
    fn content_gates_open(
        &self,
        pass: RulePass<'_>,
        options: &ScanOptions,
        key: NativeHitKey,
        bytes: &[u8],
        context: &mut ScanContext<'_>,
    ) -> Result<bool, ScanTermination> {
        if options
            .max_target_bytes()
            .is_some_and(|maximum| bytes.len() > maximum)
        {
            context.content_skipped = true;
            return Ok(false);
        }
        if !self.required_literals_present(pass.rule_ordinal, key, bytes, context)? {
            return Ok(false);
        }
        Ok(true)
    }

    /// Returns whether `bytes` contains a literal of each set of which every
    /// match of this rule's expression contains one. Returns `true` when no
    /// such set is known. The check charges no work: it reads at most
    /// 256 bits from the shared pass, which is indivisible like the
    /// regex search it can skip.
    fn required_literals_present(
        &self,
        rule_ordinal: usize,
        key: NativeHitKey,
        bytes: &[u8],
        context: &mut ScanContext<'_>,
    ) -> Result<bool, ScanTermination> {
        let (Some(required), Some(matcher)) = (
            self.native_required_patterns
                .get(rule_ordinal)
                .and_then(Option::as_deref),
            self.native_keyword_matcher.as_ref(),
        ) else {
            return Ok(true);
        };
        for set in required {
            let mut present = false;
            for pattern in set {
                if context.native_keyword_hit(key, matcher, bytes, *pattern, false)? {
                    present = true;
                    break;
                }
            }
            if !present {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // Complete all accepted buffers before publishing this rule, preserving
    // completed-rule partial-result atomicity when a later buffer exhausts work.
    #[expect(
        clippy::too_many_arguments,
        reason = "the rule, its pass and the scan state stay separate arguments"
    )]
    fn detect_native_rule<'a>(
        &'a self,
        fragment: &'a Fragment,
        options: &ScanOptions,
        rule: &'a CompiledRule,
        required: Option<&NativeRequired>,
        helper: bool,
        pass: RulePass<'a>,
        context: &mut ScanContext<'_>,
    ) -> Result<Vec<Finding>, ScanTermination> {
        let mut completed = Vec::new();
        if pass.encoded_segments.is_empty() {
            let input = NativeInput {
                id: NativeInputId {
                    pass: pass.decoded_pass,
                    segment: None,
                },
                bytes: pass.current_raw,
                pass_offset: 0,
            };
            self.detect_native_input(
                fragment,
                options,
                rule,
                required,
                helper,
                pass,
                input,
                &mut completed,
                context,
            )?;
        } else {
            for (segment_ordinal, segment) in pass.encoded_segments.iter().enumerate() {
                context.work()?;
                let Ok(pass_offset) = usize::try_from(segment.decoded().start) else {
                    continue;
                };
                let input = NativeInput {
                    id: NativeInputId {
                        pass: pass.decoded_pass,
                        segment: Some(segment_ordinal),
                    },
                    bytes: segment.decoded_value(),
                    pass_offset,
                };
                self.detect_native_input(
                    fragment,
                    options,
                    rule,
                    required,
                    helper,
                    pass,
                    input,
                    &mut completed,
                    context,
                )?;
            }
        }
        if required.is_none() && !helper && !rule.required.is_empty() {
            return self
                .project_required_findings(fragment, options, rule, pass, completed, context);
        }
        Ok(completed)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one ordered flow over the inputs of a native rule"
    )]
    fn detect_native_input<'a>(
        &'a self,
        fragment: &'a Fragment,
        options: &ScanOptions,
        rule: &'a CompiledRule,
        required: Option<&NativeRequired>,
        helper: bool,
        pass: RulePass<'a>,
        input: NativeInput<'a>,
        completed: &mut Vec<Finding>,
        context: &mut ScanContext<'_>,
    ) -> Result<(), ScanTermination> {
        let normalized = OnceCell::new();
        let unicode_lower = OnceCell::new();
        let primary = self.native_candidates(
            fragment,
            options,
            rule,
            pass,
            input,
            &normalized,
            &unicode_lower,
            helper,
            context,
        )?;
        if primary.is_empty() {
            return Ok(());
        }
        let Some(required) = required else {
            completed.extend(primary.into_iter().map(|candidate| candidate.finding));
            return Ok(());
        };
        let mut helpers = Vec::new();
        for edge in &required.edges {
            context.work()?;
            let candidates = if let Some((rule_ordinal, helper)) = self.rule_by_id(&edge.id) {
                self.native_candidates(
                    fragment,
                    options,
                    helper,
                    RulePass {
                        rule_ordinal,
                        ..pass
                    },
                    input,
                    &normalized,
                    &unicode_lower,
                    true,
                    context,
                )?
            } else {
                Vec::new()
            };
            helpers.push(candidates);
        }
        if required
            .edges
            .iter()
            .all(|edge| edge.relation == NativeRelation::FullMatchWindow(None))
        {
            return attach_shared_helpers(primary, required, &helpers, completed, context);
        }
        // Helpers arrive in ascending, non-overlapping match order (see
        // `native_candidates`), so each relation selects one contiguous run
        // that a binary search finds.
        debug_assert!(helpers.iter().all(|helpers| {
            helpers.windows(2).all(|pair| {
                pair[0].whole.start <= pair[1].whole.start
                    && pair[0].start_line <= pair[1].start_line
            })
        }));
        for mut candidate in primary {
            let mut projected = Vec::new();
            let mut has_all = true;
            for (edge, helpers) in required.edges.iter().zip(&helpers) {
                context.work()?;
                let before = projected.len();
                let run = native_relation_run(&candidate, helpers, edge.relation);
                for helper in &helpers[run] {
                    context.work()?;
                    if native_relation_matches(&candidate, helper, edge.relation) {
                        projected.push(admit_required(&helper.finding, context)?);
                    }
                }
                has_all &= projected.len() > before;
            }
            if has_all {
                candidate.finding.add_required_findings(projected);
                completed.push(candidate.finding);
            }
        }
        Ok(())
    }

    // Helpers inherit only the buffer/coordinate contract, never a caller's
    // public inherited flag. As for any helper rule, their own required edges
    // are not run recursively; primary relations are always enforced.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "one ordered flow over the candidates of a native rule"
    )]
    fn native_candidates<'a>(
        &'a self,
        fragment: &'a Fragment,
        options: &ScanOptions,
        rule: &'a CompiledRule,
        pass: RulePass<'a>,
        input: NativeInput<'a>,
        normalized: &OnceCell<NormalizedHaystack<'a>>,
        unicode_lower: &OnceCell<String>,
        helper: bool,
        context: &mut ScanContext<'_>,
    ) -> Result<Vec<NativeCandidate>, ScanTermination> {
        context.work()?;
        if rule.skip_report && !helper {
            return Ok(Vec::new());
        }
        let patterns = self
            .native_keyword_patterns
            .get(pass.rule_ordinal)
            .and_then(Option::as_deref)
            .filter(|patterns| {
                rule.native_keywords
                    .as_ref()
                    .is_some_and(|keywords| keywords.len() == patterns.len())
            });
        let lookup = NativeKeywordLookup {
            matcher: self.native_keyword_matcher.as_ref(),
            patterns,
            input: Some(NativeHitKey::new(&input)),
        };
        let matched = native_keyword_gate(rule, lookup, input.bytes, unicode_lower, context)?;
        if !matched || pass.allowlisted(fragment, rule, context)? {
            return Ok(Vec::new());
        }
        if let Some(path) = &rule.path_matcher
            && !pass.path_matches(path, fragment, context)?
        {
            return Ok(Vec::new());
        }
        if !self.content_gates_open(
            pass,
            options,
            NativeHitKey::new(&input),
            input.bytes,
            context,
        )? {
            return Ok(Vec::new());
        }
        let regex = if let Some(regex) = &rule.native_byte_matcher {
            NativeContentMatcher::Bytes(regex)
        } else if let Some(regex) = &rule.regex_matcher {
            if normalized.get().is_none() {
                let _ = normalized.set(context.normalize(input.bytes)?);
            }
            NativeContentMatcher::Go(
                regex,
                normalized.get().expect("the native input was normalized"),
            )
        } else {
            return Ok(Vec::new());
        };
        let spans = regex.find_all(input.bytes, context)?;
        let mut candidates = Vec::new();
        let mut line_allowlists = LineAllowlistMemo::default();
        let mut capture_scratch = None;
        // The byte offset and 1-based line of the last admitted whole-match
        // end. Spans arrive in ascending, non-overlapping order, so each
        // input byte is counted once for line coordinates.
        let mut line_cursor = (0_usize, 1_usize);
        for whole in spans {
            context.work()?;
            let Some(start) = input.pass_offset.checked_add(whole.start) else {
                continue;
            };
            let Some(end) = input.pass_offset.checked_add(whole.end) else {
                continue;
            };
            context.work()?;
            let Some(extracted) = extract_native_secret(
                regex,
                input.bytes,
                whole,
                rule.secret_group,
                context.regex_caches.as_deref_mut(),
                &mut capture_scratch,
            ) else {
                continue;
            };
            let secret = extracted.span;
            let Some(absolute_secret) = secret.and_then(|span| {
                Some(ByteSpan {
                    start: input.pass_offset.checked_add(span.start)?,
                    end: input.pass_offset.checked_add(span.end)?,
                })
            }) else {
                continue;
            };
            if let Some(finding) = self.content_finding(
                fragment,
                options,
                rule,
                DetectionPass {
                    current_raw: pass.current_raw,
                    encoded_segments: pass.encoded_segments,
                    original: pass.original,
                },
                ByteSpan { start, end },
                &mut line_allowlists,
                &mut capture_scratch,
                Some(ExtractedSecret {
                    bytes: extracted.bytes,
                    span: Some(absolute_secret),
                }),
                !helper && !pass.inherited_from_finding && rule.native_required.is_none(),
                None,
                &mut None,
                context,
            )? {
                // Count LF bytes at their actual input positions, including a
                // trailing LF at the exclusive whole-match endpoint. Counting
                // resumes at the previous admitted end, so one unit is charged
                // per byte counted and a rule's candidates in one input cost
                // the last admitted end in total. A span that starts before the
                // cursor, which `find_all` does not produce, recounts from the
                // input start. No index or coordinate registry is retained
                // outside admitted records.
                debug_assert!(
                    whole.start >= line_cursor.0,
                    "native spans arrive in ascending, non-overlapping order"
                );
                let (from, line_at) = if whole.start >= line_cursor.0 {
                    line_cursor
                } else {
                    (0, 1)
                };
                context.work_many(whole.end - from)?;
                // The scan is already charged above as bounded work.
                let start_line =
                    line_at + memchr::memchr_iter(b'\n', &input.bytes[from..whole.start]).count();
                let end_line = start_line
                    + memchr::memchr_iter(b'\n', &input.bytes[whole.start..whole.end]).count();
                line_cursor = (whole.end, end_line);
                candidates.push(NativeCandidate {
                    finding,
                    input: input.id,
                    whole,
                    start_line,
                    end_line,
                });
            }
        }
        Ok(candidates)
    }

    /// Enumerates one rule's whole matches for the current pass.
    fn content_match_spans(
        regex: &GoRegex,
        rule_pass: RulePass<'_>,
        context: &mut ScanContext<'_>,
    ) -> Result<Vec<ByteSpan>, ScanTermination> {
        if rule_pass.normalized.get().is_none() {
            let normalized = context.normalize(rule_pass.current_raw)?;
            let _ = rule_pass.normalized.set(normalized);
        }
        let normalized = rule_pass.normalized.get().expect("the pass was normalized");
        if context.control.budget.collected_spans.is_some() {
            // Avoid speculative anchored collection and its abandoned spans.
            // This exact collector has no unlimited fallback on exhaustion.
            return context.with_caches(|context, caches| {
                regex.find_all_normalized_controlled(normalized, caches, || {
                    context.collected_spans(1)
                })
            });
        }
        if let Some(anchor) = rule_pass.literal_anchor {
            let occurrences = rule_pass.keyword_occurrences;
            let (spans, collected) = match &*anchor.branches {
                [branch] => occurrences
                    .rule_starts(&branch.pattern_indexes)
                    .map(|starts| {
                        regex.find_all_literal_anchored_resumed(
                            normalized,
                            &[(branch.candidate, &starts)],
                            context.regex_caches.as_deref_mut(),
                        )
                    }),
                branches => branches
                    .iter()
                    .map(|branch| occurrences.rule_starts(&branch.pattern_indexes))
                    .collect::<Option<Vec<_>>>()
                    .map(|starts| {
                        let plans = branches
                            .iter()
                            .zip(&starts)
                            .map(|(branch, starts)| (branch.candidate, starts.as_ref()))
                            .collect::<Vec<_>>();
                        regex.find_all_literal_anchored_resumed(
                            normalized,
                            &plans,
                            context.regex_caches.as_deref_mut(),
                        )
                    }),
            }
            .unwrap_or((None, 0));
            context.collected_spans(collected)?;
            if let Some(spans) = spans {
                return Ok(spans);
            }
        }
        let spans = regex.find_all_normalized(normalized, context.regex_caches.as_deref_mut());
        context.collected_spans(spans.len())?;
        Ok(spans)
    }

    fn project_required_findings<'a>(
        &'a self,
        fragment: &'a Fragment,
        options: &ScanOptions,
        primary_rule: &'a CompiledRule,
        rule_pass: RulePass<'a>,
        primary_findings: Vec<Finding>,
        context: &mut ScanContext<'_>,
    ) -> Result<Vec<Finding>, ScanTermination> {
        let mut required_by_id = BTreeMap::<&str, Vec<Finding>>::new();
        for required in &primary_rule.required {
            context.work()?;
            // The ordinal selects the rule's own keyword and literal data, so
            // it must be the required rule's.
            let Some((rule_ordinal, rule)) = self.rule_by_id(&required.id) else {
                continue;
            };
            let findings = self.detect_rule(
                fragment,
                options,
                rule,
                RulePass {
                    inherited_from_finding: true,
                    rule_ordinal,
                    // Required rules have no plan lookup here. The unanchored
                    // path is exact and this runs only after primary findings.
                    literal_anchor: None,
                    ..rule_pass
                },
                context,
            )?;
            required_by_id.insert(required.id.as_str(), findings);
        }

        let mut completed = Vec::new();
        for mut primary in primary_findings {
            let mut projected = Vec::new();
            for required in &primary_rule.required {
                context.work()?;
                let Some(findings) = required_by_id.get(required.id.as_str()) else {
                    continue;
                };
                for finding in findings {
                    context.work()?;
                    if within_proximity(&primary, finding, required) {
                        projected.push(admit_required(finding, context)?);
                    }
                }
            }

            let has_all = primary_rule.required.iter().all(|required| {
                projected
                    .iter()
                    .any(|finding| finding.rule_id().as_bytes() == required.id.as_bytes())
            });
            if projected.is_empty() || !has_all {
                continue;
            }
            primary.add_required_findings(projected);
            completed.push(primary);
        }
        Ok(completed)
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "keep local caching separate from scan accounting and preserve decision order"
    )]
    fn content_finding<'a>(
        &'a self,
        fragment: &'a Fragment,
        options: &ScanOptions,
        rule: &'a CompiledRule,
        pass: DetectionPass<'a>,
        whole: ByteSpan,
        line_allowlists: &mut LineAllowlistMemo<'a>,
        capture_scratch: &mut Option<CaptureScratch>,
        native_secret: Option<ExtractedSecret<'a>>,
        drop_tail: bool,
        joined_end: Option<usize>,
        secret_span: &mut Option<ByteSpan>,
        context: &mut ScanContext<'_>,
    ) -> Result<Option<Finding>, ScanTermination> {
        *secret_span = None;
        macro_rules! candidate {
            ($value:expr) => {
                match $value {
                    Some(value) => value,
                    None => return Ok(None),
                }
            };
        }
        let original_raw = fragment.content().as_bytes();
        let matched = candidate!(pass.current_raw.get(whole.start..whole.end));
        let (trimmed_offset, mut trimmed) = trim_newlines(matched);
        let direct_match_start = candidate!(whole.start.checked_add(trimmed_offset));
        let mut direct_match_end = candidate!(direct_match_start.checked_add(trimmed.len()));
        let (adjusted_start, mut adjusted_end, decoded_line, meta_segments) =
            if pass.encoded_segments.is_empty() {
                (
                    whole.start,
                    candidate!(whole.start.checked_add(trimmed.len())),
                    None,
                    &[][..],
                )
            } else {
                let overlapping =
                    segments_with_decoded_overlap(pass.encoded_segments, whole.start, whole.end);
                if overlapping.is_empty() {
                    return Ok(None);
                }
                // Line breaks at the end of the match are not part of it, as
                // in raw text, so they do not extend the location past the
                // encoded text.
                let (start, end) = candidate!(adjust_match_index(
                    overlapping,
                    whole.start,
                    direct_match_end
                ));
                (
                    start,
                    end,
                    Some(current_line(overlapping, pass.current_raw)),
                    overlapping,
                )
            };
        // A finding that starts in the bytes that also start the next
        // fragment of the input is reported from that fragment. A decoded
        // finding maps to the whole encoded text, which can span both, so
        // its start is estimated within that text.
        let continued = fragment.continued_bytes();
        if drop_tail && continued > 0 {
            let start = if meta_segments.is_empty() {
                adjusted_start
            } else {
                crate::decoder::estimated_original_start(meta_segments, whole.start)
                    .unwrap_or(adjusted_start)
            };
            if start >= original_raw.len().saturating_sub(continued) {
                return Ok(None);
            }
        }
        // Decoded passes project back onto the original fragment. Keep this
        // index scan-local and construct it only when a candidate needs it.
        let newlines = pass
            .original
            .newlines
            .get_or_init(|| newline_indices(original_raw));
        let mut source = source_location(
            newlines,
            original_raw,
            adjusted_start,
            adjusted_end,
            &pass.original.tail,
        );
        let mut line = candidate!(original_raw.get(source.start_line_index..source.end_line_index));
        if options.allow_comments()
            && pass
                .original
                .has_allow_marker(line, source.start_line_index, source.end_line_index)
        {
            return Ok(None);
        }

        let native = native_secret.is_some();
        let secret_origin = if native_secret.is_some() {
            0
        } else {
            direct_match_start
        };
        let mut extracted_secret = if let Some(secret) = native_secret {
            secret
        } else {
            let Some(secret) = extract_secret_controlled(
                candidate!(rule.regex_matcher.as_ref()),
                trimmed,
                rule.secret_group,
                capture_scratch,
                context,
            )?
            else {
                return Ok(None);
            };
            secret
        };
        if !native
            && let Some(span) = extracted_secret.span
            && let (Some(start), Some(end)) = (
                secret_origin.checked_add(span.start),
                secret_origin.checked_add(span.end),
            )
        {
            // Where the secret is in the pass, for the search after this
            // match, whether or not the candidate becomes a finding.
            *secret_span = Some(ByteSpan { start, end });
        }
        let allowlist_line = decoded_line.filter(|line| !line.is_empty()).unwrap_or(line);
        let Some(Admitted {
            mut threshold_entropy,
        }) = self.admitted_entropy(
            fragment,
            rule,
            (trimmed, extracted_secret.bytes, allowlist_line),
            line_allowlists,
            context,
        )?
        else {
            return Ok(None);
        };
        // A join (see `Engine::report_match`) extends the match over the
        // lines that continue it, and a secret that ends with the first line
        // ends with the last joined line. The first-line candidate passed its
        // checks; when the joined one does not, the first-line one is
        // reported, so a join never hides a finding.
        if let Some(end) = joined_end
            && pass.encoded_segments.is_empty()
            && let Some(span) = extracted_secret.span
            && span.end == trimmed.len()
            && let Some(joined) = pass.current_raw.get(direct_match_start..end)
            && let Some(joined_secret) = joined.get(span.start..)
        {
            let joined_source = source_location(
                newlines,
                original_raw,
                adjusted_start,
                end,
                &pass.original.tail,
            );
            if let Some(joined_line) =
                original_raw.get(joined_source.start_line_index..joined_source.end_line_index)
                && !(options.allow_comments()
                    && pass.original.has_allow_marker(
                        joined_line,
                        joined_source.start_line_index,
                        joined_source.end_line_index,
                    ))
                && let Some(joined_admitted) = self.admitted_entropy(
                    fragment,
                    rule,
                    (joined, joined_secret, joined_line),
                    line_allowlists,
                    context,
                )?
            {
                trimmed = joined;
                direct_match_end = end;
                adjusted_end = end;
                source = joined_source;
                line = joined_line;
                extracted_secret = ExtractedSecret {
                    bytes: joined_secret,
                    span: Some(ByteSpan {
                        start: span.start,
                        end: joined.len(),
                    }),
                };
                threshold_entropy = joined_admitted.threshold_entropy;
            }
        }
        let secret = extracted_secret.bytes;

        let (last_line, last_column) = last_position(newlines, &source, adjusted_end);
        let location = Location::from_parts_unchecked(
            fragment.start_line().saturating_add(source.start_line),
            fragment.start_line().saturating_add(source.end_line),
            source.start_column,
            source.end_column,
        )
        .with_last_unchecked(fragment.start_line().saturating_add(last_line), last_column);
        let (match_range, secret_range) = if pass.encoded_segments.is_empty() {
            let match_range = FindingRange::Exact(candidate!(
                ByteRange::new(direct_match_start, direct_match_end).ok()
            ));
            let secret_range = match extracted_secret.span {
                Some(span) => {
                    let start = candidate!(secret_origin.checked_add(span.start));
                    let end = candidate!(secret_origin.checked_add(span.end));
                    FindingRange::Exact(candidate!(ByteRange::new(start, end).ok()))
                }
                None => FindingRange::Unavailable,
            };
            (match_range, secret_range)
        } else {
            (FindingRange::Unavailable, FindingRange::Unavailable)
        };
        context.admit_finding(finding_base_payload(fragment, rule).chain([
            line.len(),
            trimmed.len(),
            secret.len(),
            crate::decoder::tags_payload_bytes(meta_segments),
        ]))?;
        let meta_tags = decoder_tags(meta_segments);
        let builder = Finding::builder()
            .rule_id(rule.id.as_str())
            .description(rule.description.as_str())
            .location(location)
            .match_range(match_range)
            .secret_range(secret_range)
            .line(
                pass.original
                    .admitted_line(line, source.start_line_index, source.end_line_index),
            )
            .match_text(trimmed)
            .secret(secret)
            .file(fragment.file_path().clone_shared())
            .symlink_file(fragment.symlink_file().as_bytes())
            .commit(fragment.commit().as_bytes())
            .entropy(entropy_to_f32(
                threshold_entropy.unwrap_or_else(|| shannon_entropy(secret)),
            ))
            .tags(rule.tags.iter().cloned().chain(meta_tags));
        Ok(with_commit_metadata(builder, fragment).build().ok())
    }
}

/// `rule.keywords` decides whether a gate exists. `indexes` omits keywords with
/// no prefilter pattern, so a rule with only empty keywords remains closed.
fn keyword_gate_open(rule: &CompiledRule, indexes: &[usize], matched_keywords: &[bool]) -> bool {
    rule.keywords.is_empty() || indexes.iter().any(|&index| matched_keywords[index])
}

fn path_allowed_controlled(
    allowlist: &CompiledAllowlist,
    path: &[u8],
    context: &mut ScanContext<'_>,
) -> Result<bool, ScanTermination> {
    match &allowlist.path_matcher {
        Some(matcher) if !path.is_empty() => context.is_match(matcher, path),
        _ => Ok(false),
    }
}

/// Checks the fragment path, then its Windows spelling when one is set.
fn fragment_path_allowed(
    allowlist: &CompiledAllowlist,
    fragment: &Fragment,
    context: &mut ScanContext<'_>,
) -> Result<bool, ScanTermination> {
    Ok(
        path_allowed_controlled(allowlist, fragment.file_path().as_bytes(), context)?
            || (!fragment.windows_file_path().is_empty()
                && path_allowed_controlled(
                    allowlist,
                    fragment.windows_file_path().as_bytes(),
                    context,
                )?),
    )
}

fn regex_allowed(
    allowlist: &CompiledAllowlist,
    target: &[u8],
    context: &mut ScanContext<'_>,
) -> Result<bool, ScanTermination> {
    match &allowlist.regex_matcher {
        Some(matcher) if !target.is_empty() => context.is_match(matcher, target),
        _ => Ok(false),
    }
}

fn commit_or_path_allowed(
    fragment: &Fragment,
    allowlists: &[CompiledAllowlist],
    context: &mut ScanContext<'_>,
) -> Result<bool, ScanTermination> {
    // A fragment with neither a path nor a commit matches no commit or path
    // allowlist.
    if fragment.file_path().is_empty() && fragment.commit().is_empty() {
        return Ok(false);
    }
    for allowlist in allowlists {
        let commit = allowlist.commit_allowed(fragment.commit().as_bytes());
        let path = fragment_path_allowed(allowlist, fragment, context)?;
        let allowed = match allowlist.condition {
            Condition::Or => commit || path,
            Condition::And => {
                allowlist.regexes.is_empty()
                    && allowlist.stop_words.is_empty()
                    && (allowlist.commits.is_empty() || commit)
                    && (allowlist.paths.is_empty() || path)
            }
            Condition::Unknown(_) => false,
        };
        if allowed {
            return Ok(true);
        }
    }
    Ok(false)
}

fn finding_allowed_controlled<'a>(
    fragment: &Fragment,
    full_match: &[u8],
    secret: &[u8],
    current_line: &'a [u8],
    allowlists: &'a [CompiledAllowlist],
    line_cache: &mut Vec<Option<LineRegexResult<'a>>>,
    context: &mut ScanContext<'_>,
) -> Result<bool, ScanTermination> {
    for (index, allowlist) in allowlists.iter().enumerate() {
        let regex = match allowlist.regex_target {
            RegexTarget::Secret | RegexTarget::Unknown(_) => {
                regex_allowed(allowlist, secret, context)?
            }
            RegexTarget::Match => regex_allowed(allowlist, full_match, context)?,
            RegexTarget::Line => line_regex_allowed_controlled(
                allowlist,
                current_line,
                index,
                allowlists.len(),
                line_cache,
                context,
            )?,
        };
        let stopword = allowlist.contains_stop_word(secret);
        let allowed = match allowlist.condition {
            Condition::Or => regex || stopword,
            Condition::And => {
                let commit = allowlist.commit_allowed(fragment.commit().as_bytes());
                let path = fragment_path_allowed(allowlist, fragment, context)?;
                (allowlist.commits.is_empty() || commit)
                    && (allowlist.paths.is_empty() || path)
                    && (allowlist.regexes.is_empty() || regex)
                    && (allowlist.stop_words.is_empty() || stopword)
            }
            Condition::Unknown(_) => false,
        };
        if allowed {
            return Ok(true);
        }
    }
    Ok(false)
}

fn line_regex_allowed_controlled<'a>(
    allowlist: &'a CompiledAllowlist,
    line: &'a [u8],
    index: usize,
    slots: usize,
    cache: &mut Vec<Option<LineRegexResult<'a>>>,
    context: &mut ScanContext<'_>,
) -> Result<bool, ScanTermination> {
    if line.is_empty() || allowlist.regex_matcher.is_none() {
        return Ok(false);
    }
    if cache.is_empty() {
        cache.resize(slots, None);
    }
    let slot = &mut cache[index];
    if let Some(previous) = slot
        && std::ptr::eq(previous.allowlist, allowlist)
        && std::ptr::eq(previous.line, line)
    {
        return Ok(previous.matched);
    }
    let matched = regex_allowed(allowlist, line, context)?;
    *slot = Some(LineRegexResult {
        allowlist,
        line,
        matched,
    });
    Ok(matched)
}

#[cfg(test)]
fn finding_allowed<'a>(
    fragment: &Fragment,
    full_match: &[u8],
    secret: &[u8],
    current_line: &'a [u8],
    allowlists: &'a [CompiledAllowlist],
    line_cache: &mut Vec<Option<LineRegexResult<'a>>>,
) -> bool {
    finding_allowed_controlled(
        fragment,
        full_match,
        secret,
        current_line,
        allowlists,
        line_cache,
        &mut ScanContext::new(ScanControl::unlimited()),
    )
    .unwrap()
}

#[cfg(test)]
fn line_regex_allowed<'a>(
    allowlist: &'a CompiledAllowlist,
    line: &'a [u8],
    index: usize,
    slots: usize,
    cache: &mut Vec<Option<LineRegexResult<'a>>>,
) -> bool {
    line_regex_allowed_controlled(
        allowlist,
        line,
        index,
        slots,
        cache,
        &mut ScanContext::new(ScanControl::unlimited()),
    )
    .unwrap()
}

#[cfg(test)]
mod native_relation_tests {
    use super::*;

    fn candidate(pass: usize, segment: Option<usize>, end: usize) -> NativeCandidate {
        NativeCandidate {
            finding: Finding::builder()
                .rule_id("synthetic")
                .location(Location::new(1, 1, 1, 1).unwrap())
                .build()
                .unwrap(),
            input: NativeInputId { pass, segment },
            whole: ByteSpan { start: 2, end },
            start_line: 2,
            end_line: 4,
        }
    }

    #[test]
    fn identity_uses_both_whole_endpoints_and_scan_local_input() {
        let primary = candidate(1, Some(0), 8);
        assert!(native_relation_matches(
            &primary,
            &candidate(1, Some(0), 8),
            NativeRelation::SameCandidate
        ));
        for helper in [
            candidate(1, Some(0), 9),
            candidate(1, Some(1), 8),
            candidate(2, Some(0), 8),
            candidate(0, None, 8),
        ] {
            assert!(!native_relation_matches(
                &primary,
                &helper,
                NativeRelation::SameCandidate
            ));
        }
        for helper in [
            candidate(1, Some(1), 8),
            candidate(2, Some(0), 8),
            candidate(0, None, 8),
        ] {
            assert!(!native_relation_matches(
                &primary,
                &helper,
                NativeRelation::FullMatchWindow(None)
            ));
        }
    }
}

fn native_relation_matches(
    primary: &NativeCandidate,
    helper: &NativeCandidate,
    relation: NativeRelation,
) -> bool {
    primary.input == helper.input
        && match relation {
            NativeRelation::SameCandidate => primary.whole == helper.whole,
            NativeRelation::FullMatchWindow(None) => true,
            NativeRelation::FullMatchWindow(Some(expansion)) => {
                helper.start_line >= primary.start_line.saturating_sub(expansion)
                    && helper.start_line <= primary.end_line.saturating_add(expansion)
            }
        }
}

/// Attaches helpers through edges that all have no line limit.
///
/// Every helper in the input then relates to every primary, so all
/// primaries get the same list. It is projected and admitted once, when
/// the first primary needs it, and shared. Each primary still charges one
/// work unit for each edge. Work and memory grow with primaries plus
/// helpers, not with their product.
fn attach_shared_helpers(
    primary: Vec<NativeCandidate>,
    required: &NativeRequired,
    helpers: &[Vec<NativeCandidate>],
    completed: &mut Vec<Finding>,
    context: &mut ScanContext<'_>,
) -> Result<(), ScanTermination> {
    let has_all = helpers.iter().all(|helpers| !helpers.is_empty());
    let mut shared: Option<Arc<[RequiredFinding]>> = None;
    for mut candidate in primary {
        context.work_many(required.edges.len())?;
        let projected = if has_all {
            if let Some(projected) = &shared {
                Some(Arc::clone(projected))
            } else {
                let mut projected = Vec::new();
                for helper in helpers.iter().flatten() {
                    context.work()?;
                    debug_assert!(native_relation_matches(
                        &candidate,
                        helper,
                        NativeRelation::FullMatchWindow(None)
                    ));
                    projected.push(admit_required(&helper.finding, context)?);
                }
                let projected = Arc::<[RequiredFinding]>::from(projected);
                shared = Some(Arc::clone(&projected));
                Some(projected)
            }
        } else {
            None
        };
        if let Some(projected) = projected {
            candidate.finding.set_shared_required_findings(projected);
            completed.push(candidate.finding);
        }
    }
    Ok(())
}

/// Returns the run of ordered helpers that can relate to `primary`.
///
/// `helpers` must be in ascending match start and start line order. Every
/// helper outside the run fails [`native_relation_matches`].
fn native_relation_run(
    primary: &NativeCandidate,
    helpers: &[NativeCandidate],
    relation: NativeRelation,
) -> Range<usize> {
    match relation {
        NativeRelation::SameCandidate => {
            let start = helpers.partition_point(|helper| helper.whole.start < primary.whole.start);
            let end = helpers.partition_point(|helper| helper.whole.start <= primary.whole.start);
            start..end
        }
        NativeRelation::FullMatchWindow(None) => 0..helpers.len(),
        NativeRelation::FullMatchWindow(Some(expansion)) => {
            let low = primary.start_line.saturating_sub(expansion);
            let high = primary.end_line.saturating_add(expansion);
            let start = helpers.partition_point(|helper| helper.start_line < low);
            let end = helpers.partition_point(|helper| helper.start_line <= high);
            start..end.max(start)
        }
    }
}

fn within_proximity(
    primary: &Finding,
    required: &Finding,
    specification: &RequiredRuleSpec,
) -> bool {
    fn within(left: usize, right: usize, bound: i64) -> bool {
        !bound.is_negative() && left.abs_diff(right) <= usize::try_from(bound).unwrap_or(usize::MAX)
    }

    specification.within_lines.is_none_or(|bound| {
        within(
            primary.location().start_line(),
            required.location().start_line(),
            bound,
        )
    }) && specification.within_columns.is_none_or(|bound| {
        within(
            primary.location().start_column(),
            required.location().start_column(),
            bound,
        )
    })
}

fn finish_partial(
    findings: Vec<Finding>,
    fragment: &Fragment,
    replaced_by: &ReplacedBy,
    options: &ScanOptions,
    usage: ScanUsage,
    termination: ScanTermination,
) -> ScanOutcome {
    // Completed rules are finalized even when the signal remains set. This is
    // the atomic cleanup needed to avoid exposing unsuppressed/unredacted raw
    // candidates as partial findings. `max_finding_records` bounds this phase
    // when callers require a hard cardinality ceiling.
    let findings = drop_lines(findings, options);
    ScanOutcome::partial(
        redact_findings(
            filter_findings(replaced_by, findings),
            fragment,
            options.redaction_percent(),
        ),
        usage,
        termination,
    )
}

fn finish_complete(
    findings: Vec<Finding>,
    fragment: &Fragment,
    replaced_by: &ReplacedBy,
    options: &ScanOptions,
    context: &ScanContext<'_>,
) -> ScanOutcome {
    let (findings, termination) =
        filter_findings_cancellable(replaced_by, drop_lines(findings, options), context.control);
    let findings = redact_findings(findings, fragment, options.redaction_percent());
    match termination {
        Some(termination) => ScanOutcome::partial(findings, context.usage, termination),
        None => ScanOutcome::complete(findings, context.usage),
    }
}

/// Empties the lines of the findings when the options ask for it. The filter
/// reads no line and every budget charge is made, so this changes no other
/// part of the outcome. It runs before the filter, so that redaction does not
/// copy long lines.
fn drop_lines(mut findings: Vec<Finding>, options: &ScanOptions) -> Vec<Finding> {
    if !options.keep_lines() {
        crate::model::drop_finding_lines(&mut findings);
    }
    findings
}

fn filter_findings_cancellable(
    replaced_by: &ReplacedBy,
    findings: Vec<Finding>,
    control: ScanControl<'_>,
) -> (Vec<Finding>, Option<ScanTermination>) {
    if control.cancellation.is_none() {
        return (filter_findings(replaced_by, findings), None);
    }
    filter_findings_with_cancellation(replaced_by, findings, control, suppresses_generic_finding)
}

/// Applies the same selection as [`filter_findings`] with a cancellation
/// poll before every visit to a finding.
///
/// Index construction polls once per finding classified and, when any finding
/// is generic, once per finding indexed. Sorting the candidates of a bucket
/// and building its tree are part of index construction and add no poll. The
/// filter then polls once per finding and once before each comparison with a
/// candidate from [`GenericSuppression::candidates_in_list_order`]. That
/// lookup is index work and adds no poll. No candidate is compared in
/// advance, so the polls are linear in the findings plus the comparisons
/// made.
///
/// The candidates of a generic finding are compared in list order, up to and
/// including the first suppressor, which therefore has the lowest list index
/// among its suppressors. On cancellation the findings decided so far are
/// returned, as a prefix of the list, and a generic finding stays when that
/// suppressor is outside the prefix.
fn filter_findings_with_cancellation(
    replaced_by: &ReplacedBy,
    findings: Vec<Finding>,
    control: ScanControl<'_>,
    mut suppresses: impl FnMut(&Finding, &Finding) -> bool,
) -> (Vec<Finding>, Option<ScanTermination>) {
    let Some(replaced) = replaced_by.replaced(&findings, || control.is_cancelled()) else {
        return (Vec::new(), Some(ScanTermination::Cancelled));
    };
    let Some(suppression) = GenericSuppression::build(&findings, || control.is_cancelled()) else {
        return (Vec::new(), Some(ScanTermination::Cancelled));
    };
    let mut include = Vec::with_capacity(findings.len());
    // The lowest index of the finding that suppresses each generic finding.
    let mut suppressors = vec![None; findings.len()];
    // The candidates of one generic finding that has an exact range, in
    // list order. The buffer is reused across findings.
    let mut containers = Vec::new();
    let mut cancelled = false;
    'findings: for (index, finding) in findings.iter().enumerate() {
        if control.is_cancelled() {
            cancelled = true;
            break;
        }
        if replaced[index].is_some() {
            include.push(false);
            continue;
        }
        if !suppression.is_generic(index) {
            include.push(true);
            continue;
        }
        let mut retained = true;
        for &candidate in suppression.candidates_in_list_order(index, &mut containers) {
            if control.is_cancelled() {
                cancelled = true;
                break 'findings;
            }
            if suppresses(finding, &findings[candidate]) {
                suppressors[index] = Some(candidate);
                retained = false;
                break;
            }
        }
        include.push(retained);
    }
    if cancelled {
        // Only the decided prefix is returned. A finding removed for a
        // finding that is not in it stays, so its secret is still reported:
        // a replaced finding whose keeper is outside the prefix, and a
        // generic finding whose first suppressor is outside it. Candidates
        // are compared in list order, so when the first suppressor is
        // outside the prefix, no other suppressor is in it. Rules in overlaps
        // are never generic, so a finding has a keeper or a suppressor, not
        // both.
        let decided = include.len();
        for (index, (keeper, suppressor)) in
            replaced.iter().zip(&suppressors).take(decided).enumerate()
        {
            if keeper.or(*suppressor).is_some_and(|other| other >= decided) {
                include[index] = true;
            }
        }
    }
    let termination = cancelled.then_some(ScanTermination::Cancelled);
    (apply_finding_filter(findings, include), termination)
}

/// Reports whether `other`, a candidate for the generic `finding` from
/// [`GenericSuppression`], suppresses it. A candidate is already a
/// non-generic finding with the same start line and commit.
///
/// The secret of `other` must contain the generic secret. When both secrets
/// have an exact range, the range of `other` must also contain the generic
/// range, so the same value at another place on the line stays reported.
/// When only one of them has an exact range, as for a finding in decoded text
/// beside one in the raw text, the two are at different places and nothing
/// is suppressed. When neither has one, the byte check decides, and two
/// findings in decoded text must also have overlapping locations. The
/// location of a finding in decoded text covers the encoded text that holds
/// it, so findings from two encoded values on one line do not suppress each
/// other.
fn suppresses_generic_finding(finding: &Finding, other: &Finding) -> bool {
    finding.rule_id() != other.rule_id()
        && contains_bytes(other.secret().as_bytes(), finding.secret().as_bytes())
        && match (finding.secret_range().exact(), other.secret_range().exact()) {
            (Some(generic), Some(specific)) => {
                specific.start() <= generic.start() && generic.end() <= specific.end()
            }
            (None, None) => {
                !(has_decoded_tag(finding.tags()) && has_decoded_tag(other.tags()))
                    || locations_overlap(finding.location(), other.location())
            }
            (Some(_), None) | (None, Some(_)) => false,
        }
}

/// Whether two locations share a byte: each starts at or before the last
/// byte of the other.
fn locations_overlap(left: Location, right: Location) -> bool {
    (left.start_line(), left.start_column()) <= (right.last_line(), right.last_column())
        && (right.start_line(), right.start_column()) <= (left.last_line(), left.last_column())
}

/// Pair selection for generic-rule suppression over one immutable finding list.
///
/// A finding can suppress a generic finding only when it is non-generic and
/// has the byte-identical commit. For a generic finding with an exact secret
/// range, the suppressing finding's exact range must contain it, wherever
/// each match starts: a match can start on a line before its secret, such as
/// a name on one line and its value on the next. A generic finding without
/// an exact range, such as one in decoded text, is compared only with the
/// findings without one that start on its line. Each bucket holds exactly the
/// non-generic findings for one such key. [`Self::candidates`] narrows a
/// bucket to the findings that can pass the range terms of
/// [`suppresses_generic_finding`], so a generic finding is not compared with
/// findings at other places.
///
/// A lookup for a generic finding with an exact secret range costs one binary
/// search, then one search of the bucket's tree for each candidate it
/// returns and one more to find the end. Many occurrences on one line, each
/// generic range inside its own specific range only, therefore cost one
/// comparison each. The filter is not linear in every case. Many findings
/// whose ranges all contain one generic range cost one comparison each until
/// one of them suppresses it, and so do the findings without an exact range
/// for a generic finding without one. [`Self::candidates_in_list_order`]
/// also takes every containing range from the tree before the first
/// comparison. Only the number of findings bounds these cases;
/// `max_finding_records` gives callers a ceiling.
struct GenericSuppression<'a> {
    findings: &'a [Finding],
    generic: Vec<bool>,
    /// The non-generic findings with an exact secret range, by commit.
    ranged_by_commit: BTreeMap<&'a [u8], SpecificBucket>,
    /// The non-generic findings without one, by start line and commit.
    unranged_by_line_and_commit: BTreeMap<(usize, &'a [u8]), Vec<usize>>,
}

impl<'a> GenericSuppression<'a> {
    fn new(findings: &'a [Finding]) -> Self {
        Self::build(findings, || false).expect("an unpolled index is never cancelled")
    }

    /// Builds the index, calling `cancelled` before each finding is
    /// classified and before each finding is indexed. Returns `None` as soon
    /// as it reports cancellation. The ranged findings of each bucket are
    /// then sorted and their tree built without further calls.
    fn build(findings: &'a [Finding], mut cancelled: impl FnMut() -> bool) -> Option<Self> {
        let mut generic = Vec::with_capacity(findings.len());
        // Findings arrive grouped by rule; the flag depends only on the ID bytes.
        let mut previous = None;
        for finding in findings {
            if cancelled() {
                return None;
            }
            let rule_id = finding.rule_id().as_bytes();
            let flag = match previous {
                Some((previous_id, flag)) if previous_id == rule_id => flag,
                _ => contains_bytes(&go_lowercase_bytes(rule_id), b"generic"),
            };
            previous = Some((rule_id, flag));
            generic.push(flag);
        }
        let mut ranged_by_commit = BTreeMap::<_, SpecificBucket>::new();
        let mut unranged_by_line_and_commit = BTreeMap::<_, Vec<usize>>::new();
        if generic.contains(&true) {
            for (index, finding) in findings.iter().enumerate() {
                if cancelled() {
                    return None;
                }
                if !generic[index] {
                    let commit = finding.commit().as_bytes();
                    match finding.secret_range().exact() {
                        Some(range) => {
                            ranged_by_commit.entry(commit).or_default().ranged.push(
                                RangedSpecific {
                                    start: range.start(),
                                    end: range.end(),
                                    index,
                                },
                            );
                        }
                        None => unranged_by_line_and_commit
                            .entry((finding.location().start_line(), commit))
                            .or_default()
                            .push(index),
                    }
                }
            }
            for bucket in ranged_by_commit.values_mut() {
                bucket.index_ranges();
            }
        }
        Some(Self {
            findings,
            generic,
            ranged_by_commit,
            unranged_by_line_and_commit,
        })
    }

    fn is_generic(&self, index: usize) -> bool {
        self.generic[index]
    }

    /// Returns the list indexes of the findings to compare with the generic
    /// finding at `index`: the non-generic findings with its commit that can
    /// pass the range terms of [`suppresses_generic_finding`]. Every finding
    /// that suppresses it is among them.
    ///
    /// For a generic finding without an exact secret range, these are the
    /// findings without one that start on its line, in list order. For a
    /// generic finding with an exact secret range, these are the findings
    /// whose exact secret range contains its range, ordered by range start
    /// and then list index.
    fn candidates(&self, index: usize) -> Candidates<'_> {
        let finding = &self.findings[index];
        let commit = finding.commit().as_bytes();
        match finding.secret_range().exact() {
            None => Candidates::Unranged(
                self.unranged_by_line_and_commit
                    .get(&(finding.location().start_line(), commit))
                    .map_or([].iter(), |unranged| unranged.iter()),
            ),
            Some(range) => match self.ranged_by_commit.get(commit) {
                None => Candidates::Unranged([].iter()),
                Some(bucket) => Candidates::Containers(bucket.containers(range)),
            },
        }
    }

    /// Returns the list indexes of [`Self::candidates`] in list order, so
    /// that the first one that suppresses the generic finding at `index` has
    /// the lowest list index among its suppressors.
    ///
    /// The findings whose range contains an exact generic range come from
    /// the tree in range order. All of them are taken into `containers`,
    /// which the caller reuses across findings, and sorted there. Nothing is
    /// compared here.
    fn candidates_in_list_order<'b>(
        &'b self,
        index: usize,
        containers: &'b mut Vec<usize>,
    ) -> &'b [usize] {
        match self.candidates(index) {
            Candidates::Unranged(candidates) => candidates.as_slice(),
            Candidates::Containers(found) => {
                containers.clear();
                containers.extend(found);
                containers.sort_unstable();
                containers
            }
        }
    }

    /// Reports whether any finding suppresses the generic finding at `index`.
    /// The candidates are compared in the order of [`Self::candidates`], up
    /// to the first that suppresses it.
    fn is_suppressed(&self, index: usize) -> bool {
        let finding = &self.findings[index];
        self.candidates(index)
            .any(|candidate| suppresses_generic_finding(finding, &self.findings[candidate]))
    }
}

/// A non-generic finding with an exact secret range: the range and the list
/// index of the finding.
struct RangedSpecific {
    start: usize,
    end: usize,
    index: usize,
}

/// The non-generic findings with one start line and commit.
#[derive(Default)]
struct SpecificBucket {
    /// The findings with an exact secret range, sorted by range start and
    /// then list index.
    ranged: Vec<RangedSpecific>,
    /// The inner nodes of a tree over the positions of `ranged`, padded to a
    /// power of two leaves. Each node gives the largest range end among the
    /// leaves under it. The root is node 1, node `n` has the children `2n`
    /// and `2n + 1`, and the leaf of position `p` is node `leaves + p`.
    /// Inner node `n` is at `n - 1` here. A leaf is not stored:
    /// [`Self::max_end`] reads it from `ranged`, and a padding leaf reads 0.
    inner_max_end: Vec<usize>,
}

impl SpecificBucket {
    /// Sorts `ranged` and builds the tree over it. A bucket with at most one
    /// ranged finding has no inner node and allocates nothing here.
    fn index_ranges(&mut self) {
        self.ranged
            .sort_unstable_by_key(|specific| (specific.start, specific.index));
        let leaves = self.leaves();
        self.inner_max_end = vec![0; leaves - 1];
        // The children of a node have higher numbers, so they are ready.
        for node in (1..leaves).rev() {
            let max_end = self.max_end(2 * node).max(self.max_end(2 * node + 1));
            self.inner_max_end[node - 1] = max_end;
        }
    }

    /// The number of leaves of the tree, at least 1.
    fn leaves(&self) -> usize {
        self.ranged.len().next_power_of_two()
    }

    /// Returns the largest range end among the leaves under `node`, or of
    /// the leaf `node` itself. Padding counts as 0.
    fn max_end(&self, node: usize) -> usize {
        let leaves = self.leaves();
        if node < leaves {
            self.inner_max_end[node - 1]
        } else {
            self.ranged
                .get(node - leaves)
                .map_or(0, |specific| specific.end)
        }
    }

    /// Returns the list indexes of the findings whose range contains
    /// `range`, in the order of `ranged`.
    fn containers(&self, range: ByteRange) -> Containers<'_> {
        Containers {
            bucket: self,
            next: 0,
            // `ranged` is sorted by start, so the findings that start at or
            // before the range are the positions below this limit.
            limit: self
                .ranged
                .partition_point(|specific| specific.start <= range.start()),
            end: range.end(),
        }
    }

    /// Returns the first position from `from` to below `limit` whose range
    /// ends at or after `end`. `limit` is at most the length of `ranged`.
    ///
    /// The search goes up the tree and then down it, so its steps grow with
    /// the height of the tree and not with the positions it skips.
    fn next_ending_at_or_after(&self, from: usize, limit: usize, end: usize) -> Option<usize> {
        if from >= limit {
            return None;
        }
        let leaves = self.leaves();
        // No position from `from` to below the first leaf under `node` ends
        // at or after `end`. At the start, that leaf is `from` itself.
        let mut node = leaves + from;
        while self.max_end(node) < end {
            // No leaf under `node` qualifies. A right child ends where its
            // parent ends, so go up to the nearest left child and continue
            // with its right sibling, which starts at the next leaf.
            while node % 2 == 1 {
                node /= 2;
            }
            if node == 0 {
                // The climb passed the root, so `node` ended at the last
                // leaf.
                return None;
            }
            node += 1;
        }
        // A leaf under `node` qualifies. Go down to the first one.
        while node < leaves {
            node *= 2;
            if self.max_end(node) < end {
                node += 1;
            }
        }
        // This is the first position at or after `from` whose range ends at
        // or after `end`. The tree covers every position, so it can be at or
        // past `limit`.
        let position = node - leaves;
        (position < limit).then_some(position)
    }
}

/// The list indexes of the findings of one bucket whose exact secret range
/// contains one range, ordered by range start and then list index. Each
/// call to `next` searches the tree for one more finding.
struct Containers<'a> {
    bucket: &'a SpecificBucket,
    /// The first position not yet searched.
    next: usize,
    /// The positions below this start at or before the contained range.
    limit: usize,
    /// The end of the contained range.
    end: usize,
}

impl Iterator for Containers<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        let position = self
            .bucket
            .next_ending_at_or_after(self.next, self.limit, self.end)?;
        self.next = position + 1;
        Some(self.bucket.ranged[position].index)
    }
}

/// The list indexes that [`GenericSuppression::candidates`] returns for one
/// generic finding.
enum Candidates<'a> {
    /// Findings without an exact secret range, in list order.
    Unranged(std::slice::Iter<'a, usize>),
    /// Findings whose exact secret range contains the generic range, ordered
    /// by range start and then list index.
    Containers(Containers<'a>),
}

impl Iterator for Candidates<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        match self {
            Self::Unranged(candidates) => candidates.next().copied(),
            Self::Containers(containers) => containers.next(),
        }
    }
}

fn apply_finding_filter(findings: Vec<Finding>, include: Vec<bool>) -> Vec<Finding> {
    findings
        .into_iter()
        .zip(include)
        .filter_map(|(finding, include)| include.then_some(finding))
        .collect()
}

/// Masks the secrets of the findings of `fragment` at `percent`, when it is
/// above 0. The line of each finding masks every secret of the findings
/// whose span overlaps it, and the findings on one line share one masked
/// copy of it.
fn redact_findings(findings: Vec<Finding>, fragment: &Fragment, percent: usize) -> Vec<Finding> {
    if percent == 0 {
        return findings;
    }
    let mut masks = crate::model::ScanMasks::new(&findings, fragment, percent);
    let mut findings = findings
        .into_iter()
        .map(|finding| finding.redacted_in_scan(percent, &mut masks))
        .collect::<Vec<_>>();
    crate::model::redact_required_findings(&mut findings, percent, &mut masks);
    findings
}

fn filter_findings(replaced_by: &ReplacedBy, findings: Vec<Finding>) -> Vec<Finding> {
    let replaced = replaced_by
        .replaced(&findings, || false)
        .expect("an unpolled filter is never cancelled");
    let suppression = GenericSuppression::new(&findings);
    let include = (0..findings.len())
        .map(|index| {
            replaced[index].is_none()
                && !(suppression.is_generic(index) && suppression.is_suppressed(index))
        })
        .collect::<Vec<_>>();

    apply_finding_filter(findings, include)
}

impl Engine {
    /// Builds an engine from a validated configuration.
    ///
    /// Construction prepares the keyword prefilter, the rule matchers and
    /// their indexes. Build an engine once and reuse it.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] when the keyword automaton cannot be built.
    pub fn new(config: CompiledConfig) -> Result<Self, EngineError> {
        let keywords = config
            .keywords
            .iter()
            .filter(|keyword| !keyword.is_empty())
            .cloned()
            .collect::<Vec<_>>();
        let keyword_ids = keywords
            .iter()
            .enumerate()
            .map(|(index, keyword)| (keyword.as_str(), index))
            .collect::<BTreeMap<_, _>>();
        let keyword_count = keyword_ids.len();
        let rule_keyword_indexes = config
            .rules
            .values()
            .map(|rule| {
                rule.keywords
                    .iter()
                    .filter_map(|keyword| keyword_ids.get(keyword.as_str()).copied())
                    .collect()
            })
            .collect::<Vec<Box<[usize]>>>();
        let NativeKeywordIndex {
            matcher: native_keyword_matcher,
            patterns: native_patterns,
            keywords: native_keyword_patterns,
            required: native_required_patterns,
        } = build_native_keyword_matcher(&config)?;
        let native_pattern_count = native_patterns.len();
        let native_from_prefilter = native_keyword_matcher.is_some()
            && native_patterns.iter().all(|pattern| pattern.is_ascii());
        let anchor_patterns = bounded_anchor_patterns(
            &config,
            &keywords,
            native_from_prefilter.then_some(native_patterns.as_slice()),
        );
        let (prefilter, prefilter_native, pattern_ids) = build_prefilter(
            &keywords,
            &keyword_ids,
            native_from_prefilter.then_some(native_patterns),
            anchor_patterns,
        )?;
        let rule_literal_anchors = config
            .rules
            .values()
            .map(|rule| plan_literal_anchor(rule, &pattern_ids))
            .collect::<Vec<_>>();
        let mut recorded_patterns = Vec::new();
        if rule_literal_anchors.iter().any(Option::is_some) {
            recorded_patterns = vec![false; prefilter_native.len()];
            for pattern in rule_literal_anchors
                .iter()
                .flatten()
                .flat_map(|plan| plan.branches.iter())
                .flat_map(|branch| branch.pattern_indexes.iter())
            {
                recorded_patterns[*pattern] = true;
            }
        }
        let native_fast_gates = native_fast_gates(&config, &native_keyword_patterns);
        let rule_index = RuleIndex::new(
            &config,
            &rule_keyword_indexes,
            keyword_count,
            &native_fast_gates,
            native_pattern_count,
        );
        let rule_ids = config.rules.keys().map(|id| id.as_str().into()).collect();
        let replaced_by = ReplacedBy::new(&config);
        let rule_keyword_windows = std::iter::repeat_with(OnceLock::new)
            .take(config.rules.len())
            .collect();
        Ok(Engine {
            config,
            prefilter,
            keyword_count,
            prefilter_native: prefilter_native.into_boxed_slice(),
            native_from_prefilter,
            rule_keyword_indexes,
            rule_literal_anchors,
            rule_keyword_windows,
            recorded_patterns,
            native_keyword_matcher,
            native_keyword_patterns,
            native_required_patterns,
            native_fast_gates,
            rule_index,
            rule_ids,
            replaced_by,
        })
    }
}

/// Builder for [`Engine`]. It has no settings.
#[deprecated(since = "0.5.0", note = "use `Engine::new`")]
#[derive(Clone, Debug)]
pub struct EngineBuilder {
    config: CompiledConfig,
}

#[expect(deprecated, reason = "the deprecated builder calls `Engine::new`")]
impl EngineBuilder {
    /// Builds the engine, as [`Engine::new`] does.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] when the keyword automaton cannot be built.
    #[deprecated(since = "0.5.0", note = "use `Engine::new`")]
    pub fn build(self) -> Result<Engine, EngineError> {
        Engine::new(self.config)
    }
}

/// Most literals that bounded leading parts add to the keyword prefilter.
const MAX_ANCHOR_PATTERNS: usize = 256;

/// Returns the literals of the literal-anchored searches with a bounded
/// leading part that the keyword prefilter would not find otherwise.
///
/// Such a search has no other source of occurrences: its literals are often
/// neither keywords nor required literals, such as `data ` of
/// `data[\t ]+source`. In a branch of an alternation, a known pattern that
/// starts a literal also finds it, as `atatt3` finds `atatt3x`. An
/// alternation adds literals only when each of its other branches has a
/// candidate whose literals are all patterns already, so that the rule can
/// be planned. Rules are taken in order, each with all of its literals,
/// until [`MAX_ANCHOR_PATTERNS`] would be passed.
fn bounded_anchor_patterns(
    config: &CompiledConfig,
    keywords: &[String],
    native_patterns: Option<&[Vec<u8>]>,
) -> Vec<Vec<u8>> {
    let known = keywords
        .iter()
        .map(String::as_bytes)
        .chain(native_patterns.into_iter().flatten().map(Vec::as_slice))
        .collect::<BTreeSet<_>>();
    let mut added = BTreeSet::new();
    for rule in config.rules.values() {
        if rule.native_required.is_some() || rule.native_byte_matcher.is_some() {
            // Native rules do not use the anchored search.
            continue;
        }
        let Some(shape) = rule
            .regex_matcher
            .as_ref()
            .and_then(GoRegex::literal_anchor)
        else {
            continue;
        };
        let alternation = shape.branches().len() > 1;
        // A rule whose other branches cannot be planned is not anchored, so
        // its bounded literals would only cost the keyword pass. Those
        // branches take only patterns that exist already.
        let planned = |branch: &&AnchorBranch| {
            branch.has_bounded_leading()
                || branch.candidates().iter().any(|candidate| {
                    candidate
                        .literals()
                        .iter()
                        .all(|literal| known.contains(literal.as_ref()) || added.contains(literal))
                })
        };
        if !shape.branches().iter().all(|branch| planned(&branch)) {
            continue;
        }
        let missing = shape
            .branches()
            .iter()
            .filter(|branch| branch.has_bounded_leading())
            .filter_map(|branch| branch.candidates().last())
            .flat_map(|candidate| candidate.literals().iter())
            .filter(|literal| {
                let known_prefix = || {
                    pattern_prefix(literal, |prefix| known.contains(prefix).then_some(())).is_some()
                };
                let found = known.contains(literal.as_ref()) || (alternation && known_prefix());
                !found && !added.contains(*literal)
            })
            .collect::<BTreeSet<_>>();
        if added.len() + missing.len() > MAX_ANCHOR_PATTERNS {
            break;
        }
        added.extend(missing.into_iter().cloned());
    }
    added.into_iter().map(Vec::from).collect()
}

/// The keyword prefilter, the native pattern of each of its patterns, and the
/// index of each pattern by its bytes.
type PrefilterParts = (
    Option<AhoCorasick>,
    Vec<Option<u32>>,
    BTreeMap<Vec<u8>, usize>,
);

/// Builds the keyword prefilter and, for each of its patterns, the native
/// pattern that it also answers. Also returns the index of each prefilter
/// pattern by its bytes.
///
/// With `native_patterns`, the prefilter also finds every native pattern,
/// after the keywords, so its one search over a pass answers the native
/// lookups too. All native patterns are lowercase ASCII. Unless a non-ASCII
/// rune of the pass lowercases to ASCII, a native pattern occurs in the
/// lowered pass exactly where the native automaton finds it ignoring ASCII
/// case (see `lowercase_into`). A native pattern equal to a keyword shares
/// its pattern. The `anchor_patterns` follow, which answer no native lookup.
fn build_prefilter(
    keywords: &[String],
    keyword_ids: &BTreeMap<&str, usize>,
    native_patterns: Option<Vec<Vec<u8>>>,
    anchor_patterns: Vec<Vec<u8>>,
) -> Result<PrefilterParts, EngineError> {
    let mut prefilter_patterns = keywords
        .iter()
        .map(|keyword| keyword.as_bytes().to_vec())
        .collect::<Vec<_>>();
    let mut prefilter_native = vec![None; keyword_ids.len()];
    for (native, pattern) in native_patterns.into_iter().flatten().enumerate() {
        let native = u32::try_from(native).ok();
        let shared = std::str::from_utf8(&pattern)
            .ok()
            .and_then(|pattern| keyword_ids.get(pattern).copied());
        if let Some(shared) = shared {
            prefilter_native[shared] = native;
        } else {
            prefilter_patterns.push(pattern);
            prefilter_native.push(native);
        }
    }
    for pattern in anchor_patterns {
        prefilter_patterns.push(pattern);
        prefilter_native.push(None);
    }
    let pattern_ids = prefilter_patterns
        .iter()
        .enumerate()
        .map(|(index, pattern)| (pattern.clone(), index))
        .collect::<BTreeMap<_, _>>();
    if prefilter_patterns.is_empty() {
        return Ok((None, prefilter_native, pattern_ids));
    }
    let mut builder = AhoCorasickBuilder::new();
    builder.match_kind(MatchKind::Standard);
    if keyword_dfa_is_bounded(&prefilter_patterns) {
        builder.kind(Some(AhoCorasickKind::DFA));
    }
    let prefilter = builder
        .build(&prefilter_patterns)
        .map_err(|error| EngineError::Prefilter {
            message: error.to_string(),
        })?;
    Ok((Some(prefilter), prefilter_native, pattern_ids))
}

/// Returns, for each native rule that a keyword miss can skip without its
/// detection path, the pattern IDs of its keywords in order.
///
/// Such a rule runs through `native_candidates`, reports findings (not
/// `skipReport`), has `buffer-v1` relations or no required rules, and has only
/// ASCII keywords, each with a shared pattern.
fn native_fast_gates(
    config: &CompiledConfig,
    native_keyword_patterns: &[Option<Box<[Option<u32>]>>],
) -> Vec<Option<Box<[u32]>>> {
    config
        .rules
        .values()
        .zip(native_keyword_patterns)
        .map(|(rule, patterns)| {
            let native = rule.native_required.is_some() || rule.native_byte_matcher.is_some();
            let keywords = rule.native_keywords.as_ref()?;
            let patterns = patterns.as_ref()?;
            if !native
                || rule.skip_report
                // Gitleaks-style required rules are projected even after an
                // empty primary pass; `buffer-v1` relations are not.
                || (rule.native_required.is_none() && !rule.required.is_empty())
                || keywords.is_empty()
                || keywords.len() != patterns.len()
                || !keywords
                    .iter()
                    .all(|keyword| matches!(keyword, NativeKeyword::Ascii(_)))
            {
                return None;
            }
            patterns.iter().copied().collect::<Option<Box<[u32]>>>()
        })
        .collect()
}

/// Sets of native pattern IDs such that every match of a rule's expression
/// contains a pattern of each set.
type RequiredPatterns = Box<[Box<[u32]>]>;

/// Native keyword automaton and the pattern IDs each rule reads from it.
struct NativeKeywordIndex {
    matcher: Option<AhoCorasick>,
    /// Folded pattern of each native pattern ID.
    patterns: Vec<Vec<u8>>,
    keywords: Vec<Option<Box<[Option<u32>]>>>,
    required: Vec<Option<RequiredPatterns>>,
}

/// Builds one ASCII case-insensitive automaton over all native ASCII keywords.
///
/// Every rule's ASCII keyword maps to the pattern of its ASCII-lowercase
/// text, so one pass over a native input answers every rule's ASCII keyword
/// checks. Matching ignores only ASCII case, like the per-keyword search it
/// replaces; other bytes compare exactly. Each rule also adds the literals
/// of which every match of its expression contains one, so a buffer without
/// any of them can skip that expression after its keyword gate passes.
fn build_native_keyword_matcher(
    config: &CompiledConfig,
) -> Result<NativeKeywordIndex, EngineError> {
    let mut patterns: Vec<Vec<u8>> = Vec::new();
    let mut ids: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut intern = |folded: Vec<u8>| -> Result<u32, EngineError> {
        if let Some(id) = ids.get(&folded) {
            return Ok(*id);
        }
        let id = u32::try_from(patterns.len()).map_err(|_| EngineError::Prefilter {
            message: "too many native keywords".to_owned(),
        })?;
        ids.insert(folded.clone(), id);
        patterns.push(folded);
        Ok(id)
    };
    let mut keywords = Vec::with_capacity(config.rules.len());
    let mut required = Vec::with_capacity(config.rules.len());
    for rule in config.rules.values() {
        let sets = rule_required_literals(rule);
        required.push(if sets.is_empty() {
            None
        } else {
            Some(
                sets.into_iter()
                    .map(|set| {
                        set.iter()
                            .map(|literal| intern(literal.to_vec()))
                            .collect::<Result<Box<[u32]>, _>>()
                    })
                    .collect::<Result<RequiredPatterns, _>>()?,
            )
        });
        let Some(rule_keywords) = &rule.native_keywords else {
            keywords.push(None);
            continue;
        };
        let mut mapped = Vec::with_capacity(rule_keywords.len());
        for keyword in rule_keywords {
            mapped.push(match keyword {
                NativeKeyword::Ascii(text) => Some(intern(text.as_bytes().to_ascii_lowercase())?),
                NativeKeyword::Empty | NativeKeyword::UnicodeLower(_) => None,
            });
        }
        keywords.push(Some(mapped.into_boxed_slice()));
    }
    if patterns.is_empty() {
        return Ok(NativeKeywordIndex {
            matcher: None,
            patterns,
            keywords,
            required,
        });
    }
    let mut builder = AhoCorasickBuilder::new();
    builder
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::Standard);
    if patterns.iter().all(|pattern| pattern.is_ascii()) {
        // The prefilter then answers whole passes (see `Engine::new`),
        // so this automaton searches only decoded segments and the rare pass
        // where a non-ASCII rune lowercases to ASCII. A contiguous NFA is
        // several times smaller than a DFA and reports the same hits.
        builder.kind(Some(AhoCorasickKind::ContiguousNFA));
    } else if keyword_dfa_is_bounded(&patterns) {
        builder.kind(Some(AhoCorasickKind::DFA));
    }
    let matcher = builder
        .build(&patterns)
        .map_err(|error| EngineError::Prefilter {
            message: error.to_string(),
        })?;
    Ok(NativeKeywordIndex {
        matcher: Some(matcher),
        patterns,
        keywords,
        required,
    })
}

/// Sets of literals such that every match of the rule's expression contains
/// one literal of each set.
///
/// A rule's keyword gate runs first, so a set that only repeats the rule's
/// keywords could never skip a search and is left out.
fn rule_required_literals(rule: &CompiledRule) -> Vec<&LiteralSet> {
    let Some(sets) = rule.native_byte_matcher.as_ref().map_or_else(
        || {
            rule.regex_matcher
                .as_ref()
                .and_then(GoRegex::required_literals)
        },
        NativeByteRegex::required_literals,
    ) else {
        return Vec::new();
    };
    let keywords = rule.native_keywords.as_ref().map_or_else(
        || {
            rule.keywords
                .iter()
                .map(|keyword| keyword.as_bytes().to_ascii_lowercase())
                .collect::<BTreeSet<_>>()
        },
        |keywords| {
            keywords
                .iter()
                .filter_map(|keyword| match keyword {
                    NativeKeyword::Ascii(text) => Some(text.as_bytes().to_ascii_lowercase()),
                    NativeKeyword::Empty | NativeKeyword::UnicodeLower(_) => None,
                })
                .collect()
        },
    );
    sets.iter()
        .filter(|set| {
            set.len() != keywords.len()
                || !set
                    .iter()
                    .all(|literal| keywords.contains(literal.as_ref()))
        })
        .collect()
}

/// Returns whether a full keyword DFA has bounded size and build work.
fn keyword_dfa_is_bounded(keywords: &[impl AsRef<[u8]>]) -> bool {
    let mut bytes = 0_usize;
    let mut prefixes = 0_usize;
    for keyword in keywords {
        let length = keyword.as_ref().len();
        bytes = bytes.saturating_add(length);
        prefixes = prefixes.saturating_add(length.saturating_mul(length.saturating_add(1)) / 2);
    }
    bytes <= KEYWORD_DFA_BYTE_LIMIT && prefixes <= KEYWORD_DFA_PREFIX_LIMIT
}

/// Selects, for each branch of a rule's literal-anchor shape, the longest
/// literal-node candidate whose literals are all found by patterns of the
/// keyword automaton. The rule is anchored only when every branch is.
///
/// Each literal must be found by a pattern, so the keyword pass reports each
/// occurrence the anchored search depends on. A pattern is a keyword of any
/// rule, or a native pattern such as a required literal.
fn plan_literal_anchor(
    rule: &CompiledRule,
    pattern_ids: &BTreeMap<Vec<u8>, usize>,
) -> Option<RuleLiteralAnchor> {
    let shape = rule.regex_matcher.as_ref()?.literal_anchor()?;
    let alternation = shape.branches().len() > 1;
    let branches = shape
        .branches()
        .iter()
        .map(|branch| plan_branch_anchor(branch, alternation, pattern_ids))
        .collect::<Option<_>>()?;
    Some(RuleLiteralAnchor { branches })
}

fn plan_branch_anchor(
    branch: &AnchorBranch,
    alternation: bool,
    pattern_ids: &BTreeMap<Vec<u8>, usize>,
) -> Option<BranchLiteralAnchor> {
    // A pattern that starts a literal occurs wherever the literal does, at
    // the same offset, so its occurrences include every one of the literal.
    // Only a bounded branch of an alternation uses one; the other shapes
    // offer shorter candidates of their own.
    let by_prefix = alternation && branch.has_bounded_leading();
    branch
        .candidates()
        .iter()
        .enumerate()
        .rev()
        .find_map(|(candidate, choice)| {
            let pattern_indexes = choice
                .literals()
                .iter()
                .map(|literal| {
                    pattern_ids.get(literal.as_ref()).copied().or_else(|| {
                        by_prefix
                            .then(|| pattern_prefix(literal, |prefix| pattern_ids.get(prefix)))
                            .flatten()
                            .copied()
                    })
                })
                .collect::<Option<BTreeSet<_>>>()?;
            Some(BranchLiteralAnchor {
                candidate,
                pattern_indexes: pattern_indexes.into_iter().collect(),
            })
        })
}

/// Returns what `lookup` gives for the longest proper prefix of `literal`, of
/// at least [`MIN_BOUNDED_LITERAL_LEN`] bytes, for which it gives anything.
fn pattern_prefix<T>(literal: &[u8], lookup: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    (MIN_BOUNDED_LITERAL_LEN..literal.len())
        .rev()
        .find_map(|length| lookup(&literal[..length]))
}

/// Result of one stateless fragment scan.
///
/// Equality is structural: findings, measured usage, and termination must all
/// match. This prevents a partial scan from comparing equal to a complete scan
/// that happened to retain the same findings.
#[derive(Clone, PartialEq)]
pub struct ScanOutcome {
    findings: Vec<Finding>,
    usage: ScanUsage,
    termination: Option<ScanTermination>,
    content_skipped: bool,
}

impl fmt::Debug for ScanOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScanOutcome")
            .field("finding_count", &self.findings.len())
            .field("usage", &self.usage)
            .field("termination", &self.termination)
            .field("content_skipped", &self.content_skipped)
            .finish()
    }
}

impl ScanOutcome {
    fn complete(findings: Vec<Finding>, usage: ScanUsage) -> Self {
        Self {
            findings,
            usage,
            termination: None,
            content_skipped: false,
        }
    }

    fn partial(findings: Vec<Finding>, usage: ScanUsage, termination: ScanTermination) -> Self {
        Self {
            findings,
            usage,
            termination: Some(termination),
            content_skipped: false,
        }
    }

    /// Returns findings in deterministic rule/match order.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Returns aggregate resources consumed before completion or termination.
    #[must_use]
    pub const fn usage(&self) -> ScanUsage {
        self.usage
    }

    /// Returns why this scan stopped early, or `None` when it completed.
    #[must_use]
    pub const fn termination(&self) -> Option<&ScanTermination> {
        self.termination.as_ref()
    }

    /// Returns whether the complete fragment and final filtering were scanned.
    ///
    /// A scan that skipped content because of
    /// [`ScanOptions::max_target_bytes`] is complete; check
    /// [`ScanOutcome::content_skipped`] as well.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.termination.is_none()
    }

    /// Returns whether a content rule did not search the fragment, or a
    /// decoded pass of it, because its bytes are longer than
    /// [`ScanOptions::max_target_bytes`].
    ///
    /// The scan still counts as complete, and rules that match only a path
    /// still report findings. When this is `true`, the findings do not
    /// cover the content, so do not treat it as clean. It is `false` when
    /// no rule reached that check, for example because the content holds
    /// no keyword of a rule, so no content rule could have matched.
    #[must_use]
    pub const fn content_skipped(&self) -> bool {
        self.content_skipped
    }

    /// Consumes the outcome and returns its findings.
    ///
    /// This intentionally discards termination metadata. Callers of
    /// [`Engine::scan_fragment_controlled`] should check
    /// [`ScanOutcome::termination`] first.
    #[must_use]
    pub fn into_findings(self) -> Vec<Finding> {
        self.findings
    }
}

/// Error while building an [`Engine`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum EngineError {
    /// The global keyword prefilter could not be constructed.
    #[error("keyword prefilter error: {message}")]
    Prefilter {
        /// Backend construction diagnostic.
        message: String,
    },
}

/// The old name of [`EngineError`].
#[deprecated(since = "0.5.0", note = "use `EngineError`")]
pub type ScanError = EngineError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SourceLocation {
    start_line: usize,
    end_line: usize,
    start_column: usize,
    end_column: usize,
    start_line_index: usize,
    end_line_index: usize,
}

fn newline_indices(raw: &[u8]) -> Vec<usize> {
    memchr::memchr_iter(b'\n', raw).collect()
}

fn source_location(
    newlines: &[usize],
    raw: &[u8],
    start: usize,
    end: usize,
    tail: &Cell<Option<(usize, usize)>>,
) -> SourceLocation {
    let fallback;
    let (newlines, last_line_start) = if newlines.is_empty() {
        fallback = [raw.len()];
        (&fallback[..], 0)
    } else {
        (newlines, newlines[newlines.len() - 1])
    };
    let start_line = newlines.partition_point(|newline| *newline <= start);
    if start_line == newlines.len() {
        let previous = newlines[newlines.len() - 1];
        // The start is after the last newline, so it is on a last line
        // without a final newline. As on other later lines, the line text
        // starts at the newline before it, so an allow comment on an earlier
        // line cannot hide the finding. The line text ends at the next CR or
        // LF after the match.
        return SourceLocation {
            start_line,
            end_line: start_line,
            start_column: start - previous + 1,
            end_column: end - previous,
            start_line_index: last_line_start,
            end_line_index: next_line_break(raw, end, tail),
        };
    }

    let previous = start_line.checked_sub(1).map_or(0, |line| newlines[line]);
    let mut location = SourceLocation {
        start_line,
        end_line: start_line,
        start_column: start - previous + 1,
        end_column: 0,
        start_line_index: previous,
        end_line_index: newlines[start_line],
    };
    let end_line = newlines.partition_point(|newline| *newline < end);
    if end > 0 && end_line < newlines.len() {
        let previous = end_line.checked_sub(1).map_or(0, |line| newlines[line]);
        location.end_column = end - previous;
        // For an empty match on a newline, Gitleaks sets the end column in
        // the previous iteration, then overwrites the end line and index when
        // it assigns the start. Keep that order.
        if end_line >= start_line {
            location.end_line = end_line;
            location.end_line_index = newlines[end_line];
        }
    }
    location.end_line_index = location.end_line_index.max(end);
    location
}

/// Returns the line and column where a span ends, for
/// [`Location::last_line`] and [`Location::last_column`].
///
/// A span that starts before the last newline and ends after it keeps the
/// start line and end column 0 in `location`, as in Gitleaks. Its last byte
/// is on the last line, which starts at the last newline, so its column is
/// counted from there as on other later lines. Every other span ends at the
/// end line and column of `location`.
fn last_position(newlines: &[usize], location: &SourceLocation, end: usize) -> (usize, usize) {
    match newlines.last() {
        Some(&last_newline) if location.start_line < newlines.len() && end > last_newline => {
            (newlines.len(), end - last_newline)
        }
        _ => (location.end_line, location.end_column),
    }
}

fn next_line_break(raw: &[u8], from: usize, cache: &Cell<Option<(usize, usize)>>) -> usize {
    if let Some((searched_from, next_break)) = cache.get()
        && searched_from <= from
        && from <= next_break
    {
        return next_break;
    }
    let next_break =
        memchr::memchr2(b'\n', b'\r', &raw[from..]).map_or(raw.len(), |distance| from + distance);
    // The interval is inclusive: starting at the break must return that break.
    // Earlier or later queries rescan, so reordered rules and decoded spans
    // cannot reuse a result from outside the covered original-source suffix.
    cache.set(Some((from, next_break)));
    next_break
}

fn trim_newlines(mut bytes: &[u8]) -> (usize, &[u8]) {
    let mut start = 0;
    while bytes.first() == Some(&b'\n') {
        bytes = &bytes[1..];
        start += 1;
    }
    while bytes.last() == Some(&b'\n') {
        bytes = &bytes[..bytes.len() - 1];
    }
    (start, bytes)
}

/// A candidate that passed the entropy, predicate and allowlist checks.
struct Admitted {
    /// The entropy that the rule's threshold read, if it has one.
    threshold_entropy: Option<f64>,
}

struct ExtractedSecret<'a> {
    bytes: &'a [u8],
    span: Option<ByteSpan>,
}

#[cfg(test)]
fn extract_secret<'a>(
    regex: &GoRegex,
    matched: &'a [u8],
    secret_group: i64,
    scratch: &mut Option<CaptureScratch>,
) -> Option<ExtractedSecret<'a>> {
    extract_secret_controlled(
        regex,
        matched,
        secret_group,
        scratch,
        &mut ScanContext::new(ScanControl::unlimited()),
    )
    .unwrap()
}

#[derive(Clone, Copy)]
enum NativeContentMatcher<'r, 'h> {
    Go(&'r GoRegex, &'r NormalizedHaystack<'h>),
    Bytes(&'r NativeByteRegex),
}

impl NativeContentMatcher<'_, '_> {
    fn capture_scratch(self) -> CaptureScratch {
        match self {
            Self::Go(regex, _) => regex.capture_scratch(),
            Self::Bytes(regex) => regex.capture_scratch(),
        }
    }

    fn find_all(
        self,
        bytes: &[u8],
        context: &mut ScanContext<'_>,
    ) -> Result<Vec<ByteSpan>, ScanTermination> {
        match self {
            Self::Bytes(regex) => context.with_caches(|context, caches| {
                regex.find_all_controlled(bytes, caches, || context.collected_spans(1))
            }),
            Self::Go(regex, normalized) => {
                if context.control.budget.collected_spans.is_some() {
                    context.with_caches(|context, caches| {
                        regex.find_all_normalized_controlled(normalized, caches, || {
                            context.collected_spans(1)
                        })
                    })
                } else {
                    let spans =
                        regex.find_all_normalized(normalized, context.regex_caches.as_deref_mut());
                    context.collected_spans(spans.len())?;
                    Ok(spans)
                }
            }
        }
    }

    fn captures_at<'s>(
        self,
        bytes: &[u8],
        whole: ByteSpan,
        caches: Caches<'_>,
        scratch: &'s mut CaptureScratch,
    ) -> Option<&'s [Option<ByteSpan>]> {
        match self {
            Self::Go(regex, normalized) => {
                regex.captures_at_normalized(normalized, whole, caches, scratch)
            }
            Self::Bytes(regex) => regex.captures_at(bytes, whole, caches, scratch),
        }
    }
}

fn native_keyword_gate(
    rule: &CompiledRule,
    lookup: NativeKeywordLookup<'_>,
    bytes: &[u8],
    unicode_lower: &OnceCell<String>,
    context: &mut ScanContext<'_>,
) -> Result<bool, ScanTermination> {
    if let Some(keywords) = &rule.native_keywords {
        if keywords.is_empty() {
            return Ok(true);
        }
        for (position, keyword) in keywords.iter().enumerate() {
            context.work()?;
            let matched = match keyword {
                NativeKeyword::Empty => true,
                NativeKeyword::Ascii(keyword) => {
                    let shared = lookup
                        .patterns
                        .and_then(|patterns| patterns.get(position).copied().flatten());
                    if let (Some(matcher), Some(key), Some(pattern)) =
                        (lookup.matcher, lookup.input, shared)
                    {
                        context.native_keyword_hit(key, matcher, bytes, pattern, true)?
                    } else {
                        context.work_many(bytes.len())?;
                        contains_ascii_ignore_case(bytes, keyword.as_bytes())
                    }
                }
                NativeKeyword::UnicodeLower(keyword) => {
                    if unicode_lower.get().is_none() {
                        // Both lossy conversion and whole-string lowercase are
                        // input-sized transient work, charged before execution.
                        context.work_many(bytes.len())?;
                        context.work_many(bytes.len())?;
                        let _ = unicode_lower.set(String::from_utf8_lossy(bytes).to_lowercase());
                    }
                    let lowered = unicode_lower
                        .get()
                        .expect("native Unicode keyword input was folded");
                    context.work_many(lowered.len())?;
                    lowered.contains(keyword.as_str())
                }
            };
            if matched {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    // Native rules without a byte or buffer contract reach this fallback. It
    // uses the Gitleaks keyword gate and work accounting.
    if rule.keywords.is_empty() {
        return Ok(true);
    }
    context.work_many(bytes.len())?;
    let lowered = go_lowercase_bytes(bytes);
    let mut matched = false;
    for keyword in &rule.keywords {
        context.work()?;
        matched |= !keyword.is_empty() && contains_bytes(&lowered, keyword.as_bytes());
    }
    Ok(matched)
}

/// Returns whether `needle` occurs in `haystack`, ignoring ASCII case only.
fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

fn extract_native_secret<'a>(
    regex: NativeContentMatcher<'_, '_>,
    bytes: &'a [u8],
    whole: ByteSpan,
    secret_group: i64,
    caches: Caches<'_>,
    scratch: &mut Option<CaptureScratch>,
) -> Option<ExtractedSecret<'a>> {
    let scratch = scratch.get_or_insert_with(|| regex.capture_scratch());
    let spans = regex.captures_at(bytes, whole, caches, scratch)?;
    let span = if secret_group > 0 {
        spans
            .get(usize::try_from(secret_group).ok()?)
            .copied()
            .flatten()?
    } else {
        first_nonempty_group(spans, whole)
    };
    Some(ExtractedSecret {
        bytes: bytes.get(span.start..span.end)?,
        span: Some(span),
    })
}

fn extract_secret_controlled<'a>(
    regex: &GoRegex,
    matched: &'a [u8],
    secret_group: i64,
    scratch: &mut Option<CaptureScratch>,
    context: &mut ScanContext<'_>,
) -> Result<Option<ExtractedSecret<'a>>, ScanTermination> {
    let whole_match = || ExtractedSecret {
        bytes: matched,
        span: Some(ByteSpan {
            start: 0,
            end: matched.len(),
        }),
    };
    // A search reports one span per entry in `capture_names`. With fewer than
    // two entries, a hit and a miss both produce the whole slice and neither
    // reads `secret_group`, so the search result cannot be observed.
    if regex.capture_names().len() < 2 {
        return Ok(Some(whole_match()));
    }
    let scratch = scratch.get_or_insert_with(|| regex.capture_scratch());
    let normalized = context.normalize(matched)?;
    let Some(spans) =
        regex.captures_into_normalized(&normalized, context.regex_caches.as_deref_mut(), scratch)
    else {
        // Trimming leading/trailing newlines can make an anchored full-match
        // expression stop matching. Go leaves the already-trimmed secret
        // unchanged when FindStringSubmatch consequently returns nil.
        return Ok(Some(whole_match()));
    };
    Ok(select_secret(matched, spans, secret_group))
}

/// Selects the secret of a match from its capture spans, which are relative
/// to `matched`.
fn select_secret<'a>(
    matched: &'a [u8],
    spans: &[Option<ByteSpan>],
    secret_group: i64,
) -> Option<ExtractedSecret<'a>> {
    if secret_group > 0 {
        let index = usize::try_from(secret_group).ok()?;
        let span = spans.get(index)?;
        return match span {
            Some(span) => Some(ExtractedSecret {
                bytes: matched.get(span.start..span.end)?,
                span: Some(*span),
            }),
            // FindStringSubmatch represents a nonparticipating group as an
            // empty string, which is observably different from an invalid
            // group index (the latter suppresses the finding).
            None => Some(ExtractedSecret {
                bytes: matched.get(..0)?,
                span: None,
            }),
        };
    }
    let span = first_nonempty_group(
        spans,
        ByteSpan {
            start: 0,
            end: matched.len(),
        },
    );
    Some(ExtractedSecret {
        bytes: matched.get(span.start..span.end)?,
        span: Some(span),
    })
}

/// Returns the first nonempty capture group, or `whole` when there is none.
fn first_nonempty_group(spans: &[Option<ByteSpan>], whole: ByteSpan) -> ByteSpan {
    spans
        .iter()
        .skip(1)
        .flatten()
        .find(|span| span.start != span.end)
        .copied()
        .unwrap_or(whole)
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let inverse_length = 1.0 / usize_to_f64(bytes.len());
    let add_symbol = |entropy: f64, count: usize| {
        let frequency = usize_to_f64(count) * inverse_length;
        entropy - frequency * frequency.log2()
    };
    if bytes.is_ascii() {
        // Each byte is its own symbol. Nonzero counters in index order are the
        // same counts, in the same ascending symbol order, as the map below.
        let mut counts = [0_usize; 128];
        for &byte in bytes {
            counts[usize::from(byte)] += 1;
        }
        return counts
            .into_iter()
            .filter(|count| *count != 0)
            .fold(0.0, add_symbol);
    }
    let mut counts = BTreeMap::<char, usize>::new();
    for character in go_chars(bytes) {
        *counts.entry(character).or_default() += 1;
    }
    counts.into_values().fold(0.0, add_symbol)
}

#[expect(
    clippy::cast_precision_loss,
    reason = "counts below 2^53 convert exactly"
)]
fn usize_to_f64(value: usize) -> f64 {
    value as f64
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "findings report the entropy as f32"
)]
fn entropy_to_f32(value: f64) -> f32 {
    value as f32
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(haystack, needle).is_some()
}

fn finding_base_payload<'a>(
    fragment: &'a Fragment,
    rule: &'a CompiledRule,
) -> impl Iterator<Item = usize> + 'a {
    [
        rule.id.len(),
        rule.description.len(),
        fragment.file_path().as_bytes().len(),
        fragment.symlink_file().as_bytes().len(),
        fragment.commit().as_bytes().len(),
    ]
    .into_iter()
    .chain(rule.tags.iter().map(String::len))
    .chain(fragment.commit_metadata().into_iter().flat_map(|metadata| {
        [
            metadata.author_name().as_bytes().len(),
            metadata.author_email().as_bytes().len(),
            metadata.date().as_bytes().len(),
            metadata.message().as_bytes().len(),
        ]
    }))
}

/// Charges the budget for a required finding and returns its projection.
fn admit_required(
    finding: &Finding,
    context: &mut ScanContext<'_>,
) -> Result<RequiredFinding, ScanTermination> {
    context.admit_finding([
        finding.rule_id().as_bytes().len(),
        finding.line().as_bytes().len(),
        finding.match_text().as_bytes().len(),
        finding.secret().as_bytes().len(),
    ])?;
    Ok(RequiredFinding::from_finding(finding))
}

fn path_finding(fragment: &Fragment, rule: &CompiledRule) -> Option<Finding> {
    let mut matched = b"file detected: ".to_vec();
    matched.extend_from_slice(fragment.file_path().as_bytes());
    let builder = Finding::builder()
        .rule_id(rule.id.as_str())
        .description(rule.description.as_str())
        .location(Location::from_parts_unchecked(0, 0, 0, 0))
        .match_text(matched)
        .file(fragment.file_path().clone_shared())
        .symlink_file(fragment.symlink_file().as_bytes())
        .commit(fragment.commit().as_bytes())
        .tags(rule.tags.iter().map(String::as_str));
    with_commit_metadata(builder, fragment).build().ok()
}

/// Copies the fragment's commit metadata, if any, into a finding.
fn with_commit_metadata(builder: FindingBuilder, fragment: &Fragment) -> FindingBuilder {
    match fragment.commit_metadata() {
        Some(metadata) => builder
            .author(metadata.author_name().as_bytes())
            .email(metadata.author_email().as_bytes())
            .date(metadata.date().as_bytes())
            .message(metadata.message().as_bytes()),
        None => builder,
    }
}

/// Loads `toml` and makes every keyword written as `<empty>` empty. The
/// loader rejects a rule whose keywords are all empty, and the engine still
/// handles one, so the engine tests make one this way.
#[cfg(test)]
fn config_with_empty_keywords(toml: &str) -> CompiledConfig {
    const EMPTY: &str = "<empty>";
    let mut config = crate::config::ConfigLoader::new().load_toml(toml).unwrap();
    for rule in config.rules.values_mut() {
        for keyword in &mut rule.keywords {
            if keyword == EMPTY {
                keyword.clear();
            }
        }
    }
    if config.keywords.remove(EMPTY) {
        config.keywords.insert(String::new());
    }
    config
}

#[cfg(test)]
mod literal_anchor_tests;

#[cfg(test)]
mod rule_index_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod native_keyword_budget_tests {
    use super::*;
    use crate::config::ConfigLoader;

    #[test]
    fn every_keyword_search_and_unicode_fold_is_admitted_before_execution() {
        let config = ConfigLoader::new()
            .load_toml("[[rules]]\nid='probe'\nregex='X'\n")
            .unwrap();
        let mut rule = config.rule("probe").unwrap().clone();
        let bytes = b"abc\xe2\x82";
        let lower = OnceCell::new();
        rule.native_keywords = Some(vec![
            NativeKeyword::Ascii("none".to_owned()),
            NativeKeyword::Ascii("absent".to_owned()),
        ]);
        let mut context = ScanContext::new(ScanControl::unlimited());
        assert!(
            !native_keyword_gate(
                &rule,
                NativeKeywordLookup::UNSHARED,
                bytes,
                &lower,
                &mut context
            )
            .unwrap()
        );
        assert_eq!(context.usage.work_units(), 2 * (bytes.len() + 1));
        assert!(lower.get().is_none());
        rule.native_keywords = Some(vec![NativeKeyword::UnicodeLower("ø".to_owned())]);
        let mut context = ScanContext::new(
            ScanControl::unlimited()
                .with_budget(ScanBudget::unlimited().max_work_units(2 * bytes.len())),
        );
        assert!(
            native_keyword_gate(
                &rule,
                NativeKeywordLookup::UNSHARED,
                bytes,
                &lower,
                &mut context
            )
            .is_err()
        );
        assert!(lower.get().is_none());
        let mut context = ScanContext::new(ScanControl::unlimited());
        assert!(
            !native_keyword_gate(
                &rule,
                NativeKeywordLookup::UNSHARED,
                bytes,
                &lower,
                &mut context
            )
            .unwrap()
        );
        // One lossy replacement for the incomplete two-byte suffix gives six
        // folded UTF-8 bytes. A later rule shares only this owning input's fold.
        assert_eq!(lower.get().unwrap(), "abc�");
        assert_eq!(context.usage.work_units(), 1 + 2 * bytes.len() + 6);
        assert!(
            !native_keyword_gate(
                &rule,
                NativeKeywordLookup::UNSHARED,
                bytes,
                &lower,
                &mut context
            )
            .unwrap()
        );
        assert_eq!(context.usage.work_units(), 2 + 2 * bytes.len() + 12);
        assert_eq!(context.usage.normalization_bytes(), 0);
    }

    #[test]
    fn shared_native_keyword_pass_matches_each_keyword_search() {
        let keywords = ["abc", "bcd", "ab", "key_", "x", "longer-than-input", "k"];
        let mut builder = AhoCorasickBuilder::new();
        builder
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard);
        let matcher = builder.build(keywords).unwrap();
        let inputs: [&[u8]; 8] = [
            b"",
            b"ABCD",
            b"aBc",
            b"zzKEY_zz",
            // The Kelvin sign is not an ASCII k, and invalid UTF-8 stays raw.
            "\u{212a}EY_".as_bytes(),
            b"\xff\xfeab\xc3",
            b"xbcdab",
            b"no hits here",
        ];
        for (pass, bytes) in inputs.iter().enumerate() {
            let mut context = ScanContext::new(ScanControl::unlimited());
            let key = NativeHitKey::whole_pass(pass, bytes);
            for (pattern, keyword) in keywords.iter().enumerate() {
                let shared = context
                    .native_keyword_hit(key, &matcher, bytes, u32::try_from(pattern).unwrap(), true)
                    .unwrap();
                assert_eq!(
                    shared,
                    contains_ascii_ignore_case(bytes, keyword.as_bytes()),
                    "{keyword} in {bytes:?}"
                );
            }
            // A keyword check charges the whole input once.
            assert_eq!(context.usage.work_units(), bytes.len());
        }
    }
}
