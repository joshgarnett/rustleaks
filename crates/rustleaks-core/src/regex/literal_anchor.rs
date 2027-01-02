//! Literal-anchored whole-match enumeration for keyword-template expressions.
//!
//! Many expressions start with bounded repetitions of one character class and
//! then a keyword. No literal prefix exists, so an ordinary search makes one
//! lazy-DFA pass over the whole haystack per admitted rule. This module proves
//! at compile time that an expression has that shape, then starts an anchored
//! search only at positions that a recorded keyword occurrence can reach.
//! Other expressions have a literal a few bytes from the start of every match,
//! after look-around or a short alternation. [Bounded leading
//! parts](#bounded-leading-parts) covers them, and
//! [Alternations](#alternations) covers an expression whose branches have
//! different shapes.
//!
//! # Exactness
//!
//! Let `H` be a pure-ASCII haystack, and let the expression be the
//! concatenation `P L T`, where:
//!
//! - `P` is one or more repetitions, each with minimum 0 and a finite maximum,
//!   whose classes have the same set `C` of ASCII members. `N` is the sum of
//!   the maxima. Over ASCII input `P` matches exactly the strings of `C` of
//!   length at most `N`, whichever repetitions are greedy or lazy.
//! - `L` is a finite set of non-empty literals. Each literal position matches
//!   ASCII bytes with a single lowercase form, or a small enumerated set.
//! - `T` is arbitrary.
//!
//! `P` and `L` contain no look-around and no capture. Non-ASCII class members,
//! such as the folds U+212A of `k` and U+017F of `s`, are unreachable on `H`.
//!
//! An *occurrence* is a start offset `k` where the ASCII-lowercased haystack
//! has a member of `L`. Every member of `L` is required to be a pattern of the
//! keyword automaton, and ASCII lowercasing preserves offsets, so the keyword
//! pass reports every occurrence. A match with literal position `k` makes `k`
//! an occurrence because each matched literal byte lowercases to the
//! enumerated byte. In a bounded branch of an alternation a pattern that
//! starts a member of `L` may stand for it; see
//! [Alternations](#alternations).
//!
//! Fix a search position `p`. For an occurrence `k >= p` define `w(k)` as the
//! least `s` in `p..=k` with `H[s..k]` in `C*` and `k - s <= N`; this is what
//! the walk-back computes.
//!
//! 1. *Extension.* If a match starts at `s' >= p` and places its literal at
//!    `k`, then a match also starts at `w(k) <= s'`. `P` can consume
//!    `H[w(k)..k]`, and `L T` proceed identically from `k`. Look-around in `T`
//!    is evaluated on the unsliced haystack, so no context changes.
//! 2. *Monotonicity.* If `k1 < k2` then `w(k1) <= w(k2)`. If `w(k2) >= k1`
//!    this is immediate from `w(k1) <= k1`. Otherwise `H[w(k2)..k1]` is a
//!    prefix of a `C*` string, is shorter than `N`, and starts at or after
//!    `p`, so `w(k2)` is a candidate for `w(k1)`.
//! 3. *Leftmost start.* Let `m` be the least match start at or after `p`, with
//!    literal at `k*`. By (1) a match starts at `w(k*) <= m`, and `w(k*) >= p`,
//!    so `w(k*) = m` by minimality. Trying occurrences in ascending order
//!    tries nondecreasing starts by (2). Every start below `m` fails because
//!    no match starts there, and the attempt at `m` succeeds. A duplicate
//!    start is skipped only after that same start failed, and an anchored
//!    result depends only on its start, the span end and the haystack.
//! 4. *Same match.* An anchored search at `m` returns the highest-priority
//!    match starting at `m`. The unanchored search returns the same match:
//!    leftmost-first selects the least start, then priority within it.
//!    Unanchored threads from earlier starts cannot match, and those from
//!    later starts have lower priority.
//! 5. *Enumeration.* A match contains a non-empty literal, so it is non-empty
//!    and the empty-match progression never applies. The next position is the
//!    match end `e`. A later match has its literal at or after its start,
//!    which is at or after `e`, so occurrences below `e` are safely discarded.
//!
//! 6. *Skipped occurrences.* On an ASCII haystack, each choice may record a
//!    byte set `B` and a
//!    distance `D` such that every match of `T` has a byte of `B` within its
//!    first `D + 1` bytes. A match with its literal at `k` then has a byte of
//!    `B` in `H[k + l_min .. k + l_max + D + 1]`, where `l_min` and `l_max`
//!    are the shortest and longest literal lengths. An occurrence whose window
//!    has no such byte is the literal of no match. Dropping it leaves (3) and
//!    (5) unchanged: the leftmost match's own occurrence is kept, and the
//!    remaining attempts still run in nondecreasing start order.
//!
//! The argument never uses the greediness of `P`.
//!
//! # Bounded leading parts
//!
//! When an expression does not start with `P`, the analysis looks for a
//! number `N`, a finite set `L` of non-empty literals and a byte set `F` such
//! that every match starting at `s` has a member of `L` at `s + d` for some
//! `d <= N`, and `H[s]` is in `F` when `d > 0`. It finds them in a
//! concatenation whose first children are bounded and consume at most `N`
//! bytes, followed by a child whose every match begins with a member of `L`.
//! `F` holds the bytes that can start the bounded children. An alternation
//! unites the sets of its branches, and `N` is their largest. The leading
//! part may contain look-around. For example, a match of
//! `(?:^|[;=]|\b)(?:host|data[\t ]+source)=` has `host`, `data\t` or `data `
//! at offset 0 or 1, and starts with `;` or `=` when the offset is 1. Only `N`
//! from 1 to [`MAX_BOUNDED_LEADING`] is kept: when every match starts with its
//! literal, the regex engine finds the literal itself.
//!
//! The set `C` of candidate starts holds each occurrence `k`, and each `s` in
//! `k - N .. k` with `H[s]` in `F`. Every match start is in `C`: its literal
//! is an occurrence at `s + d`. Enumeration walks the occurrences in
//! ascending order and, for each occurrence `k`, its window: the members of
//! `C` from `k - N` to `k` that are at or after the position `p` and not tried
//! yet. So it tries the members of `C` at or after `p` in ascending order,
//! each once, with an anchored search. As in (3) and (4), the first success
//! is the leftmost match from `p`, with the priority of the unanchored search.
//!
//! A success at `s` in the window of `k` ends the window. Its match ends
//! after `k`, so the starts left in the window are below the next position.
//! The match holds a non-empty literal at some occurrence `k'` with `k' >= s`.
//! If `k'` were below `k`, it would be an earlier occurrence with `s` in its
//! window, and `s` would already have been tried there. So `k' >= k`, and the
//! match ends after `k`. A match may use a later occurrence than `k`: in
//! `(?:\b|[;a]{1,2})(?:aab|abz)` on `;aabz`, the attempt at 0 in the window
//! of `aab` at 1 matches with `abz` at 2. As in (5), the next position is the
//! match end.
//!
//! # Alternations
//!
//! An expression that is an alternation `B1 | ... | Bn`, with `n` at most
//! [`MAX_BRANCHES`], is anchored when each branch `Bi` has a shape of its own:
//! `P L T`, or a bounded leading part. Here a bounded leading part may also
//! be empty, so that every match of the branch starts with its literal, as in
//! the `\b(ATATT3...)` branch of `atlassian-api-token`; at least one branch
//! must have a non-empty leading part. `A (B1 | ... | Bn) T`, where `A` is
//! look-around only, is treated as `A B1 T | ... | A Bn T`: `A` has one path,
//! so both forms match the same strings with the same priority.
//!
//! The whole expression matches at `s` exactly when some branch matches at
//! `s`. Each branch offers candidate starts from the occurrences of its own
//! literals: the walk-back start `w(k)` of (3) for `P L T`, computed from the
//! current position `p`, and the set `C` above for a bounded leading part.
//! Let `m` be the least match start at or after `p`, and let `Bi` be a branch
//! that matches at `m`. If `Bi` is `P L T`, (1) gives a match of `Bi` at
//! `w(k*) <= m`, which is at or after `p`, so `w(k*) = m`. Otherwise `m` is in
//! the `C` of `Bi`. Either way `m` is a candidate. Enumeration tries the
//! union of the branches' candidates at or after `p` in ascending order, each
//! once, with an anchored search of the whole expression. Every candidate
//! below `m` fails, and the search at `m` returns the highest-priority match
//! that starts there, as the unanchored search does by (4). Every branch
//! match holds a non-empty literal, so, as in (5), the next position is the
//! match end, and each branch's candidates are taken again from there. Extra
//! occurrences only add attempts that fail or find the same match, so a
//! pattern that starts a literal may stand for it.
//!
//! An attempt follows every branch at once, so the budget charges the
//! farthest reach of any branch.
//!
//! # Other haystacks
//!
//! The argument holds unchanged on a valid UTF-8 haystack without U+017F and
//! U+212A when `P` and `L` match no other non-ASCII character. Those two are
//! the only non-ASCII characters that case-insensitive matching pairs with an
//! ASCII letter, so every match of `P L` is then ASCII and every byte the
//! walk-back and occurrence search read means what it does in ASCII. The
//! shape records whether `P` and `L` qualify. A bounded leading part and the
//! nodes that give its literals must qualify in the same way, and so must
//! every branch of an alternation. The caller then promises the rest; the
//! keyword pass checks it (`LoweredFlags::same_offsets`). Priority only
//! selects a path within one start, and the same expression makes that
//! choice. Greedy, lazy and mixed leading repetitions are therefore all
//! exact.
//!
//! # Cost
//!
//! An unbounded `T` can keep an attempt alive to the end of the input, so
//! occurrence density alone does not bound total attempt work. Before each
//! attempt the budget charges an upper bound on how far that attempt can scan.
//! The unbounded node consumes only its own bytes, so it stops at the first
//! other byte. When everything after it is bounded, the charge adds that bound
//! instead of scanning on. For a bounded leading part the bound covers the
//! whole expression: each unbounded repetition must repeat one position, and
//! a match then holds at most a fixed number of bytes outside the bytes that
//! these repetitions consume. The attempt cannot read past the next byte that
//! would exceed that number. Enumeration abandons the anchored path when the
//! charges exceed [`ATTEMPT_ALLOWANCE`] times the haystack length. Occurrences
//! dropped by (6) are not charged. The matches found until then are the first
//! matches of the unanchored search, and none is empty, so the unanchored
//! search continues from the end of the last of them. Falling back affects
//! only cost; both paths return the same matches.
//!
//! Analysis itself runs for every rule expression; allowlist, path and
//! native predicate expressions skip it. It keeps at most
//! [`MAX_CANDIDATES`] choices, spends at most [`MAX_ENUMERATION_STEPS`] on
//! literal languages, and walks the remainder after the literal node once
//! for all choices. Stopping early only
//! drops longer choices; every retained choice remains exact. The analysis of
//! a bounded leading part is skipped when every match starts with a literal,
//! which most expressions do, and has its own enumeration budget.

use std::borrow::Cow;

use regex_automata::{Anchored, Input};
use regex_syntax::hir::{Class, Hir, HirKind};

use super::{ATTEMPT_COST_FLOOR, ByteSpan, Caches, GoRegex, NormalizedHaystack};

/// Maximum distinct literals considered for one expression.
const MAX_LITERALS: usize = 64;
/// Maximum bytes in one enumerated literal.
const MAX_LITERAL_LEN: usize = 64;
/// Recursion bound for walking literal nodes and tail byte sets.
const MAX_WALK_DEPTH: u32 = 32;
/// Maximum total leading characters accepted by the analysis.
const MAX_LEADING_CHARS: usize = 4_096;
/// Maximum bytes before the literal for a bounded leading part. Each one can
/// add an anchored attempt for every occurrence.
const MAX_BOUNDED_LEADING: usize = 4;
/// Shortest literal of a bounded leading part. Shorter ones would occur too
/// often to pay for their attempts.
pub(crate) const MIN_BOUNDED_LITERAL_LEN: usize = 3;
/// Maximum literal-node choices retained for one expression.
///
/// Each choice retains at most [`MAX_LITERALS`] literals of at most
/// [`MAX_LITERAL_LEN`] bytes.
const MAX_CANDIDATES: usize = 32;
/// Work units for enumerating literal languages in one expression.
///
/// Each visited node costs one unit and each literal a cross product builds
/// costs one more. The largest literal set, 64 case-insensitive literals of
/// 64 bytes, spends about 8,400.
const MAX_ENUMERATION_STEPS: usize = 1 << 14;
/// Anchored attempts may scan this many haystack lengths in total. An
/// unanchored search reads the haystack forward and its matches in reverse.
/// The charges are upper bounds, and most attempts stop long before theirs,
/// so this keeps the anchored path within a small multiple of one such
/// search. When the budget runs out, the unanchored search continues from the
/// last match, so matches already found are not searched again. At worst the
/// anchored attempts read four haystack lengths before the unanchored search
/// takes over.
const ATTEMPT_ALLOWANCE: usize = 4;
/// Membership by byte value. Entries for non-ASCII bytes are always false.
type ByteSet = [bool; 256];

/// Compile-time evidence that an expression begins `P L T`, or has a literal
/// after a bounded leading part, or is an alternation whose every branch has
/// one of these shapes.
#[derive(Debug)]
pub(crate) struct LiteralAnchorShape {
    /// One branch, or one for each branch of an [alternation](#alternations).
    branches: Vec<AnchorBranch>,
    /// Every leading part and the longest `L` of every branch match no
    /// non-ASCII character except U+017F and U+212A, so the shape also serves
    /// the haystacks described above.
    non_ascii_haystacks: bool,
}

/// The evidence for one branch: every match that follows the branch starts
/// where this leading part and one of its literal choices allow.
#[derive(Debug)]
pub(crate) struct AnchorBranch {
    leading: Leading,
    /// `N`: the most bytes before the literal.
    max_leading: usize,
    candidates: Vec<LiteralCandidate>,
}

/// What a match can have before its literal.
#[derive(Debug)]
enum Leading {
    /// `P`: repetitions of one class with these ASCII members, so the
    /// walk-back finds the one start that an occurrence can give.
    Class(ByteSet),
    /// A bounded leading part. A match whose literal is not at its start
    /// starts with one of these ASCII bytes (`F`).
    Bounded(ByteSet),
}

/// One choice of where the literal node ends, in ascending literal length.
#[derive(Debug)]
pub(crate) struct LiteralCandidate {
    literals: Vec<Box<[u8]>>,
    min_literal_len: usize,
    max_literal_len: usize,
    /// The remainder's bound on an ASCII haystack.
    tail: TailBound,
    /// The remainder's bound on any other haystack the shape serves.
    tail_any: TailBound,
    /// A byte that every match of the remainder has early on an ASCII
    /// haystack, if one is known.
    required: Option<RequiredByte>,
}

/// Every match of a remainder has a byte of `set` within its first
/// `within + 1` bytes.
#[derive(Debug)]
struct RequiredByte {
    set: Box<ByteSet>,
    within: usize,
}

#[derive(Debug)]
enum TailBound {
    /// The remainder after the literal consumes at most this many bytes.
    Finite(usize),
    /// The remainder has an unbounded node after `bounded_prefix` bytes. That
    /// node consumes only `run` bytes. With `after`, everything after it
    /// consumes at most that many bytes; without it, everything from the node
    /// onward consumes only `run` bytes.
    Unbounded {
        bounded_prefix: usize,
        run: Box<ByteSet>,
        after: Option<usize>,
    },
    /// Every match of the whole expression has at most `outside` bytes that
    /// are not in `run`.
    Spread { outside: usize, run: Box<ByteSet> },
}

impl LiteralAnchorShape {
    /// Returns the shape of `hir`, or `None` if it is not eligible.
    pub(crate) fn analyze(hir: &Hir) -> Option<Self> {
        let single = AnchorBranch::class(hir).or_else(|| {
            if starts_with_a_literal(hir, 0) {
                // Every match starts with its literal, which the regex engine
                // finds itself. This skips the enumeration for most
                // expressions.
                return None;
            }
            AnchorBranch::bounded(hir, false)
        });
        if let Some((branch, non_ascii_haystacks)) = single {
            return Some(Self {
                branches: vec![branch],
                non_ascii_haystacks,
            });
        }
        Self::analyze_alternation(hir)
    }

    /// Returns the shape of an expression that is an alternation, possibly
    /// after look-around, whose every branch has a shape of its own.
    fn analyze_alternation(hir: &Hir) -> Option<Self> {
        let branches = alternation_branches(hir)?;
        let mut shape = Self {
            branches: Vec::with_capacity(branches.len()),
            non_ascii_haystacks: true,
        };
        for branch in &branches {
            let (branch, non_ascii_haystacks) =
                AnchorBranch::class(branch).or_else(|| AnchorBranch::bounded(branch, true))?;
            shape.branches.push(branch);
            shape.non_ascii_haystacks &= non_ascii_haystacks;
        }
        // When every match starts with its literal, the regex engine finds
        // the literals itself.
        shape
            .branches
            .iter()
            .any(|branch| branch.max_leading > 0)
            .then_some(shape)
    }

    /// Returns the branches, in the order of the alternation.
    pub(crate) fn branches(&self) -> &[AnchorBranch] {
        &self.branches
    }

    /// Returns the only branch of a shape that is not an alternation.
    #[cfg(test)]
    fn single(&self) -> &AnchorBranch {
        assert_eq!(self.branches.len(), 1, "the shape is an alternation");
        &self.branches[0]
    }

    /// Returns whether the shape is one branch with a bounded leading part
    /// rather than `P`.
    #[cfg(test)]
    pub(crate) fn has_bounded_leading(&self) -> bool {
        self.branches.len() == 1 && self.branches[0].has_bounded_leading()
    }

    /// Returns the literal-node choices of a shape that is not an
    /// alternation, in ascending length.
    #[cfg(test)]
    pub(crate) fn candidates(&self) -> &[LiteralCandidate] {
        &self.single().candidates
    }

    /// Returns `N` of a shape that is not an alternation.
    #[cfg(test)]
    pub(crate) fn max_leading(&self) -> usize {
        self.single().max_leading()
    }

    /// Returns [`AnchorBranch::leading_contains`] of a shape that is not an
    /// alternation.
    #[cfg(test)]
    pub(crate) fn leading_contains(&self, byte: u8) -> bool {
        self.single().leading_contains(byte)
    }
}

impl AnchorBranch {
    /// Returns the `P L T` shape of `hir`, and whether it serves the
    /// non-ASCII haystacks described above.
    fn class(hir: &Hir) -> Option<(Self, bool)> {
        let HirKind::Concat(children) = hir.kind() else {
            return None;
        };
        let mut class = None;
        let mut max_leading = 0_usize;
        let mut leading = 0;
        for child in children {
            let HirKind::Repetition(repetition) = child.kind() else {
                break;
            };
            let (0, Some(maximum)) = (repetition.min, repetition.max) else {
                break;
            };
            let Some(members) = single_position_members(&repetition.sub) else {
                break;
            };
            // Only the ASCII projection is compared. A folded and an unfolded
            // spelling of one class differ only in unreachable members.
            if class.is_some_and(|current: ByteSet| current != members) {
                break;
            }
            class = Some(members);
            max_leading = max_leading.checked_add(usize::try_from(maximum).ok()?)?;
            leading += 1;
        }
        let class = class?;
        if max_leading > MAX_LEADING_CHARS {
            return None;
        }

        let rest = &children[leading..];
        let mut steps = MAX_ENUMERATION_STEPS;
        let mut current = vec![Vec::new()];
        // Each choice records the child where its literal node ends.
        let mut choices = Vec::new();
        for (index, child) in rest.iter().enumerate() {
            let Some(language) = literal_language(child, 0, &mut steps) else {
                break;
            };
            // A child that matches only the empty string leaves every literal
            // unchanged, so its choice would repeat the previous one.
            if only_empty(&language) {
                continue;
            }
            let Some(product) = cross_product(&current, &language, &mut steps) else {
                break;
            };
            current = product;
            if current.iter().all(|literal| !literal.is_empty()) {
                choices.push((index, current.clone()));
                if choices.len() == MAX_CANDIDATES {
                    break;
                }
            }
        }
        let &(last, _) = choices.last()?;
        // Every child through `last` has a finite language, so all choices
        // share the first unbounded node. One walk after the longest choice
        // serves every choice; a shorter one adds the children in between.
        let shared = TailBound::new(&rest[last + 1..], Haystack::Ascii);
        let shared_any = TailBound::new(&rest[last + 1..], Haystack::Any);
        let mut between = (0_usize, 0_usize);
        let mut end = last;
        let mut candidates = Vec::with_capacity(choices.len());
        for (index, literals) in choices.into_iter().rev() {
            between = rest[index + 1..=end]
                .iter()
                .fold(between, |(ascii, any), child| {
                    (
                        ascii.saturating_add(Haystack::Ascii.max_len(child).unwrap_or(usize::MAX)),
                        any.saturating_add(Haystack::Any.max_len(child).unwrap_or(usize::MAX)),
                    )
                });
            end = index;
            candidates.push(LiteralCandidate::new(
                &literals,
                [shared.after(between.0), shared_any.after(between.1)],
                RequiredByte::new(&rest[index + 1..]),
            ));
        }
        candidates.reverse();
        let non_ascii_haystacks = children[..=leading + last]
            .iter()
            .all(|child| matches_only_ascii_or_folds(child, 0));
        Some((
            Self {
                leading: Leading::Class(class),
                max_leading,
                candidates,
            },
            non_ascii_haystacks,
        ))
    }

    /// Returns the shape of `hir` with a bounded leading part, and whether it
    /// serves the non-ASCII haystacks described above. A leading part of no
    /// bytes, where every match starts with its literal, is kept only for a
    /// branch of an alternation.
    fn bounded(hir: &Hir, branch: bool) -> Option<(Self, bool)> {
        let mut steps = MAX_ENUMERATION_STEPS;
        let anchor = BoundedAnchor::of(hir, 0, &mut steps)?;
        // When every match of the expression starts with its literal, the
        // regex engine finds the literal itself.
        if (anchor.max == 0 && !branch)
            || anchor.max > MAX_BOUNDED_LEADING
            || anchor
                .literals
                .iter()
                .any(|literal| literal.len() < MIN_BOUNDED_LITERAL_LEN)
        {
            return None;
        }
        let tail = TailBound::spread(hir, Haystack::Ascii)?;
        let tail_any = TailBound::spread(hir, Haystack::Any)?;
        Some((
            Self {
                leading: Leading::Bounded(anchor.first),
                max_leading: anchor.max,
                candidates: vec![LiteralCandidate::new(
                    &anchor.literals,
                    [tail, tail_any],
                    None,
                )],
            },
            anchor.ascii,
        ))
    }

    /// Returns whether the branch has a bounded leading part rather than `P`.
    pub(crate) const fn has_bounded_leading(&self) -> bool {
        matches!(self.leading, Leading::Bounded(_))
    }

    /// Returns literal-node choices in ascending length.
    pub(crate) fn candidates(&self) -> &[LiteralCandidate] {
        &self.candidates
    }

    /// Returns `N`, the most bytes before the literal.
    #[cfg(test)]
    pub(crate) fn max_leading(&self) -> usize {
        self.max_leading
    }

    /// Returns whether `byte` is an ASCII member of the leading class, or a
    /// byte that can start a bounded leading part.
    #[cfg(test)]
    pub(crate) fn leading_contains(&self, byte: u8) -> bool {
        match &self.leading {
            Leading::Class(class) => class[usize::from(byte)],
            Leading::Bounded(first) => first[usize::from(byte)],
        }
    }
}

/// Most branches of an alternation that the analysis takes.
const MAX_BRANCHES: usize = 8;

/// Returns the branches of `hir` when it is an alternation, or a
/// concatenation of look-around, an alternation and a remainder.
///
/// `A (X | Y) T`, where `A` is look-around only, matches what `A X T | A Y T`
/// matches, with the same priority: `A` has one path, so both prefer every
/// path through `X` to every path through `Y`, and order the paths through
/// one branch by `T` alike. A capture around the alternation changes no
/// match. Branches are built only when some alternative does not start with
/// a literal, because otherwise every branch would start with its literal.
fn alternation_branches(hir: &Hir) -> Option<Vec<Cow<'_, Hir>>> {
    let (looks, alternatives, rest) = match hir.kind() {
        HirKind::Alternation(children) => (&[][..], children, &[][..]),
        HirKind::Concat(children) => {
            let looks = children
                .iter()
                .take_while(|child| matches!(child.kind(), HirKind::Look(_)))
                .count();
            let mut group = children.get(looks)?;
            while let HirKind::Capture(capture) = group.kind() {
                group = &capture.sub;
            }
            let HirKind::Alternation(alternatives) = group.kind() else {
                return None;
            };
            (&children[..looks], alternatives, &children[looks + 1..])
        }
        _ => return None,
    };
    if alternatives.len() > MAX_BRANCHES
        || alternatives
            .iter()
            .all(|alternative| starts_with_a_literal(alternative, 0))
    {
        return None;
    }
    Some(
        alternatives
            .iter()
            .map(|alternative| {
                if looks.is_empty() && rest.is_empty() {
                    return Cow::Borrowed(alternative);
                }
                Cow::Owned(Hir::concat(
                    looks
                        .iter()
                        .chain([alternative])
                        .chain(rest)
                        .cloned()
                        .collect(),
                ))
            })
            .collect(),
    )
}

impl LiteralCandidate {
    fn new(
        literals: &[Vec<u8>],
        [tail, tail_any]: [TailBound; 2],
        required: Option<RequiredByte>,
    ) -> Self {
        Self {
            literals: literals
                .iter()
                .map(|literal| literal.as_slice().into())
                .collect(),
            min_literal_len: literals.iter().map(Vec::len).min().unwrap_or(0),
            max_literal_len: literals.iter().map(Vec::len).max().unwrap_or(0),
            tail,
            tail_any,
            required,
        }
    }

    /// Returns whether a match can have its literal at `occurrence` (lemma 6).
    ///
    /// The bytes are an ASCII haystack. On other haystacks the remainder can
    /// match multi-byte characters, so no occurrence is ruled out there.
    fn can_place(&self, bytes: &[u8], occurrence: usize) -> bool {
        let Some(required) = &self.required else {
            return true;
        };
        let start = occurrence.saturating_add(self.min_literal_len);
        let end = occurrence
            .saturating_add(self.max_literal_len)
            .saturating_add(required.within)
            .saturating_add(1)
            .min(bytes.len());
        bytes
            .get(start..end)
            .is_some_and(|window| window.iter().any(|byte| required.set[usize::from(*byte)]))
    }

    /// Returns the sorted, deduplicated ASCII-lowercased literal set.
    pub(crate) fn literals(&self) -> &[Box<[u8]>] {
        &self.literals
    }
}

/// Which haystacks a length or byte bound must hold for.
#[derive(Clone, Copy)]
enum Haystack {
    Ascii,
    /// Any UTF-8 haystack, where a character can take up to four bytes.
    Any,
}

impl Haystack {
    fn max_len(self, hir: &Hir) -> Option<usize> {
        match self {
            Self::Ascii => ascii_max_len(hir, 0),
            Self::Any => hir.properties().maximum_len(),
        }
    }
}

impl TailBound {
    fn new(tail: &[Hir], haystack: Haystack) -> Self {
        let mut bounded_prefix = 0_usize;
        for (index, node) in tail.iter().enumerate() {
            let Some(maximum) = haystack.max_len(node) else {
                let mut run = Box::new([false; 256]);
                if matches!(haystack, Haystack::Any) {
                    // Any non-ASCII byte may belong to a character it consumes.
                    run[0x80..].fill(true);
                }
                // When everything after the unbounded node is bounded, the
                // node ends at the first byte it cannot consume and the rest
                // adds at most its maximum length.
                let after = tail[index + 1..].iter().try_fold(0_usize, |sum, later| {
                    sum.checked_add(haystack.max_len(later)?)
                });
                let consumed = if after.is_some() {
                    &tail[index..=index]
                } else {
                    &tail[index..]
                };
                for later in consumed {
                    collect_consumed_bytes(later, &mut run, 0);
                }
                return Self::Unbounded {
                    bounded_prefix,
                    run,
                    after,
                };
            };
            bounded_prefix = bounded_prefix.saturating_add(maximum);
        }
        Self::Finite(bounded_prefix)
    }

    /// Bounds every match of the whole expression `hir` by the bytes outside
    /// its unbounded repetitions. Returns `None` when an unbounded repetition
    /// repeats more than one position.
    fn spread(hir: &Hir, haystack: Haystack) -> Option<Self> {
        let mut run = Box::new([false; 256]);
        let outside = spread_outside(hir, haystack, &mut run, 0)?;
        Some(Self::Spread { outside, run })
    }

    /// Returns this bound for the same remainder after `bounded` more bytes.
    fn after(&self, bounded: usize) -> Self {
        match self {
            Self::Finite(maximum) => Self::Finite(maximum.saturating_add(bounded)),
            // The bound already covers the whole expression.
            Self::Spread { outside, run } => Self::Spread {
                outside: *outside,
                run: run.clone(),
            },
            Self::Unbounded {
                bounded_prefix,
                run,
                after,
            } => Self::Unbounded {
                bounded_prefix: bounded_prefix.saturating_add(bounded),
                run: run.clone(),
                after: *after,
            },
        }
    }
}

impl RequiredByte {
    /// Finds the first node of `tail` that every match enters with a known
    /// byte, and how many bytes the nodes before it can consume.
    fn new(tail: &[Hir]) -> Option<Self> {
        let mut within = 0_usize;
        for node in tail {
            if node
                .properties()
                .minimum_len()
                .is_some_and(|minimum| minimum > 0)
                && let Some(set) = first_bytes(node, 0)
            {
                return Some(Self {
                    set: Box::new(set),
                    within,
                });
            }
            within = within.checked_add(Haystack::Ascii.max_len(node)?)?;
            if within > MAX_LEADING_CHARS {
                return None;
            }
        }
        None
    }
}

/// Returns the most bytes a match of `hir` can consume in an ASCII haystack,
/// or `None` if that is unbounded or the walk is too deep.
///
/// Anchored search runs only on ASCII haystacks, where every character that
/// can match is one byte. `Properties::maximum_len` counts the longest UTF-8
/// form instead, such as three bytes for the Kelvin sign that `(?i)k` adds.
fn ascii_max_len(hir: &Hir, depth: u32) -> Option<usize> {
    if depth >= MAX_WALK_DEPTH {
        return hir.properties().maximum_len();
    }
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => Some(0),
        // A literal with a non-ASCII byte cannot match an ASCII haystack; its
        // byte length is still an upper bound.
        HirKind::Literal(literal) => Some(literal.0.len()),
        HirKind::Class(_) => Some(1),
        HirKind::Repetition(repetition) => {
            let maximum = usize::try_from(repetition.max?).ok()?;
            ascii_max_len(&repetition.sub, depth + 1)?.checked_mul(maximum)
        }
        HirKind::Capture(capture) => ascii_max_len(&capture.sub, depth + 1),
        HirKind::Concat(children) => children.iter().try_fold(0_usize, |sum, child| {
            sum.checked_add(ascii_max_len(child, depth + 1)?)
        }),
        HirKind::Alternation(children) => children.iter().try_fold(0_usize, |most, child| {
            Some(most.max(ascii_max_len(child, depth + 1)?))
        }),
    }
}

/// Returns the ASCII bytes that can start a non-empty match of `hir`, or
/// `None` when the walk is too deep. Non-ASCII bytes are left out: anchored
/// search runs only on ASCII haystacks.
fn first_bytes(hir: &Hir, depth: u32) -> Option<ByteSet> {
    if depth >= MAX_WALK_DEPTH {
        return None;
    }
    let mut set = [false; 256];
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(literal) => {
            if let Some(&first) = literal.0.first()
                && first.is_ascii()
            {
                set[usize::from(first)] = true;
            }
        }
        HirKind::Class(class) => set = class_members(class),
        HirKind::Repetition(repetition) => {
            if repetition.max != Some(0) {
                set = first_bytes(&repetition.sub, depth + 1)?;
            }
        }
        HirKind::Capture(capture) => set = first_bytes(&capture.sub, depth + 1)?,
        HirKind::Concat(children) => {
            // A non-empty match starts in the first child that consumes a
            // byte, which can be any child up to the first non-empty one.
            for child in children {
                let child_set = first_bytes(child, depth + 1)?;
                for (slot, member) in set.iter_mut().zip(child_set) {
                    *slot |= member;
                }
                if child
                    .properties()
                    .minimum_len()
                    .is_some_and(|minimum| minimum > 0)
                {
                    break;
                }
            }
        }
        HirKind::Alternation(children) => {
            for child in children {
                let child_set = first_bytes(child, depth + 1)?;
                for (slot, member) in set.iter_mut().zip(child_set) {
                    *slot |= member;
                }
            }
        }
    }
    Some(set)
}

/// Returns whether `hir` can match no non-ASCII character except U+017F and
/// U+212A, which case-insensitive matching adds for `s` and `k`.
fn matches_only_ascii_or_folds(hir: &Hir, depth: u32) -> bool {
    if depth >= MAX_WALK_DEPTH {
        return false;
    }
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => true,
        HirKind::Literal(literal) => literal.0.is_ascii(),
        HirKind::Class(Class::Unicode(class)) => class.iter().all(|range| {
            let (start, end) = (range.start(), range.end());
            end <= '\x7f' || (start == end && matches!(start, '\u{17f}' | '\u{212a}'))
        }),
        HirKind::Class(Class::Bytes(class)) => class.iter().all(|range| range.end() <= 0x7f),
        HirKind::Repetition(repetition) => matches_only_ascii_or_folds(&repetition.sub, depth + 1),
        HirKind::Capture(capture) => matches_only_ascii_or_folds(&capture.sub, depth + 1),
        HirKind::Concat(children) | HirKind::Alternation(children) => children
            .iter()
            .all(|child| matches_only_ascii_or_folds(child, depth + 1)),
    }
}

/// Evidence that every match starting at `s` has a member of `literals` at
/// `s + d` for some `d <= max`, and that `H[s]` is in `first` when `d > 0`.
struct BoundedAnchor {
    max: usize,
    first: ByteSet,
    /// Non-empty, ASCII-lowercased, sorted and deduplicated.
    literals: Vec<Vec<u8>>,
    /// The nodes that the evidence reads match no non-ASCII character except
    /// U+017F and U+212A.
    ascii: bool,
}

impl BoundedAnchor {
    fn of(hir: &Hir, depth: u32, steps: &mut usize) -> Option<Self> {
        if depth >= MAX_WALK_DEPTH {
            return None;
        }
        spend(steps, 1)?;
        match hir.kind() {
            HirKind::Capture(capture) => Self::of(&capture.sub, depth + 1, steps),
            // Every match of a repetition with a minimum starts with a match
            // of the repeated node.
            HirKind::Repetition(repetition) if repetition.min > 0 => {
                Self::of(&repetition.sub, depth + 1, steps)
            }
            HirKind::Concat(children) => Self::of_concat(children, depth + 1, steps),
            HirKind::Alternation(children) => {
                let mut union = Self {
                    max: 0,
                    first: [false; 256],
                    literals: Vec::new(),
                    ascii: true,
                };
                for child in children {
                    let branch = Self::of(child, depth + 1, steps)?;
                    union.max = union.max.max(branch.max);
                    for (slot, member) in union.first.iter_mut().zip(branch.first) {
                        *slot |= member;
                    }
                    union.literals.extend(branch.literals);
                    union.literals.sort_unstable();
                    union.literals.dedup();
                    union.ascii &= branch.ascii;
                    if union.literals.len() > MAX_LITERALS {
                        return None;
                    }
                }
                Some(union)
            }
            _ => Some(Self {
                max: 0,
                first: [false; 256],
                literals: prefixes(hir, depth + 1, steps)?,
                ascii: matches_only_ascii_or_folds(hir, 0),
            }),
        }
    }

    /// Finds the first child of a concatenation that every match reaches
    /// within a bounded number of bytes and that gives literals.
    fn of_concat(children: &[Hir], depth: u32, steps: &mut usize) -> Option<Self> {
        let mut max = 0_usize;
        for (index, child) in children.iter().enumerate() {
            let found = match concat_prefixes(&children[index..], depth, steps) {
                Some((literals, used)) => Some(Self {
                    max: 0,
                    first: [false; 256],
                    literals,
                    ascii: children[index..index + used]
                        .iter()
                        .all(|node| matches_only_ascii_or_folds(node, 0)),
                }),
                None => Self::of(child, depth, steps),
            };
            if let Some(mut anchor) = found {
                // The children before consume at most `max` bytes, and a
                // match in which they consume a byte starts with one of
                // their first bytes.
                let leading = &children[..index];
                anchor.max = anchor.max.checked_add(max)?;
                for (slot, member) in anchor.first.iter_mut().zip(first_bytes_of(leading, depth)?) {
                    *slot |= member;
                }
                anchor.ascii &= leading
                    .iter()
                    .all(|node| matches_only_ascii_or_folds(node, 0));
                return Some(anchor);
            }
            max = max.checked_add(ascii_max_len(child, depth)?)?;
            if max > MAX_BOUNDED_LEADING {
                return None;
            }
        }
        None
    }
}

/// Returns whether every match of `hir` starts, after look-around only, with
/// an ASCII literal or a class of at most [`MAX_LITERALS`] ASCII members.
/// The bounded analysis then finds a literal at offset 0 in every match.
fn starts_with_a_literal(hir: &Hir, depth: u32) -> bool {
    if depth >= MAX_WALK_DEPTH {
        return false;
    }
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => false,
        HirKind::Literal(literal) => literal.0.is_ascii(),
        HirKind::Class(class) => {
            let members = class_members(class)
                .iter()
                .filter(|member| **member)
                .count();
            (1..=MAX_LITERALS).contains(&members)
        }
        HirKind::Capture(capture) => starts_with_a_literal(&capture.sub, depth + 1),
        HirKind::Repetition(repetition) => {
            repetition.min > 0 && starts_with_a_literal(&repetition.sub, depth + 1)
        }
        HirKind::Concat(children) => children
            .iter()
            .find(|child| !matches!(child.kind(), HirKind::Look(_)))
            .is_some_and(|child| starts_with_a_literal(child, depth + 1)),
        HirKind::Alternation(children) => children
            .iter()
            .all(|child| starts_with_a_literal(child, depth + 1)),
    }
}

/// Returns non-empty ASCII-lowercased strings such that every match of
/// `hir` begins with one of them, ignoring ASCII case.
fn prefixes(hir: &Hir, depth: u32, steps: &mut usize) -> Option<Vec<Vec<u8>>> {
    if let Some(language) = literal_language(hir, depth, steps) {
        return language
            .iter()
            .all(|literal| !literal.is_empty())
            .then_some(language);
    }
    open_prefixes(hir, depth, steps)
}

/// Like [`prefixes`], for a node that [`literal_language`] cannot enumerate.
fn open_prefixes(hir: &Hir, depth: u32, steps: &mut usize) -> Option<Vec<Vec<u8>>> {
    if depth >= MAX_WALK_DEPTH {
        return None;
    }
    spend(steps, 1)?;
    match hir.kind() {
        HirKind::Capture(capture) => prefixes(&capture.sub, depth + 1, steps),
        HirKind::Repetition(repetition) if repetition.min > 0 => {
            prefixes(&repetition.sub, depth + 1, steps)
        }
        HirKind::Concat(children) => {
            concat_prefixes(children, depth + 1, steps).map(|(literals, _)| literals)
        }
        HirKind::Alternation(children) => {
            let mut union = Vec::new();
            for child in children {
                union.extend(prefixes(child, depth + 1, steps)?);
                union.sort_unstable();
                union.dedup();
                if union.len() > MAX_LITERALS {
                    return None;
                }
            }
            Some(union)
        }
        _ => None,
    }
}

/// Returns non-empty strings that every match of the concatenation of
/// `children` begins with, and how many children they read.
///
/// The strings take the finite languages of the first children, then the
/// prefixes of the next child, and stop there or at a size limit.
fn concat_prefixes(
    children: &[Hir],
    depth: u32,
    steps: &mut usize,
) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut current = vec![Vec::new()];
    let mut used = 0;
    for child in children {
        if let Some(language) = literal_language(child, depth, steps) {
            if only_empty(&language) {
                used += 1;
                continue;
            }
            if let Some(product) = cross_product(&current, &language, steps) {
                current = product;
                used += 1;
                continue;
            }
        } else if let Some(open) = open_prefixes(child, depth, steps)
            && let Some(product) = cross_product(&current, &open, steps)
        {
            current = product;
            used += 1;
        }
        break;
    }
    current
        .iter()
        .all(|literal| !literal.is_empty())
        .then_some((current, used))
}

/// Returns the ASCII bytes that can start a non-empty match of the
/// concatenation of `children`.
fn first_bytes_of(children: &[Hir], depth: u32) -> Option<ByteSet> {
    let mut set = [false; 256];
    for child in children {
        let child_set = first_bytes(child, depth)?;
        for (slot, member) in set.iter_mut().zip(child_set) {
            *slot |= member;
        }
        if child
            .properties()
            .minimum_len()
            .is_some_and(|minimum| minimum > 0)
        {
            break;
        }
    }
    Some(set)
}

/// Returns the most bytes of a match of `hir` outside the bytes that its
/// unbounded repetitions consume, and adds those bytes to `run`.
fn spread_outside(hir: &Hir, haystack: Haystack, run: &mut ByteSet, depth: u32) -> Option<usize> {
    if depth >= MAX_WALK_DEPTH {
        return None;
    }
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => Some(0),
        HirKind::Literal(_) | HirKind::Class(_) => haystack.max_len(hir),
        HirKind::Repetition(repetition) => {
            let Some(maximum) = repetition.max else {
                // Every byte that a repetition of one position consumes is
                // one of its members.
                let members = single_position_members(&repetition.sub)?;
                for (slot, member) in run.iter_mut().zip(members) {
                    *slot |= member;
                }
                if matches!(haystack, Haystack::Any)
                    && repetition.sub.properties().maximum_len() != Some(1)
                {
                    // It can consume the bytes of a non-ASCII character.
                    run[0x80..].fill(true);
                }
                return Some(0);
            };
            spread_outside(&repetition.sub, haystack, run, depth + 1)?
                .checked_mul(usize::try_from(maximum).ok()?)
        }
        HirKind::Capture(capture) => spread_outside(&capture.sub, haystack, run, depth + 1),
        HirKind::Concat(children) => children.iter().try_fold(0_usize, |sum, child| {
            sum.checked_add(spread_outside(child, haystack, run, depth + 1)?)
        }),
        HirKind::Alternation(children) => children.iter().try_fold(0_usize, |most, child| {
            Some(most.max(spread_outside(child, haystack, run, depth + 1)?))
        }),
    }
}

fn class_members(class: &Class) -> ByteSet {
    let mut set = [false; 256];
    match class {
        Class::Unicode(class) => {
            for range in class.iter() {
                let (low, high) = (u32::from(range.start()), u32::from(range.end()));
                for value in low..=high.min(0x7F) {
                    set[value as usize] = true;
                }
            }
        }
        Class::Bytes(class) => {
            for range in class.iter() {
                for value in range.start()..=range.end().min(0x7F) {
                    set[usize::from(value)] = true;
                }
            }
        }
    }
    set
}

/// Returns the ASCII members of a node that consumes exactly one position.
fn single_position_members(hir: &Hir) -> Option<ByteSet> {
    match hir.kind() {
        HirKind::Class(class) => Some(class_members(class)),
        HirKind::Literal(literal) => match *literal.0 {
            [byte] if byte.is_ascii() => {
                let mut set = [false; 256];
                set[usize::from(byte)] = true;
                Some(set)
            }
            _ => None,
        },
        _ => None,
    }
}

/// Enumerates the ASCII-lowercased finite language of a literal node.
///
/// `None` means the node is not an eligible literal: it has look-around or a
/// capture, is unbounded, has no ASCII member, or exceeds the size or step
/// bounds.
fn literal_language(hir: &Hir, depth: u32, steps: &mut usize) -> Option<Vec<Vec<u8>>> {
    if depth >= MAX_WALK_DEPTH {
        return None;
    }
    spend(steps, 1)?;
    match hir.kind() {
        HirKind::Empty => Some(vec![Vec::new()]),
        HirKind::Literal(literal) => (literal.0.is_ascii() && literal.0.len() <= MAX_LITERAL_LEN)
            .then(|| vec![literal.0.to_ascii_lowercase()]),
        HirKind::Class(class) => {
            let members = class_members(class);
            let mut lowered = (0_u8..=0x7F)
                .filter(|byte| members[usize::from(*byte)])
                .map(|byte| byte.to_ascii_lowercase())
                .collect::<Vec<_>>();
            lowered.sort_unstable();
            lowered.dedup();
            (!lowered.is_empty() && lowered.len() <= MAX_LITERALS)
                .then(|| lowered.into_iter().map(|byte| vec![byte]).collect())
        }
        HirKind::Concat(children) => {
            let mut current = vec![Vec::new()];
            for child in children {
                let language = literal_language(child, depth + 1, steps)?;
                if !only_empty(&language) {
                    current = cross_product(&current, &language, steps)?;
                }
            }
            Some(current)
        }
        HirKind::Alternation(children) => {
            let mut union = Vec::new();
            for child in children {
                union.extend(literal_language(child, depth + 1, steps)?);
                if union.len() > MAX_LITERALS {
                    return None;
                }
            }
            union.sort_unstable();
            union.dedup();
            Some(union)
        }
        HirKind::Repetition(repetition) => {
            let maximum = repetition.max?;
            let unit = literal_language(&repetition.sub, depth + 1, steps)?;
            let mut union = Vec::new();
            let mut power = vec![Vec::new()];
            for count in 0..=maximum {
                if count >= repetition.min {
                    union.extend(power.iter().cloned());
                    if union.len() > MAX_LITERALS {
                        return None;
                    }
                }
                if count < maximum {
                    power = cross_product(&power, &unit, steps)?;
                }
            }
            union.sort_unstable();
            union.dedup();
            Some(union)
        }
        HirKind::Look(_) | HirKind::Capture(_) => None,
    }
}

/// Returns whether a language contains only the empty string.
fn only_empty(language: &[Vec<u8>]) -> bool {
    language.iter().all(Vec::is_empty)
}

/// Charges `units` against the enumeration budget.
fn spend(steps: &mut usize, units: usize) -> Option<()> {
    *steps = steps.checked_sub(units)?;
    Some(())
}

fn cross_product(
    prefixes: &[Vec<u8>],
    suffixes: &[Vec<u8>],
    steps: &mut usize,
) -> Option<Vec<Vec<u8>>> {
    let size = prefixes.len().checked_mul(suffixes.len())?;
    if size > MAX_LITERALS {
        return None;
    }
    spend(steps, size)?;
    let mut product = Vec::with_capacity(size);
    for prefix in prefixes {
        for suffix in suffixes {
            if prefix.len() + suffix.len() > MAX_LITERAL_LEN {
                return None;
            }
            product.push([prefix.as_slice(), suffix.as_slice()].concat());
        }
    }
    product.sort_unstable();
    product.dedup();
    Some(product)
}

/// Adds every ASCII byte `hir` can consume to `set`.
///
/// This is an estimate input only, so reaching the depth bound conservatively
/// admits every byte instead of failing analysis.
fn collect_consumed_bytes(hir: &Hir, set: &mut ByteSet, depth: u32) {
    if depth >= MAX_WALK_DEPTH {
        set[..0x80].fill(true);
        return;
    }
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(literal) => {
            for byte in literal.0.iter().filter(|byte| byte.is_ascii()) {
                set[usize::from(*byte)] = true;
            }
        }
        HirKind::Class(class) => {
            let members = class_members(class);
            for (slot, member) in set.iter_mut().zip(members) {
                *slot |= member;
            }
        }
        HirKind::Repetition(repetition) => {
            collect_consumed_bytes(&repetition.sub, set, depth + 1);
        }
        HirKind::Capture(capture) => collect_consumed_bytes(&capture.sub, set, depth + 1),
        HirKind::Concat(children) | HirKind::Alternation(children) => {
            for child in children {
                collect_consumed_bytes(child, set, depth + 1);
            }
        }
    }
}

/// Charges upper bounds on anchored-attempt work against the haystack length.
///
/// An attempt follows every branch of the expression at once, so it reads no
/// farther than the farthest [`Reach`] of a branch.
struct AttemptBudget {
    remaining: usize,
    /// Every branch has a finite tail, whose constant bound the constructor
    /// already checked.
    finite: bool,
}

/// How far an attempt that follows one branch can read.
struct Reach<'a> {
    bytes: &'a [u8],
    run: Option<&'a ByteSet>,
    /// Most bytes consumed after the unbounded node stops.
    after_run: usize,
    /// Distance from an attempt start to where the unbounded node may begin.
    fixed_span: usize,
    /// First byte at or after the latest floor that stops the unbounded node.
    /// For a [`TailBound::Spread`], the end of the window.
    run_end: usize,
    /// With a [`TailBound::Spread`], the most bytes outside `run`, and the
    /// window that starts at the latest attempt and the count of such bytes
    /// in it.
    spread: Option<SpreadWindow>,
}

struct SpreadWindow {
    outside: usize,
    /// The members of `run` when it has at most two, which are counted
    /// without a table lookup per byte.
    members: Option<[u8; 2]>,
    /// `run` has no member, so every byte counts and the window is always
    /// `outside + 1` bytes long.
    empty_run: bool,
    start: usize,
    counted: usize,
}

impl AttemptBudget {
    /// Returns `None` when the attempts cost more than a full search.
    fn new(branches: &[BranchSearch<'_>], haystack_len: usize) -> Option<Self> {
        let attempts = branches
            .iter()
            .map(|branch| branch.occurrences.len())
            .sum::<usize>();
        let fixed_span = branches
            .iter()
            .map(|branch| branch.reach.fixed_span)
            .max()
            .unwrap_or(0);
        let attempt_floor = ATTEMPT_COST_FLOOR.saturating_add(fixed_span);
        let allowance = haystack_len.saturating_mul(ATTEMPT_ALLOWANCE);
        if attempts.saturating_mul(attempt_floor) > allowance {
            return None;
        }
        Some(Self {
            remaining: allowance,
            finite: branches.iter().all(|branch| branch.reach.run.is_none()),
        })
    }

    /// Charges an attempt at `start`, which must not decrease between calls.
    fn admit(&mut self, branches: &mut [BranchSearch<'_>], start: usize) -> bool {
        if self.finite {
            return true;
        }
        let reach = branches
            .iter_mut()
            .map(|branch| branch.reach.bytes_from(start))
            .max()
            .unwrap_or(0);
        let charge = ATTEMPT_COST_FLOOR.saturating_add(reach);
        let Some(remaining) = self.remaining.checked_sub(charge) else {
            return false;
        };
        self.remaining = remaining;
        true
    }
}

impl<'a> Reach<'a> {
    fn new(
        branch: &AnchorBranch,
        candidate: &'a LiteralCandidate,
        bytes: &'a [u8],
        ascii: bool,
    ) -> Self {
        // `P` and `L` match only ASCII on every haystack the shape serves.
        let leading = branch.max_leading + candidate.max_literal_len;
        let tail = if ascii {
            &candidate.tail
        } else {
            &candidate.tail_any
        };
        let (minimum_tail, run, after_run) = match tail {
            TailBound::Finite(maximum) => (*maximum, None, 0),
            TailBound::Unbounded {
                bounded_prefix,
                run,
                after,
            } => (*bounded_prefix, Some(run.as_ref()), after.unwrap_or(0)),
            // The window bounds the whole match, so nothing is added.
            TailBound::Spread { run, .. } => (0, Some(run.as_ref()), 0),
        };
        let spread = match tail {
            TailBound::Spread { outside, run } => Some(SpreadWindow {
                outside: *outside,
                members: pair_members(run),
                empty_run: run.iter().all(|member| !member),
                start: 0,
                counted: 0,
            }),
            _ => None,
        };
        let fixed_span = if spread.is_some() {
            0
        } else {
            leading.saturating_add(minimum_tail)
        };
        Self {
            bytes,
            run,
            after_run,
            fixed_span,
            run_end: 0,
            spread,
        }
    }

    /// Returns how many bytes after `start`, which must not decrease between
    /// calls, an attempt that follows this branch can read.
    ///
    /// Run scanning is amortized: the cursor never moves backward. Every byte
    /// between one floor and `run_end` is a run byte, so a later floor at or
    /// below `run_end` stops exactly there.
    fn bytes_from(&mut self, start: usize) -> usize {
        let Some(run) = self.run else {
            return self.fixed_span;
        };
        let len = self.bytes.len();
        if let Some(window) = &mut self.spread {
            if window.empty_run {
                // Every byte is outside `run`, so the window below always
                // ends `outside + 1` bytes after its start.
                return window
                    .outside
                    .saturating_add(1)
                    .min(len.saturating_sub(start));
            }
            // Move the window to `start`, then grow it until it holds one
            // byte more outside `run` than a match can have. A match from
            // `start` ends before that byte, so the attempt reads at most to
            // the end of the window. Both ends only move forward.
            if self.run_end < start {
                self.run_end = start;
                window.counted = 0;
            } else {
                window.counted -= window.count_outside(&self.bytes[window.start..start], run);
            }
            window.start = start;
            while window.counted <= window.outside && self.run_end < len {
                // Each byte adds at most one to the count, so the window takes
                // every byte that the count can still absorb, and then one
                // byte at a time.
                let take = (window.outside - window.counted)
                    .min(len - self.run_end)
                    .max(1);
                window.counted +=
                    window.count_outside(&self.bytes[self.run_end..self.run_end + take], run);
                self.run_end += take;
            }
            return self.run_end - start;
        }
        self.run_end = self.run_end.max(start.saturating_add(self.fixed_span));
        self.run_end = end_of_run(self.bytes, self.run_end, run);
        self.run_end
            .saturating_sub(start)
            .saturating_add(self.after_run)
    }
}

impl SpreadWindow {
    /// Counts the bytes of `bytes` that are not members of `run`, the run of
    /// this window.
    fn count_outside(&self, bytes: &[u8], run: &ByteSet) -> usize {
        match self.members {
            // Comparisons with two bytes run many bytes at a time.
            Some([first, second]) => {
                bytes.len()
                    - bytes
                        .iter()
                        .filter(|&&byte| byte == first || byte == second)
                        .count()
            }
            None => count_outside(bytes, run),
        }
    }
}

/// The members of `run`, the only one twice, when it has one or two.
fn pair_members(run: &ByteSet) -> Option<[u8; 2]> {
    let mut members = (0..=u8::MAX).filter(|&byte| run[usize::from(byte)]);
    let first = members.next()?;
    let second = members.next().unwrap_or(first);
    members.next().is_none().then_some([first, second])
}

/// Counts the bytes of `bytes` that are not members of `run`.
fn count_outside(bytes: &[u8], run: &ByteSet) -> usize {
    bytes
        .iter()
        .map(|byte| usize::from(!run[usize::from(*byte)]))
        .sum()
}

/// Returns the first offset at or after `from` whose byte is not a member of
/// `run`, or the length of `bytes`.
fn end_of_run(bytes: &[u8], from: usize, run: &ByteSet) -> usize {
    const CHUNK: usize = 16;
    let Some(rest) = bytes.get(from..) else {
        return from;
    };
    let mut offset = 0;
    // Whole chunks of members are skipped without a branch per byte.
    for chunk in rest.chunks_exact(CHUNK) {
        if !chunk
            .iter()
            .fold(true, |all, byte| all & run[usize::from(*byte)])
        {
            break;
        }
        offset += CHUNK;
    }
    from + offset
        + rest[offset..]
            .iter()
            .position(|byte| !run[usize::from(*byte)])
            .unwrap_or(rest.len() - offset)
}

/// The search state of one branch: its literal choice, the occurrences of
/// those literals where a match can have its literal, and the starts it
/// offers in ascending order.
struct BranchSearch<'a> {
    branch: &'a AnchorBranch,
    occurrences: Vec<usize>,
    /// The first occurrence that can still give a start.
    next: usize,
    /// The start that `next` gives from the current position, not tried yet.
    pending: Option<usize>,
    reach: Reach<'a>,
}

impl BranchSearch<'_> {
    /// Returns the least start of this branch that is at or after `floor`,
    /// for matches at or after `position`. Every start of this branch from
    /// `position` up to `floor` has been tried and failed, and `floor` never
    /// decreases while `position` stays.
    fn least(&mut self, bytes: &[u8], position: usize, floor: usize) -> Option<usize> {
        if let Some(start) = self.pending {
            if start >= floor {
                return Some(start);
            }
            self.pending = None;
        }
        while let Some(&occurrence) = self.occurrences.get(self.next) {
            if occurrence < floor {
                // Every start it gives is at or before it.
                self.next += 1;
                continue;
            }
            let lowest = occurrence.saturating_sub(self.branch.max_leading);
            let start = match &self.branch.leading {
                Leading::Class(class) => {
                    let floor_of_walk = position.max(lowest);
                    let mut start = occurrence;
                    while start > floor_of_walk && class[usize::from(bytes[start - 1])] {
                        start -= 1;
                    }
                    if start < floor {
                        // The walk-back is the same start that already
                        // failed. A later position can give this occurrence
                        // another start; `restart` returns to it then.
                        self.next += 1;
                        continue;
                    }
                    start
                }
                // A start before an occurrence that is not itself an
                // occurrence needs a first byte of the leading part. A later
                // occurrence's window holds no start below this one that
                // this window lacks.
                Leading::Bounded(first) => (floor.max(lowest)..occurrence)
                    .find(|&start| first[usize::from(bytes[start])])
                    .unwrap_or(occurrence),
            };
            self.pending = Some(start);
            return Some(start);
        }
        None
    }

    /// Continues after a match that ends at `position`.
    fn restart(&mut self, position: usize) {
        self.pending = None;
        self.next = self
            .occurrences
            .partition_point(|&occurrence| occurrence < position);
    }
}

/// The branch searches of one enumeration. One branch, the common case,
/// needs no list.
enum Searches<'a> {
    One(BranchSearch<'a>),
    Many(Vec<BranchSearch<'a>>),
}

impl<'a> Searches<'a> {
    fn as_mut_slice(&mut self) -> &mut [BranchSearch<'a>] {
        match self {
            Self::One(search) => std::slice::from_mut(search),
            Self::Many(searches) => searches,
        }
    }
}

impl GoRegex {
    /// Returns compile-time literal-anchor evidence, if the shape is eligible.
    pub(crate) fn literal_anchor(&self) -> Option<&LiteralAnchorShape> {
        self.literal_anchor.as_deref()
    }

    /// Returns every whole match of a shape that is not an alternation, using
    /// anchored searches at `occurrences`. See
    /// [`Self::find_all_literal_anchored_counted`].
    #[cfg(test)]
    pub(crate) fn find_all_literal_anchored(
        &self,
        normalized: &NormalizedHaystack<'_>,
        candidate: usize,
        occurrences: &[usize],
    ) -> Option<Vec<ByteSpan>> {
        self.find_all_literal_anchored_counted(normalized, &[(candidate, occurrences)], None)
            .0
    }

    /// Returns every whole match using anchored searches, and counts the
    /// spans materialized, including those of an attempt that abandons.
    ///
    /// `plans` holds, for each branch of the shape in order, the index of the
    /// literal-node candidate to use and the occurrences of its literals.
    /// Occurrences must be sorted, deduplicated and complete for those
    /// literals; extra ones cost attempts but never change the result. The
    /// haystack must be pure ASCII, or valid UTF-8 without U+017F and U+212A.
    /// `None` means the shape or the budget rejected this haystack; call
    /// [`Self::find_all_normalized`].
    #[cfg(test)]
    pub(crate) fn find_all_literal_anchored_counted(
        &self,
        normalized: &NormalizedHaystack<'_>,
        plans: &[(usize, &[usize])],
        caches: Caches<'_>,
    ) -> (Option<Vec<ByteSpan>>, usize) {
        let mut collected = 0;
        let result = (|| {
            let shape = self.literal_anchor.as_deref()?;
            let bytes = normalized.bytes();
            let ascii = bytes.is_ascii();
            if !shape.non_ascii_haystacks && !ascii {
                return None;
            }
            let mut searches = searches(shape, plans, bytes, ascii)?;
            let budget = AttemptBudget::new(searches.as_mut_slice(), bytes.len())?;
            self.enumerate_anchored(bytes, shape, &mut searches, Some(budget), caches, || {
                collected += 1;
            })
            .ok()
        })();
        (result, collected)
    }

    /// Returns every whole match using anchored searches, and counts the spans
    /// collected. Occurrences and the haystack follow the same rules as for
    /// the budgeted test enumeration. When the budget abandons the anchored
    /// attempts, the matches found so far are kept and an unanchored search
    /// finds the rest, from the end of the last of them.
    ///
    /// `None` means the shape rejected this haystack, or the attempts would
    /// cost more than a full search from the start; call
    /// [`Self::find_all_normalized`].
    pub(crate) fn find_all_literal_anchored_resumed(
        &self,
        normalized: &NormalizedHaystack<'_>,
        plans: &[(usize, &[usize])],
        mut caches: Caches<'_>,
    ) -> (Option<Vec<ByteSpan>>, usize) {
        let mut collected = 0;
        let result = (|| {
            let shape = self.literal_anchor.as_deref()?;
            let bytes = normalized.bytes();
            let ascii = bytes.is_ascii();
            if !shape.non_ascii_haystacks && !ascii {
                return None;
            }
            let mut searches = searches(shape, plans, bytes, ascii)?;
            let budget = AttemptBudget::new(searches.as_mut_slice(), bytes.len())?;
            let found = self.enumerate_anchored(
                bytes,
                shape,
                &mut searches,
                Some(budget),
                caches.as_deref_mut(),
                || collected += 1,
            );
            Some(match found {
                Ok(spans) => spans,
                // Every match holds a non-empty literal, and the anchored
                // path serves only haystacks that normalization leaves as
                // they are, so the unanchored enumeration continues exactly
                // where it would be after these matches.
                Err(partial) => {
                    let rest = self.find_rest_normalized(normalized, partial, caches, || {
                        collected += 1;
                        Ok::<(), std::convert::Infallible>(())
                    });
                    match rest {
                        Ok(spans) => spans,
                        Err(never) => match never {},
                    }
                }
            })
        })();
        (result, collected)
    }

    /// Runs the enumeration with no budget, for differential tests.
    ///
    /// The result is `None` only for an expression without a shape, or plans
    /// that do not fit it.
    #[cfg(test)]
    pub(crate) fn find_all_literal_anchored_unbudgeted(
        &self,
        normalized: &NormalizedHaystack<'_>,
        plans: &[(usize, &[usize])],
    ) -> Option<Vec<ByteSpan>> {
        let shape = self.literal_anchor.as_deref()?;
        let bytes = normalized.bytes();
        let mut searches = searches(shape, plans, bytes, bytes.is_ascii())?;
        self.enumerate_anchored(bytes, shape, &mut searches, None, None, || {})
            .ok()
    }

    /// Enumerates each candidate with naive occurrence discovery and no budget.
    ///
    /// For an alternation, the `i`-th result uses the `i`-th candidate of
    /// each branch, or its last one. Returns nothing for ineligible
    /// expressions and for haystacks the shape cannot serve. Tests and the
    /// `go_regex` fuzz target compare it with [`GoRegex::find_all`].
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "used by tests and the go_regex fuzz target")
    )]
    pub(crate) fn literal_anchored_candidates(&self, haystack: &[u8]) -> Vec<Vec<ByteSpan>> {
        let Some(shape) = self.literal_anchor.as_deref() else {
            return Vec::new();
        };
        let served = haystack.is_ascii()
            || (shape.non_ascii_haystacks
                && std::str::from_utf8(haystack)
                    .is_ok_and(|text| !text.contains(['\u{17f}', '\u{212a}'])));
        if !served {
            return Vec::new();
        }
        let lowered = haystack.to_ascii_lowercase();
        let choices = shape
            .branches
            .iter()
            .map(|branch| branch.candidates.len())
            .max()
            .unwrap_or(0);
        (0..choices)
            .map(|choice| {
                let occurrences = shape
                    .branches
                    .iter()
                    .map(|branch| {
                        let candidate = choice.min(branch.candidates.len() - 1);
                        let literals = branch.candidates[candidate].literals();
                        (candidate, naive_occurrences(&lowered, literals))
                    })
                    .collect::<Vec<_>>();
                let plans = occurrences
                    .iter()
                    .map(|(candidate, found)| (*candidate, found.as_slice()))
                    .collect::<Vec<_>>();
                let mut searches = searches(shape, &plans, haystack, haystack.is_ascii())
                    .expect("every branch has a plan");
                self.enumerate_anchored(haystack, shape, &mut searches, None, None, || {})
                    .expect("enumeration without a budget cannot abandon")
            })
            .collect()
    }

    /// Tries the starts of every branch in ascending order, each once, with
    /// an anchored search, and continues from the end of each match.
    ///
    /// When the budget refuses an attempt, returns the matches found so far
    /// as the error. They are the first matches of the unanchored
    /// enumeration, and the next one starts at or after the end of the last.
    fn enumerate_anchored(
        &self,
        bytes: &[u8],
        shape: &LiteralAnchorShape,
        searches: &mut Searches<'_>,
        mut budget: Option<AttemptBudget>,
        mut caches: Caches<'_>,
        mut collect_span: impl FnMut(),
    ) -> Result<Vec<ByteSpan>, Vec<ByteSpan>> {
        let branches = searches.as_mut_slice();
        debug_assert!(bytes.is_ascii() || shape.non_ascii_haystacks);
        debug_assert!(
            branches
                .iter()
                .all(|branch| { branch.occurrences.windows(2).all(|pair| pair[0] < pair[1]) })
        );
        let end = bytes.len();
        let mut results = Vec::new();
        // Matches are searched from `position`. Every start from `position`
        // up to `floor` that a branch offers has been tried and failed.
        let mut position = 0;
        let mut floor = 0;
        while let Some(start) = branches
            .iter_mut()
            .filter_map(|branch| branch.least(bytes, position, floor))
            .min()
        {
            if let Some(budget) = &mut budget
                && !budget.admit(branches, start)
            {
                return Err(results);
            }
            let input = Input::new(bytes).span(start..end).anchored(Anchored::Yes);
            let Some(found) = self.backend.search(caches.as_deref_mut(), &input) else {
                floor = start + 1;
                continue;
            };
            debug_assert_eq!(found.start(), start);
            debug_assert!(found.end() > found.start());
            collect_span();
            results.push(ByteSpan {
                start: found.start(),
                end: found.end(),
            });
            position = found.end();
            floor = position;
            for branch in branches.iter_mut() {
                branch.restart(position);
            }
        }
        Ok(results)
    }
}

/// Builds the search of each branch with its planned candidate and the
/// occurrences where a match can have its literal. Returns `None` when the
/// plans do not fit the shape.
fn searches<'a>(
    shape: &'a LiteralAnchorShape,
    plans: &[(usize, &[usize])],
    bytes: &'a [u8],
    ascii: bool,
) -> Option<Searches<'a>> {
    if plans.len() != shape.branches.len() {
        return None;
    }
    let search = |branch: &'a AnchorBranch, &(candidate, occurrences): &(usize, &[usize])| {
        let candidate = branch.candidates.get(candidate)?;
        Some(BranchSearch {
            branch,
            occurrences: placeable(candidate, bytes, ascii, occurrences),
            next: 0,
            pending: None,
            reach: Reach::new(branch, candidate, bytes, ascii),
        })
    };
    match (&*shape.branches, plans) {
        ([branch], [plan]) => search(branch, plan).map(Searches::One),
        (branches, plans) => branches
            .iter()
            .zip(plans)
            .map(|(branch, plan)| search(branch, plan))
            .collect::<Option<_>>()
            .map(Searches::Many),
    }
}

/// Keeps the occurrences where a match can have its literal (lemma 6). Only
/// an ASCII haystack rules any out.
fn placeable(
    candidate: &LiteralCandidate,
    bytes: &[u8],
    ascii: bool,
    occurrences: &[usize],
) -> Vec<usize> {
    if !ascii {
        return occurrences.to_vec();
    }
    occurrences
        .iter()
        .copied()
        .filter(|&occurrence| candidate.can_place(bytes, occurrence))
        .collect()
}

/// Finds every literal start in `lowered`, sorted and deduplicated.
fn naive_occurrences(lowered: &[u8], literals: &[Box<[u8]>]) -> Vec<usize> {
    (0..lowered.len())
        .filter(|&offset| {
            literals
                .iter()
                .any(|literal| lowered[offset..].starts_with(literal))
        })
        .collect()
}

#[cfg(test)]
mod tests;
