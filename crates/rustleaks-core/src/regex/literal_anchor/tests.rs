use std::collections::BTreeMap;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use serde::Deserialize;

use super::super::{ByteSpan, GoRegex, NormalizedHaystack};
use super::{
    ATTEMPT_COST_FLOOR, ByteSet, LiteralAnchorShape, MAX_CANDIDATES, MAX_ENUMERATION_STEPS,
    MAX_LITERAL_LEN, MAX_LITERALS, Reach, SpreadWindow, TailBound, pair_members,
};

fn compile(pattern: &str) -> GoRegex {
    GoRegex::compile(pattern).unwrap()
}

fn literals(regex: &GoRegex) -> Vec<Vec<Vec<u8>>> {
    regex
        .literal_anchor()
        .map(|shape| {
            shape
                .candidates()
                .iter()
                .map(|candidate| {
                    candidate
                        .literals()
                        .iter()
                        .map(|literal| literal.to_vec())
                        .collect()
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Asserts that `pattern` offers exactly `expected` as one literal-node choice.
#[track_caller]
fn assert_candidate(pattern: &str, expected: &[&str]) {
    let expected = expected
        .iter()
        .map(|literal| literal.as_bytes().to_vec())
        .collect::<Vec<_>>();
    let found = literals(&compile(pattern));
    assert!(
        found.contains(&expected),
        "{pattern}: {expected:?} not offered in {found:?}"
    );
}

fn assert_every_candidate_matches(regex: &GoRegex, haystack: &[u8], label: &str) {
    let expected = regex.find_all(haystack);
    for (index, found) in regex
        .literal_anchored_candidates(haystack)
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            found,
            expected,
            "{label}: candidate {index} for {:?} on {:?}",
            regex.source(),
            String::from_utf8_lossy(haystack)
        );
    }
}

// Shape analysis works on the parsed HIR, so these assert the forms that
// parser simplification actually produces rather than the source spelling.
#[test]
fn analysis_accepts_keyword_templates_after_hir_simplification() {
    assert_candidate(r"(?i)[\w.-]{0,50}?(?:key|token)=x", &["key", "token"]);
    // A greedy leading repetition has the same language of starts.
    assert_candidate(r"(?i)[\w.-]{0,50}(?:key)=x", &["key"]);
    // Non-capturing groups flatten, so repetitions and literal positions become
    // adjacent children of one concatenation.
    assert_candidate(r"[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:key))=x", &["key"]);
    // Common alternation prefixes are factored by the parser and enumerated
    // back into the full literal set.
    assert_candidate(r"(?i)[\w.-]{0,50}?(?:keys|key)=x", &["key", "keys"]);
    assert_candidate(
        r"(?i)[\w.-]{0,50}?(?:passw(?:or)?d)=x",
        &["passwd", "password"],
    );
    // An optional literal class position stays finite.
    assert_candidate(
        r"(?i)[\w.-]{0,50}?(?:private[_-]?ai)=x",
        &["private-ai", "private_ai", "privateai"],
    );
    // Case-restricted positions lowercase to one byte, so `[Aa]pi|API` stays
    // a single literal. `generic-api-key` depends on this.
    assert_candidate(r"(?i)[\w.-]{0,50}?(?:(?-i:[Aa]pi|API))=x", &["api"]);
    // Digits and punctuation in a literal are matched as single bytes. The
    // parser merges adjacent non-letter literals into one node, so the boundary
    // of a literal node can only fall where a different kind of node begins.
    assert_candidate(r"(?i)[\w.-]{0,50}?(?:co_api-1)[a-z]", &["co_api-1"]);
    // Every literal-node length is a candidate; the engine picks the longest
    // whose whole set is keywords.
    let all = literals(&compile(r"(?i)[\w.-]{0,50}?(?:ab)cd=x"));
    assert_eq!(
        all.iter().map(|set| set[0].len()).collect::<Vec<_>>(),
        [1, 2, 3, 4, 5, 6]
    );
}

#[test]
fn analysis_ignores_unreachable_non_ascii_class_members() {
    // (?i) adds U+212A and U+017F to these classes. Only ASCII members count.
    let shape = compile(r"(?i)[\w.-]{0,50}?sk=x");
    let shape = shape.literal_anchor().unwrap();
    assert_eq!(&shape.candidates()[1].literals()[0][..], b"sk");
    // Folding also gives a Kelvin-sign spelling its ASCII members, so an ASCII
    // keyword occurrence still covers every ASCII match of this position.
    let folded = compile(r"(?i)[\w.-]{0,50}?(?:\x{212A}ey)=x");
    let folded = folded.literal_anchor().unwrap();
    assert_eq!(&folded.candidates()[2].literals()[0][..], b"key");
}

#[test]
fn analysis_rejects_ineligible_shapes() {
    for pattern in [
        // Leading look-around changes which starts are possible.
        r"(?i)\b[\w.-]{0,50}?(?:key)=x",
        r"(?i)^[\w.-]{0,50}?(?:key)=x",
        // Look-around between the prefix and the literal.
        r"(?i)[\w.-]{0,50}?\b(?:key)=x",
        // A capture before or around the literal node.
        r"(?i)([\w.-]{0,50}?)(?:key)=x",
        r"(?i)[\w.-]{0,50}?(key)=x",
        // Minimum above zero or an unbounded maximum.
        r"(?i)[\w.-]{1,50}?(?:key)=x",
        r"(?i)[\w.-]*?(?:key)=x",
        r"(?i)[\w.-]+?(?:key)=x",
        // No leading class repetition at all.
        r"(?i)(?:key)=x",
        // A leading repetition over more than one position.
        r"(?i)(?:ab){0,5}?(?:key)=x",
        // Top-level alternation.
        r"(?i)[\w.-]{0,50}?key|x",
        // A language that contains the empty string.
        r"(?i)[\w.-]{0,50}?(?:key)?",
        r"(?i)[\w.-]{0,50}?(?:key|)",
        // A literal position without an ASCII member, even after case folding.
        r"(?i)[\w.-]{0,50}?(?:\x{3B1}ey)=x",
        // Non-ASCII literal bytes.
        r"(?i)[\w.-]{0,50}?(?:é)=x",
        r"(?i)[\w.-]{0,50}?(?:\x{2603}ey)=x",
        r"(?-i)[\w.-]{0,50}?(?:\x{212A}ey)=x",
        // An unbounded literal node.
        r"(?i)[\w.-]{0,50}?(?:k+)=x",
    ] {
        assert!(
            compile(pattern).literal_anchor().is_none(),
            "expected rejection of {pattern}"
        );
    }
}

#[test]
fn analysis_requires_the_same_ascii_class_across_leading_repetitions() {
    // The second repetition is not over C, so the shape stops before it and
    // the literal node cannot be enumerated.
    assert!(
        compile(r"[a-z]{0,5}?[0-9]{0,5}?(?:key)=x")
            .literal_anchor()
            .is_none()
    );
    // Identical ASCII projection across different folding is accepted.
    assert!(
        compile(r"[\w.-]{0,5}?(?i:[\w.-]{0,5}?(?:key))=x")
            .literal_anchor()
            .is_some()
    );
}

#[test]
fn analysis_bounds_literal_enumeration() {
    // Without a common prefix the parser cannot factor this into a shorter node.
    let many = (0..70)
        .map(|index| format!("a{index:02}"))
        .chain(["z".to_owned()])
        .collect::<Vec<_>>()
        .join("|");
    assert!(
        compile(&format!("(?i)[a-z]{{0,5}}?(?:{many})=x"))
            .literal_anchor()
            .is_none()
    );
    // Over-long literals stop the walk; shorter choices remain sound. Each
    // four-byte child is one choice, so the walk stays below the choice cap.
    let long = "kkkk(?:|)".repeat(17);
    let longest = literals(&compile(&format!("[a-z]{{0,5}}?{long}=x")))
        .into_iter()
        .flatten()
        .map(|literal| literal.len())
        .max();
    assert_eq!(longest, Some(64));
    // Five leading repetitions total 5,000 characters, above the 4,096 cap.
    assert!(
        compile(
            r"(?i)[a-z]{0,1000}?[a-z]{0,1000}?[a-z]{0,1000}?[a-z]{0,1000}?[a-z]{0,1000}?(?:key)=x"
        )
        .literal_anchor()
        .is_none()
    );
}

#[test]
fn analysis_skips_children_that_match_only_the_empty_string() {
    // Six two-member classes give 64 one- to six-byte literals, and 58 more
    // bytes reach the 64-byte literal limit. That is seven choices. An empty
    // alternation adds no byte, so repeating it adds no choice and retains no
    // literal copy, however many times it occurs.
    let prefix = format!("x?{}{}", "[ab]".repeat(6), "c".repeat(58));
    for repeats in [1, 4_096] {
        let regex = compile(&format!("{prefix}{}", "(?:|)".repeat(repeats)));
        let found = literals(&regex);
        assert_eq!(found.len(), 7, "{repeats} empty alternations");
        let longest = found.last().unwrap();
        assert_eq!(longest.len(), MAX_LITERALS);
        assert!(
            longest
                .iter()
                .all(|literal| literal.len() == MAX_LITERAL_LEN)
        );
    }
    // Empty children between literal positions leave the choices unchanged.
    assert_eq!(
        literals(&compile(r"(?i)[a-z]{0,4}?k(?:|)e(?:|)(?:|)y=x")),
        literals(&compile(r"(?i)[a-z]{0,4}?key=x")),
    );
}

#[test]
fn analysis_retains_at_most_the_candidate_cap() {
    // Each case-insensitive letter is its own child, so 40 letters offer 40
    // choices. Only the 32 shortest are kept.
    let letters = "abcdefghij".repeat(4);
    let lengths = literals(&compile(&format!("(?i)[a-z]{{0,4}}?{letters}=x")))
        .iter()
        .map(|set| set[0].len())
        .collect::<Vec<_>>();
    assert_eq!(MAX_CANDIDATES, 32);
    assert_eq!(lengths, (1..=32).collect::<Vec<_>>());
    // The widest choices hold 64 literals each, so the cap bounds retained
    // literal bytes for the expression.
    let widest = compile(&format!("x?{}{}=x", "[ab]".repeat(6), "c(?:|)".repeat(40)));
    let found = literals(&widest);
    assert_eq!(found.len(), MAX_CANDIDATES);
    assert!(found[5..].iter().all(|set| set.len() == MAX_LITERALS));
    let retained = found.iter().flatten().map(Vec::len).sum::<usize>();
    assert!(retained <= MAX_CANDIDATES * MAX_LITERALS * MAX_LITERAL_LEN);
}

#[test]
fn analysis_stops_enumerating_at_the_step_budget() {
    assert_eq!(MAX_ENUMERATION_STEPS, 16_384);
    // Each empty alternation costs three steps: itself and two empty branches.
    let few = "(?:|)".repeat(16);
    let many = "(?:|)".repeat(6_000);
    let chosen = |pattern: &str| {
        literals(&compile(pattern))
            .into_iter()
            .map(|set| String::from_utf8(set.concat()).unwrap())
            .collect::<Vec<_>>()
    };
    // At the top level, exhausting the budget keeps the choices found so far.
    assert_eq!(
        chosen(&format!("(?i)[a-z]{{0,4}}?k{few}ey=x")),
        ["k", "ke", "key", "key=", "key=x"]
    );
    assert_eq!(chosen(&format!("(?i)[a-z]{{0,4}}?k{many}ey=x")), ["k"]);
    // Inside one literal node, exhausting the budget rejects the node.
    assert_eq!(
        literals(&compile(&format!("(?i)[a-z]{{0,4}}?(?:k{few}ey|zz)=x")))[0],
        [b"key".to_vec(), b"zz".to_vec()]
    );
    assert!(
        compile(&format!("(?i)[a-z]{{0,4}}?(?:k{many}ey|zz)=x"))
            .literal_anchor()
            .is_none()
    );
}

#[test]
fn analysis_admits_the_largest_literal_set_within_the_step_budget() {
    // 64 literals of 64 bytes, each byte a case-insensitive class.
    let letters = "abcdefgh";
    let mut words = letters
        .chars()
        .flat_map(|first| {
            letters
                .chars()
                .map(move |second| format!("{first}{second}{}", "x".repeat(62)))
        })
        .collect::<Vec<_>>();
    let regex = compile(&format!("(?i)[a-z]{{0,4}}?(?:{})=1", words.join("|")));
    words.sort_unstable();
    let expected = words
        .into_iter()
        .map(String::into_bytes)
        .collect::<Vec<_>>();
    assert_eq!(literals(&regex), [expected]);
}

#[test]
fn tail_bounds_are_shared_by_every_choice() {
    let bounds = |pattern: &str| {
        compile(pattern)
            .literal_anchor()
            .unwrap()
            .candidates()
            .iter()
            .map(|candidate| match &candidate.tail {
                TailBound::Finite(maximum) => (*maximum, Vec::new(), None),
                TailBound::Unbounded {
                    bounded_prefix,
                    run,
                    after,
                } => (
                    *bounded_prefix,
                    (0_u8..=0xFF)
                        .filter(|byte| run[usize::from(*byte)])
                        .collect(),
                    *after,
                ),
                TailBound::Spread { .. } => panic!("a `P L T` shape has no spread bound"),
            })
            .collect::<Vec<_>>()
    };
    // After each choice come its unconsumed literal bytes and two digits.
    assert_eq!(
        bounds(r"(?i)[a-z]{0,4}?ab=[0-9]{2}"),
        [
            (4, Vec::new(), None),
            (3, Vec::new(), None),
            (2, Vec::new(), None)
        ]
    );
    // The unbounded `x*` starts after the same bounded bytes and consumes only
    // `x` and `X`; the `;` after it adds at most one byte.
    let run = b"Xx".to_vec();
    assert_eq!(
        bounds(r"(?i)[a-z]{0,4}?abc=[0-9]{2}x*;"),
        [
            (5, run.clone(), Some(1)),
            (4, run.clone(), Some(1)),
            (3, run.clone(), Some(1)),
            (2, run, Some(1))
        ]
    );
    // A second unbounded node keeps every byte from the first one onward.
    assert_eq!(
        bounds(r"[a-z]{0,4}?abc=x*;y*")[0],
        (0, b";xy".to_vec(), None)
    );
}

#[test]
fn occurrences_without_a_required_byte_are_dropped() {
    let regex = compile(
        r#"(?i)[\w.-]{0,50}?(?:key|token)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([\w.=-]{10,150})(?:[\x60'"\s;]|$)"#,
    );
    let shape = regex.literal_anchor().unwrap();
    let candidate = &shape.candidates()[0];
    let required = candidate.required.as_ref().unwrap();
    let set = (0_u8..=0x7F)
        .filter(|byte| required.set[usize::from(*byte)])
        .collect::<Vec<_>>();
    assert_eq!(set, b",:=>?|");
    // Up to 20 name bytes and 3 spaces or quotes may come first.
    assert_eq!(required.within, 23);
    let name = "x".repeat(20);
    // The window ends after the longest literal, `token`: byte 28 here.
    let near = format!("key{name}   =abcdefghij1");
    let far = format!("key{name}      =abcdefghij1");
    assert!(candidate.can_place(near.as_bytes(), 0));
    assert!(!candidate.can_place(far.as_bytes(), 0));
    assert!(!candidate.can_place(b"key(value) token.get(x)", 0));
    // Dropping occurrences never changes the matches. The value is built
    // here so that secret scanners do not report this file.
    let value = ["abcdefghij", "123"].concat();
    let spaced = format!("key(value) token.get(x); key = {value} ");
    let repeated = format!("tokentokenkey:{value}\nkey");
    for haystack in [
        near.as_str(),
        far.as_str(),
        spaced.as_str(),
        repeated.as_str(),
        "key",
    ] {
        let expected = regex.find_all(haystack.as_bytes());
        for found in regex.literal_anchored_candidates(haystack.as_bytes()) {
            assert_eq!(found, expected, "{haystack:?}");
        }
    }
}

// Exhaustive enumeration over every string of a small alphabet. These expressions
// keep the template structure but make the leading window short enough that
// every class boundary, overlap and clamp is reached.
#[test]
fn exhaustive_small_alphabet_matches_the_unanchored_path() {
    for (pattern, alphabet, maximum_length) in [
        // Template shape.
        (r"(?i)[ab]{0,2}?(?:ab)=([ab]{1,2})(?:;|$)", &b"ab=;"[..], 8),
        // Greedy leading repetition.
        (r"(?i)[ab]{0,2}(?:ab)=([ab]{1,2})(?:;|$)", b"ab=;", 8),
        // Two leading repetitions over the same class.
        (
            r"[ab]{0,1}?(?i:[ab]{0,1}?(?:ab)=)([ab]{1,2})(?:;|$)",
            b"ab=;",
            8,
        ),
        // Overlapping literals with a shared prefix; the parser factors them.
        (r"(?i)[ab]{0,2}?(?:aba|ab|a)=[ab]{1,3}(?:;|$)", b"ab=;", 8),
        // A literal that overlaps itself and the class.
        (r"(?i)[ab]{0,3}?(?:aa)=?", b"ab=", 8),
        // Unbounded tail.
        (r"(?i)[ab]{0,2}?(?:ab)[ab=]*;", b"ab=;", 7),
        // Word boundary after the literal.
        (r"(?i)[ab=]{0,1}?(?:ab)\b=?", b"ab=;", 7),
        // Multi-line end of input.
        (r"(?im)[ab]{0,2}?(?:ab)=[ab]{1,2}$", b"ab=\n", 7),
        // End-of-text context from a translated dollar.
        (r"(?i)[ab]{0,2}?(?:ab)$", b"ab\n", 8),
        // Matches can be adjacent, so prior-match clamping is exercised.
        (r"(?i)[ab]{0,1}?(?:ab)", b"ab", 12),
    ] {
        let regex = compile(pattern);
        assert!(
            regex.literal_anchor().is_some(),
            "{pattern} must be eligible"
        );
        let mut haystack = Vec::new();
        for_each_string(alphabet, maximum_length, &mut haystack, &mut |input| {
            assert_every_candidate_matches(&regex, input, "exhaustive");
        });
    }
}

fn for_each_string(
    alphabet: &[u8],
    maximum_length: usize,
    current: &mut Vec<u8>,
    visit: &mut impl FnMut(&[u8]),
) {
    visit(current);
    if current.len() == maximum_length {
        return;
    }
    for &byte in alphabet {
        current.push(byte);
        for_each_string(alphabet, maximum_length, current, visit);
        current.pop();
    }
}

#[derive(Deserialize)]
struct RegexRequest {
    id: String,
    pattern_base64: String,
    input_base64: String,
}

#[test]
fn regex_corpus_matches_the_unanchored_path_when_eligible() {
    let mut compiled = BTreeMap::new();
    let mut eligible_inputs = 0_usize;
    for line in include_str!("../../../../../testdata/regex-corpus/requests-v1.jsonl").lines() {
        let request: RegexRequest = serde_json::from_str(line).unwrap();
        let Ok(pattern) =
            String::from_utf8(BASE64_STANDARD.decode(request.pattern_base64).unwrap())
        else {
            continue;
        };
        let input = BASE64_STANDARD.decode(request.input_base64).unwrap();
        let regex = compiled
            .entry(pattern.clone())
            .or_insert_with(|| GoRegex::compile(&pattern).ok());
        let Some(regex) = regex else { continue };
        if regex.literal_anchor().is_some() && input.is_ascii() {
            assert_every_candidate_matches(regex, &input, &request.id);
            eligible_inputs += 1;
        }
    }
    // Pinned so a shape-analysis change that silently stops exercising this
    // corpus fails here instead of passing vacuously.
    assert!(
        eligible_inputs >= 20,
        "only {eligible_inputs} eligible inputs"
    );
}

#[test]
fn non_ascii_haystacks_are_served_without_fold_characters() {
    let regex = compile(r"(?i)[\w.-]{0,50}?(?:key)=x");
    assert!(regex.literal_anchor().unwrap().non_ascii_haystacks);
    assert!(!regex.literal_anchored_candidates(b"key=x").is_empty());
    // Valid UTF-8 without U+017F and U+212A is served.
    for haystack in ["\u{e9} key=x", "key=x \u{20ac}", "\u{e9}key=x"] {
        let found = regex.literal_anchored_candidates(haystack.as_bytes());
        assert!(!found.is_empty(), "{haystack:?}");
        assert_every_candidate_matches(&regex, haystack.as_bytes(), "served");
    }
    // A fold character or an invalid byte leaves the full search.
    for haystack in [
        "\u{212A}ey=x".as_bytes(),
        "\u{17f}key=x".as_bytes(),
        b"key=x\xff",
    ] {
        assert!(regex.literal_anchored_candidates(haystack).is_empty());
    }
    // A leading class with another non-ASCII member serves only ASCII.
    let wide = compile(r"(?i)[a-z\x{e9}]{0,5}?(?:key)=x");
    assert!(!wide.literal_anchor().unwrap().non_ascii_haystacks);
    assert!(
        wide.literal_anchored_candidates("\u{e9}key=x".as_bytes())
            .is_empty()
    );
    assert!(!wide.literal_anchored_candidates(b"key=x").is_empty());
}

#[test]
fn exhaustive_non_ascii_pieces_match_the_unanchored_path() {
    // Tails that can consume multi-byte characters, so the UTF-8 bounds and
    // the run of non-ASCII bytes are reached.
    let pieces: [&str; 6] = ["a", "b", "=", ";", "\u{e9}", "\u{20ac}"];
    for pattern in [
        r"(?i)[ab]{0,2}?(?:ab)=([^;]{1,2})(?:;|$)",
        r"(?i)[ab]{0,2}?(?:ab)[^;]*;",
        r"(?i)[ab]{0,2}?(?:ab)[^;]{0,2}=",
        r"(?i)[ab]{0,1}?(?:ab)\b=?",
    ] {
        let regex = compile(pattern);
        assert!(
            regex.literal_anchor().unwrap().non_ascii_haystacks,
            "{pattern}"
        );
        let mut served = 0_usize;
        let mut visit = |input: &[u8]| {
            if !input.is_ascii() && !regex.literal_anchored_candidates(input).is_empty() {
                served += 1;
            }
            assert_every_candidate_matches(&regex, input, "non-ASCII pieces");
        };
        for_each_piece_string(&pieces, 6, &mut Vec::new(), &mut visit);
        assert!(served > 1_000, "{pattern}: {served}");
    }
}

fn for_each_piece_string(
    pieces: &[&str],
    maximum_pieces: usize,
    current: &mut Vec<u8>,
    visit: &mut impl FnMut(&[u8]),
) {
    fn walk(pieces: &[&str], left: usize, current: &mut Vec<u8>, visit: &mut impl FnMut(&[u8])) {
        visit(current);
        if left == 0 {
            return;
        }
        for piece in pieces {
            let length = current.len();
            current.extend_from_slice(piece.as_bytes());
            walk(pieces, left - 1, current, visit);
            current.truncate(length);
        }
    }
    walk(pieces, maximum_pieces, current, visit);
}

#[test]
fn folded_non_ascii_variants_still_match_on_the_unanchored_path() {
    // U+212A folds to k and U+017F to s, so an ordinary search matches inputs
    // where no ASCII keyword occurs. Such inputs never reach the anchored
    // path.
    let regex = compile(r"(?i)[\w.-]{0,50}?(?:key|ſk)=x");
    assert!(!regex.find_all("\u{212A}ey=x".as_bytes()).is_empty());
    assert!(!"\u{212A}ey=x".is_ascii());
}

#[test]
fn budget_rejects_dense_occurrences_for_finite_tails() {
    let regex = compile(r"(?i)[a-z]{0,50}?(?:key)x");
    let shape = regex.literal_anchor().unwrap();
    let haystack = "key".repeat(200);
    let normalized = NormalizedHaystack::new(haystack.as_bytes());
    let occurrences: Vec<usize> = (0..200).map(|index| index * 3).collect();
    assert!(
        regex
            .find_all_literal_anchored(&normalized, shape.candidates().len() - 1, &occurrences)
            .is_none()
    );
    // The fallback is still exact: the unbudgeted path must agree with it.
    assert_eq!(
        regex.literal_anchored_candidates(haystack.as_bytes()),
        vec![regex.find_all(haystack.as_bytes()); shape.candidates().len()]
    );
}

#[test]
fn budget_admits_sparse_occurrences_and_finds_matches() {
    let regex = compile(r"(?i)[a-z]{0,8}?(?:key)=x");
    let shape = regex.literal_anchor().unwrap();
    let candidate = shape.candidates().len() - 1;
    let mut haystack = vec![b'.'; 4096];
    haystack[1000..1005].copy_from_slice(b"key=x");
    haystack[3000..3005].copy_from_slice(b"key=x");
    let normalized = NormalizedHaystack::new(&haystack);
    let found = regex
        .find_all_literal_anchored(&normalized, candidate, &[1000, 3000])
        .unwrap();
    assert_eq!(found, regex.find_all(&haystack));
    assert_eq!(
        found,
        [
            ByteSpan {
                start: 1000,
                end: 1005
            },
            ByteSpan {
                start: 3000,
                end: 3005
            }
        ]
    );
}

#[test]
fn budget_abandons_attempts_that_stay_alive_through_an_unbounded_tail() {
    // With an unbounded tail, no attempt can stop early on this input, so the
    // total scan would be quadratic if only occurrence density were checked.
    let regex = compile(r"(?i)[a-z]{0,8}?(?:key)[a-z=]*;");
    let shape = regex.literal_anchor().unwrap();
    let candidate = shape.candidates().len() - 1;
    let length = 1 << 16;
    let spacing = (ATTEMPT_COST_FLOOR + 8 + 3) * 2;
    let mut haystack = vec![b'a'; length];
    let occurrences: Vec<usize> = (0..length / spacing).map(|index| index * spacing).collect();
    for &occurrence in &occurrences {
        haystack[occurrence..occurrence + 3].copy_from_slice(b"key");
    }
    let normalized = NormalizedHaystack::new(&haystack);
    assert!(
        regex
            .find_all_literal_anchored(&normalized, candidate, &occurrences)
            .is_none()
    );
    // The resumed search keeps the matches found before the budget ran out
    // and finds the rest with the unanchored search.
    assert_resumed_matches(&regex, &normalized, &[(candidate, &occurrences)]);
    // Stops at the first byte the tail cannot consume, so the same occurrences
    // become affordable when runs are short.
    for offset in (32..length).step_by(64) {
        haystack[offset] = b' ';
    }
    for &occurrence in &occurrences {
        haystack[occurrence..occurrence + 3].copy_from_slice(b"key");
    }
    let normalized = NormalizedHaystack::new(&haystack);
    let affordable = regex
        .find_all_literal_anchored(&normalized, candidate, &occurrences)
        .unwrap();
    assert_eq!(affordable, regex.find_all(&haystack));
}

#[test]
fn the_budget_never_changes_results_only_the_path() {
    // Any input accepted by the budget must equal the unanchored enumeration.
    let regex = compile(r"(?i)[a-z]{0,4}?(?:key)=?[a-z]{0,3}");
    let shape = regex.literal_anchor().unwrap();
    let candidate = shape.candidates().len() - 1;
    let mut haystack = b"zzkey=abc ".repeat(40);
    haystack.extend_from_slice(&[b' '; 8192]);
    let occurrences: Vec<usize> = (0..40).map(|index| index * 10 + 2).collect();
    let normalized = NormalizedHaystack::new(&haystack);
    let found = regex
        .find_all_literal_anchored(&normalized, candidate, &occurrences)
        .unwrap();
    assert_eq!(found, regex.find_all(&haystack));
    assert_eq!(found.len(), 40);
}

#[test]
fn seeded_adversarial_synthetic_expressions_match_the_unanchored_path() {
    let patterns = [
        r#"(?i)[a-z0-9.-]{0,6}?(?:key|ke|token)(?:[ \t\w.-]{0,4})[\s'"]{0,2}(?:=|:|=>)[\x60'"\s=]{0,2}([a-z0-9]{4})(?:[\x60'"\s;]|\\[nr]|$)"#,
        r#"(?i)[a-z0-9.-]{0,6}(?:key|ke|token)(?:[ \t\w.-]{0,4})[\s'"]{0,2}(?:=|:|=>)[\x60'"\s=]{0,2}([a-z0-9]{4})(?:[\x60'"\s;]|\\[nr]|$)"#,
        r"[a-zA-Z0-9.-]{0,3}?(?i:[a-z0-9.-]{0,3}?(?:key|token)[ ]{0,2})(?:=|:)([a-f0-9]{4})(?:;|$)",
        r#"(?i)[a-z0-9.-]{0,6}?(?:key|token)(?:\s*=\s*)([a-z0-9+/]{4,}={0,3})(?:[\x60'"\s;]|$)"#,
        r"(?i)[a-z0-9.-]{0,6}?(?:key)\b(?:=)([a-z]{2})\b",
        r"(?im)[a-z0-9.-]{0,6}?(?:key|token)=([a-z]{2})$",
    ];
    let alphabet: &[u8] = b"keyKEYtoknaz09.-_ \t\n\r'\"`=:;,\\+/";
    let mut state = 0x5eed_0001_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state & 0xffff_ffff).unwrap()
    };
    for pattern in patterns {
        let regex = compile(pattern);
        assert!(
            regex.literal_anchor().is_some(),
            "{pattern} must be eligible"
        );
        for iteration in 0..4_000 {
            let length = next() % 96;
            let haystack = (0..length)
                .map(|_| alphabet[next() % alphabet.len()])
                .collect::<Vec<_>>();
            assert_every_candidate_matches(&regex, &haystack, &format!("seeded/{iteration}"));
        }
    }
}

#[test]
fn bounded_leading_parts_offer_their_literals() {
    let shape_of = |pattern: &str| {
        let regex = compile(pattern);
        let shape = regex.literal_anchor().expect(pattern);
        assert!(shape.has_bounded_leading(), "{pattern}");
        let first = (0_u8..0x80)
            .filter(|byte| shape.leading_contains(*byte))
            .collect::<Vec<_>>();
        (shape.max_leading(), first, literals(&regex))
    };
    let set = |literals: &[&str]| {
        vec![
            literals
                .iter()
                .map(|literal| literal.as_bytes().to_vec())
                .collect::<Vec<_>>(),
        ]
    };
    // Look-around or one byte, then a literal. An unbounded branch gives its
    // prefix, and the cross product stops at the unbounded repetition.
    assert_eq!(
        shape_of(r"(?:^|[;=]|\b)(?:host|data[\t ]+source)=x"),
        (1, b";=".to_vec(), set(&["data\t", "data ", "host"]))
    );
    // Literals extend over the following finite children.
    assert_eq!(
        shape_of(r"(?:^|;)(?:ab|cd)=x\s*;"),
        (1, b";".to_vec(), set(&["ab=x", "cd=x"]))
    );
    // Branches with leading parts of different lengths. A repetition with a
    // minimum adds its first byte.
    assert_eq!(
        shape_of(r"(?:(?:^|;)host=|\bjdbc:[ab]+:)[a-z]{0,5};"),
        (1, b";".to_vec(), set(&["host=", "jdbc:a", "jdbc:b"]))
    );
    // A leading part of up to two bytes.
    assert_eq!(
        shape_of(r"(?:[;=]{1,2}|\b)(?:abc)[0-9]"),
        (
            2,
            b";=".to_vec(),
            set(&[
                "abc0", "abc1", "abc2", "abc3", "abc4", "abc5", "abc6", "abc7", "abc8", "abc9"
            ])
        )
    );
}

#[test]
fn bounded_leading_parts_reject_ineligible_shapes() {
    for pattern in [
        // A match that starts with its literal: the regex engine finds it.
        r"\bhost=x",
        r"(?:^|\b)host=x",
        r"(?:;|==)?(?:abc)[0-9]",
        // More than four bytes before the literal.
        r"(?:^|[;=]{1,5})host=x",
        // A literal shorter than three bytes.
        r"(?:^|;)(?:ab|cd)\s*=",
        // An unbounded repetition of more than one position.
        r"(?:^|;)host(?:ab)*=",
        // A branch without a literal.
        r"(?:(?:^|;)host|;[a-z]+)=",
        // An optional literal.
        r"(?:^|;)(?:host)?=",
    ] {
        assert!(
            compile(pattern).literal_anchor().is_none(),
            "expected rejection of {pattern}"
        );
    }
}

#[test]
fn exhaustive_bounded_leading_parts_match_the_unanchored_path() {
    for (pattern, alphabet, maximum_length) in [
        // The connection rule shape: look-around or one byte, then a literal.
        (
            r"(?:^|[;=]|\b)(?:aba|baa)[ ]*=([ab]{1,2})(?:;|$)",
            &b"ab;= "[..],
            8,
        ),
        // Two branches, one with a leading byte and one without.
        (r"(?:(?:^|;|\b)(?:ab)=|\bba:)[ab]{0,2};", b"ab;=:", 7),
        // A lazy optional group after the literal.
        (r"(?:^|;)(?:ab)=(?:[ab]{0,2}?;)??b", b"ab;=", 8),
        // An unbounded run between two literals.
        (r"(?:^|;)(?:aba)[ ]*;[ ]*b", b"ab; ", 8),
        // A leading part of up to two bytes.
        (r"(?:[;=]{1,2}|\b)(?:aba)[ab]?", b"ab;=", 8),
        // Multi-line anchors before the literal.
        (r"(?m)(?:^|[ ;])(?:ab)=a", b"ab =;\n", 7),
        // Case-insensitive literal with a byte class.
        (r"(?i)(?:^|[;=])(?:ab)[ab]", b"aAbB;=", 6),
        // Adjacent matches.
        (r"(?:^|;)aba", b"ab;", 9),
    ] {
        let regex = compile(pattern);
        assert!(
            regex
                .literal_anchor()
                .is_some_and(LiteralAnchorShape::has_bounded_leading),
            "{pattern} must have a bounded leading part"
        );
        let mut haystack = Vec::new();
        for_each_string(alphabet, maximum_length, &mut haystack, &mut |input| {
            assert_every_candidate_matches(&regex, input, "exhaustive bounded");
        });
    }
}

#[test]
fn exhaustive_non_ascii_pieces_match_bounded_leading_parts() {
    let pieces: [&str; 6] = ["abc", "c", "=", ";", "\u{e9}", "\u{20ac}"];
    for pattern in [
        r"(?:^|[;=]|\b)(?:abc)=([^;]{1,2})(?:;|$)",
        r"(?:^|;)(?:abc)[^;]*;",
    ] {
        let regex = compile(pattern);
        let shape = regex.literal_anchor().unwrap();
        assert!(shape.has_bounded_leading(), "{pattern}");
        assert!(shape.non_ascii_haystacks, "{pattern}");
        let mut served = 0_usize;
        let mut visit = |input: &[u8]| {
            if !input.is_ascii() && !regex.literal_anchored_candidates(input).is_empty() {
                served += 1;
            }
            assert_every_candidate_matches(&regex, input, "non-ASCII bounded");
        };
        for_each_piece_string(&pieces, 6, &mut Vec::new(), &mut visit);
        assert!(served > 1_000, "{pattern}: {served}");
    }
    // A leading byte that can be non-ASCII serves only ASCII haystacks.
    let wide = compile(r"(?:^|[;\x{e9}])(?:abc)=");
    let shape = wide.literal_anchor().unwrap();
    assert!(shape.has_bounded_leading());
    assert!(!shape.non_ascii_haystacks);
    assert!(
        wide.literal_anchored_candidates("\u{e9}abc=".as_bytes())
            .is_empty()
    );
    assert_every_candidate_matches(&wide, b";abc=", "ASCII bounded");
}

#[test]
fn bounded_budget_abandons_attempts_through_long_runs() {
    // Each attempt can run through the spaces, so its charge covers them, and
    // dense occurrences before runs exceed the allowance.
    let regex = compile(r"(?:^|;)(?:abc)[ ]*=[ ]*x");
    let shape = regex.literal_anchor().unwrap();
    assert!(shape.has_bounded_leading());
    let unit = [b";abc".as_slice(), &[b' '; 50]].concat();
    let haystack = unit.repeat(64);
    let occurrences = (0..64)
        .map(|index| index * unit.len() + 1)
        .collect::<Vec<_>>();
    let normalized = NormalizedHaystack::new(&haystack);
    assert!(
        regex
            .find_all_literal_anchored(&normalized, 0, &occurrences)
            .is_none()
    );
    assert_resumed_matches(&regex, &normalized, &[(0, &occurrences)]);
    // Short runs keep the charges small, and the matches are the same.
    let unit = [b";abc = x".as_slice(), &[b'.'; 300]].concat();
    let haystack = unit.repeat(64);
    let occurrences = (0..64)
        .map(|index| index * unit.len() + 1)
        .collect::<Vec<_>>();
    let normalized = NormalizedHaystack::new(&haystack);
    let found = regex
        .find_all_literal_anchored(&normalized, 0, &occurrences)
        .unwrap();
    assert_eq!(found.len(), 64);
    assert_eq!(found, regex.find_all(&haystack));
    // The unbudgeted path agrees on both inputs.
    for haystack in [
        [b";abc".as_slice(), &[b' '; 50]].concat().repeat(64),
        haystack,
    ] {
        assert_every_candidate_matches(&regex, &haystack, "bounded budget");
    }
}

/// Asserts that the resumed anchored search finds what the full search does,
/// and counts each of those spans once.
#[track_caller]
fn assert_resumed_matches(
    regex: &GoRegex,
    normalized: &NormalizedHaystack<'_>,
    plans: &[(usize, &[usize])],
) {
    let (found, collected) = regex.find_all_literal_anchored_resumed(normalized, plans, None);
    let found = found.expect("the attempts are affordable at the start");
    assert_eq!(found, regex.find_all_normalized(normalized, None));
    assert_eq!(collected, found.len());
}

#[test]
fn resumed_search_keeps_the_matches_before_the_budget_runs_out() {
    // Cheap attempts at the start find matches; later ones run through long
    // runs of the tail and exhaust the budget. The resumed search must find
    // the same matches as the full search, in order, each once.
    let regex = compile(r"(?i)[a-z]{0,8}?(?:key)[a-z=]*;");
    let shape = regex.literal_anchor().unwrap();
    let candidate = shape.candidates().len() - 1;
    let mut haystack = Vec::new();
    let mut occurrences = Vec::new();
    for _ in 0..40 {
        occurrences.push(haystack.len());
        haystack.extend_from_slice(b"key=a;");
        haystack.extend_from_slice(&[b'.'; 44]);
    }
    // Each of these attempts can run through the letters to the dot that
    // ends its segment and then fails. The smallest charges fit the
    // allowance, the actual ones do not.
    for _ in 0..5 {
        for _ in 0..50 {
            occurrences.push(haystack.len());
            haystack.extend_from_slice(b"key");
            haystack.extend_from_slice(&[b'a'; 27]);
        }
        haystack.push(b'.');
    }
    haystack.extend_from_slice(b";xkey=b;");
    occurrences.push(haystack.len() - 6);
    let normalized = NormalizedHaystack::new(&haystack);
    assert!(
        regex
            .find_all_literal_anchored(&normalized, candidate, &occurrences)
            .is_none(),
        "the budget must run out"
    );
    let full = regex.find_all(&haystack);
    assert_eq!(full.len(), 41);
    assert_resumed_matches(&regex, &normalized, &[(candidate, &occurrences)]);
}

#[test]
fn attempt_reach_matches_a_direct_count() {
    // The reach of an attempt, computed with amortized chunked scans, must
    // equal a direct count from its start on every kind of tail bound.
    let mut rng = Xorshift(0x7eac_4001);
    let alphabet = b"ab ;=\t\n";
    // Spread windows whose run has at most two members count by comparison.
    let mut by_members = [0_usize; 2];
    for iteration in 0..3_000 {
        let length = rng.below(300);
        let bytes = (0..length)
            .map(|_| alphabet[rng.below(alphabet.len())])
            .collect::<Vec<_>>();
        let mut run: ByteSet = [false; 256];
        for &byte in alphabet {
            run[usize::from(byte)] = rng.below(3) == 0;
        }
        let spread = rng.below(2) == 0;
        if spread {
            by_members[usize::from(pair_members(&run).is_some())] += 1;
        }
        let outside = rng.below(40);
        let fixed_span = rng.below(20);
        let after_run = rng.below(4);
        let mut reach = Reach {
            bytes: &bytes,
            run: Some(&run),
            after_run: if spread { 0 } else { after_run },
            fixed_span: if spread { 0 } else { fixed_span },
            run_end: 0,
            spread: spread.then(|| SpreadWindow {
                outside,
                members: pair_members(&run),
                empty_run: run.iter().all(|member| !member),
                start: 0,
                counted: 0,
            }),
        };
        let mut start = 0;
        while start < length {
            let expected = if spread {
                let mut end = start;
                let mut counted = 0;
                while counted <= outside && end < length {
                    counted += usize::from(!run[usize::from(bytes[end])]);
                    end += 1;
                }
                end - start
            } else {
                let mut end = start + fixed_span;
                while end < length && run[usize::from(bytes[end])] {
                    end += 1;
                }
                end - start + after_run
            };
            assert_eq!(
                reach.bytes_from(start),
                expected,
                "iteration {iteration}, start {start}"
            );
            start += 1 + rng.below(12);
        }
    }
    assert!(
        by_members.iter().all(|count| *count > 300),
        "{by_members:?}"
    );
}

/// A small deterministic generator for the random tests below.
struct Xorshift(u64);

impl Xorshift {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(limit).unwrap()).unwrap()
    }

    fn pick<'a>(&mut self, options: &[&'a str]) -> &'a str {
        options[self.below(options.len())]
    }
}

/// Random expressions with a bounded leading part. The parts cover
/// look-around leads, leads of up to four bytes, leads that can consume
/// literal bytes, flags, captures, lazy and unbounded tails, and alternations
/// of two or three branches. Only eligible expressions are returned.
fn random_bounded_expressions(rng: &mut Xorshift, draws: usize) -> Vec<GoRegex> {
    let flags = [
        "", "", "(?i)", "(?m)", "(?s)", "(?U)", "(?im)", "(?is)", "(?Um)",
    ];
    let leads = [
        r"(?:^|[;=]|\b)",
        r"(?:^|;)",
        r"(?m:^|[ ;])",
        r"(?:\b|;)",
        r"(?:\B|=)",
        r"(?:$|;)",
        r"(?:^|a)",
        r"(?:^|[ab])",
        r"(?:[;=]{1,2}|\b)",
        r"(?:^|;)[ ]?[=]?",
        r"[;]?\b",
        r"(?:^|(?:;|==))",
        r"(?:\b|[ab]{1,4})",
        r"(?:\B|[ab;]{2,4})",
        r"(?i:(?:^|[a;]))",
        r"(?i:(?:\b|[ks]))",
        r"(?:^|\x{e9})",
        r"(?:^|\s)",
        r"(?:^|[^a-z])",
        r"(?:^|;|\b)(?:a)?",
        r"(?:\b|[ab]{1,2})(?:\B|;)",
        r"(?:^|(;))",
        r"(?:\b|;)??",
        r"(?:^|.)",
        r"(?:^|a|ab|aba)",
        r"(?:\b|;)(?:\b|=)(?:\b| )",
    ];
    let literals = [
        r"(?:aba|bab)",
        r"(?:aab|abaa)",
        r"(?:aba|abab)",
        r"(?i:ab[ab])",
        r"(?:ab(?:a|ba))",
        r"(a[ab]a)",
        r"(?:a{3,4})",
        r"(?:ab=)",
        r"(?:a;a|a a)",
        r"(?:aba)+",
        r"(?:baa|aab|aba)",
        r"(?:AAB|bba)",
        r"(?i:(?:ask|kas))",
        r"(?:abab|ba(?:b|ba))",
    ];
    let tails = [
        "",
        r"[ab]{0,2}",
        r"=?[ab]*;",
        r"(?:;|$)",
        r"\b",
        r"[ ]*=([ab]{1,2})",
        r"(a)?b",
        r"[ab]??",
        r"(?:a|ab)",
        r"(?:ab|a)",
        r"[^;]*",
        r".*",
        r"[ab]+",
        r"\B",
        r"[ab]*?;",
        r"(?:a|b)*",
        r"(?:[ab]{0,3}(?:;|\b))",
    ];
    let mut expressions = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..draws {
        let branch = |rng: &mut Xorshift| {
            format!(
                "{}{}{}",
                rng.pick(&leads),
                rng.pick(&literals),
                rng.pick(&tails)
            )
        };
        let body = match rng.below(6) {
            0 => format!("(?:{}|{})", branch(rng), branch(rng)),
            1 => format!("(?:{}|{}|{})", branch(rng), branch(rng), branch(rng)),
            2 => format!("({})", branch(rng)),
            _ => branch(rng),
        };
        let pattern = format!("{}{body}", rng.pick(&flags));
        if !seen.insert(pattern.clone()) {
            continue;
        }
        let Ok(regex) = GoRegex::compile(&pattern) else {
            continue;
        };
        if regex
            .literal_anchor()
            .is_some_and(LiteralAnchorShape::has_bounded_leading)
        {
            expressions.push(regex);
        }
    }
    expressions
}

/// Compares the budgeted anchored path, given every occurrence as the
/// keyword pass records it, with the full search. Returns whether the
/// budget admitted the attempts.
fn assert_budgeted_path_matches(regex: &GoRegex, haystack: &[u8], label: &str) -> bool {
    let shape = regex.literal_anchor().unwrap();
    // The keyword pass records occurrences only on these haystacks.
    let served = haystack.is_ascii()
        || (shape.non_ascii_haystacks
            && std::str::from_utf8(haystack)
                .is_ok_and(|text| !text.contains(['\u{17f}', '\u{212a}'])));
    if !served {
        return false;
    }
    let lowered = haystack.to_ascii_lowercase();
    let normalized = NormalizedHaystack::new(haystack);
    let mut admitted = false;
    let choices = shape
        .branches()
        .iter()
        .map(|branch| branch.candidates().len())
        .max()
        .unwrap();
    for choice in 0..choices {
        let occurrences = shape
            .branches()
            .iter()
            .map(|branch| {
                let candidate = choice.min(branch.candidates().len() - 1);
                let literals = branch.candidates()[candidate].literals();
                (candidate, super::naive_occurrences(&lowered, literals))
            })
            .collect::<Vec<_>>();
        let plans = occurrences
            .iter()
            .map(|(candidate, found)| (*candidate, found.as_slice()))
            .collect::<Vec<_>>();
        if let (Some(resumed), _) =
            regex.find_all_literal_anchored_resumed(&normalized, &plans, None)
        {
            assert_eq!(
                resumed,
                regex.find_all(haystack),
                "{label}: resumed path for {:?} on {:?}",
                regex.source(),
                String::from_utf8_lossy(haystack)
            );
        }
        if let Some(found) = regex
            .find_all_literal_anchored_counted(&normalized, &plans, None)
            .0
        {
            admitted = true;
            assert_eq!(
                found,
                regex.find_all(haystack),
                "{label}: budgeted path for {:?} on {:?}",
                regex.source(),
                String::from_utf8_lossy(haystack)
            );
        }
    }
    admitted
}

#[test]
fn random_bounded_expressions_match_the_unanchored_path() {
    let mut rng = Xorshift(0x0c21_7105_5eed_0001);
    let expressions = random_bounded_expressions(&mut rng, 2_400);
    assert!(
        expressions.len() > 1_500,
        "only {} eligible expressions",
        expressions.len()
    );
    // Short haystacks, with non-ASCII characters and the two characters
    // that case-insensitive matching pairs with ASCII letters.
    let alphabet = [
        "a", "b", "a", "b", ";", "=", " ", "\n", "A", "B", "k", "s", "\u{e9}", "\u{20ac}",
        "\u{212a}", "\u{17f}",
    ];
    let mut admitted = 0_usize;
    for regex in &expressions {
        for _ in 0..80 {
            let length = rng.below(24);
            let haystack = (0..length)
                .map(|_| rng.pick(&alphabet))
                .collect::<String>()
                .into_bytes();
            assert_every_candidate_matches(regex, &haystack, "random short");
            admitted += usize::from(assert_budgeted_path_matches(
                regex,
                &haystack,
                "random short",
            ));
        }
    }
    assert!(admitted > 30_000, "only {admitted} budgeted runs completed");
}

#[test]
fn random_bounded_expressions_match_on_long_haystacks() {
    let mut rng = Xorshift(0x1357_9bdf_5eed_0002);
    let expressions = random_bounded_expressions(&mut rng, 1_500);
    assert!(
        expressions.len() > 900,
        "only {} eligible expressions",
        expressions.len()
    );
    // Literal pieces between runs of filler, so that occurrences are sparse
    // enough for the budget and attempts meet runs, line breaks and the end.
    let pieces = [
        "aba", "bab", "aab", "abab", "ask", "kas", "a;a", "a a", ";", "=", " = ", "\n", "ab=",
        "\u{e9}", "\u{20ac}", "AbA", "\u{212a}",
    ];
    let fillers = [".", "x", " ", "\n", "-"];
    let mut admitted = 0_usize;
    for regex in &expressions {
        for _ in 0..24 {
            let filler = rng.pick(&fillers);
            let mut haystack = String::new();
            for _ in 0..rng.below(8) {
                haystack.push_str(&filler.repeat(rng.below(160)));
                for _ in 0..=rng.below(4) {
                    haystack.push_str(rng.pick(&pieces));
                }
            }
            haystack.push_str(&filler.repeat(rng.below(160)));
            assert_every_candidate_matches(regex, haystack.as_bytes(), "random long");
            admitted += usize::from(assert_budgeted_path_matches(
                regex,
                haystack.as_bytes(),
                "random long",
            ));
        }
    }
    assert!(admitted > 10_000, "only {admitted} budgeted runs completed");
}

/// Describes each branch of a shape: whether its leading part is bounded,
/// `N`, and the literals of its longest choice.
fn branch_summary(regex: &GoRegex) -> Vec<(bool, usize, Vec<Vec<u8>>)> {
    regex
        .literal_anchor()
        .map(|shape| {
            shape
                .branches()
                .iter()
                .map(|branch| {
                    let literals = branch.candidates().last().unwrap().literals();
                    (
                        branch.has_bounded_leading(),
                        branch.max_leading(),
                        literals.iter().map(|literal| literal.to_vec()).collect(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn owned(literals: &[&str]) -> Vec<Vec<u8>> {
    literals
        .iter()
        .map(|literal| literal.as_bytes().to_vec())
        .collect()
}

#[test]
fn alternations_anchor_each_branch() {
    // The shape of `atlassian-api-token`: a keyword template, or a token
    // after a word boundary.
    assert_eq!(
        branch_summary(&compile(
            r"(?i)[\w.-]{0,5}?(?:key|tok)=([a-z]{2})|\b(abc[a-z]{3})"
        )),
        [
            (false, 5, owned(&["key=", "tok="])),
            // The literals run on into the class after `abc`.
            (
                true,
                0,
                (b'a'..=b'z')
                    .map(|byte| vec![b'a', b'b', b'c', byte])
                    .collect()
            ),
        ]
    );
    // A group alternation after look-around: each branch keeps `\b`. Together
    // the branches have 65 literals, one more than a single bounded leading
    // part may hold.
    assert_eq!(
        branch_summary(&compile(r"\b(?:;?[ab]{6}|;?ccc)d")),
        [
            (true, 1, {
                let mut all = Vec::new();
                for bits in 0_u8..64 {
                    all.push(
                        (0..6)
                            .map(|bit| {
                                if bits >> (5 - bit) & 1 == 0 {
                                    b'a'
                                } else {
                                    b'b'
                                }
                            })
                            .chain(*b"d")
                            .collect(),
                    );
                }
                all
            }),
            // `;?` has a finite language, so it joins the literals.
            (true, 0, owned(&[";cccd", "cccd"])),
        ]
    );
    // A group alternation at the start, with the remainder after it. The
    // optional `[ab]` joins the literals of the longest choices.
    assert_eq!(
        branch_summary(&compile(r"(?:[ab]{0,2}?ba|(?:^|;)aab)[ab]?")),
        [
            (false, 2, owned(&["ba", "baa", "bab"])),
            (true, 1, owned(&["aab", "aaba", "aabb"]))
        ]
    );
    // A capture around the alternation.
    assert_eq!(
        branch_summary(&compile(r"([ab]{0,2}?ba|(?:^|;)aab)[ab]?")),
        [
            (false, 2, owned(&["ba", "baa", "bab"])),
            (true, 1, owned(&["aab", "aaba", "aabb"]))
        ]
    );
    // When one bounded leading part covers every branch, the shape is not
    // an alternation.
    assert_eq!(
        branch_summary(&compile(r"\b((?:^|;)host=|server=)x")),
        [(true, 1, owned(&["host=", "server="]))]
    );
}

#[test]
fn alternations_reject_ineligible_branches() {
    for pattern in [
        // Every branch starts with its literal: the regex engine finds it.
        r"\b(?:abc|def)x",
        r"abc[a-z]|\bdef[a-z]",
        // A branch without a literal.
        r"(?i)[\w.-]{0,5}?(?:key)=x|[a-z]+",
        // A branch literal shorter than three bytes.
        r"(?i)[\w.-]{0,5}?(?:key)=x|\bab\b",
        // A branch with look-around before its leading class.
        r"(?i)[\w.-]{0,5}?(?:key)=x|\b[a-z]{0,5}?(?:tok)=x",
        // Something other than look-around before the group.
        r"x(?:[a-z]{0,5}?key|abc)",
        // More than eight branches.
        r"[a-z]{0,5}?key|\babc|\babd|\babe|\babf|\babg|\babh|\babi|\babj",
    ] {
        assert!(
            compile(pattern).literal_anchor().is_none(),
            "expected rejection of {pattern}"
        );
    }
}

#[test]
fn exhaustive_alternations_match_the_unanchored_path() {
    for (pattern, alphabet, maximum_length) in [
        // A template branch and a token branch that share bytes.
        (
            r"(?i)[ab]{0,2}?(?:ab)=([ab]{1,2})|\b(?:bab)[ab]?",
            &b"ab= "[..],
            8,
        ),
        // Both branches match at one start with different ends; the first
        // one has priority.
        (r"[ab]{0,1}?(?:ab)a|(?:aba)b?", b"ab", 9),
        // A template branch and a bounded branch before a shared remainder.
        (r"(?:[ab]{0,2}?ba|(?:^|;)aab)[ab]?", b"ab;", 8),
        // A lazy remainder after the alternation.
        (r"(?:[ab]{0,1}(?:aa)|(?:\b|;)bab)[ab]??;", b"ab;", 8),
        // Matches that can be adjacent.
        (r"[ab]{0,1}?(?:ab)|(?:;)?bba", b"ab;", 10),
        // A word boundary before each branch, whose literals together are
        // too many for one bounded leading part.
        (r"\b(?:;?[ab]{6}|;?ccc)d", b"abc;d", 7),
    ] {
        let regex = compile(pattern);
        assert!(
            regex
                .literal_anchor()
                .is_some_and(|shape| shape.branches().len() > 1),
            "{pattern} must be an anchored alternation"
        );
        let mut haystack = Vec::new();
        for_each_string(alphabet, maximum_length, &mut haystack, &mut |input| {
            assert_every_candidate_matches(&regex, input, "exhaustive alternation");
        });
    }
}

/// Random alternations whose branches are keyword templates or bounded
/// leading parts. Only eligible alternations are returned.
fn random_alternations(rng: &mut Xorshift, draws: usize) -> Vec<GoRegex> {
    let templates = [
        r"[ab]{0,2}?(?:ab)",
        r"[ab]{0,3}(?:aba|ab)",
        r"(?i:[ab]{0,2}?(?:bab))",
        r"[ab ]{0,1}?(?:ba)",
        r"[a-z]{0,4}?(?:aab|ask)",
    ];
    let bounded = [
        r"(?:^|;)aba",
        r"\bbab",
        r"(?:\b|[ab]{1,2})aab",
        r"(?:;|=)?(?:abb|bba)",
        r"(?i:(?:^|[ks])kas)",
        r"(?:\B|;)bab",
    ];
    let tails = [
        "",
        r"[ab]{0,2}",
        r"=?[ab]*;",
        r"(?:;|$)",
        r"\b",
        r"[ ]*=([ab]{1,2})",
        r"[ab]??",
        r"(?:a|ab)",
        r"[^;]*",
        r"[ab]+",
    ];
    let flags = ["", "", "(?i)", "(?m)", "(?U)"];
    let mut expressions = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..draws {
        let branch = |rng: &mut Xorshift| {
            let lead = if rng.below(2) == 0 {
                rng.pick(&templates)
            } else {
                rng.pick(&bounded)
            };
            format!("{lead}{}", rng.pick(&tails))
        };
        let body = match rng.below(4) {
            0 => format!("{}|{}|{}", branch(rng), branch(rng), branch(rng)),
            1 => format!("\\b(?:{}|{}){}", branch(rng), branch(rng), rng.pick(&tails)),
            2 => format!("(?:{}|{}){}", branch(rng), branch(rng), rng.pick(&tails)),
            _ => format!("{}|{}", branch(rng), branch(rng)),
        };
        let pattern = format!("{}{body}", rng.pick(&flags));
        if !seen.insert(pattern.clone()) {
            continue;
        }
        let Ok(regex) = GoRegex::compile(&pattern) else {
            continue;
        };
        if regex
            .literal_anchor()
            .is_some_and(|shape| shape.branches().len() > 1)
        {
            expressions.push(regex);
        }
    }
    expressions
}

#[test]
fn random_alternations_match_the_unanchored_path() {
    let mut rng = Xorshift(0x0a17_e2a7_5eed_0003);
    let expressions = random_alternations(&mut rng, 3_000);
    assert!(
        expressions.len() > 800,
        "only {} eligible alternations",
        expressions.len()
    );
    let alphabet = [
        "a", "b", "a", "b", ";", "=", " ", "\n", "A", "B", "k", "s", "\u{e9}", "\u{212a}",
    ];
    let pieces = [
        "aba", "bab", "aab", "ab=", "kas", "ask", "bba", ";", "=", " ", "\n", "\u{e9}",
    ];
    let mut admitted = 0_usize;
    for regex in &expressions {
        for _ in 0..40 {
            let length = rng.below(24);
            let haystack = (0..length)
                .map(|_| rng.pick(&alphabet))
                .collect::<String>()
                .into_bytes();
            assert_every_candidate_matches(regex, &haystack, "random alternation");
            admitted += usize::from(assert_budgeted_path_matches(
                regex,
                &haystack,
                "random alternation",
            ));
        }
        for _ in 0..8 {
            let mut haystack = String::new();
            for _ in 0..rng.below(6) {
                haystack.push_str(&".".repeat(rng.below(120)));
                for _ in 0..=rng.below(4) {
                    haystack.push_str(rng.pick(&pieces));
                }
            }
            assert_every_candidate_matches(regex, haystack.as_bytes(), "random long alternation");
            admitted += usize::from(assert_budgeted_path_matches(
                regex,
                haystack.as_bytes(),
                "random long alternation",
            ));
        }
    }
    assert!(admitted > 10_000, "only {admitted} budgeted runs completed");
}
