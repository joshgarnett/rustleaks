use std::collections::BTreeMap;
use std::path::PathBuf;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use serde::Deserialize;

use super::*;
use crate::config::ConfigLoader;
use crate::model::ByteText;
use crate::regex::LiteralAnchorShape;

const TEMPLATE_PREFIX: &str = r"(?i)[\w.-]{0,50}?";
const DOUBLE_PREFIX: &str = r"[\w.-]{0,50}?(?i:[\w.-]{0,50}?";
/// Template-shaped default rules that must stay on the full search.
///
/// The literal `new-york-times,` of `nytimes-access-token` is not a keyword,
/// and it is no required literal either: the case folds of `k` and `s` stop
/// that analysis.
const TEMPLATES_ON_THE_FULL_SEARCH: [&str; 1] = ["nytimes-access-token"];
/// Template-shaped default rules whose regex literal is absent from the
/// rule's keywords, for example `lob` against `test_`/`live_`. Each literal
/// is a required literal of its rule, so the keyword automaton also finds it.
const TEMPLATES_WITHOUT_KEYWORD_LITERALS: [&str; 6] = [
    "lob-api-key",
    "lob-pub-api-key",
    "new-relic-browser-api-token",
    "new-relic-insert-key",
    "new-relic-user-api-key",
    "typeform-api-token",
];

struct AnchoredRule<'a> {
    rule: &'a CompiledRule,
    regex: &'a GoRegex,
    anchor: &'a RuleLiteralAnchor,
}

fn default_engine() -> Engine {
    Engine::new(
        ConfigLoader::new()
            .with_default_config(crate::config::GITLEAKS_RULES)
            .load_default()
            .unwrap(),
    )
    .unwrap()
}

fn anchored_rules(engine: &Engine) -> Vec<AnchoredRule<'_>> {
    engine
        .config
        .rules
        .values()
        .zip(&engine.rule_literal_anchors)
        .filter_map(|(rule, anchor)| {
            Some(AnchoredRule {
                rule,
                regex: rule.regex_matcher.as_ref()?,
                anchor: anchor.as_ref()?,
            })
        })
        .collect()
}

fn without_anchors(engine: &Engine) -> Engine {
    let mut disabled = engine.clone();
    disabled
        .rule_literal_anchors
        .iter_mut()
        .for_each(|anchor| *anchor = None);
    disabled.recorded_patterns.clear();
    disabled
}

/// All occurrences from the production keyword automaton, without any limit.
fn automaton_occurrences(engine: &Engine, indexes: &[usize], lowered: &[u8]) -> Vec<usize> {
    let mut starts = engine
        .prefilter
        .as_ref()
        .unwrap()
        .find_overlapping_iter(lowered)
        .filter(|found| indexes.contains(&found.pattern().as_usize()))
        .map(|found| found.start())
        .collect::<Vec<_>>();
    starts.sort_unstable();
    starts.dedup();
    starts
}

/// The occurrences of each branch's patterns, from the production keyword
/// automaton without any limit.
fn branch_occurrences(
    engine: &Engine,
    anchor: &RuleLiteralAnchor,
    input: &[u8],
) -> Vec<Vec<usize>> {
    let lowered = input.to_ascii_lowercase();
    anchor
        .branches
        .iter()
        .map(|branch| automaton_occurrences(engine, &branch.pattern_indexes, &lowered))
        .collect()
}

/// Pairs each branch's planned candidate with its occurrences.
fn plans<'a>(anchor: &RuleLiteralAnchor, starts: &'a [Vec<usize>]) -> Vec<(usize, &'a [usize])> {
    anchor
        .branches
        .iter()
        .zip(starts)
        .map(|(branch, starts)| (branch.candidate, starts.as_slice()))
        .collect()
}

/// Runs the budgeted anchored search with the plan of `rule`.
fn budgeted(engine: &Engine, rule: &AnchoredRule<'_>, input: &[u8]) -> Option<Vec<ByteSpan>> {
    let starts = branch_occurrences(engine, rule.anchor, input);
    rule.regex
        .find_all_literal_anchored_counted(
            &NormalizedHaystack::new(input),
            &plans(rule.anchor, &starts),
            None,
        )
        .0
}

/// Runs the production anchored search, which resumes unanchored when the
/// budget runs out, with the plan of `rule`.
fn resumed(engine: &Engine, rule: &AnchoredRule<'_>, input: &[u8]) -> Option<Vec<ByteSpan>> {
    let starts = branch_occurrences(engine, rule.anchor, input);
    rule.regex
        .find_all_literal_anchored_resumed(
            &NormalizedHaystack::new(input),
            &plans(rule.anchor, &starts),
            None,
        )
        .0
}

/// Every pattern index that the plan of a rule reads.
fn plan_patterns(anchor: &RuleLiteralAnchor) -> Vec<usize> {
    let mut patterns = anchor
        .branches
        .iter()
        .flat_map(|branch| branch.pattern_indexes.iter().copied())
        .collect::<Vec<_>>();
    patterns.sort_unstable();
    patterns.dedup();
    patterns
}

/// Compares both enumeration paths and returns the number of matches.
fn assert_paths_agree(
    engine: &Engine,
    rule: &AnchoredRule<'_>,
    input: &[u8],
    label: &str,
) -> usize {
    if !input.is_ascii() {
        return 0;
    }
    let normalized = NormalizedHaystack::new(input);
    let expected = rule.regex.find_all_normalized(&normalized, None);
    let starts = branch_occurrences(engine, rule.anchor, input);
    assert_eq!(
        rule.regex
            .find_all_literal_anchored_unbudgeted(&normalized, &plans(rule.anchor, &starts))
            .unwrap(),
        expected,
        "{label}: anchored enumeration differs for {} on {:?}",
        rule.rule.id,
        String::from_utf8_lossy(input)
    );
    // A budgeted run may decline, but must never disagree when it completes.
    if let Some(budgeted) = budgeted(engine, rule, input) {
        assert_eq!(budgeted, expected, "{label}: budgeted result");
    }
    // The production path keeps the matches found before the budget runs
    // out and finds the rest unanchored; it must agree whenever it runs.
    if let Some(resumed) = resumed(engine, rule, input) {
        assert_eq!(resumed, expected, "{label}: resumed result");
    }
    assert_eq!(
        rule.regex.find_all(input),
        expected,
        "{label}: reference enumeration"
    );
    expected.len()
}

#[test]
fn default_config_eligibility_is_exactly_the_keyword_templates() {
    let engine = default_engine();
    let anchored = anchored_rules(&engine);
    let eligible = anchored
        .iter()
        .map(|rule| rule.rule.id.as_str())
        .collect::<Vec<_>>();
    let expected = engine
        .config
        .rules
        .values()
        .filter(|rule| {
            let source = rule.regex.as_deref().unwrap_or_default();
            (source.starts_with(TEMPLATE_PREFIX) || source.starts_with(DOUBLE_PREFIX))
                && !TEMPLATES_ON_THE_FULL_SEARCH.contains(&rule.id.as_str())
        })
        .map(|rule| rule.id.as_str())
        .collect::<Vec<_>>();
    // Derived from the rule source text and the reviewed list below, not from
    // the analysis under test.
    assert_eq!(eligible, expected);
    assert_eq!(eligible.len(), 100);
    for id in [
        "cisco-meraki-api-key",
        "cohere-api-token",
        "generic-api-key",
        "okta-access-token",
        "privateai-api-token",
        "sumologic-access-id",
    ]
    .into_iter()
    .chain(TEMPLATES_WITHOUT_KEYWORD_LITERALS)
    {
        assert!(eligible.contains(&id), "{id} must be eligible");
    }
    for (ordinal, id) in engine.config.rules.keys().enumerate() {
        let Some(plan) = &engine.rule_literal_anchors[ordinal] else {
            continue;
        };
        // A plan reads a pattern other than the rule's own keywords exactly
        // when the literal is not among them.
        let own = &engine.rule_keyword_indexes[ordinal];
        assert_eq!(
            plan_patterns(plan)
                .iter()
                .any(|pattern| !own.contains(pattern)),
            TEMPLATES_WITHOUT_KEYWORD_LITERALS.contains(&id.as_str()),
            "{id}"
        );
    }
    for id in [
        "azure-ad-client-secret",
        "hashicorp-tf-api-token",
        "maxmind-license-key",
        "sourcegraph-access-token",
    ]
    .into_iter()
    .chain(TEMPLATES_ON_THE_FULL_SEARCH)
    {
        assert!(!eligible.contains(&id), "{id} must stay on the full search");
    }
    // Every recorded pattern is consumed by a plan and no other is recorded.
    let mut consumed = vec![false; engine.prefilter_native.len()];
    for rule in &anchored {
        assert!(
            rule.anchor
                .branches
                .iter()
                .all(|branch| !branch.pattern_indexes.is_empty())
        );
        for pattern in plan_patterns(rule.anchor) {
            consumed[pattern] = true;
        }
    }
    assert_eq!(consumed, engine.recorded_patterns);
}

#[test]
fn a_literal_outside_the_keyword_automaton_is_ineligible() {
    let build = |literals: &str, keywords: &str| {
        let config = format!(
            r#"
[[rules]]
id = "probe"
regex = '''(?i)[\w.-]{{0,10}}?(?:{literals})\s*=([a-z]{{4}})'''
keywords = [{keywords}]
"#
        );
        Engine::new(ConfigLoader::new().load_toml(&config).unwrap()).unwrap()
    };
    // Literals shorter than three bytes are never required literals, and
    // `\s*` ends the literal, so only keywords can cover them.
    assert!(build("ab|cd", r#""ab""#).rule_literal_anchors[0].is_none());
    assert!(build("ab|cd", r#""ab", "cd""#).rule_literal_anchors[0].is_some());
    // An extra keyword that is not a literal cannot affect exactness.
    assert!(build("ab|cd", r#""ab", "cd", "fig""#).rule_literal_anchors[0].is_some());
    let keywordless = build("ab", "");
    assert!(keywordless.rule_literal_anchors[0].is_none());
    assert!(keywordless.recorded_patterns.is_empty());

    // `pear` is not a keyword, but every match holds `apple` or `pear`, so
    // that set is a required literal set and the automaton finds both.
    let required = build("apple|pear", r#""apple""#);
    let plan = required.rule_literal_anchors[0].as_ref().unwrap();
    assert_eq!(required.keyword_count, 1);
    assert_eq!(plan_patterns(plan), [0, 1]);
    assert_eq!(required.recorded_patterns, [true, true]);
    // A keywordless rule reads its required literal in the same way.
    let keywordless = build("apple", "");
    assert_eq!(keywordless.keyword_count, 0);
    assert_eq!(
        plan_patterns(keywordless.rule_literal_anchors[0].as_ref().unwrap()),
        [0]
    );
}

#[test]
fn occurrence_limits_saturate_and_inactive_passes_decline() {
    let mut occurrences = KeywordOccurrences::default();
    occurrences.begin_pass(None, 2);
    assert!(occurrences.rule_starts(&[0]).is_none());

    let length = ATTEMPT_COST_FLOOR * 3;
    occurrences.begin_pass(Some(length), 2);
    assert_eq!(
        occurrences.rule_starts(&[0, 1]).unwrap().as_ref(),
        &[] as &[usize]
    );
    for start in 0..4 {
        occurrences.record(0, start);
    }
    occurrences.record(1, 2);
    assert_eq!(occurrences.rule_starts(&[1]).unwrap().as_ref(), &[2]);
    occurrences.record(1, 9);
    assert_eq!(
        occurrences.rule_starts(&[0, 1]).unwrap().as_ref(),
        &[0, 1, 2, 3, 9]
    );
    occurrences.record(0, 4);
    assert!(occurrences.rule_starts(&[0]).is_none());
    assert!(occurrences.rule_starts(&[0, 1]).is_none());
    assert_eq!(occurrences.rule_starts(&[1]).unwrap().as_ref(), &[2, 9]);

    // A new pass clears saturation and earlier offsets.
    occurrences.begin_pass(Some(length), 2);
    assert_eq!(
        occurrences.rule_starts(&[0]).unwrap().as_ref(),
        &[] as &[usize]
    );
}

fn configured_keywords(engine: &Engine) -> Vec<String> {
    engine.config.keywords.iter().cloned().collect()
}

#[test]
fn default_keywords_build_a_full_dfa_with_bounded_memory() {
    let engine = default_engine();
    let prefilter = engine.prefilter.as_ref().unwrap();
    assert_eq!(prefilter.kind(), AhoCorasickKind::DFA);
    assert!(prefilter.memory_usage() < 1 << 20);
    assert!(keyword_dfa_is_bounded(&configured_keywords(&engine)));
}

#[test]
fn keyword_dfa_build_work_is_bounded_by_summed_prefix_lengths() {
    let single = |length: usize| keyword_dfa_is_bounded(&["a".repeat(length)]);
    // A keyword of n bytes has prefixes summing to n(n+1)/2 bytes:
    // 361 gives 65,341 and 362 gives 65,703, either side of 64 Ki.
    assert_eq!(KEYWORD_DFA_PREFIX_LIMIT, 65_536);
    assert!(single(361));
    assert!(!single(362));
    assert!(!single(16_000));
    // Many short keywords fill the byte limit while their prefixes stay small.
    let short = (0..4_096)
        .map(|index| format!("{index:04x}"))
        .collect::<Vec<_>>();
    assert_eq!(
        short.iter().map(String::len).sum::<usize>(),
        KEYWORD_DFA_BYTE_LIMIT
    );
    assert!(keyword_dfa_is_bounded(&short));
}

#[test]
fn long_keywords_keep_the_automatic_automaton_within_the_byte_limit() {
    // One long keyword makes each of its states follow a failure chain as
    // long as its depth for every byte class. The set stays below the byte
    // limit and has more than 100 keywords, so the automatic kind is not a DFA.
    let short = (0..120)
        .map(|index| format!("\"z{index:03}\""))
        .collect::<Vec<_>>();
    let keywords = format!("\"{}\", {}", "a".repeat(15_000), short.join(", "));
    let config = format!("[[rules]]\nid = \"probe\"\nregex = '''x'''\nkeywords = [{keywords}]\n");
    let engine = Engine::new(ConfigLoader::new().load_toml(&config).unwrap()).unwrap();
    let keywords = configured_keywords(&engine);
    let total = keywords.iter().map(String::len).sum::<usize>();
    assert_eq!(total, 15_480);
    assert!(total <= KEYWORD_DFA_BYTE_LIMIT);
    assert!(!keyword_dfa_is_bounded(&keywords));
    assert_ne!(
        engine.prefilter.as_ref().unwrap().kind(),
        AhoCorasickKind::DFA
    );
}

#[test]
fn keyword_dfa_kind_matches_the_automatic_kind_on_keyword_hits() {
    let engine = default_engine();
    let dfa = engine.prefilter.as_ref().unwrap();
    let keywords = engine
        .config
        .keywords
        .iter()
        .filter(|keyword| !keyword.is_empty())
        .cloned()
        .collect::<Vec<_>>();
    let automatic = AhoCorasickBuilder::new()
        .match_kind(MatchKind::Standard)
        .build(&keywords)
        .unwrap();
    // The prefilter also holds native patterns after the keywords.
    let hits = |automaton: &AhoCorasick, input: &[u8]| {
        automaton
            .find_overlapping_iter(input)
            .map(|found| (found.pattern().as_usize(), found.start(), found.end()))
            .filter(|(pattern, _, _)| *pattern < engine.keyword_count)
            .collect::<Vec<_>>()
    };
    let mut compared = 0_usize;
    for sample in samples().iter().step_by(11) {
        let input = decoded(sample).to_ascii_lowercase();
        assert_eq!(hits(dfa, &input), hits(&automatic, &input));
        compared += 1;
    }
    assert!(compared > 300);
    let dense = b"apikeyauthtokensecretpasswordcredentials".repeat(64);
    assert_eq!(hits(dfa, &dense), hits(&automatic, &dense));
}

#[test]
fn oversized_keyword_sets_keep_the_automatic_automaton() {
    let long = "k".repeat(96);
    let keywords = (0..200)
        .map(|index| format!("\"{long}{index}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let config = format!("[[rules]]\nid = \"probe\"\nregex = '''x'''\nkeywords = [{keywords}]\n");
    let engine = Engine::new(ConfigLoader::new().load_toml(&config).unwrap()).unwrap();
    assert!(
        engine
            .config
            .keywords
            .iter()
            .map(String::len)
            .sum::<usize>()
            > KEYWORD_DFA_BYTE_LIMIT
    );
    assert_ne!(
        engine.prefilter.as_ref().unwrap().kind(),
        AhoCorasickKind::DFA
    );
}

#[derive(Deserialize)]
struct Sample {
    rule_id: String,
    polarity: String,
    input_base64: String,
}

fn samples() -> Vec<Sample> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/generator-corpus/samples-v1.jsonl");
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn decoded(sample: &Sample) -> Vec<u8> {
    BASE64_STANDARD.decode(&sample.input_base64).unwrap()
}

#[test]
fn every_eligible_default_rule_agrees_on_every_rule_sample() {
    let engine = default_engine();
    let rules = anchored_rules(&engine);
    let samples = samples();
    assert_eq!(samples.len(), 6_770);
    let inputs = samples.iter().map(decoded).collect::<Vec<_>>();
    let ascii = inputs.iter().filter(|input| input.is_ascii()).count();
    assert!(ascii > 6_000, "only {ascii} ASCII samples");
    let mut compared = 0_usize;
    let mut matched = 0_usize;
    for rule in &rules {
        for (index, input) in inputs.iter().enumerate() {
            matched += assert_paths_agree(&engine, rule, input, &format!("sample {index}"));
            compared += 1;
        }
    }
    assert_eq!(compared, rules.len() * inputs.len());
    assert!(
        matched > 3_000,
        "only {matched} matches across rule samples"
    );
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(limit).unwrap()).unwrap()
    }
}

/// Builds boundary inputs from a seed that places a literal at `literal_at`.
fn boundary_variants(
    seed: &[u8],
    literal_at: usize,
    literal: &[u8],
    max_leading: usize,
    filler: u8,
    stop: u8,
) -> Vec<Vec<u8>> {
    let prefix = &seed[..literal_at];
    let body = &seed[literal_at..];
    let run = |count: usize| vec![filler; count];
    let with = |parts: &[&[u8]]| parts.concat();
    let short = max_leading.saturating_sub(1);
    let half = max_leading / 2;
    let doubled_literal = literal.repeat(40);
    let dotted = literal
        .iter()
        .copied()
        .chain(*b".")
        .cycle()
        .take((literal.len() + 1) * 20)
        .collect::<Vec<_>>();
    let mut mixed_case = literal.to_ascii_uppercase();
    if let Some(first) = mixed_case.first_mut() {
        *first = first.to_ascii_lowercase();
    }
    vec![
        seed.to_vec(),
        body.to_vec(),
        // Exactly N characters of walk-back, one more, and one fewer.
        with(&[&run(max_leading), body]),
        with(&[&run(max_leading + 1), body]),
        with(&[&run(short), body]),
        // Class boundaries on the left of the walk-back.
        with(&[&[stop], &run(max_leading), body]),
        with(&[&run(half), &[stop], &run(3), body]),
        with(&[&[stop], body]),
        // Adjacent and repeated matches, for prior-match-end clamping.
        with(&[body, body]),
        with(&[body, &[filler], body]),
        with(&[body, b"\n", body]),
        with(&[seed, seed]),
        // Adjacent and overlapping literals before the real one.
        with(&[literal, body]),
        with(&[literal, literal, body]),
        with(&[&literal[..literal.len() - 1], body]),
        with(&[&run(2), literal, &run(2), body]),
        // keykey runs.
        with(&[&doubled_literal, body]),
        with(&[&dotted, body]),
        doubled_literal.clone(),
        // Literal at the very start and at the very end.
        with(&[prefix, literal]),
        with(&[&run(max_leading), literal]),
        literal.to_vec(),
        // Truncated and extended tails reach the `$` and `\z` boundaries.
        seed[..seed.len().saturating_sub(1)].to_vec(),
        with(&[seed, b"\n"]),
        with(&[seed, b"\r\n"]),
        with(&[seed, b" "]),
        // Case variants of the whole input and of the literal alone.
        seed.to_ascii_uppercase(),
        seed.to_ascii_lowercase(),
        with(&[prefix, &mixed_case, &body[literal.len().min(body.len())..]]),
        // Multi-line input, moving the line break through the leading window.
        with(&[&run(half), b"\n", &run(half), body]),
        with(&[prefix, b"\n", body]),
    ]
}

/// Unbounded-tail inputs in the spirit of `generic-api-key` for any literal.
fn long_tail_variants(literal: &[u8], filler: u8) -> Vec<Vec<u8>> {
    let run = |byte: u8, count: usize| vec![byte; count];
    let mut embedded = run(b'a', 400);
    embedded.splice(120..120, literal.iter().copied());
    embedded.splice(300..300, literal.iter().copied());
    let with = |parts: &[&[u8]]| parts.concat();
    vec![
        with(&[literal, b"=", &run(b'a', 400)]),
        with(&[literal, b"=", &run(b'a', 400), b"\""]),
        with(&[literal, b" := '", &run(b'b', 400), b"'\n"]),
        with(&[&run(filler, 20), literal, b"=", &embedded, b";"]),
        with(&[literal, b"=", &embedded]),
        with(&[&embedded, literal]),
        with(&[literal, b"=", &run(b'Z', 300), b"=", b"\n"]),
        with(&[
            literal,
            b"=",
            &run(b'a', 12),
            literal,
            b"=",
            &run(b'a', 12),
            b"\n",
        ]),
    ]
}

#[test]
fn every_eligible_default_rule_agrees_on_seeded_adversarial_inputs() {
    let engine = default_engine();
    let rules = anchored_rules(&engine);
    let mut seeds_by_rule = BTreeMap::<&str, Vec<Vec<u8>>>::new();
    let samples = samples();
    for sample in &samples {
        if sample.polarity.starts_with("ordinary") {
            let seeds = seeds_by_rule.entry(sample.rule_id.as_str()).or_default();
            if seeds.len() < 6 {
                seeds.push(decoded(sample));
            }
        }
    }
    let mut rng = Rng(0x5eed_1234_5678_9abc);
    let mut compared = 0_usize;
    let mut matched = 0_usize;
    for rule in &rules {
        let shape = rule.regex.literal_anchor().unwrap();
        let seeds = seeds_by_rule
            .get(rule.rule.id.as_str())
            .cloned()
            .unwrap_or_default();
        let mut inputs = Vec::new();
        for (branch, plan) in shape.branches().iter().zip(&rule.anchor.branches) {
            let candidate = &branch.candidates()[plan.candidate];
            let max_leading = branch.max_leading();
            let filler = (b'a'..=b'z')
                .find(|byte| branch.leading_contains(*byte))
                .unwrap_or(b'-');
            let stop = (0_u8..0x80)
                .find(|byte| !branch.leading_contains(*byte) && *byte != b'\n')
                .unwrap_or(b' ');
            for literal in candidate.literals() {
                inputs.extend(long_tail_variants(literal, filler));
                let lowered = literal.to_ascii_lowercase();
                for seed in &seeds {
                    let lowered_seed = seed.to_ascii_lowercase();
                    let literal_at = lowered_seed
                        .windows(lowered.len())
                        .position(|window| window == lowered)
                        .unwrap_or(0);
                    let found_seed;
                    let (seed_bytes, literal_at) = if lowered_seed
                        .windows(lowered.len())
                        .any(|window| window == lowered)
                    {
                        (seed.as_slice(), literal_at)
                    } else {
                        found_seed = [lowered.as_slice(), b"=", seed.as_slice()].concat();
                        (found_seed.as_slice(), 0)
                    };
                    inputs.extend(boundary_variants(
                        seed_bytes,
                        literal_at,
                        &lowered,
                        max_leading,
                        filler,
                        stop,
                    ));
                }
            }
        }
        let mutation_alphabet: &[u8] = b"keytoK=:\"' .-_\n\r\t;,`azAZ09+/";
        let bases = inputs.len();
        for index in 0..bases.min(64) {
            for _ in 0..8 {
                let mut mutated = inputs[index].clone();
                if mutated.is_empty() {
                    continue;
                }
                for _ in 0..=rng.below(6) {
                    let at = rng.below(mutated.len());
                    match rng.below(3) {
                        0 => mutated[at] = mutation_alphabet[rng.below(mutation_alphabet.len())],
                        1 => mutated
                            .insert(at, mutation_alphabet[rng.below(mutation_alphabet.len())]),
                        _ => {
                            mutated.remove(at);
                            if mutated.is_empty() {
                                break;
                            }
                        }
                    }
                }
                inputs.push(mutated);
            }
        }
        for input in &inputs {
            matched += assert_paths_agree(&engine, rule, input, "adversarial");
            compared += 1;
        }
    }
    assert!(compared > 20_000, "only {compared} adversarial comparisons");
    assert!(matched > 5_000, "only {matched} adversarial matches");
}

#[test]
fn generic_api_key_unbounded_tail_matches_the_full_search() {
    let engine = default_engine();
    let rules = anchored_rules(&engine);
    let generic = rules
        .iter()
        .find(|rule| rule.rule.id == "generic-api-key")
        .expect("generic-api-key must be eligible");
    let long_value = "k3yq".repeat(120);
    let mut matched = 0_usize;
    for input in [
        format!("access_token = \"{long_value}\"\n"),
        format!("x api_key={long_value};"),
        format!("TOKEN: {long_value}"),
        format!("password  := '{long_value}'"),
        format!("secret={long_value}===\n"),
        format!("auth = {long_value}\n{long_value}\n"),
        format!("credential={long_value},key={long_value},"),
        format!("creds {long_value} key {long_value}"),
        "key=".repeat(200),
        format!("key= {}", "=".repeat(200)),
        format!("{}token=abcdefghijklm\n", "a-b.c".repeat(40)),
        format!("{}token=abcdefghijklm\n", "x".repeat(51)),
        format!("passwd{}\n", "=".repeat(16)),
    ] {
        matched += assert_paths_agree(&engine, generic, input.as_bytes(), "generic tail");
    }
    assert!(matched >= 8, "only {matched} generic-api-key matches");
}

/// Representative template rule, enumerated across each field of its grammar.
#[test]
fn representative_template_rule_agrees_across_its_grammar_slots() {
    let engine = default_engine();
    let rules = anchored_rules(&engine);
    let adafruit = rules
        .iter()
        .find(|rule| rule.rule.id == "adafruit-api-key")
        .expect("adafruit-api-key must be eligible");
    let value32 = "a".repeat(32);
    let value31 = "b".repeat(31);
    let value33 = "c".repeat(33);
    let run50 = "x".repeat(50);
    let run51 = "x".repeat(51);
    let leading = ["", "a", "x-.", ".", run50.as_str(), run51.as_str(), "x\nx"];
    let literal = ["adafruit", "ADAFRUIT", "AdaFruit"];
    let filler = ["", "_token", " - "];
    let quote = ["", "\"", "' "];
    let operator = ["=", ":", ":=", "=>", ",", "?=", "||", ">"];
    let before_value = ["", "\"", "= "];
    let value = [value32.as_str(), value31.as_str(), value33.as_str()];
    let terminator = ["", "\"", ";", "\n", "\\n", " ", "'x"];
    let trailing = ["", "adafruit"];
    let mut compared = 0_usize;
    let mut matched = 0_usize;
    for leading in leading {
        for literal in literal {
            for filler in filler {
                for quote in quote {
                    for operator in operator {
                        for before_value in before_value {
                            for value in value {
                                for terminator in terminator {
                                    for trailing in trailing {
                                        let input = format!(
                                            "{leading}{literal}{filler}{quote}{operator}\
                                             {before_value}{value}{terminator}{trailing}"
                                        );
                                        matched += assert_paths_agree(
                                            &engine,
                                            adafruit,
                                            input.as_bytes(),
                                            "grammar slots",
                                        );
                                        compared += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(compared, 7 * 3 * 3 * 3 * 8 * 3 * 3 * 7 * 2);
    assert!(matched > 1_000, "only {matched} template matches");
}

#[test]
fn scan_semantics_are_identical_with_and_without_anchoring() {
    let engine = default_engine();
    let disabled = without_anchors(&engine);
    let options = ScanOptions::default();
    let control = ScanControl::unlimited();
    let samples = samples();
    let mut inputs = samples
        .iter()
        .filter(|sample| sample.polarity.starts_with("ordinary"))
        .step_by(7)
        .map(decoded)
        .collect::<Vec<_>>();
    // A short sample cannot afford an anchored attempt, so these wrap each
    // sample in padding that the budget accepts. The padding bytes are outside
    // every leading class, so they cannot create or extend a match.
    let padding = vec![b' '; 2 * 1024];
    let mut padded = inputs
        .iter()
        .map(|input| [padding.as_slice(), input.as_slice(), padding.as_slice()].concat())
        .collect::<Vec<_>>();
    // A class run longer than N places the true start at exactly N bytes
    // before the literal, so a wrong recorded offset selects a different start.
    let class_run = vec![b'x'; 120];
    let long_run = inputs
        .iter()
        .map(|input| {
            [
                padding.as_slice(),
                class_run.as_slice(),
                input.as_slice(),
                padding.as_slice(),
            ]
            .concat()
        })
        .collect::<Vec<_>>();
    padded.extend(long_run);
    padded.extend([
        [
            padding.as_slice(),
            b"token = \"aaaaaaaaaaaaaaaaaaaaaaaa\"\n",
        ]
        .concat()
        .repeat(16),
        [padding.as_slice(), b"api_key=abcdefghijklmnop;"]
            .concat()
            .repeat(16),
    ]);
    let padded_count = padded.len();
    let padded_for_non_ascii = padded
        .iter()
        .step_by(padded_count / 60)
        .cloned()
        .collect::<Vec<_>>();
    inputs.extend(padded);
    // U+212A lowercases to one byte, so it shifts every later offset between
    // the folded copy and the raw bytes. Only an ASCII-gated pass can be exact.
    let mut non_ascii = Vec::new();
    for input in inputs.iter().take(40).chain(padded_for_non_ascii.iter()) {
        non_ascii.push([input.as_slice(), "é".as_bytes()].concat());
        non_ascii.push([input.as_slice(), b"\xff"].concat());
        non_ascii.push(["\u{212A}".as_bytes(), input.as_slice()].concat());
        non_ascii.push([input.as_slice(), "\u{212A}ey".as_bytes()].concat());
    }
    inputs.extend(non_ascii);
    inputs.extend([
        b"key=".repeat(4096),
        b"key ".repeat(4096),
        b"key".repeat(4096),
        b"token = \"aaaaaaaaaaaaaaaaaaaaaaaa\"\n".repeat(64),
    ]);
    assert!(padded_count > 800, "only {padded_count} padded inputs");
    let mut findings = 0_usize;
    for input in &inputs {
        let fragment = Fragment::builder(ByteText::new(input.clone())).build();
        let left = engine.scan_fragment_controlled(&fragment, &options, &control);
        let right = disabled.scan_fragment_controlled(&fragment, &options, &control);
        assert_eq!(left.findings(), right.findings());
        assert_eq!(left.termination(), right.termination());
        let left_usage = left.usage();
        let right_usage = right.usage();
        assert_eq!(left_usage.decoded_bytes(), right_usage.decoded_bytes());
        assert_eq!(left_usage.work_units(), right_usage.work_units());
        assert_eq!(left_usage.finding_records(), right_usage.finding_records());
        assert_eq!(
            left_usage.finding_payload_bytes(),
            right_usage.finding_payload_bytes()
        );
        assert_eq!(
            left_usage.normalization_bytes(),
            right_usage.normalization_bytes()
        );
        // Unbounded span usage counts actual collection. The anchored path
        // collects each whole match once, including the matches it keeps
        // when it falls back to the unanchored search.
        assert_eq!(left_usage.collected_spans(), right_usage.collected_spans());
        findings += left.findings().len();
    }
    assert!(findings > 500, "only {findings} findings compared");
}

fn builtin_engine() -> Engine {
    Engine::new(ConfigLoader::new().load_default().unwrap()).unwrap()
}

/// Built-in rules whose literal follows a bounded leading part. Each regex
/// starts with `(?:^|` and a byte class, or with an optional quote and `\b`.
const BOUNDED_LEADING_RULES: [&str; 8] = [
    "rustleaks.asaas-api-token",
    "rustleaks.cloudflare-api-token-context",
    "rustleaks.connection-string.password.double-quoted",
    "rustleaks.connection-string.password.odbc-braced",
    "rustleaks.connection-string.password.password-first",
    "rustleaks.connection-string.password.single-quoted",
    "rustleaks.connection-string.password.unquoted",
    "rustleaks.hcp-client-secret",
];

fn bounded_rules(engine: &Engine) -> Vec<AnchoredRule<'_>> {
    anchored_rules(engine)
        .into_iter()
        .filter(|rule| {
            rule.regex
                .literal_anchor()
                .is_some_and(LiteralAnchorShape::has_bounded_leading)
        })
        .collect()
}

#[test]
fn builtin_rules_with_a_bounded_leading_part_are_anchored() {
    let engine = builtin_engine();
    let bounded = bounded_rules(&engine);
    assert_eq!(
        bounded
            .iter()
            .map(|rule| rule.rule.id.as_str())
            .collect::<Vec<_>>(),
        BOUNDED_LEADING_RULES
    );
    for rule in &bounded {
        let source = rule.rule.regex.as_deref().unwrap();
        assert!(
            ["(?:^|", "(?:(?:^|", "[\"']?\\b", "[\"\\']?\\b"]
                .iter()
                .any(|start| source.starts_with(start)),
            "{}: {source}",
            rule.rule.id
        );
    }
    // These literals are neither keywords nor native patterns. The automaton
    // finds them after its other patterns, and they answer no native lookup.
    let prefilter = engine.prefilter.as_ref().unwrap();
    for literal in [&b"data\t"[..], b"data ", b"jdbc:sqlserver://"] {
        let pattern = prefilter
            .find_overlapping_iter(literal)
            .find(|found| found.start() == 0 && found.end() == literal.len())
            .unwrap()
            .pattern()
            .as_usize();
        assert!(pattern >= engine.keyword_count);
        assert_eq!(engine.prefilter_native[pattern], None);
        assert!(engine.recorded_patterns[pattern]);
    }
}

/// Connection strings around the literals of the connection rules. The
/// password is built here, so the source holds no connection string.
fn connection_inputs(rng: &mut Rng, count: usize) -> Vec<Vec<u8>> {
    let password = ["Zq7r", "Tw2L", "p9xK"].concat();
    let leads = ["", ";", " ", "x", "\n", "=", "(", "_", "'", "\t"];
    let heads = [
        "Server",
        "HOST",
        "Data Source",
        "data\tsource",
        "DSN",
        "jdbc:sqlserver://",
        "localhost",
        "Password",
    ];
    let hosts = ["db1", "db.example.test,1433", "h", ""];
    let separators = [";", "; Database=app;", ";;", " ;", ";User Id=sa;"];
    let keys = ["Password", "PWD", "pwd", "password", "Pass"];
    let equals = ["=", " = ", "\t=\t", ""];
    let values = [
        format!("\"{password}\""),
        format!("'{password}'"),
        format!("{{{password}}}"),
        format!("{{{password}}}}}x}}"),
        password.clone(),
        "${DB_PASS}".to_owned(),
    ];
    let tails = [";", "\n", "\"", "'", "", " ;", "x"];
    let pick = |rng: &mut Rng, options: &[&str]| options[rng.below(options.len())].to_owned();
    (0..count)
        .map(|_| {
            let mut input = String::new();
            for _ in 0..=rng.below(2) {
                input.push_str(&pick(rng, &leads));
                input.push_str(&pick(rng, &heads));
                input.push_str(&pick(rng, &equals));
                input.push_str(&pick(rng, &hosts));
                input.push_str(&pick(rng, &separators));
                input.push_str(&pick(rng, &keys));
                input.push_str(&pick(rng, &equals));
                input.push_str(&values[rng.below(values.len())]);
                input.push_str(&pick(rng, &tails));
            }
            input.into_bytes()
        })
        .collect()
}

#[test]
fn builtin_bounded_leading_rules_agree_with_the_full_search() {
    let engine = builtin_engine();
    let rules = bounded_rules(&engine);
    let mut rng = Rng(0x5eed_c0de_0bad_cafe);
    let mut inputs = samples().iter().step_by(3).map(decoded).collect::<Vec<_>>();
    let connections = connection_inputs(&mut rng, 1_500);
    let padding = vec![b'.'; 600];
    // Padding outside every literal lets the budget accept the attempts, so
    // the anchored path itself runs, not its fallback.
    let padded = connections
        .iter()
        .map(|input| [padding.as_slice(), input, padding.as_slice()].concat())
        .collect::<Vec<_>>();
    let mut completed = 0_usize;
    for rule in &rules {
        for input in &padded {
            completed += usize::from(budgeted(&engine, rule, input).is_some());
        }
    }
    assert!(
        completed > padded.len() * rules.len() * 9 / 10,
        "only {completed} budgeted runs completed"
    );
    inputs.extend(connections);
    inputs.extend(padded);
    let mut matched = 0_usize;
    for rule in &rules {
        for (index, input) in inputs.iter().enumerate() {
            matched += assert_paths_agree(&engine, rule, input, &format!("input {index}"));
        }
    }
    assert!(matched > 400, "only {matched} matches");
}

#[test]
fn builtin_scans_are_identical_with_and_without_anchoring() {
    let engine = builtin_engine();
    let disabled = without_anchors(&engine);
    let options = ScanOptions::default();
    let control = ScanControl::unlimited();
    let mut rng = Rng(0x5eed_feed_f00d_0001);
    let padding = vec![b'\n'; 1_000];
    let mut inputs = connection_inputs(&mut rng, 400)
        .chunks(8)
        .map(|chunk| {
            let mut input = padding.clone();
            for part in chunk {
                input.extend_from_slice(part);
                input.extend_from_slice(&padding);
            }
            input
        })
        .collect::<Vec<_>>();
    inputs.extend(
        samples()
            .iter()
            .filter(|sample| sample.polarity.starts_with("ordinary"))
            .step_by(13)
            .map(|sample| [padding.as_slice(), &decoded(sample), &padding].concat()),
    );
    let mut findings = 0_usize;
    for input in &inputs {
        let fragment = Fragment::builder(ByteText::new(input.clone())).build();
        let left = engine.scan_fragment_controlled(&fragment, &options, &control);
        let right = disabled.scan_fragment_controlled(&fragment, &options, &control);
        assert_eq!(left.findings(), right.findings());
        assert_eq!(left.termination(), right.termination());
        let (left_usage, right_usage) = (left.usage(), right.usage());
        assert_eq!(left_usage.work_units(), right_usage.work_units());
        assert_eq!(left_usage.decoded_bytes(), right_usage.decoded_bytes());
        assert_eq!(left_usage.finding_records(), right_usage.finding_records());
        assert_eq!(
            left_usage.finding_payload_bytes(),
            right_usage.finding_payload_bytes()
        );
        assert_eq!(
            left_usage.normalization_bytes(),
            right_usage.normalization_bytes()
        );
        findings += left.findings().len();
    }
    assert!(findings > 300, "only {findings} findings compared");
}

/// The `lob` rules of `rustleaks-providers-v1` start from `lob`, a required
/// literal and no keyword of theirs.
const PROVIDER_LOB_RULES: [&str; 2] = [
    "rustleaks.lob-api-key-context-vt",
    "rustleaks.lob-api-key-delimiter",
];

/// Lob-shaped assignments for the provider rules, which end the value with an
/// escaped quote or a vertical tab, or put a vertical tab in the assignment.
/// The values are built here, so the source holds no key.
fn lob_inputs(rng: &mut Rng, count: usize) -> Vec<Vec<u8>> {
    let hex = "0123456789abcdef".repeat(3);
    let values = [
        format!("live_{}", &hex[..35]),
        format!("TEST_{}", hex[1..36].to_ascii_uppercase()),
        format!("test_{}", &hex[..34]),
    ];
    let leads = ["", "x", "my-", "a.b_", "\n", " ", "$"];
    let names = ["lob", "LOB", "Lob", "lobKey", "lob_api", "blob", "global"];
    let gaps = ["", " ", "_key", " \t", "\x0b", "'"];
    let operators = [
        "=", ":", ":=", "=>", ",", "||", "?=", ">", " = ", "\x0b=", "=\x0b",
    ];
    let quotes = ["", "\"", "'", "\x0b", "\x0b ", "`"];
    let ends = ["\\\"", "\\'", "\x0b", "\\`", "\"", ";", "\n", ""];
    (0..count)
        .map(|_| {
            let mut input = String::new();
            for _ in 0..=rng.below(2) {
                for part in [
                    leads[rng.below(leads.len())],
                    names[rng.below(names.len())],
                    gaps[rng.below(gaps.len())],
                    operators[rng.below(operators.len())],
                    quotes[rng.below(quotes.len())],
                    values[rng.below(values.len())].as_str(),
                    ends[rng.below(ends.len())],
                ] {
                    input.push_str(part);
                }
            }
            input.into_bytes()
        })
        .collect()
}

#[test]
fn provider_lob_rules_agree_with_the_full_search() {
    let engine = builtin_engine();
    let anchored = anchored_rules(&engine);
    let rules = PROVIDER_LOB_RULES
        .iter()
        .map(|id| {
            anchored
                .iter()
                .find(|rule| rule.rule.id == *id)
                .unwrap_or_else(|| panic!("{id} must be anchored"))
        })
        .collect::<Vec<_>>();
    let samples = samples();
    let mut inputs = samples.iter().map(decoded).collect::<Vec<_>>();
    let seeds = samples
        .iter()
        .filter(|sample| sample.rule_id == "lob-api-key")
        .map(decoded)
        .collect::<Vec<_>>();
    assert!(seeds.len() > 20, "only {} lob seeds", seeds.len());
    for seed in &seeds {
        let lowered = seed.to_ascii_lowercase();
        let literal_at = lowered
            .windows(3)
            .position(|window| window == b"lob")
            .unwrap_or(0);
        inputs.extend(boundary_variants(seed, literal_at, b"lob", 50, b'a', b' '));
    }
    inputs.extend(long_tail_variants(b"lob", b'a'));
    let mut rng = Rng(0x5eed_10b0_10b0_0001);
    let generated = lob_inputs(&mut rng, 1_500);
    let padding = vec![b'#'; 400];
    inputs.extend(
        generated
            .iter()
            .map(|input| [padding.as_slice(), input, padding.as_slice()].concat()),
    );
    inputs.extend(generated);
    let mut matched = 0_usize;
    for rule in &rules {
        // The plan reads `lob`, which is not one of the rule's keywords.
        let lob = engine
            .prefilter
            .as_ref()
            .unwrap()
            .find_overlapping_iter(b"lob")
            .find(|found| found.start() == 0 && found.end() == 3)
            .unwrap()
            .pattern()
            .as_usize();
        assert_eq!(plan_patterns(rule.anchor), [lob]);
        assert!(lob >= engine.keyword_count);
        for (index, input) in inputs.iter().enumerate() {
            matched += assert_paths_agree(&engine, rule, input, &format!("input {index}"));
        }
    }
    assert!(matched > 300, "only {matched} matches");
}

/// Rules whose expressions start with a bounded leading part, in several
/// forms: look-around or a byte before the literal, a keyword gate, an
/// alternation of two branches, a multi-line anchor, case-insensitive
/// literals, a lazy lead and a lead that can consume literal bytes.
const BOUNDED_PROBE_RULES: &str = r#"
[[rules]]
id = "probe-connection"
regex = '''(?:^|[;=]|\b)(?:host|server|data[\t ]+source)\s*=\s*([a-z0-9]{3,8})(?:;|$)'''

[[rules]]
id = "probe-password"
regex = '''(?i)(?:^|[;\s])(?:pwd|password)\s*=\s*([^;\s]{4,12})'''
keywords = ["password"]

[[rules]]
id = "probe-overlap"
regex = '''(?:\b|[;'"]{1,2})(?:aba|bab|abab)[ ]*=([ab]{1,4})'''

[[rules]]
id = "probe-multiline"
regex = '''(?m)(?:^|;)(?:tok)=([a-z]{4})(?:;|$)'''
secretGroup = 1

[[rules]]
id = "probe-branches"
regex = '''(?:(?:^|;)key=|\bjdbc:[ab]+:)([a-z0-9]{0,6})'''

[[rules]]
id = "probe-consuming-lead"
regex = '''(?:\B|[ab]{2,4})(?:aab|baa)([ab;]{0,3})'''

[[rules]]
id = "probe-quoted"
regex = '''["']?\b(?:hcp|asx)_([a-z0-9]{4})'''

[[rules]]
id = "probe-case"
regex = '''(?i)(?:^|[;=\s])(?:dsn|localhost)[ ]*([=:])[ ]*([a-z0-9]{2,8})'''
secretGroup = 2

[[rules]]
id = "probe-lazy"
regex = '''(?:\b|;)??(?:host)(?:[ =]{1,3}?)([a-z0-9]+?)\b'''
"#;

/// Random text from the pieces of the probe rules, with non-ASCII
/// characters, the two characters that case-insensitive matching pairs with
/// ASCII letters, and base64 copies for decoded passes.
fn bounded_probe_inputs(rng: &mut Rng, count: usize) -> Vec<Vec<u8>> {
    let tokens = [
        "host",
        "HOST",
        "Host",
        "server",
        "data source",
        "Data\tSource",
        "data  source",
        "dsn",
        "DSN",
        "pwd",
        "PWD",
        "Password",
        "password",
        "=",
        " = ",
        ";",
        " ",
        "\n",
        "\r\n",
        "aba",
        "bab",
        "abab",
        "aab",
        "baa",
        "tok",
        "key=",
        "jdbc:ab:",
        "jdbc:ba:",
        "\u{e9}",
        "\u{20ac}",
        "\u{212a}",
        "\u{17f}",
        "'",
        "\"",
        "\t",
        "x",
        "_",
        "hcp_",
        "asx_",
        "localhost",
        "==",
        ";;",
        "\u{e9}host",
        "HOST\u{e9}",
        "server=",
        "pwd=",
        "password=",
        "ho\u{17f}t",
    ];
    let word = |rng: &mut Rng| {
        (0..=rng.below(10))
            .map(|_| char::from(b"abcdefghijklmnopqrstuvwxyz0123456789"[rng.below(36)]))
            .collect::<String>()
    };
    let chunk = |rng: &mut Rng| {
        let mut text = String::new();
        for _ in 0..=rng.below(30) {
            if rng.below(10) < 7 {
                text.push_str(tokens[rng.below(tokens.len())]);
            } else {
                text.push_str(&word(rng));
            }
        }
        text
    };
    (0..count)
        .map(|_| match rng.below(5) {
            0 | 1 => chunk(rng),
            2 | 3 => {
                // Filler outside every literal lets the budget admit the
                // attempts, so the anchored path itself runs.
                let filler =
                    [".", " ", "x", "\n", "a"][rng.below(5)].repeat(100 + rng.below(1_500));
                (0..=rng.below(4))
                    .map(|_| chunk(rng))
                    .collect::<Vec<_>>()
                    .join(&filler)
            }
            _ => {
                let inner = chunk(rng);
                format!(
                    "{} {} {}",
                    chunk(rng),
                    BASE64_STANDARD.encode(inner),
                    chunk(rng)
                )
            }
        })
        .map(String::into_bytes)
        .collect()
}

#[test]
fn random_bounded_rules_scan_the_same_with_and_without_anchoring() {
    let engine = Engine::new(ConfigLoader::new().load_toml(BOUNDED_PROBE_RULES).unwrap()).unwrap();
    for (ordinal, rule) in engine.config.rules.values().enumerate() {
        assert!(
            engine.rule_literal_anchors[ordinal].is_some(),
            "{} must be anchored",
            rule.id
        );
        assert!(
            rule.regex_matcher
                .as_ref()
                .and_then(GoRegex::literal_anchor)
                .is_some_and(LiteralAnchorShape::has_bounded_leading),
            "{} must have a bounded leading part",
            rule.id
        );
    }
    let disabled = without_anchors(&engine);
    let options = ScanOptions::builder().decode_depth(2).build();
    let control = ScanControl::unlimited();
    let mut rng = Rng(0x5eed_b0de_d000_0001);
    let mut findings = 0_usize;
    for input in bounded_probe_inputs(&mut rng, 1_200) {
        let fragment = Fragment::builder(ByteText::new(input)).build();
        let left = engine.scan_fragment_controlled(&fragment, &options, &control);
        let right = disabled.scan_fragment_controlled(&fragment, &options, &control);
        assert_eq!(left.findings(), right.findings());
        assert_eq!(left.termination(), right.termination());
        let (left_usage, right_usage) = (left.usage(), right.usage());
        assert_eq!(left_usage.work_units(), right_usage.work_units());
        assert_eq!(left_usage.decoded_bytes(), right_usage.decoded_bytes());
        assert_eq!(left_usage.finding_records(), right_usage.finding_records());
        assert_eq!(
            left_usage.normalization_bytes(),
            right_usage.normalization_bytes()
        );
        findings += left.findings().len();
    }
    assert!(findings > 1_000, "only {findings} findings compared");
}

#[test]
fn literals_past_the_anchor_pattern_cap_leave_their_rule_on_the_full_search() {
    // Each rule has 64 case-insensitive literals that start with `k`. Its
    // case fold stops the required literal analysis at `k`, so the keyword
    // automaton finds the literals only as added anchor literals: four rules
    // fill the 256 places, and the fifth would pass them.
    use std::fmt::Write as _;

    let letters = b"abcdefgh";
    let mut rules = String::new();
    for (rule, first) in letters[..5].iter().enumerate() {
        let literals = (0..64)
            .map(|index| {
                format!(
                    "k{}{}{}",
                    char::from(*first),
                    char::from(letters[index / 8]),
                    char::from(letters[index % 8])
                )
            })
            .collect::<Vec<_>>()
            .join("|");
        write!(
            rules,
            "[[rules]]\nid = \"cap-{rule}\"\nregex = '''(?i)(?:^|[;=]|\\b)(?:{literals})\\s*=\\s*([a-z0-9]{{4,8}})'''\n"
        )
        .unwrap();
    }
    let engine = Engine::new(ConfigLoader::new().load_toml(&rules).unwrap()).unwrap();
    let planned = engine
        .rule_literal_anchors
        .iter()
        .map(Option::is_some)
        .collect::<Vec<_>>();
    assert_eq!(planned, [true, true, true, true, false]);
    // The other patterns are the required literals after each `k`, which
    // answer native lookups.
    assert_eq!(engine.keyword_count, 0);
    assert_eq!(
        engine
            .prefilter_native
            .iter()
            .filter(|native| native.is_none())
            .count(),
        256
    );
    let disabled = without_anchors(&engine);
    let options = ScanOptions::default();
    let control = ScanControl::unlimited();
    let mut findings = 0_usize;
    for first in &letters[..5] {
        let head = format!("k{}ab", char::from(*first));
        let input = format!("{}{head} = v4lu3x;\n{}", ".".repeat(300), ".".repeat(300));
        let fragment = Fragment::builder(ByteText::new(input.into_bytes())).build();
        let left = engine.scan_fragment_controlled(&fragment, &options, &control);
        let right = disabled.scan_fragment_controlled(&fragment, &options, &control);
        assert_eq!(left.findings(), right.findings());
        findings += left.findings().len();
    }
    assert_eq!(findings, 5);
}

/// The pattern index of the keyword automaton for exactly `literal`.
fn pattern_index(engine: &Engine, literal: &[u8]) -> usize {
    engine
        .prefilter
        .as_ref()
        .unwrap()
        .find_overlapping_iter(literal)
        .find(|found| found.start() == 0 && found.end() == literal.len())
        .unwrap()
        .pattern()
        .as_usize()
}

/// Inputs around both forms of `atlassian-api-token`. The token bodies are
/// computed here, so the source holds no token.
fn atlassian_inputs(rng: &mut Rng, count: usize) -> Vec<Vec<u8>> {
    let mut draw = |alphabet: &[u8], length: usize| {
        (0..length)
            .map(|_| char::from(alphabet[rng.below(alphabet.len())]))
            .collect::<String>()
    };
    let alnum = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let token = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-=";
    let short = draw(alnum, 20) + &draw(b"0123456789abcdef", 4);
    let long =
        [draw(token, 186), draw(token, 186), draw(token, 186)].map(|body| format!("ATATT3{body}"));
    let pieces = [
        format!("jira_token = \"{short}\""),
        format!("confluence:{short};"),
        format!("CONFLUENCE_key => {short}\n"),
        format!("Atlassian.{short}"),
        long[0].clone(),
        format!("{}\n", long[1]),
        format!("x{}", long[2]),
        format!("jira={}", long[0]),
        format!("{} ", long[1].to_ascii_lowercase()),
        format!("ATATT3{}", "atatt3".repeat(31)),
        "jira ".to_owned(),
        "atatt3".to_owned(),
        "ATATT3".to_owned(),
        "-".repeat(40),
        " ".repeat(30),
        "\n".to_owned(),
        "\"".to_owned(),
        "=".to_owned(),
    ];
    (0..count)
        .map(|_| {
            let mut input = String::new();
            for _ in 0..=rng.below(6) {
                input.push_str(&pieces[rng.below(pieces.len())]);
            }
            input.into_bytes()
        })
        .collect()
}

#[test]
fn atlassian_api_token_anchors_both_of_its_branches() {
    let engine = default_engine();
    let (ordinal, rule) = engine.rule_by_id("atlassian-api-token").unwrap();
    let plan = engine.rule_literal_anchors[ordinal].as_ref().unwrap();
    // The keyword template searches from the keywords of its first branch.
    // The token branch's literals run on past `atatt3` into the token, so
    // the keyword `atatt3`, which starts each of them, finds them.
    let mut template = ["atlassian", "confluence", "jira"]
        .map(|keyword| pattern_index(&engine, keyword.as_bytes()));
    template.sort_unstable();
    let patterns = plan
        .branches
        .iter()
        .map(|branch| branch.pattern_indexes.to_vec())
        .collect::<Vec<_>>();
    assert_eq!(
        patterns,
        [template.to_vec(), vec![pattern_index(&engine, b"atatt3")]]
    );
    let anchored = AnchoredRule {
        rule,
        regex: rule.regex_matcher.as_ref().unwrap(),
        anchor: plan,
    };
    let mut rng = Rng(0xa71a_5517_a0ce_7e57);
    let inputs = atlassian_inputs(&mut rng, 3_000);
    let padding = vec![b'.'; 800];
    let mut matched = 0_usize;
    let mut completed = 0_usize;
    let mut resumed_after_budget = 0_usize;
    for (index, input) in inputs.iter().enumerate() {
        matched += assert_paths_agree(&engine, &anchored, input, &format!("input {index}"));
        let padded = [padding.as_slice(), input, padding.as_slice()].concat();
        matched += assert_paths_agree(&engine, &anchored, &padded, &format!("padded {index}"));
        let budget_ran_out = budgeted(&engine, &anchored, &padded).is_none();
        completed += usize::from(!budget_ran_out);
        resumed_after_budget +=
            usize::from(budget_ran_out && resumed(&engine, &anchored, &padded).is_some());
    }
    assert!(matched > 2_000, "only {matched} matches compared");
    // Some inputs hold `atatt3` many times inside one token, which is too
    // dense for the budget; those take the full search.
    assert!(
        completed > inputs.len() * 3 / 4,
        "only {completed} budgeted runs completed"
    );
    // Some of those keep their first matches and resume unanchored, which
    // `assert_paths_agree` compared against the full search.
    assert!(
        resumed_after_budget > 0,
        "no run resumed after the budget ran out"
    );
    // Whole scans report the same findings either way.
    let disabled = without_anchors(&engine);
    let options = ScanOptions::default();
    let control = ScanControl::unlimited();
    let mut findings = 0_usize;
    for input in inputs.iter().step_by(5) {
        let padded = [padding.as_slice(), input, padding.as_slice()].concat();
        let fragment = Fragment::builder(ByteText::new(padded)).build();
        let left = engine.scan_fragment_controlled(&fragment, &options, &control);
        let right = disabled.scan_fragment_controlled(&fragment, &options, &control);
        assert_eq!(left.findings(), right.findings());
        findings += left
            .findings()
            .iter()
            .filter(|finding| finding.rule_id().as_bytes() == b"atlassian-api-token")
            .count();
    }
    assert!(
        findings > 100,
        "only {findings} atlassian findings compared"
    );
}

#[test]
fn an_alternation_that_cannot_be_planned_adds_no_anchor_literals() {
    let build = |keywords: &str| {
        let config = format!(
            r#"
[[rules]]
id = "probe"
regex = '''(?i)[a-z]{{0,5}}?kkk=(\d)|\b(zqs[a-d]{{2}})'''
keywords = [{keywords}]
"#
        );
        Engine::new(ConfigLoader::new().load_toml(&config).unwrap()).unwrap()
    };
    let finds_token_literal = |engine: &Engine| {
        engine
            .prefilter
            .as_ref()
            .unwrap()
            .find_overlapping_iter(b"zqsab")
            .next()
            .is_some()
    };
    // `kkk` is no pattern of the automaton, so the template branch cannot be
    // planned, and the 16 literals `zqsaa` to `zqsdd` of the other branch
    // would serve no search.
    let unplanned = build(r#""xyz""#);
    assert!(unplanned.rule_literal_anchors[0].is_none());
    assert!(!finds_token_literal(&unplanned));
    assert!(unplanned.recorded_patterns.is_empty());
    // With `kkk` as a keyword both branches are planned, and the automaton
    // finds the token branch's literals.
    let planned = build(r#""xyz", "kkk""#);
    let plan = planned.rule_literal_anchors[0].as_ref().unwrap();
    assert_eq!(plan.branches.len(), 2);
    assert_eq!(plan.branches[1].pattern_indexes.len(), 16);
    assert!(finds_token_literal(&planned));
}
