//! Budgets, cancellation and termination of controlled scans.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::{Fragment, ScanOptions};
use rustleaks_core::{
    Engine, ScanBudget, ScanBudgetKind, ScanCancellation, ScanControl, ScanTermination,
};

fn engine(config: &str) -> Engine {
    Engine::builder(ConfigLoader::new().load_toml(config).unwrap())
        .build()
        .unwrap()
}

fn two_rule_engine() -> Engine {
    engine(
        r#"
[[rules]]
id = "a-first"
regex = '''A'''

[[rules]]
id = "b-second"
regex = '''B'''
"#,
    )
}

#[test]
fn unlimited_control_matches_scan_fragment() {
    let engine = two_rule_engine();
    let fragment = Fragment::new(b"A B");
    let uncontrolled = engine.scan_fragment(&fragment, &ScanOptions::default());
    let controlled = engine.scan_fragment_controlled(
        &fragment,
        &ScanOptions::default(),
        &ScanControl::unlimited(),
    );

    assert_eq!(controlled, uncontrolled);
    assert!(controlled.is_complete());
    assert_eq!(controlled.termination(), None);
    assert_eq!(controlled.findings().len(), 2);
    assert_eq!(controlled.usage().finding_records(), 2);
    assert!(controlled.usage().work_units() > 0);
}

#[test]
fn exact_work_boundary_completes_and_one_less_returns_a_structured_partial() {
    let engine = two_rule_engine();
    let fragment = Fragment::new(b"A B");
    let options = ScanOptions::default();
    let probe = engine.scan_fragment_controlled(&fragment, &options, &ScanControl::unlimited());
    let exact_units = probe.usage().work_units();
    assert!(exact_units > 0);

    let exact =
        ScanControl::unlimited().with_budget(ScanBudget::unlimited().max_work_units(exact_units));
    let exact_outcome = engine.scan_fragment_controlled(&fragment, &options, &exact);
    assert!(exact_outcome.is_complete());
    assert_eq!(exact_outcome, probe);

    let below = ScanControl::unlimited()
        .with_budget(ScanBudget::unlimited().max_work_units(exact_units - 1));
    let below_outcome = engine.scan_fragment_controlled(&fragment, &options, &below);
    assert_eq!(below_outcome.usage().work_units(), exact_units - 1);
    assert!(matches!(
        below_outcome.termination(),
        Some(ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::WorkUnits,
            limit,
            consumed,
            requested: 1,
        }) if *limit == exact_units - 1 && *consumed == exact_units - 1
    ));
}

#[test]
fn decoded_byte_budget_is_cumulative_in_successful_pass_output_bytes() {
    let engine = engine(
        r#"
[[rules]]
id = "decoded"
regex = '''secret=(decoded-secret)'''
secretGroup = 1
keywords = ["secret"]
"#,
    );
    let fragment = Fragment::new(format!("secret={}", STANDARD.encode(b"decoded-secret")));
    let options = ScanOptions::builder().max_decode_depth(1).build();
    let probe = engine.scan_fragment_controlled(&fragment, &options, &ScanControl::unlimited());
    let decoded_bytes = probe.usage().decoded_bytes();
    assert!(decoded_bytes > 0);
    assert_eq!(probe.findings().len(), 1);

    let exact = ScanControl::unlimited()
        .with_budget(ScanBudget::unlimited().max_decoded_bytes(decoded_bytes));
    let exact_outcome = engine.scan_fragment_controlled(&fragment, &options, &exact);
    assert!(exact_outcome.is_complete());
    assert_eq!(exact_outcome, probe);

    let below = ScanControl::unlimited()
        .with_budget(ScanBudget::unlimited().max_decoded_bytes(decoded_bytes - 1));
    let below_outcome = engine.scan_fragment_controlled(&fragment, &options, &below);
    assert!(below_outcome.findings().is_empty());
    assert_eq!(below_outcome.usage().decoded_bytes(), 0);
    assert!(matches!(
        below_outcome.termination(),
        Some(ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::DecodedBytes,
            limit,
            consumed: 0,
            requested,
        }) if *limit == decoded_bytes - 1 && *requested == decoded_bytes
    ));
}

#[test]
fn work_budget_polls_inside_decoder_owned_candidate_loops() {
    let engine = engine(
        r#"
[[rules]]
id = "decoded"
regex = '''secret=(decoded-secret)'''
secretGroup = 1
keywords = ["secret"]
"#,
    );
    let fragment = Fragment::new(format!("secret={}", STANDARD.encode(b"decoded-secret")));
    let raw_only = engine.scan_fragment_controlled(
        &fragment,
        &ScanOptions::default(),
        &ScanControl::unlimited(),
    );
    let through_decode_entry = raw_only.usage().work_units() + 1;
    let control = ScanControl::unlimited()
        .with_budget(ScanBudget::unlimited().max_work_units(through_decode_entry));
    let outcome = engine.scan_fragment_controlled(
        &fragment,
        &ScanOptions::builder().max_decode_depth(1).build(),
        &control,
    );

    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.usage().decoded_bytes(), 0);
    assert!(matches!(
        outcome.termination(),
        Some(ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::WorkUnits,
            limit,
            consumed,
            requested: 1,
        }) if *limit == through_decode_entry && *consumed == through_decode_entry
    ));
}

#[test]
fn finding_record_budget_keeps_only_completed_top_level_rules() {
    let engine = two_rule_engine();
    let control =
        ScanControl::unlimited().with_budget(ScanBudget::unlimited().max_finding_records(1));
    let outcome =
        engine.scan_fragment_controlled(&Fragment::new(b"A B"), &ScanOptions::default(), &control);

    assert_eq!(outcome.findings().len(), 1);
    assert_eq!(outcome.findings()[0].rule_id().as_bytes(), b"a-first");
    assert_eq!(outcome.usage().finding_records(), 1);
    assert!(matches!(
        outcome.termination(),
        Some(ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::FindingRecords,
            limit: 1,
            consumed: 1,
            requested: 1,
        })
    ));
}

#[test]
fn incomplete_composite_projection_is_rolled_back() {
    let engine = engine(
        r#"
[[rules]]
id = "a-primary"
regex = '''PRIMARY'''
  [[rules.required]]
  id = "z-auxiliary"

[[rules]]
id = "z-auxiliary"
regex = '''AUX'''
skipReport = true
"#,
    );
    let control =
        ScanControl::unlimited().with_budget(ScanBudget::unlimited().max_finding_records(2));
    let outcome = engine.scan_fragment_controlled(
        &Fragment::new(b"PRIMARY AUX"),
        &ScanOptions::default(),
        &control,
    );

    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.usage().finding_records(), 2);
    assert!(matches!(
        outcome.termination(),
        Some(ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::FindingRecords,
            limit: 2,
            consumed: 2,
            requested: 1,
        })
    ));
}

#[test]
fn cancellation_is_observed_before_allocation_and_between_rules() {
    let engine = two_rule_engine();
    let already_cancelled = AtomicBool::new(true);
    let immediate = engine.scan_fragment_controlled(
        &Fragment::new(b"A B"),
        &ScanOptions::default(),
        &ScanControl::cancellable(&already_cancelled),
    );
    assert_eq!(immediate.termination(), Some(&ScanTermination::Cancelled));
    assert_eq!(immediate.usage().work_units(), 0);
    assert!(immediate.findings().is_empty());
    let complete_empty = engine.scan_fragment(
        &Fragment::new(b"no configured match"),
        &ScanOptions::default(),
    );
    assert!(complete_empty.findings().is_empty());
    assert_ne!(immediate, complete_empty);

    let polls = AtomicUsize::new(0);
    let cancel_after_first_rule = || polls.fetch_add(1, Ordering::SeqCst) >= 5;
    let controlled = ScanControl::cancellable(&cancel_after_first_rule);
    let partial = engine.scan_fragment_controlled(
        &Fragment::new(b"A B"),
        &ScanOptions::default(),
        &controlled,
    );
    assert_eq!(partial.termination(), Some(&ScanTermination::Cancelled));
    assert_eq!(partial.findings().len(), 1);
    assert_eq!(partial.findings()[0].rule_id().as_bytes(), b"a-first");
}

/// A signal that reads only its state, as the C ABI's flag and deadline do,
/// and turns true at its `at`-th poll. It counts its polls.
struct TurnsAtPoll {
    polls: AtomicUsize,
    at: usize,
}

impl TurnsAtPoll {
    fn new(at: usize) -> Self {
        Self {
            polls: AtomicUsize::new(0),
            at,
        }
    }

    fn polls(&self) -> usize {
        self.polls.load(Ordering::SeqCst)
    }
}

impl ScanCancellation for TurnsAtPoll {
    fn is_cancelled(&self) -> bool {
        self.polls.fetch_add(1, Ordering::SeqCst) + 1 >= self.at
    }

    fn reads_state_only(&self) -> bool {
        true
    }
}

#[test]
fn state_only_cancellation_that_turns_during_a_scan_keeps_partial_usage() {
    let engine = two_rule_engine();
    let input = b"A B\n".repeat(64);
    let fragment = Fragment::new(input);
    let options = ScanOptions::default();
    let never = TurnsAtPoll::new(usize::MAX);
    let complete =
        engine.scan_fragment_controlled(&fragment, &options, &ScanControl::cancellable(&never));
    assert!(complete.is_complete());
    let full = complete.usage().work_units();
    let polls = never.polls();
    assert!(polls > 3, "{polls} polls");
    // The first poll comes before any work.
    let first = TurnsAtPoll::new(1);
    let stopped =
        engine.scan_fragment_controlled(&fragment, &options, &ScanControl::cancellable(&first));
    assert_eq!(stopped.termination(), Some(&ScanTermination::Cancelled));
    assert_eq!(stopped.usage().work_units(), 0);
    assert_eq!(first.polls(), 1);
    // Each later poll stops the scan there, with the work done before it, so
    // the work grows with the poll. The last polls come after the last work
    // unit.
    let mut previous = 0;
    for at in 2..polls {
        let signal = TurnsAtPoll::new(at);
        let stopped = engine.scan_fragment_controlled(
            &fragment,
            &options,
            &ScanControl::cancellable(&signal),
        );
        assert_eq!(
            stopped.termination(),
            Some(&ScanTermination::Cancelled),
            "{at}"
        );
        assert_eq!(signal.polls(), at, "{at}");
        let work = stopped.usage().work_units();
        assert!(
            work >= previous && work <= full,
            "poll {at}: {work} of {full} work units after {previous}"
        );
        assert!(stopped.findings().len() <= complete.findings().len());
        previous = work;
    }
    // Half way through, the engine has done part of the work.
    let half = TurnsAtPoll::new(polls / 2);
    let stopped =
        engine.scan_fragment_controlled(&fragment, &options, &ScanControl::cancellable(&half));
    let work = stopped.usage().work_units();
    assert!(work > 0 && work < full, "{work} of {full} work units");
}

#[test]
fn completed_rule_prefixes_preserve_session_filters_duplicates_and_merge_order() {
    use rustleaks_core::session::{
        Baseline, IgnoreSet, ScanSession, SessionPolicy, global_fingerprint,
        sort_findings_canonical,
    };
    let engine = two_rule_engine();
    let outcomes: Vec<_> = (0..3)
        .map(|index| {
            let fragment = Fragment::builder(b"A B".to_vec())
                .file_path(format!("source-{index}"))
                .build();
            let control = ScanControl::unlimited()
                .with_budget(ScanBudget::unlimited().max_finding_records(1));
            let outcome =
                engine.scan_fragment_controlled(&fragment, &ScanOptions::default(), &control);
            assert!(!outcome.is_complete());
            assert_eq!(outcome.findings().len(), 1);
            assert_eq!(outcome.findings()[0].rule_id().as_bytes(), b"a-first");
            outcome
        })
        .collect();
    let permutations = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for ignore in [false, true] {
        for baseline in [false, true] {
            let mut builder = SessionPolicy::builder();
            if ignore {
                let fingerprint = global_fingerprint(&outcomes[1].findings()[0]);
                builder =
                    builder.ignores(IgnoreSet::parse_go_compatible(fingerprint.as_bytes()).ignores);
            }
            if baseline {
                builder = builder.baseline(Baseline::from_findings(outcomes[2].findings()));
            }
            let policy = builder.build();
            let mut expected = Vec::new();
            for (index, outcome) in outcomes.iter().enumerate() {
                if (ignore && index == 1) || (baseline && index == 2) {
                    continue;
                }
                let finding = policy
                    .classify(outcome.findings()[0].clone())
                    .into_parts()
                    .0;
                expected.extend([finding.clone(), finding]);
            }
            sort_findings_canonical(&mut expected);
            for insertion in permutations {
                for merge in permutations {
                    let mut batches: Vec<_> = (0..3).map(|_| policy.new_batch()).collect();
                    for index in insertion {
                        for batch in [index, (index + 1) % 3] {
                            batches[batch].add_finding(outcomes[index].findings()[0].clone());
                        }
                    }
                    let mut session = ScanSession::new(policy.clone());
                    for index in merge {
                        session.merge(batches[index].clone()).unwrap();
                    }
                    // An equal-valued policy is still a distinct session identity.
                    let before = session.snapshot();
                    let mut foreign = SessionPolicy::default().new_batch();
                    foreign.add_finding(outcomes[0].findings()[0].clone());
                    assert!(session.merge(foreign).is_err());
                    assert_eq!(session.findings(), before);
                    let mut actual = session.into_findings();
                    sort_findings_canonical(&mut actual);
                    assert_eq!(actual, expected);
                }
            }
        }
    }
}

#[test]
fn nested_decode_cancellation_and_zero_combined_budgets_are_explicit() {
    let engine = engine(
        r#"
[[rules]]
id = "decoded"
regex = '''secret=(decoded-secret)'''
secretGroup = 1
keywords = ["secret"]
"#,
    );
    let nested = STANDARD.encode(format!("secret={}", STANDARD.encode(b"decoded-secret")));
    let fragment = Fragment::new(nested);
    let options = ScanOptions::builder().max_decode_depth(2).build();
    let complete = engine.scan_fragment(&fragment, &options);
    assert_eq!(complete.findings().len(), 1);
    let mut cancelled = 0;
    let mut cancelled_after_decode = 0;
    for after in (0..complete.usage().work_units() + 4).chain(std::iter::once(usize::MAX)) {
        let polls = AtomicUsize::new(0);
        let cancel = || polls.fetch_add(1, Ordering::SeqCst) >= after;
        let control = ScanControl::cancellable(&cancel);
        let outcome = engine.scan_fragment_controlled(&fragment, &options, &control);
        if outcome.is_complete() {
            assert_eq!(outcome, complete);
        } else {
            cancelled += 1;
            if outcome.usage().decoded_bytes() > 0 {
                cancelled_after_decode += 1;
            }
            assert_eq!(outcome.termination(), Some(&ScanTermination::Cancelled));
            assert!(outcome.findings().is_empty());
        }
    }
    assert!(cancelled > 0 && cancelled_after_decode > 0);
    let zero = ScanBudget::unlimited()
        .max_decoded_bytes(0)
        .max_work_units(0)
        .max_finding_records(0);
    let outcome = engine.scan_fragment_controlled(
        &fragment,
        &options,
        &ScanControl::unlimited().with_budget(zero),
    );
    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.usage().work_units(), 0);
    assert!(matches!(
        outcome.termination(),
        Some(ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::WorkUnits,
            limit: 0,
            consumed: 0,
            ..
        })
    ));
    let cancel = AtomicBool::new(true);
    let outcome = engine.scan_fragment_controlled(
        &fragment,
        &options,
        &ScanControl::cancellable(&cancel).with_budget(zero),
    );
    assert_eq!(outcome.termination(), Some(&ScanTermination::Cancelled));
}

const DOUBLE_ENCODED_TOKEN: &[u8] = b"ZEc5clpXNDlRVUpEUkVWR1IwaEpTa3RNVFU1UFVBPT0=";

fn double_encoded_token_engine() -> Engine {
    engine(
        r#"
[[rules]]
id = "token"
regex = '''token=([A-Z]{16})'''
secretGroup = 1
keywords = ["token"]
"#,
    )
}

/// One `k=<token encoded twice>` line per finding, so depth two decodes
/// `lines` candidates against `lines` predecessors.
fn double_encoded_lines(lines: usize) -> Fragment {
    let mut input = Vec::new();
    for _ in 0..lines {
        input.extend_from_slice(b"k=");
        input.extend_from_slice(DOUBLE_ENCODED_TOKEN);
        input.push(b'\n');
    }
    Fragment::new(input)
}

/// Work from the documented checkpoints for depth two with `lines` lines and
/// more than one match per pass:
///
/// - 6 fixed units: three pass starts (depths 0, 1 and 2), two decode-pass
///   starts, and one for the `token` rule on the depth-two pass;
/// - per line, 4 units in the first decode pass (match, shadow-filter visit,
///   candidate, assembly) and 5 in the second, where each candidate overlaps
///   exactly one depth-one segment and visits only that predecessor;
/// - per line, 1 unit for the `token` keyword hit and 1 for its match on the
///   depth-two pass.
///
/// Every term is linear in `lines`; no candidate is charged for the
/// predecessors it does not overlap.
const fn double_encoded_work(lines: usize) -> usize {
    11 * lines + 6
}

#[test]
fn predecessor_charging_matches_a_per_unit_signal_at_every_budget() {
    let engine = double_encoded_token_engine();
    let options = ScanOptions::builder().max_decode_depth(2).build();
    let never = || false;
    for lines in [2, 3] {
        let fragment = double_encoded_lines(lines);
        let total = double_encoded_work(lines);
        let complete =
            engine.scan_fragment_controlled(&fragment, &options, &ScanControl::unlimited());
        assert!(complete.is_complete());
        assert_eq!(complete.findings().len(), lines);
        assert_eq!(complete.usage().work_units(), total);

        for budget in 0..=total {
            let limited = ScanBudget::unlimited().max_work_units(budget);
            let plain = engine.scan_fragment_controlled(
                &fragment,
                &options,
                &ScanControl::unlimited().with_budget(limited),
            );
            let polled = engine.scan_fragment_controlled(
                &fragment,
                &options,
                &ScanControl::cancellable(&never).with_budget(limited),
            );
            assert_eq!(plain.usage(), polled.usage(), "budget {budget}");
            assert_eq!(plain.termination(), polled.termination(), "budget {budget}");
            assert_eq!(plain.findings(), polled.findings(), "budget {budget}");
            if budget < total {
                assert_eq!(plain.usage().work_units(), budget, "budget {budget}");
                assert!(matches!(
                    plain.termination(),
                    Some(ScanTermination::BudgetExceeded {
                        kind: ScanBudgetKind::WorkUnits,
                        limit,
                        consumed,
                        requested: 1,
                    }) if *limit == budget && *consumed == budget
                ));
            } else {
                assert!(plain.is_complete());
            }
        }
    }
}

#[test]
fn double_encoded_work_grows_linearly_with_lines() {
    let engine = double_encoded_token_engine();
    let options = ScanOptions::builder().max_decode_depth(2).build();
    let never = || false;
    let mut totals = Vec::new();
    for lines in [64, 128] {
        let fragment = double_encoded_lines(lines);
        for control in [ScanControl::unlimited(), ScanControl::cancellable(&never)] {
            let outcome = engine.scan_fragment_controlled(&fragment, &options, &control);
            assert!(outcome.is_complete());
            assert_eq!(outcome.findings().len(), lines);
            assert_eq!(outcome.usage().work_units(), double_encoded_work(lines));
        }
        totals.push(double_encoded_work(lines));
    }
    // 710 and 1,414 units: doubling the lines doubles the per-line work.
    assert_eq!(totals, [710, 1414]);
    assert_eq!(totals[1] - 6, 2 * (totals[0] - 6));
}

#[test]
fn predecessor_visits_poll_cancellation_once_per_work_unit() {
    let engine = double_encoded_token_engine();
    let options = ScanOptions::builder().max_decode_depth(2).build();
    for lines in [2, 3, 4, 5] {
        let polls = AtomicUsize::new(0);
        let count_polls = || {
            polls.fetch_add(1, Ordering::SeqCst);
            false
        };
        let outcome = engine.scan_fragment_controlled(
            &double_encoded_lines(lines),
            &options,
            &ScanControl::cancellable(&count_polls),
        );
        assert!(outcome.is_complete());
        // Polls beyond one per work unit: the initial check, two post-decode
        // checks, two decoded-byte charges, and per finding one record charge,
        // one final-filter classification and one final-filter check. No
        // finding is generic, so the filter builds no bucket.
        assert_eq!(
            polls.load(Ordering::SeqCst),
            double_encoded_work(lines) + 5 + 3 * lines,
            "{lines} lines"
        );
    }
}

fn bounded_outcome(
    engine: &Engine,
    fragment: &Fragment,
    options: &ScanOptions,
    budget: ScanBudget,
) -> rustleaks_core::ScanOutcome {
    engine.scan_fragment_controlled(
        fragment,
        options,
        &ScanControl::unlimited().with_budget(budget),
    )
}

#[test]
fn finding_payload_is_admitted_before_long_line_copies_with_inclusive_limits() {
    let engine = engine("[[rules]]\nid = 'r'\nregex = 'X'\n");
    let mut bytes = vec![b'.'; 32_768];
    bytes.extend_from_slice(b"X X X");
    let fragment = Fragment::new(bytes);
    // Each record charges the 32,773-byte physical line, one-byte rule ID,
    // one-byte match and one-byte secret. No descriptions or metadata exist.
    let per_record = 32_776;
    for maximum in [3 * per_record, 3 * per_record + 1] {
        let outcome = bounded_outcome(
            &engine,
            &fragment,
            &ScanOptions::default(),
            ScanBudget::unlimited().max_finding_payload_bytes(maximum),
        );
        assert!(outcome.is_complete());
        assert_eq!(outcome.findings().len(), 3);
        assert_eq!(outcome.usage().finding_payload_bytes(), 3 * per_record);
        assert_eq!(outcome.usage().finding_records(), 3);
        let pointer = outcome.findings()[0].line().as_bytes().as_ptr();
        for finding in outcome.findings() {
            assert_eq!(finding.line().as_bytes(), fragment.content().as_bytes());
            assert_eq!(finding.line().as_bytes().as_ptr(), pointer);
        }
    }
    let partial = bounded_outcome(
        &engine,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_finding_payload_bytes(3 * per_record - 1),
    );
    assert!(partial.findings().is_empty());
    assert_eq!(partial.usage().finding_records(), 2);
    assert_eq!(partial.usage().finding_payload_bytes(), 2 * per_record);
    assert_eq!(
        partial.termination(),
        Some(&ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::FindingPayloadBytes,
            limit: 3 * per_record - 1,
            consumed: 2 * per_record,
            requested: per_record,
        })
    );
}

#[test]
fn finding_payload_includes_paths_tags_and_commit_fields() {
    use rustleaks_core::model::CommitMetadata;
    let engine =
        engine("[[rules]]\nid = 'r'\ndescription = 'desc'\nregex = 'X'\ntags = ['one', 'two']\n");
    let fragment = Fragment::builder("X")
        .file_path("file")
        .symlink_file("link")
        .commit("sha")
        .commit_metadata(
            CommitMetadata::builder()
                .sha("not-copied")
                .author_name("author")
                .author_email("email")
                .date("date")
                .message("message")
                .build(),
        )
        .build();
    // ID + description + three X fields + paths + commit + tags + metadata.
    let payload = 1 + 4 + 3 + 4 + 4 + 3 + 6 + 6 + 5 + 4 + 7;
    let exact = bounded_outcome(
        &engine,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_finding_payload_bytes(payload),
    );
    assert!(exact.is_complete());
    assert_eq!(exact.findings().len(), 1);
    assert_eq!(exact.usage().finding_payload_bytes(), payload);
    let partial = bounded_outcome(
        &engine,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_finding_payload_bytes(payload - 1),
    );
    assert_eq!(partial.usage().finding_payload_bytes(), 0);
    assert_eq!(partial.usage().finding_records(), 0);
    assert!(!partial.is_complete());
}

#[test]
fn path_only_findings_and_required_projections_admit_payload() {
    let path_engine = engine("[[rules]]\nid = 'r'\npath = 'file'\n");
    let fragment = Fragment::builder("").file_path("file").build();
    // Rule ID, file path, and match text "file detected: file".
    let payload = 1 + 4 + 15 + 4;
    for maximum in [payload - 1, payload, payload + 1] {
        let outcome = bounded_outcome(
            &path_engine,
            &fragment,
            &ScanOptions::default(),
            ScanBudget::unlimited().max_finding_payload_bytes(maximum),
        );
        assert_eq!(outcome.is_complete(), maximum >= payload);
        assert_eq!(
            outcome.usage().finding_records(),
            usize::from(maximum >= payload)
        );
        assert_eq!(
            outcome.usage().finding_payload_bytes(),
            if maximum >= payload { payload } else { 0 }
        );
    }

    let composite = engine(
        "[[rules]]\nid = 'p'\nregex = 'P'\n[[rules.required]]\nid = 'a'\n[[rules]]\nid = 'a'\nregex = 'A'\nskipReport = true\n",
    );
    let fragment = Fragment::new("P A");
    // Primary and auxiliary each own 1 + 3 + 1 + 1 bytes; projection owns
    // another identical six bytes. Discarded auxiliary records still count.
    let exact = bounded_outcome(
        &composite,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_finding_payload_bytes(18),
    );
    assert!(exact.is_complete());
    assert_eq!(exact.findings().len(), 1);
    assert_eq!(exact.findings()[0].required_findings().len(), 1);
    assert_eq!(exact.usage().finding_payload_bytes(), 18);
    assert_eq!(exact.usage().finding_records(), 3);
    let partial = bounded_outcome(
        &composite,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_finding_payload_bytes(17),
    );
    assert!(partial.findings().is_empty());
    assert_eq!(partial.usage().finding_records(), 2);
    assert_eq!(
        partial.termination(),
        Some(&ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::FindingPayloadBytes,
            limit: 17,
            consumed: 12,
            requested: 6,
        })
    );
}

#[test]
fn collected_spans_bound_dense_and_empty_matches_before_candidate_work() {
    for (pattern, bytes, count) in [("X", "XXX", 3), ("(?:)", "abc", 4)] {
        let engine = engine(&format!("[[rules]]\nid = 'r'\nregex = '{pattern}'\n"));
        let fragment = Fragment::new(bytes);
        for maximum in [count - 1, count, count + 1] {
            let outcome = bounded_outcome(
                &engine,
                &fragment,
                &ScanOptions::default(),
                ScanBudget::unlimited().max_collected_spans(maximum),
            );
            assert_eq!(outcome.is_complete(), maximum >= count);
            assert_eq!(outcome.usage().collected_spans(), maximum.min(count));
            if maximum < count {
                assert_eq!(outcome.usage().work_units(), 2);
                assert_eq!(outcome.usage().finding_records(), 0);
                assert_eq!(
                    outcome.termination(),
                    Some(&ScanTermination::BudgetExceeded {
                        kind: ScanBudgetKind::CollectedSpans,
                        limit: maximum,
                        consumed: maximum,
                        requested: 1,
                    })
                );
            }
        }
    }
}

#[test]
fn bounded_enumeration_preserves_keyword_anchor_results_and_cancels_between_spans() {
    let anchored = engine("[[rules]]\nid = 'r'\nregex = 'token=[A-Z]{4}'\nkeywords = ['token']\n");
    let fragment = Fragment::new("token=ABCD token=EFGH token=IJKL");
    let uncontrolled = anchored.scan_fragment(&fragment, &ScanOptions::default());
    let exact = bounded_outcome(
        &anchored,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_collected_spans(3),
    );
    assert!(exact.is_complete());
    assert_eq!(exact.findings(), uncontrolled.findings());
    assert_eq!(
        exact.usage().work_units(),
        uncontrolled.usage().work_units()
    );
    assert_eq!(exact.usage().collected_spans(), 3);
    let partial = bounded_outcome(
        &anchored,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_collected_spans(2),
    );
    assert!(!partial.is_complete());
    assert_eq!(partial.usage().collected_spans(), 2);

    let dense = engine("[[rules]]\nid = 'r'\nregex = 'X'\n");
    let polls = AtomicUsize::new(0);
    // Initial, pass, rule, first-span polls succeed; second-span poll cancels.
    let cancel = || polls.fetch_add(1, Ordering::SeqCst) >= 4;
    let control = ScanControl::cancellable(&cancel)
        .with_budget(ScanBudget::unlimited().max_collected_spans(3));
    let cancelled =
        dense.scan_fragment_controlled(&Fragment::new("XXX"), &ScanOptions::default(), &control);
    assert_eq!(cancelled.termination(), Some(&ScanTermination::Cancelled));
    assert_eq!(cancelled.usage().collected_spans(), 1);
    assert_eq!(cancelled.usage().work_units(), 2);
    assert_eq!(cancelled.usage().finding_records(), 0);
}

#[test]
fn decoder_candidate_enumeration_shares_the_cumulative_span_limit() {
    let engine = engine("[[rules]]\nid = 'r'\nregex = 'NEVER'\n");
    let fragment = Fragment::new("YWJjZGVmZ2hpamts\nYWJjZGVmZ2hpamts\n");
    let options = ScanOptions::builder().max_decode_depth(1).build();
    for maximum in [1, 2, 3] {
        let outcome = bounded_outcome(
            &engine,
            &fragment,
            &options,
            ScanBudget::unlimited().max_collected_spans(maximum),
        );
        assert_eq!(outcome.is_complete(), maximum >= 2);
        assert_eq!(outcome.usage().collected_spans(), maximum.min(2));
        assert!(outcome.findings().is_empty());
        assert_eq!(
            outcome.usage().decoded_bytes(),
            if maximum >= 2 { 26 } else { 0 }
        );
        if maximum == 1 {
            assert_eq!(outcome.usage().work_units(), 3);
            assert_eq!(
                outcome.termination(),
                Some(&ScanTermination::BudgetExceeded {
                    kind: ScanBudgetKind::CollectedSpans,
                    limit: 1,
                    consumed: 1,
                    requested: 1,
                })
            );
        }
    }
}

#[test]
fn decoded_finding_payload_charges_original_line_and_generated_tags() {
    let engine = engine("[[rules]]\nid = 'r'\nregex = 'abcdefghijkl'\n");
    let fragment = Fragment::new("YWJjZGVmZ2hpamts");
    let options = ScanOptions::builder().max_decode_depth(1).build();
    // Rule ID + encoded source line + decoded match/secret + two tags.
    let payload = 1 + 16 + 12 + 12 + 14 + 14;
    for maximum in [payload - 1, payload, payload + 1] {
        let outcome = bounded_outcome(
            &engine,
            &fragment,
            &options,
            ScanBudget::unlimited().max_finding_payload_bytes(maximum),
        );
        assert_eq!(outcome.is_complete(), maximum >= payload);
        assert_eq!(
            outcome.usage().finding_payload_bytes(),
            if maximum >= payload { payload } else { 0 }
        );
        assert_eq!(
            outcome.usage().finding_records(),
            usize::from(maximum >= payload)
        );
        if maximum >= payload {
            assert_eq!(outcome.findings()[0].secret().as_bytes(), b"abcdefghijkl");
        }
    }
}

#[test]
fn normalization_limits_admit_invalid_byte_amplification_before_allocation() {
    let engine = engine("[[rules]]\nid = 'r'\nregex = 'Z'\n");
    let fragment = Fragment::new(vec![0xff; 4_096]);
    // Each invalid source byte creates three normalized bytes and one offset.
    let payload = (3 + std::mem::size_of::<usize>()) * 4_096;
    for maximum in [payload - 1, payload, payload + 1] {
        let outcome = bounded_outcome(
            &engine,
            &fragment,
            &ScanOptions::default(),
            ScanBudget::unlimited().max_normalization_bytes(maximum),
        );
        assert_eq!(outcome.is_complete(), maximum >= payload);
        assert!(outcome.findings().is_empty());
        assert_eq!(
            outcome.usage().normalization_bytes(),
            if maximum >= payload { payload } else { 0 }
        );
        if maximum < payload {
            assert_eq!(
                outcome.termination(),
                Some(&ScanTermination::BudgetExceeded {
                    kind: ScanBudgetKind::NormalizationBytes,
                    limit: maximum,
                    consumed: 0,
                    requested: payload,
                })
            );
        }
    }
    let borrowed = bounded_outcome(
        &engine,
        &Fragment::new("valid UTF-8 é"),
        &ScanOptions::default(),
        ScanBudget::unlimited().max_normalization_bytes(0),
    );
    assert!(borrowed.is_complete());
    assert_eq!(borrowed.usage().normalization_bytes(), 0);
}

#[test]
fn normalization_usage_includes_capture_allowlist_and_path_searches() {
    let unit = 3 + std::mem::size_of::<usize>();
    let capture = engine("[[rules]]\nid = 'r'\nregex = '(.)'\n");
    let fragment = Fragment::new(b"\xff");
    let exact = bounded_outcome(
        &capture,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_normalization_bytes(2 * unit),
    );
    assert!(exact.is_complete());
    assert_eq!(exact.findings()[0].secret().as_bytes(), b"\xff");
    assert_eq!(exact.usage().normalization_bytes(), 2 * unit);
    let partial = bounded_outcome(
        &capture,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_normalization_bytes(unit),
    );
    assert_eq!(partial.usage().finding_records(), 0);
    assert_eq!(
        partial.termination(),
        Some(&ScanTermination::BudgetExceeded {
            kind: ScanBudgetKind::NormalizationBytes,
            limit: unit,
            consumed: unit,
            requested: unit,
        })
    );

    let line = engine(
        "[[rules]]\nid = 'r'\nregex = 'X'\n[[rules.allowlists]]\nregexTarget = 'line'\nregexes = ['NEVER']\n",
    );
    let fragment = Fragment::new(b"\xffX");
    let exact = bounded_outcome(
        &line,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_normalization_bytes(2 * (unit + 1)),
    );
    assert!(exact.is_complete());
    assert_eq!(exact.usage().normalization_bytes(), 2 * (unit + 1));

    let path = engine("[[rules]]\nid = 'r'\npath = 'X'\n");
    let fragment = Fragment::builder("").file_path(b"\xffX").build();
    let exact = bounded_outcome(
        &path,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_normalization_bytes(unit + 1),
    );
    assert!(exact.is_complete());
    assert_eq!(exact.usage().normalization_bytes(), unit + 1);

    // The expression has no literal that every match contains, so it is
    // searched and normalizes the input. The decoder reads raw bytes and adds
    // nothing.
    let decoder = engine("[[rules]]\nid = 'r'\nregex = 'N.E.V.E.R'\n");
    let exact = bounded_outcome(
        &decoder,
        &Fragment::new(b"\xff"),
        &ScanOptions::builder().max_decode_depth(1).build(),
        ScanBudget::unlimited().max_normalization_bytes(unit),
    );
    assert!(exact.is_complete());
    assert_eq!(exact.usage().normalization_bytes(), unit);

    // Every match of `NEVER` contains `never`, which the input lacks, so the
    // rule search is skipped and nothing is normalized.
    let skipped = engine("[[rules]]\nid = 'r'\nregex = 'NEVER'\n");
    let exact = bounded_outcome(
        &skipped,
        &Fragment::new(b"\xff"),
        &ScanOptions::builder().max_decode_depth(1).build(),
        ScanBudget::unlimited().max_normalization_bytes(0),
    );
    assert!(exact.is_complete());
    assert_eq!(exact.usage().normalization_bytes(), 0);
}

fn owned_finding_fields(finding: &rustleaks_core::model::Finding) -> usize {
    [
        finding.rule_id(),
        finding.description(),
        finding.line(),
        finding.match_text(),
        finding.secret(),
        finding.file(),
        finding.symlink_file(),
        finding.commit(),
        finding.link(),
        finding.author(),
        finding.email(),
        finding.date(),
        finding.message(),
        finding.fingerprint(),
    ]
    .into_iter()
    .map(rustleaks_core::model::ByteText::len)
    .chain(
        finding
            .tags()
            .iter()
            .map(rustleaks_core::model::ByteText::len),
    )
    .chain(finding.required_findings().iter().flat_map(|required| {
        [
            required.rule_id().len(),
            required.line().len(),
            required.match_text().len(),
            required.secret().len(),
        ]
    }))
    .sum()
}

#[test]
fn redaction_and_session_retained_fields_obey_the_conservative_payload_bound() {
    use rustleaks_core::session::SessionPolicy;
    let decimal_digits = usize::MAX.to_string().len();
    for pattern in ["(?:)", "X", "(X?)"] {
        let engine = engine(&format!("[[rules]]\nid = 'r'\nregex = '{pattern}'\n"));
        for raw in [b"XXX".as_slice(), b"\xffX", "éX".as_bytes(), b""] {
            let fragment = Fragment::builder(raw)
                .file_path("path")
                .commit("commit")
                .build();
            for percent in [1, 50, 99, 100, 150] {
                let outcome = bounded_outcome(
                    &engine,
                    &fragment,
                    &ScanOptions::builder().redaction_percent(percent).build(),
                    ScanBudget::unlimited()
                        .max_finding_payload_bytes(1_024)
                        .max_finding_records(16),
                );
                assert!(outcome.is_complete());
                let payload = outcome.usage().finding_payload_bytes();
                let records = outcome.usage().finding_records();
                let redacted: usize = outcome.findings().iter().map(owned_finding_fields).sum();
                assert!(redacted <= 9 * payload + 24 * records);
                let mut batch = SessionPolicy::default().new_batch();
                for finding in outcome.into_findings() {
                    batch.add_finding(finding);
                }
                let classified: usize = batch.findings().iter().map(owned_finding_fields).sum();
                assert!(classified <= 10 * payload + (decimal_digits + 27) * records);
            }
        }
    }
    // Empty-secret full redaction inserts eight bytes at every rune boundary
    // of the match. An empty secret masks nothing in the line, which the
    // findings on it share. Four empty matches each retain: rule ID 1, line
    // 3, match 8, secret 8.
    let empty = engine("[[rules]]\nid = 'r'\nregex = '(?:)'\n");
    let outcome = bounded_outcome(
        &empty,
        &Fragment::new("XXX"),
        &ScanOptions::builder().redaction_percent(100).build(),
        ScanBudget::unlimited().max_finding_payload_bytes(16),
    );
    assert!(outcome.is_complete());
    assert_eq!(outcome.usage().finding_payload_bytes(), 16);
    assert_eq!(outcome.usage().finding_records(), 4);
    assert_eq!(
        outcome
            .findings()
            .iter()
            .map(owned_finding_fields)
            .sum::<usize>(),
        80
    );
}

#[test]
fn dense_shared_lines_keep_exact_work_payload_and_cancellable_publication() {
    let detector = engine("[[rules]]\nid = 'r'\nregex = 'X'\n");
    let mut bytes = vec![0xff; 4096];
    bytes.extend_from_slice(&b"X ".repeat(256));
    let fragment = Fragment::new(bytes);
    let options = ScanOptions::default();
    // One pass, one rule, and 256 candidate checkpoints. Each finding charges
    // rule ID, complete original line, match, and secret, despite sharing.
    let work = 258;
    let payload = 256 * (4608 + 3);
    let never = AtomicBool::new(false);
    let budget = ScanBudget::unlimited()
        .max_work_units(work)
        .max_finding_payload_bytes(payload);
    let outcome = detector.scan_fragment_controlled(
        &fragment,
        &options,
        &ScanControl::cancellable(&never).with_budget(budget),
    );
    assert!(outcome.is_complete());
    assert_eq!(outcome.usage().work_units(), work);
    assert_eq!(outcome.usage().finding_payload_bytes(), payload);
    assert_eq!(outcome.usage().finding_records(), 256);
    assert_eq!(outcome.findings().len(), 256);
    let pointer = outcome.findings()[0].line().as_bytes().as_ptr();
    for (index, finding) in outcome.findings().iter().enumerate() {
        assert_eq!(finding.line().as_bytes(), fragment.content().as_bytes());
        assert_eq!(finding.line().as_bytes().as_ptr(), pointer);
        assert_eq!(finding.match_text().as_bytes(), b"X");
        assert_eq!(finding.secret().as_bytes(), b"X");
        assert_eq!(
            finding.match_range(),
            rustleaks_core::model::FindingRange::Exact(
                rustleaks_core::model::ByteRange::new(4096 + 2 * index, 4097 + 2 * index).unwrap()
            )
        );
    }
    for budget in [
        budget.max_work_units(work - 1),
        budget.max_finding_payload_bytes(payload - 1),
    ] {
        let partial = detector.scan_fragment_controlled(
            &fragment,
            &options,
            &ScanControl::cancellable(&never).with_budget(budget),
        );
        assert!(!partial.is_complete());
        assert!(partial.findings().is_empty());
        assert_eq!(partial.usage().finding_records(), 255);
        assert_eq!(partial.usage().finding_payload_bytes(), 255 * 4611);
    }
}

#[test]
fn required_projections_share_admitted_context_and_charge_full_payload() {
    let detector = engine(
        "[[rules]]\nid = 'a'\nregex = 'PRIMARY'\n[[rules.required]]\nid = 'z'\n[[rules]]\nid = 'z'\nregex = 'AUX'\nskipReport = true\n",
    );
    let mut bytes = vec![b'.'; 4096];
    bytes.extend_from_slice(b"PRIMARY AUX");
    let fragment = Fragment::new(bytes);
    // Primary, auxiliary, and required projection each charge the full line.
    let payload = (4107 + 1 + 7 + 7) + 2 * (4107 + 1 + 3 + 3);
    let outcome = bounded_outcome(
        &detector,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_finding_payload_bytes(payload),
    );
    assert!(outcome.is_complete());
    assert_eq!(outcome.usage().finding_records(), 3);
    assert_eq!(outcome.usage().finding_payload_bytes(), payload);
    assert_eq!(outcome.findings().len(), 1);
    let primary = &outcome.findings()[0];
    assert_eq!(primary.required_findings().len(), 1);
    let required = &primary.required_findings()[0];
    assert_eq!(primary.line().as_bytes(), fragment.content().as_bytes());
    assert_eq!(required.line().as_bytes(), fragment.content().as_bytes());
    assert_eq!(
        primary.line().as_bytes().as_ptr(),
        required.line().as_bytes().as_ptr()
    );
    let partial = bounded_outcome(
        &detector,
        &fragment,
        &ScanOptions::default(),
        ScanBudget::unlimited().max_finding_payload_bytes(payload - 1),
    );
    assert!(!partial.is_complete());
    assert!(partial.findings().is_empty());
    assert_eq!(partial.usage().finding_records(), 2);
}

#[test]
fn long_crlf_lines_keep_distinct_original_context_ranges() {
    let detector = engine("[[rules]]\nid = 'r'\nregex = 'X'\n");
    let mut bytes = vec![b'a'; 4096];
    bytes.extend_from_slice(b"X X\r\n");
    bytes.extend_from_slice(&vec![b'b'; 4096]);
    bytes.extend_from_slice(b"X X\r\n");
    let fragment = Fragment::new(bytes);
    let outcome = detector.scan_fragment(&fragment, &ScanOptions::default());
    assert!(outcome.is_complete());
    assert_eq!(outcome.findings().len(), 4);
    let findings = outcome.findings();
    // Keep the original-line convention: CR remains, and a later
    // line includes the preceding LF. The cache must not trim or normalize it.
    for finding in &findings[..2] {
        assert_eq!(
            finding.line().as_bytes(),
            &fragment.content().as_bytes()[..4100]
        );
        assert_eq!(
            finding.line().as_bytes().as_ptr(),
            findings[0].line().as_bytes().as_ptr()
        );
    }
    for finding in &findings[2..] {
        assert_eq!(
            finding.line().as_bytes(),
            &fragment.content().as_bytes()[4100..8201]
        );
        assert_eq!(
            finding.line().as_bytes().as_ptr(),
            findings[2].line().as_bytes().as_ptr()
        );
    }
    assert_ne!(
        findings[0].line().as_bytes().as_ptr(),
        findings[2].line().as_bytes().as_ptr()
    );
}
