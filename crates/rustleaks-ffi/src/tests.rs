//! Unit tests of the exports, through the safe harness and through raw
//! calls with bad arguments.

use std::cell::Cell;
use std::ptr;
use std::sync::OnceLock;

use crate::abi::{
    ABI_VERSION, BUDGET_FINDING_RECORDS, BUDGET_NONE, ERROR_ABI_MISMATCH, ERROR_CLOSED,
    ERROR_CONFIG, ERROR_INPUT_TOO_LARGE, ERROR_INVALID_ARGUMENT, ERROR_PANIC, ERROR_RULE_SELECTION,
    FindingView, MAX_PATH_BYTES, OPTION_ALLOW_COMMENTS, OPTION_MAX_FINDING_RECORDS,
    OPTION_MAX_INPUT_BYTES, OPTION_SCAN_ON_CALLER_THREAD, OPTION_WORKERS, RuleView, SCAN_SET_ALL,
    SCAN_SET_DEADLINE, SCAN_SET_MAX_FINDING_RECORDS, STATUS_OK, StatusView, TERMINATION_BUDGET,
    TERMINATION_CANCELLED, TERMINATION_COMPLETE, TERMINATION_DEADLINE, UNLIMITED,
};
use crate::exports::{
    rustleaks_abi_version, rustleaks_builtin_rules_sha256, rustleaks_cancel_free,
    rustleaks_cancel_new, rustleaks_cancel_set, rustleaks_engine_free,
    rustleaks_engine_max_input_bytes, rustleaks_engine_new, rustleaks_engine_rule,
    rustleaks_engine_rule_count, rustleaks_engine_workers, rustleaks_error_free,
    rustleaks_error_kind, rustleaks_error_message, rustleaks_options_add_ignore_file,
    rustleaks_options_add_rule_id, rustleaks_options_free, rustleaks_options_new,
    rustleaks_options_set_baseline, rustleaks_options_set_bool, rustleaks_options_set_config,
    rustleaks_options_set_u64, rustleaks_result_count, rustleaks_result_finding,
    rustleaks_result_free, rustleaks_result_required, rustleaks_result_status, rustleaks_scan,
    rustleaks_version,
};
use crate::handles::EngineHandle;
use crate::harness::{
    self, Cancel, Engine, Error, Finding, Options, empty_finding_view, empty_required_view,
    scan_args,
};
use rustleaks_core::config::CompiledConfig;

thread_local! {
    /// Input bytes that the library copied on this thread.
    static INPUT_COPIED: Cell<usize> = const { Cell::new(0) };
}

/// Counts an input copy of `len` bytes on this thread.
pub(crate) fn count_input_copy(len: usize) {
    INPUT_COPIED.with(|copied| copied.set(copied.get() + len));
}

/// The input bytes that `work` made the library copy on this thread.
fn input_copied_by<T>(work: impl FnOnce() -> T) -> (T, usize) {
    let before = INPUT_COPIED.with(Cell::get);
    let value = work();
    (value, INPUT_COPIED.with(Cell::get) - before)
}

/// The input that makes a scan panic after it took a scratch value.
const PANIC_INPUT: &[u8] = b"rustleaks-ffi synthetic scan panic";

/// Panics when `input` is [`PANIC_INPUT`]. Only test builds call this.
pub(crate) fn panic_if_requested(input: &[u8]) {
    assert!(input != PANIC_INPUT, "synthetic scan panic");
}

thread_local! {
    /// A process ID that this test thread pretends to have, in place of a
    /// real fork. A fork needs `libc`, which is not a dependency.
    static FAKE_PROCESS: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// The fake process ID of this thread, if a test set one.
pub(crate) fn fake_process() -> Option<u32> {
    FAKE_PROCESS.with(std::cell::Cell::get)
}

/// Runs `work` as if this thread were in another process, such as a forked
/// child of the one that made the engines.
fn as_other_process<T>(work: impl FnOnce() -> T) -> T {
    FAKE_PROCESS.with(|fake| fake.set(Some(std::process::id().wrapping_add(1))));
    let outcome = work();
    FAKE_PROCESS.with(|fake| fake.set(None));
    outcome
}

const TOKEN_CONFIG: &[u8] = br#"
[[rules]]
id = "token"
description = "A synthetic token"
regex = '''TOKEN'''
keywords = ["token"]
tags = ["synthetic", "test"]
"#;

fn engine_with(config: &[u8], setup: impl FnOnce(&mut Options)) -> Result<Engine, Error> {
    let mut options = Options::new()?;
    options.set_config(config)?;
    setup(&mut options);
    Engine::new(&options)
}

/// A new engine with one synthetic rule. Each test frees its own engine, so
/// Miri sees every scan thread joined.
fn token_engine() -> Engine {
    engine_with(TOKEN_CONFIG, |_| {}).unwrap()
}

/// The shared engine with every built-in rule. Tests that use it do not run
/// under Miri.
fn builtin_engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| Engine::new(&Options::new().unwrap()).unwrap())
}

#[test]
fn identity_reports_the_abi_number_and_crate_version() {
    assert_eq!(
        harness::library_identity(),
        (ABI_VERSION, env!("CARGO_PKG_VERSION").to_owned())
    );
}

#[test]
fn builtin_rules_digest_is_the_core_digest() {
    assert_eq!(
        harness::builtin_rules_sha256(),
        rustleaks_core::config::BUILTIN_RULES_SHA256
    );
}

#[test]
fn options_reject_another_abi_number() {
    let mut handle = ptr::without_provenance_mut(1);
    // SAFETY: the out pointer is a valid local.
    let status = unsafe { rustleaks_options_new(ABI_VERSION + 1, &raw mut handle) };
    assert_eq!(status, ERROR_ABI_MISMATCH);
    assert!(handle.is_null(), "the out parameter is cleared on failure");
    assert_eq!(Options::with_abi(0).unwrap_err().kind, ERROR_ABI_MISMATCH);
}

#[test]
fn null_handles_and_out_pointers_are_invalid_arguments() {
    let engine = token_engine();
    let mut count = 0_usize;
    let mut status_view = StatusView::default();
    let mut finding_view = empty_finding_view();
    let mut rule_view = RuleView::EMPTY;
    let mut kind = 0;
    let mut text = ptr::null();
    let mut len = 0;
    let invalid = ERROR_INVALID_ARGUMENT;
    // SAFETY: every pointer is null, a valid local, or a live handle.
    unsafe {
        assert_eq!(rustleaks_abi_version(ptr::null_mut()), invalid);
        assert_eq!(rustleaks_version(ptr::null_mut(), &raw mut len), invalid);
        assert_eq!(rustleaks_version(&raw mut text, ptr::null_mut()), invalid);
        assert_eq!(
            rustleaks_builtin_rules_sha256(ptr::null_mut(), &raw mut len),
            invalid
        );
        assert_eq!(
            rustleaks_builtin_rules_sha256(&raw mut text, ptr::null_mut()),
            invalid
        );
        assert_eq!(rustleaks_options_new(ABI_VERSION, ptr::null_mut()), invalid);
        assert_eq!(
            rustleaks_options_set_config(ptr::null_mut(), ptr::null(), 0),
            invalid
        );
        assert_eq!(
            rustleaks_options_add_rule_id(ptr::null_mut(), ptr::null(), 0),
            invalid
        );
        assert_eq!(
            rustleaks_options_add_ignore_file(ptr::null_mut(), ptr::null(), 0),
            invalid
        );
        assert_eq!(
            rustleaks_options_set_baseline(ptr::null_mut(), ptr::null(), 0),
            invalid
        );
        assert_eq!(rustleaks_options_set_u64(ptr::null_mut(), 1, 1), invalid);
        assert_eq!(rustleaks_options_set_bool(ptr::null_mut(), 1, 1), invalid);
        assert_eq!(
            rustleaks_engine_workers(ptr::null(), &raw mut count),
            invalid
        );
        assert_eq!(
            rustleaks_engine_workers(engine.raw(), ptr::null_mut()),
            invalid
        );
        let mut limit = 0_u64;
        assert_eq!(
            rustleaks_engine_max_input_bytes(ptr::null(), &raw mut limit),
            invalid
        );
        assert_eq!(
            rustleaks_engine_max_input_bytes(engine.raw(), ptr::null_mut()),
            invalid
        );
        assert_eq!(
            rustleaks_engine_rule_count(ptr::null(), &raw mut count),
            invalid
        );
        assert_eq!(
            rustleaks_engine_rule(ptr::null(), 0, &raw mut rule_view),
            invalid
        );
        assert_eq!(
            rustleaks_engine_rule(engine.raw(), 0, ptr::null_mut()),
            invalid
        );
        assert_eq!(
            rustleaks_engine_rule(engine.raw(), 1, &raw mut rule_view),
            invalid
        );
        assert_eq!(rustleaks_cancel_new(ptr::null_mut()), invalid);
        assert_eq!(rustleaks_cancel_set(ptr::null()), invalid);
        assert_eq!(
            rustleaks_result_status(ptr::null(), &raw mut status_view),
            invalid
        );
        assert_eq!(rustleaks_result_count(ptr::null(), &raw mut count), invalid);
        assert_eq!(
            rustleaks_result_finding(ptr::null(), 0, &raw mut finding_view),
            invalid
        );
        let mut required_view = empty_required_view();
        assert_eq!(
            rustleaks_result_required(ptr::null(), 0, 0, &raw mut required_view),
            invalid
        );
        assert_eq!(rustleaks_error_kind(ptr::null(), &raw mut kind), invalid);
        assert_eq!(
            rustleaks_error_message(ptr::null(), &raw mut text, &raw mut len),
            invalid
        );
        // Freeing null is allowed.
        assert_eq!(rustleaks_options_free(ptr::null_mut()), STATUS_OK);
        assert_eq!(rustleaks_engine_free(ptr::null_mut()), STATUS_OK);
        assert_eq!(rustleaks_cancel_free(ptr::null_mut()), STATUS_OK);
        assert_eq!(rustleaks_result_free(ptr::null_mut()), STATUS_OK);
        assert_eq!(rustleaks_error_free(ptr::null_mut()), STATUS_OK);
    }
}

#[test]
fn engine_new_and_scan_clear_their_out_parameters_and_report_errors() {
    let mut engine = ptr::without_provenance_mut(1);
    let mut error = ptr::without_provenance_mut(1);
    // SAFETY: the out pointers are valid locals and the options pointer is
    // null.
    let status = unsafe { rustleaks_engine_new(ptr::null(), &raw mut engine, &raw mut error) };
    assert_eq!(status, ERROR_INVALID_ARGUMENT);
    assert!(engine.is_null());
    assert!(!error.is_null());
    let mut kind = 0;
    // SAFETY: `error` is a new error handle, freed once.
    unsafe {
        assert_eq!(rustleaks_error_kind(error, &raw mut kind), STATUS_OK);
        assert_eq!(rustleaks_error_free(error), STATUS_OK);
    }
    assert_eq!(kind, ERROR_INVALID_ARGUMENT);

    // Without an error pointer the call still fails cleanly.
    // SAFETY: as above.
    let status = unsafe { rustleaks_engine_new(ptr::null(), &raw mut engine, ptr::null_mut()) };
    assert_eq!(status, ERROR_INVALID_ARGUMENT);

    let mut result = ptr::without_provenance_mut(1);
    let mut error = ptr::without_provenance_mut(1);
    // SAFETY: the engine is live, the input is null with length 0, and the
    // out pointers are valid locals.
    let status = unsafe {
        rustleaks_scan(
            ptr::null(),
            ptr::null(),
            0,
            ptr::null(),
            ptr::null(),
            &raw mut result,
            &raw mut error,
        )
    };
    assert_eq!(status, ERROR_INVALID_ARGUMENT);
    assert!(result.is_null());
    // SAFETY: `error` is a new error handle, freed once.
    unsafe { assert_eq!(rustleaks_error_free(error), STATUS_OK) };
}

#[test]
fn null_bytes_are_valid_only_with_length_zero() {
    let engine = token_engine();
    // SAFETY: a null input pointer with length 0 is allowed.
    let outcome = unsafe { engine.scan_raw(ptr::null(), 0, None, None) }.unwrap();
    assert_eq!(outcome.status.termination, TERMINATION_COMPLETE);
    assert!(outcome.findings.is_empty());

    // SAFETY: the library checks a null pointer before reading it.
    let error = unsafe { engine.scan_raw(ptr::null(), 3, None, None) }.unwrap_err();
    assert_eq!(error.kind, ERROR_INVALID_ARGUMENT);

    let mut args = scan_args(b"").raw();
    args.path_len = 4;
    // SAFETY: the input is a valid slice; the library checks the null
    // path before reading it.
    let error = unsafe { engine.scan_raw(b"TOKEN".as_ptr(), 5, Some(&args), None) }.unwrap_err();
    assert_eq!(error.kind, ERROR_INVALID_ARGUMENT);

    let mut options = Options::new().unwrap();
    // SAFETY: the options handle is live; the pointers are null.
    unsafe {
        let raw = options.raw();
        assert_eq!(rustleaks_options_set_config(raw, ptr::null(), 0), STATUS_OK);
        assert_eq!(
            rustleaks_options_set_config(raw, ptr::null(), 1),
            ERROR_INVALID_ARGUMENT
        );
        assert_eq!(
            rustleaks_options_add_rule_id(raw, ptr::null(), 2),
            ERROR_INVALID_ARGUMENT
        );
        assert_eq!(
            rustleaks_options_add_ignore_file(raw, ptr::null(), 0),
            STATUS_OK
        );
        assert_eq!(
            rustleaks_options_add_ignore_file(raw, ptr::null(), 1),
            ERROR_INVALID_ARGUMENT
        );
        assert_eq!(
            rustleaks_options_set_baseline(raw, ptr::null(), 0),
            STATUS_OK
        );
        assert_eq!(
            rustleaks_options_set_baseline(raw, ptr::null(), 3),
            ERROR_INVALID_ARGUMENT
        );
    }
    // An empty baseline is not a report, so replace it with an empty list.
    options.set_baseline(b"[]").unwrap();
    // An empty configuration has no rules.
    options.set_config(b"").unwrap();
    let empty = Engine::new(&options).unwrap();
    assert!(empty.rules().is_empty());
    assert!(
        empty
            .scan(b"TOKEN", None, None)
            .unwrap()
            .findings
            .is_empty()
    );
}

#[test]
fn options_check_keys_and_boolean_values() {
    let mut options = Options::new().unwrap();
    assert_eq!(
        options.set_u64(0, 1).unwrap_err().kind,
        ERROR_INVALID_ARGUMENT
    );
    assert_eq!(
        options.set_u64(99, 1).unwrap_err().kind,
        ERROR_INVALID_ARGUMENT
    );
    assert_eq!(
        options.set_bool(OPTION_ALLOW_COMMENTS, 2).unwrap_err().kind,
        ERROR_INVALID_ARGUMENT
    );
    assert_eq!(
        options.set_bool(9, 1).unwrap_err().kind,
        ERROR_INVALID_ARGUMENT
    );
    assert_eq!(
        options.add_rule_id(b"\xffid").unwrap_err().kind,
        ERROR_INVALID_ARGUMENT
    );
    options.set_bool(OPTION_ALLOW_COMMENTS, 0).unwrap();
    options.set_u64(OPTION_WORKERS, 3).unwrap();
    options.set_config(TOKEN_CONFIG).unwrap();
    assert_eq!(Engine::new(&options).unwrap().workers(), 3);
}

#[test]
fn scan_arguments_reject_unknown_bits_and_values() {
    let engine = token_engine();
    let mut args = scan_args(b"");
    args.overrides = SCAN_SET_ALL + 1;
    assert_eq!(
        engine.scan(b"x", Some(&args), None).unwrap_err().kind,
        ERROR_INVALID_ARGUMENT
    );
    let mut args = scan_args(b"");
    args.allow_comments = 2;
    assert_eq!(
        engine.scan(b"x", Some(&args), None).unwrap_err().kind,
        ERROR_INVALID_ARGUMENT
    );
    let mut args = scan_args(b"");
    args.overrides = crate::abi::SCAN_SET_BASE64_MODE;
    args.base64_mode = 7;
    assert_eq!(
        engine.scan(b"x", Some(&args), None).unwrap_err().kind,
        ERROR_INVALID_ARGUMENT
    );
}

#[test]
fn findings_carry_every_field_and_the_given_path() {
    let engine = token_engine();
    let input = b"a TOKEN\nTOKEN\n";
    let outcome = engine
        .scan(input, Some(&scan_args(br"dir\file.txt")), None)
        .unwrap();
    assert_eq!(outcome.status.termination, TERMINATION_COMPLETE);
    assert_eq!(outcome.status.budget, BUDGET_NONE);
    assert_eq!(outcome.status.finding_records, 2);
    let [first, second] = outcome.findings.as_slice() else {
        panic!("two findings");
    };
    assert_eq!(first.rule_id, b"token");
    assert_eq!(first.description, b"A synthetic token");
    assert_eq!(first.tags, [b"synthetic".to_vec(), b"test".to_vec()]);
    assert_eq!(first.secret, b"TOKEN");
    assert_eq!(first.match_text, b"TOKEN");
    assert_eq!(first.line, b"a TOKEN");
    assert_eq!(first.path, br"dir\file.txt");
    assert_eq!(
        (
            first.start_line,
            first.end_line,
            first.start_column,
            first.end_column
        ),
        (1, 1, 3, 7)
    );
    assert_eq!(first.secret_range, Some((2, 7)));
    assert_eq!(first.match_range, Some((2, 7)));
    // Five different bytes: log2(5) bits.
    assert!(
        (first.entropy - 5_f64.log2()).abs() < 1e-6,
        "{}",
        first.entropy
    );
    assert_eq!(second.line, b"\nTOKEN");
    assert_eq!(
        (
            second.start_line,
            second.end_line,
            second.start_column,
            second.end_column
        ),
        (2, 2, 2, 6)
    );
    assert_eq!(second.secret_range, Some((8, 13)));
    // The fingerprint uses the `/` form of the path on Windows, as the
    // `rustleaks` command does.
    let path = if cfg!(windows) {
        "dir/file.txt"
    } else {
        r"dir\file.txt"
    };
    assert_eq!(first.fingerprint, format!("{path}:token:1").as_bytes());
    assert_eq!(second.fingerprint, format!("{path}:token:2").as_bytes());
    assert_eq!((first.last_line, first.last_column), (1, 7));
    assert_eq!((second.last_line, second.last_column), (2, 6));
}

const BLOCK_CONFIG: &[u8] = br#"
[[rules]]
id = "block"
regex = '''(?s)BEGIN.*?END'''
keywords = ["begin"]
"#;

#[test]
fn a_match_over_the_last_line_break_reports_where_it_ends() {
    let engine = engine_with(BLOCK_CONFIG, |_| {}).unwrap();
    let outcome = engine
        .scan(b"x\nBEGIN\nEND", Some(&scan_args(b"")), None)
        .unwrap();
    let [finding] = outcome.findings.as_slice() else {
        panic!("one finding");
    };
    // The report keeps the start line and end column 0; the last byte is
    // on line 3, column 4, counted from the line break before it.
    assert_eq!(
        (
            finding.start_line,
            finding.end_line,
            finding.start_column,
            finding.end_column,
            finding.last_line,
            finding.last_column
        ),
        (2, 2, 2, 0, 3, 4)
    );
    assert_eq!(finding.fingerprint, b":block:2");
}

const MARKER_CONFIG: &[u8] = br#"
[[rules]]
id = "marker"
description = "A synthetic marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
"#;

/// Three findings of `MARKER_CONFIG`, on lines 1, 2 and 3. Each secret has
/// four different letters, so its entropy is 2.
const FILTER_INPUT: &[u8] = b"MARK-ABCD\nMARK-ABCD\nMARK-ABCD\n";

/// The start lines of the findings that a scan of `FILTER_INPUT` keeps.
fn kept_lines(engine: &Engine, redaction: Option<u64>) -> Vec<u64> {
    let mut args = scan_args(b"app/.env");
    if let Some(percent) = redaction {
        args.overrides = crate::abi::SCAN_SET_REDACTION_PERCENT;
        args.redaction_percent = percent;
    }
    let outcome = engine.scan(FILTER_INPUT, Some(&args), None).unwrap();
    assert_eq!(outcome.status.termination, TERMINATION_COMPLETE);
    // The usage counts every finding, before the filters.
    assert_eq!(outcome.status.finding_records, 3);
    outcome
        .findings
        .iter()
        .map(|finding| finding.start_line)
        .collect()
}

#[test]
fn ignore_files_drop_findings_by_fingerprint_and_add_up() {
    let engine = engine_with(MARKER_CONFIG, |options| {
        options
            .add_ignore_file(b"# comment\r\n  app/.env:marker:1  \r\n")
            .unwrap();
        // A commit entry does not cover a finding without a commit, and an
        // entry with two fields is kept but covers nothing.
        options
            .add_ignore_file(b"commit:app/.env:marker:2\napp:marker\n")
            .unwrap();
        // The path of an entry is compared with `/` for each `\`.
        options.add_ignore_file(br"app\.env:marker:3").unwrap();
    })
    .unwrap();
    assert_eq!(kept_lines(&engine, None), [2]);
}

/// A JSON report entry for the finding of `FILTER_INPUT` on `line`.
fn baseline_entry(line: u64, secret: &str) -> String {
    let column = if line == 1 { 1 } else { 2 };
    let end = column + 8;
    format!(
        r#"{{"RuleID":"marker","Description":"A synthetic marker","StartLine":{line},"EndLine":{line},"StartColumn":{column},"EndColumn":{end},"Match":"MARK-{secret}","Secret":"{secret}","File":"app/.env","Commit":"","Entropy":2,"Author":"","Email":"","Date":"","Message":"","Tags":[],"Fingerprint":"not compared"}}"#
    )
}

#[test]
fn a_baseline_drops_equal_findings_and_skips_secrets_with_redaction() {
    let report = format!(
        "[{}, {}]",
        baseline_entry(1, "ABCD"),
        baseline_entry(3, "WXYZ")
    );
    let with_baseline = |percent: Option<u64>| {
        engine_with(MARKER_CONFIG, |options| {
            options.set_baseline(report.as_bytes()).unwrap();
            if let Some(percent) = percent {
                options
                    .set_u64(crate::abi::OPTION_REDACTION_PERCENT, percent)
                    .unwrap();
            }
        })
        .unwrap()
    };
    let engine = with_baseline(None);
    // Without redaction the match and secret must be equal too, so only
    // line 1 is in the baseline.
    assert_eq!(kept_lines(&engine, None), [2, 3]);
    assert_eq!(kept_lines(&engine, Some(0)), [2, 3]);
    // With redaction they are not compared.
    assert_eq!(kept_lines(&engine, Some(100)), [2]);
    assert_eq!(kept_lines(&engine, Some(1)), [2]);
    // The engine percent applies when the scan sets none.
    let redacted = with_baseline(Some(50));
    assert_eq!(kept_lines(&redacted, None), [2]);
    assert_eq!(kept_lines(&redacted, Some(0)), [2, 3]);

    // A later baseline replaces the earlier one, and `null` is an empty
    // report.
    let engine = engine_with(MARKER_CONFIG, |options| {
        options.set_baseline(report.as_bytes()).unwrap();
        options.set_baseline(b"null").unwrap();
    })
    .unwrap();
    assert_eq!(kept_lines(&engine, None), [1, 2, 3]);
}

#[test]
fn a_baseline_that_does_not_parse_fails_the_build_without_quoting_it() {
    for (report, line) in [
        (
            &br#"[{"Secret": "SYNTHETICVALUE", "StartLine": "one"}]"#[..],
            "line 1 ",
        ),
        (br#"{"Secret": "SYNTHETICVALUE"}"#, "line 1 "),
        (b"[\n{\"Secret\": \"SYNTHETICVALUE\"", "line 2 "),
        (b"", "line 1 "),
    ] {
        let error = engine_with(MARKER_CONFIG, |options| {
            options.set_baseline(report).unwrap();
        })
        .unwrap_err();
        assert_eq!(error.kind, ERROR_CONFIG);
        assert!(
            error
                .message
                .starts_with("the baseline is not a JSON report: the error is at line "),
            "{}",
            error.message
        );
        assert!(error.message.contains(line), "{}", error.message);
        assert!(error.message.contains(" column "), "{}", error.message);
        assert!(
            !error.message.contains("SYNTHETIC"),
            "the message quotes the report"
        );
    }
}

#[test]
fn options_debug_shows_only_the_length_of_a_baseline() {
    let report = br#"[{"Secret": "SYNTHETICVALUE"}]"#;
    let mut options = crate::handles::Options::default();
    options.set_baseline(report);
    let text = format!("{options:?}");
    assert!(
        text.contains(&format!("BaselineBytes {{ len: {} }}", report.len())),
        "{text}"
    );
    assert!(
        !text.contains("SYNTHETIC"),
        "the debug form quotes the report"
    );
}

#[test]
fn findings_on_one_long_line_share_one_line_view() {
    let engine = token_engine();
    let mut input = b"TOKEN ".repeat(1000);
    input.push(b'\n');
    let outcome = engine.scan(&input, None, None).unwrap();
    assert_eq!(outcome.findings.len(), 1000);
    let first = outcome.findings[0].line_view;
    assert_eq!(first.1, input.len() - 1);
    assert!(
        outcome
            .findings
            .iter()
            .all(|finding| finding.line_view == first)
    );
}

#[test]
fn rules_list_every_reporting_rule_in_report_order() {
    let engine = engine_with(
        br#"
[[rules]]
id = "second"
regex = '''B'''
keywords = ["b", "bb"]

[[rules]]
id = "first"
description = "First"
regex = '''A'''
tags = ["t"]
"#,
        |_| {},
    )
    .unwrap();
    let rules = engine.rules();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].id, b"second");
    assert_eq!(rules[0].keywords, [b"b".to_vec(), b"bb".to_vec()]);
    assert!(rules[0].tags.is_empty());
    assert_eq!(rules[1].id, b"first");
    assert_eq!(rules[1].description, b"First");
    assert_eq!(rules[1].tags, [b"t".to_vec()]);
}

#[test]
fn configuration_errors_keep_the_core_message() {
    let error = engine_with(b"[extend]\npath = \"base.toml\"\n", |_| {}).unwrap_err();
    assert_eq!(error.kind, ERROR_CONFIG);
    assert!(
        error
            .message
            .contains("external configuration I/O is disabled"),
        "{}",
        error.message
    );

    let error = engine_with(b"title = \"\xff\"", |_| {}).unwrap_err();
    assert_eq!(error.kind, ERROR_CONFIG);
    assert!(error.message.contains("UTF-8"));

    let error = engine_with(
        b"[[rules]]\nid = \"bad\"\nregex = '''(unclosed'''\n",
        |_| {},
    )
    .unwrap_err();
    assert_eq!(error.kind, ERROR_CONFIG);
    assert!(error.message.contains("(unclosed"), "{}", error.message);

    // A rule entropy that is not a finite number names the rule.
    let error = engine_with(
        b"[[rules]]\nid = \"bad\"\nregex = 'x'\nentropy = nan\n",
        |_| {},
    )
    .unwrap_err();
    assert_eq!(error.kind, ERROR_CONFIG);
    assert_eq!(error.message, "bad: |entropy| must be a finite number");

    let error = engine_with(TOKEN_CONFIG, |options| {
        options.add_rule_id(b"missing").unwrap();
    })
    .unwrap_err();
    assert_eq!(error.kind, ERROR_RULE_SELECTION);
    assert!(error.message.contains("missing"));

    // More rule IDs than core takes fail the build, not the call that adds
    // one, and keep the core message.
    let error = engine_with(TOKEN_CONFIG, |options| {
        for _ in 0..=CompiledConfig::MAX_SELECTED_RULES {
            options.add_rule_id(b"token").unwrap();
        }
    })
    .unwrap_err();
    assert_eq!(error.kind, ERROR_RULE_SELECTION);
    assert_eq!(
        error.message,
        "rule selection exceeds the 4096-item safety limit"
    );
}

#[test]
fn input_limit_is_inclusive_and_checked_before_reading() {
    let engine = engine_with(TOKEN_CONFIG, |options| {
        options.set_u64(OPTION_MAX_INPUT_BYTES, 5).unwrap();
    })
    .unwrap();
    assert_eq!(engine.max_input_bytes(), 5);
    assert_eq!(
        token_engine().max_input_bytes(),
        crate::handles::DEFAULT_MAX_INPUT_BYTES
    );
    assert_eq!(crate::handles::DEFAULT_MAX_INPUT_BYTES, 10_000_000);
    assert_eq!(engine.scan(b"TOKEN", None, None).unwrap().findings.len(), 1);
    let error = engine.scan(b"TOKEN!", None, None).unwrap_err();
    assert_eq!(error.kind, ERROR_INPUT_TOO_LARGE);
    assert_eq!(
        error.message,
        "input is 6 bytes, more than the limit of 5 bytes"
    );
    // SAFETY: the library rejects the length before it reads the pointer.
    let error = unsafe { engine.scan_raw(ptr::null(), 6, None, None) }.unwrap_err();
    assert_eq!(error.kind, ERROR_INPUT_TOO_LARGE);

    let unlimited = engine_with(TOKEN_CONFIG, |options| {
        options.set_u64(OPTION_MAX_INPUT_BYTES, UNLIMITED).unwrap();
    })
    .unwrap();
    assert_eq!(unlimited.max_input_bytes(), UNLIMITED);
    assert!(unlimited.scan(b"TOKEN!", None, None).is_ok());
}

#[test]
fn path_limit_is_inclusive_and_checked_before_the_input() {
    let engine = engine_with(TOKEN_CONFIG, |options| {
        options.set_u64(OPTION_MAX_INPUT_BYTES, 5).unwrap();
    })
    .unwrap();
    let path = vec![b'p'; MAX_PATH_BYTES];
    let outcome = engine
        .scan(b"TOKEN", Some(&scan_args(&path)), None)
        .unwrap();
    assert_eq!(outcome.findings.len(), 1);
    assert_eq!(outcome.findings[0].path, path);

    let longer = vec![b'p'; MAX_PATH_BYTES + 1];
    let error = engine
        .scan(b"TOKEN", Some(&scan_args(&longer)), None)
        .unwrap_err();
    assert_eq!(error.kind, ERROR_INVALID_ARGUMENT);
    assert_eq!(
        error.message,
        "the path is 32769 bytes, more than the limit of 32768 bytes"
    );
    // The path is checked before the input size and before the input
    // pointer is read.
    let error = engine
        .scan(b"TOKEN!", Some(&scan_args(&longer)), None)
        .unwrap_err();
    assert_eq!(error.kind, ERROR_INVALID_ARGUMENT);
    let args = scan_args(&longer).raw();
    // SAFETY: the library rejects the path before it reads the input.
    let error = unsafe { engine.scan_raw(ptr::null(), 6, Some(&args), None) }.unwrap_err();
    assert_eq!(error.kind, ERROR_INVALID_ARGUMENT);

    // The path length is checked before the path pointer is read.
    let mut args = scan_args(b"").raw();
    args.path_len = MAX_PATH_BYTES + 1;
    // SAFETY: the input is a valid slice. The path pointer is null with a
    // length, which the library rejects by that length before it reads it.
    let error = unsafe { engine.scan_raw(b"TOKEN".as_ptr(), 5, Some(&args), None) }.unwrap_err();
    assert_eq!(
        (error.kind, error.message.as_str()),
        (
            ERROR_INVALID_ARGUMENT,
            "the path is 32769 bytes, more than the limit of 32768 bytes"
        )
    );
    args.path_len = 4;
    // SAFETY: as above; the library checks the null path before it reads it.
    let error = unsafe { engine.scan_raw(b"TOKEN".as_ptr(), 5, Some(&args), None) }.unwrap_err();
    assert_eq!(error.message, "the scan path pointer is null");
    // SAFETY: the library checks the null input before it reads it.
    let error = unsafe { engine.scan_raw(ptr::null(), 5, None, None) }.unwrap_err();
    assert_eq!(error.message, "the input pointer is null");
}

#[test]
fn invalid_scans_fail_before_the_input_is_copied() {
    let input = vec![b'x'; 64 << 10];
    let engine = engine_with(TOKEN_CONFIG, |options| {
        options
            .set_u64(OPTION_MAX_INPUT_BYTES, u64::try_from(input.len()).unwrap())
            .unwrap();
    })
    .unwrap();
    let (outcome, copied) = input_copied_by(|| engine.scan(&input, None, None));
    assert!(outcome.is_ok());
    assert_eq!(copied, input.len(), "a scan copies its input once");

    let longer = vec![b'p'; MAX_PATH_BYTES + 1];
    let mut cases = Vec::new();
    let mut args = scan_args(b"");
    args.overrides = SCAN_SET_ALL + 1;
    cases.push(("unknown override bits", args));
    let mut args = scan_args(b"");
    args.allow_comments = 2;
    cases.push(("allow_comments 2", args));
    let mut args = scan_args(b"");
    args.overrides = crate::abi::SCAN_SET_BASE64_MODE;
    args.base64_mode = 7;
    cases.push(("base64 mode 7", args));
    cases.push(("a long path", scan_args(&longer)));
    for (name, args) in cases {
        let (outcome, copied) = input_copied_by(|| engine.scan(&input, Some(&args), None));
        assert_eq!(outcome.unwrap_err().kind, ERROR_INVALID_ARGUMENT, "{name}");
        assert_eq!(copied, 0, "{name}");
    }
    let mut over = input.clone();
    over.push(b'x');
    let (outcome, copied) = input_copied_by(|| engine.scan(&over, None, None));
    assert_eq!(outcome.unwrap_err().kind, ERROR_INPUT_TOO_LARGE);
    assert_eq!(copied, 0);
}

#[test]
fn finding_record_budget_stops_the_scan_with_its_numbers() {
    let engine = engine_with(TOKEN_CONFIG, |options| {
        options.set_u64(OPTION_MAX_FINDING_RECORDS, 1).unwrap();
    })
    .unwrap();
    let outcome = engine.scan(b"TOKEN TOKEN", None, None).unwrap();
    assert_eq!(outcome.status.termination, TERMINATION_BUDGET);
    assert_eq!(outcome.status.budget, BUDGET_FINDING_RECORDS);
    assert_eq!(
        (
            outcome.status.limit,
            outcome.status.consumed,
            outcome.status.requested
        ),
        (1, 1, 1)
    );
    let mut args = scan_args(b"");
    args.overrides = SCAN_SET_MAX_FINDING_RECORDS;
    args.max_finding_records = UNLIMITED;
    let outcome = engine.scan(b"TOKEN TOKEN", Some(&args), None).unwrap();
    assert_eq!(outcome.status.termination, TERMINATION_COMPLETE);
    assert_eq!(outcome.findings.len(), 2);
}

#[test]
fn cancel_and_deadline_stop_a_scan_and_a_complete_scan_stays_complete() {
    let engine = token_engine();
    let cancel = Cancel::new();
    let outcome = engine.scan(b"TOKEN", None, Some(&cancel)).unwrap();
    assert_eq!(outcome.status.termination, TERMINATION_COMPLETE);
    cancel.set();
    let outcome = engine.scan(b"TOKEN", None, Some(&cancel)).unwrap();
    assert_eq!(outcome.status.termination, TERMINATION_CANCELLED);
    assert!(outcome.findings.is_empty());

    let mut args = scan_args(b"");
    args.overrides = SCAN_SET_DEADLINE;
    args.deadline_ns = 0;
    let outcome = engine.scan(b"TOKEN", Some(&args), None).unwrap();
    assert_eq!(outcome.status.termination, TERMINATION_DEADLINE);
    // A set flag wins over a passed deadline.
    let outcome = engine.scan(b"TOKEN", Some(&args), Some(&cancel)).unwrap();
    assert_eq!(outcome.status.termination, TERMINATION_CANCELLED);

    args.deadline_ns = u64::MAX;
    let outcome = engine.scan(b"TOKEN", Some(&args), None).unwrap();
    assert_eq!(outcome.status.termination, TERMINATION_COMPLETE);
    assert_eq!(outcome.findings.len(), 1);
}

#[test]
fn a_scan_that_is_cancelled_or_past_its_deadline_does_not_start() {
    // A scan that waits for a scan thread can be cancelled, or pass its
    // deadline, before it gets one. Such a scan returns a stopped result
    // with zero usage and does not start: the input that makes a scan panic
    // gives no panic, and no scan takes a scratch value.
    let stopped = |termination| StatusView {
        termination,
        ..StatusView::default()
    };
    for caller_thread in [0, 1] {
        let engine = engine_with(TOKEN_CONFIG, |options| {
            options
                .set_bool(OPTION_SCAN_ON_CALLER_THREAD, caller_thread)
                .unwrap();
        })
        .unwrap();
        assert_eq!(engine.handle().has_scan_threads(), caller_thread == 0);
        let cancel = Cancel::new();
        cancel.set();
        let outcome = engine.scan(PANIC_INPUT, None, Some(&cancel)).unwrap();
        assert_eq!(outcome.status, stopped(TERMINATION_CANCELLED));
        assert!(outcome.findings.is_empty());

        let mut args = scan_args(b"");
        args.overrides = SCAN_SET_DEADLINE;
        args.deadline_ns = 0;
        let outcome = engine.scan(PANIC_INPUT, Some(&args), None).unwrap();
        assert_eq!(outcome.status, stopped(TERMINATION_DEADLINE));
        assert!(outcome.findings.is_empty());
        assert_eq!(engine.handle().pooled_scratch(), 0);
    }
}

#[test]
#[cfg_attr(miri, ignore = "scans many inputs")]
fn cancel_set_from_another_thread_stops_later_scans() {
    let engine = token_engine();
    let cancel = Cancel::new();
    let input = b"TOKEN x\n".repeat(20_000);
    std::thread::scope(|scope| {
        let scanner = scope.spawn(|| {
            let mut seen = Vec::new();
            loop {
                let outcome = engine.scan(&input, None, Some(&cancel)).unwrap();
                seen.push(outcome.status.termination);
                if outcome.status.termination == TERMINATION_CANCELLED {
                    return seen;
                }
            }
        });
        cancel.set();
        let seen = scanner.join().unwrap();
        assert_eq!(seen.last(), Some(&TERMINATION_CANCELLED));
        assert!(seen.iter().all(|termination| {
            [TERMINATION_COMPLETE, TERMINATION_CANCELLED].contains(termination)
        }));
    });
}

#[test]
fn a_panicking_scan_drops_its_scratch_and_returns_an_internal_error() {
    for caller_thread in [0, 1] {
        let engine = engine_with(TOKEN_CONFIG, |options| {
            options
                .set_bool(OPTION_SCAN_ON_CALLER_THREAD, caller_thread)
                .unwrap();
        })
        .unwrap();
        let handle = engine.handle();
        assert_eq!(handle.has_scan_threads(), caller_thread == 0);
        assert_eq!(handle.pooled_scratch(), 0);
        engine.scan(b"TOKEN", None, None).unwrap();
        assert_eq!(handle.pooled_scratch(), 1);

        let error = engine.scan(PANIC_INPUT, None, None).unwrap_err();
        assert_eq!(error.kind, ERROR_PANIC);
        assert_eq!(error.message, "rustleaks caught an internal panic");
        assert_eq!(handle.pooled_scratch(), 0, "the scratch value was dropped");

        // The engine still works and makes a new scratch value.
        assert_eq!(engine.scan(b"TOKEN", None, None).unwrap().findings.len(), 1);
        assert_eq!(handle.pooled_scratch(), 1);
    }
}

#[test]
fn scans_on_the_calling_thread_give_the_same_outcome() {
    let threaded = token_engine();
    let inline = engine_with(TOKEN_CONFIG, |options| {
        options.set_bool(OPTION_SCAN_ON_CALLER_THREAD, 1).unwrap();
    })
    .unwrap();
    let input = b"a TOKEN\nb TOKEN # rustleaks:allow\nTOKEN\n";
    let left = threaded.scan(input, Some(&scan_args(b"p")), None).unwrap();
    let right = inline.scan(input, Some(&scan_args(b"p")), None).unwrap();
    assert_eq!(left.status, right.status);
    assert_eq!(left.findings.len(), 2);
    for (left, right) in left.findings.iter().zip(&right.findings) {
        assert_eq!(
            Finding {
                line_view: (0, 0),
                ..left.clone()
            },
            Finding {
                line_view: (0, 0),
                ..right.clone()
            }
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "scans on many threads")]
fn concurrent_scans_share_one_engine_and_keep_at_most_one_scratch_per_worker() {
    let engine = engine_with(TOKEN_CONFIG, |options| {
        options.set_u64(OPTION_WORKERS, 2).unwrap();
    })
    .unwrap();
    let input = b"x TOKEN\n".repeat(64);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..16 {
                    let outcome = engine.scan(&input, None, None).unwrap();
                    assert_eq!(outcome.findings.len(), 64);
                }
            });
        }
    });
    let handle: &EngineHandle = engine.handle();
    assert!(handle.pooled_scratch() <= 2);
}

#[test]
fn allow_comments_follow_the_engine_option_and_the_scan_override() {
    let engine = token_engine();
    let input = b"TOKEN # rustleaks:allow\nTOKEN # gitleaks:allow\nTOKEN\n";
    assert_eq!(engine.scan(input, None, None).unwrap().findings.len(), 1);
    let mut args = scan_args(b"");
    args.overrides = crate::abi::SCAN_SET_ALLOW_COMMENTS;
    args.allow_comments = 0;
    assert_eq!(
        engine
            .scan(input, Some(&args), None)
            .unwrap()
            .findings
            .len(),
        3
    );

    let reporting = engine_with(TOKEN_CONFIG, |options| {
        options.set_bool(OPTION_ALLOW_COMMENTS, 0).unwrap();
    })
    .unwrap();
    assert_eq!(reporting.scan(input, None, None).unwrap().findings.len(), 3);
}

#[test]
#[cfg_attr(miri, ignore = "loads every built-in rule")]
fn builtin_rules_load_by_default_and_list_in_report_order() {
    let rules = builtin_engine().rules();
    assert!(rules.len() > 200);
    assert!(rules.iter().any(|rule| rule.id == b"pkcs12-file"));
    let mut ids = rules.iter().map(|rule| rule.id.clone()).collect::<Vec<_>>();
    let listed = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), listed, "each rule is listed once");
}

/// Thread stack size that Go gives a cgo thread on musl, the smallest that
/// a caller is likely to use.
const SMALL_STACK: usize = 128 << 10;

fn on_small_stack<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(SMALL_STACK)
            .spawn_scoped(scope, work)
            .unwrap()
            .join()
            .unwrap()
    })
}

#[test]
#[cfg_attr(miri, ignore = "compiles a deep pattern")]
fn a_rule_with_200_nested_groups_builds_and_scans_on_a_128_kib_stack() {
    // This pattern has 200 opening-parenthesis bytes, the most that core
    // compiles on the thread that builds the engine or searches. An unoptimized build needs more than 128 KiB
    // for it, so this passes only because the library builds and scans on
    // its own threads.
    let pattern = format!("{}a{}", "(".repeat(200), ")".repeat(200));
    let config = format!("[[rules]]\nid = \"deep\"\nregex = '''{pattern}'''\n");
    let findings = on_small_stack(|| {
        let engine = engine_with(config.as_bytes(), |_| {}).unwrap();
        engine.scan(b"xax", None, None).unwrap().findings
    });
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].match_text, b"a");
}

#[test]
#[cfg_attr(miri, ignore = "loads every built-in rule")]
fn builtin_rules_build_and_scan_on_a_128_kib_stack() {
    // Every keyword in the input makes the scan compile every rule's
    // pattern. The engine builds on its build thread and compiles on a scan
    // thread, so the 128 KiB caller only waits.
    let outcome = on_small_stack(|| {
        let engine = Engine::new(&Options::new().unwrap()).unwrap();
        let mut input = Vec::new();
        for rule in engine.rules() {
            for keyword in rule.keywords {
                input.extend_from_slice(&keyword);
                input.extend_from_slice(b" = \"x\"\n");
            }
        }
        let mut args = scan_args(b"config/app.env");
        args.overrides = crate::abi::SCAN_SET_DECODE_DEPTH;
        args.decode_depth = 5;
        engine.scan(&input, Some(&args), None).unwrap()
    });
    assert_eq!(outcome.status.termination, TERMINATION_COMPLETE);
}

#[test]
#[cfg(windows)]
fn windows_paths_reach_path_rules_in_both_spellings() {
    let engine = engine_with(
        b"[[rules]]\nid = \"secrets-dir\"\npath = '''(^|/)secrets/'''\n",
        |_| {},
    )
    .unwrap();
    let outcome = engine
        .scan(b"", Some(&scan_args(br"app\secrets\key.txt")), None)
        .unwrap();
    assert_eq!(outcome.findings.len(), 1);
    assert_eq!(outcome.findings[0].path, br"app\secrets\key.txt");
}

#[test]
fn views_have_null_pointers_for_empty_lists() {
    let engine = token_engine();
    let mut view = empty_finding_view();
    let mut result = ptr::null_mut();
    let mut error = ptr::null_mut();
    // SAFETY: the engine is live, the input is a valid slice and the out
    // pointers are valid locals. The result is freed once.
    unsafe {
        assert_eq!(
            rustleaks_scan(
                engine.raw(),
                b"TOKEN".as_ptr(),
                5,
                ptr::null(),
                ptr::null(),
                &raw mut result,
                &raw mut error,
            ),
            STATUS_OK
        );
        assert_eq!(
            rustleaks_result_finding(result, 0, &raw mut view),
            STATUS_OK
        );
        assert!(view.path.ptr.is_null() && view.path.len == 0);
        assert!(!view.tags.is_null() && view.tag_count == 2);
        assert_eq!(view.required_count, 0);
        let mut required = empty_required_view();
        for (finding, index) in [(0, 0), (1, 0)] {
            assert_eq!(
                rustleaks_result_required(result, finding, index, &raw mut required),
                ERROR_INVALID_ARGUMENT
            );
        }
        assert_eq!(
            rustleaks_result_required(result, 0, 0, ptr::null_mut()),
            ERROR_INVALID_ARGUMENT
        );
        assert_eq!(
            rustleaks_result_finding(result, 1, &raw mut view),
            ERROR_INVALID_ARGUMENT
        );
        assert_eq!(rustleaks_result_free(result), STATUS_OK);
    }
    let _: FindingView = view;
}

#[test]
fn the_fuzz_harness_accepts_short_and_empty_inputs() {
    harness::exercise(b"");
    harness::exercise(&[0xff; 64]);
    let mut input = vec![0, 64];
    input.extend_from_slice(&TOKEN_CONFIG[..64]);
    input.extend_from_slice(b"\x00\x00TOKEN");
    harness::exercise(&input);
}

#[test]
fn every_error_kind_is_listed_once() {
    let mut kinds = harness::ERROR_KINDS.to_vec();
    kinds.sort_unstable();
    kinds.dedup();
    assert_eq!(kinds, (1..=8).collect::<Vec<_>>());
}

#[test]
fn cancel_handles_can_be_made_set_and_freed() {
    let mut cancel = ptr::without_provenance_mut(1);
    // SAFETY: the out pointer is a valid local; the handle is freed once.
    unsafe {
        assert_eq!(rustleaks_cancel_new(&raw mut cancel), STATUS_OK);
        assert_eq!(rustleaks_cancel_set(cancel), STATUS_OK);
        assert_eq!(rustleaks_cancel_set(cancel), STATUS_OK);
        assert_eq!(rustleaks_cancel_free(cancel), STATUS_OK);
    }
}

#[test]
fn rule_count_and_workers_match_the_harness_views() {
    let engine = token_engine();
    let mut count = 0;
    let mut workers = 0;
    // SAFETY: the engine is live and the out pointers are valid locals.
    unsafe {
        assert_eq!(
            rustleaks_engine_rule_count(engine.raw(), &raw mut count),
            STATUS_OK
        );
        assert_eq!(
            rustleaks_engine_workers(engine.raw(), &raw mut workers),
            STATUS_OK
        );
    }
    assert_eq!(count, 1);
    assert!(workers >= 1);
    let raw_engine: *mut EngineHandle = ptr::null_mut();
    let mut error = ptr::null_mut();
    let mut out = raw_engine;
    let mut options = ptr::null_mut();
    // SAFETY: the out pointers are valid locals; every handle is freed once.
    unsafe {
        assert_eq!(
            rustleaks_options_new(ABI_VERSION, &raw mut options),
            STATUS_OK
        );
        assert_eq!(
            rustleaks_options_set_config(options, TOKEN_CONFIG.as_ptr(), TOKEN_CONFIG.len()),
            STATUS_OK
        );
        assert_eq!(
            rustleaks_engine_new(options, &raw mut out, &raw mut error),
            STATUS_OK
        );
        assert!(error.is_null());
        assert_eq!(rustleaks_options_free(options), STATUS_OK);
        assert_eq!(rustleaks_engine_free(out), STATUS_OK);
    }
}

#[test]
fn a_null_error_pointer_returns_only_the_status() {
    let mut options = Options::new().unwrap();
    options.set_config(TOKEN_CONFIG).unwrap();
    let mut bad = Options::new().unwrap();
    bad.set_config(b"[extend]\npath = \"base.toml\"\n").unwrap();
    let mut engine = ptr::null_mut();
    let mut result = ptr::null_mut();
    // SAFETY: the options handles are live, the out pointers are valid
    // locals, the error pointers are null, and every handle made here is
    // freed once.
    unsafe {
        // Success without an error pointer.
        let status = rustleaks_engine_new(options.raw(), &raw mut engine, ptr::null_mut());
        assert_eq!(status, STATUS_OK);
        assert!(!engine.is_null());
        let status = rustleaks_scan(
            engine,
            b"TOKEN".as_ptr(),
            5,
            ptr::null(),
            ptr::null(),
            &raw mut result,
            ptr::null_mut(),
        );
        assert_eq!(status, STATUS_OK);
        assert!(!result.is_null());
        assert_eq!(rustleaks_result_free(result), STATUS_OK);

        // Failures without an error pointer: only the status comes back.
        let status = rustleaks_scan(
            engine,
            ptr::null(),
            5,
            ptr::null(),
            ptr::null(),
            &raw mut result,
            ptr::null_mut(),
        );
        assert_eq!(status, ERROR_INVALID_ARGUMENT);
        assert!(result.is_null());
        assert_eq!(rustleaks_engine_free(engine), STATUS_OK);

        let status = rustleaks_engine_new(bad.raw(), &raw mut engine, ptr::null_mut());
        assert_eq!(status, ERROR_CONFIG);
        assert!(engine.is_null());
    }
}

#[test]
fn a_misaligned_error_pointer_is_invalid() {
    let options = Options::new().unwrap();
    // A dangling non-null value, so the assertion below proves that the
    // library wrote NULL to `out`.
    let mut engine = ptr::NonNull::dangling().as_ptr();
    let misaligned = ptr::without_provenance_mut::<*mut crate::handles::FfiError>(1);
    // SAFETY: the library rejects the misaligned error pointer before it
    // writes through it; the other pointers are valid.
    let status = unsafe { rustleaks_engine_new(options.raw(), &raw mut engine, misaligned) };
    assert_eq!(status, ERROR_INVALID_ARGUMENT);
    assert!(engine.is_null());
}

#[test]
fn a_misaligned_error_pointer_is_invalid_for_a_scan() {
    let engine = token_engine();
    // A dangling non-null value, so the assertion below proves that the
    // library wrote NULL to `out`.
    let mut result = ptr::NonNull::dangling().as_ptr();
    let misaligned = ptr::without_provenance_mut::<*mut crate::handles::FfiError>(1);
    // SAFETY: the engine is live, the input is a valid buffer, and the
    // library rejects the misaligned error pointer before it writes through
    // it.
    let status = unsafe {
        rustleaks_scan(
            engine.raw(),
            b"TOKEN".as_ptr(),
            5,
            ptr::null(),
            ptr::null(),
            &raw mut result,
            misaligned,
        )
    };
    assert_eq!(status, ERROR_INVALID_ARGUMENT);
    assert!(result.is_null());
}

/// A pointer with address 1, misaligned for every type with an alignment
/// above 1. The library must reject it before it reads or writes.
fn misaligned<T>() -> *mut T {
    ptr::without_provenance_mut(1)
}

/// [`misaligned`] for a `const` parameter.
fn misaligned_const<T>() -> *const T {
    ptr::without_provenance(1)
}

#[test]
fn misaligned_out_handle_argument_and_free_pointers_are_invalid() {
    let engine = token_engine();
    let mut options = Options::new().unwrap();
    let invalid = ERROR_INVALID_ARGUMENT;
    let mut count = 0_usize;
    let mut text = ptr::without_provenance::<u8>(7);
    let mut result = ptr::null_mut();
    // SAFETY: every pointer is a valid local, a live handle, or the
    // misaligned address, which the library rejects before any access.
    unsafe {
        // Out pointers of a getter and of a handle constructor.
        assert_eq!(
            rustleaks_engine_rule_count(engine.raw(), misaligned()),
            invalid
        );
        assert_eq!(
            rustleaks_engine_max_input_bytes(engine.raw(), misaligned()),
            invalid
        );
        assert_eq!(rustleaks_cancel_new(misaligned()), invalid);
        assert_eq!(rustleaks_options_new(ABI_VERSION, misaligned()), invalid);
        // Two out pointers: the misaligned second one leaves the first one
        // unwritten.
        assert_eq!(rustleaks_version(&raw mut text, misaligned()), invalid);
        assert_eq!(text, ptr::without_provenance::<u8>(7));
        assert_eq!(
            rustleaks_builtin_rules_sha256(&raw mut text, misaligned()),
            invalid
        );
        assert_eq!(text, ptr::without_provenance::<u8>(7));

        // Shared and exclusive handle borrows.
        assert_eq!(
            rustleaks_engine_workers(misaligned_const(), &raw mut count),
            invalid
        );
        assert_eq!(rustleaks_options_set_u64(misaligned(), 1, 1), invalid);
        assert_eq!(rustleaks_cancel_set(misaligned_const()), invalid);
        assert_eq!(
            rustleaks_result_count(misaligned_const(), &raw mut count),
            invalid
        );
        let mut kind = 0_i32;
        assert_eq!(
            rustleaks_error_kind(misaligned_const(), &raw mut kind),
            invalid
        );

        // Scan arguments and a cancel handle.
        let mut error = ptr::null_mut();
        let status = rustleaks_scan(
            engine.raw(),
            b"TOKEN".as_ptr(),
            5,
            misaligned_const(),
            ptr::null(),
            &raw mut result,
            &raw mut error,
        );
        assert_eq!(status, invalid);
        assert!(result.is_null());
        assert_eq!(rustleaks_error_free(error), STATUS_OK);
        let status = rustleaks_scan(
            engine.raw(),
            b"TOKEN".as_ptr(),
            5,
            ptr::null(),
            misaligned_const(),
            &raw mut result,
            ptr::null_mut(),
        );
        assert_eq!(status, invalid);

        // Free functions.
        assert_eq!(rustleaks_options_free(misaligned()), invalid);
        assert_eq!(rustleaks_engine_free(misaligned()), invalid);
        assert_eq!(rustleaks_cancel_free(misaligned()), invalid);
        assert_eq!(rustleaks_result_free(misaligned()), invalid);
        assert_eq!(rustleaks_error_free(misaligned()), invalid);
    }
    // The real handles are untouched.
    assert!(options.set_u64(OPTION_WORKERS, 1).is_ok());
    assert_eq!(engine.rules().len(), 1);
}

#[test]
fn error_message_checks_both_out_pointers_before_writing() {
    let mut options = Options::new().unwrap();
    options
        .set_config(b"[extend]\npath = \"base.toml\"\n")
        .unwrap();
    let mut engine = ptr::null_mut();
    let mut handle = ptr::null_mut();
    let mut text = ptr::without_provenance::<u8>(7);
    // SAFETY: the options handle is live, the out pointers are valid locals
    // or the misaligned address, and the error handle is freed once.
    unsafe {
        let status = rustleaks_engine_new(options.raw(), &raw mut engine, &raw mut handle);
        assert_eq!(status, ERROR_CONFIG);
        assert_eq!(
            rustleaks_error_message(handle, &raw mut text, misaligned()),
            ERROR_INVALID_ARGUMENT
        );
        assert_eq!(text, ptr::without_provenance::<u8>(7));
        assert_eq!(rustleaks_error_free(handle), STATUS_OK);
    }
}

/// Copies a raw engine handle, then uses it as a forked child would: every
/// engine function returns `ERROR_CLOSED`, and free returns `STATUS_OK`
/// without dropping anything. The engine still works in its own process.
fn check_engine_in_another_process(caller_thread: u8) {
    let mut options = Options::new().unwrap();
    options.set_config(TOKEN_CONFIG).unwrap();
    options
        .set_bool(OPTION_SCAN_ON_CALLER_THREAD, caller_thread)
        .unwrap();
    let mut engine = ptr::null_mut();
    let mut error = ptr::null_mut();
    // SAFETY: the options handle is live and the out pointers are locals.
    let status = unsafe { rustleaks_engine_new(options.raw(), &raw mut engine, &raw mut error) };
    assert_eq!(status, STATUS_OK);
    let copied: *mut EngineHandle = engine;

    as_other_process(|| {
        let mut count = 0_usize;
        let mut limit = 0_u64;
        let mut view = RuleView {
            id: crate::abi::Bytes::EMPTY,
            description: crate::abi::Bytes::EMPTY,
            tags: ptr::null(),
            tag_count: 0,
            keywords: ptr::null(),
            keyword_count: 0,
        };
        let mut result = ptr::null_mut();
        let mut error = ptr::null_mut();
        // SAFETY: the copied handle is live in this process; the library
        // reads only its owner field before it refuses the call, and the
        // free below releases nothing. The error handle is freed once.
        unsafe {
            let status = rustleaks_scan(
                copied,
                b"TOKEN".as_ptr(),
                5,
                ptr::null(),
                ptr::null(),
                &raw mut result,
                &raw mut error,
            );
            assert_eq!(status, ERROR_CLOSED);
            assert!(result.is_null());
            let mut kind = 0;
            let mut text = ptr::null();
            let mut len = 0;
            assert_eq!(rustleaks_error_kind(error, &raw mut kind), STATUS_OK);
            assert_eq!(kind, ERROR_CLOSED);
            assert_eq!(
                rustleaks_error_message(error, &raw mut text, &raw mut len),
                STATUS_OK
            );
            let message = std::slice::from_raw_parts(text, len);
            assert_eq!(
                message,
                b"the engine was made in another process, before this process forked"
            );
            assert_eq!(rustleaks_error_free(error), STATUS_OK);

            assert_eq!(
                rustleaks_engine_rule_count(copied, &raw mut count),
                ERROR_CLOSED
            );
            assert_eq!(
                rustleaks_engine_rule(copied, 0, &raw mut view),
                ERROR_CLOSED
            );
            assert_eq!(
                rustleaks_engine_workers(copied, &raw mut count),
                ERROR_CLOSED
            );
            assert_eq!(
                rustleaks_engine_max_input_bytes(copied, &raw mut limit),
                ERROR_CLOSED
            );
            assert_eq!(rustleaks_engine_free(copied), STATUS_OK);
        }
    });

    // Back in the process that made it, the engine, its threads and its
    // pool are untouched: it still scans, and the real free releases it.
    let mut result = ptr::null_mut();
    // SAFETY: the engine is live, the input is a valid slice, the out
    // pointers are locals, and every handle is freed once.
    unsafe {
        let status = rustleaks_scan(
            engine,
            b"TOKEN".as_ptr(),
            5,
            ptr::null(),
            ptr::null(),
            &raw mut result,
            ptr::null_mut(),
        );
        assert_eq!(status, STATUS_OK);
        let mut count = 0_usize;
        assert_eq!(rustleaks_result_count(result, &raw mut count), STATUS_OK);
        assert_eq!(count, 1);
        assert_eq!(rustleaks_result_free(result), STATUS_OK);
        assert_eq!(rustleaks_engine_free(engine), STATUS_OK);
    }
}

#[test]
fn an_engine_from_another_process_is_closed_and_free_releases_nothing() {
    check_engine_in_another_process(0);
}

#[test]
fn a_caller_thread_engine_from_another_process_is_closed_too() {
    check_engine_in_another_process(1);
}

#[test]
fn required_findings_come_with_their_ranges_and_are_masked_when_the_scan_redacts() {
    const CONFIG: &[u8] = br#"
[[rules]]
id = "primary"
regex = '''PRIMARY=([a-z0-9-]{12})'''
secretGroup = 1
  [[rules.required]]
  id = "helper"

[[rules]]
id = "helper"
regex = '''AUX=([a-z0-9-]{12})'''
secretGroup = 1
skipReport = true
"#;
    let input = [
        b"PRIMARY=".as_slice(),
        b"first-secret",
        b"\nAUX=",
        b"other-secret",
    ]
    .concat();
    let scan = |percent: u64| {
        let engine = engine_with(CONFIG, |options| {
            options
                .set_u64(crate::abi::OPTION_REDACTION_PERCENT, percent)
                .unwrap();
        })
        .unwrap();
        let outcome = engine.scan(&input, None, None).unwrap();
        assert_eq!(outcome.status.termination, TERMINATION_COMPLETE);
        assert_eq!(outcome.findings.len(), 1);
        outcome.findings[0].required.clone()
    };

    let required = scan(0);
    assert_eq!(required.len(), 1);
    let helper = &required[0];
    assert_eq!(helper.rule_id, b"helper");
    assert!(
        helper.secret == b"other-secret",
        "the helper secret differs"
    );
    assert!(
        helper.match_text == b"AUX=other-secret",
        "the helper match differs"
    );
    // The helper is on line 2, where columns count from 2.
    assert_eq!(
        (
            helper.start_line,
            helper.end_line,
            helper.start_column,
            helper.end_column
        ),
        (2, 2, 2, 17)
    );
    assert_eq!(helper.secret_range, Some((25, 37)));
    assert_eq!(helper.match_range, Some((21, 37)));

    // With redaction the helper secret is masked in the secret, the match
    // and the line, and its ranges stay exact.
    let masked = scan(100);
    assert_eq!(masked.len(), 1);
    assert!(
        masked[0].secret == b"REDACTED",
        "the helper secret is not masked"
    );
    assert!(
        masked[0].match_text == b"AUX=REDACTED",
        "the helper match is not masked"
    );
    assert!(
        !masked[0]
            .line
            .windows(12)
            .any(|part| part == b"other-secret"),
        "the helper line holds the secret"
    );
    assert_eq!(masked[0].secret_range, Some((25, 37)));
}
