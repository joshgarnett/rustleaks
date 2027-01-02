//! Safe drivers of the Node option reader and result packer, for the tests
//! and the `node_options` and `node_pack` fuzz targets, and a reader of the
//! packed layout that checks every count, offset and length.
//!
//! The drivers build their inputs from fuzz bytes, check each outcome
//! against the documented rules and panic when one breaks them. They need
//! no Node process. This module is not a supported Rust API.

use std::sync::Arc;

use rustleaks_core::model::{
    ByteRange, ByteText, Finding, FindingRange, Location, RequiredFinding,
};

use super::options::{
    DEFAULT_MAX_RESULT_BYTES, DETECTION_SLOTS, ENGINE_SLOTS, engine_settings, scan_request,
};
use super::pack::{
    FORMAT_VERSION, H_BUDGET, H_BYTES_LENGTH, H_BYTES_OFFSET, H_CONSUMED, H_FINDINGS, H_FORMAT,
    H_LIMIT, H_REQUESTED, H_REQUIRED, H_REQUIRED_FINDINGS, H_STRINGS, H_TAGS, H_TERMINATION,
    H_USAGE, HEADER_SLOTS, Q_LAST, Q_LINE, Q_LOCATION, Q_MATCH, Q_MATCH_RANGE, Q_RULE_ID, Q_SECRET,
    Q_SECRET_RANGE, R_DESCRIPTION, R_ENTROPY, R_FINGERPRINT, R_LAST, R_LINE, R_LOCATION, R_MATCH,
    R_MATCH_RANGE, R_REQUIRED_COUNT, R_REQUIRED_START, R_RULE_ID, R_SECRET, R_SECRET_RANGE,
    R_TAG_COUNT, R_TAG_START, RECORD_SLOTS, REQUIRED_SLOTS, TERMINATION_RESULT_TOO_LARGE,
};
use crate::abi::MAX_PATH_BYTES;
use crate::abi::{
    ERROR_INVALID_ARGUMENT, OPTION_ALLOW_COMMENTS, OPTION_BASE64_MODE, OPTION_DECODE_DEPTH,
    OPTION_MAX_COLLECTED_SPANS, OPTION_MAX_DECODED_BYTES, OPTION_MAX_FINDING_PAYLOAD_BYTES,
    OPTION_MAX_FINDING_RECORDS, OPTION_MAX_INPUT_BYTES, OPTION_MAX_NORMALIZATION_BYTES,
    OPTION_MAX_WORK_UNITS, OPTION_REDACTION_PERCENT, OPTION_SCAN_ON_CALLER_THREAD, OPTION_WORKERS,
    SCAN_SET_ALLOW_COMMENTS, SCAN_SET_BASE64_MODE, SCAN_SET_DEADLINE, SCAN_SET_DECODE_DEPTH,
    SCAN_SET_MAX_COLLECTED_SPANS, SCAN_SET_MAX_DECODED_BYTES, SCAN_SET_MAX_FINDING_PAYLOAD_BYTES,
    SCAN_SET_MAX_FINDING_RECORDS, SCAN_SET_MAX_NORMALIZATION_BYTES, SCAN_SET_MAX_WORK_UNITS,
    SCAN_SET_REDACTION_PERCENT, StatusView, TERMINATION_BUDGET, TERMINATION_CANCELLED,
    TERMINATION_COMPLETE, TERMINATION_DEADLINE, TERMINATION_OTHER, UNLIMITED,
};
use crate::handles::{FfiError, Options, ScanRequest};
use crate::harness::Reader;

/// Bytes in one slot of a packed result.
const SLOT_BYTES: usize = 8;

/// `Number.MAX_SAFE_INTEGER`, 2^53 - 1.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// The line size of the large results. Their findings alternate between
/// two shared lines of this size, so each finding adds a whole line to the
/// packed size while the inputs stay small.
const LARGE_LINE_BYTES: usize = 1 << 20;

/// The fewest findings of a large result: enough lines to pass 2,048 MiB,
/// the `-rss_limit_mb` and so the largest single allocation that a fuzz
/// campaign allows.
const LARGE_FINDINGS: usize = 2049;

/// A slot value as a whole number below 2^53.
///
/// # Panics
///
/// Panics for any other value.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "checked to be a whole number below 2^53 first"
)]
pub fn index(value: f64) -> usize {
    assert!(
        (0.0..=9_007_199_254_740_991.0).contains(&value) && value.fract() == 0.0,
        "{value} is not a whole number below 2^53"
    );
    value as usize
}

/// A count or offset as the slot value that holds it exactly.
#[expect(
    clippy::cast_precision_loss,
    reason = "the drivers keep every count and offset below 2^53"
)]
fn exact(value: u64) -> f64 {
    assert!(value <= MAX_SAFE_INTEGER, "{value} is 2^53 or more");
    value as f64
}

fn exact_usize(value: usize) -> f64 {
    exact(u64::try_from(value).unwrap_or(u64::MAX))
}

/// The first `count` slots of a packed result.
///
/// # Panics
///
/// Panics when the buffer is shorter.
#[must_use]
pub fn slots(buffer: &[u8], count: usize) -> Vec<f64> {
    let bytes = count * SLOT_BYTES;
    assert!(
        buffer.len() >= bytes,
        "{} bytes hold no {count} slots",
        buffer.len()
    );
    buffer[..bytes]
        .chunks_exact(SLOT_BYTES)
        .map(|chunk| {
            let mut slot = [0; SLOT_BYTES];
            slot.copy_from_slice(chunk);
            f64::from_ne_bytes(slot)
        })
        .collect()
}

/// A finding read back from a packed result.
#[derive(Debug, PartialEq)]
pub struct UnpackedFinding {
    /// The rule ID.
    pub rule_id: Vec<u8>,
    /// The rule description.
    pub description: Vec<u8>,
    /// The fingerprint.
    pub fingerprint: Vec<u8>,
    /// The tags, in order.
    pub tags: Vec<Vec<u8>>,
    /// The secret bytes.
    pub secret: Vec<u8>,
    /// The match bytes.
    pub matched: Vec<u8>,
    /// The line bytes.
    pub line: Vec<u8>,
    /// Where the secret, the match and the line start in the byte region.
    pub offsets: [usize; 3],
    /// Start line, end line, start column and end column.
    pub location: [f64; 4],
    /// The line and column of the last byte.
    pub last: [f64; 2],
    /// Secret start and end in the input, or -1 and -1.
    pub secret_range: [f64; 2],
    /// Match start and end in the input, or -1 and -1.
    pub match_range: [f64; 2],
    /// The entropy.
    pub entropy: f64,
    /// The required findings, in order.
    pub required: Vec<UnpackedRequired>,
}

/// A required finding read back from a packed result.
#[derive(Debug, PartialEq)]
pub struct UnpackedRequired {
    /// The rule ID.
    pub rule_id: Vec<u8>,
    /// The secret bytes.
    pub secret: Vec<u8>,
    /// The match bytes.
    pub matched: Vec<u8>,
    /// The line bytes.
    pub line: Vec<u8>,
    /// Where the secret, the match and the line start in the byte region.
    pub offsets: [usize; 3],
    /// Start line, end line, start column and end column.
    pub location: [f64; 4],
    /// The line and column of the last byte.
    pub last: [f64; 2],
    /// Secret start and end in the input, or -1 and -1.
    pub secret_range: [f64; 2],
    /// Match start and end in the input, or -1 and -1.
    pub match_range: [f64; 2],
}

/// A packed result read back.
#[derive(Debug)]
pub struct Unpacked {
    /// The header slots.
    pub header: Vec<f64>,
    /// The string table.
    pub strings: Vec<Vec<u8>>,
    /// The findings.
    pub findings: Vec<UnpackedFinding>,
}

/// Bytes `length` long at `offset` in the byte region.
fn span(region: &[u8], offset: f64, length: f64) -> (usize, Vec<u8>) {
    let start = index(offset);
    let end = start
        .checked_add(index(length))
        .filter(|end| *end <= region.len())
        .unwrap_or_else(|| panic!("bytes at {offset} for {length} leave the byte region"));
    (start, region[start..end].to_vec())
}

/// An input range: whole numbers in order, or -1 and -1.
#[expect(clippy::float_cmp, reason = "-1 is an exact sentinel")]
fn range(slots: &[f64]) -> [f64; 2] {
    let pair = [slots[0], slots[1]];
    if pair != [-1.0, -1.0] {
        assert!(
            index(pair[0]) <= index(pair[1]),
            "range {pair:?} is reversed"
        );
    }
    pair
}

/// Reads a packed result as the TypeScript reader does, and checks the
/// layout of the module docs of `pack`: the header counts and offsets, a
/// string table whose bytes start the byte region back to back, records
/// whose tags and required records follow one another, and finding bytes
/// that follow the string bytes in finding order, each finding's required
/// findings after it, where a line can only point to the line just before
/// it.
///
/// # Panics
///
/// Panics when the buffer breaks the layout.
#[must_use]
#[expect(
    clippy::float_cmp,
    reason = "slots hold whole numbers, compared exactly"
)]
#[expect(
    clippy::too_many_lines,
    reason = "the checks follow the layout in the module docs of `pack`, in order"
)]
pub fn unpack(buffer: &[u8]) -> Unpacked {
    let header = slots(buffer, HEADER_SLOTS);
    assert_eq!(header[H_FORMAT], f64::from(FORMAT_VERSION));
    let termination = header[H_TERMINATION];
    assert!(
        [
            TERMINATION_COMPLETE,
            TERMINATION_CANCELLED,
            TERMINATION_DEADLINE,
            TERMINATION_BUDGET,
            TERMINATION_OTHER,
            TERMINATION_RESULT_TOO_LARGE,
        ]
        .into_iter()
        .any(|known| f64::from(known) == termination),
        "unknown termination {termination}"
    );
    let findings = index(header[H_FINDINGS]);
    let strings = index(header[H_STRINGS]);
    let tags = index(header[H_TAGS]);
    let bytes_offset = index(header[H_BYTES_OFFSET]);
    let bytes_length = index(header[H_BYTES_LENGTH]);
    let required_records = index(header[H_REQUIRED_FINDINGS]);
    assert_eq!(
        bytes_offset,
        (HEADER_SLOTS
            + 2 * strings
            + RECORD_SLOTS * findings
            + tags
            + REQUIRED_SLOTS * required_records)
            * SLOT_BYTES
    );
    assert_eq!(bytes_offset + bytes_length, buffer.len());
    if termination == f64::from(TERMINATION_RESULT_TOO_LARGE) {
        // The size the result would have had, which can be Infinity.
        assert!(header[H_REQUIRED] >= exact_usize(buffer.len()));
    } else {
        assert_eq!(index(header[H_REQUIRED]), buffer.len());
    }
    if termination != f64::from(TERMINATION_COMPLETE) {
        assert_eq!(
            [findings, strings, tags, bytes_length, required_records],
            [0; 5]
        );
    }
    let all = slots(buffer, bytes_offset / SLOT_BYTES);
    let region = &buffer[bytes_offset..];
    let mut next = 0;
    let table: Vec<Vec<u8>> = (0..strings)
        .map(|at| {
            let slot = HEADER_SLOTS + 2 * at;
            let (start, bytes) = span(region, all[slot], all[slot + 1]);
            assert_eq!(start, next, "string {at} is not after the one before it");
            next += bytes.len();
            bytes
        })
        .collect();
    let string = |slot: f64| table[index(slot)].clone();
    let records = HEADER_SLOTS + 2 * strings;
    let tag_slots = records + RECORD_SLOTS * findings;
    let required_slots = tag_slots + tags;
    let mut next_tag = 0;
    let mut next_required = 0;
    let mut previous_line: Option<(usize, usize)> = None;
    let mut unpacked = Vec::with_capacity(findings);
    for at in 0..findings {
        let record = &all[records + RECORD_SLOTS * at..][..RECORD_SLOTS];
        assert_eq!(index(record[R_TAG_START]), next_tag);
        let tag_count = index(record[R_TAG_COUNT]);
        assert!(
            next_tag + tag_count <= tags,
            "finding {at} has tags past the tag slots"
        );
        let finding_tags = all[tag_slots + next_tag..][..tag_count]
            .iter()
            .map(|tag| string(*tag))
            .collect();
        next_tag += tag_count;
        let (texts, offsets) = read_texts(
            region,
            [R_SECRET, R_MATCH, R_LINE].map(|slot| [record[slot], record[slot + 1]]),
            &mut next,
            &mut previous_line,
        );
        let [secret, matched, line] = texts;
        let location = read_location(&record[R_LOCATION..R_LOCATION + 4]);
        assert_eq!(index(record[R_REQUIRED_START]), next_required);
        let required_count = index(record[R_REQUIRED_COUNT]);
        assert!(
            next_required + required_count <= required_records,
            "finding {at} has required records past the required slots"
        );
        let required = (0..required_count)
            .map(|slot| {
                let slots = &all[required_slots + REQUIRED_SLOTS * (next_required + slot)..]
                    [..REQUIRED_SLOTS];
                let (texts, offsets) = read_texts(
                    region,
                    [Q_SECRET, Q_MATCH, Q_LINE].map(|slot| [slots[slot], slots[slot + 1]]),
                    &mut next,
                    &mut previous_line,
                );
                let [secret, matched, line] = texts;
                UnpackedRequired {
                    rule_id: string(slots[Q_RULE_ID]),
                    secret,
                    matched,
                    line,
                    offsets,
                    location: read_location(&slots[Q_LOCATION..Q_LOCATION + 4]),
                    last: read_last(&slots[Q_LAST..Q_LAST + 2]),
                    secret_range: range(&slots[Q_SECRET_RANGE..]),
                    match_range: range(&slots[Q_MATCH_RANGE..]),
                }
            })
            .collect();
        next_required += required_count;
        unpacked.push(UnpackedFinding {
            rule_id: string(record[R_RULE_ID]),
            description: string(record[R_DESCRIPTION]),
            fingerprint: string(record[R_FINGERPRINT]),
            tags: finding_tags,
            secret,
            matched,
            line,
            offsets,
            location,
            last: read_last(&record[R_LAST..R_LAST + 2]),
            secret_range: range(&record[R_SECRET_RANGE..]),
            match_range: range(&record[R_MATCH_RANGE..]),
            entropy: record[R_ENTROPY],
            required,
        });
    }
    assert_eq!(next_tag, tags, "tag slots that no finding uses");
    assert_eq!(
        next_required, required_records,
        "required records that no finding uses"
    );
    assert_eq!(next, bytes_length, "bytes that no string or finding uses");
    Unpacked {
        header,
        strings: table,
        findings: unpacked,
    }
}

/// Reads the secret, match and line of one record: the secret and the
/// match at `next`, and the line at `next` or at the line just before it.
fn read_texts(
    region: &[u8],
    slots: [[f64; 2]; 3],
    next: &mut usize,
    previous_line: &mut Option<(usize, usize)>,
) -> ([Vec<u8>; 3], [usize; 3]) {
    let (secret_offset, secret) = span(region, slots[0][0], slots[0][1]);
    assert_eq!(secret_offset, *next, "a secret is out of order");
    *next += secret.len();
    let (match_offset, matched) = span(region, slots[1][0], slots[1][1]);
    assert_eq!(match_offset, *next, "a match is out of order");
    *next += matched.len();
    let (line_offset, line) = span(region, slots[2][0], slots[2][1]);
    if line_offset == *next {
        *next += line.len();
    } else {
        assert_eq!(
            *previous_line,
            Some((line_offset, line.len())),
            "a line is neither new nor the previous line"
        );
    }
    *previous_line = Some((line_offset, line.len()));
    (
        [secret, matched, line],
        [secret_offset, match_offset, line_offset],
    )
}

/// The last line and column slots: whole numbers.
fn read_last(slots: &[f64]) -> [f64; 2] {
    let last = [slots[0], slots[1]];
    for value in last {
        let _ = index(value);
    }
    last
}

/// Four location slots: whole numbers, the start line not after the end.
fn read_location(slots: &[f64]) -> [f64; 4] {
    let location = [slots[0], slots[1], slots[2], slots[3]];
    assert!(index(location[0]) <= index(location[1]));
    for column in &location[2..] {
        let _ = index(*column);
    }
    location
}

/// A fuzz byte as a slot value. Most kinds are the special and edge values
/// of the option rules.
fn slot_value(reader: &mut Reader<'_>) -> f64 {
    const SAFE: f64 = 9_007_199_254_740_991.0;
    let kind = reader.byte();
    let value = f64::from(reader.byte());
    match kind % 16 {
        0 => f64::NAN,
        1 => f64::INFINITY,
        2 => f64::NEG_INFINITY,
        3 => -0.0,
        6 => value + 0.5,
        7 => -value - 1.0,
        8 => SAFE - value,
        9 => SAFE + 1.0 + 2.0 * value,
        10 => 256.0 + value,
        11 => f64::from_bits(reader.u64()),
        12 => value / 4.0,
        13 => {
            [f64::MAX, f64::MIN_POSITIVE, f64::from_bits(1), 1e300][usize::from(reader.byte() % 4)]
        }
        14 => f64::from_bits(0xfff8_0000_0000_0000 | (reader.u64() >> 13)),
        15 => f64::from(u16::from_be_bytes([reader.byte(), reader.byte()])),
        _ => value,
    }
}

/// What a slot sets under the rules of the `options` module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// `NaN`: the setting stays as it is.
    Unset,
    /// A value the setting accepts.
    Value(u64),
    /// A value the setting rejects.
    Invalid,
}

/// `NaN`, or a whole number from 0 to `max`, which is below 2^53.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::float_cmp,
    reason = "a value is whole when it survives the round trip through u64"
)]
fn whole_slot(value: f64, max: u64) -> Slot {
    if value.is_nan() {
        return Slot::Unset;
    }
    let whole = value as u64;
    if whole as f64 == value && whole <= max {
        Slot::Value(whole)
    } else {
        Slot::Invalid
    }
}

/// The rule of each slot: engine slots 0 to 12, of which scan arguments
/// use 0 to 9.
fn slot_rule(slot: usize, value: f64) -> Slot {
    match slot {
        0 => whole_slot(value, MAX_SAFE_INTEGER),
        1 | 3 => whole_slot(value, 1),
        2 => whole_slot(value, 100),
        10 => match whole_slot(value, 256) {
            Slot::Value(0) => Slot::Invalid,
            other => other,
        },
        _ if value == f64::INFINITY => Slot::Value(UNLIMITED),
        _ => whole_slot(value, MAX_SAFE_INTEGER),
    }
}

/// Checks that `result` is the invalid-argument error of the first invalid
/// slot, or of the slot count.
fn rejected<T>(result: Result<T, FfiError>, message: &str) {
    let Err(error) = result else {
        panic!("accepted, expected an error starting {message:?}");
    };
    assert_eq!(error.kind(), ERROR_INVALID_ARGUMENT, "{}", error.message());
    assert!(
        error.message().starts_with(message),
        "{:?} does not start with {message:?}",
        error.message()
    );
}

fn first_invalid(rules: &[Slot]) -> Option<usize> {
    rules.iter().position(|rule| *rule == Slot::Invalid)
}

fn check_engine_settings(slots: &[f64]) {
    let result = engine_settings(slots);
    if slots.len() != ENGINE_SLOTS {
        return rejected(result, "engine options must have 13 slots");
    }
    let rules: Vec<Slot> = slots
        .iter()
        .enumerate()
        .map(|(slot, value)| slot_rule(slot, *value))
        .collect();
    if let Some(slot) = first_invalid(&rules) {
        return rejected(result, &format!("option slot {slot} ("));
    }
    let settings = result.unwrap_or_else(|error| panic!("valid slots: {}", error.message()));
    let mut expected = Options::default();
    for (slot, key) in [
        (0, OPTION_DECODE_DEPTH),
        (1, OPTION_BASE64_MODE),
        (2, OPTION_REDACTION_PERCENT),
        (4, OPTION_MAX_DECODED_BYTES),
        (5, OPTION_MAX_WORK_UNITS),
        (6, OPTION_MAX_FINDING_RECORDS),
        (7, OPTION_MAX_FINDING_PAYLOAD_BYTES),
        (8, OPTION_MAX_COLLECTED_SPANS),
        (9, OPTION_MAX_NORMALIZATION_BYTES),
        (10, OPTION_WORKERS),
        (11, OPTION_MAX_INPUT_BYTES),
    ] {
        if let Slot::Value(value) = rules[slot] {
            assert!(expected.set_u64(key, value).is_ok(), "slot {slot}");
        }
    }
    if let Slot::Value(value) = rules[3] {
        assert!(expected.set_bool(OPTION_ALLOW_COMMENTS, value == 1).is_ok());
    }
    assert!(
        expected
            .set_bool(OPTION_SCAN_ON_CALLER_THREAD, true)
            .is_ok()
    );
    assert_eq!(format!("{:?}", settings.options), format!("{expected:?}"));
    let max_result_bytes = match rules[12] {
        Slot::Value(value) => value,
        _ => DEFAULT_MAX_RESULT_BYTES,
    };
    assert_eq!(settings.max_result_bytes, max_result_bytes);
}

/// Milliseconds as whole nanoseconds, rounded down, and at most
/// `u64::MAX`.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "checked to be below 2^64 first"
)]
fn nanoseconds(ms: f64) -> u64 {
    let ns = (ms * 1e6).floor();
    if ns >= 18_446_744_073_709_551_616.0 {
        u64::MAX
    } else {
        ns as u64
    }
}

fn check_scan_request(path: &[u8], slots: Option<&[f64]>, ms: Option<f64>) {
    let result = scan_request(path, slots, ms);
    if path.len() > MAX_PATH_BYTES {
        return rejected(result, "");
    }
    let mut expected = ScanRequest {
        path,
        ..ScanRequest::default()
    };
    if let Some(slots) = slots {
        if slots.len() != DETECTION_SLOTS {
            return rejected(result, "scan options must have 10 slots");
        }
        let rules: Vec<Slot> = slots
            .iter()
            .enumerate()
            .map(|(slot, value)| slot_rule(slot, *value))
            .collect();
        if let Some(slot) = first_invalid(&rules) {
            return rejected(result, &format!("option slot {slot} ("));
        }
        let fields = [
            (SCAN_SET_DECODE_DEPTH, &mut expected.decode_depth),
            (SCAN_SET_BASE64_MODE, &mut expected.base64_mode),
            (SCAN_SET_REDACTION_PERCENT, &mut expected.redaction_percent),
            (SCAN_SET_ALLOW_COMMENTS, &mut 0),
            (SCAN_SET_MAX_DECODED_BYTES, &mut expected.max_decoded_bytes),
            (SCAN_SET_MAX_WORK_UNITS, &mut expected.max_work_units),
            (
                SCAN_SET_MAX_FINDING_RECORDS,
                &mut expected.max_finding_records,
            ),
            (
                SCAN_SET_MAX_FINDING_PAYLOAD_BYTES,
                &mut expected.max_finding_payload_bytes,
            ),
            (
                SCAN_SET_MAX_COLLECTED_SPANS,
                &mut expected.max_collected_spans,
            ),
            (
                SCAN_SET_MAX_NORMALIZATION_BYTES,
                &mut expected.max_normalization_bytes,
            ),
        ];
        let mut overrides = 0;
        for ((bit, field), rule) in fields.into_iter().zip(&rules) {
            if let Slot::Value(value) = rule {
                overrides |= bit;
                *field = *value;
            }
        }
        expected.overrides = overrides;
        expected.allow_comments = rules[3] == Slot::Value(1);
    }
    if let Some(ms) = ms {
        if ms.is_nan() || ms < 0.0 {
            return rejected(result, "the time left must be 0 or more milliseconds");
        }
        expected.overrides |= SCAN_SET_DEADLINE;
        expected.deadline_ns = nanoseconds(ms);
    }
    let request = result.unwrap_or_else(|error| panic!("valid arguments: {}", error.message()));
    assert_eq!(format!("{request:?}"), format!("{expected:?}"));
}

/// Reads engine option slots and scan arguments from fuzz bytes, passes
/// them to the option reader and checks the outcome against the slot
/// rules: the first invalid slot fails with its number, and valid slots
/// give exactly the options and overrides that they set.
///
/// The input is the engine slot count byte (13 unless it is 7 modulo 8,
/// then the next byte modulo 16), the engine slots, a control byte, the
/// path length, the scan slots and the time left. Each slot is a kind byte
/// and a value byte, with eight more bytes for raw bits and two more for a
/// 16-bit value.
///
/// # Panics
///
/// Panics when the option reader breaks the rules.
pub fn exercise_options(data: &[u8]) {
    let mut reader = Reader(data);
    let count = match reader.byte() {
        byte if byte % 8 == 7 => usize::from(reader.byte() % 16),
        _ => ENGINE_SLOTS,
    };
    let engine: Vec<f64> = (0..count).map(|_| slot_value(&mut reader)).collect();
    check_engine_settings(&engine);
    // Bit 0: scan slots; bit 1: a time left; bits 2 and 3: the path
    // length; bit 4: a scan slot count other than 10.
    let control = reader.byte();
    let path_len = match (control >> 2) % 4 {
        0 => usize::from(reader.byte()),
        1 => MAX_PATH_BYTES,
        2 => MAX_PATH_BYTES + 1,
        _ => usize::from(reader.byte()) * 129,
    };
    let path = vec![b'p'; path_len];
    let scan = (control & 1 != 0).then(|| {
        let count = if control & 16 == 0 {
            DETECTION_SLOTS
        } else {
            usize::from(reader.byte() % 16)
        };
        (0..count)
            .map(|_| slot_value(&mut reader))
            .collect::<Vec<_>>()
    });
    let ms = (control & 2 != 0).then(|| slot_value(&mut reader));
    check_scan_request(&path, scan.as_deref(), ms);
}

/// A number below 2^53: one byte below `0xf0`, or else the next eight
/// bytes.
fn number(reader: &mut Reader<'_>) -> u64 {
    match reader.byte() {
        byte if byte < 0xf0 => u64::from(byte),
        _ => reader.u64() & MAX_SAFE_INTEGER,
    }
}

fn small(reader: &mut Reader<'_>) -> usize {
    usize::try_from(number(reader) >> 1).unwrap_or(usize::MAX >> 1)
}

fn status(reader: &mut Reader<'_>) -> StatusView {
    let termination = match reader.byte() % 8 {
        4 => TERMINATION_CANCELLED,
        5 => TERMINATION_DEADLINE,
        6 => TERMINATION_BUDGET,
        7 => TERMINATION_OTHER,
        _ => TERMINATION_COMPLETE,
    };
    let budget = i32::from(reader.byte() % 7);
    let mut numbers = [0; 9];
    for value in &mut numbers {
        *value = number(reader);
    }
    StatusView {
        termination,
        budget,
        limit: numbers[0],
        consumed: numbers[1],
        requested: numbers[2],
        decoded_bytes: numbers[3],
        work_units: numbers[4],
        finding_records: numbers[5],
        finding_payload_bytes: numbers[6],
        collected_spans: numbers[7],
        normalization_bytes: numbers[8],
    }
}

/// Whether two lines are the same bytes at the same address.
fn same_address(previous: Option<&[u8]>, line: &[u8]) -> bool {
    previous.is_some_and(|previous| {
        std::ptr::eq(previous.as_ptr(), line.as_ptr()) && previous.len() == line.len()
    })
}

/// Each rule ID, description, fingerprint and tag once, in the order they
/// first appear.
fn distinct_strings(findings: &[Finding]) -> Vec<&[u8]> {
    let mut strings: Vec<&[u8]> = Vec::new();
    for finding in findings {
        let own = [
            finding.rule_id(),
            finding.description(),
            finding.fingerprint(),
        ];
        let required = finding
            .required_findings()
            .iter()
            .map(RequiredFinding::rule_id);
        for string in own.into_iter().chain(finding.tags()).chain(required) {
            if !strings.contains(&string.as_bytes()) {
                strings.push(string.as_bytes());
            }
        }
    }
    strings
}

/// The size of a complete packed result, from the layout in the `pack`
/// module docs.
fn packed_size(findings: &[Finding]) -> u64 {
    let strings = distinct_strings(findings);
    let string_bytes: usize = strings.iter().map(|string| string.len()).sum();
    let tags: usize = findings.iter().map(|finding| finding.tags().len()).sum();
    let required: usize = findings
        .iter()
        .map(|finding| finding.required_findings().len())
        .sum();
    let mut finding_bytes = 0;
    let mut previous: Option<&[u8]> = None;
    for finding in findings {
        let own = std::iter::once((finding.secret(), finding.match_text(), finding.line()));
        let helpers = finding
            .required_findings()
            .iter()
            .map(|required| (required.secret(), required.match_text(), required.line()));
        for (secret, matched, line) in own.chain(helpers) {
            finding_bytes += secret.len() + matched.len();
            let line = line.as_bytes();
            if !same_address(previous, line) {
                finding_bytes += line.len();
            }
            previous = Some(line);
        }
    }
    let slots = HEADER_SLOTS
        + 2 * strings.len()
        + RECORD_SLOTS * findings.len()
        + tags
        + REQUIRED_SLOTS * required;
    u64::try_from(slots * SLOT_BYTES + string_bytes + finding_bytes).unwrap_or(u64::MAX)
}

#[expect(
    clippy::float_cmp,
    reason = "slots hold whole numbers, compared exactly"
)]
fn check_status(header: &[f64], status: &StatusView) {
    assert_eq!(header[H_BUDGET], f64::from(status.budget));
    let numbers = [
        (H_LIMIT, status.limit),
        (H_CONSUMED, status.consumed),
        (H_REQUESTED, status.requested),
        (H_USAGE, status.decoded_bytes),
        (H_USAGE + 1, status.work_units),
        (H_USAGE + 2, status.finding_records),
        (H_USAGE + 3, status.finding_payload_bytes),
        (H_USAGE + 4, status.collected_spans),
        (H_USAGE + 5, status.normalization_bytes),
    ];
    for (slot, value) in numbers {
        assert_eq!(u64::try_from(index(header[slot])), Ok(value), "slot {slot}");
    }
}

fn location_slots(location: Location) -> [f64; 4] {
    [
        location.start_line(),
        location.end_line(),
        location.start_column(),
        location.end_column(),
    ]
    .map(exact_usize)
}

fn last_slots(location: Location) -> [f64; 2] {
    [location.last_line(), location.last_column()].map(exact_usize)
}

fn range_slots(range: FindingRange) -> [f64; 2] {
    range.exact().map_or([-1.0, -1.0], |range| {
        [exact_usize(range.start()), exact_usize(range.end())]
    })
}

/// Packs `findings` and checks the buffer: only the header for an
/// incomplete scan, only the header with the size it needed for a result
/// over `max_bytes`, and otherwise exactly the computed size, with every
/// field read back.
#[expect(
    clippy::float_cmp,
    reason = "slots hold whole numbers, compared exactly"
)]
fn check_pack(findings: &[Finding], status: &StatusView, max_bytes: u64) {
    let header_bytes = HEADER_SLOTS * SLOT_BYTES;
    let size = packed_size(findings);
    let required: Vec<&[RequiredFinding]> =
        findings.iter().map(Finding::required_findings).collect();
    let buffer = super::pack::pack(findings, &required, status, max_bytes)
        .unwrap_or_else(|error| panic!("pack failed: {}", error.message()));
    let capacity = buffer.capacity();
    let unpacked = unpack(&buffer);
    let header = &unpacked.header;
    check_status(header, status);
    if status.termination != TERMINATION_COMPLETE {
        assert_eq!(header[H_TERMINATION], f64::from(status.termination));
        assert_eq!(buffer.len(), header_bytes);
        return;
    }
    if max_bytes != UNLIMITED && size > max_bytes {
        // Only the header, in a buffer of its own size: the result buffer
        // was never allocated.
        assert_eq!(
            header[H_TERMINATION],
            f64::from(TERMINATION_RESULT_TOO_LARGE)
        );
        assert_eq!((buffer.len(), capacity), (header_bytes, header_bytes));
        assert_eq!(header[H_REQUIRED], exact(size));
        return;
    }
    assert_eq!(header[H_TERMINATION], f64::from(TERMINATION_COMPLETE));
    // The size computed first is the size written: the buffer is exactly
    // as long as the layout says and never grew past its reservation.
    assert_eq!(u64::try_from(buffer.len()), Ok(size));
    assert_eq!(capacity, buffer.len());
    let strings = distinct_strings(findings);
    assert_eq!(unpacked.strings.len(), strings.len());
    for string in strings {
        assert!(unpacked.strings.iter().any(|read| read == string));
    }
    assert_eq!(unpacked.findings.len(), findings.len());
    let mut previous: Option<(&[u8], usize)> = None;
    for (read, finding) in unpacked.findings.iter().zip(findings) {
        assert_eq!(read.rule_id, finding.rule_id().as_bytes());
        assert_eq!(read.description, finding.description().as_bytes());
        assert_eq!(read.fingerprint, finding.fingerprint().as_bytes());
        let tags: Vec<&[u8]> = finding.tags().iter().map(ByteText::as_bytes).collect();
        assert_eq!(read.tags, tags);
        assert_eq!(read.secret, finding.secret().as_bytes());
        assert_eq!(read.matched, finding.match_text().as_bytes());
        let line = finding.line().as_bytes();
        assert_eq!(read.line, line);
        // A line at the address of the line just before it is stored once.
        check_line(&mut previous, line, read.offsets, read.matched.len());
        assert_eq!(read.location, location_slots(finding.location()));
        assert_eq!(read.last, last_slots(finding.location()));
        assert_eq!(read.secret_range, range_slots(finding.secret_range()));
        assert_eq!(read.match_range, range_slots(finding.match_range()));
        assert_eq!(
            read.entropy.to_bits(),
            f64::from(finding.entropy()).to_bits()
        );
        assert_eq!(read.required.len(), finding.required_findings().len());
        for (read, required) in read.required.iter().zip(finding.required_findings()) {
            assert_eq!(read.rule_id, required.rule_id().as_bytes());
            assert_eq!(read.secret, required.secret().as_bytes());
            assert_eq!(read.matched, required.match_text().as_bytes());
            let line = required.line().as_bytes();
            assert_eq!(read.line, line);
            check_line(&mut previous, line, read.offsets, read.matched.len());
            assert_eq!(read.location, location_slots(required.location()));
            assert_eq!(read.last, last_slots(required.location()));
            assert_eq!(read.secret_range, range_slots(required.secret_range()));
            assert_eq!(read.match_range, range_slots(required.match_range()));
        }
    }
}

/// Checks that `line` is stored after its match, or points to the line just
/// before it when that line has the same address.
fn check_line<'a>(
    previous: &mut Option<(&'a [u8], usize)>,
    line: &'a [u8],
    offsets: [usize; 3],
    match_len: usize,
) {
    match *previous {
        Some((bytes, at)) if same_address(Some(bytes), line) => assert_eq!(offsets[2], at),
        _ => assert_eq!(offsets[2], offsets[1] + match_len),
    }
    *previous = Some((line, offsets[2]));
}

fn bytes(reader: &mut Reader<'_>, len: usize) -> Vec<u8> {
    reader.take(len).to_vec()
}

/// A length byte and that many bytes.
fn sized(reader: &mut Reader<'_>) -> Vec<u8> {
    let len = usize::from(reader.byte());
    bytes(reader, len)
}

fn finding(reader: &mut Reader<'_>, strings: &[Vec<u8>], shared: &[Arc<Vec<u8>>; 2]) -> Finding {
    let pick =
        |reader: &mut Reader<'_>| strings[usize::from(reader.byte()) % strings.len()].clone();
    let rule_id = pick(reader);
    let description = pick(reader);
    let fingerprint = pick(reader);
    let tags: Vec<Vec<u8>> = (0..reader.byte() % 4).map(|_| pick(reader)).collect();
    let secret = sized(reader);
    let matched = sized(reader);
    let line = match reader.byte() % 4 {
        0 => ByteText::from_shared(Arc::clone(&shared[0])),
        1 => ByteText::from_shared(Arc::clone(&shared[1])),
        // The same bytes as the first shared line, at another address.
        2 => ByteText::from(shared[0].as_slice()),
        _ => ByteText::from(sized(reader)),
    };
    let start_line = small(reader);
    let end_line = start_line.saturating_add(small(reader));
    let mut columns = [small(reader), small(reader)];
    if start_line == end_line {
        columns.sort_unstable();
    }
    let location = Location::new(start_line, end_line, columns[0], columns[1])
        .unwrap_or_else(|_| panic!("ordered location"));
    let range = |reader: &mut Reader<'_>| {
        if reader.byte().is_multiple_of(2) {
            return FindingRange::Unavailable;
        }
        let start = small(reader);
        ByteRange::new(start, start.saturating_add(small(reader)))
            .map_or(FindingRange::Unavailable, FindingRange::Exact)
    };
    let secret_range = range(reader);
    let match_range = range(reader);
    let required: Vec<RequiredFinding> = (0..reader.byte() % 4)
        .map(|_| {
            let line = match reader.byte() % 3 {
                0 => ByteText::from_shared(Arc::clone(&shared[0])),
                1 => ByteText::from_shared(Arc::clone(&shared[1])),
                _ => ByteText::from(sized(reader)),
            };
            RequiredFinding::builder()
                .rule_id(pick(reader))
                .secret(sized(reader))
                .match_text(sized(reader))
                .line(line)
                .location(location)
                .secret_range(range(reader))
                .match_range(range(reader))
                .build()
                .unwrap_or_else(|_| panic!("the rule ID and location are set"))
        })
        .collect();
    let entropy = match reader.byte() % 4 {
        0 => f32::from_bits(u32::from_be_bytes([
            reader.byte(),
            reader.byte(),
            reader.byte(),
            reader.byte(),
        ])),
        _ => f32::from(reader.byte()) / 16.0,
    };
    Finding::builder()
        .rule_id(rule_id)
        .description(description)
        .fingerprint(fingerprint)
        .tags(tags)
        .secret(secret)
        .match_text(matched)
        .line(line)
        .location(location)
        .secret_range(secret_range)
        .match_range(match_range)
        .entropy(entropy)
        .required_findings(required)
        .build()
        .unwrap_or_else(|_| panic!("the rule ID and location are set"))
}

/// Builds a scan outcome from fuzz bytes, packs it and checks the buffer
/// against the layout in the `pack` module docs, reading every field back.
///
/// The input is a mode byte, then the status: a termination byte, a budget
/// byte and nine numbers. A number is one byte below `0xf0`, or else the
/// next eight bytes, kept below 2^53. In the large mode, 3 modulo 4, a
/// count byte and a number for the result limit follow; the findings
/// alternate between two shared lines of 1 MiB, so the packed size passes
/// 2,048 MiB and the limit is always below it. Otherwise come a string
/// pool, two shared lines, a finding count byte, the findings, and the
/// kind of the result limit.
///
/// # Panics
///
/// Panics when the packer breaks the layout or its limits.
pub fn exercise_pack(data: &[u8]) {
    let mut reader = Reader(data);
    let large = reader.byte() % 4 == 3;
    let status = status(&mut reader);
    if large {
        let lines = [
            Arc::new(vec![0; LARGE_LINE_BYTES]),
            Arc::new(vec![0; LARGE_LINE_BYTES]),
        ];
        let count = LARGE_FINDINGS + usize::from(reader.byte()) * 8;
        let findings: Vec<Finding> = (0..count)
            .map(|at| {
                Finding::builder()
                    .rule_id("r")
                    .line(ByteText::from_shared(Arc::clone(&lines[at % 2])))
                    .location(Location::new(1, 1, 1, 1).unwrap_or_else(|_| panic!("location")))
                    .build()
                    .unwrap_or_else(|_| panic!("the rule ID and location are set"))
            })
            .collect();
        let max_bytes = number(&mut reader) % packed_size(&findings);
        return check_pack(&findings, &status, max_bytes);
    }
    let strings: Vec<Vec<u8>> = (0..=reader.byte() % 6)
        .map(|_| {
            let len = usize::from(reader.byte() % 32);
            bytes(&mut reader, len)
        })
        .collect();
    let shared = [0, 1].map(|_| {
        let len = usize::from(u16::from_be_bytes([reader.byte(), reader.byte()]) % 4096);
        Arc::new(bytes(&mut reader, len))
    });
    let findings: Vec<Finding> = (0..reader.byte() % 32)
        .map(|_| finding(&mut reader, &strings, &shared))
        .collect();
    let size = packed_size(&findings);
    let max_bytes = match reader.byte() % 6 {
        0 => UNLIMITED,
        1 => size,
        2 => size - 1,
        3 => size + number(&mut reader),
        4 => number(&mut reader),
        _ => 0,
    };
    check_pack(&findings, &status, max_bytes);
}
