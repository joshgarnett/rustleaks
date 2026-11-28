//! The option slots that the TypeScript code passes to the Node module, as
//! engine options and scan arguments. Safe Rust; it builds without the
//! `node` feature, so its tests run in plain test builds.
//!
//! Each slot is a double in a `Float64Array`. `NaN` leaves the setting as
//! it is. A limit takes `Infinity` for no limit. Every other value is a
//! whole number from 0 to 2^53 - 1 in the range of its setting.

use crate::abi::{
    ERROR_INVALID_ARGUMENT, MAX_WORKERS, OPTION_ALLOW_COMMENTS, OPTION_BASE64_MODE,
    OPTION_DECODE_DEPTH, OPTION_MAX_COLLECTED_SPANS, OPTION_MAX_DECODED_BYTES,
    OPTION_MAX_FINDING_PAYLOAD_BYTES, OPTION_MAX_FINDING_RECORDS, OPTION_MAX_INPUT_BYTES,
    OPTION_MAX_NORMALIZATION_BYTES, OPTION_MAX_WORK_UNITS, OPTION_REDACTION_PERCENT,
    OPTION_SCAN_ON_CALLER_THREAD, OPTION_WORKERS, SCAN_SET_ALLOW_COMMENTS, SCAN_SET_BASE64_MODE,
    SCAN_SET_DEADLINE, SCAN_SET_DECODE_DEPTH, SCAN_SET_MAX_COLLECTED_SPANS,
    SCAN_SET_MAX_DECODED_BYTES, SCAN_SET_MAX_FINDING_PAYLOAD_BYTES, SCAN_SET_MAX_FINDING_RECORDS,
    SCAN_SET_MAX_NORMALIZATION_BYTES, SCAN_SET_MAX_WORK_UNITS, SCAN_SET_REDACTION_PERCENT,
    UNLIMITED,
};
use crate::handles::{FfiError, Options, ScanRequest, check_path};

/// Slots of the detection settings, which both engine options and scan
/// arguments start with.
pub const DETECTION_SLOTS: usize = 10;
/// Slots of the engine options: the detection settings, then workers, the
/// input limit and the result limit.
pub const ENGINE_SLOTS: usize = 13;

/// Detection slot names, for messages.
const NAMES: [&str; ENGINE_SLOTS] = [
    "decodeDepth",
    "base64Mode",
    "redaction",
    "allowComments",
    "budget.decodedBytes",
    "budget.workUnits",
    "budget.findingRecords",
    "budget.findingPayloadBytes",
    "budget.collectedSpans",
    "budget.normalizationBytes",
    "workers",
    "maxInputBytes",
    "maxResultBytes",
];

/// The `OPTION_*` key and `SCAN_SET_*` bit of each budget slot, from slot 4.
const BUDGETS: [(u32, u64); 6] = [
    (OPTION_MAX_DECODED_BYTES, SCAN_SET_MAX_DECODED_BYTES),
    (OPTION_MAX_WORK_UNITS, SCAN_SET_MAX_WORK_UNITS),
    (OPTION_MAX_FINDING_RECORDS, SCAN_SET_MAX_FINDING_RECORDS),
    (
        OPTION_MAX_FINDING_PAYLOAD_BYTES,
        SCAN_SET_MAX_FINDING_PAYLOAD_BYTES,
    ),
    (OPTION_MAX_COLLECTED_SPANS, SCAN_SET_MAX_COLLECTED_SPANS),
    (
        OPTION_MAX_NORMALIZATION_BYTES,
        SCAN_SET_MAX_NORMALIZATION_BYTES,
    ),
];

/// The largest whole number that a double holds exactly, with every
/// smaller one: `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// The default result limit: 64 MiB.
pub const DEFAULT_MAX_RESULT_BYTES: u64 = 64 << 20;

fn invalid(slot: usize, expected: &str) -> FfiError {
    FfiError::new(
        ERROR_INVALID_ARGUMENT,
        format!("option slot {slot} ({}) must be {expected}", NAMES[slot]),
    )
}

/// A whole number in `0..=max`, or `None` for `NaN`.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "checked to be a whole number from 0 to 2^53 - 1 first"
)]
fn whole(slots: &[f64], slot: usize, max: f64, expected: &str) -> Result<Option<u64>, FfiError> {
    let value = slots[slot];
    if value.is_nan() {
        return Ok(None);
    }
    if value.fract() != 0.0 || !(0.0..=max.min(MAX_SAFE_INTEGER)).contains(&value) {
        return Err(invalid(slot, expected));
    }
    Ok(Some(value as u64))
}

/// A limit: a whole number, `Infinity` for `UNLIMITED`, or `None` for
/// `NaN`.
fn limit(slots: &[f64], slot: usize) -> Result<Option<u64>, FfiError> {
    if slots[slot] == f64::INFINITY {
        return Ok(Some(UNLIMITED));
    }
    whole(
        slots,
        slot,
        MAX_SAFE_INTEGER,
        "a whole number from 0 to 2^53 - 1, or Infinity",
    )
}

/// The detection settings that a slot list sets, as `(slot, value)` with
/// each value checked. `allowComments` is 0 or 1.
fn detection(slots: &[f64]) -> Result<[Option<u64>; DETECTION_SLOTS], FfiError> {
    let mut values = [None; DETECTION_SLOTS];
    values[0] = whole(
        slots,
        0,
        MAX_SAFE_INTEGER,
        "a whole number from 0 to 2^53 - 1",
    )?;
    values[1] = whole(slots, 1, 1.0, "0 (compatible) or 1 (extended)")?;
    values[2] = whole(slots, 2, 100.0, "a whole number from 0 to 100")?;
    values[3] = whole(slots, 3, 1.0, "0 or 1")?;
    for (slot, value) in values.iter_mut().enumerate().skip(4) {
        *value = limit(slots, slot)?;
    }
    Ok(values)
}

/// Engine settings that the engine options hold.
#[derive(Debug)]
pub struct EngineSettings {
    /// The options for [`crate::handles::EngineHandle`], which scan on the
    /// calling thread.
    pub options: Options,
    /// The result limit in bytes, or `UNLIMITED`.
    pub max_result_bytes: u64,
}

/// Turns the engine option slots into engine options that scan on the
/// calling thread. The configuration and rule IDs are set separately.
///
/// # Errors
///
/// Returns `ERROR_INVALID_ARGUMENT` for a wrong slot count or value.
pub fn engine_settings(slots: &[f64]) -> Result<EngineSettings, FfiError> {
    if slots.len() != ENGINE_SLOTS {
        return Err(FfiError::new(
            ERROR_INVALID_ARGUMENT,
            format!("engine options must have {ENGINE_SLOTS} slots"),
        ));
    }
    let values = detection(slots)?;
    let mut options = Options::default();
    let set = |options: &mut Options, key: u32, value: Option<u64>, slot: usize| {
        value.map_or(Ok(()), |value| {
            options
                .set_u64(key, value)
                .map_err(|_| invalid(slot, "a value the engine accepts"))
        })
    };
    set(&mut options, OPTION_DECODE_DEPTH, values[0], 0)?;
    set(&mut options, OPTION_BASE64_MODE, values[1], 1)?;
    set(&mut options, OPTION_REDACTION_PERCENT, values[2], 2)?;
    if let Some(allow) = values[3] {
        options
            .set_bool(OPTION_ALLOW_COMMENTS, allow == 1)
            .map_err(|_| invalid(3, "0 or 1"))?;
    }
    for (offset, (key, _)) in BUDGETS.iter().enumerate() {
        set(&mut options, *key, values[4 + offset], 4 + offset)?;
    }
    #[expect(clippy::cast_precision_loss, reason = "MAX_WORKERS is a small number")]
    let workers = whole(
        slots,
        10,
        MAX_WORKERS as f64,
        "a whole number from 1 to 256",
    )?;
    if workers == Some(0) {
        return Err(invalid(10, "a whole number from 1 to 256"));
    }
    set(&mut options, OPTION_WORKERS, workers, 10)?;
    set(&mut options, OPTION_MAX_INPUT_BYTES, limit(slots, 11)?, 11)?;
    let max_result_bytes = limit(slots, 12)?.unwrap_or(DEFAULT_MAX_RESULT_BYTES);
    options
        .set_bool(OPTION_SCAN_ON_CALLER_THREAD, true)
        .map_err(|_| FfiError::new(ERROR_INVALID_ARGUMENT, "cannot scan on the caller thread"))?;
    Ok(EngineSettings {
        options,
        max_result_bytes,
    })
}

/// The scan arguments of one scan: the path, the override slots or none,
/// and the milliseconds left before the deadline, or none for no deadline.
///
/// # Errors
///
/// Returns `ERROR_INVALID_ARGUMENT` for a path over
/// [`crate::handles::MAX_PATH_BYTES`], a wrong slot count or value, or a
/// negative or `NaN` time.
pub fn scan_request<'a>(
    path: &'a [u8],
    slots: Option<&[f64]>,
    ms_left: Option<f64>,
) -> Result<ScanRequest<'a>, FfiError> {
    check_path(path)?;
    let mut request = ScanRequest {
        path,
        ..ScanRequest::default()
    };
    if let Some(slots) = slots {
        if slots.len() != DETECTION_SLOTS {
            return Err(FfiError::new(
                ERROR_INVALID_ARGUMENT,
                format!("scan options must have {DETECTION_SLOTS} slots"),
            ));
        }
        let values = detection(slots)?;
        let mut take = |slot: usize, bit: u64, target: &mut u64| {
            if let Some(value) = values[slot] {
                request.overrides |= bit;
                *target = value;
            }
        };
        take(0, SCAN_SET_DECODE_DEPTH, &mut request.decode_depth);
        take(1, SCAN_SET_BASE64_MODE, &mut request.base64_mode);
        take(
            2,
            SCAN_SET_REDACTION_PERCENT,
            &mut request.redaction_percent,
        );
        let mut allow = 0;
        take(3, SCAN_SET_ALLOW_COMMENTS, &mut allow);
        request.allow_comments = allow == 1;
        let targets = [
            &mut request.max_decoded_bytes,
            &mut request.max_work_units,
            &mut request.max_finding_records,
            &mut request.max_finding_payload_bytes,
            &mut request.max_collected_spans,
            &mut request.max_normalization_bytes,
        ];
        let mut overrides = 0;
        for ((offset, (_, bit)), target) in BUDGETS.iter().enumerate().zip(targets) {
            if let Some(value) = values[4 + offset] {
                overrides |= bit;
                *target = value;
            }
        }
        request.overrides |= overrides;
    }
    if let Some(ms) = ms_left {
        if ms.is_nan() || ms < 0.0 {
            return Err(FfiError::new(
                ERROR_INVALID_ARGUMENT,
                "the time left must be 0 or more milliseconds",
            ));
        }
        request.overrides |= SCAN_SET_DEADLINE;
        request.deadline_ns = nanoseconds(ms);
    }
    Ok(request)
}

/// Milliseconds as whole nanoseconds, rounded down, and at most `u64::MAX`.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a float to integer cast saturates"
)]
fn nanoseconds(ms: f64) -> u64 {
    (ms * 1e6) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::ERROR_INVALID_ARGUMENT;
    use crate::handles::MAX_PATH_BYTES;

    fn unset<const N: usize>() -> [f64; N] {
        [f64::NAN; N]
    }

    #[test]
    fn unset_engine_slots_keep_the_defaults_and_scan_on_the_caller_thread() {
        let settings = engine_settings(&unset::<ENGINE_SLOTS>()).unwrap();
        assert_eq!(settings.max_result_bytes, DEFAULT_MAX_RESULT_BYTES);
        let defaults = {
            let mut options = Options::default();
            options
                .set_bool(OPTION_SCAN_ON_CALLER_THREAD, true)
                .unwrap();
            options
        };
        assert_eq!(format!("{:?}", settings.options), format!("{defaults:?}"));
    }

    #[test]
    fn engine_slots_set_each_option() {
        let mut slots = [
            5.0, 1.0, 40.0, 0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0,
        ];
        let settings = engine_settings(&slots).unwrap();
        let mut expected = Options::default();
        for (key, value) in [
            (OPTION_DECODE_DEPTH, 5),
            (OPTION_BASE64_MODE, 1),
            (OPTION_REDACTION_PERCENT, 40),
            (OPTION_MAX_DECODED_BYTES, 1),
            (OPTION_MAX_WORK_UNITS, 2),
            (OPTION_MAX_FINDING_RECORDS, 3),
            (OPTION_MAX_FINDING_PAYLOAD_BYTES, 4),
            (OPTION_MAX_COLLECTED_SPANS, 5),
            (OPTION_MAX_NORMALIZATION_BYTES, 6),
            (OPTION_WORKERS, 7),
            (OPTION_MAX_INPUT_BYTES, 8),
        ] {
            expected.set_u64(key, value).unwrap();
        }
        expected.set_bool(OPTION_ALLOW_COMMENTS, false).unwrap();
        expected
            .set_bool(OPTION_SCAN_ON_CALLER_THREAD, true)
            .unwrap();
        assert_eq!(format!("{:?}", settings.options), format!("{expected:?}"));
        assert_eq!(settings.max_result_bytes, 9);

        slots[4..10].fill(f64::INFINITY);
        slots[11] = f64::INFINITY;
        slots[12] = f64::INFINITY;
        let settings = engine_settings(&slots).unwrap();
        assert_eq!(settings.max_result_bytes, UNLIMITED);
        for (key, _) in BUDGETS {
            expected.set_u64(key, UNLIMITED).unwrap();
        }
        expected.set_u64(OPTION_MAX_INPUT_BYTES, UNLIMITED).unwrap();
        assert_eq!(format!("{:?}", settings.options), format!("{expected:?}"));
    }

    #[test]
    fn engine_slots_reject_values_out_of_range() {
        for (slot, value) in [
            (0, -1.0),
            (0, 0.5),
            (0, f64::INFINITY),
            (0, MAX_SAFE_INTEGER + 1.0),
            (1, 2.0),
            (2, 101.0),
            (3, 2.0),
            (4, -1.0),
            (4, f64::NEG_INFINITY),
            (9, 1.5),
            (10, 0.0),
            (10, 257.0),
            (10, f64::INFINITY),
            (11, -0.5),
            (12, -1.0),
        ] {
            let mut slots = unset::<ENGINE_SLOTS>();
            slots[slot] = value;
            let error = engine_settings(&slots).unwrap_err();
            assert_eq!(error.kind(), ERROR_INVALID_ARGUMENT, "{slot} {value}");
            assert!(
                error
                    .message()
                    .starts_with(&format!("option slot {slot} (")),
                "{}",
                error.message()
            );
        }
        let error = engine_settings(&unset::<DETECTION_SLOTS>()).unwrap_err();
        assert_eq!(error.message(), "engine options must have 13 slots");
    }

    #[test]
    fn scan_slots_set_override_bits_only_for_set_values() {
        let request = scan_request(b"a/b", None, None).unwrap();
        assert_eq!((request.path, request.overrides), (&b"a/b"[..], 0));

        let mut slots = unset::<DETECTION_SLOTS>();
        slots[0] = 3.0;
        slots[3] = 0.0;
        slots[6] = f64::INFINITY;
        let request = scan_request(b"", Some(&slots), Some(1.5)).unwrap();
        assert_eq!(
            request.overrides,
            SCAN_SET_DECODE_DEPTH
                | SCAN_SET_ALLOW_COMMENTS
                | SCAN_SET_MAX_FINDING_RECORDS
                | SCAN_SET_DEADLINE
        );
        assert_eq!(request.decode_depth, 3);
        assert!(!request.allow_comments);
        assert_eq!(request.max_finding_records, UNLIMITED);
        assert_eq!(request.deadline_ns, 1_500_000);

        slots[3] = 1.0;
        let request = scan_request(b"", Some(&slots), Some(0.0)).unwrap();
        assert!(request.allow_comments);
        assert_eq!(request.deadline_ns, 0);
        let request = scan_request(b"", None, Some(f64::INFINITY)).unwrap();
        assert_eq!(request.deadline_ns, u64::MAX);
    }

    #[test]
    fn scan_arguments_reject_long_paths_bad_slots_and_bad_times() {
        let path = vec![b'p'; MAX_PATH_BYTES];
        assert!(scan_request(&path, None, None).is_ok());
        let path = vec![b'p'; MAX_PATH_BYTES + 1];
        assert_eq!(
            scan_request(&path, None, None).unwrap_err().kind(),
            ERROR_INVALID_ARGUMENT
        );
        let short = unset::<3>();
        assert_eq!(
            scan_request(b"", Some(&short), None).unwrap_err().message(),
            "scan options must have 10 slots"
        );
        let mut slots = unset::<DETECTION_SLOTS>();
        slots[2] = 100.5;
        assert!(scan_request(b"", Some(&slots), None).is_err());
        for ms in [-1.0, f64::NAN] {
            assert!(scan_request(b"", None, Some(ms)).is_err());
        }
    }
}
