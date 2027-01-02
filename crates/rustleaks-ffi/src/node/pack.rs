//! Packs the outcome of one scan into the single buffer that the Node module
//! hands to JavaScript. Safe Rust; it builds without the `node` feature, so
//! its tests and Miri run in plain test builds.
//!
//! The buffer is a sequence of slots, each an IEEE 754 double in the byte
//! order of the machine, as a `Float64Array` reads it, followed by raw
//! bytes:
//!
//! 1. the header, [`HEADER_SLOTS`] slots;
//! 2. the string table, two slots for each string: offset and length in
//!    the byte region;
//! 3. the records, [`RECORD_SLOTS`] slots for each finding;
//! 4. the tag slots: for each finding, the string table index of each tag;
//! 5. the required records, [`REQUIRED_SLOTS`] slots for each required
//!    finding, those of each finding after those of the finding before it;
//! 6. the byte region: the string table bytes, then for each finding its
//!    secret, match and line bytes followed by the secret, match and line
//!    bytes of each of its required findings.
//!
//! A line that the finding or required finding just before it in that
//! order has at the same address and length is stored once, and both
//! records point to it. The path is not stored on its own, but each
//! fingerprint in the string table holds it, once for each distinct
//! fingerprint. Every number is an integer below 2^53, except the entropy,
//! and -1 marks a range that has no exact offsets. The slot numbers are the `H_*`, `R_*` and `Q_*` constants, and
//! `bindings/node/src/result.ts` reads them.

use std::collections::BTreeMap;

use rustleaks_core::model::{Finding, FindingRange, Location, RequiredFinding};

use crate::abi::{ERROR_ENGINE, StatusView, TERMINATION_COMPLETE, UNLIMITED};
use crate::handles::FfiError;

/// The version of this layout. The addon exports it, and the TypeScript
/// reader refuses any other.
pub const FORMAT_VERSION: u32 = 2;

/// The termination value of a complete scan whose buffer would be larger
/// than the result limit. The buffer then has only the header. The other
/// values are the `TERMINATION_*` values of the C ABI.
pub const TERMINATION_RESULT_TOO_LARGE: i32 = 5;

/// Slots in the header.
pub const HEADER_SLOTS: usize = 20;
/// Slots in each record.
pub const RECORD_SLOTS: usize = 24;
/// Slots in each required record.
pub const REQUIRED_SLOTS: usize = 17;
/// Bytes in one slot.
const SLOT_BYTES: usize = 8;

/// Header slot: [`FORMAT_VERSION`].
pub const H_FORMAT: usize = 0;
/// Header slot: termination.
pub const H_TERMINATION: usize = 1;
/// Header slot: the `BUDGET_*` kind of a budget termination.
pub const H_BUDGET: usize = 2;
/// Header slot: the budget's inclusive limit.
pub const H_LIMIT: usize = 3;
/// Header slot: units used before the step that did not fit.
pub const H_CONSUMED: usize = 4;
/// Header slot: units that step asked for.
pub const H_REQUESTED: usize = 5;
/// Header slot: the first of the six usage counters, in `Budget` order:
/// decoded bytes, work units, finding records, finding payload bytes,
/// collected spans, normalization bytes.
pub const H_USAGE: usize = 6;
/// Header slot: number of records.
pub const H_FINDINGS: usize = 12;
/// Header slot: number of strings in the string table.
pub const H_STRINGS: usize = 13;
/// Header slot: number of tag slots.
pub const H_TAGS: usize = 14;
/// Header slot: byte offset of the byte region.
pub const H_BYTES_OFFSET: usize = 15;
/// Header slot: length of the byte region.
pub const H_BYTES_LENGTH: usize = 16;
/// Header slot: the size of the full buffer. For a result that is too
/// large it is the size the buffer would have had.
pub const H_REQUIRED: usize = 17;
/// Header slot: number of required records.
pub const H_REQUIRED_FINDINGS: usize = 18;

/// Record slot: string index of the rule ID.
pub const R_RULE_ID: usize = 0;
/// Record slot: string index of the rule description.
pub const R_DESCRIPTION: usize = 1;
/// Record slot: index of the first tag slot.
pub const R_TAG_START: usize = 2;
/// Record slot: number of tags.
pub const R_TAG_COUNT: usize = 3;
/// Record slot: secret offset in the byte region, then its length.
pub const R_SECRET: usize = 4;
/// Record slot: match offset in the byte region, then its length.
pub const R_MATCH: usize = 6;
/// Record slot: line offset in the byte region, then its length.
pub const R_LINE: usize = 8;
/// Record slot: start line, end line, start column, end column.
pub const R_LOCATION: usize = 10;
/// Record slot: secret start and end in the input, or -1 and -1.
pub const R_SECRET_RANGE: usize = 14;
/// Record slot: match start and end in the input, or -1 and -1.
pub const R_MATCH_RANGE: usize = 16;
/// Record slot: entropy.
pub const R_ENTROPY: usize = 18;
/// Record slot: index of the first required record of the finding.
pub const R_REQUIRED_START: usize = 19;
/// Record slot: number of required records of the finding.
pub const R_REQUIRED_COUNT: usize = 20;
/// Record slot: string index of the fingerprint.
pub const R_FINGERPRINT: usize = 21;
/// Record slot: the line and column of the last byte of the match.
pub const R_LAST: usize = 22;

/// Required record slot: string index of the rule ID.
pub const Q_RULE_ID: usize = 0;
/// Required record slot: secret offset in the byte region, then its length.
pub const Q_SECRET: usize = 1;
/// Required record slot: match offset in the byte region, then its length.
pub const Q_MATCH: usize = 3;
/// Required record slot: line offset in the byte region, then its length.
pub const Q_LINE: usize = 5;
/// Required record slot: start line, end line, start column, end column.
pub const Q_LOCATION: usize = 7;
/// Required record slot: secret start and end in the input, or -1 and -1.
pub const Q_SECRET_RANGE: usize = 11;
/// Required record slot: match start and end in the input, or -1 and -1.
pub const Q_MATCH_RANGE: usize = 13;
/// Required record slot: the line and column of the last byte of the
/// match.
pub const Q_LAST: usize = 15;

/// A count or offset as a slot value. Every value that a scan produces is
/// far below 2^53, where doubles stop holding every integer.
#[expect(
    clippy::cast_precision_loss,
    reason = "counts and offsets are below 2^53"
)]
fn number(value: u64) -> f64 {
    value as f64
}

fn size(value: usize) -> f64 {
    number(u64::try_from(value).unwrap_or(u64::MAX))
}

/// What the first pass learned: the string table and the sizes.
struct Layout<'a> {
    strings: Vec<&'a [u8]>,
    index: BTreeMap<&'a [u8], usize>,
    string_bytes: usize,
    tag_slots: usize,
    required_records: usize,
    finding_bytes: usize,
}

/// The required findings of finding `index`: `required[index]`, or none.
fn required_of<'a>(required: &[&'a [RequiredFinding]], index: usize) -> &'a [RequiredFinding] {
    required.get(index).copied().unwrap_or(&[])
}

/// The secret, match and line of a finding, then of each of its required
/// findings, in the order of the byte region.
fn texts<'a>(
    finding: &'a Finding,
    required: &'a [RequiredFinding],
) -> impl Iterator<Item = [&'a [u8]; 3]> {
    std::iter::once([
        finding.secret().as_bytes(),
        finding.match_text().as_bytes(),
        finding.line().as_bytes(),
    ])
    .chain(required.iter().map(|required| {
        [
            required.secret().as_bytes(),
            required.match_text().as_bytes(),
            required.line().as_bytes(),
        ]
    }))
}

impl<'a> Layout<'a> {
    fn intern(&mut self, bytes: &'a [u8]) -> Option<()> {
        if !self.index.contains_key(bytes) {
            self.index.insert(bytes, self.strings.len());
            self.strings.push(bytes);
            self.string_bytes = self.string_bytes.checked_add(bytes.len())?;
        }
        Some(())
    }

    fn of(findings: &'a [Finding], required: &[&'a [RequiredFinding]]) -> Option<Self> {
        let mut layout = Self {
            strings: Vec::new(),
            index: BTreeMap::new(),
            string_bytes: 0,
            tag_slots: 0,
            required_records: 0,
            finding_bytes: 0,
        };
        let mut previous: Option<&[u8]> = None;
        for (index, finding) in findings.iter().enumerate() {
            let required = required_of(required, index);
            layout.intern(finding.rule_id().as_bytes())?;
            layout.intern(finding.description().as_bytes())?;
            layout.intern(finding.fingerprint().as_bytes())?;
            for tag in finding.tags() {
                layout.intern(tag.as_bytes())?;
            }
            for required in required {
                layout.intern(required.rule_id().as_bytes())?;
            }
            layout.tag_slots = layout.tag_slots.checked_add(finding.tags().len())?;
            layout.required_records = layout.required_records.checked_add(required.len())?;
            for [secret, matched, line] in texts(finding, required) {
                let mut bytes = secret.len().checked_add(matched.len())?;
                if !same_line(previous, line) {
                    bytes = bytes.checked_add(line.len())?;
                }
                layout.finding_bytes = layout.finding_bytes.checked_add(bytes)?;
                previous = Some(line);
            }
        }
        Some(layout)
    }

    /// Slots before the byte region.
    fn slots(&self, findings: usize) -> Option<usize> {
        HEADER_SLOTS
            .checked_add(self.strings.len().checked_mul(2)?)?
            .checked_add(findings.checked_mul(RECORD_SLOTS)?)?
            .checked_add(self.tag_slots)?
            .checked_add(self.required_records.checked_mul(REQUIRED_SLOTS)?)
    }
}

/// Whether `line` is the previous finding's line: the same bytes at the
/// same address. Both borrow from one result, so equal address and length
/// mean equal bytes.
fn same_line(previous: Option<&[u8]>, line: &[u8]) -> bool {
    previous.is_some_and(|previous| {
        std::ptr::eq(previous.as_ptr(), line.as_ptr()) && previous.len() == line.len()
    })
}

/// Sets the offset and length slots of bytes that start at `offset`, and
/// moves `offset` past them.
fn place(record: &mut [f64], slot: usize, offset: &mut usize, len: usize) {
    record[slot] = size(*offset);
    record[slot + 1] = size(len);
    *offset += len;
}

/// Places the secret, match and line of one finding or required finding.
/// A line at the address of the line before it points to that line.
fn place_texts<'a>(
    record: &mut [f64],
    slots: [usize; 3],
    [secret, matched, line]: [&'a [u8]; 3],
    offset: &mut usize,
    previous: &mut Option<(&'a [u8], usize)>,
) {
    place(record, slots[0], offset, secret.len());
    place(record, slots[1], offset, matched.len());
    match *previous {
        Some((bytes, at)) if same_line(Some(bytes), line) => {
            record[slots[2]] = size(at);
            record[slots[2] + 1] = size(line.len());
        }
        _ => {
            *previous = Some((line, *offset));
            place(record, slots[2], offset, line.len());
        }
    }
}

/// Sets four location slots, the two slots of the last line and column, and
/// two pairs of range slots.
fn place_position(
    record: &mut [f64],
    [location_slot, last_slot]: [usize; 2],
    location: Location,
    ranges: [(usize, FindingRange); 2],
) {
    record[location_slot] = size(location.start_line());
    record[location_slot + 1] = size(location.end_line());
    record[location_slot + 2] = size(location.start_column());
    record[location_slot + 3] = size(location.end_column());
    record[last_slot] = size(location.last_line());
    record[last_slot + 1] = size(location.last_column());
    for (slot, range) in ranges {
        let (start, end) = range.exact().map_or((-1.0, -1.0), |range| {
            (size(range.start()), size(range.end()))
        });
        record[slot] = start;
        record[slot + 1] = end;
    }
}

/// Writes slots and bytes into a buffer of a known size.
struct Writer(Vec<u8>);

impl Writer {
    fn slot(&mut self, value: f64) {
        self.0.extend_from_slice(&value.to_ne_bytes());
    }

    fn header(&mut self, status: &StatusView, termination: i32, counts: [f64; 7]) {
        let mut header = [0.0; HEADER_SLOTS];
        header[H_FORMAT] = f64::from(FORMAT_VERSION);
        header[H_TERMINATION] = f64::from(termination);
        header[H_BUDGET] = f64::from(status.budget);
        header[H_LIMIT] = number(status.limit);
        header[H_CONSUMED] = number(status.consumed);
        header[H_REQUESTED] = number(status.requested);
        for (slot, value) in header[H_USAGE..H_USAGE + 6].iter_mut().zip([
            status.decoded_bytes,
            status.work_units,
            status.finding_records,
            status.finding_payload_bytes,
            status.collected_spans,
            status.normalization_bytes,
        ]) {
            *slot = number(value);
        }
        header[H_FINDINGS..=H_REQUIRED_FINDINGS].copy_from_slice(&counts);
        for value in header {
            self.slot(value);
        }
    }
}

/// A buffer with only the header: for an incomplete scan, and for a result
/// over the limit, which then records the size it needed.
fn header_only(status: &StatusView, termination: i32, required: f64) -> Vec<u8> {
    let mut writer = Writer(Vec::with_capacity(HEADER_SLOTS * SLOT_BYTES));
    let own = size(HEADER_SLOTS * SLOT_BYTES);
    let required = if termination == TERMINATION_RESULT_TOO_LARGE {
        required
    } else {
        own
    };
    writer.header(
        status,
        termination,
        [0.0, 0.0, 0.0, own, 0.0, required, 0.0],
    );
    writer.0
}

/// Packs a scan outcome. `required[i]` are the required findings of
/// `findings[i]`, which a missing entry gives none. An incomplete scan
/// gives only the header, with
/// its usage and budget details. A complete scan whose buffer would be over
/// `max_bytes` gives only the header with [`TERMINATION_RESULT_TOO_LARGE`]
/// and the size it needed, and the buffer for the findings is never
/// allocated. `UNLIMITED` means no limit.
///
/// # Errors
///
/// Returns `ERROR_ENGINE` when the buffer cannot be allocated.
#[expect(
    clippy::too_many_lines,
    reason = "one pass writes the buffer in layout order"
)]
pub fn pack(
    findings: &[Finding],
    required: &[&[RequiredFinding]],
    status: &StatusView,
    max_bytes: u64,
) -> Result<Vec<u8>, FfiError> {
    if status.termination != TERMINATION_COMPLETE {
        return Ok(header_only(status, status.termination, 0.0));
    }
    let layout = Layout::of(findings, required);
    let total = layout.as_ref().and_then(|layout| {
        let slots = layout.slots(findings.len())?;
        slots
            .checked_mul(SLOT_BYTES)?
            .checked_add(layout.string_bytes)?
            .checked_add(layout.finding_bytes)
            .map(|total| (slots, total))
    });
    let (Some(layout), Some((slots, total))) = (layout, total) else {
        return Ok(header_only(
            status,
            TERMINATION_RESULT_TOO_LARGE,
            f64::INFINITY,
        ));
    };
    if max_bytes != UNLIMITED && u64::try_from(total).unwrap_or(u64::MAX) > max_bytes {
        return Ok(header_only(
            status,
            TERMINATION_RESULT_TOO_LARGE,
            size(total),
        ));
    }
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(total).map_err(|_| {
        FfiError::new(
            ERROR_ENGINE,
            format!("cannot allocate a result buffer of {total} bytes"),
        )
    })?;
    let mut writer = Writer(buffer);
    let bytes_offset = slots * SLOT_BYTES;
    writer.header(
        status,
        TERMINATION_COMPLETE,
        [
            size(findings.len()),
            size(layout.strings.len()),
            size(layout.tag_slots),
            size(bytes_offset),
            size(total - bytes_offset),
            size(total),
            size(layout.required_records),
        ],
    );
    // The string table: each string's place in the byte region, which
    // starts with the string bytes in table order.
    let mut offset = 0;
    for string in &layout.strings {
        writer.slot(size(offset));
        writer.slot(size(string.len()));
        offset += string.len();
    }
    // The records, with the finding bytes placed after the string bytes.
    let string_index = |bytes: &[u8]| size(layout.index.get(bytes).copied().unwrap_or(0));
    let mut tag_start = 0;
    let mut required_start = 0;
    let mut previous: Option<(&[u8], usize)> = None;
    let mut required_records = Vec::with_capacity(layout.required_records);
    for (index, finding) in findings.iter().enumerate() {
        let required = required_of(required, index);
        let mut texts = texts(finding, required);
        let mut record = [0.0; RECORD_SLOTS];
        record[R_RULE_ID] = string_index(finding.rule_id().as_bytes());
        record[R_DESCRIPTION] = string_index(finding.description().as_bytes());
        record[R_FINGERPRINT] = string_index(finding.fingerprint().as_bytes());
        record[R_TAG_START] = size(tag_start);
        record[R_TAG_COUNT] = size(finding.tags().len());
        tag_start += finding.tags().len();
        record[R_REQUIRED_START] = size(required_start);
        record[R_REQUIRED_COUNT] = size(required.len());
        required_start += required.len();
        if let Some(own) = texts.next() {
            place_texts(
                &mut record,
                [R_SECRET, R_MATCH, R_LINE],
                own,
                &mut offset,
                &mut previous,
            );
        }
        place_position(
            &mut record,
            [R_LOCATION, R_LAST],
            finding.location(),
            [
                (R_SECRET_RANGE, finding.secret_range()),
                (R_MATCH_RANGE, finding.match_range()),
            ],
        );
        record[R_ENTROPY] = f64::from(finding.entropy());
        for value in record {
            writer.slot(value);
        }
        for (required, bytes) in required.iter().zip(texts) {
            let mut slots = [0.0; REQUIRED_SLOTS];
            slots[Q_RULE_ID] = string_index(required.rule_id().as_bytes());
            place_texts(
                &mut slots,
                [Q_SECRET, Q_MATCH, Q_LINE],
                bytes,
                &mut offset,
                &mut previous,
            );
            place_position(
                &mut slots,
                [Q_LOCATION, Q_LAST],
                required.location(),
                [
                    (Q_SECRET_RANGE, required.secret_range()),
                    (Q_MATCH_RANGE, required.match_range()),
                ],
            );
            required_records.push(slots);
        }
    }
    for finding in findings {
        for tag in finding.tags() {
            writer.slot(string_index(tag.as_bytes()));
        }
    }
    for slots in required_records {
        for value in slots {
            writer.slot(value);
        }
    }
    for string in &layout.strings {
        writer.0.extend_from_slice(string);
    }
    let mut previous: Option<&[u8]> = None;
    for (index, finding) in findings.iter().enumerate() {
        for [secret, matched, line] in texts(finding, required_of(required, index)) {
            writer.0.extend_from_slice(secret);
            writer.0.extend_from_slice(matched);
            if !same_line(previous, line) {
                writer.0.extend_from_slice(line);
            }
            previous = Some(line);
        }
    }
    debug_assert_eq!(writer.0.len(), total);
    Ok(writer.0)
}

#[cfg(test)]
#[expect(
    clippy::float_cmp,
    reason = "slots hold whole numbers and exact values, compared exactly"
)]
mod tests {
    use std::sync::Arc;

    use rustleaks_core::model::{ByteRange, ByteText, FindingRange, Location};

    use super::*;
    use crate::abi::{
        BUDGET_FINDING_RECORDS, BUDGET_NONE, TERMINATION_BUDGET, TERMINATION_CANCELLED,
    };
    use crate::node::harness::{Unpacked, UnpackedFinding, index, slots, unpack};

    /// The header and the findings of a buffer, read as the TypeScript
    /// reader reads them.
    fn read_back(buffer: &[u8]) -> (Vec<f64>, Vec<UnpackedFinding>) {
        let Unpacked {
            header, findings, ..
        } = unpack(buffer);
        (header, findings)
    }

    /// The required findings that each finding holds.
    fn own_required(findings: &[Finding]) -> Vec<&[RequiredFinding]> {
        findings.iter().map(Finding::required_findings).collect()
    }

    fn complete() -> StatusView {
        StatusView {
            termination: TERMINATION_COMPLETE,
            budget: BUDGET_NONE,
            decoded_bytes: 1,
            work_units: 2,
            finding_records: 3,
            finding_payload_bytes: 4,
            collected_spans: 5,
            normalization_bytes: 6,
            ..StatusView::default()
        }
    }

    fn finding(
        rule: &str,
        tags: &[&str],
        secret: &str,
        line: ByteText,
        line_number: usize,
        exact: Option<(usize, usize)>,
    ) -> Finding {
        let range = exact.map_or(FindingRange::Unavailable, |(start, end)| {
            FindingRange::Exact(ByteRange::new(start, end).unwrap())
        });
        Finding::builder()
            .rule_id(rule)
            .description(format!("{rule} description"))
            .fingerprint(format!("app.env:{rule}:{line_number}"))
            .tags(tags.iter().copied())
            .secret(secret)
            .match_text(format!("key={secret}"))
            .line(line)
            .location(Location::new(line_number, line_number, 3, 9).unwrap())
            .secret_range(range)
            .match_range(range)
            .entropy(2.5)
            .build()
            .unwrap()
    }

    #[test]
    fn an_empty_complete_result_is_the_header_with_its_usage() {
        let buffer = pack(&[], &[], &complete(), UNLIMITED).unwrap();
        assert_eq!(buffer.len(), HEADER_SLOTS * SLOT_BYTES);
        let (header, findings) = read_back(&buffer);
        assert!(findings.is_empty());
        assert_eq!(header[H_TERMINATION], 0.0);
        assert_eq!(header[H_USAGE..H_USAGE + 6], [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]);
    }

    #[test]
    fn findings_carry_their_text_positions_and_tags() {
        let shared = Arc::new(b"one line with two key=s1 key=s2".to_vec());
        let findings = [
            finding(
                "first",
                &["a", "b"],
                "s1",
                ByteText::from_shared(Arc::clone(&shared)),
                1,
                Some((14, 20)),
            ),
            finding(
                "first",
                &["b"],
                "s2",
                ByteText::from_shared(Arc::clone(&shared)),
                1,
                None,
            ),
            finding(
                "second",
                &[],
                "s3",
                ByteText::from(&b"other line"[..]),
                2,
                Some((40, 46)),
            ),
        ];
        let buffer = pack(&findings, &own_required(&findings), &complete(), UNLIMITED).unwrap();
        let (header, read) = read_back(&buffer);
        // Strings: two rule IDs, two descriptions, two fingerprints and two
        // tags, each once.
        assert_eq!(header[H_STRINGS], 8.0);
        assert_eq!(header[H_TAGS], 3.0);
        assert_eq!(read.len(), 3);
        assert_eq!(read[0].rule_id, b"first");
        assert_eq!(read[0].description, b"first description");
        assert_eq!(read[0].fingerprint, b"app.env:first:1");
        assert_eq!(read[1].fingerprint, b"app.env:first:1");
        assert_eq!(read[2].fingerprint, b"app.env:second:2");
        assert_eq!(read[0].tags, [b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(read[1].tags, [b"b".to_vec()]);
        assert!(read[2].tags.is_empty());
        assert_eq!(read[0].secret, b"s1");
        assert_eq!(read[0].matched, b"key=s1");
        assert_eq!(read[0].line, *shared);
        assert_eq!(read[0].location, [1.0, 1.0, 3.0, 9.0]);
        assert_eq!(read[0].last, [1.0, 9.0]);
        assert_eq!(read[0].secret_range, [14.0, 20.0]);
        assert_eq!(read[0].match_range, [14.0, 20.0]);
        assert_eq!(read[1].secret_range, [-1.0, -1.0]);
        assert_eq!(read[1].match_range, [-1.0, -1.0]);
        assert_eq!(read[2].line, b"other line");
        assert_eq!(read[2].location[0], 2.0);
        assert_eq!(read[2].entropy, 2.5);
        // The shared line is stored once; the second record points to it.
        assert_eq!(read[1].line, *shared);
        assert_eq!(read[1].offsets[2], read[0].offsets[2]);
        let strings =
            b"firstfirst descriptionapp.env:first:1absecondsecond descriptionapp.env:second:2"
                .len();
        let finding_bytes = (2 + 6 + shared.len()) + (2 + 6) + (2 + 6 + 10);
        assert_eq!(index(header[H_BYTES_LENGTH]), strings + finding_bytes);
    }

    #[test]
    fn required_findings_follow_their_finding_and_share_its_line() {
        let shared = Arc::new(b"key=s1 aux=h1".to_vec());
        let helper = |secret: &str, line: ByteText, exact: Option<(usize, usize)>| {
            RequiredFinding::builder()
                .rule_id("helper")
                .secret(secret)
                .match_text(format!("aux={secret}"))
                .line(line)
                .location(Location::new(1, 1, 8, 13).unwrap())
                .secret_range(exact.map_or(FindingRange::Unavailable, |(start, end)| {
                    FindingRange::Exact(ByteRange::new(start, end).unwrap())
                }))
                .build()
                .unwrap()
        };
        let findings = [
            Finding::builder()
                .rule_id("first")
                .secret("s1")
                .match_text("key=s1")
                .line(ByteText::from_shared(Arc::clone(&shared)))
                .location(Location::new(1, 1, 1, 6).unwrap())
                .secret_range(FindingRange::Exact(ByteRange::new(4, 6).unwrap()))
                .required_findings([
                    helper(
                        "h1",
                        ByteText::from_shared(Arc::clone(&shared)),
                        Some((11, 13)),
                    ),
                    helper("h2", ByteText::from(&b"other"[..]), None),
                ])
                .build()
                .unwrap(),
            finding("second", &[], "s3", ByteText::from(&b"x"[..]), 2, None),
        ];
        let buffer = pack(&findings, &own_required(&findings), &complete(), UNLIMITED).unwrap();
        let Unpacked {
            header,
            findings: read,
            ..
        } = unpack(&buffer);
        assert_eq!(header[H_REQUIRED_FINDINGS], 2.0);
        assert_eq!(read[0].required.len(), 2);
        assert!(read[1].required.is_empty());
        let [one, two] = [&read[0].required[0], &read[0].required[1]];
        assert_eq!(one.rule_id, b"helper");
        assert_eq!(one.secret, b"h1");
        assert_eq!(one.matched, b"aux=h1");
        assert_eq!(one.location, [1.0, 1.0, 8.0, 13.0]);
        assert_eq!(one.last, [1.0, 13.0]);
        assert_eq!(one.secret_range, [11.0, 13.0]);
        assert_eq!(two.secret_range, [-1.0, -1.0]);
        assert_eq!(two.line, b"other");
        // The first helper has the finding's line at the same address, so
        // it points to the finding's copy.
        assert_eq!(one.line, *shared);
        assert_eq!(one.offsets[2], read[0].offsets[2]);

        // A masked list replaces the list the finding holds.
        let masked = [helper(
            "REDACTED",
            ByteText::from(&b"aux=REDACTED"[..]),
            Some((11, 13)),
        )];
        let replaced: [&[RequiredFinding]; 1] = [&masked];
        let (_, read) = read_back(&pack(&findings, &replaced, &complete(), UNLIMITED).unwrap());
        assert_eq!(read[0].required.len(), 1);
        assert_eq!(read[0].required[0].secret, b"REDACTED");
        assert!(read[1].required.is_empty());
    }

    #[test]
    fn equal_lines_at_different_addresses_are_stored_twice() {
        let findings = [
            finding("r", &[], "s1", ByteText::from(&b"same"[..]), 1, None),
            finding("r", &[], "s2", ByteText::from(&b"same"[..]), 1, None),
        ];
        let (_, read) =
            read_back(&pack(&findings, &own_required(&findings), &complete(), UNLIMITED).unwrap());
        assert_eq!(read[0].line, read[1].line);
        assert_ne!(read[0].offsets[2], read[1].offsets[2]);
    }

    #[test]
    fn a_result_over_the_limit_is_the_header_with_the_size_it_needed() {
        let findings = [finding(
            "r",
            &["t"],
            "s",
            ByteText::from(&b"line"[..]),
            1,
            None,
        )];
        let full = pack(&findings, &own_required(&findings), &complete(), UNLIMITED).unwrap();
        let size = u64::try_from(full.len()).unwrap();
        assert_eq!(
            pack(&findings, &own_required(&findings), &complete(), size).unwrap(),
            full
        );
        let short = pack(&findings, &own_required(&findings), &complete(), size - 1).unwrap();
        assert_eq!(short.len(), HEADER_SLOTS * SLOT_BYTES);
        let header = slots(&short, HEADER_SLOTS);
        assert_eq!(header[H_TERMINATION], 5.0);
        assert_eq!(header[H_FINDINGS], 0.0);
        assert_eq!(header[H_REQUIRED], number(size));
        assert_eq!(header[H_USAGE + 2], 3.0);
        // Even an empty result counts its header.
        let empty = pack(&[], &[], &complete(), 0).unwrap();
        assert_eq!(slots(&empty, HEADER_SLOTS)[H_TERMINATION], 5.0);
    }

    #[test]
    fn an_incomplete_scan_gives_no_findings_and_its_budget_details() {
        let findings = [finding(
            "r",
            &[],
            "s",
            ByteText::from(&b"line"[..]),
            1,
            None,
        )];
        let status = StatusView {
            termination: TERMINATION_BUDGET,
            budget: BUDGET_FINDING_RECORDS,
            limit: 10,
            consumed: 10,
            requested: 1,
            finding_records: 10,
            ..StatusView::default()
        };
        let buffer = pack(&findings, &own_required(&findings), &status, UNLIMITED).unwrap();
        let (header, read) = read_back(&buffer);
        assert!(read.is_empty());
        assert_eq!(header[H_TERMINATION], 3.0);
        assert_eq!(header[H_BUDGET], 3.0);
        assert_eq!(header[H_LIMIT..=H_REQUESTED], [10.0, 10.0, 1.0]);
        assert_eq!(header[H_USAGE + 2], 10.0);

        let cancelled = StatusView {
            termination: TERMINATION_CANCELLED,
            ..StatusView::default()
        };
        let (header, read) =
            read_back(&pack(&findings, &own_required(&findings), &cancelled, 0).unwrap());
        assert!(read.is_empty());
        assert_eq!(header[H_TERMINATION], 1.0);
        assert_eq!(header[H_USAGE..H_USAGE + 6], [0.0; 6]);
    }
}
