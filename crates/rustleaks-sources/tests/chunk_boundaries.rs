//! Secrets near the file part boundaries of the default reader, compared with
//! whole-file reading in complete-target mode.
//!
//! Expected values follow the documented reader rule (docs/user/reports.md and
//! docs/dev/engine-internals.md). A part takes 100,000 bytes. If they do not
//! end with a blank line (two LF bytes with only spaces, tabs and CR between
//! them), the part takes up to 25,000 more bytes and ends after the first
//! blank line in them. Without a blank line it ends after its last LF, and
//! the rest of that line starts the next part. A part without any LF is cut
//! at 125,000 bytes. The parts depend only on the bytes, not on how many bytes
//! each read returns. Parts are scanned on their own. The first line of a part
//! counts columns from 1; later lines count from the preceding LF, so their
//! columns are one higher.
//!
//! By default each part after the first also repeats up to 8 KiB of the end of
//! the part before it, from the first LF in those bytes (or from their start
//! when they hold none), and counts its size from there. A finding that starts
//! in the repeated bytes is reported by the later part only. The end-rule
//! checks below turn the repeat off with [`no_overlap`]; the finding checks
//! use the default.

#![forbid(unsafe_code)]

use std::io::{Cursor, Read};

use rustleaks_core::Engine;
use rustleaks_core::config::ConfigLoader;
use rustleaks_core::model::{Finding, Location, ScanOptions};
use rustleaks_core::session::SessionPolicy;
use rustleaks_sources::{
    CancellationToken, FileOptions, FileSource, Source, SourceControl, SourceEvent, SourceRunner,
    SourceTermination,
};

const PART: usize = 100_000;
const READ_AHEAD: usize = 25_000;
const LIMIT: usize = PART + READ_AHEAD;
const OVERLAP: usize = rustleaks_sources::DEFAULT_PART_OVERLAP;

/// The reader options without the repeated bytes, for the end rule alone.
fn no_overlap() -> FileOptions {
    FileOptions::default().part_overlap(0)
}

fn engine() -> Engine {
    Engine::builder(
        ConfigLoader::new()
            .load_toml(
                "[[rules]]\nid = 'planted'\nregex = '''PLANTED_[A-Z0-9]{20}'''\n\
                 [[rules]]\nid = 'block'\nregex = '''BLOCK_[A-Z0-9]{10}\\nBLOCK_[A-Z0-9]{10}'''\n",
            )
            .unwrap(),
    )
    .build()
    .unwrap()
}

/// The planted value, which the `planted` rule reports as its secret.
fn planted() -> Vec<u8> {
    b"PLANTED_Q7M2Z9V4L1C8R5S0N6B3".to_vec()
}

/// A secret of two lines: 16 bytes, an LF, and 16 bytes.
fn block() -> Vec<u8> {
    let line = format!("BLOCK_{}", "Q7M2Z9V4L1");
    format!("{line}\n{line}").into_bytes()
}

/// A file of `length` bytes with an LF at every index in `newlines`, the
/// secret at `at`, and `.` everywhere else.
fn file(length: usize, newlines: impl IntoIterator<Item = usize>, at: usize) -> Vec<u8> {
    let mut bytes = vec![b'.'; length];
    for index in newlines {
        bytes[index] = b'\n';
    }
    let planted = planted();
    assert!(
        !bytes[at..at + planted.len()].contains(&b'\n'),
        "construction keeps the planted value on one line"
    );
    bytes[at..at + planted.len()].copy_from_slice(&planted);
    bytes
}

/// The byte offset, length and start line of each part.
fn parts_of(mut source: FileSource) -> Vec<(usize, usize, usize)> {
    let mut parts = Vec::new();
    let mut offset = 0;
    source
        .visit(&CancellationToken::new(), &mut |event| {
            match event {
                SourceEvent::Fragment {
                    fragment,
                    issue: None,
                } => {
                    let length = fragment.content().as_bytes().len();
                    parts.push((offset, length, fragment.start_line()));
                    offset += length;
                }
                _ => panic!("unexpected source event"),
            }
            Ok(SourceControl::Continue)
        })
        .unwrap();
    parts
}

/// The byte offset, length, start line and repeated bytes of each part with
/// the default options.
fn overlapped(bytes: &[u8]) -> Vec<(usize, usize, usize, usize)> {
    let mut parts = Vec::new();
    let mut offset = 0;
    FileSource::new(Cursor::new(bytes.to_vec()), "parts.txt")
        .visit(&CancellationToken::new(), &mut |event| {
            let SourceEvent::Fragment {
                fragment,
                issue: None,
            } = event
            else {
                panic!("unexpected source event");
            };
            let length = fragment.content().as_bytes().len();
            parts.push((
                offset,
                length,
                fragment.start_line(),
                fragment.continued_bytes(),
            ));
            offset += length - fragment.continued_bytes();
            Ok(SourceControl::Continue)
        })
        .unwrap();
    parts
}

fn parts(bytes: &[u8], options: FileOptions) -> Vec<(usize, usize, usize)> {
    parts_of(FileSource::with_options(
        Cursor::new(bytes.to_vec()),
        "parts.txt",
        options,
    ))
}

fn part_lengths(bytes: &[u8], options: FileOptions) -> Vec<usize> {
    parts(bytes, options)
        .into_iter()
        .map(|(_, length, _)| length)
        .collect()
}

fn scan_source(mut source: FileSource) -> Vec<Finding> {
    let outcome = SourceRunner::new(1, 1).unwrap().run(
        &mut source,
        &engine(),
        ScanOptions::default(),
        &SessionPolicy::default(),
        &CancellationToken::new(),
    );
    assert_eq!(outcome.termination(), &SourceTermination::Completed);
    assert!(outcome.issues().is_empty());
    outcome.findings().to_vec()
}

fn scan(bytes: &[u8], options: FileOptions) -> Vec<Finding> {
    scan_source(FileSource::with_options(
        Cursor::new(bytes.to_vec()),
        "parts.txt",
        options,
    ))
}

/// A reader that returns at most `size` bytes for each read, as a pipe that
/// is written in small pieces does.
struct ShortReads {
    bytes: Vec<u8>,
    position: usize,
    size: usize,
}

impl Read for ShortReads {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self
            .size
            .min(buffer.len())
            .min(self.bytes.len() - self.position);
        buffer[..count].copy_from_slice(&self.bytes[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

fn short_reads(bytes: &[u8], size: usize, options: FileOptions) -> FileSource {
    FileSource::with_options(
        ShortReads {
            bytes: bytes.to_vec(),
            position: 0,
            size,
        },
        "parts.txt",
        options,
    )
}

fn count_lf(bytes: &[u8]) -> usize {
    bytes.iter().map(|byte| usize::from(*byte == b'\n')).sum()
}

fn complete(bytes: &[u8]) -> FileOptions {
    FileOptions::complete(bytes.len()).unwrap()
}

/// Location of the secret at `at` in a part that starts at `part_start` on
/// line `part_line`, from the column rule in the module comment.
fn location(bytes: &[u8], part_start: usize, part_line: usize, at: usize) -> Location {
    let part = &bytes[part_start..at];
    let lf = part.iter().rposition(|byte| *byte == b'\n');
    let line = part_line + count_lf(part);
    let column = match lf {
        None => at - part_start + 1,
        Some(index) => at - part_start - index + 1,
    };
    Location::new(line, line, column, column + planted().len() - 1).unwrap()
}

fn assert_one(findings: &[Finding], expected: Location) {
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].secret().as_bytes(), planted().as_slice());
    assert_eq!(findings[0].location(), expected);
}

#[test]
fn a_blank_line_inside_the_read_ahead_keeps_a_straddling_secret_in_the_first_part() {
    // Lines of 100 bytes. The secret crosses byte 100,000 and is followed by
    // a blank line, so the first part ends after the second LF.
    let at = PART - 10;
    let after = at + planted().len();
    let length = 160_000;
    let newlines = (99..at)
        .step_by(100)
        .chain([after, after + 1])
        .chain((after + 101..length).step_by(100));
    let bytes = file(length, newlines, at);
    let first = after + 2;
    assert_eq!(part_lengths(&bytes, FileOptions::default())[0], first);
    assert_one(
        &scan(&bytes, FileOptions::default()),
        location(&bytes, 0, 1, at),
    );
    assert_one(&scan(&bytes, complete(&bytes)), location(&bytes, 0, 1, at));
}

#[test]
fn a_one_line_secret_across_the_part_limit_is_found_in_the_next_part() {
    // Lines of 1,000 bytes with an LF at 499, 1,499 and so on, and no blank
    // line. The secret crosses byte 125,000, where the first part reaches its
    // limit. The last LF before that is byte 124,499, so the first part is
    // 124,500 bytes and the line with the secret starts the second part. The
    // input ends before the second part is full.
    let length = 200_000;
    let at = LIMIT - 10;
    let bytes = file(length, (499..length).step_by(1_000), at);
    assert_eq!(
        parts(&bytes, no_overlap()),
        [(0, 124_500, 1), (124_500, 75_500, 126)]
    );
    let found = scan(&bytes, no_overlap());
    // Line 126 is the first line of its part, so columns are positions:
    // the secret starts 490 bytes into the line.
    let expected = Location::new(126, 126, 491, 518).unwrap();
    assert_eq!(location(&bytes, 124_500, 126, at), expected);
    assert_one(&found, expected);
    // Byte ranges count from the start of the part.
    assert_eq!(
        found[0].secret_range().exact().unwrap().as_range(),
        490..518
    );

    // By default the second part repeats the first from the first LF in its
    // last 8 KiB, byte 116,499. Line 126 is then a later line of that part,
    // with the columns of the whole file.
    assert_eq!(
        overlapped(&bytes),
        [(0, 124_500, 1, 8_000), (116_500, 83_500, 118, 0)]
    );
    let found = scan(&bytes, FileOptions::default());
    assert_one(&found, Location::new(126, 126, 492, 519).unwrap());
    assert_eq!(
        found[0].secret_range().exact().unwrap().as_range(),
        8_490..8_518
    );
    assert_eq!(
        found[0].match_range().exact().unwrap().as_range(),
        8_490..8_518
    );

    // The whole file gives the same line. Line 126 is a later line there, so
    // its columns are one higher.
    assert_eq!(part_lengths(&bytes, complete(&bytes)), [length]);
    assert_one(
        &scan(&bytes, complete(&bytes)),
        Location::new(126, 126, 492, 519).unwrap(),
    );
}

#[test]
fn parts_without_blank_lines_end_at_line_breaks_and_carry_the_tail() {
    // Lines of 997 bytes. A part holds 125 whole lines, 124,625 bytes: the
    // next line would end after 125,622 bytes, past the limit. The 375 bytes
    // read after the last LF start the next part and count toward its size,
    // so every part starts at a line start and has the same length.
    let length = 400_000;
    let bytes = file(length, (996..length).step_by(997), 0);
    let expected = [
        (0, 124_625, 1),
        (124_625, 124_625, 126),
        (249_250, 124_625, 251),
        (373_875, 26_125, 376),
    ];
    assert_eq!(parts(&bytes, no_overlap()), expected);
    for (offset, length, _) in &expected[..3] {
        assert_eq!(bytes[offset + length - 1], b'\n');
    }

    // A secret at the start, in the middle and at the end of the first line
    // of each later part, and one that ends each earlier part.
    for (offset, _, line) in &expected[1..] {
        for (at, line) in [
            (*offset, *line),
            (offset + 400, *line),
            (offset + 996 - planted().len(), *line),
            (offset - 1 - planted().len(), line - 1),
        ] {
            let bytes = file(length, (996..length).step_by(997), at);
            assert_eq!(parts(&bytes, no_overlap()), expected);
            let found = scan(&bytes, FileOptions::default());
            assert_eq!(found.len(), 1, "{at}");
            assert_eq!(found[0].location().start_line(), line, "{at}");
            let whole = scan(&bytes, complete(&bytes));
            assert_eq!(whole.len(), 1, "{at}");
            assert_eq!(whole[0].location().start_line(), line, "{at}");
        }
    }
}

#[test]
fn a_part_that_ends_at_a_line_break_keeps_lf_and_crlf_whole() {
    // Lines of 96 bytes. The last LF in the first 125,000 bytes is byte
    // 124,991, so the first part is 124,992 bytes. The secret starts the next
    // line. With CRLF line breaks the part ends after the LF of a CRLF.
    let length = 200_000;
    let at = 124_992;
    for crlf in [false, true] {
        let mut bytes = file(length, (95..length).step_by(96), at);
        if crlf {
            for index in (94..length).step_by(96) {
                bytes[index] = b'\r';
            }
        }
        let parts = parts(&bytes, no_overlap());
        assert_eq!(parts, [(0, 124_992, 1), (124_992, 75_008, 1_303)]);
        if crlf {
            assert_eq!(&bytes[124_990..124_992], b"\r\n");
        }
        // Without the repeat, the secret opens the second part: column 1
        // there, and column 2 in the whole file, where the preceding byte is
        // the LF.
        assert_one(
            &scan(&bytes, no_overlap()),
            Location::new(1_303, 1_303, 1, 28).unwrap(),
        );
        // With it, the second part starts 86 lines earlier, so the secret is
        // on a later line there, with the columns of the whole file.
        assert_one(
            &scan(&bytes, FileOptions::default()),
            Location::new(1_303, 1_303, 2, 29).unwrap(),
        );
        assert_one(
            &scan(&bytes, complete(&bytes)),
            Location::new(1_303, 1_303, 2, 29).unwrap(),
        );
    }

    // A CR alone is not a line break. A file with only CR bytes between its
    // lines is one line, and is cut at the limit.
    let mut bytes = vec![b'.'; length];
    for index in (95..length).step_by(96) {
        bytes[index] = b'\r';
    }
    assert_eq!(
        parts(&bytes, no_overlap()),
        [(0, LIMIT, 1), (LIMIT, 75_000, 1)]
    );
}

#[test]
fn a_line_longer_than_a_part_is_cut_at_the_part_limit() {
    // One line of 300,000 bytes: parts of 125,000 bytes, cut inside the line.
    let length = 300_000;
    let bytes = vec![b'.'; length];
    assert_eq!(
        parts(&bytes, no_overlap()),
        [(0, LIMIT, 1), (LIMIT, LIMIT, 1), (2 * LIMIT, 50_000, 1)]
    );
    for boundary in [LIMIT, 2 * LIMIT] {
        // Across the cut: missed without the repeat, found whole.
        let at = boundary - 10;
        let bytes = file(length, [], at);
        assert!(scan(&bytes, no_overlap()).is_empty(), "{boundary}");
        assert_one(&scan(&bytes, complete(&bytes)), location(&bytes, 0, 1, at));
        // Just after the cut: found, with columns from the part start.
        let at = boundary + 10;
        let bytes = file(length, [], at);
        assert_one(
            &scan(&bytes, no_overlap()),
            location(&bytes, boundary, 1, at),
        );
        // Just before the cut, ending on its last byte: found.
        let at = boundary - planted().len();
        let bytes = file(length, [], at);
        assert_one(
            &scan(&bytes, no_overlap()),
            location(&bytes, boundary - LIMIT, 1, at),
        );
    }

    // By default each later part repeats the last 8 KiB of the one before,
    // which hold no LF, and is cut 125,000 bytes after its start.
    let step = LIMIT - OVERLAP;
    assert_eq!(
        overlapped(&bytes),
        [
            (0, LIMIT, 1, OVERLAP),
            (step, LIMIT, 1, OVERLAP),
            (2 * step, length - 2 * step, 1, 0),
        ]
    );
    // A secret across a cut is found once, by the part that starts in the
    // repeated bytes before it, with columns from that part's start.
    for (cut, start) in [(LIMIT, step), (step + LIMIT, 2 * step)] {
        let at = cut - 10;
        let bytes = file(length, [], at);
        assert_one(
            &scan(&bytes, FileOptions::default()),
            location(&bytes, start, 1, at),
        );
    }
}

#[test]
fn only_the_start_of_a_file_is_checked_for_a_binary_format() {
    // One line of 400,000 bytes, cut every 125,000 bytes. The third part
    // starts at byte 250,000 with "MZ", the first bytes of a Windows program.
    // Only the first part is checked for a binary format, so the secret at
    // byte 300,000 is found, 50,000 bytes into the third part.
    let length = 400_000;
    let mut bytes = file(length, [], 300_000);
    bytes[250_000..250_002].copy_from_slice(b"MZ");
    assert_eq!(
        parts(&bytes, no_overlap()),
        [
            (0, LIMIT, 1),
            (LIMIT, LIMIT, 1),
            (2 * LIMIT, LIMIT, 1),
            (3 * LIMIT, 25_000, 1),
        ]
    );
    assert_one(
        &scan(&bytes, no_overlap()),
        Location::new(1, 1, 50_001, 50_028).unwrap(),
    );
    // By default the third part starts at byte 233,616, two repeats of
    // 8 KiB earlier.
    let third = 2 * (LIMIT - OVERLAP);
    assert_one(
        &scan(&bytes, FileOptions::default()),
        location(&bytes, third, 1, 300_000),
    );
    // The same bytes at the start of the file skip it.
    bytes[..2].copy_from_slice(b"MZ");
    assert!(parts(&bytes, FileOptions::default()).is_empty());
    assert!(parts(&bytes, no_overlap()).is_empty());
}

#[test]
fn the_cut_of_a_long_line_can_fall_between_cr_and_lf() {
    // A CR at byte 124,999 and the only LF at byte 125,000. The first part
    // holds no LF and is cut after the CR. The second part holds the rest of
    // the file, which is 125,000 bytes, and ends after its last LF, its first
    // byte. The secret starts the third part, on line 2.
    let length = 250_000;
    let mut bytes = file(length, [125_000], 125_001);
    bytes[124_999] = b'\r';
    assert_eq!(
        parts(&bytes, no_overlap()),
        [(0, LIMIT, 1), (LIMIT, 1, 1), (125_001, 124_999, 2)]
    );
    // By default the second part repeats the last 8 KiB of the first, holds
    // the LF at byte 125,000 and ends after it. Its only LF is its last byte,
    // so the third part repeats nothing and starts line 2 again.
    assert_eq!(
        overlapped(&bytes),
        [
            (0, LIMIT, 1, OVERLAP),
            (LIMIT - OVERLAP, OVERLAP + 1, 1, 0),
            (125_001, 124_999, 2, 0),
        ]
    );
    assert_one(
        &scan(&bytes, FileOptions::default()),
        Location::new(2, 2, 1, 28).unwrap(),
    );
}

#[test]
fn a_long_line_between_short_lines_is_cut_125_000_bytes_after_its_start() {
    // An LF at byte 10, then one line up to the LF at byte 200,000, then
    // lines of 100 bytes. The first part ends after byte 10, its only LF.
    // The second part is 125,000 bytes of the long line, with no LF, and is
    // cut at byte 125,011. The third part ends after byte 250,000, the last
    // LF in its 125,000 bytes.
    let length = 260_000;
    let newlines = || [10].into_iter().chain((200_000..length).step_by(100));
    let bytes = file(length, newlines(), 20);
    assert_eq!(
        parts(&bytes, no_overlap()),
        [
            (0, 11, 1),
            (11, LIMIT, 2),
            (125_011, 124_990, 2),
            (250_001, 9_999, 503),
        ]
    );
    assert_one(
        &scan(&bytes, FileOptions::default()),
        location(&bytes, 11, 2, 20),
    );
    // A secret across the cut inside the long line is missed without the
    // repeat. By default the third part starts 8 KiB before the cut, inside
    // the long line on line 2, and finds it.
    let bytes = file(length, newlines(), 125_000);
    assert!(scan(&bytes, no_overlap()).is_empty());
    assert_one(
        &scan(&bytes, FileOptions::default()),
        location(&bytes, 125_011 - OVERLAP, 2, 125_000),
    );
    assert_one(
        &scan(&bytes, complete(&bytes)),
        location(&bytes, 0, 1, 125_000),
    );
}

#[test]
fn regular_blank_lines_give_parts_of_full_size() {
    // Paragraphs of 20 lines of 40 bytes and one blank line: 801 bytes. A
    // part takes 100,000 bytes, which end inside paragraph 125, and reads on
    // to the blank line that ends that paragraph, at 125 * 801 = 100,125
    // bytes. Every part starts at a paragraph, so all four are that long.
    let mut paragraph = Vec::new();
    for _ in 0..20 {
        paragraph.extend_from_slice(&[b'.'; 39]);
        paragraph.push(b'\n');
    }
    paragraph.push(b'\n');
    assert_eq!(paragraph.len(), 801);
    let mut bytes = paragraph.repeat(500);
    // 125 paragraphs hold 125 * 21 = 2,625 lines.
    let expected = [
        (0, 100_125, 1),
        (100_125, 100_125, 2_626),
        (200_250, 100_125, 5_251),
        (300_375, 100_125, 7_876),
    ];
    assert_eq!(parts(&bytes, no_overlap()), expected);

    // A secret on the first line of the third part, and one on the third
    // line of its paragraph 63, which starts 62 * 801 bytes into the part.
    let planted = planted();
    let later = 200_250 + 62 * 801 + 2 * 40 + 5;
    for at in [200_250, later] {
        assert!(!bytes[at..at + planted.len()].contains(&b'\n'));
        bytes[at..at + planted.len()].copy_from_slice(&planted);
    }
    assert_eq!(parts(&bytes, no_overlap()), expected);
    // By default both are found once on the same lines.
    let lines = scan(&bytes, FileOptions::default())
        .iter()
        .map(|finding| finding.location().start_line())
        .collect::<Vec<_>>();
    assert_eq!(lines, [5_251, 6_555]);
    let found = scan(&bytes, no_overlap());
    assert_eq!(found.len(), 2);
    // The first is at column 1 of the first line of its part. The second is
    // 62 * 21 + 2 lines later, 5 bytes into its line: column 7.
    assert_eq!(
        found[0].location(),
        Location::new(5_251, 5_251, 1, 28).unwrap()
    );
    assert_eq!(
        found[1].location(),
        Location::new(6_555, 6_555, 7, 34).unwrap()
    );
}

#[test]
fn small_reads_give_the_same_parts_and_findings_as_one_read() {
    // Lines of 997 bytes, as above, with a secret on the line before and on
    // the line after each part end, and one more in each part.
    let length = 400_000;
    let mut bytes = file(length, (996..length).step_by(997), 100);
    let planted = planted();
    let mut expected_lines = vec![1];
    for line in [125, 126, 200, 250, 251, 300, 375, 376, 400] {
        let at = (line - 1) * 997 + 100;
        bytes[at..at + planted.len()].copy_from_slice(&planted);
        expected_lines.push(line);
    }
    let expected_parts = [
        (0, 124_625, 1),
        (124_625, 124_625, 126),
        (249_250, 124_625, 251),
        (373_875, 26_125, 376),
    ];
    // Every secret is 100 bytes into its line: column 101 on the first line
    // of a part, and 102 on a later line.
    let expected = expected_lines
        .iter()
        .map(|line| {
            let column = if [1, 126, 251, 376].contains(line) {
                101
            } else {
                102
            };
            Location::new(*line, *line, column, column + planted.len() - 1).unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(parts(&bytes, no_overlap()), expected_parts);
    let by_default = scan(&bytes, FileOptions::default());
    assert_eq!(
        by_default
            .iter()
            .map(|finding| finding.location().start_line())
            .collect::<Vec<_>>(),
        expected_lines
    );
    for size in [1, 7, 777, 4_096, 65_536, 99_999, 100_001, usize::MAX] {
        assert_eq!(
            parts_of(short_reads(&bytes, size, no_overlap())),
            expected_parts,
            "{size}"
        );
        let found = scan_source(short_reads(&bytes, size, no_overlap()));
        assert_eq!(
            found.iter().map(Finding::location).collect::<Vec<_>>(),
            expected,
            "{size}"
        );
        assert_eq!(
            scan_source(short_reads(&bytes, size, FileOptions::default())),
            by_default,
            "{size}"
        );
    }
}

#[test]
fn a_secret_over_two_lines_is_found_when_a_part_ends_between_them() {
    // Lines of 1,000 bytes with an LF at 499, 1,499 and so on. The two-line
    // secret has its own LF at byte 124,499, the last LF in the first 125,000
    // bytes. The first part ends there, so without the repeat each part holds
    // one of its lines and the secret is missed.
    let length = 200_000;
    let block = block();
    let at = 124_499 - 16;
    let mut bytes = file(length, (499..length).step_by(1_000), 0);
    bytes[at..at + block.len()].copy_from_slice(&block);
    assert_eq!(bytes[124_499], b'\n');
    assert_eq!(
        parts(&bytes, no_overlap()),
        [(0, 124_500, 1), (124_500, 75_500, 126)]
    );
    let by_parts = scan(&bytes, no_overlap());
    assert_eq!(by_parts.len(), 1);
    assert_eq!(by_parts[0].rule_id().as_bytes(), b"planted");
    // By default the second part repeats both lines of the secret, finds it
    // and reports it once, on its line in the whole file.
    let by_default = scan(&bytes, FileOptions::default());
    assert_eq!(by_default.len(), 2);
    let found = by_default
        .iter()
        .find(|finding| finding.rule_id().as_bytes() == b"block")
        .unwrap();
    assert_eq!(found.secret().as_bytes(), block.as_slice());
    assert_eq!(found.location().start_line(), 125);
    let whole = scan(&bytes, complete(&bytes));
    assert_eq!(whole.len(), 2);
    let found = whole
        .iter()
        .find(|finding| finding.rule_id().as_bytes() == b"block")
        .unwrap();
    assert_eq!(found.secret().as_bytes(), block.as_slice());
    assert_eq!(found.location().start_line(), 125);

    // A blank line after the secret, within the read-ahead, ends the part
    // there instead, and the secret is found.
    bytes[124_600] = b'\n';
    bytes[124_601] = b'\n';
    assert_eq!(part_lengths(&bytes, no_overlap())[0], 124_602);
    let by_parts = scan(&bytes, no_overlap());
    assert_eq!(by_parts.len(), 2);
    assert!(
        by_parts
            .iter()
            .any(|finding| finding.rule_id().as_bytes() == b"block")
    );
}

#[test]
fn a_secret_right_after_a_blank_line_boundary_starts_the_next_part() {
    // The first 100,000 bytes end in a blank line, so no read-ahead happens.
    // The secret opens the second part: column 1 there, but column 2 in the
    // whole file, where the preceding byte is an LF on an earlier line.
    let length = 150_000;
    let newlines = (99..PART - 2)
        .step_by(100)
        .chain([PART - 2, PART - 1])
        .chain((PART + 99..length).step_by(100));
    let bytes = file(length, newlines, PART);
    assert_eq!(part_lengths(&bytes, no_overlap())[0], PART);
    let lines_before = count_lf(&bytes[..PART]);
    let parts = scan(&bytes, no_overlap());
    assert_one(&parts, location(&bytes, PART, 1 + lines_before, PART));
    assert_eq!(parts[0].location().start_column(), 1);
    // By default the second part repeats whole lines of the first, so the
    // secret is on a later line there, with the columns of the whole file.
    assert_one(
        &scan(&bytes, FileOptions::default()),
        location(&bytes, 0, 1, PART),
    );
    let whole = scan(&bytes, complete(&bytes));
    assert_one(&whole, location(&bytes, 0, 1, PART));
    assert_eq!(whole[0].location().start_column(), 2);
    assert_eq!(
        whole[0].location().start_line(),
        parts[0].location().start_line()
    );
}

#[test]
fn whitespace_between_the_two_line_feeds_still_ends_the_part() {
    // A blank line may hold spaces, tabs and CR. Any other byte resets it:
    // the part then ends after its last LF, which is byte 120,000 here.
    for (gap, ends) in [
        (&b" \t\r"[..], true),
        (&b"\r"[..], true),
        (&b" x "[..], false),
    ] {
        let at = PART - 10;
        let after = at + planted().len();
        let mut bytes = file(140_000, (99..at).step_by(100).chain([120_000]), at);
        bytes[after] = b'\n';
        bytes[after + 1..after + 1 + gap.len()].copy_from_slice(gap);
        bytes[after + 1 + gap.len()] = b'\n';
        let lengths = part_lengths(&bytes, FileOptions::default());
        if ends {
            assert_eq!(lengths[0], after + 2 + gap.len(), "{gap:?}");
        } else {
            assert_eq!(lengths[0], 120_001, "{gap:?}");
        }
        assert_one(
            &scan(&bytes, FileOptions::default()),
            location(&bytes, 0, 1, at),
        );
    }
}
