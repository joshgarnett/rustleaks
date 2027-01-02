//! Masking of secrets by their position in the scanned text, for the lines of
//! a scan with redaction and for [`redact_text`].

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{
    ByteRange, ByteText, Finding, FindingRange, Fragment, Location, go_redaction_retained_len,
};

const REDACTED: &[u8] = b"REDACTED";
const ELLIPSIS: &[u8] = b"...";
/// Lines at least this long are stored once for all the findings on them,
/// as the engine stores them before redaction.
const SHARED_LINE_BYTES: usize = 4096;

/// Error from [`redact_text`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum RedactError {
    /// The percent is not from 1 to 100.
    #[error("redaction percent {percent} is not from 1 to 100")]
    InvalidPercent {
        /// The percent that was given.
        percent: usize,
    },
}

/// Returns `content` with every secret of `findings` masked, for text that is
/// logged or stored after a scan.
///
/// `content` is the text that was scanned, and `first_line` the line number
/// of its first line, as [`Fragment::start_line`] gave it (1 by default).
/// The findings and their [`Finding::required_findings`] must come from a
/// scan of `content`.
///
/// Each secret is masked where it is, not by its value:
///
/// - A secret with an exact [`Finding::secret_range`] is masked in that
///   range.
/// - A secret without one, such as one in decoded text, is masked in the
///   span that its line and columns give, which for decoded text is the
///   encoded value. When that span is not in `content`, its whole lines are
///   masked, without the line break at the end.
/// - A finding at line 0 and column 0, of a rule that matches only a path,
///   masks nothing.
///
/// Ranges are widened to whole UTF-8 characters. Ranges that overlap or
/// touch are merged, and each merged range is replaced once. At 100 it
/// becomes `REDACTED`. Below 100 it becomes the start of its first secret
/// and `...`: at most that secret's length times (100 - `percent`) percent,
/// rounded half to even, cut back to a whole character and to the start of
/// the next secret in the range, so no part of a later secret is shown. A
/// merged range with a secret that has no exact range becomes `REDACTED` at
/// any percent. Use 100 to hide every secret completely.
///
/// The match of a finding can hold more of a credential than its secret;
/// this masks the secret, as a scan with redaction does.
///
/// # Errors
///
/// Returns [`RedactError::InvalidPercent`] when `percent` is not from 1 to
/// 100.
pub fn redact_text(
    content: &[u8],
    first_line: usize,
    findings: &[Finding],
    percent: usize,
) -> Result<Vec<u8>, RedactError> {
    if !(1..=100).contains(&percent) {
        return Err(RedactError::InvalidPercent { percent });
    }
    let masks = Masks::new(content, first_line, positions(findings), percent);
    let mut output = Vec::with_capacity(content.len());
    masks.write(0, content.len(), &mut output);
    Ok(output)
}

/// The masks of a scan of one fragment with redaction at a percent above 0.
///
/// They hold every secret of the findings and of their required findings.
/// Each line and match masks every secret whose span overlaps it, with the
/// same rules as [`redact_text`]. Lines with the same text at the same place
/// share one masked copy.
pub(crate) struct ScanMasks<'a> {
    masks: Masks<'a>,
    lines: BTreeMap<(usize, usize), ByteText>,
}

impl<'a> ScanMasks<'a> {
    pub(crate) fn new(findings: &[Finding], fragment: &'a Fragment, percent: usize) -> Self {
        Self {
            masks: Masks::new(
                fragment.content().as_bytes(),
                fragment.start_line(),
                positions(findings),
                percent,
            ),
            lines: BTreeMap::new(),
        }
    }

    /// The masked copy of `line`, the line of a finding or required finding
    /// that starts on line `start_line`. An empty line stays empty.
    pub(crate) fn line(&mut self, line: &ByteText, start_line: usize) -> ByteText {
        let masks = &self.masks;
        let bytes = line.as_bytes();
        if bytes.is_empty() {
            return ByteText::default();
        }
        // An empty match at the end of content without a line break is on
        // the line after the last one, and its line is all of the content.
        let Some(span) = masks
            .line_start(start_line)
            .or_else(|| masks.newlines.is_empty().then_some(0))
            .and_then(|start| Some((start, start.checked_add(bytes.len())?)))
        else {
            return REDACTED.into();
        };
        self.lines
            .entry(span)
            .or_insert_with(|| {
                // The engine takes each line from the fragment. A line that
                // is not there has no known secret positions, so all of it
                // is masked.
                if masks.content.get(span.0..span.1) != Some(bytes) {
                    return REDACTED.into();
                }
                let mut masked = Vec::with_capacity(bytes.len());
                masks.write(span.0, span.1, &mut masked);
                if masked.len() >= SHARED_LINE_BYTES {
                    ByteText::from_shared(Arc::new(masked))
                } else {
                    masked.into()
                }
            })
            .clone_shared()
    }

    /// The masked copy of the content in `range`, or `None` when the range
    /// is not in the content.
    pub(crate) fn span(&self, range: ByteRange) -> Option<ByteText> {
        let (start, end) = (range.start(), range.end());
        if end > self.masks.content.len() {
            return None;
        }
        let mut masked = Vec::with_capacity(end - start);
        self.masks.write(start, end, &mut masked);
        Some(masked.into())
    }
}

/// The secret range and location of each finding and of each of its required
/// findings.
fn positions(findings: &[Finding]) -> impl Iterator<Item = (FindingRange, Location)> + '_ {
    findings.iter().flat_map(|finding| {
        std::iter::once((finding.secret_range(), finding.location())).chain(
            finding
                .required_findings()
                .iter()
                .map(|required| (required.secret_range(), required.location())),
        )
    })
}

/// A span of the content to mask.
#[derive(Clone, Copy)]
struct Span {
    start: usize,
    end: usize,
    /// How many bytes from the start may be shown below 100 percent. It is 0
    /// for a span without an exact secret range.
    keep: usize,
    exact: bool,
}

/// Spans that overlap or touch, merged.
#[derive(Clone, Copy)]
struct Merged {
    start: usize,
    end: usize,
    /// The end of the bytes shown before the marker.
    shown: usize,
    /// Whether the marker is `REDACTED` rather than `...`.
    full: bool,
}

/// The merged spans to mask in one content.
struct Masks<'a> {
    content: &'a [u8],
    first_line: usize,
    newlines: Vec<usize>,
    merged: Vec<Merged>,
}

impl<'a> Masks<'a> {
    fn new(
        content: &'a [u8],
        first_line: usize,
        positions: impl Iterator<Item = (FindingRange, Location)>,
        percent: usize,
    ) -> Self {
        let mut masks = Self {
            content,
            first_line,
            newlines: memchr::memchr_iter(b'\n', content).collect(),
            merged: Vec::new(),
        };
        let mut spans = positions
            .filter_map(|(range, location)| masks.span(range, location, percent))
            .collect::<Vec<_>>();
        spans.sort_unstable_by_key(|span| (span.start, span.end));
        let mut spans = spans.into_iter().peekable();
        while let Some(first) = spans.next() {
            let mut merged = Merged {
                start: first.start,
                end: first.end,
                shown: first.start + first.keep,
                full: percent >= 100 || !first.exact,
            };
            let mut later = false;
            while let Some(next) = spans.next_if(|next| next.start <= merged.end) {
                if !later {
                    // Nothing of a later secret is shown.
                    merged.shown = merged.shown.min(next.start);
                    later = true;
                }
                merged.end = merged.end.max(next.end);
                merged.full |= !next.exact;
            }
            if merged.full {
                merged.shown = merged.start;
            }
            masks.merged.push(merged);
        }
        masks
    }

    /// The offset where line `line` starts, counted as the engine counts its
    /// columns: 0 for the first line, else the line break before it.
    fn line_start(&self, line: usize) -> Option<usize> {
        match line.checked_sub(self.first_line)? {
            0 => Some(0),
            index => self.newlines.get(index - 1).copied(),
        }
    }

    /// The span to mask for one secret, if any.
    fn span(&self, range: FindingRange, location: Location, percent: usize) -> Option<Span> {
        let len = self.content.len();
        if let Some(range) = range.exact() {
            let (start, end) = (range.start().min(len), range.end().min(len));
            if start >= end {
                return None;
            }
            let (start, end) = self.whole_characters(start, end);
            let keep = if percent < 100 {
                let mut keep = go_redaction_retained_len(end - start, percent);
                while keep > 0 && keep < end - start && is_continuation(self.content[start + keep])
                {
                    keep -= 1;
                }
                keep
            } else {
                0
            };
            return Some(Span {
                start,
                end,
                keep,
                exact: true,
            });
        }
        if location.start_line() == 0 && location.start_column() == 0 {
            return None;
        }
        self.location_span(location)
            .or_else(|| self.whole_lines(location))
            .map(|(start, end)| Span {
                start,
                end,
                keep: 0,
                exact: false,
            })
    }

    /// The span that a location gives. An end column of 0 means that the
    /// span crosses the last line break, so it runs to the end of the
    /// content.
    fn location_span(&self, location: Location) -> Option<(usize, usize)> {
        let start = self
            .line_start(location.start_line())?
            .checked_add(location.start_column().checked_sub(1)?)?;
        let end = match location.end_column() {
            0 => self.content.len(),
            column => self
                .line_start(location.end_line())?
                .checked_add(column)?
                .min(self.content.len()),
        };
        (start < end).then(|| self.whole_characters(start, end))
    }

    /// The lines from the start line through the end line of a location,
    /// without the line break at the end.
    fn whole_lines(&self, location: Location) -> Option<(usize, usize)> {
        let first = location.start_line().checked_sub(self.first_line)?;
        let last = location.end_line().max(location.start_line()) - self.first_line;
        let start = match first {
            0 => 0,
            index => *self.newlines.get(index - 1)? + 1,
        };
        let end = match self.newlines.get(last) {
            Some(&newline) if newline > start && self.content[newline - 1] == b'\r' => newline - 1,
            Some(&newline) => newline,
            None => self.content.len(),
        };
        (start < end).then_some((start, end))
    }

    /// Widens a span to whole UTF-8 characters.
    fn whole_characters(&self, mut start: usize, mut end: usize) -> (usize, usize) {
        for _ in 0..3 {
            if start == 0 || !is_continuation(self.content[start]) {
                break;
            }
            start -= 1;
        }
        for _ in 0..3 {
            if end >= self.content.len() || !is_continuation(self.content[end]) {
                break;
            }
            end += 1;
        }
        (start, end)
    }

    /// Appends the content from `from` to `to` with its masks to `output`.
    /// A merged span that starts before `from` shows only its marker.
    fn write(&self, from: usize, to: usize, output: &mut Vec<u8>) {
        let mut offset = from;
        let first = self.merged.partition_point(|merged| merged.end <= from);
        for merged in &self.merged[first..] {
            if merged.start >= to {
                break;
            }
            if merged.start >= from {
                output.extend_from_slice(&self.content[offset..merged.start]);
                output.extend_from_slice(&self.content[merged.start..merged.shown.min(to)]);
            }
            output.extend_from_slice(if merged.full { REDACTED } else { ELLIPSIS });
            offset = merged.end.min(to);
        }
        output.extend_from_slice(&self.content[offset..to]);
    }
}

/// Whether `byte` continues a UTF-8 character rather than starting one.
const fn is_continuation(byte: u8) -> bool {
    byte & 0xC0 == 0x80
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ByteRange, RequiredFinding};

    /// A finding at `location` with the exact secret range `range`, if any.
    fn finding(location: (usize, usize, usize, usize), range: Option<(usize, usize)>) -> Finding {
        let (start_line, end_line, start_column, end_column) = location;
        Finding::builder()
            .rule_id("synthetic")
            .location(Location::new(start_line, end_line, start_column, end_column).unwrap())
            .secret_range(range.map_or(FindingRange::Unavailable, |(start, end)| {
                FindingRange::Exact(ByteRange::new(start, end).unwrap())
            }))
            .build()
            .unwrap()
    }

    fn redact(content: &str, first_line: usize, findings: &[Finding], percent: usize) -> String {
        String::from_utf8(redact_text(content.as_bytes(), first_line, findings, percent).unwrap())
            .unwrap()
    }

    #[test]
    fn rejects_a_percent_outside_1_to_100() {
        for percent in [0, 101, usize::MAX] {
            assert_eq!(
                redact_text(b"text", 1, &[], percent),
                Err(RedactError::InvalidPercent { percent })
            );
        }
        assert_eq!(redact_text(b"text", 1, &[], 1).unwrap(), b"text");
    }

    #[test]
    fn keeps_only_the_start_of_the_first_secret_of_a_merged_range() {
        // A short secret at 2..12 touches a long one at 12..42.
        let content = "k=AAAA123456BBBB12345678901234567890123456\n";
        let findings = [
            finding((1, 1, 13, 42), Some((12, 42))),
            finding((1, 1, 3, 12), Some((2, 12))),
        ];
        assert_eq!(redact(content, 1, &findings, 100), "k=REDACTED\n");
        assert_eq!(redact(content, 1, &findings, 50), "k=AAAA1...\n");
        // Partly overlapping secrets: the kept start stops where the second
        // secret starts.
        let content = "xFRONT123456BACKx\n";
        let findings = [
            finding((1, 1, 2, 12), Some((1, 12))),
            finding((1, 1, 7, 16), Some((6, 16))),
        ];
        assert_eq!(redact(content, 1, &findings, 50), "xFRONT...x\n");
        assert_eq!(redact(content, 1, &findings, 1), "xFRONT...x\n");
    }

    #[test]
    fn masks_the_location_of_a_secret_without_a_range_completely() {
        // Columns count from 1 on the first line and from the line break
        // before each later line.
        let content = "first\nv=ENCODED trailing\r\nlast\n";
        let findings = [finding((2, 2, 4, 10), None)];
        for percent in [100, 50] {
            assert_eq!(
                redact(content, 1, &findings, percent),
                "first\nv=REDACTED trailing\r\nlast\n"
            );
        }
        // With a fragment that starts at line 10.
        let findings = [finding((11, 11, 4, 10), None)];
        assert_eq!(
            redact(content, 10, &findings, 50),
            "first\nv=REDACTED trailing\r\nlast\n"
        );
        // An end column of 0 runs to the end of the content. The engine
        // gives it to a match that crosses the last line break.
        let mut crossing = finding((2, 2, 4, 4), None);
        crossing.location = Location::from_parts_unchecked(2, 2, 4, 0);
        let findings = [crossing];
        assert_eq!(redact(content, 1, &findings, 50), "first\nv=REDACTED");
    }

    #[test]
    fn masks_whole_lines_when_the_location_is_outside_the_content() {
        let content = "first\nsecond\r\nlast\n";
        let findings = [finding((2, 2, 40, 50), None)];
        for percent in [100, 50] {
            assert_eq!(
                redact(content, 1, &findings, percent),
                "first\nREDACTED\r\nlast\n"
            );
        }
        // A line after the content and a finding of a path rule mask nothing.
        let findings = [finding((9, 9, 1, 2), None), finding((0, 0, 0, 0), None)];
        assert_eq!(redact(content, 1, &findings, 100), content);
        assert_eq!(redact(content, 0, &findings, 100), content);
    }

    #[test]
    fn masks_whole_characters() {
        let content = "v=Séééééx\n";
        // The range starts and ends inside characters.
        let findings = [finding((1, 1, 5, 12), Some((4, 12)))];
        assert_eq!(redact(content, 1, &findings, 100), "v=SREDACTEDx\n");
        let findings = [finding((1, 1, 3, 13), Some((2, 13)))];
        assert_eq!(redact(content, 1, &findings, 50), "v=Séé...x\n");
        assert_eq!(redact(content, 1, &findings, 75), "v=Sé...x\n");
    }

    #[test]
    fn masks_required_findings_and_ignores_ranges_outside_the_content() {
        let required = RequiredFinding::builder()
            .rule_id("helper")
            .location(Location::new(1, 1, 1, 3).unwrap())
            .secret_range(FindingRange::Exact(ByteRange::new(0, 3).unwrap()))
            .build()
            .unwrap();
        let mut primary = finding((1, 1, 5, 7), Some((4, 7)));
        primary.add_required_findings([required]);
        let outside = finding((1, 1, 40, 50), Some((40, 50)));
        assert_eq!(
            redact("one two\n", 1, &[primary, outside], 100),
            "REDACTED REDACTED\n"
        );
    }
}
