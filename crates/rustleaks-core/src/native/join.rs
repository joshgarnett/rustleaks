//! Versioned joins that extend a match over the lines that continue it.
//!
//! A rule file names a rule and an algorithm in a top-level `[[joins]]`
//! entry. After a match of that rule in the scanned text as written, the
//! algorithm reads a bounded number of the lines that follow it. The match
//! and its secret then end at the last line taken, and the search for the
//! next match starts after it. When the algorithm takes no line, the match
//! stays as the regex found it.

use super::RuleFileError;

/// The most lines after the first that a join takes.
pub(crate) const MAX_JOINED_LINES: usize = 64;

/// The line lengths of the Base64 encoders that wrap their output: MIME and
/// `base64` write 76 bytes, PEM writes 64, and some libraries write 60.
const WIDTHS: [usize; 3] = [60, 64, 76];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeJoin {
    /// `base64-jwt-lines-v1`: a Base64-encoded JSON Web Token that a Base64
    /// encoder wrapped over lines.
    Base64JwtLines,
}

impl NativeJoin {
    pub(crate) fn parse(algorithm: &str) -> Result<Self, RuleFileError> {
        match algorithm {
            "base64-jwt-lines-v1" => Ok(Self::Base64JwtLines),
            _ => Err(RuleFileError::InvalidNativeJoin),
        }
    }

    pub(crate) fn algorithm(self) -> &'static str {
        match self {
            Self::Base64JwtLines => "base64-jwt-lines-v1",
        }
    }

    /// The end of the last line that continues the match at `start..end` of
    /// `raw`, or `None` when no line does. `input_ends` says whether the end
    /// of `raw` is the end of the input; when it is not, a line that the end
    /// of `raw` cuts is not taken. `work` is called once for the match and
    /// once for each line read, and its error stops the join.
    pub(crate) fn joined_end<E>(
        self,
        raw: &[u8],
        start: usize,
        end: usize,
        input_ends: bool,
        work: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Option<usize>, E> {
        match self {
            Self::Base64JwtLines => base64_jwt_lines(raw, start, end, input_ends, work),
        }
    }
}

/// What one Base64 line decodes to, as far as the join needs it.
#[derive(Clone, Copy)]
struct DecodedLine {
    /// The number of `.` bytes in the decoded text.
    dots: usize,
    /// Whether the decoded text ends with `.`.
    ends_with_dot: bool,
    /// Whether the line ends the Base64 text: it has `=` padding, or its
    /// length is not a multiple of four.
    last: bool,
}

/// The join of `base64-jwt-lines-v1`; see `docs/dev/rule-authoring.md`.
fn base64_jwt_lines<E>(
    raw: &[u8],
    start: usize,
    end: usize,
    input_ends: bool,
    work: &mut impl FnMut() -> Result<(), E>,
) -> Result<Option<usize>, E> {
    work()?;
    let Some(first) = raw.get(start..end) else {
        return Ok(None);
    };
    let width = first.len();
    if !WIDTHS.contains(&width) {
        return Ok(None);
    }
    // The first line has no `=` padding and decodes to JWT characters.
    let Some(decoded) = decode_line(first).filter(|decoded| !decoded.last) else {
        return Ok(None);
    };
    let mut dots = decoded.dots;
    let mut ends_with_dot = decoded.ends_with_dot;
    let mut joined = None;
    let Some(mut line_start) = line_break_after(raw, end) else {
        return Ok(None);
    };
    for _ in 0..MAX_JOINED_LINES {
        work()?;
        // A line of 1 to `width` bytes, then LF, CRLF or the end of the
        // input. At most `width + 2` bytes are read.
        let window = &raw[line_start..raw.len().min(line_start + width + 2)];
        let (line, next) = match memchr::memchr(b'\n', window) {
            Some(offset) => {
                let line = &window[..offset];
                (
                    line.strip_suffix(b"\r").unwrap_or(line),
                    Some(line_start + offset + 1),
                )
            }
            None if input_ends && line_start + window.len() == raw.len() => (window, None),
            None => break,
        };
        if line.is_empty() || line.len() > width {
            break;
        }
        // A line that starts with `ZXlK`, as a Base64-encoded JWT does,
        // starts a new token, unless the text so far is a header and its
        // `.`, as when the payload starts on a new line.
        if line.starts_with(b"ZXlK") && !(dots == 1 && ends_with_dot) {
            break;
        }
        let Some(decoded) = decode_line(line) else {
            break;
        };
        if dots + decoded.dots > 4 {
            break;
        }
        // A line decodes to at least one byte.
        dots += decoded.dots;
        ends_with_dot = decoded.ends_with_dot;
        joined = Some(line_start + line.len());
        match next {
            Some(next) if line.len() == width && !decoded.last => line_start = next,
            _ => break,
        }
    }
    Ok(joined)
}

/// The start of the line after a match that ends at `end`, when a line break
/// (LF or CRLF) follows it.
fn line_break_after(raw: &[u8], end: usize) -> Option<usize> {
    match raw.get(end..)? {
        [b'\n', ..] => Some(end + 1),
        [b'\r', b'\n', ..] => Some(end + 2),
        _ => None,
    }
}

/// Decodes one line of standard or URL-safe Base64. `=` may be only its last
/// one or two bytes. Returns `None` when the line is not Base64, has a
/// length that leaves a remainder of one when divided by four, has nonzero
/// unused bits, or decodes to a byte that a JWT does not hold (anything but
/// `A-Za-z0-9-_.`).
fn decode_line(line: &[u8]) -> Option<DecodedLine> {
    let body = line.strip_suffix(b"==").or_else(|| line.strip_suffix(b"="));
    let (body, padding) = body.map_or((line, 0), |body| (body, line.len() - body.len()));
    if body.is_empty() || body.len() % 4 == 1 || (padding > 0 && !line.len().is_multiple_of(4)) {
        return None;
    }
    let mut bits = 0_u32;
    let mut count = 0_u32;
    let mut dots = 0;
    let mut last_byte = 0_u8;
    for &byte in body {
        bits = (bits << 6) | u32::from(sextet(byte)?);
        count += 6;
        if count >= 8 {
            count -= 8;
            let decoded = u8::try_from((bits >> count) & 0xff).ok()?;
            if !(decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'_' | b'.')) {
                return None;
            }
            dots += usize::from(decoded == b'.');
            last_byte = decoded;
            bits &= (1 << count) - 1;
        }
    }
    if bits != 0 {
        return None;
    }
    Some(DecodedLine {
        dots,
        ends_with_dot: last_byte == b'.',
        last: padding > 0 || !body.len().is_multiple_of(4),
    })
}

/// The value of one standard or URL-safe Base64 character.
fn sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{DecodedLine, decode_line};

    fn decoded(line: &str) -> Option<(usize, bool, bool)> {
        decode_line(line.as_bytes()).map(
            |DecodedLine {
                 dots,
                 ends_with_dot,
                 last,
             }| (dots, ends_with_dot, last),
        )
    }

    #[test]
    fn lines_decode_by_the_definition() {
        // `eyJh` and `ZXlKaA` are `eyJ` and `eyJh` in Base64.
        assert_eq!(decoded("ZXlK"), Some((0, false, false)));
        assert_eq!(decoded("ZXlKaA"), Some((0, false, true)));
        assert_eq!(decoded("ZXlKaA=="), Some((0, false, true)));
        // `a.` and `a.b`.
        assert_eq!(decoded("YS4="), Some((1, true, true)));
        assert_eq!(decoded("YS5i"), Some((1, false, false)));
        // `---`, and `+-` and a byte that is not a JWT character.
        assert_eq!(decoded("LS0t"), Some((0, false, false)));
        assert_eq!(decoded("Ky0t"), None);
        // Padding that is not at the end, or three `=`, or a length that
        // leaves one byte.
        assert_eq!(decoded("ZX=K"), None);
        assert_eq!(decoded("Y==="), None);
        assert_eq!(decoded("ZXlKa"), None);
        assert_eq!(decoded("ZXlKaA="), None);
        assert_eq!(decoded("="), None);
        // Nonzero unused bits: `ZXlKaB` decodes `eyJh` and leaves `0001`.
        assert_eq!(decoded("ZXlKaB"), None);
        // `EOF` decodes to a control byte.
        assert_eq!(decoded("EOF"), None);
        // Bytes that a JWT does not hold: `{` and a space.
        assert_eq!(decoded("ew=="), None);
        assert_eq!(decoded("IA=="), None);
        assert_eq!(decoded("ZXl K"), None);
    }
}
