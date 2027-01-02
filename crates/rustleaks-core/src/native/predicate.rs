//! Bounded, versioned predicates over the already selected secret capture.

use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};

use crate::regex::GoRegex;

use super::{RuleFileError, native_fields};

pub(crate) mod vercel;

pub(crate) const MAX_ENCODED_BYTES: usize = 308;
pub(crate) const MAX_DECODED_BYTES: usize = 231;
pub(crate) const MAX_TEXT_ENCODED_BYTES: usize = 344;
pub(crate) const MAX_TEXT_DECODED_BYTES: usize = 256;
const SEGMENT_BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);
const TEXT_BASE64: GeneralPurpose = GeneralPurpose::new(&STANDARD, GeneralPurposeConfig::new());

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NativePredicate {
    Base64UrlSegment(Base64UrlSegment),
    Base64Text(Base64Text),
    VercelCl100kRatio,
}

impl NativePredicate {
    pub(crate) fn algorithm(&self) -> &'static str {
        match self {
            Self::Base64UrlSegment(_) => "base64url-segment-go-regex-v1",
            Self::Base64Text(_) => "base64-go-regex-v1",
            Self::VercelCl100kRatio => "vercel-cl100k-ratio-v1",
        }
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        self.algorithm().len()
            + match self {
                Self::Base64UrlSegment(predicate) => predicate.pattern.len() + 6 * 8 + 1,
                Self::Base64Text(predicate) => {
                    predicate.pattern.len() + predicate.reject_pattern.len() + 3 * 8
                }
                Self::VercelCl100kRatio => 0,
            }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Base64UrlSegment {
    encoded_min: usize,
    encoded_max: usize,
    decoded_max: usize,
    pattern: String,
    pub(crate) matcher: GoRegex,
}

impl Base64UrlSegment {
    /// Malformed candidates reject locally. Aggregate scan limits are handled
    /// by the caller and must never be translated into candidate rejection.
    pub(crate) fn decode<'a>(
        &self,
        secret: &[u8],
        output: &'a mut [u8; MAX_DECODED_BYTES],
    ) -> Option<&'a [u8]> {
        // Bound structural scanning even for a custom outer capture. The
        // source's two-byte prefix and 22-byte signature fit comfortably.
        if secret.len() > 3 * MAX_ENCODED_BYTES + 2 {
            return None;
        }
        // Find only the first two separators. Reject a third without retaining
        // any fragment-sized scratch or a collection of segments.
        let first = secret.iter().position(|byte| *byte == b'.')?;
        let rest = &secret[first + 1..];
        let second = rest.iter().position(|byte| *byte == b'.')?;
        if rest[second + 1..].contains(&b'.') {
            return None;
        }
        let encoded = &rest[..second];
        if !(self.encoded_min..=self.encoded_max).contains(&encoded.len()) || encoded.len() % 4 == 1
        {
            return None;
        }
        let mut padded = [b'='; MAX_ENCODED_BYTES];
        for (&byte, slot) in encoded.iter().zip(&mut padded) {
            *slot = match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => byte,
                b'-' => b'+',
                b'_' => b'/',
                _ => return None,
            };
        }
        let padded_len = encoded.len().div_ceil(4) * 4;
        let length = SEGMENT_BASE64
            .decode_slice(&padded[..padded_len], output)
            .ok()?;
        let decoded = output
            .get(..length)
            .filter(|bytes| bytes.len() <= self.decoded_max)?;
        std::str::from_utf8(decoded).ok()?;
        Some(decoded)
    }
}

/// Standard base64 text whose decoded bytes must match one whole Go
/// pattern and must not match another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Base64Text {
    encoded_min: usize,
    encoded_max: usize,
    decoded_max: usize,
    pattern: String,
    reject_pattern: String,
    pub(crate) matcher: GoRegex,
    pub(crate) reject: GoRegex,
}

impl Base64Text {
    /// Decodes the whole secret as canonical standard base64, with or
    /// without its padding. Malformed candidates, nonzero unused bits,
    /// invalid UTF-8 and bound violations reject locally.
    pub(crate) fn decode<'a>(
        &self,
        secret: &[u8],
        output: &'a mut [u8; MAX_TEXT_DECODED_BYTES],
    ) -> Option<&'a [u8]> {
        if !(self.encoded_min..=self.encoded_max).contains(&secret.len()) {
            return None;
        }
        let body_len = secret.len()
            - secret
                .iter()
                .rev()
                .take_while(|byte| **byte == b'=')
                .count();
        let padding = secret.len() - body_len;
        if padding > 2 || (padding > 0 && !secret.len().is_multiple_of(4)) || body_len % 4 == 1 {
            return None;
        }
        let mut padded = [b'='; MAX_TEXT_ENCODED_BYTES];
        for (&byte, slot) in secret[..body_len].iter().zip(&mut padded) {
            if !(byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/') {
                return None;
            }
            *slot = byte;
        }
        let padded_len = body_len.div_ceil(4) * 4;
        let length = TEXT_BASE64
            .decode_slice(&padded[..padded_len], output)
            .ok()?;
        let decoded = output
            .get(..length)
            .filter(|bytes| bytes.len() <= self.decoded_max)?;
        std::str::from_utf8(decoded).ok()?;
        Some(decoded)
    }
}

fn compile_predicate_regex(
    pattern: Option<&toml::Value>,
) -> Result<(String, GoRegex), RuleFileError> {
    let pattern = pattern
        .and_then(|value| value.as_str())
        .filter(|pattern| !pattern.is_empty())
        .ok_or(RuleFileError::invalid_predicate())?;
    // Require a whole decoded payload match, including when callers use
    // alternation or multiline flags. Existing GoRegex limits still apply.
    let matcher =
        GoRegex::compile_whole(pattern).map_err(|error| RuleFileError::InvalidNativePredicate {
            source: Some(Box::new(error)),
        })?;
    Ok((pattern.to_owned(), matcher))
}

pub(super) fn parse(value: &toml::Value) -> Result<NativePredicate, RuleFileError> {
    if !value.is_table() {
        return Err(RuleFileError::invalid_predicate());
    }
    let fields = native_fields(
        value,
        &[
            "algorithm",
            "parts",
            "separator",
            "segment",
            "encodedmin",
            "encodedmax",
            "decodedmax",
            "regex",
            "reject",
        ],
    )?;
    let integer = |name: &str| -> Result<usize, RuleFileError> {
        fields
            .get(name)
            .and_then(|value| value.as_integer())
            .and_then(|value| usize::try_from(value).ok())
            .ok_or(RuleFileError::invalid_predicate())
    };
    match fields.get("algorithm").and_then(|value| value.as_str()) {
        Some("vercel-cl100k-ratio-v1") if fields.len() == 1 => {
            Ok(NativePredicate::VercelCl100kRatio)
        }
        Some("base64-go-regex-v1") if fields.len() == 6 => {
            let encoded_min = integer("encodedmin")?;
            let encoded_max = integer("encodedmax")?;
            let decoded_max = integer("decodedmax")?;
            if encoded_min == 0
                || encoded_min > encoded_max
                || encoded_max > MAX_TEXT_ENCODED_BYTES
                || decoded_max == 0
                || decoded_max > MAX_TEXT_DECODED_BYTES
            {
                return Err(RuleFileError::invalid_predicate());
            }
            let (pattern, matcher) = compile_predicate_regex(fields.get("regex").copied())?;
            let (reject_pattern, reject) = compile_predicate_regex(fields.get("reject").copied())?;
            Ok(NativePredicate::Base64Text(Base64Text {
                encoded_min,
                encoded_max,
                decoded_max,
                pattern,
                reject_pattern,
                matcher,
                reject,
            }))
        }
        Some("base64url-segment-go-regex-v1")
            if fields.len() == 8 && !fields.contains_key("reject") =>
        {
            let encoded_min = integer("encodedmin")?;
            let encoded_max = integer("encodedmax")?;
            let decoded_max = integer("decodedmax")?;
            if integer("parts")? != 3
                || integer("segment")? != 1
                || fields.get("separator").and_then(|value| value.as_str()) != Some(".")
                || encoded_min == 0
                || encoded_min > encoded_max
                || encoded_max > MAX_ENCODED_BYTES
                || decoded_max == 0
                || decoded_max > MAX_DECODED_BYTES
            {
                return Err(RuleFileError::invalid_predicate());
            }
            let (pattern, matcher) = compile_predicate_regex(fields.get("regex").copied())?;
            Ok(NativePredicate::Base64UrlSegment(Base64UrlSegment {
                encoded_min,
                encoded_max,
                decoded_max,
                pattern,
                matcher,
            }))
        }
        _ => Err(RuleFileError::invalid_predicate()),
    }
}

pub(super) fn extract(
    value: &mut toml::Value,
) -> Result<Vec<Option<NativePredicate>>, RuleFileError> {
    super::map_pack_rules(value, |table| {
        let Some(key) = table
            .keys()
            .find(|key| key.eq_ignore_ascii_case("predicate"))
            .cloned()
        else {
            return Ok(None);
        };
        // A valid descriptor must fail closed through the ordinary loader.
        // Typed byte regexes cannot deserialize as plain string regexes.
        let regex = super::field_mut(table, "regex").ok_or(RuleFileError::invalid_predicate())?;
        if !regex.is_table() || super::parse_native_regex(regex)?.is_empty() {
            return Err(RuleFileError::invalid_predicate());
        }
        let value = table
            .remove(&key)
            .ok_or(RuleFileError::invalid_predicate())?;
        Ok(Some(parse(&value)?))
    })
}

#[cfg(test)]
mod tests;
