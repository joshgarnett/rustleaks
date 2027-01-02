use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::{MAX_DECODED_BYTES, NativePredicate, parse};
use crate::native::RuleFileError;
use crate::regex::GoRegex;

fn make_predicate(decoded_max: usize) -> super::Base64UrlSegment {
    let value: toml::Value = toml::from_str(&format!(
        r#"
algorithm = "base64url-segment-go-regex-v1"
parts = 3
separator = "."
segment = 1
encodedMin = 1
encodedMax = 308
decodedMax = {decoded_max}
regex = ".*"
"#
    ))
    .unwrap();
    let NativePredicate::Base64UrlSegment(predicate) = parse(&value).unwrap() else {
        unreachable!()
    };
    predicate
}

#[test]
fn a_predicate_regex_that_does_not_compile_is_the_error_source() {
    let value: toml::Value = toml::from_str(
        r#"
algorithm = "base64url-segment-go-regex-v1"
parts = 3
separator = "."
segment = 1
encodedMin = 1
encodedMax = 308
decodedMax = 231
regex = "("
"#,
    )
    .unwrap();
    let error = parse(&value).expect_err("the regex does not compile");
    assert!(matches!(
        error,
        RuleFileError::InvalidNativePredicate { source: Some(_) }
    ));
    assert_eq!(error.to_string(), "invalid native predicate");
    let expected = GoRegex::compile_whole("(").err().unwrap().to_string();
    let source = std::error::Error::source(&error).expect("the regex error is the source");
    assert_eq!(source.to_string(), expected);
}

#[test]
fn fixed_decode_guards_reject_every_non_url_alphabet_byte() {
    let predicate = make_predicate(231);
    let mut output = [0; MAX_DECODED_BYTES];
    // Four encoded ASCII 'A' bytes produce three NUL bytes, valid UTF-8.
    // Changing the last byte isolates the alphabet check; accepted
    // alphabet values also continue to produce valid UTF-8 here.
    let mut secret = *b"x.AAAA.y";
    for byte in 0..=255_u8 {
        secret[5] = byte;
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
        assert_eq!(
            predicate.decode(&secret, &mut output).is_some(),
            allowed,
            "{byte}"
        );
    }
}

#[test]
fn decode_accepts_nonzero_pad_bits_and_rejects_utf8_and_length_errors() {
    let predicate = make_predicate(231);
    let mut output = [0; MAX_DECODED_BYTES];
    assert_eq!(
        predicate.decode(b"x.Zg.y", &mut output),
        Some(b"f".as_slice())
    );
    assert_eq!(
        predicate.decode(b"x.Zh.y", &mut output),
        Some(b"f".as_slice())
    );
    assert_eq!(
        predicate.decode(b"x.Zm8.y", &mut output),
        Some(b"fo".as_slice())
    );
    assert_eq!(
        predicate.decode(b"x.Zm9.y", &mut output),
        Some(b"fo".as_slice())
    );
    for invalid in [
        b"x._w.y".as_slice(),
        b"x.A.y",
        b"x.Zg==.y",
        b"x.Zg=.y",
        b"x.Zg.y.z",
        b"x.Zg",
        b"Zg",
        b"x..y",
    ] {
        assert_eq!(predicate.decode(invalid, &mut output), None);
    }
    for length in [230, 231, 232] {
        let encoded = URL_SAFE_NO_PAD.encode(vec![b'A'; length]);
        let secret = format!("x.{encoded}.y");
        assert_eq!(
            predicate
                .decode(secret.as_bytes(), &mut output)
                .map(<[u8]>::len),
            (length <= 231).then_some(length)
        );
    }
    let limited = make_predicate(230);
    let encoded = URL_SAFE_NO_PAD.encode([b'A'; 231]);
    assert_eq!(
        limited.decode(format!("x.{encoded}.y").as_bytes(), &mut output),
        None
    );
    assert_eq!(predicate.decode(&vec![b'A'; 927], &mut output), None);
}

#[test]
fn descriptor_preserves_quote_to_end_and_complete_alternatives() {
    for (pattern, accepted, rejected) in [
        (r"\Qabc", b"abc".as_slice(), b"abcx".as_slice()),
        (r"\Q.a*\E", b".a*", b".aaaa"),
        (r"\\Qabc", br"\Qabc", b"abc"),
        (r"(?i)\Qabc", b"ABC", b"ABCD"),
        (r"a|ab", b"ab", b"abc"),
        (r"(?m)^a$", b"a", b"a\n"),
    ] {
        let text = format!(
            r#"
algorithm = "base64url-segment-go-regex-v1"
parts = 3
separator = "."
segment = 1
encodedMin = 1
encodedMax = 308
decodedMax = 231
regex = '''{pattern}'''
"#
        );
        let value = toml::from_str(&text).unwrap();
        let NativePredicate::Base64UrlSegment(predicate) = parse(&value).unwrap() else {
            unreachable!()
        };
        let mut output = [0; MAX_DECODED_BYTES];
        for (payload, expected) in [(accepted, true), (rejected, false)] {
            let secret = format!("x.{}.y", URL_SAFE_NO_PAD.encode(payload));
            let decoded = predicate.decode(secret.as_bytes(), &mut output).unwrap();
            assert_eq!(predicate.matcher.is_match(decoded), expected, "{pattern}");
        }
    }
}

fn text_descriptor(encoded_min: usize, encoded_max: usize, decoded_max: usize) -> String {
    format!(
        r#"
algorithm = "base64-go-regex-v1"
encodedMin = {encoded_min}
encodedMax = {encoded_max}
decodedMax = {decoded_max}
regex = '''[^:]+:.+'''
reject = '''[^:]*:password'''
"#
    )
}

fn text_predicate(encoded_min: usize, encoded_max: usize, decoded_max: usize) -> super::Base64Text {
    let value = toml::from_str(&text_descriptor(encoded_min, encoded_max, decoded_max)).unwrap();
    let NativePredicate::Base64Text(predicate) = parse(&value).unwrap() else {
        unreachable!()
    };
    predicate
}

#[test]
fn base64_text_descriptors_need_every_field_and_bounds() {
    let predicate = text_predicate(8, 344, 256);
    assert_eq!(
        NativePredicate::Base64Text(predicate).algorithm(),
        "base64-go-regex-v1"
    );
    for text in [
        text_descriptor(0, 344, 256),
        text_descriptor(9, 8, 256),
        text_descriptor(8, 345, 256),
        text_descriptor(8, 344, 0),
        text_descriptor(8, 344, 257),
        text_descriptor(8, 344, 256).replace("reject = '''[^:]*:password'''", ""),
        text_descriptor(8, 344, 256).replace("reject = '''[^:]*:password'''", "reject = ''"),
        text_descriptor(8, 344, 256).replace("reject = '''[^:]*:password'''", "reject = '('"),
        text_descriptor(8, 344, 256).replace("regex = '''[^:]+:.+'''", "parts = 3"),
        text_descriptor(8, 344, 256) + "parts = 3\n",
    ] {
        let value = toml::from_str(&text).unwrap();
        assert!(parse(&value).is_err(), "{text}");
    }
    // The segment predicate does not take a reject pattern.
    let segment = r#"
algorithm = "base64url-segment-go-regex-v1"
parts = 3
separator = "."
segment = 1
encodedMin = 1
encodedMax = 308
decodedMax = 231
regex = ".*"
reject = ".*"
"#;
    assert!(parse(&toml::from_str(segment).unwrap()).is_err());
}

#[test]
fn base64_text_decodes_canonical_standard_base64_with_or_without_padding() {
    use base64::engine::general_purpose::STANDARD;
    let predicate = text_predicate(4, 344, 256);
    let mut output = [0; super::MAX_TEXT_DECODED_BYTES];
    for plain in ["ab:c", "ab:cd", "ab:cde", "a+b/c:d?e>f"] {
        let padded = STANDARD.encode(plain);
        let unpadded = padded.trim_end_matches('=');
        for encoded in [padded.as_str(), unpadded] {
            assert_eq!(
                predicate.decode(encoded.as_bytes(), &mut output),
                Some(plain.as_bytes()),
                "{encoded}"
            );
        }
    }
    for invalid in [
        // Nonzero unused bits, a lone sixth bit group, and padding that
        // leaves a partial group or is too long.
        b"YWI6Yx".as_slice(),
        b"YWI6Y",
        b"YWI6Yw=",
        b"YWI6===",
        b"YWI6Yw===",
        // The base64url alphabet and other bytes.
        b"YW-6Yw",
        b"YW_6Yw",
        b"YWI6 Yw",
        // Invalid UTF-8: 0xff.
        b"/w==",
    ] {
        assert_eq!(predicate.decode(invalid, &mut output), None, "{invalid:?}");
    }
    // Bounds on the encoded and decoded lengths.
    let bounded = text_predicate(8, 12, 7);
    assert_eq!(bounded.decode(b"YWI6Yw", &mut output), None);
    assert_eq!(
        bounded.decode(b"YWI6Y2Rl", &mut output),
        Some(b"ab:cde".as_slice())
    );
    assert_eq!(bounded.decode(b"YWI6Y2RlZmc=", &mut output), None);
    let long = STANDARD.encode([b'a'; 256]);
    assert_eq!(long.len(), 344);
    assert_eq!(
        text_predicate(8, 344, 256)
            .decode(long.as_bytes(), &mut output)
            .map(<[u8]>::len),
        Some(256)
    );
    assert_eq!(
        text_predicate(8, 344, 255).decode(long.as_bytes(), &mut output),
        None
    );
    assert_eq!(predicate.decode(&[b'A'; 348], &mut output), None);
    // The patterns match the whole decoded text.
    let decoded = predicate.decode(b"dTpwYXNzd29yZA", &mut output).unwrap();
    assert!(predicate.matcher.is_match(decoded));
    assert!(predicate.reject.is_match(decoded));
    let decoded = predicate.decode(b"dTpwYXNzd29yZDE", &mut output).unwrap();
    assert!(!predicate.reject.is_match(decoded));
}
