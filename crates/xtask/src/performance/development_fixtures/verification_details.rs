//! Admission checks written against the fixed recipe, not generator helpers.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::verification::{field, number, range, require_fields};
use super::verification_domain::Spec;
use super::verification_seed;

fn require(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn plants(manifest: &Value) -> Result<&[Value], String> {
    manifest["plants"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| "missing plants".into())
}

fn token(bytes: &[u8], class: &str) -> bool {
    if bytes.len() != 40 {
        return false;
    }
    match class {
        "positive" => {
            bytes.starts_with(b"ghp_") && bytes[4..].iter().all(u8::is_ascii_alphanumeric)
        }
        "prefix-negative" => {
            bytes.starts_with(b"zhp_") && bytes[4..].iter().all(u8::is_ascii_alphanumeric)
        }
        "internal-negative" => {
            bytes.starts_with(b"ghp_")
                && bytes[22] == b'_'
                && bytes[4..22]
                    .iter()
                    .chain(&bytes[23..])
                    .all(u8::is_ascii_alphanumeric)
        }
        _ => false,
    }
}

pub(super) fn verify(
    spec: Spec,
    input: &[u8],
    plaintext: &[u8],
    manifest: &Value,
) -> Result<(), String> {
    let names: &[&str] = match spec {
        Spec::Boundary { .. } => &[
            "anchor_byte",
            "split_offset_in_carrier",
            "carrier_bytes",
            "carrier_length",
            "padding_split_probe",
            "layout",
            "class",
            "source_modes",
            "anchor_semantics",
            "negative_contract",
        ],
        Spec::Density { .. } => &[
            "records",
            "record_bytes",
            "class",
            "identity_pattern",
            "separator",
            "literal_line_payload_upper_bound_bytes",
            "single_line_timing_cap_input_bytes",
            "untimed_reason",
            "pair_contract",
        ],
        Spec::Decoded { .. } => &[
            "inner_records",
            "identity_pattern",
            "class",
            "shared_outer_span",
            "required_multiplicity",
            "literal_line_payload_upper_bound_bytes",
            "timed_inner_record_cap",
            "untimed_reason",
            "encoding_policy",
        ],
    };
    require_fields(&manifest["details"], names)?;
    match spec {
        Spec::Boundary {
            anchor,
            split,
            encoded,
            class,
            layout,
        } => boundary(
            input, plaintext, manifest, anchor, split, encoded, class, layout,
        ),
        Spec::Density {
            bytes,
            class,
            identity,
            separator,
        } => density(input, manifest, bytes, class, identity, separator),
        Spec::Decoded {
            count,
            depth,
            identity,
            positive,
        } => decoded(input, plaintext, manifest, count, depth, identity, positive),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "independent boundary specification dimensions"
)]
fn boundary(
    input: &[u8],
    plaintext: &[u8],
    manifest: &Value,
    anchor: usize,
    split: usize,
    encoded: bool,
    class: &str,
    layout: &str,
) -> Result<(), String> {
    let details = &manifest["details"];
    let length = if encoded { 56 } else { 40 };
    let start = anchor - split;
    let end = start + length;
    require(input.len() == end + 64, "boundary input length differs")?;
    require(
        number(&details["anchor_byte"])? == anchor
            && number(&details["split_offset_in_carrier"])? == split
            && number(&details["carrier_length"])? == length
            && range(&details["carrier_bytes"], input.len())? == (start..end)
            && details["padding_split_probe"] == (encoded && matches!(split, 54 | 55))
            && details["class"] == class
            && details["layout"] == layout
            && details["source_modes"] == json!(["file", "stdin"])
            && details["anchor_semantics"]
                == "prescribed-byte-anchor; actual-reader-fragment-boundaries-are-observations"
            && details["negative_contract"]
                == "mutated-prefix-or-internal-forbidden-separator; no-length-only-negatives"
            && number(&manifest["decode_depth"])? == usize::from(encoded)
            && manifest["timing_eligible_after_scope_and_quality_gate"] == false,
        "boundary geometry, class, source modes, or timing metadata differs",
    )?;
    let value = if encoded {
        require(
            range(
                &manifest["physical_source_encoded_carrier_bytes"],
                input.len(),
            )? == (start..end),
            "boundary outer carrier differs",
        )?;
        require(&input[end - 2..end] == b"==", "boundary padding differs")?;
        plaintext
    } else {
        &input[start..end]
    };
    require(
        token(value, class),
        "boundary token does not satisfy its declared class",
    )?;
    require(
        value == verification_seed::pat("boundary", anchor * 100 + split, class),
        "boundary token differs from the declared seed recipe",
    )?;
    require(
        plants(manifest)?.len() == usize::from(class == "positive"),
        "boundary literal event count differs",
    )?;
    for (index, byte) in input.iter().enumerate() {
        if (start..end).contains(&index) {
            continue;
        }
        let expected = match layout {
            "no-lf" => b' ',
            "lf" => {
                if index == start - 1 || index == end || index % 64 == 63 {
                    b'\n'
                } else {
                    b' '
                }
            }
            "crlf" => {
                if index == start - 2 || index == end {
                    b'\r'
                } else if index == start - 1 || index == end + 1 {
                    b'\n'
                } else {
                    match index % 64 {
                        62 => b'\r',
                        63 => b'\n',
                        _ => b' ',
                    }
                }
            }
            "invalid-bytes" => {
                if index == start - 1 {
                    0xff
                } else if index == end {
                    0xfe
                } else {
                    b' '
                }
            }
            _ => return Err("unknown boundary layout".into()),
        };
        require(
            *byte == expected,
            "boundary neighbor or filler layout differs",
        )?;
    }
    Ok(())
}

fn identity(values: &[&[u8]], pattern: &str) -> Result<(), String> {
    let distinct = values.iter().copied().collect::<BTreeSet<_>>().len();
    require(
        distinct
            == if pattern == "repeated" {
                1
            } else {
                values.len()
            },
        "record identity pattern differs",
    )
}

fn density(
    input: &[u8],
    manifest: &Value,
    bytes: usize,
    class: &str,
    pattern: &str,
    separator: &str,
) -> Result<(), String> {
    let records = bytes / 64;
    let lf = separator == "lf";
    let expected_count = match class {
        "positive" => records,
        "alternating" => records / 2,
        "negative" => 0,
        _ => return Err("unknown density class".into()),
    };
    let timing = lf || bytes == 32768;
    let details = &manifest["details"];
    require(
        input.len() == bytes && number(&manifest["decode_depth"])? == 0,
        "density input length or encoding differs",
    )?;
    require(
        number(&details["records"])? == records
            && number(&details["record_bytes"])? == 64
            && details["class"] == class
            && details["identity_pattern"] == pattern
            && details["separator"] == if lf { "LF" } else { "space" }
            && details["pair_contract"]
                == "changing-LF-to-space-only-changes-record-final-byte; repeated-and-unique-pairs-preserve-positive-offsets"
            && number(&details["literal_line_payload_upper_bound_bytes"])?
                == expected_count * if lf { 65 } else { bytes }
            && number(&details["single_line_timing_cap_input_bytes"])? == 32768
            && manifest["timing_eligible_after_scope_and_quality_gate"] == timing
            && field(details, "untimed_reason")?
                == &if timing {
                    Value::Null
                } else {
                    json!(
                        "predeclared-single-line-report-growth-cap; retain-as-unmeasured-quality-input"
                    )
                }
            && plants(manifest)?.len() == expected_count,
        "density geometry, count, identity, or timing metadata differs",
    )?;
    let mut values = Vec::with_capacity(records);
    for (ordinal, record) in input.chunks_exact(64).enumerate() {
        let accepted = class == "positive" || class == "alternating" && ordinal % 2 == 0;
        require(
            &record[..10] == b"{\"value\":\""
                && &record[50..52] == b"\"}"
                && record[52..63].iter().all(|byte| *byte == b' ')
                && record[63] == if lf { b'\n' } else { b' ' },
            "density record wrapper differs",
        )?;
        let value = &record[10..50];
        require(
            token(
                value,
                if accepted {
                    "positive"
                } else {
                    "internal-negative"
                },
            ),
            "density record class differs",
        )?;
        require(
            value
                == verification_seed::pat(
                    "density",
                    if pattern == "repeated" { 0 } else { ordinal },
                    if accepted {
                        "positive"
                    } else {
                        "internal-negative"
                    },
                ),
            "density token differs from its declared seed and pair identity",
        )?;
        values.push(value);
    }
    // Alternating records intentionally differ by their inserted separator.
    // Compare their underlying identity after undoing exactly that mutation.
    if pattern == "repeated" && class == "alternating" {
        let first = values[0];
        require(
            values
                .iter()
                .all(|value| value[..22] == first[..22] && value[23..] == first[23..]),
            "alternating repeated identities differ",
        )
    } else {
        identity(&values, pattern)
    }
}

fn decoded(
    input: &[u8],
    plaintext: &[u8],
    manifest: &Value,
    count: usize,
    depth: usize,
    pattern: &str,
    positive: bool,
) -> Result<(), String> {
    let details = &manifest["details"];
    let expected_count = if positive { count } else { 0 };
    let timing = count <= 256;
    require(
        plaintext.len() == count * 53
            && input.starts_with(b"{\"encoded\":\"")
            && input.ends_with(b"\"}\n"),
        "decoded record or carrier shape differs",
    )?;
    require(
        range(
            &manifest["physical_source_encoded_carrier_bytes"],
            input.len(),
        )? == (12..input.len() - 3)
            && number(&manifest["decode_depth"])? == depth
            && number(&details["inner_records"])? == count
            && details["identity_pattern"] == pattern
            && details["class"]
                == if positive {
                    "positive"
                } else {
                    "internal-separator-negative"
                }
            && details["shared_outer_span"] == true
            && details["required_multiplicity"]
                == "preserve-every-plaintext-occurrence-even-when-value-and-outer-span-repeat"
            && details["encoding_policy"]
                == "standard-padded-base64; URL-safe-unpadded-invalid-padding-not-assumed-equivalent"
            && number(&details["literal_line_payload_upper_bound_bytes"])?
                == expected_count * input.len()
            && number(&details["timed_inner_record_cap"])? == 256
            && manifest["timing_eligible_after_scope_and_quality_gate"] == timing
            && field(details, "untimed_reason")?
                == &if timing {
                    Value::Null
                } else {
                    json!("predeclared-shared-outer-line-report-growth-cap")
                }
            && plants(manifest)?.len() == expected_count,
        "decoded count, identity, carrier, or timing metadata differs",
    )?;
    let mut values = Vec::with_capacity(count);
    for (ordinal, record) in plaintext.chunks_exact(53).enumerate() {
        require(
            record.starts_with(b"{\"value\":\"") && record.ends_with(b"\"}\n"),
            "decoded plaintext wrapper differs",
        )?;
        let value = &record[10..50];
        require(
            token(
                value,
                if positive {
                    "positive"
                } else {
                    "internal-negative"
                },
            ),
            "decoded plaintext class differs",
        )?;
        require(
            value
                == verification_seed::pat(
                    "single-carrier",
                    if pattern == "repeated" { 0 } else { ordinal },
                    if positive {
                        "positive"
                    } else {
                        "internal-negative"
                    },
                ),
            "decoded token differs from its declared seed recipe",
        )?;
        values.push(value);
    }
    identity(&values, pattern)
}
