//! Byte positions are prescribed before scanner execution.

use super::{Fixture, Plant, STANDARD, interval, json, negative, pat};
use base64::Engine as _;

const ANCHORS: &[usize] = &[4_096, 65_536, 100_000, 125_000, 153_672, 182_344];

#[derive(Clone, Copy)]
pub(super) enum Layout {
    NoLf,
    Lf,
    Crlf,
    InvalidBytes,
}

impl Layout {
    const fn name(self) -> &'static str {
        match self {
            Self::NoLf => "no-lf",
            Self::Lf => "lf",
            Self::Crlf => "crlf",
            Self::InvalidBytes => "invalid-bytes",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Mutation {
    Positive,
    Prefix,
    InternalSeparator,
}

impl Mutation {
    const fn name(self) -> &'static str {
        match self {
            Self::Positive => "positive",
            Self::Prefix => "prefix-negative",
            Self::InternalSeparator => "internal-negative",
        }
    }
}

pub(super) fn boundary(
    anchor: usize,
    split: usize,
    encoded: bool,
    mutation: Mutation,
    layout: Layout,
) -> Fixture {
    let original = pat("boundary", anchor * 100 + split);
    let value = match mutation {
        Mutation::Positive => original,
        Mutation::Prefix => negative(original, true),
        Mutation::InternalSeparator => negative(original, false),
    };
    let token = if encoded {
        STANDARD.encode(&value).into_bytes()
    } else {
        value.clone()
    };
    assert!(split <= token.len() && anchor > split + 2);
    let start = anchor - split;
    let end = start + token.len();
    let mut input = vec![b' '; end + 64];
    match layout {
        Layout::NoLf => {}
        Layout::Lf => {
            for position in (63..input.len()).step_by(64) {
                input[position] = b'\n';
            }
            input[start - 1] = b'\n';
            input[end] = b'\n';
        }
        Layout::Crlf => {
            for position in (63..input.len()).step_by(64) {
                input[position - 1..=position].copy_from_slice(b"\r\n");
            }
            input[start - 2..start].copy_from_slice(b"\r\n");
            input[end..end + 2].copy_from_slice(b"\r\n");
        }
        Layout::InvalidBytes => {
            input[start - 1] = 0xff;
            input[end] = 0xfe;
        }
    }
    input[start..end].copy_from_slice(&token);
    let kind = if encoded { "base64" } else { "raw" };
    let id = format!(
        "boundary-{kind}-{anchor}-{split}-{}-{}",
        mutation.name(),
        layout.name()
    );
    let mut fixture = Fixture::plain(id, "systematic-boundaries", input);
    if matches!(mutation, Mutation::Positive) {
        let span = if encoded { 0..value.len() } else { start..end };
        fixture.plants.push(Plant {
            value: value.clone(),
            span: span.clone(),
            carrier: span,
        });
    }
    if encoded {
        fixture.layers.push(value);
        fixture.outer = Some(start..end);
    }
    fixture.details = json!({
        "anchor_byte": anchor,
        "split_offset_in_carrier": split,
        "carrier_bytes": interval(&(start..end)),
        "carrier_length": token.len(),
        "padding_split_probe": encoded && matches!(split, 54 | 55),
        "layout": layout.name(),
        "class": mutation.name(),
        "source_modes": ["file", "stdin"],
        "anchor_semantics": "prescribed-byte-anchor; actual-reader-fragment-boundaries-are-observations",
        "negative_contract": "mutated-prefix-or-internal-forbidden-separator; no-length-only-negatives",
    });
    fixture
}

pub(super) fn generate(emit: &mut impl FnMut(Fixture) -> Result<(), String>) -> Result<(), String> {
    for &anchor in ANCHORS {
        for encoded in [false, true] {
            let length = if encoded { 56 } else { 40 };
            for split in 0..=length {
                for mutation in [
                    Mutation::Positive,
                    Mutation::Prefix,
                    Mutation::InternalSeparator,
                ] {
                    emit(boundary(anchor, split, encoded, mutation, Layout::NoLf))?;
                }
            }
            // Separate neighbor slices preserve the full no-LF offset sweep.
            let splits: &[usize] = if encoded {
                &[0, 28, 54, 55, 56]
            } else {
                &[0, 20, 40]
            };
            for &split in splits {
                for layout in [Layout::Lf, Layout::Crlf, Layout::InvalidBytes] {
                    emit(boundary(anchor, split, encoded, Mutation::Positive, layout))?;
                }
            }
        }
    }
    Ok(())
}
