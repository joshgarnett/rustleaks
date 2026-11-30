#![forbid(unsafe_code)]
#![no_main]

#[allow(dead_code, reason = "each target uses part of the shared module")]
#[path = "../../tests/support/fuzz_profile.rs"]
mod fuzz_profile;

use fuzz_profile::Profile;

use std::borrow::Cow;
use std::hint::black_box;

use libfuzzer_sys::fuzz_target;

#[allow(
    dead_code,
    reason = "the library calls items in this module that this target does not"
)]
#[path = "../../src/regex/mod.rs"]
mod regex;

use regex::GoRegex;

fn framed_input(data: &[u8]) -> Option<(Cow<'_, str>, &[u8])> {
    let (pattern, haystack) = fuzz_profile::regex_parts(data, Profile::current())?;
    Some((String::from_utf8_lossy(pattern), haystack))
}

fuzz_target!(|data: &[u8]| {
    let Some((pattern, haystack)) = framed_input(data) else {
        return;
    };
    let Ok(compiled) = GoRegex::compile(pattern.as_ref()) else {
        return;
    };

    black_box(compiled.source());
    black_box(compiled.capture_count());
    black_box(compiled.capture_names());
    black_box(compiled.is_match(haystack));
    let whole_matches = compiled.find_all(haystack);
    // Literal-anchored enumeration must agree span for span whenever a shape
    // applies. Any divergence is a correctness bug, not an interesting input.
    for anchored in compiled.literal_anchored_candidates(haystack) {
        assert_eq!(anchored, whole_matches);
    }
    black_box(whole_matches);
    black_box(compiled.captures(haystack));
    black_box(compiled.captures_all(haystack));
});
