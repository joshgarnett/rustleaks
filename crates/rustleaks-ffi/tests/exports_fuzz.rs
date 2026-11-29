#![forbid(unsafe_code)]
#![allow(missing_docs)]
//! Replays the `exports` fuzz seeds, and short generated inputs, through the
//! same harness that the fuzz target runs.

#[path = "support/fuzz_replay.rs"]
mod fuzz_replay;

use fuzz_replay::{generated, replay};

use rustleaks_ffi::harness::exercise;

#[test]
fn exports_fuzz_seeds_replay() {
    replay("exports", exercise);
}

#[test]
fn short_generated_inputs_keep_the_contract() {
    generated(0..96, exercise);
}
