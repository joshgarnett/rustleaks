#![forbid(unsafe_code)]
#![allow(missing_docs)]
//! Replays the `node_options` and `node_pack` fuzz seeds, and short
//! generated inputs, through the same harness that the fuzz targets run.

#[path = "support/fuzz_replay.rs"]
mod fuzz_replay;

use fuzz_replay::{generated, replay};

use rustleaks_ffi::node::harness::{exercise_options, exercise_pack};

#[test]
fn node_options_fuzz_seeds_replay() {
    replay("node_options", exercise_options);
}

#[test]
fn node_pack_fuzz_seeds_replay() {
    replay("node_pack", exercise_pack);
}

#[test]
fn short_generated_inputs_keep_the_option_rules() {
    generated(0..160, exercise_options);
}

#[test]
fn short_generated_inputs_keep_the_packed_layout() {
    generated(0..160, exercise_pack);
}
