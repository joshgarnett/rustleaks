#![forbid(unsafe_code)]
#![allow(missing_docs)]
//! Replays the `node_options` and `node_pack` fuzz seeds, and short
//! generated inputs, through the same harness that the fuzz targets run.

use std::path::Path;

use rustleaks_ffi::node::harness::{exercise_options, exercise_pack};

fn replay(target: &str, exercise: fn(&[u8])) {
    let seeds = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/seeds")
        .join(target);
    let mut count = 0;
    for entry in std::fs::read_dir(&seeds).expect("seed folder") {
        let path = entry.unwrap().path();
        exercise(&std::fs::read(&path).unwrap());
        count += 1;
    }
    assert!(count >= 3, "{count} seeds");
}

/// Inputs of every length up to 160 bytes from a small linear
/// congruential generator, the same on every run.
fn generated(exercise: fn(&[u8])) {
    let mut state = 0x2545_f491_u32;
    for length in 0..160 {
        let input = (0..length)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                state.to_be_bytes()[0]
            })
            .collect::<Vec<_>>();
        exercise(&input);
    }
}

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
    generated(exercise_options);
}

#[test]
fn short_generated_inputs_keep_the_packed_layout() {
    generated(exercise_pack);
}
