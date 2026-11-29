//! Shared fuzz seed replay and deterministic input generation.

use std::path::Path;

pub fn replay(target: &str, exercise: fn(&[u8])) {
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

/// Inputs of the requested lengths from a deterministic linear congruential generator.
pub fn generated(lengths: std::ops::Range<usize>, exercise: fn(&[u8])) {
    let mut state = 0x2545_f491_u32;
    for length in lengths {
        let input = (0..length)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                state.to_be_bytes()[0]
            })
            .collect::<Vec<_>>();
        exercise(&input);
    }
}
