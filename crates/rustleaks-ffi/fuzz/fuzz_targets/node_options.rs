#![forbid(unsafe_code)]
#![no_main]

use libfuzzer_sys::fuzz_target;

// The harness turns the input into the Float64Array option slots of the
// Node module, engine options and scan arguments, and checks what the
// option reader accepts and rejects. It needs no Node process.
fuzz_target!(|data: &[u8]| {
    rustleaks_ffi::node::harness::exercise_options(data);
});
