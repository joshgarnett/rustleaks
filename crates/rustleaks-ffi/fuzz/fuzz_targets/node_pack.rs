#![forbid(unsafe_code)]
#![no_main]

use libfuzzer_sys::fuzz_target;

// The harness builds findings and scan usage from the input, packs them as
// the Node module does, and reads every field of the buffer back. It needs
// no Node process.
fuzz_target!(|data: &[u8]| {
    rustleaks_ffi::node::harness::exercise_pack(data);
});
