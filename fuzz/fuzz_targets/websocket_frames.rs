#![no_main]
//! See `maki_fuzz_harness::websocket_frames`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    maki_fuzz_harness::websocket_frames(data);
});
