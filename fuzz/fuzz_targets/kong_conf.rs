#![no_main]
//! kong.conf parsing, merging with defaults and node settings validation.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    kyorux::fuzz_kong_conf(data);
});
