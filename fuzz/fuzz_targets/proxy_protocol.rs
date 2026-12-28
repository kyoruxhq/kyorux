#![no_main]
//! PROXY protocol v1 and v2 headers, and the bytes that follow them.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| kyorux_proxy::fuzz::proxy_protocol(data));
