#![no_main]
//! Expression parser/validator, stream expressions and traditional regex paths.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    kyorux_fuzz::allow_atc_router_panics();
    let _ = kyorux_router::validate_expression(data);
    let _ = kyorux_router::validate_stream_expression(data);
    let _ = kyorux_router::validate_traditional_path_regex(data);
});
