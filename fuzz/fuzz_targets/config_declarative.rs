#![no_main]
//! Declarative YAML/JSON parsing and validation for every router flavor.

use kyorux_config::{Config, RouterFlavor};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for flavor in [
        RouterFlavor::TraditionalCompatible,
        RouterFlavor::Expressions,
        RouterFlavor::Traditional,
    ] {
        let _ = Config::parse_with_flavor(text, flavor);
    }
    let _ = Config::parse_with_protected_key_auth(text, RouterFlavor::default());
});
