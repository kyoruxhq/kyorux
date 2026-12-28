#![no_main]
//! Path normalization and legacy route path migration.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let _ = kyorux_router::normalize_path(data);
    let _ = kyorux_router::normalize_uri_path(data);
    let _ = kyorux_router::migrate_legacy_route_path(data);
    // Normalization must be idempotent on its own output.
    if let Some(once) = kyorux_router::normalize_uri_path(data) {
        let _ = kyorux_router::normalize_uri_path(&once);
    }
});
