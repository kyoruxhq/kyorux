//! Shared helpers for the fuzz targets.

use std::sync::Once;

/// libFuzzer aborts on every panic, even one the engine catches. The engine
/// converts panics inside the atc-router parser into errors, so let those
/// through and keep aborting on any other panic.
pub fn allow_atc_router_panics() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if info.location().is_none_or(|l| !l.file().contains("atc-router")) {
                previous(info);
            }
        }));
    });
}
