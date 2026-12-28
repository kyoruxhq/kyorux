use std::cell::Cell;
use std::future::poll_fn;
use std::panic::{self, AssertUnwindSafe};
use std::pin::pin;
use std::sync::Once;
use std::task::Poll;

use kyorux_pdk::{PdkError, PdkResult};

thread_local! {
    // Some marks a guarded call. An empty String needs no allocation.
    static PANIC_LOCATION: Cell<Option<String>> = const { Cell::new(None) };
}

pub(crate) fn call<T>(plugin: &str, phase: &str, run: impl FnOnce() -> T) -> PdkResult<T> {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let guarded = PANIC_LOCATION
                .try_with(|slot| {
                    if slot.take().is_none() {
                        return false;
                    }
                    slot.set(Some(
                        info.location()
                            .map_or_else(String::new, ToString::to_string),
                    ));
                    true
                })
                .unwrap_or(false);
            if !guarded {
                previous(info);
            }
        }));
    });

    // The proxy owns the wire session. After unwind it discards pending output
    // or the candidate revision, and uses the valid, possibly partial HttpCtx
    // for the local 500 and logging. Plugin-owned shared state must uphold its
    // own invariants across unwind.
    let (outcome, location) = PANIC_LOCATION.with(|slot| {
        let outer = slot.replace(Some(String::new()));
        let outcome = panic::catch_unwind(AssertUnwindSafe(run));
        (outcome, slot.replace(outer))
    });
    match outcome {
        Ok(value) => Ok(value),
        Err(_) => {
            let location = location.as_deref().filter(|location| !location.is_empty());
            tracing::error!(plugin, phase, location, "native plugin panicked");
            Err(PdkError::PluginPanicked)
        }
    }
}

pub(crate) async fn call_async<T, F: Future<Output = PdkResult<T>>>(
    plugin: &str,
    phase: &str,
    run: impl FnOnce() -> F,
) -> PdkResult<T> {
    // Set the thread-local scope only while polling, including construction on
    // the first poll. The enclosing future owns this state without a new box.
    let mut future = pin!(async move { run().await });
    poll_fn(
        |cx| match call(plugin, phase, || future.as_mut().poll(cx)) {
            Ok(result) => result,
            Err(error) => Poll::Ready(Err(error)),
        },
    )
    .await
}
