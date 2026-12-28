use crate::test_support as support;

use std::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use wasmtime::{Store, component::Linker};

use super::{
    Limits, Module,
    types::{Batch, ConfigError, Snapshot},
};

#[test]
fn identical_live_files_share_compiled_code() {
    let bytes = support::component(&support::guests().header_auth);
    let first = Module::load(&bytes, &Limits::default()).unwrap();
    let second = Module::load(&bytes, &Limits::default()).unwrap();
    assert!(std::sync::Arc::ptr_eq(&first.compiled, &second.compiled));
    // The encoder removes unused capability imports from simple guests.
    assert!(first.async_pre.is_none());
    assert!(!first.counter_import);
    assert!(
        !first
            .compiled
            .component
            .component_type()
            .imports(first.compiled.component.engine())
            .any(|(name, _)| name == "kyorux:plugin/consumers@0.1.0")
    );
}

#[test]
fn async_access_and_sync_filter_share_compiled_component() {
    let bytes = support::component(&support::guests().fixture);
    let module = Module::load(&bytes, &Limits::default()).unwrap();
    let component = &module.compiled.component;
    let engine = component.engine();

    let mut async_linker = Linker::<()>::new(engine);
    async_linker
        .instance("kyorux:plugin/request@0.1.0")
        .unwrap()
        .func_wrap_async("method", |_, (): ()| {
            Box::new(async {
                let mut first_poll = true;
                std::future::poll_fn(|cx| {
                    if std::mem::take(&mut first_poll) {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
                Ok((String::from("GET"),))
            })
        })
        .unwrap();
    async_linker
        .instance("kyorux:plugin/response@0.1.0")
        .unwrap()
        .func_wrap("status", |_, (): ()| Ok((200_u16,)))
        .unwrap();

    let mut sync_linker = Linker::<()>::new(engine);
    sync_linker
        .instance("kyorux:plugin/request@0.1.0")
        .unwrap()
        .func_wrap("method", |_, (): ()| -> wasmtime::Result<(String,)> {
            Err(wasmtime::format_err!(
                "outbound HTTP is only available in access"
            ))
        })
        .unwrap();
    sync_linker
        .instance("kyorux:plugin/response@0.1.0")
        .unwrap()
        .func_wrap("status", |_, (): ()| Ok((200_u16,)))
        .unwrap();

    let mut async_store = Store::new(engine, ());
    async_store.set_epoch_deadline(10_000);
    let mut cx = Context::from_waker(Waker::noop());
    let mut access = pin!(async {
        let instance = async_linker
            .instantiate_async(&mut async_store, component)
            .await
            .unwrap();
        instance
            .get_typed_func::<(String,), (Result<(), Vec<ConfigError>>,)>(
                &mut async_store,
                "configure",
            )
            .unwrap()
            .call_async(&mut async_store, ("{}".into(),))
            .await
            .unwrap()
            .0
            .unwrap();
        let access = instance
            .get_typed_func::<(Snapshot,), (u64,)>(&mut async_store, "access")
            .unwrap();
        assert!(
            access
                .call(&mut async_store, (Snapshot::Packed(Vec::new()),))
                .unwrap_err()
                .to_string()
                .contains("requires that `*_async` functions")
        );
        access
            .call_async(&mut async_store, (Snapshot::Packed(Vec::new()),))
            .await
            .unwrap()
            .0
    });
    assert!(access.as_mut().poll(&mut cx).is_pending());

    let mut sync_store = Store::new(engine, ());
    sync_store.set_epoch_deadline(10_000);
    let instance = sync_linker.instantiate(&mut sync_store, component).unwrap();
    instance
        .get_typed_func::<(String,), (Result<(), Vec<ConfigError>>,)>(&mut sync_store, "configure")
        .unwrap()
        .call(&mut sync_store, ("{}".into(),))
        .unwrap()
        .0
        .unwrap();
    instance
        .get_typed_func::<(), (Result<Batch, String>,)>(&mut sync_store, "header-filter")
        .unwrap()
        .call(&mut sync_store, ())
        .unwrap()
        .0
        .unwrap();

    assert!(matches!(access.as_mut().poll(&mut cx), Poll::Ready(0)));
}

#[test]
fn completed_phase_survives_a_scheduling_delay() {
    use std::time::Duration;

    let limits = Limits {
        cpu: Duration::from_millis(1),
        ..Limits::default()
    };
    let bytes = support::component(&support::guests().fixture);
    let module = Module::load(&bytes, &Limits::default()).unwrap();
    let mut store = super::new_store(&module.pre, &limits);
    super::start_phase(&mut store, &limits);
    let result = module.pre.instantiate(&mut store);
    assert!(result.is_ok());
    std::thread::sleep(Duration::from_millis(10));
    assert!(super::finish_phase("instantiation", result).is_ok());
}

#[test]
fn a_busy_machine_does_not_reject_a_plugin_while_it_loads() {
    use std::time::Duration;

    let limits = Limits {
        cpu: Duration::from_millis(1),
        ..Limits::default()
    };
    let bytes = support::component(&support::guests().fixture);
    let module = Module::load(&bytes, &Limits::default()).unwrap();
    let mut store = super::new_store(&module.pre, &limits);
    super::start_setup(&mut store, &limits);
    std::thread::sleep(Duration::from_millis(100));
    assert!(module.pre.instantiate(&mut store).is_ok());
}

#[test]
fn fifty_folder_reloads_release_old_compiled_modules() {
    let dir = tempfile::tempdir().unwrap();
    let mut bytes = support::component(&support::guests().fixture);
    // A private custom section distinguishes these files from other tests.
    bytes.extend_from_slice(&[0, 5, 3, b'r', b'u', b'n', 0]);
    let read = || {
        crate::PluginSet::read(dir.path(), &Limits::default(), &Default::default(), None).unwrap()
    };
    let mut current = read();
    let mut compiled = Vec::new();
    for generation in 1..=50 {
        *bytes.last_mut().unwrap() = generation;
        std::fs::write(dir.path().join("test.wasm"), &bytes).unwrap();
        let digest = openssl::sha::sha256(&bytes);
        drop(std::mem::replace(&mut current, read()));
        let cached = || super::Runtime::get().unwrap().components.lock().unwrap()[&digest].clone();
        compiled.push(cached());
        assert_eq!(
            compiled
                .iter()
                .filter(|entry| entry.strong_count() > 0)
                .count(),
            1
        );
        let unchanged = read();
        assert!(compiled.last().unwrap().ptr_eq(&cached()));
        current = unchanged;
    }
    drop(current);
    assert!(compiled.iter().all(|entry| entry.strong_count() == 0));
}
