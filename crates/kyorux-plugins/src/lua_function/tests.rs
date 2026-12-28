use std::sync::Arc;

use http::{HeaderMap, Method};
use kyorux_pdk::{
    BuildSettings, Flow, HttpCtx, LocalBody, LuaMode, MemoryStore, PluginFactory, PluginScope,
    RequestInfo, SharedDicts,
};
use serde_json::json;

use super::{Factory, Phase, pdk, vm};

fn context() -> HttpCtx {
    HttpCtx::new(
        RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "localhost".into(),
            path: "/test".into(),
            raw_query: Some("key=value".into()),
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(MemoryStore::new()),
        Arc::new(SharedDicts::new()),
    )
}

fn program(script: &str, settings: kyorux_pdk::LuaSettings) -> Arc<vm::Program> {
    let compiler = mlua::Lua::new();
    let mut chunks = std::array::from_fn(|_| Vec::new());
    chunks[Phase::Access as usize].push(compiler.load(script).into_function().unwrap().dump(false));
    Arc::new(vm::Program::new(settings, chunks))
}

fn invoke(program: &Arc<vm::Program>, ctx: &mut HttpCtx) -> mlua::Result<Flow> {
    vm::run(program, pdk::Invocation::http(Phase::Access, ctx))
}

#[test]
fn sandbox_libraries_and_loaders_are_closed() {
    let mut ctx = context();
    let allowed = program(
        r#"
        assert(_G._G == _G)
        assert(os.time() > 0)
        assert(("test"):sub(1, 2) == "te")
        assert(coroutine.wrap(function() return 7 end)() == 7)
        assert(pcall(function() error("ordinary error") end) == false)
    "#,
        Default::default(),
    );
    invoke(&allowed, &mut ctx).unwrap();
    for denied in [
        "return string.dump(function() end)",
        r#"return ("").dump(function() end)"#,
        "return load(string.char(27) .. 'LJ')",
        "return loadstring('return 1')",
        "return getmetatable('')",
        "return debug.getinfo(1)",
        "return io.open('file')",
        "return os.execute()",
        "return package.loaded",
        "return require('ffi')",
        "return require('os')",
    ] {
        let p = program(denied, Default::default());
        assert!(invoke(&p, &mut ctx).is_err(), "{denied}");
    }
}

#[test]
fn sandbox_honors_explicit_safe_allowlists() {
    let mut ctx = context();
    let settings = kyorux_pdk::LuaSettings {
        requires: vec!["cjson.safe".into()],
        environment: vec!["bit".into(), "rawequal".into()],
        ..Default::default()
    };
    let p = program(
        r#"
        local json = require "cjson.safe"
        assert(json.decode('{"v":4}').v == bit.band(5, 6))
        assert(rawequal(1, 1))
        assert(not pcall(require, 'cjson'))
    "#,
        settings,
    );
    invoke(&p, &mut ctx).unwrap();
}

#[test]
fn budgets_stop_loops_and_allocation_and_the_vm_recovers() {
    let mut ctx = context();
    for script in [
        "while true do end",
        "pcall(function() while true do end end)",
        "coroutine.resume(coroutine.create(function() while true do end end))",
        "coroutine.wrap(function() while true do end end)()",
        "while true do pcall(function() for _ = 1, 100000 do end end) end",
    ] {
        let p = program(script, Default::default());
        let error = invoke(&p, &mut ctx).unwrap_err().to_string();
        assert!(error.contains("instruction or time limit"), "{error}");
    }
    let p = program(
        "return string.rep('x', 32 * 1024 * 1024)",
        Default::default(),
    );
    assert!(matches!(
        invoke(&p, &mut ctx),
        Err(mlua::Error::MemoryError(_))
    ));
    let p = program("assert(2 + 2 == 4)", Default::default());
    invoke(&p, &mut ctx).unwrap();
}

#[test]
fn syntax_validation_does_not_run_lua_and_off_disables_the_plugin() {
    let config = json!({"access": ["error('access only')"]});
    assert!(Factory::Pre.build(&config, PluginScope::default()).is_ok());
    let errors = Factory::Pre
        .build(&json!({"access": ["print("]}), PluginScope::default())
        .err()
        .unwrap();
    assert_eq!(
        errors[0].message,
        "error parsing pre-function: [string \"print(\"]:1: unexpected symbol near '<eof>'"
    );
    let mut settings = BuildSettings::default();
    settings.lua.mode = LuaMode::Off;
    let errors = settings
        .scope(|| Factory::Post.build(&config, PluginScope::default()))
        .err()
        .unwrap();
    assert!(
        errors[0]
            .message
            .contains("'untrusted_lua' config option is set to 'off'")
    );
    assert!(
        Factory::Post
            .build(&json!({"functions": ["return 1"]}), PluginScope::default())
            .is_ok()
    );
}

#[test]
fn trusted_mode_exposes_standard_libraries() {
    let p = program(
        "assert(type(io.open) == 'function' and type(os.execute) == 'function'); assert(loadstring('return 42')() == 42)",
        kyorux_pdk::LuaSettings {
            mode: LuaMode::On,
            ..Default::default()
        },
    );
    invoke(&p, &mut context()).unwrap();
}

#[test]
fn closure_upvalues_survive_requests_and_exit_skips_later_functions() {
    let p = program(
        r#"
        local count = 0
        return function()
            count = count + 1
            pcall(kong.response.exit, 200, tostring(count))
            error("called after exit")
        end
    "#,
        Default::default(),
    );
    for expected in [b"1", b"2"] {
        let Flow::Exit(response) = invoke(&p, &mut context()).unwrap() else {
            panic!("missing local response")
        };
        assert_eq!(response.body, LocalBody::Bytes(expected.as_slice().into()));
    }
    let replacement = program("return 1", Default::default());
    invoke(&replacement, &mut context()).unwrap();
}

#[test]
fn response_filter_errors_reach_the_proxy() {
    let config = json!({
        "header_filter": ["error('header')"],
        "body_filter": ["error('body')"],
    });
    let plugin = Factory::Post
        .build(&config, PluginScope::default())
        .unwrap();
    let mut ctx = context();
    assert!(plugin.header_filter(&mut ctx).is_err());
    assert_eq!(ctx.response.status, None);
    assert!(plugin.body_filter(&mut ctx, b"secret", true).is_err());
}

#[test]
fn request_context_crosses_worker_threads_without_sharing_lua_handles() {
    let p = program(
        "kong.ctx.shared.marker = {value = 'first'}; kong.ctx.plugin.value = 'private'",
        Default::default(),
    );
    let mut ctx = context();
    invoke(&p, &mut ctx).unwrap();
    let second = program(
        "assert(kong.ctx.shared.marker.value == 'first'); assert(kong.ctx.plugin.value == nil)",
        Default::default(),
    );
    std::thread::spawn(move || invoke(&second, &mut ctx).unwrap())
        .join()
        .unwrap();
}

#[tokio::test]
#[ignore = "microbenchmark"]
async fn lua_access_overhead() {
    use std::{hint::black_box, time::Instant};

    struct Empty;
    impl kyorux_pdk::PluginInstance for Empty {}

    let trivial = Factory::Pre
        .build(&json!({"access": ["local x = 1"]}), PluginScope::default())
        .unwrap_or_else(|errors| panic!("{errors:?}"));
    let mut ctx = context();
    let mut times = Vec::new();
    for handler in [&Empty as &dyn kyorux_pdk::PluginInstance, trivial.as_ref()] {
        for _ in 0..1000 {
            black_box(handler.access(&mut ctx).await.unwrap());
        }
        let mut samples = [0; 5];
        for sample in &mut samples {
            let start = Instant::now();
            for _ in 0..100_000 {
                black_box(
                    black_box(handler)
                        .access(black_box(&mut ctx))
                        .await
                        .unwrap(),
                );
            }
            *sample = start.elapsed().as_nanos() / 100_000;
        }
        samples.sort_unstable();
        times.push(samples[2]);
    }
    println!(
        "access dispatch: {} ns; trivial Lua access: {} ns; added: {} ns",
        times[0],
        times[1],
        times[1].saturating_sub(times[0])
    );
}
