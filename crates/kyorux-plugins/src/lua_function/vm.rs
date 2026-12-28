use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{
    Arc, Weak,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use kyorux_pdk::{Flow, LuaMode, LuaSettings};
use mlua::{
    Error, Function, HookTriggers, Lua, LuaOptions, Result, StdLib, Table, Value, VmState,
    chunk::ChunkMode,
};

use super::pdk;

pub(super) const DISPATCH: &str = "kyorux.serverless.dispatch";
const VM_MEMORY: usize = 64 * 1024 * 1024;
const INVOCATION_MEMORY: usize = 8 * 1024 * 1024;
const HOOK_INTERVAL: u32 = 1_000;
const HOOK_TICKS: u32 = 500;
pub(crate) const TIME_LIMIT: Duration = Duration::from_millis(50);

const BASE: &str =
    "_VERSION assert error ipairs next pairs pcall select tonumber tostring type unpack xpcall";
const LIBRARIES: &[(&str, &str)] = &[
    ("coroutine", "create resume running status wrap yield"),
    (
        "math",
        "abs acos asin atan atan2 ceil cos cosh deg exp fmod floor frexp huge ldexp log log10 max min modf pi pow rad random sin sinh sqrt tan tanh",
    ),
    ("os", "clock date difftime time"),
    (
        "string",
        "byte char find format gmatch gsub len lower match rep reverse sub upper",
    ),
    ("table", "concat insert maxn remove sort"),
];

// Additional standard globals that can be enabled by the node operator.
const EXTRA_GLOBALS: &str = "print rawequal rawget setmetatable";
const EXTRA_MODULES: &[&str] = &["bit", "cjson", "cjson.safe", "table.clear", "table.new"];

pub(super) fn validate_settings(settings: &LuaSettings) -> std::result::Result<(), String> {
    if settings.mode != LuaMode::Sandbox {
        return Ok(());
    }
    for module in &settings.requires {
        if !EXTRA_MODULES.contains(&module.as_str()) {
            return Err(format!(
                "untrusted_lua_sandbox_requires: unsupported module '{module}'"
            ));
        }
    }
    for path in &settings.environment {
        let allowed = BASE
            .split_ascii_whitespace()
            .chain(EXTRA_GLOBALS.split_ascii_whitespace())
            .any(|name| name == path)
            || LIBRARIES.iter().any(|(name, members)| {
                path == name
                    || path
                        .strip_prefix(name)
                        .and_then(|path| path.strip_prefix('.'))
                        .is_some_and(|field| {
                            members
                                .split_ascii_whitespace()
                                .any(|member| member == field)
                        })
            })
            || matches!(path.as_str(), "bit" | "table.clear" | "table.new");
        if !allowed {
            return Err(format!(
                "untrusted_lua_sandbox_environment: unsupported global '{path}'"
            ));
        }
    }
    Ok(())
}

pub(super) struct Program {
    id: u64,
    settings: LuaSettings,
    pub chunks: [Vec<Vec<u8>>; 6],
}

impl Program {
    pub fn new(settings: LuaSettings, chunks: [Vec<Vec<u8>>; 6]) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            settings,
            chunks,
        }
    }
}

struct Chunk {
    function: Function,
    first: bool,
}

struct Cached {
    program: Weak<Program>,
    phases: [Option<Vec<Chunk>>; 6],
}

pub(super) struct Worker {
    cache: HashMap<u64, Cached>,
    settings: LuaSettings,
    pub(super) lua: Lua,
    pub(super) base: Table,
    budget: Rc<Budget>,
}

#[derive(Default)]
struct Budget {
    ticks: Cell<u32>,
    deadline: Cell<Option<Instant>>,
    stop: Cell<Option<&'static str>>,
}

impl Budget {
    fn start(self: &Rc<Self>, lua: &Lua) -> Result<()> {
        self.ticks.set(0);
        self.stop.set(None);
        self.deadline.set(Some(Instant::now() + TIME_LIMIT));
        // LuaJIT's hook is VM-wide and covers Lua-created coroutines as well.
        let hook = Rc::clone(self);
        lua.set_global_hook(
            HookTriggers::new().every_nth_instruction(HOOK_INTERVAL),
            move |_, _| hook.tick(),
        )?;
        let limit = VM_MEMORY.min(lua.used_memory().saturating_add(INVOCATION_MEMORY));
        if let Err(error) = lua.set_memory_limit(limit) {
            lua.remove_global_hook();
            return Err(error);
        }

        Ok(())
    }

    fn reset(&self, lua: &Lua) -> Result<()> {
        lua.remove_global_hook();
        lua.set_memory_limit(VM_MEMORY)?;
        Ok(())
    }

    fn finish<T>(&self, result: Result<T>) -> Result<T> {
        self.check()?;
        if self.deadline.get().is_some_and(|end| Instant::now() >= end) && result.is_ok() {
            return Err(Error::runtime("Lua time limit exceeded"));
        }
        result
    }

    fn check(&self) -> Result<()> {
        self.stop
            .get()
            .map_or(Ok(()), |message| Err(Error::runtime(message)))
    }

    fn tick(&self) -> Result<VmState> {
        let count = self.ticks.get() + 1;
        self.ticks.set(count);
        if self.stop.get().is_none()
            && (count >= HOOK_TICKS || self.deadline.get().is_some_and(|end| Instant::now() >= end))
        {
            self.stop
                .set(Some("Lua instruction or time limit exceeded"));
        }
        self.check()?;
        Ok(VmState::Continue)
    }
}

thread_local! {
    static WORKER: RefCell<Option<Worker>> = const { RefCell::new(None) };
}

pub(super) fn run(program: &Arc<Program>, invocation: pdk::Invocation<'_>) -> Result<Flow> {
    WORKER.with_borrow_mut(|current| {
        if current
            .as_ref()
            .is_none_or(|worker| worker.settings != program.settings)
        {
            *current = Some(Worker::new(&program.settings)?);
        }
        current
            .as_mut()
            .expect("initialized Lua worker")
            .invoke(program, invocation)
    })
}

pub(crate) fn compiler() -> Result<Lua> {
    let lua = Lua::new_with(StdLib::NONE, LuaOptions::default())?;
    lua.set_memory_limit(VM_MEMORY)?;
    Ok(lua)
}

pub(crate) fn template<T>(
    settings: &LuaSettings,
    render: impl FnOnce(&Lua, &Table) -> Result<T>,
) -> Result<T> {
    // Templates must never inherit trusted mode or a serverless chunk's globals.
    thread_local! {
        static TEMPLATES: RefCell<Option<Worker>> = const { RefCell::new(None) };
    }
    TEMPLATES.with_borrow_mut(|current| {
        if current
            .as_ref()
            .is_none_or(|worker| &worker.settings != settings)
        {
            *current = Some(Worker::build(settings, true)?);
        }
        let worker = current.as_ref().expect("initialized template VM");
        worker.bounded(|lua| render(lua, &worker.base))
    })
}

impl Worker {
    pub(super) fn new(settings: &LuaSettings) -> Result<Self> {
        Self::build(settings, false)
    }

    fn build(settings: &LuaSettings, template: bool) -> Result<Self> {
        let sandbox = template || settings.mode == LuaMode::Sandbox;
        let libs = if sandbox {
            StdLib::JIT
                | StdLib::MATH
                | StdLib::OS
                | StdLib::STRING
                | StdLib::TABLE
                | StdLib::BIT
                | StdLib::PACKAGE
        } else {
            StdLib::ALL_SAFE
        };
        let lua = Lua::new_with(libs, LuaOptions::default())?;
        lua.globals()
            .get::<Table>("jit")?
            .get::<Function>("off")?
            .call::<()>(())?;
        lua.set_memory_limit(VM_MEMORY)?;
        let globals = lua.globals();
        let budget = Rc::new(Budget::default());
        protect_calls(&lua, &globals, &budget)?;

        // LuaJIT exposes the string library through the string-type metatable.
        // Prune that library itself as well as the sandbox's named table.
        let base = if sandbox {
            sandbox_base(&lua, &globals, settings, template)?
        } else {
            // These affect the entire gateway process or bypass the VM budget.
            let os: Table = globals.get("os")?;
            os.raw_set("exit", Value::Nil)?;
            os.raw_set("setlocale", Value::Nil)?;
            let jit: Table = globals.get("jit")?;
            jit.raw_set("on", Value::Nil)?;
            jit.raw_set("off", Value::Nil)?;
            let preload: Table = globals.get::<Table>("package")?.get("preload")?;
            for name in ["cjson", "cjson.safe"] {
                let module = pdk::json_module(&lua, name == "cjson.safe")?;
                preload.raw_set(name, lua.create_function(move |_, ()| Ok(module.clone()))?)?;
            }
            globals.clone()
        };
        if !template {
            let (kong, ngx) = pdk::tables(&lua, settings)?;
            base.raw_set("kong", kong)?;
            base.raw_set("ngx", ngx)?;
        }
        Ok(Self {
            cache: HashMap::new(),
            settings: settings.clone(),
            lua,
            base,
            budget,
        })
    }

    pub(super) fn bounded<T>(&self, call: impl FnOnce(&Lua) -> Result<T>) -> Result<T> {
        self.budget.start(&self.lua)?;
        let result = call(&self.lua);
        self.budget.reset(&self.lua)?;
        self.budget.finish(result)
    }

    fn invoke(
        &mut self,
        program: &Arc<Program>,
        mut invocation: pdk::Invocation<'_>,
    ) -> Result<Flow> {
        invocation.program = program.id;
        let phase = invocation.phase;
        let missing = !self.cache.contains_key(&program.id);
        if missing {
            self.cache
                .retain(|_, entry| entry.program.strong_count() != 0);
        }
        let cached = self.cache.entry(program.id).or_insert_with(|| Cached {
            program: Arc::downgrade(program),
            phases: std::array::from_fn(|_| None),
        });
        let chunks = &mut cached.phases[phase as usize];
        if chunks.is_none() {
            *chunks = Some(load_chunks(
                &self.lua,
                &self.base,
                &program.chunks[phase as usize],
            )?);
        }
        let lua = &self.lua;
        let budget = &self.budget;
        budget.start(lua)?;

        let invocation = RefCell::new(&mut invocation);
        let result = lua.scope(|scope| {
            let dispatch = scope.create_function_mut(
                |lua, (operation, args): (String, mlua::MultiValue)| {
                    budget.check()?;
                    let mut invocation = invocation.borrow_mut();
                    let result = invocation.dispatch(lua, &operation, args);
                    if invocation.exited() {
                        budget.stop.set(Some("Lua response exit"));
                        budget.check()?;
                    }
                    result
                },
            )?;
            lua.set_named_registry_value(DISPATCH, dispatch)?;
            for chunk in chunks.as_mut().expect("loaded Lua chunks") {
                if std::mem::take(&mut chunk.first) {
                    if let Value::Function(function) = chunk.function.call::<Value>(())? {
                        chunk.function = function;
                        chunk.function.call::<()>(())?;
                    }
                } else {
                    chunk.function.call::<()>(())?;
                }
                budget.check()?;
            }
            Ok(())
        });

        budget.reset(lua)?;
        lua.unset_named_registry_value(DISPATCH)?;
        let invocation = invocation.into_inner();
        if invocation.exited() {
            invocation.save(lua)?;
            return Ok(Flow::Exit(invocation.finish().expect("explicit Lua exit")));
        }
        budget.finish(result)?;
        invocation.save(lua)?;
        Ok(invocation.finish().map_or(Flow::Continue, Flow::Exit))
    }
}

fn load_chunks(lua: &Lua, base: &Table, bytes: &[Vec<u8>]) -> Result<Vec<Chunk>> {
    bytes
        .iter()
        .map(|bytes| {
            let environment = lua.create_table()?;
            let fallback = lua.create_table()?;
            fallback.raw_set("__index", base.clone())?;
            fallback.raw_set("__metatable", false)?;
            environment.set_metatable(Some(fallback))?;
            environment.raw_set("_G", environment.clone())?;
            // Only bytecode emitted by the revision validator reaches this call.
            let function = lua
                .load(bytes.as_slice())
                .set_mode(ChunkMode::Binary)
                .set_environment(environment)
                .into_function()?;
            Ok(Chunk {
                function,
                first: true,
            })
        })
        .collect()
}

fn protect_calls(lua: &Lua, globals: &Table, budget: &Rc<Budget>) -> Result<()> {
    let guard = Rc::clone(budget);
    let check = lua.create_function(move |_, ()| guard.check())?;
    // Check after protected calls, before Lua can catch an exit or quota error
    // and continue. Keep the original calls private to these closures.
    lua.load(
        r#"
        local check = ...
        local unpack, select, pcall, xpcall, error = unpack, select, pcall, xpcall, error
        local create, resume = coroutine.create, coroutine.resume
        local function checked(...)
            check()
            return ...
        end
        local function unwrap(ok, ...)
            if not ok then error((...), 2) end
            return ...
        end
        _G.pcall = function(...) return checked(pcall(...)) end
        _G.xpcall = function(f, handler, ...)
            local args = { n = select('#', ...), ... }
            return checked(xpcall(function() return f(unpack(args, 1, args.n)) end,
                function(err) check(); return handler(err) end))
        end
        coroutine.resume = function(...) return checked(resume(...)) end
        coroutine.wrap = function(f)
            local thread = create(f)
            return function(...) return unwrap(checked(resume(thread, ...))) end
        end
    "#,
    )
    .set_environment(globals.clone())
    .call(check)
}

fn sandbox_base(
    lua: &Lua,
    globals: &Table,
    settings: &LuaSettings,
    template: bool,
) -> Result<Table> {
    let strings: Table = globals.get("string")?;
    let allowed_strings = LIBRARIES
        .iter()
        .find(|(name, _)| *name == "string")
        .expect("string library")
        .1;
    for key in strings
        .pairs::<String, Value>()
        .map(|pair| pair.map(|(key, _)| key))
        .collect::<Result<Vec<_>>>()?
    {
        if !allowed_strings
            .split_ascii_whitespace()
            .any(|name| name == key)
        {
            strings.raw_set(key, Value::Nil)?;
        }
    }
    let allowed = |name: &str| !template || settings.environment.iter().any(|entry| entry == name);
    let base = lua.create_table()?;
    for name in
        BASE.split_ascii_whitespace()
            .chain(
                settings
                    .environment
                    .iter()
                    .map(String::as_str)
                    .filter(|name| {
                        EXTRA_GLOBALS
                            .split_ascii_whitespace()
                            .any(|extra| extra == *name)
                    }),
            )
    {
        if name == "type" || allowed(name) {
            base.raw_set(name, globals.raw_get::<Value>(name)?)?;
        }
    }
    let native_require: Function = globals.get("require")?;
    for &(name, members) in LIBRARIES {
        let all = allowed(name);
        if !all
            && !settings
                .environment
                .iter()
                .any(|path| path.starts_with(&format!("{name}.")))
        {
            continue;
        }
        let module: Table = globals.raw_get(name)?;
        let backing = lua.create_table()?;
        for member in members.split_ascii_whitespace() {
            if all || allowed(&format!("{name}.{member}")) {
                backing.raw_set(member, module.raw_get::<Value>(member)?)?;
            }
        }
        if name == "table" {
            for member in ["clear", "new"] {
                if settings
                    .environment
                    .iter()
                    .any(|path| path == &format!("table.{member}"))
                {
                    backing.raw_set(
                        member,
                        native_require.call::<Value>(format!("table.{member}"))?,
                    )?;
                }
            }
        }
        base.raw_set(name, protected(lua, backing, name)?)?;
    }
    let bit: Table = globals.raw_get("bit")?;
    let bit = protected(lua, bit, "bit")?;
    if settings.environment.iter().any(|path| path == "bit") {
        base.raw_set("bit", bit.clone())?;
    }
    let available = lua.create_table()?;
    for name in &settings.requires {
        let module = match name.as_str() {
            "bit" => Value::Table(bit.clone()),
            "cjson" | "cjson.safe" => Value::Table(pdk::json_module(lua, name == "cjson.safe")?),
            other => native_require.call(other)?,
        };
        available.raw_set(name.as_str(), module)?;
    }
    base.raw_set(
        "require",
        lua.create_function(move |_, name: String| {
            let value: Value = available.raw_get(name.as_str())?;
            if value.is_nil() {
                return Err(Error::runtime(format!(
                    "require '{name}' not allowed within sandbox"
                )));
            }
            Ok(value)
        })?,
    )?;
    Ok(base)
}

pub(super) fn protected(lua: &Lua, backing: Table, name: &'static str) -> Result<Table> {
    let table = lua.create_table()?;
    let meta = lua.create_table()?;
    meta.raw_set("__index", backing)?;
    meta.raw_set("__metatable", false)?;
    meta.raw_set(
        "__newindex",
        lua.create_function(move |_, (_, key): (Value, String)| {
            Err::<(), _>(Error::runtime(format!(
                "Can not modify {name}.{key}. Protected by the sandbox."
            )))
        })?,
    )?;
    table.set_metatable(Some(meta))?;
    Ok(table)
}
