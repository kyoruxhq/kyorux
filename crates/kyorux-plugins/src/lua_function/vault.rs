//! Custom vault modules use the same sandbox and invocation budget as serverless functions.
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    num::NonZeroUsize,
    rc::Rc,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

use kyorux_pdk::{
    LuaSettings,
    vault::{CustomVaults, VaultError},
};
use mlua::{Function, Table, Value, chunk::ChunkMode};
use percent_encoding::percent_decode_str;

use super::vm::Worker;

const MAX_TTL: f64 = 100_000_000.0;
const CACHE_SIZE: usize = 1000;
const CACHE_BYTES: usize = 5 * 1024 * 1024;
type Lookup = Result<String, VaultError>;
type Request = (String, Option<mpsc::SyncSender<Lookup>>);

struct Registry {
    names: BTreeSet<String>,
    sender: mpsc::SyncSender<Request>,
    properties: BTreeSet<String>,
    cache: Arc<Mutex<Cache>>,
}

impl CustomVaults for Registry {
    fn contains(&self, backend: &str) -> bool {
        self.names.contains(backend)
    }

    fn names(&self) -> &BTreeSet<String> {
        &self.names
    }

    fn get(&self, reference: &str) -> Lookup {
        if let Some(value) = self.cache.lock().expect("vault cache").get(reference) {
            return value;
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        let stopped = || VaultError::Invalid("custom vault worker stopped".into());
        self.sender
            .send((reference.to_owned(), Some(sender)))
            .map_err(|_| stopped())?;
        receiver.recv().map_err(|_| stopped())?
    }

    fn cached(&self, reference: &str) -> Lookup {
        if let Some(value) = self.cache.lock().expect("vault cache").get(reference) {
            return value;
        }
        // Request phases only consume the cache. A miss can be filled on the
        // worker without blocking the request or invoking Lua in that phase.
        let _ = self.sender.try_send((reference.to_owned(), None));
        Err(VaultError::Unavailable(
            "could not find cached value".into(),
        ))
    }

    fn properties(&self) -> &BTreeSet<String> {
        &self.properties
    }
}

/// Start a node-local vault worker. Lua state and all secret fetches stay on
/// this thread, including periodic rotation. No Lua object crosses threads.
pub fn load(
    names: BTreeSet<String>,
    path: String,
    settings: LuaSettings,
    properties: BTreeMap<String, String>,
) -> Result<Option<Arc<dyn CustomVaults>>, String> {
    if names.is_empty() {
        return Ok(None);
    }
    let (sender, receiver) = mpsc::sync_channel::<Request>(CACHE_SIZE);
    let (ready, result) = mpsc::sync_channel(1);
    let worker_names = names.clone();
    let cache = Arc::new(Mutex::new(Cache::new()));
    let worker_cache = cache.clone();
    std::thread::Builder::new()
        .name("lua-vaults".into())
        .spawn(move || {
            let modules = worker_names
                .iter()
                .map(|name| {
                    Module::load(name, &path, &settings, &properties)
                        .map(|module| (name.clone(), module))
                        .map_err(|err| {
                            format!("error loading vault schemas: on vault '{name}': {err}")
                        })
                })
                .collect::<Result<BTreeMap<_, _>, _>>();
            let modules = match modules {
                Ok(modules) => {
                    let properties = modules
                        .iter()
                        .flat_map(|(name, module)| {
                            let prefix =
                                format!("vault_{}_", name.replace('-', "_").to_ascii_lowercase());
                            module.fields.keys().map(move |field| {
                                format!("{prefix}{}", field.replace('-', "_").to_ascii_lowercase())
                            })
                        })
                        .collect::<BTreeSet<_>>();
                    if ready.send(Ok(properties)).is_err() {
                        return;
                    }
                    modules
                }
                Err(error) => {
                    let _ = ready.send(Err(error));
                    return;
                }
            };
            let interval = std::env::var("KONG_VAULT_ROTATION_INTERVAL")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|v| (1..=MAX_TTL as u64).contains(v))
                .map_or(Duration::from_secs(60), Duration::from_secs);
            serve(&modules, receiver, interval, &worker_cache);
        })
        .map_err(|e| format!("starting custom vault worker: {e}"))?;
    let properties = result
        .recv()
        .map_err(|_| "custom vault worker stopped during initialization")??;
    Ok(Some(Arc::new(Registry {
        names,
        sender,
        properties,
        cache,
    })))
}

struct Module {
    worker: Worker,
    get: Function,
    fields: BTreeMap<String, Table>,
    base: BTreeMap<String, String>,
    phase: Rc<Cell<&'static str>>,
}

fn source(path: &str, module: &str) -> Option<String> {
    let module = module.replace('.', "/");
    path.split(';')
        .filter(|p| !p.is_empty())
        .chain([
            "./?.lua",
            "./?/init.lua",
            "/usr/local/share/lua/5.1/?.lua",
            "/usr/local/share/lua/5.1/?/init.lua",
            "/usr/share/lua/5.1/?.lua",
            "/usr/share/lua/5.1/?/init.lua",
        ])
        .find_map(|pattern| {
            let path = pattern.replace('?', &module);
            // Bound source reads as well as compiled Lua memory.
            const LIMIT: u64 = 8 * 1024 * 1024;
            let metadata = fs::metadata(&path).ok()?;
            if !metadata.is_file() || metadata.len() > LIMIT {
                return None;
            }
            let mut source = String::new();
            fs::File::open(path)
                .ok()?
                .take(LIMIT + 1)
                .read_to_string(&mut source)
                .ok()?;
            (source.len() as u64 <= LIMIT).then_some(source)
        })
}

impl Module {
    fn load(
        name: &str,
        path: &str,
        settings: &LuaSettings,
        properties: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err("invalid vault backend name".into());
        }
        let module = format!("kong.vaults.{name}");
        let code = source(path, &module).ok_or_else(|| {
            format!("{name} vault is enabled but not installed; module '{module}' not found")
        })?;
        let schema = source(path, &format!("{module}.schema"))
            .ok_or_else(|| format!("no configuration schema found for vault: {name}"))?;
        Self::compile(name, &code, &schema, settings, properties)
    }

    fn compile(
        name: &str,
        code: &str,
        schema: &str,
        settings: &LuaSettings,
        properties: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let module = format!("kong.vaults.{name}");
        // Custom vaults always run in the sandbox, independently of the
        // serverless plugin's untrusted_lua mode.
        let settings = LuaSettings {
            mode: kyorux_pdk::LuaMode::Sandbox,
            ..settings.clone()
        };
        super::validate_settings(&settings)?;
        let worker = Worker::new(&settings).map_err(|e| e.to_string())?;
        let phase = Rc::new(Cell::new("init"));
        let (get, fields) = worker
            .bounded(|lua| {
                let env = lua.create_table()?;
                let meta = lua.create_table()?;
                meta.raw_set("__index", worker.base.clone())?;
                meta.raw_set("__metatable", false)?;
                env.set_metatable(Some(meta))?;
                env.raw_set("_G", env.clone())?;
                let ngx = lua.create_table()?;
                let current = phase.clone();
                ngx.set(
                    "get_phase",
                    lua.create_function(move |_, ()| Ok(current.get()))?,
                )?;
                ngx.set(
                    "now",
                    lua.create_function(|_, ()| {
                        Ok(std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs_f64())
                    })?,
                )?;
                env.set("ngx", ngx)?;
                let strategy: Table = lua
                    .load(code)
                    .set_name(&module)
                    .set_mode(ChunkMode::Text)
                    .set_environment(env.clone())
                    .eval()?;
                if let Some(init) = strategy.get::<Option<Function>>("init")? {
                    init.call::<()>(())?;
                }
                let schema: Table = lua
                    .load(schema)
                    .set_name(format!("{module}.schema"))
                    .set_mode(ChunkMode::Text)
                    .set_environment(env)
                    .eval()?;
                let mut fields = None;
                for field in schema.get::<Table>("fields")?.sequence_values::<Table>() {
                    if let Some(config) = field?.get::<Option<Table>>("config")? {
                        fields = Some(config.get::<Table>("fields")?);
                    }
                }
                let fields = fields
                    .ok_or_else(|| mlua::Error::runtime("missing config fields in vault schema"))?;
                let mut definitions = BTreeMap::new();
                for field in fields.sequence_values::<Table>() {
                    for pair in field?.pairs::<String, Table>() {
                        let (name, spec) = pair?;
                        let kind: String = spec.get("type")?;
                        if !matches!(kind.as_str(), "string" | "number" | "integer" | "boolean") {
                            return Err(mlua::Error::runtime(format!(
                                "unsupported vault schema field type '{kind}' ({name})"
                            )));
                        }
                        if definitions.insert(name.clone(), spec).is_some() {
                            return Err(mlua::Error::runtime(format!(
                                "duplicate vault schema field '{name}'"
                            )));
                        }
                    }
                }
                Ok((strategy.get::<Function>("get")?, definitions))
            })
            .map_err(|e| format!("could not load vault ({name}): {e}"))?;
        let prefix = format!("vault_{}_", name.replace('-', "_").to_ascii_lowercase());
        let base: BTreeMap<_, _> = properties
            .iter()
            .filter_map(|(key, value)| {
                key.strip_prefix(&prefix)
                    .map(|k| (k.to_owned(), value.clone()))
            })
            .collect();
        for key in base.keys() {
            if !fields.keys().any(|field| field.replace('-', "_") == *key) {
                return Err(format!(
                    "unsupported vault configuration property '{prefix}{key}'"
                ));
            }
        }
        phase.set("timer");
        Ok(Self {
            worker,
            get,
            fields,
            base,
            phase,
        })
    }

    fn retrieve(
        &self,
        reference: &str,
        phase: &'static str,
        batch: &mut RotationBatch,
    ) -> Result<Retrieved, VaultError> {
        let reference = Reference::parse(reference)?;
        self.phase.set(phase);
        let (provider, resurrect, negative) = self
            .worker
            .bounded(|lua| {
                let config = lua.create_table()?;
                let mut validated = BTreeMap::new();
                for (name, spec) in &self.fields {
                    let base = self.base.get(&name.replace('-', "_"));
                    let value = if let Some(raw) = reference.query.get(name) {
                        infer_value(lua, spec, raw)?
                    } else {
                        let base = base
                            .map(|raw| infer_value(lua, spec, raw))
                            .transpose()?
                            .unwrap_or(Value::Nil);
                        if valid_value(&self.worker, spec, &base)? {
                            base
                        } else if spec.get::<Option<bool>>("required")? == Some(true) {
                            spec.get("default")?
                        } else {
                            Value::Nil
                        }
                    };
                    if valid_value(&self.worker, spec, &value)? {
                        // Scalar-only schema fields give a deterministic cache key.
                        validated.insert(name.clone(), scalar(&value)?);
                        config.set(name.as_str(), value)?;
                    }
                }
                let number = |name: &str| {
                    config
                        .get::<Option<f64>>(name)
                        .ok()
                        .flatten()
                        .filter(|v| v.is_finite() && *v >= 0.0)
                };
                let key = ProviderKey {
                    backend: reference.backend.clone(),
                    resource: reference.resource.clone(),
                    version: reference.version,
                    config: serde_json::to_string(&validated).map_err(mlua::Error::external)?,
                };
                let provider = if let Some(cached) = batch.get(&key) {
                    cached.clone()
                } else {
                    let (value, err, ttl): (Value, Value, Value) = self.get.call((
                        config.clone(),
                        reference.resource.as_str(),
                        reference.version,
                    ))?;
                    let ttl = adjusted_ttl(ttl, number);
                    let value = provider_value(value, err)?;
                    let provider = ProviderResult { value, ttl };
                    // The caller clears the batch after each rotation or initial lookup.
                    batch.insert(key, provider.clone());
                    provider
                };
                let resurrect = number("resurrect_ttl").unwrap_or(MAX_TTL).min(MAX_TTL);
                let negative = number("neg_ttl").unwrap_or(0.0).min(MAX_TTL);
                Ok((provider, resurrect, negative))
            })
            .map_err(|e| VaultError::Invalid(format!("custom vault get failed: {e}")))?;
        let value = provider
            .value
            .and_then(|value| select_key(value, reference.key.as_deref()));
        Ok(Retrieved {
            value,
            ttl: provider.ttl,
            resurrect,
            negative,
        })
    }
}

struct Reference {
    backend: String,
    resource: String,
    key: Option<String>,
    version: Option<i64>,
    query: BTreeMap<String, String>,
}

impl Reference {
    fn parse(reference: &str) -> Result<Self, VaultError> {
        let invalid = |message: &str| VaultError::Invalid(message.to_owned());
        let (backend, path) = reference
            .split_once('/')
            .ok_or_else(|| invalid("reference url is missing path"))?;
        let (path, version) = match path.split_once('#') {
            Some((path, version)) => (
                path,
                Some(
                    version
                        .parse::<i64>()
                        .map_err(|_| invalid("reference url has invalid version"))?,
                ),
            ),
            None => (path, None),
        };
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let parts: Vec<_> = path.split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return Err(invalid("reference url has empty path"));
        }
        let (resource, key) = if parts.len() > 1 && !path.ends_with('/') {
            (parts[..parts.len() - 1].join("/"), parts.last().copied())
        } else {
            (parts.join("/"), None)
        };
        let decode = |value: &str| {
            percent_decode_str(value)
                .decode_utf8()
                .map(|value| value.into_owned())
                .map_err(|_| invalid("reference url has invalid path"))
        };
        Ok(Self {
            backend: backend.to_owned(),
            resource: decode(&resource)?,
            key: key.map(decode).transpose()?,
            version,
            query: form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect(),
        })
    }
}

fn infer_value(lua: &mlua::Lua, spec: &Table, raw: &str) -> mlua::Result<Value> {
    let kind: String = spec.get("type")?;
    if raw.is_empty() {
        return Ok(Value::Nil);
    }
    Ok(match kind.as_str() {
        "string" => Value::String(lua.create_string(raw)?),
        "number" | "integer" => raw
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && (kind != "integer" || v.fract() == 0.0))
            .map_or(Value::Nil, Value::Number),
        "boolean" => match raw {
            "true" => Value::Boolean(true),
            "false" => Value::Boolean(false),
            _ => Value::Nil,
        },
        _ => {
            return Err(mlua::Error::runtime(format!(
                "unsupported vault schema field type '{kind}'"
            )));
        }
    })
}

fn valid_value(worker: &Worker, spec: &Table, value: &Value) -> mlua::Result<bool> {
    if value.is_nil() {
        return Ok(false);
    }
    if let (Value::String(value), Some(pattern)) =
        (value, spec.get::<Option<mlua::LuaString>>("match")?)
    {
        let matcher: Function = worker.base.get::<Table>("string")?.get("match")?;
        if matcher.call::<Value>((value.clone(), pattern))?.is_nil() {
            return Ok(false);
        }
    }
    if let Some(choices) = spec.get::<Option<Table>>("one_of")?
        && !choices
            .sequence_values::<Value>()
            .collect::<mlua::Result<Vec<_>>>()?
            .contains(value)
    {
        return Ok(false);
    }
    if let Some(bounds) = spec.get::<Option<Table>>("between")? {
        let value = numeric(value).unwrap_or(f64::NAN);
        if !(bounds.get::<f64>(1)?..=bounds.get::<f64>(2)?).contains(&value) {
            return Ok(false);
        }
    }
    if let Some(validator) = spec.get::<Option<Function>>("custom_validator")?
        && !validator.call::<bool>(value.clone())?
    {
        return Ok(false);
    }
    Ok(true)
}

fn scalar(value: &Value) -> mlua::Result<serde_json::Value> {
    Ok(match value {
        Value::String(value) => serde_json::json!(value.to_str()?.as_ref()),
        Value::Integer(value) => serde_json::json!(value),
        Value::Number(value) => serde_json::json!(value),
        Value::Boolean(value) => serde_json::json!(value),
        _ => return Err(mlua::Error::runtime("expected a scalar vault config field")),
    })
}

fn numeric(value: &Value) -> Option<f64> {
    match value {
        Value::Integer(value) => Some(*value as f64),
        Value::Number(value) if value.is_finite() => Some(*value),
        _ => None,
    }
}

fn adjusted_ttl(ttl: Value, number: impl Fn(&str) -> Option<f64>) -> f64 {
    let ttl = match numeric(&ttl) {
        Some(v) if v <= 0.0 => MAX_TTL,
        Some(v) => {
            if let Some(max) = number("max_ttl").filter(|max| *max > 0.0 && v > *max) {
                max
            } else {
                v.max(number("min_ttl").unwrap_or(0.0))
            }
        }
        None => number("ttl").unwrap_or(MAX_TTL),
    };
    ttl.clamp(0.0, MAX_TTL)
}

fn provider_value(value: Value, err: Value) -> mlua::Result<Lookup> {
    Ok(match value {
        Value::String(value) => Ok(value.to_str()?.to_string()),
        Value::Nil => Err(VaultError::Unavailable(match err {
            Value::String(err) => format!(
                "could not get value from external vault (no value found ({}))",
                err.to_string_lossy()
            ),
            _ => "could not get value from external vault (no value found)".into(),
        })),
        other => Err(VaultError::Unavailable(format!(
            "could not get value from external vault (value returned from vault has invalid type ({}), string expected)",
            if matches!(other, Value::Integer(_)) {
                "number"
            } else {
                other.type_name()
            }
        ))),
    })
}

fn select_key(value: String, key: Option<&str>) -> Lookup {
    let Some(key) = key else {
        return Ok(value);
    };
    let err = |message: String| {
        VaultError::Unavailable(format!(
            "could not get value from external vault (could not get subfield value: {message})"
        ))
    };
    let doc: serde_json::Value =
        serde_json::from_str(&value).map_err(|_| err("unable to json decode value".into()))?;
    if !doc.is_object() && !doc.is_array() {
        return Err(err("unable to json decode value".into()));
    }
    let field = doc
        .get(key)
        .ok_or_else(|| err(format!("subfield {key} not found in JSON secret")))?;
    field.as_str().map(str::to_owned).ok_or_else(|| {
        let kind = match field {
            serde_json::Value::Bool(_) => "boolean",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::Null => "userdata",
            _ => "table",
        };
        err(format!(
            "unexpected {kind} value in JSON secret for subfield {key}"
        ))
    })
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ProviderKey {
    backend: String,
    resource: String,
    version: Option<i64>,
    config: String,
}

#[derive(Clone)]
struct ProviderResult {
    value: Lookup,
    ttl: f64,
}

#[derive(Default)]
struct RotationBatch {
    values: BTreeMap<ProviderKey, ProviderResult>,
    bytes: usize,
}

impl RotationBatch {
    fn get(&self, key: &ProviderKey) -> Option<&ProviderResult> {
        self.values.get(key)
    }

    fn insert(&mut self, key: ProviderKey, result: ProviderResult) {
        let size = key.backend.len()
            + key.resource.len()
            + key.config.len()
            + match &result.value {
                Ok(value) => value.len(),
                Err(error) => error.to_string().len(),
            };
        if self.bytes.saturating_add(size) <= CACHE_BYTES {
            self.bytes += size;
            self.values.insert(key, result);
        }
    }
}

struct Retrieved {
    value: Lookup,
    ttl: f64,
    resurrect: f64,
    negative: f64,
}

struct Entry {
    value: Lookup,
    refresh: Instant,
    expire: Instant,
}

impl Entry {
    fn bytes(&self, reference: &str) -> usize {
        reference.len()
            + match &self.value {
                Ok(value) => value.len(),
                Err(error) => error.to_string().len(),
            }
    }
}

struct Cache {
    entries: lru::LruCache<String, Entry>,
    bytes: usize,
}

impl Cache {
    fn new() -> Self {
        Self {
            entries: lru::LruCache::new(NonZeroUsize::new(CACHE_SIZE).unwrap()),
            bytes: 0,
        }
    }

    fn get(&mut self, reference: &str) -> Option<Lookup> {
        let entry = self.entries.get(reference)?;
        if Instant::now() >= entry.expire {
            return None;
        }
        Some(entry.value.clone())
    }

    fn put(&mut self, reference: String, entry: Entry) -> Lookup {
        let size = entry.bytes(&reference);
        if size > CACHE_BYTES {
            return Err(VaultError::Invalid("no memory".into()));
        }
        if let Some(old) = self.entries.pop(&reference) {
            self.bytes -= old.bytes(&reference);
        }
        while self.bytes + size > CACHE_BYTES || self.entries.len() >= CACHE_SIZE {
            let (key, old) = self.entries.pop_lru().expect("nonempty vault cache");
            self.bytes -= old.bytes(&key);
        }
        let result = entry.value.clone();
        self.entries.put(reference, entry);
        self.bytes += size;
        result
    }
}

fn fetch(
    modules: &BTreeMap<String, Module>,
    reference: &str,
    interval: Duration,
    phase: &'static str,
    batch: &mut RotationBatch,
) -> Entry {
    let backend = reference.split('/').next().unwrap_or_default();
    let result = modules
        .get(backend)
        .ok_or_else(|| VaultError::Invalid(format!("could not find vault ({backend})")))
        .and_then(|module| module.retrieve(reference, phase, batch));
    let now = Instant::now();
    let minimum = interval * 2;
    match result {
        Ok(Retrieved {
            value: Ok(value),
            ttl,
            resurrect,
            ..
        }) => Entry {
            value: Ok(value),
            refresh: now + Duration::from_secs_f64(ttl),
            expire: now + Duration::from_secs_f64(ttl + resurrect).max(minimum),
        },
        Ok(Retrieved {
            value: Err(error),
            negative,
            ..
        }) => Entry {
            value: Err(error),
            refresh: now + interval,
            expire: now + Duration::from_secs_f64(negative).max(minimum),
        },
        Err(error) => Entry {
            value: Err(error),
            refresh: now + interval,
            expire: now + minimum,
        },
    }
}

fn rotate(modules: &BTreeMap<String, Module>, cache: &Mutex<Cache>, interval: Duration) {
    let due: Vec<_> = cache
        .lock()
        .expect("vault cache")
        .entries
        .iter()
        .filter(|(_, entry)| Instant::now() >= entry.refresh)
        .map(|(reference, _)| reference.clone())
        .collect();
    let mut batch = RotationBatch::default();
    for reference in due {
        let fresh = fetch(modules, &reference, interval, "timer", &mut batch);
        let mut cache = cache.lock().expect("vault cache");
        let resurrect = cache.entries.peek(&reference).is_some_and(|entry| {
            entry.value.is_ok() && Instant::now() + interval * 2 < entry.expire
        });
        if fresh.value.is_ok() || !resurrect {
            let _ = cache.put(reference, fresh);
        }
    }
}

fn serve(
    modules: &BTreeMap<String, Module>,
    receiver: mpsc::Receiver<Request>,
    interval: Duration,
    cache: &Mutex<Cache>,
) {
    let mut rotation = Instant::now() + interval;
    loop {
        if Instant::now() >= rotation {
            rotate(modules, cache, interval);
            rotation = Instant::now() + interval;
        }
        match receiver.recv_timeout(rotation.saturating_duration_since(Instant::now())) {
            Ok((reference, reply)) => {
                let cached = cache.lock().expect("vault cache").get(&reference);
                let phase = if reply.is_some() { "init" } else { "timer" };
                let value = cached.unwrap_or_else(|| {
                    let entry = fetch(
                        modules,
                        &reference,
                        interval,
                        phase,
                        &mut RotationBatch::default(),
                    );
                    cache.lock().expect("vault cache").put(reference, entry)
                });
                if let Some(reply) = reply {
                    let _ = reply.send(value);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests;
