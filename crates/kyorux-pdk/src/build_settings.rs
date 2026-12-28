use std::cell::RefCell;
use std::sync::Arc;

use crate::ClientTrust;

/// Settings shared by the synchronous plugin constructors for one revision.
#[derive(Clone)]
pub struct BuildSettings {
    pub env_vault: bool,
    pub env_prefix: Option<String>,
    pub custom_vaults: Option<Arc<dyn crate::vault::CustomVaults>>,
    pub tls: Option<Arc<ClientTrust>>,
    pub limits: crate::ArgumentLimits,
    pub error_default_type: String,
    pub dns: Option<Arc<dyn crate::client::DnsResolver>>,
    pub lua: LuaSettings,
    pub wasm_http_allow: String,
    pub wasm_http_connect_timeout: std::time::Duration,
    pub wasm_http_timeout: std::time::Duration,
    pub wasm_http_calls: usize,
    pub wasm_counter_entries: usize,
    /// Set where Kong offers the `cluster` policy: traditional PostgreSQL nodes.
    pub cluster_counters: Option<Arc<dyn crate::ClusterCounters>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LuaSettings {
    pub mode: LuaMode,
    pub requires: Vec<String>,
    pub environment: Vec<String>,
    pub plugins: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LuaMode {
    Off,
    #[default]
    Sandbox,
    On,
}

impl Default for BuildSettings {
    fn default() -> Self {
        Self {
            env_vault: true,
            env_prefix: None,
            custom_vaults: None,
            tls: None,
            limits: Default::default(),
            error_default_type: "text/plain".into(),
            dns: None,
            lua: LuaSettings::default(),
            wasm_http_allow: String::new(),
            wasm_http_connect_timeout: std::time::Duration::from_secs(5),
            wasm_http_timeout: std::time::Duration::from_secs(10),
            wasm_http_calls: 4,
            wasm_counter_entries: 1024,
            cluster_counters: None,
        }
    }
}

thread_local! {
    static SETTINGS: RefCell<BuildSettings> = RefCell::default();
}

impl BuildSettings {
    /// Factories construct clients and resolve secrets synchronously. Restore
    /// the previous settings if a factory returns early or unwinds.
    pub fn scope<T>(&self, build: impl FnOnce() -> T) -> T {
        struct Reset(BuildSettings);
        impl Drop for Reset {
            fn drop(&mut self) {
                SETTINGS.with(|current| current.replace(std::mem::take(&mut self.0)));
            }
        }
        let _reset = Reset(SETTINGS.with(|current| current.replace(self.clone())));
        build()
    }

    pub fn current() -> Self {
        SETTINGS.with(|settings| settings.borrow().clone())
    }

    pub fn resolve_reference(&self, value: String) -> Result<String, String> {
        crate::vault::resolve_with(value, self)
    }
}
