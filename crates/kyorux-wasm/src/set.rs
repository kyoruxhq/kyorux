use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kyorux_pdk::PluginFactory;
use kyorux_plugin_check::FILE_LIMIT;
use serde_json::Value;

use crate::{Limits, Module, WasmFactory};

const TOTAL_LIMIT: u64 = 256 * 1024 * 1024;

/// A validated snapshot of the components in a plugin directory.
#[derive(Default)]
pub struct PluginSet {
    plugins: BTreeMap<String, Loaded>,
    ignored: Vec<PathBuf>,
}

struct Loaded {
    path: PathBuf,
    module: Arc<Module>,
    factory: Arc<dyn PluginFactory>,
}

impl PluginSet {
    pub fn read(
        dir: &Path,
        limits: &Limits,
        bundled: &BTreeSet<String>,
        enabled: Option<&BTreeSet<String>>,
    ) -> Result<Arc<Self>, Vec<String>> {
        let diagnostic =
            |path: &Path, error: &dyn std::fmt::Display| format!("{}: {error}", path.display());
        let mut paths = fs::read_dir(dir)
            .and_then(|entries| {
                entries
                    .map(|entry| entry.map(|entry| entry.path()))
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(|error| vec![diagnostic(dir, &error)])?;
        paths.sort_unstable();
        let mut set = Self::default();
        let mut files = Vec::new();
        let mut errors = Vec::new();
        let mut total = 0u64;
        for path in paths {
            if path
                .file_name()
                .unwrap()
                .as_encoded_bytes()
                .starts_with(b".")
            {
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "wasm") {
                set.ignored.push(path);
                continue;
            }
            match fs::metadata(&path) {
                Ok(metadata) if !metadata.is_file() => set.ignored.push(path),
                Ok(metadata) if metadata.len() > FILE_LIMIT => {
                    errors.push(diagnostic(&path, &"file exceeds 32 MiB"));
                }
                Ok(metadata) => {
                    total = total.saturating_add(metadata.len());
                    files.push(path);
                }
                Err(error) => errors.push(diagnostic(&path, &error)),
            }
        }
        if total > TOTAL_LIMIT {
            errors.push(diagnostic(dir, &"plugin files exceed 256 MiB in total"));
        }
        if !errors.is_empty() {
            return Err(errors);
        }

        let mut remaining = TOTAL_LIMIT;
        for path in files {
            let result = read_file(&path, &mut remaining)
                .and_then(|bytes| Module::load(&bytes, limits).map_err(|error| error.to_string()));
            let module = match result {
                Ok(module) => Arc::new(module),
                Err(error) => {
                    errors.push(diagnostic(&path, &error));
                    continue;
                }
            };
            let name = module.name();
            let error = if let Some(previous) = set.plugins.get(name) {
                format!(
                    "duplicate plugin '{name}' also in {}",
                    previous.path.display()
                )
            } else if bundled.contains(name) {
                format!("plugin '{name}' conflicts with a bundled plugin")
            } else if enabled.is_some_and(|plugins| !plugins.contains(name)) {
                format!("plugin '{name}' must be listed in the plugins setting")
            } else {
                set.plugins.insert(
                    name.to_owned(),
                    Loaded {
                        path,
                        factory: Arc::new(WasmFactory::new(module.clone(), *limits)),
                        module,
                    },
                );
                continue;
            };
            errors.push(diagnostic(&path, &error));
        }
        if errors.is_empty() {
            Ok(Arc::new(set))
        } else {
            Err(errors)
        }
    }

    pub fn factories(&self) -> impl Iterator<Item = Arc<dyn PluginFactory>> + '_ {
        self.plugins.values().map(|plugin| plugin.factory.clone())
    }

    pub fn schema(&self, name: &str) -> Option<&Value> {
        self.plugins.get(name).map(|plugin| plugin.module.schema())
    }

    pub fn uses_counters(&self, name: &str) -> bool {
        self.plugins
            .get(name)
            .is_some_and(|plugin| plugin.module.counter_import)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.plugins.contains_key(name)
    }

    pub fn log_loaded(&self) {
        if !self.ignored.is_empty() {
            tracing::warn!(files = ?self.ignored, "ignoring entries in WebAssembly plugin folder");
        }
        for plugin in self.plugins.values() {
            let module = &plugin.module;
            let [a, b, c, d, e, f, ..] = module.sha256();
            tracing::info!(
                name = module.name(), version = module.version(), file = %plugin.path.display(),
                sha256 = %format_args!("{a:02x}{b:02x}{c:02x}{d:02x}{e:02x}{f:02x}"),
                "loaded WebAssembly plugin"
            );
        }
    }
}

fn read_file(path: &Path, remaining: &mut u64) -> Result<Vec<u8>, String> {
    // A path may be replaced after the directory scan. Nonblocking open
    // lets us reject a replacement FIFO without waiting for a writer.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("file changed while scanning the plugin folder".into());
    }
    let size = metadata.len();
    if size > FILE_LIMIT {
        return Err("file exceeds 32 MiB".into());
    }
    if size > *remaining {
        return Err("plugin files exceed 256 MiB in total".into());
    }
    let mut bytes = Vec::with_capacity(size as usize + 1);
    file.take(size + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 != size {
        return Err("file size changed while reading".into());
    }
    *remaining -= size;
    Ok(bytes)
}
