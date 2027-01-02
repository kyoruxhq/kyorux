use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use kyorux_config::{Config, ConfigError, RouterFlavor};
use kyorux_pdk::{DefaultsProfile, SharedDicts};
use kyorux_plugins::prometheus::Metrics;
use kyorux_plugins::proxy_cache::ProxyCacheFactory;
use kyorux_wasm::PluginSet;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::{ServiceReadyNotifier, background::BackgroundService};
use serde::{Deserialize, Serialize};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;

use crate::dns::DnsCache;
use crate::{ConfigSource, Revision, RevisionSettings};

const STATE_FILE: &str = "last-revision.json";
pub(crate) const EMPTY_CONFIG_HASH: &str = "00000000000000000000000000000000";

#[derive(Deserialize, Serialize)]
struct Snapshot {
    hash: String,
    config: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    parsed_json: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cluster_hash: Option<String>,
}

fn config_hash(config: &str) -> String {
    format!("{:x}", md5::compute(config))
}

fn parsed_json_hash(config: &str) -> String {
    // Kong hashes parsed entities and metadata separately from raw uploads.
    // Keep the two forms distinct even when their request bytes are identical.
    let mut digest = md5::Context::new();
    digest.consume("parsed JSON\0");
    digest.consume(config);
    format!("{:x}", digest.finalize())
}

impl Snapshot {
    fn new(config: String) -> Self {
        Self {
            hash: config_hash(&config),
            cluster_hash: None,
            config,
            parsed_json: false,
        }
    }

    // The CP hashes a sorted Lua table, not the serialized document. Bind
    // both fields in the local checksum so a torn or edited snapshot fails.
    fn cluster(config: String, cluster_hash: String) -> Self {
        Self {
            hash: Self::cluster_checksum(&config, &cluster_hash),
            config,
            cluster_hash: Some(cluster_hash),
            parsed_json: false,
        }
    }

    fn cluster_checksum(config: &str, hash: &str) -> String {
        let mut digest = md5::Context::new();
        digest.consume(hash);
        digest.consume(config);
        format!("{:x}", digest.finalize())
    }

    fn read(path: &Path) -> anyhow::Result<Self> {
        let snapshot: Self = serde_json::from_reader(BufReader::new(fs::File::open(path)?))?;
        let checksum = match &snapshot.cluster_hash {
            Some(hash) => {
                anyhow::ensure!(
                    crate::hybrid::valid_hash(hash),
                    "invalid persisted cluster hash"
                );
                Self::cluster_checksum(&snapshot.config, hash)
            }
            None if snapshot.parsed_json => parsed_json_hash(&snapshot.config),
            None => config_hash(&snapshot.config),
        };
        anyhow::ensure!(
            checksum == snapshot.hash,
            "persisted configuration hash mismatch"
        );
        Ok(snapshot)
    }

    fn persist(&self, dir: &Path) -> anyhow::Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let file = tempfile::NamedTempFile::new_in(dir)?;
        {
            let mut writer = BufWriter::new(file.as_file());
            serde_json::to_writer(&mut writer, self)?;
            writer.flush()?;
        }
        file.as_file().sync_all()?;
        file.persist(dir.join(STATE_FILE))
            .map_err(|err| err.error)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    }
}

pub(crate) enum Source {
    Local(ConfigSource),
    DataPlane(Option<ConfigSource>),
    Postgres,
    Unconfigured,
}

pub(crate) struct Reload {
    pub(crate) active: Arc<ArcSwapOption<Revision>>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) logs: crate::node_log::Logs,
    pub(crate) dns: Arc<DnsCache>,
    pub(crate) oauth2: std::sync::OnceLock<Arc<crate::postgres::OAuth2Store>>,
    pub(crate) counters: std::sync::OnceLock<Arc<crate::postgres::CounterStore>>,
    pub(crate) settings: Arc<RevisionSettings>,
    pub(crate) admin_enabled: bool,
    pub(crate) writes: std::sync::OnceLock<tokio::sync::mpsc::Sender<crate::postgres::Write>>,
    pub(crate) readiness: std::sync::OnceLock<crate::postgres::Readiness>,
    database_reachable: AtomicBool,
    pub(crate) data_planes: std::sync::OnceLock<crate::postgres::DataPlanes>,
    pub(crate) published: watch::Sender<()>,
    pub(crate) refresh_postgres: Notify,
    counter_warning: std::sync::Once,
    drain: Mutex<Drain>,
    // Serialize building, committing and publishing against a folder rescan.
    pub(crate) writer: tokio::sync::Mutex<()>,
    // Used only until a revision exists, including in an empty data plane.
    initial_folder_plugins: ArcSwapOption<PluginSet>,
    dicts: Arc<SharedDicts>,
    pub(crate) proxy_cache: Arc<ProxyCacheFactory>,
    defaults: DefaultsProfile,
    pub(crate) lua_sidecar: bool,
    router_flavor: RouterFlavor,
    source: Source,
    state_dir: Option<PathBuf>,
}

#[derive(Default)]
enum Drain {
    #[default]
    Ready,
    Persistent,
    Until(Instant),
}

impl Drain {
    fn active(&self, now: Instant) -> bool {
        match self {
            Self::Ready => false,
            Self::Persistent => true,
            Self::Until(deadline) => now < *deadline,
        }
    }
}

pub(crate) enum Update {
    Busy,
    Unchanged,
    Activated(Arc<Revision>),
}

pub(crate) struct RejectedConfig {
    pub(crate) document: String,
    pub(crate) errors: Vec<ConfigError>,
    pub(crate) folder: Arc<PluginSet>,
}

impl std::fmt::Debug for RejectedConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RejectedConfig")
            .field("errors", &self.errors)
            .finish_non_exhaustive()
    }
}

impl Reload {
    pub(crate) fn new(
        source: Source,
        state_dir: Option<PathBuf>,
        defaults: DefaultsProfile,
        lua_sidecar: bool,
        router_flavor: RouterFlavor,
    ) -> Self {
        Self {
            active: Arc::new(ArcSwapOption::empty()),
            metrics: Arc::default(),
            logs: Default::default(),
            dns: Arc::default(),
            oauth2: Default::default(),
            counters: Default::default(),
            settings: Arc::default(),
            admin_enabled: false,
            writes: Default::default(),
            readiness: Default::default(),
            database_reachable: AtomicBool::new(false),
            published: watch::Sender::new(()),
            refresh_postgres: Notify::new(),
            counter_warning: std::sync::Once::new(),
            drain: Mutex::default(),
            data_planes: Default::default(),
            writer: tokio::sync::Mutex::new(()),
            initial_folder_plugins: ArcSwapOption::empty(),
            dicts: Arc::new(SharedDicts::new()),
            proxy_cache: Arc::default(),
            defaults,
            lua_sidecar,
            router_flavor,
            source,
            state_dir,
        }
    }

    pub(crate) fn configure_dicts(&mut self, sizes: std::collections::HashMap<String, usize>) {
        self.dicts = Arc::new(SharedDicts::with_capacities(sizes));
        self.metrics = Arc::new(Metrics::with_capacities(
            self.dicts.capacity("prometheus_metrics"),
            self.dicts.capacity("stream_prometheus_metrics"),
        ));
    }

    pub(crate) fn dict_capacity(&self, name: &str) -> usize {
        self.dicts.capacity(name)
    }

    pub(crate) fn defaults(&self) -> DefaultsProfile {
        self.defaults
    }

    pub(crate) fn router_flavor(&self) -> RouterFlavor {
        self.router_flavor
    }

    /// Plugin settings with the store for the `cluster` policy. Kong's schema
    /// rejects that policy on control planes, whose data planes have no database.
    pub(crate) fn pdk(&self) -> kyorux_pdk::BuildSettings {
        let counters = self
            .counters
            .get()
            .filter(|_| self.data_planes.get().is_none());
        kyorux_pdk::BuildSettings {
            cluster_counters: counters.map(|store| store.clone() as _),
            ..self.settings.pdk.clone()
        }
    }

    pub(crate) fn plugin_loaded(&self, name: &str) -> bool {
        self.settings
            .plugins
            .as_ref()
            .is_none_or(|plugins| plugins.contains(name))
    }

    pub(crate) fn initialize_folder_plugins(&self, plugins: Arc<PluginSet>) {
        plugins.log_loaded();
        self.initial_folder_plugins.store(Some(plugins));
    }

    pub(crate) fn revision_and_folder(&self) -> (Option<Arc<Revision>>, Arc<PluginSet>) {
        // First publication clears the startup set after storing the revision.
        let initial = self.initial_folder_plugins.load_full();
        let revision = self.active.load_full();
        let folder = revision
            .as_ref()
            .map(|rev| rev.folder_plugins.clone())
            .or(initial)
            .unwrap_or_default();
        (revision, folder)
    }

    pub(crate) fn loaded_folder_plugins(&self) -> Arc<PluginSet> {
        self.revision_and_folder().1
    }

    pub(crate) fn is_data_plane(&self) -> bool {
        matches!(self.source, Source::DataPlane(_))
    }

    pub(crate) fn is_postgres(&self) -> bool {
        matches!(self.source, Source::Postgres)
    }

    pub(crate) fn database_reachable(&self) -> Option<bool> {
        self.is_postgres()
            .then(|| self.database_reachable.load(Ordering::Relaxed))
    }

    pub(crate) fn set_database_reachable(&self, reachable: bool) {
        self.database_reachable.store(reachable, Ordering::Relaxed);
    }

    pub(crate) fn load_initial(&self) -> bool {
        match &self.source {
            Source::Local(source) => self.reload_source(source) || self.load_persisted(),
            Source::Unconfigured => self.load_persisted(),
            Source::Postgres => false,
            Source::DataPlane(seed) => {
                self.load_persisted()
                    || seed
                        .as_ref()
                        .is_some_and(|source| self.reload_source(source))
            }
        }
    }

    fn load_persisted(&self) -> bool {
        let Some(dir) = &self.state_dir else {
            return false;
        };
        let path = dir.join(STATE_FILE);
        let _writer = self.writer.blocking_lock();
        let snapshot = match Snapshot::read(&path) {
            Ok(snapshot) => snapshot,
            Err(error)
                if matches!(self.source, Source::Unconfigured | Source::DataPlane(_))
                    && error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                return false;
            }
            Err(error) => {
                tracing::error!(path = %path.display(), %error, "could not read persisted configuration");
                return false;
            }
        };
        match self.activate(&snapshot, false, self.loaded_folder_plugins()) {
            Ok(revision) => {
                tracing::warn!(path = %path.display(), hash = %revision.hash, "started with persisted configuration");
                true
            }
            Err(errors) => {
                log_errors(&path, &errors);
                false
            }
        }
    }

    pub(crate) fn set_drain(&self, ttl: u64, resume: bool) {
        *self.drain.lock().unwrap() = match (resume, ttl) {
            (true, _) => Drain::Ready,
            (false, 0) => Drain::Persistent,
            (false, ttl) => Drain::Until(Instant::now() + Duration::from_secs(ttl)),
        };
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.drain.lock().unwrap().active(Instant::now())
    }

    pub(crate) fn refresh(&self) -> bool {
        let _writer = self.writer.blocking_lock();
        let folder = self.settings.plugin_folder.as_ref();
        let plugins = match folder {
            Some(folder) => match folder.read() {
                Ok(plugins) => plugins,
                Err(errors) => {
                    for error in errors {
                        tracing::error!(%error, "plugin folder reload rejected");
                    }
                    return false;
                }
            },
            None => self.loaded_folder_plugins(),
        };
        let active = self.active.load_full();
        let accepted = match (&self.source, folder, active.as_deref()) {
            (Source::Local(source @ ConfigSource::File(_)), _, _)
            | (Source::Local(source) | Source::DataPlane(Some(source)), Some(_), None) => {
                self.activate_source(source, plugins.clone())
            }
            (_, Some(folder), Some(revision)) => {
                self.refresh_snapshot(revision, &folder.dir, plugins.clone())
            }
            (_, Some(_), None) => {
                self.initial_folder_plugins.store(Some(plugins.clone()));
                self.published.send_replace(());
                true
            }
            _ => true,
        };
        if accepted {
            if folder.is_some() {
                plugins.log_loaded();
            }
            if self.is_postgres() {
                self.refresh_postgres.notify_one();
            }
        }
        accepted
    }

    fn refresh_snapshot(&self, revision: &Revision, path: &Path, plugins: Arc<PluginSet>) -> bool {
        let document = revision
            .document
            .as_deref()
            .expect("active folder revision document");
        match self.build_revision_with_folder(
            document,
            &revision.hash,
            self.is_postgres().then(|| revision.admin.clone()),
            plugins,
        ) {
            Ok(mut candidate) => {
                candidate.export.clone_from(&revision.export);
                self.publish(candidate);
                true
            }
            Err(errors) => {
                log_errors(path, &errors);
                false
            }
        }
    }

    fn reload_source(&self, source: &ConfigSource) -> bool {
        let _writer = self.writer.blocking_lock();
        self.activate_source(source, self.loaded_folder_plugins())
    }

    fn activate_source(&self, source: &ConfigSource, plugins: Arc<PluginSet>) -> bool {
        let path = source.label();
        let config = match source.read() {
            Ok(config) => config,
            Err(error) => {
                tracing::error!(path = %path.display(), %error, "could not read configuration");
                return false;
            }
        };
        match self.activate(&Snapshot::new(config), true, plugins) {
            Ok(_) => true,
            Err(errors) => {
                log_errors(path, &errors);
                false
            }
        }
    }

    pub(crate) fn try_replace(
        &self,
        config: String,
        check_hash: bool,
        parsed_json: bool,
    ) -> Result<Update, RejectedConfig> {
        let Ok(_writer) = self.writer.try_lock() else {
            return Ok(Update::Busy);
        };
        let snapshot = if parsed_json {
            Snapshot {
                hash: parsed_json_hash(&config),
                config,
                parsed_json,
                cluster_hash: None,
            }
        } else {
            Snapshot::new(config)
        };
        if check_hash
            && self
                .active
                .load()
                .as_ref()
                .is_some_and(|rev| rev.hash == snapshot.hash)
        {
            return Ok(Update::Unchanged);
        }
        let folder = self.loaded_folder_plugins();
        self.activate(&snapshot, true, folder.clone())
            .map(Update::Activated)
            .map_err(|errors| RejectedConfig {
                document: snapshot.config,
                errors,
                folder,
            })
    }

    pub(crate) fn apply_cluster(
        &self,
        config: String,
        hash: String,
    ) -> Result<(), Vec<ConfigError>> {
        let _writer = self.writer.blocking_lock();
        if self
            .active
            .load()
            .as_ref()
            .is_some_and(|rev| rev.hash == hash)
        {
            return Ok(());
        }
        self.activate(
            &Snapshot::cluster(config, hash),
            true,
            self.loaded_folder_plugins(),
        )
        .map(|_| ())
    }

    // Callers hold the writer lock for the entire update.
    fn activate(
        &self,
        snapshot: &Snapshot,
        save: bool,
        plugins: Arc<PluginSet>,
    ) -> Result<Arc<Revision>, Vec<ConfigError>> {
        let hash = snapshot.cluster_hash.as_ref().unwrap_or(&snapshot.hash);
        let revision =
            self.publish(self.build_revision_with_folder(&snapshot.config, hash, None, plugins)?);
        if save
            && let Some(dir) = &self.state_dir
            && let Err(error) = snapshot.persist(dir)
        {
            tracing::error!(path = %dir.display(), %hash, error = %format_args!("{error:#}"), "configuration activated but persistence failed");
        }
        Ok(revision)
    }

    pub(crate) fn build_revision(
        &self,
        document: &str,
        hash: &str,
        admin: Option<crate::control::Snapshot>,
    ) -> Result<Revision, Vec<ConfigError>> {
        self.build_revision_with_folder(document, hash, admin, self.loaded_folder_plugins())
    }

    fn build_revision_with_folder(
        &self,
        document: &str,
        hash: &str,
        admin: Option<crate::control::Snapshot>,
        folder_plugins: Arc<PluginSet>,
    ) -> Result<Revision, Vec<ConfigError>> {
        let config = if self.settings.key_auth_encryption.is_some() {
            Config::parse_with_protected_key_auth(document, self.router_flavor)
        } else {
            Config::parse_with_flavor(document, self.router_flavor)
        }
        .map_err(|errors| {
            errors
                .errors()
                .iter()
                .map(|error| ConfigError {
                    path: error.path.clone(),
                    message: error.message.clone(),
                })
                .collect::<Vec<_>>()
        })?;
        let loaded = self.loaded_folder_plugins();
        if !Arc::ptr_eq(&loaded, &folder_plugins) {
            let removed: Vec<_> = config
                .plugins()
                .iter()
                .filter(|plugin| {
                    loaded.contains(&plugin.name) && !folder_plugins.contains(&plugin.name)
                })
                .map(|plugin| ConfigError {
                    path: format!("{}.name", plugin.declarative_path),
                    message: format!(
                        "folder plugin '{}' is still configured but its file was removed",
                        plugin.name
                    ),
                })
                .collect();
            if !removed.is_empty() {
                return Err(removed);
            }
        }
        let settings = RevisionSettings {
            folder_plugins,
            pdk: self.pdk(),
            ..(*self.settings).clone()
        };
        let mut revision = Revision::build_with_metrics(
            &config,
            self.defaults,
            self.dicts.clone(),
            (self.metrics.clone(), self.proxy_cache.clone()),
            self.oauth2.get().cloned(),
            self.lua_sidecar,
            &settings,
        )
        .map_err(|errors| {
            errors
                .into_iter()
                .map(|error| error.config)
                .collect::<Vec<_>>()
        })?;
        if !self.is_postgres() && !self.is_data_plane() && !self.counter_warning.is_completed() {
            let names: std::collections::BTreeSet<_> = config
                .plugins()
                .iter()
                .filter(|p| {
                    p.enabled && !p.explicit_id && revision.folder_plugins.uses_counters(&p.name)
                })
                .map(|p| p.name.as_str())
                .collect();
            if !names.is_empty() {
                self.counter_warning.call_once(|| tracing::warn!(plugins=?names,
                    "DB-less counter plugins without an explicit id can lose counters if their generated scope changes"));
            }
        }
        revision.hash = if !self.is_data_plane() && !self.is_postgres() && config.is_empty() {
            EMPTY_CONFIG_HASH.to_owned()
        } else {
            hash.to_owned()
        };
        if self.admin_enabled {
            revision.admin = admin.unwrap_or_else(|| {
                crate::control::Snapshot::build(&config, self.defaults, &revision.folder_plugins)
            });
        }
        if self.settings.plugin_folder.is_some() {
            revision.document = Some(document.to_owned());
        }
        Ok(revision)
    }

    pub(crate) fn publish(&self, revision: Revision) -> Arc<Revision> {
        tracing::info!(hash = %revision.hash, "activated configuration revision");
        revision
            .dicts
            .wasm_counters()
            .retain_namespaces(revision.wasm_counter_namespaces.clone());
        let revision = Arc::new(revision);
        self.active.store(Some(revision.clone()));
        self.initial_folder_plugins.store(None);
        self.published.send_replace(());
        revision
    }
}

pub(crate) fn read_config_file(path: &Path) -> anyhow::Result<String> {
    let input = fs::read_to_string(path)?;
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        let json = input.strip_prefix('\u{feff}').unwrap_or(&input);
        serde_json::from_str::<serde::de::IgnoredAny>(json).map_err(|error| {
            anyhow::anyhow!(
                "invalid JSON at line {}, column {}",
                error.line(),
                error.column()
            )
        })?;
    }
    Ok(input)
}

fn log_errors(path: &Path, errors: &[ConfigError]) {
    for error in errors {
        tracing::error!(file = %path.display(), item = %error.path, error = %error.message, "configuration rejected");
    }
}

pub(crate) struct ReloadSignal(pub(crate) Arc<Reload>);

#[async_trait::async_trait]
impl BackgroundService for ReloadSignal {
    async fn start_with_ready_notifier(
        &self,
        mut shutdown: ShutdownWatch,
        ready: ServiceReadyNotifier,
    ) {
        let mut hup = signal(SignalKind::hangup()).expect("could not register SIGHUP handler");
        let mut published = self.0.published.subscribe();
        let mut jobs = JoinSet::new();
        let mut running = self.0.active.load_full();
        self.start_jobs(&mut jobs, running.as_deref());
        ready.notify_ready();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = published.changed() => {
                    published.borrow_and_update();
                    let latest = self.0.active.load_full();
                    if running.as_ref().zip(latest.as_ref()).is_some_and(|(a,b)| Arc::ptr_eq(a,b)) { continue; }
                    jobs.shutdown().await;
                    running = latest;
                    self.start_jobs(&mut jobs, running.as_deref());
                }
                Some(result) = jobs.join_next(), if !jobs.is_empty() => {
                    if let Err(e) = result { tracing::error!(error = %e, "revision task failed"); }
                }
                _ = hup.recv() => {
                    let reload = self.0.clone();
                    if let Err(error) = tokio::task::spawn_blocking(move || reload.refresh()).await {
                        tracing::error!(%error, "reload task failed");
                    }
                }
            }
        }
        jobs.shutdown().await;
    }
}

impl ReloadSignal {
    fn start_jobs(&self, jobs: &mut JoinSet<()>, revision: Option<&Revision>) {
        if self.0.data_planes.get().is_some() {
            return;
        }
        if let Some(revision) = revision {
            revision.tasks.start(jobs);
            for balancer in revision
                .balancers
                .iter()
                .filter(|balancer| balancer.active_checks())
            {
                jobs.spawn(balancer.clone().probe(self.0.dns.clone()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "_format_version: '3.0'\nconsumers: [{username: first}]\n";
    const NEXT: &str = "_format_version: '3.0'\nconsumers: [{username: next}]\n";
    const INVALID: &str = "_format_version: '3.0'\nplugins: [{name: unknown-a}, {name: unknown-b}, {name: jwt, config: {maximum_expiration: -1}}]\n";

    #[test]
    fn drain_expires_and_can_resume_after_a_persistent_drain() {
        let reload = Reload::new(
            Source::Unconfigured,
            None,
            DefaultsProfile::Kyorux,
            false,
            RouterFlavor::default(),
        );
        assert!(!reload.is_draining());
        reload.set_drain(30, false);
        assert!(reload.is_draining());
        let later = Instant::now() + Duration::from_secs(60);
        assert!(!reload.drain.lock().unwrap().active(later));
        reload.set_drain(0, false);
        assert!(reload.drain.lock().unwrap().active(later));
        reload.set_drain(0, true);
        assert!(!reload.is_draining());
    }

    #[tokio::test]
    async fn reload_stops_plugin_jobs_even_with_an_in_flight_revision() {
        let reload = Arc::new(Reload::new(
            Source::Local(ConfigSource::File("unused".into())),
            None,
            DefaultsProfile::Kyorux,
            false,
            RouterFlavor::default(),
        ));
        let mut rev = Revision::build(
            &Config::parse(FIRST).unwrap(),
            DefaultsProfile::Kyorux,
            Arc::default(),
        )
        .unwrap();
        let (alive, mut stopped) = watch::channel(());
        let (started, waiting) = tokio::sync::oneshot::channel();
        rev.tasks.spawn(async move {
            let _guard = alive;
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        let held = Arc::new(rev);
        reload.active.store(Some(held.clone()));
        let (shutdown, rx) = watch::channel(false);
        let (ready, _) = watch::channel(false);
        let signal = ReloadSignal(reload.clone());
        let service = tokio::spawn(async move {
            signal
                .start_with_ready_notifier(rx, ServiceReadyNotifier::new(ready))
                .await;
        });
        let limit = std::time::Duration::from_secs(3);
        tokio::time::timeout(limit, waiting).await.unwrap().unwrap();
        assert!(reload.try_replace(INVALID.into(), false, false).is_err());
        assert!(stopped.has_changed().is_ok());
        reload.try_replace(NEXT.into(), false, false).unwrap();
        assert!(
            tokio::time::timeout(limit, stopped.changed())
                .await
                .unwrap()
                .is_err()
        );
        assert!(!Arc::ptr_eq(&held, &reload.active.load_full().unwrap()));
        shutdown.send(true).unwrap();
        service.await.unwrap();
    }

    #[test]
    fn swap_keeps_in_flight_revision_and_shared_counters() {
        let reload = Reload::new(
            Source::Local(ConfigSource::File("unused".into())),
            None,
            DefaultsProfile::Kyorux,
            false,
            RouterFlavor::default(),
        );
        assert!(reload.active.load().is_none());
        reload.try_replace(FIRST.into(), false, false).unwrap();
        let original = reload.active.load_full().unwrap();
        original.dicts.get("counters").set("client", 7, None);

        assert!(matches!(
            reload.try_replace(FIRST.into(), true, false).unwrap(),
            Update::Unchanged
        ));
        let Err(RejectedConfig { errors, .. }) = reload.try_replace(INVALID.into(), true, false)
        else {
            panic!("invalid configuration accepted");
        };
        assert!(errors.iter().any(|e| e.message.contains("unknown-a")));
        assert!(errors.iter().any(|e| e.message.contains("unknown-b")));
        assert!(
            errors
                .iter()
                .any(|e| e.path == "plugins[2].config.maximum_expiration")
        );
        assert!(Arc::ptr_eq(&original, &reload.active.load_full().unwrap()));

        let held = reload.writer.blocking_lock();
        assert!(matches!(
            reload.try_replace(NEXT.into(), true, false).unwrap(),
            Update::Busy
        ));
        drop(held);
        reload.try_replace(NEXT.into(), true, false).unwrap();
        let active = reload.active.load_full().unwrap();
        assert_ne!(original.hash, active.hash);
        assert_eq!(original.hash, config_hash(FIRST));
        assert_eq!(active.dicts.get("counters").get("client"), Some(7));
    }

    #[test]
    fn vault_reload_validates_before_swapping_and_persists_only_references() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let file = dir.path().join("primary.yml");
        let engine = Reload::new(
            Source::Local(ConfigSource::File(file.clone())),
            Some(state.clone()),
            DefaultsProfile::Kyorux,
            false,
            RouterFlavor::default(),
        );
        let valid = r#"_format_version: "3.0"
plugins:
  - name: http-log
    config:
      http_endpoint: "{vault://env/cargo-pkg-repository}"
      headers:
        X-Test: "{vault://env/cargo-pkg-name}"
"#;
        fs::write(&file, FIRST).unwrap();
        assert!(engine.load_initial());
        fs::write(&file, valid).unwrap();
        assert!(engine.reload_source(&ConfigSource::File(file.clone())));
        let active = engine.active.load_full().unwrap();
        assert_eq!(active.hash, config_hash(valid));
        // The package name is plain text, so JSON field selection must fail.
        fs::write(
            &file,
            valid.replace("cargo-pkg-name}", "cargo-pkg-name/key}"),
        )
        .unwrap();
        assert!(!engine.reload_source(&ConfigSource::File(file.clone())));
        assert!(Arc::ptr_eq(&active, &engine.active.load_full().unwrap()));
        assert_eq!(
            Snapshot::read(&state.join(STATE_FILE)).unwrap().config,
            valid
        );
    }

    #[test]
    fn startup_recovers_last_valid_snapshot_and_rejects_bad_hash() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("primary.yml");
        let state = dir.path().join("state");
        let reload = || {
            Reload::new(
                Source::Local(ConfigSource::File(file.clone())),
                Some(state.clone()),
                DefaultsProfile::Kyorux,
                false,
                RouterFlavor::default(),
            )
        };

        fs::write(&file, FIRST).unwrap();
        let engine = reload();
        assert!(engine.load_initial());
        fs::write(&file, NEXT).unwrap();
        assert!(engine.reload_source(&ConfigSource::File(file.clone())));
        fs::write(&file, INVALID).unwrap();
        assert!(!engine.reload_source(&ConfigSource::File(file.clone())));
        let path = state.join(STATE_FILE);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&state).unwrap().permissions().mode() & 0o077,
            0
        );
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(Snapshot::read(&path).unwrap().config, NEXT);

        let restarted = reload();
        assert!(restarted.load_initial());
        assert_eq!(
            restarted.active.load_full().unwrap().hash,
            config_hash(NEXT)
        );
        fs::remove_file(&file).unwrap();
        assert!(reload().load_initial());

        let mut snapshot = Snapshot::read(&path).unwrap();
        snapshot.config = FIRST.into();
        fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        let restarted = reload();
        assert!(!restarted.load_initial());
        assert!(restarted.active.load().is_none());
    }

    #[test]
    fn persistence_failure_keeps_new_revision_active() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        fs::write(&state, "not a directory").unwrap();
        let reload = Reload::new(
            Source::Local(ConfigSource::File("unused".into())),
            Some(state),
            DefaultsProfile::Kyorux,
            false,
            RouterFlavor::default(),
        );
        let Update::Activated(revision) = reload.try_replace(NEXT.into(), true, false).unwrap()
        else {
            panic!("persistence failure prevented activation");
        };
        assert!(Arc::ptr_eq(&reload.active.load_full().unwrap(), &revision));
        assert!(matches!(
            reload.try_replace(NEXT.into(), true, false).unwrap(),
            Update::Unchanged
        ));
    }

    #[test]
    fn admin_only_node_restores_committed_json_and_distinguishes_raw_uploads() {
        let dir = tempfile::tempdir().unwrap();
        let make_node = || {
            Reload::new(
                Source::Unconfigured,
                Some(dir.path().into()),
                DefaultsProfile::Kyorux,
                false,
                RouterFlavor::default(),
            )
        };
        let node = make_node();
        assert!(!node.load_initial());
        let config = r#"{"_format_version":"3.0","consumers":[{"username":"fixture"}]}"#;
        let Update::Activated(json_revision) =
            node.try_replace(config.into(), false, true).unwrap()
        else {
            panic!("expected JSON candidate to activate");
        };
        let restarted = make_node();
        assert!(restarted.load_initial());
        assert_eq!(
            restarted.active.load_full().unwrap().hash,
            json_revision.hash
        );
        assert!(matches!(
            restarted.try_replace(config.into(), true, false).unwrap(),
            Update::Activated(_)
        ));
        assert!(matches!(
            restarted.try_replace(config.into(), true, false).unwrap(),
            Update::Unchanged
        ));
        let Update::Activated(empty) = restarted
            .try_replace("_format_version: '3.0'".into(), true, false)
            .unwrap()
        else {
            panic!("expected empty revision to activate");
        };
        assert_eq!(empty.hash, EMPTY_CONFIG_HASH);
    }
}
