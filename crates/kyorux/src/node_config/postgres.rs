use std::time::Duration;

use kyorux_proxy::{PostgresEndpoint, PostgresOptions, TlsIdentity};

use super::{Settings, boolean, optional};

pub(super) const PROPERTIES: &[&str] = &[
    "pg_host",
    "pg_port",
    "pg_user",
    "pg_password",
    "pg_database",
    "pg_schema",
    "pg_ssl",
    "pg_ssl_verify",
    "kyorux_pg_ssl_required",
    "pg_ssl_cert",
    "pg_ssl_cert_key",
    "pg_timeout",
    "kyorux_readiness_pg_timeout",
    "pg_max_concurrent_queries",
    "pg_semaphore_timeout",
    "pg_keepalive_timeout",
    "pg_pool_size",
    "pg_backlog",
    "pg_ro_host",
    "pg_ro_port",
    "pg_ro_user",
    "pg_ro_password",
    "pg_ro_database",
    "pg_ro_schema",
    "pg_ro_ssl",
    "pg_ro_ssl_verify",
    "kyorux_pg_ro_ssl_required",
    "pg_ro_ssl_cert",
    "pg_ro_ssl_cert_key",
    "pg_ro_timeout",
    "pg_ro_max_concurrent_queries",
    "pg_ro_semaphore_timeout",
    "pg_ro_keepalive_timeout",
    "pg_ro_pool_size",
    "pg_ro_backlog",
    "db_update_frequency",
    "db_update_propagation",
    "db_cache_ttl",
];

pub(super) fn resolve(settings: &Settings) -> Result<PostgresOptions, String> {
    let cache_ttl = numeric(settings, "db_cache_ttl", settings.get("db_cache_ttl"))?;
    if cache_ttl < 0.0 {
        return Err("db_cache_ttl must be >= 0".into());
    }
    Ok(PostgresOptions {
        readiness_timeout: Duration::from_millis(
            settings.number("kyorux_readiness_pg_timeout").unwrap() as u64,
        ),
        primary: endpoint(settings, false)?,
        replica: optional(settings.get("pg_ro_host"))
            .map(|_| endpoint(settings, true))
            .transpose()?,
        frequency: seconds(settings, "db_update_frequency")?.max(Duration::from_millis(1)),
        propagation: seconds(settings, "db_update_propagation")?,
        cache_ttl: duration("db_cache_ttl", cache_ttl)?,
    })
}

fn seconds(settings: &Settings, name: &str) -> Result<Duration, String> {
    let value = numeric(settings, name, settings.get(name))?;
    // Kong clamps negative cluster-event timing settings to zero.
    duration(name, value.max(0.0))
}

fn duration(name: &str, seconds: f64) -> Result<Duration, String> {
    Duration::try_from_secs_f64(seconds)
        .ok()
        .filter(|value| std::time::Instant::now().checked_add(*value).is_some())
        .ok_or_else(|| format!("{name}: invalid duration"))
}

fn numeric(settings: &Settings, name: &str, value: &str) -> Result<f64, String> {
    settings
        .number(name)
        .ok_or_else(|| format!("{name} is not a number: '{value}'"))
}

pub(super) fn endpoint(settings: &Settings, readonly: bool) -> Result<PostgresEndpoint, String> {
    let get = |suffix: &str| {
        let primary = format!("pg_{suffix}");
        if readonly {
            let replica = format!("pg_ro_{suffix}");
            if !settings.get(&replica).is_empty() {
                return (settings.get(&replica), replica);
            }
        }
        (settings.get(&primary), primary)
    };
    let required = |suffix| {
        let (value, name) = get(suffix);
        optional(value)
            .map(str::to_owned)
            .ok_or_else(|| format!("{name}: expected a non-empty value"))
    };
    let (port, port_name) = get("port");
    let port = numeric(settings, &port_name, port)?;
    if !(1.0..=65535.0).contains(&port) || port.fract() != 0.0 {
        return Err(format!("{port_name}: expected a port between 1 and 65535"));
    }
    let (timeout, timeout_name) = get("timeout");
    let timeout = duration(
        &timeout_name,
        numeric(settings, &timeout_name, timeout)? / 1000.0,
    )?;
    let (idle, idle_name) = get("keepalive_timeout");
    let idle_timeout = if idle.is_empty() {
        Duration::from_secs(60)
    } else {
        duration(&idle_name, numeric(settings, &idle_name, idle)? / 1000.0)?
    };
    let (_, pool_size) = get("pool_size");
    let max_queries = settings.number(&get("max_concurrent_queries").1);
    let ssl_required = boolean(
        (readonly
            .then(|| optional(settings.get("kyorux_pg_ro_ssl_required")))
            .flatten())
        .unwrap_or_else(|| settings.get("kyorux_pg_ssl_required")),
    );
    // The oracle's boolean parser turns unset replica flags into false
    // before the connector overlays them on the primary configuration.
    let prefix = if readonly { "pg_ro" } else { "pg" };
    let ssl = ssl_required || boolean(settings.get(&format!("{prefix}_ssl")));
    let identity = if ssl {
        let (cert, cert_name) = get("ssl_cert");
        let (key, _) = get("ssl_cert_key");
        optional(cert)
            .map(|cert| {
                let identity = TlsIdentity {
                    cert: cert.into(),
                    key: key.into(),
                };
                identity
                    .validate(cert_name.trim_end_matches("_cert"))
                    .map_err(|error| error.to_string())?;
                Ok::<_, String>(identity)
            })
            .transpose()?
    } else {
        None
    };
    Ok(PostgresEndpoint {
        host: required("host")?,
        port: port as u16,
        user: required("user")?,
        database: required("database")?,
        password: optional(get("password").0).map(str::to_owned),
        schema: optional(get("schema").0).map(str::to_owned),
        ssl,
        ssl_verify: boolean(settings.get(&format!("{prefix}_ssl_verify"))),
        ssl_required,
        identity,
        timeout: timeout.max(Duration::from_millis(1)),
        idle_timeout: if settings.number(&pool_size) == Some(0.0) {
            Some(Duration::ZERO)
        } else if idle_timeout.is_zero() {
            None
        } else {
            Some(idle_timeout)
        },
        max_queries: max_queries
            .filter(|limit| *limit > 0.0)
            .map(|limit| limit as usize),
    })
}
