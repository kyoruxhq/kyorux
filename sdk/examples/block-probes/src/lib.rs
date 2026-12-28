use kyorux_plugin::prelude::*;
use std::{
    net::{IpAddr, Ipv6Addr},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Paths that the service never uses, such as "/.env".
    paths: Vec<String>,
    block_seconds: u64,
    /// Addresses or CIDR ranges that are never blocked.
    trusted: Vec<String>,
    /// Write what would be blocked to the log, and let every request pass.
    log_only: bool,
}

pub struct BlockProbes {
    config: Config,
    trusted: Vec<(u128, u32)>,
}

// Higher than the bundled authentication plugins, so that access runs first.
#[plugin(
    name = "block-probes",
    version = "0.1.0",
    priority = 3000,
    schema = "schema.json"
)]
impl Plugin for BlockProbes {
    type Config = Config;

    fn new(config: Config) -> Result<Self, ConfigError> {
        // "/" would cover every request.
        if !config
            .paths
            .iter()
            .all(|path| path.starts_with('/') && !path.trim_end_matches('/').is_empty())
        {
            return Err(ConfigError {
                path: "paths".into(),
                message: "use absolute paths other than /".into(),
            });
        }
        let trusted = config
            .trusted
            .iter()
            .map(|text| parse_range(text))
            .collect::<Option<_>>()
            .ok_or_else(|| ConfigError {
                path: "trusted".into(),
                message: "use IP addresses or CIDR ranges".into(),
            })?;
        Ok(Self { config, trusted })
    }

    fn access(&self, ctx: &mut Ctx) -> Result<Flow> {
        let request = ctx.request();
        let address = request.client_ip();
        if self.trusts(&address) {
            return Ok(Flow::Continue);
        }
        let client = client_key(&address);
        let probes = ctx.counter("probes");
        // A counter error lets the client pass. This is a filter, not access control.
        let blocked = matches!(probes.get(&client), Ok(Some(_)));
        let path = request.path();
        let trap = self.config.paths.iter().find(|trap| covers(trap, &path));
        if !blocked && trap.is_none() {
            return Ok(Flow::Continue);
        }
        // Another site can make a visitor's browser ask for a trap. Refuse that
        // request, but do not block the visitor.
        let forged = request.header_bytes("sec-fetch-site").as_deref() == Some(b"cross-site");
        if let Some(trap) = trap
            && !blocked
            && !forged
        {
            let duration = Duration::from_secs(self.config.block_seconds);
            match probes.incr(&client, 1, duration) {
                Ok(_) => log::warn(&format!("{client} asked for {trap}")),
                Err(error) => log::warn(&format!("cannot block {client}: {error}")),
            }
        }
        if self.config.log_only {
            log::warn(&format!("would refuse a request from {client}"));
            return Ok(Flow::Continue);
        }
        Ok(Flow::exit(403, "Forbidden"))
    }
}

impl BlockProbes {
    fn trusts(&self, address: &str) -> bool {
        parse_range(address).is_some_and(|(ip, _)| {
            self.trusted
                .iter()
                .any(|(network, length)| (ip ^ network).checked_shr(128 - length).unwrap_or(0) == 0)
        })
    }
}

/// An address or CIDR range as IPv6 bits and prefix length. IPv4 is mapped.
fn parse_range(text: &str) -> Option<(u128, u32)> {
    let (ip, length) = match text.split_once('/') {
        Some((ip, length)) => (ip, Some(length.parse::<u8>().ok()?)),
        None => (text, None),
    };
    let (bits, offset) = match ip.parse().ok()? {
        IpAddr::V4(ip) => (ip.to_ipv6_mapped().to_bits(), 96),
        IpAddr::V6(ip) => (ip.to_bits(), 0),
    };
    let length = length.map_or(128, |length| offset + u32::from(length));
    (length <= 128).then_some((bits, length))
}

/// "/.git" covers "/.git" and "/.git/config", but not "/.github".
fn covers(trap: &str, path: &str) -> bool {
    path.strip_prefix(trap.trim_end_matches('/'))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

// The host supplies an IP address. Keep a single bucket for each IPv6 /64.
fn client_key(client: &str) -> String {
    match client.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V6(ip)) => {
            let prefix = Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64));
            format!("{prefix}/64")
        }
        Ok(IpAddr::V4(ip)) => ip.to_string(),
        Err(_) => client.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kyorux_plugin::TestCtx;

    fn config() -> Config {
        Config {
            paths: vec!["/.env".into(), "/.git/".into()],
            block_seconds: 60,
            trusted: vec!["198.51.100.0/24".into(), "2001:db8:1::/48".into()],
            log_only: false,
        }
    }

    fn status(plugin: &BlockProbes, ctx: &mut TestCtx, ip: &str, path: &str) -> u16 {
        ctx.set_client_ip(ip);
        ctx.set_path(path);
        match plugin.access(ctx).unwrap() {
            Flow::Continue => 200,
            flow => {
                assert_eq!(flow, Flow::exit(403, "Forbidden"));
                403
            }
        }
    }

    #[test]
    fn blocks_a_client_after_its_first_probe() {
        let plugin = BlockProbes::new(config()).unwrap();
        let mut ctx = TestCtx::new([]);
        for (ip, path, expected) in [
            ("192.0.2.1", "/", 200),
            ("192.0.2.1", "/.github", 200),
            ("192.0.2.1", "/.git/config", 403),
            ("192.0.2.1", "/", 403),
            ("::ffff:192.0.2.1", "/", 403),
            ("192.0.2.2", "/", 200),
            ("2001:db8::1", "/.env", 403),
            ("2001:db8::2", "/", 403),
            ("2001:db8:0:1::1", "/", 200),
        ] {
            assert_eq!(status(&plugin, &mut ctx, ip, path), expected, "{ip} {path}");
        }
    }

    #[test]
    fn never_blocks_trusted_clients() {
        let plugin = BlockProbes::new(config()).unwrap();
        let mut ctx = TestCtx::new([]);
        for (ip, expected) in [
            ("198.51.100.7", 200),
            ("::ffff:198.51.100.7", 200),
            ("2001:db8:1:2::1", 200),
            ("198.51.101.7", 403),
            ("2001:db8:2::1", 403),
        ] {
            assert_eq!(status(&plugin, &mut ctx, ip, "/.env"), expected, "{ip}");
            assert_eq!(status(&plugin, &mut ctx, ip, "/"), expected, "{ip}");
        }
    }

    #[test]
    fn does_not_block_a_visitor_sent_by_another_site() {
        let plugin = BlockProbes::new(config()).unwrap();
        let mut ctx = TestCtx::new([("sec-fetch-site", "cross-site")]);
        assert_eq!(status(&plugin, &mut ctx, "192.0.2.1", "/.env"), 403);
        assert_eq!(status(&plugin, &mut ctx, "192.0.2.1", "/"), 200);
    }

    #[test]
    fn log_only_lets_every_request_pass() {
        let plugin = BlockProbes::new(Config {
            log_only: true,
            ..config()
        })
        .unwrap();
        let mut ctx = TestCtx::new([]);
        assert_eq!(status(&plugin, &mut ctx, "192.0.2.1", "/.env"), 200);
        assert_eq!(status(&plugin, &mut ctx, "192.0.2.1", "/"), 200);
        assert_eq!(ctx.counter("probes").get("192.0.2.1").unwrap(), Some(1));
    }

    #[test]
    fn rejects_unsafe_configuration() {
        for path in ["/", "//", ".env", ""] {
            let paths = vec![path.into()];
            assert!(
                BlockProbes::new(Config { paths, ..config() }).is_err(),
                "{path}"
            );
        }
        for range in ["home", "192.0.2.0/33", "2001:db8::/129", "192.0.2.1/"] {
            let trusted = vec![range.into()];
            assert!(
                BlockProbes::new(Config {
                    trusted,
                    ..config()
                })
                .is_err(),
                "{range}"
            );
        }
        assert_eq!(parse_range("0.0.0.0/0").map(|(_, length)| length), Some(96));
    }
}
