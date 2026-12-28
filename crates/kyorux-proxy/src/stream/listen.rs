use std::borrow::Cow;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use anyhow::{Context, Result, bail, ensure};
use http::uri::Authority;
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};

pub(super) enum SocketListener {
    Tcp(std::net::TcpListener),
    Udp(std::net::UdpSocket),
}

#[derive(Clone, Copy, Default)]
pub(super) struct Flags {
    pub ssl: bool,
    pub proxy_protocol: bool,
    pub keepalive: Option<bool>,
}

pub(super) struct Listener {
    pub socket: SocketListener,
    pub flags: Flags,
}

pub struct StreamListener {
    entry: String,
    address: String,
    flags: Flags,
    bind: bool,
    reuseport: bool,
    udp: bool,
    ipv6only: Option<bool>,
    backlog: Option<i32>,
}

pub(super) fn bind(config: &[StreamListener]) -> Result<Vec<Listener>> {
    let mut seen = HashSet::new();
    let mut listeners = Vec::new();
    for options in config {
        let context = || format!("stream_listen {:?}", options.address);
        let addresses = options
            .binding_address()
            .to_socket_addrs()
            .with_context(context)?
            .collect::<HashSet<_>>();
        ensure!(!addresses.is_empty(), "{} resolved to no IP", context());
        ensure!(
            options.ipv6only.is_none() || addresses.iter().all(SocketAddr::is_ipv6),
            "{}: ipv6only requires an IPv6 address",
            context()
        );
        for address in addresses {
            ensure!(
                seen.insert((address, options.udp)),
                "duplicate stream_listen address {address}"
            );
            listeners.push(options.bind(address).with_context(context)?);
        }
    }
    Ok(listeners)
}

impl StreamListener {
    pub fn parse_list(value: &str) -> Result<Vec<Self>> {
        let mut entries = value
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .peekable();
        if entries.peek() == Some(&"off") {
            return Ok(Vec::new());
        }
        ensure!(
            entries.peek().is_some(),
            "stream_listen must specify off or a listener address"
        );
        entries
            .map(|entry| Self::parse(entry).with_context(|| format!("stream_listen {entry:?}")))
            .collect()
    }

    pub fn tls(&self) -> bool {
        self.flags.ssl
    }

    pub(crate) fn entry(&self) -> &str {
        &self.entry
    }

    pub(crate) fn admin_row(&self) -> Value {
        let (host, port) = self
            .address
            .rsplit_once(':')
            .expect("validated listener address");
        let (host, port, port_value) = match host.trim_matches(['[', ']']).parse::<IpAddr>() {
            Ok(ip) => {
                let host = match ip {
                    IpAddr::V4(ip) => ip.to_string(),
                    IpAddr::V6(ip) => format!(
                        "[{}]",
                        ip.segments().map(|word| format!("{word:04x}")).join(":")
                    ),
                };
                let port = port.parse::<u16>().expect("validated listener port");
                (host, port.to_string(), json!(port))
            }
            Err(_) => (host.to_owned(), port.to_owned(), json!(port)),
        };
        let backlog = self.backlog.map_or_else(
            || "backlog=%d+".to_owned(),
            |value| format!("backlog={value}"),
        );
        let mut listener = format!("{host}:{port}");
        let mut row = json!({"ip": host, "port": port_value});
        for (flag, enabled) in [
            ("udp", self.udp),
            ("ssl", self.flags.ssl),
            ("proxy_protocol", self.flags.proxy_protocol),
            ("bind", self.bind),
            ("reuseport", self.reuseport),
            (backlog.as_str(), self.backlog.is_some()),
            ("ipv6only=on", self.ipv6only == Some(true)),
            ("ipv6only=off", self.ipv6only == Some(false)),
            ("so_keepalive=on", self.flags.keepalive == Some(true)),
            ("so_keepalive=off", self.flags.keepalive == Some(false)),
            ("so_keepalive=%w*:%w*:%d*", false),
        ] {
            if enabled {
                listener.push(' ');
                listener.push_str(flag);
            }
            row[flag] = json!(enabled);
        }
        row["listener"] = json!(listener);
        row
    }

    fn parse(entry: &str) -> Result<Self> {
        let mut address = None;
        let mut options = Self {
            entry: entry.to_owned(),
            address: String::new(),
            flags: Flags::default(),
            bind: false,
            reuseport: false,
            udp: false,
            ipv6only: None,
            backlog: None,
        };
        for flag in entry.split_whitespace() {
            match flag {
                "ssl" => options.flags.ssl = true,
                "proxy_protocol" => options.flags.proxy_protocol = true,
                "udp" => options.udp = true,
                "reuseport" => options.reuseport = true,
                "bind" => options.bind = true,
                "ipv6only=on" => options.ipv6only = Some(true),
                "ipv6only=off" => options.ipv6only = Some(false),
                "so_keepalive=on" => options.flags.keepalive = Some(true),
                "so_keepalive=off" => options.flags.keepalive = Some(false),
                flag if flag.starts_with("backlog=") => {
                    let backlog = flag["backlog=".len()..]
                        .parse()
                        .context("backlog must be a positive integer")?;
                    ensure!(backlog > 0, "backlog must be positive");
                    options.backlog = Some(backlog);
                }
                flag if flag.starts_with("so_keepalive=") => {
                    bail!("unsupported listen option {flag}")
                }
                value if address.is_none() => address = Some(value),
                flag => bail!("unsupported listen option {flag}"),
            }
        }
        options.address = address.context("missing listener address")?.to_owned();
        let address = options.binding_address();
        let authority: Authority = address.parse().context("expected a host and port")?;
        ensure!(
            !authority.host().is_empty() && !address.contains('@'),
            "expected a host and port"
        );
        // The private listener report can return a kernel-assigned port to tests.
        ensure!(
            authority
                .port_u16()
                .is_some_and(|port| port != 0 || crate::listener_report::requested()),
            "invalid listening port"
        );
        ensure!(
            options.ipv6only.is_none()
                || !address
                    .parse::<SocketAddr>()
                    .is_ok_and(|addr| addr.is_ipv4()),
            "ipv6only requires an IPv6 address"
        );
        if options.udp {
            for (enabled, flag) in [
                (options.backlog.is_some(), "backlog"),
                (options.flags.ssl, "ssl"),
                (options.flags.proxy_protocol, "proxy_protocol"),
                (options.flags.keepalive.is_some(), "so_keepalive"),
            ] {
                ensure!(!enabled, "{flag:?} parameter is incompatible with \"udp\"");
            }
        }
        Ok(options)
    }

    fn binding_address(&self) -> Cow<'_, str> {
        match self.address.strip_prefix("*:") {
            Some(port) => Cow::Owned(format!("0.0.0.0:{port}")),
            None => Cow::Borrowed(&self.address),
        }
    }

    fn bind(&self, address: SocketAddr) -> Result<Listener> {
        let domain = Domain::for_address(address);
        let socket = if self.udp {
            Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?
        } else {
            Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?
        };
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(true)?;
        if address.is_ipv6() {
            socket.set_only_v6(self.ipv6only.unwrap_or(true))?;
        }
        if self.reuseport {
            socket.set_reuse_port(true)?;
        }
        #[cfg(target_os = "linux")]
        if self.udp && address.ip().is_unspecified() {
            super::packet_info::configure(&socket, address, self.ipv6only.unwrap_or(true))?;
        }
        socket.bind(&address.into())?;
        let socket = if self.udp {
            SocketListener::Udp(socket.into())
        } else {
            socket.listen(self.backlog.unwrap_or(511))?;
            SocketListener::Tcp(socket.into())
        };
        Ok(Listener {
            socket,
            flags: self.flags,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_stream_listener_flags_in_kong_order() {
        let rows = StreamListener::parse_list(
            "[::]:9012 so_keepalive=off backlog=32 proxy_protocol ssl ipv6only=off, 0.0.0.0:9011 udp",
        )
        .unwrap();
        let tls = rows[0].admin_row();
        assert_eq!(
            tls["listener"],
            "[0000:0000:0000:0000:0000:0000:0000:0000]:9012 ssl proxy_protocol backlog=32 ipv6only=off so_keepalive=off"
        );
        assert_eq!(tls["port"], 9012);
        assert_eq!(tls["ssl"], true);
        assert_eq!(tls["udp"], false);
        assert_eq!(rows[1].admin_row()["udp"], true);
        assert_eq!(rows[1].admin_row()["ssl"], false);
    }

    #[test]
    fn reports_named_and_wildcard_stream_addresses() {
        let rows = StreamListener::parse_list("*:9010, localhost:9011 udp").unwrap();
        assert_eq!(rows[0].binding_address(), "0.0.0.0:9010");
        assert_eq!(rows[0].admin_row()["listener"], "*:9010");
        assert_eq!(rows[0].admin_row()["port"], "9010");
        assert_eq!(rows[1].admin_row()["listener"], "localhost:9011 udp");
        assert_eq!(rows[1].admin_row()["port"], "9011");
    }
}
