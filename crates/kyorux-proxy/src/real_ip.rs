use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use http::{HeaderMap, HeaderName};

#[derive(Clone)]
pub struct TrustedIp {
    address: IpAddr,
    bits: u32,
}

impl FromStr for TrustedIp {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, bits) = value
            .split_once('/')
            .map_or((value, None), |(ip, bits)| (ip, Some(bits)));
        let address: IpAddr = address.parse().map_err(|_| ())?;
        let size = if address.is_ipv4() { 32 } else { 128 };
        let bits = bits.map_or(Ok(size), str::parse).map_err(|_| ())?;
        if bits > size {
            return Err(());
        }
        let canonical = address.to_canonical();
        let (address, bits) = if size == 128 && canonical.is_ipv4() && bits >= 96 {
            (canonical, bits - 96)
        } else {
            (address, bits)
        };
        Ok(Self { address, bits })
    }
}

impl TrustedIp {
    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        let ip = if self.address.is_ipv4() {
            ip.to_canonical()
        } else {
            ip
        };
        let (network, address, size) = match (self.address, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => (u32::from(n) as u128, u32::from(a) as u128, 32),
            (IpAddr::V6(n), IpAddr::V6(a)) => (u128::from(n), u128::from(a), 128),
            _ => return false,
        };
        self.bits == 0 || (network ^ address) >> (size - self.bits) == 0
    }
}

#[derive(Default)]
pub struct RealIp {
    pub trusted: Vec<TrustedIp>,
    pub header: Option<HeaderName>,
    pub proxy_protocol: bool,
    pub recursive: bool,
}

impl kyorux_plugins::lua_function::IpTrust for RealIp {
    fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted(ip)
    }
}

impl RealIp {
    pub(crate) fn trusted(&self, peer: IpAddr) -> bool {
        self.trusted.iter().any(|net| net.contains(peer))
    }

    pub(crate) fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let Some(header) = &self.header else {
            return peer;
        };
        if !self.trusted(peer) {
            return peer;
        }
        let mut client = peer;
        for value in headers
            .get_all(header)
            .iter()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            let Ok(value) = value.to_str() else { break };
            for part in value.rsplit(',') {
                let part = part.trim();
                let Ok(address) = part
                    .parse()
                    .or_else(|_| part.parse::<SocketAddr>().map(|addr| addr.ip()))
                else {
                    return client;
                };
                client = address;
                if !self.recursive || !self.trusted(client) {
                    return client;
                }
            }
        }
        client
    }

    pub(crate) fn proxy_source(
        &self,
        session: &pingora_core::protocols::http::ServerSession,
        peer: IpAddr,
    ) -> Option<SocketAddr> {
        if !self.proxy_protocol || !self.trusted(peer) {
            return None;
        }
        let digest = if session.as_http2().is_some() {
            crate::h2_guard::Connection::get(session)?.source.as_ref()?
        } else {
            session.digest()?.proxy_digest.as_ref()?
        };
        digest.user_data.as_ref()?.downcast_ref().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_proxy_addresses_match_ipv4_trusted_ranges() {
        let real_ip = RealIp {
            trusted: vec!["10.0.0.0/24".parse().unwrap()],
            header: Some(HeaderName::from_static("x-forwarded-for")),
            proxy_protocol: false,
            recursive: true,
        };
        let peer = "::ffff:10.0.0.1".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "192.0.2.6, ::ffff:10.0.0.2".parse().unwrap(),
        );
        assert_eq!(
            real_ip.client(peer, &headers),
            "192.0.2.6".parse::<IpAddr>().unwrap()
        );
        let untrusted = "::ffff:10.0.1.1".parse().unwrap();
        assert_eq!(real_ip.client(untrusted, &headers), untrusted);
        assert!(
            "::ffff:10.0.0.0/120"
                .parse::<TrustedIp>()
                .unwrap()
                .contains("10.0.0.1".parse().unwrap())
        );
        assert!("::/0".parse::<TrustedIp>().unwrap().contains(peer));
    }
}
