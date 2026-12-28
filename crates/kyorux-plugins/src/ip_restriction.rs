use std::{net::IpAddr, sync::Arc};

use async_trait::async_trait;
use http::StatusCode;
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, PdkError, PdkResult, PluginFactory, PluginInstance,
    PluginScope, schema::ConfigReader,
};
use serde_json::Value;

pub struct IpRestrictionFactory;

struct IpRestriction {
    allow: Vec<Network>,
    deny: Vec<Network>,
    status: f64,
    message: Option<String>,
}

pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    pub fn parse(value: &str) -> Option<Self> {
        let (address, prefix) = value
            .split_once('/')
            .map_or((value, None), |(ip, bits)| (ip, Some(bits)));
        let address: IpAddr = address.parse().ok()?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(bits) => {
                let prefix: u8 = bits.parse().ok()?;
                if bits != prefix.to_string() {
                    return None;
                }
                prefix
            }
            None => width,
        };
        if prefix > width {
            return None;
        }
        let canonical = address.to_canonical();
        let (address, prefix) = if width == 128 && canonical.is_ipv4() && prefix >= 96 {
            (canonical, prefix - 96)
        } else {
            (address, prefix)
        };
        Some(Self { address, prefix })
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        let address = if self.address.is_ipv4() {
            address.to_canonical()
        } else {
            address
        };
        let (network, address, width) = match (self.address, address) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                (u32::from(network) as u128, u32::from(ip) as u128, 32)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => (u128::from(network), u128::from(ip), 128),
            _ => return false,
        };
        self.prefix == 0 || (network ^ address) >> (width - self.prefix) == 0
    }
}

impl PluginFactory for IpRestrictionFactory {
    fn name(&self) -> &'static str {
        "ip-restriction"
    }

    fn priority(&self) -> i32 {
        990
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        if ["allow", "deny"].iter().all(|field| {
            r.value(field)
                .is_none_or(|value| value.is_null() || value.as_array().is_some_and(Vec::is_empty))
        }) {
            r.error(
                "",
                "at least one of these fields must be non-empty: 'config.allow', 'config.deny'",
            );
        }
        let allow = read_networks(&mut r, "allow");
        let deny = read_networks(&mut r, "deny");
        let status = r.opt_number("status").unwrap_or(403.0);
        let message = r.opt_string("message");
        if message.as_deref() == Some("") {
            r.error("message", "length must be at least 1");
        }
        r.finish()?;
        Ok(Arc::new(IpRestriction {
            allow,
            deny,
            status,
            message,
        }))
    }
}

fn read_networks(r: &mut ConfigReader<'_>, field: &'static str) -> Vec<Network> {
    r.string_array(field, Some(&[]), |value| {
        Network::parse(value)
            .map(|_| ())
            .ok_or_else(|| format!("invalid ip or cidr range: '{value}'"))
    })
    .iter()
    .map(|value| Network::parse(value).expect("validated IP network"))
    .collect()
}

impl IpRestriction {
    fn blocked(&self, ip: IpAddr) -> bool {
        self.deny.iter().any(|net| net.contains(ip))
            || (!self.allow.is_empty() && !self.allow.iter().any(|net| net.contains(ip)))
    }
}

#[async_trait]
impl PluginInstance for IpRestriction {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn preread(&self, client: IpAddr) -> Option<u16> {
        self.blocked(client).then(|| {
            if let Some(message) = &self.message {
                tracing::warn!("{message}");
            } else {
                tracing::warn!("IP address not allowed: {client}");
            }
            self.status as u16
        })
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let ip = ctx.request.client_ip;
        if !self.blocked(ip) {
            return Ok(Flow::Continue);
        }
        let message = self
            .message
            .clone()
            .unwrap_or_else(|| format!("IP address not allowed: {ip}"));
        tracing::warn!("{message}");
        // The schema accepts a number. The response PDK checks its range on exit.
        if !(400.0..=599.0).contains(&self.status) {
            return Err(PdkError::Internal(
                "code must be a number between 400 and 599".into(),
            ));
        }
        let status =
            StatusCode::from_u16(self.status as u16).expect("validated error status range");
        Ok(Flow::Exit(LocalResponse::error(status, Some(&message))))
    }
}
