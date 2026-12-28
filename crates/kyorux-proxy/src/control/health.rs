use std::net::{IpAddr, SocketAddr};

use http::{Response, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

use super::page::{self, Query};
use super::{json_response, message, not_found};
use crate::{
    Revision,
    balancer::{Balancer, PeerHealth},
    reload::Reload,
};

pub(super) fn balancer<'a>(
    revision: Option<&'a Revision>,
    upstream: &Value,
) -> Option<&'a Balancer> {
    let id = Uuid::parse_str(upstream["id"].as_str()?).ok()?;
    revision?
        .balancers
        .iter()
        .find(|balancer| balancer.config.id == id)
        .map(AsRef::as_ref)
}

pub(super) async fn set(
    reload: &Reload,
    balancer: &Balancer,
    target: &Value,
    address: Option<&str>,
    healthy: bool,
) -> Response<Vec<u8>> {
    if !balancer.healthchecks_enabled() {
        return message(
            StatusCode::BAD_REQUEST,
            &format!("no healthchecker found for {}", balancer.config.name),
        );
    }
    let target_authority = target["target"].as_str().expect("target authority");
    let Some((hostname, target_port)) = kyorux_config::target_address(target_authority) else {
        return message(StatusCode::BAD_REQUEST, "target not found");
    };
    let (host, port) = match address {
        Some(address) => {
            let Some((host, port)) = kyorux_config::target_address(address) else {
                return message(StatusCode::BAD_REQUEST, "target not found");
            };
            (host.trim_matches(['[', ']']).to_owned(), port)
        }
        None => (String::new(), target_port),
    };
    let address = host
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port));
    let id = Uuid::parse_str(target["id"].as_str().expect("target ID")).expect("valid target ID");
    if (address.is_none() && port != target_port)
        || !balancer
            .set_target_health(&reload.dns, id, address, healthy)
            .await
    {
        return message(StatusCode::BAD_REQUEST, "target not found");
    }
    if reload.is_postgres() {
        let packet = format!(
            "{hostname}|{host}|{port}|{}|{}|{}",
            u8::from(healthy),
            balancer.config.id,
            balancer.config.name,
        );
        return crate::postgres::Write::broadcast(
            reload,
            vec![("balancer:post_health".into(), packet)],
        )
        .await;
    }
    super::empty(StatusCode::NO_CONTENT)
}

pub(crate) async fn apply_cluster(reload: &Reload, packet: &str) {
    let Some(revision) = reload.active.load_full() else {
        return;
    };
    let fields = packet.splitn(6, '|').collect::<Vec<_>>();
    let [hostname, host, port, healthy @ ("0" | "1"), upstream, _] = fields.as_slice() else {
        return;
    };
    let (Ok(upstream), Ok(port)) = (Uuid::parse_str(upstream), port.parse::<u16>()) else {
        return;
    };
    let Some(balancer) = revision
        .balancers
        .iter()
        .find(|balancer| balancer.config.id == upstream && balancer.healthchecks_enabled())
    else {
        return;
    };
    let address = host
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port));
    balancer
        .set_host_health(&reload.dns, hostname, port, address, *healthy == "1")
        .await;
}

pub(super) async fn get(
    reload: &Reload,
    balancer: Option<&Balancer>,
    rows: impl Iterator<Item = &Value> + Clone,
    query: &Query,
    path: &str,
) -> Response<Vec<u8>> {
    let Some(balancer) = balancer else {
        return not_found();
    };
    let peers = balancer.target_health(&reload.dns).await;
    let enabled = balancer.healthchecks_enabled();
    let node_id = reload.metrics.node_id();

    let collect_target = |row: &Value, aggregate: bool| {
        let authority = row["target"].as_str().expect("target authority");
        let (host, port) = authority.rsplit_once(':').expect("target has a port");
        let port = port.parse::<u16>().expect("valid target port");
        let host = host.trim_matches(['[', ']']);
        let node_weight = row["weight"].as_u64().unwrap_or_default();
        let zero_weight = if node_weight == 0 {
            crate::dns::ip_literal(host).map(|ip| {
                [PeerHealth {
                    address: SocketAddr::new(ip, port),
                    srv_name: None,
                    healthy: true,
                    weight: 0,
                }]
            })
        } else {
            None
        };
        let Some(resolved) = row["id"]
            .as_str()
            .and_then(|id| id.parse::<Uuid>().ok())
            .and_then(|id| peers.get(&id))
            .map(Vec::as_slice)
            .or(zero_weight.as_ref().map(|peer| peer.as_slice()))
        else {
            return ("DNS_ERROR", None, node_weight, 0);
        };
        let health = |healthy| {
            if !enabled || node_weight == 0 {
                "HEALTHCHECKS_OFF"
            } else if healthy {
                "HEALTHY"
            } else {
                "UNHEALTHY"
            }
        };
        let mut total = 0;
        let mut available = 0;
        let mut addresses = Vec::new();
        for peer in resolved {
            let weight = u64::from(peer.weight);
            total += weight;
            if peer.healthy {
                available += weight;
            }
            let mut addr = json!({
                "ip": peer.srv_name.clone().unwrap_or_else(|| peer.address.ip().to_string()),
                "port": peer.address.port(), "weight": weight,
            });
            if aggregate {
                addr["healthy"] = json!(peer.healthy);
            } else {
                addr["health"] = json!(health(peer.healthy));
            }
            addresses.push(addr);
        }
        let first = &resolved[0];
        let dns = if first.srv_name.is_some() {
            "SRV"
        } else if first.address.is_ipv4() {
            "A"
        } else {
            "AAAA"
        };
        let status = json!({
            "host": host, "port": port, "nodeWeight": node_weight, "dns": dns,
            "weight": weights(total, available),
            "addresses": addresses,
        });
        (
            health(resolved.iter().any(|peer| peer.healthy)),
            Some(status),
            total,
            available,
        )
    };

    if query
        .get("balancer_health")
        .is_some_and(|value| value == "1")
    {
        let mut hosts = Vec::new();
        let (mut total, mut available) = (0, 0);
        let mut raw = rows.collect::<Vec<_>>();
        raw.sort_unstable_by(|a, b| {
            a["created_at"]
                .as_f64()
                .unwrap_or_default()
                .total_cmp(&b["created_at"].as_f64().unwrap_or_default())
                .then_with(|| a["id"].as_str().cmp(&b["id"].as_str()))
        });
        let mut seen = std::collections::BTreeMap::new();
        for row in &raw {
            seen.insert(row["target"].as_str(), *row);
        }
        for row in raw
            .into_iter()
            .filter(|row| seen.get(&row["target"].as_str()) == Some(row))
        {
            let (_, status, weight, usable) = collect_target(row, true);
            total += weight;
            available += usable;
            if let Some(status) = status {
                hosts.push(status);
            }
        }
        let healthy = total > 0
            && (available as f64 / total as f64 * 100.0) > balancer.config.healthchecks.threshold;
        let status = if healthy { "HEALTHY" } else { "UNHEALTHY" };
        return json_response(
            StatusCode::OK,
            json!({
                "node_id": node_id, "next": null,
                "data": {
                    "id": balancer.config.id, "health": if enabled { status } else { "HEALTHCHECKS_OFF" },
                    "balancer_health": status, "details": {
                        "healthy": healthy, "weight": weights(total, available), "hosts": hosts,
                    },
                }
            }),
        );
    }

    let page = match page::targets(rows, query) {
        Ok(page) => page,
        Err(error) => return error.response(),
    };
    let mut body = page.body(path, "");
    body["node_id"] = json!(node_id);
    body["data"] = json!(
        page.data
            .iter()
            .map(|row| {
                let (health, status, _, _) = collect_target(row, false);
                let mut row = (*row).clone();
                row["health"] = json!(health);
                if let Some(status) = status {
                    row["data"] = status;
                }
                row
            })
            .collect::<Vec<_>>()
    );
    json_response(StatusCode::OK, body)
}

fn weights(total: u64, available: u64) -> Value {
    json!({"total": total, "available": available, "unavailable": total - available})
}
