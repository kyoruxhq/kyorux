use std::collections::HashSet;

use http::{Method, Response, StatusCode, header};
use kyorux_plugins::proxy_cache::NAME;
use uuid::Uuid;

use super::{Admin, empty, entities, html_not_found, json_response};
use crate::{Revision, reload::Reload};

pub(super) async fn route(
    admin: &Admin,
    revision: Option<&Revision>,
    method: &Method,
    segments: &[&str],
) -> Option<Response<Vec<u8>>> {
    let (plugin, key) = match segments {
        [NAME] => (None, None),
        [NAME, key] => (None, Some(*key)),
        [NAME, plugin, "caches", key] => (Some(*plugin), Some(*key)),
        _ => return None,
    };
    let mut response = if method == Method::OPTIONS {
        let allow = if key.is_some() {
            "DELETE, GET, HEAD, OPTIONS"
        } else {
            "DELETE, OPTIONS"
        };
        Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(header::ALLOW, allow)
            .header(header::ACCESS_CONTROL_ALLOW_METHODS, allow)
            .header(header::ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type")
            .body(Vec::new())
            .unwrap()
    } else if method == Method::DELETE || method == Method::GET && key.is_some() {
        handle(&admin.0, revision, plugin, key, method).await
    } else {
        entities::method_error()
    };
    if !admin.1.auth.enabled() {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".parse().unwrap());
        response.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            "true".parse().unwrap(),
        );
    }
    Some(response)
}

fn plugins(revision: Option<&Revision>, plugin: Option<&str>) -> Vec<(String, String)> {
    revision
        .into_iter()
        .flat_map(|rev| {
            rev.admin
                .rows("plugins")
                .iter()
                .filter(|row| row["name"] == NAME && rev.admin.is_live(row))
        })
        .filter_map(|row| {
            let id = row["id"].as_str()?;
            if plugin.is_some_and(|plugin| !id.eq_ignore_ascii_case(plugin)) {
                return None;
            }
            let dictionary = row["config"]["memory"]["dictionary_name"]
                .as_str()
                .unwrap_or("kong_db_cache");
            Some((id.to_owned(), dictionary.to_owned()))
        })
        .collect()
}

fn digest(key: &str) -> Option<[u8; 32]> {
    if key.len() != 64
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&key[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(digest)
}

async fn handle(
    reload: &Reload,
    revision: Option<&Revision>,
    plugin: Option<&str>,
    key: Option<&str>,
    method: &Method,
) -> Response<Vec<u8>> {
    let plugin = plugin.map(entities::decode);
    if let Some(id) = &plugin
        && (id.len() != 36 || Uuid::parse_str(id).is_err())
    {
        let db = if reload.is_postgres() {
            "postgres"
        } else {
            "off"
        };
        let body = format!(r#"[{db}] invalid primary key: '{{id="expected a valid UUID"}}'"#);
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, body.len())
            .body(body.into_bytes())
            .unwrap();
    }
    let plugins = plugins(revision, plugin.as_deref());
    let key = key.map(entities::decode);
    let digest = key.as_deref().and_then(digest);
    if key.is_some() && digest.is_none() {
        return html_not_found();
    }
    if method == Method::GET {
        return plugins
            .iter()
            .find_map(|(_, name)| reload.proxy_cache.inspect(name, &digest.unwrap()))
            .map_or_else(html_not_found, |entry| json_response(StatusCode::OK, entry));
    }
    let cache = reload.proxy_cache.clone();
    let plugins = match tokio::task::spawn_blocking(move || {
        if let Some(digest) = digest {
            let mut seen = HashSet::new();
            let found = plugins.iter().position(|(_, name)| {
                seen.insert(name) && cache.purge(&HashSet::from([name.as_str()]), Some(digest))
            })?;
            return Some(vec![plugins[found].clone()]);
        }
        let dictionaries = plugins.iter().map(|(_, name)| name.as_str()).collect();
        cache.purge(&dictionaries, None);
        Some(plugins)
    })
    .await
    {
        Ok(None) => return html_not_found(),
        Err(_) => return entities::write::internal(),
        Ok(Some(plugins)) => plugins,
    };
    if reload.is_postgres() && !plugins.is_empty() {
        let key = key.as_deref().unwrap_or("nil");
        let packets = plugins
            .iter()
            .map(|(id, _)| ("proxy-cache:purge".to_owned(), format!("{id}:{key}")))
            .collect();
        if !crate::postgres::Write::broadcast(reload, packets)
            .await
            .status()
            .is_success()
        {
            tracing::error!("Failed to broadcast proxy-cache purge");
        }
    }
    empty(StatusCode::NO_CONTENT)
}

pub(crate) async fn apply_cluster(reload: &Reload, packet: &str) {
    let Some((id, key)) = packet.split_once(':') else {
        return;
    };
    let digest = if key == "nil" {
        None
    } else {
        let Some(digest) = digest(key) else { return };
        Some(digest)
    };
    let revision = reload.active.load_full();
    let Some((_, name)) = plugins(revision.as_deref(), Some(id)).pop() else {
        return;
    };
    let cache = reload.proxy_cache.clone();
    if tokio::task::spawn_blocking(move || cache.purge(&HashSet::from([name.as_str()]), digest))
        .await
        .is_err()
    {
        tracing::error!("Failed to apply proxy-cache purge");
    }
}
