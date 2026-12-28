use http::{Method, Response, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

use super::health;
use super::page::{self, Query};
use super::schema::{entity_schema, validate};
use super::snapshot::Snapshot;
use super::{empty, json_response, message, not_found, schema_violation};
use kyorux_pdk::schema::descriptor::{field, fields};

pub(crate) const OAUTH2_TOKENS: &str = "oauth2_tokens";
use crate::{Revision, reload::Reload};

#[derive(Clone, Copy)]
struct Entity {
    name: &'static str,
    key: Option<&'static str>,
    nested: &'static str,
}

fn entity(path: &str) -> Option<Entity> {
    let (name, key, nested) = match path {
        "services" => ("services", Some("name"), "services"),
        "routes" => ("routes", Some("name"), "routes"),
        "consumers" => ("consumers", Some("username"), "consumers"),
        "plugins" => ("plugins", Some("instance_name"), "plugins"),
        "upstreams" => ("upstreams", Some("name"), "upstreams"),
        "targets" => ("targets", Some("target"), "targets"),
        "certificates" => ("certificates", None, "certificates"),
        "ca_certificates" => ("ca_certificates", None, "ca_certificates"),
        "snis" => ("snis", Some("name"), "snis"),
        "key-auths" | "key-auth" => ("keyauth_credentials", Some("key"), "key-auth"),
        "basic-auths" | "basic-auth" => ("basicauth_credentials", Some("username"), "basic-auth"),
        "hmac-auths" | "hmac-auth" => ("hmacauth_credentials", Some("username"), "hmac-auth"),
        "jwts" | "jwt" => ("jwt_secrets", Some("key"), "jwt"),
        "oauth2" => ("oauth2_credentials", Some("client_id"), "oauth2"),
        "oauth2_tokens" => ("oauth2_tokens", Some("access_token"), "oauth2_tokens"),
        "acls" => ("acls", None, "acls"),
        "vaults" => ("vaults", Some("prefix"), "vaults"),
        "key-sets" => ("key_sets", Some("name"), "key-sets"),
        "keys" => ("keys", Some("name"), "keys"),
        "filter-chains" => ("filter_chains", Some("name"), "filter-chains"),
        "sessions" => ("sessions", None, "sessions"),
        "acme_storage" => ("acme_storage", Some("key"), "acme_storage"),
        _ => return None,
    };
    Some(Entity { name, key, nested })
}

fn loaded(reload: &Reload, entity: Entity) -> bool {
    let owner = match entity.name {
        "keyauth_credentials" => "key-auth",
        "basicauth_credentials" => "basic-auth",
        "hmacauth_credentials" => "hmac-auth",
        "jwt_secrets" => "jwt",
        "oauth2_credentials" | "oauth2_tokens" => "oauth2",
        "acls" => "acl",
        "sessions" => "session",
        "acme_storage" => "acme",
        _ => return true,
    };
    reload.plugin_loaded(owner)
}

fn top_entity(path: &str) -> Option<Entity> {
    if matches!(
        path,
        "targets" | "key-auth" | "basic-auth" | "hmac-auth" | "jwt"
    ) {
        None
    } else {
        entity(path)
    }
}

fn with_endpoint_key(reload: &Reload, mut entity: Entity) -> Entity {
    if entity.name == "keyauth_credentials" && reload.settings.key_auth_encryption.is_some() {
        entity.key = None;
    }
    entity
}

pub(crate) mod write;

fn lookup_field(entity: Entity, key: &str) -> Option<&'static str> {
    if is_uuid(key) { Some("id") } else { entity.key }
}

fn is_uuid(key: &str) -> bool {
    key.len() == 36 && Uuid::parse_str(key).is_ok()
}

fn find<'a>(rows: impl Iterator<Item = &'a Value>, entity: Entity, key: &str) -> Option<&'a Value> {
    let field = lookup_field(entity, key)?;
    if field == "id" {
        return rows.into_iter().find(|row| {
            row["id"]
                .as_str()
                .is_some_and(|id| id.eq_ignore_ascii_case(key))
        });
    }
    if entity.name == "targets" && field == "target" {
        return rows.filter(|row| row[field] == key).max_by(|a, b| {
            a["created_at"]
                .as_f64()
                .partial_cmp(&b["created_at"].as_f64())
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a["id"].as_str().cmp(&b["id"].as_str()))
        });
    }
    rows.into_iter().find(|row| row[field] == key)
}

fn foreign_field(child: Entity, parent: Entity) -> Option<&'static str> {
    fields(entity_schema(child.name)?).find_map(|(name, spec)| {
        (spec["type"] == "foreign" && spec["reference"] == parent.name).then_some(name)
    })
}

pub(super) struct Request<'a> {
    pub(super) method: &'a Method,
    pub(super) path: &'a str,
    pub(super) segments: &'a [&'a str],
    pub(super) query: &'a Query,
    pub(super) body: Value,
}

pub(super) async fn respond(
    reload: &Reload,
    revision: Option<&Revision>,
    request: Request<'_>,
) -> Response<Vec<u8>> {
    let empty_snapshot = Snapshot::default();
    let active = revision.map_or(&empty_snapshot, |rev| &rev.admin);
    let mut live = Snapshot::default();
    let snapshot = if request.method == Method::GET && token_path(request.segments) {
        let tokens = if let Some(store) = reload.oauth2.get() {
            let key = token_key(request.segments);
            match store.admin_tokens(key.as_deref()).await {
                Ok(tokens) => tokens,
                Err(_) => return write::internal(),
            }
        } else {
            let now = crate::oauth2::unix_seconds().floor();
            active
                .rows(OAUTH2_TOKENS)
                .iter()
                .filter_map(|row| {
                    let mut row = row.clone();
                    if let Some(ttl) = row["ttl"].as_f64() {
                        if ttl <= now {
                            return None;
                        }
                        row["ttl"] = json!(ttl as i64 - now as i64);
                    }
                    Some(row)
                })
                .collect()
        };
        for token in tokens {
            live.insert_oauth2_token(token);
        }
        live.inherit(active, &["services", "oauth2_credentials"]);
        &live
    } else {
        active
    };
    let Some(top) = request
        .segments
        .first()
        .and_then(|path| top_entity(path))
        .filter(|entity| loaded(reload, *entity))
        .map(|entity| with_endpoint_key(reload, entity))
    else {
        return not_found();
    };
    let rows = snapshot.rows(top.name);
    let top_key = request.segments.get(1).map(|key| decode(key));
    let lookup = top_key.as_deref().map(|key| {
        if top.name == "certificates" && !is_uuid(key) {
            let sni = snapshot.rows("snis").iter().find(|row| row["name"] == key);
            sni.and_then(|sni| sni["certificate"]["id"].as_str().map(str::to_owned))
        } else {
            Some(key.to_owned())
        }
    });
    let parent = lookup
        .as_ref()
        .and_then(|key| key.as_deref())
        .and_then(|key| find(rows.iter(), top, key));

    match request.segments {
        [collection] => collection_response(
            reload,
            snapshot,
            top,
            rows.iter(),
            None,
            collection_path(collection),
            request,
        ),
        [_, _] => {
            if top.name == "certificates" && lookup == Some(None) && request.method != Method::PUT {
                return message(StatusCode::NOT_FOUND, "SNI not found");
            }
            if request.method == Method::GET
                && top.name == "certificates"
                && let Some(parent) = parent
            {
                return json_response(StatusCode::OK, certificate(snapshot, parent));
            }
            let key = lookup
                .as_ref()
                .and_then(|key| key.as_deref())
                .or(top_key.as_deref())
                .unwrap();
            single(reload, snapshot, top, key, parent, request, false)
        }
        ["upstreams", _, "health"] if request.method == Method::GET => {
            let Some(parent) = parent else {
                return not_found();
            };
            let rows = snapshot
                .rows("targets")
                .iter()
                .filter(|row| row["upstream"]["id"] == parent["id"]);
            health::get(
                reload,
                health::balancer(revision, parent),
                rows,
                request.query,
                request.path,
            )
            .await
        }
        [
            "upstreams",
            _,
            "targets",
            target,
            suffix @ ("healthy" | "unhealthy"),
        ]
        | [
            "upstreams",
            _,
            "targets",
            target,
            _,
            suffix @ ("healthy" | "unhealthy"),
        ] => {
            if request.method != Method::PUT || reload.is_data_plane() {
                return method_error();
            }
            let Some(parent) = parent else {
                return not_found();
            };
            let targets = entity("targets").unwrap();
            let rows = snapshot
                .rows("targets")
                .iter()
                .filter(|row| row["upstream"]["id"] == parent["id"]);
            let Some(target) = find(rows, targets, &decode(target)) else {
                return not_found();
            };
            let Some(balancer) = health::balancer(revision, parent) else {
                return not_found();
            };
            let address = (request.segments.len() == 6).then(|| decode(request.segments[4]));
            health::set(
                reload,
                balancer,
                target,
                address.as_deref(),
                *suffix == "healthy",
            )
            .await
        }
        ["upstreams", _, "targets", "all"] => {
            let Some(parent) = parent else {
                return not_found();
            };
            if request.method != Method::GET {
                return method_error();
            }
            let rows = snapshot
                .rows("targets")
                .iter()
                .filter(|row| row["upstream"]["id"] == parent["id"]);
            let id = parent["id"].as_str().unwrap();
            let result = if reload.is_postgres() {
                page::postgres_entities(rows, false, request.query)
            } else {
                page::entities(rows, "targets", Some(("upstream", id)), true, request.query)
            };
            match result {
                Ok(page) => json_response(StatusCode::OK, page.body(request.path, "")),
                Err(error) => error.response(),
            }
        }
        ["upstreams", _, "health"] => method_error(),
        ["snis", _, "certificate"] => not_found(),
        [_, _, relationship] | [_, _, relationship, _] => {
            let Some(parent) = parent else {
                return not_found();
            };
            if let Some(child) =
                entity(relationship).map(|entity| with_endpoint_key(reload, entity))
                && loaded(reload, child)
                && child.nested == *relationship
                && let Some(field) = foreign_field(child, top)
            {
                let id = parent["id"].as_str().unwrap();
                let rows = snapshot
                    .rows(child.name)
                    .iter()
                    .filter(|row| row[field]["id"] == id);
                if let Some(key) = request.segments.get(3) {
                    let key = decode(key);
                    let found = find(rows, child, &key);
                    if child.name == "targets" {
                        let Some(found) = found else {
                            return not_found();
                        };
                        let key = found["id"].as_str().unwrap();
                        return single(reload, snapshot, child, key, Some(found), request, true);
                    }
                    if found.is_none() {
                        return not_found();
                    }
                    return single(reload, snapshot, child, &key, found, request, false);
                }
                let path = request.path.to_owned();
                return collection_response(
                    reload,
                    snapshot,
                    child,
                    rows,
                    Some((field, id)),
                    path,
                    request,
                );
            }

            // Foreign entity endpoints, such as /routes/{key}/service.
            if request.segments.len() != 3 {
                return not_found();
            }
            let Some(spec) = entity_schema(top.name)
                .and_then(|schema| field(schema, relationship))
                .filter(|spec| spec["type"] == "foreign")
            else {
                return not_found();
            };
            let Some(reference) = spec["reference"].as_str() else {
                return not_found();
            };
            let Some(id) = parent[relationship]["id"].as_str() else {
                return not_found();
            };
            let found = snapshot.rows(reference).iter().find(|row| row["id"] == id);
            if request.method == Method::GET {
                return found.map_or_else(not_found, |value| {
                    json_response(StatusCode::OK, snapshot.materialize(value))
                });
            }
            if matches!(
                *request.method,
                Method::PUT | Method::PATCH | Method::DELETE
            ) {
                return unsupported(reference, operation(request.method), None);
            }
            method_error()
        }
        _ => not_found(),
    }
}

pub(crate) fn token_path(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["oauth2_tokens", ..] | ["services" | "oauth2", _, "oauth2_tokens", ..]
    )
}

pub(crate) fn token_key<'a>(parts: &[&'a str]) -> Option<std::borrow::Cow<'a, str>> {
    match parts {
        ["oauth2_tokens", key, ..] | ["services" | "oauth2", _, "oauth2_tokens", key] => {
            Some(decode(key))
        }
        _ => None,
    }
}

fn collection_path(collection: &str) -> String {
    format!("/{collection}")
}

fn collection_response<'a>(
    reload: &Reload,
    snapshot: &Snapshot,
    entity: Entity,
    rows: impl Iterator<Item = &'a Value>,
    parent: Option<(&str, &str)>,
    path: String,
    mut request: Request<'_>,
) -> Response<Vec<u8>> {
    if request.method == Method::POST {
        if let Some((field, id)) = parent {
            request.body[field] = json!({"id": id});
        }
        if let Err(errors) = validate(reload, entity.name, &request.body) {
            return schema_violation(errors);
        }
        return unsupported(entity.name, "create", None);
    }
    if request.method != Method::GET {
        return method_error();
    }
    let rows = rows.filter(|row| entity.name != "keyauth_credentials" || snapshot.is_live(row));
    let tag_filter = entity_schema(entity.name)
        .and_then(|schema| field(schema, "tags"))
        .is_some();
    let page = if entity.name == "targets" {
        page::targets(rows, request.query)
    } else if reload.is_postgres() {
        page::postgres_entities(rows, tag_filter && parent.is_none(), request.query)
    } else {
        page::entities(rows, entity.name, parent, tag_filter, request.query)
    };
    let page = match page {
        Ok(page) => page,
        Err(error) => return error.response(),
    };
    let mut suffix = String::new();
    if parent.is_none() {
        if let Some(tags) = request.query.get("tags") {
            suffix.push_str(&format!("&tags={}", page::escape(tags)));
        }
        if let Some(size) = request.query.get("size") {
            suffix.push_str(&format!("&size={size}"));
        }
    }
    let mut body = page.body(&path, &suffix);
    if entity.name == "certificates" {
        body["data"] = json!(
            page.data
                .iter()
                .map(|row| certificate(snapshot, row))
                .collect::<Vec<_>>()
        );
    } else if entity.name == "plugins"
        || entity.name == OAUTH2_TOKENS
        || entity.name == "keyauth_credentials"
    {
        body["data"] = json!(
            page.data
                .iter()
                .map(|row| snapshot.materialize(row))
                .collect::<Vec<_>>()
        );
    }
    json_response(StatusCode::OK, body)
}

fn single(
    reload: &Reload,
    snapshot: &Snapshot,
    entity: Entity,
    key: &str,
    row: Option<&Value>,
    mut req: Request<'_>,
    target: bool,
) -> Response<Vec<u8>> {
    let Some(key_field) = lookup_field(entity, key) else {
        return if matches!(
            *req.method,
            Method::GET | Method::DELETE | Method::PATCH | Method::PUT
        ) {
            json_response(
                StatusCode::BAD_REQUEST,
                json!({
                    "code": 1, "name": "invalid primary key", "fields": {"id": "expected a valid UUID"},
                    "message": "invalid primary key: '{id=\"expected a valid UUID\"}'",
                }),
            )
        } else {
            method_error()
        };
    };
    match *req.method {
        Method::GET => row
            .filter(|row| entity.name != "keyauth_credentials" || snapshot.is_live(row))
            .map_or_else(not_found, |row| {
                json_response(StatusCode::OK, snapshot.materialize(row))
            }),
        Method::PATCH | Method::PUT | Method::DELETE => {
            if row.is_none() && req.method != Method::PUT {
                if req.method == Method::DELETE {
                    return empty(StatusCode::NO_CONTENT);
                }
                let label = if key_field == "id" {
                    "primary key "
                } else {
                    ""
                };
                return json_response(
                    StatusCode::NOT_FOUND,
                    json!({
                        "code": 6, "name": "not found", "fields": {key_field: key},
                        "message": format!("could not find the entity with {label}'{{{key_field}={}}}'", json!(key)),
                    }),
                );
            }
            if req.method == Method::PUT && !target {
                req.body[key_field] = json!(key);
                if let Err(errors) = validate(reload, entity.name, &req.body) {
                    return schema_violation(errors);
                }
            }
            if req.method == Method::PATCH
                && let Some(row) = row
            {
                let mut merged = row.clone();
                if let Some(fields) = req.body.as_object() {
                    merged.as_object_mut().unwrap().extend(fields.clone());
                }
                if let Err(errors) = validate(reload, entity.name, &merged) {
                    return schema_violation(errors);
                }
            }
            let by = (key_field != "id").then_some(key_field);
            unsupported(entity.name, operation(req.method), by)
        }
        _ => method_error(),
    }
}

fn operation(method: &Method) -> &'static str {
    match *method {
        Method::DELETE => "remove",
        Method::PUT => "create or update",
        _ => "update",
    }
}

fn unsupported(entity: &str, operation: &str, field: Option<&str>) -> Response<Vec<u8>> {
    let by = field.map_or_else(String::new, |field| format!(" by '{field}'"));
    json_response(
        StatusCode::METHOD_NOT_ALLOWED,
        json!({
            "code": 12, "name": "operation unsupported",
            "message": format!("cannot {operation} '{entity}' entities{by} when not using a database"),
        }),
    )
}

pub(super) fn method_error() -> Response<Vec<u8>> {
    message(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed")
}

fn certificate(snapshot: &Snapshot, parent: &Value) -> Value {
    let mut parent = parent.clone();
    let mut names = snapshot
        .rows("snis")
        .iter()
        .filter(|sni| sni["certificate"]["id"] == parent["id"])
        .filter_map(|sni| sni["name"].as_str())
        .collect::<Vec<_>>();
    names.sort_unstable();
    parent["snis"] = json!(names);
    parent
}

pub(super) fn decode(segment: &str) -> std::borrow::Cow<'_, str> {
    percent_encoding::percent_decode_str(segment).decode_utf8_lossy()
}
