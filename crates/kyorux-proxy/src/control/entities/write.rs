//! Resolve endpoints against the primary transaction's snapshot, never the
//! potentially older replica or the revision visible to proxy workers.
use super::*;
use crate::control::{arguments::Arguments, schema, snapshot::populate};
use serde_json::Map;

type Result<T> = std::result::Result<T, Box<Response<Vec<u8>>>>;

pub(crate) struct Change {
    pub name: &'static str,
    pub old: Option<Value>,
    pub new: Option<Value>,
}

impl Change {
    fn delete(name: &'static str, row: &Value) -> Self {
        Self {
            name,
            old: Some(row.clone()),
            new: None,
        }
    }

    pub fn row(&self) -> &Value {
        self.new
            .as_ref()
            .or(self.old.as_ref())
            .expect("mutation has a row")
    }

    // Only the compiled Admin schema can supply SQL column names.
    pub fn columns(&self) -> impl Iterator<Item = (&'static str, bool)> {
        fields(entity_schema(self.name).unwrap())
            .filter(|(key, _)| !(self.name == "certificates" && *key == "snis"))
            .map(|(key, spec)| (key, spec["type"] == "foreign"))
    }

    pub fn response(&self, snapshot: &Snapshot, method: &Method) -> Response<Vec<u8>> {
        let Some(row) = &self.new else {
            return empty(StatusCode::NO_CONTENT);
        };
        let row = snapshot
            .rows(self.name)
            .iter()
            .find(|r| r["id"] == row["id"])
            .unwrap_or(row);
        let value = if self.name == "certificates" {
            certificate(snapshot, row)
        } else {
            snapshot.materialize(row)
        };
        json_response(
            if method == Method::POST {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            },
            value,
        )
    }
}

fn violation(field: &str, error: impl Into<Value>) -> Box<Response<Vec<u8>>> {
    Box::new(schema_violation(Map::from_iter([(
        field.to_owned(),
        error.into(),
    )])))
}

fn compact(value: &Value) -> String {
    if let Some(fields) = value.as_object() {
        let mut keys = fields.keys().collect::<Vec<_>>();
        keys.sort();
        let pairs = keys
            .into_iter()
            .map(|k| format!("{k}={}", compact(&fields[k])))
            .collect::<Vec<_>>();
        format!("{{{}}}", pairs.join(","))
    } else {
        value.to_string()
    }
}

pub(crate) fn constraint(
    change: &Change,
    code: &str,
    constraint: &str,
    table: &str,
) -> Response<Vec<u8>> {
    let name = change.name;
    let row = change.row();
    let mut keys = json!({});
    let (status, number, title, detail) = match code {
        "23505" if constraint.ends_with("_pkey") || constraint.ends_with("_id_ws_id_unique") => {
            keys["id"] = row["id"].clone();
            (
                StatusCode::BAD_REQUEST,
                3,
                "primary key violation",
                format!("primary key violation on key '{}'", compact(&keys)),
            )
        }
        "23505" => {
            if constraint.contains("cache_key") || constraint == "keys_kid_set_id_key" {
                let names: &[&str] = match name {
                    "plugins" => &["consumer", "name", "route", "service"],
                    "acls" => &["consumer", "group"],
                    "targets" => &["target", "upstream"],
                    "keys" => &["kid", "set"],
                    _ => &[],
                };
                for &key in names {
                    keys[key] = row[key].clone();
                }
            } else {
                for (key, spec) in fields(entity_schema(name).unwrap()) {
                    if spec["unique"] == true
                        && (constraint.ends_with(&format!("_{key}_unique"))
                            || constraint.ends_with(&format!("_{key}_key")))
                    {
                        keys[key] = if name == OAUTH2_TOKENS
                            && matches!(key, "access_token" | "refresh_token")
                        {
                            json!("[redacted]")
                        } else {
                            row[key].clone()
                        };
                    }
                }
            }
            (
                StatusCode::CONFLICT,
                5,
                "unique constraint violation",
                format!("UNIQUE violation detected on '{}'", compact(&keys)),
            )
        }
        "23503" if change.new.is_none() => {
            keys["@referenced_by"] = json!(table);
            (
                StatusCode::BAD_REQUEST,
                4,
                "foreign key violation",
                format!("an existing '{table}' entity references this '{name}' entity"),
            )
        }
        "23503" => {
            for (field, spec) in fields(entity_schema(name).unwrap()) {
                if spec["type"] == "foreign" && constraint.ends_with(&format!("_{field}_id_fkey")) {
                    return foreign_error(field, spec["reference"].as_str().unwrap(), &row[field]);
                }
            }
            return internal();
        }
        _ => return internal(),
    };
    json_response(
        status,
        json!({"code":number,"name":title,"message":detail,"fields":keys}),
    )
}

pub(crate) fn internal() -> Response<Vec<u8>> {
    message(
        StatusCode::INTERNAL_SERVER_ERROR,
        "An unexpected error occurred",
    )
}

fn foreign_error(field: &str, reference: &str, value: &Value) -> Response<Vec<u8>> {
    json_response(
        StatusCode::BAD_REQUEST,
        json!({
            "code":4,"name":"foreign key violation","fields":{field:value},
            "message":format!("the foreign key '{}' does not reference an existing '{reference}' entity.",compact(value))
        }),
    )
}

pub(crate) fn plan(
    reload: &Reload,
    snapshot: &Snapshot,
    method: &Method,
    path: &str,
    mut arguments: Arguments,
    now: f64,
) -> Result<Vec<Change>> {
    let body = &mut arguments.value;
    let parts: Vec<_> = path
        .trim_start_matches('/')
        .split('/')
        .map(decode)
        .collect();
    let parts = parts.iter().map(|p| p.as_ref()).collect::<Vec<_>>();
    let top = parts
        .first()
        .and_then(|p| top_entity(p))
        .filter(|e| loaded(reload, *e))
        .map(|e| with_endpoint_key(reload, e))
        .ok_or_else(not_found)?;
    let mut entity = top;
    let mut key = parts.get(1).map(|p| p.to_string());
    let mut changes = Vec::new();
    if top.name == "certificates"
        && let Some(sni) = key.as_deref().filter(|k| !is_uuid(k))
    {
        let matched = snapshot.rows("snis").iter().find(|r| r["name"] == sni);
        if matched.is_none() && method != Method::PUT {
            return Err(message(StatusCode::NOT_FOUND, "SNI not found").into());
        }
        if method == Method::PUT && parts.len() == 2 {
            if let Some(name) = body["snis"].as_str() {
                body["snis"] = json!([name]);
            }
            if let Some(list) = body["snis"].as_array_mut()
                && !list.contains(&json!(sni))
            {
                list.push(json!(sni));
            }
        }
        key = Some(matched.map_or_else(
            || Uuid::new_v4().to_string(),
            |r| r["certificate"]["id"].as_str().unwrap().into(),
        ));
    }
    let mut old = key
        .as_deref()
        .and_then(|k| find(snapshot.rows(top.name).iter(), top, k));
    if matches!(
        parts.as_slice(),
        ["upstreams", _, "health"]
            | ["upstreams", _, "targets", "all"]
            | ["plugins", "enabled"]
            | ["plugins", "schema", _]
    ) {
        return Err(method_error().into());
    }
    if let [_, _, relationship, rest @ ..] = parts.as_slice() {
        let parent = old.ok_or_else(not_found)?;
        if rest.len() > 1 || (top.name == "snis" && *relationship == "certificate") {
            return Err(not_found().into());
        }
        if let Some(child) = super::entity(relationship)
            .map(|e| with_endpoint_key(reload, e))
            .filter(|child| loaded(reload, *child) && child.nested == *relationship)
            && let Some(field) = foreign_field(child, top)
        {
            entity = child;
            key = rest.first().map(|k| k.to_string());
            if (method == Method::POST) != key.is_none() {
                return Err(method_error().into());
            }
            old = key.as_deref().and_then(|k| {
                find(
                    snapshot
                        .rows(child.name)
                        .iter()
                        .filter(|row| row[field]["id"] == parent["id"]),
                    child,
                    k,
                )
            });
            if key.is_some() && old.is_none() && (method != Method::PUT || child.name == "targets")
            {
                return Err(not_found().into());
            }
            if method == Method::PUT && child.name != "targets" && old.is_none() {
                old = key
                    .as_deref()
                    .and_then(|k| find(snapshot.rows(child.name).iter(), child, k));
            }
            if (child.name != "targets" || key.is_none())
                && (method != Method::PATCH || body.get(field).is_none())
            {
                body[field] = json!({"id":parent["id"]});
            }
        } else if rest.is_empty()
            && let Some(spec) = entity_schema(top.name)
                .and_then(|s| field(s, relationship))
                .filter(|s| s["type"] == "foreign")
        {
            let name = spec["reference"].as_str().unwrap();
            let alias = match name {
                "key_sets" => "key-sets",
                "oauth2_credentials" => "oauth2",
                name => name,
            };
            entity = super::entity(alias).ok_or_else(not_found)?;
            key = parent[relationship]["id"].as_str().map(str::to_owned);
            if key.is_none() {
                if method != Method::PUT {
                    return Err(not_found().into());
                }
                let id = Uuid::new_v4().to_string();
                let mut new = parent.clone();
                new[relationship] = json!({"id":id});
                new["updated_at"] = json!(now as i64);
                changes.push(Change {
                    name: top.name,
                    old: Some(parent.clone()),
                    new: Some(new),
                });
                key = Some(id);
            }
            if method == Method::DELETE {
                return Err(method_error().into());
            }
            old = key
                .as_deref()
                .and_then(|k| find(snapshot.rows(name).iter(), entity, k));
        } else {
            return Err(not_found().into());
        }
    }
    let name = entity.name;
    if !crate::postgres::supported(name) {
        return Err(message(
            StatusCode::BAD_REQUEST,
            &format!("unsupported entity: {name}"),
        )
        .into());
    }
    if (method == Method::POST) != key.is_none() {
        return Err(method_error().into());
    }
    let patch = method == Method::PATCH || (method == Method::PUT && name == "targets");
    if let Some(key) = key.as_deref() {
        let Some(field) = lookup_field(entity, key) else {
            if method == Method::DELETE {
                return Err(internal().into());
            }
            return Err(json_response(StatusCode::BAD_REQUEST,json!({"code":1,"name":"invalid primary key","fields":{"id":"expected a valid UUID"},"message":"invalid primary key: '{id=\"expected a valid UUID\"}'"})).into());
        };
        if patch && old.is_none() {
            if name == "plugins" && body.get("name").is_none() {
                return Err(not_found().into());
            }
            let label = if field == "id" { "primary key " } else { "" };
            let key = if name == OAUTH2_TOKENS && field == "access_token" {
                "[redacted]"
            } else {
                key
            };
            return Err(json_response(StatusCode::NOT_FOUND,json!({"code":6,"name":"not found","fields":{field:key},
                "message":format!("could not find the entity with {label}'{{{field}={}}}'",json!(key))})).into());
        }
        if method == Method::PUT && !patch {
            body[field] = json!(key);
        }
    }
    if method == Method::DELETE {
        let Some(row) = old else {
            return Err(empty(StatusCode::NO_CONTENT).into());
        };
        if name == "certificates" {
            changes.extend(
                snapshot
                    .rows("snis")
                    .iter()
                    .filter(|s| s["certificate"]["id"] == row["id"])
                    .map(|s| Change::delete("snis", s)),
            );
        }
        if name == "ca_certificates"
            && let Some((entity, reference)) = ca_references(snapshot, &row["id"]).next()
        {
            let id = row["id"].as_str().unwrap();
            let referring_id = reference["id"].as_str().unwrap();
            return Err(json_response(StatusCode::BAD_REQUEST, json!({
                "code": 19, "name": "referenced by others",
                "message": format!("ca certificate {id} is still referenced by {entity} (id = {referring_id})")
            })).into());
        }
        changes.push(Change::delete(name, row));
        return Ok(changes);
    }
    let row = prepare(reload, snapshot, name, arguments, old, patch, now)?;
    let mut result = vec![Change {
        name,
        old: old.cloned(),
        new: Some(row.clone()),
    }];
    result.extend(changes);
    if name == "certificates"
        && let Some(list) = row["snis"].as_array()
    {
        let mut names = std::collections::BTreeSet::new();
        for item in list {
            let name = item
                .as_str()
                .ok_or_else(|| violation("snis", "expected a string"))?;
            if !names.insert(name) {
                return Err(violation("snis", format!("{name} is duplicated")));
            }
        }
        for name in names {
            if let Some(sni) = snapshot.rows("snis").iter().find(|s| s["name"] == name)
                && (method == Method::POST || sni["certificate"]["id"] != row["id"])
            {
                let id = sni["certificate"]["id"].as_str().unwrap();
                return Err(violation(
                    "snis",
                    format!("{name} already associated with existing certificate '{id}'"),
                ));
            }
        }
        let current = certificate(snapshot, &row);
        for sni in snapshot
            .rows("snis")
            .iter()
            .filter(|s| s["certificate"]["id"] == row["id"] && !list.contains(&s["name"]))
        {
            result.push(Change::delete("snis", sni));
        }
        for item in list
            .iter()
            .filter(|s| !current["snis"].as_array().unwrap().contains(s))
        {
            let sni = json!({
                "name":item,"certificate":{"id":row["id"]},"id":Uuid::new_v4(),
                "created_at":now as i64,"updated_at":now as i64,
            });
            validate(reload, "snis", &sni).map_err(schema_violation)?;
            result.push(Change {
                name: "snis",
                old: None,
                new: Some(sni),
            });
        }
    }
    Ok(result)
}

pub(crate) fn ca_references<'a>(
    snapshot: &'a Snapshot,
    id: &'a Value,
) -> impl Iterator<Item = (&'static str, &'a Value)> + 'a {
    ["services", "plugins"].into_iter().flat_map(move |entity| {
        snapshot.rows(entity).iter().filter_map(move |row| {
            let ids = ca_ids(entity, row);
            ids.is_some_and(|ids| ids.contains(id))
                .then_some((entity, row))
        })
    })
}

pub(crate) fn ca_ids<'a>(entity: &str, row: &'a Value) -> Option<&'a Vec<Value>> {
    if entity == "plugins" {
        row["config"]["ca_certificates"].as_array()
    } else {
        row["ca_certificates"].as_array()
    }
}

fn merge(current: &mut Value, update: Value, schema: &Value, sub: Option<&Value>) {
    let existing = current.as_object_mut().expect("entity record");
    let Value::Object(update) = update else {
        unreachable!("entity update record")
    };
    for (name, value) in update {
        let spec = sub
            .and_then(|s| field(s, &name))
            .or_else(|| field(schema, &name));
        if let Some(spec) = spec
            && spec["type"] == "record"
            && spec["abstract"] != true
            && value.is_object()
            && let Some(previous) = existing.get_mut(&name).filter(|v| v.is_object())
        {
            merge(previous, value, spec, None);
        } else {
            existing.insert(name, value);
        }
    }
}

fn references(snapshot: &Snapshot, schema: &Value, row: &mut Value) -> Result<()> {
    for (field, spec) in fields(schema).filter(|(_, s)| s["type"] == "foreign") {
        let value = &row[field];
        if value.is_null() {
            continue;
        }
        let reference = spec["reference"].as_str().unwrap();
        let rows = snapshot.rows(reference);
        if let Some(id) = value["id"].as_str() {
            if is_uuid(id) {
                let Some(found) = rows.iter().find(|row| {
                    row["id"]
                        .as_str()
                        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(id))
                }) else {
                    return Err(foreign_error(field, reference, &json!({"id":id})).into());
                };
                row[field] = json!({"id": found["id"]});
            }
        } else if let Some((key, v)) = value.as_object().and_then(|m| {
            m.iter().find(|(k, _)| {
                entity_schema(reference)
                    .and_then(|s| super::field(s, k))
                    .is_some_and(|s| s["unique"] == true)
            })
        }) {
            let Some(found) = rows.iter().find(|r| r[key] == *v) else {
                let detail = format!(
                    "the foreign key cannot be resolved with '{}' for an existing '{reference}' entity",
                    compact(value)
                );
                return Err(json_response(StatusCode::BAD_REQUEST,json!({"code":13,"name":"foreign keys unresolved",
                    "message":format!("foreign key unresolved ({field}.{key}: {detail})"),"fields":{field:{key:detail}}})).into());
            };
            row[field] = json!({"id":found["id"]});
        } else if value.get("id").is_none() {
            return Err(violation(field, json!({"id":"missing primary key"})));
        }
    }
    Ok(())
}

fn plugin_protocols(snapshot: &Snapshot, row: &Value) -> Result<()> {
    let Some(protocols) = row["protocols"].as_array() else {
        return Ok(());
    };
    let route = !row["route"].is_null();
    if !route && row["service"].is_null() {
        return Ok(());
    }
    let mut routes = snapshot
        .rows("routes")
        .iter()
        .filter(|r| {
            if route {
                r["id"] == row["route"]["id"]
            } else {
                r["service"] == row["service"]
            }
        })
        .peekable();
    if routes.peek().is_some()
        && !routes.any(|r| {
            r["protocols"]
                .as_array()
                .is_some_and(|ps| ps.iter().any(|p| protocols.contains(p)))
        })
    {
        return Err(violation(
            "protocols",
            if route {
                "must match the associated route's protocols"
            } else {
                "must match the protocols of at least one route pointing to this Plugin's service"
            },
        ));
    }
    Ok(())
}

fn prepare(
    reload: &Reload,
    snapshot: &Snapshot,
    name: &str,
    Arguments {
        value: mut body,
        form,
    }: Arguments,
    old: Option<&Value>,
    patch: bool,
    now: f64,
) -> Result<Value> {
    let schema = schema::visible_entity_schema(name, reload.router_flavor()).unwrap();
    let plugin_name = body["name"]
        .as_str()
        .or_else(|| old.and_then(|row| row["name"].as_str()));
    let (revision, folder) = reload.revision_and_folder();
    let folder_plugin = name == "plugins" && plugin_name.is_some_and(|n| folder.contains(n));
    let sub = match (name, plugin_name) {
        ("plugins", Some(n)) => schema::node_plugin_schema(reload, n, &folder),
        ("vaults", Some(n)) => schema::vault_schema(n),
        _ => None,
    };
    if form {
        form_arguments(&mut body, schema, sub, name);
    }
    let password = body.get("password").is_some();
    let hash_secret = body.get("hash_secret").is_some();
    let secret = body.get("client_secret").is_some();
    if name == "oauth2_credentials" && patch && hash_secret != secret {
        return Err(violation(
            "@entity",
            json!(["all or none of these fields must be set: 'hash_secret', 'client_secret'"]),
        ));
    }
    if name == "certificates" {
        match body.get("snis") {
            Some(Value::String(sni)) => body["snis"] = json!([sni]),
            Some(Value::Null) => body["snis"] = json!([]),
            None if !patch => body["snis"] = json!([]),
            _ => {}
        }
    }
    if name == "services"
        && let Some(url) = body.as_object_mut().unwrap().remove("url")
    {
        apply_service_url(&mut body, url)?;
    }
    let check_protocols = !patch
        || ["protocols", "service", "route"]
            .iter()
            .any(|key| body.get(key).is_some());
    let has_ttl = matches!(name, "keyauth_credentials" | OAUTH2_TOKENS);
    let ttl = has_ttl
        .then(|| body.as_object_mut().unwrap().remove("ttl"))
        .flatten();
    references(snapshot, schema, &mut body)?;
    let mut row = if patch {
        old.cloned().unwrap()
    } else {
        json!({})
    };
    merge(&mut row, body, schema, sub);
    if let Some(old) = old {
        row["id"] = old["id"].clone();
    }
    if has_ttl {
        row.as_object_mut().unwrap().remove("ttl");
    }
    let ts = if name == "targets" {
        json!((now * 1000.).floor() / 1000.)
    } else {
        json!(now as i64)
    };
    if row.get("id").is_none() {
        row["id"] = json!(Uuid::new_v4());
    }
    if row["created_at"].is_null() {
        row["created_at"] = ts.clone();
    }
    if field(schema, "updated_at").is_some() {
        row["updated_at"] = ts;
    }
    if name == "targets"
        && let Some(target) = row["target"].as_str()
    {
        let Some((host, port)) = kyorux_config::target_address(target) else {
            let detail = if patch {
                format!("Invalid target ('{target}'); not a valid hostname or ip address")
            } else {
                "Invalid target; not a valid hostname or ip address".to_owned()
            };
            return Err(violation("target", detail));
        };
        row["target"] = json!(format!("{host}:{port}"));
    }
    if let Err(mut errors) =
        schema::validate_with_revision(reload, &folder, revision.as_deref(), name, &row)
    {
        if errors.get("path").unwrap_or(&Value::Null)
            == "expected an RFC 3986 path without empty segments"
            && name == "services"
        {
            let detail = match row["path"].as_str() {
                Some(path) if path.contains("//") => "must not have empty segments",
                _ => "should start with: /",
            };
            errors.insert("path".into(), json!(detail));
        }
        if errors
            .get("name")
            .unwrap_or(&Value::Null)
            .as_str()
            .is_some_and(|s| s.starts_with("ASCII characters"))
        {
            errors.insert("name".into(),json!(format!("invalid value '{}': the only accepted ascii characters are alphanumerics or ., -, _, and ~",row["name"].as_str().unwrap_or_default())));
        }
        if let Some(items) = errors.get_mut("tags").and_then(Value::as_array_mut) {
            for (i, item) in items.iter_mut().enumerate() {
                if let Some(tag) = row["tags"][i].as_str()
                    && !item.is_null()
                {
                    *item = json!(format!(
                        "invalid tag '{tag}': expected printable ascii (except `,` and `/`) or valid utf-8 sequences"
                    ));
                }
            }
        }
        return Err(schema_violation(errors).into());
    }
    if row["id"].is_null() {
        return Err(json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "code":3, "name":"primary key violation", "fields":{"id":null},
                "message":"primary key violation on key '{id=\"userdata: NULL\"}'",
            }),
        )
        .into());
    }
    if name == "plugins" && check_protocols {
        plugin_protocols(snapshot, &row)?;
    }
    for (key, spec) in fields(schema) {
        let spec = sub.and_then(|s| field(s, key)).unwrap_or(spec);
        let value = if spec["auto"] == true && spec["type"] == "string" && row.get(key).is_none() {
            random_string()?
        } else if key == "config" && folder_plugin {
            kyorux_pdk::schema::descriptor::populate_plugin_config(row.get(key), spec)
        } else {
            populate(row.get(key), spec)
        };
        row[key] = value;
    }
    if has_ttl {
        let ttl_base = if patch {
            now.floor()
        } else {
            row["created_at"].as_f64().unwrap()
        };
        row["ttl"] = expiration(ttl, old.filter(|_| patch), ttl_base)?;
    }
    match name {
        "keyauth_credentials" => {
            if let Some(encryption) = &reload.settings.key_auth_encryption
                && let Some(key) = row["key"].as_str()
            {
                row["key"] = json!(encryption.storage_value(key).map_err(|_| internal())?);
            }
        }
        "basicauth_credentials" if password => {
            row["password"] = json!(kyorux_config::BasicAuthCredential::hash_password(
                row["consumer"]["id"].as_str().unwrap(),
                row["password"].as_str().unwrap().as_bytes()
            ));
        }
        "oauth2_credentials" if row["hash_secret"] == true && (!patch || hash_secret) => {
            row["client_secret"] = json!(
                kyorux_config::hash_oauth2_secret(
                    row["client_secret"].as_str().ok_or_else(internal)?
                )
                .map_err(|_| internal())?
            );
        }
        "ca_certificates" => {
            let cert = openssl::x509::X509::from_pem(row["cert"].as_str().unwrap().as_bytes())
                .map_err(|_| violation("cert", "invalid certificate"))?;
            let digest = cert
                .digest(openssl::hash::MessageDigest::sha256())
                .map_err(|_| internal())?;
            row["cert_digest"] = json!(
                digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        }
        "plugins" if matches!(row["name"].as_str(), Some("pre-function" | "post-function")) => {
            if let Some(functions) = row["config"]
                .as_object_mut()
                .and_then(|m| m.remove("functions"))
                .filter(|v| !v.is_null())
            {
                row["config"]["access"] = functions;
            }
        }
        _ => {}
    }
    Ok(row)
}

fn apply_service_url(row: &mut Value, input: Value) -> Result<()> {
    let url = match &input {
        Value::Null => "userdata: NULL",
        Value::String(url) => url,
        _ => return Err(violation("url", "expected a string")),
    };
    if url.is_empty() {
        return Err(violation("url", "length must be at least 1"));
    }
    // LuaSocket extracts the authority before stripping query and path
    // parameters. Preserve the components so the Service schema validates
    // each field, including unsupported schemes and malformed ports.
    let url = url.split('#').next().unwrap();
    let (scheme, rest) = url
        .split_once(':')
        .filter(|(scheme, _)| {
            scheme
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        })
        .map_or((None, url), |(scheme, rest)| (Some(scheme), rest));
    let (authority, path) = rest.strip_prefix("//").map_or((None, rest), |rest| {
        let index = rest.find('/').unwrap_or(rest.len());
        (Some(&rest[..index]), &rest[index..])
    });
    let path = path
        .split(['?', ';'])
        .next()
        .filter(|path| !path.is_empty());
    let (host, port) = authority.map_or((None, None), |authority| {
        let authority = authority
            .split_once('@')
            .map_or(authority, |(_, host)| host);
        let (host, port) = authority
            .rsplit_once(':')
            .filter(|(_, port)| !port.contains(']'))
            .map_or((authority, None), |(host, port)| (host, Some(port)));
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        ((!host.is_empty()).then_some(host), port)
    });
    let numeric_port = port
        .and_then(|port| port.trim().parse::<f64>().ok())
        .and_then(serde_json::Number::from_f64);
    let protocol = scheme.unwrap_or(
        if numeric_port.as_ref().and_then(serde_json::Number::as_f64) == Some(443.0) {
            "https"
        } else {
            "http"
        },
    );
    row["protocol"] = json!(protocol);
    row["host"] = json!(host);
    row["port"] = numeric_port
        .map(Value::Number)
        .or_else(|| port.map(|port| json!(port)))
        .unwrap_or_else(|| json!(if protocol == "https" { 443 } else { 80 }));
    row["path"] = json!(path);
    Ok(())
}
fn expiration(value: Option<Value>, old: Option<&Value>, ttl_base: f64) -> Result<Value> {
    let Some(value) = value else {
        return Ok(old.map_or(Value::Null, |row| row["ttl"].clone()));
    };
    let Some(seconds) = value.as_f64() else {
        return Err(internal().into());
    };
    if seconds.fract() != 0.0 || !(0.0..=100_000_000.0).contains(&seconds) {
        let msg = "must be an integer between 0 and 100000000";
        return Err(json_response(StatusCode::BAD_REQUEST,json!({"code":11,"name":"invalid options","message":format!("invalid option (ttl: {msg})"),"options":{"ttl":msg}})).into());
    }
    Ok(if seconds > 0.0 {
        json!(ttl_base + seconds)
    } else {
        Value::Null
    })
}

fn form_arguments(body: &mut Value, schema: &Value, sub: Option<&Value>, entity: &str) {
    for (name, value) in body.as_object_mut().unwrap() {
        if matches!(entity, "keyauth_credentials" | OAUTH2_TOKENS) && name == "ttl" {
            infer_form(value, &json!({"type": "integer"}));
        } else if let Some(spec) = sub
            .and_then(|s| field(s, name))
            .or_else(|| field(schema, name))
        {
            infer_form(value, spec);
        }
    }
}

fn infer_form(value: &mut Value, spec: &Value) {
    let kind = spec["type"].as_str().unwrap_or_default();
    if value == "" {
        *value = Value::Null;
        return;
    }
    match kind {
        "array" | "set" if !value.is_null() => {
            let mut items = match value.take() {
                Value::Array(items) => items,
                Value::Object(record) if record.keys().all(|key| key.parse::<usize>().is_ok()) => {
                    let mut indexed = record.into_iter().collect::<Vec<_>>();
                    indexed.sort_unstable_by_key(|(key, _)| key.parse::<usize>().unwrap());
                    indexed.into_iter().map(|(_, item)| item).collect()
                }
                item => vec![item],
            };
            for item in &mut items {
                infer_form(item, &spec["elements"]);
            }
            *value = Value::Array(items);
        }
        "record" | "foreign" | "map" => {
            if let Some(object) = value.as_object_mut() {
                for (key, child) in object {
                    let child_spec = match kind {
                        "foreign" => spec["reference"]
                            .as_str()
                            .and_then(entity_schema)
                            .and_then(|s| field(s, key)),
                        "map" => spec.get("values"),
                        _ => field(spec, key),
                    };
                    if let Some(child_spec) = child_spec {
                        infer_form(child, child_spec);
                    }
                }
            }
        }
        "integer" | "number" => {
            if let Some(number) = value
                .as_str()
                .and_then(|text| text.trim().parse::<i64>().ok())
            {
                *value = json!(number);
            } else if let Some(number) = value
                .as_str()
                .and_then(|text| text.trim().parse::<f64>().ok())
                && let Some(number) = serde_json::Number::from_f64(number)
            {
                *value = Value::Number(number);
            }
        }
        "boolean" if value == "true" || value == "false" => *value = json!(value == "true"),
        _ => {}
    }
}

fn random_string() -> Result<Value> {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut s = String::new();
    while s.len() < 32 {
        let mut buf = [0; 32];
        openssl::rand::rand_bytes(&mut buf).map_err(|_| internal())?;
        s.extend(
            buf.into_iter()
                .filter(|v| *v < 248)
                .map(|v| CHARS[v as usize % 62] as char)
                .take(32 - s.len()),
        );
    }
    Ok(json!(s))
}
