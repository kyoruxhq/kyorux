use std::collections::HashSet;

use openssl::{error::ErrorStack, pkey::PKey};
use serde_json::json;

use super::{Config, ConfigErrors, Entry, Fields, Index};

pub(super) fn normalize(
    config: &mut Config,
    sets: Vec<Entry>,
    mut keys: Vec<Entry>,
    now: i64,
    errors: &mut ConfigErrors,
) {
    let mut set_index = Index::default();
    for entry in sets {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let name = fields.string("name");
        let id = fields.id("key_sets", name.as_deref());
        set_index.insert(&mut fields, id, "name", name.as_deref());
        keys.extend(fields.children("keys", Some(("set", id))));
        if let Some(name) = &name {
            config.key_sets.insert(name.clone(), id);
        }
        config
            .admin_rows
            .entry("key_sets")
            .or_default()
            .push(json!({
                "id": id, "name": name, "tags": fields.tags(),
                "created_at": fields.created_at(now), "updated_at": fields.updated_at(now),
            }));
        fields.finish();
    }

    let mut key_index = Index::default();
    let mut cache_keys = HashSet::new();
    for entry in keys {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let set = fields.reference("set", &set_index, entry.parent);
        let name = fields.string("name");
        let kid = fields.required_string("kid");
        let id = fields.id("keys", name.as_deref());
        key_index.insert(&mut fields, id, "name", name.as_deref());
        let jwk = fields.string("jwk");
        let pem = fields.take("pem");
        if jwk.is_some() == pem.is_some() {
            fields.error("", "must supply exactly one of jwk and pem");
        }
        if let Some(jwk) = &jwk
            && !is_reference(jwk)
        {
            match serde_json::from_str::<serde_json::Value>(jwk) {
                Ok(value)
                    if value["kid"].as_str() == kid.as_deref() && value["kty"].is_string() => {}
                Ok(_) => fields.error("jwk", "invalid JWK or mismatched kid"),
                Err(_) => fields.error("jwk", "could not json decode jwk string"),
            }
        }
        let pem = pem.and_then(|pem| {
            let path = super::field_path(&fields.path, "pem");
            let mut fields = Fields::new(pem, path, fields.errors)?;
            let private = fields.string("private_key");
            let public = fields.string("public_key");
            if private.is_none() && public.is_none() {
                fields.error(
                    "",
                    "need to supply a PEM formatted public and/or private key.",
                );
            }
            if private.as_ref().is_some_and(|key| {
                !is_reference(key)
                    && PKey::private_key_from_pem_callback(key.as_bytes(), |_| {
                        Err(ErrorStack::get())
                    })
                    .is_err()
            }) {
                fields.error("private_key", "invalid PEM private key");
            }
            if public.as_ref().is_some_and(|key| {
                !is_reference(key) && PKey::public_key_from_pem(key.as_bytes()).is_err()
            }) {
                fields.error("public_key", "invalid PEM public key");
            }
            fields.finish();
            Some(json!({"private_key": private, "public_key": public}))
        });
        if let Some(kid) = &kid {
            if !cache_keys.insert((set, kid.clone())) {
                fields.error("kid", "duplicate key ID in this key set");
            }
            let private = pem.as_ref().and_then(|pem| pem["private_key"].as_str());
            if let Some(key) = jwk.as_deref().or(private) {
                config.keys.insert((set, kid.clone()), key.to_owned());
            }
        }
        config.admin_rows.entry("keys").or_default().push(json!({
            "id": id, "name": name, "kid": kid, "jwk": jwk, "pem": pem,
            "set": set.map(|id| json!({"id": id})), "tags": fields.tags(),
            "created_at": fields.created_at(now), "updated_at": fields.updated_at(now),
        }));
        fields.finish();
    }
}

fn is_reference(key: &str) -> bool {
    key.starts_with("{vault://") && key.ends_with('}')
}
