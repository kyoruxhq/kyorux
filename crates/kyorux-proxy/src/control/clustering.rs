use http::{Response, StatusCode};
use serde_json::{Map, Value, json};

use super::{json_response, message, page};
use crate::reload::Reload;

pub(super) async fn get(reload: &Reload, path: &str, query: &page::Query) -> Response<Vec<u8>> {
    let Some(peers) = reload.data_planes.get() else {
        return message(
            StatusCode::BAD_REQUEST,
            "this endpoint is only available when Kong is configured to run as Control Plane for the cluster",
        );
    };
    let Ok(rows) = peers.list().await else {
        return message(
            StatusCode::INTERNAL_SERVER_ERROR,
            "An unexpected error happened",
        );
    };
    if path == "/clustering/status" {
        let mut status = Map::new();
        for row in rows {
            let id = row["id"].as_str().expect("UUID");
            status.insert(
                id.to_owned(),
                json!({
                    "config_hash":row["config_hash"], "hostname":row["hostname"],
                    "ip":row["ip"], "last_seen":row["last_seen"]
                }),
            );
        }
        let mut response = json_response(StatusCode::OK, Value::Object(status));
        response
            .headers_mut()
            .insert("deprecation", http::HeaderValue::from_static("true"));
        return response;
    }
    match page::postgres_entities(rows.iter(), false, query) {
        Ok(page) => {
            let suffix = query
                .get("size")
                .map(|s| format!("&size={s}"))
                .unwrap_or_default();
            json_response(StatusCode::OK, page.body(path, &suffix))
        }
        Err(error) => error.response(),
    }
}
