use std::collections::BTreeMap;

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use http::{Response, StatusCode};
use serde_json::{Value, json};

use super::{json_response, message};

const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);
pub(super) const WORKSPACE: &str = "0dc6f45b-8f8d-40d2-a504-473544ee190b";

pub(super) type Query = BTreeMap<String, String>;

pub(super) fn query(raw: Option<&str>) -> Query {
    let mut query = Query::new();
    for (name, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        query
            .entry(name.into_owned())
            .or_insert_with(|| value.into_owned());
    }
    query
}

pub(super) fn escape(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, &URI_COMPONENT).to_string()
}

const URI_COMPONENT: percent_encoding::AsciiSet = percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub(super) enum PageError {
    Size(&'static str),
    Offset {
        offset: String,
        detail: &'static str,
    },
    Tags(&'static str),
    Unexpected,
}

impl PageError {
    pub(super) fn response(self) -> Response<Vec<u8>> {
        let body = match self {
            Self::Size(message) => json!({"code": 9, "name": "invalid size", "message": message}),
            Self::Offset { offset, detail } => json!({"code": 7, "name": "invalid offset",
                "message": format!("'{offset}' is not a valid offset: {detail}")}),
            Self::Tags(message) => json!({"code": 11, "name": "invalid options",
                "message": format!("invalid option (tags: {message})"), "options": {"tags": message}}),
            Self::Unexpected => {
                return message(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "An unexpected error occurred",
                );
            }
        };
        json_response(StatusCode::BAD_REQUEST, body)
    }
}

pub(super) fn size(query: &Query) -> Result<Option<f64>, PageError> {
    query
        .get("size")
        .map(|size| {
            size.trim()
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite())
                .ok_or(PageError::Size("size must be a number"))
        })
        .transpose()
}

struct Tags<'a> {
    values: Vec<&'a str>,
    any: bool,
}

impl<'a> Tags<'a> {
    fn parse(raw: &'a str) -> Result<Self, PageError> {
        if raw.is_empty() {
            return Err(PageError::Tags("cannot be null"));
        }
        let any = raw.contains('/');
        let separator = if any { '/' } else { ',' };
        let values = raw
            .strip_suffix(separator)
            .unwrap_or(raw)
            .split(separator)
            .collect::<Vec<_>>();
        if values.iter().any(|tag| {
            tag.is_empty()
                || tag
                    .bytes()
                    .any(|b| b.is_ascii_control() || matches!(b, b'/' | b','))
        }) {
            return Err(PageError::Tags("invalid filter syntax"));
        }
        if values.len() + usize::from(raw.ends_with(separator)) > 5 {
            return Err(PageError::Tags("cannot query more than 5 tags"));
        }
        Ok(Self { values, any })
    }

    fn matches(&self, row: &Value) -> Result<bool, PageError> {
        // The off strategy walks tags after paging. Its ipairs call fails
        // when a selected row's tag set is ngx.null.
        let tags = row["tags"].as_array().ok_or(PageError::Unexpected)?;
        let mut matches = self
            .values
            .iter()
            .map(|tag| tags.iter().any(|item| item == *tag));
        Ok(if self.any {
            matches.any(|matched| matched)
        } else {
            matches.all(|matched| matched)
        })
    }
}

pub(super) struct Page<'a> {
    pub(super) data: Vec<&'a Value>,
    pub(super) offset: Option<String>,
}

impl Page<'_> {
    pub(super) fn body(&self, path: &str, suffix: &str) -> Value {
        let next = self
            .offset
            .as_deref()
            .map(|offset| format!("{path}?offset={}{suffix}", escape(offset)));
        let mut body = json!({"data": self.data, "next": next});
        if let Some(offset) = &self.offset {
            body["offset"] = json!(offset);
        }
        body
    }
}

fn checked_size(query: &Query) -> Result<usize, PageError> {
    let size = size(query)?.unwrap_or(100.0);
    if size.fract() != 0.0 || !(1.0..=1000.0).contains(&size) {
        return Err(PageError::Size(
            "size must be an integer between 1 and 1000",
        ));
    }
    Ok(size as usize)
}

pub(super) fn entities<'a>(
    rows: impl Iterator<Item = &'a Value>,
    entity: &str,
    parent: Option<(&str, &str)>,
    tag_filter: bool,
    query: &Query,
) -> Result<Page<'a>, PageError> {
    let tags = tag_filter
        .then(|| query.get("tags"))
        .flatten()
        .map(|tags| Tags::parse(tags))
        .transpose()?;
    let size = checked_size(query)?;
    let prefix = match parent {
        Some((field, id)) => format!("{entity}|{WORKSPACE}|{field}|{id}|"),
        None if tags.is_some() => format!("{entity}|*|*|"),
        None => format!("{entity}|{WORKSPACE}|*|"),
    };
    let offset = query.get("offset").map(String::as_str);
    // The off strategy passes foreign collection offsets straight to LMDB,
    // even though it emits those offsets in base64.
    let decoded;
    let offset = if parent.is_some() {
        if offset == Some("") {
            return Err(PageError::Unexpected);
        }
        offset.map(str::as_bytes)
    } else {
        decoded = decode_offset(offset)?;
        decoded.as_deref()
    };
    let mut page = scan(rows, &prefix, size, offset);
    if let Some(tags) = tags
        && parent.is_none()
    {
        let mut filtered = Vec::new();
        for row in page.data {
            if tags.matches(row)? {
                filtered.push(row);
            }
        }
        page.data = filtered;
    }
    Ok(page)
}

fn decode_offset(offset: Option<&str>) -> Result<Option<Vec<u8>>, PageError> {
    offset
        .map(|offset| {
            BASE64.decode(offset).map_err(|_| PageError::Offset {
                offset: offset.to_owned(),
                detail: "bad base64 encoding",
            })
        })
        .transpose()
}

// PostgreSQL uses a JSON array of primary-key values for both top-level and
// foreign collections. The off strategy uses LMDB seek keys instead.
fn postgres_offset(query: &Query) -> Result<Option<Vec<Value>>, PageError> {
    let Some(offset) = query.get("offset") else {
        return Ok(None);
    };
    let invalid = |detail| PageError::Offset {
        offset: offset.clone(),
        detail,
    };
    let decoded = BASE64
        .decode(offset)
        .map_err(|_| invalid("bad base64 encoding"))?;
    let keys: Vec<Value> =
        serde_json::from_slice(&decoded).map_err(|_| invalid("bad json encoding"))?;
    if keys
        .first()
        .and_then(Value::as_str)
        .is_none_or(|id| uuid::Uuid::parse_str(id).is_err())
    {
        return Err(invalid("bad primary key"));
    }
    Ok(Some(keys))
}

fn postgres_token(keys: Value) -> String {
    BASE64.encode(keys.to_string())
}

pub(super) fn postgres_entities<'a>(
    rows: impl Iterator<Item = &'a Value>,
    tag_filter: bool,
    query: &Query,
) -> Result<Page<'a>, PageError> {
    let tags = tag_filter
        .then(|| query.get("tags"))
        .flatten()
        .map(|tags| Tags::parse(tags))
        .transpose()?;
    let size = checked_size(query)?;
    let cursor = postgres_offset(query)?;
    let id = cursor.as_ref().and_then(|keys| keys[0].as_str());
    let mut data: Vec<_> = rows
        .filter(|row| row["id"].as_str() > id)
        .filter(|row| {
            tags.as_ref()
                .is_none_or(|tags| tags.matches(row).unwrap_or(false))
        })
        .take(size + 1)
        .collect();
    let offset = (data.len() > size).then(|| {
        data.pop();
        postgres_token(json!([data[size - 1]["id"]]))
    });
    Ok(Page { data, offset })
}

pub(super) fn postgres_tags(
    snapshot: &super::Snapshot,
    tag: Option<&str>,
    path: &str,
    query: &Query,
) -> Result<Value, PageError> {
    let size = checked_size(query)?;
    let cursor = postgres_offset(query)?;
    let id = cursor.as_ref().and_then(|keys| keys[0].as_str());
    let index = cursor
        .as_ref()
        .and_then(|keys| keys.get(1))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut matches = Vec::new();
    for (entity, row) in snapshot.tagged_rows() {
        let Some(row_id) = row["id"].as_str() else {
            continue;
        };
        let Some(tags) = row["tags"].as_array() else {
            continue;
        };
        for (i, name) in tags.iter().enumerate() {
            let ordinal = (i + 1) as u64;
            let eligible = if let Some(tag) = tag {
                name == tag && Some(row_id) > id
            } else {
                (Some(row_id), ordinal) > (id, index)
            };
            if eligible {
                matches.push((row_id, ordinal, entity, name));
            }
        }
    }
    matches.sort_unstable_by_key(|&(id, ordinal, ..)| (id, ordinal));
    let next = (matches.len() > size).then(|| {
        let (id, ordinal, ..) = matches[size - 1];
        postgres_token(if tag.is_some() {
            json!([id])
        } else {
            json!([id, ordinal])
        })
    });
    let data: Vec<_> = matches
        .into_iter()
        .take(size)
        .map(|(id, _, entity, name)| {
            let entity = if entity == "vaults" {
                "sm_vaults"
            } else {
                entity
            };
            json!({"entity_id": id, "entity_name": entity, "tag": name})
        })
        .collect();
    let mut body = json!({"data": data, "next": null});
    if let Some(offset) = next {
        let size = tag
            .is_none()
            .then(|| query.get("size"))
            .flatten()
            .map(|size| format!("&size={size}"))
            .unwrap_or_default();
        body["next"] = json!(format!("{path}?offset={}{size}", escape(&offset)));
        body["offset"] = json!(offset);
    }
    Ok(body)
}

fn scan<'a>(
    rows: impl Iterator<Item = &'a Value>,
    prefix: &str,
    size: usize,
    offset: Option<&[u8]>,
) -> Page<'a> {
    let mut last_key = None;
    let data: Vec<_> = rows
        .filter_map(|row| {
            let key = format!("{prefix}{}", row["id"].as_str()?);
            if offset.is_some_and(|offset| {
                !offset.starts_with(prefix.as_bytes()) || key.as_bytes() < offset
            }) {
                return None;
            }
            last_key = Some(key);
            Some(row)
        })
        .take(size)
        .collect();
    let offset = (data.len() == size).then(|| {
        let mut key = last_key.expect("full page has a last key");
        key.push('\0');
        BASE64.encode(key)
    });
    Page { data, offset }
}

pub(super) fn tag_index(
    snapshot: &super::Snapshot,
    tag: Option<&str>,
    path: &str,
    query: &Query,
) -> Result<Value, PageError> {
    let bad_offset = |offset: &str| PageError::Offset {
        offset: offset.to_owned(),
        detail: "bad offset string",
    };
    let mut schemas = super::schema::entities().peekable();
    let size = checked_size(query)?;
    let (entity, offset) = if let Some(raw) = query.get("offset") {
        let (schema, offset) = raw.split_once('|').ok_or_else(|| bad_offset(raw))?;
        schemas
            .by_ref()
            .find(|name| *name == schema)
            .ok_or_else(|| bad_offset(raw))?;
        if offset == "nil" {
            (schemas.next(), None)
        } else {
            (Some(schema), Some(offset))
        }
    } else {
        (schemas.next(), None)
    };
    let Some(entity) = entity else {
        return Ok(json!({"data": [], "next": null}));
    };
    let offset = decode_offset(offset)?;
    let page = scan(
        snapshot.rows(entity).iter(),
        &format!("{entity}|*|*|"),
        size,
        offset.as_deref(),
    );
    let mut tags = Vec::new();
    for row in page.data {
        for name in row
            .get("tags")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if tag.is_none_or(|tag| name == tag) {
                tags.push(json!({"tag": name, "entity_name": entity, "entity_id": row["id"]}));
            }
        }
    }
    let continuation = page
        .offset
        .map(|offset| format!("{entity}|{offset}"))
        .or_else(|| schemas.peek().map(|_| format!("{entity}|nil")));
    let next = continuation.as_deref().map(|offset| {
        format!(
            "{path}?offset={}{}",
            escape(offset),
            if tag.is_none() {
                query
                    .get("size")
                    .map(|size| format!("&size={size}"))
                    .unwrap_or_default()
            } else {
                String::new()
            }
        )
    });
    let mut body = json!({"data": tags, "next": next});
    if let Some(offset) = continuation {
        body["offset"] = json!(offset);
    }
    Ok(body)
}

pub(super) fn targets<'a>(
    rows: impl Iterator<Item = &'a Value>,
    query: &Query,
) -> Result<Page<'a>, PageError> {
    let mut rows: Vec<_> = rows.collect();
    rows.sort_unstable_by(|a, b| {
        b["created_at"]
            .as_f64()
            .unwrap_or_default()
            .total_cmp(&a["created_at"].as_f64().unwrap_or_default())
            .then_with(|| b["id"].as_str().cmp(&a["id"].as_str()))
    });
    let mut seen = std::collections::HashSet::new();
    rows.retain(|row| seen.insert(row["target"].as_str()));
    let size = size(query)?.unwrap_or(100.0).clamp(0.0, 1000.0) as usize;
    let start = query
        .get("offset")
        .map(|offset| offset.parse::<usize>().map_err(|_| PageError::Unexpected))
        .transpose()?
        .unwrap_or(0);
    let offset = (start.saturating_add(size) < rows.len()).then(|| (start + size).to_string());
    Ok(Page {
        data: rows.into_iter().skip(start).take(size).collect(),
        offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_database_keys_and_filters_after_counting_the_page() {
        let rows = [
            json!({"id": "a", "tags": ["a", "b"]}),
            json!({"id": "b", "tags": ["a"]}),
        ];
        let query = Query::from([("size".into(), "1".into()), ("tags".into(), "a,b".into())]);
        let first = entities(rows.iter(), "services", None, true, &query)
            .ok()
            .unwrap();
        assert_eq!(first.data, [&rows[0]]);
        let offset = first.offset.unwrap();
        assert_eq!(BASE64.decode(&offset).unwrap(), b"services|*|*|a\0");
        let mut query = query;
        query.insert("offset".into(), offset);
        let second = entities(rows.iter(), "services", None, true, &query)
            .ok()
            .unwrap();
        assert!(second.data.is_empty());
        assert!(second.offset.is_some());
        query.insert("tags".into(), "a/b".into());
        let next = entities(rows.iter(), "services", None, true, &query)
            .ok()
            .unwrap();
        assert_eq!(next.data, [&rows[1]]);
    }

    #[test]
    fn nested_offsets_include_the_foreign_key_and_nested_queries_ignore_tag_matches() {
        let rows = [json!({"id": "a", "tags": null})];
        let query = query(Some("size=1&tags=absent"));
        let page = entities(
            rows.iter(),
            "routes",
            Some(("service", "parent")),
            true,
            &query,
        )
        .ok()
        .unwrap();
        assert_eq!(page.data, [&rows[0]]);
        assert_eq!(
            BASE64.decode(page.offset.unwrap()).unwrap(),
            format!("routes|{WORKSPACE}|service|parent|a\0").as_bytes()
        );
        assert!(matches!(
            entities(rows.iter(), "routes", None, true, &query),
            Err(PageError::Unexpected)
        ));
        assert!(matches!(
            Tags::parse("a,b/c"),
            Err(PageError::Tags("invalid filter syntax"))
        ));
    }
}
