use std::{collections::HashSet, sync::LazyLock};

use async_trait::async_trait;
use bytes::Bytes;
use http::StatusCode;
use kyorux_pdk::{Flow, HttpCtx, PdkResult, schema::ConfigReader};
use pcre2::bytes::Regex;
use serde_json::{Value, json};

use super::{ai_error, drivers, log_field, schema};

#[derive(Clone)]
struct Parsed(Option<Value>);

pub(super) async fn parsed(ctx: &mut HttpCtx, limit: i64, format: &str) -> Option<Value> {
    if let Some(value) = ctx.shared.get::<Parsed>() {
        return value.0.clone();
    }
    let content_type = ctx
        .request
        .get_header("content-type")
        .unwrap_or("application/json")
        .to_owned();
    let value = ctx
        .get_body(Some(&content_type), None, Some(limit))
        .await
        .ok()
        .and_then(|(body, _)| drivers::normalize_native_request(body, format));
    ctx.shared.insert(Parsed(value.clone()));
    value
}

pub(super) struct Decorator {
    prepend: Vec<Value>,
    append: Vec<Value>,
    limit: i64,
    format: String,
}

impl Decorator {
    pub(super) fn parse(reader: &mut ConfigReader<'_>, _: &Value) -> Self {
        let (prepend, append) = schema::record(reader, "prompts", false, |r, raw| {
            let prepend = records(r, "prepend", false, Some(15), |r| {
                let role = schema::choice(r, "role", &["system", "assistant", "user"], Some("system"));
                let content = schema::string(r, "content", true);
                if content.as_ref().is_some_and(|s| s.len() > 500) {
                    r.error("content", "length must be at most 500");
                }
                json!({"role": role, "content": content})
            });
            let append = records(r, "append", false, Some(15), |r| {
                let role = schema::choice(r, "role", &["system", "assistant", "user"], Some("system"));
                let content = schema::string(r, "content", true);
                if content.as_ref().is_some_and(|s| s.len() > 500) {
                    r.error("content", "length must be at most 500");
                }
                json!({"role": role, "content": content})
            });
            if !schema::nonempty(&raw["prepend"]) && !schema::nonempty(&raw["append"]) {
                r.error("", "at least one of these fields must be non-empty: 'config.prompts.prepend', 'config.prompts.append'");
            }
            (prepend, append)
        }).unwrap_or_else(|| {
            reader.error("", "at least one of these fields must be non-empty: 'config.prompts.prepend', 'config.prompts.append'");
            (Vec::new(), Vec::new())
        });
        Self {
            prepend,
            append,
            limit: schema::limit(reader),
            format: format(reader),
        }
    }
}

fn format(reader: &mut ConfigReader<'_>) -> String {
    schema::choice(reader, "llm_format", schema::FORMATS, Some("openai")).unwrap()
}

fn records<T>(
    reader: &mut ConfigReader<'_>,
    field: &'static str,
    required: bool,
    max: Option<usize>,
    parse: impl Fn(&mut ConfigReader<'_>) -> T,
) -> Vec<T> {
    match reader.value(field).and_then(schema::present) {
        Some(Value::Array(items)) => {
            if let Some(max) = max.filter(|max| items.len() > *max) {
                reader.error(field, format!("length must be at most {max}"));
            }
            items
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    schema::subrecord(reader, &format!("{field}[{}]", i + 1), v, |r, _| parse(r))
                })
                .collect()
        }
        None if required => {
            reader.error(field, "required field missing");
            Vec::new()
        }
        None => Vec::new(),
        _ => {
            reader.error(field, "expected an array");
            Vec::new()
        }
    }
}

#[async_trait]
impl kyorux_pdk::PluginInstance for Decorator {
    fn needs_request_body(&self) -> bool {
        true
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let Some(mut body) = parsed(ctx, self.limit, &self.format).await else {
            return Ok(ai_error(StatusCode::BAD_REQUEST, super::JSON_REQUIRED));
        };
        let Some(messages) = body
            .get_mut("messages")
            .and_then(Value::as_array_mut)
            .filter(|m| !m.is_empty())
        else {
            return Ok(ai_error(
                StatusCode::BAD_REQUEST,
                "this LLM route only supports llm/chat type requests",
            ));
        };
        messages.splice(..0, self.prepend.iter().cloned());
        messages.extend(self.append.iter().cloned());
        ctx.upstream.set_body(&body, Some("application/json"))?;
        ctx.shared.insert(Parsed(Some(body)));
        Ok(Flow::Continue)
    }
}

pub(super) struct Guard {
    allow: Vec<Result<Regex, pcre2::Error>>,
    deny: Vec<Result<Regex, pcre2::Error>>,
    latest_only: bool,
    all_roles: bool,
    limit: i64,
    format: String,
}

impl Guard {
    pub(super) fn parse(reader: &mut ConfigReader<'_>, raw: &Value) -> Self {
        fn patterns(
            reader: &mut ConfigReader<'_>,
            field: &'static str,
            raw: &Value,
        ) -> Vec<Result<Regex, pcre2::Error>> {
            if raw[field].as_array().is_some_and(|v| v.len() > 10) {
                reader.error(field, "length must be at most 10");
            }
            reader
                .string_array(field, Some(&[]), |s| match s.len() {
                    0 => Err("length must be at least 1".into()),
                    1..=500 => Ok(()),
                    _ => Err("length must be at most 500".into()),
                })
                .iter()
                .map(|s| {
                    pcre2::bytes::RegexBuilder::new()
                        .jit_if_available(true)
                        .build(s)
                })
                .collect()
        }

        let allow = patterns(reader, "allow_patterns", raw);
        let deny = patterns(reader, "deny_patterns", raw);
        if !schema::nonempty(&raw["allow_patterns"]) && !schema::nonempty(&raw["deny_patterns"]) {
            reader.error("", "at least one of these fields must be non-empty: 'config.allow_patterns', 'config.deny_patterns'");
        }
        let latest_only = reader
            .bool("allow_all_conversation_history", Some(false))
            .unwrap_or_default();
        let all_roles = reader
            .bool("match_all_roles", Some(false))
            .unwrap_or_default();
        if all_roles && latest_only {
            reader.error("allow_all_conversation_history", "value must be false");
        }
        Self {
            allow,
            deny,
            latest_only,
            all_roles,
            limit: schema::limit(reader),
            format: format(reader),
        }
    }

    fn collect(&self, body: &Value) -> Option<String> {
        if let Some(messages) = body["messages"].as_array() {
            if messages.is_empty() || body["prompt"].is_string() {
                return None;
            }
            let mut out = String::new();
            for message in messages.iter().rev() {
                if message["role"].as_str()? == "user" || self.all_roles {
                    out.push_str(message["content"].as_str()?);
                    if self.latest_only {
                        break;
                    }
                    out.push(' ');
                }
            }
            (!out.trim().is_empty()).then_some(out)
        } else {
            body["prompt"]
                .as_str()
                .filter(|prompt| !prompt.trim().is_empty())
                .map(str::to_owned)
        }
    }

    fn allowed(&self, prompt: &str) -> Result<bool, ()> {
        let matches = |regex: &Result<Regex, pcre2::Error>| {
            regex
                .as_ref()
                .map_err(|_| ())?
                .is_match(prompt.as_bytes())
                .map_err(|_| ())
        };
        for pattern in &self.deny {
            if matches(pattern)? {
                return Ok(false);
            }
        }
        for pattern in &self.allow {
            if matches(pattern)? {
                return Ok(true);
            }
        }
        Ok(self.allow.is_empty())
    }
}

#[async_trait]
impl kyorux_pdk::PluginInstance for Guard {
    fn needs_request_body(&self) -> bool {
        true
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let Some(body) = parsed(ctx, self.limit, &self.format).await else {
            return Ok(ai_error(StatusCode::BAD_REQUEST, super::JSON_REQUIRED));
        };
        let allowed = self.collect(&body).map_or(Ok(false), |p| self.allowed(&p));
        Ok(match allowed {
            Ok(true) => Flow::Continue,
            Ok(false) => ai_error(StatusCode::BAD_REQUEST, "bad request"),
            Err(()) => Flow::Exit(kyorux_pdk::LocalResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
            )),
        })
    }
}

pub(super) struct Template {
    templates: Vec<(String, String)>,
    untemplated: bool,
    log_original: bool,
    limit: i64,
}

impl Template {
    pub(super) fn parse(reader: &mut ConfigReader<'_>, _: &Value) -> Self {
        Self {
            templates: records(reader, "templates", true, None, |r| {
                (
                    schema::string(r, "name", true).unwrap_or_default(),
                    schema::string(r, "template", true).unwrap_or_default(),
                )
            }),
            untemplated: reader
                .bool("allow_untemplated_requests", Some(true))
                .unwrap_or(true),
            log_original: reader
                .bool("log_original_request", Some(false))
                .unwrap_or(false),
            limit: schema::limit(reader),
        }
    }

    fn render(&self, body: &Value) -> Result<Option<String>, String> {
        let messages = super::truthy(&body["messages"]);
        let prompt = super::truthy(&body["prompt"]);
        let reference = match (messages, prompt) {
            (true, true) => {
                return Err("cannot run 'messages' and 'prompt' templates at the same time".into());
            }
            (true, false) => &body["messages"],
            (false, true) => &body["prompt"],
            _ => return Err(
                "only 'llm/v1/chat' and 'llm/v1/completions' formats are supported for templating"
                    .into(),
            ),
        };
        let Some(name) = reference
            .as_str()
            .and_then(|s| s.strip_prefix("{template://")?.strip_suffix('}'))
        else {
            return if self.untemplated {
                Ok(None)
            } else {
                Err("this LLM route only supports templated requests".into())
            };
        };
        let (_, template) = self
            .templates
            .iter()
            .find(|(n, _)| n == name)
            .ok_or_else(|| format!("could not find template name [{name}]"))?;
        let mut properties = std::collections::HashMap::new();
        if super::truthy(&body["properties"]) {
            let value = &body["properties"];
            if value.as_array().is_none_or(|a| !a.is_empty()) {
                for (key, value) in value.as_object().ok_or("properties must be an object")? {
                    let text = value.as_str().ok_or_else(|| {
                        let kind = match value {
                            Value::Number(_) => "number",
                            Value::Bool(_) => "boolean",
                            Value::Null => "userdata",
                            _ => "table",
                        };
                        format!("property values must be a string, got {kind}")
                    })?;
                    let escaped = Value::from(text).to_string();
                    properties.insert(key.as_str(), escaped[1..escaped.len() - 1].to_owned());
                }
            }
        }
        static PARAMETERS: LazyLock<regex::Regex> =
            LazyLock::new(|| regex::Regex::new(r"\{\{([a-zA-Z0-9_]+)\}\}").unwrap());
        let rendered = PARAMETERS.replace_all(template, |captures: &regex::Captures<'_>| {
            properties
                .get(&captures[1])
                .cloned()
                .unwrap_or_else(|| captures[0].to_owned())
        });
        let mut seen = HashSet::new();
        let missing: Vec<_> = PARAMETERS
            .captures_iter(&rendered)
            .filter_map(|c| {
                let name = c.get(1)?.as_str();
                seen.insert(name).then(|| format!("[{name}]"))
            })
            .collect();
        if missing.is_empty() {
            Ok(Some(rendered.into_owned()))
        } else {
            Err(format!(
                "missing template parameters: {}",
                missing.join(", ")
            ))
        }
    }
}

#[async_trait]
impl kyorux_pdk::PluginInstance for Template {
    fn needs_request_body(&self) -> bool {
        true
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        if self.log_original
            && let Ok(raw) = ctx.get_raw_body(Some(self.limit))
        {
            let value = String::from_utf8_lossy(raw).into_owned();
            log_field(ctx, &["payload", "original_request"], Value::from(value));
        }
        let Ok((body, _)) = ctx
            .get_body(Some("application/json"), None, Some(self.limit))
            .await
        else {
            return Ok(ai_error(StatusCode::BAD_REQUEST, super::JSON_REQUIRED));
        };
        match self.render(&body) {
            Ok(Some(rendered)) => {
                ctx.upstream.set_raw_body(Bytes::from(rendered));
                Ok(Flow::Continue)
            }
            Ok(None) => Ok(Flow::Continue),
            Err(error) => Ok(ai_error(StatusCode::BAD_REQUEST, &error)),
        }
    }
}
