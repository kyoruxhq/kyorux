//! Native request-transformer access phase, from kong/plugins/request-transformer.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use http::{HeaderMap, HeaderName, HeaderValue, Method, header::HOST};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, PdkError, PdkResult, PluginFactory, PluginInstance, PluginScope,
    UpstreamRequest,
};
use serde_json::Value;

use self::template::{Inputs, Template};

use crate::transform::Operation;

mod body;
pub(crate) mod query;
mod schema;
mod template;

pub struct RequestTransformerFactory;

impl PluginFactory for RequestTransformerFactory {
    fn name(&self) -> &'static str {
        "request-transformer"
    }

    fn priority(&self) -> i32 {
        801
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        Ok(Arc::new(schema::read(config)?))
    }
}

#[derive(Default)]
struct RequestTransformer {
    method: Option<Method>,
    uri: Option<Template>,
    headers: Vec<Change>,
    query: Vec<Change>,
    body: Vec<Change>,
}

struct Change {
    operation: Operation,
    name: String,
    value: Option<Template>,
}

impl Change {
    fn value(&self, inputs: &Inputs<'_>) -> PdkResult<Option<Vec<u8>>> {
        self.value
            .as_ref()
            .map(|value| value.render(inputs))
            .transpose()
    }
}

#[async_trait]
impl PluginInstance for RequestTransformer {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    fn needs_request_body(&self) -> bool {
        !self.body.is_empty() || self.copies_form()
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let mut inputs = Inputs::new(ctx);
        let path = self
            .uri
            .as_ref()
            .map(|uri| uri.render(&inputs))
            .transpose()?;
        if path.as_ref().is_some_and(|path| !path.starts_with(b"/")) {
            return Err(PdkError::Internal("path must start with /".into()));
        }

        if let Some(method) = &self.method
            && !matches!(
                method.as_str(),
                "GET"
                    | "HEAD"
                    | "PUT"
                    | "POST"
                    | "DELETE"
                    | "OPTIONS"
                    | "MKCOL"
                    | "COPY"
                    | "MOVE"
                    | "PROPFIND"
                    | "PROPPATCH"
                    | "LOCK"
                    | "UNLOCK"
                    | "PATCH"
                    | "TRACE"
            )
        {
            return Err(PdkError::Internal(format!("invalid method: {method}")));
        }

        let copied = if self.copies_form() && body::is_form(inputs.headers) {
            inputs.copy_form(ctx.get_raw_body(Some(0))?)
        } else {
            None
        };
        let headers = if self.headers.is_empty() {
            None
        } else {
            Some(HeaderChanges::apply(&self.headers, &inputs)?)
        };
        if let Some(changes) = &headers {
            inputs.headers = &changes.values;
        }
        let body = if self.body.is_empty() {
            None
        } else {
            body::transform(ctx, &self.body, &inputs).await?
        };
        let query = if self.query.is_empty() {
            copied
        } else {
            Some(query::transform(&self.query, &inputs)?)
        };

        if let Some(path) = path {
            ctx.upstream.path = Some(path);
        }
        if let Some(method) = &self.method {
            ctx.upstream.method = method.clone();
        }
        if let Some(headers) = headers {
            headers.write(&mut ctx.upstream);
        }
        if let Some(data) = body {
            ctx.upstream.set_raw_body(data);
        }
        if let Some(query) = query {
            ctx.upstream.raw_query = (!query.is_empty()).then_some(query);
        }

        Ok(Flow::Continue)
    }
}

/// ngx.req.get_headers falls back to dashed names on a miss.
fn header_values<'a>(headers: &'a HeaderMap, name: &str) -> http::header::GetAll<'a, HeaderValue> {
    if !headers.contains_key(name) && name.contains('_') {
        return headers.get_all(name.replace('_', "-"));
    }
    headers.get_all(name)
}

struct HeaderChanges {
    values: HeaderMap,
    clear: HashSet<HeaderName>,
    names: HashMap<HeaderName, String>,
}

impl HeaderChanges {
    fn apply(changes: &[Change], inputs: &Inputs<'_>) -> PdkResult<Self> {
        let mut headers = Self {
            values: inputs.headers.clone(),
            clear: HashSet::new(),
            names: HashMap::new(),
        };
        headers.values.remove(HOST);

        for change in changes {
            let name =
                HeaderName::from_bytes(change.name.as_bytes()).expect("validated header name");
            let value = change.value(inputs)?;
            let present = header_values(&headers.values, name.as_str())
                .iter()
                .next()
                .is_some();
            match change.operation {
                Operation::Remove => {
                    headers.remove(name);
                }
                Operation::Rename => {
                    let spelling = value
                        .as_deref()
                        .and_then(|v| str::from_utf8(v).ok())
                        .expect("validated rename destination");
                    let new = HeaderName::from_bytes(spelling.as_bytes())
                        .expect("validated rename destination");
                    if present && change.name != spelling {
                        let values: Vec<_> = header_values(&headers.values, name.as_str())
                            .iter()
                            .cloned()
                            .collect();
                        let new_spelling = if name == new { spelling } else { new.as_str() };
                        headers.remove(name);
                        headers.set(new.clone(), new_spelling, values);
                    }
                }
                Operation::Replace if present || name == HOST => {
                    if let Some(value) = value {
                        headers.set(name.clone(), name.as_str(), [header_value(&name, value)?]);
                    } else {
                        headers.values.remove(name);
                    }
                }
                Operation::Add if !present && name != HOST => {
                    if let Some(value) = value {
                        let value = header_value(&name, value)?;
                        headers.set(name, &change.name, [value]);
                    }
                }
                Operation::Append => {
                    if name == HOST {
                        return Err(PdkError::Internal(
                            "invalid upstream Host: expected a string".into(),
                        ));
                    }
                    if let Some(value) = value {
                        let value = header_value(&name, value)?;
                        if !headers.values.contains_key(&name) {
                            let values: Vec<_> = header_values(&headers.values, name.as_str())
                                .iter()
                                .cloned()
                                .collect();
                            headers.set(name.clone(), &change.name, values);
                        }
                        headers.values.append(name, value);
                    }
                }
                _ => {}
            }
        }
        if headers.values.get_all(HOST).iter().count() > 1 {
            return Err(PdkError::Internal(
                "invalid upstream Host: expected a string".into(),
            ));
        }
        Ok(headers)
    }

    fn remove(&mut self, name: HeaderName) {
        if self.values.remove(&name).is_some() {
            self.names.remove(&name);
            self.clear.insert(name);
        }
    }

    fn set(
        &mut self,
        name: HeaderName,
        spelling: &str,
        values: impl IntoIterator<Item = HeaderValue>,
    ) {
        if self.values.remove(&name).is_none() {
            self.names.insert(name.clone(), spelling.into());
        }
        for value in values {
            self.values.append(name.clone(), value);
        }
    }

    fn write(self, upstream: &mut UpstreamRequest) {
        for name in self.clear {
            upstream.clear_header(name.as_str());
        }
        for name in self.values.keys() {
            let values = self.values.get_all(name);
            if name == HOST {
                upstream.host = self.values.get(HOST).cloned();
            }
            upstream.headers.remove(name);
            for value in values {
                upstream.headers.append(name.clone(), value.clone());
            }
        }
        upstream.header_name_overrides.extend(
            self.names
                .into_iter()
                .filter(|(name, _)| self.values.contains_key(name)),
        );
    }
}

fn header_value(name: &HeaderName, value: Vec<u8>) -> PdkResult<HeaderValue> {
    HeaderValue::from_bytes(if value.is_empty() { b" " } else { &value })
        .map_err(|err| PdkError::Internal(format!("invalid header value for {name}: {err}")))
}

#[cfg(test)]
mod tests;
