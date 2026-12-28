use crate::{
    host::Phase,
    module::{
        LoadError, MAX_BODY_BYTES, MAX_CHANGES,
        types::{Batch, Response, Target},
    },
};
use bytes::Bytes;
use http::{HeaderMap, HeaderName};
#[cfg(test)]
use http::{HeaderValue, Method};
use kyorux_pdk::{HttpCtx, LocalBody, LocalResponse};
use kyorux_plugin_check::rules::{
    HeaderAction, Mutation, Size, StaticRules, header_value, status, writable_header,
};

trait ApplyChange {
    fn apply(&self, ctx: &mut HttpCtx, phase: Phase) -> Result<(), LoadError>;
}

impl ApplyChange for Mutation {
    fn apply(&self, ctx: &mut HttpCtx, phase: Phase) -> Result<(), LoadError> {
        match self {
            Self::Header(Target::Upstream, name, action) => {
                // Names without either separator cannot have aliases. Avoid
                // scanning and allocating a list of the other request headers.
                if !name.as_str().contains(['-', '_']) {
                    if !matches!(action, HeaderAction::Add(_)) {
                        ctx.upstream.header_name_overrides.remove(name);
                    }
                } else if matches!(action, HeaderAction::Add(_)) {
                    ctx.upstream.clear_header_aliases(name);
                } else {
                    ctx.upstream
                        .clear_header_variants(std::slice::from_ref(name), false);
                }
                apply_header(&mut ctx.upstream.headers, name, action)?;
            }
            Self::Header(Target::Response, name, action) => {
                apply_header(&mut ctx.response.headers, name, action)?;
            }
            Self::Method(method) => ctx.upstream.method = method.clone(),
            Self::Path(path) => ctx.upstream.path = Some(path.clone()),
            Self::Query(query) => {
                ctx.upstream.raw_query.clone_from(query);
                ctx.upstream.raw_query_replaced = true;
            }
            Self::Body(body) => {
                ctx.upstream.set_raw_body(body.clone());
                ctx.replay_replacement_body = true;
            }
            Self::Status(status) if phase == Phase::Access => {
                ctx.access_response_status = Some(*status);
            }
            Self::Status(status) => ctx.response.status = Some(*status),
        }
        Ok(())
    }
}

fn apply_header(
    headers: &mut HeaderMap,
    name: &HeaderName,
    action: &HeaderAction,
) -> Result<(), LoadError> {
    match action {
        HeaderAction::Set(value) => {
            headers
                .try_insert(name.clone(), value.clone())
                .map_err(|_| oversized_headers())?;
        }
        HeaderAction::Add(value) => {
            headers
                .try_append(name.clone(), value.clone())
                .map_err(|_| oversized_headers())?;
        }
        HeaderAction::Clear => {
            headers.remove(name);
        }
    }
    Ok(())
}

pub(crate) struct Rules(pub(crate) StaticRules);

impl Rules {
    pub(crate) fn validate(
        &self,
        batch: Batch,
        phase: Phase,
    ) -> Result<ValidatedBatch<'_>, LoadError> {
        let Batch { mask, changes } = batch;
        if self.0.len() < MAX_CHANGES && mask >> self.0.len() != 0 {
            return Err(LoadError::new(
                "batch mask selects an undefined static rule",
            ));
        }
        // The entire static plan was sized at load time. Every subset
        // fits the budget and access permits every mutation type.
        if phase == Phase::Access && changes.is_empty() {
            return Ok(ValidatedBatch {
                rules: self,
                mask,
                changes: Vec::new(),
            });
        }
        kyorux_plugin_check::validation::count(mask.count_ones() as usize + changes.len())?;
        let mut size = Size::default();
        for index in set_bits(mask) {
            let (rule, length) = &self.0[index];
            rule.validate_phase(phase)?;
            size.add(length)?;
        }
        let changes = changes
            .into_iter()
            .map(|change| {
                size.add(&Size::from(&change))?;
                let change = Mutation::parse(change)?;
                change.validate_phase(phase)?;
                Ok(change)
            })
            .collect::<Result<_, _>>()?;
        Ok(ValidatedBatch {
            rules: self,
            mask,
            changes,
        })
    }
}

fn set_bits(mut mask: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if mask == 0 {
            return None;
        }
        let index = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        Some(index)
    })
}

pub(crate) struct ValidatedBatch<'a> {
    rules: &'a Rules,
    mask: u64,
    changes: Vec<Mutation>,
}

impl ValidatedBatch<'_> {
    fn changes(&self) -> impl Iterator<Item = &Mutation> {
        set_bits(self.mask)
            .map(|index| &self.rules.0[index].0)
            .chain(&self.changes)
    }

    pub(crate) fn apply(&self, ctx: &mut HttpCtx, phase: Phase) -> Result<(), LoadError> {
        let mut request_adds = 0;
        let mut response_adds = 0;
        for change in self.changes() {
            match change {
                Mutation::Header(
                    Target::Upstream,
                    _,
                    HeaderAction::Set(_) | HeaderAction::Add(_),
                )
                | Mutation::Body(_) => request_adds += 1,
                Mutation::Header(
                    Target::Response,
                    _,
                    HeaderAction::Set(_) | HeaderAction::Add(_),
                ) => {
                    response_adds += 1;
                }
                Mutation::Status(_)
                    if phase == Phase::HeaderFilter
                        && ctx
                            .response
                            .status
                            .is_some_and(|status| status.is_informational()) =>
                {
                    return Err(LoadError::new(
                        "response-status cannot replace an informational response",
                    ));
                }
                _ => {}
            }
        }
        reserve(&mut ctx.upstream.headers, request_adds)?;
        reserve(&mut ctx.response.headers, response_adds)?;
        for change in self.changes() {
            change.apply(ctx, phase)?;
        }
        Ok(())
    }

    pub(crate) fn exit(
        &self,
        ctx: &mut HttpCtx,
        response: Response,
    ) -> Result<LocalResponse, LoadError> {
        let status = status(response.status)?;
        if response.body.len() > MAX_BODY_BYTES {
            return Err(LoadError::new("local response body exceeds 1 MiB"));
        }
        // Count repeated fields too, even though they share a map entry.
        let mut headers = HeaderMap::try_with_capacity(response.headers.len())
            .map_err(|_| oversized_headers())?;
        let mut size = Size::default();
        for (name, value) in response.headers {
            size.add(&Size {
                strings: name.len() + value.len(),
                bodies: 0,
            })?;
            let name = writable_header(&name)?;
            let value = header_value(&name, value)?;
            headers
                .try_append(name, value)
                .map_err(|_| oversized_headers())?;
        }
        // Match the proxy's local merge. Apply this invocation's response
        // changes last, so clear and set can also replace explicit exit headers.
        for name in ctx.response.headers.keys() {
            if name == http::header::SET_COOKIE || !headers.contains_key(name) {
                for value in ctx.response.headers.get_all(name) {
                    headers
                        .try_append(name.clone(), value.clone())
                        .map_err(|_| oversized_headers())?;
                }
            }
        }
        let additions = self
            .changes()
            .filter(|change| {
                matches!(
                    change,
                    Mutation::Header(
                        Target::Response,
                        _,
                        HeaderAction::Set(_) | HeaderAction::Add(_)
                    )
                )
            })
            .count();
        reserve(&mut headers, additions)?;
        for change in self.changes() {
            if let Mutation::Header(Target::Response, name, action) = change {
                apply_header(&mut headers, name, action)?;
            }
        }
        ctx.response.headers.clear();
        Ok(LocalResponse {
            status,
            headers,
            body: LocalBody::Bytes(Bytes::from(response.body)),
        })
    }
}

fn reserve(headers: &mut HeaderMap, additions: usize) -> Result<(), LoadError> {
    if additions != 0 {
        headers
            .try_reserve(additions)
            .map_err(|_| oversized_headers())?;
    }
    Ok(())
}

fn oversized_headers() -> LoadError {
    LoadError::new("too many HTTP headers")
}

#[cfg(test)]
#[test]
fn oversized_exit_header_merge_returns_error() {
    use std::sync::Arc;
    let mut ctx = HttpCtx::new(
        kyorux_pdk::RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "localhost".into(),
            path: "/".into(),
            raw_query: None,
            headers: HeaderMap::new(),
            client_ip: "127.0.0.1".parse().unwrap(),
        },
        Arc::new(kyorux_pdk::MemoryStore::new()),
        Arc::default(),
    );
    let rules = Rules(vec![]);
    let batch = rules
        .validate(
            Batch {
                mask: 0,
                changes: vec![],
            },
            Phase::Access,
        )
        .unwrap();
    let repeated = batch.exit(
        &mut ctx,
        Response {
            status: 200,
            headers: vec![("x".into(), Vec::new()); 40000],
            body: vec![],
        },
    );
    assert!(repeated.is_err(), "repeated exit headers exceeded capacity");
    for index in 0..40000 {
        let header = HeaderName::from_bytes(format!("x-{index}").as_bytes()).unwrap();
        if ctx
            .response
            .headers
            .try_append(header, HeaderValue::from_static("v"))
            .is_err()
        {
            break;
        }
    }
    let error = batch
        .exit(
            &mut ctx,
            Response {
                status: 200,
                headers: vec![("x-new".into(), "v".into())],
                body: vec![],
            },
        )
        .expect_err("header limit");
    assert!(error.to_string().contains("too many HTTP headers"));
}
