use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::lua_function;
use http::HeaderMap;
use kyorux_pdk::{BuildSettings, HttpCtx, LuaMode, LuaSettings, PdkError, PdkResult};
use mlua::{Lua, Table, Value, chunk::ChunkMode};

use super::{
    header_values,
    query::{self, Query},
};

pub(super) struct Inputs<'a> {
    pub headers: &'a HeaderMap,
    shared: &'a http::Extensions,
    lua_budget: Mutex<(Duration, usize)>,
    original_headers: &'a HeaderMap,
    header_snapshot: OnceLock<Cow<'a, HeaderMap>>,
    raw_query: &'a str,
    max_query: usize,
    max_headers: usize,
    query: OnceLock<Query>,
    captures: &'a HashMap<String, String>,
}

impl<'a> Inputs<'a> {
    pub fn new(ctx: &'a HttpCtx) -> Self {
        Self {
            headers: &ctx.upstream.headers,
            shared: &ctx.shared,
            lua_budget: Mutex::new((lua_function::TIME_LIMIT, lua_function::MAX_COPY)),
            original_headers: &ctx.upstream.headers,
            header_snapshot: OnceLock::new(),
            max_query: ctx.limits.query,
            max_headers: ctx.limits.request_headers,
            raw_query: ctx.upstream.raw_query.as_deref().unwrap_or_default(),
            query: OnceLock::new(),
            captures: &ctx.uri_captures,
        }
    }

    // The Lua template environment caches the whole table on the first lookup.
    fn snapshot(&self, key: &str) -> &HeaderMap {
        let headers = self
            .header_snapshot
            .get_or_init(|| kyorux_pdk::ArgumentLimits::headers(self.headers, self.max_headers));
        // HeaderChanges handles Host separately from ordinary headers.
        if key.eq_ignore_ascii_case("host") && !headers.contains_key("host") {
            self.original_headers
        } else {
            headers
        }
    }

    fn load(&self, lua: &Lua, key: &str) -> mlua::Result<Value> {
        let table = match key {
            "headers" => {
                let headers = self.snapshot("");
                let Value::Table(table) = lua_function::headers(lua, headers, self.max_headers)?
                else {
                    unreachable!()
                };
                if !headers.contains_key("host")
                    && let Some(host) = self.original_headers.get("host")
                {
                    table.raw_set("host", lua.create_string(host.as_bytes())?)?;
                }
                table
            }
            "query_params" => {
                let table = lua.create_table()?;
                for (key, values) in self.query() {
                    let mut items = values.iter().map(|value| match value {
                        None => Ok(Value::Boolean(true)),
                        Some(bytes) => lua.create_string(bytes).map(Value::String),
                    });
                    let value = if values.len() == 1 {
                        items.next().expect("one value")?
                    } else {
                        Value::Table(
                            lua.create_sequence_from(items.collect::<mlua::Result<Vec<_>>>()?)?,
                        )
                    };
                    table.raw_set(lua.create_string(key)?, value)?;
                }
                table
            }
            "uri_captures" => {
                let table = lua.create_table()?;
                for (key, value) in self.captures {
                    if let Ok(index) = key.parse::<usize>() {
                        table.raw_set(index, value.as_str())?;
                    } else {
                        table.raw_set(key.as_str(), value.as_str())?;
                    }
                }
                table
            }
            "shared" => return lua_function::shared(lua, self.shared),
            _ => return Ok(Value::Nil),
        };
        Ok(Value::Table(table))
    }

    pub fn copy_form(&self, body: &[u8]) -> Option<String> {
        let form = query::parse_with_limit(body, usize::MAX);
        if form.is_empty() {
            return None;
        }
        let mut merged = query::parse_with_limit(self.raw_query.as_bytes(), self.max_query);
        for (key, values) in form {
            merged.entry(key).or_default().extend(values);
        }
        let encoded = query::serialize(&merged);
        // Keep the earlier snapshot if a URI template already read the query.
        let _ = self.query.set(merged);
        Some(encoded)
    }

    pub fn query(&self) -> &Query {
        self.query
            .get_or_init(|| query::parse_with_limit(self.raw_query.as_bytes(), self.max_query))
    }
}

pub(super) struct Template(Vec<Part>);

enum Part {
    Literal(String),
    Lua(Box<Expression>),
    Error(&'static str),
    Lookup {
        source: Source,
        key: String,
        index: Option<usize>,
        fallback: Option<String>,
    },
}

enum Source {
    Headers,
    Query,
    Captures,
}

struct Expression {
    code: Vec<u8>,
    settings: LuaSettings,
}

impl Expression {
    fn compile(expression: &str, mut settings: LuaSettings) -> mlua::Result<Self> {
        if settings.mode == LuaMode::On {
            settings.requires.clear();
            settings.environment = "assert error ipairs next pairs pcall select tonumber tostring type unpack xpcall math string table bit"
                .split_ascii_whitespace().map(str::to_owned).collect();
        }
        settings
            .environment
            .retain(|name| !matches!(name.as_str(), "print" | "setmetatable"));
        lua_function::validate_settings(&settings).map_err(mlua::Error::runtime)?;
        let lua = lua_function::compiler()?;
        let code = lua
            .load(format!("return ({expression}) or ''"))
            .set_name("TMP")
            .set_mode(ChunkMode::Text)
            .into_function()?
            .dump(true);
        Ok(Self { code, settings })
    }

    fn render(&self, inputs: &Inputs<'_>, output: &mut Vec<u8>) -> mlua::Result<()> {
        // Bound cumulative Lua time and output across all edits in this invocation.
        let mut budget = inputs.lua_budget.lock().unwrap();
        let start = Instant::now();
        lua_function::template(&self.settings, |lua, base| {
            lua.scope(|scope| {
                let env = lua.create_table()?;
                let meta = lua.create_table()?;
                meta.raw_set(
                    "__index",
                    scope.create_function(|lua, (env, key): (Table, String)| {
                        let value = inputs.load(lua, &key)?;
                        if value.is_nil() {
                            return base.raw_get::<Value>(key);
                        }
                        env.raw_set(key, value.clone())?;
                        Ok(value)
                    })?,
                )?;
                env.set_metatable(Some(meta))?;
                let result = lua
                    .load(self.code.as_slice())
                    .set_mode(ChunkMode::Binary)
                    .set_environment(env)
                    .call::<Value>(())?;
                let text = match result {
                    Value::Boolean(true) => lua.create_string("true")?,
                    value => lua
                        .coerce_string(value)?
                        .ok_or_else(|| mlua::Error::runtime("template result must be scalar"))?,
                };
                budget.0 = budget
                    .0
                    .checked_sub(start.elapsed())
                    .ok_or_else(|| mlua::Error::runtime("Lua time limit exceeded"))?;
                budget.1 = budget
                    .1
                    .checked_sub(text.as_bytes().len())
                    .ok_or_else(|| mlua::Error::runtime("Lua output too large"))?;
                output.extend_from_slice(&text.as_bytes());
                Ok(())
            })
        })
    }
}

impl Template {
    pub fn parse(mut input: &str, validate: bool) -> Result<Self, String> {
        let mut parts = Vec::new();
        while let Some(open) = input.find("$(") {
            let Some(close) = closing_paren(&input[open + 2..]) else {
                break;
            };
            let close = open + 2 + close;
            if open > 0 {
                parts.push(Part::Literal(input[..open].into()));
            }
            let expression = input[open + 2..close].trim();
            let settings = BuildSettings::current().lua;
            let disabled = settings.mode == LuaMode::Off;
            let part = if let Some(native) = parse_expression(expression) {
                native
            } else {
                match Expression::compile(expression, settings) {
                    Ok(expr) => Part::Lua(Box::new(expr)),
                    // Kong's schema only compiles body and query values.
                    Err(mlua::Error::SyntaxError { .. }) if !validate => {
                        Part::Error("invalid Lua expression")
                    }
                    // Template text and syntax diagnostics can both contain credentials.
                    Err(_) => {
                        return Err("invalid template: value is not in supported format".into());
                    }
                }
            };
            parts.push(if disabled {
                Part::Error("loading of untrusted Lua code disabled because 'untrusted_lua' config option is set to 'off'")
            } else {
                part
            });
            input = &input[close + 1..];
        }
        if !input.is_empty() {
            parts.push(Part::Literal(input.into()));
        }
        Ok(Self(parts))
    }

    pub fn render(&self, inputs: &Inputs<'_>) -> PdkResult<Vec<u8>> {
        let mut rendered = Vec::new();
        for part in &self.0 {
            let value = match part {
                Part::Literal(text) => text.as_bytes(),
                Part::Error(message) => return Err(PdkError::Internal((*message).into())),
                Part::Lua(expr) => {
                    expr.render(inputs, &mut rendered).map_err(|_| {
                        PdkError::Internal(
                            "request-transformer failed to render Lua expression".into(),
                        )
                    })?;
                    continue;
                }
                Part::Lookup {
                    source,
                    key,
                    index,
                    fallback,
                } => {
                    let value = match source {
                        Source::Headers => select(
                            header_values(inputs.snapshot(key), key)
                                .iter()
                                .map(|value| value.as_bytes()),
                            *index,
                            key,
                        )?,
                        Source::Query => select(
                            inputs
                                .query()
                                .get(key.as_bytes())
                                .into_iter()
                                .flatten()
                                .map(|value| value.as_deref().unwrap_or(b"true")),
                            *index,
                            key,
                        )?,
                        Source::Captures => inputs
                            .captures
                            .get(key)
                            .filter(|_| index.is_none())
                            .map(String::as_bytes),
                    };
                    value
                        .or_else(|| fallback.as_deref().map(str::as_bytes))
                        .unwrap_or_default()
                }
            };
            rendered.extend_from_slice(value);
        }
        Ok(rendered)
    }
}

fn select<'a>(
    mut values: impl Iterator<Item = &'a [u8]>,
    index: Option<usize>,
    key: &str,
) -> PdkResult<Option<&'a [u8]>> {
    let first = values.next();
    let second = values.next();
    // shortcut: direct Lua table interpolation prints an unstable address, index repeated values instead.
    match (first, second, index) {
        (None, _, Some(_)) => Err(PdkError::Internal(format!(
            "cannot index missing template value '{key}'"
        ))),
        (Some(_), Some(_), None) => Err(PdkError::Internal(format!(
            "template value '{key}' needs an index"
        ))),
        (_, _, None) => Ok(first),
        (first, Some(second), Some(index)) => Ok(match index {
            0 => None,
            1 => first,
            2 => Some(second),
            _ => values.nth(index - 3),
        }),
        (_, None, Some(_)) => Ok(None),
    }
}

// Penlight uses Lua's balanced-parenthesis pattern, even inside quoted strings.
fn closing_paren(input: &str) -> Option<usize> {
    let mut depth = 1;
    for (offset, paren) in input.match_indices(['(', ')']) {
        if paren == "(" {
            depth += 1;
        } else {
            depth -= 1;
            if depth == 0 {
                return Some(offset);
            }
        }
    }
    None
}

fn parse_expression(expression: &str) -> Option<Part> {
    if let Some((literal, "")) = quoted(expression) {
        return Some(Part::Literal(literal.into()));
    }

    let (source, rest) = identifier(expression)?;
    let source = match source {
        "headers" => Source::Headers,
        "query_params" => Source::Query,
        "uri_captures" => Source::Captures,
        _ => return None,
    };
    let rest = rest.trim_start();
    let (key, rest) = if let Some(rest) = rest.strip_prefix('.') {
        let (key, rest) = identifier(rest.trim_start())?;
        (key.into(), rest)
    } else {
        let rest = rest.strip_prefix('[')?.trim_start();
        if let Some((key, rest)) = quoted(rest) {
            (key.into(), rest.trim_start().strip_prefix(']')?)
        } else if matches!(source, Source::Captures) {
            let (index, rest) = numeric_index(rest)?;
            (index.to_string(), rest)
        } else {
            return None;
        }
    };

    let (index, rest) = if let Some(rest) = rest.trim_start().strip_prefix('[') {
        let (index, rest) = numeric_index(rest)?;
        (Some(index), rest)
    } else {
        (None, rest)
    };
    let fallback = if rest.trim().is_empty() {
        None
    } else {
        let rest = rest.trim_start().strip_prefix("or")?;
        let (fallback, tail) = quoted(rest.trim_start())?;
        if !tail.trim().is_empty() {
            return None;
        }
        Some(fallback.into())
    };

    Some(Part::Lookup {
        source,
        key,
        index,
        fallback,
    })
}

fn identifier(input: &str) -> Option<(&str, &str)> {
    let first = input.as_bytes().first()?;
    if !first.is_ascii_alphabetic() && *first != b'_' {
        return None;
    }
    let end = input
        .find(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .unwrap_or(input.len());
    Some(input.split_at(end))
}

fn quoted(input: &str) -> Option<(&str, &str)> {
    let quote = input.chars().next().filter(|ch| matches!(ch, '\'' | '"'))?;
    let (literal, rest) = input.strip_prefix(quote)?.split_once(quote)?;
    (!literal.contains(['\\', '\n', '\r'])).then_some((literal, rest))
}

fn numeric_index(input: &str) -> Option<(usize, &str)> {
    let (index, rest) = input.split_once(']')?;
    let index = index.trim();
    if !index.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((index.parse().ok()?, rest))
}
