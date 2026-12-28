use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use bytes::{Buf, Bytes, BytesMut};
use flate2::{Crc, write::GzDecoder};
use http::{HeaderValue, StatusCode, header};
use kyorux_pdk::{HttpCtx, LogFields};
use serde_json::{Value, json};

use super::{
    drivers,
    proxy::BufferedProxy,
    schema::{Provider, Route},
};

const MAX_FRAME: usize = 8 * 1024 * 1024;
const DONE: &[u8] = b"[DONE]";
const ERROR: &[u8] =
    b"data: {\"error\": true, \"message\": \"empty or unsupported transformer response\"}";

#[derive(Clone, Copy)]
enum Framing {
    Sse,
    JsonLines,
    JsonArray,
    Aws,
    Unknown,
}

#[derive(Clone)]
pub(super) struct Stream {
    request: BufferedProxy,
    framing: Framing,
    decoder: Option<Arc<Mutex<GzDecoder<Inflated>>>>,
    active: bool,
    forward_only: bool,
    latency: u64,
    redact_error: bool,
    error_gzip: bool,
    pending: BytesMut,
    event: Option<String>,
    data: Option<Bytes>,
    stream_id: Value,
    started_array: bool,
    finished: bool,
    prompt: u64,
    completion: u64,
    text_bytes: usize,
    trailing_whitespace: usize,
    finish_reason: Option<Value>,
    response: String,
}

struct Event {
    kind: Option<String>,
    data: Bytes,
}

impl Stream {
    pub(super) fn new(request: BufferedProxy) -> Self {
        Self {
            request,
            framing: Framing::Unknown,
            decoder: None,
            active: false,
            forward_only: false,
            latency: 0,
            redact_error: false,
            error_gzip: false,
            pending: BytesMut::new(),
            event: None,
            data: None,
            stream_id: Value::Null,
            started_array: false,
            finished: false,
            prompt: 0,
            completion: 0,
            text_bytes: 0,
            trailing_whitespace: 0,
            finish_reason: None,
            response: String::new(),
        }
    }

    pub(super) fn headers(&mut self, ctx: &mut HttpCtx) {
        if ctx.service_response_headers.is_empty() {
            return;
        }
        self.latency = self.request.elapsed_ms();
        self.forward_only = self.request.log_statistics();
        ctx.filter_response_body |= self.forward_only;
        self.framing = match ctx
            .service_response_headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or(v))
        {
            None | Some("text/event-stream") => Framing::Sse,
            Some("application/json") => Framing::JsonArray,
            Some("application/stream+json" | "application/x-ndjson") => Framing::JsonLines,
            Some("application/vnd.amazon.eventstream") => Framing::Aws,
            _ => Framing::Unknown,
        };
        ctx.response.set_header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        if ctx.response.status != Some(StatusCode::OK) {
            if ctx
                .shared
                .get::<LogFields>()
                .is_some_and(|log| !log.private_values.is_empty())
            {
                self.redact_error = true;
                self.error_gzip = ctx
                    .response
                    .headers
                    .get(header::CONTENT_ENCODING)
                    .is_some_and(|value| value == "gzip");
                if self.error_gzip {
                    ctx.response.headers.remove(header::CONTENT_ENCODING);
                }
                let mut headers = std::mem::take(&mut ctx.response.headers);
                super::sanitize_error_payload(ctx, &mut headers, &mut Bytes::new());
                ctx.response.headers = headers;
                ctx.response_body.chunks();
            }
            return;
        }
        if self.request.skip() {
            return;
        }
        if let Some(model) = self.request.model_header(ctx) {
            ctx.response.headers.insert("x-kong-llm-model", model);
        }
        if self.request.route() == Route::Preserve {
            return;
        }
        self.active = true;
        self.forward_only = false;
        if !self.request.native() {
            if ctx
                .service_response_headers
                .get(header::CONTENT_ENCODING)
                .is_some_and(|h| h == "gzip")
            {
                self.decoder = Some(Arc::new(Mutex::new(GzDecoder::new(Inflated::default()))));
                ctx.response.headers.remove(header::CONTENT_ENCODING);
            }
            ctx.response_body.chunks();
        }
    }

    pub(super) fn chunk(&mut self, ctx: &mut HttpCtx, chunk: &[u8], end: bool) {
        if self.redact_error {
            if self.pending.len().saturating_add(chunk.len()) > MAX_FRAME {
                self.pending.clear();
                ctx.response_body.set_raw_body(Bytes::new());
                self.log_forwarded(ctx);
                return;
            }
            self.pending.extend_from_slice(chunk);
            if !end {
                ctx.response_body.set_chunk(Bytes::new());
                return;
            }
            let mut body = self.pending.split().freeze();
            if self.error_gzip {
                body = super::transport::inflate(&body).unwrap_or_default();
            }
            super::sanitize_error_payload(ctx, &mut http::HeaderMap::new(), &mut body);
            ctx.response_body.set_chunk(body);
            self.log_forwarded(ctx);
            return;
        }
        if !self.active {
            if end {
                self.log_forwarded(ctx);
            }
            return;
        }
        let inflated;
        let chunk = if let Some(decoder) = &self.decoder {
            let mut decoder = decoder.lock().unwrap();
            if decoder.write_all(chunk).is_err() || (end && decoder.try_finish().is_err()) {
                ctx.response_body.set_raw_body(Bytes::from_static(ERROR));
                self.active = false;
                return;
            }
            inflated = std::mem::take(&mut decoder.get_mut().0);
            inflated.as_slice()
        } else {
            chunk
        };
        if self.pending.len().saturating_add(chunk.len()) > MAX_FRAME
            || (!chunk.is_empty() && matches!(self.framing, Framing::Unknown))
        {
            if !self.request.native() {
                ctx.response_body.set_raw_body(Bytes::from_static(ERROR));
            }
            self.active = false;
            return;
        }
        self.pending.extend_from_slice(chunk);
        let mut output = Vec::new();
        while !self.finished {
            let Some(event) = self.next(end) else {
                break;
            };
            if let Some(payload) = self.transform(event) {
                output.extend_from_slice(b"data: ");
                output.extend_from_slice(&payload);
                if payload.as_ref() == DONE {
                    self.finished = true;
                } else {
                    output.extend_from_slice(b"\n\n");
                    if self.request.log_statistics() {
                        self.record_text(&payload);
                    }
                }
            }
        }
        if !self.request.native() {
            ctx.response_body.set_chunk(Bytes::from(output));
        }
        if end && self.request.log_statistics() {
            if self.completion == 0 {
                self.completion = self
                    .text_bytes
                    .saturating_sub(self.trailing_whitespace)
                    .div_ceil(4) as u64;
            }
            let prompt = self
                .prompt
                .saturating_add(self.request.estimated_prompt_tokens());
            let mut choice =
                json!({"index": 0, "logprobs": null, "message": {"role": "assistant"}});
            if let Some(reason) = self.finish_reason.take() {
                choice["finish_reason"] = reason;
            }
            let mut response = json!({
                "object": "chat.completion",
                "usage": {"prompt_tokens": prompt, "completion_tokens": self.completion,
                    "total_tokens": prompt.saturating_add(self.completion)},
            });
            if self.request.log_payloads() {
                choice["message"]["content"] = Value::from(self.response.as_str());
                response["response"] = Value::from(self.response.as_str());
            }
            response["choices"] = json!([choice]);
            self.request.analytics(
                ctx,
                Some(&Bytes::from(response.to_string())),
                (None, None),
                true,
                self.latency,
            );
        }
        if end {
            self.active = false;
        }
    }

    fn log_forwarded(&mut self, ctx: &mut HttpCtx) {
        if self.forward_only {
            self.request
                .analytics(ctx, None, (None, None), false, self.latency);
            self.forward_only = false;
        }
    }

    fn record_text(&mut self, payload: &[u8]) {
        if let Ok(value) = serde_json::from_slice::<Value>(payload) {
            let choice = &value["choices"][0];
            if !choice.is_null() {
                self.finish_reason = choice.get("finish_reason").cloned();
            }
            if let Some(text) = choice["delta"]["content"]
                .as_str()
                .or_else(|| choice["text"].as_str())
            {
                let count = if self.text_bytes == 0 {
                    text.trim_ascii_start()
                } else {
                    text
                };
                self.text_bytes = self.text_bytes.saturating_add(count.len());
                let non_trailing = count.trim_ascii_end().len();
                self.trailing_whitespace = if non_trailing == 0 {
                    self.trailing_whitespace.saturating_add(count.len())
                } else {
                    count.len() - non_trailing
                };
                if self.request.log_payloads()
                    && self.response.len().saturating_add(text.len()) <= MAX_FRAME
                {
                    self.response.push_str(text);
                }
            }
        }
    }

    fn next(&mut self, end: bool) -> Option<Event> {
        match self.framing {
            Framing::Unknown => None,
            Framing::Aws => aws_frame(&mut self.pending),
            Framing::JsonArray => self.next_json_element(),
            Framing::Sse | Framing::JsonLines => self.next_line(end),
        }
    }

    fn next_line(&mut self, end: bool) -> Option<Event> {
        while !self.pending.is_empty() {
            let mut line = if let Some(index) = self.pending.iter().position(|&b| b == b'\n') {
                let mut line = self.pending.split_to(index + 1);
                line.truncate(index);
                line
            } else if end {
                self.pending.split()
            } else {
                break;
            };
            if line.last() == Some(&b'\r') {
                line.truncate(line.len() - 1);
            }
            if line.first() == Some(&b'{')
                || (matches!(self.framing, Framing::JsonLines) && !line.is_empty())
            {
                return Some(Event {
                    kind: None,
                    data: line.freeze(),
                });
            }
            if line.is_empty() {
                let kind = self.event.take();
                if let Some(data) = self.data.take() {
                    return Some(Event { kind, data });
                }
            } else if let Some(value) = line.strip_prefix(b"data:") {
                self.data = Some(Bytes::copy_from_slice(value.trim_ascii_start()));
            } else if let Some(value) = line.strip_prefix(b"event:") {
                self.event = Some(String::from_utf8_lossy(value.trim_ascii_start()).into_owned());
            }
        }
        if end {
            return self.data.take().map(|data| Event {
                kind: self.event.take(),
                data,
            });
        }
        None
    }

    fn next_json_element(&mut self) -> Option<Event> {
        let skip = self
            .pending
            .iter()
            .take_while(|b| b.is_ascii_whitespace() || **b == b',')
            .count();
        self.pending.advance(skip);
        if !self.started_array {
            if self.pending.first() != Some(&b'[') {
                return None;
            }
            self.pending.advance(1);
            self.started_array = true;
            return self.next_json_element();
        }
        if self.pending.first() == Some(&b']') {
            self.pending.advance(1);
            return Some(Event {
                kind: None,
                data: Bytes::from_static(DONE),
            });
        }
        let mut parser = serde_json::Deserializer::from_slice(&self.pending).into_iter::<Value>();
        parser.next()?.ok()?;
        let data = self.pending.split_to(parser.byte_offset()).freeze();
        Some(Event { kind: None, data })
    }

    fn transform(&mut self, event: Event) -> Option<Bytes> {
        let provider = self.request.provider();
        let model = self.request.model().name.clone();
        let route = self.request.route();
        let format = drivers::format(self.request.model());
        if event.data.as_ref() == DONE {
            return Some(event.data);
        }
        if matches!(provider, Provider::OpenAi | Provider::Azure)
            || (matches!(provider, Provider::Llama2 | Provider::Mistral) && format == "openai")
        {
            return Some(event.data);
        }
        let frame: Value = serde_json::from_slice(&event.data).ok()?;
        let kind = event.kind.as_deref();
        let result = match provider {
            Provider::Anthropic if route == Route::Chat => {
                self.anthropic(kind, &frame, model.as_deref())?
            }
            Provider::Cohere => self.cohere(&frame, model.as_deref(), route)?,
            Provider::Llama2 | Provider::Mistral if format == "ollama" => {
                if super::truthy(&frame["done"]) {
                    self.add_usage(&frame["prompt_eval_count"], &frame["eval_count"]);
                    return Some(Bytes::from_static(DONE));
                }
                let mut output = if route == Route::Chat {
                    chat(
                        frame["model"].as_str(),
                        json!({"content": frame["message"]["content"].as_str().unwrap_or_default()}),
                    )
                } else {
                    completion(
                        frame["model"].as_str(),
                        frame["response"].as_str().unwrap_or_default(),
                    )
                };
                output.as_object_mut()?.remove("id");
                output
            }
            Provider::Gemini => self.gemini(&frame, model.as_deref())?,
            Provider::Bedrock => self.bedrock(kind, &frame, model.as_deref())?,
            Provider::HuggingFace => {
                if route == Route::Chat {
                    chat(
                        frame["model"].as_str().or(model.as_deref()),
                        json!({
                            "content": frame["choices"][0]["delta"]["content"].as_str().unwrap_or_default(),
                            "role": "assistant",
                        }),
                    )
                } else {
                    completion(
                        model.as_deref(),
                        frame["token"]["text"].as_str().unwrap_or_default(),
                    )
                }
            }
            _ => return None,
        };
        if result == "[DONE]" {
            Some(Bytes::from_static(DONE))
        } else {
            Some(Bytes::from(result.to_string()))
        }
    }

    fn add_usage(&mut self, prompt: &Value, completion: &Value) {
        self.prompt = self.prompt.saturating_add(prompt.as_u64().unwrap_or(0));
        self.completion = self
            .completion
            .saturating_add(completion.as_u64().unwrap_or(0));
    }

    fn anthropic(
        &mut self,
        kind: Option<&str>,
        frame: &Value,
        model: Option<&str>,
    ) -> Option<Value> {
        let mut output = match kind? {
            "message_start" => {
                let message = &frame["message"];
                self.stream_id = message["id"].clone();
                self.add_usage(
                    &message["usage"]["input_tokens"],
                    &message["usage"]["output_tokens"],
                );
                let mut output = chat(model, json!({"content": "", "role": message["role"]}));
                output["system_fingerprint"] = Value::Null;
                output
            }
            "message_delta" => {
                self.add_usage(&Value::Null, &frame["usage"]["output_tokens"]);
                return None;
            }
            "content_block_start" | "content_block_delta" => {
                let mut output = chat(
                    model,
                    json!({"content": frame["delta"]["text"].as_str().unwrap_or_default()}),
                );
                output["choices"][0]["finish_reason"] = Value::Null;
                output
            }
            "message_stop" => return Some(Value::from("[DONE]")),
            _ => return None,
        };
        output["choices"][0]["logprobs"] = Value::Null;
        drivers::put(&mut output, "id", &self.stream_id);
        Some(output)
    }

    fn cohere(&mut self, frame: &Value, model: Option<&str>, route: Route) -> Option<Value> {
        let mut output = match frame["event_type"].as_str()? {
            "stream-start" => {
                self.stream_id = frame["generation_id"].clone();
                chat(model, json!({"content": "", "role": "assistant"}))
            }
            "text-generation" => {
                let text = frame["text"].as_str().unwrap_or_default();
                let mut output = if route == Route::Chat {
                    chat(model, json!({"content": text}))
                } else {
                    completion(model, text)
                };
                output["choices"][0]["finish_reason"] = Value::Null;
                output["choices"][0]["logprobs"] = Value::Null;
                output
            }
            "stream-end" => {
                let usage = &frame["response"]["meta"]["billed_units"];
                let counts = &frame["response"]["token_count"];
                self.add_usage(
                    usage
                        .get("input_tokens")
                        .unwrap_or(&frame["token_count"]["prompt_tokens"]),
                    usage
                        .get("output_tokens")
                        .unwrap_or(&counts["response_tokens"]),
                );
                return Some(Value::from("[DONE]"));
            }
            _ => return None,
        };
        drivers::put(&mut output, "id", &self.stream_id);
        Some(output)
    }

    fn gemini(&mut self, frame: &Value, model: Option<&str>) -> Option<Value> {
        let candidate = &frame["candidates"][0];
        let parts = drivers::array(&candidate["content"]["parts"]);
        let first = parts.first()?;
        let delta = if let Some(text) = first["text"].as_str() {
            json!({"content": text, "role": "assistant"})
        } else if first.get("functionCall").is_some() {
            let calls: Vec<_> = parts.iter().filter_map(|part| {
                let call = part.get("functionCall")?;
                Some(json!({"type": "function", "function": {"name": call["name"], "arguments": call["args"].to_string()}}))
            }).collect();
            json!({"tool_calls": calls})
        } else {
            return None;
        };
        let usage = &frame["usageMetadata"];
        self.prompt = usage["promptTokenCount"].as_u64().unwrap_or(0);
        self.completion = usage["candidatesTokenCount"].as_u64().unwrap_or(0);
        let mut result = chat(model, delta);
        result.as_object_mut()?.remove("object");
        drivers::put(
            &mut result["choices"][0],
            "finish_reason",
            &candidate["finishReason"],
        );
        Some(result)
    }

    fn bedrock(&mut self, kind: Option<&str>, frame: &Value, model: Option<&str>) -> Option<Value> {
        let kind = kind?;
        let delta = match kind {
            "messageStart" => json!({"content": "", "role": frame["role"]}),
            "contentBlockStart" => {
                let tool = frame["start"].get("toolUse")?;
                json!({"tool_calls": [{
                    "index": frame["contentBlockIndex"], "id": tool["toolUseId"],
                    "function": {"name": tool["name"], "arguments": ""},
                }]})
            }
            "contentBlockDelta" => {
                if let Some(tool) = frame["delta"].get("toolUse") {
                    json!({"tool_calls": [{"index": frame["contentBlockIndex"], "function": {"arguments": tool["input"]}}]})
                } else {
                    json!({"content": frame["delta"]["text"].as_str().unwrap_or_default()})
                }
            }
            "messageStop" => json!({}),
            "metadata" => {
                self.add_usage(
                    &frame["usage"]["inputTokens"],
                    &frame["usage"]["outputTokens"],
                );
                return Some(Value::from("[DONE]"));
            }
            _ => return None,
        };
        let mut result = chat(model, delta);
        result["choices"][0]["logprobs"] = Value::Null;
        if kind == "messageStop" {
            result["choices"][0]["finish_reason"] =
                Value::from(match frame["stopReason"].as_str() {
                    Some("max_tokens") => "length",
                    Some("tool_use") => "tool_calls",
                    Some("guardrail_intervened") => "guardrail_intervened",
                    _ => "stop",
                });
        } else {
            result["system_fingerprint"] = Value::Null;
        }
        Some(result)
    }
}

fn chat(model: Option<&str>, delta: Value) -> Value {
    json!({"choices": [{"delta": delta, "index": 0}], "model": model, "object": "chat.completion.chunk"})
}

fn completion(model: Option<&str>, text: &str) -> Value {
    json!({"choices": [{"text": text, "index": 0}], "model": model, "object": "text_completion"})
}

fn aws_frame(pending: &mut BytesMut) -> Option<Event> {
    let len = u32::from_be_bytes(pending.get(..4)?.try_into().ok()?) as usize;
    let headers_len = u32::from_be_bytes(pending.get(4..8)?.try_into().ok()?) as usize;
    if !(16..=MAX_FRAME).contains(&len) || pending.len() < len {
        return None;
    }
    let frame = pending.split_to(len).freeze();
    let mut crc = Crc::new();
    crc.update(&frame[..8]);
    if crc.sum().to_be_bytes() != frame[8..12] {
        return None;
    }
    crc.reset();
    crc.update(&frame[..len - 4]);
    if crc.sum().to_be_bytes() != frame[len - 4..] {
        return None;
    }
    let mut headers = frame.get(12..12 + headers_len)?;
    let mut kind = None;
    while !headers.is_empty() {
        let name_len = usize::from(headers.get_u8());
        let name = headers.get(..name_len)?;
        let value_type = *headers.get(name_len)?;
        headers.advance(name_len + 1);
        let value_len = match value_type {
            0 | 1 => 0,
            2 => 1,
            3 => 2,
            4 => 4,
            5 | 8 => 8,
            6 | 7 => {
                let len = u16::from_be_bytes(headers.get(..2)?.try_into().ok()?);
                headers.advance(2);
                usize::from(len)
            }
            9 => 16,
            _ => return None,
        };
        let value = headers.get(..value_len)?;
        if name == b":event-type" {
            kind = std::str::from_utf8(value).ok().map(str::to_owned);
        }
        headers.advance(value_len);
    }
    let payload = 12 + headers_len..len - 4;
    frame.get(payload.clone())?;
    Some(Event {
        kind,
        data: frame.slice(payload),
    })
}

#[derive(Default)]
struct Inflated(Vec<u8>);

impl Write for Inflated {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.0.len().saturating_add(data.len()) > MAX_FRAME {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bedrock_spec_events_survive_tcp_fragmentation() {
        let wire = include_bytes!("../../../../compat/fixtures/ai/streaming/bedrock.bin");
        let expected: Value = serde_json::from_slice(include_bytes!(
            "../../../../compat/fixtures/ai/streaming/bedrock.json"
        ))
        .unwrap();
        let mut pending = BytesMut::new();
        let mut events = Vec::new();
        for part in wire.chunks(19) {
            pending.extend_from_slice(part);
            while let Some(event) = aws_frame(&mut pending) {
                events.push(event);
            }
        }
        assert!(pending.is_empty());
        assert_eq!(events.len(), expected.as_array().unwrap().len());
        for (event, expected) in events.into_iter().zip(expected.as_array().unwrap()) {
            let frame: Value = serde_json::from_str(expected["data"].as_str().unwrap()).unwrap();
            assert_eq!(
                event.kind.as_deref(),
                frame["headers"][":event-type"].as_str()
            );
            let actual: Value = serde_json::from_slice(&event.data).unwrap();
            let body: Value = serde_json::from_str(frame["body"].as_str().unwrap()).unwrap();
            assert_eq!(actual, body);
        }
    }
}
