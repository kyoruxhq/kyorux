use kyorux_pdk::HttpCtx;
use serde_json::{Value, json};

use super::{array, fields, put, usage};
use crate::ai::schema::Model;

pub(in crate::ai) fn gemini_request(req: &Value, model: &Model) -> Result<Value, String> {
    let mut result = json!({
        "generationConfig": fields(req, &[
            ("max_tokens", "maxOutputTokens"), ("stop", "stopSequences"), ("temperature", "temperature"),
            ("top_k", "topK"), ("top_p", "topP"),
        ]),
    });
    let mut contents = Vec::new();
    let mut system = None::<String>;
    for (i, message) in array(&req["messages"]).iter().enumerate() {
        let role = message["role"].as_str().unwrap_or("user");
        let content = &message["content"];
        match role {
            "system" => system.get_or_insert_default().push_str(content.as_str().unwrap_or_default()),
            "tool" => contents.push(json!({"role": "function", "parts": [{
                "function_response": {"response": {"content": [content]}, "name": "get_product_info"}
            }]})),
            "assistant" if message["tool_calls"].is_array() => {
                let parts: Vec<_> = array(&message["tool_calls"]).iter().map(|call| {
                    json!({"function_call": {"name": call["function"]["name"]}})
                }).collect();
                contents.push(json!({"role": "function", "parts": parts}));
            }
            _ => {
                let mut parts = Vec::new();
                if let Some(text) = content.as_str() {
                    parts.push(json!({"text": text}));
                } else if let Some(items) = content.as_array().filter(|a| !a.is_empty()) {
                    for item in items {
                        parts.push(gemini_part(item).map_err(|error| {
                            format!("error transforming to gemini://llm/v1/chat: {error}")
                        })?);
                    }
                } else if content.is_object() || content.is_array() {
                    return Err(format!("error transforming to gemini://llm/v1/chat: message at position {} does not match expected array format", i + 1));
                }
                let mut message = json!({"parts": parts});
                match role {
                    "user" => message["role"] = Value::from("user"),
                    "assistant" => message["role"] = Value::from("model"),
                    _ => {}
                }
                contents.push(message);
            }
        }
    }
    if !contents.is_empty() {
        result["contents"] = Value::Array(contents);
    }
    if let Some(system) = system {
        if model
            .name
            .as_deref()
            .is_some_and(|s| s.starts_with("gemini-1.0"))
        {
            return Err("error transforming to gemini://llm/v1/chat: system prompts aren't supported on gemini-1.0 models".into());
        }
        result["systemInstruction"] = json!({"parts": [{"text": system}]});
    }
    let declarations: Vec<_> = array(&req["tools"])
        .iter()
        .filter_map(|tool| tool.get("function"))
        .collect();
    if !declarations.is_empty() {
        result["tools"] = json!([{"function_declarations": declarations}]);
    }
    put(&mut result, "tool_config", &req["tool_config"]);
    Ok(result)
}

fn gemini_part(item: &Value) -> Result<Value, String> {
    match item["type"].as_str() {
        Some("text") => item["text"]
            .as_str()
            .map(|text| json!({"text": text}))
            .ok_or_else(|| "message part type is 'text' but is missing .text block".into()),
        Some("image_url") => {
            let url = item["image_url"]["url"]
                .as_str()
                .ok_or("message part type is 'image_url' but is missing .image_url.url block")?;
            if url.len() < 10 {
                return Err("could not decode OpenAI image-part, image URL is less than 10 bytes, which is not parsable".into());
            }
            if let Some(data) = url.strip_prefix("data:") {
                let (mime, data) = data.split_once(';').ok_or("invalid data URI")?;
                let (_, data) = data.split_once(',').ok_or("invalid data URI")?;
                Ok(json!({"inlineData": {"data": data, "mimeType": mime}}))
            } else {
                Ok(json!({"fileData": {"fileUri": url, "mimeType": "image/generic"}}))
            }
        }
        other => Err(format!(
            "cannot transform part of type '{}' to Gemini format",
            other.unwrap_or("nil")
        )),
    }
}

pub(in crate::ai) fn bedrock_without_system(name: &str) -> bool {
    [
        "amazon.titan",
        "cohere.command",
        "mistral.mistral",
        "mistral.mixtral",
    ]
    .iter()
    .any(|prefix| {
        name.contains(prefix)
            && (prefix == &"amazon.titan" || name.contains("text") || name.contains("instruct"))
    })
}

pub(in crate::ai) fn bedrock_request(req: &Value, model: &Model) -> Result<Value, String> {
    let failure = |error: &str| format!("error transforming to bedrock://llm/v1/chat: {error}");
    let mut result = json!({
        "anthropic_version": model.options["anthropic_version"].as_str().unwrap_or("bedrock-2023-05-31"),
        "inferenceConfig": fields(req, &[
            ("max_tokens", "maxTokens"), ("stop", "stopSequences"), ("temperature", "temperature"),
            ("top_p", "topP"),
        ]),
    });
    let mut messages = Vec::new();
    let mut system = Vec::new();
    for message in array(&req["messages"]) {
        let role = message["role"].as_str().unwrap_or("user");
        let input = &message["content"];
        if role == "system" {
            system.push(fields(message, &[("content", "text")]));
            continue;
        }
        let content = if role == "tool" {
            let value: Value = input
                .as_str()
                .and_then(|s| serde_json::from_str(s).ok())
                .ok_or_else(|| {
                    failure("failed to decode function response arguments, not JSON format")
                })?;
            let value = if value.is_object() || value.is_array() {
                value
            } else {
                json!({"result": value})
            };
            let mut tool = fields(
                message,
                &[("tool_call_id", "toolUseId"), ("status", "status")],
            );
            tool["content"] = json!([{"json": value}]);
            json!([{"toolResult": tool}])
        } else if input.is_object() || input.is_array() {
            input.clone()
        } else if let Some(calls) = message["tool_calls"].as_array() {
            let mut output = Value::Null;
            for call in calls {
                let value: Value = call["function"]["arguments"].as_str().and_then(|s| serde_json::from_str(s).ok())
                    .ok_or_else(|| failure("failed to decode function response arguments from assistant's message, not JSON format"))?;
                output = json!([{"toolUse": {"toolUseId": call["id"], "name": call["function"]["name"], "input": value}}]);
            }
            output
        } else {
            json!([{"text": input.as_str().unwrap_or_default()}])
        };
        let mut output = json!({});
        match role {
            "user" | "tool" => output["role"] = Value::from("user"),
            "assistant" => output["role"] = Value::from("assistant"),
            _ => {}
        }
        put(&mut output, "content", &content);
        messages.push(output);
    }
    if !system.is_empty() {
        let name = model.name.as_deref().unwrap_or_default();
        if bedrock_without_system(name) {
            return Err(failure(&format!(
                "system prompts are unsupported for model '{name}"
            )));
        }
        result["system"] = Value::Array(system);
    }
    if !messages.is_empty() {
        result["messages"] = Value::Array(messages);
    }
    put(&mut result, "guardrailConfig", &req["guardrailConfig"]);
    for key in ["toolConfig", "additionalModelRequestFields"] {
        if !req["bedrock"][key].is_null() {
            result[key] = json!([req["bedrock"][key]]);
        }
    }
    let tools: Vec<_> = array(&req["tools"])
        .iter()
        .filter_map(|tool| {
            let function = tool.get("function")?;
            let mut spec = fields(
                function,
                &[("name", "name"), ("description", "description")],
            );
            spec["inputSchema"] = fields(function, &[("parameters", "json")]);
            Some(json!({"toolSpec": spec}))
        })
        .collect();
    if !tools.is_empty() {
        if !result["toolConfig"].is_object() {
            result["toolConfig"] = json!({});
        }
        result["toolConfig"]["tools"] = Value::Array(tools);
    }
    Ok(result)
}

pub(in crate::ai) fn gemini_response(value: &Value, model: &Model) -> Result<Value, &'static str> {
    let candidate = array(&value["candidates"])
        .first()
        .ok_or("no generation candidates received from Gemini, or max_tokens too short")?;
    let parts = array(&candidate["content"]["parts"]);
    let mut result = json!({"model": model.name, "choices": {}});
    if let Some(text) = parts.first().and_then(|part| part["text"].as_str()) {
        result["choices"] = json!([{
            "index": 0, "message": {"role": "assistant", "content": text},
            "finish_reason": candidate["finishReason"].as_str().unwrap_or_default().to_ascii_lowercase(),
        }]);
        result["object"] = Value::from("chat.completion");
    } else if parts.first().is_some_and(|p| p["functionCall"].is_object()) {
        let calls: Vec<_> = parts
            .iter()
            .filter_map(|p| {
                let f = p.get("functionCall")?;
                Some(json!({"function": {"name": f["name"], "arguments": f["args"].to_string()}}))
            })
            .collect();
        result["choices"] =
            json!([{"index": 0, "message": {"role": "assistant", "tool_calls": calls}}]);
    }
    if let Some(stats) = value.get("usageMetadata") {
        result["usage"] = usage(
            &stats["promptTokenCount"],
            &stats["candidatesTokenCount"],
            Some(&stats["totalTokenCount"]),
        );
    }
    Ok(result)
}

pub(in crate::ai) fn bedrock_response(value: &Value, model: &Model) -> Result<Value, &'static str> {
    let parts = array(&value["output"]["message"]["content"]);
    let first = parts
        .first()
        .ok_or("no generation candidates received from Bedrock, or max_tokens too short")?;
    let finish = match value["stopReason"].as_str() {
        Some("max_tokens") => "length",
        Some("tool_use") => "tool_calls",
        Some("guardrail_intervened") => "guardrail_intervened",
        _ => "stop",
    };
    let mut message = json!({"role": "assistant"});
    put(&mut message, "content", &first["text"]);
    let tools: Vec<_> = parts
        .iter()
        .filter_map(|part| {
            let tool = part.get("toolUse")?;
            let mut function = fields(tool, &[("name", "name")]);
            if tool["input"].as_object().is_some_and(|o| !o.is_empty()) {
                function["arguments"] = Value::from(tool["input"].to_string());
            }
            Some(json!({"id": tool["toolUseId"], "type": "function", "function": function}))
        })
        .collect();
    if !tools.is_empty() {
        message["tool_calls"] = Value::Array(tools);
    }
    let mut result = json!({
        "object": "chat.completion", "model": model.name,
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
    });
    if let Some(stats) = value.get("usage") {
        result["usage"] = usage(
            &stats["inputTokens"],
            &stats["outputTokens"],
            Some(&stats["totalTokens"]),
        );
    }
    put(&mut result, "trace", &value["trace"]);
    Ok(result)
}

pub(in crate::ai) fn native_coordinates(ctx: &HttpCtx, format: &str) -> (Option<String>, bool) {
    let coordinates = match format {
        "bedrock" => ctx
            .request
            .path
            .rsplit_once("/model/")
            .and_then(|(_, path)| path.split_once('/')),
        "gemini" => ctx
            .request
            .path
            .rsplit_once("/models/")
            .and_then(|(_, path)| path.split_once(':')),
        _ => None,
    };
    let model = ctx.uri_captures.get("model").map(String::as_str);
    let operation = ctx.uri_captures.get("operation").map(String::as_str);
    let (model, operation) = match (model, operation) {
        (Some(model), Some(operation)) => (Some(model), Some(operation)),
        _ => coordinates.map_or((model, operation), |(m, o)| (Some(m), Some(o))),
    };
    let model = model.map(|m| {
        percent_encoding::percent_decode_str(m)
            .decode_utf8_lossy()
            .into_owned()
    });
    (
        model,
        matches!(operation, Some("converse-stream" | "streamGenerateContent")),
    )
}

pub(in crate::ai) fn normalize_native_request(body: Value, format: &str) -> Option<Value> {
    if format == "openai" {
        return Some(body);
    }
    let bedrock = format == "bedrock";
    let config = &body[if bedrock {
        "inferenceConfig"
    } else {
        "generationConfig"
    }];
    let mut out = fields(
        config,
        &[
            ("temperature", "temperature"),
            ("topP", "top_p"),
            ("topK", "top_k"),
            ("stopSequences", "stop"),
            (
                if bedrock {
                    "maxTokens"
                } else {
                    "maxOutputTokens"
                },
                "max_tokens",
            ),
        ],
    );
    let messages = &body[if bedrock { "messages" } else { "contents" }];
    let system = if bedrock {
        &body["system"][0]["text"]
    } else {
        let parts = &body["system_instruction"]["parts"];
        parts.get("text").unwrap_or(&parts[0]["text"])
    };
    let mut normalized = Vec::new();
    if let Some(text) = system.as_str() {
        normalized.push(json!({"role": "system", "content": [{"type": "text", "text": text}]}));
    }
    let messages = if !bedrock && messages.is_object() {
        std::slice::from_ref(messages)
    } else {
        array(messages)
    };
    for message in messages {
        let mut item = json!({});
        if let Some(role) = message["role"].as_str() {
            item["role"] = Value::from(match role {
                "human" => "user",
                "model" => "assistant",
                "function" => "tool",
                _ => role,
            });
        }
        let parts = &message[if bedrock { "content" } else { "parts" }];
        let parts = if parts.is_object() {
            std::slice::from_ref(parts)
        } else {
            array(parts)
        };
        let mut content = Vec::new();
        let mut calls = Vec::new();
        for part in parts {
            if let Some(text) = part.get("text") {
                content.push(json!({"type": "text", "text": text}));
            } else if let Some(image) = part.get("image") {
                if let (Some(mime), Some(bytes)) =
                    (image["format"].as_str(), image["source"]["bytes"].as_str())
                {
                    content.push(json!({"type": "image_url", "image_url": {"url": format!("data:image/{mime};base64,{bytes}")}}));
                }
            } else if let Some(inline) = part.get("inline_data").or_else(|| part.get("inlineData"))
            {
                if let (Some(mime), Some(bytes)) = (
                    inline["mime_type"]
                        .as_str()
                        .or_else(|| inline["mimeType"].as_str()),
                    inline["data"].as_str(),
                ) {
                    content.push(json!({"type": "image_url", "image_url": {"url": format!("data:{mime};base64,{bytes}")}}));
                }
            } else if let Some(file) = part.get("file_data").or_else(|| part.get("fileData")) {
                let url = file.get("file_uri").unwrap_or(&file["fileUri"]);
                content.push(json!({"type": "image_url", "image_url": {"url": url}}));
            } else if let Some(tool) = part.get("toolUse") {
                let input = tool.get("input").cloned().unwrap_or_else(|| json!({}));
                calls.push(json!({"type": "function", "id": tool["toolUseId"], "function": {"name": tool["name"], "arguments": input.to_string()}}));
            } else if let Some(tool) = part.get("functionCall") {
                calls.push(json!({"type": "function", "function": {"name": tool["name"], "id": tool["name"], "arguments": tool["args"].to_string()}}));
            } else if let Some(tool) = part.get("toolResult") {
                item["role"] = Value::from("tool");
                put(&mut item, "tool_call_id", &tool["toolUseId"]);
                item["content"] = Value::from(tool["content"][0]["json"].to_string());
            } else if let Some(tool) = part.get("function_response") {
                put(&mut item, "content", &tool["response"]["content"]);
            }
        }
        if !content.is_empty() {
            item["content"] = Value::Array(content);
        }
        if !calls.is_empty() {
            item["tool_calls"] = Value::Array(calls);
        }
        normalized.push(item);
    }
    if !normalized.is_empty() {
        out["messages"] = Value::Array(normalized);
    }
    let tools: Vec<_> = if bedrock {
        array(&body["toolConfig"]["tools"])
            .iter()
            .filter_map(|t| {
                let spec = t.get("toolSpec")?;
                let mut function =
                    fields(spec, &[("name", "name"), ("description", "description")]);
                put(&mut function, "parameters", &spec["inputSchema"]["json"]);
                Some(json!({"type": "function", "function": function}))
            })
            .collect()
    } else {
        array(&body["tools"][0]["function_declarations"])
            .iter()
            .map(|function| json!({"type": "function", "function": function}))
            .collect()
    };
    if !tools.is_empty() {
        out["tools"] = Value::Array(tools);
    }
    Some(out)
}
