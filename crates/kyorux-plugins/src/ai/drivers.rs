use std::fmt::Write;

use bytes::Bytes;
use serde_json::{Value, json};

use super::{
    schema::{Model, Provider, Route},
    truthy,
};

pub(super) mod native;
pub(super) use native::{native_coordinates, normalize_native_request};

pub(super) fn put(to: &mut Value, key: &str, from: &Value) {
    if !from.is_null() {
        to[key] = from.clone();
    }
}

pub(super) fn fields(from: &Value, mapping: &[(&str, &str)]) -> Value {
    let mut result = json!({});
    for (source, destination) in mapping {
        put(&mut result, destination, &from[source]);
    }
    result
}

fn move_field(value: &mut Value, source: &str, target: &str) {
    if let Some(value) = value.as_object_mut()
        && let Some(field) = value.remove(source)
    {
        value.insert(target.into(), field);
    }
}

pub(super) fn array(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

pub(super) fn format(model: &Model) -> &str {
    match model.provider {
        Provider::Mistral => model.options["mistral_format"].as_str().unwrap_or("openai"),
        Provider::Llama2 => model.options["llama2_format"].as_str().unwrap_or("openai"),
        _ => "openai",
    }
}

pub(super) fn to_provider(mut req: Value, model: &Model, route: Route) -> Result<Value, String> {
    if route == Route::Preserve {
        return Ok(req);
    }
    let provider = model.provider;
    if matches!(provider, Provider::Gemini | Provider::Bedrock) && route != Route::Chat {
        return Err(format!(
            "no transformer available to format {}://{}",
            provider.name(),
            route.name()
        ));
    }
    if !req.is_object() {
        return Err(format!(
            "error transforming to {}://{}",
            provider.name(),
            route.name()
        ));
    }
    for option in ["temperature", "max_tokens", "top_p", "top_k"] {
        put(&mut req, option, &model.options[option]);
    }
    if provider != Provider::HuggingFace {
        req["stream"] = Value::Bool(truthy(&req["stream"]));
    }
    if let Some(name) = &model.name {
        req["model"] = Value::from(name.as_str());
    }

    let result = match provider {
        Provider::OpenAi | Provider::Azure => openai_request(req),
        Provider::Mistral | Provider::Llama2 => match format(model) {
            "raw" => llama_raw_request(&req),
            "ollama" => ollama_request(&req),
            _ => openai_request(req),
        },
        Provider::Anthropic => anthropic_request(&req, route),
        Provider::Cohere if truthy(&req["tools"]) => openai_request(req),
        Provider::Cohere => cohere_request(req),
        Provider::Gemini => return native::gemini_request(&req, model),
        Provider::Bedrock => return native::bedrock_request(&req, model),
        Provider::HuggingFace => huggingface_request(req, model, route),
    };
    Ok(result)
}

fn openai_request(mut request: Value) -> Value {
    request
        .as_object_mut()
        .expect("checked request object")
        .remove("top_k");
    request
}

fn llama_raw_request(req: &Value) -> Value {
    let input = if let Some(prompt) = req["prompt"].as_str() {
        format!("<s> [INST] <<SYS>> You are a helpful assistant. <<SYS>> {prompt} [/INST]")
    } else {
        let mut input = String::new();
        for (i, message) in array(&req["messages"]).iter().enumerate() {
            let content = message["content"].as_str().unwrap_or_default();
            match (i, message["role"].as_str()) {
                (0, _) => write!(input, "<s>[INST] <<SYS>> {content} <</SYS>>"),
                (1, _) => write!(input, " {content} [/INST]"),
                (_, Some("system")) => write!(input, " {content} </s>"),
                (_, Some("user")) => write!(input, " <s>[INST] {content} [/INST]"),
                _ => Ok(()),
            }
            .expect("String writes cannot fail");
        }
        input
    };
    json!({
        "inputs": input,
        "parameters": fields(req, &[
            ("max_tokens", "max_new_tokens"), ("top_p", "top_p"), ("top_k", "top_k"),
            ("temperature", "temperature"), ("stream", "stream"),
        ]),
    })
}

fn ollama_request(req: &Value) -> Value {
    let mut result = fields(
        req,
        &[
            ("model", "model"),
            ("messages", "messages"),
            ("prompt", "prompt"),
            ("stream", "stream"),
            ("tools", "tools"),
            ("tool_choice", "tool_choice"),
        ],
    );
    result["options"] = fields(
        req,
        &[
            ("max_tokens", "num_predict"),
            ("temperature", "temperature"),
            ("top_p", "top_p"),
            ("top_k", "top_k"),
        ],
    );
    result
}

fn anthropic_request(req: &Value, route: Route) -> Value {
    let mut result = fields(
        req,
        &[
            ("model", "model"),
            ("temperature", "temperature"),
            ("stream", "stream"),
        ],
    );
    if route == Route::Completions {
        let prompt = req["prompt"].as_str().unwrap_or_default();
        result["prompt"] = Value::from(format!("Human: {prompt}\n\nAssistant:"));
        put(&mut result, "max_tokens_to_sample", &req["max_tokens"]);
        return result;
    }

    let mut messages = Vec::new();
    for message in array(&req["messages"]) {
        match message["role"].as_str() {
            Some("assistant") if truthy(&message["tool_calls"]) => {
                let content = array(&message["tool_calls"])
                    .iter()
                    .map(|call| {
                        let mut tool = fields(call, &[("id", "id")]);
                        tool["type"] = Value::from("tool_use");
                        put(&mut tool, "name", &call["function"]["name"]);
                        if let Some(input) = call["function"]["arguments"]
                            .as_str()
                            .and_then(|s| serde_json::from_str::<Value>(s).ok())
                        {
                            tool["input"] = input;
                        }
                        tool
                    })
                    .collect::<Vec<_>>();
                messages.push(json!({"role": "assistant", "content": content}));
            }
            Some("tool") => {
                let mut tool = fields(
                    message,
                    &[("tool_call_id", "tool_use_id"), ("content", "content")],
                );
                tool["type"] = Value::from("tool_result");
                messages.push(json!({"role": "user", "content": [tool]}));
            }
            Some("user" | "assistant") => messages.push(message.clone()),
            _ => put(&mut result, "system", &message["content"]),
        }
    }
    result["messages"] = Value::Array(messages);
    put(&mut result, "max_tokens", &req["max_tokens"]);
    if truthy(&req["tools"]) {
        result["tools"] = Value::Array(
            array(&req["tools"])
                .iter()
                .filter_map(|tool| {
                    let mut f = tool.get("function")?.clone();
                    move_field(&mut f, "parameters", "input_schema");
                    Some(f)
                })
                .collect(),
        );
    }
    let choice = match req["tool_choice"].as_str() {
        Some("required") => Some(json!({"type": "any"})),
        Some(s @ ("none" | "auto")) => Some(json!({"type": s})),
        _ if req["tool_choice"]["type"] == "function" => req["tool_choice"]["function"]["name"]
            .as_str()
            .map(|name| json!({"type": "tool", "name": name})),
        _ => None,
    };
    if let Some(choice) = choice {
        result["tool_choice"] = choice;
    }
    result
}

fn cohere_request(mut req: Value) -> Value {
    move_field(&mut req, "top_p", "p");
    move_field(&mut req, "top_k", "k");
    if let Some(Value::Array(mut messages)) = req.as_object_mut().and_then(|o| o.remove("messages"))
        && let Some(last) = messages.pop()
    {
        put(&mut req, "message", &last["content"]);
        if !messages.is_empty() {
            req["chat_history"] = Value::Array(
                messages
                    .iter()
                    .map(|message| {
                        let mut result = fields(message, &[("content", "message")]);
                        result["role"] = Value::from(match message["role"].as_str() {
                            Some("assistant" | "CHATBOT") => "CHATBOT",
                            _ => "USER",
                        });
                        result
                    })
                    .collect(),
            );
        }
    }
    req
}

fn huggingface_request(mut req: Value, model: &Model, route: Route) -> Value {
    let mut parameters = req
        .get("parameters")
        .filter(|p| p.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    for field in ["top_k", "top_p", "temperature"] {
        if parameters[field].is_null() {
            put(&mut parameters, field, &req[field]);
        }
        req.as_object_mut().unwrap().remove(field);
    }
    if parameters["max_tokens"].is_null() {
        let key = if truthy(&req["messages"]) {
            "max_length"
        } else {
            "max_new_tokens"
        };
        put(&mut parameters, key, &req["max_tokens"]);
    }
    req.as_object_mut().unwrap().remove("max_tokens");
    if route == Route::Completions {
        move_field(&mut req, "prompt", "inputs");
    }
    req["options"] = json!({
        "use_cache": truthy(&model.options["huggingface"]["use_cache"]),
        "wait_for_model": truthy(&model.options["huggingface"]["wait_for_model"]),
    });
    req["parameters"] = parameters;
    req
}

pub(super) fn usage(prompt: &Value, completion: &Value, total: Option<&Value>) -> Value {
    let mut result = json!({});
    put(&mut result, "prompt_tokens", prompt);
    put(&mut result, "completion_tokens", completion);
    if let Some(total) = total {
        put(&mut result, "total_tokens", total);
    } else if let Some((p, c)) = prompt.as_u64().zip(completion.as_u64()) {
        result["total_tokens"] = Value::from(p.saturating_add(c));
    }
    result
}

fn choice(route: Route, text: &Value, finish: &Value) -> Value {
    let mut choice = json!({"index": 0});
    put(&mut choice, "finish_reason", finish);
    if route == Route::Completions {
        put(&mut choice, "text", text);
    } else {
        choice["message"] = json!({"role": "assistant"});
        put(&mut choice["message"], "content", text);
    }
    choice
}

fn object(route: Route) -> &'static str {
    if route == Route::Completions {
        "text_completion"
    } else {
        "chat.completion"
    }
}

pub(super) fn from_provider(body: Bytes, model: &Model, route: Route) -> Result<Bytes, String> {
    let provider = model.provider;
    if matches!(provider, Provider::Bedrock | Provider::Gemini) && route != Route::Chat {
        return Err(format!(
            "no transformer available from format {}://{}",
            provider.name(),
            route.name()
        ));
    }
    let error = |message: &str| {
        format!(
            "transformation failed from type {}://{}: {message}",
            provider.name(),
            route.name()
        )
    };
    let openai = matches!(provider, Provider::OpenAi | Provider::Azure)
        || (matches!(provider, Provider::Mistral | Provider::Llama2) && format(model) == "openai");
    let provider_decode_error = match provider {
        Provider::Gemini => "failed to decode response from Gemini".to_owned(),
        Provider::Bedrock => "failed to decode response from Bedrock".to_owned(),
        Provider::HuggingFace => "Failed to decode response".to_owned(),
        _ if openai => format!("failed to decode {} response", route.name()),
        _ if format(model) == "ollama" => "failed to decode ollama response".to_owned(),
        _ => format!("failed to decode {} response", provider.name()),
    };
    let value: Value = serde_json::from_slice(&body).map_err(|_| error(&provider_decode_error))?;
    if openai {
        return if truthy(&value["choices"]) {
            Ok(body)
        } else {
            Err(error(&format!(
                "'choices' not in {} response",
                route.name()
            )))
        };
    }
    let translated = match provider {
        Provider::Anthropic => anthropic_response(&value, route),
        Provider::Cohere => cohere_response(&value, model, route),
        Provider::Mistral | Provider::Llama2 if format(model) == "ollama" => {
            Ok(ollama_response(&value, model, route))
        }
        Provider::Llama2 => llama_raw_response(&value, route),
        Provider::Gemini => native::gemini_response(&value, model),
        Provider::Bedrock => native::bedrock_response(&value, model),
        Provider::HuggingFace => {
            let detail = [&value["error"], &value["message"]]
                .into_iter()
                .find(|value| truthy(value));
            if let Some(detail) = detail {
                let message = detail.as_str().map_or_else(
                    || "unexpected_error".to_owned(),
                    |detail| format!("API error: {detail}"),
                );
                return Err(error(&message));
            }
            huggingface_response(&value, model, route)
        }
        _ => unreachable!("OpenAI format handled above"),
    }
    .map_err(error)?;
    Ok(Bytes::from(translated.to_string()))
}

fn anthropic_response(value: &Value, route: Route) -> Result<Value, &'static str> {
    let mut result = fields(value, &[("model", "model")]);
    result["object"] = Value::from(object(route));
    if route == Route::Completions {
        if !truthy(&value["completion"]) {
            return Err("'completion' not in anthropic://llm/v1/chat response");
        }
        result["choices"] = json!([choice(route, &value["completion"], &value["stop_reason"])]);
        return Ok(result);
    }
    let blocks = value["content"]
        .as_array()
        .ok_or("'content' not in anthropic://llm/v1/chat response")?;
    let mut text = String::new();
    let mut tools = Vec::new();
    for (i, block) in blocks.iter().enumerate() {
        if let Some(block_text) = block["text"].as_str() {
            if i != 0 {
                text.push('\n');
            }
            text.push_str(block_text);
        }
        if block["type"] == "tool_use" {
            tools.push(json!({
                "id": block["id"], "type": "function",
                "function": {"name": block["name"], "arguments": block["input"].to_string()},
            }));
        }
    }
    let mut completion = choice(route, &Value::from(text), &value["stop_reason"]);
    if !tools.is_empty() {
        completion["message"]["tool_calls"] = Value::Array(tools);
    }
    result["choices"] = json!([completion]);
    result["usage"] = if value["usage"].is_null() {
        Value::from("no usage data returned from upstream")
    } else {
        usage(
            &value["usage"]["input_tokens"],
            &value["usage"]["output_tokens"],
            None,
        )
    };
    Ok(result)
}

fn cohere_response(value: &Value, model: &Model, route: Route) -> Result<Value, &'static str> {
    let stop = Value::from("stop");
    let (result_route, id, choices, billed) =
        if truthy(&value["prompt"]) && truthy(&value["generations"]) {
            let choices = array(&value["generations"])
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let mut item = choice(Route::Completions, &v["text"], &stop);
                    item["index"] = Value::from(i);
                    item
                })
                .collect();
            (
                Route::Completions,
                &value["id"],
                choices,
                &value["meta"]["billed_units"],
            )
        } else if truthy(&value["text"]) {
            (
                route,
                &value["generation_id"],
                vec![choice(route, &value["text"], &stop)],
                &value["meta"]["billed_units"],
            )
        } else if truthy(&value["message"]) && route == Route::Chat {
            let message = &value["message"];
            let text = message.get("tool_plan").unwrap_or(&message["content"]);
            let mut item = choice(route, text, &value["finish_reason"]);
            put(&mut item["message"], "tool_calls", &message["tool_calls"]);
            (
                route,
                &value["id"],
                vec![item],
                &value["usage"]["billed_units"],
            )
        } else {
            return Err("'text' or 'generations' missing from cohere response body");
        };
    let mut result = json!({
        "model": model.name, "object": object(result_route), "choices": choices,
        "usage": usage(&billed["input_tokens"], &billed["output_tokens"], None),
    });
    put(&mut result, "id", id);
    Ok(result)
}

fn ollama_response(value: &Value, model: &Model, route: Route) -> Value {
    let prompt = Value::from(value["prompt_eval_count"].as_u64().unwrap_or(0));
    let completion = Value::from(value["eval_count"].as_u64().unwrap_or(0));
    let reason = value["finish_reason"].as_str().unwrap_or_else(|| {
        if !value["eval_count"].is_null() && value["eval_count"] == model.options["max_tokens"] {
            "length"
        } else {
            "stop"
        }
    });
    let mut item = if route == Route::Chat {
        let mut item = json!({"index": 0, "finish_reason": reason});
        put(&mut item, "message", &value["message"]);
        item
    } else {
        choice(route, &value["response"], &Value::Null)
    };
    let mut result = fields(value, &[("model", "model"), ("created_at", "created")]);
    result["object"] = Value::from(object(route));
    result["choices"] = json!([item.take()]);
    result["usage"] = usage(&prompt, &completion, None);
    result
}

fn llama_raw_response(value: &Value, route: Route) -> Result<Value, &'static str> {
    let data = value["data"]
        .as_array()
        .filter(|a| a.len() <= 1)
        .ok_or("cannot parse response from llama2 endpoint")?;
    let text = data
        .first()
        .and_then(|v| v["generated_text"].as_str())
        .ok_or("response data is empty from llama2 endpoint")?;
    let text = text
        .rsplit("[/INST]")
        .find(|part| !part.is_empty())
        .ok_or("response did not contain a system reply")?
        .trim();
    let mut result = json!({"object": object(route), "choices": [choice(route, &Value::from(text), &Value::Null)]});
    put(&mut result, "usage", &value["usage"]);
    Ok(result)
}

fn huggingface_response(value: &Value, model: &Model, route: Route) -> Result<Value, &'static str> {
    let choices =
        if let Some(text) = value[0]["generated_text"].as_str() {
            vec![json!({"message": {"content": text}, "index": 0, "finish_reason": "complete"})]
        } else if let Some(choices) = value["choices"].as_array() {
            choices.iter().enumerate().map(|(index, item)| {
            let text = item["message"]["content"].as_str().unwrap_or_default();
            json!({"message": {"content": text}, "index": index, "finish_reason": "complete"})
        }).collect()
        } else {
            return Err("Invalid response format");
        };
    Ok(json!({
        "model": model.name, "object": value["object"].as_str().unwrap_or(route.name()),
        "choices": choices, "usage": value.get("usage").cloned().unwrap_or_else(|| json!({})),
    }))
}
