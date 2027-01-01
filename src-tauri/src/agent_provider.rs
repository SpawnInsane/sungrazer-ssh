//! Provider wire layer for the AI agent: request and response translation for
//! the chat-completions and messages schemas, connection testing, and model
//! listing.
//!
//! Every translation step is a pure function so the agent tool loop never
//! branches on the provider. HTTP requests are non-streaming JSON with redirects
//! disabled, bounded connect and total timeouts, and a response body cap. Errors
//! are short controlled sentences; API keys, request headers and raw response
//! bodies never appear in them.

use crate::agent::{ProviderProfile, ProviderProtocol};
use reqwest::header::HeaderMap;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Default endpoint for chat-completions profiles.
pub(crate) const CHAT_COMPLETIONS_DEFAULT_BASE_URL: &str = "https://api.openai.com/v1";
/// Default endpoint for messages profiles.
pub(crate) const MESSAGES_DEFAULT_BASE_URL: &str = "https://api.anthropic.com/v1";
/// Default endpoint for OpenRouter chat-completions profiles.
pub(crate) const OPENROUTER_DEFAULT_BASE_URL: &str = "https://openrouter.ai/api/v1";
/// Default endpoint for OpenCode Go chat-completions profiles.
pub(crate) const OPENCODE_GO_DEFAULT_BASE_URL: &str = "https://opencode.ai/inference/go/openai/v1";

/// Version header pair required by the messages wire schema. This is the only
/// place the protocol's header literal appears; nothing else names it.
const MESSAGES_VERSION_HEADER: (&str, &str) = ("anthropic-version", "2023-06-01");

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const RESPONSE_LIMIT: usize = 4 * 1024 * 1024;
const MALFORMED_RESPONSE: &str = "The provider returned an unexpected response.";

/// One tool call requested by the model. `arguments` is the JSON text of the
/// call arguments.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct ToolCall {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) arguments: String,
}

/// One assistant reply: text and any tool calls.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct AssistantTurn {
    pub(crate) text: String,
    pub(crate) tool_calls: Vec<ToolCall>,
}

/// A message in the canonical conversation sent to a provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ChatMessage {
    User(String),
    Assistant(AssistantTurn),
    ToolResult { call_id: String, content: String },
}

/// A tool the model may call, in schema-neutral form.
pub(crate) struct ToolSpec {
    pub(crate) name: &'static str,
    pub(crate) description: &'static str,
    pub(crate) input_schema: serde_json::Value,
}

/// Outcome of a connection test.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProviderTestOutcome {
    pub(crate) latency_ms: u64,
}

/// Token and cost accounting reported by a provider response.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct CompletionUsage {
    pub(crate) input_tokens: Option<u64>,
    pub(crate) output_tokens: Option<u64>,
    pub(crate) cached_tokens: Option<u64>,
    pub(crate) cost_usd: Option<f64>,
    pub(crate) estimated: bool,
}

/// Rate-limit headers captured beside one response. Reset times are absolute
/// Unix epoch milliseconds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RateLimits {
    pub(crate) requests_limit: Option<u64>,
    pub(crate) requests_remaining: Option<u64>,
    pub(crate) requests_reset_ms: Option<i64>,
    pub(crate) tokens_limit: Option<u64>,
    pub(crate) tokens_remaining: Option<u64>,
    pub(crate) tokens_reset_ms: Option<i64>,
}

impl RateLimits {
    /// Fold a newer response's headers over the previous snapshot, leaving
    /// fields the newer response omitted unchanged.
    pub(crate) fn merge_from(&mut self, newer: &RateLimits) {
        if newer.requests_limit.is_some() {
            self.requests_limit = newer.requests_limit;
        }
        if newer.requests_remaining.is_some() {
            self.requests_remaining = newer.requests_remaining;
        }
        if newer.requests_reset_ms.is_some() {
            self.requests_reset_ms = newer.requests_reset_ms;
        }
        if newer.tokens_limit.is_some() {
            self.tokens_limit = newer.tokens_limit;
        }
        if newer.tokens_remaining.is_some() {
            self.tokens_remaining = newer.tokens_remaining;
        }
        if newer.tokens_reset_ms.is_some() {
            self.tokens_reset_ms = newer.tokens_reset_ms;
        }
    }
}

/// Successful provider completion with the metadata needed for local
/// accounting.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct CompletionOutcome {
    pub(crate) turn: AssistantTurn,
    pub(crate) usage: CompletionUsage,
    pub(crate) rate_limits: RateLimits,
    pub(crate) received_at_ms: i64,
}

/// Failed provider completion. Rate headers and any usage returned alongside
/// an unusable reply are preserved so error paths are still accounted for.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CompletionFailure {
    pub(crate) message: String,
    pub(crate) usage: CompletionUsage,
    pub(crate) rate_limits: RateLimits,
    pub(crate) received_at_ms: i64,
}

/// One subscription usage window reported by a key-budget endpoint.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UsageWindow {
    pub(crate) label: String,
    pub(crate) remaining_percent: u8,
    pub(crate) reset_ms: Option<i64>,
}

/// Key-budget snapshot from a provider's supported usage endpoint.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct KeyBudget {
    pub(crate) remaining_usd: Option<f64>,
    pub(crate) limit_usd: Option<f64>,
    pub(crate) windows: Vec<UsageWindow>,
}

fn current_time_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Canonical provider identifier shown to the frontend and used for local
/// accounting labels.
pub(crate) fn provider_name(profile: &ProviderProfile) -> &'static str {
    let base = profile.base_url.trim_end_matches('/');
    match profile.protocol {
        ProviderProtocol::ChatCompletions | ProviderProtocol::CustomEndpoint => {
            if base.eq_ignore_ascii_case(OPENROUTER_DEFAULT_BASE_URL) {
                "openrouter"
            } else if base.eq_ignore_ascii_case(OPENCODE_GO_DEFAULT_BASE_URL) {
                "opencode-go"
            } else if base.eq_ignore_ascii_case(CHAT_COMPLETIONS_DEFAULT_BASE_URL) {
                "openai"
            } else {
                "custom"
            }
        }
        ProviderProtocol::Messages => {
            if base.eq_ignore_ascii_case(MESSAGES_DEFAULT_BASE_URL) {
                "anthropic"
            } else {
                "custom"
            }
        }
    }
}

/// Exact key-budget endpoint supported by a profile, or `None` when the
/// provider has no public key-scoped budget endpoint. Only the preset base
/// URLs are recognized so a key is never sent to a derived custom path.
pub(crate) fn key_budget_url(profile: &ProviderProfile) -> Option<String> {
    let base = profile.base_url.trim_end_matches('/');
    match profile.protocol {
        ProviderProtocol::ChatCompletions | ProviderProtocol::CustomEndpoint => {
            if base.eq_ignore_ascii_case(OPENROUTER_DEFAULT_BASE_URL) {
                Some(format!("{base}/key"))
            } else if base.eq_ignore_ascii_case(OPENCODE_GO_DEFAULT_BASE_URL) {
                Some("https://opencode.ai/inference/go/v1/usage".to_owned())
            } else {
                None
            }
        }
        ProviderProtocol::Messages => None,
    }
}

/// Built-in base URL for a profile type, or none for a custom endpoint.
pub(crate) fn default_base_url(protocol: ProviderProtocol) -> Option<&'static str> {
    match protocol {
        ProviderProtocol::ChatCompletions => Some(CHAT_COMPLETIONS_DEFAULT_BASE_URL),
        ProviderProtocol::Messages => Some(MESSAGES_DEFAULT_BASE_URL),
        ProviderProtocol::CustomEndpoint => None,
    }
}

/// Join a profile's base URL (which may carry a path prefix) with an endpoint
/// path, trimming any trailing slash from the base URL.
pub(crate) fn endpoint_url(profile: &ProviderProfile, path: &str) -> String {
    format!(
        "{}/{}",
        profile.base_url.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// Request headers for one provider call. Content type is always present; the
/// auth header is added only when a non-empty API key is supplied.
pub(crate) fn request_headers(
    protocol: ProviderProtocol,
    api_key: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut headers = vec![("content-type", "application/json".to_owned())];
    // The messages schema requires its version header on every request, even
    // when no key is supplied.
    if protocol == ProviderProtocol::Messages {
        headers.push((
            MESSAGES_VERSION_HEADER.0,
            MESSAGES_VERSION_HEADER.1.to_owned(),
        ));
    }
    if let Some(key) = api_key.filter(|key| !key.is_empty()) {
        match protocol {
            ProviderProtocol::ChatCompletions | ProviderProtocol::CustomEndpoint => {
                headers.push(("authorization", format!("Bearer {key}")));
            }
            ProviderProtocol::Messages => {
                headers.push(("x-api-key", key.to_owned()));
            }
        }
    }
    headers
}

/// Build the JSON request body for a profile's wire schema.
pub(crate) fn request_body(
    profile: &ProviderProfile,
    system: &str,
    messages: &[ChatMessage],
    tools: &[ToolSpec],
    max_tokens: u32,
) -> Result<Value, String> {
    match profile.protocol {
        ProviderProtocol::ChatCompletions | ProviderProtocol::CustomEndpoint => {
            chat_completions_body(profile, system, messages, tools, max_tokens)
        }
        ProviderProtocol::Messages => messages_body(profile, system, messages, tools, max_tokens),
    }
}

fn chat_completions_body(
    profile: &ProviderProfile,
    system: &str,
    messages: &[ChatMessage],
    tools: &[ToolSpec],
    max_tokens: u32,
) -> Result<Value, String> {
    let mut wire_messages = Vec::with_capacity(messages.len() + usize::from(!system.is_empty()));
    if !system.is_empty() {
        wire_messages.push(json!({ "role": "system", "content": system }));
    }
    for message in messages {
        match message {
            ChatMessage::User(text) => {
                wire_messages.push(json!({ "role": "user", "content": text }));
            }
            ChatMessage::Assistant(turn) => {
                let content = if turn.tool_calls.is_empty() {
                    Value::String(turn.text.clone())
                } else if turn.text.is_empty() {
                    Value::Null
                } else {
                    Value::String(turn.text.clone())
                };
                let mut wire = Map::new();
                wire.insert("role".into(), Value::String("assistant".into()));
                wire.insert("content".into(), content);
                if !turn.tool_calls.is_empty() {
                    let calls: Vec<Value> = turn
                        .tool_calls
                        .iter()
                        .map(|call| {
                            json!({
                                "id": call.id,
                                "type": "function",
                                "function": {
                                    "name": call.name,
                                    "arguments": call.arguments,
                                },
                            })
                        })
                        .collect();
                    wire.insert("tool_calls".into(), Value::Array(calls));
                }
                wire_messages.push(Value::Object(wire));
            }
            ChatMessage::ToolResult { call_id, content } => {
                wire_messages.push(json!({
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": content,
                }));
            }
        }
    }

    let mut body = Map::new();
    body.insert("model".into(), Value::String(profile.model.clone()));
    body.insert("max_tokens".into(), json!(max_tokens));
    body.insert("messages".into(), Value::Array(wire_messages));
    if !tools.is_empty() {
        let wire_tools: Vec<Value> = tools
            .iter()
            .map(|tool| {
                json!({
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.input_schema,
                    },
                })
            })
            .collect();
        body.insert("tools".into(), Value::Array(wire_tools));
    }
    Ok(Value::Object(body))
}

fn messages_body(
    profile: &ProviderProfile,
    system: &str,
    messages: &[ChatMessage],
    tools: &[ToolSpec],
    max_tokens: u32,
) -> Result<Value, String> {
    let mut wire_messages = Vec::with_capacity(messages.len());
    let mut index = 0;
    while index < messages.len() {
        match &messages[index] {
            ChatMessage::User(text) => {
                wire_messages.push(json!({ "role": "user", "content": text }));
                index += 1;
            }
            ChatMessage::Assistant(turn) => {
                let mut blocks = Vec::new();
                if !turn.text.is_empty() {
                    blocks.push(json!({ "type": "text", "text": turn.text }));
                }
                for call in &turn.tool_calls {
                    let parsed: Value = serde_json::from_str(&call.arguments).map_err(|_| {
                        "The tool call arguments must be valid JSON text.".to_string()
                    })?;
                    if !parsed.is_object() {
                        return Err("The tool call arguments must be a JSON object.".into());
                    }
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": parsed,
                    }));
                }
                if blocks.is_empty() {
                    return Err("The assistant message has neither text nor tool calls.".into());
                }
                wire_messages.push(json!({ "role": "assistant", "content": blocks }));
                index += 1;
            }
            ChatMessage::ToolResult { .. } => {
                // Consecutive tool results share one user message.
                let mut blocks = Vec::new();
                while let Some(ChatMessage::ToolResult { call_id, content }) = messages.get(index) {
                    blocks.push(json!({
                        "type": "tool_result",
                        "tool_use_id": call_id,
                        "content": content,
                    }));
                    index += 1;
                }
                wire_messages.push(json!({ "role": "user", "content": blocks }));
            }
        }
    }

    let mut body = Map::new();
    body.insert("model".into(), Value::String(profile.model.clone()));
    body.insert("max_tokens".into(), json!(max_tokens));
    if !system.is_empty() {
        body.insert("system".into(), Value::String(system.to_owned()));
    }
    body.insert("messages".into(), Value::Array(wire_messages));
    if !tools.is_empty() {
        let wire_tools: Vec<Value> = tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.input_schema,
                })
            })
            .collect();
        body.insert("tools".into(), Value::Array(wire_tools));
    }
    Ok(Value::Object(body))
}

/// Parse one assistant reply from a response body in the given protocol schema.
pub(crate) fn parse_turn(
    protocol: ProviderProtocol,
    body: &Value,
) -> Result<AssistantTurn, String> {
    match protocol {
        ProviderProtocol::ChatCompletions | ProviderProtocol::CustomEndpoint => {
            parse_chat_completions_turn(body)
        }
        ProviderProtocol::Messages => parse_messages_turn(body),
    }
}

fn parse_chat_completions_turn(body: &Value) -> Result<AssistantTurn, String> {
    let malformed = || MALFORMED_RESPONSE.to_string();
    let message = body
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .and_then(|choice| choice.get("message"))
        .and_then(Value::as_object)
        .ok_or_else(malformed)?;

    let text = match message.get("content") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(_) => return Err(malformed()),
    };

    let mut tool_calls = Vec::new();
    match message.get("tool_calls") {
        None | Some(Value::Null) => {}
        Some(Value::Array(entries)) => {
            for entry in entries {
                let function = entry
                    .get("function")
                    .and_then(Value::as_object)
                    .ok_or_else(malformed)?;
                let id = entry
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(malformed)?
                    .to_owned();
                let name = function
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(malformed)?
                    .to_owned();
                let arguments = match function.get("arguments") {
                    None => "{}".to_owned(),
                    Some(Value::String(arguments)) => arguments.clone(),
                    Some(_) => return Err(malformed()),
                };
                tool_calls.push(ToolCall {
                    id,
                    name,
                    arguments,
                });
            }
        }
        Some(_) => return Err(malformed()),
    }

    Ok(AssistantTurn { text, tool_calls })
}

fn parse_messages_turn(body: &Value) -> Result<AssistantTurn, String> {
    let malformed = || MALFORMED_RESPONSE.to_string();
    let blocks = body
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(malformed)?;

    let mut texts = Vec::new();
    let mut tool_calls = Vec::new();
    for block in blocks {
        let block = block.as_object().ok_or_else(malformed)?;
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                let text = block
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or_else(malformed)?;
                texts.push(text.to_owned());
            }
            Some("tool_use") => {
                let id = block
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(malformed)?
                    .to_owned();
                let name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(malformed)?
                    .to_owned();
                let input = block.get("input").ok_or_else(malformed)?;
                let arguments = serde_json::to_string(input).map_err(|_| malformed())?;
                tool_calls.push(ToolCall {
                    id,
                    name,
                    arguments,
                });
            }
            // Unknown block kinds (for example reasoning blocks) are ignored.
            _ => {}
        }
    }

    Ok(AssistantTurn {
        text: texts.join("\n"),
        tool_calls,
    })
}

/// Parse a model-list response: `data` must be an array of objects with string
/// `id` fields. Entries without a string id are skipped; duplicates are removed
/// preserving first-seen order.
pub(crate) fn parse_models(body: &Value) -> Result<Vec<String>, String> {
    let data = body
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| MALFORMED_RESPONSE.to_string())?;
    let mut seen = std::collections::HashSet::new();
    let mut models = Vec::new();
    for entry in data {
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        if seen.insert(id.to_owned()) {
            models.push(id.to_owned());
        }
    }
    Ok(models)
}

fn build_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|_| "Could not prepare the provider request.".to_string())
}

/// Build the dynamic session header pair for a profile when one is configured.
/// The header name comes from validated profile settings; the value carries the
/// stable per-conversation identifier (or the profile id for draft requests).
fn session_header_pair(
    profile: &ProviderProfile,
    value: &str,
) -> Result<Option<(reqwest::header::HeaderName, reqwest::header::HeaderValue)>, String> {
    let Some(name) = profile.session_header.as_deref() else {
        return Ok(None);
    };
    let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| "The provider session header could not be sent.".to_string())?;
    let value = reqwest::header::HeaderValue::from_str(value)
        .map_err(|_| "The provider session header could not be sent.".to_string())?;
    Ok(Some((name, value)))
}

fn apply_headers(
    mut request: reqwest::RequestBuilder,
    profile: &ProviderProfile,
    api_key: Option<&str>,
    session_value: &str,
) -> Result<reqwest::RequestBuilder, String> {
    for (name, value) in request_headers(profile.protocol, api_key) {
        let value = reqwest::header::HeaderValue::from_str(&value)
            .map_err(|_| "The provider API key could not be sent.".to_string())?;
        request = request.header(reqwest::header::HeaderName::from_static(name), value);
    }
    if let Some((name, value)) = session_header_pair(profile, session_value)? {
        request = request.header(name, value);
    }
    Ok(request)
}

fn endpoint_path(protocol: ProviderProtocol) -> &'static str {
    match protocol {
        ProviderProtocol::ChatCompletions | ProviderProtocol::CustomEndpoint => "/chat/completions",
        ProviderProtocol::Messages => "/messages",
    }
}

struct RawResponse {
    headers: HeaderMap,
    received_at_ms: i64,
    result: Result<Value, String>,
}

async fn send_and_read_raw(request: reqwest::RequestBuilder) -> RawResponse {
    let mut response = match request.send().await {
        Ok(response) => response,
        Err(error) if error.is_timeout() => {
            return RawResponse {
                headers: HeaderMap::new(),
                received_at_ms: current_time_ms(),
                result: Err("The provider endpoint timed out.".into()),
            };
        }
        Err(_) => {
            return RawResponse {
                headers: HeaderMap::new(),
                received_at_ms: current_time_ms(),
                result: Err("Could not reach the provider endpoint.".into()),
            };
        }
    };

    let headers = response.headers().clone();
    let received_at_ms = current_time_ms();
    let status = response.status();
    if !status.is_success() {
        return RawResponse {
            headers,
            received_at_ms,
            result: Err(status_message(status)),
        };
    }

    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > RESPONSE_LIMIT {
                    return RawResponse {
                        headers,
                        received_at_ms,
                        result: Err("The provider response was too large.".into()),
                    };
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => {
                return RawResponse {
                    headers,
                    received_at_ms,
                    result: Err("Could not read the provider response.".into()),
                };
            }
        }
    }

    let result = serde_json::from_slice(&body)
        .map_err(|_| "The provider returned a response that could not be read.".to_string());
    RawResponse {
        headers,
        received_at_ms,
        result,
    }
}

async fn send_and_read(request: reqwest::RequestBuilder) -> Result<Value, String> {
    send_and_read_raw(request).await.result
}

fn json_u64(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value
            .as_i64()
            .filter(|number| *number >= 0)
            .map(|number| number as u64)
    })
}

fn json_f64(value: &Value) -> Option<f64> {
    value.as_f64().filter(|number| number.is_finite())
}

fn nested_u64(object: &Map<String, Value>, path: &[&str]) -> Option<u64> {
    let mut value = object.get(*path.first()?)?;
    for key in path.iter().skip(1) {
        value = value.get(*key)?;
    }
    json_u64(value)
}

/// Read token counts, cost and estimate flag from a response body's `usage`
/// object. Missing or wrongly typed fields stay `None` rather than being
/// guessed.
pub(crate) fn parse_completion_usage(body: &Value) -> CompletionUsage {
    let Some(usage) = body.get("usage").and_then(Value::as_object) else {
        return CompletionUsage::default();
    };
    let raw_input_tokens = usage
        .get("prompt_tokens")
        .and_then(json_u64)
        .or_else(|| usage.get("input_tokens").and_then(json_u64))
        .or_else(|| nested_u64(usage, &["opencode", "tokens", "input"]));
    // Anthropic's `input_tokens` only counts tokens after the last cache
    // breakpoint. Official guidance defines total input as input_tokens +
    // cache_creation_input_tokens + cache_read_input_tokens; normalize to that
    // total so token limits and totals match OpenAI's `prompt_tokens`.
    let anthropic_cache_read = usage.get("cache_read_input_tokens").and_then(json_u64);
    let anthropic_cache_creation = usage
        .get("cache_creation_input_tokens")
        .and_then(json_u64);
    let input_tokens = if anthropic_cache_read.is_some() || anthropic_cache_creation.is_some() {
        raw_input_tokens.map(|input| {
            input
                .saturating_add(anthropic_cache_creation.unwrap_or(0))
                .saturating_add(anthropic_cache_read.unwrap_or(0))
        })
    } else {
        raw_input_tokens
    };
    let output_tokens = usage
        .get("completion_tokens")
        .and_then(json_u64)
        .or_else(|| usage.get("output_tokens").and_then(json_u64))
        .or_else(|| nested_u64(usage, &["opencode", "tokens", "output"]));
    let cached_tokens = nested_u64(usage, &["prompt_tokens_details", "cached_tokens"])
        .or_else(|| nested_u64(usage, &["input_tokens_details", "cached_tokens"]))
        .or_else(|| anthropic_cache_read)
        .or_else(|| nested_u64(usage, &["opencode", "tokens", "cache_read"]));
    let cost_usd = usage
        .get("cost")
        .and_then(json_f64)
        .filter(|cost| *cost >= 0.0);
    let estimated = nested_u64(usage, &["opencode", "estimated"])
        .map(|value| value != 0)
        .or_else(|| {
            usage
                .get("opencode")
                .and_then(|opencode| opencode.get("estimated"))
                .and_then(Value::as_bool)
        })
        .unwrap_or(false);
    CompletionUsage {
        input_tokens,
        output_tokens,
        cached_tokens,
        cost_usd,
        estimated,
    }
}

fn header_text<'a>(headers: &'a HeaderMap, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| headers.get(*name))
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn header_u64(headers: &HeaderMap, names: &[&str]) -> Option<u64> {
    header_text(headers, names).and_then(|text| text.parse::<u64>().ok())
}

fn header_reset_ms(headers: &HeaderMap, names: &[&str], received_at_ms: i64) -> Option<i64> {
    header_text(headers, names).and_then(|text| parse_reset_ms(text, received_at_ms))
}

fn parse_reset_ms(text: &str, received_at_ms: i64) -> Option<i64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(timestamp) = text.parse::<jiff::Timestamp>() {
        return Some(timestamp.as_millisecond());
    }
    if let Some(duration_ms) = parse_duration_ms(text) {
        return Some(received_at_ms.saturating_add(duration_ms));
    }
    // Numeric values are treated as seconds from receipt; large values are
    // accepted as an absolute epoch timestamp.
    let numeric = text.parse::<i64>().ok()?;
    if numeric <= 0 {
        return Some(received_at_ms);
    }
    if numeric >= 1_000_000_000_000 {
        Some(numeric)
    } else if numeric >= 1_000_000_000 {
        Some(numeric.saturating_mul(1000))
    } else {
        Some(received_at_ms.saturating_add(numeric.saturating_mul(1000)))
    }
}

/// Parse a retry/rate-limit reset duration such as `1s`, `6m0s` or `500ms`.
fn parse_duration_ms(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut total = 0.0_f64;
    let mut components = 0;
    while index < bytes.len() {
        let number_start = index;
        let mut saw_digit = false;
        let mut saw_dot = false;
        while index < bytes.len() {
            let byte = bytes[index];
            if byte.is_ascii_digit() {
                saw_digit = true;
                index += 1;
            } else if byte == b'.' && !saw_dot {
                saw_dot = true;
                index += 1;
            } else {
                break;
            }
        }
        if !saw_digit {
            return None;
        }
        let number: f64 = text[number_start..index].parse().ok()?;
        let unit_start = index;
        while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
            index += 1;
        }
        let unit = &text[unit_start..index];
        let multiplier = match unit {
            "ms" => 1.0,
            "s" => 1000.0,
            "m" => 60_000.0,
            "h" => 3_600_000.0,
            "d" => 86_400_000.0,
            _ => return None,
        };
        if !number.is_finite() || number < 0.0 {
            return None;
        }
        total += number * multiplier;
        components += 1;
    }
    if components == 0 || !total.is_finite() || total < 0.0 || total > i64::MAX as f64 {
        return None;
    }
    Some(total.round() as i64)
}

fn rate_limit_family(
    headers: &HeaderMap,
    limit_names: &[&str],
    remaining_names: &[&str],
    reset_names: &[&str],
    received_at_ms: i64,
) -> Option<(Option<u64>, Option<u64>, Option<i64>)> {
    let present = limit_names
        .iter()
        .chain(remaining_names)
        .chain(reset_names)
        .any(|name| headers.contains_key(*name));
    if !present {
        return None;
    }
    Some((
        header_u64(headers, limit_names),
        header_u64(headers, remaining_names),
        header_reset_ms(headers, reset_names, received_at_ms),
    ))
}

/// Read request and token rate-limit headers, supporting the OpenAI,
/// Anthropic, OpenRouter capacity and generic `X-RateLimit-*` families.
/// OpenAI reset values are durations, Anthropic resets are RFC 3339, and
/// OpenRouter generic resets are Unix epoch milliseconds.
pub(crate) fn parse_rate_limits(headers: &HeaderMap, received_at_ms: i64) -> RateLimits {
    let requests = [
        (
            &["x-ratelimit-limit-requests"][..],
            &["x-ratelimit-remaining-requests"][..],
            &["x-ratelimit-reset-requests"][..],
        ),
        (
            &["anthropic-ratelimit-requests-limit"][..],
            &["anthropic-ratelimit-requests-remaining"][..],
            &["anthropic-ratelimit-requests-reset"][..],
        ),
        (
            &["x-ratelimit-limit"][..],
            &["x-ratelimit-remaining"][..],
            &["x-ratelimit-reset"][..],
        ),
    ]
    .into_iter()
    .find_map(|(limit, remaining, reset)| {
        rate_limit_family(headers, limit, remaining, reset, received_at_ms)
    });
    let tokens = [
        (
            &["x-ratelimit-limit-tokens"][..],
            &["x-ratelimit-remaining-tokens"][..],
            &["x-ratelimit-reset-tokens"][..],
        ),
        (
            &["anthropic-ratelimit-tokens-limit"][..],
            &["anthropic-ratelimit-tokens-remaining"][..],
            &["anthropic-ratelimit-tokens-reset"][..],
        ),
        (
            &["x-ratelimit-limit-project-tokens"][..],
            &["x-ratelimit-remaining-project-tokens"][..],
            &["x-ratelimit-reset-project-tokens"][..],
        ),
        (
            &["anthropic-ratelimit-input-tokens-limit"][..],
            &["anthropic-ratelimit-input-tokens-remaining"][..],
            &["anthropic-ratelimit-input-tokens-reset"][..],
        ),
        (
            &["anthropic-ratelimit-output-tokens-limit"][..],
            &["anthropic-ratelimit-output-tokens-remaining"][..],
            &["anthropic-ratelimit-output-tokens-reset"][..],
        ),
    ]
    .into_iter()
    .find_map(|(limit, remaining, reset)| {
        rate_limit_family(headers, limit, remaining, reset, received_at_ms)
    });
    RateLimits {
        requests_limit: requests.and_then(|family| family.0),
        requests_remaining: requests.and_then(|family| family.1),
        requests_reset_ms: requests.and_then(|family| family.2),
        tokens_limit: tokens.and_then(|family| family.0),
        tokens_remaining: tokens.and_then(|family| family.1),
        tokens_reset_ms: tokens.and_then(|family| family.2),
    }
}

fn parse_percent(value: &Value) -> Option<u8> {
    if let Some(number) = value.as_u64() {
        return u8::try_from(number).ok().filter(|percent| *percent <= 100);
    }
    let number = value.as_f64()?;
    if number.is_finite() && (0.0..=100.0).contains(&number) && number.fract() == 0.0 {
        Some(number as u8)
    } else {
        None
    }
}

fn parse_timestamp_ms(value: &Value) -> Option<i64> {
    value
        .as_str()?
        .trim()
        .parse::<jiff::Timestamp>()
        .ok()
        .map(|timestamp| timestamp.as_millisecond())
}

/// Parse `GET https://openrouter.ai/api/v1/key` into a key-budget snapshot.
/// `effective_budget` is the enforced budget that blocks requests first
/// (guardrail/workspace/key cap); fall back to the key's own `limit` and
/// `limit_remaining` only when no effective budget is returned.
pub(crate) fn parse_openrouter_key(body: &Value) -> Result<KeyBudget, String> {
    let malformed = || MALFORMED_RESPONSE.to_string();
    let data = body
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(malformed)?;
    let effective = data.get("effective_budget").and_then(Value::as_object);
    let effective_limit = effective
        .and_then(|budget| budget.get("limit_usd"))
        .and_then(json_f64);
    let effective_remaining = effective
        .and_then(|budget| budget.get("remaining_usd"))
        .and_then(json_f64);
    let limit_usd = effective_limit.or_else(|| data.get("limit").and_then(json_f64));
    let remaining_usd =
        effective_remaining.or_else(|| data.get("limit_remaining").and_then(json_f64));
    Ok(KeyBudget {
        remaining_usd,
        limit_usd,
        windows: Vec::new(),
    })
}

/// Parse `GET https://opencode.ai/inference/go/v1/usage` subscription windows.
pub(crate) fn parse_opencode_go_usage(body: &Value) -> Result<KeyBudget, String> {
    let malformed = || MALFORMED_RESPONSE.to_string();
    let usage = body
        .get("usage")
        .and_then(Value::as_object)
        .ok_or_else(malformed)?;
    let mut windows = Vec::new();
    for (key, label) in [
        ("rolling", "5-hour"),
        ("weekly", "Weekly"),
        ("monthly", "Monthly"),
    ] {
        let Some(entry) = usage.get(key).and_then(Value::as_object) else {
            continue;
        };
        let status = entry.get("status").and_then(Value::as_str).unwrap_or("");
        let Some(percent) = entry.get("percent").and_then(parse_percent) else {
            continue;
        };
        let remaining_percent = match status {
            "ok" => 100 - percent,
            "rate-limited" => 0,
            _ => continue,
        };
        windows.push(UsageWindow {
            label: label.to_owned(),
            remaining_percent,
            reset_ms: entry.get("resetsAt").and_then(parse_timestamp_ms),
        });
    }
    Ok(KeyBudget {
        remaining_usd: None,
        limit_usd: None,
        windows,
    })
}

/// Fetch the active profile's key-budget endpoint. Only the exact supported
/// preset endpoints are used, with redirects disabled and a bounded response.
pub(crate) async fn fetch_key_budget(
    profile: &ProviderProfile,
    api_key: Option<&str>,
) -> Result<KeyBudget, String> {
    let url = key_budget_url(profile)
        .ok_or_else(|| "This provider has no supported key usage endpoint.".to_string())?;
    let key = api_key
        .filter(|key| !key.is_empty())
        .ok_or_else(|| "Enter an API key for this provider.".to_string())?;
    let client = build_client()?;
    let request = client
        .get(&url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {key}"))
        .header(reqwest::header::ACCEPT, "application/json");
    let response = send_and_read_raw(request).await.result?;
    if url.ends_with("/key") {
        parse_openrouter_key(&response)
    } else {
        parse_opencode_go_usage(&response)
    }
}

fn status_message(status: reqwest::StatusCode) -> String {
    match status.as_u16() {
        401 | 403 => "The provider rejected the API key.".into(),
        404 => "The provider could not find that endpoint or model.".into(),
        429 => "The provider rate-limited the request. Wait and try again.".into(),
        400 | 422 => "The provider rejected the request.".into(),
        code if (500..=599).contains(&code) => "The provider had a server error.".into(),
        code => format!("The provider request failed with status {code}."),
    }
}

#[allow(dead_code)] // Retained for callers that do not carry a conversation session.
pub(crate) async fn complete(
    profile: &ProviderProfile,
    api_key: Option<&str>,
    system: &str,
    messages: &[ChatMessage],
    tools: &[ToolSpec],
    max_tokens: u32,
) -> Result<AssistantTurn, String> {
    complete_with_session(profile, api_key, None, system, messages, tools, max_tokens).await
}

/// One chat completion with an optional conversation session id used as the
/// stable value of a configured session header.
pub(crate) async fn complete_with_session(
    profile: &ProviderProfile,
    api_key: Option<&str>,
    session: Option<Uuid>,
    system: &str,
    messages: &[ChatMessage],
    tools: &[ToolSpec],
    max_tokens: u32,
) -> Result<AssistantTurn, String> {
    match complete_with_session_metadata(
        profile, api_key, session, system, messages, tools, max_tokens,
    )
    .await
    {
        Ok(outcome) => Ok(outcome.turn),
        Err(failure) => Err(failure.message),
    }
}

/// One chat completion returning response usage, cost and rate-limit metadata
/// alongside the parsed turn. Failure still carries any captured headers.
#[allow(clippy::result_large_err)]
pub(crate) async fn complete_with_session_metadata(
    profile: &ProviderProfile,
    api_key: Option<&str>,
    session: Option<Uuid>,
    system: &str,
    messages: &[ChatMessage],
    tools: &[ToolSpec],
    max_tokens: u32,
) -> Result<CompletionOutcome, CompletionFailure> {
    let preflight = || CompletionFailure {
        message: String::new(),
        usage: CompletionUsage::default(),
        rate_limits: RateLimits::default(),
        received_at_ms: current_time_ms(),
    };
    let session_value = match session {
        Some(id) => id.to_string(),
        None => profile.id.to_string(),
    };
    let body = request_body(profile, system, messages, tools, max_tokens).map_err(|message| {
        CompletionFailure {
            message,
            ..preflight()
        }
    })?;
    let client = build_client().map_err(|message| CompletionFailure {
        message,
        ..preflight()
    })?;
    let request = client.post(endpoint_url(profile, endpoint_path(profile.protocol)));
    let request = apply_headers(request, profile, api_key, &session_value).map_err(|message| {
        CompletionFailure {
            message,
            ..preflight()
        }
    })?;
    let raw = send_and_read_raw(request.json(&body)).await;
    let rate_limits = parse_rate_limits(&raw.headers, raw.received_at_ms);
    match raw.result {
        Ok(response) => {
            let usage = parse_completion_usage(&response);
            match parse_turn(profile.protocol, &response) {
                Ok(turn) => Ok(CompletionOutcome {
                    turn,
                    usage,
                    rate_limits,
                    received_at_ms: raw.received_at_ms,
                }),
                Err(message) => Err(CompletionFailure {
                    message,
                    usage,
                    rate_limits,
                    received_at_ms: raw.received_at_ms,
                }),
            }
        }
        Err(message) => Err(CompletionFailure {
            message,
            usage: CompletionUsage::default(),
            rate_limits,
            received_at_ms: raw.received_at_ms,
        }),
    }
}

pub(crate) async fn test_connection(
    profile: &ProviderProfile,
    api_key: Option<&str>,
) -> Result<ProviderTestOutcome, String> {
    let started = Instant::now();
    let session_value = profile.id.to_string();
    let messages = [ChatMessage::User("Reply with OK.".into())];
    let body = request_body(profile, "", &messages, &[], 16)?;
    let client = build_client()?;
    let request = client.post(endpoint_url(profile, endpoint_path(profile.protocol)));
    let request = apply_headers(request, profile, api_key, &session_value)?.json(&body);
    let response = send_and_read(request).await?;
    parse_turn(profile.protocol, &response)?;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ProviderTestOutcome { latency_ms })
}

pub(crate) async fn fetch_models(
    profile: &ProviderProfile,
    api_key: Option<&str>,
) -> Result<Vec<String>, String> {
    let session_value = profile.id.to_string();
    let client = build_client()?;
    let request = client.get(endpoint_url(profile, "/models"));
    let request = apply_headers(request, profile, api_key, &session_value)?;
    let response = send_and_read(request).await?;
    parse_models(&response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn profile(protocol: ProviderProtocol) -> ProviderProfile {
        ProviderProfile {
            id: Uuid::new_v4(),
            label: "Gateway".into(),
            protocol,
            base_url: "https://gateway.example/v1".into(),
            model: "model-a".into(),
            session_header: None,
        }
    }

    fn tool_specs() -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: "read_terminal",
                description: "Read the attached terminal transcript.",
                input_schema: json!({
                    "type": "object",
                    "properties": { "lines": { "type": "integer" } },
                    "required": ["lines"],
                }),
            },
            ToolSpec {
                name: "run_command",
                description: "Run a command on the attached session.",
                input_schema: json!({
                    "type": "object",
                    "properties": { "command": { "type": "string" } },
                    "required": ["command"],
                }),
            },
        ]
    }

    fn sample_call() -> ToolCall {
        ToolCall {
            id: "call_1".into(),
            name: "run_command".into(),
            arguments: r#"{"command":"show version"}"#.into(),
        }
    }

    #[test]
    fn default_base_urls_match_the_presets() {
        assert_eq!(
            default_base_url(ProviderProtocol::ChatCompletions),
            Some(CHAT_COMPLETIONS_DEFAULT_BASE_URL)
        );
        assert_eq!(
            default_base_url(ProviderProtocol::Messages),
            Some(MESSAGES_DEFAULT_BASE_URL)
        );
        assert_eq!(default_base_url(ProviderProtocol::CustomEndpoint), None);
        assert_eq!(OPENROUTER_DEFAULT_BASE_URL, "https://openrouter.ai/api/v1");
        assert_eq!(
            OPENCODE_GO_DEFAULT_BASE_URL,
            "https://opencode.ai/inference/go/openai/v1"
        );
    }

    #[test]
    fn session_header_pair_uses_the_configured_name_and_stable_value() {
        let mut with_header = profile(ProviderProtocol::ChatCompletions);
        with_header.session_header = Some("x-opencode-session".into());

        let (name, value) = session_header_pair(&with_header, "session-value")
            .unwrap()
            .expect("a configured session header is produced");
        assert_eq!(name.as_str(), "x-opencode-session");
        assert_eq!(value.to_str().unwrap(), "session-value");

        let plain = profile(ProviderProtocol::ChatCompletions);
        assert!(
            session_header_pair(&plain, "session-value")
                .unwrap()
                .is_none()
        );

        let mut invalid = profile(ProviderProtocol::ChatCompletions);
        invalid.session_header = Some("bad header name".into());
        assert_eq!(
            session_header_pair(&invalid, "session-value").unwrap_err(),
            "The provider session header could not be sent."
        );

        let session = Uuid::new_v4();
        let (_, value) = session_header_pair(&with_header, &session.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(value.to_str().unwrap(), session.to_string());
        let (_, value) = session_header_pair(&with_header, &with_header.id.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(value.to_str().unwrap(), with_header.id.to_string());
    }

    #[test]
    fn endpoint_url_joins_with_and_without_a_path_prefix() {
        let mut plain = profile(ProviderProtocol::ChatCompletions);
        assert_eq!(
            endpoint_url(&plain, "/chat/completions"),
            "https://gateway.example/v1/chat/completions"
        );
        assert_eq!(
            endpoint_url(&plain, "chat/completions"),
            "https://gateway.example/v1/chat/completions"
        );

        plain.base_url = "https://gateway.example/v1/".into();
        assert_eq!(
            endpoint_url(&plain, "/chat/completions"),
            "https://gateway.example/v1/chat/completions"
        );

        plain.base_url = "https://gateway.example/proxy/v1///".into();
        assert_eq!(
            endpoint_url(&plain, "/messages"),
            "https://gateway.example/proxy/v1/messages"
        );

        plain.base_url = "https://gateway.example".into();
        assert_eq!(
            endpoint_url(&plain, "/models"),
            "https://gateway.example/models"
        );
    }

    #[test]
    fn request_headers_send_auth_only_for_chat_and_custom_protocols() {
        assert_eq!(
            request_headers(ProviderProtocol::ChatCompletions, Some("test-key")),
            vec![
                ("content-type", "application/json".to_owned()),
                ("authorization", "Bearer test-key".to_owned()),
            ]
        );
        assert_eq!(
            request_headers(ProviderProtocol::CustomEndpoint, Some("test-key")),
            vec![
                ("content-type", "application/json".to_owned()),
                ("authorization", "Bearer test-key".to_owned()),
            ]
        );
        for protocol in [
            ProviderProtocol::ChatCompletions,
            ProviderProtocol::CustomEndpoint,
        ] {
            assert_eq!(
                request_headers(protocol, None),
                vec![("content-type", "application/json".to_owned())],
                "{protocol:?}"
            );
            assert_eq!(
                request_headers(protocol, Some("")),
                vec![("content-type", "application/json".to_owned())],
                "{protocol:?} with an empty key"
            );
        }
        // The messages schema always carries its version header.
        let version_only = vec![
            ("content-type", "application/json".to_owned()),
            (
                MESSAGES_VERSION_HEADER.0,
                MESSAGES_VERSION_HEADER.1.to_owned(),
            ),
        ];
        assert_eq!(
            request_headers(ProviderProtocol::Messages, None),
            version_only
        );
        assert_eq!(
            request_headers(ProviderProtocol::Messages, Some("")),
            version_only
        );
    }

    #[test]
    fn request_headers_send_the_messages_auth_pair() {
        assert_eq!(
            request_headers(ProviderProtocol::Messages, Some("test-key")),
            vec![
                ("content-type", "application/json".to_owned()),
                (
                    MESSAGES_VERSION_HEADER.0,
                    MESSAGES_VERSION_HEADER.1.to_owned()
                ),
                ("x-api-key", "test-key".to_owned()),
            ]
        );
    }

    #[test]
    fn chat_completions_body_translates_every_message_kind() {
        let messages = vec![
            ChatMessage::User("show version".into()),
            ChatMessage::Assistant(AssistantTurn {
                text: "Checking the device.".into(),
                tool_calls: vec![sample_call()],
            }),
            ChatMessage::ToolResult {
                call_id: "call_1".into(),
                content: "Version 1.2.3".into(),
            },
            ChatMessage::Assistant(AssistantTurn {
                text: "The device runs 1.2.3.".into(),
                tool_calls: Vec::new(),
            }),
        ];
        let body = request_body(
            &profile(ProviderProtocol::ChatCompletions),
            "You are a network assistant.",
            &messages,
            &tool_specs(),
            512,
        )
        .unwrap();
        assert_eq!(
            body,
            json!({
                "model": "model-a",
                "max_tokens": 512,
                "messages": [
                    { "role": "system", "content": "You are a network assistant." },
                    { "role": "user", "content": "show version" },
                    {
                        "role": "assistant",
                        "content": "Checking the device.",
                        "tool_calls": [{
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "run_command",
                                "arguments": "{\"command\":\"show version\"}"
                            }
                        }]
                    },
                    {
                        "role": "tool",
                        "tool_call_id": "call_1",
                        "content": "Version 1.2.3"
                    },
                    { "role": "assistant", "content": "The device runs 1.2.3." }
                ],
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "read_terminal",
                            "description": "Read the attached terminal transcript.",
                            "parameters": {
                                "type": "object",
                                "properties": { "lines": { "type": "integer" } },
                                "required": ["lines"]
                            }
                        }
                    },
                    {
                        "type": "function",
                        "function": {
                            "name": "run_command",
                            "description": "Run a command on the attached session.",
                            "parameters": {
                                "type": "object",
                                "properties": { "command": { "type": "string" } },
                                "required": ["command"]
                            }
                        }
                    }
                ]
            })
        );
    }

    #[test]
    fn chat_completions_body_omits_system_and_tools_when_empty() {
        let messages = vec![ChatMessage::User("show version".into())];
        let body = request_body(
            &profile(ProviderProtocol::ChatCompletions),
            "",
            &messages,
            &[],
            64,
        )
        .unwrap();
        assert_eq!(
            body,
            json!({
                "model": "model-a",
                "max_tokens": 64,
                "messages": [{ "role": "user", "content": "show version" }]
            })
        );
        assert!(body.get("system").is_none());
        assert!(body.get("tools").is_none());
    }

    #[test]
    fn chat_completions_body_nulls_content_for_tool_only_assistant_turns() {
        let messages = vec![ChatMessage::Assistant(AssistantTurn {
            text: String::new(),
            tool_calls: vec![sample_call()],
        })];
        let body = request_body(
            &profile(ProviderProtocol::ChatCompletions),
            "",
            &messages,
            &[],
            128,
        )
        .unwrap();
        assert_eq!(
            body,
            json!({
                "model": "model-a",
                "max_tokens": 128,
                "messages": [{
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "run_command",
                            "arguments": "{\"command\":\"show version\"}"
                        }
                    }]
                }]
            })
        );

        // An assistant turn without tool calls keeps its text, even when empty.
        let messages = vec![ChatMessage::Assistant(AssistantTurn::default())];
        let body = request_body(
            &profile(ProviderProtocol::ChatCompletions),
            "",
            &messages,
            &[],
            128,
        )
        .unwrap();
        assert_eq!(
            body,
            json!({
                "model": "model-a",
                "max_tokens": 128,
                "messages": [{ "role": "assistant", "content": "" }]
            })
        );
    }

    #[test]
    fn custom_endpoint_uses_the_chat_completions_schema() {
        let messages = vec![ChatMessage::User("show version".into())];
        let chat = request_body(
            &profile(ProviderProtocol::ChatCompletions),
            "System.",
            &messages,
            &tool_specs(),
            256,
        )
        .unwrap();
        let custom = request_body(
            &profile(ProviderProtocol::CustomEndpoint),
            "System.",
            &messages,
            &tool_specs(),
            256,
        )
        .unwrap();
        assert_eq!(chat, custom);
    }

    #[test]
    fn messages_body_translates_and_groups_tool_results() {
        let messages = vec![
            ChatMessage::User("show version".into()),
            ChatMessage::Assistant(AssistantTurn {
                text: "Checking the device.".into(),
                tool_calls: vec![sample_call()],
            }),
            ChatMessage::ToolResult {
                call_id: "call_1".into(),
                content: "first result".into(),
            },
            ChatMessage::ToolResult {
                call_id: "call_2".into(),
                content: "second result".into(),
            },
            ChatMessage::User("continue".into()),
        ];
        let body = request_body(
            &profile(ProviderProtocol::Messages),
            "You are a network assistant.",
            &messages,
            &tool_specs(),
            256,
        )
        .unwrap();
        assert_eq!(
            body,
            json!({
                "model": "model-a",
                "max_tokens": 256,
                "system": "You are a network assistant.",
                "messages": [
                    { "role": "user", "content": "show version" },
                    {
                        "role": "assistant",
                        "content": [
                            { "type": "text", "text": "Checking the device." },
                            {
                                "type": "tool_use",
                                "id": "call_1",
                                "name": "run_command",
                                "input": { "command": "show version" }
                            }
                        ]
                    },
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "call_1",
                                "content": "first result"
                            },
                            {
                                "type": "tool_result",
                                "tool_use_id": "call_2",
                                "content": "second result"
                            }
                        ]
                    },
                    { "role": "user", "content": "continue" }
                ],
                "tools": [
                    {
                        "name": "read_terminal",
                        "description": "Read the attached terminal transcript.",
                        "input_schema": {
                            "type": "object",
                            "properties": { "lines": { "type": "integer" } },
                            "required": ["lines"]
                        }
                    },
                    {
                        "name": "run_command",
                        "description": "Run a command on the attached session.",
                        "input_schema": {
                            "type": "object",
                            "properties": { "command": { "type": "string" } },
                            "required": ["command"]
                        }
                    }
                ]
            })
        );
    }

    #[test]
    fn messages_body_omits_system_and_tools_when_empty() {
        let messages = vec![ChatMessage::User("show version".into())];
        let body =
            request_body(&profile(ProviderProtocol::Messages), "", &messages, &[], 32).unwrap();
        assert_eq!(
            body,
            json!({
                "model": "model-a",
                "max_tokens": 32,
                "messages": [{ "role": "user", "content": "show version" }]
            })
        );
        assert!(body.get("system").is_none());
        assert!(body.get("tools").is_none());
    }

    #[test]
    fn messages_body_builds_blocks_per_assistant_turn() {
        let messages = vec![
            ChatMessage::Assistant(AssistantTurn {
                text: "Only text.".into(),
                tool_calls: Vec::new(),
            }),
            ChatMessage::Assistant(AssistantTurn {
                text: String::new(),
                tool_calls: vec![sample_call()],
            }),
        ];
        let body =
            request_body(&profile(ProviderProtocol::Messages), "", &messages, &[], 64).unwrap();
        assert_eq!(
            body["messages"],
            json!([
                {
                    "role": "assistant",
                    "content": [{ "type": "text", "text": "Only text." }]
                },
                {
                    "role": "assistant",
                    "content": [{
                        "type": "tool_use",
                        "id": "call_1",
                        "name": "run_command",
                        "input": { "command": "show version" }
                    }]
                }
            ])
        );
    }

    #[test]
    fn messages_body_rejects_unusable_assistant_turns() {
        let empty = vec![ChatMessage::Assistant(AssistantTurn::default())];
        let error =
            request_body(&profile(ProviderProtocol::Messages), "", &empty, &[], 64).unwrap_err();
        assert!(error.contains("neither text nor tool calls"), "{error}");
        assert!(error.ends_with('.'), "{error}");

        let bad_args = |arguments: &str| {
            let messages = vec![ChatMessage::Assistant(AssistantTurn {
                text: String::new(),
                tool_calls: vec![ToolCall {
                    id: "call_1".into(),
                    name: "run_command".into(),
                    arguments: arguments.into(),
                }],
            })];
            request_body(&profile(ProviderProtocol::Messages), "", &messages, &[], 64).unwrap_err()
        };

        let array = bad_args(r#"["show version"]"#);
        assert!(array.contains("JSON object"), "{array}");
        assert!(array.ends_with('.'), "{array}");

        let scalar = bad_args(r#""show version""#);
        assert!(scalar.contains("JSON object"), "{scalar}");

        let number = bad_args("42");
        assert!(number.contains("JSON object"), "{number}");

        let null = bad_args("null");
        assert!(null.contains("JSON object"), "{null}");

        let not_json = bad_args("show version");
        assert!(not_json.contains("valid JSON text"), "{not_json}");
        assert!(not_json.ends_with('.'), "{not_json}");

        let empty_text = bad_args("");
        assert!(empty_text.contains("valid JSON text"), "{empty_text}");

        // Chat-completions accepts raw argument text without parsing it.
        let messages = vec![ChatMessage::Assistant(AssistantTurn {
            text: String::new(),
            tool_calls: vec![ToolCall {
                id: "call_1".into(),
                name: "run_command".into(),
                arguments: "not json".into(),
            }],
        })];
        assert!(
            request_body(
                &profile(ProviderProtocol::ChatCompletions),
                "",
                &messages,
                &[],
                64
            )
            .is_ok()
        );
    }

    #[test]
    fn parse_turn_reads_chat_completions_replies() {
        let protocol = ProviderProtocol::ChatCompletions;

        let text_only = json!({
            "choices": [{ "message": { "role": "assistant", "content": "Hello there." } }]
        });
        assert_eq!(
            parse_turn(protocol, &text_only).unwrap(),
            AssistantTurn {
                text: "Hello there.".into(),
                tool_calls: Vec::new(),
            }
        );
        assert_eq!(
            parse_turn(ProviderProtocol::CustomEndpoint, &text_only).unwrap(),
            parse_turn(protocol, &text_only).unwrap()
        );

        let null_content = json!({
            "choices": [{ "message": { "role": "assistant", "content": null } }]
        });
        assert_eq!(
            parse_turn(protocol, &null_content).unwrap(),
            AssistantTurn::default()
        );

        let missing_content = json!({
            "choices": [{ "message": { "role": "assistant" } }]
        });
        assert_eq!(
            parse_turn(protocol, &missing_content).unwrap(),
            AssistantTurn::default()
        );

        let tool_only = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": { "name": "read_terminal", "arguments": "{\"lines\":40}" }
                    }]
                }
            }]
        });
        assert_eq!(
            parse_turn(protocol, &tool_only).unwrap(),
            AssistantTurn {
                text: String::new(),
                tool_calls: vec![ToolCall {
                    id: "call_1".into(),
                    name: "read_terminal".into(),
                    arguments: "{\"lines\":40}".into(),
                }],
            }
        );

        let mixed = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Running the command.",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": { "name": "read_terminal", "arguments": "{}" }
                        },
                        {
                            "id": "call_2",
                            "type": "function",
                            "function": { "name": "run_command" }
                        }
                    ]
                }
            }]
        });
        assert_eq!(
            parse_turn(protocol, &mixed).unwrap(),
            AssistantTurn {
                text: "Running the command.".into(),
                tool_calls: vec![
                    ToolCall {
                        id: "call_1".into(),
                        name: "read_terminal".into(),
                        arguments: "{}".into(),
                    },
                    ToolCall {
                        id: "call_2".into(),
                        name: "run_command".into(),
                        arguments: "{}".into(),
                    },
                ],
            }
        );

        // Missing arguments defaults to an empty object; a null tool_calls list is empty.
        let null_calls = json!({
            "choices": [{ "message": { "content": "Done.", "tool_calls": null } }]
        });
        assert_eq!(
            parse_turn(protocol, &null_calls).unwrap(),
            AssistantTurn {
                text: "Done.".into(),
                tool_calls: Vec::new(),
            }
        );
    }

    #[test]
    fn parse_turn_rejects_malformed_chat_completions_replies() {
        let protocol = ProviderProtocol::ChatCompletions;
        let cases = [
            json!({}),
            json!({ "choices": [] }),
            json!({ "choices": "model-a" }),
            json!({ "choices": [{ "message": "model-a" }] }),
            json!({ "choices": [{}] }),
            json!({ "choices": [{ "message": { "content": 5 } }] }),
            json!({ "choices": [{ "message": { "content": ["a"] } }] }),
            json!({ "choices": [{ "message": { "tool_calls": {} } }] }),
            json!({ "choices": [{ "message": { "tool_calls": ["call_1"] } }] }),
            json!({ "choices": [{ "message": {
                "tool_calls": [{ "type": "function", "function": { "name": "run_command" } }]
            } }] }),
            json!({ "choices": [{ "message": {
                "tool_calls": [{ "id": "call_1", "function": { "arguments": "{}" } }]
            } }] }),
            json!({ "choices": [{ "message": {
                "tool_calls": [{ "id": "call_1", "function": { "name": "run_command", "arguments": null } }]
            } }] }),
            json!({ "choices": [{ "message": {
                "tool_calls": [{ "id": "call_1", "function": { "name": "run_command", "arguments": 5 } }]
            } }] }),
        ];
        for case in cases {
            let error = parse_turn(protocol, &case).unwrap_err();
            assert_eq!(error, MALFORMED_RESPONSE, "{case}");
            assert!(error.ends_with('.'), "{error}");
        }
    }

    #[test]
    fn parse_turn_reads_messages_replies() {
        let protocol = ProviderProtocol::Messages;

        let text_only = json!({
            "content": [{ "type": "text", "text": "Hello there." }]
        });
        assert_eq!(
            parse_turn(protocol, &text_only).unwrap(),
            AssistantTurn {
                text: "Hello there.".into(),
                tool_calls: Vec::new(),
            }
        );

        let multiple_text = json!({
            "content": [
                { "type": "text", "text": "First line." },
                { "type": "text", "text": "Second line." }
            ]
        });
        assert_eq!(
            parse_turn(protocol, &multiple_text).unwrap(),
            AssistantTurn {
                text: "First line.\nSecond line.".into(),
                tool_calls: Vec::new(),
            }
        );

        let input = json!({ "command": "show version" });
        let tool_use = json!({
            "content": [
                { "type": "thinking", "thinking": "internal reasoning" },
                {
                    "type": "tool_use",
                    "id": "call_1",
                    "name": "run_command",
                    "input": input.clone()
                }
            ]
        });
        assert_eq!(
            parse_turn(protocol, &tool_use).unwrap(),
            AssistantTurn {
                text: String::new(),
                tool_calls: vec![ToolCall {
                    id: "call_1".into(),
                    name: "run_command".into(),
                    arguments: serde_json::to_string(&input).unwrap(),
                }],
            }
        );

        let mixed = json!({
            "content": [
                { "type": "text", "text": "Running the command." },
                {
                    "type": "tool_use",
                    "id": "call_1",
                    "name": "read_terminal",
                    "input": { "lines": 40 }
                },
                {
                    "type": "tool_use",
                    "id": "call_2",
                    "name": "run_command",
                    "input": {}
                }
            ]
        });
        let turn = parse_turn(protocol, &mixed).unwrap();
        assert_eq!(turn.text, "Running the command.");
        assert_eq!(turn.tool_calls.len(), 2);
        assert_eq!(turn.tool_calls[0].id, "call_1");
        assert_eq!(turn.tool_calls[0].name, "read_terminal");
        assert_eq!(
            serde_json::from_str::<Value>(&turn.tool_calls[0].arguments).unwrap(),
            json!({ "lines": 40 })
        );
        assert_eq!(turn.tool_calls[1].arguments, "{}");

        let empty = json!({ "content": [] });
        assert_eq!(
            parse_turn(protocol, &empty).unwrap(),
            AssistantTurn::default()
        );

        let unknown_only = json!({
            "content": [{ "type": "redacted" }, { "type": "text", "text": "Done." }]
        });
        assert_eq!(
            parse_turn(protocol, &unknown_only).unwrap(),
            AssistantTurn {
                text: "Done.".into(),
                tool_calls: Vec::new(),
            }
        );
    }

    #[test]
    fn parse_turn_rejects_malformed_messages_replies() {
        let protocol = ProviderProtocol::Messages;
        let cases = [
            json!({}),
            json!({ "content": null }),
            json!({ "content": "model-a" }),
            json!({ "content": [null] }),
            json!({ "content": [{ "type": "text" }] }),
            json!({ "content": [{ "type": "text", "text": 5 }] }),
            json!({ "content": [{ "type": "tool_use", "name": "run_command", "input": {} }] }),
            json!({ "content": [{ "type": "tool_use", "id": "call_1", "input": {} }] }),
            json!({ "content": [{ "type": "tool_use", "id": "call_1", "name": "run_command" }] }),
        ];
        for case in cases {
            let error = parse_turn(protocol, &case).unwrap_err();
            assert_eq!(error, MALFORMED_RESPONSE, "{case}");
            assert!(error.ends_with('.'), "{error}");
        }
    }

    #[test]
    fn parse_models_reads_skips_and_dedupes() {
        let valid = json!({
            "data": [
                { "id": "model-a", "object": "model" },
                { "id": "model-b", "object": "model" }
            ]
        });
        assert_eq!(
            parse_models(&valid).unwrap(),
            vec!["model-a".to_owned(), "model-b".to_owned()]
        );

        let messy = json!({
            "data": [
                { "id": "model-a" },
                { "name": "no-id" },
                { "id": 5 },
                null,
                "model-c",
                { "id": "model-b" },
                { "id": "model-a" }
            ]
        });
        assert_eq!(
            parse_models(&messy).unwrap(),
            vec!["model-a".to_owned(), "model-b".to_owned()]
        );

        let deduped = json!({
            "data": [
                { "id": "model-a" },
                { "id": "model-b" },
                { "id": "model-a" },
                { "id": "model-b" }
            ]
        });
        assert_eq!(
            parse_models(&deduped).unwrap(),
            vec!["model-a".to_owned(), "model-b".to_owned()]
        );

        let empty = json!({ "data": [] });
        assert!(parse_models(&empty).unwrap().is_empty());

        for case in [
            json!({}),
            json!({ "data": null }),
            json!({ "data": {} }),
            json!({ "data": "model-a" }),
        ] {
            let error = parse_models(&case).unwrap_err();
            assert_eq!(error, MALFORMED_RESPONSE, "{case}");
        }
    }

    #[test]
    fn provider_name_and_key_budget_url_cover_only_supported_presets() {
        let mut openrouter = profile(ProviderProtocol::ChatCompletions);
        openrouter.base_url = OPENROUTER_DEFAULT_BASE_URL.into();
        assert_eq!(provider_name(&openrouter), "openrouter");
        assert_eq!(
            key_budget_url(&openrouter).as_deref(),
            Some("https://openrouter.ai/api/v1/key")
        );

        let mut opencode = profile(ProviderProtocol::ChatCompletions);
        opencode.base_url = "https://opencode.ai/inference/go/openai/v1/".into();
        assert_eq!(provider_name(&opencode), "opencode-go");
        assert_eq!(
            key_budget_url(&opencode).as_deref(),
            Some("https://opencode.ai/inference/go/v1/usage")
        );

        let mut openai = profile(ProviderProtocol::ChatCompletions);
        openai.base_url = CHAT_COMPLETIONS_DEFAULT_BASE_URL.into();
        assert_eq!(provider_name(&openai), "openai");
        assert_eq!(key_budget_url(&openai), None);

        let mut anthropic = profile(ProviderProtocol::Messages);
        anthropic.base_url = MESSAGES_DEFAULT_BASE_URL.into();
        assert_eq!(provider_name(&anthropic), "anthropic");
        assert_eq!(key_budget_url(&anthropic), None);

        // Custom endpoints that merely resemble a preset keep their own path
        // and never inherit the preset's key-budget endpoint.
        let mut custom = profile(ProviderProtocol::ChatCompletions);
        custom.base_url = "https://openrouter.ai/api/v1/proxy".into();
        assert_eq!(provider_name(&custom), "custom");
        assert_eq!(key_budget_url(&custom), None);

        let mut custom_opencode = profile(ProviderProtocol::CustomEndpoint);
        custom_opencode.base_url = "https://gateway.example/v1".into();
        assert_eq!(provider_name(&custom_opencode), "custom");
        assert_eq!(key_budget_url(&custom_opencode), None);
    }

    #[test]
    fn built_in_provider_paths_match_documented_defaults_headers_and_usage() {
        // OpenAI Chat Completions: Bearer auth, prompt_tokens_details cache
        // reads, no public key-scoped balance endpoint.
        let mut openai = profile(ProviderProtocol::ChatCompletions);
        openai.base_url = CHAT_COMPLETIONS_DEFAULT_BASE_URL.into();
        assert_eq!(provider_name(&openai), "openai");
        assert_eq!(
            endpoint_url(&openai, endpoint_path(openai.protocol)),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            request_headers(openai.protocol, Some("test-key")),
            vec![
                ("content-type", "application/json".to_owned()),
                ("authorization", "Bearer test-key".to_owned()),
            ]
        );
        assert_eq!(key_budget_url(&openai), None);
        assert_eq!(
            parse_completion_usage(&json!({
                "usage": {
                    "prompt_tokens": 19,
                    "completion_tokens": 10,
                    "prompt_tokens_details": { "cached_tokens": 7 }
                }
            })),
            CompletionUsage {
                input_tokens: Some(19),
                output_tokens: Some(10),
                cached_tokens: Some(7),
                cost_usd: None,
                estimated: false,
            }
        );

        // Anthropic Messages: x-api-key plus required version header, total
        // input includes cache creation and cache-read tokens.
        let mut anthropic = profile(ProviderProtocol::Messages);
        anthropic.base_url = MESSAGES_DEFAULT_BASE_URL.into();
        assert_eq!(provider_name(&anthropic), "anthropic");
        assert_eq!(
            endpoint_url(&anthropic, endpoint_path(anthropic.protocol)),
            "https://api.anthropic.com/v1/messages"
        );
        assert_eq!(
            request_headers(anthropic.protocol, Some("test-key")),
            vec![
                ("content-type", "application/json".to_owned()),
                ("anthropic-version", "2023-06-01".to_owned()),
                ("x-api-key", "test-key".to_owned()),
            ]
        );
        assert_eq!(key_budget_url(&anthropic), None);
        assert_eq!(
            parse_completion_usage(&json!({
                "usage": {
                    "input_tokens": 50,
                    "output_tokens": 9,
                    "cache_creation_input_tokens": 12,
                    "cache_read_input_tokens": 34
                }
            })),
            CompletionUsage {
                input_tokens: Some(96),
                output_tokens: Some(9),
                cached_tokens: Some(34),
                cost_usd: None,
                estimated: false,
            }
        );

        // OpenRouter: Bearer auth, usage.cost plus prompt_tokens_details cache
        // reads, GET /key key-budget endpoint.
        let mut openrouter = profile(ProviderProtocol::ChatCompletions);
        openrouter.base_url = OPENROUTER_DEFAULT_BASE_URL.into();
        assert_eq!(provider_name(&openrouter), "openrouter");
        assert_eq!(
            endpoint_url(&openrouter, endpoint_path(openrouter.protocol)),
            "https://openrouter.ai/api/v1/chat/completions"
        );
        assert_eq!(
            request_headers(openrouter.protocol, Some("test-key")),
            vec![
                ("content-type", "application/json".to_owned()),
                ("authorization", "Bearer test-key".to_owned()),
            ]
        );
        assert_eq!(
            key_budget_url(&openrouter).as_deref(),
            Some("https://openrouter.ai/api/v1/key")
        );
        assert_eq!(
            parse_completion_usage(&json!({
                "usage": {
                    "prompt_tokens": 120,
                    "completion_tokens": 30,
                    "prompt_tokens_details": { "cached_tokens": 80 },
                    "cost": 0.0042
                }
            })),
            CompletionUsage {
                input_tokens: Some(120),
                output_tokens: Some(30),
                cached_tokens: Some(80),
                cost_usd: Some(0.0042),
                estimated: false,
            }
        );

        // OpenCode Go: Bearer auth, OpenCode billing fields and cache reads,
        // GET /inference/go/v1/usage subscription windows.
        let mut opencode = profile(ProviderProtocol::ChatCompletions);
        opencode.base_url = OPENCODE_GO_DEFAULT_BASE_URL.into();
        assert_eq!(provider_name(&opencode), "opencode-go");
        assert_eq!(
            endpoint_url(&opencode, endpoint_path(opencode.protocol)),
            "https://opencode.ai/inference/go/openai/v1/chat/completions"
        );
        assert_eq!(
            request_headers(opencode.protocol, Some("test-key")),
            vec![
                ("content-type", "application/json".to_owned()),
                ("authorization", "Bearer test-key".to_owned()),
            ]
        );
        assert_eq!(
            key_budget_url(&opencode).as_deref(),
            Some("https://opencode.ai/inference/go/v1/usage")
        );
        assert_eq!(
            parse_completion_usage(&json!({
                "usage": {
                    "prompt_tokens": 1200,
                    "completion_tokens": 300,
                    "cost": 0.0,
                    "opencode": {
                        "billing_source": "go",
                        "list_cost": 0.00412,
                        "allowance": 0.00412,
                        "tokens": {
                            "input": 1200,
                            "output": 300,
                            "cache_read": 8000
                        }
                    }
                }
            })),
            CompletionUsage {
                input_tokens: Some(1200),
                output_tokens: Some(300),
                cached_tokens: Some(8000),
                cost_usd: Some(0.0),
                estimated: false,
            }
        );
    }

    #[test]
    fn completion_usage_reads_chat_anthropic_and_opencode_fields() {
        let openrouter = json!({
            "usage": {
                "prompt_tokens": 120,
                "completion_tokens": 30,
                "prompt_tokens_details": { "cached_tokens": 80 },
                "cost": 0.0042
            }
        });
        assert_eq!(
            parse_completion_usage(&openrouter),
            CompletionUsage {
                input_tokens: Some(120),
                output_tokens: Some(30),
                cached_tokens: Some(80),
                cost_usd: Some(0.0042),
                estimated: false,
            }
        );

        let anthropic = json!({
            "usage": {
                "input_tokens": 50,
                "output_tokens": 9,
                "cache_creation_input_tokens": 12,
                "cache_read_input_tokens": 34
            }
        });
        assert_eq!(
            parse_completion_usage(&anthropic),
            CompletionUsage {
                // Anthropic total input tokens = input_tokens +
                // cache_creation_input_tokens + cache_read_input_tokens.
                input_tokens: Some(96),
                output_tokens: Some(9),
                cached_tokens: Some(34),
                cost_usd: None,
                estimated: false,
            }
        );
        // Anthropic-shaped input without cache fields is left unchanged.
        assert_eq!(
            parse_completion_usage(&json!({
                "usage": { "input_tokens": 50, "output_tokens": 9 }
            })),
            CompletionUsage {
                input_tokens: Some(50),
                output_tokens: Some(9),
                cached_tokens: None,
                cost_usd: None,
                estimated: false,
            }
        );

        let opencode = json!({
            "usage": {
                "prompt_tokens": 1200,
                "completion_tokens": 300,
                "cost": 0.00412,
                "opencode": {
                    "billing_source": "byok",
                    "list_cost": 0.00412,
                    "estimated": true,
                    "allowance": 0.0,
                    "tokens": {
                        "input": 1200,
                        "output": 300,
                        "cache_read": 8000
                    }
                }
            }
        });
        let parsed = parse_completion_usage(&opencode);
        assert_eq!(parsed.input_tokens, Some(1200));
        assert_eq!(parsed.output_tokens, Some(300));
        assert_eq!(parsed.cached_tokens, Some(8000));
        assert_eq!(parsed.cost_usd, Some(0.00412));
        assert!(parsed.estimated);

        // Missing or malformed usage never invents numbers.
        for case in [
            json!({}),
            json!({ "usage": null }),
            json!({ "usage": "none" }),
            json!({ "usage": { "prompt_tokens": -1, "completion_tokens": "x", "cost": null } }),
        ] {
            let parsed = parse_completion_usage(&case);
            assert_eq!(parsed, CompletionUsage::default(), "{case}");
        }
    }

    #[test]
    fn rate_limit_headers_parse_openai_durations_and_anthropic_timestamps() {
        let received = 1_797_336_000_000_i64;
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-ratelimit-limit-requests", "60".parse().unwrap());
        headers.insert("x-ratelimit-remaining-requests", "59".parse().unwrap());
        headers.insert("x-ratelimit-reset-requests", "1s".parse().unwrap());
        headers.insert("x-ratelimit-limit-tokens", "150000".parse().unwrap());
        headers.insert("x-ratelimit-remaining-tokens", "149984".parse().unwrap());
        headers.insert("x-ratelimit-reset-tokens", "6m0s".parse().unwrap());
        assert_eq!(
            parse_rate_limits(&headers, received),
            RateLimits {
                requests_limit: Some(60),
                requests_remaining: Some(59),
                requests_reset_ms: Some(received + 1000),
                tokens_limit: Some(150_000),
                tokens_remaining: Some(149_984),
                tokens_reset_ms: Some(received + 360_000),
            }
        );

        let mut anthropic = reqwest::header::HeaderMap::new();
        anthropic.insert("anthropic-ratelimit-requests-limit", "100".parse().unwrap());
        anthropic.insert(
            "anthropic-ratelimit-requests-remaining",
            "95".parse().unwrap(),
        );
        anthropic.insert(
            "anthropic-ratelimit-requests-reset",
            "2026-12-15T13:00:00Z".parse().unwrap(),
        );
        anthropic.insert("anthropic-ratelimit-tokens-limit", "10000".parse().unwrap());
        anthropic.insert(
            "anthropic-ratelimit-tokens-remaining",
            "9000".parse().unwrap(),
        );
        anthropic.insert(
            "anthropic-ratelimit-tokens-reset",
            "2026-12-15T12:05:30.500Z".parse().unwrap(),
        );
        assert_eq!(
            parse_rate_limits(&anthropic, received),
            RateLimits {
                requests_limit: Some(100),
                requests_remaining: Some(95),
                requests_reset_ms: Some(1_797_339_600_000),
                tokens_limit: Some(10_000),
                tokens_remaining: Some(9000),
                tokens_reset_ms: Some(1_797_336_330_500),
            }
        );

        // Empty or malformed headers stay None rather than becoming zero.
        let mut odd = reqwest::header::HeaderMap::new();
        odd.insert("x-ratelimit-limit-requests", "-5".parse().unwrap());
        odd.insert("x-ratelimit-reset-requests", "soon".parse().unwrap());
        assert_eq!(parse_rate_limits(&odd, received), RateLimits::default());
    }

    #[test]
    fn rate_limit_headers_cover_openrouter_generic_and_fallback_families() {
        let received = 1_797_336_000_000_i64;

        // OpenRouter platform limits use generic X-RateLimit-* headers with
        // reset in Unix epoch milliseconds.
        let mut openrouter = reqwest::header::HeaderMap::new();
        openrouter.insert("X-RateLimit-Limit", "20".parse().unwrap());
        openrouter.insert("X-RateLimit-Remaining", "4".parse().unwrap());
        openrouter.insert("X-RateLimit-Reset", "1797336060000".parse().unwrap());
        assert_eq!(
            parse_rate_limits(&openrouter, received),
            RateLimits {
                requests_limit: Some(20),
                requests_remaining: Some(4),
                requests_reset_ms: Some(1_797_336_060_000),
                ..RateLimits::default()
            }
        );

        // OpenAI project-scoped token limits are a fallback when the standard
        // token headers are absent; reset values are durations.
        let mut openai_project = reqwest::header::HeaderMap::new();
        openai_project.insert("x-ratelimit-limit-project-tokens", "60000".parse().unwrap());
        openai_project.insert(
            "x-ratelimit-remaining-project-tokens",
            "57000".parse().unwrap(),
        );
        openai_project.insert("x-ratelimit-reset-project-tokens", "3s".parse().unwrap());
        assert_eq!(
            parse_rate_limits(&openai_project, received),
            RateLimits {
                tokens_limit: Some(60_000),
                tokens_remaining: Some(57_000),
                tokens_reset_ms: Some(received + 3_000),
                ..RateLimits::default()
            }
        );

        // Anthropic input-token limits are a fallback when the aggregate
        // anthropic-ratelimit-tokens-* headers are absent; resets are RFC 3339.
        let mut anthropic_input = reqwest::header::HeaderMap::new();
        anthropic_input.insert(
            "anthropic-ratelimit-input-tokens-limit",
            "20000".parse().unwrap(),
        );
        anthropic_input.insert(
            "anthropic-ratelimit-input-tokens-remaining",
            "15000".parse().unwrap(),
        );
        anthropic_input.insert(
            "anthropic-ratelimit-input-tokens-reset",
            "2026-12-15T12:05:30.500Z".parse().unwrap(),
        );
        assert_eq!(
            parse_rate_limits(&anthropic_input, received),
            RateLimits {
                tokens_limit: Some(20_000),
                tokens_remaining: Some(15_000),
                tokens_reset_ms: Some(1_797_336_330_500),
                ..RateLimits::default()
            }
        );
    }

    #[test]
    fn rate_limit_headers_merge_without_erasing_prior_fields() {
        let mut current = RateLimits {
            requests_limit: Some(60),
            requests_remaining: Some(59),
            requests_reset_ms: Some(1000),
            tokens_limit: Some(150_000),
            tokens_remaining: Some(149_984),
            tokens_reset_ms: Some(2000),
        };
        current.merge_from(&RateLimits {
            requests_remaining: Some(58),
            tokens_reset_ms: Some(3000),
            ..RateLimits::default()
        });
        assert_eq!(current.requests_limit, Some(60));
        assert_eq!(current.requests_remaining, Some(58));
        assert_eq!(current.requests_reset_ms, Some(1000));
        assert_eq!(current.tokens_limit, Some(150_000));
        assert_eq!(current.tokens_remaining, Some(149_984));
        assert_eq!(current.tokens_reset_ms, Some(3000));
    }

    #[test]
    fn reset_duration_parsing_handles_composite_and_fractional_values() {
        assert_eq!(parse_duration_ms("500ms"), Some(500));
        assert_eq!(parse_duration_ms("1.5s"), Some(1500));
        assert_eq!(parse_duration_ms("1m30s"), Some(90_000));
        assert_eq!(parse_duration_ms("2h3m4s"), Some(7_384_000));
        assert_eq!(parse_duration_ms("1d"), Some(86_400_000));
        assert_eq!(parse_duration_ms("0s"), Some(0));
        for bad in ["", "soon", "1x", "s", "-1s", "1s garbage"] {
            assert_eq!(parse_duration_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn openrouter_key_parsing_prefers_effective_budget_and_falls_back_to_key_limit() {
        let budget = parse_openrouter_key(&json!({
            "data": {
                "label": "key",
                "limit": 500.0,
                "limit_remaining": 406.5,
                "limit_reset": "weekly",
                "usage": 93.5,
                "budgets": [
                    { "scope": "member", "limit_usd": 400.0, "spend_usd": 100.0, "remaining_usd": 300.0 }
                ],
                "effective_budget": {
                    "scope": "member",
                    "limit_usd": 400.0,
                    "spend_usd": 100.0,
                    "remaining_usd": 300.0,
                    "reset_interval": "weekly",
                    "resets_at": "2026-11-23T00:00:00.000Z"
                }
            }
        }))
        .unwrap();
        // effective_budget is the budget that blocks requests first, ahead of
        // the key's own cap, which only describes limit_remaining.
        assert_eq!(budget.remaining_usd, Some(300.0));
        assert_eq!(budget.limit_usd, Some(400.0));
        assert!(budget.windows.is_empty());

        // No effective budget (unlimited or older response): use the key cap.
        let fallback = parse_openrouter_key(&json!({
            "data": {
                "limit": 500.0,
                "limit_remaining": 406.5,
                "effective_budget": null
            }
        }))
        .unwrap();
        assert_eq!(fallback.remaining_usd, Some(406.5));
        assert_eq!(fallback.limit_usd, Some(500.0));

        let unlimited = parse_openrouter_key(&json!({
            "data": { "limit": null, "limit_remaining": null, "effective_budget": null }
        }))
        .unwrap();
        assert_eq!(unlimited, KeyBudget::default());

        for bad in [json!({}), json!({ "data": null }), json!({ "data": [] })] {
            assert_eq!(parse_openrouter_key(&bad).unwrap_err(), MALFORMED_RESPONSE);
        }
    }

    #[test]
    fn opencode_usage_parsing_reads_subscription_windows() {
        let budget = parse_opencode_go_usage(&json!({
            "usage": {
                "rolling": {
                    "status": "ok",
                    "percent": 30,
                    "resetsAt": "2026-12-15T15:00:00.000Z"
                },
                "weekly": {
                    "status": "rate-limited",
                    "percent": 100,
                    "resetsAt": "2026-12-21T00:00:00.000Z"
                },
                "monthly": {
                    "status": "ok",
                    "percent": 50,
                    "resetsAt": "2027-01-01T00:00:00.000Z"
                }
            }
        }))
        .unwrap();
        assert_eq!(budget.remaining_usd, None);
        assert_eq!(budget.limit_usd, None);
        assert_eq!(
            budget.windows,
            vec![
                UsageWindow {
                    label: "5-hour".into(),
                    remaining_percent: 70,
                    reset_ms: Some(1_797_346_800_000),
                },
                UsageWindow {
                    label: "Weekly".into(),
                    remaining_percent: 0,
                    reset_ms: Some(1_797_811_200_000),
                },
                UsageWindow {
                    label: "Monthly".into(),
                    remaining_percent: 50,
                    reset_ms: Some(1_798_761_600_000),
                },
            ]
        );

        // Missing, unknown-status or out-of-range windows are omitted; an
        // invalid reset timestamp becomes null rather than a guessed time.
        let partial = parse_opencode_go_usage(&json!({
            "usage": {
                "rolling": { "status": "ok", "percent": 10, "resetsAt": "not-a-date" },
                "weekly": { "status": "paused", "percent": 20, "resetsAt": "2026-12-21T00:00:00Z" },
                "monthly": { "status": "ok", "percent": 101, "resetsAt": "2026-12-21T00:00:00Z" }
            }
        }))
        .unwrap();
        assert_eq!(
            partial.windows,
            vec![UsageWindow {
                label: "5-hour".into(),
                remaining_percent: 90,
                reset_ms: None,
            }]
        );

        for bad in [json!({}), json!({ "usage": null }), json!({ "usage": [] })] {
            assert_eq!(
                parse_opencode_go_usage(&bad).unwrap_err(),
                MALFORMED_RESPONSE
            );
        }
    }

    #[test]
    fn completion_preflight_failures_preserve_structured_failure() {
        let messages_profile = profile(ProviderProtocol::Messages);
        let messages = [ChatMessage::Assistant(AssistantTurn::default())];
        let result = tauri::async_runtime::block_on(complete_with_session_metadata(
            &messages_profile,
            Some("test-key"),
            None,
            "",
            &messages,
            &[],
            64,
        ));
        let failure = result.unwrap_err();
        assert!(failure.message.contains("neither text nor tool calls"));
        assert_eq!(failure.usage, CompletionUsage::default());
        assert_eq!(failure.rate_limits, RateLimits::default());
        assert!(failure.received_at_ms > 0);
    }
}
