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
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::time::{Duration, Instant};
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

async fn send_and_read(request: reqwest::RequestBuilder) -> Result<Value, String> {
    let mut response = match request.send().await {
        Ok(response) => response,
        Err(error) if error.is_timeout() => {
            return Err("The provider endpoint timed out.".into());
        }
        Err(_) => return Err("Could not reach the provider endpoint.".into()),
    };

    let status = response.status();
    if !status.is_success() {
        return Err(status_message(status));
    }

    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > RESPONSE_LIMIT {
                    return Err("The provider response was too large.".into());
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return Err("Could not read the provider response.".into()),
        }
    }

    serde_json::from_slice(&body)
        .map_err(|_| "The provider returned a response that could not be read.".to_string())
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
    let session_value = match session {
        Some(id) => id.to_string(),
        None => profile.id.to_string(),
    };
    let body = request_body(profile, system, messages, tools, max_tokens)?;
    let client = build_client()?;
    let request = client.post(endpoint_url(profile, endpoint_path(profile.protocol)));
    let request = apply_headers(request, profile, api_key, &session_value)?.json(&body);
    let response = send_and_read(request).await?;
    parse_turn(profile.protocol, &response)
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
}
