//! Device and MFA management for the hosted Sungrazer Sync service.
//!
//! One Tauri command manages authorized sync devices and account MFA. It only
//! contacts the hosted production relay, authenticates with the device token
//! stored in the operating system credential store, and never sends that token
//! to the webview. Account keys are only accepted as a fresh confirmation
//! factor for MFA recovery-code regeneration and disabling MFA.

use crate::sync::{
    KEY_DATA_KEY, KEY_RELAY_TOKEN, KEY_WEBDAV_PASSWORD, OsSecretBackend, SecretBackend,
    SyncManager, disconnect_sync_locked_with_backend, hosted_device_token,
};
use crate::sync_transport;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use tauri::{Emitter, Manager};
use zeroize::Zeroizing;

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_IPC_TIMESTAMP: u64 = 8_640_000_000_000_000;
const MAX_ACTIVITY_EVENTS: usize = 50;
const ACTIVITY_EVENT_TYPES: [&str; 10] = [
    "mfa_enabled",
    "device_authorized",
    "device_revoked",
    "other_devices_revoked",
    "device_signed_out",
    "recovery_codes_regenerated",
    "recovery_code_used",
    "mfa_disabled",
    "account_key_reset",
    "billing_accessed",
];
const USER_AGENT: &str = "Sungrazer-SSH-Sync/1";
const UNEXPECTED_RESPONSE: &str =
    "The Sungrazer Sync server returned an unexpected device management response.";
const UNSAFE_RESPONSE: &str =
    "The Sungrazer Sync server sent a response that could not be used safely.";
const DEVICE_SIGN_IN_REQUIRED: &str =
    "This device is not signed in for device management. Connect Sungrazer Sync with MFA and try again.";

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncDevicesRequest {
    action: String,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    account_key: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevokeBody<'a> {
    device_id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MfaFactorBody<'a> {
    account_key: &'a str,
    code: &'a str,
    kind: &'a str,
}

#[tauri::command]
pub async fn sync_devices(
    app: tauri::AppHandle,
    request: SyncDevicesRequest,
) -> Result<Value, String> {
    let refresh = matches!(request.action.trim(), "logout" | "disable");
    let run_app = app.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let manager = run_app.state::<SyncManager>();
        run_device_request(request, &manager, &OsSecretBackend, None)
    })
    .await
    .map_err(|_| "Could not complete the device management request.".to_string())?;
    if result.is_ok() && refresh {
        // Local sync was disconnected; let the open window refresh its state
        // through the existing sync-finished listener.
        let _ = app.emit("sync-finished", Value::Null);
    }
    result
}

pub(crate) fn run_device_request(
    request: SyncDevicesRequest,
    manager: &SyncManager,
    backend: &impl SecretBackend,
    base_override: Option<&str>,
) -> Result<Value, String> {
    let _guard = manager.lock_sync()?;
    tauri::async_runtime::block_on(run_device_request_locked(
        request,
        manager,
        backend,
        base_override,
    ))
}

async fn run_device_request_locked(
    request: SyncDevicesRequest,
    manager: &SyncManager,
    backend: &impl SecretBackend,
    base_override: Option<&str>,
) -> Result<Value, String> {
    let action = request.action.trim();
    if !matches!(
        action,
        "list"
            | "revoke"
            | "revokeOthers"
            | "logout"
            | "regenerate"
            | "disable"
            | "activity"
    ) {
        return Err("Choose a device management action.".into());
    }
    let token = hosted_device_token(manager, backend)?;
    let base = base_override.unwrap_or(sync_transport::DEFAULT_RELAY_URL);
    match action {
        "list" => {
            let response =
                send_json(base, reqwest::Method::GET, "/v1/auth/devices", &token, None::<&Value>)
                    .await?;
            parse_device_list(&response)
        }
        "activity" => {
            let response =
                send_json(base, reqwest::Method::GET, "/v1/auth/activity", &token, None::<&Value>)
                    .await?;
            parse_activity(&response)
        }
        "revoke" => {
            let device_id = required_field(
                request.device_id.as_deref(),
                "Choose a device to revoke.",
                "The device identifier is not valid.",
                128,
            )?;
            let body = RevokeBody {
                device_id: &device_id,
            };
            let response = send_json(
                base,
                reqwest::Method::POST,
                "/v1/auth/devices/revoke",
                &token,
                Some(&body),
            )
            .await?;
            verify_revoked(&response, &device_id)?;
            Ok(json!({ "ok": true }))
        }
        "revokeOthers" => {
            let response = send_json(
                base,
                reqwest::Method::POST,
                "/v1/auth/devices/revoke-others",
                &token,
                Some(&json!({})),
            )
            .await?;
            let revoked = response
                .get("revoked")
                .and_then(Value::as_u64)
                .filter(|count| *count <= 1_000_000)
                .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())?;
            Ok(json!({ "revoked": revoked }))
        }
        "logout" => {
            let response = send_json(
                base,
                reqwest::Method::POST,
                "/v1/auth/logout",
                &token,
                Some(&json!({})),
            )
            .await?;
            let completed = response
                .get("loggedOut")
                .and_then(Value::as_bool)
                .or_else(|| response.get("ok").and_then(Value::as_bool))
                .unwrap_or(false);
            if !completed {
                return Err(UNEXPECTED_RESPONSE.into());
            }
            disconnect_after_remote_action(manager, backend, "Sungrazer Sync signed this device out")?;
            Ok(json!({ "ok": true }))
        }
        "regenerate" => {
            let (account_key, code, kind) = mfa_factor(&request)?;
            let body = MfaFactorBody {
                account_key: account_key.as_str(),
                code: code.as_str(),
                kind,
            };
            let response = send_json(
                base,
                reqwest::Method::POST,
                "/v1/auth/mfa/recovery-codes",
                &token,
                Some(&body),
            )
            .await?;
            let codes = response_string_array(&response, "recoveryCodes")?;
            Ok(json!({ "recoveryCodes": codes }))
        }
        "disable" => {
            let (account_key, code, kind) = mfa_factor(&request)?;
            let body = MfaFactorBody {
                account_key: account_key.as_str(),
                code: code.as_str(),
                kind,
            };
            let response = send_json(
                base,
                reqwest::Method::POST,
                "/v1/auth/mfa/disable",
                &token,
                Some(&body),
            )
            .await?;
            if response.get("ok").and_then(Value::as_bool) != Some(true) {
                return Err(UNEXPECTED_RESPONSE.into());
            }
            disconnect_after_remote_action(
                manager,
                backend,
                "Multi-factor authentication was disabled",
            )?;
            Ok(json!({ "ok": true }))
        }
        _ => Err("Choose a device management action.".into()),
    }
}

fn disconnect_after_remote_action(
    manager: &SyncManager,
    backend: &impl SecretBackend,
    remote_action: &str,
) -> Result<(), String> {
    disconnect_sync_locked_with_backend(manager, backend).map_err(|error| {
        format!(
            "{remote_action}, but local sync cleanup failed and this computer is still connected locally: {error}"
        )
    })?;
    Ok(())
}

fn mfa_factor<'a>(
    request: &'a SyncDevicesRequest,
) -> Result<(Zeroizing<String>, Zeroizing<String>, &'static str), String> {
    let account_key = Zeroizing::new(required_field(
        request.account_key.as_deref(),
        "Enter the Sungrazer Sync account key.",
        "The Sungrazer Sync account key contains characters that cannot be used.",
        1024,
    )?);
    let code = Zeroizing::new(required_field(
        request.code.as_deref(),
        "Enter the authentication code.",
        "The authentication code is not valid.",
        256,
    )?);
    let kind = match request.kind.as_deref().map(str::trim) {
        Some("totp") => "totp",
        Some("recovery") => "recovery",
        _ => return Err("Choose an authenticator code or a recovery code.".into()),
    };
    Ok((account_key, code, kind))
}

fn required_field(
    value: Option<&str>,
    missing: &str,
    invalid: &str,
    max: usize,
) -> Result<String, String> {
    let value = value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| missing.to_string())?;
    if value.len() > max || value.chars().any(char::is_control) {
        return Err(invalid.to_string());
    }
    Ok(value.to_string())
}

fn response_string_bounded(response: &Value, key: &str, max: usize) -> Result<String, String> {
    response
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control))
        .map(str::to_string)
        .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())
}

fn response_timestamp(response: &Value, key: &str) -> Result<u64, String> {
    response
        .get(key)
        .and_then(Value::as_u64)
        .filter(|value| *value > 0 && *value <= MAX_IPC_TIMESTAMP)
        .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())
}

fn response_string_array(response: &Value, key: &str) -> Result<Vec<String>, String> {
    let values = response
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())?;
    if values.len() > 100 {
        return Err(UNEXPECTED_RESPONSE.into());
    }
    values
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::trim)
                .filter(|value| {
                    !value.is_empty()
                        && value.len() <= 256
                        && !value.chars().any(char::is_control)
                })
                .map(str::to_string)
                .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())
        })
        .collect()
}

fn parse_device_list(response: &Value) -> Result<Value, String> {
    let devices = response
        .get("devices")
        .and_then(Value::as_array)
        .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())?;
    if devices.len() > 500 {
        return Err(UNEXPECTED_RESPONSE.into());
    }
    let mut output = Vec::with_capacity(devices.len());
    for device in devices {
        if !device.is_object() {
            return Err(UNEXPECTED_RESPONSE.into());
        }
        // The server returns the identifier under `id`; the IPC contract
        // exposes `deviceId` and drops internal fields such as lastUsedAt.
        let device_id = response_string_bounded(device, "id", 128)?;
        let name = response_string_bounded(device, "name", 256)?;
        let current = device
            .get("current")
            .and_then(Value::as_bool)
            .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())?;
        let created_at = response_timestamp(device, "createdAt")?;
        let expires_at = response_timestamp(device, "expiresAt")?;
        output.push(json!({
            "deviceId": device_id,
            "name": name,
            "current": current,
            "createdAt": created_at,
            "expiresAt": expires_at
        }));
    }
    Ok(json!({ "devices": output }))
}

/// Whitelists the recent account security activity returned by the hosted
/// service. Only the event type and UTC epoch-millisecond timestamp are kept;
/// free text, identifiers, addresses, device names and secrets are dropped.
fn parse_activity(response: &Value) -> Result<Value, String> {
    let events = response
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())?;
    if events.len() > MAX_ACTIVITY_EVENTS {
        return Err(UNEXPECTED_RESPONSE.into());
    }
    let mut parsed = Vec::with_capacity(events.len());
    for event in events {
        if !event.is_object() {
            return Err(UNEXPECTED_RESPONSE.into());
        }
        let kind = event
            .get("type")
            .and_then(Value::as_str)
            .filter(|value| ACTIVITY_EVENT_TYPES.contains(value))
            .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())?;
        let created_at = response_timestamp(event, "createdAt")?;
        parsed.push((created_at, kind));
    }
    // The service returns newest first; normalize defensively so the IPC
    // contract never depends on ordering from the network.
    parsed.sort_by(|left, right| right.0.cmp(&left.0));
    let output: Vec<Value> = parsed
        .into_iter()
        .map(|(created_at, kind)| json!({ "type": kind, "createdAt": created_at }))
        .collect();
    Ok(json!({ "events": output }))
}

fn verify_revoked(response: &Value, requested_device_id: &str) -> Result<(), String> {
    if response.get("revoked").and_then(Value::as_bool) != Some(true) {
        return Err(UNEXPECTED_RESPONSE.into());
    }
    if let Some(returned) = response.get("deviceId").and_then(Value::as_str) {
        if returned.trim() != requested_device_id {
            return Err(UNEXPECTED_RESPONSE.into());
        }
    }
    Ok(())
}

async fn send_json<B: Serialize + ?Sized>(
    base: &str,
    method: reqwest::Method,
    path: &str,
    bearer: &str,
    body: Option<&B>,
) -> Result<Value, String> {
    let url = sync_transport::relay_endpoint(Some(base), path)?;
    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "Could not start the Sungrazer Sync connection.".to_string())?;
    let mut request = client
        .request(method, url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::CACHE_CONTROL, "no-store");
    if let Some(body) = body {
        let payload = Zeroizing::new(
            serde_json::to_vec(body)
                .map_err(|_| "Could not prepare the device management request.".to_string())?,
        );
        request = request.body(payload.to_vec());
    }
    let mut response = request
        .bearer_auth(bearer)
        .send()
        .await
        .map_err(|_| "Could not reach the Sungrazer Sync server.".to_string())?;
    let status = response.status().as_u16();
    let no_store = response
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|directive| directive.trim().eq_ignore_ascii_case("no-store"))
        });
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err("The Sungrazer Sync server sent a response that is too large.".into());
    }
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                    return Err("The Sungrazer Sync server sent a response that is too large.".into());
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return Err("The Sungrazer Sync server response could not be read.".into()),
        }
    }
    let parsed: Option<Value> = serde_json::from_slice(&bytes).ok();
    if !(200..300).contains(&status) {
        let code = parsed
            .as_ref()
            .and_then(|value| value.get("error"))
            .and_then(Value::as_str);
        crate::diagnostics::debug(
            "sync",
            format!("device request failed: HTTP status {status}"),
        );
        return Err(map_device_error(status, code));
    }
    if !no_store {
        return Err(UNSAFE_RESPONSE.into());
    }
    parsed.ok_or_else(|| UNEXPECTED_RESPONSE.to_string())
}

fn map_device_error(status: u16, code: Option<&str>) -> String {
    let message = match code {
        Some("unauthorized") => DEVICE_SIGN_IN_REQUIRED,
        Some("invalid_account_key") => "The Sungrazer Sync account key is incorrect.",
        Some("mfa_code_required") => "Enter an authenticator code or an MFA recovery code.",
        Some("device_not_found") => "That sync device was not found. Refresh the device list.",
        Some("invalid_code") => "That authentication code is not valid.",
        Some("code_replayed") => {
            "That code was already used. Wait for a fresh code and try again."
        }
        Some("conflict") => "MFA state changed while this request was in flight. Try again.",
        Some("not_enrolled") => "Multi-factor authentication is not set up for this account.",
        Some("mfa_disabled") => {
            "Multi-factor authentication is not available on the Sungrazer Sync server."
        }
        Some("mfa_misconfigured") => {
            "Multi-factor authentication is not configured on the Sungrazer Sync server."
        }
        Some("invalid_request") => "Check the device management details and try again.",
        Some("rate_limited") | Some("too_many_challenges") => {
            "Too many requests. Wait a few minutes and try again."
        }
        Some("account_inactive") => {
            "The Sungrazer Sync subscription is not active. Renew it to manage devices."
        }
        Some("account_not_found") => "The Sungrazer Sync account was not found.",
        _ => match status {
            400 => "Check the device management details and try again.",
            401 => DEVICE_SIGN_IN_REQUIRED,
            402 => "The Sungrazer Sync subscription is not active. Renew it to manage devices.",
            403 => "Device management is not available for this account.",
            404 => "The device management request could not be completed.",
            409 => "The device management request conflicts with the current setup. Try again.",
            429 => "Too many requests. Wait a few minutes and try again.",
            500..=599 => "The Sungrazer Sync server could not complete the request. Try again later.",
            _ => "The Sungrazer Sync server could not complete the device management request.",
        },
    };
    message.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    use std::fs;
    use std::io::{Read, Write as IoWrite};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[derive(Clone, Debug)]
    struct CapturedRequest {
        method: String,
        path: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    struct MockServer {
        base: String,
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            let _ = self.handle.take();
        }
    }

    struct QueuedResponse {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
        delay_ms: u64,
    }

    fn queued(
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: &[u8],
    ) -> QueuedResponse {
        QueuedResponse {
            status,
            headers,
            body: body.to_vec(),
            delay_ms: 0,
        }
    }

    fn no_store() -> Vec<(&'static str, String)> {
        vec![("Cache-Control", "no-store".to_string())]
    }

    fn ok_json(body: &[u8]) -> QueuedResponse {
        queued(200, no_store(), body)
    }

    fn mock_server(responses: Vec<QueuedResponse>) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 1024];
                let header_end = loop {
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break None;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    if let Some(index) = buffer
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                    {
                        break Some(index + 4);
                    }
                };
                let Some(header_end) = header_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
                let mut lines = head.split("\r\n");
                let request_line = lines.next().unwrap_or_default();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let mut request_headers = HashMap::new();
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        request_headers.insert(
                            name.trim().to_ascii_lowercase(),
                            value.trim().to_string(),
                        );
                    }
                }
                let length: usize = request_headers
                    .get("content-length")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(0);
                let mut request_body = buffer[header_end..].to_vec();
                while request_body.len() < length {
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    request_body.extend_from_slice(&chunk[..read]);
                }
                request_body.truncate(length);
                captured.lock().unwrap().push(CapturedRequest {
                    method,
                    path,
                    headers: request_headers,
                    body: request_body,
                });
                if response.delay_ms > 0 {
                    thread::sleep(Duration::from_millis(response.delay_ms));
                }
                let reason = match response.status {
                    200 => "OK",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    429 => "Too Many Requests",
                    500 => "Internal Server Error",
                    _ => "Error",
                };
                let mut raw = format!(
                    "HTTP/1.1 {} {reason}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                    response.status,
                    response.body.len()
                )
                .into_bytes();
                for (name, value) in &response.headers {
                    raw.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
                }
                raw.extend_from_slice(b"\r\n");
                raw.extend_from_slice(&response.body);
                let _ = stream.write_all(&raw);
                let _ = stream.flush();
            }
        });
        MockServer {
            base: format!("http://{address}"),
            requests,
            handle: Some(handle),
        }
    }

    struct TestBackend {
        values: Mutex<BTreeMap<String, String>>,
        fail_delete: Mutex<Option<String>>,
    }

    impl TestBackend {
        fn new(entries: &[(&str, &str)]) -> Self {
            let mut values = BTreeMap::new();
            for (name, value) in entries {
                values.insert((*name).to_string(), (*value).to_string());
            }
            Self {
                values: Mutex::new(values),
                fail_delete: Mutex::new(None),
            }
        }

        fn snapshot(&self) -> BTreeMap<String, String> {
            self.values.lock().unwrap().clone()
        }

        fn fail_delete(&self, name: &str) {
            *self.fail_delete.lock().unwrap() = Some(name.to_string());
        }
    }

    impl SecretBackend for TestBackend {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>, String> {
            Ok(self
                .values
                .lock()
                .unwrap()
                .get(name)
                .map(|value| Zeroizing::new(value.clone())))
        }

        fn set(&self, name: &str, value: &str) -> Result<(), String> {
            self.values
                .lock()
                .unwrap()
                .insert(name.to_string(), value.to_string());
            Ok(())
        }

        fn delete(&self, name: &str) -> Result<(), String> {
            if self.fail_delete.lock().unwrap().as_deref() == Some(name) {
                return Err("credential store unavailable".into());
            }
            self.values.lock().unwrap().remove(name);
            Ok(())
        }
    }

    fn hosted_setup(token: &str) -> (tempfile::TempDir, SyncManager, TestBackend) {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().join("app");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base);
        crate::sync::seed_sync_config_for_test(
            &manager,
            "relay",
            Some(sync_transport::DEFAULT_RELAY_URL),
            true,
        );
        let backend = TestBackend::new(&[
            (KEY_DATA_KEY, "data-key-secret"),
            (KEY_RELAY_TOKEN, token),
        ]);
        (directory, manager, backend)
    }

    fn device_request(action: &str) -> SyncDevicesRequest {
        SyncDevicesRequest {
            action: action.into(),
            device_id: None,
            account_key: None,
            code: None,
            kind: None,
        }
    }

    fn config_path(dir: &tempfile::TempDir) -> std::path::PathBuf {
        dir.path().join("app").join("sync").join("sync-config.json")
    }

    fn state_path(dir: &tempfile::TempDir) -> std::path::PathBuf {
        dir.path().join("app").join("sync").join("sync-state.json")
    }

    #[test]
    fn device_management_translates_existing_server_keys_and_keeps_token_private() {
        let server = mock_server(vec![
            ok_json(
                br#"{"devices":[{"id":"dev-1","name":"Laptop","createdAt":1700000000000,"expiresAt":1700086400000,"lastUsedAt":null,"current":true},{"id":"dev-2","name":"Desk","createdAt":1700000001000,"expiresAt":1700086401000,"lastUsedAt":1700000002000,"current":false}]}"#,
            ),
            ok_json(br#"{"revoked":true,"deviceId":"dev-2"}"#),
            ok_json(br#"{"revoked":2}"#),
            ok_json(br#"{"loggedOut":true,"deviceId":"dev-1"}"#),
        ]);
        let (directory, manager, backend) = hosted_setup("raw-device-token");

        let mut list = device_request("list");
        list.account_key = Some("account-key-should-not-be-used".into());
        let listed = run_device_request(list, &manager, &backend, Some(&server.base)).unwrap();
        assert_eq!(
            listed,
            json!({
                "devices": [
                    {
                        "deviceId": "dev-1",
                        "name": "Laptop",
                        "current": true,
                        "createdAt": 1700000000000u64,
                        "expiresAt": 1700086400000u64
                    },
                    {
                        "deviceId": "dev-2",
                        "name": "Desk",
                        "current": false,
                        "createdAt": 1700000001000u64,
                        "expiresAt": 1700086401000u64
                    }
                ]
            })
        );
        let list_text = listed.to_string();
        assert!(!list_text.contains("raw-device-token"));
        assert!(!list_text.contains("lastUsedAt"));
        assert!(!list_text.contains("account-key-should-not-be-used"));
        let keys: Vec<&str> = listed["devices"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            vec!["createdAt", "current", "deviceId", "expiresAt", "name"]
        );

        let mut revoke = device_request("revoke");
        revoke.device_id = Some("dev-2".into());
        assert_eq!(
            run_device_request(revoke, &manager, &backend, Some(&server.base)).unwrap(),
            json!({ "ok": true })
        );
        assert!(config_path(&directory).exists(), "revoke keeps this device connected");

        let revoked_others =
            run_device_request(device_request("revokeOthers"), &manager, &backend, Some(&server.base))
                .unwrap();
        assert_eq!(revoked_others, json!({ "revoked": 2 }));

        let logged_out =
            run_device_request(device_request("logout"), &manager, &backend, Some(&server.base))
                .unwrap();
        assert_eq!(logged_out, json!({ "ok": true }));
        assert!(!config_path(&directory).exists(), "logout disconnects local sync");
        assert!(!state_path(&directory).exists());
        assert!(backend.snapshot().is_empty());

        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].path, "/v1/auth/devices");
        assert!(requests[0].body.is_empty());
        assert_eq!(requests[1].method, "POST");
        assert_eq!(requests[1].path, "/v1/auth/devices/revoke");
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[1].body).unwrap(),
            json!({ "deviceId": "dev-2" })
        );
        assert_eq!(requests[2].path, "/v1/auth/devices/revoke-others");
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[2].body).unwrap(),
            json!({})
        );
        assert_eq!(requests[3].path, "/v1/auth/logout");
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[3].body).unwrap(),
            json!({})
        );
        for request in &requests {
            assert_eq!(
                request.headers.get("authorization").map(String::as_str),
                Some("Bearer raw-device-token"),
                "only the stored device token authenticates device management"
            );
            assert_eq!(
                request.headers.get("cache-control").map(String::as_str),
                Some("no-store")
            );
        }
    }

    #[test]
    fn device_list_rejects_timestamps_outside_positive_js_date_bounds() {
        let invalid = [
            0u64,
            8_640_000_000_000_001,
            9_007_199_254_740_991,
        ];
        for value in invalid {
            for field in ["createdAt", "expiresAt"] {
                let mut device = json!({
                    "id": "dev-1",
                    "name": "Laptop",
                    "createdAt": 1_700_000_000_000u64,
                    "expiresAt": 1_700_086_400_000u64,
                    "current": true,
                });
                device[field] = json!(value);
                let body = json!({ "devices": [device] }).to_string();
                let server = mock_server(vec![ok_json(body.as_bytes())]);
                let (_directory, manager, backend) = hosted_setup("raw-device-token");
                let error =
                    run_device_request(device_request("list"), &manager, &backend, Some(&server.base))
                        .unwrap_err();
                assert_eq!(error, UNEXPECTED_RESPONSE, "{field} = {value}");
            }
        }
        let fractional_and_text = [
            r#"{"devices":[{"id":"dev-1","name":"Laptop","createdAt":1.5,"expiresAt":2,"current":true}]}"#,
            r#"{"devices":[{"id":"dev-1","name":"Laptop","createdAt":-1,"expiresAt":2,"current":true}]}"#,
            r#"{"devices":[{"id":"dev-1","name":"Laptop","createdAt":"1","expiresAt":2,"current":true}]}"#,
            r#"{"devices":[{"id":"dev-1","name":"Laptop","createdAt":1,"expiresAt":null,"current":true}]}"#,
            r#"{"devices":[{"id":"dev-1","name":"Laptop","createdAt":1,"current":true}]}"#,
        ];
        for body in fractional_and_text {
            let server = mock_server(vec![ok_json(body.as_bytes())]);
            let (_directory, manager, backend) = hosted_setup("raw-device-token");
            let error =
                run_device_request(device_request("list"), &manager, &backend, Some(&server.base))
                    .unwrap_err();
            assert_eq!(error, UNEXPECTED_RESPONSE, "body: {body}");
        }

        let body = json!({
            "devices": [{
                "id": "dev-1",
                "name": "Laptop",
                "createdAt": 8_640_000_000_000_000u64,
                "expiresAt": 1,
                "current": true,
            }]
        })
        .to_string();
        let server = mock_server(vec![ok_json(body.as_bytes())]);
        let (_directory, manager, backend) = hosted_setup("raw-device-token");
        let listed =
            run_device_request(device_request("list"), &manager, &backend, Some(&server.base))
                .unwrap();
        assert_eq!(listed["devices"][0]["createdAt"], json!(8_640_000_000_000_000u64));
        assert_eq!(listed["devices"][0]["expiresAt"], json!(1));
    }

    #[test]
    fn mfa_management_requires_fresh_factor_and_does_not_persist_codes() {
        let server = mock_server(vec![
            ok_json(br#"{"recoveryCodes":["code-one","code-two"]}"#),
        ]);
        let (directory, manager, backend) = hosted_setup("raw-device-token");
        let mut regenerate = device_request("regenerate");
        regenerate.account_key = Some("account-key-secret".into());
        regenerate.code = Some("123456".into());
        regenerate.kind = Some("totp".into());
        let regenerated =
            run_device_request(regenerate, &manager, &backend, Some(&server.base)).unwrap();
        assert_eq!(
            regenerated,
            json!({ "recoveryCodes": ["code-one", "code-two"] })
        );
        assert!(!regenerated.to_string().contains("raw-device-token"));
        assert!(config_path(&directory).exists(), "regenerating codes keeps sync connected");
        assert_eq!(
            backend.snapshot().get(KEY_RELAY_TOKEN).map(String::as_str),
            Some("raw-device-token")
        );
        for entry in fs::read_dir(directory.path().join("app").join("sync")).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains("code-one"));
            assert!(!text.contains("code-two"));
        }
        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/v1/auth/mfa/recovery-codes");
        assert_eq!(
            requests[0].headers.get("authorization").map(String::as_str),
            Some("Bearer raw-device-token")
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[0].body).unwrap(),
            json!({
                "accountKey": "account-key-secret",
                "code": "123456",
                "kind": "totp"
            })
        );
    }

    #[test]
    fn disabling_mfa_requires_fresh_factor_and_disconnects_locally() {
        let server = mock_server(vec![ok_json(br#"{"ok":true}"#)]);
        let (directory, manager, backend) = hosted_setup("raw-device-token");
        let mut disable = device_request("disable");
        disable.account_key = Some("account-key-secret".into());
        disable.code = Some("recovery-code".into());
        disable.kind = Some("recovery".into());
        let disabled =
            run_device_request(disable, &manager, &backend, Some(&server.base)).unwrap();
        assert_eq!(disabled, json!({ "ok": true }));
        assert!(!config_path(&directory).exists());
        assert!(!state_path(&directory).exists());
        assert!(backend.snapshot().is_empty());
        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests[0].path, "/v1/auth/mfa/disable");
        assert_eq!(
            requests[0].headers.get("authorization").map(String::as_str),
            Some("Bearer raw-device-token")
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[0].body).unwrap(),
            json!({
                "accountKey": "account-key-secret",
                "code": "recovery-code",
                "kind": "recovery"
            })
        );

        // Missing or unsupported factors are rejected before any network call.
        let server = mock_server(vec![]);
        let (_directory, manager, backend) = hosted_setup("raw-device-token");
        for (request, expected) in [
            (
                {
                    let mut value = device_request("regenerate");
                    value.account_key = Some("account-key-secret".into());
                    value.code = Some("123456".into());
                    value
                },
                "Choose an authenticator code or a recovery code.",
            ),
            (
                {
                    let mut value = device_request("disable");
                    value.account_key = Some("account-key-secret".into());
                    value.code = Some("123456".into());
                    value.kind = Some("sms".into());
                    value
                },
                "Choose an authenticator code or a recovery code.",
            ),
            (
                {
                    let mut value = device_request("disable");
                    value.code = Some("123456".into());
                    value.kind = Some("totp".into());
                    value
                },
                "Enter the Sungrazer Sync account key.",
            ),
            (
                {
                    let mut value = device_request("regenerate");
                    value.account_key = Some("account-key-secret".into());
                    value.kind = Some("totp".into());
                    value
                },
                "Enter the authentication code.",
            ),
        ] {
            let error =
                run_device_request(request, &manager, &backend, Some(&server.base)).unwrap_err();
            assert_eq!(error, expected);
        }
        assert_eq!(server.requests.lock().unwrap().len(), 0);
    }

    #[test]
    fn legacy_account_key_hosted_connection_never_contacts_device_endpoints() {
        let server = mock_server(vec![]);
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().join("app");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base);
        crate::sync::seed_sync_config_for_test(
            &manager,
            "relay",
            Some(sync_transport::DEFAULT_RELAY_URL),
            false,
        );
        let backend = TestBackend::new(&[
            (KEY_DATA_KEY, "data-key-secret"),
            (KEY_RELAY_TOKEN, "account-key-stored-as-relay"),
        ]);
        let mut list = device_request("list");
        list.account_key = Some("account-key-supplied".into());
        let error = run_device_request(list, &manager, &backend, Some(&server.base)).unwrap_err();
        assert!(error.contains("account key"), "{error}");
        assert!(config_path(&directory).exists(), "local sync is left untouched");
        assert!(server.requests.lock().unwrap().is_empty());

        let mut logout = device_request("logout");
        logout.account_key = Some("account-key-supplied".into());
        let error =
            run_device_request(logout, &manager, &backend, Some(&server.base)).unwrap_err();
        assert!(error.contains("account key"), "{error}");
        assert!(config_path(&directory).exists());
        assert!(server.requests.lock().unwrap().is_empty());
    }

    #[test]
    fn step_up_and_code_errors_keep_their_specific_messages() {
        let server = mock_server(vec![
            queued(401, no_store(), br#"{"error":"invalid_account_key"}"#),
            queued(401, no_store(), br#"{"error":"invalid_code"}"#),
            queued(401, no_store(), br#"{"error":"mfa_code_required"}"#),
            queued(409, no_store(), br#"{"error":"conflict"}"#),
            queued(429, no_store(), br#"{"error":"rate_limited"}"#),
        ]);
        let (_directory, manager, backend) = hosted_setup("raw-device-token");
        let mut regenerate = device_request("regenerate");
        regenerate.account_key = Some("wrong-account-key".into());
        regenerate.code = Some("123456".into());
        regenerate.kind = Some("totp".into());
        for expected in [
            "The Sungrazer Sync account key is incorrect.",
            "That authentication code is not valid.",
            "Enter an authenticator code or an MFA recovery code.",
            "MFA state changed while this request was in flight. Try again.",
            "Too many requests. Wait a few minutes and try again.",
        ] {
            let mut request = regenerate.clone();
            if expected.starts_with("The Sungrazer") {
                // reuse the prepared fields
            } else {
                request.account_key = Some("correct-account-key".into());
            }
            let error =
                run_device_request(request, &manager, &backend, Some(&server.base)).unwrap_err();
            assert_eq!(error, expected);
            assert!(!error.contains("raw-device-token"));
        }
        assert_eq!(server.requests.lock().unwrap().len(), 5);
    }

    #[test]
    fn device_management_is_hosted_only_and_never_uses_account_key_as_device_token() {
        let server = mock_server(vec![]);
        let directory = tempfile::tempdir().unwrap();

        // Not configured at all.
        let manager = SyncManager::new(directory.path().join("unconfigured"));
        let backend = TestBackend::new(&[(KEY_RELAY_TOKEN, "raw-device-token")]);
        let mut request = device_request("list");
        request.account_key = Some("account-key-supplied".into());
        let error = run_device_request(request, &manager, &backend, Some(&server.base)).unwrap_err();
        assert!(error.contains("Connect this device to Sungrazer Sync"), "{error}");

        // Folder and custom relay connections are refused before any request.
        for (provider, relay_url) in [
            ("folder", None),
            ("relay", Some("http://localhost:8787")),
            ("webdav", None),
        ] {
            let base = directory.path().join(format!("{provider}-{}", relay_url.is_some()));
            fs::create_dir_all(&base).unwrap();
            let manager = SyncManager::new(base);
            crate::sync::seed_sync_config_for_test(&manager, provider, relay_url, false);
            let backend = TestBackend::new(&[(KEY_RELAY_TOKEN, "raw-device-token")]);
            let mut request = device_request("list");
            request.account_key = Some("account-key-supplied".into());
            let error =
                run_device_request(request, &manager, &backend, Some(&server.base)).unwrap_err();
            assert!(error.contains("only available for the hosted Sungrazer Sync service"), "{error}");
        }

        // Hosted config but no stored device token: an account key supplied in
        // the request is never accepted as a device token.
        let base = directory.path().join("no-token");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base);
        crate::sync::seed_sync_config_for_test(
            &manager,
            "relay",
            Some(sync_transport::DEFAULT_RELAY_URL),
            true,
        );
        let backend = TestBackend::new(&[]);
        let mut request = device_request("regenerate");
        request.account_key = Some("account-key-supplied".into());
        request.code = Some("123456".into());
        request.kind = Some("totp".into());
        let error = run_device_request(request, &manager, &backend, Some(&server.base)).unwrap_err();
        assert!(error.contains("not signed in to Sungrazer Sync"), "{error}");
        assert_eq!(server.requests.lock().unwrap().len(), 0);

        // The server rejects an account key stored as the relay credential as a
        // non-device 401; it maps to a safe human message, not raw server text.
        let server = mock_server(vec![queued(
            401,
            no_store(),
            br#"{"error":"unauthorized","detail":"mfa device token required"}"#,
        )]);
        let (_directory, manager, backend) = hosted_setup("account-key-stored-as-relay");
        let mut request = device_request("list");
        request.account_key = Some("account-key-supplied".into());
        let error = run_device_request(request, &manager, &backend, Some(&server.base)).unwrap_err();
        assert_eq!(error, DEVICE_SIGN_IN_REQUIRED);
        assert!(!error.contains("account-key-stored-as-relay"));
        assert!(!error.contains("account-key-supplied"));
        assert!(!error.contains("mfa device token required"));
        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].headers.get("authorization").map(String::as_str),
            Some("Bearer account-key-stored-as-relay"),
            "the stored relay credential is the only bearer sent; no fallback is attempted"
        );
        assert!(
            requests[0].body.is_empty(),
            "an unauthenticated list request does not send a supplied account key"
        );
    }

    #[test]
    fn failed_remote_action_and_partial_local_cleanup_roll_back() {
        // A failed remote logout leaves local sync untouched.
        let server = mock_server(vec![queued(
            500,
            no_store(),
            br#"{"error":"secret-should-not-leak","detail":"raw-server-body"}"#,
        )]);
        let (directory, manager, backend) = hosted_setup("raw-device-token");
        let before_config = fs::read(config_path(&directory)).unwrap();
        let before_state = fs::read(state_path(&directory)).unwrap();
        let before_secrets = backend.snapshot();
        let error =
            run_device_request(device_request("logout"), &manager, &backend, Some(&server.base))
                .unwrap_err();
        assert!(error.contains("could not complete the request"), "{error}");
        assert!(!error.contains("secret-should-not-leak"));
        assert!(!error.contains("raw-server-body"));
        assert_eq!(fs::read(config_path(&directory)).unwrap(), before_config);
        assert_eq!(fs::read(state_path(&directory)).unwrap(), before_state);
        assert_eq!(backend.snapshot(), before_secrets);

        // A partial local cleanup after a successful remote logout restores
        // every local file and credential instead of half-disconnecting.
        let server = mock_server(vec![ok_json(br#"{"loggedOut":true,"deviceId":"dev-1"}"#)]);
        let (directory, manager, backend) = hosted_setup("raw-device-token");
        backend.set(KEY_WEBDAV_PASSWORD, "webdav-secret").unwrap();
        backend.fail_delete(KEY_RELAY_TOKEN);
        let before_config = fs::read(config_path(&directory)).unwrap();
        let before_state = fs::read(state_path(&directory)).unwrap();
        let before_secrets = backend.snapshot();
        assert_eq!(before_secrets.len(), 3);
        let error =
            run_device_request(device_request("logout"), &manager, &backend, Some(&server.base))
                .unwrap_err();
        assert!(error.contains("local sync cleanup failed"), "{error}");
        assert_eq!(
            fs::read(config_path(&directory)).unwrap(),
            before_config,
            "config is restored after partial cleanup"
        );
        assert_eq!(
            fs::read(state_path(&directory)).unwrap(),
            before_state,
            "state is restored after partial cleanup"
        );
        assert_eq!(
            backend.snapshot(),
            before_secrets,
            "credentials deleted before the failure are restored"
        );
        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/v1/auth/logout");
        assert!(
            requests.iter().all(|request| request.method != "DELETE"),
            "remote data is never deleted"
        );

        // A response form that does not confirm disable never disconnects.
        let server = mock_server(vec![ok_json(br#"{"ok":false}"#)]);
        let (directory, manager, backend) = hosted_setup("raw-device-token");
        let mut disable = device_request("disable");
        disable.account_key = Some("account-key-secret".into());
        disable.code = Some("123456".into());
        disable.kind = Some("totp".into());
        let error =
            run_device_request(disable, &manager, &backend, Some(&server.base)).unwrap_err();
        assert_eq!(error, UNEXPECTED_RESPONSE);
        assert!(config_path(&directory).exists());
        assert!(state_path(&directory).exists());
        assert_eq!(
            backend.snapshot().get(KEY_RELAY_TOKEN).map(String::as_str),
            Some("raw-device-token")
        );
    }

    #[test]
    fn sensitive_responses_require_no_store_and_never_return_unconfirmed_codes() {
        let server = mock_server(vec![queued(
            200,
            Vec::new(),
            br#"{"recoveryCodes":["secret-recovery-code"]}"#,
        )]);
        let (_directory, manager, backend) = hosted_setup("raw-device-token");
        let mut regenerate = device_request("regenerate");
        regenerate.account_key = Some("account-key-secret".into());
        regenerate.code = Some("123456".into());
        regenerate.kind = Some("totp".into());
        let error =
            run_device_request(regenerate, &manager, &backend, Some(&server.base)).unwrap_err();
        assert_eq!(error, UNSAFE_RESPONSE);
        assert!(!error.contains("secret-recovery-code"));
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn device_requests_serialize_with_background_sync() {
        let mut delayed = ok_json(
            br#"{"devices":[{"id":"dev-1","name":"Laptop","createdAt":1,"expiresAt":2,"current":true}]}"#,
        );
        delayed.delay_ms = 300;
        let server = mock_server(vec![delayed]);
        let (_directory, manager, backend) = hosted_setup("raw-device-token");

        let base = server.base.clone();
        let requests = Arc::clone(&server.requests);
        thread::scope(|scope| {
            let handle = scope.spawn(|| {
                run_device_request(device_request("list"), &manager, &backend, Some(&base))
            });
            let started = std::time::Instant::now();
            while requests.lock().unwrap().is_empty() && started.elapsed() < Duration::from_secs(2) {
                thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(requests.lock().unwrap().len(), 1);
            assert!(
                manager.try_lock_sync().is_none(),
                "background sync cannot start while device management is in flight"
            );
            handle.join().unwrap().unwrap();
        });
        assert!(manager.try_lock_sync().is_some());
    }

    const ALLOWED_ACTIVITY_TYPES: [&str; 10] = [
        "mfa_enabled",
        "device_authorized",
        "device_revoked",
        "other_devices_revoked",
        "device_signed_out",
        "recovery_codes_regenerated",
        "recovery_code_used",
        "mfa_disabled",
        "account_key_reset",
        "billing_accessed",
    ];

    #[test]
    fn activity_returns_only_whitelisted_events_newest_first_and_keeps_token_private() {
        let base_time = 1_700_000_000_000u64;
        let events: Vec<Value> = ALLOWED_ACTIVITY_TYPES
            .iter()
            .enumerate()
            .map(|(index, kind)| {
                json!({
                    "type": kind,
                    "createdAt": base_time + (index as u64) * 1_000,
                    "id": format!("event-{index}"),
                    "email": "person@example.invalid",
                    "ip": "203.0.113.5",
                    "deviceName": "Workstation",
                    "message": "free text detail",
                    "location": "Some Place",
                    "secret": "event-secret-value",
                })
            })
            .collect::<Vec<Value>>()
            .into_iter()
            .rev()
            .collect();
        let body = json!({
            "events": events,
            "userId": "account-id-value",
            "email": "person@example.invalid",
            "token": "response-secret-value",
        })
        .to_string();
        let server = mock_server(vec![ok_json(body.as_bytes())]);
        let (directory, manager, backend) = hosted_setup("raw-device-token");

        let result =
            run_device_request(device_request("activity"), &manager, &backend, Some(&server.base))
                .unwrap();
        let returned = result["events"].as_array().unwrap();
        assert_eq!(returned.len(), ALLOWED_ACTIVITY_TYPES.len());
        for (position, event) in returned.iter().enumerate() {
            let expected_index = ALLOWED_ACTIVITY_TYPES.len() - 1 - position;
            let kind = ALLOWED_ACTIVITY_TYPES[expected_index];
            let mut keys: Vec<&str> = event
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(keys, vec!["createdAt", "type"]);
            assert_eq!(event["type"], kind);
            assert_eq!(
                event["createdAt"].as_u64(),
                Some(base_time + (expected_index as u64) * 1_000),
                "events are returned newest first"
            );
        }
        let text = result.to_string();
        for forbidden in [
            "event-secret-value",
            "person@example.invalid",
            "203.0.113.5",
            "Workstation",
            "free text detail",
            "Some Place",
            "response-secret-value",
            "account-id-value",
            "event-0",
            "raw-device-token",
        ] {
            assert!(!text.contains(forbidden), "activity response leaked {forbidden}");
        }
        assert!(config_path(&directory).exists(), "reading activity keeps sync connected");
        assert!(state_path(&directory).exists());
        assert_eq!(
            backend.snapshot().get(KEY_RELAY_TOKEN).map(String::as_str),
            Some("raw-device-token")
        );
        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].path, "/v1/auth/activity");
        assert!(requests[0].body.is_empty());
        assert_eq!(
            requests[0].headers.get("authorization").map(String::as_str),
            Some("Bearer raw-device-token")
        );
        assert_eq!(
            requests[0].headers.get("cache-control").map(String::as_str),
            Some("no-store")
        );
    }

    #[test]
    fn activity_empty_list_is_returned_as_an_empty_events_array() {
        let server = mock_server(vec![ok_json(br#"{"events":[]}"#)]);
        let (_directory, manager, backend) = hosted_setup("raw-device-token");
        let result =
            run_device_request(device_request("activity"), &manager, &backend, Some(&server.base))
                .unwrap();
        assert_eq!(result, json!({ "events": [] }));
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn activity_rejects_unknown_event_types_and_malformed_events() {
        let invalid_bodies = [
            r#"{"events":[{"type":"free_text","createdAt":1700000000000}]}"#,
            r#"{"events":[{"type":"MFA_ENABLED","createdAt":1700000000000}]}"#,
            r#"{"events":[{"type":" mfa_enabled","createdAt":1700000000000}]}"#,
            r#"{"events":[{"type":"mfa_enabled ","createdAt":1700000000000}]}"#,
            r#"{"events":[{"type":"","createdAt":1700000000000}]}"#,
            r#"{"events":[{"type":"mfa_enabled"}]}"#,
            r#"{"events":[{"createdAt":1700000000000}]}"#,
            r#"{"events":[{"type":"mfa_enabled","createdAt":"1700000000000"}]}"#,
            r#"{"events":[{"type":"mfa_enabled","createdAt":1.5}]}"#,
            r#"{"events":[{"type":"mfa_enabled","createdAt":0}]}"#,
            r#"{"events":[{"type":"mfa_enabled","createdAt":-1}]}"#,
            r#"{"events":[{"type":"mfa_enabled","createdAt":8640000000000001}]}"#,
            r#"{"events":[{"type":"mfa_enabled","createdAt":9007199254740991}]}"#,
            r#"{"events":[{"type":"mfa_enabled","createdAt":9007199254740992}]}"#,
            r#"{"events":[{"type":null,"createdAt":1}]}"#,
            r#"{"events":["mfa_enabled"]}"#,
            r#"{"events":[null]}"#,
            r#"{"events":"none"}"#,
            r#"{"items":[]}"#,
            r#"{}"#,
            r#"[]"#,
        ];
        for body in invalid_bodies {
            let server = mock_server(vec![ok_json(body.as_bytes())]);
            let (_directory, manager, backend) = hosted_setup("raw-device-token");
            let error =
                run_device_request(device_request("activity"), &manager, &backend, Some(&server.base))
                    .unwrap_err();
            assert_eq!(error, UNEXPECTED_RESPONSE, "body: {body}");
            assert!(!error.contains("free_text"));
            assert_eq!(server.requests.lock().unwrap().len(), 1);
        }

        // More than the latest 50 events is outside the contract.
        let many: Vec<Value> = (0..51)
            .map(|index| json!({ "type": "device_authorized", "createdAt": 1_700_000_000_000u64 - index }))
            .collect();
        let body = json!({ "events": many }).to_string();
        let server = mock_server(vec![ok_json(body.as_bytes())]);
        let (_directory, manager, backend) = hosted_setup("raw-device-token");
        let error =
            run_device_request(device_request("activity"), &manager, &backend, Some(&server.base))
                .unwrap_err();
        assert_eq!(error, UNEXPECTED_RESPONSE);
    }

    #[test]
    fn activity_accepts_the_positive_js_date_boundary() {
        let body = json!({
            "events": [
                { "type": "mfa_enabled", "createdAt": 8_640_000_000_000_000u64 },
                { "type": "device_authorized", "createdAt": 1 },
            ]
        })
        .to_string();
        let server = mock_server(vec![ok_json(body.as_bytes())]);
        let (_directory, manager, backend) = hosted_setup("raw-device-token");
        let result =
            run_device_request(device_request("activity"), &manager, &backend, Some(&server.base))
                .unwrap();
        assert_eq!(
            result,
            json!({
                "events": [
                    { "type": "mfa_enabled", "createdAt": 8_640_000_000_000_000u64 },
                    { "type": "device_authorized", "createdAt": 1 },
                ]
            })
        );
    }

    #[test]
    fn activity_uses_hosted_device_gating_and_cannot_clear_or_accept_unsafe_responses() {
        // Legacy account-key hosted connections never reach the activity endpoint.
        let server = mock_server(vec![]);
        let directory = tempfile::tempdir().unwrap();
        let base_dir = directory.path().join("legacy");
        fs::create_dir_all(&base_dir).unwrap();
        let manager = SyncManager::new(base_dir);
        crate::sync::seed_sync_config_for_test(
            &manager,
            "relay",
            Some(sync_transport::DEFAULT_RELAY_URL),
            false,
        );
        let backend = TestBackend::new(&[
            (KEY_DATA_KEY, "data-key-secret"),
            (KEY_RELAY_TOKEN, "account-key-stored-as-relay"),
        ]);
        let mut request = device_request("activity");
        request.account_key = Some("account-key-supplied".into());
        let error = run_device_request(request, &manager, &backend, Some(&server.base)).unwrap_err();
        assert!(error.contains("account key"), "{error}");

        // Non-hosted providers are refused before any request.
        for (provider, relay_url) in [("folder", None), ("relay", Some("http://localhost:8787"))] {
            let base = directory
                .path()
                .join(format!("{provider}-{}", relay_url.is_some()));
            fs::create_dir_all(&base).unwrap();
            let manager = SyncManager::new(base);
            crate::sync::seed_sync_config_for_test(&manager, provider, relay_url, false);
            let backend = TestBackend::new(&[(KEY_RELAY_TOKEN, "raw-device-token")]);
            let error =
                run_device_request(device_request("activity"), &manager, &backend, Some(&server.base))
                    .unwrap_err();
            assert!(
                error.contains("only available for the hosted Sungrazer Sync service"),
                "{error}"
            );
        }

        // There are no actions for clearing or deleting activity.
        let (_directory, manager, backend) = hosted_setup("raw-device-token");
        for action in ["clearActivity", "clear", "deleteActivity", "activity/clear", "DELETE"] {
            let error =
                run_device_request(device_request(action), &manager, &backend, Some(&server.base))
                    .unwrap_err();
            assert_eq!(error, "Choose a device management action.", "{action}");
        }
        assert!(server.requests.lock().unwrap().is_empty());

        // Activities require no-store like every other sensitive response.
        let server = mock_server(vec![queued(200, Vec::new(), br#"{"events":[]}"#)]);
        let error =
            run_device_request(device_request("activity"), &manager, &backend, Some(&server.base))
                .unwrap_err();
        assert_eq!(error, UNSAFE_RESPONSE);

        // A rejected device token maps to the safe sign-in message without leaks.
        let server = mock_server(vec![queued(
            401,
            no_store(),
            br#"{"error":"unauthorized","detail":"mfa device token required","email":"person@example.invalid"}"#,
        )]);
        let error =
            run_device_request(device_request("activity"), &manager, &backend, Some(&server.base))
                .unwrap_err();
        assert_eq!(error, DEVICE_SIGN_IN_REQUIRED);
        assert!(!error.contains("person@example.invalid"));
        assert!(!error.contains("mfa device token required"));
        assert!(!error.contains("raw-device-token"));

        // Oversized responses are refused before parsing.
        let huge = format!(r#"{{"events":[],"padding":"{}"}}"#, "a".repeat(70_000));
        let server = mock_server(vec![ok_json(huge.as_bytes())]);
        let (_directory, manager, backend) = hosted_setup("raw-device-token");
        let error =
            run_device_request(device_request("activity"), &manager, &backend, Some(&server.base))
                .unwrap_err();
        assert!(error.contains("too large"), "{error}");
    }
}
