//! Multi-factor authentication for Sungrazer Sync.
//!
//! One Tauri command reaches the production relay only. The raw device token
//! returned by login verification stays in memory behind a short-lived,
//! single-use handle until a normal sync setup consumes it and writes it to
//! the operating system credential store as the relay token.

use crate::sync_transport;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const MAX_PENDING_AUTHORIZATIONS: usize = 8;
pub(crate) const PENDING_AUTHORIZATION_TTL: Duration = Duration::from_secs(300);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_IPC_TIMESTAMP: u64 = 8_640_000_000_000_000;
const USER_AGENT: &str = "Sungrazer-SSH-Sync/1";

const AUTHORIZATION_EXPIRED: &str =
    "This MFA sign-in has expired or was already used. Sign in with MFA again.";
const AUTHORIZATION_ENDPOINT: &str =
    "MFA sign-in can only be used with the Sungrazer Sync server.";
const UNEXPECTED_RESPONSE: &str =
    "The Sungrazer Sync server returned an unexpected MFA response.";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaRequest {
    action: String,
    #[serde(default)]
    account_key: Option<String>,
    #[serde(default)]
    enrollment_id: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    challenge: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EmailConfirmation<'a> {
    enrollment_id: &'a str,
    token: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnrollmentConfirmation<'a> {
    enrollment_id: &'a str,
    code: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginVerification<'a> {
    challenge: &'a str,
    code: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

struct PendingAuthorization {
    token: Zeroizing<String>,
    relay_base: String,
    created_at: Instant,
    expires_at: Instant,
}

#[derive(Default)]
pub(crate) struct PendingAuthorizations {
    entries: Vec<(String, PendingAuthorization)>,
}

impl PendingAuthorizations {
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    fn prune(&mut self, now: Instant) {
        self.entries.retain(|(_, entry)| entry.expires_at > now);
    }

    pub(crate) fn insert(
        &mut self,
        token: String,
        relay_base: &str,
        now: Instant,
        ttl: Duration,
    ) -> String {
        self.prune(now);
        while self.entries.len() >= MAX_PENDING_AUTHORIZATIONS {
            let oldest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(index, (_, entry))| (entry.created_at, *index))
                .map(|(index, _)| index)
                .unwrap_or(0);
            self.entries.remove(oldest);
        }
        let id = Uuid::new_v4().simple().to_string();
        self.entries.push((
            id.clone(),
            PendingAuthorization {
                token: Zeroizing::new(token),
                relay_base: relay_base.to_string(),
                created_at: now,
                expires_at: now + ttl,
            },
        ));
        id
    }

    pub(crate) fn take(
        &mut self,
        id: &str,
        relay_base: &str,
        now: Instant,
    ) -> Result<Zeroizing<String>, String> {
        self.prune(now);
        let Some(index) = self.entries.iter().position(|(key, _)| key == id) else {
            return Err(AUTHORIZATION_EXPIRED.to_string());
        };
        let (_, entry) = self.entries.remove(index);
        if entry.expires_at <= now {
            return Err(AUTHORIZATION_EXPIRED.to_string());
        }
        if entry.relay_base != relay_base {
            return Err(AUTHORIZATION_ENDPOINT.to_string());
        }
        Ok(entry.token)
    }
}

#[derive(Clone, Default)]
pub struct MfaManager {
    pending: Arc<Mutex<PendingAuthorizations>>,
}

impl MfaManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PendingAuthorizations> {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn store_authorization(&self, token: &str, relay_base: &str) -> String {
        self.store_authorization_at(
            token,
            relay_base,
            Instant::now(),
            PENDING_AUTHORIZATION_TTL,
        )
    }

    pub(crate) fn store_authorization_at(
        &self,
        token: &str,
        relay_base: &str,
        now: Instant,
        ttl: Duration,
    ) -> String {
        self.lock()
            .insert(token.to_string(), relay_base, now, ttl)
    }

    pub(crate) fn take_authorization(
        &self,
        id: &str,
        relay_base: &str,
    ) -> Result<Zeroizing<String>, String> {
        self.take_authorization_at(id, relay_base, Instant::now())
    }

    pub(crate) fn take_authorization_at(
        &self,
        id: &str,
        relay_base: &str,
        now: Instant,
    ) -> Result<Zeroizing<String>, String> {
        self.lock().take(id, relay_base, now)
    }
}

#[tauri::command]
pub async fn sync_mfa(
    manager: tauri::State<'_, MfaManager>,
    request: MfaRequest,
) -> Result<Value, String> {
    let manager = manager.inner().clone();
    run_request(request, None, &manager).await
}

pub(crate) async fn run_request(
    request: MfaRequest,
    base_url: Option<&str>,
    manager: &MfaManager,
) -> Result<Value, String> {
    let base = resolve_relay_base(base_url)?;
    match request.action.trim() {
        "start" => {
            let account_key = Zeroizing::new(required_field(
                request.account_key.as_deref(),
                "Enter the Sungrazer Sync account key.",
                "The Sungrazer Sync account key contains characters that cannot be used.",
                1024,
            )?);
            let response = post_json(
                base_url,
                "/v1/auth/enroll/start",
                Some(account_key.as_str()),
                &json!({}),
            )
            .await?;
            let enrollment_id = response_string(&response, "enrollmentId")?;
            Ok(json!({ "enrollmentId": enrollment_id }))
        }
        "email" => {
            let account_key = Zeroizing::new(required_field(
                request.account_key.as_deref(),
                "Enter the Sungrazer Sync account key.",
                "The Sungrazer Sync account key contains characters that cannot be used.",
                1024,
            )?);
            let enrollment_id = required_field(
                request.enrollment_id.as_deref(),
                "Start MFA setup before continuing.",
                "The MFA setup identifier is not valid.",
                128,
            )?;
            let token = required_field(
                request.token.as_deref(),
                "Enter the confirmation code from the MFA email.",
                "The email confirmation code is not valid.",
                256,
            )?;
            let body = EmailConfirmation {
                enrollment_id: &enrollment_id,
                token: &token,
            };
            let response = post_json(
                base_url,
                "/v1/auth/enroll/email",
                Some(account_key.as_str()),
                &body,
            )
            .await?;
            let secret = response_string(&response, "secret")?;
            Ok(json!({ "secret": secret }))
        }
        "confirm" => {
            let account_key = Zeroizing::new(required_field(
                request.account_key.as_deref(),
                "Enter the Sungrazer Sync account key.",
                "The Sungrazer Sync account key contains characters that cannot be used.",
                1024,
            )?);
            let enrollment_id = required_field(
                request.enrollment_id.as_deref(),
                "Start MFA setup before continuing.",
                "The MFA setup identifier is not valid.",
                128,
            )?;
            let code = required_field(
                request.code.as_deref(),
                "Enter the authentication code.",
                "The authentication code is not valid.",
                256,
            )?;
            let body = EnrollmentConfirmation {
                enrollment_id: &enrollment_id,
                code: &code,
            };
            let response = post_json(
                base_url,
                "/v1/auth/enroll/confirm",
                Some(account_key.as_str()),
                &body,
            )
            .await?;
            let codes = response_string_array(&response, "recoveryCodes")?;
            Ok(json!({ "recoveryCodes": codes }))
        }
        "login" => {
            let account_key = Zeroizing::new(required_field(
                request.account_key.as_deref(),
                "Enter the Sungrazer Sync account key.",
                "The Sungrazer Sync account key contains characters that cannot be used.",
                1024,
            )?);
            let response = post_json(
                base_url,
                "/v1/auth/login",
                Some(account_key.as_str()),
                &json!({}),
            )
            .await?;
            let challenge = response_string(&response, "challenge")?;
            let expires_at = response
                .get("expiresAt")
                .and_then(Value::as_u64)
                .filter(|value| *value > 0 && *value <= MAX_IPC_TIMESTAMP)
                .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())?;
            Ok(json!({ "challenge": challenge, "expiresAt": expires_at }))
        }
        "verify" => {
            let challenge = required_field(
                request.challenge.as_deref(),
                "Start MFA sign-in before verifying.",
                "The sign-in challenge is not valid.",
                256,
            )?;
            let code = required_field(
                request.code.as_deref(),
                "Enter the authentication code.",
                "The authentication code is not valid.",
                256,
            )?;
            let kind = match request
                .kind
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some("totp") => Some("totp"),
                Some("recovery") => Some("recovery"),
                Some(_) => return Err("Choose an authenticator code or a recovery code.".into()),
                None => None,
            };
            let name = match request
                .name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(value) => Some(required_field(
                    Some(value),
                    "Enter a device name.",
                    "The device name is not valid.",
                    256,
                )?),
                None => None,
            };
            let body = LoginVerification {
                challenge: &challenge,
                code: &code,
                kind,
                name: name.as_deref(),
            };
            let response =
                post_json(base_url, "/v1/auth/login/verify", None, &body).await?;
            let device_token = response_string(&response, "deviceToken")?;
            let authorization_id = manager.store_authorization(&device_token, &base);
            Ok(json!({ "authorizationId": authorization_id }))
        }
        _ => Err("Choose an MFA action.".into()),
    }
}

fn resolve_relay_base(base_url: Option<&str>) -> Result<String, String> {
    let endpoint = sync_transport::relay_endpoint(base_url, "/v1/doc")?;
    Ok(endpoint
        .strip_suffix("/v1/doc")
        .unwrap_or(sync_transport::DEFAULT_RELAY_URL)
        .to_string())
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

fn response_string(response: &Value, key: &str) -> Result<String, String> {
    response
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
        .map(str::to_string)
        .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())
}

fn response_string_array(response: &Value, key: &str) -> Result<Vec<String>, String> {
    let values = response
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())?;
    if values.len() > 100 {
        return Err(UNEXPECTED_RESPONSE.to_string());
    }
    values
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty() && value.len() <= 256)
                .map(str::to_string)
                .ok_or_else(|| UNEXPECTED_RESPONSE.to_string())
        })
        .collect()
}

async fn post_json(
    base_url: Option<&str>,
    path: &str,
    bearer: Option<&str>,
    body: &impl Serialize,
) -> Result<Value, String> {
    let url = sync_transport::relay_endpoint(base_url, path)?;
    let payload = serde_json::to_vec(body)
        .map_err(|_| "Could not prepare the MFA request.".to_string())?;
    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "Could not start the MFA connection.".to_string())?;
    let mut request = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(payload);
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    let mut response = request
        .send()
        .await
        .map_err(|_| "Could not reach the Sungrazer Sync server.".to_string())?;
    let status = response.status().as_u16();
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
            .and_then(Value::as_str)
            .map(str::to_string);
        crate::diagnostics::debug(
            "sync",
            format!("mfa request failed: HTTP status {status}"),
        );
        return Err(map_mfa_error(status, code.as_deref()));
    }
    parsed.ok_or_else(|| UNEXPECTED_RESPONSE.to_string())
}

fn map_mfa_error(status: u16, code: Option<&str>) -> String {
    let message = match code {
        Some("unauthorized") => "The Sungrazer Sync account key was not accepted.",
        Some("mfa_disabled") => "Multi-factor authentication is not available on the Sungrazer Sync server.",
        Some("mfa_enrollment_disabled") => "Multi-factor authentication enrollment is disabled on the Sungrazer Sync server.",
        Some("mfa_misconfigured") => "Multi-factor authentication is not configured on the Sungrazer Sync server.",
        Some("already_enrolled") => "Multi-factor authentication is already set up for this account.",
        Some("not_enrolled") => "Multi-factor authentication is not set up for this account.",
        Some("invalid_code") => "That authentication code is not valid.",
        Some("code_replayed") => "That code was already used. Wait for a fresh code and try again.",
        Some("invalid_challenge") => "This sign-in challenge has expired. Start sign-in again.",
        Some("enrollment_not_found") => "This MFA setup was not found. Start setup again.",
        Some("enrollment_expired") => "This MFA setup has expired. Start setup again.",
        Some("invalid_enrollment") => "This MFA setup is no longer valid. Start setup again.",
        Some("email_not_verified") => "Confirm the email code before continuing setup.",
        Some("email_required") => "Add an email address to the account before setting up MFA.",
        Some("delivery_failed") => "The confirmation email could not be sent. Try again later.",
        Some("invalid_request") => "Check the MFA details and try again.",
        Some("rate_limited") => "Too many MFA requests. Wait a few minutes and try again.",
        Some("too_many_challenges") => "Too many pending MFA sign-ins. Wait a few minutes and try again.",
        Some("device_limit") => "This account has reached its authorized device limit. Remove a device and try again.",
        Some("account_inactive") => "The Sungrazer Sync subscription is not active. Renew it to use MFA.",
        Some("account_not_found") => "The Sungrazer Sync account was not found.",
        Some("device_not_found") => "That sync device was not found.",
        _ => match status {
            401 => "The Sungrazer Sync server did not accept these details.",
            402 => "The Sungrazer Sync subscription is not active. Renew it to use MFA.",
            403 => "Multi-factor authentication is not available for this account.",
            400 => "Check the MFA details and try again.",
            404 => "The MFA request could not be completed.",
            409 => "The MFA request conflicts with the current setup. Try again.",
            410 => "This MFA setup has expired. Start again.",
            429 => "Too many MFA requests. Wait a few minutes and try again.",
            500..=599 => "The Sungrazer Sync server could not complete the request. Try again later.",
            _ => "The Sungrazer Sync server could not complete the MFA request.",
        },
    };
    message.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{Read, Write as IoWrite};
    use std::net::TcpListener;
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

    fn mock_server(responses: Vec<(u16, Vec<u8>)>) -> MockServer {
        mock_server_with_headers(
            responses
                .into_iter()
                .map(|(status, body)| (status, Vec::new(), body))
                .collect(),
        )
    }

    fn mock_server_with_headers(
        responses: Vec<(u16, Vec<(&'static str, String)>, Vec<u8>)>,
    ) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            for (status, headers, body) in responses {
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
                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    429 => "Too Many Requests",
                    500 => "Internal Server Error",
                    308 => "Permanent Redirect",
                    _ => "Error",
                };
                let mut response = format!(
                    "HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                    body.len()
                )
                .into_bytes();
                for (name, value) in headers {
                    response.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
                }
                response.extend_from_slice(b"\r\n");
                response.extend_from_slice(&body);
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        });
        MockServer {
            base: format!("http://{address}"),
            requests,
            handle: Some(handle),
        }
    }

    fn request(action: &str) -> MfaRequest {
        MfaRequest {
            action: action.into(),
            account_key: None,
            enrollment_id: None,
            token: None,
            code: None,
            challenge: None,
            kind: None,
            name: None,
        }
    }

    #[test]
    fn extension_shapes_use_production_relay_and_keep_device_token_private() {
        let server = mock_server(vec![
            (200, br#"{"enrollmentId":"enr-1"}"#.to_vec()),
            (200, br#"{"secret":"JBSWY3DPEHPK3PXP"}"#.to_vec()),
            (200, br#"{"recoveryCodes":["alpha","beta"]}"#.to_vec()),
            (200, br#"{"challenge":"chal-1","expiresAt":12345}"#.to_vec()),
            (
                200,
                br#"{"deviceId":"dev-1","deviceToken":"raw-device-token","name":"Laptop","createdAt":1,"expiresAt":2}"#.to_vec(),
            ),
        ]);
        let manager = MfaManager::new();

        let mut start = request("start");
        start.account_key = Some("account-key".into());
        let started = tauri::async_runtime::block_on(run_request(
            start,
            Some(&server.base),
            &manager,
        ))
        .unwrap();
        assert_eq!(started, json!({ "enrollmentId": "enr-1" }));

        let mut email = request("email");
        email.account_key = Some("account-key".into());
        email.enrollment_id = Some("enr-1".into());
        email.token = Some("email-token".into());
        let emailed =
            tauri::async_runtime::block_on(run_request(email, Some(&server.base), &manager))
                .unwrap();
        assert_eq!(emailed, json!({ "secret": "JBSWY3DPEHPK3PXP" }));

        let mut confirm = request("confirm");
        confirm.account_key = Some("account-key".into());
        confirm.enrollment_id = Some("enr-1".into());
        confirm.code = Some("123456".into());
        let confirmed =
            tauri::async_runtime::block_on(run_request(confirm, Some(&server.base), &manager))
                .unwrap();
        assert_eq!(
            confirmed,
            json!({ "recoveryCodes": ["alpha", "beta"] })
        );

        let mut login = request("login");
        login.account_key = Some("account-key".into());
        let logged_in =
            tauri::async_runtime::block_on(run_request(login, Some(&server.base), &manager))
                .unwrap();
        assert_eq!(
            logged_in,
            json!({ "challenge": "chal-1", "expiresAt": 12345 })
        );

        let mut verify = request("verify");
        verify.challenge = Some("chal-1".into());
        verify.code = Some("654321".into());
        verify.kind = Some("totp".into());
        verify.name = Some("Laptop".into());
        let verified =
            tauri::async_runtime::block_on(run_request(verify, Some(&server.base), &manager))
                .unwrap();
        let serialized = verified.to_string();
        assert!(!serialized.contains("raw-device-token"));
        let authorization_id = verified["authorizationId"].as_str().unwrap().to_string();
        assert!(!authorization_id.is_empty());
        assert_eq!(verified.as_object().unwrap().len(), 1);
        assert_eq!(
            manager
                .take_authorization(&authorization_id, &server.base)
                .unwrap()
                .as_str(),
            "raw-device-token"
        );
        assert!(
            manager
                .take_authorization(&authorization_id, &server.base)
                .is_err(),
            "the authorization handle is one use"
        );

        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 5);
        for (request, path) in requests.iter().zip([
            "/v1/auth/enroll/start",
            "/v1/auth/enroll/email",
            "/v1/auth/enroll/confirm",
            "/v1/auth/login",
            "/v1/auth/login/verify",
        ]) {
            assert_eq!(request.method, "POST");
            assert_eq!(request.path, path);
            assert_eq!(
                request.headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
        }
        for request in &requests[..4] {
            assert_eq!(
                request.headers.get("authorization").map(String::as_str),
                Some("Bearer account-key")
            );
        }
        assert!(!requests[4].headers.contains_key("authorization"));
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[0].body).unwrap(),
            json!({})
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[1].body).unwrap(),
            json!({ "enrollmentId": "enr-1", "token": "email-token" })
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[2].body).unwrap(),
            json!({ "enrollmentId": "enr-1", "code": "123456" })
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[3].body).unwrap(),
            json!({})
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[4].body).unwrap(),
            json!({
                "challenge": "chal-1",
                "code": "654321",
                "kind": "totp",
                "name": "Laptop"
            })
        );
    }

    #[test]
    fn errors_map_to_safe_text_and_reject_missing_responses() {
        let server = mock_server(vec![
            (401, br#"{"error":"invalid_code"}"#.to_vec()),
            (429, br#"{"error":"rate_limited"}"#.to_vec()),
            (
                500,
                br#"{"error":"secret-should-not-leak","detail":"raw-server-body"}"#.to_vec(),
            ),
        ]);
        let manager = MfaManager::new();

        let mut verify = request("verify");
        verify.challenge = Some("chal-1".into());
        verify.code = Some("000000".into());
        verify.kind = Some("totp".into());
        let first = tauri::async_runtime::block_on(run_request(
            verify,
            Some(&server.base),
            &manager,
        ))
        .unwrap_err();
        assert_eq!(first, "That authentication code is not valid.");
        assert!(manager.lock().len() == 0);

        let mut login = request("login");
        login.account_key = Some("account-key".into());
        let second = tauri::async_runtime::block_on(run_request(
            login,
            Some(&server.base),
            &manager,
        ))
        .unwrap_err();
        assert_eq!(
            second,
            "Too many MFA requests. Wait a few minutes and try again."
        );

        let mut start = request("start");
        start.account_key = Some("account-key".into());
        let third =
            tauri::async_runtime::block_on(run_request(start, Some(&server.base), &manager))
                .unwrap_err();
        assert_eq!(
            third,
            "The Sungrazer Sync server could not complete the request. Try again later."
        );
        assert!(!third.contains("secret-should-not-leak"));
        assert!(!third.contains("raw-server-body"));
    }

    #[test]
    fn enrollment_disabled_maps_to_an_accurate_message() {
        let server = mock_server(vec![(
            403,
            br#"{"error":"mfa_enrollment_disabled"}"#.to_vec(),
        )]);
        let manager = MfaManager::new();
        let mut start = request("start");
        start.account_key = Some("account-key".into());
        let error = tauri::async_runtime::block_on(run_request(
            start,
            Some(&server.base),
            &manager,
        ))
        .unwrap_err();
        assert_eq!(
            error,
            "Multi-factor authentication enrollment is disabled on the Sungrazer Sync server."
        );
    }

    #[test]
    fn verify_without_device_token_or_with_bad_input_stores_nothing() {
        let server = mock_server(vec![(200, br#"{"deviceId":"dev-1"}"#.to_vec())]);
        let manager = MfaManager::new();
        let mut verify = request("verify");
        verify.challenge = Some("chal-1".into());
        verify.code = Some("123456".into());
        verify.kind = Some("totp".into());
        let error =
            tauri::async_runtime::block_on(run_request(verify, Some(&server.base), &manager))
                .unwrap_err();
        assert_eq!(error, UNEXPECTED_RESPONSE);
        assert!(manager.lock().len() == 0);

        let mut bad_kind = request("verify");
        bad_kind.challenge = Some("chal-1".into());
        bad_kind.code = Some("123456".into());
        bad_kind.kind = Some("auto".into());
        assert_eq!(
            tauri::async_runtime::block_on(run_request(
                bad_kind,
                Some(&server.base),
                &manager
            ))
            .unwrap_err(),
            "Choose an authenticator code or a recovery code."
        );
        let mut missing_key = request("login");
        missing_key.account_key = Some("   ".into());
        assert_eq!(
            tauri::async_runtime::block_on(run_request(
                missing_key,
                Some(&server.base),
                &manager
            ))
            .unwrap_err(),
            "Enter the Sungrazer Sync account key."
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn pending_authorizations_expire_are_one_use_and_bounded() {
        let manager = MfaManager::new();
        let start = Instant::now();
        let mut ids = Vec::new();
        for index in 0..(MAX_PENDING_AUTHORIZATIONS + 4) {
            ids.push(manager.store_authorization_at(
                &format!("token-{index}"),
                sync_transport::DEFAULT_RELAY_URL,
                start + Duration::from_millis(index as u64),
                PENDING_AUTHORIZATION_TTL,
            ));
        }
        assert_eq!(manager.lock().len(), MAX_PENDING_AUTHORIZATIONS);
        let now = start + Duration::from_secs(1);
        for evicted in &ids[..4] {
            assert_eq!(
                manager
                    .take_authorization_at(evicted, sync_transport::DEFAULT_RELAY_URL, now)
                    .unwrap_err(),
                AUTHORIZATION_EXPIRED
            );
        }
        assert_eq!(
            manager
                .take_authorization_at(&ids[4], sync_transport::DEFAULT_RELAY_URL, now)
                .unwrap()
                .as_str(),
            "token-4"
        );
        assert_eq!(
            manager
                .take_authorization_at(&ids[4], sync_transport::DEFAULT_RELAY_URL, now)
                .unwrap_err(),
            AUTHORIZATION_EXPIRED
        );

        let wrong_endpoint = manager
            .take_authorization_at(&ids[5], "https://other.example", now)
            .unwrap_err();
        assert_eq!(wrong_endpoint, AUTHORIZATION_ENDPOINT);
        assert_eq!(
            manager
                .take_authorization_at(&ids[5], sync_transport::DEFAULT_RELAY_URL, now)
                .unwrap_err(),
            AUTHORIZATION_EXPIRED,
            "a handle tried against another endpoint cannot be reused"
        );

        let expired = manager.store_authorization_at(
            "expiring-token",
            sync_transport::DEFAULT_RELAY_URL,
            start,
            Duration::from_secs(10),
        );
        assert_eq!(
            manager
                .take_authorization_at(
                    &expired,
                    sync_transport::DEFAULT_RELAY_URL,
                    start + Duration::from_secs(11)
                )
                .unwrap_err(),
            AUTHORIZATION_EXPIRED
        );
    }

    #[test]
    fn login_challenge_expiry_must_be_a_numeric_json_value() {
        let invalid = [
            r#"{"challenge":"chal-1","expiresAt":"12345"}"#,
            r#"{"challenge":"chal-1"}"#,
            r#"{"challenge":"chal-1","expiresAt":1.5}"#,
            r#"{"challenge":"chal-1","expiresAt":0}"#,
            r#"{"challenge":"chal-1","expiresAt":-1}"#,
            r#"{"challenge":"chal-1","expiresAt":8640000000000001}"#,
            r#"{"challenge":"chal-1","expiresAt":9007199254740991}"#,
        ];
        let server = mock_server(
            invalid
                .iter()
                .map(|body| (200, body.as_bytes().to_vec()))
                .collect(),
        );
        let manager = MfaManager::new();
        for body in invalid {
            let mut login = request("login");
            login.account_key = Some("account-key".into());
            let error = tauri::async_runtime::block_on(run_request(
                login,
                Some(&server.base),
                &manager,
            ))
            .unwrap_err();
            assert_eq!(error, UNEXPECTED_RESPONSE, "body: {body}");
        }
    }

    #[test]
    fn login_challenge_expiry_accepts_the_positive_js_date_boundary() {
        let server = mock_server(vec![(
            200,
            br#"{"challenge":"chal-1","expiresAt":8640000000000000}"#.to_vec(),
        )]);
        let manager = MfaManager::new();
        let mut login = request("login");
        login.account_key = Some("account-key".into());
        let result = tauri::async_runtime::block_on(run_request(
            login,
            Some(&server.base),
            &manager,
        ))
        .unwrap();
        assert_eq!(
            result,
            json!({ "challenge": "chal-1", "expiresAt": 8_640_000_000_000_000u64 })
        );
    }

    #[test]
    fn mfa_requests_refuse_redirects_and_never_forward_credentials() {
        let target = mock_server(vec![(
            200,
            br#"{"challenge":"redirected","expiresAt":1}"#.to_vec(),
        )]);
        let location = format!("{}/v1/auth/login", target.base);
        let server = mock_server_with_headers(vec![(
            308,
            vec![("Location", location)],
            Vec::new(),
        )]);
        let manager = MfaManager::new();
        let mut login = request("login");
        login.account_key = Some("account-key".into());
        let error = tauri::async_runtime::block_on(run_request(
            login,
            Some(&server.base),
            &manager,
        ))
        .unwrap_err();
        assert!(!error.contains("account-key"));
        assert_eq!(server.requests.lock().unwrap().len(), 1);
        assert_eq!(
            target.requests.lock().unwrap().len(),
            0,
            "a redirect must not forward the account key to another endpoint"
        );
    }
}
