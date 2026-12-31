//! Storage transports for the sync document.
//!
//! Three providers share one contract: fetch the remote document (or learn
//! that none exists), and store a new one with an etag precondition so two
//! devices cannot silently overwrite each other. The document is already
//! encrypted by the sync engine, so transports only move opaque bytes.

use crate::sync_model::MAX_DOCUMENT_BYTES;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::NamedTempFile;

pub const SYNC_FILE_NAME: &str = "sungrazer-sync.json";
pub const DEFAULT_RELAY_URL: &str = "https://sync.sungrazer.dev";
const MAX_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
const USER_AGENT: &str = "Sungrazer-SSH-Sync/1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProviderConfig {
    /// "folder", "webdav" or "relay".
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

impl ProviderConfig {
    pub fn target(&self) -> String {
        match self.provider.as_str() {
            "folder" => self.folder.clone().unwrap_or_default(),
            "webdav" => self.webdav_url.clone().unwrap_or_default(),
            "relay" => self
                .relay_url
                .clone()
                .unwrap_or_else(|| DEFAULT_RELAY_URL.to_string()),
            _ => String::new(),
        }
    }
}

/// What a fetch found remotely.
#[derive(Debug)]
pub enum Fetched {
    Missing,
    Present { bytes: Vec<u8>, etag: Option<String> },
}

#[derive(Debug)]
pub enum TransportError {
    /// Another device wrote the document since we fetched it.
    Conflict,
    Message(String),
}

impl TransportError {
    pub fn message(self) -> String {
        match self {
            TransportError::Conflict => {
                "The sync file changed while this device was saving. Try again.".to_string()
            }
            TransportError::Message(message) => message,
        }
    }
}

fn hash_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn client() -> Result<reqwest::Client, String> {
    crate::diagnostics::debug(
        "sync",
        "sync HTTP client: timeout 30s, connect timeout 10s",
    );
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| "Could not start the sync connection.".to_string())
}

/// Require https, except for plain http to loopback for local development.
fn validate_base_url(base: &str, label: &str) -> Result<(), String> {
    if let Some(rest) = base.strip_prefix("https://") {
        if rest.is_empty() {
            return Err(format!("Enter a {label} URL."));
        }
        return Ok(());
    }
    if let Some(rest) = base.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let host = authority.rsplit('@').next().unwrap_or(authority);
        let host_only = if let Some(inner) = host.strip_prefix('[') {
            inner
                .split(']')
                .next()
                .map(|value| format!("[{value}]"))
                .unwrap_or_default()
        } else {
            host.split(':').next().unwrap_or("").to_string()
        };
        if matches!(host_only.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
            return Ok(());
        }
        return Err(format!(
            "Use an https:// {label} URL; plain http is only allowed for localhost."
        ));
    }
    Err(format!("Enter a {label} URL that starts with https://."))
}

/// Join a WebDAV folder URL with the sync file name.
pub fn webdav_file_url(folder_url: &str) -> Result<String, String> {
    let base = folder_url.trim();
    validate_base_url(base, "WebDAV")?;
    if base.len() > 1024 || base.chars().any(|character| character.is_whitespace() || character.is_control()) {
        return Err("The WebDAV URL contains characters that cannot be used.".into());
    }
    let base = base.trim_end_matches('/');
    Ok(format!("{base}/{SYNC_FILE_NAME}"))
}

/// Join a relay base URL with an API path.
pub fn relay_endpoint(base_url: Option<&str>, path: &str) -> Result<String, String> {
    let base = base_url
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_RELAY_URL)
        .trim_end_matches('/');
    validate_base_url(base, "Sungrazer Sync server")?;
    if base.len() > 1024 || base.chars().any(|character| character.is_whitespace() || character.is_control()) {
        return Err("The Sungrazer Sync server URL contains characters that cannot be used.".into());
    }
    Ok(format!("{base}{path}"))
}

fn folder_file(config: &ProviderConfig) -> Result<PathBuf, String> {
    let folder = config
        .folder
        .as_deref()
        .map(str::trim)
        .filter(|folder| !folder.is_empty())
        .ok_or("Choose a folder for the sync file.")?;
    let folder = PathBuf::from(folder);
    let metadata = fs::metadata(&folder).map_err(|_| "The sync folder could not be opened.".to_string())?;
    if !metadata.is_dir() {
        return Err("The sync location is not a folder.".into());
    }
    Ok(folder.join(SYNC_FILE_NAME))
}

fn take_folder_lock(folder: &Path) -> Result<std::fs::File, String> {
    let lock_path = folder.join("sungrazer-sync.lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|_| "Could not lock the sync folder.".to_string())?;
    lock.lock()
        .map_err(|_| "Could not lock the sync folder.".to_string())?;
    // This is an advisory local lock. Cross-machine ordering relies on the
    // cloud-sync client propagating the renamed file before the next sync.
    Ok(lock)
}

fn fetch_folder(config: &ProviderConfig) -> Result<Fetched, String> {
    let file = folder_file(config)?;
    let folder = file
        .parent()
        .ok_or_else(|| "The sync folder is unavailable.".to_string())?;
    let _lock = take_folder_lock(folder)?;
    match fs::read(&file) {
        Ok(bytes) => {
            if bytes.len() > MAX_DOCUMENT_BYTES {
                return Err("The sync file is larger than the 1 MiB limit.".into());
            }
            let etag = hash_hex(&bytes);
            crate::diagnostics::debug(
                "sync",
                format!("sync fetch folder: read {} bytes", bytes.len()),
            );
            Ok(Fetched::Present { bytes, etag: Some(etag) })
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::diagnostics::debug("sync", "sync fetch folder: no sync file yet");
            Ok(Fetched::Missing)
        }
        Err(_) => Err("The sync file could not be read.".into()),
    }
}

fn store_folder(
    config: &ProviderConfig,
    bytes: &[u8],
    etag: Option<&str>,
) -> Result<(), TransportError> {
    let file = folder_file(config).map_err(TransportError::Message)?;
    let folder = file
        .parent()
        .ok_or_else(|| TransportError::Message("The sync folder is unavailable.".into()))?;
    let _lock = take_folder_lock(folder).map_err(TransportError::Message)?;
    let current = match fs::read(&file) {
        Ok(existing) => Some(hash_hex(&existing)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(TransportError::Message("The sync file could not be read.".into())),
    };
    let matches = match (&current, etag) {
        (None, None) => true,
        (Some(have), Some(want)) => have == want,
        _ => false,
    };
    if !matches {
        crate::diagnostics::debug(
            "sync",
            "sync store folder: remote etag does not match (conflict)",
        );
        return Err(TransportError::Conflict);
    }
    let mut temporary = NamedTempFile::new_in(folder)
        .map_err(|_| TransportError::Message("Could not write the sync file.".into()))?;
    temporary
        .write_all(bytes)
        .and_then(|_| temporary.as_file().sync_all())
        .map_err(|_| TransportError::Message("Could not write the sync file.".into()))?;
    temporary
        .persist(&file)
        .map_err(|_| TransportError::Message("Could not write the sync file.".into()))?;
    crate::diagnostics::debug(
        "sync",
        format!("sync store folder: wrote {} bytes (etag precondition: {})", bytes.len(), etag.is_some()),
    );
    Ok(())
}

async fn fetch_http(
    url: &str,
    username: Option<&str>,
    bearer: Option<&str>,
) -> Result<Fetched, String> {
    let relay = username.is_none() && bearer.is_some();
    let client = client()?;
    let mut request = client.get(url);
    if let Some(username) = username {
        request = request.basic_auth(username, bearer);
    } else if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    let mut response = request
        .send()
        .await
        .map_err(|_| "Could not reach the sync server.".to_string())?;
    let status = response.status();
    crate::diagnostics::debug(
        "sync",
        format!(
            "sync fetch HTTP: GET status {} ({} auth), content length: {}",
            status.as_u16(),
            if relay { "account key" } else { "basic" },
            response
                .content_length()
                .map(|length| length.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        ),
    );
    if status == reqwest::StatusCode::NOT_FOUND {
        crate::diagnostics::debug("sync", "sync fetch HTTP: remote document missing (404)");
        return Ok(Fetched::Missing);
    }
    if !status.is_success() {
        return Err(http_status_message(status.as_u16(), relay));
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES)
    {
        crate::diagnostics::debug(
            "sync",
            format!(
                "sync fetch HTTP: response exceeds {} byte limit, refusing",
                MAX_RESPONSE_BYTES
            ),
        );
        return Err("The sync server sent a response that is too large.".into());
    }
    let etag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|value| value.to_str().ok())
        .map(strong_etag);
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if bytes.len().saturating_add(chunk.len()) > MAX_DOCUMENT_BYTES {
                    return Err("The sync file is larger than the 1 MiB limit.".into());
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return Err("The sync server response could not be read.".into()),
        }
    }
    crate::diagnostics::debug(
        "sync",
        format!(
            "sync fetch HTTP: downloaded {} bytes, etag present: {}",
            bytes.len(),
            etag.is_some()
        ),
    );
    // Keep a missing ETag as None rather than inventing a value the server
    // never issued; callers use an existence-only precondition for updates.
    Ok(Fetched::Present { bytes, etag })
}

/// Weak validators cannot be used in If-Match; use their strong form.
fn strong_etag(value: &str) -> String {
    value
        .trim()
        .strip_prefix("W/")
        .unwrap_or(value.trim())
        .to_string()
}

fn http_status_message(status: u16, relay: bool) -> String {
    match (status, relay) {
        (401, true) => "The Sungrazer Sync account key was not accepted.".to_string(),
        (402, true) => {
            "The Sungrazer Sync subscription is not active. Renew it to resume syncing; your local devices are unchanged."
                .to_string()
        }
        (429, _) => "The sync server is busy. Try again in a few minutes.".to_string(),
        (401 | 403, _) => "The server rejected that username or password.".to_string(),
        (413, _) => "The sync file is larger than the server accepts.".to_string(),
        _ => format!("The sync server answered with status {status}."),
    }
}

async fn store_http(
    url: &str,
    username: Option<&str>,
    bearer: Option<&str>,
    bytes: &[u8],
    etag: Option<&str>,
) -> Result<(), TransportError> {
    let client = client().map_err(TransportError::Message)?;
    let mut request = client
        .put(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(bytes.to_vec());
    if let Some(username) = username {
        request = request.basic_auth(username, bearer);
    } else if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    request = match etag {
        Some(tag) => request.header(reqwest::header::IF_MATCH, tag),
        None => request.header(reqwest::header::IF_NONE_MATCH, "*"),
    };
    let relay = username.is_none() && bearer.is_some();
    let response = request
        .send()
        .await
        .map_err(|_| TransportError::Message("Could not reach the sync server.".into()))?;
    let status = response.status();
    crate::diagnostics::debug(
        "sync",
        format!(
            "sync store HTTP: PUT {} bytes, status {} ({} auth, etag precondition: {})",
            bytes.len(),
            status.as_u16(),
            if relay { "account key" } else { "basic" },
            etag.is_some()
        ),
    );
    if status.is_success() {
        return Ok(());
    }
    match status.as_u16() {
        404 | 409 | 412 => Err(TransportError::Conflict),
        code => Err(TransportError::Message(http_status_message(code, relay))),
    }
}

async fn fetch_webdav(
    config: &ProviderConfig,
    secret: Option<&str>,
) -> Result<Fetched, String> {
    let folder = config
        .webdav_url
        .as_deref()
        .ok_or("Enter the WebDAV folder URL.")?;
    let username = config
        .username
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or("Enter the WebDAV username.")?;
    let url = webdav_file_url(folder)?;
    fetch_http(&url, Some(username), secret).await
}

async fn store_webdav(
    config: &ProviderConfig,
    secret: Option<&str>,
    bytes: &[u8],
    etag: Option<&str>,
) -> Result<(), TransportError> {
    let folder = config
        .webdav_url
        .as_deref()
        .ok_or_else(|| TransportError::Message("Enter the WebDAV folder URL.".into()))?;
    let username = config
        .username
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| TransportError::Message("Enter the WebDAV username.".into()))?;
    let url = webdav_file_url(folder).map_err(TransportError::Message)?;
    store_http(&url, Some(username), secret, bytes, etag).await
}

async fn fetch_relay(
    config: &ProviderConfig,
    secret: Option<&str>,
) -> Result<Fetched, String> {
    let token = secret
        .filter(|value| !value.trim().is_empty())
        .ok_or("Enter the Sungrazer Sync account key.")?;
    let url = relay_endpoint(config.relay_url.as_deref(), "/v1/doc")?;
    fetch_http(&url, None, Some(token)).await
}

async fn store_relay(
    config: &ProviderConfig,
    secret: Option<&str>,
    bytes: &[u8],
    etag: Option<&str>,
) -> Result<(), TransportError> {
    let token = secret
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| TransportError::Message("Enter the Sungrazer Sync account key.".into()))?;
    let url = relay_endpoint(config.relay_url.as_deref(), "/v1/doc").map_err(TransportError::Message)?;
    store_http(&url, None, Some(token), bytes, etag).await
}

/// Fetch the current remote document. `secret` is the WebDAV password or the
/// relay account key; folder syncing needs none.
pub async fn fetch(config: &ProviderConfig, secret: Option<&str>) -> Result<Fetched, String> {
    crate::diagnostics::debug(
        "sync",
        format!("sync fetch: provider {}", config.provider),
    );
    match config.provider.as_str() {
        "folder" => fetch_folder(config),
        "webdav" => fetch_webdav(config, secret).await,
        "relay" => fetch_relay(config, secret).await,
        _ => Err("This sync provider is not supported.".into()),
    }
}

/// Store the document if the remote etag still matches. Returns
/// [`TransportError::Conflict`] when another device saved first.
pub async fn store(
    config: &ProviderConfig,
    secret: Option<&str>,
    bytes: &[u8],
    etag: Option<&str>,
) -> Result<(), TransportError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(TransportError::Message(
            "The sync file is larger than the 1 MiB limit.".into(),
        ));
    }
    crate::diagnostics::debug(
        "sync",
        format!(
            "sync store: provider {}, {} bytes, etag precondition: {}",
            config.provider,
            bytes.len(),
            etag.is_some()
        ),
    );
    match config.provider.as_str() {
        "folder" => store_folder(config, bytes, etag),
        "webdav" => store_webdav(config, secret, bytes, etag).await,
        "relay" => store_relay(config, secret, bytes, etag).await,
        _ => Err(TransportError::Message(
            "This sync provider is not supported.".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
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
            // The listener thread is detached: joining would hang when a test
            // asserts before every queued response has been consumed.
            let _ = self.handle.take();
        }
    }

    /// Serve a fixed list of responses in order, capturing each request.
    fn mock_server(responses: Vec<(u16, Vec<(&'static str, String)>, Vec<u8>)>) -> MockServer {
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
                    if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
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
                        request_headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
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
                    204 => "No Content",
                    404 => "Not Found",
                    412 => "Precondition Failed",
                    _ => "Error",
                };
                let mut response = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
                for (name, value) in headers {
                    response.push_str(&format!("{name}: {value}\r\n"));
                }
                response.push_str("\r\n");
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        MockServer {
            base: format!("http://{address}"),
            requests,
            handle: Some(handle),
        }
    }

    #[test]
    fn folder_transport_creates_updates_and_detects_conflicts() {
        let directory = tempfile::tempdir().unwrap();
        let config = ProviderConfig {
            provider: "folder".into(),
            folder: Some(directory.path().to_string_lossy().to_string()),
            webdav_url: None,
            relay_url: None,
            username: None,
        };
        let fetched = tauri::async_runtime::block_on(fetch(&config, None)).unwrap();
        assert!(matches!(fetched, Fetched::Missing));
        tauri::async_runtime::block_on(store(&config, None, b"first", None)).unwrap();
        let Fetched::Present { bytes, etag } = tauri::async_runtime::block_on(fetch(&config, None)).unwrap() else {
            panic!("expected the stored document");
        };
        assert_eq!(bytes, b"first");
        // A second create without the etag conflicts.
        let conflict = tauri::async_runtime::block_on(store(&config, None, b"second", None));
        assert!(matches!(conflict, Err(TransportError::Conflict)));
        // Wrong etag conflicts; matching etag updates.
        let stale = tauri::async_runtime::block_on(store(&config, None, b"second", Some("stale")));
        assert!(matches!(stale, Err(TransportError::Conflict)));
        tauri::async_runtime::block_on(store(&config, None, b"second", etag.as_deref())).unwrap();
        let Fetched::Present { bytes, .. } = tauri::async_runtime::block_on(fetch(&config, None)).unwrap() else {
            panic!("expected the updated document");
        };
        assert_eq!(bytes, b"second");
    }

    #[test]
    fn webdav_transport_sends_credentials_and_conditionals() {
        let server = mock_server(vec![
            (
                404,
                vec![],
                b"".to_vec(),
            ),
            (
                204,
                vec![("ETag", "\"v1\"".into())],
                b"".to_vec(),
            ),
            (
                200,
                vec![("ETag", "W/\"v1\"".into())],
                b"doc-one".to_vec(),
            ),
            (
                412,
                vec![],
                b"".to_vec(),
            ),
            (
                200,
                vec![("ETag", "\"v2\"".into())],
                b"doc-two".to_vec(),
            ),
            (
                204,
                vec![("ETag", "\"v3\"".into())],
                b"".to_vec(),
            ),
        ]);
        let config = ProviderConfig {
            provider: "webdav".into(),
            folder: None,
            webdav_url: Some(format!("{}/dav/", server.base)),
            relay_url: None,
            username: Some("alice".into()),
        };
        let fetched = tauri::async_runtime::block_on(fetch(&config, Some("secret"))).unwrap();
        assert!(matches!(fetched, Fetched::Missing));
        tauri::async_runtime::block_on(store(&config, Some("secret"), b"doc-one", None)).unwrap();
        let Fetched::Present { bytes, etag } = tauri::async_runtime::block_on(fetch(&config, Some("secret"))).unwrap() else {
            panic!("expected document");
        };
        assert_eq!(bytes, b"doc-one");
        assert_eq!(etag.as_deref(), Some("\"v1\""), "weak prefix is stripped for If-Match");
        let conflict = tauri::async_runtime::block_on(store(&config, Some("secret"), b"doc-two", etag.as_deref()));
        assert!(matches!(conflict, Err(TransportError::Conflict)));
        let Fetched::Present { bytes, etag } = tauri::async_runtime::block_on(fetch(&config, Some("secret"))).unwrap() else {
            panic!("expected document");
        };
        assert_eq!(bytes, b"doc-two");
        tauri::async_runtime::block_on(store(&config, Some("secret"), b"doc-three", etag.as_deref())).unwrap();

        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 6);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].path, "/dav/sungrazer-sync.json");
        assert!(requests[0].headers.get("authorization").unwrap().starts_with("Basic "));
        assert_eq!(requests[1].method, "PUT");
        assert_eq!(requests[1].headers.get("if-none-match").map(String::as_str), Some("*"));
        assert_eq!(requests[1].body, b"doc-one");
        assert_eq!(requests[3].headers.get("if-match").map(String::as_str), Some("\"v1\""));
        assert_eq!(requests[3].body, b"doc-two");
        assert_eq!(requests[5].headers.get("if-match").map(String::as_str), Some("\"v2\""));
        assert_eq!(requests[5].body, b"doc-three");
    }

    #[test]
    fn relay_transport_uses_bearer_auth_and_reports_inactive_subscription() {
        let server = mock_server(vec![
            (
                402,
                vec![],
                b"{\"error\":\"subscription_inactive\"}".to_vec(),
            ),
            (
                200,
                vec![("ETag", "\"r1\"".into())],
                b"relay-doc".to_vec(),
            ),
            (
                204,
                vec![("ETag", "\"r2\"".into())],
                b"".to_vec(),
            ),
        ]);
        let config = ProviderConfig {
            provider: "relay".into(),
            folder: None,
            webdav_url: None,
            relay_url: Some(server.base.clone()),
            username: None,
        };
        let inactive = tauri::async_runtime::block_on(fetch(&config, Some("account-key")));
        let Err(message) = inactive else {
            panic!("expected inactive subscription error");
        };
        assert!(message.contains("subscription is not active"));
        let Fetched::Present { bytes, etag } = tauri::async_runtime::block_on(fetch(&config, Some("account-key"))).unwrap() else {
            panic!("expected document");
        };
        assert_eq!(bytes, b"relay-doc");
        tauri::async_runtime::block_on(store(&config, Some("account-key"), b"next", etag.as_deref())).unwrap();
        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests[0].path, "/v1/doc");
        assert_eq!(requests[0].headers.get("authorization").map(String::as_str), Some("Bearer account-key"));
        assert_eq!(requests[2].headers.get("if-match").map(String::as_str), Some("\"r1\""));
        assert_eq!(requests[2].body, b"next");
    }

    #[test]
    fn urls_and_provider_names_are_validated() {
        assert_eq!(
            webdav_file_url("https://cloud.example/dav/user/").unwrap(),
            "https://cloud.example/dav/user/sungrazer-sync.json"
        );
        assert!(webdav_file_url("ftp://cloud.example/dav").is_err());
        assert!(webdav_file_url("http://cloud.example/dav").is_err());
        assert!(webdav_file_url("http://localhost:8080/dav").is_ok());
        assert!(webdav_file_url("https://cloud.example/dav/a b").is_err());
        assert!(relay_endpoint(Some("http://sync.example"), "/v1/doc").is_err());
        assert_eq!(
            relay_endpoint(None, "/v1/doc").unwrap(),
            "https://sync.sungrazer.dev/v1/doc"
        );
        let config = ProviderConfig {
            provider: "other".into(),
            folder: None,
            webdav_url: None,
            relay_url: None,
            username: None,
        };
        assert!(tauri::async_runtime::block_on(fetch(&config, None)).is_err());
    }
}
