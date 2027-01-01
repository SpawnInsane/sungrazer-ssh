//! Optional loopback MCP server exposing the agent's terminal tools to an
//! external MCP client, plus the stdio bridge target used by `--mcp`.
//!
//! The server listens on 127.0.0.1 only, authenticates every request with a
//! bearer token kept in the OS credential store, and enforces the `agent.md`
//! policy in Rust: commands that ask for approval surface as Tauri events and
//! wait for the operator, and commands that are refused never reach the
//! terminal.

use crate::agent::{
    AgentState, ApprovalDecision, ApprovalSurface, DeviceIdentityView, MCP_APPROVAL_CHOICES,
    PendingApprovalEntry, explain_ask, now_ms, render_command_reading, render_terminal_reading,
};
use crate::agent_policy::{AgentTool, CommandVerdict, normalize_command};
use crate::diagnostics;
use crate::ssh::Sessions;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use uuid::Uuid;

/// Default loopback port for the MCP server.
pub(crate) const DEFAULT_PORT: u16 = 47125;

const CONFIG_FILE: &str = "mcp.json";
const CONFIG_VERSION: u32 = 1;
const MIN_PORT: u16 = 1024;
const MAX_PORT: u16 = 65535;
const MCP_SERVICE: &str = "dev.sungrazer.ssh.mcp";
const TOKEN_ACCOUNT: &str = "token";
const LOG_TARGET: &str = "mcp";
const MISSING_TOKEN: &str =
    "The MCP server token is missing. Re-enable it in Settings → MCP Server.";
const MISSING_CONFIG_MESSAGE: &str =
    "The MCP server is not enabled in Sungrazer SSH. Enable it in Settings → MCP Server.";

const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);
const APPROVAL_POLL: Duration = Duration::from_millis(100);
const ACCEPT_POLL: Duration = Duration::from_millis(250);

const DEFAULT_READ_LINES: usize = 120;
const MAX_READ_LINES: usize = 400;
const MAX_RUN_COMMAND_BYTES: usize = 4096;
const DEFAULT_COMMAND_TIMEOUT_S: u64 = 20;
const MIN_COMMAND_TIMEOUT_S: u64 = 5;
const MAX_COMMAND_TIMEOUT_S: u64 = 120;

const READ_TERMINAL_DESCRIPTION: &str = "Read recent terminal output from an open SSH session. Returns the most recent lines, ANSI-stripped, capped at 16 KiB.";
const LIST_SESSIONS_DESCRIPTION: &str = "List the SSH sessions that are open in Sungrazer SSH. Returns each session id, name and detected platform identity.";
const DEVICE_IDENTITY_DESCRIPTION: &str =
    "Return the detected platform identity of an open SSH session.";
const RUN_COMMAND_DESCRIPTION: &str = "Type a command into an open SSH session and return its output. Commands follow the agent.md policy and may wait for operator approval in the app.";

const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];
const FALLBACK_PROTOCOL_VERSION: &str = "2025-03-26";

// ---------------------------------------------------------------------------
// Configuration and credential-store token
// ---------------------------------------------------------------------------

/// Stored `mcp.json` document. Non-secret only: the bearer token lives in the
/// OS credential store.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct McpConfig {
    #[serde(default = "default_config_version")]
    version: u32,
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_port_value")]
    port: u16,
}

fn default_config_version() -> u32 {
    CONFIG_VERSION
}

fn default_port_value() -> u16 {
    DEFAULT_PORT
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            enabled: false,
            port: DEFAULT_PORT,
        }
    }
}

fn validate_port(port: u16) -> Result<(), String> {
    if !(MIN_PORT..=MAX_PORT).contains(&port) {
        return Err(format!("Choose a port between {MIN_PORT} and {MAX_PORT}."));
    }
    Ok(())
}

fn config_path(directory: &Path) -> PathBuf {
    directory.join(CONFIG_FILE)
}

/// Read `mcp.json`; a missing file yields the defaults. Unreadable, malformed
/// or invalid documents are controlled errors.
fn read_config(directory: &Path) -> Result<McpConfig, String> {
    let bytes = match fs::read(config_path(directory)) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(McpConfig::default()),
        Err(err) => {
            return Err(format!("Could not read the MCP configuration: {err}"));
        }
    };
    let config: McpConfig = serde_json::from_slice(&bytes).map_err(|_| {
        "Could not read the MCP configuration: the file is not valid JSON.".to_string()
    })?;
    if config.version != CONFIG_VERSION {
        return Err("Could not read the MCP configuration: unsupported version.".into());
    }
    validate_port(config.port)
        .map_err(|message| format!("Could not read the MCP configuration: {message}"))?;
    Ok(config)
}

/// Atomically replace `mcp.json`, owner-only where the platform supports it.
fn write_config(directory: &Path, config: &McpConfig) -> Result<(), String> {
    fn persist(file: &Path, config: &McpConfig) -> Result<(), Box<dyn std::error::Error>> {
        let directory = file
            .parent()
            .ok_or("MCP configuration directory unavailable")?;
        fs::create_dir_all(directory)?;
        let mut temporary = NamedTempFile::new_in(directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temporary
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        serde_json::to_writer_pretty(&mut temporary, config)?;
        temporary.write_all(b"\n")?;
        temporary.as_file().sync_all()?;
        temporary.persist(file)?;
        Ok(())
    }

    persist(&config_path(directory), config).map_err(|err| {
        let message = format!("Could not save the MCP configuration: {err}");
        diagnostics::error(LOG_TARGET, &message);
        message
    })
}

/// 32 random bytes rendered as 64 lowercase hex characters.
fn generate_token() -> String {
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(first.as_bytes());
    bytes[16..].copy_from_slice(second.as_bytes());
    let mut token = String::with_capacity(64);
    for byte in bytes {
        token.push_str(&format!("{byte:02x}"));
    }
    token
}

fn token_entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new(MCP_SERVICE, TOKEN_ACCOUNT)
        .map_err(|_| "Could not access the operating system's credential store.".to_string())
}

fn keyring_error(error: keyring::Error) -> String {
    match error {
        keyring::Error::NoEntry => MISSING_TOKEN.to_string(),
        keyring::Error::NoStorageAccess(_) => {
            "The credential store is locked or inaccessible. Unlock it and try again.".into()
        }
        _ if cfg!(target_os = "linux") => {
            "Could not access the system credential store. Check that an unlocked Secret Service is running."
                .into()
        }
        _ => "Could not access the operating system's credential store.".into(),
    }
}

/// Read the stored bearer token; missing or inaccessible tokens are controlled
/// errors that never carry secret material.
fn read_token() -> Result<String, String> {
    let entry = token_entry()?;
    match entry.get_password() {
        Ok(token) => Ok(token),
        Err(keyring::Error::NoEntry) => Err(MISSING_TOKEN.to_string()),
        Err(error) => Err(keyring_error(error)),
    }
}

/// Create the token on first enable; an existing token is kept.
fn ensure_token() -> Result<(), String> {
    let entry = token_entry()?;
    match entry.get_password() {
        Ok(_) => Ok(()),
        Err(keyring::Error::NoEntry) => {
            entry.set_password(&generate_token()).map_err(keyring_error)
        }
        Err(error) => Err(keyring_error(error)),
    }
}

/// Replace the token with a fresh one; existing clients must update their
/// configuration.
fn regenerate_token() -> Result<(), String> {
    let entry = token_entry()?;
    entry.set_password(&generate_token()).map_err(keyring_error)
}

/// Compare two byte strings without short-circuiting on content or length.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let longest = if left.len() >= right.len() {
        left
    } else {
        right
    };
    let shortest = if left.len() >= right.len() {
        right
    } else {
        left
    };
    let mut difference = (left.len() as u32) ^ (right.len() as u32);
    for (index, byte) in longest.iter().enumerate() {
        let other = shortest.get(index).copied().unwrap_or(0);
        difference |= (byte ^ other) as u32;
    }
    difference == 0
}

// ---------------------------------------------------------------------------
// Manager state and IPC commands
// ---------------------------------------------------------------------------

/// One running accept loop, addressable by its stop flag.
struct RunningServer {
    port: u16,
    stop: Arc<AtomicBool>,
}

struct ManagerState {
    running: Option<RunningServer>,
    last_error: Option<String>,
}

/// Managed state behind the MCP commands and server tasks.
pub(crate) struct McpManager {
    directory: PathBuf,
    state: Mutex<ManagerState>,
    pending: Mutex<HashMap<Uuid, McpPendingApproval>>,
    lifecycle: tokio::sync::Mutex<()>,
}

impl McpManager {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            state: Mutex::new(ManagerState {
                running: None,
                last_error: None,
            }),
            pending: Mutex::new(HashMap::new()),
            lifecycle: tokio::sync::Mutex::new(()),
        }
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, ManagerState>, String> {
        self.state
            .lock()
            .map_err(|_| "Could not access the MCP server state.".to_string())
    }

    fn record_error(&self, message: String) {
        match self.lock_state() {
            Ok(mut inner) => inner.last_error = Some(message),
            Err(err) => diagnostics::error(LOG_TARGET, &err),
        }
    }

    fn record_running(&self, port: u16, stop: Arc<AtomicBool>) -> Result<(), String> {
        let mut inner = self.lock_state()?;
        inner.running = Some(RunningServer { port, stop });
        inner.last_error = None;
        Ok(())
    }

    pub(crate) fn status(&self) -> Result<McpStatus, String> {
        let config = read_config(&self.directory)?;
        let inner = self.lock_state()?;
        let running_port = inner.running.as_ref().map(|server| server.port);
        let error = inner.last_error.clone();
        drop(inner);
        let port = running_port.unwrap_or(config.port);
        Ok(McpStatus {
            enabled: config.enabled,
            running: running_port.is_some(),
            port,
            url: running_port.map(|port| format!("http://127.0.0.1:{port}/mcp")),
            error,
        })
    }

    fn insert_pending(&self, pending: McpPendingApproval) {
        match self.pending.lock() {
            Ok(mut map) => {
                map.insert(pending.id, pending);
            }
            Err(_) => {
                diagnostics::error(LOG_TARGET, "Could not access the MCP approval requests.");
            }
        }
    }

    fn take_pending(&self, id: Uuid) -> Option<McpPendingApproval> {
        match self.pending.lock() {
            Ok(mut map) => map.remove(&id),
            Err(_) => {
                diagnostics::error(LOG_TARGET, "Could not access the MCP approval requests.");
                None
            }
        }
    }

    fn drain_pending(&self) -> Vec<McpPendingApproval> {
        match self.pending.lock() {
            Ok(mut map) => map.drain().map(|(_, pending)| pending).collect(),
            Err(_) => {
                diagnostics::error(LOG_TARGET, "Could not access the MCP approval requests.");
                Vec::new()
            }
        }
    }

    fn pending_approvals(&self) -> Result<Vec<McpPendingApproval>, String> {
        let mut list: Vec<McpPendingApproval> = self
            .pending
            .lock()
            .map_err(|_| "Could not access the MCP approval requests.".to_string())?
            .values()
            .cloned()
            .collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(list)
    }

    #[cfg(test)]
    fn first_pending(&self) -> Option<McpPendingApproval> {
        self.pending_approvals().ok()?.into_iter().next()
    }

    /// Apply a configuration change from the Settings pane. Binding happens
    /// before the old server or saved configuration is touched, so a failed
    /// bind leaves everything as it was.
    async fn apply_config(
        &self,
        app: &AppHandle,
        enabled: bool,
        port: u16,
    ) -> Result<McpStatus, String> {
        validate_port(port)?;
        let _lifecycle = self.lifecycle.lock().await;
        let current = read_config(&self.directory)?;
        if enabled {
            let already_running = self.lock_state()?.running.as_ref().map(|s| s.port);
            if current.enabled && already_running == Some(port) {
                return self.status();
            }
            let listener = TcpListener::bind(("127.0.0.1", port))
                .await
                .map_err(|err| format!("Could not listen on 127.0.0.1:{port}: {err}"))?;
            ensure_token()?;
            write_config(
                &self.directory,
                &McpConfig {
                    version: CONFIG_VERSION,
                    enabled: true,
                    port,
                },
            )?;
            let old = { self.lock_state()?.running.take() };
            if let Some(old) = old {
                old.stop.store(true, Ordering::SeqCst);
            }
            let stop = Arc::new(AtomicBool::new(false));
            {
                let mut inner = self.lock_state()?;
                inner.running = Some(RunningServer {
                    port,
                    stop: stop.clone(),
                });
                inner.last_error = None;
            }
            diagnostics::info_message(
                LOG_TARGET,
                format!("MCP server listening on 127.0.0.1:{port}"),
            );
            spawn_accept_loop(app.clone(), listener, port, stop);
            cancel_mcp_pending(app);
            self.status()
        } else {
            write_config(
                &self.directory,
                &McpConfig {
                    version: CONFIG_VERSION,
                    enabled: false,
                    port,
                },
            )?;
            let old = {
                let mut inner = self.lock_state()?;
                let running = inner.running.take();
                inner.last_error = None;
                running
            };
            if let Some(old) = old {
                old.stop.store(true, Ordering::SeqCst);
            }
            cancel_mcp_pending(app);
            self.status()
        }
    }
}

/// Disabling the MCP server or rotating its bearer token revokes every MCP
/// grant, cancels pending MCP approvals, and clears their cards in the UI.
fn cancel_mcp_pending(app: &AppHandle) {
    let manager = app.state::<McpManager>();
    let agent = app.state::<AgentState>();
    for pending in manager.drain_pending() {
        let _ = app.emit("mcp-approval-resolved", json!({ "id": pending.id }));
    }
    agent.revoke_surface(ApprovalSurface::Mcp);
}

/// Status of the MCP server for the Settings pane. Never includes the token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct McpStatus {
    pub(crate) enabled: bool,
    pub(crate) running: bool,
    pub(crate) port: u16,
    pub(crate) url: Option<String>,
    pub(crate) error: Option<String>,
}

/// One pending operator approval surfaced to the web view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct McpPendingApproval {
    pub(crate) id: Uuid,
    pub(crate) session: Uuid,
    pub(crate) session_name: String,
    pub(crate) command: String,
    pub(crate) source: ApprovalSurface,
    pub(crate) category: String,
    pub(crate) rule: Option<String>,
    pub(crate) reason: String,
    #[serde(rename = "expiresAtMs")]
    pub(crate) expires_at_ms: u64,
    pub(crate) choices: Vec<ApprovalDecision>,
}

/// Start the loopback server when the saved configuration enables it.
pub(crate) fn start_on_launch(app: AppHandle) {
    let directory = {
        let manager = app.state::<McpManager>();
        manager.directory.clone()
    };
    let config = match read_config(&directory) {
        Ok(config) => config,
        Err(message) => {
            diagnostics::error(LOG_TARGET, &message);
            app.state::<McpManager>().record_error(message);
            return;
        }
    };
    if !config.enabled {
        return;
    }
    let port = config.port;
    tauri::async_runtime::spawn(async move {
        let manager = app.state::<McpManager>();
        let _lifecycle = manager.lifecycle.lock().await;
        let listener = match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => listener,
            Err(err) => {
                let message = format!("Could not listen on 127.0.0.1:{port}: {err}");
                diagnostics::error(LOG_TARGET, &message);
                manager.record_error(message);
                return;
            }
        };
        if let Err(message) = ensure_token() {
            diagnostics::error(LOG_TARGET, &message);
            manager.record_error(message);
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        if let Err(message) = manager.record_running(port, stop.clone()) {
            diagnostics::error(LOG_TARGET, &message);
            return;
        }
        diagnostics::info_message(
            LOG_TARGET,
            format!("MCP server listening on 127.0.0.1:{port}"),
        );
        spawn_accept_loop(app.clone(), listener, port, stop);
    });
}

/// Removes a pending external approval if the waiting request is cancelled
/// (for example when the connection task is dropped) before the operator
/// resolves it. Without this, a dropped request would leave a stale approval
/// card and an orphaned oneshot sender behind.
struct PendingApprovalGuard<'a> {
    manager: &'a McpManager,
    agent: &'a AgentState,
    notifier: Option<&'a dyn ApprovalNotifier>,
    request_id: Uuid,
}

impl Drop for PendingApprovalGuard<'_> {
    fn drop(&mut self) {
        let _ = self
            .agent
            .approve_request(self.request_id, ApprovalDecision::Deny);
        if self.manager.take_pending(self.request_id).is_some()
            && let Some(notifier) = self.notifier
        {
            notifier.resolved(self.request_id);
        }
    }
}

/// Resolve a pending external approval: remove the descriptor, tell the web
/// view it resolved, and deliver the decision to the waiting task.
fn resolve_pending_approval(
    manager: &McpManager,
    agent: &AgentState,
    notifier: &dyn ApprovalNotifier,
    request_id: Uuid,
    decision: ApprovalDecision,
) -> Result<(), String> {
    manager
        .take_pending(request_id)
        .ok_or_else(|| "This approval request is no longer waiting.".to_string())?;
    notifier.resolved(request_id);
    agent.approve_request(request_id, decision)
}

#[tauri::command]
pub(crate) async fn mcp_status(app: AppHandle) -> Result<McpStatus, String> {
    let manager = app.state::<McpManager>();
    manager.status()
}

#[tauri::command]
pub(crate) async fn mcp_update_config(
    app: AppHandle,
    enabled: bool,
    port: u16,
) -> Result<McpStatus, String> {
    let manager = app.state::<McpManager>();
    manager.apply_config(&app, enabled, port).await
}

#[tauri::command]
pub(crate) async fn mcp_copy_config(app: AppHandle, kind: String) -> Result<(), String> {
    if kind != "http" && kind != "stdio" {
        return Err("Choose the HTTP or stdio MCP client configuration.".into());
    }
    let manager = app.state::<McpManager>();
    let config = read_config(&manager.directory)?;
    if !config.enabled {
        return Err(MISSING_CONFIG_MESSAGE.into());
    }
    let snippet = match kind.as_str() {
        "http" => {
            let token = read_token()?;
            client_config_snippet("http", config.port, &token)?
        }
        _ => client_config_snippet("stdio", config.port, "")?,
    };
    copy_to_clipboard(&snippet).map_err(|_| {
        "Could not copy the configuration to the clipboard. Use the stdio bridge configuration instead."
            .to_string()
    })
}

#[tauri::command]
pub(crate) async fn mcp_regenerate_token(app: AppHandle) -> Result<McpStatus, String> {
    regenerate_token()?;
    cancel_mcp_pending(&app);
    let manager = app.state::<McpManager>();
    manager.status()
}

#[tauri::command]
pub(crate) fn mcp_pending_approvals(app: AppHandle) -> Result<Vec<McpPendingApproval>, String> {
    let manager = app.state::<McpManager>();
    manager.pending_approvals()
}

#[tauri::command]
pub(crate) fn mcp_approve(
    app: AppHandle,
    request_id: Uuid,
    decision: ApprovalDecision,
) -> Result<(), String> {
    let manager = app.state::<McpManager>();
    let agent = app.state::<AgentState>();
    let notifier = TauriNotifier { app: app.clone() };
    resolve_pending_approval(
        manager.inner(),
        agent.inner(),
        &notifier,
        request_id,
        decision,
    )
}

/// The running MCP server's loopback URL and its bearer token, read from the
/// saved configuration and the OS credential store.
pub(crate) fn client_target(directory: &Path) -> Result<(String, String), String> {
    let config = read_config(directory)?;
    if !config.enabled {
        return Err(MISSING_CONFIG_MESSAGE.into());
    }
    let token = read_token()?;
    Ok((format!("http://127.0.0.1:{}/mcp", config.port), token))
}

/// Client configuration snippet for the HTTP endpoint or the stdio bridge.
fn client_config_snippet(kind: &str, port: u16, token: &str) -> Result<String, String> {
    let entry = match kind {
        "http" => json!({
            "type": "http",
            "url": format!("http://127.0.0.1:{port}/mcp"),
            "headers": { "Authorization": format!("Bearer {token}") }
        }),
        "stdio" => json!({
            "command": "sungrazer-ssh",
            "args": ["--mcp"]
        }),
        _ => return Err("Choose the HTTP or stdio MCP client configuration.".into()),
    };
    let document = json!({
        "mcpServers": {
            "sungrazer-ssh": entry
        }
    });
    serde_json::to_string(&document)
        .map_err(|_| "Could not build the MCP client configuration.".to_string())
}

/// Copy text to the OS clipboard without ever returning it to the caller.
fn copy_to_clipboard(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        pipe_to_command("clip", &[], text)
    }
    #[cfg(target_os = "macos")]
    {
        pipe_to_command("pbcopy", &[], text)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for (program, args) in [
            ("wl-copy", &[][..]),
            ("xclip", &["-selection", "clipboard"][..]),
            ("xsel", &["--clipboard", "--input"][..]),
        ] {
            if pipe_to_command(program, args, text).is_ok() {
                return Ok(());
            }
        }
        Err("No clipboard tool is available.".to_string())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = text;
        Err("Copying to the clipboard is not supported on this platform.".to_string())
    }
}

#[cfg(any(windows, unix))]
fn pipe_to_command(program: &str, args: &[&str], text: &str) -> Result<(), String> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "clipboard tool unavailable".to_string())?;
    let Some(mut stdin) = child.stdin.take() else {
        return Err("clipboard tool unavailable".to_string());
    };
    stdin
        .write_all(text.as_bytes())
        .map_err(|_| "clipboard write failed".to_string())?;
    drop(stdin);
    let status = child
        .wait()
        .map_err(|_| "clipboard tool unavailable".to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err("clipboard tool failed".to_string())
    }
}

// ---------------------------------------------------------------------------
// HTTP request parsing and responses
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct RequestHead {
    method: String,
    path: String,
    content_length: usize,
}

#[derive(Debug, PartialEq, Eq)]
struct HttpError {
    status: u16,
    message: &'static str,
}

impl HttpError {
    fn new(status: u16, message: &'static str) -> Self {
        Self { status, message }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    }
}

/// Parse and authorize the request head. Pure: no sockets, so the full
/// validation matrix is unit-testable.
fn parse_request_head(head: &str, port: u16, token: &str) -> Result<RequestHead, HttpError> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(HttpError::new(400, "Malformed request line."));
    };
    if parts.next().is_some() || !version.starts_with("HTTP/") {
        return Err(HttpError::new(400, "Malformed request line."));
    }
    let path = target.split('?').next().unwrap_or(target);
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpError::new(400, "Malformed header."));
        };
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
    }
    if path != "/mcp" {
        return Err(HttpError::new(404, "Not found."));
    }
    if method != "POST" {
        return Err(HttpError::new(405, "Method not allowed."));
    }
    let expected_host = format!("127.0.0.1:{port}");
    if headers.get("host").map(String::as_str) != Some(expected_host.as_str()) {
        return Err(HttpError::new(400, "Invalid Host header."));
    }
    if headers.contains_key("origin") {
        return Err(HttpError::new(403, "Origin header is not allowed."));
    }
    let authorized = headers
        .get("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|candidate| constant_time_eq(candidate.as_bytes(), token.as_bytes()));
    if !authorized {
        return Err(HttpError::new(401, "Unauthorized."));
    }
    if headers.contains_key("transfer-encoding") {
        return Err(HttpError::new(
            400,
            "Chunked request bodies are not supported.",
        ));
    }
    let Some(raw_length) = headers.get("content-length") else {
        return Err(HttpError::new(400, "Missing Content-Length header."));
    };
    let content_length: usize = raw_length
        .parse()
        .map_err(|_| HttpError::new(400, "Invalid Content-Length header."))?;
    if content_length > MAX_BODY_BYTES {
        return Err(HttpError::new(413, "Request body is too large."));
    }
    Ok(RequestHead {
        method: method.to_string(),
        path: path.to_string(),
        content_length,
    })
}

fn response_bytes(status: u16, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        reason_phrase(status),
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn error_body(message: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({ "error": message })).unwrap_or_else(|_| b"{}".to_vec())
}

async fn write_http_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let response = response_bytes(status, content_type, body);
    let _ = stream.write_all(&response).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn write_error_response(stream: &mut TcpStream, status: u16, message: &str) {
    write_http_response(stream, status, JSON_CONTENT_TYPE, &error_body(message)).await;
}

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

/// Emits MCP approval events to the web view. Tests substitute a recorder.
trait ApprovalNotifier: Send + Sync {
    fn request(&self, pending: &McpPendingApproval);
    fn resolved(&self, id: Uuid);
}

struct TauriNotifier {
    app: AppHandle,
}

impl ApprovalNotifier for TauriNotifier {
    fn request(&self, pending: &McpPendingApproval) {
        let _ = self.app.emit("mcp-approval-request", pending);
    }

    fn resolved(&self, id: Uuid) {
        let _ = self.app.emit("mcp-approval-resolved", json!({ "id": id }));
    }
}

fn spawn_accept_loop(app: AppHandle, listener: TcpListener, port: u16, stop: Arc<AtomicBool>) {
    tauri::async_runtime::spawn(async move {
        while !stop.load(Ordering::SeqCst) {
            match tokio::time::timeout(ACCEPT_POLL, listener.accept()).await {
                Ok(Ok((stream, _peer))) => {
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move {
                        handle_connection(stream, port, app).await;
                    });
                }
                Ok(Err(err)) => {
                    diagnostics::warn(LOG_TARGET, format!("MCP server accept failed: {err}"));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(_) => continue,
            }
        }
    });
}

async fn handle_connection(mut stream: TcpStream, port: u16, app: AppHandle) {
    let sessions = app.state::<Sessions>();
    let agent = app.state::<AgentState>();
    let manager = app.state::<McpManager>();
    let notifier = TauriNotifier { app: app.clone() };
    let surface = McpSurface {
        sessions: sessions.inner(),
        agent: agent.inner(),
        manager: manager.inner(),
        notifier: Some(&notifier),
    };
    serve_connection(&mut stream, port, &surface, REQUEST_TIMEOUT).await;
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Read and validate one HTTP request from `stream`. Returns `None` after
/// writing an error response (or on a closed connection).
async fn read_http_request(stream: &mut TcpStream, port: u16) -> Option<Vec<u8>> {
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(index) = find_header_end(&buffer) {
            if index > MAX_HEADER_BYTES {
                write_error_response(stream, 400, "Request headers are too large.").await;
                return None;
            }
            break index;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            write_error_response(stream, 400, "Request headers are too large.").await;
            return None;
        }
        match stream.read(&mut chunk).await {
            Ok(0) => return None,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(_) => return None,
        }
    };
    let head_text = match std::str::from_utf8(&buffer[..header_end]) {
        Ok(text) => text,
        Err(_) => {
            write_error_response(stream, 400, "Malformed request.").await;
            return None;
        }
    };
    let token = match read_token() {
        Ok(token) => token,
        Err(_) => {
            write_error_response(stream, 401, "Unauthorized.").await;
            return None;
        }
    };
    let request = match parse_request_head(head_text, port, &token) {
        Ok(request) => request,
        Err(error) => {
            write_error_response(stream, error.status, error.message).await;
            return None;
        }
    };
    drop(token);
    let body_start = header_end + 4;
    let mut body = buffer[body_start..].to_vec();
    while body.len() < request.content_length {
        let remaining = request.content_length - body.len();
        let mut chunk = vec![0u8; remaining.min(8192)];
        match stream.read(&mut chunk).await {
            Ok(0) => {
                write_error_response(stream, 400, "Incomplete request body.").await;
                return None;
            }
            Ok(read) => body.extend_from_slice(&chunk[..read]),
            Err(_) => return None,
        }
    }
    body.truncate(request.content_length);
    Some(body)
}

/// Read one request under the short read timeout. The timeout deliberately
/// covers only receiving the headers and body; handling a `tools/call` may
/// wait for operator approval and command execution far longer than this.
async fn read_http_request_with_timeout(
    stream: &mut TcpStream,
    port: u16,
    request_timeout: Duration,
) -> Option<Vec<u8>> {
    match tokio::time::timeout(request_timeout, read_http_request(stream, port)).await {
        Ok(body) => body,
        Err(_) => {
            write_error_response(stream, 408, "Request timed out.").await;
            None
        }
    }
}

async fn serve_connection(
    stream: &mut TcpStream,
    port: u16,
    surface: &McpSurface<'_>,
    request_timeout: Duration,
) {
    let Some(body) = read_http_request_with_timeout(stream, port, request_timeout).await else {
        return;
    };
    match handle_payload(surface, &body).await {
        Some(value) => match serde_json::to_vec(&value) {
            Ok(json) => write_http_response(stream, 200, JSON_CONTENT_TYPE, &json).await,
            Err(_) => {
                write_error_response(stream, 500, "Internal server error.").await;
            }
        },
        None => {
            write_http_response(stream, 202, JSON_CONTENT_TYPE, &[]).await;
        }
    }
}

// ---------------------------------------------------------------------------
// MCP tools
// ---------------------------------------------------------------------------

/// Access to the host application's sessions, agent state and approval UI.
/// Borrowed so unit tests can build one without a Tauri runtime.
struct McpSurface<'a> {
    sessions: &'a Sessions,
    agent: &'a AgentState,
    manager: &'a McpManager,
    notifier: Option<&'a dyn ApprovalNotifier>,
}

fn parse_session_uuid(value: Option<&Value>, message: &str) -> Result<Uuid, String> {
    let Some(value) = value else {
        return Err(message.to_owned());
    };
    let Some(text) = value.as_str() else {
        return Err(message.to_owned());
    };
    Uuid::parse_str(text.trim()).map_err(|_| message.to_owned())
}

impl McpSurface<'_> {
    fn list_sessions(&self) -> Result<String, String> {
        let open = self.sessions.agent_open_sessions()?;
        if open.is_empty() {
            return Ok("No SSH sessions are open.".to_string());
        }
        let mut sessions = Vec::with_capacity(open.len());
        for (id, host) in open {
            let identity = self.agent.device_identity(self.sessions, id);
            let view = DeviceIdentityView::from(&identity);
            let identity = serde_json::to_value(&view)
                .map_err(|_| "Could not encode the device identity.".to_string())?;
            sessions.push(json!({
                "id": id.to_string(),
                "name": host,
                "identity": identity,
            }));
        }
        serde_json::to_string_pretty(&Value::Array(sessions))
            .map_err(|_| "Could not encode the session list.".to_string())
    }

    fn read_terminal(&self, arguments: &Value) -> Result<String, String> {
        let Some(object) = arguments.as_object() else {
            return Err(
                "Invalid read_terminal arguments: the arguments must be a JSON object".into(),
            );
        };
        let session = parse_session_uuid(object.get("session"), "Invalid session id.")?;
        let mut lines = DEFAULT_READ_LINES;
        for (key, value) in object {
            match key.as_str() {
                "session" => {}
                "lines" => {
                    let Some(number) = value.as_i64() else {
                        return Err(
                            "Invalid read_terminal arguments: lines must be an integer".into()
                        );
                    };
                    if !(1..=MAX_READ_LINES as i64).contains(&number) {
                        return Err(format!(
                            "Invalid read_terminal arguments: lines must be between 1 and {MAX_READ_LINES}"
                        ));
                    }
                    lines = number as usize;
                }
                other => {
                    return Err(format!(
                        "Invalid read_terminal arguments: unknown argument \"{other}\""
                    ));
                }
            }
        }
        let snapshot = self.sessions.agent_transcript(session)?;
        Ok(render_terminal_reading(
            &snapshot.bytes,
            snapshot.dropped,
            lines,
        ))
    }

    fn device_identity(&self, arguments: &Value) -> Result<String, String> {
        let Some(object) = arguments.as_object() else {
            return Err(
                "Invalid device_identity arguments: the arguments must be a JSON object".into(),
            );
        };
        for key in object.keys() {
            if key != "session" {
                return Err(format!(
                    "Invalid device_identity arguments: unknown argument \"{key}\""
                ));
            }
        }
        let session = parse_session_uuid(object.get("session"), "Invalid session id.")?;
        self.sessions.agent_attach_check(session)?;
        let view = DeviceIdentityView::from(&self.agent.device_identity(self.sessions, session));
        serde_json::to_string_pretty(&view)
            .map_err(|_| "Could not encode the device identity.".to_string())
    }

    fn parse_run_command(
        &self,
        object: &Map<String, Value>,
    ) -> Result<(Uuid, String, u64), String> {
        let session =
            parse_session_uuid(object.get("session"), "session must be a valid session id")?;
        let mut command: Option<String> = None;
        let mut timeout_s = DEFAULT_COMMAND_TIMEOUT_S;
        for (key, value) in object {
            match key.as_str() {
                "session" => {}
                "command" => {
                    let Some(raw) = value.as_str() else {
                        return Err("command must be a string".into());
                    };
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        return Err("command must not be empty".into());
                    }
                    if trimmed.len() > MAX_RUN_COMMAND_BYTES {
                        return Err(format!(
                            "command must be at most {MAX_RUN_COMMAND_BYTES} bytes"
                        ));
                    }
                    if trimmed.chars().any(char::is_control) {
                        return Err("command must not contain control characters".into());
                    }
                    command = Some(trimmed.to_owned());
                }
                "timeout_s" => {
                    let Some(number) = value.as_i64() else {
                        return Err("timeout_s must be an integer".into());
                    };
                    if !((MIN_COMMAND_TIMEOUT_S as i64)..=(MAX_COMMAND_TIMEOUT_S as i64))
                        .contains(&number)
                    {
                        return Err(format!(
                            "timeout_s must be between {MIN_COMMAND_TIMEOUT_S} and {MAX_COMMAND_TIMEOUT_S}"
                        ));
                    }
                    timeout_s = number as u64;
                }
                other => return Err(format!("unknown argument \"{other}\"")),
            }
        }
        let Some(command) = command else {
            return Err("command is required".into());
        };
        Ok((session, command, timeout_s))
    }

    async fn run_command(&self, arguments: &Value) -> Result<String, String> {
        match self.agent.store().pending_policy() {
            Ok(Some(_)) => {
                return Err(
                    "A synced agent.md policy change is waiting for review in Settings → AI Agent."
                        .into(),
                );
            }
            Ok(None) => {}
            Err(message) => return Err(message),
        }
        let policy = match self.agent.store().instructions_policy() {
            Ok(Some(policy)) => policy,
            Ok(None) => {
                return Err("Create the agent instructions file in Settings → AI Agent.".into());
            }
            Err(message) => return Err(message),
        };
        if !policy.tools().contains(&AgentTool::RunCommand) {
            return Err(
                "Blocked by policy: the run_command tool is not enabled in agent.md.".into(),
            );
        }
        let Some(object) = arguments.as_object() else {
            return Err(
                "Invalid run_command arguments: the arguments must be a JSON object".into(),
            );
        };
        let (session, command, timeout_s) = self
            .parse_run_command(object)
            .map_err(|reason| format!("Invalid run_command arguments: {reason}"))?;
        let normalized = normalize_command(&command);
        let policy_revision = self.agent.policy_revision();
        match policy.evaluate(&command) {
            CommandVerdict::Refuse(refusal) => return Err(refusal.reason().to_string()),
            CommandVerdict::Allow => {
                if let Err(message) = self.agent.recheck_dispatch(
                    Some(self.sessions),
                    session,
                    &command,
                    ApprovalSurface::Mcp,
                    None,
                ) {
                    return Err(message);
                }
            }
            CommandVerdict::Ask => {
                let explanation = explain_ask(&policy, &command);
                let pre_approved = normalized.as_deref().is_some_and(|norm| {
                    self.agent.allowance_matches_context(
                        session,
                        norm,
                        ApprovalSurface::Mcp,
                        None,
                        None,
                    )
                });
                if !pre_approved {
                    match self
                        .request_approval(session, &command, &explanation, &policy_revision)
                        .await?
                    {
                        ApprovalDecision::RunOnce => {}
                        ApprovalDecision::AllowFor15Min => {
                            if let Some(norm) = &normalized {
                                self.agent.remember_grant(
                                    session,
                                    norm,
                                    ApprovalSurface::Mcp,
                                    ApprovalDecision::AllowFor15Min,
                                    None,
                                    None,
                                    Some(&policy_revision),
                                );
                            }
                        }
                        ApprovalDecision::Deny => {
                            return Err("The operator denied this command.".into());
                        }
                        _ => return Err("The operator denied this command.".into()),
                    }
                }
                if let Err(message) = self.agent.recheck_dispatch(
                    Some(self.sessions),
                    session,
                    &command,
                    ApprovalSurface::Mcp,
                    Some(&policy_revision),
                ) {
                    return Err(message);
                }
            }
        }
        let cancel = AtomicBool::new(false);
        match self
            .sessions
            .agent_run_command(session, &command, Duration::from_secs(timeout_s), &cancel)
            .await
        {
            Err(message) => Err(message),
            Ok(outcome) => Ok(render_command_reading(&outcome, timeout_s)),
        }
    }

    async fn request_approval(
        &self,
        session: Uuid,
        command: &str,
        explanation: &crate::agent::ApprovalExplanation,
        policy_revision: &str,
    ) -> Result<ApprovalDecision, String> {
        let request_id = Uuid::new_v4();
        let (sender, mut receiver) = oneshot::channel();
        let (policy, profile) = self.agent.security_revisions();
        let expires_at_ms = now_ms() + APPROVAL_TIMEOUT.as_millis() as u64;
        self.agent.insert_approval_entry(
            request_id,
            PendingApprovalEntry {
                sender: Some(sender),
                session,
                surface: ApprovalSurface::Mcp,
                policy_revision: if policy.is_empty() {
                    policy_revision.to_owned()
                } else {
                    policy
                },
                profile_revision: profile,
                expires_at_ms,
            },
        )?;
        // Disarmed only by leaving scope; on every exit path (including a
        // cancelled future) the guard clears the pending descriptor and slot.
        let _cleanup = PendingApprovalGuard {
            manager: self.manager,
            agent: self.agent,
            notifier: self.notifier,
            request_id,
        };
        let session_name = self
            .sessions
            .agent_open_sessions()
            .ok()
            .and_then(|open| {
                open.into_iter()
                    .find(|(id, _)| *id == session)
                    .map(|(_, host)| host)
            })
            .unwrap_or_else(|| session.to_string());
        let pending = McpPendingApproval {
            id: request_id,
            session,
            session_name,
            command: command.to_owned(),
            source: ApprovalSurface::Mcp,
            category: explanation.category.clone(),
            rule: explanation.rule.clone(),
            reason: explanation.reason.clone(),
            expires_at_ms,
            choices: MCP_APPROVAL_CHOICES.to_vec(),
        };
        self.manager.insert_pending(pending.clone());
        if let Some(notifier) = self.notifier {
            notifier.request(&pending);
        }
        let fingerprint = self.agent.security_fingerprint();
        let deadline = tokio::time::Instant::now() + APPROVAL_TIMEOUT;
        let mut last_check = Instant::now();
        let decision = loop {
            if tokio::time::Instant::now() >= deadline {
                break ApprovalDecision::Deny;
            }
            if last_check.elapsed() >= Duration::from_millis(500) {
                last_check = Instant::now();
                if self.agent.security_fingerprint() != fingerprint {
                    break ApprovalDecision::Deny;
                }
            }
            match tokio::time::timeout(APPROVAL_POLL, &mut receiver).await {
                Ok(Ok(decision)) => break decision,
                Ok(Err(_)) => break ApprovalDecision::Deny,
                Err(_) => continue,
            }
        };
        Ok(decision)
    }
}

// ---------------------------------------------------------------------------
// MCP JSON-RPC 2.0
// ---------------------------------------------------------------------------

fn success_response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn error_response(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    })
}

fn tool_result(text: String, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    })
}

fn initialize_result(params: &Value) -> Value {
    let version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|version| SUPPORTED_PROTOCOL_VERSIONS.contains(version))
        .unwrap_or(FALLBACK_PROTOCOL_VERSION);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": {
            "name": "sungrazer-ssh",
            "version": env!("CARGO_PKG_VERSION"),
        },
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "list_sessions",
            "description": LIST_SESSIONS_DESCRIPTION,
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false,
            },
        },
        {
            "name": "read_terminal",
            "description": READ_TERMINAL_DESCRIPTION,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": {
                        "type": "string",
                        "description": "Session id from list_sessions.",
                    },
                    "lines": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_READ_LINES,
                        "description": "How many recent lines to read. Default 120.",
                    },
                },
                "required": ["session"],
                "additionalProperties": false,
            },
        },
        {
            "name": "device_identity",
            "description": DEVICE_IDENTITY_DESCRIPTION,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": {
                        "type": "string",
                        "description": "Session id from list_sessions.",
                    },
                },
                "required": ["session"],
                "additionalProperties": false,
            },
        },
        {
            "name": "run_command",
            "description": RUN_COMMAND_DESCRIPTION,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": {
                        "type": "string",
                        "description": "Session id from list_sessions.",
                    },
                    "command": {
                        "type": "string",
                        "description": "The exact command to type, without line breaks.",
                    },
                    "timeout_s": {
                        "type": "integer",
                        "minimum": MIN_COMMAND_TIMEOUT_S,
                        "maximum": MAX_COMMAND_TIMEOUT_S,
                        "description": "Seconds to wait for the command to finish. Default 20.",
                    },
                },
                "required": ["session", "command"],
                "additionalProperties": false,
            },
        },
    ])
}

async fn tools_call(surface: &McpSurface<'_>, id: Value, params: &Value) -> Value {
    let Some(params) = params.as_object() else {
        return error_response(id, -32602, "Invalid params.");
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error_response(id, -32602, "Invalid params.");
    };
    let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
    let arguments = if arguments.is_null() {
        json!({})
    } else {
        arguments
    };
    let outcome = match name {
        "list_sessions" => surface.list_sessions(),
        "read_terminal" => surface.read_terminal(&arguments),
        "device_identity" => surface.device_identity(&arguments),
        "run_command" => surface.run_command(&arguments).await,
        _ => return error_response(id, -32602, "Unknown tool."),
    };
    match outcome {
        Ok(text) => success_response(id, tool_result(text, false)),
        Err(message) => success_response(id, tool_result(message, true)),
    }
}

async fn process_message(surface: &McpSurface<'_>, message: &Value) -> Option<Value> {
    let Some(object) = message.as_object() else {
        return Some(error_response(Value::Null, -32600, "Invalid Request."));
    };
    let id = object.get("id").cloned();
    if id.is_none() {
        // Any message without an id is a notification and gets no response.
        return None;
    }
    let id = id.unwrap_or(Value::Null);
    let valid_version = object.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
    let method = object.get("method").and_then(Value::as_str);
    let (true, Some(method)) = (valid_version, method) else {
        return Some(error_response(id, -32600, "Invalid Request."));
    };
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    let response = match method {
        "initialize" => success_response(id, initialize_result(&params)),
        "ping" => success_response(id, json!({})),
        "tools/list" => success_response(id, json!({ "tools": tool_definitions() })),
        "tools/call" => tools_call(surface, id, &params).await,
        _ => error_response(id, -32601, "Method not found."),
    };
    Some(response)
}

/// Handle one HTTP body: a single JSON-RPC message or a batch. `None` means
/// there is nothing to return (notifications only) and the HTTP layer sends
/// an empty 202.
async fn handle_payload(surface: &McpSurface<'_>, body: &[u8]) -> Option<Value> {
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => return Some(error_response(Value::Null, -32700, "Parse error.")),
    };
    match parsed {
        Value::Array(items) => {
            let mut responses = Vec::new();
            for item in &items {
                if let Some(response) = process_message(surface, item).await {
                    responses.push(response);
                }
            }
            if responses.is_empty() {
                None
            } else {
                Some(Value::Array(responses))
            }
        }
        other => process_message(surface, &other).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::{SessionKind, Transcript};
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    // -- keyring token helpers -------------------------------------------

    fn delete_token() -> Result<(), String> {
        let entry = token_entry()?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(keyring_error(error)),
        }
    }

    fn set_token_for_test(token: &str) -> Result<(), String> {
        token_entry()?.set_password(token).map_err(keyring_error)
    }

    /// Removes any stored MCP token for the test and restores the previous one
    /// (if any) when the test ends.
    struct TokenGuard {
        previous: Option<String>,
    }

    impl TokenGuard {
        fn fresh() -> Self {
            let previous = read_token().ok();
            let _ = delete_token();
            Self { previous }
        }
    }

    impl Drop for TokenGuard {
        fn drop(&mut self) {
            let _ = delete_token();
            if let Some(previous) = &self.previous {
                let _ = set_token_for_test(previous);
            }
        }
    }

    fn write_raw_config(directory: &Path, text: &str) {
        fs::write(directory.join(CONFIG_FILE), text).unwrap();
    }

    // -- config and token tests ------------------------------------------

    #[test]
    fn config_defaults_when_the_file_is_missing() {
        let directory = tempfile::tempdir().unwrap();
        let config = read_config(directory.path()).unwrap();
        assert_eq!(
            config,
            McpConfig {
                version: 1,
                enabled: false,
                port: DEFAULT_PORT,
            }
        );
        assert_eq!(DEFAULT_PORT, 47125);
    }

    #[test]
    fn config_round_trips_through_a_private_json_file() {
        let directory = tempfile::tempdir().unwrap();
        let config = McpConfig {
            version: CONFIG_VERSION,
            enabled: true,
            port: 47126,
        };
        write_config(directory.path(), &config).unwrap();
        assert_eq!(read_config(directory.path()).unwrap(), config);

        let text = fs::read_to_string(directory.path().join(CONFIG_FILE)).unwrap();
        assert!(text.ends_with('\n'));
        let raw: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(raw["version"], 1);
        assert_eq!(raw["enabled"], true);
        assert_eq!(raw["port"], 47126);
        assert!(raw.get("token").is_none());
        assert!(!text.contains("Bearer"));
    }

    #[test]
    fn config_rejects_invalid_ports_and_malformed_files() {
        assert!(validate_port(1023).is_err());
        assert!(validate_port(0).is_err());
        assert!(validate_port(1024).is_ok());
        assert!(validate_port(65535).is_ok());

        let directory = tempfile::tempdir().unwrap();
        write_raw_config(
            directory.path(),
            r#"{"version":1,"enabled":true,"port":80}"#,
        );
        assert!(read_config(directory.path()).is_err());

        write_raw_config(directory.path(), "not json");
        assert!(read_config(directory.path()).is_err());

        write_raw_config(
            directory.path(),
            r#"{"version":2,"enabled":true,"port":47125}"#,
        );
        assert!(read_config(directory.path()).is_err());
    }

    #[test]
    fn generated_tokens_are_64_lowercase_hex_characters() {
        let first = generate_token();
        let second = generate_token();
        assert_eq!(first.len(), 64);
        assert_eq!(second.len(), 64);
        assert!(
            first
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
        assert!(
            second
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
        assert_ne!(first, second);
    }

    #[test]
    fn constant_time_compare_matches_only_identical_bytes() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-toker"));
        assert!(!constant_time_eq(b"secret-token", b"secret-token "));
        assert!(!constant_time_eq(b"", b"a"));
    }

    #[test]
    fn keyring_token_is_ensured_kept_and_regenerated() {
        let _keyring = crate::keyring_test_lock();
        let _token = TokenGuard::fresh();
        assert!(read_token().is_err());

        ensure_token().unwrap();
        let first = read_token().unwrap();
        assert_eq!(first.len(), 64);
        ensure_token().unwrap();
        assert_eq!(
            read_token().unwrap(),
            first,
            "ensure keeps an existing token"
        );

        regenerate_token().unwrap();
        let second = read_token().unwrap();
        assert_ne!(first, second, "regenerate replaces the token");
        assert_eq!(second.len(), 64);
    }

    // -- HTTP request head matrix ----------------------------------------

    const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn head(lines: &[&str]) -> String {
        lines.join("\r\n")
    }

    fn valid_head() -> Vec<&'static str> {
        vec![
            "POST /mcp HTTP/1.1",
            "Host: 127.0.0.1:47125",
            "Authorization: Bearer 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "Content-Length: 12",
            "Content-Type: application/json",
        ]
    }

    #[test]
    fn http_parser_accepts_a_valid_loopback_post() {
        let request = parse_request_head(&head(&valid_head()), 47125, TEST_TOKEN).unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/mcp");
        assert_eq!(request.content_length, 12);
    }

    #[test]
    fn http_parser_rejects_unauthorized_requests() {
        let mut missing = valid_head();
        missing.remove(2);
        assert_eq!(
            parse_request_head(&head(&missing), 47125, TEST_TOKEN)
                .unwrap_err()
                .status,
            401
        );

        let mut wrong = valid_head();
        wrong[2] = "Authorization: Bearer wrong-token";
        assert_eq!(
            parse_request_head(&head(&wrong), 47125, TEST_TOKEN)
                .unwrap_err()
                .status,
            401
        );

        let mut basic = valid_head();
        basic[2] = "Authorization: Basic abc";
        assert_eq!(
            parse_request_head(&head(&basic), 47125, TEST_TOKEN)
                .unwrap_err()
                .status,
            401
        );
    }

    #[test]
    fn http_parser_rejects_browser_origin_and_wrong_host() {
        let mut origin = valid_head();
        origin.push("Origin: http://evil.example");
        assert_eq!(
            parse_request_head(&head(&origin), 47125, TEST_TOKEN)
                .unwrap_err()
                .status,
            403
        );

        for host in [
            "Host: localhost:47125",
            "Host: 127.0.0.1:47126",
            "Host: 0.0.0.0:47125",
            "Host: 127.0.0.1",
        ] {
            let mut wrong = valid_head();
            wrong[1] = host;
            assert_eq!(
                parse_request_head(&head(&wrong), 47125, TEST_TOKEN)
                    .unwrap_err()
                    .status,
                400,
                "{host}"
            );
        }
        let mut missing = valid_head();
        missing.remove(1);
        assert_eq!(
            parse_request_head(&head(&missing), 47125, TEST_TOKEN)
                .unwrap_err()
                .status,
            400
        );
    }

    #[test]
    fn http_parser_enforces_path_and_method() {
        let mut wrong_path = valid_head();
        wrong_path[0] = "POST /other HTTP/1.1";
        let error = parse_request_head(&head(&wrong_path), 47125, TEST_TOKEN).unwrap_err();
        assert_eq!(error.status, 404);

        let mut wrong_method = valid_head();
        wrong_method[0] = "GET /mcp HTTP/1.1";
        let error = parse_request_head(&head(&wrong_method), 47125, TEST_TOKEN).unwrap_err();
        assert_eq!(error.status, 405);

        let mut malformed = valid_head();
        malformed[0] = "POST";
        assert_eq!(
            parse_request_head(&head(&malformed), 47125, TEST_TOKEN)
                .unwrap_err()
                .status,
            400
        );
    }

    #[test]
    fn http_parser_validates_content_length_and_rejects_chunked() {
        let oversized = format!("{}", MAX_BODY_BYTES + 1);
        let mut too_large = valid_head();
        too_large[3] = Box::leak(format!("Content-Length: {oversized}").into_boxed_str());
        let error = parse_request_head(&head(&too_large), 47125, TEST_TOKEN).unwrap_err();
        assert_eq!(error.status, 413);

        let mut missing = valid_head();
        missing.remove(3);
        assert_eq!(
            parse_request_head(&head(&missing), 47125, TEST_TOKEN)
                .unwrap_err()
                .status,
            400
        );

        for value in ["-1", "abc", "1.5"] {
            let mut invalid = valid_head();
            invalid[3] = Box::leak(format!("Content-Length: {value}").into_boxed_str());
            assert_eq!(
                parse_request_head(&head(&invalid), 47125, TEST_TOKEN)
                    .unwrap_err()
                    .status,
                400,
                "{value}"
            );
        }

        let mut chunked = valid_head();
        chunked.push("Transfer-Encoding: chunked");
        assert_eq!(
            parse_request_head(&head(&chunked), 47125, TEST_TOKEN)
                .unwrap_err()
                .status,
            400
        );

        let mut no_length_chunked = valid_head();
        no_length_chunked.remove(3);
        no_length_chunked.push("Transfer-Encoding: chunked");
        assert_eq!(
            parse_request_head(&head(&no_length_chunked), 47125, TEST_TOKEN)
                .unwrap_err()
                .status,
            400
        );

        let mut boundary = valid_head();
        boundary[3] = "Content-Length: 65536";
        assert_eq!(
            parse_request_head(&head(&boundary), 47125, TEST_TOKEN)
                .unwrap()
                .content_length,
            MAX_BODY_BYTES
        );
    }

    #[test]
    fn http_parser_accepts_case_insensitive_header_names_and_query_strings() {
        let head = [
            "POST /mcp?transport=http HTTP/1.1",
            "host: 127.0.0.1:47125",
            "authorization: Bearer 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "content-length: 0",
        ]
        .join("\r\n");
        let request = parse_request_head(&head, 47125, TEST_TOKEN).unwrap();
        assert_eq!(request.path, "/mcp");
        assert_eq!(request.content_length, 0);
    }

    #[test]
    fn http_response_always_carries_the_required_headers() {
        let bytes = response_bytes(200, JSON_CONTENT_TYPE, b"{}");
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Type: application/json; charset=utf-8\r\n"));
        assert!(text.contains("Content-Length: 2\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.contains("Cache-Control: no-store\r\n"));
        assert!(text.ends_with("\r\n\r\n{}"));
    }

    // -- client configuration snippets and client_target -----------------

    #[test]
    fn client_config_snippets_are_wrapped_and_scoped() {
        let http = client_config_snippet("http", 47125, "abc123").unwrap();
        let parsed: Value = serde_json::from_str(&http).unwrap();
        let entry = &parsed["mcpServers"]["sungrazer-ssh"];
        assert_eq!(entry["type"], "http");
        assert_eq!(entry["url"], "http://127.0.0.1:47125/mcp");
        assert_eq!(entry["headers"]["Authorization"], "Bearer abc123");
        assert_eq!(entry.as_object().unwrap().len(), 3);

        let stdio = client_config_snippet("stdio", 47125, "abc123").unwrap();
        let parsed: Value = serde_json::from_str(&stdio).unwrap();
        let entry = &parsed["mcpServers"]["sungrazer-ssh"];
        assert_eq!(entry["command"], "sungrazer-ssh");
        assert_eq!(entry["args"], json!(["--mcp"]));
        assert!(!stdio.contains("abc123"));
        assert!(!stdio.contains("Bearer"));

        assert_eq!(
            client_config_snippet("grpc", 47125, "abc123").unwrap_err(),
            "Choose the HTTP or stdio MCP client configuration."
        );
    }

    #[test]
    fn client_target_reports_disabled_and_missing_token() {
        let _keyring = crate::keyring_test_lock();
        let _token = TokenGuard::fresh();
        let directory = tempfile::tempdir().unwrap();

        let error = client_target(directory.path()).unwrap_err();
        assert_eq!(
            error,
            "The MCP server is not enabled in Sungrazer SSH. Enable it in Settings → MCP Server."
        );

        write_config(
            directory.path(),
            &McpConfig {
                version: CONFIG_VERSION,
                enabled: true,
                port: 47126,
            },
        )
        .unwrap();
        let error = client_target(directory.path()).unwrap_err();
        assert_eq!(
            error,
            "The MCP server token is missing. Re-enable it in Settings → MCP Server."
        );

        set_token_for_test("tok-123").unwrap();
        assert_eq!(
            client_target(directory.path()).unwrap(),
            (
                "http://127.0.0.1:47126/mcp".to_string(),
                "tok-123".to_string()
            )
        );
    }

    // -- fixture for tool and JSON-RPC tests -----------------------------

    #[derive(Default)]
    struct RecordingNotifier {
        requests: Mutex<Vec<McpPendingApproval>>,
        resolved: Mutex<Vec<Uuid>>,
    }

    impl ApprovalNotifier for RecordingNotifier {
        fn request(&self, pending: &McpPendingApproval) {
            self.requests.lock().unwrap().push(pending.clone());
        }

        fn resolved(&self, id: Uuid) {
            self.resolved.lock().unwrap().push(id);
        }
    }

    struct Fixture {
        _directory: tempfile::TempDir,
        sessions: Sessions,
        agent: AgentState,
        manager: McpManager,
    }

    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let agent = AgentState::new(directory.path().to_owned());
            let manager = McpManager::new(directory.path().to_owned());
            Self {
                _directory: directory,
                sessions: Sessions::default(),
                agent,
                manager,
            }
        }

        fn write_instructions(&self, markdown: &str) {
            self.agent.store().write_instructions(markdown).unwrap();
        }

        fn surface<'a>(&'a self, notifier: &'a RecordingNotifier) -> McpSurface<'a> {
            McpSurface {
                sessions: &self.sessions,
                agent: &self.agent,
                manager: &self.manager,
                notifier: Some(notifier),
            }
        }

        fn rpc(&self, message: Value) -> Option<Value> {
            let notifier = RecordingNotifier::default();
            let surface = self.surface(&notifier);
            let payload = message.to_string();
            tauri::async_runtime::block_on(handle_payload(&surface, payload.as_bytes()))
        }

        fn call_tool(&self, name: &str, arguments: Value) -> Value {
            let response = self
                .rpc(json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": arguments }
                }))
                .expect("a tools/call response");
            response["result"].clone()
        }

        fn session_transcript(&self, id: Uuid, kind: SessionKind, bytes: &[u8]) {
            let transcript = Arc::new(Mutex::new(Transcript::new()));
            {
                let mut transcript = transcript.lock().unwrap();
                transcript.push(bytes);
            }
            self.sessions.insert_for_test(id, kind, transcript);
        }
    }

    fn result_text(result: &Value) -> &str {
        result["content"][0]["text"].as_str().unwrap_or("")
    }

    fn is_error(result: &Value) -> bool {
        result["isError"].as_bool().unwrap()
    }

    struct EchoWriter {
        transcript: Arc<Mutex<Transcript>>,
        received: Arc<Mutex<Vec<u8>>>,
        response: Vec<u8>,
    }

    impl Write for EchoWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.received.lock().unwrap().extend_from_slice(buf);
            let mut transcript = self.transcript.lock().unwrap();
            transcript.push(buf);
            transcript.push(&self.response);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn insert_echo_session(fixture: &Fixture) -> (Uuid, Arc<Mutex<Vec<u8>>>) {
        let id = Uuid::new_v4();
        let transcript = Arc::new(Mutex::new(Transcript::new()));
        let received = Arc::new(Mutex::new(Vec::new()));
        let writer = EchoWriter {
            transcript: transcript.clone(),
            received: received.clone(),
            response: b"\r\nlab-switch# ".to_vec(),
        };
        fixture.sessions.insert_for_test_with_writer(
            id,
            SessionKind::Ssh,
            transcript,
            Arc::new(Mutex::new(Box::new(writer))),
        );
        (id, received)
    }

    const CONFIRM_POLICY: &str = "\
---
version: 1
autonomy: confirm
tools: [read_terminal, run_command]
commands:
  allow:
    - \"show *\"
  ask:
    - \"set *\"
  deny:
    - \"commit *\"
    - \"commit\"
---
Test policy body.
";

    // -- JSON-RPC protocol tests -----------------------------------------

    #[test]
    fn initialize_handshake_negotiates_supported_versions() {
        let fixture = Fixture::new();
        for version in ["2024-11-05", "2025-03-26", "2025-06-18"] {
            let response = fixture
                .rpc(json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "initialize",
                    "params": { "protocolVersion": version, "capabilities": {}, "clientInfo": { "name": "test" } }
                }))
                .unwrap();
            assert_eq!(response["id"], 7);
            assert_eq!(response["result"]["protocolVersion"], version);
            assert_eq!(response["result"]["capabilities"], json!({ "tools": {} }));
            assert_eq!(response["result"]["serverInfo"]["name"], "sungrazer-ssh");
            assert_eq!(
                response["result"]["serverInfo"]["version"],
                env!("CARGO_PKG_VERSION")
            );
        }
        let fallback = fixture
            .rpc(json!({
                "jsonrpc": "2.0",
                "id": "a",
                "method": "initialize",
                "params": { "protocolVersion": "1999-01-01" }
            }))
            .unwrap();
        assert_eq!(fallback["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(fallback["id"], "a");
    }

    #[test]
    fn ping_and_notifications_are_handled() {
        let fixture = Fixture::new();
        let ping = fixture
            .rpc(json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
            .unwrap();
        assert_eq!(ping["result"], json!({}));
        assert_eq!(ping["id"], 2);

        assert!(
            fixture
                .rpc(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
                .is_none()
        );
        assert!(
            fixture
                .rpc(json!({ "jsonrpc": "2.0", "method": "ping" }))
                .is_none()
        );
    }

    #[test]
    fn tools_list_exposes_four_schemas() {
        let fixture = Fixture::new();
        let response = fixture
            .rpc(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
            .unwrap();
        let tools = response["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 4);
        let names: Vec<&str> = tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                "list_sessions",
                "read_terminal",
                "device_identity",
                "run_command"
            ]
        );
        for tool in tools {
            assert!(!tool["description"].as_str().unwrap().is_empty());
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        }
        let read = &tools[1]["inputSchema"];
        assert_eq!(read["required"], json!(["session"]));
        assert_eq!(read["properties"]["lines"]["minimum"], 1);
        assert_eq!(read["properties"]["lines"]["maximum"], 400);
        let run = &tools[3]["inputSchema"];
        assert_eq!(run["required"], json!(["session", "command"]));
        assert_eq!(run["properties"]["timeout_s"]["minimum"], 5);
        assert_eq!(run["properties"]["timeout_s"]["maximum"], 120);
        assert!(
            tools[0]["description"]
                .as_str()
                .unwrap()
                .contains("List the SSH sessions")
        );
        assert!(
            tools[3]["description"]
                .as_str()
                .unwrap()
                .contains("agent.md policy")
        );
    }

    #[test]
    fn protocol_errors_map_to_json_rpc_codes() {
        let fixture = Fixture::new();
        let unknown_method = fixture
            .rpc(json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/list" }))
            .unwrap();
        assert_eq!(unknown_method["error"]["code"], -32601);
        assert_eq!(unknown_method["id"], 4);

        let unknown_tool = fixture
            .rpc(json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "delete_everything", "arguments": {} }
            }))
            .unwrap();
        assert_eq!(unknown_tool["error"]["code"], -32602);

        let invalid_request = fixture
            .rpc(json!({ "jsonrpc": "2.0", "id": 6, "method": 12 }))
            .unwrap();
        assert_eq!(invalid_request["error"]["code"], -32600);
        assert_eq!(invalid_request["id"], 6);

        let not_object = fixture.rpc(json!([1, 2])).unwrap();
        // An array is a batch; its non-object items each get -32600.
        assert_eq!(not_object[0]["error"]["code"], -32600);
        assert_eq!(not_object[0]["id"], Value::Null);

        let notifier = RecordingNotifier::default();
        let surface = fixture.surface(&notifier);
        let parse_error =
            tauri::async_runtime::block_on(handle_payload(&surface, b"{not json")).unwrap();
        assert_eq!(parse_error["error"]["code"], -32700);
        assert_eq!(parse_error["id"], Value::Null);
    }

    #[test]
    fn batch_requests_drop_notifications_and_empty_batches_are_null() {
        let fixture = Fixture::new();
        let batch = fixture
            .rpc(json!([
                { "jsonrpc": "2.0", "id": 1, "method": "ping" },
                { "jsonrpc": "2.0", "method": "notifications/initialized" },
                { "jsonrpc": "2.0", "id": 2, "method": "tools/list" }
            ]))
            .unwrap();
        let responses = batch.as_array().unwrap();
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[1]["id"], 2);

        assert!(
            fixture
                .rpc(json!([{ "jsonrpc": "2.0", "method": "notifications/initialized" }]))
                .is_none()
        );
        assert!(fixture.rpc(json!([])).is_none());
    }

    // -- tool tests ------------------------------------------------------

    #[test]
    fn list_sessions_reports_only_ssh_sessions() {
        let fixture = Fixture::new();
        let empty = fixture.call_tool("list_sessions", json!({}));
        assert!(!is_error(&empty));
        assert_eq!(result_text(&empty), "No SSH sessions are open.");

        let ssh = Uuid::new_v4();
        fixture.session_transcript(ssh, SessionKind::Ssh, b"");
        fixture.session_transcript(Uuid::new_v4(), SessionKind::Sftp, b"");
        fixture.session_transcript(Uuid::new_v4(), SessionKind::Telnet, b"");

        let result = fixture.call_tool("list_sessions", json!({}));
        assert!(!is_error(&result));
        let parsed: Value = serde_json::from_str(result_text(&result)).unwrap();
        let list = parsed.as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["id"], ssh.to_string());
        assert_eq!(list[0]["name"], "test");
        assert_eq!(
            list[0]["identity"],
            json!({ "platform": null, "version": null, "confidence": null, "method": null })
        );
    }

    #[test]
    fn read_terminal_returns_transcript_text_and_honors_lines() {
        let fixture = Fixture::new();
        let session = Uuid::new_v4();
        fixture.session_transcript(session, SessionKind::Ssh, b"one\r\ntwo\r\nthree\r\n");

        let result = fixture.call_tool("read_terminal", json!({ "session": session.to_string() }));
        assert!(!is_error(&result));
        assert_eq!(result_text(&result), "one\ntwo\nthree");

        let truncated = fixture.call_tool(
            "read_terminal",
            json!({ "session": session.to_string(), "lines": 2 }),
        );
        assert!(!is_error(&truncated));
        assert_eq!(
            result_text(&truncated),
            "[earlier terminal output truncated]\ntwo\nthree"
        );

        for arguments in [
            json!({ "session": "not-a-uuid" }),
            json!({}),
            json!({ "session": 5 }),
        ] {
            let result = fixture.call_tool("read_terminal", arguments);
            assert!(is_error(&result));
            assert_eq!(result_text(&result), "Invalid session id.");
        }

        let zero_lines = fixture.call_tool(
            "read_terminal",
            json!({ "session": session.to_string(), "lines": 0 }),
        );
        assert!(is_error(&zero_lines));
        assert!(result_text(&zero_lines).starts_with("Invalid read_terminal arguments:"));

        let ended = fixture.call_tool(
            "read_terminal",
            json!({ "session": Uuid::new_v4().to_string() }),
        );
        assert!(is_error(&ended));
        assert_eq!(result_text(&ended), "This session has ended.");

        let non_ssh = Uuid::new_v4();
        fixture.session_transcript(non_ssh, SessionKind::Local, b"local");
        let blocked = fixture.call_tool("read_terminal", json!({ "session": non_ssh.to_string() }));
        assert!(is_error(&blocked));
        assert_eq!(
            result_text(&blocked),
            "The AI agent can only attach to an SSH session."
        );

        let result = fixture.call_tool(
            "read_terminal",
            json!({ "session": session.to_string(), "bogus": true }),
        );
        assert!(is_error(&result));
        assert!(result_text(&result).starts_with("Invalid read_terminal arguments:"));
    }

    #[test]
    fn device_identity_returns_pretty_json_with_nulls_when_unknown() {
        let fixture = Fixture::new();
        let session = Uuid::new_v4();
        fixture.session_transcript(session, SessionKind::Ssh, b"router#");

        let result =
            fixture.call_tool("device_identity", json!({ "session": session.to_string() }));
        assert!(!is_error(&result));
        let parsed: Value = serde_json::from_str(result_text(&result)).unwrap();
        assert_eq!(
            parsed,
            json!({ "platform": null, "version": null, "confidence": null, "method": null })
        );
        assert!(result_text(&result).contains('\n'), "pretty printed");

        let invalid = fixture.call_tool("device_identity", json!({ "session": "nope" }));
        assert!(is_error(&invalid));
        assert_eq!(result_text(&invalid), "Invalid session id.");

        let non_ssh = Uuid::new_v4();
        fixture.session_transcript(non_ssh, SessionKind::Raw, b"");
        let blocked =
            fixture.call_tool("device_identity", json!({ "session": non_ssh.to_string() }));
        assert!(is_error(&blocked));
        assert_eq!(
            result_text(&blocked),
            "The AI agent can only attach to an SSH session."
        );
    }

    fn run_arguments(session: Uuid, command: &str) -> Value {
        json!({ "session": session.to_string(), "command": command })
    }

    #[test]
    fn run_command_gates_refuse_before_touching_the_session() {
        // Missing agent.md.
        let fixture = Fixture::new();
        let (session, received) = insert_echo_session(&fixture);
        let result = fixture.call_tool("run_command", run_arguments(session, "show version"));
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "Create the agent instructions file in Settings → AI Agent."
        );

        // Pending synced policy.
        fixture.write_instructions(CONFIRM_POLICY);
        fs::write(fixture.agent.store().pending_policy_path(), CONFIRM_POLICY).unwrap();
        let result = fixture.call_tool("run_command", run_arguments(session, "show version"));
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "A synced agent.md policy change is waiting for review in Settings → AI Agent."
        );
        fs::remove_file(fixture.agent.store().pending_policy_path()).unwrap();

        // Tool not enabled.
        fixture.write_instructions(
            "---\nversion: 1\nautonomy: confirm\ntools: [read_terminal]\n---\nBody.\n",
        );
        let result = fixture.call_tool("run_command", run_arguments(session, "show version"));
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "Blocked by policy: the run_command tool is not enabled in agent.md."
        );

        // Deny list refusal in confirm mode.
        fixture.write_instructions(CONFIRM_POLICY);
        let result = fixture.call_tool("run_command", run_arguments(session, "commit memory"));
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "The command matches a deny rule in the agent policy."
        );

        // Read-only unmatched refusal.
        fixture.write_instructions(
            "---\nversion: 1\nautonomy: read-only\ntools: [run_command]\ncommands:\n  allow:\n    - \"show *\"\n---\nBody.\n",
        );
        let result = fixture.call_tool("run_command", run_arguments(session, "ls"));
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "The command does not match any rule in the agent policy."
        );

        assert!(
            received.lock().unwrap().is_empty(),
            "refused commands never reach the terminal"
        );
    }

    #[test]
    fn run_command_validates_arguments() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONFIRM_POLICY);
        let (session, received) = insert_echo_session(&fixture);

        let cases = [
            (
                json!({ "session": session.to_string() }),
                "command is required",
            ),
            (
                json!({ "session": session.to_string(), "command": "   " }),
                "command must not be empty",
            ),
            (
                json!({ "session": session.to_string(), "command": "show\nversion" }),
                "command must not contain control characters",
            ),
            (
                json!({ "session": session.to_string(), "command": "show version", "timeout_s": 4 }),
                "timeout_s must be between 5 and 120",
            ),
            (
                json!({ "session": session.to_string(), "command": "show version", "timeout_s": "x" }),
                "timeout_s must be an integer",
            ),
            (
                json!({ "session": session.to_string(), "command": "show version", "extra": 1 }),
                "unknown argument \"extra\"",
            ),
            (
                json!({ "session": "bad", "command": "show version" }),
                "session must be a valid session id",
            ),
            (
                json!({ "session": session.to_string(), "command": format!("show {}", "x".repeat(5000)) }),
                "command must be at most 4096 bytes",
            ),
        ];
        for (arguments, expected) in cases {
            let result = fixture.call_tool("run_command", arguments);
            assert!(is_error(&result), "{expected}");
            let text = result_text(&result);
            assert!(
                text.starts_with("Invalid run_command arguments: "),
                "{text}"
            );
            assert!(text.contains(expected), "{text} did not contain {expected}");
        }
        assert!(
            received.lock().unwrap().is_empty(),
            "invalid args never execute"
        );
    }

    // -- approval flow ---------------------------------------------------

    struct ApprovalDrive<'a> {
        future: Pin<Box<dyn Future<Output = Option<Value>> + 'a>>,
        fixture: &'a Fixture,
        notifier: &'a RecordingNotifier,
        decision: ApprovalDecision,
        acted: bool,
    }

    impl Future for ApprovalDrive<'_> {
        type Output = Option<Value>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            if !this.acted
                && let Some(pending) = this.fixture.manager.first_pending()
            {
                resolve_pending_approval(
                    &this.fixture.manager,
                    &this.fixture.agent,
                    this.notifier,
                    pending.id,
                    this.decision,
                )
                .unwrap();
                this.acted = true;
            }
            this.future.as_mut().poll(cx)
        }
    }

    fn call_with_approval(
        fixture: &Fixture,
        arguments: Value,
        decision: ApprovalDecision,
    ) -> (Value, RecordingNotifier) {
        let notifier = RecordingNotifier::default();
        let surface = fixture.surface(&notifier);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "run_command", "arguments": arguments }
        })
        .to_string();
        let future: Pin<Box<dyn Future<Output = Option<Value>> + '_>> =
            Box::pin(handle_payload(&surface, payload.as_bytes()));
        let drive = ApprovalDrive {
            future,
            fixture,
            notifier: &notifier,
            decision,
            acted: false,
        };
        let response = tauri::async_runtime::block_on(drive).expect("a tools/call response");
        (response["result"].clone(), notifier)
    }

    #[test]
    fn approval_deny_returns_error_and_never_executes() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONFIRM_POLICY);
        let (session, received) = insert_echo_session(&fixture);

        let (result, notifier) = call_with_approval(
            &fixture,
            run_arguments(session, "set hostname lab"),
            ApprovalDecision::Deny,
        );
        assert!(is_error(&result));
        assert_eq!(result_text(&result), "The operator denied this command.");
        assert!(
            received.lock().unwrap().is_empty(),
            "denied command never ran"
        );
        assert!(fixture.manager.pending_approvals().unwrap().is_empty());

        let requests = notifier.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].command, "set hostname lab");
        assert_eq!(requests[0].session, session);
        assert_eq!(requests[0].session_name, "test");
        assert_eq!(notifier.resolved.lock().unwrap().len(), 1);
    }

    #[test]
    fn approval_run_once_executes_without_remembering() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONFIRM_POLICY);
        let (session, received) = insert_echo_session(&fixture);

        let (result, notifier) = call_with_approval(
            &fixture,
            run_arguments(session, "  set   hostname  lab  "),
            ApprovalDecision::RunOnce,
        );
        assert!(!is_error(&result), "{}", result_text(&result));
        assert!(result_text(&result).contains("lab-switch#"));
        assert_eq!(&*received.lock().unwrap(), b"set   hostname  lab\r");
        assert!(!fixture.agent.allowance_matches(session, "set hostname lab"));
        assert_eq!(
            notifier.requests.lock().unwrap()[0].command,
            "set   hostname  lab"
        );
        assert_eq!(notifier.resolved.lock().unwrap().len(), 1);
        assert!(fixture.manager.pending_approvals().unwrap().is_empty());
    }

    #[test]
    fn approval_allow_for_15_min_remembers_the_normalized_command() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONFIRM_POLICY);
        let (session, received) = insert_echo_session(&fixture);

        let (result, _notifier) = call_with_approval(
            &fixture,
            run_arguments(session, "  set   hostname  lab  "),
            ApprovalDecision::AllowFor15Min,
        );
        assert!(!is_error(&result), "{}", result_text(&result));
        assert!(!received.lock().unwrap().is_empty());
        assert!(fixture.agent.allowance_matches_context(
            session,
            "set hostname lab",
            ApprovalSurface::Mcp,
            None,
            None
        ));
        assert!(
            !fixture.agent.allowance_matches(session, "set hostname lab"),
            "an MCP grant is not reused by the in-app agent"
        );
        assert!(
            !fixture.agent.allowance_matches_context(
                session,
                "set   hostname  lab",
                ApprovalSurface::Mcp,
                None,
                None
            )
        );
        assert!(fixture.manager.pending_approvals().unwrap().is_empty());
    }

    #[test]
    fn resolving_an_unknown_approval_is_rejected() {
        let fixture = Fixture::new();
        let notifier = RecordingNotifier::default();
        let error = resolve_pending_approval(
            &fixture.manager,
            &fixture.agent,
            &notifier,
            Uuid::new_v4(),
            ApprovalDecision::RunOnce,
        )
        .unwrap_err();
        assert_eq!(error, "This approval request is no longer waiting.");
        assert!(notifier.resolved.lock().unwrap().is_empty());
    }

    #[test]
    fn insert_approval_rejects_duplicates_and_approve_request_delivers() {
        let fixture = Fixture::new();
        let request_id = Uuid::new_v4();
        let (sender, receiver) = oneshot::channel();
        fixture.agent.insert_approval(request_id, sender).unwrap();

        let (duplicate, _) = oneshot::channel();
        assert_eq!(
            fixture
                .agent
                .insert_approval(request_id, duplicate)
                .unwrap_err(),
            "This approval request is already waiting."
        );

        fixture
            .agent
            .approve_request(request_id, ApprovalDecision::AllowForSession)
            .unwrap();
        let decision = tauri::async_runtime::block_on(receiver).unwrap();
        assert_eq!(decision, ApprovalDecision::AllowForSession);
        assert_eq!(
            fixture
                .agent
                .approve_request(request_id, ApprovalDecision::Deny)
                .unwrap_err(),
            "This approval request is no longer waiting."
        );
    }

    #[test]
    fn dropping_a_cancelled_request_clears_its_pending_approval() {
        tauri::async_runtime::block_on(async {
            let fixture = Fixture::new();
            fixture.write_instructions(CONFIRM_POLICY);
            let (session, _received) = insert_echo_session(&fixture);
            let notifier = RecordingNotifier::default();
            let surface = fixture.surface(&notifier);
            let payload = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "run_command", "arguments": run_arguments(session, "set hostname lab") }
            })
            .to_string();

            struct NoopWake;
            impl std::task::Wake for NoopWake {
                fn wake(self: Arc<Self>) {}
            }
            let waker = std::task::Waker::from(Arc::new(NoopWake));
            let mut cx = Context::from_waker(&waker);
            let mut future: Pin<Box<dyn Future<Output = Option<Value>> + '_>> =
                Box::pin(handle_payload(&surface, payload.as_bytes()));
            assert!(
                future.as_mut().poll(&mut cx).is_pending(),
                "the request must stop at the approval wait"
            );
            let pending = fixture
                .manager
                .first_pending()
                .expect("a pending approval card must exist while waiting");
            assert_eq!(fixture.manager.pending_approvals().unwrap().len(), 1);

            // Simulate the connection task being cancelled while awaiting approval.
            drop(future);
            assert!(fixture.manager.pending_approvals().unwrap().is_empty());
            assert_eq!(
                fixture
                    .agent
                    .approve_request(pending.id, ApprovalDecision::RunOnce)
                    .unwrap_err(),
                "This approval request is no longer waiting."
            );
            assert_eq!(&*notifier.resolved.lock().unwrap(), &vec![pending.id]);
        });
    }

    #[test]
    fn slow_approval_survives_the_request_read_timeout() {
        let _keyring = crate::keyring_test_lock();
        let _token = TokenGuard::fresh();
        set_token_for_test(TEST_TOKEN).unwrap();
        let fixture = Arc::new(Fixture::new());
        fixture.write_instructions(CONFIRM_POLICY);
        let (session, _received) = insert_echo_session(&fixture);
        let notifier = Arc::new(RecordingNotifier::default());
        let surface = McpSurface {
            sessions: &fixture.sessions,
            agent: &fixture.agent,
            manager: &fixture.manager,
            notifier: Some(&*notifier),
        };
        let resolver_fixture = fixture.clone();
        let resolver_notifier = notifier.clone();
        let resolver = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                if let Some(pending) = resolver_fixture.manager.first_pending() {
                    // Delay far longer than the request read timeout, then
                    // approve as the operator would.
                    std::thread::sleep(Duration::from_millis(300));
                    resolve_pending_approval(
                        &resolver_fixture.manager,
                        &resolver_fixture.agent,
                        &*resolver_notifier,
                        pending.id,
                        ApprovalDecision::RunOnce,
                    )
                    .unwrap();
                    return;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "approval was never requested"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let response = tauri::async_runtime::block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            let payload = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "run_command", "arguments": run_arguments(session, "set hostname lab") }
            })
            .to_string();
            let request = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {TEST_TOKEN}\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{payload}",
                payload.len()
            );
            client.write_all(request.as_bytes()).await.unwrap();
            serve_connection(&mut server, port, &surface, Duration::from_millis(50)).await;
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            String::from_utf8(response).unwrap()
        });
        resolver.join().unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("lab-switch#"), "{response}");
    }
}
