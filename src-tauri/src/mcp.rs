//! Optional loopback MCP server exposing the agent's terminal tools to an
//! external MCP client, plus the stdio bridge target used by `--mcp`.
//!
//! The server listens on 127.0.0.1 only, authenticates every request with a
//! bearer token kept in the OS credential store, and enforces the `agent.md`
//! policy in Rust: commands that ask for approval surface as Tauri events and
//! wait for the operator, and commands that are refused never reach the
//! terminal.

use crate::agent::{
    AgentState, ApprovalDecision, ApprovalExplanation, ApprovalSurface, DeviceIdentityView,
    MCP_APPROVAL_CHOICES, PendingApprovalEntry, explain_ask, gate, now_ms,
    render_command_reading_with_limit, render_terminal_reading_with_limit, tool_preview,
};
use crate::agent_audit::{AuditEvent, AuditOutcome, AuditSource, AuditTarget, AuditTool};
use crate::agent_policy::{
    AgentPolicy, AgentTool, CommandVerdict, Permission, Verdict, normalize_command,
};
use crate::agent_scope::{
    ConnectionAccess, ScopeGate, ScopeSurface, StateScope, decision_reason,
};
use crate::diagnostics;
use crate::mcp_clients::{McpClient, McpClientPermissions, McpClientsStore};
use crate::profiles::SavedSshDevice;
use crate::ssh::Sessions;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    future::Future,
    io::{self, Write},
    path::{Path, PathBuf},
    pin::Pin,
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
const LIST_DEVICES_DESCRIPTION: &str = "List saved SSH devices this MCP client is authorized to manage. Devices must also have a local folder or device grant in the agent policy.";
const OPEN_SESSION_DESCRIPTION: &str = "Ask the operator to approve opening a new SSH session to an authorized saved device. Returns the new session id only after the connection is authenticated.";
const CLOSE_SESSION_DESCRIPTION: &str = "Close an open SSH session that this MCP client opened.";
const RECONNECT_SESSION_DESCRIPTION: &str = "Ask the operator to approve replacing a live session this MCP client opened with a fresh connection to the same saved device.";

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

/// Whether the legacy keyring token is available for the default client.
pub(crate) fn legacy_token_present() -> bool {
    read_token().is_ok()
}

/// Cancel every pending MCP approval requested by a revoked or changed client.
pub(crate) fn cancel_client_pending(app: &AppHandle, client_id: Uuid) {
    let manager = app.state::<McpManager>();
    for pending in manager.take_pending_for_client(client_id) {
        let _ = app.emit("mcp-approval-resolved", json!({ "id": pending.id }));
    }
}

/// Replace the token with a fresh one; existing clients must update their
/// configuration.
fn regenerate_token() -> Result<(), String> {
    let entry = token_entry()?;
    entry.set_password(&generate_token()).map_err(keyring_error)
}

/// Compare two byte strings without short-circuiting on content or length.
#[cfg(test)]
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

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    /// Remove pending approvals requested by one MCP client (revocation or
    /// permission change). The waiting request then observes a denial.
    pub(crate) fn take_pending_for_client(&self, client_id: Uuid) -> Vec<McpPendingApproval> {
        match self.pending.lock() {
            Ok(mut pending) => {
                let ids: Vec<Uuid> = pending
                    .iter()
                    .filter(|(_, item)| item.client_id == client_id)
                    .map(|(id, _)| *id)
                    .collect();
                ids.into_iter()
                    .filter_map(|id| pending.remove(&id))
                    .collect()
            }
            Err(_) => Vec::new(),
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
    /// Authenticated MCP client that requested this command.
    pub(crate) client_id: Uuid,
    pub(crate) client_name: String,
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

/// Parse and authorize the request head, identifying the MCP client from its
/// bearer token. Pure apart from the supplied authenticator, so the full
/// validation matrix is unit-testable.
fn parse_request_head_authenticated(
    head: &str,
    port: u16,
    authenticate: impl FnOnce(&str) -> Result<Option<McpClient>, String>,
) -> Result<(RequestHead, McpClient), HttpError> {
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
    let Some(candidate) = headers
        .get("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return Err(HttpError::new(401, "Unauthorized."));
    };
    let client = match authenticate(candidate) {
        Ok(Some(client)) => client,
        Ok(None) => return Err(HttpError::new(401, "Unauthorized.")),
        Err(_) => {
            return Err(HttpError::new(
                500,
                "The MCP client configuration could not be read.",
            ));
        }
    };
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
    Ok((
        RequestHead {
            method: method.to_string(),
            path: path.to_string(),
            content_length,
        },
        client,
    ))
}

/// Single-token compatibility wrapper used by the HTTP parser tests.
#[cfg(test)]
fn parse_request_head(head: &str, port: u16, token: &str) -> Result<RequestHead, HttpError> {
    parse_request_head_authenticated(head, port, |candidate| {
        Ok(constant_time_eq(candidate.as_bytes(), token.as_bytes()).then(McpClient::legacy))
    })
    .map(|(head, _)| head)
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
    let connections = TauriConnections { app: app.clone() };
    let scope = StateScope {
        state: agent.inner(),
        sessions: sessions.inner(),
    };
    let surface = McpSurface {
        sessions: sessions.inner(),
        agent: agent.inner(),
        manager: manager.inner(),
        notifier: Some(&notifier),
        client: McpClient::legacy(),
        scope: Some(&scope),
        connections: Some(&connections),
    };
    serve_connection(&mut stream, port, &surface, REQUEST_TIMEOUT).await;
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Read and validate one HTTP request from `stream`. Returns `None` after
/// writing an error response (or on a closed connection).
async fn read_http_request(
    stream: &mut TcpStream,
    port: u16,
    clients: &McpClientsStore,
) -> Option<(Vec<u8>, McpClient)> {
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
    let legacy_token = read_token().ok();
    let (request, client) = match parse_request_head_authenticated(head_text, port, |candidate| {
        clients.authenticate(candidate, legacy_token.as_deref())
    }) {
        Ok(parsed) => parsed,
        Err(error) => {
            write_error_response(stream, error.status, error.message).await;
            return None;
        }
    };
    drop(legacy_token);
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
    Some((body, client))
}

/// Read one request under the short read timeout. The timeout deliberately
/// covers only receiving the headers and body; handling a `tools/call` may
/// wait for operator approval and command execution far longer than this.
async fn read_http_request_with_timeout(
    stream: &mut TcpStream,
    port: u16,
    clients: &McpClientsStore,
    request_timeout: Duration,
) -> Option<(Vec<u8>, McpClient)> {
    match tokio::time::timeout(request_timeout, read_http_request(stream, port, clients)).await {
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
    let clients = McpClientsStore::new(surface.manager.directory().to_owned());
    let Some((body, client)) =
        read_http_request_with_timeout(stream, port, &clients, request_timeout).await
    else {
        return;
    };
    let surface = surface.with_client(client);
    match handle_payload(&surface, &body).await {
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

/// Visible, operator-approved connection lifecycle owned by the desktop app.
/// `open` returns only after the new SSH session is authenticated and visible.
trait ConnectionBridge: Send + Sync {
    fn open<'a>(
        &'a self,
        device: Uuid,
        owner: &'a str,
        cap: usize,
        replacing: Option<Uuid>,
        expected: &'a SavedSshDevice,
    ) -> Pin<Box<dyn Future<Output = Result<Uuid, String>> + Send + 'a>>;
    fn close(&self, session: Uuid, owner: &str) -> Result<(), String>;
    fn owned_device(&self, session: Uuid, owner: &str) -> Option<Uuid>;
    fn visible_to(&self, session: Uuid, owner: &str) -> bool;
}

/// Production bridge to the desktop connection lifecycle in
/// `crate::agent_connection`.
struct TauriConnections {
    app: AppHandle,
}

impl ConnectionBridge for TauriConnections {
    fn open<'a>(
        &'a self,
        device: Uuid,
        owner: &'a str,
        cap: usize,
        replacing: Option<Uuid>,
        expected: &'a SavedSshDevice,
    ) -> Pin<Box<dyn Future<Output = Result<Uuid, String>> + Send + 'a>> {
        let app = self.app.clone();
        let owner = owner.to_owned();
        let expected = expected.clone();
        Box::pin(async move {
            crate::agent_connection::open(&app, device, &owner, cap, replacing, &expected).await
        })
    }

    fn close(&self, session: Uuid, owner: &str) -> Result<(), String> {
        crate::agent_connection::close(&self.app, session, owner)
    }

    fn owned_device(&self, session: Uuid, owner: &str) -> Option<Uuid> {
        crate::agent_connection::owned_device(session, owner)
    }

    fn visible_to(&self, session: Uuid, owner: &str) -> bool {
        crate::agent_connection::visible_to(session, owner)
    }
}

/// Access to the host application's sessions, agent state and approval UI.
/// Borrowed so unit tests can build one without a Tauri runtime.
#[derive(Clone)]
struct McpSurface<'a> {
    sessions: &'a Sessions,
    agent: &'a AgentState,
    manager: &'a McpManager,
    notifier: Option<&'a dyn ApprovalNotifier>,
    /// Authenticated MCP client for this request.
    client: McpClient,
    /// Additional restrictive scope checks; `None` in unit fixtures that only
    /// exercise transport or protocol parsing.
    scope: Option<&'a dyn ScopeGate>,
    /// Desktop connection lifecycle bridge; `None` in unit fixtures without
    /// an application window.
    connections: Option<&'a dyn ConnectionBridge>,
}

impl<'a> McpSurface<'a> {
    fn with_client(&self, client: McpClient) -> McpSurface<'a> {
        McpSurface {
            sessions: self.sessions,
            agent: self.agent,
            manager: self.manager,
            notifier: self.notifier,
            client,
            scope: self.scope,
            connections: self.connections,
        }
    }

    fn ensure_client_active(&self) -> Result<(), String> {
        let store = McpClientsStore::new(self.manager.directory().to_owned());
        let legacy = read_token().ok();
        if store
            .is_active(&self.client, legacy.as_deref())
            .map_err(|_| "The MCP client configuration could not be read.".to_string())?
        {
            Ok(())
        } else {
            Err(
                "This MCP client has been revoked or changed. Reconnect with its current token."
                    .into(),
            )
        }
    }

    fn owner(&self) -> String {
        self.client.id.hyphenated().to_string()
    }

    fn ensure_shared(&self, session: Uuid) -> Result<(), String> {
        // Keep the transport-level SSH check first so non-SSH sessions report
        // the same error as before sharing was introduced.
        self.sessions.agent_attach_check(session)?;
        let share = self.sessions.agent_share(session)?;
        if !share.mcp {
            return Err("This session is not shared with MCP.".into());
        }
        if let Some(connections) = self.connections
            && !connections.visible_to(session, &self.owner())
        {
            return Err("This session is not shared with this MCP client.".into());
        }
        Ok(())
    }

    /// Record one MCP decision in the local audit history. `client` is always
    /// the authenticated client's pseudonym; no names or arguments are stored.
    fn audit_codes(
        &self,
        policy: Option<&AgentPolicy>,
        tool: AuditTool,
        outcome: AuditOutcome,
        source: AuditSource,
        category: &str,
        codes: &[&str],
        session: Option<Uuid>,
    ) {
        crate::agent_audit::record(
            self.agent.store().directory(),
            policy,
            &AuditEvent {
                target: AuditTarget::Mcp,
                tool,
                outcome,
                source,
                category,
                codes,
                session,
                client: Some(self.client.id),
            },
        );
    }

    /// Record a policy decision using only its stable reason codes.
    fn audit_decision(
        &self,
        policy: Option<&AgentPolicy>,
        tool: AuditTool,
        outcome: AuditOutcome,
        source: AuditSource,
        decision: &crate::agent_policy::Decision,
        session: Option<Uuid>,
    ) {
        let category = crate::agent_audit::decision_category(decision);
        let codes: Vec<&str> = decision.reasons.iter().map(|reason| reason.code).collect();
        self.audit_codes(policy, tool, outcome, source, &category, &codes, session);
    }

    /// Access gate for the authenticated client and explicit sharing. Denials
    /// are recorded when the effective policy allows auditing.
    fn access_check(&self, tool: AuditTool, session: Option<Uuid>) -> Result<(), String> {
        if let Err(message) = self.ensure_client_active() {
            let policy = self.load_policy(false).ok().flatten();
            self.audit_codes(
                policy.as_ref(),
                tool,
                AuditOutcome::Denied,
                AuditSource::Access,
                "client_revoked",
                &["client_revoked"],
                session,
            );
            return Err(message);
        }
        if let Some(session) = session {
            if let Err(message) = self.ensure_shared(session) {
                let policy = self.load_policy(false).ok().flatten();
                self.audit_codes(
                    policy.as_ref(),
                    tool,
                    AuditOutcome::Denied,
                    AuditSource::Access,
                    "session_not_shared",
                    &["session_not_shared"],
                    Some(session),
                );
                return Err(message);
            }
        }
        Ok(())
    }

    /// Version 2 MCP access gate with an audit record for denials.
    fn mcp_gate_or_audit(
        &self,
        policy: &AgentPolicy,
        session: Option<Uuid>,
        tool: AuditTool,
    ) -> Result<(), String> {
        match self.mcp_gate(policy, session) {
            Ok(()) => Ok(()),
            Err(message) => {
                let shared = session
                    .map(|id| gate::mcp_session_shared(self.sessions, id))
                    .unwrap_or(true);
                let decision = policy.evaluate_mcp(shared);
                self.audit_decision(
                    Some(policy),
                    tool,
                    AuditOutcome::Denied,
                    AuditSource::Policy,
                    &decision,
                    session,
                );
                Err(message)
            }
        }
    }

    /// Strictest per-target tool decision: global first, then local device and
    /// folder policy. Returns `Some(decision)` only when approval is required.
    fn combined_tool_ask(
        &self,
        policy: Option<&AgentPolicy>,
        session: Uuid,
        tool: AgentTool,
    ) -> Result<Option<crate::agent_policy::Decision>, String> {
        let mut ask = None;
        if let Some(policy) = policy
            && let Some(decision) = gate::tool_decision(policy, tool)
        {
            match decision.verdict {
                Verdict::Deny => {
                    self.audit_decision(
                        Some(policy),
                        AuditTool::from(tool),
                        AuditOutcome::Denied,
                        AuditSource::Policy,
                        &decision,
                        Some(session),
                    );
                    return Err(gate::denial_message(&decision));
                }
                Verdict::Ask => ask = Some(decision),
                Verdict::Allow => {}
            }
        }
        if let Some(scope) = self.scope {
            if let Err(reason) = scope.check_session(session, ScopeSurface::Mcp) {
                self.audit_codes(
                    policy,
                    AuditTool::from(tool),
                    AuditOutcome::Denied,
                    AuditSource::Access,
                    "session_not_shared",
                    &["session_not_shared"],
                    Some(session),
                );
                return Err(reason);
            }
            let local = match scope.tool_decision(None, session, tool) {
                Ok(decision) => decision,
                Err(reason) => {
                    self.audit_codes(
                        policy,
                        AuditTool::from(tool),
                        AuditOutcome::Denied,
                        AuditSource::Scope,
                        "scope_denied",
                        &["scope_denied"],
                        Some(session),
                    );
                    return Err(format!("Blocked by a device or folder policy: {reason}"));
                }
            };
            match local.verdict {
                Verdict::Deny => {
                    let category = crate::agent_audit::decision_category(&local);
                    let codes: Vec<&str> = local.reasons.iter().map(|reason| reason.code).collect();
                    self.audit_codes(
                        policy,
                        AuditTool::from(tool),
                        AuditOutcome::Denied,
                        AuditSource::Scope,
                        &category,
                        &codes,
                        Some(session),
                    );
                    return Err(format!(
                        "Blocked by a device or folder policy: {}",
                        decision_reason(&local)
                    ));
                }
                Verdict::Ask if ask.is_none() => ask = Some(local),
                _ => {}
            }
        }
        Ok(ask)
    }

    /// Strictest per-target command decision: global first, then local device
    /// and folder policy. Returns an explanation when approval is required.
    fn combined_command_ask(
        &self,
        policy: &AgentPolicy,
        session: Uuid,
        command: &str,
    ) -> Result<Option<ApprovalExplanation>, String> {
        let mut ask = if gate::is_v2(policy) {
            let platform = self.agent.device_identity(self.sessions, session).platform;
            let global = gate::command_decision(policy, command, platform);
            match global.verdict {
                Verdict::Deny => {
                    self.audit_decision(
                        Some(policy),
                        AuditTool::RunCommand,
                        AuditOutcome::Denied,
                        AuditSource::Policy,
                        &global,
                        Some(session),
                    );
                    return Err(gate::denial_message(&global));
                }
                Verdict::Ask => {
                    let (category, rule, reason) = gate::approval_explanation(&global);
                    Some(ApprovalExplanation {
                        category,
                        rule,
                        reason,
                    })
                }
                Verdict::Allow => None,
            }
        } else {
            match policy.evaluate(command) {
                CommandVerdict::Refuse(refusal) => {
                    let code = crate::agent_audit::refusal_code(refusal);
                    self.audit_codes(
                        Some(policy),
                        AuditTool::RunCommand,
                        AuditOutcome::Denied,
                        AuditSource::Policy,
                        code,
                        &[code],
                        Some(session),
                    );
                    return Err(refusal.reason().to_string());
                }
                CommandVerdict::Ask => Some(explain_ask(policy, command)),
                CommandVerdict::Allow => None,
            }
        };
        if let Some(scope) = self.scope {
            if let Err(reason) = scope.check_session(session, ScopeSurface::Mcp) {
                self.audit_codes(
                    Some(policy),
                    AuditTool::RunCommand,
                    AuditOutcome::Denied,
                    AuditSource::Access,
                    "session_not_shared",
                    &["session_not_shared"],
                    Some(session),
                );
                return Err(reason);
            }
            let local = match scope.command_decision(None, session, command) {
                Ok(decision) => decision,
                Err(reason) => {
                    self.audit_codes(
                        Some(policy),
                        AuditTool::RunCommand,
                        AuditOutcome::Denied,
                        AuditSource::Scope,
                        "scope_denied",
                        &["scope_denied"],
                        Some(session),
                    );
                    return Err(format!("Blocked by a device or folder policy: {reason}"));
                }
            };
            match local.verdict {
                Verdict::Deny => {
                    let category = crate::agent_audit::decision_category(&local);
                    let codes: Vec<&str> = local.reasons.iter().map(|reason| reason.code).collect();
                    self.audit_codes(
                        Some(policy),
                        AuditTool::RunCommand,
                        AuditOutcome::Denied,
                        AuditSource::Scope,
                        &category,
                        &codes,
                        Some(session),
                    );
                    return Err(format!(
                        "Blocked by a device or folder policy: {}",
                        decision_reason(&local)
                    ));
                }
                Verdict::Ask if ask.is_none() => {
                    let (category, rule, reason) = gate::approval_explanation(&local);
                    ask = Some(ApprovalExplanation {
                        category,
                        rule,
                        reason,
                    });
                }
                _ => {}
            }
        }
        Ok(ask)
    }

    fn recheck_tool_after_approval(
        &self,
        session: Uuid,
        tool: AgentTool,
        expected_policy_revision: &str,
        approved_ask: bool,
    ) -> Result<(), String> {
        self.access_check(AuditTool::from(tool), Some(session))?;
        let policy = self.load_policy(false)?;
        if self.agent.policy_revision() != expected_policy_revision {
            return Err(
                "The agent policy or local scope changed after this approval was requested. Try again."
                    .into(),
            );
        }
        if let Some(policy) = &policy {
            self.mcp_gate_or_audit(policy, Some(session), AuditTool::from(tool))?;
        }
        if self
            .combined_tool_ask(policy.as_ref(), session, tool)?
            .is_some()
            && !approved_ask
        {
            return Err(
                "The agent policy now requires approval for this request. Call the tool again."
                    .into(),
            );
        }
        Ok(())
    }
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

const ONE_SHOT_APPROVAL_CHOICES: [ApprovalDecision; 2] =
    [ApprovalDecision::RunOnce, ApprovalDecision::Deny];

impl McpSurface<'_> {
    /// Load the policy for a tool call. Pending synced policies fail closed on
    /// every tool. `required` keeps the `run_command` error for a missing
    /// `agent.md`; read-only legacy tools still work without a policy file.
    fn load_policy(&self, required: bool) -> Result<Option<AgentPolicy>, String> {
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
        match self.agent.store().instructions_policy() {
            Ok(Some(policy)) => Ok(Some(policy)),
            Ok(None) if required => {
                Err("Create the agent instructions file in Settings → AI Agent.".into())
            }
            Ok(None) => Ok(None),
            Err(message) => Err(message),
        }
    }

    /// Version 2 MCP access gate: `mcp.enabled` for every tool and
    /// `mcp.shared_sessions_only` for session-scoped tools.
    fn mcp_gate(&self, policy: &AgentPolicy, session: Option<Uuid>) -> Result<(), String> {
        let shared = session
            .map(|session| gate::mcp_session_shared(self.sessions, session))
            .unwrap_or(true);
        match gate::mcp_denial(policy, shared) {
            Some(message) => Err(message),
            None => Ok(()),
        }
    }

    async fn authorize_tool(
        &self,
        policy: Option<&AgentPolicy>,
        policy_revision: &str,
        session: Uuid,
        tool: AgentTool,
        label: &str,
        decision: &crate::agent_policy::Decision,
    ) -> Result<(), String> {
        let key = format!("tool:{}", tool.as_str());
        if self.agent.allowance_matches_client_context(
            session,
            &key,
            ApprovalSurface::Mcp,
            self.client.id,
            None,
            None,
        ) {
            self.audit_decision(
                policy,
                AuditTool::from(tool),
                AuditOutcome::Auto,
                AuditSource::Grant,
                decision,
                Some(session),
            );
            return Ok(());
        }
        let (category, rule, reason) = gate::approval_explanation(decision);
        let explanation = ApprovalExplanation {
            category,
            rule,
            reason,
        };
        match self
            .request_approval_with(
                session,
                label,
                &explanation,
                policy_revision,
                &MCP_APPROVAL_CHOICES,
            )
            .await?
        {
            ApprovalDecision::RunOnce => {
                self.audit_decision(
                    policy,
                    AuditTool::from(tool),
                    AuditOutcome::Approved,
                    AuditSource::Approval,
                    decision,
                    Some(session),
                );
                Ok(())
            }
            ApprovalDecision::AllowFor15Min => {
                self.agent.remember_client_grant(
                    session,
                    &key,
                    ApprovalSurface::Mcp,
                    ApprovalDecision::AllowFor15Min,
                    None,
                    None,
                    Some(policy_revision),
                    self.client.id,
                );
                self.audit_decision(
                    policy,
                    AuditTool::from(tool),
                    AuditOutcome::Approved,
                    AuditSource::Approval,
                    decision,
                    Some(session),
                );
                Ok(())
            }
            _ => {
                self.audit_decision(
                    policy,
                    AuditTool::from(tool),
                    AuditOutcome::Denied,
                    AuditSource::Approval,
                    decision,
                    Some(session),
                );
                Err("The operator denied this request.".into())
            }
        }
    }

    /// Apply the version 2 privacy pipeline to one MCP result. MCP is treated
    /// as a hosted destination, so `sensitive_output: ask` requires operator
    /// approval of the filtered preview before the client sees it.
    async fn filter_output(
        &self,
        policy: &AgentPolicy,
        session: Uuid,
        policy_revision: &str,
        raw: String,
        tool: AuditTool,
    ) -> Result<String, String> {
        let Some(guard) = gate::PrivacyGuard::for_mcp(policy) else {
            return Ok(raw);
        };
        let prepared = guard.prepare(&raw);
        if !prepared.requires_approval {
            return Ok(prepared.text);
        }
        let explanation = ApprovalExplanation {
            category: "sensitive-output".into(),
            rule: None,
            reason: "The output contains sensitive data and privacy.sensitive_output is ask. Approve sending this filtered preview to the MCP client."
                .into(),
        };
        let preview = tool_preview(&prepared.text);
        let decision = self
            .request_approval_with(
                session,
                &preview,
                &explanation,
                policy_revision,
                &ONE_SHOT_APPROVAL_CHOICES,
            )
            .await?;
        self.ensure_client_active()?;
        self.ensure_shared(session)?;
        if self.agent.policy_revision() != policy_revision {
            return Err(
                "The agent policy or local scope changed while this output was waiting for approval. Request it again."
                    .into(),
            );
        }
        match decision {
            ApprovalDecision::Deny => {
                self.audit_codes(
                    Some(policy),
                    tool,
                    AuditOutcome::Denied,
                    AuditSource::Privacy,
                    "sensitive_output",
                    &["sensitive_output"],
                    Some(session),
                );
                Err("Sensitive output was not approved for sending.".into())
            }
            _ => {
                self.audit_codes(
                    Some(policy),
                    tool,
                    AuditOutcome::Approved,
                    AuditSource::Privacy,
                    "sensitive_output",
                    &["sensitive_output"],
                    Some(session),
                );
                Ok(prepared.text)
            }
        }
    }

    fn list_sessions(&self) -> Result<String, String> {
        self.access_check(AuditTool::ListSessions, None)?;
        let policy = self.load_policy(false)?;
        if let Some(policy) = &policy {
            self.mcp_gate_or_audit(policy, None, AuditTool::ListSessions)?;
        }
        self.audit_codes(
            policy.as_ref(),
            AuditTool::ListSessions,
            AuditOutcome::Auto,
            AuditSource::Policy,
            "mcp_allowed",
            &["mcp_allowed"],
            None,
        );
        let open = self.sessions.agent_open_sessions()?;
        let mut visible = Vec::new();
        for (id, host) in open {
            // Discovery is enforced too: only sessions explicitly shared with
            // MCP and permitted by the applicable scope policy are listed.
            let Ok(share) = self.sessions.agent_share(id) else {
                continue;
            };
            if !share.mcp {
                continue;
            }
            if let Some(connections) = self.connections
                && !connections.visible_to(id, &self.owner())
            {
                continue;
            }
            if let Some(policy) = &policy
                && self.mcp_gate(policy, Some(id)).is_err()
            {
                continue;
            }
            if let Some(scope) = self.scope {
                let decision = scope.mcp_decision(policy.as_ref(), id, share.mcp)?;
                if decision.verdict != Verdict::Allow {
                    continue;
                }
            }
            visible.push((id, host));
        }
        if visible.is_empty() {
            return Ok("No SSH sessions are open.".to_string());
        }
        let mut sessions = Vec::with_capacity(visible.len());
        for (id, host) in visible {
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

    async fn read_terminal(&self, arguments: &Value) -> Result<String, String> {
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
        self.access_check(AuditTool::ReadTerminal, Some(session))?;
        let policy = self.load_policy(false)?;
        let policy_revision = self.agent.policy_revision();
        if let Some(policy) = &policy {
            self.mcp_gate_or_audit(policy, Some(session), AuditTool::ReadTerminal)?;
        }
        if let Some(decision) =
            self.combined_tool_ask(policy.as_ref(), session, AgentTool::ReadTerminal)?
        {
            let label = format!("read_terminal(session={session}, lines={lines})");
            self.authorize_tool(
                policy.as_ref(),
                &policy_revision,
                session,
                AgentTool::ReadTerminal,
                &label,
                &decision,
            )
            .await?;
            self.recheck_tool_after_approval(
                session,
                AgentTool::ReadTerminal,
                &policy_revision,
                true,
            )?;
        } else {
            self.audit_codes(
                policy.as_ref(),
                AuditTool::ReadTerminal,
                AuditOutcome::Auto,
                AuditSource::Policy,
                "tool_allowed",
                &["tool_allowed"],
                Some(session),
            );
        }
        let snapshot = self.sessions.agent_transcript(session)?;
        let limit = policy
            .as_ref()
            .map(gate::max_output_bytes)
            .unwrap_or(crate::agent::MAX_TOOL_RESULT_BYTES);
        let raw =
            render_terminal_reading_with_limit(&snapshot.bytes, snapshot.dropped, lines, limit);
        match &policy {
            Some(policy) => {
                self.filter_output(
                    policy,
                    session,
                    &policy_revision,
                    raw,
                    AuditTool::ReadTerminal,
                )
                .await
            }
            None => Ok(raw),
        }
    }

    async fn device_identity(&self, arguments: &Value) -> Result<String, String> {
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
        self.access_check(AuditTool::DeviceIdentity, Some(session))?;
        let policy = self.load_policy(false)?;
        let policy_revision = self.agent.policy_revision();
        if let Some(policy) = &policy {
            self.mcp_gate_or_audit(policy, Some(session), AuditTool::DeviceIdentity)?;
        }
        if let Some(decision) =
            self.combined_tool_ask(policy.as_ref(), session, AgentTool::DeviceIdentity)?
        {
            let label = format!("device_identity(session={session})");
            self.authorize_tool(
                policy.as_ref(),
                &policy_revision,
                session,
                AgentTool::DeviceIdentity,
                &label,
                &decision,
            )
            .await?;
            self.recheck_tool_after_approval(
                session,
                AgentTool::DeviceIdentity,
                &policy_revision,
                true,
            )?;
        } else {
            self.audit_codes(
                policy.as_ref(),
                AuditTool::DeviceIdentity,
                AuditOutcome::Auto,
                AuditSource::Policy,
                "tool_allowed",
                &["tool_allowed"],
                Some(session),
            );
        }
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
        let policy = self.load_policy(true)?.ok_or_else(|| {
            "Create the agent instructions file in Settings → AI Agent.".to_string()
        })?;
        let v2 = gate::is_v2(&policy);
        if v2 {
            let tool = policy.evaluate_tool(AgentTool::RunCommand);
            if tool.verdict == Verdict::Deny {
                self.audit_decision(
                    Some(&policy),
                    AuditTool::RunCommand,
                    AuditOutcome::Denied,
                    AuditSource::Policy,
                    &tool,
                    None,
                );
                return Err(gate::denial_message(&tool));
            }
        } else if !policy.tools().contains(&AgentTool::RunCommand) {
            self.audit_codes(
                Some(&policy),
                AuditTool::RunCommand,
                AuditOutcome::Denied,
                AuditSource::Policy,
                "tool_denied",
                &["tool_denied"],
                None,
            );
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
        self.access_check(AuditTool::RunCommand, Some(session))?;
        let normalized = normalize_command(&command);
        let policy_revision = self.agent.policy_revision();
        if v2 {
            self.mcp_gate_or_audit(&policy, Some(session), AuditTool::RunCommand)?;
            if let Some(message) = gate::session_denial(&policy, 1, false) {
                let decision = policy.evaluate_session_targets(1, false);
                self.audit_decision(
                    Some(&policy),
                    AuditTool::RunCommand,
                    AuditOutcome::Denied,
                    AuditSource::Policy,
                    &decision,
                    Some(session),
                );
                return Err(message);
            }
        }
        let tool_ask = self.combined_tool_ask(Some(&policy), session, AgentTool::RunCommand)?;
        let command_ask = self.combined_command_ask(&policy, session, &command)?;
        let asks = tool_ask.is_some() || command_ask.is_some();
        let explanation = command_ask.or_else(|| {
            tool_ask.map(|decision| {
                let (category, rule, reason) = gate::approval_explanation(&decision);
                ApprovalExplanation {
                    category,
                    rule,
                    reason,
                }
            })
        });
        if asks {
            let explanation = explanation
                .as_ref()
                .expect("ask explanation is computed for ask verdicts");
            let pre_approved = normalized.as_deref().is_some_and(|norm| {
                self.agent.allowance_matches_client_context(
                    session,
                    norm,
                    ApprovalSurface::Mcp,
                    self.client.id,
                    None,
                    None,
                )
            });
            if pre_approved {
                let code = explanation.category.as_str();
                self.audit_codes(
                    Some(&policy),
                    AuditTool::RunCommand,
                    AuditOutcome::Auto,
                    AuditSource::Grant,
                    code,
                    &[code],
                    Some(session),
                );
            } else {
                match self
                    .request_approval_with(
                        session,
                        &command,
                        explanation,
                        &policy_revision,
                        &MCP_APPROVAL_CHOICES,
                    )
                    .await?
                {
                    ApprovalDecision::RunOnce => {
                        let code = explanation.category.as_str();
                        self.audit_codes(
                            Some(&policy),
                            AuditTool::RunCommand,
                            AuditOutcome::Approved,
                            AuditSource::Approval,
                            code,
                            &[code],
                            Some(session),
                        );
                    }
                    ApprovalDecision::AllowFor15Min => {
                        if let Some(norm) = &normalized {
                            self.agent.remember_client_grant(
                                session,
                                norm,
                                ApprovalSurface::Mcp,
                                ApprovalDecision::AllowFor15Min,
                                None,
                                None,
                                Some(&policy_revision),
                                self.client.id,
                            );
                        }
                        let code = explanation.category.as_str();
                        self.audit_codes(
                            Some(&policy),
                            AuditTool::RunCommand,
                            AuditOutcome::Approved,
                            AuditSource::Approval,
                            code,
                            &[code],
                            Some(session),
                        );
                    }
                    ApprovalDecision::Deny => {
                        let code = explanation.category.as_str();
                        self.audit_codes(
                            Some(&policy),
                            AuditTool::RunCommand,
                            AuditOutcome::Denied,
                            AuditSource::Approval,
                            code,
                            &[code],
                            Some(session),
                        );
                        return Err("The operator denied this command.".into());
                    }
                    _ => {
                        let code = explanation.category.as_str();
                        self.audit_codes(
                            Some(&policy),
                            AuditTool::RunCommand,
                            AuditOutcome::Denied,
                            AuditSource::Approval,
                            code,
                            &[code],
                            Some(session),
                        );
                        return Err("The operator denied this command.".into());
                    }
                }
            }
            self.agent.recheck_dispatch(
                Some(self.sessions),
                session,
                &command,
                ApprovalSurface::Mcp,
                Some(&policy_revision),
            )?;
        } else {
            self.agent.recheck_dispatch(
                Some(self.sessions),
                session,
                &command,
                ApprovalSurface::Mcp,
                None,
            )?;
        }
        // Revocation, sharing, policy and local scope are checked immediately
        // before the command reaches the terminal, including after a long wait.
        self.access_check(AuditTool::RunCommand, Some(session))?;
        let fresh_policy = self.load_policy(true)?.ok_or_else(|| {
            "Create the agent instructions file in Settings → AI Agent.".to_string()
        })?;
        let fresh_revision = self.agent.policy_revision();
        if asks && fresh_revision != policy_revision {
            return Err(
                "The agent policy or local scope changed after this approval was requested. Run the command again."
                    .into(),
            );
        }
        if gate::is_v2(&fresh_policy) {
            self.mcp_gate_or_audit(&fresh_policy, Some(session), AuditTool::RunCommand)?;
            if let Some(message) = gate::session_denial(&fresh_policy, 1, false) {
                let decision = fresh_policy.evaluate_session_targets(1, false);
                self.audit_decision(
                    Some(&fresh_policy),
                    AuditTool::RunCommand,
                    AuditOutcome::Denied,
                    AuditSource::Policy,
                    &decision,
                    Some(session),
                );
                return Err(message);
            }
        } else if !fresh_policy.tools().contains(&AgentTool::RunCommand) {
            return Err(
                "Blocked by policy: the run_command tool is not enabled in agent.md.".into(),
            );
        }
        let fresh_tool_ask =
            self.combined_tool_ask(Some(&fresh_policy), session, AgentTool::RunCommand)?;
        let fresh_command_ask = self.combined_command_ask(&fresh_policy, session, &command)?;
        if (fresh_tool_ask.is_some() || fresh_command_ask.is_some()) && !asks {
            self.audit_codes(
                Some(&fresh_policy),
                AuditTool::RunCommand,
                AuditOutcome::Denied,
                AuditSource::Scope,
                "scope_ask",
                &["scope_ask"],
                Some(session),
            );
            return Err(
                "The local device or folder policy now requires approval. Run the command again."
                    .into(),
            );
        }
        if let Err(message) = self.agent.reserve_command(&fresh_policy) {
            self.audit_codes(
                Some(&fresh_policy),
                AuditTool::RunCommand,
                AuditOutcome::Denied,
                AuditSource::Limit,
                "commands_per_minute",
                &["commands_per_minute"],
                Some(session),
            );
            return Err(message);
        }
        if !asks {
            let code = explanation
                .as_ref()
                .map(|entry| entry.category.as_str())
                .unwrap_or("command_allow");
            self.audit_codes(
                Some(&fresh_policy),
                AuditTool::RunCommand,
                AuditOutcome::Auto,
                AuditSource::Policy,
                code,
                &[code],
                Some(session),
            );
        }
        let limit = gate::max_output_bytes(&fresh_policy);
        let cancel = AtomicBool::new(false);
        match self
            .sessions
            .agent_run_command(session, &command, Duration::from_secs(timeout_s), &cancel)
            .await
        {
            Err(message) => Err(message),
            Ok(outcome) => {
                let raw = render_command_reading_with_limit(&outcome, timeout_s, limit);
                self.filter_output(
                    &fresh_policy,
                    session,
                    &fresh_revision,
                    raw,
                    AuditTool::RunCommand,
                )
                .await
            }
        }
    }

    async fn request_approval_with(
        &self,
        session: Uuid,
        command: &str,
        explanation: &ApprovalExplanation,
        policy_revision: &str,
        choices: &[ApprovalDecision],
    ) -> Result<ApprovalDecision, String> {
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
        self.request_approval_named(
            session,
            &session_name,
            command,
            explanation,
            policy_revision,
            choices,
        )
        .await
    }

    /// Same consent card with an explicit display name, used when there is no
    /// live session yet (opening a saved device) or the name comes from the
    /// saved device rather than the session host.
    #[allow(clippy::too_many_arguments)]
    async fn request_approval_named(
        &self,
        session: Uuid,
        session_name: &str,
        command: &str,
        explanation: &ApprovalExplanation,
        policy_revision: &str,
        choices: &[ApprovalDecision],
    ) -> Result<ApprovalDecision, String> {
        let request_id = Uuid::new_v4();
        let (sender, mut receiver) = oneshot::channel();
        let (policy, profile) = self.agent.security_revisions();
        let timeout = self.agent.approval_timeout();
        let expires_at_ms = now_ms() + timeout.as_millis() as u64;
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
        let pending = McpPendingApproval {
            id: request_id,
            session,
            session_name: session_name.to_owned(),
            command: command.to_owned(),
            source: ApprovalSurface::Mcp,
            category: explanation.category.clone(),
            rule: explanation.rule.clone(),
            reason: explanation.reason.clone(),
            expires_at_ms,
            choices: choices.to_vec(),
            client_id: self.client.id,
            client_name: self.client.name.clone(),
        };
        self.manager.insert_pending(pending.clone());
        if let Some(notifier) = self.notifier {
            notifier.request(&pending);
        }
        let fingerprint = self.agent.security_fingerprint();
        let deadline = tokio::time::Instant::now() + timeout;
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
        if self.agent.security_fingerprint() != fingerprint {
            return Ok(ApprovalDecision::Deny);
        }
        Ok(decision)
    }
}

/// Saved-device connection lifecycle tools. Every action requires the client's
/// per-tool opt-in, a version 2 policy with `mcp.enabled` and a `connections`
/// section, and a local folder or device grant resolved for the current saved
/// SSH profile. Opening and reconnecting always wait for explicit operator
/// consent; closing is limited to sessions the same client opened.
impl McpSurface<'_> {
    fn connection_bridge(&self) -> Result<&dyn ConnectionBridge, String> {
        self.connections
            .ok_or_else(|| "Connection management is not available.".to_string())
    }

    /// Load a policy whose MCP gate is open and whose `connections` section
    /// permits `action`. Returns the policy, the global permission and the
    /// revision that revokes consent if the policy or local scope changes.
    fn connection_policy(
        &self,
        tool: AuditTool,
        action: &str,
        session: Option<Uuid>,
    ) -> Result<(AgentPolicy, Permission, String), String> {
        let Some(policy) = self.load_policy(false)? else {
            return Err("Connections are not enabled for MCP clients.".into());
        };
        self.mcp_gate_or_audit(&policy, None, tool)?;
        let permission = policy
            .connections_policy()
            .and_then(|connections| connections.permission(action));
        match permission {
            Some(permission) if permission != Permission::Deny => {
                Ok((policy, permission, self.agent.policy_revision()))
            }
            _ => {
                self.audit_codes(
                    Some(&policy),
                    tool,
                    AuditOutcome::Denied,
                    AuditSource::Policy,
                    "connection_denied",
                    &["connection_denied"],
                    session,
                );
                Err("Connections are not enabled for MCP clients.".into())
            }
        }
    }

    /// Resolve the current saved SSH device and its local folder/device grant.
    /// Only neutral errors leave this boundary; the local detail is not shown
    /// to the MCP client.
    fn connection_target(
        &self,
        tool: AuditTool,
        action: &str,
        device: Uuid,
        audit_session: Option<Uuid>,
        policy: Option<&AgentPolicy>,
    ) -> Result<ConnectionAccess, String> {
        let directory = self.agent.store().directory();
        match crate::agent_scope::connection_access(directory, device, action) {
            Ok(target) => Ok(target),
            Err(_) => {
                self.audit_codes(
                    policy,
                    tool,
                    AuditOutcome::Denied,
                    AuditSource::Scope,
                    "connection_not_granted",
                    &["connection_not_granted"],
                    audit_session,
                );
                Err("This saved device is not authorized for this MCP client.".into())
            }
        }
    }

    /// Show one existing MCP approval card and wait for the operator. Only a
    /// one-shot approval is offered, so consent is never remembered.
    #[allow(clippy::too_many_arguments)]
    async fn request_connection_consent(
        &self,
        tool: AuditTool,
        category: &str,
        session: Uuid,
        session_name: &str,
        command: String,
        reason: &str,
        policy_revision: &str,
        audit_session: Option<Uuid>,
    ) -> Result<(), String> {
        let explanation = ApprovalExplanation {
            category: category.to_owned(),
            rule: None,
            reason: reason.to_owned(),
        };
        let outcome = self
            .request_approval_named(
                session,
                session_name,
                &command,
                &explanation,
                policy_revision,
                &ONE_SHOT_APPROVAL_CHOICES,
            )
            .await;
        match outcome {
            Ok(ApprovalDecision::RunOnce) => Ok(()),
            Ok(_) => {
                let policy = self.load_policy(false).ok().flatten();
                self.audit_codes(
                    policy.as_ref(),
                    tool,
                    AuditOutcome::Denied,
                    AuditSource::Approval,
                    category,
                    &[category],
                    audit_session,
                );
                Err("The operator denied this request.".into())
            }
            Err(message) => {
                let policy = self.load_policy(false).ok().flatten();
                self.audit_codes(
                    policy.as_ref(),
                    tool,
                    AuditOutcome::Denied,
                    AuditSource::Approval,
                    category,
                    &[category],
                    audit_session,
                );
                Err(message)
            }
        }
    }

    /// Re-check the client, the policy revision, the fixed saved profile and
    /// the local grant after an approval or connection wait. A revoked client,
    /// changed policy, edited device or removed grant fails closed.
    fn revalidate_connection(
        &self,
        tool: AuditTool,
        action: &str,
        device: Uuid,
        expected_profile: &SavedSshDevice,
        expected_revision: &str,
        audit_session: Option<Uuid>,
    ) -> Result<ConnectionAccess, String> {
        if let Err(message) = self.ensure_client_active() {
            let policy = self.load_policy(false).ok().flatten();
            self.audit_codes(
                policy.as_ref(),
                tool,
                AuditOutcome::Denied,
                AuditSource::Access,
                "client_revoked",
                &["client_revoked"],
                audit_session,
            );
            return Err(message);
        }
        if self.agent.policy_revision() != expected_revision {
            let policy = self.load_policy(false).ok().flatten();
            self.audit_codes(
                policy.as_ref(),
                tool,
                AuditOutcome::Denied,
                AuditSource::Policy,
                "connection_changed",
                &["connection_changed"],
                audit_session,
            );
            return Err("The policy changed while this request was waiting. Request it again.".into());
        }
        let (policy, _permission, _) = self.connection_policy(tool, action, audit_session)?;
        let target = self.connection_target(tool, action, device, audit_session, Some(&policy))?;
        if target.profile != *expected_profile {
            self.audit_codes(
                Some(&policy),
                tool,
                AuditOutcome::Denied,
                AuditSource::Policy,
                "connection_changed",
                &["connection_changed"],
                audit_session,
            );
            return Err("The saved device changed while this request was waiting. Request it again.".into());
        }
        Ok(target)
    }

    fn parse_lifecycle_device(
        &self,
        object: &Map<String, Value>,
        tool: &str,
    ) -> Result<Uuid, String> {
        for key in object.keys() {
            if key != "device" {
                return Err(format!(
                    "Invalid {tool} arguments: unknown argument \"{key}\""
                ));
            }
        }
        let Some(value) = object.get("device").and_then(Value::as_str) else {
            return Err(format!(
                "Invalid {tool} arguments: device must be a valid saved device id"
            ));
        };
        Uuid::parse_str(value.trim()).map_err(|_| {
            format!("Invalid {tool} arguments: device must be a valid saved device id")
        })
    }

    fn parse_lifecycle_session(
        &self,
        object: &Map<String, Value>,
        tool: &str,
    ) -> Result<Uuid, String> {
        for key in object.keys() {
            if key != "session" {
                return Err(format!(
                    "Invalid {tool} arguments: unknown argument \"{key}\""
                ));
            }
        }
        parse_session_uuid(
            object.get("session"),
            &format!("Invalid {tool} arguments: session must be a valid session id"),
        )
    }

    fn parse_list_devices(
        &self,
        object: &Map<String, Value>,
    ) -> Result<(String, bool), String> {
        let mut folder: Option<String> = None;
        let mut recursive = false;
        for (key, value) in object {
            match key.as_str() {
                "folder" => {
                    let Some(text) = value.as_str() else {
                        return Err(
                            "Invalid list_devices arguments: folder must be a string".into()
                        );
                    };
                    let trimmed = text.trim();
                    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                        return Err(
                            "Invalid list_devices arguments: folder must be a non-empty path"
                                .into(),
                        );
                    }
                    folder = Some(trimmed.to_owned());
                }
                "recursive" => {
                    let Some(flag) = value.as_bool() else {
                        return Err(
                            "Invalid list_devices arguments: recursive must be a boolean".into()
                        );
                    };
                    recursive = flag;
                }
                other => {
                    return Err(format!(
                        "Invalid list_devices arguments: unknown argument \"{other}\""
                    ));
                }
            }
        }
        let Some(folder) = folder else {
            return Err("Invalid list_devices arguments: folder is required".into());
        };
        Ok((folder, recursive))
    }

    async fn list_devices(&self, arguments: &Value) -> Result<String, String> {
        let Some(object) = arguments.as_object() else {
            return Err(
                "Invalid list_devices arguments: the arguments must be a JSON object".into(),
            );
        };
        let (folder, recursive) = self.parse_list_devices(object)?;
        self.access_check(AuditTool::ListDevices, None)?;
        let (policy, permission, policy_revision) =
            self.connection_policy(AuditTool::ListDevices, "list_devices", None)?;
        let directory = self.agent.store().directory();
        let mut devices = match crate::agent_scope::connection_devices(directory, &folder, recursive)
        {
            Ok(devices) => devices,
            Err(_) => {
                self.audit_codes(
                    Some(&policy),
                    AuditTool::ListDevices,
                    AuditOutcome::Denied,
                    AuditSource::Scope,
                    "connection_not_granted",
                    &["connection_not_granted"],
                    None,
                );
                return Err("No saved devices are available for this request.".into());
            }
        };
        // The effective permission for each authorized device comes from the
        // same listing, so the consent decision matches what was authorized.
        let asks = permission == Permission::Ask || devices.iter().any(|device| device.ask);
        let mut approved = false;
        if asks {
            let listed_ids: HashSet<Uuid> = devices.iter().map(|device| device.id).collect();
            self.request_connection_consent(
                AuditTool::ListDevices,
                "connection_list",
                Uuid::nil(),
                &folder,
                format!("List authorized saved SSH devices in folder \"{folder}\"."),
                "The agent connections policy requires operator approval before listing saved devices for an MCP client.",
                &policy_revision,
                None,
            )
            .await?;
            approved = true;
            if let Err(message) = self.ensure_client_active() {
                let current = self.load_policy(false).ok().flatten();
                self.audit_codes(
                    current.as_ref(),
                    AuditTool::ListDevices,
                    AuditOutcome::Denied,
                    AuditSource::Access,
                    "client_revoked",
                    &["client_revoked"],
                    None,
                );
                return Err(message);
            }
            if self.agent.policy_revision() != policy_revision {
                let current = self.load_policy(false).ok().flatten();
                self.audit_codes(
                    current.as_ref(),
                    AuditTool::ListDevices,
                    AuditOutcome::Denied,
                    AuditSource::Policy,
                    "connection_changed",
                    &["connection_changed"],
                    None,
                );
                return Err(
                    "The policy changed while this request was waiting. Request it again.".into(),
                );
            }
            let Some(fresh) = self.load_policy(false)? else {
                return Err("Connections are not enabled for MCP clients.".into());
            };
            self.mcp_gate_or_audit(&fresh, None, AuditTool::ListDevices)?;
            let still = fresh
                .connections_policy()
                .and_then(|connections| connections.permission("list_devices"));
            if matches!(still, None | Some(Permission::Deny)) {
                self.audit_codes(
                    Some(&fresh),
                    AuditTool::ListDevices,
                    AuditOutcome::Denied,
                    AuditSource::Policy,
                    "connection_denied",
                    &["connection_denied"],
                    None,
                );
                return Err("Connections are not enabled for MCP clients.".into());
            }
            devices = match crate::agent_scope::connection_devices(directory, &folder, recursive) {
                // Revalidate the listed devices, but never disclose a device
                // added after the operator saw and approved the listing.
                Ok(fresh) => fresh
                    .into_iter()
                    .filter(|device| listed_ids.contains(&device.id))
                    .collect(),
                Err(_) => {
                    return Err("No saved devices are available for this request.".into());
                }
            };
        }
        let entries: Vec<Value> = devices
            .iter()
            .map(|device| {
                json!({
                    "id": device.id.to_string(),
                    "name": device.name,
                    "folder": device.folder,
                })
            })
            .collect();
        let (outcome, source) = if approved {
            (AuditOutcome::Approved, AuditSource::Approval)
        } else {
            (AuditOutcome::Auto, AuditSource::Policy)
        };
        self.audit_codes(
            Some(&policy),
            AuditTool::ListDevices,
            outcome,
            source,
            "connection_list",
            &["connection_list"],
            None,
        );
        serde_json::to_string_pretty(&Value::Array(entries))
            .map_err(|_| "Could not encode the device list.".to_string())
    }

    async fn open_session(&self, arguments: &Value) -> Result<String, String> {
        let Some(object) = arguments.as_object() else {
            return Err(
                "Invalid open_session arguments: the arguments must be a JSON object".into(),
            );
        };
        let device = self.parse_lifecycle_device(object, "open_session")?;
        self.access_check(AuditTool::OpenSession, None)?;
        let bridge = self.connection_bridge()?;
        let (policy, _permission, policy_revision) =
            self.connection_policy(AuditTool::OpenSession, "open_session", None)?;
        let target = self.connection_target(
            AuditTool::OpenSession,
            "open_session",
            device,
            None,
            Some(&policy),
        )?;
        let expected_profile = target.profile.clone();
        let name = target.profile.name.clone();
        let folder = target.profile.folder.clone();
        self.request_connection_consent(
            AuditTool::OpenSession,
            "connection_open",
            device,
            &name,
            format!("Open a new SSH session to saved device \"{name}\" in folder \"{folder}\"."),
            "An MCP client is asking to open a connection to this saved device. Approve to open the session.",
            &policy_revision,
            None,
        )
        .await?;
        let target = self.revalidate_connection(
            AuditTool::OpenSession,
            "open_session",
            device,
            &expected_profile,
            &policy_revision,
            None,
        )?;
        let cap = target.cap;
        let owner = self.owner();
        let session = match bridge
            .open(device, &owner, cap, None, &expected_profile)
            .await
        {
            Ok(session) => session,
            Err(message) => {
                let current = self.load_policy(false).ok().flatten();
                self.audit_codes(
                    current.as_ref(),
                    AuditTool::OpenSession,
                    AuditOutcome::Denied,
                    AuditSource::Approval,
                    "connection_failed",
                    &["connection_failed"],
                    None,
                );
                return Err(message);
            }
        };
        // The connection wait can be long; revoke the fresh session if the
        // client, saved profile or its grant changed before it became visible.
        if let Err(message) = self.revalidate_connection(
            AuditTool::OpenSession,
            "open_session",
            device,
            &expected_profile,
            &policy_revision,
            Some(session),
        ) {
            let _ = bridge.close(session, &owner);
            return Err(message);
        }
        if bridge.owned_device(session, &owner) != Some(device)
            || !bridge.visible_to(session, &owner)
        {
            let _ = bridge.close(session, &owner);
            let current = self.load_policy(false).ok().flatten();
            self.audit_codes(
                current.as_ref(),
                AuditTool::OpenSession,
                AuditOutcome::Denied,
                AuditSource::Approval,
                "connection_failed",
                &["connection_failed"],
                Some(session),
            );
            return Err("The connection is no longer available.".into());
        }
        let current = self.load_policy(false).ok().flatten();
        self.audit_codes(
            current.as_ref(),
            AuditTool::OpenSession,
            AuditOutcome::Approved,
            AuditSource::Approval,
            "connection_open",
            &["connection_open"],
            Some(session),
        );
        serde_json::to_string_pretty(&json!({
            "session": session.to_string(),
            "name": name,
            "folder": folder,
        }))
        .map_err(|_| "Could not encode the session result.".to_string())
    }

    async fn close_session(&self, arguments: &Value) -> Result<String, String> {
        let Some(object) = arguments.as_object() else {
            return Err(
                "Invalid close_session arguments: the arguments must be a JSON object".into(),
            );
        };
        let session = self.parse_lifecycle_session(object, "close_session")?;
        if let Err(message) = self.ensure_client_active() {
            let current = self.load_policy(false).ok().flatten();
            self.audit_codes(
                current.as_ref(),
                AuditTool::CloseSession,
                AuditOutcome::Denied,
                AuditSource::Access,
                "client_revoked",
                &["client_revoked"],
                Some(session),
            );
            return Err(message);
        }
        let bridge = self.connection_bridge()?;
        self.sessions.agent_attach_check(session)?;
        let owner = self.owner();
        let Some(device) = bridge.owned_device(session, &owner) else {
            let current = self.load_policy(false).ok().flatten();
            self.audit_codes(
                current.as_ref(),
                AuditTool::CloseSession,
                AuditOutcome::Denied,
                AuditSource::Access,
                "connection_not_owned",
                &["connection_not_owned"],
                Some(session),
            );
            return Err("This session cannot be closed by this MCP client.".into());
        };
        let (policy, permission, policy_revision) =
            self.connection_policy(AuditTool::CloseSession, "close_session", Some(session))?;
        let target = self.connection_target(
            AuditTool::CloseSession,
            "close_session",
            device,
            Some(session),
            Some(&policy),
        )?;
        let expected_profile = target.profile.clone();
        let name = target.profile.name.clone();
        let folder = target.profile.folder.clone();
        let local_ask = target.ask;
        let asks = permission == Permission::Ask || local_ask;
        if asks {
            self.request_connection_consent(
                AuditTool::CloseSession,
                "connection_close",
                session,
                &name,
                format!(
                    "Close the session this MCP client opened to saved device \"{name}\" in folder \"{folder}\"."
                ),
                "The agent connections policy requires operator approval before an MCP client closes its session.",
                &policy_revision,
                Some(session),
            )
            .await?;
            self.revalidate_connection(
                AuditTool::CloseSession,
                "close_session",
                device,
                &expected_profile,
                &policy_revision,
                Some(session),
            )?;
            if bridge.owned_device(session, &owner) != Some(device) {
                let current = self.load_policy(false).ok().flatten();
                self.audit_codes(
                    current.as_ref(),
                    AuditTool::CloseSession,
                    AuditOutcome::Denied,
                    AuditSource::Access,
                    "connection_not_owned",
                    &["connection_not_owned"],
                    Some(session),
                );
                return Err("This session cannot be closed by this MCP client.".into());
            }
        }
        match bridge.close(session, &owner) {
            Ok(()) => {
                let current = self.load_policy(false).ok().flatten();
                let (outcome, source) = if asks {
                    (AuditOutcome::Approved, AuditSource::Approval)
                } else {
                    (AuditOutcome::Auto, AuditSource::Policy)
                };
                self.audit_codes(
                    current.as_ref(),
                    AuditTool::CloseSession,
                    outcome,
                    source,
                    "connection_close",
                    &["connection_close"],
                    Some(session),
                );
                serde_json::to_string_pretty(&json!({ "closed": session.to_string() }))
                    .map_err(|_| "Could not encode the close result.".to_string())
            }
            Err(message) => {
                let current = self.load_policy(false).ok().flatten();
                self.audit_codes(
                    current.as_ref(),
                    AuditTool::CloseSession,
                    AuditOutcome::Denied,
                    AuditSource::Approval,
                    "connection_failed",
                    &["connection_failed"],
                    Some(session),
                );
                Err(message)
            }
        }
    }

    async fn reconnect_session(&self, arguments: &Value) -> Result<String, String> {
        let Some(object) = arguments.as_object() else {
            return Err(
                "Invalid reconnect_session arguments: the arguments must be a JSON object".into(),
            );
        };
        let session = self.parse_lifecycle_session(object, "reconnect_session")?;
        if let Err(message) = self.ensure_client_active() {
            let current = self.load_policy(false).ok().flatten();
            self.audit_codes(
                current.as_ref(),
                AuditTool::ReconnectSession,
                AuditOutcome::Denied,
                AuditSource::Access,
                "client_revoked",
                &["client_revoked"],
                Some(session),
            );
            return Err(message);
        }
        let bridge = self.connection_bridge()?;
        self.sessions.agent_attach_check(session)?;
        let owner = self.owner();
        let Some(device) = bridge.owned_device(session, &owner) else {
            let current = self.load_policy(false).ok().flatten();
            self.audit_codes(
                current.as_ref(),
                AuditTool::ReconnectSession,
                AuditOutcome::Denied,
                AuditSource::Access,
                "connection_not_owned",
                &["connection_not_owned"],
                Some(session),
            );
            return Err("This session cannot be reconnected by this MCP client.".into());
        };
        let (policy, _permission, policy_revision) = self.connection_policy(
            AuditTool::ReconnectSession,
            "reconnect_session",
            Some(session),
        )?;
        let target = self.connection_target(
            AuditTool::ReconnectSession,
            "reconnect_session",
            device,
            Some(session),
            Some(&policy),
        )?;
        let expected_profile = target.profile.clone();
        let name = target.profile.name.clone();
        let folder = target.profile.folder.clone();
        self.request_connection_consent(
            AuditTool::ReconnectSession,
            "connection_reconnect",
            session,
            &name,
            format!(
                "Reconnect the session this MCP client opened to saved device \"{name}\" in folder \"{folder}\" with a fresh connection. The existing session closes only after the new one is ready."
            ),
            "An MCP client is asking to replace its session with a fresh connection to the same saved device. Approve to reconnect.",
            &policy_revision,
            Some(session),
        )
        .await?;
        let target = self.revalidate_connection(
            AuditTool::ReconnectSession,
            "reconnect_session",
            device,
            &expected_profile,
            &policy_revision,
            Some(session),
        )?;
        let cap = target.cap;
        if self.sessions.agent_attach_check(session).is_err()
            || bridge.owned_device(session, &owner) != Some(device)
        {
            let current = self.load_policy(false).ok().flatten();
            self.audit_codes(
                current.as_ref(),
                AuditTool::ReconnectSession,
                AuditOutcome::Denied,
                AuditSource::Access,
                "connection_not_owned",
                &["connection_not_owned"],
                Some(session),
            );
            return Err("This session cannot be reconnected by this MCP client.".into());
        }
        let fresh = match bridge
            .open(device, &owner, cap, Some(session), &expected_profile)
            .await
        {
            Ok(fresh) => fresh,
            Err(message) => {
                let current = self.load_policy(false).ok().flatten();
                self.audit_codes(
                    current.as_ref(),
                    AuditTool::ReconnectSession,
                    AuditOutcome::Denied,
                    AuditSource::Approval,
                    "connection_failed",
                    &["connection_failed"],
                    Some(session),
                );
                return Err(message);
            }
        };
        if let Err(message) = self.revalidate_connection(
            AuditTool::ReconnectSession,
            "reconnect_session",
            device,
            &expected_profile,
            &policy_revision,
            Some(fresh),
        ) {
            let _ = bridge.close(fresh, &owner);
            return Err(message);
        }
        if bridge.owned_device(fresh, &owner) != Some(device)
            || !bridge.visible_to(fresh, &owner)
        {
            let _ = bridge.close(fresh, &owner);
            let current = self.load_policy(false).ok().flatten();
            self.audit_codes(
                current.as_ref(),
                AuditTool::ReconnectSession,
                AuditOutcome::Denied,
                AuditSource::Approval,
                "connection_failed",
                &["connection_failed"],
                Some(fresh),
            );
            return Err("The connection is no longer available.".into());
        }
        let current = self.load_policy(false).ok().flatten();
        self.audit_codes(
            current.as_ref(),
            AuditTool::ReconnectSession,
            AuditOutcome::Approved,
            AuditSource::Approval,
            "connection_reconnect",
            &["connection_reconnect"],
            Some(fresh),
        );
        serde_json::to_string_pretty(&json!({
            "session": fresh.to_string(),
            "replaced": session.to_string(),
            "name": name,
            "folder": folder,
        }))
        .map_err(|_| "Could not encode the reconnect result.".to_string())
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
        {
            "name": "list_devices",
            "description": LIST_DEVICES_DESCRIPTION,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "folder": {
                        "type": "string",
                        "description": "Folder path whose saved devices to consider, starting at a granted folder.",
                    },
                    "recursive": {
                        "type": "boolean",
                        "description": "Include devices in subfolders. Default false.",
                    },
                },
                "required": ["folder"],
                "additionalProperties": false,
            },
        },
        {
            "name": "open_session",
            "description": OPEN_SESSION_DESCRIPTION,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device": {
                        "type": "string",
                        "description": "Saved device id from list_devices.",
                    },
                },
                "required": ["device"],
                "additionalProperties": false,
            },
        },
        {
            "name": "close_session",
            "description": CLOSE_SESSION_DESCRIPTION,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": {
                        "type": "string",
                        "description": "Session id returned by open_session or reconnect_session for this client.",
                    },
                },
                "required": ["session"],
                "additionalProperties": false,
            },
        },
        {
            "name": "reconnect_session",
            "description": RECONNECT_SESSION_DESCRIPTION,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": {
                        "type": "string",
                        "description": "Live session id owned by this client.",
                    },
                },
                "required": ["session"],
                "additionalProperties": false,
            },
        },
    ])
}

/// Discoverable tools filtered by the authenticated client's permissions.
fn tool_definitions_for(permissions: &McpClientPermissions) -> Value {
    let all = tool_definitions();
    let filtered: Vec<Value> = all
        .as_array()
        .map(|tools| {
            tools
                .iter()
                .filter(|tool| {
                    tool.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| permissions.allows(name))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    Value::Array(filtered)
}

async fn tools_call(surface: &McpSurface<'_>, id: Value, params: &Value) -> Value {
    let Some(params) = params.as_object() else {
        return error_response(id, -32602, "Invalid params.");
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error_response(id, -32602, "Invalid params.");
    };
    if !matches!(
        name,
        "list_sessions"
            | "read_terminal"
            | "device_identity"
            | "run_command"
            | "list_devices"
            | "open_session"
            | "close_session"
            | "reconnect_session"
    ) {
        return error_response(id, -32602, "Unknown tool.");
    }
    if !surface.client.permissions.allows(name) {
        let policy = surface.load_policy(false).ok().flatten();
        let tool = match name {
            "list_sessions" => AuditTool::ListSessions,
            "read_terminal" => AuditTool::ReadTerminal,
            "device_identity" => AuditTool::DeviceIdentity,
            "run_command" => AuditTool::RunCommand,
            "list_devices" => AuditTool::ListDevices,
            "open_session" => AuditTool::OpenSession,
            "close_session" => AuditTool::CloseSession,
            "reconnect_session" => AuditTool::ReconnectSession,
            _ => AuditTool::Unknown,
        };
        surface.audit_codes(
            policy.as_ref(),
            tool,
            AuditOutcome::Denied,
            AuditSource::Access,
            "client_permission",
            &["client_permission"],
            None,
        );
        return error_response(id, -32001, "Tool is not permitted for this MCP client.");
    }
    let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
    let arguments = if arguments.is_null() {
        json!({})
    } else {
        arguments
    };
    let outcome = match name {
        "list_sessions" => surface.list_sessions(),
        "read_terminal" => surface.read_terminal(&arguments).await,
        "device_identity" => surface.device_identity(&arguments).await,
        "run_command" => surface.run_command(&arguments).await,
        "list_devices" => surface.list_devices(&arguments).await,
        "open_session" => surface.open_session(&arguments).await,
        "close_session" => surface.close_session(&arguments).await,
        "reconnect_session" => surface.reconnect_session(&arguments).await,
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
        "tools/list" => success_response(
            id,
            json!({ "tools": tool_definitions_for(&surface.client.permissions) }),
        ),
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
        client: McpClient,
    }

    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let agent = AgentState::new(directory.path().to_owned());
            let manager = McpManager::new(directory.path().to_owned());
            let (client, _token) = McpClientsStore::new(directory.path().to_owned())
                .create("Test MCP client", McpClientPermissions::full())
                .unwrap();
            Self {
                _directory: directory,
                sessions: Sessions::default(),
                agent,
                manager,
                client,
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
                client: self.client.clone(),
                scope: None,
                connections: None,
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
            if kind == SessionKind::Ssh {
                self.sessions
                    .set_agent_share(
                        id,
                        crate::ssh::AgentShare {
                            builtin: false,
                            mcp: true,
                        },
                    )
                    .unwrap();
            }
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
        fixture
            .sessions
            .set_agent_share(
                id,
                crate::ssh::AgentShare {
                    builtin: false,
                    mcp: true,
                },
            )
            .unwrap();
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
        assert!(!fixture.agent.allowance_matches_context(
            session,
            "set   hostname  lab",
            ApprovalSurface::Mcp,
            None,
            None
        ));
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
            client: fixture.client.clone(),
            scope: None,
            connections: None,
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

    // ----- Version 2 runtime enforcement ---------------------------------

    fn v2_policy_markdown(sections: &str) -> String {
        format!(
            "---\nversion: 2\nautonomy: confirm\ntools:\n  read_terminal: allow\n  device_identity: allow\n  run_command: allow\ncommands:\n  default: ask\n  allow:\n    - \"show *\"\n  deny:\n    - \"commit *\"\n{sections}---\nBody.\n"
        )
    }

    fn call_tool_with_approval(
        fixture: &Fixture,
        name: &str,
        arguments: Value,
        decision: ApprovalDecision,
    ) -> (Value, RecordingNotifier) {
        let notifier = RecordingNotifier::default();
        let surface = fixture.surface(&notifier);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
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
    fn v2_mcp_read_terminal_permissions_and_privacy() {
        let fixture = Fixture::new();
        let session = Uuid::new_v4();
        fixture.session_transcript(
            session,
            SessionKind::Ssh,
            b"username admin password 0 s3cret\r\npeer 192.0.2.10\r\n",
        );

        // Tool deny is enforced with its reasons.
        fixture.write_instructions(
            "---\nversion: 2\nautonomy: confirm\ntools:\n  read_terminal: deny\n  device_identity: allow\n  run_command: allow\ncommands:\n  default: ask\n---\nBody.\n",
        );
        let denied = fixture.call_tool("read_terminal", json!({ "session": session.to_string() }));
        assert!(is_error(&denied));
        assert!(
            result_text(&denied).contains("read_terminal is set to deny"),
            "{}",
            result_text(&denied)
        );
        assert!(
            result_text(&denied).contains("[tool_denied]"),
            "{}",
            result_text(&denied)
        );

        // Tool ask requires approval; after RunOnce the output is redacted and anonymised.
        fixture.write_instructions(
            "---\nversion: 2\nautonomy: confirm\ntools:\n  read_terminal: ask\n  device_identity: allow\n  run_command: allow\ncommands:\n  default: ask\n---\nBody.\n",
        );
        let (approved, notifier) = call_tool_with_approval(
            &fixture,
            "read_terminal",
            json!({ "session": session.to_string() }),
            ApprovalDecision::RunOnce,
        );
        assert!(!is_error(&approved), "{}", result_text(&approved));
        assert_eq!(notifier.requests.lock().unwrap().len(), 1);
        assert!(
            notifier.requests.lock().unwrap()[0]
                .command
                .starts_with("read_terminal(session=")
        );
        let text = result_text(&approved);
        assert!(text.contains("password [REDACTED]"), "{text}");
        assert!(text.contains("peer <ip>"), "{text}");
        assert!(!text.contains("s3cret"), "{text}");
        assert!(!text.contains("192.0.2.10"), "{text}");

        // Sensitive preview approval is required before the MCP client sees sensitive output.
        fixture.write_instructions(&v2_policy_markdown(
            "privacy:\n  redact_secrets: true\n  sensitive_output: ask\n  anonymize: false\n",
        ));
        let (refused, notifier) = call_tool_with_approval(
            &fixture,
            "read_terminal",
            json!({ "session": session.to_string() }),
            ApprovalDecision::Deny,
        );
        assert!(is_error(&refused));
        assert_eq!(
            result_text(&refused),
            "Sensitive output was not approved for sending."
        );
        let request = &notifier.requests.lock().unwrap()[0];
        assert_eq!(request.category, "sensitive-output");
        assert!(
            request.command.contains("password [REDACTED]"),
            "{}",
            request.command
        );
        assert!(!request.command.contains("s3cret"), "{}", request.command);

        let (sent, _) = call_tool_with_approval(
            &fixture,
            "read_terminal",
            json!({ "session": session.to_string() }),
            ApprovalDecision::RunOnce,
        );
        assert!(!is_error(&sent), "{}", result_text(&sent));
        assert!(result_text(&sent).contains("password [REDACTED]"));
        assert!(!result_text(&sent).contains("s3cret"));
    }

    #[test]
    fn v2_mcp_run_command_reasons_platform_and_rate_limit() {
        let fixture = Fixture::new();
        let (session, _received) = insert_echo_session(&fixture);
        fixture.write_instructions(&v2_policy_markdown("limits:\n  commands_per_minute: 1\n"));

        // Deny reasons surface to the client and never prompt.
        let denied = fixture.call_tool("run_command", run_arguments(session, "commit memory"));
        assert!(is_error(&denied));
        let text = result_text(&denied);
        assert!(text.contains("Matched deny pattern"), "{text}");
        assert!(text.contains("[command_deny]"), "{text}");
        assert!(fixture.manager.pending_approvals().unwrap().is_empty());

        // Unknown platform: an allowed command asks; approval runs it and the
        // per-minute window admits exactly one command.
        let (first, notifier) = call_with_approval(
            &fixture,
            run_arguments(session, "show version"),
            ApprovalDecision::RunOnce,
        );
        assert!(!is_error(&first), "{}", result_text(&first));
        assert_eq!(notifier.requests.lock().unwrap().len(), 1);

        let (second, _) = call_with_approval(
            &fixture,
            run_arguments(session, "show version"),
            ApprovalDecision::RunOnce,
        );
        assert!(is_error(&second));
        assert!(
            result_text(&second).contains("1 commands per minute"),
            "{}",
            result_text(&second)
        );
        assert!(
            result_text(&second).contains("[commands_per_minute]"),
            "{}",
            result_text(&second)
        );
    }

    #[test]
    fn v2_mcp_access_gate_device_identity_ask_and_output_cap() {
        let fixture = Fixture::new();
        let session = Uuid::new_v4();
        fixture.session_transcript(session, SessionKind::Ssh, b"router#");
        fixture.write_instructions(&v2_policy_markdown("mcp:\n  enabled: false\n"));
        let listed = fixture.call_tool("list_sessions", json!({}));
        assert!(is_error(&listed));
        assert!(
            result_text(&listed).contains("MCP access is disabled"),
            "{}",
            result_text(&listed)
        );
        assert!(result_text(&listed).contains("[mcp_disabled]"));
        let read = fixture.call_tool("read_terminal", json!({ "session": session.to_string() }));
        assert!(is_error(&read));
        assert!(result_text(&read).contains("[mcp_disabled]"));

        fixture.write_instructions(
            "---\nversion: 2\nautonomy: confirm\ntools:\n  read_terminal: allow\n  device_identity: ask\n  run_command: allow\ncommands:\n  default: ask\n---\nBody.\n",
        );
        let (result, notifier) = call_tool_with_approval(
            &fixture,
            "device_identity",
            json!({ "session": session.to_string() }),
            ApprovalDecision::RunOnce,
        );
        assert!(!is_error(&result), "{}", result_text(&result));
        assert!(result_text(&result).contains("\"platform\""));
        let request = &notifier.requests.lock().unwrap()[0];
        assert_eq!(request.category, "tool_ask");
        assert!(request.command.starts_with("device_identity(session="));
        assert!(request.reason.contains("[tool_ask]"), "{}", request.reason);

        let long = "a".repeat(1000);
        let capped_session = Uuid::new_v4();
        fixture.session_transcript(capped_session, SessionKind::Ssh, long.as_bytes());
        fixture.write_instructions(&v2_policy_markdown("limits:\n  max_output_bytes: 256\n"));
        let capped = fixture.call_tool(
            "read_terminal",
            json!({ "session": capped_session.to_string(), "lines": 400 }),
        );
        assert!(!is_error(&capped), "{}", result_text(&capped));
        assert!(
            result_text(&capped).len() <= 256,
            "len {}",
            result_text(&capped).len()
        );
        assert!(
            result_text(&capped).contains("truncated"),
            "{}",
            result_text(&capped)
        );
    }

    // -- scope and per-client permission tests ---------------------------

    #[test]
    fn tools_list_and_calls_are_limited_by_client_permissions() {
        let fixture = Fixture::new();
        let notifier = RecordingNotifier::default();
        let mut surface = fixture.surface(&notifier);
        surface.client.permissions = McpClientPermissions::read_only();

        let list = tauri::async_runtime::block_on(handle_payload(
            &surface,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {}
            })
            .to_string()
            .as_bytes(),
        ))
        .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert_eq!(
            names,
            vec!["list_sessions", "read_terminal", "device_identity"]
        );

        let call = tauri::async_runtime::block_on(handle_payload(
            &surface,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "run_command", "arguments": {} }
            })
            .to_string()
            .as_bytes(),
        ))
        .unwrap();
        assert_eq!(call["error"]["code"], -32001);
        assert!(
            call["error"]["message"]
                .as_str()
                .unwrap()
                .contains("not permitted")
        );

        surface.client.permissions = McpClientPermissions::default();
        let list = tauri::async_runtime::block_on(handle_payload(
            &surface,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/list",
                "params": {}
            })
            .to_string()
            .as_bytes(),
        ))
        .unwrap();
        assert!(list["result"]["tools"].as_array().unwrap().is_empty());
    }

    #[test]
    fn discovery_and_tool_calls_require_explicit_mcp_session_sharing() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONFIRM_POLICY);
        let id = Uuid::new_v4();
        let transcript = Arc::new(Mutex::new(Transcript::new()));
        {
            let mut transcript = transcript.lock().unwrap();
            transcript.push(b"secret output\r\n");
        }
        fixture
            .sessions
            .insert_for_test(id, SessionKind::Ssh, transcript);

        let list = fixture.call_tool("list_sessions", json!({}));
        assert!(!is_error(&list));
        assert!(!result_text(&list).contains(&id.to_string()));
        let read = fixture.call_tool("read_terminal", json!({ "session": id.to_string() }));
        assert!(is_error(&read));
        assert!(result_text(&read).contains("not shared with MCP"));
        let run = fixture.call_tool(
            "run_command",
            json!({ "session": id.to_string(), "command": "show version" }),
        );
        assert!(is_error(&run));
        assert!(result_text(&run).contains("not shared with MCP"));

        fixture
            .sessions
            .set_agent_share(
                id,
                crate::ssh::AgentShare {
                    builtin: false,
                    mcp: true,
                },
            )
            .unwrap();
        let list = fixture.call_tool("list_sessions", json!({}));
        assert!(result_text(&list).contains(&id.to_string()));
        let read = fixture.call_tool("read_terminal", json!({ "session": id.to_string() }));
        assert!(!is_error(&read));
        assert!(result_text(&read).contains("secret output"));

        // Revoking sharing hides it from discovery and blocks calls again.
        fixture
            .sessions
            .set_agent_share(
                id,
                crate::ssh::AgentShare {
                    builtin: false,
                    mcp: false,
                },
            )
            .unwrap();
        let list = fixture.call_tool("list_sessions", json!({}));
        assert!(!result_text(&list).contains(&id.to_string()));
        let read = fixture.call_tool("read_terminal", json!({ "session": id.to_string() }));
        assert!(is_error(&read));
        assert!(result_text(&read).contains("not shared with MCP"));
    }

    #[test]
    fn production_state_scope_enforces_inherited_folder_policy_on_mcp() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONFIRM_POLICY);
        let device = Uuid::new_v4();
        crate::profiles::Profiles::new(fixture._directory.path().to_owned())
            .apply_sync(
                vec![(
                    device,
                    serde_json::to_vec(&json!({
                        "id": device,
                        "name": "Core",
                        "group": "Lab / Core",
                        "host": "10.0.0.1",
                        "username": "netops"
                    }))
                    .unwrap(),
                )],
                vec![],
            )
            .unwrap();
        let (session, _received) = insert_echo_session(&fixture);
        fixture.sessions.set_profile_for_test(session, device);
        crate::agent_scope::ScopedPolicyStore::new(fixture._directory.path().to_owned())
            .save(
                "folder:Lab",
                "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: deny
  device_identity: deny
  run_command: allow
commands:
  default: deny
  allow:
    - \"show *\"
  deny:
    - \"show version\"
mcp:
  enabled: true
  shared_sessions_only: true
---
Lab folder policy.
",
            )
            .unwrap();

        let scope = StateScope {
            state: &fixture.agent,
            sessions: &fixture.sessions,
        };
        let notifier = RecordingNotifier::default();
        let surface = McpSurface {
            sessions: &fixture.sessions,
            agent: &fixture.agent,
            manager: &fixture.manager,
            notifier: Some(&notifier),
            client: fixture.client.clone(),
            scope: Some(&scope),
            connections: None,
        };
        let call = |name: &str, arguments: Value| {
            let payload = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            });
            let response = tauri::async_runtime::block_on(handle_payload(
                &surface,
                payload.to_string().as_bytes(),
            ))
            .unwrap();
            response["result"].clone()
        };

        let read = call("read_terminal", json!({ "session": session.to_string() }));
        assert!(is_error(&read));
        assert!(result_text(&read).contains("device or folder policy"));
        let identity = call("device_identity", json!({ "session": session.to_string() }));
        assert!(is_error(&identity));
        assert!(result_text(&identity).contains("device or folder policy"));
        let show = call(
            "run_command",
            json!({ "session": session.to_string(), "command": "show version" }),
        );
        assert!(is_error(&show));
        assert!(result_text(&show).contains("device or folder policy"));

        // Discovery still lists the session because the inherited folder policy
        // permits MCP access; setting its local MCP switch off removes it.
        let list = call("list_sessions", json!({}));
        assert!(result_text(&list).contains(&session.to_string()));
    }

    #[test]
    fn revoked_client_is_inactive_for_later_steps() {
        let fixture = Fixture::new();
        let notifier = RecordingNotifier::default();
        let surface = fixture.surface(&notifier);
        assert!(surface.ensure_client_active().is_ok());
        McpClientsStore::new(fixture._directory.path().to_owned())
            .revoke(fixture.client.id)
            .unwrap();
        assert!(surface.ensure_client_active().is_err());
    }

    #[test]
    fn mcp_decisions_are_audited_with_pseudonymous_ids_only() {
        let fixture = Fixture::new();
        let session = Uuid::new_v4();
        fixture.session_transcript(session, SessionKind::Ssh, b"super secret output\r\n");

        // Automatic allow.
        fixture.write_instructions(
            "---\nversion: 2\nautonomy: confirm\ntools:\n  read_terminal: allow\n  device_identity: allow\n  run_command: allow\ncommands:\n  default: ask\n---\nBody.\n",
        );
        let allowed = fixture.call_tool("read_terminal", json!({ "session": session.to_string() }));
        assert!(!is_error(&allowed), "{}", result_text(&allowed));

        // Policy deny.
        fixture.write_instructions(
            "---\nversion: 2\nautonomy: confirm\ntools:\n  read_terminal: deny\n  device_identity: allow\n  run_command: allow\ncommands:\n  default: ask\n---\nBody.\n",
        );
        let denied = fixture.call_tool("read_terminal", json!({ "session": session.to_string() }));
        assert!(is_error(&denied));

        // Tool ask: operator denial, then approval.
        fixture.write_instructions(
            "---\nversion: 2\nautonomy: confirm\ntools:\n  read_terminal: ask\n  device_identity: allow\n  run_command: allow\ncommands:\n  default: allow\n---\nBody.\n",
        );
        let (operator_denied, _) = call_tool_with_approval(
            &fixture,
            "read_terminal",
            json!({ "session": session.to_string() }),
            ApprovalDecision::Deny,
        );
        assert!(is_error(&operator_denied));
        let (operator_approved, _) = call_tool_with_approval(
            &fixture,
            "read_terminal",
            json!({ "session": session.to_string() }),
            ApprovalDecision::RunOnce,
        );
        assert!(
            !is_error(&operator_approved),
            "{}",
            result_text(&operator_approved)
        );

        let directory = fixture.agent.store().directory();
        let entries = crate::agent_audit::history(directory);
        assert_eq!(entries.len(), 4);
        // Newest first: approval, operator denial, policy deny, automatic allow.
        assert_eq!(entries[0].outcome, AuditOutcome::Approved);
        assert_eq!(entries[0].source, AuditSource::Approval);
        assert_eq!(entries[0].category, "tool_ask");
        assert_eq!(entries[1].outcome, AuditOutcome::Denied);
        assert_eq!(entries[1].source, AuditSource::Approval);
        assert_eq!(entries[2].outcome, AuditOutcome::Denied);
        assert_eq!(entries[2].source, AuditSource::Policy);
        assert!(
            entries[2]
                .rule_codes
                .iter()
                .any(|code| code == "tool_denied")
        );
        assert_eq!(entries[3].outcome, AuditOutcome::Auto);
        assert_eq!(entries[3].source, AuditSource::Policy);
        assert!(
            entries[3]
                .rule_codes
                .iter()
                .any(|code| code == "tool_allowed")
        );

        for entry in &entries {
            assert_eq!(entry.target, AuditTarget::Mcp);
            assert_eq!(entry.tool, "read_terminal");
            assert!(
                entry
                    .session
                    .as_deref()
                    .is_some_and(|id| id.starts_with("s-"))
            );
            assert!(
                entry
                    .client
                    .as_deref()
                    .is_some_and(|id| id.starts_with("c-"))
            );
        }
        assert_eq!(entries[0].session, entries[3].session);
        assert_eq!(entries[0].client, entries[3].client);

        let raw = fs::read_to_string(directory.join("agent-audit.json")).unwrap();
        assert!(!raw.contains(&session.to_string()));
        assert!(!raw.contains(&fixture.client.id.to_string()));
        assert!(!raw.contains("Test MCP client"));
        assert!(!raw.contains("super secret output"));
    }

    // ----- Saved-device connection lifecycle --------------------------------

    #[derive(Default)]
    struct FakeConnections {
        owned: Mutex<HashMap<Uuid, (String, Uuid)>>,
        agent_sessions: Mutex<std::collections::HashSet<Uuid>>,
        opened: Mutex<Vec<(Uuid, String, usize, Option<Uuid>)>>,
        closed: Mutex<Vec<(Uuid, String)>>,
        next_session: Mutex<Option<Uuid>>,
        open_failure: Mutex<Option<String>>,
        close_failure: Mutex<Option<String>>,
        revoke_client_on_open: Mutex<Option<(PathBuf, Uuid)>>,
        edit_profile_on_open: Mutex<Option<(PathBuf, Uuid)>>,
        leave_unowned_on_open: Mutex<bool>,
    }

    impl FakeConnections {
        fn own(&self, session: Uuid, owner: &str, device: Uuid) {
            self.agent_sessions.lock().unwrap().insert(session);
            self.owned
                .lock()
                .unwrap()
                .insert(session, (owner.to_owned(), device));
        }

        fn set_next(&self, session: Uuid) {
            *self.next_session.lock().unwrap() = Some(session);
        }

        fn opened_calls(&self) -> Vec<(Uuid, String, usize, Option<Uuid>)> {
            self.opened.lock().unwrap().clone()
        }

        fn closed_calls(&self) -> Vec<(Uuid, String)> {
            self.closed.lock().unwrap().clone()
        }
    }

    impl ConnectionBridge for FakeConnections {
        fn open<'a>(
            &'a self,
            device: Uuid,
            owner: &'a str,
            cap: usize,
            replacing: Option<Uuid>,
            _expected: &'a SavedSshDevice,
        ) -> Pin<Box<dyn Future<Output = Result<Uuid, String>> + Send + 'a>> {
            self.opened
                .lock()
                .unwrap()
                .push((device, owner.to_owned(), cap, replacing));
            let failure = self.open_failure.lock().unwrap().take();
            let result = if let Some(message) = failure {
                Err(message)
            } else {
                let revoke = self.revoke_client_on_open.lock().unwrap().take();
                if let Some((directory, client_id)) = revoke {
                    let _ = McpClientsStore::new(directory).revoke(client_id);
                }
                let edit = self.edit_profile_on_open.lock().unwrap().take();
                if let Some((path, device)) = edit {
                    rewrite_saved_ssh_device_host(&path, device, "192.0.2.99");
                }
                let session = self
                    .next_session
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or_else(Uuid::new_v4);
                self.agent_sessions.lock().unwrap().insert(session);
                if let Some(old) = replacing {
                    self.owned.lock().unwrap().remove(&old);
                }
                if !*self.leave_unowned_on_open.lock().unwrap() {
                    self.owned
                        .lock()
                        .unwrap()
                        .insert(session, (owner.to_owned(), device));
                }
                Ok(session)
            };
            Box::pin(async move { result })
        }

        fn close(&self, session: Uuid, owner: &str) -> Result<(), String> {
            self.closed
                .lock()
                .unwrap()
                .push((session, owner.to_owned()));
            let failure = self.close_failure.lock().unwrap().take();
            let allowed = self
                .owned
                .lock()
                .unwrap()
                .get(&session)
                .is_some_and(|(current, _)| current == owner);
            if !allowed {
                return Err("This session is not owned by this client.".into());
            }
            self.owned.lock().unwrap().remove(&session);
            if let Some(message) = failure {
                return Err(message);
            }
            Ok(())
        }

        fn owned_device(&self, session: Uuid, owner: &str) -> Option<Uuid> {
            self.owned
                .lock()
                .unwrap()
                .get(&session)
                .filter(|(current, _)| current == owner)
                .map(|(_, device)| *device)
        }

        fn visible_to(&self, session: Uuid, owner: &str) -> bool {
            if self.agent_sessions.lock().unwrap().contains(&session) {
                return self
                    .owned
                    .lock()
                    .unwrap()
                    .get(&session)
                    .is_some_and(|(current, _)| current == owner);
            }
            true
        }
    }

    const CONNECTIONS_POLICY: &str = "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: allow
  device_identity: allow
  run_command: allow
commands:
  default: deny
mcp:
  enabled: true
  shared_sessions_only: false
connections:
  list_devices: allow
  open_session: allow
  close_session: allow
  reconnect_session: allow
  max_concurrent_sessions: 4
---
Body.
";

    const LOCAL_CONNECTIONS_ALLOW: &str = "connections:
  list_devices: allow
  open_session: allow
  close_session: allow
  reconnect_session: allow
  max_concurrent_sessions: 2";

    fn save_local_policy(fixture: &Fixture, key: &str, body: &str) {
        let markdown = format!("---\nversion: 2\nautonomy: confirm\n{body}\n---\nLocal grant.\n");
        crate::agent_scope::ScopedPolicyStore::new(fixture._directory.path().to_owned())
            .save(key, &markdown)
            .unwrap();
    }

    fn add_saved_ssh_device(fixture: &Fixture, id: Uuid, name: &str, folder: &str) {
        add_saved_ssh_device_in(fixture._directory.path(), id, name, folder);
    }

    fn add_saved_ssh_device_in(directory: &Path, id: Uuid, name: &str, folder: &str) {
        crate::profiles::Profiles::new(directory.to_owned())
            .apply_sync(
                vec![(
                    id,
                    serde_json::to_vec(&json!({
                        "id": id,
                        "name": name,
                        "group": folder,
                        "host": "192.0.2.10",
                        "username": "netops",
                        "port": 22,
                        "protocol": "ssh"
                    }))
                    .unwrap(),
                )],
                vec![],
            )
            .unwrap();
    }

    fn rewrite_saved_ssh_device_host(directory: &std::path::Path, id: Uuid, host: &str) {
        let path = directory.join("profiles.json");
        let mut entries: Vec<Value> = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        for entry in &mut entries {
            if entry["id"].as_str() == Some(id.to_string().as_str()) {
                entry["host"] = json!(host);
            }
        }
        fs::write(&path, serde_json::to_vec(&entries).unwrap()).unwrap();
    }

    fn lifecycle_client(fixture: &Fixture) -> McpClient {
        McpClientsStore::new(fixture._directory.path().to_owned())
            .update_permissions(
                fixture.client.id,
                McpClientPermissions::full_with_connections(),
            )
            .unwrap()
    }

    fn lifecycle_surface<'a>(
        fixture: &'a Fixture,
        notifier: &'a RecordingNotifier,
        connections: Option<&'a dyn ConnectionBridge>,
        client: McpClient,
    ) -> McpSurface<'a> {
        McpSurface {
            sessions: &fixture.sessions,
            agent: &fixture.agent,
            manager: &fixture.manager,
            notifier: Some(notifier),
            client,
            scope: None,
            connections,
        }
    }

    struct HookedDrive<'a> {
        future: Pin<Box<dyn Future<Output = Option<Value>> + 'a>>,
        fixture: &'a Fixture,
        notifier: &'a RecordingNotifier,
        decision: ApprovalDecision,
        acted: bool,
        hook: Option<Box<dyn FnOnce() + 'a>>,
    }

    impl Future for HookedDrive<'_> {
        type Output = Option<Value>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            if !this.acted
                && let Some(pending) = this.fixture.manager.first_pending()
            {
                if let Some(hook) = this.hook.take() {
                    hook();
                }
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

    fn call_with_lifecycle<'a>(
        fixture: &'a Fixture,
        surface: &'a McpSurface<'a>,
        notifier: &'a RecordingNotifier,
        name: &str,
        arguments: Value,
        decision: ApprovalDecision,
        hook: Option<Box<dyn FnOnce() + 'a>>,
    ) -> Value {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        })
        .to_string();
        let future: Pin<Box<dyn Future<Output = Option<Value>> + '_>> =
            Box::pin(handle_payload(surface, payload.as_bytes()));
        let drive = HookedDrive {
            future,
            fixture,
            notifier,
            decision,
            acted: false,
            hook,
        };
        tauri::async_runtime::block_on(drive).expect("a tools/call response")
    }

    fn call_lifecycle<'a>(
        fixture: &'a Fixture,
        surface: &'a McpSurface<'a>,
        notifier: &'a RecordingNotifier,
        name: &str,
        arguments: Value,
        decision: ApprovalDecision,
    ) -> Value {
        call_with_lifecycle(fixture, surface, notifier, name, arguments, decision, None)
    }

    fn rpc_response(surface: &McpSurface<'_>, message: Value) -> Value {
        tauri::async_runtime::block_on(handle_payload(
            surface,
            message.to_string().as_bytes(),
        ))
        .unwrap()
    }

    fn tool_call_response(surface: &McpSurface<'_>, name: &str, arguments: Value) -> Value {
        rpc_response(
            surface,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }),
        )
    }

    #[test]
    fn lifecycle_tools_require_per_client_opt_in_and_exclude_legacy() {
        let fixture = Fixture::new();
        let notifier = RecordingNotifier::default();
        let connections = FakeConnections::default();

        // Default fixture client has the original four tools only.
        let surface = lifecycle_surface(
            &fixture,
            &notifier,
            Some(&connections),
            fixture.client.clone(),
        );
        let listed = rpc_response(
            &surface,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
        );
        let names: Vec<&str> = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str())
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
        for tool in [
            "list_devices",
            "open_session",
            "close_session",
            "reconnect_session",
        ] {
            let response = tool_call_response(&surface, tool, json!({}));
            assert_eq!(response["error"]["code"], -32001, "{tool}");
            assert!(
                response["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("not permitted")
            );
        }
        // The legacy default token client never receives lifecycle tools.
        let legacy = McpClient::legacy();
        for tool in [
            "list_devices",
            "open_session",
            "close_session",
            "reconnect_session",
        ] {
            assert!(!legacy.permissions.allows(tool));
        }

        // Opting the client in exposes all eight tools.
        let client = lifecycle_client(&fixture);
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);
        let listed = rpc_response(
            &surface,
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {} }),
        );
        let names: Vec<&str> = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "list_sessions",
                "read_terminal",
                "device_identity",
                "run_command",
                "list_devices",
                "open_session",
                "close_session",
                "reconnect_session"
            ]
        );
    }

    #[test]
    fn lifecycle_arguments_are_validated_before_any_side_effect() {
        let fixture = Fixture::new();
        let notifier = RecordingNotifier::default();
        let connections = FakeConnections::default();
        let client = lifecycle_client(&fixture);
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);
        let session = Uuid::new_v4().to_string();
        let device = Uuid::new_v4().to_string();
        let cases = [
            ("list_devices", json!({}), "folder is required"),
            (
                "list_devices",
                json!({ "folder": "  " }),
                "folder must be a non-empty path",
            ),
            (
                "list_devices",
                json!({ "folder": "Lab", "recursive": "yes" }),
                "recursive must be a boolean",
            ),
            (
                "list_devices",
                json!({ "folder": "Lab", "extra": 1 }),
                "unknown argument \"extra\"",
            ),
            (
                "open_session",
                json!({}),
                "device must be a valid saved device id",
            ),
            (
                "open_session",
                json!({ "device": "nope" }),
                "device must be a valid saved device id",
            ),
            (
                "open_session",
                json!({ "device": device, "extra": 1 }),
                "unknown argument \"extra\"",
            ),
            (
                "close_session",
                json!({}),
                "session must be a valid session id",
            ),
            (
                "close_session",
                json!({ "session": "nope" }),
                "session must be a valid session id",
            ),
            (
                "close_session",
                json!({ "session": session, "extra": 1 }),
                "unknown argument \"extra\"",
            ),
            (
                "reconnect_session",
                json!({}),
                "session must be a valid session id",
            ),
            (
                "reconnect_session",
                json!({ "session": "nope" }),
                "session must be a valid session id",
            ),
        ];
        for (tool, arguments, expected) in cases {
            let result = tool_call_response(&surface, tool, arguments)["result"].clone();
            assert!(is_error(&result), "{tool}: {}", result_text(&result));
            let text = result_text(&result);
            assert!(
                text.starts_with(&format!("Invalid {tool} arguments: ")),
                "{text}"
            );
            assert!(text.contains(expected), "{text} did not contain {expected}");
        }
        assert!(connections.opened_calls().is_empty());
        assert!(connections.closed_calls().is_empty());
        assert!(fixture.manager.pending_approvals().unwrap().is_empty());
    }

    #[test]
    fn lifecycle_tools_require_v2_mcp_and_a_connections_section() {
        let fixture = Fixture::new();
        let notifier = RecordingNotifier::default();
        let connections = FakeConnections::default();
        let client = lifecycle_client(&fixture);
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);
        let device = Uuid::new_v4().to_string();
        let call = |tool: &str, arguments: Value| {
            tool_call_response(&surface, tool, arguments)["result"].clone()
        };

        // No policy file at all.
        for (tool, arguments) in [
            ("list_devices", json!({ "folder": "Lab" })),
            ("open_session", json!({ "device": device })),
        ] {
            let result = call(tool, arguments);
            assert!(is_error(&result));
            assert_eq!(
                result_text(&result),
                "Connections are not enabled for MCP clients."
            );
        }
        // Version 2 policy without a connections section.
        fixture.write_instructions(&v2_policy_markdown(""));
        let result = call("list_devices", json!({ "folder": "Lab" }));
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "Connections are not enabled for MCP clients."
        );
        // MCP disabled globally.
        fixture.write_instructions(
            "---\nversion: 2\nautonomy: confirm\nmcp:\n  enabled: false\nconnections:\n  list_devices: allow\n  open_session: allow\n---\nBody.\n",
        );
        let result = call("list_devices", json!({ "folder": "Lab" }));
        assert!(is_error(&result));
        assert!(
            result_text(&result).contains("MCP access is disabled"),
            "{}",
            result_text(&result)
        );
        // Section present but an action omitted defaults to deny.
        fixture.write_instructions(
            "---\nversion: 2\nautonomy: confirm\nmcp:\n  enabled: true\nconnections:\n  open_session: allow\n---\nBody.\n",
        );
        let result = call("list_devices", json!({ "folder": "Lab" }));
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "Connections are not enabled for MCP clients."
        );
        // open_session is allowed globally, but with no local grant it stays denied.
        let result = call("open_session", json!({ "device": device }));
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "This saved device is not authorized for this MCP client."
        );
        assert!(connections.opened_calls().is_empty());
        assert!(notifier.requests.lock().unwrap().is_empty());
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(entries.iter().any(|entry| {
            entry.tool == "list_devices"
                && entry
                    .rule_codes
                    .iter()
                    .any(|code| code == "connection_denied")
        }));
    }

    #[test]
    fn list_devices_returns_only_locally_granted_saved_ssh_devices() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let lab = Uuid::new_v4();
        let sub = Uuid::new_v4();
        let denied = Uuid::new_v4();
        let other = Uuid::new_v4();
        add_saved_ssh_device(&fixture, lab, "Core", "Lab");
        add_saved_ssh_device(&fixture, sub, "Edge", "Lab/Sub");
        add_saved_ssh_device(&fixture, denied, "Blocked", "Lab/Sub");
        add_saved_ssh_device(&fixture, other, "Elsewhere", "Other");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        // A device-level connections section that omits list_devices denies it.
        save_local_policy(
            &fixture,
            &format!("device:{denied}"),
            "connections:\n  open_session: allow\n  max_concurrent_sessions: 1",
        );
        let notifier = RecordingNotifier::default();
        let connections = FakeConnections::default();
        let client = lifecycle_client(&fixture);
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);
        let list = |arguments: Value| {
            let result = tool_call_response(&surface, "list_devices", arguments)["result"].clone();
            assert!(!is_error(&result), "{}", result_text(&result));
            serde_json::from_str::<Value>(result_text(&result)).unwrap()
        };
        let direct = list(json!({ "folder": "Lab" }));
        assert_eq!(
            direct,
            json!([{ "id": lab.to_string(), "name": "Core", "folder": "Lab" }])
        );
        let subtree = list(json!({ "folder": "Lab", "recursive": true }));
        assert_eq!(
            subtree,
            json!([
                { "id": lab.to_string(), "name": "Core", "folder": "Lab" },
                { "id": sub.to_string(), "name": "Edge", "folder": "Lab/Sub" }
            ])
        );
        // Folders without any local connections grant list nothing.
        let none = list(json!({ "folder": "Other" }));
        assert_eq!(none, json!([]));
        // A malformed folder path fails closed without leaking local detail.
        let invalid = tool_call_response(
            &surface,
            "list_devices",
            json!({ "folder": "Lab//Broken" }),
        )["result"]
            .clone();
        assert!(is_error(&invalid));
        assert_eq!(
            result_text(&invalid),
            "No saved devices are available for this request."
        );
        assert!(fixture.manager.pending_approvals().unwrap().is_empty());
        assert!(notifier.requests.lock().unwrap().is_empty());
        assert!(connections.opened_calls().is_empty());
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(entries.iter().any(|entry| {
            entry.tool == "list_devices"
                && entry.outcome == AuditOutcome::Auto
                && entry.rule_codes.iter().any(|code| code == "connection_list")
        }));
        assert!(entries.iter().any(|entry| {
            entry.tool == "list_devices"
                && entry.outcome == AuditOutcome::Denied
                && entry
                    .rule_codes
                    .iter()
                    .any(|code| code == "connection_not_granted")
        }));
    }

    #[test]
    fn list_devices_waits_for_consent_when_a_local_grant_asks() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(
            &fixture,
            "folder:Lab",
            "connections:\n  list_devices: ask\n  open_session: allow\n  close_session: allow\n  reconnect_session: allow\n  max_concurrent_sessions: 2",
        );
        let connections = FakeConnections::default();
        let client = lifecycle_client(&fixture);
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client.clone());
        let denied = call_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "list_devices",
            json!({ "folder": "Lab" }),
            ApprovalDecision::Deny,
        )["result"]
            .clone();
        assert!(is_error(&denied));
        assert_eq!(result_text(&denied), "The operator denied this request.");
        let request = &notifier.requests.lock().unwrap()[0];
        assert_eq!(request.category, "connection_list");
        assert_eq!(request.session_name, "Lab");

        let allow_notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &allow_notifier, Some(&connections), client);
        let allowed = call_lifecycle(
            &fixture,
            &surface,
            &allow_notifier,
            "list_devices",
            json!({ "folder": "Lab" }),
            ApprovalDecision::RunOnce,
        )["result"]
            .clone();
        assert!(!is_error(&allowed), "{}", result_text(&allowed));
        let parsed: Value = serde_json::from_str(result_text(&allowed)).unwrap();
        assert_eq!(
            parsed,
            json!([{ "id": device.to_string(), "name": "Core", "folder": "Lab" }])
        );
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(entries.iter().any(|entry| {
            entry.tool == "list_devices"
                && entry.outcome == AuditOutcome::Approved
                && entry
                    .rule_codes
                    .iter()
                    .any(|code| code == "connection_list")
        }));
    }

    #[test]
    fn list_devices_waits_for_consent_when_the_global_policy_asks() {
        let fixture = Fixture::new();
        fixture.write_instructions(&CONNECTIONS_POLICY.replace(
            "list_devices: allow",
            "list_devices: ask",
        ));
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let client = lifecycle_client(&fixture);
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client.clone());
        let denied = call_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "list_devices",
            json!({ "folder": "Lab" }),
            ApprovalDecision::Deny,
        )["result"]
            .clone();
        assert!(is_error(&denied));
        assert_eq!(result_text(&denied), "The operator denied this request.");
        assert_eq!(
            notifier.requests.lock().unwrap()[0].category,
            "connection_list"
        );

        let allow_notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &allow_notifier, Some(&connections), client);
        let allowed = call_lifecycle(
            &fixture,
            &surface,
            &allow_notifier,
            "list_devices",
            json!({ "folder": "Lab" }),
            ApprovalDecision::RunOnce,
        )["result"]
            .clone();
        assert!(!is_error(&allowed), "{}", result_text(&allowed));
        let parsed: Value = serde_json::from_str(result_text(&allowed)).unwrap();
        assert_eq!(
            parsed,
            json!([{ "id": device.to_string(), "name": "Core", "folder": "Lab" }])
        );
    }

    #[test]
    fn list_devices_consent_covers_mixed_local_folders() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let direct = Uuid::new_v4();
        let asking = Uuid::new_v4();
        add_saved_ssh_device(&fixture, direct, "Core", "Lab");
        add_saved_ssh_device(&fixture, asking, "Edge", "Lab/Ask");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        save_local_policy(
            &fixture,
            "folder:Lab/Ask",
            "connections:\n  list_devices: ask",
        );
        let connections = FakeConnections::default();
        let client = lifecycle_client(&fixture);

        // A non-recursive listing never reaches the asking child folder.
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client.clone());
        let direct_only = tool_call_response(
            &surface,
            "list_devices",
            json!({ "folder": "Lab" }),
        )["result"]
            .clone();
        assert!(!is_error(&direct_only), "{}", result_text(&direct_only));
        assert!(notifier.requests.lock().unwrap().is_empty());
        let parsed: Value = serde_json::from_str(result_text(&direct_only)).unwrap();
        assert_eq!(
            parsed,
            json!([{ "id": direct.to_string(), "name": "Core", "folder": "Lab" }])
        );

        // Including the asking folder requires one consent card for the listing.
        let deny_notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &deny_notifier, Some(&connections), client.clone());
        let denied = call_lifecycle(
            &fixture,
            &surface,
            &deny_notifier,
            "list_devices",
            json!({ "folder": "Lab", "recursive": true }),
            ApprovalDecision::Deny,
        )["result"]
            .clone();
        assert!(is_error(&denied));
        assert_eq!(result_text(&denied), "The operator denied this request.");
        assert_eq!(
            deny_notifier.requests.lock().unwrap()[0].category,
            "connection_list"
        );

        let allow_notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &allow_notifier, Some(&connections), client);
        let allowed = call_lifecycle(
            &fixture,
            &surface,
            &allow_notifier,
            "list_devices",
            json!({ "folder": "Lab", "recursive": true }),
            ApprovalDecision::RunOnce,
        )["result"]
            .clone();
        assert!(!is_error(&allowed), "{}", result_text(&allowed));
        let parsed: Value = serde_json::from_str(result_text(&allowed)).unwrap();
        assert_eq!(
            parsed,
            json!([
                { "id": direct.to_string(), "name": "Core", "folder": "Lab" },
                { "id": asking.to_string(), "name": "Edge", "folder": "Lab/Ask" }
            ])
        );
    }

    #[test]
    fn list_devices_revalidates_without_returning_devices_added_while_waiting() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let listed = Uuid::new_v4();
        let added = Uuid::new_v4();
        add_saved_ssh_device(&fixture, listed, "Core", "Lab");
        save_local_policy(
            &fixture,
            "folder:Lab",
            "connections:\n  list_devices: ask\n  max_concurrent_sessions: 2",
        );
        let connections = FakeConnections::default();
        let client = lifecycle_client(&fixture);
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client.clone());
        let directory = fixture._directory.path().to_owned();
        let hook = Box::new(move || {
            add_saved_ssh_device_in(&directory, added, "Late", "Lab");
        });
        let allowed = call_with_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "list_devices",
            json!({ "folder": "Lab" }),
            ApprovalDecision::RunOnce,
            Some(hook),
        )["result"]
            .clone();
        assert!(!is_error(&allowed), "{}", result_text(&allowed));
        let parsed: Value = serde_json::from_str(result_text(&allowed)).unwrap();
        assert_eq!(
            parsed,
            json!([{ "id": listed.to_string(), "name": "Core", "folder": "Lab" }])
        );

        // Removing the grant while the card waits still fails closed.
        let approvals_before = crate::agent_audit::history(fixture.agent.store().directory())
            .iter()
            .filter(|entry| {
                entry.tool == "list_devices" && entry.outcome == AuditOutcome::Approved
            })
            .count();
        let removed_notifier = RecordingNotifier::default();
        let surface =
            lifecycle_surface(&fixture, &removed_notifier, Some(&connections), client);
        let directory = fixture._directory.path().to_owned();
        let hook = Box::new(move || {
            crate::agent_scope::ScopedPolicyStore::new(directory)
                .remove("folder:Lab")
                .unwrap();
        });
        let removed = call_with_lifecycle(
            &fixture,
            &surface,
            &removed_notifier,
            "list_devices",
            json!({ "folder": "Lab" }),
            ApprovalDecision::RunOnce,
            Some(hook),
        )["result"]
            .clone();
        assert!(is_error(&removed));
        let approvals_after = crate::agent_audit::history(fixture.agent.store().directory())
            .iter()
            .filter(|entry| {
                entry.tool == "list_devices" && entry.outcome == AuditOutcome::Approved
            })
            .count();
        assert_eq!(approvals_after, approvals_before);
    }

    #[test]
    fn open_session_requires_consent_and_returns_the_authenticated_session() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let expected_session = Uuid::new_v4();
        connections.set_next(expected_session);
        let owner = fixture.client.id.hyphenated().to_string();
        let client = lifecycle_client(&fixture);

        // Operator denial creates no session and never calls the bridge.
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client.clone());
        let denied = call_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "open_session",
            json!({ "device": device.to_string() }),
            ApprovalDecision::Deny,
        )["result"]
            .clone();
        assert!(is_error(&denied));
        assert_eq!(result_text(&denied), "The operator denied this request.");
        assert!(connections.opened_calls().is_empty());
        let request = &notifier.requests.lock().unwrap()[0];
        assert_eq!(request.category, "connection_open");
        assert_eq!(request.session, device);
        assert_eq!(request.session_name, "Core");
        assert!(request.command.contains("Core"));
        assert_eq!(
            request.choices,
            vec![ApprovalDecision::RunOnce, ApprovalDecision::Deny]
        );
        assert!(fixture.manager.pending_approvals().unwrap().is_empty());

        // Approval opens through the bridge with the local cap and returns the id.
        let approved_notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(
            &fixture,
            &approved_notifier,
            Some(&connections),
            client,
        );
        let approved = call_lifecycle(
            &fixture,
            &surface,
            &approved_notifier,
            "open_session",
            json!({ "device": device.to_string() }),
            ApprovalDecision::RunOnce,
        )["result"]
            .clone();
        assert!(!is_error(&approved), "{}", result_text(&approved));
        let parsed: Value = serde_json::from_str(result_text(&approved)).unwrap();
        assert_eq!(parsed["session"], expected_session.to_string());
        assert_eq!(parsed["name"], "Core");
        assert_eq!(parsed["folder"], "Lab");
        assert_eq!(
            connections.opened_calls(),
            vec![(device, owner.clone(), 2usize, None)]
        );
        assert_eq!(
            connections.owned_device(expected_session, &owner),
            Some(device)
        );
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(entries.iter().any(|entry| {
            entry.tool == "open_session"
                && entry.outcome == AuditOutcome::Denied
                && entry.rule_codes.iter().any(|code| code == "connection_open")
        }));
        assert!(entries.iter().any(|entry| {
            entry.tool == "open_session"
                && entry.outcome == AuditOutcome::Approved
                && entry.rule_codes.iter().any(|code| code == "connection_open")
        }));
    }

    #[test]
    fn open_session_requires_a_local_grant_and_a_saved_ssh_device() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        let connections = FakeConnections::default();
        let client = lifecycle_client(&fixture);
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client.clone());
        let open = |device: Uuid| {
            tool_call_response(
                &surface,
                "open_session",
                json!({ "device": device.to_string() }),
            )["result"]
                .clone()
        };
        // Saved device without a local connections section.
        let result = open(device);
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "This saved device is not authorized for this MCP client."
        );
        // Unknown device is equally neutral.
        let result = open(Uuid::new_v4());
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "This saved device is not authorized for this MCP client."
        );
        // An ancestor deny wins over a descendant grant.
        let ancestor = Uuid::new_v4();
        add_saved_ssh_device(&fixture, ancestor, "Deep", "Prod/Lab");
        save_local_policy(
            &fixture,
            "folder:Prod",
            "connections:\n  open_session: deny\n  max_concurrent_sessions: 2",
        );
        save_local_policy(&fixture, "folder:Prod/Lab", LOCAL_CONNECTIONS_ALLOW);
        let result = open(ancestor);
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "This saved device is not authorized for this MCP client."
        );
        assert!(notifier.requests.lock().unwrap().is_empty());
        assert!(fixture.manager.pending_approvals().unwrap().is_empty());
        assert!(connections.opened_calls().is_empty());
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(entries.iter().any(|entry| {
            entry.tool == "open_session"
                && entry.outcome == AuditOutcome::Denied
                && entry
                    .rule_codes
                    .iter()
                    .any(|code| code == "connection_not_granted")
        }));
    }

    #[test]
    fn revoked_client_or_removed_grant_during_consent_never_opens() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let client = lifecycle_client(&fixture);
        let store = McpClientsStore::new(fixture._directory.path().to_owned());
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client.clone());
        let revoke = store.clone();
        let hook = Box::new(move || {
            revoke.revoke(client.id).unwrap();
        });
        let result = call_with_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "open_session",
            json!({ "device": device.to_string() }),
            ApprovalDecision::RunOnce,
            Some(hook),
        )["result"]
            .clone();
        assert!(is_error(&result));
        assert!(
            result_text(&result).contains("revoked"),
            "{}",
            result_text(&result)
        );
        assert!(connections.opened_calls().is_empty());
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(entries.iter().any(|entry| {
            entry.tool == "open_session"
                && entry
                    .rule_codes
                    .iter()
                    .any(|code| code == "client_revoked")
        }));

        // Removing the local grant while the card waits also fails closed.
        let (second, _token) = store
            .create("Second", McpClientPermissions::full_with_connections())
            .unwrap();
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), second);
        let directory = fixture._directory.path().to_owned();
        let hook = Box::new(move || {
            crate::agent_scope::ScopedPolicyStore::new(directory)
                .remove("folder:Lab")
                .unwrap();
        });
        let result = call_with_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "open_session",
            json!({ "device": device.to_string() }),
            ApprovalDecision::RunOnce,
            Some(hook),
        )["result"]
            .clone();
        assert!(is_error(&result));
        assert!(connections.opened_calls().is_empty());
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(!entries.iter().any(|entry| {
            entry.tool == "open_session" && entry.outcome == AuditOutcome::Approved
        }));
    }

    #[test]
    fn open_session_closes_the_fresh_session_when_the_client_is_revoked_during_connect() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let fresh = Uuid::new_v4();
        connections.set_next(fresh);
        *connections.revoke_client_on_open.lock().unwrap() =
            Some((fixture._directory.path().to_owned(), fixture.client.id));
        let owner = fixture.client.id.hyphenated().to_string();
        let client = lifecycle_client(&fixture);
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);
        let result = call_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "open_session",
            json!({ "device": device.to_string() }),
            ApprovalDecision::RunOnce,
        )["result"]
            .clone();
        assert!(is_error(&result));
        assert!(
            result_text(&result).contains("revoked"),
            "{}",
            result_text(&result)
        );
        assert_eq!(connections.opened_calls().len(), 1);
        assert_eq!(connections.closed_calls(), vec![(fresh, owner.clone())]);
        assert!(connections.owned_device(fresh, &owner).is_none());
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(entries.iter().any(|entry| {
            entry.tool == "open_session"
                && entry
                    .rule_codes
                    .iter()
                    .any(|code| code == "client_revoked")
        }));
        assert!(!entries.iter().any(|entry| {
            entry.tool == "open_session" && entry.outcome == AuditOutcome::Approved
        }));
    }

    #[test]
    fn close_session_only_closes_sessions_owned_by_the_same_client() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let owner = fixture.client.id.hyphenated().to_string();
        let owned = Uuid::new_v4();
        connections.own(owned, &owner, device);
        fixture.session_transcript(owned, SessionKind::Ssh, b"");
        // A manual session shared with MCP is not agent-owned.
        let manual = Uuid::new_v4();
        fixture.session_transcript(manual, SessionKind::Ssh, b"");
        let client = lifecycle_client(&fixture);
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);

        // Another client cannot close a session it does not own.
        let (other, _token) = McpClientsStore::new(fixture._directory.path().to_owned())
            .create("Other", McpClientPermissions::full_with_connections())
            .unwrap();
        let other_surface = lifecycle_surface(&fixture, &notifier, Some(&connections), other);
        let denied = tool_call_response(
            &other_surface,
            "close_session",
            json!({ "session": owned.to_string() }),
        )["result"]
            .clone();
        assert!(is_error(&denied));
        assert_eq!(
            result_text(&denied),
            "This session cannot be closed by this MCP client."
        );
        assert!(connections.closed_calls().is_empty());

        // Manual sessions cannot be closed through the lifecycle tool.
        let manual_result = tool_call_response(
            &surface,
            "close_session",
            json!({ "session": manual.to_string() }),
        )["result"]
            .clone();
        assert!(is_error(&manual_result));
        assert_eq!(
            result_text(&manual_result),
            "This session cannot be closed by this MCP client."
        );

        // The owner closes its session without a prompt when policy allows.
        let closed = tool_call_response(
            &surface,
            "close_session",
            json!({ "session": owned.to_string() }),
        )["result"]
            .clone();
        assert!(!is_error(&closed), "{}", result_text(&closed));
        assert_eq!(
            serde_json::from_str::<Value>(result_text(&closed)).unwrap()["closed"],
            owned.to_string()
        );
        assert_eq!(connections.closed_calls(), vec![(owned, owner.clone())]);
        assert!(connections.owned_device(owned, &owner).is_none());
        assert!(notifier.requests.lock().unwrap().is_empty());
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(entries.iter().any(|entry| {
            entry.tool == "close_session"
                && entry.outcome == AuditOutcome::Auto
                && entry
                    .rule_codes
                    .iter()
                    .any(|code| code == "connection_close")
        }));
        assert!(entries.iter().any(|entry| {
            entry.tool == "close_session"
                && entry.outcome == AuditOutcome::Denied
                && entry
                    .rule_codes
                    .iter()
                    .any(|code| code == "connection_not_owned")
        }));
    }

    #[test]
    fn close_session_waits_for_consent_when_the_policy_asks() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(
            &fixture,
            "folder:Lab",
            "connections:\n  list_devices: allow\n  open_session: allow\n  close_session: ask\n  reconnect_session: allow\n  max_concurrent_sessions: 2",
        );
        let connections = FakeConnections::default();
        let owner = fixture.client.id.hyphenated().to_string();
        let session = Uuid::new_v4();
        connections.own(session, &owner, device);
        fixture.session_transcript(session, SessionKind::Ssh, b"");
        let client = lifecycle_client(&fixture);

        let deny_notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &deny_notifier, Some(&connections), client.clone());
        let denied = call_lifecycle(
            &fixture,
            &surface,
            &deny_notifier,
            "close_session",
            json!({ "session": session.to_string() }),
            ApprovalDecision::Deny,
        )["result"]
            .clone();
        assert!(is_error(&denied));
        assert_eq!(result_text(&denied), "The operator denied this request.");
        assert!(connections.closed_calls().is_empty());
        assert_eq!(
            deny_notifier.requests.lock().unwrap()[0].category,
            "connection_close"
        );

        let allow_notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &allow_notifier, Some(&connections), client);
        let allowed = call_lifecycle(
            &fixture,
            &surface,
            &allow_notifier,
            "close_session",
            json!({ "session": session.to_string() }),
            ApprovalDecision::RunOnce,
        )["result"]
            .clone();
        assert!(!is_error(&allowed), "{}", result_text(&allowed));
        assert_eq!(connections.closed_calls(), vec![(session, owner)]);
    }

    #[test]
    fn reconnect_session_replaces_only_a_live_owned_session_after_consent() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let owner = fixture.client.id.hyphenated().to_string();
        let session = Uuid::new_v4();
        connections.own(session, &owner, device);
        fixture.session_transcript(session, SessionKind::Ssh, b"");
        let manual = Uuid::new_v4();
        fixture.session_transcript(manual, SessionKind::Ssh, b"");
        let client = lifecycle_client(&fixture);

        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client.clone());
        let not_owned = tool_call_response(
            &surface,
            "reconnect_session",
            json!({ "session": manual.to_string() }),
        )["result"]
            .clone();
        assert!(is_error(&not_owned));
        assert_eq!(
            result_text(&not_owned),
            "This session cannot be reconnected by this MCP client."
        );
        assert!(notifier.requests.lock().unwrap().is_empty());

        // Operator denial leaves the old session untouched.
        let deny_notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &deny_notifier, Some(&connections), client.clone());
        let denied = call_lifecycle(
            &fixture,
            &surface,
            &deny_notifier,
            "reconnect_session",
            json!({ "session": session.to_string() }),
            ApprovalDecision::Deny,
        )["result"]
            .clone();
        assert!(is_error(&denied));
        assert_eq!(result_text(&denied), "The operator denied this request.");
        assert!(connections.opened_calls().is_empty());
        assert_eq!(connections.owned_device(session, &owner), Some(device));
        let request = &deny_notifier.requests.lock().unwrap()[0];
        assert_eq!(request.category, "connection_reconnect");
        assert_eq!(request.session, session);
        assert_eq!(request.session_name, "Core");

        // Approval opens a fresh connection replacing the same owned session.
        let fresh = Uuid::new_v4();
        connections.set_next(fresh);
        let allow_notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &allow_notifier, Some(&connections), client);
        let approved = call_lifecycle(
            &fixture,
            &surface,
            &allow_notifier,
            "reconnect_session",
            json!({ "session": session.to_string() }),
            ApprovalDecision::RunOnce,
        )["result"]
            .clone();
        assert!(!is_error(&approved), "{}", result_text(&approved));
        let parsed: Value = serde_json::from_str(result_text(&approved)).unwrap();
        assert_eq!(parsed["session"], fresh.to_string());
        assert_eq!(parsed["replaced"], session.to_string());
        assert_eq!(
            connections.opened_calls(),
            vec![(device, owner.clone(), 2usize, Some(session))]
        );
        assert_eq!(connections.owned_device(session, &owner), None);
        assert_eq!(connections.owned_device(fresh, &owner), Some(device));
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(entries.iter().any(|entry| {
            entry.tool == "reconnect_session"
                && entry.outcome == AuditOutcome::Approved
                && entry
                    .rule_codes
                    .iter()
                    .any(|code| code == "connection_reconnect")
        }));
    }

    #[test]
    fn owned_sessions_are_visible_only_to_the_owning_client_and_manual_sharing_is_unchanged() {
        let fixture = Fixture::new();
        fixture.write_instructions(&v2_policy_markdown(""));
        let connections = FakeConnections::default();
        let owner = fixture.client.id.hyphenated().to_string();
        let owned = Uuid::new_v4();
        fixture.session_transcript(owned, SessionKind::Ssh, b"owned output\r\n");
        connections.own(owned, &owner, Uuid::new_v4());
        let manual = Uuid::new_v4();
        fixture.session_transcript(manual, SessionKind::Ssh, b"manual output\r\n");
        let (other, _token) = McpClientsStore::new(fixture._directory.path().to_owned())
            .create("Other", McpClientPermissions::full())
            .unwrap();
        let notifier = RecordingNotifier::default();
        let owner_surface = lifecycle_surface(
            &fixture,
            &notifier,
            Some(&connections),
            fixture.client.clone(),
        );
        let other_surface = lifecycle_surface(&fixture, &notifier, Some(&connections), other);

        let owner_list = tool_call_response(&owner_surface, "list_sessions", json!({}))["result"]
            .clone();
        assert!(result_text(&owner_list).contains(&owned.to_string()));
        assert!(result_text(&owner_list).contains(&manual.to_string()));
        let other_list = tool_call_response(&other_surface, "list_sessions", json!({}))["result"]
            .clone();
        assert!(!result_text(&other_list).contains(&owned.to_string()));
        assert!(result_text(&other_list).contains(&manual.to_string()));

        let owner_read = tool_call_response(
            &owner_surface,
            "read_terminal",
            json!({ "session": owned.to_string() }),
        )["result"]
            .clone();
        assert!(!is_error(&owner_read), "{}", result_text(&owner_read));
        assert!(result_text(&owner_read).contains("owned output"));
        let other_read = tool_call_response(
            &other_surface,
            "read_terminal",
            json!({ "session": owned.to_string() }),
        )["result"]
            .clone();
        assert!(is_error(&other_read));
        assert_eq!(
            result_text(&other_read),
            "This session is not shared with this MCP client."
        );
        // Pre-existing manual sharing stays visible and readable by every client.
        let other_manual = tool_call_response(
            &other_surface,
            "read_terminal",
            json!({ "session": manual.to_string() }),
        )["result"]
            .clone();
        assert!(!is_error(&other_manual), "{}", result_text(&other_manual));
        assert!(result_text(&other_manual).contains("manual output"));
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(entries.iter().any(|entry| {
            entry.tool == "read_terminal"
                && entry.outcome == AuditOutcome::Denied
                && entry
                    .rule_codes
                    .iter()
                    .any(|code| code == "session_not_shared")
        }));
    }

    #[test]
    fn open_session_rejects_a_saved_profile_edited_during_consent() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let client = lifecycle_client(&fixture);
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);
        let directory = fixture._directory.path().to_owned();
        let hook = Box::new(move || {
            rewrite_saved_ssh_device_host(&directory, device, "192.0.2.99");
        });
        let result = call_with_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "open_session",
            json!({ "device": device.to_string() }),
            ApprovalDecision::RunOnce,
            Some(hook),
        )["result"]
            .clone();
        assert!(is_error(&result));
        assert!(
            result_text(&result).contains("saved device changed"),
            "{}",
            result_text(&result)
        );
        assert!(connections.opened_calls().is_empty());
        let entries = crate::agent_audit::history(fixture.agent.store().directory());
        assert!(!entries.iter().any(|entry| {
            entry.tool == "open_session" && entry.outcome == AuditOutcome::Approved
        }));
    }

    #[test]
    fn open_session_closes_the_fresh_session_when_the_saved_profile_changes() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let fresh = Uuid::new_v4();
        connections.set_next(fresh);
        *connections.edit_profile_on_open.lock().unwrap() =
            Some((fixture._directory.path().to_owned(), device));
        let owner = fixture.client.id.hyphenated().to_string();
        let client = lifecycle_client(&fixture);
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);
        let result = call_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "open_session",
            json!({ "device": device.to_string() }),
            ApprovalDecision::RunOnce,
        )["result"]
            .clone();
        assert!(is_error(&result));
        assert!(
            result_text(&result).contains("saved device changed"),
            "{}",
            result_text(&result)
        );
        assert_eq!(connections.opened_calls().len(), 1);
        assert_eq!(connections.closed_calls(), vec![(fresh, owner)]);
        assert!(connections.owned_device(fresh, &fixture.client.id.hyphenated().to_string()).is_none());
        assert!(!crate::agent_audit::history(fixture.agent.store().directory())
            .iter()
            .any(|entry| {
                entry.tool == "open_session" && entry.outcome == AuditOutcome::Approved
            }));
    }

    #[test]
    fn open_session_fails_when_the_opened_session_is_no_longer_available() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let fresh = Uuid::new_v4();
        connections.set_next(fresh);
        *connections.leave_unowned_on_open.lock().unwrap() = true;
        let client = lifecycle_client(&fixture);
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);
        let result = call_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "open_session",
            json!({ "device": device.to_string() }),
            ApprovalDecision::RunOnce,
        )["result"]
            .clone();
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "The connection is no longer available."
        );
        assert_eq!(connections.closed_calls().len(), 1);
        assert!(!crate::agent_audit::history(fixture.agent.store().directory())
            .iter()
            .any(|entry| {
                entry.tool == "open_session" && entry.outcome == AuditOutcome::Approved
            }));
    }

    #[test]
    fn open_session_fails_when_the_saved_device_disappears_during_connect() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let notifier = RecordingNotifier::default();
        let client = lifecycle_client(&fixture);
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);
        let directory = fixture._directory.path().to_owned();
        let hook = Box::new(move || {
            let path = directory.join("profiles.json");
            fs::write(path, b"[]").unwrap();
        });
        let result = call_with_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "open_session",
            json!({ "device": device.to_string() }),
            ApprovalDecision::RunOnce,
            Some(hook),
        )["result"]
            .clone();
        assert!(is_error(&result));
        assert_eq!(
            result_text(&result),
            "This saved device is not authorized for this MCP client."
        );
        assert!(connections.opened_calls().is_empty());
    }

    #[test]
    fn open_session_detaches_the_fresh_session_even_when_cleanup_close_fails() {
        let fixture = Fixture::new();
        fixture.write_instructions(CONNECTIONS_POLICY);
        let device = Uuid::new_v4();
        add_saved_ssh_device(&fixture, device, "Core", "Lab");
        save_local_policy(&fixture, "folder:Lab", LOCAL_CONNECTIONS_ALLOW);
        let connections = FakeConnections::default();
        let fresh = Uuid::new_v4();
        connections.set_next(fresh);
        *connections.revoke_client_on_open.lock().unwrap() =
            Some((fixture._directory.path().to_owned(), fixture.client.id));
        *connections.close_failure.lock().unwrap() =
            Some("The session could not be closed.".into());
        let owner = fixture.client.id.hyphenated().to_string();
        let client = lifecycle_client(&fixture);
        let notifier = RecordingNotifier::default();
        let surface = lifecycle_surface(&fixture, &notifier, Some(&connections), client);
        let result = call_lifecycle(
            &fixture,
            &surface,
            &notifier,
            "open_session",
            json!({ "device": device.to_string() }),
            ApprovalDecision::RunOnce,
        )["result"]
            .clone();
        assert!(is_error(&result));
        assert!(result_text(&result).contains("revoked"));
        assert_eq!(connections.closed_calls(), vec![(fresh, owner.clone())]);
        assert!(connections.owned_device(fresh, &owner).is_none());
        assert!(!connections.visible_to(fresh, "another-client"));
    }
}
