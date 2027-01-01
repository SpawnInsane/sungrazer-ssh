//! Local, restrictive policy scope and explicit session sharing for the AI
//! agent surfaces (built-in agent and MCP).
//!
//! Device and folder policies live in a local `agent-scope.json` (never synced)
//! and are additional restrictions on top of the global `agent.md`. Every layer
//! is evaluated and the strictest verdict wins, so a local policy can never
//! relax the global policy or a parent folder. Invalid local policies fail
//! closed. Session sharing is explicit, independent for the built-in agent and
//! MCP, defaults to unshared for both, and is revocable at any time.

use crate::agent::AgentState;
use crate::agent_policy::{
    AgentPolicy, AgentTool, ClassificationStatus, ConnectionsPolicy, Decision, DecisionReason,
    EvaluationContext, Permission, PolicyReport, Verdict,
};
use crate::profiles::{Profiles, SavedSshDevice};
use crate::ssh::{AgentShare, Sessions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{AppHandle, Manager};
use uuid::Uuid;

const SCOPE_FILE: &str = "agent-scope.json";
const SCOPE_VERSION: u32 = 1;
const MAX_SCOPE_POLICY_BYTES: usize = 64 * 1024;
const MAX_FOLDER_CHARS: usize = 240;

// ---------------------------------------------------------------------------
// Assignment keys and local store
// ---------------------------------------------------------------------------

/// Canonicalises `device:<uuid>` or `folder:<path>` and rejects malformed keys.
pub(crate) fn normalize_scope_key(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if let Some(device) = raw.strip_prefix("device:") {
        let id = Uuid::parse_str(device.trim())
            .map_err(|_| "A device policy key needs a valid device id.".to_string())?;
        return Ok(format!("device:{}", id.hyphenated()));
    }
    if let Some(folder) = raw.strip_prefix("folder:") {
        let path = normalize_folder_path(folder)?;
        return Ok(format!("folder:{path}"));
    }
    Err("A scope key must start with 'device:' or 'folder:'.".into())
}

fn normalize_folder_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter a device or folder path.".into());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("A folder path cannot contain control characters.".into());
    }
    let mut parts = Vec::new();
    for part in trimmed.split('/') {
        let part = part.trim();
        if part.is_empty() || part == "." || part == ".." {
            return Err("A folder path cannot contain empty, '.' or '..' segments.".into());
        }
        parts.push(part);
    }
    let path = parts.join("/");
    if path.chars().count() > MAX_FOLDER_CHARS {
        return Err(format!(
            "A folder path can be at most {MAX_FOLDER_CHARS} characters."
        ));
    }
    Ok(path)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScopeFile {
    #[serde(default = "scope_version")]
    version: u32,
    #[serde(default)]
    assignments: BTreeMap<String, String>,
}

fn scope_version() -> u32 {
    SCOPE_VERSION
}

impl Default for ScopeFile {
    fn default() -> Self {
        Self {
            version: SCOPE_VERSION,
            assignments: BTreeMap::new(),
        }
    }
}

/// Serialises every read and write of the local scoped policy file in this
/// process. One store is built per operation, so the lock cannot live on the
/// store instance or two overlapping saves would drop each other's changes.
static SCOPE_FILE_LOCK: Mutex<()> = Mutex::new(());

/// Local store for per-device and per-folder policies.
#[derive(Clone)]
pub(crate) struct ScopedPolicyStore {
    directory: PathBuf,
}

impl ScopedPolicyStore {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    fn path(&self) -> PathBuf {
        self.directory.join(SCOPE_FILE)
    }

    fn read_unlocked(&self) -> Result<ScopeFile, String> {
        let bytes = match fs::read(self.path()) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(ScopeFile::default()),
            Err(err) => return Err(format!("Could not read the local scoped policies: {err}")),
        };
        let file: ScopeFile = serde_json::from_slice(&bytes)
            .map_err(|_| "The local scoped policy file is malformed.".to_string())?;
        if file.version != SCOPE_VERSION {
            return Err(format!(
                "Unsupported local scoped policy version {}; expected {SCOPE_VERSION}.",
                file.version
            ));
        }
        for (key, policy) in &file.assignments {
            let canonical = normalize_scope_key(key).map_err(|reason| {
                format!("The local scoped policy file has an invalid key: {reason}")
            })?;
            if &canonical != key {
                return Err(format!(
                    "The local scoped policy file has a non-canonical key '{key}'."
                ));
            }
            if policy.len() > MAX_SCOPE_POLICY_BYTES {
                return Err(format!(
                    "The local scoped policy for {key} is larger than 64 KiB."
                ));
            }
        }
        Ok(file)
    }

    fn load(&self) -> Result<ScopeFile, String> {
        let _lock = SCOPE_FILE_LOCK
            .lock()
            .map_err(|_| "Could not access the local scoped policies.".to_string())?;
        self.read_unlocked()
    }

    fn write_unlocked(&self, file: &ScopeFile) -> Result<(), String> {
        fs::create_dir_all(&self.directory)
            .map_err(|err| format!("Could not create the configuration folder: {err}"))?;
        let mut text = serde_json::to_string_pretty(file)
            .map_err(|_| "Could not encode the local scoped policies.".to_string())?;
        text.push('\n');
        let temporary = self
            .directory
            .join(format!("{SCOPE_FILE}.{}.tmp", Uuid::new_v4()));
        fs::write(&temporary, text)
            .map_err(|err| format!("Could not write the local scoped policies: {err}"))?;
        if let Err(err) = fs::rename(&temporary, self.path()) {
            let _ = fs::remove_file(&temporary);
            return Err(format!("Could not save the local scoped policies: {err}"));
        }
        Ok(())
    }

    pub(crate) fn save(&self, raw_key: &str, policy: &str) -> Result<(), String> {
        let key = normalize_scope_key(raw_key)?;
        if policy.len() > MAX_SCOPE_POLICY_BYTES {
            return Err("A scoped policy file is limited to 64 KiB.".into());
        }
        AgentPolicy::parse(policy).map_err(|error| error.to_string())?;
        let _lock = SCOPE_FILE_LOCK
            .lock()
            .map_err(|_| "Could not access the local scoped policies.".to_string())?;
        let mut file = self.read_unlocked()?;
        file.assignments.insert(key, policy.to_owned());
        self.write_unlocked(&file)
    }

    pub(crate) fn remove(&self, raw_key: &str) -> Result<(), String> {
        let key = normalize_scope_key(raw_key)?;
        let _lock = SCOPE_FILE_LOCK
            .lock()
            .map_err(|_| "Could not access the local scoped policies.".to_string())?;
        let mut file = self.read_unlocked()?;
        file.assignments.remove(&key);
        self.write_unlocked(&file)
    }

    /// Applicable policies from outermost folder to the device. Every layer is
    /// returned so evaluation can take the strictest verdict; an invalid policy
    /// or a malformed device folder is an error that callers must turn into a
    /// denial. An empty folder means the device sits at the root and inherits
    /// no folder layers.
    pub(crate) fn chain_for(
        &self,
        profile_id: Option<Uuid>,
        folder: Option<&str>,
    ) -> Result<Vec<(String, AgentPolicy)>, String> {
        let file = self.load()?;
        let mut keys = Vec::new();
        if let Some(folder) = folder
            && !folder.trim().is_empty()
        {
            let path = normalize_folder_path(folder).map_err(|reason| {
                format!("The device folder for the local scoped policies is invalid: {reason}")
            })?;
            let parts: Vec<&str> = path.split('/').collect();
            for depth in 1..=parts.len() {
                keys.push(format!("folder:{}", parts[..depth].join("/")));
            }
        }
        if let Some(profile_id) = profile_id {
            keys.push(format!("device:{}", profile_id.hyphenated()));
        }
        let mut chain = Vec::new();
        for key in keys {
            let Some(text) = file.assignments.get(&key) else {
                continue;
            };
            let policy = AgentPolicy::parse(text)
                .map_err(|error| format!("The scoped policy for {key} is invalid: {error}"))?;
            chain.push((key, policy));
        }
        Ok(chain)
    }
}

/// Stable digest of the local scope file, mixed into the agent's policy
/// revision so changing a device or folder policy revokes approvals.
pub(crate) fn scope_file_digest(directory: &Path) -> String {
    match fs::read(directory.join(SCOPE_FILE)) {
        Ok(bytes) => {
            let mut hasher = Sha256::new();
            hasher.update(b"agent-scope:");
            hasher.update(&bytes);
            let mut hex = String::with_capacity(64);
            for byte in hasher.finalize() {
                hex.push_str(&format!("{byte:02x}"));
            }
            hex
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => "scope:none".into(),
        Err(_) => "scope:unreadable".into(),
    }
}

// ---------------------------------------------------------------------------
// Strictest-verdict evaluation
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScopeSurface {
    Builtin,
    Mcp,
}

fn severity(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Allow => 0,
        Verdict::Ask => 1,
        Verdict::Deny => 2,
    }
}

fn allow_decision() -> Decision {
    Decision {
        verdict: Verdict::Allow,
        reasons: Vec::new(),
        capabilities: Vec::new(),
        classification: ClassificationStatus::Known,
        platform: None,
        tool: None,
        command: None,
    }
}

/// Combines a base decision with an additional restrictive decision. Only the
/// verdict can become stricter; every restriction reason is retained with the
/// policy key that produced it.
pub(crate) fn restrict_decision(mut base: Decision, label: &str, extra: &Decision) -> Decision {
    if severity(extra.verdict) > severity(base.verdict) {
        base.verdict = extra.verdict;
    }
    if severity(extra.verdict) >= 1 {
        for reason in &extra.reasons {
            base.reasons.push(DecisionReason {
                code: "scope_restriction",
                detail: format!("{label}: {}", reason.detail),
            });
        }
    }
    base
}

fn evaluate_command_chain(
    base: Option<&AgentPolicy>,
    chain: &[(String, AgentPolicy)],
    command: &str,
    ctx: &EvaluationContext,
) -> Decision {
    let mut decision = match base {
        Some(global) => global.evaluate_command(command, ctx),
        None => {
            let mut bare = allow_decision();
            bare.command = Some(command.to_string());
            bare.tool = Some(AgentTool::RunCommand.as_str().to_string());
            bare
        }
    };
    for (label, policy) in chain {
        let extra = policy.evaluate_command(command, ctx);
        decision = restrict_decision(decision, label, &extra);
    }
    decision
}

fn evaluate_tool_chain(
    base: Option<&AgentPolicy>,
    chain: &[(String, AgentPolicy)],
    tool: AgentTool,
) -> Decision {
    let mut decision = match base {
        Some(global) => global.evaluate_tool(tool),
        None => {
            let mut bare = allow_decision();
            bare.tool = Some(tool.as_str().to_string());
            bare
        }
    };
    for (label, policy) in chain {
        let extra = policy.evaluate_tool(tool);
        decision = restrict_decision(decision, label, &extra);
    }
    decision
}

fn evaluate_mcp_chain(
    base: Option<&AgentPolicy>,
    chain: &[(String, AgentPolicy)],
    shared_session: bool,
) -> Decision {
    let mut decision = match base {
        Some(global) => global.evaluate_mcp(shared_session),
        None => allow_decision(),
    };
    for (label, policy) in chain {
        let extra = policy.evaluate_mcp(shared_session);
        decision = restrict_decision(decision, label, &extra);
    }
    decision
}

// ---------------------------------------------------------------------------
// Session scope gate used by the built-in agent and MCP production paths
// ---------------------------------------------------------------------------

/// Additional restrictive checks for one session. Implementations are supplied
/// by production wiring; tests can provide a deterministic fake.
pub(crate) trait ScopeGate: Send + Sync {
    fn check_session(&self, session: Uuid, surface: ScopeSurface) -> Result<(), String>;
    fn command_decision(
        &self,
        global: Option<&AgentPolicy>,
        session: Uuid,
        command: &str,
    ) -> Result<Decision, String>;
    fn tool_decision(
        &self,
        global: Option<&AgentPolicy>,
        session: Uuid,
        tool: AgentTool,
    ) -> Result<Decision, String>;
    fn mcp_decision(
        &self,
        global: Option<&AgentPolicy>,
        session: Uuid,
        shared_session: bool,
    ) -> Result<Decision, String>;
}

/// Production implementation backed by the live sessions and the local store.
pub(crate) struct StateScope<'a> {
    pub(crate) state: &'a AgentState,
    pub(crate) sessions: &'a Sessions,
}

impl StateScope<'_> {
    fn chain(&self, session: Uuid) -> Result<Vec<(String, AgentPolicy)>, String> {
        let Some(profile_id) = self.sessions.agent_profile_id(session) else {
            return Ok(Vec::new());
        };
        let directory = self.state.store().directory().to_owned();
        let folder = Profiles::new(directory.clone())
            .device_folder(profile_id)
            .map_err(|reason| format!("Could not resolve the device folder: {reason}"))?;
        ScopedPolicyStore::new(directory).chain_for(Some(profile_id), folder.as_deref())
    }
}

impl ScopeGate for StateScope<'_> {
    fn check_session(&self, session: Uuid, surface: ScopeSurface) -> Result<(), String> {
        let share = self.sessions.agent_share(session)?;
        let shared = match surface {
            ScopeSurface::Builtin => share.builtin,
            ScopeSurface::Mcp => share.mcp,
        };
        if shared {
            Ok(())
        } else {
            Err(match surface {
                ScopeSurface::Builtin => {
                    "This session is not shared with the built-in AI agent.".into()
                }
                ScopeSurface::Mcp => "This session is not shared with MCP.".into(),
            })
        }
    }

    fn command_decision(
        &self,
        global: Option<&AgentPolicy>,
        session: Uuid,
        command: &str,
    ) -> Result<Decision, String> {
        let chain = self.chain(session)?;
        let platform = self.state.device_identity(self.sessions, session).platform;
        Ok(evaluate_command_chain(
            global,
            &chain,
            command,
            &EvaluationContext::new(platform),
        ))
    }

    fn tool_decision(
        &self,
        global: Option<&AgentPolicy>,
        session: Uuid,
        tool: AgentTool,
    ) -> Result<Decision, String> {
        let chain = self.chain(session)?;
        Ok(evaluate_tool_chain(global, &chain, tool))
    }

    fn mcp_decision(
        &self,
        global: Option<&AgentPolicy>,
        session: Uuid,
        shared_session: bool,
    ) -> Result<Decision, String> {
        let chain = self.chain(session)?;
        Ok(evaluate_mcp_chain(global, &chain, shared_session))
    }
}

/// Human-readable restriction reason from a decision, used in tool errors.
pub(crate) fn decision_reason(decision: &Decision) -> String {
    decision
        .reasons
        .iter()
        .rev()
        .find(|reason| reason.code == "scope_restriction" || decision.verdict == Verdict::Deny)
        .map(|reason| reason.detail.clone())
        .unwrap_or_else(|| "The local device or folder policy restricts this action.".into())
}

// ---------------------------------------------------------------------------
// Local connection grants
// ---------------------------------------------------------------------------

fn connection_action_permission(
    policy: &ConnectionsPolicy,
    action: &str,
) -> Result<Permission, String> {
    policy
        .permission(action)
        .ok_or_else(|| format!("Unknown connection action '{action}'."))
}

fn strictest_permission(a: Permission, b: Permission) -> Permission {
    let severity = |permission: Permission| match permission {
        Permission::Allow => 0,
        Permission::Ask => 1,
        Permission::Deny => 2,
    };
    if severity(b) > severity(a) { b } else { a }
}

fn global_connections_policy(directory: &Path) -> Result<ConnectionsPolicy, String> {
    let policy = crate::agent::AgentStore::new(directory.to_path_buf())
        .instructions_policy()
        .map_err(|reason| format!("Could not read agent.md: {reason}"))?;
    let Some(policy) = policy else {
        return Err("Agent connections are not enabled by the global policy.".into());
    };
    policy
        .connections_policy()
        .cloned()
        .ok_or_else(|| "Agent connections are not enabled by the global policy.".into())
}

/// Authorized saved-device connection target: the fixed saved profile
/// snapshot, effective concurrent session cap and whether local approval is
/// required.
#[derive(Clone, PartialEq)]
pub(crate) struct ConnectionAccess {
    pub(crate) profile: SavedSshDevice,
    pub(crate) cap: usize,
    pub(crate) ask: bool,
}

/// Resolve whether an agent connection action is authorized for one saved SSH
/// device.
///
/// The global policy and every local folder/device policy that carries a
/// `connections` section must permit the action; any denial in an ancestor
/// wins and each local section defaults every omitted action to deny. At least
/// one local `connections` grant must exist for the device. A missing local
/// grant, a malformed local policy, or a non-SSH or missing device is an error.
pub(crate) fn connection_access(
    directory: &Path,
    device: Uuid,
    action: &str,
) -> Result<ConnectionAccess, String> {
    if !matches!(
        action,
        "list_devices" | "open_session" | "close_session" | "reconnect_session"
    ) {
        return Err(format!("Unknown connection action '{action}'."));
    }
    let directory = directory.to_path_buf();
    let saved = Profiles::new(directory.clone()).saved_ssh_device(device)?;
    let folder = saved.folder.trim().to_string();
    let folder_key = if folder.is_empty() {
        None
    } else {
        Some(folder.clone())
    };
    let chain = ScopedPolicyStore::new(directory.clone())
        .chain_for(Some(device), folder_key.as_deref())?;

    let global = global_connections_policy(&directory)?;
    let mut permission = connection_action_permission(&global, action)?;
    let mut cap = global.max_concurrent_sessions;
    let mut local_layers = 0usize;
    for (label, policy) in &chain {
        let Some(local) = policy.connections_policy() else {
            continue;
        };
        local_layers += 1;
        let local_permission = connection_action_permission(local, action)?;
        permission = strictest_permission(permission, local_permission);
        cap = cap.min(local.max_concurrent_sessions);
        if permission == Permission::Deny && local_permission == Permission::Deny {
            return Err(format!(
                "The local connection grant for {label} denies {action}."
            ));
        }
    }
    if local_layers == 0 {
        return Err("No local connection grant applies to this device.".into());
    }
    if permission == Permission::Deny {
        return Err(format!(
            "The global or local connection policy denies {action}."
        ));
    }
    let profile = SavedSshDevice {
        name: saved.name,
        folder,
        endpoint: saved.endpoint,
    };
    Ok(ConnectionAccess {
        profile,
        cap,
        ask: permission == Permission::Ask,
    })
}

/// One saved SSH device authorized for a connection listing, with the
/// effective approval requirement from that same authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConnectionDevice {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) folder: String,
    pub(crate) ask: bool,
}

/// Saved SSH devices in `folder` (or its subtree when `recursive`) that carry
/// a local `list_devices` grant permitted by the global policy. Only
/// authorized devices are returned, ordered by folder then name, each with
/// the effective approval requirement from the same evaluation so callers
/// never re-read the policy for an answer.
pub(crate) fn connection_devices(
    directory: &Path,
    folder: &str,
    recursive: bool,
) -> Result<Vec<ConnectionDevice>, String> {
    let folder = normalize_folder_path(folder)?;
    let prefix = format!("{folder}/");
    let directory = directory.to_path_buf();
    let saved = Profiles::new(directory.clone()).ssh_device_directory()?;
    let mut devices = Vec::new();
    for (id, name, raw_folder) in saved {
        let Ok(path) = normalize_folder_path(&raw_folder) else {
            continue;
        };
        let in_scope = path == folder || (recursive && path.starts_with(&prefix));
        if !in_scope {
            continue;
        }
        if let Ok(access) = connection_access(&directory, id, "list_devices") {
            devices.push(ConnectionDevice {
                id,
                name,
                folder: path,
                ask: access.ask,
            });
        }
    }
    devices.sort_by(|a, b| {
        a.folder
            .to_lowercase()
            .cmp(&b.folder.to_lowercase())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(devices)
}

// ---------------------------------------------------------------------------
// Settings views and IPC commands
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopeDeviceView {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) folder: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopeAssignmentView {
    pub(crate) key: String,
    pub(crate) kind: &'static str,
    pub(crate) policy: String,
    pub(crate) report: Option<PolicyReport>,
    pub(crate) error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopeStatus {
    pub(crate) global: Option<PolicyReport>,
    pub(crate) global_error: Option<String>,
    pub(crate) assignments: Vec<ScopeAssignmentView>,
    pub(crate) devices: Vec<ScopeDeviceView>,
    pub(crate) folders: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionShareView {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) builtin: bool,
    pub(crate) mcp: bool,
}

fn folder_ancestors(folder: &str) -> BTreeSet<String> {
    let mut folders = BTreeSet::new();
    if let Ok(path) = normalize_folder_path(folder) {
        let parts: Vec<&str> = path.split('/').collect();
        for depth in 1..=parts.len() {
            folders.insert(parts[..depth].join("/"));
        }
    }
    folders
}

fn scope_status_for(directory: &Path) -> Result<ScopeStatus, String> {
    let store = ScopedPolicyStore::new(directory.to_owned());
    let file = store.load()?;
    let global_policy = crate::agent::AgentStore::new(directory.to_owned())
        .instructions_policy()
        .map_err(|reason| format!("Could not read agent.md: {reason}"));
    let (global, global_error) = match global_policy {
        Ok(Some(policy)) => (Some(policy.report()), None),
        Ok(None) => (None, None),
        Err(reason) => (None, Some(reason)),
    };
    let devices_raw = Profiles::new(directory.to_owned())
        .device_directory()
        .unwrap_or_default();
    let mut devices: Vec<ScopeDeviceView> = devices_raw
        .into_iter()
        .map(|(id, name, folder)| ScopeDeviceView { id, name, folder })
        .collect();
    devices.sort_by(|a, b| {
        a.folder
            .to_lowercase()
            .cmp(&b.folder.to_lowercase())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    let mut folders = BTreeSet::new();
    for device in &devices {
        folders.extend(folder_ancestors(&device.folder));
    }
    let mut assignments = Vec::new();
    for (key, policy_text) in &file.assignments {
        let kind = if key.starts_with("folder:") {
            "folder"
        } else {
            "device"
        };
        if let Some(folder) = key.strip_prefix("folder:") {
            folders.extend(folder_ancestors(folder));
        }
        match AgentPolicy::parse(policy_text) {
            Ok(policy) => assignments.push(ScopeAssignmentView {
                key: key.clone(),
                kind,
                policy: policy_text.clone(),
                report: Some(policy.report()),
                error: None,
            }),
            Err(error) => assignments.push(ScopeAssignmentView {
                key: key.clone(),
                kind,
                policy: policy_text.clone(),
                report: None,
                error: Some(error.to_string()),
            }),
        }
    }
    Ok(ScopeStatus {
        global,
        global_error,
        assignments,
        devices,
        folders: folders.into_iter().collect(),
    })
}

#[tauri::command]
pub(crate) fn scope_status(app: AppHandle) -> Result<ScopeStatus, String> {
    let directory = app.state::<AgentState>().store().directory().to_owned();
    scope_status_for(&directory)
}

#[tauri::command]
pub(crate) fn scope_save_assignment(
    app: AppHandle,
    key: String,
    policy: String,
) -> Result<ScopeStatus, String> {
    let directory = app.state::<AgentState>().store().directory().to_owned();
    ScopedPolicyStore::new(directory.clone()).save(&key, &policy)?;
    scope_status_for(&directory)
}

#[tauri::command]
pub(crate) fn scope_delete_assignment(app: AppHandle, key: String) -> Result<ScopeStatus, String> {
    let directory = app.state::<AgentState>().store().directory().to_owned();
    ScopedPolicyStore::new(directory.clone()).remove(&key)?;
    scope_status_for(&directory)
}

#[tauri::command]
pub(crate) fn scope_session_shares(
    sessions: tauri::State<'_, Sessions>,
) -> Result<Vec<SessionShareView>, String> {
    Ok(sessions
        .agent_live_ssh_sessions()?
        .into_iter()
        .map(|(id, name, share)| SessionShareView {
            id,
            name,
            builtin: share.builtin,
            mcp: share.mcp,
        })
        .collect())
}

#[tauri::command]
pub(crate) fn scope_set_session_share(
    sessions: tauri::State<'_, Sessions>,
    agent: tauri::State<'_, AgentState>,
    session: Uuid,
    builtin: bool,
    mcp: bool,
) -> Result<SessionShareView, String> {
    let previous = sessions.agent_share(session)?;
    let share = sessions.set_agent_share(session, AgentShare { builtin, mcp })?;
    if (previous.builtin && !share.builtin) || (previous.mcp && !share.mcp) {
        // Turning either surface off is an immediate revocation: remembered
        // command allowances and pending approvals for this session stop.
        agent.revoke_session(session);
    }
    let name = sessions
        .agent_live_ssh_sessions()?
        .into_iter()
        .find(|(id, _, _)| *id == session)
        .map(|(_, name, _)| name)
        .unwrap_or_default();
    Ok(SessionShareView {
        id: session,
        name,
        builtin: share.builtin,
        mcp: share.mcp,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const GLOBAL: &str = "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: allow
  device_identity: allow
  run_command: allow
commands:
  default: deny
  allow:
    - \"show *\"
    - \"ping *\"
  ask:
    - \"set *\"
  deny:
    - \"rm *\"
mcp:
  enabled: true
  shared_sessions_only: false
---
Global instructions.
";

    fn policy(markdown: &str) -> AgentPolicy {
        AgentPolicy::parse(markdown).unwrap()
    }

    fn folder_policy(extra: &str) -> String {
        format!(
            "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: allow
  run_command: allow
commands:
  default: allow
{extra}
mcp:
  enabled: true
  shared_sessions_only: false
---
Folder instructions.
"
        )
    }

    #[test]
    fn scope_keys_are_canonicalised_and_validated() {
        let id = Uuid::parse_str("A0E9C4E0-0000-4000-8000-000000000001").unwrap();
        assert_eq!(
            normalize_scope_key(&format!("device:{}", id.simple())).unwrap(),
            format!("device:{}", id.hyphenated())
        );
        assert_eq!(
            normalize_scope_key("folder: Prod / Core ").unwrap(),
            "folder:Prod/Core"
        );
        assert!(normalize_scope_key("device:nope").is_err());
        assert!(normalize_scope_key("folder:").is_err());
        assert!(normalize_scope_key("folder:A//B").is_err());
        assert!(normalize_scope_key("folder:A/../B").is_err());
        assert!(normalize_scope_key("elsewhere:x").is_err());
    }

    #[test]
    fn scoped_policies_are_inherited_from_parent_folders_through_the_device() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScopedPolicyStore::new(directory.path().to_owned());
        let device = Uuid::new_v4();
        store
            .save("folder:Prod", &folder_policy("  deny:\n    - \"ping *\""))
            .unwrap();
        store
            .save(
                "folder:Prod/Core",
                &folder_policy("  ask:\n    - \"show version\""),
            )
            .unwrap();
        store
            .save(
                &format!("device:{device}"),
                &folder_policy("  deny:\n    - \"show clock\""),
            )
            .unwrap();
        let chain = store
            .chain_for(Some(device), Some("Prod/Core/Access"))
            .unwrap();
        let keys: Vec<&str> = chain.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "folder:Prod",
                "folder:Prod/Core",
                format!("device:{device}").as_str()
            ]
        );
    }

    #[test]
    fn local_policy_can_only_tighten_the_global_policy() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScopedPolicyStore::new(directory.path().to_owned());
        let device = Uuid::new_v4();
        store
            .save(
                &format!("device:{device}"),
                &folder_policy("  deny:\n    - \"ping *\""),
            )
            .unwrap();
        let chain = store.chain_for(Some(device), None).unwrap();
        let global = policy(GLOBAL);
        let ctx = EvaluationContext::default();

        // Global denies "reboot"; local's broad default allow cannot relax it.
        let denied = evaluate_command_chain(Some(&global), &chain, "reboot", &ctx);
        assert_eq!(denied.verdict, Verdict::Deny);

        // Global uses default deny for unmatched; local allow cannot relax it.
        let unmatched = evaluate_command_chain(Some(&global), &chain, "frobnicate", &ctx);
        assert_eq!(unmatched.verdict, Verdict::Deny);

        // Global allows ping; the device policy can still deny it.
        let restricted = evaluate_command_chain(Some(&global), &chain, "ping 192.0.2.1", &ctx);
        assert_eq!(restricted.verdict, Verdict::Deny);
        assert!(
            restricted
                .reasons
                .iter()
                .any(|reason| reason.code == "scope_restriction"
                    && reason.detail.contains("device:"))
        );

        // Global says ask for "show version" on an unknown platform; the local
        // default allow must not turn that into an auto-run.
        let global_only = evaluate_command_chain(Some(&global), &[], "show version", &ctx);
        let allowed = evaluate_command_chain(Some(&global), &chain, "show version", &ctx);
        assert_eq!(allowed.verdict, global_only.verdict);
        assert_ne!(allowed.verdict, Verdict::Deny);
    }

    #[test]
    fn global_deny_wins_even_when_every_local_layer_allows() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScopedPolicyStore::new(directory.path().to_owned());
        let device = Uuid::new_v4();
        store.save("folder:Lab", &folder_policy("")).unwrap();
        store
            .save(&format!("device:{device}"), &folder_policy(""))
            .unwrap();
        let chain = store.chain_for(Some(device), Some("Lab")).unwrap();
        let global = policy(GLOBAL);
        let decision = evaluate_command_chain(
            Some(&global),
            &chain,
            "rm -rf /",
            &EvaluationContext::default(),
        );
        assert_eq!(decision.verdict, Verdict::Deny);
    }

    #[test]
    fn local_tool_and_mcp_permissions_only_restrict() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScopedPolicyStore::new(directory.path().to_owned());
        let device = Uuid::new_v4();
        store.save("folder:Lab", &folder_policy("")).unwrap();
        store
            .save(
                &format!("device:{device}"),
                "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: deny
  run_command: deny
mcp:
  enabled: false
---
Restricted device.
",
            )
            .unwrap();
        let chain = store.chain_for(Some(device), Some("Lab")).unwrap();
        let global = policy(GLOBAL);
        let read = evaluate_tool_chain(Some(&global), &chain, AgentTool::ReadTerminal);
        assert_eq!(read.verdict, Verdict::Deny);
        let run = evaluate_tool_chain(Some(&global), &chain, AgentTool::RunCommand);
        assert_eq!(run.verdict, Verdict::Deny);
        let mcp = evaluate_mcp_chain(Some(&global), &chain, true);
        assert_eq!(mcp.verdict, Verdict::Deny);
        // A local allow cannot re-enable an MCP policy the global denies.
        let disabled_global =
            policy("---\nversion: 2\nautonomy: confirm\nmcp:\n  enabled: false\n---\n");
        let permissive_chain = vec![("folder:Lab".to_string(), policy(&folder_policy("")))];
        assert_eq!(
            evaluate_mcp_chain(Some(&disabled_global), &permissive_chain, true).verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn invalid_local_policy_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScopedPolicyStore::new(directory.path().to_owned());
        let device = Uuid::new_v4();
        store
            .save(&format!("device:{device}"), &folder_policy(""))
            .unwrap();
        // Simulate an external edit that breaks strict syntax.
        let path = directory.path().join(SCOPE_FILE);
        let mut raw: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        raw["assignments"][format!("device:{device}")] = serde_json::json!("not a policy");
        fs::write(&path, serde_json::to_string(&raw).unwrap()).unwrap();
        let error = store.chain_for(Some(device), None).unwrap_err();
        assert!(error.contains("invalid"));
    }

    #[test]
    fn saving_rejects_malformed_policies_and_bad_keys() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScopedPolicyStore::new(directory.path().to_owned());
        assert!(store.save("folder:Lab", "not a policy").is_err());
        assert!(store.save("nonsense", &folder_policy("")).is_err());
        assert!(store.load().unwrap().assignments.is_empty());
    }

    #[test]
    fn malformed_device_folders_fail_closed_instead_of_skipping_folder_layers() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScopedPolicyStore::new(directory.path().to_owned());
        let device = Uuid::new_v4();
        store.save("folder:Prod", &folder_policy("")).unwrap();
        store
            .save(&format!("device:{device}"), &folder_policy(""))
            .unwrap();

        // A malformed folder must not silently drop the folder ancestors.
        let error = store
            .chain_for(Some(device), Some("Prod//Core"))
            .unwrap_err();
        assert!(error.contains("invalid"), "{error}");
        let error = store
            .chain_for(Some(device), Some("Prod/\u{0007}Core"))
            .unwrap_err();
        assert!(error.contains("invalid"), "{error}");

        // Root devices (empty or absent folder) still resolve the device layer.
        for folder in [None, Some(""), Some("  ")] {
            let chain = store.chain_for(Some(device), folder).unwrap();
            assert_eq!(chain.len(), 1);
            assert_eq!(chain[0].0, format!("device:{device}"));
        }
    }

    #[test]
    fn malformed_device_folder_denies_connection_access() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let device = import_device(dir, "Core", "Prod//Core", "ssh");
        write_global_connections(dir, GLOBAL_CONNECTIONS);
        let store = ScopedPolicyStore::new(dir.to_owned());
        store
            .save(
                "folder:Prod",
                &local_grant(
                    "connections:\n  list_devices: allow\n  open_session: allow\n  max_concurrent_sessions: 2",
                ),
            )
            .unwrap();
        assert!(
            connection_access(dir, device, "open_session").is_err(),
            "a malformed device folder must fail closed"
        );
        assert!(connection_devices(dir, "Prod", true).unwrap().is_empty());
    }

    #[test]
    fn concurrent_saves_through_separate_stores_keep_every_assignment() {
        let directory = tempfile::tempdir().unwrap();
        let threads = 8;
        let per_thread = 10;
        let barrier = std::sync::Barrier::new(threads);
        std::thread::scope(|scope| {
            for thread in 0..threads {
                let dir = directory.path().to_owned();
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let store = ScopedPolicyStore::new(dir);
                    for round in 0..per_thread {
                        store
                            .save(
                                &format!("folder:Thread{thread}/Round{round}"),
                                &folder_policy(""),
                            )
                            .unwrap();
                    }
                });
            }
        });
        let file = ScopedPolicyStore::new(directory.path().to_owned())
            .load()
            .unwrap();
        for thread in 0..threads {
            for round in 0..per_thread {
                let key = format!("folder:Thread{thread}/Round{round}");
                assert!(file.assignments.contains_key(&key), "missing {key}");
            }
        }
    }

    #[test]
    fn sessions_start_unshared_and_sharing_is_independent_and_revocable() {
        let sessions = Sessions::default();
        let id = Uuid::new_v4();
        sessions.insert_for_test(
            id,
            crate::ssh::SessionKind::Ssh,
            std::sync::Arc::new(Mutex::new(crate::ssh::Transcript::new())),
        );
        let default_share = sessions.agent_share(id).unwrap();
        assert!(!default_share.builtin);
        assert!(!default_share.mcp);

        let state = AgentState::new(tempfile::tempdir().unwrap().path().to_owned());
        let scope = StateScope {
            state: &state,
            sessions: &sessions,
        };
        assert!(scope.check_session(id, ScopeSurface::Builtin).is_err());
        assert!(scope.check_session(id, ScopeSurface::Mcp).is_err());

        sessions
            .set_agent_share(
                id,
                AgentShare {
                    builtin: true,
                    mcp: false,
                },
            )
            .unwrap();
        assert!(scope.check_session(id, ScopeSurface::Builtin).is_ok());
        assert!(scope.check_session(id, ScopeSurface::Mcp).is_err());

        sessions
            .set_agent_share(
                id,
                AgentShare {
                    builtin: false,
                    mcp: true,
                },
            )
            .unwrap();
        assert!(scope.check_session(id, ScopeSurface::Builtin).is_err());
        assert!(scope.check_session(id, ScopeSurface::Mcp).is_ok());

        // Revoking the MCP share takes effect immediately.
        sessions
            .set_agent_share(
                id,
                AgentShare {
                    builtin: false,
                    mcp: false,
                },
            )
            .unwrap();
        assert!(scope.check_session(id, ScopeSurface::Mcp).is_err());
    }

    #[test]
    fn non_ssh_sessions_cannot_be_shared() {
        let sessions = Sessions::default();
        let id = Uuid::new_v4();
        sessions.insert_for_test(
            id,
            crate::ssh::SessionKind::Local,
            std::sync::Arc::new(Mutex::new(crate::ssh::Transcript::new())),
        );
        assert!(
            sessions
                .set_agent_share(
                    id,
                    AgentShare {
                        builtin: true,
                        mcp: true
                    }
                )
                .is_err()
        );
        assert!(sessions.share_with_builtin(id).is_err());
    }

    fn import_device(directory: &Path, name: &str, folder: &str, protocol: &str) -> Uuid {
        let path = directory.join("profiles.json");
        let mut entries: Vec<serde_json::Value> = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let id = Uuid::new_v4();
        entries.push(serde_json::json!({
            "id": id,
            "name": name,
            "group": folder,
            "host": "192.0.2.10",
            "username": "netops",
            "port": 22,
            "protocol": protocol
        }));
        fs::write(&path, serde_json::to_vec(&entries).unwrap()).unwrap();
        id
    }

    fn write_global_connections(directory: &Path, block: &str) {
        let markdown = format!(
            "---\nversion: 2\nautonomy: confirm\n{block}\n---\nGlobal instructions.\n"
        );
        crate::agent::AgentStore::new(directory.to_owned())
            .write_instructions(&markdown)
            .unwrap();
    }

    fn local_grant(block: &str) -> String {
        format!("---\nversion: 2\nautonomy: confirm\n{block}\n---\nLocal grant.\n")
    }

    const GLOBAL_CONNECTIONS: &str = "connections:\n  list_devices: allow\n  open_session: allow\n  close_session: allow\n  reconnect_session: ask\n  max_concurrent_sessions: 8";

    #[test]
    fn connection_access_needs_global_section_and_explicit_local_grant() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let device = import_device(dir, "Core", "Prod/Core", "ssh");

        // No global policy at all.
        assert!(
            connection_access(dir, device, "open_session")
                .err()
                .unwrap()
                .contains("global policy")
        );
        write_global_connections(dir, "mcp:\n  enabled: true");
        assert!(
            connection_access(dir, device, "open_session")
                .err()
                .unwrap()
                .contains("global policy")
        );

        write_global_connections(dir, GLOBAL_CONNECTIONS);
        // Global allows, but with no local grant the device stays denied.
        assert!(
            connection_access(dir, device, "open_session")
                .err()
                .unwrap()
                .contains("No local connection grant")
        );

        let store = ScopedPolicyStore::new(dir.to_owned());
        store
            .save(
                "folder:Prod",
                &local_grant(
                    "connections:\n  list_devices: allow\n  open_session: allow\n  reconnect_session: allow\n  max_concurrent_sessions: 4",
                ),
            )
            .unwrap();
        let access = connection_access(dir, device, "open_session").unwrap();
        assert_eq!(access.profile.name, "Core");
        assert_eq!(access.profile.folder, "Prod/Core");
        assert_eq!(access.cap, 4);
        assert!(!access.ask);
        // A folder grant applies to descendants. Reconnect is ask globally, so
        // the effective action still requires approval.
        let access = connection_access(dir, device, "reconnect_session").unwrap();
        assert!(access.ask);
        // The folder grant omitted close_session, which defaults to deny.
        assert!(connection_access(dir, device, "close_session").is_err());

        // A device grant can tighten the folder grant: ask and a lower cap.
        store
            .save(
                &format!("device:{device}"),
                &local_grant(
                    "connections:\n  open_session: ask\n  max_concurrent_sessions: 2",
                ),
            )
            .unwrap();
        let access = connection_access(dir, device, "open_session").unwrap();
        assert_eq!(access.cap, 2);
        assert!(access.ask);
        // The device grant also defaulted list_devices to deny, which wins
        // over the folder's allow for this device.
        assert!(connection_access(dir, device, "list_devices").is_err());
    }

    #[test]
    fn connection_access_ancestor_denies_win_over_descendant_allow() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let device = import_device(dir, "Core", "Prod/Core", "ssh");
        write_global_connections(dir, GLOBAL_CONNECTIONS);
        let store = ScopedPolicyStore::new(dir.to_owned());
        store
            .save(
                "folder:Prod",
                &local_grant(
                    "connections:\n  list_devices: allow\n  open_session: deny\n  max_concurrent_sessions: 3",
                ),
            )
            .unwrap();
        store
            .save(
                &format!("device:{device}"),
                &local_grant(
                    "connections:\n  list_devices: allow\n  open_session: allow\n  max_concurrent_sessions: 5",
                ),
            )
            .unwrap();
        let error = connection_access(dir, device, "open_session")
            .err()
            .unwrap();
        assert!(error.contains("denies open_session"));
        // Deny at the folder cannot be relaxed, but an allowed action uses the
        // strictest cap across the chain.
        let access = connection_access(dir, device, "list_devices").unwrap();
        assert_eq!(access.cap, 3);
    }

    #[test]
    fn connection_access_rejects_non_ssh_devices_and_bad_actions() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let ssh = import_device(dir, "Core", "Prod", "ssh");
        let _sftp = import_device(dir, "Files", "Prod", "sftp");
        write_global_connections(dir, GLOBAL_CONNECTIONS);
        let store = ScopedPolicyStore::new(dir.to_owned());
        store
            .save(
                "folder:Prod",
                &local_grant(
                    "connections:\n  list_devices: allow\n  open_session: allow\n  max_concurrent_sessions: 2",
                ),
            )
            .unwrap();
        assert!(connection_access(dir, Uuid::new_v4(), "open_session").is_err());
        assert!(connection_access(dir, ssh, "teleport").is_err());
    }

    #[test]
    fn connection_devices_lists_only_authorized_ssh_devices_in_scope() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let core = import_device(dir, "Core", "Prod/Core", "ssh");
        let edge = import_device(dir, "Edge", "Prod/Core", "ssh");
        let direct = import_device(dir, "Direct", "Prod", "ssh");
        let _sftp = import_device(dir, "Files", "Prod/Core", "sftp");
        let other = import_device(dir, "Other", "Lab", "ssh");
        write_global_connections(dir, GLOBAL_CONNECTIONS);
        let store = ScopedPolicyStore::new(dir.to_owned());
        store
            .save(
                "folder:Prod",
                &local_grant(
                    "connections:\n  list_devices: allow\n  open_session: allow\n  max_concurrent_sessions: 2",
                ),
            )
            .unwrap();
        // Edge has its own grant that withholds list_devices.
        store
            .save(
                &format!("device:{edge}"),
                &local_grant("connections:\n  open_session: allow"),
            )
            .unwrap();
        store
            .save(
                &format!("device:{other}"),
                &local_grant(
                    "connections:\n  list_devices: allow\n  open_session: allow",
                ),
            )
            .unwrap();

        let direct_only = connection_devices(dir, "Prod", false).unwrap();
        assert_eq!(
            direct_only
                .iter()
                .map(|device| (device.id, device.name.as_str()))
                .collect::<Vec<_>>(),
            vec![(direct, "Direct")]
        );

        let recursive = connection_devices(dir, "Prod", true).unwrap();
        assert_eq!(
            recursive
                .iter()
                .map(|device| (device.id, device.name.as_str()))
                .collect::<Vec<_>>(),
            vec![(direct, "Direct"), (core, "Core")]
        );
        // Lab's grant is outside the requested folder.
        assert!(connection_devices(dir, "Lab", false).unwrap().len() == 1);
        assert_eq!(connection_devices(dir, "Lab", false).unwrap()[0].id, other);
        assert!(connection_devices(dir, "", true).is_err());
    }

    #[test]
    fn connection_devices_carries_effective_ask_from_the_listing() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let core = import_device(dir, "Core", "Prod", "ssh");
        let edge = import_device(dir, "Edge", "Prod/Ask", "ssh");
        let blocked = import_device(dir, "Blocked", "Prod/Deny", "ssh");
        write_global_connections(dir, GLOBAL_CONNECTIONS);
        let store = ScopedPolicyStore::new(dir.to_owned());
        store
            .save(
                "folder:Prod",
                &local_grant(
                    "connections:\n  list_devices: allow\n  open_session: allow\n  max_concurrent_sessions: 2",
                ),
            )
            .unwrap();
        // The child folder asks for listing consent; its allow ancestor cannot
        // relax that, and a deny grant excludes its device outright.
        store
            .save(
                "folder:Prod/Ask",
                &local_grant("connections:\n  list_devices: ask"),
            )
            .unwrap();
        store
            .save(
                "folder:Prod/Deny",
                &local_grant("connections:\n  list_devices: deny"),
            )
            .unwrap();

        let devices = connection_devices(dir, "Prod", true).unwrap();
        assert_eq!(
            devices,
            vec![
                ConnectionDevice {
                    id: core,
                    name: "Core".into(),
                    folder: "Prod".into(),
                    ask: false,
                },
                ConnectionDevice {
                    id: edge,
                    name: "Edge".into(),
                    folder: "Prod/Ask".into(),
                    ask: true,
                },
            ]
        );
        assert!(!devices.iter().any(|device| device.id == blocked));
        // A direct listing of the asking folder is authorized and still asks.
        let asking = connection_devices(dir, "Prod/Ask", false).unwrap();
        assert_eq!(asking.len(), 1);
        assert!(asking[0].ask);
    }
}
