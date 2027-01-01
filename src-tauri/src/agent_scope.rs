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
    AgentPolicy, AgentTool, ClassificationStatus, Decision, DecisionReason, EvaluationContext,
    PolicyReport, Verdict,
};
use crate::profiles::Profiles;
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

/// Local store for per-device and per-folder policies.
#[derive(Clone)]
pub(crate) struct ScopedPolicyStore {
    directory: PathBuf,
    lock: std::sync::Arc<Mutex<()>>,
}

impl ScopedPolicyStore {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            lock: std::sync::Arc::new(Mutex::new(())),
        }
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
            let canonical = normalize_scope_key(key)
                .map_err(|reason| format!("The local scoped policy file has an invalid key: {reason}"))?;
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
        let _lock = self
            .lock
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
        let temporary = self.directory.join(format!("{SCOPE_FILE}.tmp"));
        fs::write(&temporary, text)
            .map_err(|err| format!("Could not write the local scoped policies: {err}"))?;
        fs::rename(&temporary, self.path())
            .map_err(|err| format!("Could not save the local scoped policies: {err}"))
    }

    pub(crate) fn save(&self, raw_key: &str, policy: &str) -> Result<(), String> {
        let key = normalize_scope_key(raw_key)?;
        if policy.len() > MAX_SCOPE_POLICY_BYTES {
            return Err("A scoped policy file is limited to 64 KiB.".into());
        }
        AgentPolicy::parse(policy).map_err(|error| error.to_string())?;
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not access the local scoped policies.".to_string())?;
        let mut file = self.read_unlocked()?;
        file.assignments.insert(key, policy.to_owned());
        self.write_unlocked(&file)
    }

    pub(crate) fn remove(&self, raw_key: &str) -> Result<(), String> {
        let key = normalize_scope_key(raw_key)?;
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not access the local scoped policies.".to_string())?;
        let mut file = self.read_unlocked()?;
        file.assignments.remove(&key);
        self.write_unlocked(&file)
    }

    pub(crate) fn assignment_text(&self, key: &str) -> Result<Option<String>, String> {
        Ok(self.load()?.assignments.get(key).cloned())
    }

    /// Applicable policies from outermost folder folder to the device. Every
    /// layer is returned so evaluation can take the strictest verdict; an
    /// invalid policy is an error that callers must turn into a denial.
    pub(crate) fn chain_for(
        &self,
        profile_id: Option<Uuid>,
        folder: Option<&str>,
    ) -> Result<Vec<(String, AgentPolicy)>, String> {
        let file = self.load()?;
        let mut keys = Vec::new();
        if let Some(folder) = folder {
            if let Ok(path) = normalize_folder_path(folder) {
                let parts: Vec<&str> = path.split('/').collect();
                for depth in 1..=parts.len() {
                    keys.push(format!("folder:{}", parts[..depth].join("/")));
                }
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
pub(crate) fn restrict_decision(
    mut base: Decision,
    label: &str,
    extra: &Decision,
) -> Decision {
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
        store
            .save("folder:Lab", &folder_policy(""))
            .unwrap();
        store
            .save(&format!("device:{device}"), &folder_policy(""))
            .unwrap();
        let chain = store.chain_for(Some(device), Some("Lab")).unwrap();
        let global = policy(GLOBAL);
        let decision =
            evaluate_command_chain(Some(&global), &chain, "rm -rf /", &EvaluationContext::default());
        assert_eq!(decision.verdict, Verdict::Deny);
    }

    #[test]
    fn local_tool_and_mcp_permissions_only_restrict() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScopedPolicyStore::new(directory.path().to_owned());
        let device = Uuid::new_v4();
        store
            .save("folder:Lab", &folder_policy(""))
            .unwrap();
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
        let disabled_global = policy("---\nversion: 2\nautonomy: confirm\nmcp:\n  enabled: false\n---\n");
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
    fn sessions_start_unshared_and_sharing_is_independent_and_revocable() {
        let sessions = Sessions::default();
        let id = Uuid::new_v4();
        sessions.insert_for_test(id, crate::ssh::SessionKind::Ssh, {
            let transcript = std::sync::Arc::new(Mutex::new(crate::ssh::Transcript::new()));
            transcript
        });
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
        assert!(sessions.set_agent_share(id, AgentShare { builtin: true, mcp: true }).is_err());
        assert!(sessions.share_with_builtin(id).is_err());
    }
}
