//! Bounded, local, metadata-only decision history for the built-in AI agent
//! and the MCP server.
//!
//! Every record answers one policy question for one tool call: was it allowed
//! automatically, approved by the operator, or denied, and which stable rule
//! codes and provenance produced that outcome. Records deliberately carry no
//! command text, arguments, output, regex/glob patterns, device names, client
//! names, secrets, or any other free-form text: every string field is a fixed
//! code from an allowlist, and the only identifiers are per-install keyed
//! pseudonyms of the session and MCP client UUIDs.
//!
//! The store is `agent-audit.json` beside `agent.md` in the local app data
//! directory. It is never synced, is capped at [`MAX_ENTRIES`] entries and
//! [`MAX_AUDIT_FILE_BYTES`] bytes, and recording stops when the effective
//! policy sets `audit.enabled: false`. Command output is never recorded,
//! regardless of `audit.record_output`. Write failures are ignored so audit
//! bookkeeping can never change a policy outcome.

use crate::agent_policy::{AgentPolicy, AgentTool, Decision};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub(crate) const AUDIT_FILE: &str = "agent-audit.json";
/// Maximum number of retained decisions; the oldest entries are dropped first.
pub(crate) const MAX_ENTRIES: usize = 200;
const AUDIT_VERSION: u32 = 1;
const MAX_RULE_CODES: usize = 8;
const MAX_AUDIT_FILE_BYTES: u64 = 256 * 1024;
const SALT_HEX_CHARS: usize = 64;
const PSEUDONYM_HEX_CHARS: usize = 16;
const DEFAULT_CATEGORY: &str = "policy_decision";

/// Serialises read-modify-write cycles from every surface in this process.
static FILE_LOCK: Mutex<()> = Mutex::new(());

/// Which surface made the decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AuditTarget {
    Agent,
    Mcp,
}

/// Final outcome recorded for one decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AuditOutcome {
    /// Allowed by policy without an operator prompt (or only a local scope check).
    Auto,
    /// The operator approved the request.
    Approved,
    /// Denied by policy, a limit, an access gate, or the operator.
    Denied,
}

/// Where the decision came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AuditSource {
    /// Automatic evaluation of the global policy.
    Policy,
    /// Automatic evaluation of a local device or folder policy (or sharing).
    Scope,
    /// An explicit operator approval prompt.
    Approval,
    /// A previously approved, remembered grant.
    Grant,
    /// A command count or rate limit.
    Limit,
    /// An MCP access, client permission, or sharing gate.
    Access,
    /// The sensitive-output privacy gate.
    Privacy,
}

/// Fixed set of tool names; model-supplied or unknown names become `unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuditTool {
    ListSessions,
    ReadTerminal,
    DeviceIdentity,
    RunCommand,
    ListDevices,
    OpenSession,
    CloseSession,
    ReconnectSession,
    Unknown,
}

impl AuditTool {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            AuditTool::ListSessions => "list_sessions",
            AuditTool::ReadTerminal => "read_terminal",
            AuditTool::DeviceIdentity => "device_identity",
            AuditTool::RunCommand => "run_command",
            AuditTool::ListDevices => "list_devices",
            AuditTool::OpenSession => "open_session",
            AuditTool::CloseSession => "close_session",
            AuditTool::ReconnectSession => "reconnect_session",
            AuditTool::Unknown => "unknown",
        }
    }
}

impl From<AgentTool> for AuditTool {
    fn from(tool: AgentTool) -> Self {
        match tool {
            AgentTool::ReadTerminal => AuditTool::ReadTerminal,
            AgentTool::DeviceIdentity => AuditTool::DeviceIdentity,
            AgentTool::RunCommand => AuditTool::RunCommand,
        }
    }
}

/// One persisted decision. Field names are camel-cased for the settings UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuditEntry {
    pub time_ms: u64,
    pub target: AuditTarget,
    pub tool: String,
    pub outcome: AuditOutcome,
    pub source: AuditSource,
    pub category: String,
    pub rule_codes: Vec<String>,
    /// Keyed pseudonym (`s-` + 16 hex) when the decision targeted one session.
    pub session: Option<String>,
    /// Keyed pseudonym (`c-` + 16 hex) when an MCP client made the request.
    pub client: Option<String>,
}

/// Fixed vocabulary of rule and category codes. Arbitrary text, including
/// patterns and details from policy evaluations, is never stored.
pub(crate) const ALLOWED_CODES: &[&str] = &[
    // Version 2 evaluator reason codes.
    "tool_allowed",
    "tool_ask",
    "tool_denied",
    "autonomy_read_only",
    "command_deny",
    "compound_syntax",
    "command_ask",
    "command_allow",
    "command_default",
    "capability_allowed",
    "capability_ask",
    "capability_denied",
    "unknown_platform",
    "unknown_classification",
    "invalid_command",
    "session_attachment",
    "session_broadcast",
    "session_max_targets",
    "session_ok",
    "mcp_disabled",
    "mcp_shared_only",
    "mcp_allowed",
    "scope_restriction",
    // Audit-defined codes for gates outside the evaluator.
    "commands_per_turn",
    "commands_per_minute",
    "scope_denied",
    "scope_ask",
    "client_permission",
    "client_revoked",
    "session_not_shared",
    "mcp_access_denied",
    "policy_missing",
    "policy_pending",
    "policy_unreadable",
    "sensitive_output",
    "tool_unavailable",
    "recheck_blocked",
    // Saved-device connection lifecycle codes.
    "connection_denied",
    "connection_not_granted",
    "connection_not_owned",
    "connection_changed",
    "connection_failed",
    "connection_list",
    "connection_open",
    "connection_close",
    "connection_reconnect",
    "connection_allowed",
];

const ALLOWED_TOOLS: &[&str] = &[
    "list_sessions",
    "read_terminal",
    "device_identity",
    "run_command",
    "list_devices",
    "open_session",
    "close_session",
    "reconnect_session",
    "unknown",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuditFile {
    version: u32,
    salt: String,
    #[serde(default)]
    entries: Vec<AuditEntry>,
}

impl Default for AuditFile {
    fn default() -> Self {
        Self {
            version: AUDIT_VERSION,
            salt: fresh_salt(),
            entries: Vec::new(),
        }
    }
}

/// One decision to record. `codes` are validated against [`ALLOWED_CODES`] and
/// the raw UUIDs are replaced with keyed pseudonyms before anything is written.
pub(crate) struct AuditEvent<'a> {
    pub(crate) target: AuditTarget,
    pub(crate) tool: AuditTool,
    pub(crate) outcome: AuditOutcome,
    pub(crate) source: AuditSource,
    pub(crate) category: &'a str,
    pub(crate) codes: &'a [&'a str],
    pub(crate) session: Option<Uuid>,
    pub(crate) client: Option<Uuid>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn fresh_salt() -> String {
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(first.as_bytes());
    bytes[16..].copy_from_slice(second.as_bytes());
    hex_digest(&bytes)
}

fn valid_salt(salt: &str) -> bool {
    salt.len() == SALT_HEX_CHARS
        && salt
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_pseudonym(value: &str, prefix: char) -> bool {
    value.len() == PSEUDONYM_HEX_CHARS + 2
        && value.starts_with(prefix)
        && value.as_bytes()[1] == b'-'
        && value[2..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Keyed, domain-separated pseudonym for a high-entropy UUID. The salt is a
/// per-install random value stored beside the entries, so the same session is
/// linkable only within this local history file.
fn pseudonym(salt: &str, domain: &str, id: Uuid) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sungrazer-agent-audit-v1:");
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(domain.as_bytes());
    hasher.update(b":");
    hasher.update(id.as_bytes());
    let digest = hasher.finalize();
    format!(
        "{domain}-{}",
        hex_digest(&digest[..PSEUDONYM_HEX_CHARS / 2])
    )
}

fn sanitize_codes<'a>(codes: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for code in codes {
        if !ALLOWED_CODES.contains(&code) || out.iter().any(|existing| existing == code) {
            continue;
        }
        out.push(code.to_string());
        if out.len() == MAX_RULE_CODES {
            break;
        }
    }
    out
}

fn sanitize_category(raw: &str, codes: &[String]) -> String {
    if raw == DEFAULT_CATEGORY || ALLOWED_CODES.contains(&raw) {
        raw.to_string()
    } else if let Some(first) = codes.first() {
        first.clone()
    } else {
        DEFAULT_CATEGORY.to_string()
    }
}

fn sanitize_tool(raw: &str) -> String {
    if ALLOWED_TOOLS.contains(&raw) {
        raw.to_string()
    } else {
        "unknown".to_string()
    }
}

fn sanitize_entry(entry: &mut AuditEntry) {
    entry.tool = sanitize_tool(&entry.tool);
    let codes = sanitize_codes(entry.rule_codes.iter().map(String::as_str));
    entry.category = sanitize_category(&entry.category, &codes);
    entry.rule_codes = codes;
    entry.session = entry
        .session
        .take()
        .filter(|value| valid_pseudonym(value, 's'));
    entry.client = entry
        .client
        .take()
        .filter(|value| valid_pseudonym(value, 'c'));
}

fn prune(entries: &mut Vec<AuditEntry>) {
    if entries.len() > MAX_ENTRIES {
        let overflow = entries.len() - MAX_ENTRIES;
        entries.drain(..overflow);
    }
}

fn audit_path(directory: &Path) -> PathBuf {
    directory.join(AUDIT_FILE)
}

fn load_unlocked(directory: &Path) -> Result<AuditFile, String> {
    let path = audit_path(directory);
    let metadata = fs::metadata(&path)
        .map_err(|err| format!("Could not read the local audit history: {err}"))?;
    if metadata.len() > MAX_AUDIT_FILE_BYTES {
        return Err("The local audit history file is larger than 256 KiB.".into());
    }
    let bytes =
        fs::read(&path).map_err(|err| format!("Could not read the local audit history: {err}"))?;
    if bytes.len() as u64 > MAX_AUDIT_FILE_BYTES {
        return Err("The local audit history file is larger than 256 KiB.".into());
    }
    let mut file: AuditFile = serde_json::from_slice(&bytes)
        .map_err(|_| "The local audit history file is malformed.".to_string())?;
    if file.version != AUDIT_VERSION {
        return Err(format!(
            "Unsupported local audit history version {}; expected {AUDIT_VERSION}.",
            file.version
        ));
    }
    if !valid_salt(&file.salt) {
        return Err("The local audit history salt is malformed.".into());
    }
    for entry in &mut file.entries {
        sanitize_entry(entry);
    }
    prune(&mut file.entries);
    Ok(file)
}

fn write_unlocked(directory: &Path, file: &AuditFile) -> Result<(), String> {
    fs::create_dir_all(directory)
        .map_err(|err| format!("Could not create the configuration folder: {err}"))?;
    let mut text = serde_json::to_string_pretty(file)
        .map_err(|_| "Could not encode the local audit history.".to_string())?;
    text.push('\n');
    if text.len() as u64 > MAX_AUDIT_FILE_BYTES {
        return Err("The local audit history would exceed 256 KiB.".into());
    }
    let temporary = directory.join(format!("{AUDIT_FILE}.{}.tmp", std::process::id()));
    fs::write(&temporary, text)
        .map_err(|err| format!("Could not write the local audit history: {err}"))?;
    if let Err(err) = fs::rename(&temporary, audit_path(directory)) {
        let _ = fs::remove_file(&temporary);
        return Err(format!("Could not save the local audit history: {err}"));
    }
    Ok(())
}

/// Record one decision when the effective policy enables auditing. A missing
/// policy, a disabled `audit.enabled`, or any I/O problem records nothing and
/// never surfaces an error to the tool path.
pub(crate) fn record(directory: &Path, policy: Option<&AgentPolicy>, event: &AuditEvent<'_>) {
    let Some(policy) = policy else {
        return;
    };
    if !policy.audit_policy().enabled {
        return;
    }
    let codes = sanitize_codes(event.codes.iter().copied());
    let category = sanitize_category(event.category, &codes);
    let _guard = FILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut file = load_unlocked(directory).unwrap_or_default();
    let entry = AuditEntry {
        time_ms: now_ms(),
        target: event.target,
        tool: event.tool.as_str().to_string(),
        outcome: event.outcome,
        source: event.source,
        category,
        rule_codes: codes,
        session: event.session.map(|id| pseudonym(&file.salt, "s", id)),
        client: event.client.map(|id| pseudonym(&file.salt, "c", id)),
    };
    file.entries.push(entry);
    prune(&mut file.entries);
    let _ = write_unlocked(directory, &file);
}

/// Stable code for a version 1 command refusal.
pub(crate) fn refusal_code(refusal: crate::agent_policy::Refusal) -> &'static str {
    use crate::agent_policy::Refusal;
    match refusal {
        Refusal::InvalidCommand => "invalid_command",
        Refusal::Denied => "command_deny",
        Refusal::CompoundSyntax => "compound_syntax",
        Refusal::AskNotAllowed => "autonomy_read_only",
        Refusal::Unmatched => "command_default",
        Refusal::CapabilityDenied => "capability_denied",
        Refusal::ToolDenied => "tool_denied",
    }
}

/// Category code for a policy decision (first ask/default reason, else first
/// reason), always a fixed code, never the free-form detail text.
pub(crate) fn decision_category(decision: &Decision) -> String {
    crate::agent::gate::approval_explanation(decision).0
}

/// Newest-first history for the settings pane. A missing, corrupt, oversized
/// or foreign-version file reads as an empty history.
pub(crate) fn history(directory: &Path) -> Vec<AuditEntry> {
    let _guard = FILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Ok(mut file) = load_unlocked(directory) else {
        return Vec::new();
    };
    file.entries.reverse();
    file.entries
}

/// Remove every entry and rotate the pseudonym salt so new entries cannot be
/// linked to cleared ones. Creates no file when the history is already empty.
pub(crate) fn clear(directory: &Path) -> Result<Vec<AuditEntry>, String> {
    let _guard = FILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let file = AuditFile::default();
    write_unlocked(directory, &file)?;
    Ok(Vec::new())
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub(crate) fn agent_audit_history(app: tauri::AppHandle) -> Result<Vec<AuditEntry>, String> {
    use tauri::Manager;
    let directory = app
        .state::<crate::agent::AgentState>()
        .store()
        .directory()
        .to_owned();
    Ok(history(&directory))
}

#[tauri::command]
pub(crate) fn agent_audit_clear(app: tauri::AppHandle) -> Result<Vec<AuditEntry>, String> {
    use tauri::Manager;
    let directory = app
        .state::<crate::agent::AgentState>()
        .store()
        .directory()
        .to_owned();
    clear(&directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_policy::AgentTool;

    fn audit_enabled_policy() -> AgentPolicy {
        AgentPolicy::parse(
            "---\nversion: 2\nautonomy: confirm\ntools:\n  read_terminal: allow\n  device_identity: allow\n  run_command: ask\ncommands:\n  default: ask\n---\nBody.\n",
        )
        .unwrap()
    }

    fn audit_disabled_policy() -> AgentPolicy {
        AgentPolicy::parse(
            "---\nversion: 2\nautonomy: confirm\naudit:\n  enabled: false\n  record_output: false\n---\nBody.\n",
        )
        .unwrap()
    }

    fn event<'a>(
        tool: AuditTool,
        outcome: AuditOutcome,
        source: AuditSource,
        category: &'a str,
        codes: &'a [&'a str],
        session: Option<Uuid>,
        client: Option<Uuid>,
    ) -> AuditEvent<'a> {
        AuditEvent {
            target: AuditTarget::Agent,
            tool,
            outcome,
            source,
            category,
            codes,
            session,
            client,
        }
    }

    #[test]
    fn records_metadata_only_and_pseudonymous_ids() {
        let directory = tempfile::tempdir().unwrap();
        let policy = audit_enabled_policy();
        let session = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
        let client = Uuid::parse_str("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee").unwrap();

        record(
            directory.path(),
            Some(&policy),
            &event(
                AuditTool::RunCommand,
                AuditOutcome::Denied,
                AuditSource::Policy,
                "command_deny",
                &["command_deny", "not_a_real_code", "command_deny"],
                Some(session),
                Some(client),
            ),
        );
        record(
            directory.path(),
            Some(&policy),
            &event(
                AuditTool::ReadTerminal,
                AuditOutcome::Auto,
                AuditSource::Policy,
                "tool_allowed",
                &["tool_allowed", "tool_denied"],
                Some(session),
                None,
            ),
        );

        let entries = history(directory.path());
        assert_eq!(entries.len(), 2);
        // Newest first.
        assert_eq!(entries[0].tool, "read_terminal");
        assert_eq!(entries[0].outcome, AuditOutcome::Auto);
        assert_eq!(entries[0].rule_codes, vec!["tool_allowed", "tool_denied"]);
        assert!(entries[0].client.is_none());
        assert_eq!(entries[1].tool, "run_command");
        assert_eq!(entries[1].outcome, AuditOutcome::Denied);
        assert_eq!(entries[1].category, "command_deny");
        // Unknown codes are dropped and duplicates collapsed.
        assert_eq!(entries[1].rule_codes, vec!["command_deny"]);

        let session_id = entries[1].session.clone().expect("session pseudonym");
        let client_id = entries[1].client.clone().expect("client pseudonym");
        assert!(valid_pseudonym(&session_id, 's'));
        assert!(valid_pseudonym(&client_id, 'c'));
        // Stable for the same underlying ids within one store.
        assert_eq!(entries[0].session.as_deref(), Some(session_id.as_str()));

        let raw = fs::read_to_string(directory.path().join(AUDIT_FILE)).unwrap();
        assert!(!raw.contains("11111111-2222-4333-8444-555555555555"));
        assert!(!raw.contains("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"));
        assert!(!raw.contains("not_a_real_code"));
        for field in [
            "\"output\"",
            "\"detail\"",
            "\"command\":",
            "\"arguments\"",
            "\"rule\":",
            "\"name\"",
        ] {
            assert!(!raw.contains(field), "unexpected field {field} in {raw}");
        }
    }

    #[test]
    fn policy_decisions_only_store_reason_codes() {
        let directory = tempfile::tempdir().unwrap();
        let policy = audit_enabled_policy();
        let session = Uuid::new_v4();
        let decision = policy.evaluate_command(
            "set hostname secret-switch",
            &crate::agent_policy::EvaluationContext::default(),
        );
        assert!(!decision.reasons.is_empty());
        let category = decision_category(&decision);
        let codes: Vec<&str> = decision.reasons.iter().map(|reason| reason.code).collect();
        record(
            directory.path(),
            Some(&policy),
            &AuditEvent {
                target: AuditTarget::Agent,
                tool: AuditTool::RunCommand,
                outcome: AuditOutcome::Denied,
                source: AuditSource::Policy,
                category: &category,
                codes: &codes,
                session: Some(session),
                client: None,
            },
        );
        let entries = history(directory.path());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].category, decision_category(&decision));
        for reason in &decision.reasons {
            assert!(entries[0].rule_codes.iter().any(|c| c == reason.code));
        }
        let raw = fs::read_to_string(directory.path().join(AUDIT_FILE)).unwrap();
        assert!(!raw.contains("secret-switch"));
        assert!(!raw.contains("hostname"));
    }

    #[test]
    fn disabled_audit_or_missing_policy_writes_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let disabled = audit_disabled_policy();
        record(
            directory.path(),
            Some(&disabled),
            &event(
                AuditTool::ReadTerminal,
                AuditOutcome::Auto,
                AuditSource::Policy,
                "tool_allowed",
                &["tool_allowed"],
                None,
                None,
            ),
        );
        record(
            directory.path(),
            None,
            &event(
                AuditTool::ReadTerminal,
                AuditOutcome::Auto,
                AuditSource::Policy,
                "tool_allowed",
                &["tool_allowed"],
                None,
                None,
            ),
        );
        assert!(!directory.path().join(AUDIT_FILE).exists());
        assert!(history(directory.path()).is_empty());
    }

    #[test]
    fn history_is_bounded_and_drops_the_oldest_entries() {
        let directory = tempfile::tempdir().unwrap();
        let policy = audit_enabled_policy();
        for _ in 0..(MAX_ENTRIES + 25) {
            record(
                directory.path(),
                Some(&policy),
                &event(
                    AuditTool::ReadTerminal,
                    AuditOutcome::Auto,
                    AuditSource::Policy,
                    "tool_allowed",
                    &["tool_allowed"],
                    None,
                    None,
                ),
            );
        }
        let entries = history(directory.path());
        assert_eq!(entries.len(), MAX_ENTRIES);
        let raw = fs::read(directory.path().join(AUDIT_FILE)).unwrap();
        assert!(raw.len() <= MAX_AUDIT_FILE_BYTES as usize);
        let file: AuditFile = serde_json::from_slice(&raw).unwrap();
        assert_eq!(file.entries.len(), MAX_ENTRIES);
    }

    #[test]
    fn clear_empties_the_history_and_rotates_pseudonyms() {
        let directory = tempfile::tempdir().unwrap();
        let policy = audit_enabled_policy();
        let session = Uuid::new_v4();
        record(
            directory.path(),
            Some(&policy),
            &event(
                AuditTool::ReadTerminal,
                AuditOutcome::Auto,
                AuditSource::Policy,
                "tool_allowed",
                &["tool_allowed"],
                Some(session),
                None,
            ),
        );
        let before = history(directory.path())[0].session.clone();
        assert!(before.is_some());
        assert!(clear(directory.path()).unwrap().is_empty());
        assert!(history(directory.path()).is_empty());

        record(
            directory.path(),
            Some(&policy),
            &event(
                AuditTool::ReadTerminal,
                AuditOutcome::Auto,
                AuditSource::Policy,
                "tool_allowed",
                &["tool_allowed"],
                Some(session),
                None,
            ),
        );
        let after = history(directory.path())[0].session.clone();
        assert!(after.is_some());
        assert_ne!(before, after, "clearing must rotate the pseudonym salt");

        // Clearing an absent history succeeds and leaves an empty store.
        let empty = tempfile::tempdir().unwrap();
        assert!(clear(empty.path()).unwrap().is_empty());
        assert!(history(empty.path()).is_empty());
    }

    #[test]
    fn corrupt_oversized_or_tampered_files_fail_closed_or_sanitize() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(AUDIT_FILE);

        fs::write(&path, b"{not json").unwrap();
        assert!(history(directory.path()).is_empty());
        let policy = audit_enabled_policy();
        record(
            directory.path(),
            Some(&policy),
            &event(
                AuditTool::ReadTerminal,
                AuditOutcome::Auto,
                AuditSource::Policy,
                "tool_allowed",
                &["tool_allowed"],
                None,
                None,
            ),
        );
        assert_eq!(history(directory.path()).len(), 1);

        // Oversized file reads as empty and is replaced by the next record.
        fs::write(&path, vec![b' '; MAX_AUDIT_FILE_BYTES as usize + 1]).unwrap();
        assert!(history(directory.path()).is_empty());
        record(
            directory.path(),
            Some(&policy),
            &event(
                AuditTool::ReadTerminal,
                AuditOutcome::Auto,
                AuditSource::Policy,
                "tool_allowed",
                &["tool_allowed"],
                None,
                None,
            ),
        );
        assert_eq!(history(directory.path()).len(), 1);

        // A tampered file cannot inject arbitrary text into the history view.
        let tampered = serde_json::json!({
            "version": 1,
            "salt": "a".repeat(64),
            "entries": [{
                "timeMs": 1,
                "target": "agent",
                "tool": "../../etc/passwd",
                "outcome": "denied",
                "source": "policy",
                "category": "free text category",
                "ruleCodes": ["rm -rf /", "command_deny"],
                "session": "s-not-a-pseudonym",
                "client": "c-0123456789abcdef",
            }]
        });
        fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        let entries = history(directory.path());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].tool, "unknown");
        assert_eq!(entries[0].category, "command_deny");
        assert_eq!(entries[0].rule_codes, vec!["command_deny"]);
        assert!(entries[0].session.is_none());
        assert_eq!(entries[0].client.as_deref(), Some("c-0123456789abcdef"));

        // A wrong version is treated as unreadable.
        fs::write(&path, br#"{"version":99,"salt":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","entries":[]}"#).unwrap();
        assert!(history(directory.path()).is_empty());
    }

    #[test]
    fn tool_mapping_is_closed() {
        assert_eq!(
            AuditTool::from(AgentTool::ReadTerminal).as_str(),
            "read_terminal"
        );
        assert_eq!(
            AuditTool::from(AgentTool::DeviceIdentity).as_str(),
            "device_identity"
        );
        assert_eq!(
            AuditTool::from(AgentTool::RunCommand).as_str(),
            "run_command"
        );
        assert_eq!(AuditTool::ListSessions.as_str(), "list_sessions");
        assert_eq!(AuditTool::ListDevices.as_str(), "list_devices");
        assert_eq!(AuditTool::OpenSession.as_str(), "open_session");
        assert_eq!(AuditTool::CloseSession.as_str(), "close_session");
        assert_eq!(AuditTool::ReconnectSession.as_str(), "reconnect_session");
        assert_eq!(AuditTool::Unknown.as_str(), "unknown");
        assert_eq!(sanitize_tool("run_command; rm -rf /"), "unknown");
        assert_eq!(sanitize_tool("list_sessions"), "list_sessions");
        assert_eq!(sanitize_tool("open_session"), "open_session");
    }
}
