//! Device-library sync: configuration, key storage, merge orchestration and
//! the Tauri commands the Settings pane calls.
//!
//! Records are encrypted in `sync_crypto` and merged in `sync_model`; the
//! transport (cloud folder, WebDAV or the Sungrazer Sync relay) only moves the
//! encrypted document. The sync data key and the provider secret live in the
//! operating system credential store, never in the config file.

use crate::agent::{AgentStore, ProviderProfile};
use crate::profiles::Profiles;
use crate::sync_crypto::{self, SyncKey};
use crate::sync_mfa::MfaManager;
use crate::sync_model::{
    self, ConflictArchive, DOCUMENT_FORMAT, DOCUMENT_VERSION, LocalChange, LocalRecord,
    MergeOutcome, RecordKind, SyncDocument, SyncState, SyncedRecord,
};
use crate::sync_transport::{self, Fetched, ProviderConfig, TransportError};
use crate::sync_workspace::{
    WORKSPACE_FILE, WorkspaceSnapshot, WorkspaceStore, WorkspaceValueChange, uuid_v5_oid,
};
use crate::vault::{CredentialScope, SyncVaultEntry, Vault};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::Zeroizing;

const CONFIG_FILE: &str = "sync-config.json";
const STATE_FILE: &str = "sync-state.json";
const BACKUP_DIR: &str = "backups";
const CONFLICT_DIR: &str = "conflicts";
const SYNC_SERVICE: &str = "dev.sungrazer.ssh.sync";
pub(crate) const KEY_DATA_KEY: &str = "data-key";
pub(crate) const KEY_WEBDAV_PASSWORD: &str = "webdav-password";
pub(crate) const KEY_RELAY_TOKEN: &str = "relay-token";
const MAX_ATTEMPTS: usize = 3;
const AGENT_FILE: &str = "agent.json";
const AGENT_INSTRUCTIONS_FILE: &str = "agent.md";
const AGENT_PENDING_FILE: &str = "agent.pending.md";
const AGENT_RECORD_VERSION: u32 = 1;
const AGENT_PROFILES_RECORD_NAME: &str = "sungrazer-ssh-agent:profiles";
const AGENT_INSTRUCTIONS_RECORD_NAME: &str = "sungrazer-ssh-agent:instructions";

/// Managed through Tauri so one sync runs at a time.
pub struct SyncManager {
    /// Application data directory (`profiles.json` lives here).
    base: PathBuf,
    /// Sync working directory (config, state, encrypted backups/conflicts).
    directory: PathBuf,
    lock: Mutex<()>,
    /// Workspace settings synced as `workspace` records.
    workspace: WorkspaceStore,
    /// AI agent settings synced as `agent` records.
    agent: AgentStore,
}

impl SyncManager {
    pub fn new(base: PathBuf) -> Self {
        let workspace = WorkspaceStore::new(&base);
        let agent = AgentStore::new(base.clone());
        Self {
            directory: base.join("sync"),
            base,
            lock: Mutex::new(()),
            workspace,
            agent,
        }
    }

    /// Serialize device management with background and manual sync runs.
    pub(crate) fn lock_sync(&self) -> Result<std::sync::MutexGuard<'_, ()>, String> {
        self.lock
            .lock()
            .map_err(|_| "Could not lock sync.".to_string())
    }

    #[cfg(test)]
    pub(crate) fn try_lock_sync(&self) -> Option<std::sync::MutexGuard<'_, ()>> {
        self.lock.try_lock().ok()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncConfig {
    provider: ProviderConfig,
    device_name: String,
    include_credentials: bool,
    #[serde(default)]
    include_agent: bool,
    /// True only when this connection was set up with a single-use MFA device
    /// authorization. Legacy hosted connections created with an account key
    /// keep the default `false` so they are never treated as a device token.
    #[serde(default)]
    mfa_device_token: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    configured: bool,
    provider: Option<String>,
    target: String,
    username: Option<String>,
    device_name: String,
    include_credentials: bool,
    include_agent: bool,
    mfa_device_token: bool,
    last_sync_at: Option<String>,
    last_result: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncSetupRequest {
    action: String,
    provider: String,
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    webdav_url: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    authorization_id: Option<String>,
    #[serde(default)]
    relay_url: Option<String>,
    passphrase: String,
    #[serde(default)]
    use_recovery_code: bool,
    #[serde(default)]
    include_credentials: bool,
    #[serde(default)]
    include_agent: bool,
    #[serde(default)]
    device_name: Option<String>,
    /// Internal only: set when a single-use MFA authorization was exchanged
    /// for the relay token. Never accepted from the IPC request payload.
    #[serde(skip)]
    mfa_device_token: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRunResult {
    status: SyncStatus,
    pulled: usize,
    pushed: usize,
    conflicts: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncSetupResult {
    #[serde(flatten)]
    run: SyncRunResult,
    recovery_code: Option<String>,
}

/// Progress emitted on the `sync-progress` event while a manual setup or sync
/// runs. `stage` is one of connecting / preparing / unlocking / syncing /
/// uploading / finishing / done; `done`/`total` count record keys for the
/// syncing stage (and 0/1 steps for the rest).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncProgress {
    stage: String,
    done: usize,
    total: usize,
}

type ProgressCallback<'a> = &'a dyn Fn(SyncProgress);

fn report_progress(callback: Option<ProgressCallback<'_>>, stage: &str, done: usize, total: usize) {
    if let Some(callback) = callback {
        callback(SyncProgress {
            stage: stage.to_string(),
            done,
            total,
        });
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CredentialPayloadRef<'a> {
    id: &'a str,
    name: &'a str,
    username: &'a str,
    scope: CredentialScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CredentialPayload {
    id: String,
    name: String,
    username: String,
    scope: CredentialScope,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentProfilesPayload {
    id: String,
    version: u32,
    providers: Vec<ProviderProfile>,
    active: Option<Uuid>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentInstructionsPayload {
    id: String,
    version: u32,
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentKeyPayloadRef<'a> {
    id: &'a str,
    version: u32,
    profile: &'a Uuid,
    key: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentKeyPayload {
    id: String,
    version: u32,
    profile: Uuid,
    key: String,
}

fn agent_profiles_uuid() -> Uuid {
    uuid_v5_oid(AGENT_PROFILES_RECORD_NAME)
}

fn agent_instructions_uuid() -> Uuid {
    uuid_v5_oid(AGENT_INSTRUCTIONS_RECORD_NAME)
}

fn agent_key_uuid(profile: &Uuid) -> Uuid {
    uuid_v5_oid(&format!("sungrazer-ssh-agent:key:{profile}"))
}

fn agent_profiles_payload(
    id: &Uuid,
    providers: Vec<ProviderProfile>,
    active: Option<Uuid>,
) -> Result<Vec<u8>, String> {
    let payload = AgentProfilesPayload {
        id: id.to_string(),
        version: AGENT_RECORD_VERSION,
        providers,
        active,
    };
    serde_json::to_vec(&payload)
        .map_err(|_| "Could not prepare AI agent settings for sync.".to_string())
}

fn agent_instructions_payload(id: &Uuid, text: &str) -> Result<Vec<u8>, String> {
    let payload = AgentInstructionsPayload {
        id: id.to_string(),
        version: AGENT_RECORD_VERSION,
        text: text.to_string(),
    };
    serde_json::to_vec(&payload)
        .map_err(|_| "Could not prepare AI agent instructions for sync.".to_string())
}

fn agent_key_payload(id: &Uuid, profile: &Uuid, key: &str) -> Result<Vec<u8>, String> {
    let id = id.to_string();
    let payload = AgentKeyPayloadRef {
        id: &id,
        version: AGENT_RECORD_VERSION,
        profile,
        key,
    };
    serde_json::to_vec(&payload)
        .map_err(|_| "Could not prepare an AI agent API key for sync.".to_string())
}

fn keyring_error(error: keyring::Error) -> String {
    match error {
        keyring::Error::NoEntry => "The operating system credential store has no sync key for this device.".into(),
        keyring::Error::NoStorageAccess(_) => "The credential store is locked or inaccessible. Unlock it and try again.".into(),
        _ if cfg!(target_os = "linux") => "Could not access the system credential store. Check that an unlocked Secret Service is running.".into(),
        _ => "Could not access the operating system's credential store.".into(),
    }
}

fn keychain_entry(name: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SYNC_SERVICE, name).map_err(keyring_error)
}

fn keychain_get(name: &str) -> Result<Option<Zeroizing<String>>, String> {
    let entry = keychain_entry(name)?;
    match entry.get_password() {
        Ok(value) => Ok(Some(Zeroizing::new(value))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(keyring_error(error)),
    }
}

fn keychain_set(name: &str, value: &str) -> Result<(), String> {
    keychain_entry(name)?
        .set_password(value)
        .map_err(keyring_error)
}

fn keychain_delete(name: &str) -> Result<(), String> {
    match keychain_entry(name)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(keyring_error(error)),
    }
}

/// Minimal credential-store interface so secret rollback can be exercised
/// without touching the real operating-system keychain in tests.
pub(crate) trait SecretBackend {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>, String>;
    fn set(&self, name: &str, value: &str) -> Result<(), String>;
    fn delete(&self, name: &str) -> Result<(), String>;
}

pub(crate) struct OsSecretBackend;

impl SecretBackend for OsSecretBackend {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>, String> {
        keychain_get(name)
    }

    fn set(&self, name: &str, value: &str) -> Result<(), String> {
        keychain_set(name, value)
    }

    fn delete(&self, name: &str) -> Result<(), String> {
        keychain_delete(name)
    }
}

/// Minimal transport interface so setup failure paths can be exercised
/// without touching a real folder, WebDAV server or relay.
trait DocumentTransport {
    fn fetch(&self, provider: &ProviderConfig, secret: Option<&str>) -> Result<Fetched, String>;
    fn store(
        &self,
        provider: &ProviderConfig,
        secret: Option<&str>,
        bytes: &[u8],
        precondition: Option<&str>,
    ) -> Result<(), TransportError>;
}

struct OsDocumentTransport;

impl DocumentTransport for OsDocumentTransport {
    fn fetch(&self, provider: &ProviderConfig, secret: Option<&str>) -> Result<Fetched, String> {
        tauri::async_runtime::block_on(sync_transport::fetch(provider, secret))
    }

    fn store(
        &self,
        provider: &ProviderConfig,
        secret: Option<&str>,
        bytes: &[u8],
        precondition: Option<&str>,
    ) -> Result<(), TransportError> {
        tauri::async_runtime::block_on(sync_transport::store(provider, secret, bytes, precondition))
    }
}

const SYNC_SECRET_NAMES: [&str; 3] = [KEY_DATA_KEY, KEY_WEBDAV_PASSWORD, KEY_RELAY_TOKEN];

type SecretSnapshot = Vec<(String, Option<Zeroizing<String>>)>;

fn snapshot_secrets(backend: &impl SecretBackend) -> Result<SecretSnapshot, String> {
    SYNC_SECRET_NAMES
        .iter()
        .map(|name| backend.get(name).map(|value| ((*name).to_string(), value)))
        .collect()
}

fn restore_secrets(backend: &impl SecretBackend, snapshot: &SecretSnapshot) {
    for (name, previous) in snapshot {
        let _ = match previous {
            Some(value) => backend.set(name, value.as_str()),
            None => backend.delete(name),
        };
    }
}

fn clear_sync_secrets(backend: &impl SecretBackend) {
    for name in SYNC_SECRET_NAMES {
        let _ = backend.delete(name);
    }
}

fn read_json<T: DeserializeOwned>(path: &Path, failure: &str) -> Result<Option<T>, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| failure.to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(failure.to_string()),
    }
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let directory = path
        .parent()
        .ok_or_else(|| "The sync folder is unavailable.".to_string())?;
    fs::create_dir_all(directory).map_err(|_| "Could not create the sync folder.".to_string())?;
    let mut temporary = NamedTempFile::new_in(directory)
        .map_err(|_| "Could not write the sync settings.".to_string())?;
    serde_json::to_writer_pretty(&mut temporary, value)
        .map_err(|_| "Could not encode the sync settings.".to_string())?;
    temporary
        .write_all(b"\n")
        .and_then(|_| temporary.as_file().sync_all())
        .map_err(|_| "Could not write the sync settings.".to_string())?;
    temporary
        .persist(path)
        .map_err(|_| "Could not write the sync settings.".to_string())?;
    Ok(())
}

fn load_config(manager: &SyncManager) -> Result<Option<SyncConfig>, String> {
    read_json(
        &manager.directory.join(CONFIG_FILE),
        "The sync settings could not be read. Set up sync again.",
    )
}

fn save_config(manager: &SyncManager, config: &SyncConfig) -> Result<(), String> {
    write_json(&manager.directory.join(CONFIG_FILE), config)
}

fn load_state(manager: &SyncManager) -> Result<Option<SyncState>, String> {
    read_json(
        &manager.directory.join(STATE_FILE),
        "The sync state could not be read. Set up sync again.",
    )
}

fn save_state(manager: &SyncManager, state: &SyncState) -> Result<(), String> {
    write_json(&manager.directory.join(STATE_FILE), state)
}

fn unconfigured_status() -> SyncStatus {
    SyncStatus {
        configured: false,
        provider: None,
        target: String::new(),
        username: None,
        device_name: String::new(),
        include_credentials: false,
        include_agent: false,
        mfa_device_token: false,
        last_sync_at: None,
        last_result: None,
    }
}

fn status_from_parts(config: &SyncConfig, state: Option<&SyncState>) -> SyncStatus {
    SyncStatus {
        configured: true,
        provider: Some(config.provider.provider.clone()),
        target: config.provider.target(),
        username: config.provider.username.clone(),
        device_name: config.device_name.clone(),
        include_credentials: config.include_credentials,
        include_agent: config.include_agent,
        mfa_device_token: config.mfa_device_token,
        last_sync_at: state.and_then(|state| state.last_sync_at.clone()),
        last_result: state.and_then(|state| state.last_result.clone()),
    }
}

fn timestamp() -> String {
    timestamp_at(&jiff::ZonedDateTime::now())
}

fn timestamp_at(at: &jiff::ZonedDateTime) -> String {
    at.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string()
}

fn stamp_at(at: &jiff::ZonedDateTime) -> String {
    at.strftime("%Y%m%dT%H%M%S%.3f").to_string()
}

fn summary_line(pulled: usize, pushed: usize, conflicts: usize) -> String {
    if conflicts == 0 {
        format!("Synced: {pulled} pulled, {pushed} pushed")
    } else {
        format!("Synced: {pulled} pulled, {pushed} pushed, {conflicts} conflicts resolved")
    }
}

fn secret_str(secret: &Option<Zeroizing<String>>) -> Option<&str> {
    secret.as_deref().map(String::as_str)
}

fn validate_provider_secret(
    secret: Option<&str>,
    missing: &str,
) -> Result<Zeroizing<String>, String> {
    let value = secret.ok_or_else(|| missing.to_string())?;
    if value.len() > 1024 || value.chars().any(char::is_control) {
        return Err("The sync secret contains characters that cannot be used.".into());
    }
    Ok(Zeroizing::new(value.to_string()))
}

fn normalize_device_name(name: Option<String>) -> Result<String, String> {
    let candidate = name.unwrap_or_default();
    let candidate = candidate.trim();
    let name = if candidate.is_empty() {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "This device".to_string())
    } else {
        candidate.to_owned()
    };
    if name.chars().count() > 60 || name.chars().any(char::is_control) {
        return Err("Enter a device name of up to 60 characters.".into());
    }
    Ok(name)
}

/// Validate the provider fields of a setup request and pick the secret that
/// belongs in the credential store.
fn build_provider(
    request: &SyncSetupRequest,
) -> Result<(ProviderConfig, Option<Zeroizing<String>>), String> {
    let provider = request.provider.trim();
    let secret = request
        .secret
        .as_deref()
        .filter(|value| !value.trim().is_empty());
    match provider {
        "folder" => {
            let folder = request
                .folder
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or("Choose a folder for the sync file.")?;
            if folder.len() > 1024 || folder.chars().any(char::is_control) {
                return Err("The sync folder path is too long.".into());
            }
            let path = PathBuf::from(folder);
            let metadata = fs::metadata(&path)
                .map_err(|_| "The chosen sync folder could not be opened.".to_string())?;
            if !metadata.is_dir() {
                return Err("Choose a folder for the sync file.".into());
            }
            Ok((
                ProviderConfig {
                    provider: "folder".into(),
                    folder: Some(path.to_string_lossy().to_string()),
                    webdav_url: None,
                    relay_url: None,
                    username: None,
                },
                None,
            ))
        }
        "webdav" => {
            let url = request
                .webdav_url
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or("Enter the WebDAV folder URL.")?;
            sync_transport::webdav_file_url(url)?;
            let username = request
                .username
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or("Enter the WebDAV username.")?;
            if username.len() > 200 || username.chars().any(char::is_control) {
                return Err("Enter a WebDAV username of up to 200 characters.".into());
            }
            let password = validate_provider_secret(secret, "Enter the WebDAV password.")?;
            Ok((
                ProviderConfig {
                    provider: "webdav".into(),
                    folder: None,
                    webdav_url: Some(url.trim_end_matches('/').to_string()),
                    relay_url: None,
                    username: Some(username.to_string()),
                },
                Some(password),
            ))
        }
        "relay" => {
            let relay = request
                .relay_url
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let base = relay_base(relay)?;
            let token = validate_provider_secret(secret, "Enter the Sungrazer Sync account key.")?;
            Ok((
                ProviderConfig {
                    provider: "relay".into(),
                    folder: None,
                    webdav_url: None,
                    relay_url: Some(base),
                    username: None,
                },
                Some(token),
            ))
        }
        _ => Err("Choose one of the sync providers.".into()),
    }
}

fn relay_base(relay_url: Option<&str>) -> Result<String, String> {
    let endpoint = sync_transport::relay_endpoint(relay_url, "/v1/doc")?;
    Ok(endpoint
        .strip_suffix("/v1/doc")
        .unwrap_or(sync_transport::DEFAULT_RELAY_URL)
        .to_string())
}

/// Read the stored relay device token for device management. Only the hosted
/// production relay is supported, and only the operating-system credential
/// store is consulted: a supplied account key is never treated as a device
/// token or used as a fallback.
pub(crate) fn hosted_device_token(
    manager: &SyncManager,
    backend: &impl SecretBackend,
) -> Result<Zeroizing<String>, String> {
    let config = load_config(manager)?.ok_or_else(|| {
        "Connect this device to Sungrazer Sync before managing synced devices.".to_string()
    })?;
    if config.provider.provider != "relay"
        || config.provider.target().trim_end_matches('/') != sync_transport::DEFAULT_RELAY_URL
    {
        return Err(
            "Device and multi-factor management is only available for the hosted Sungrazer Sync service."
                .to_string(),
        );
    }
    if !config.mfa_device_token {
        return Err(
            "This computer is signed in with its Sungrazer Sync account key, not an MFA device sign-in. Sign in with MFA to manage devices and MFA."
                .to_string(),
        );
    }
    let token = backend
        .get(KEY_RELAY_TOKEN)?
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            "This device is not signed in to Sungrazer Sync. Connect it with MFA first.".to_string()
        })?;
    if token.len() > 1024 || token.chars().any(char::is_control) {
        return Err(
            "The stored Sungrazer Sync device sign-in is not valid. Connect it with MFA again."
                .to_string(),
        );
    }
    Ok(token)
}

#[cfg(test)]
pub(crate) fn seed_sync_config_for_test(
    manager: &SyncManager,
    provider: &str,
    relay_url: Option<&str>,
    mfa_device_token: bool,
) {
    let config = SyncConfig {
        provider: ProviderConfig {
            provider: provider.into(),
            folder: None,
            webdav_url: None,
            relay_url: relay_url.map(str::to_string),
            username: None,
        },
        device_name: "Test device".into(),
        include_credentials: false,
        include_agent: false,
        mfa_device_token,
    };
    save_config(manager, &config).unwrap();
    let state = SyncState::new("test-device".into());
    save_state(manager, &state).unwrap();
}
/// Resolve an optional MFA sign-in handle into the relay token for a normal
/// setup request. A handle is single-use, bound to the production relay and
/// never falls back to an account key supplied in the same request.
fn apply_setup_authorization(
    request: &SyncSetupRequest,
    mfa: &MfaManager,
) -> Result<SyncSetupRequest, String> {
    let Some(authorization_id) = request
        .authorization_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(request.clone());
    };
    if authorization_id.len() > 256 || authorization_id.chars().any(char::is_control) {
        return Err("The MFA sign-in handle is not valid. Sign in with MFA again.".into());
    }
    if request.provider.trim() != "relay" {
        return Err("MFA sign-in can only be used with the Sungrazer Sync server.".into());
    }
    let base = relay_base(
        request
            .relay_url
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty()),
    )?;
    if base != sync_transport::DEFAULT_RELAY_URL {
        return Err("MFA sign-in can only be used with the Sungrazer Sync server.".into());
    }
    if request
        .secret
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
    {
        return Err("Use either the account key or MFA sign-in, not both.".into());
    }
    let token = mfa.take_authorization(authorization_id, &base)?;
    let mut authorized = request.clone();
    authorized.secret = Some(token.to_string());
    authorized.authorization_id = None;
    authorized.mfa_device_token = true;
    authorized.relay_url = Some(sync_transport::DEFAULT_RELAY_URL.to_string());
    Ok(authorized)
}

/// Load the provider secret from the credential store.
fn provider_secret_with(
    backend: &impl SecretBackend,
    config: &SyncConfig,
) -> Result<Option<Zeroizing<String>>, String> {
    match config.provider.provider.as_str() {
        "webdav" => backend.get(KEY_WEBDAV_PASSWORD)?.map(Some).ok_or_else(|| {
            "The WebDAV password is missing from the credential store. Set up sync again.".to_string()
        }),
        "relay" => backend.get(KEY_RELAY_TOKEN)?.map(Some).ok_or_else(|| {
            "The Sungrazer Sync account key is missing from the credential store. Set up sync again."
                .to_string()
        }),
        _ => Ok(None),
    }
}

/// Persist the sync data key and provider secret. Any previous entries are
/// overwritten, so a new setup replaces a stale key cleanly.
fn store_secrets_with(
    backend: &impl SecretBackend,
    config: &SyncConfig,
    key: &SyncKey,
    secret: &Option<Zeroizing<String>>,
) -> Result<(), String> {
    match config.provider.provider.as_str() {
        "webdav" => {
            if let Some(secret) = secret {
                backend.set(KEY_WEBDAV_PASSWORD, secret.as_str())?;
            }
            let _ = backend.delete(KEY_RELAY_TOKEN);
        }
        "relay" => {
            if let Some(secret) = secret {
                backend.set(KEY_RELAY_TOKEN, secret.as_str())?;
            }
            let _ = backend.delete(KEY_WEBDAV_PASSWORD);
        }
        _ => {
            let _ = backend.delete(KEY_WEBDAV_PASSWORD);
            let _ = backend.delete(KEY_RELAY_TOKEN);
        }
    }
    backend.set(KEY_DATA_KEY, key.to_base64().as_str())
}

fn load_data_key() -> Result<SyncKey, String> {
    let stored = keychain_get(KEY_DATA_KEY)?.ok_or_else(|| {
        "The sync key is missing from the credential store. Set up sync again.".to_string()
    })?;
    SyncKey::from_base64(stored.as_str())
}

fn credentials_payload(entry: &SyncVaultEntry) -> Result<Vec<u8>, String> {
    let id = entry.id.to_string();
    let payload = CredentialPayloadRef {
        id: &id,
        name: &entry.name,
        username: &entry.username,
        scope: entry.scope,
        password: entry.password.as_deref().map(String::as_str),
    };
    serde_json::to_vec(&payload)
        .map_err(|_| "Could not prepare a saved login for sync.".to_string())
}

/// Build the local record map from the device library, credential vault,
/// workspace settings store and (when opted in) AI agent settings.
fn local_records(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    include_credentials: bool,
    include_agent: bool,
) -> Result<BTreeMap<String, LocalRecord>, String> {
    let mut records = BTreeMap::new();
    for (id, payload) in profiles.sync_snapshot()? {
        let record = LocalRecord::new(RecordKind::Device, &id.to_string(), payload);
        records.insert(record.key(), record);
    }
    for entry in vault.sync_snapshot(include_credentials)? {
        let payload = credentials_payload(&entry)?;
        let record = LocalRecord::new(RecordKind::Credential, &entry.id.to_string(), payload);
        records.insert(record.key(), record);
    }
    for record in manager.workspace.sync_records()? {
        records.insert(record.key(), record);
    }
    if include_agent {
        if let Some((providers, active)) = manager.agent.sync_profiles()? {
            let id = agent_profiles_uuid();
            let payload = agent_profiles_payload(&id, providers, active)?;
            let record = LocalRecord::new(RecordKind::Agent, &id.to_string(), payload);
            records.insert(record.key(), record);
        }
        let instructions = match manager.agent.sync_instructions()? {
            Some(text) => Some(text),
            None => manager.agent.pending_policy()?,
        };
        if let Some(text) = instructions {
            let id = agent_instructions_uuid();
            let payload = agent_instructions_payload(&id, &text)?;
            let record = LocalRecord::new(RecordKind::Agent, &id.to_string(), payload);
            records.insert(record.key(), record);
        }
        for (profile, key) in manager.agent.sync_keys()? {
            let id = agent_key_uuid(&profile);
            let payload = agent_key_payload(&id, &profile, key.as_str())?;
            let record = LocalRecord::new(RecordKind::Agent, &id.to_string(), payload);
            records.insert(record.key(), record);
        }
    }
    // Kinds and counts only; record payloads hold library data and logins.
    let devices = records
        .values()
        .filter(|record| record.kind == RecordKind::Device)
        .count();
    let logins = records
        .values()
        .filter(|record| record.kind == RecordKind::Credential)
        .count();
    let workspace = records
        .values()
        .filter(|record| record.kind == RecordKind::Workspace)
        .count();
    crate::diagnostics::debug(
        "sync",
        format!(
            "local snapshot: {devices} devices, {logins} saved logins, {workspace} workspace records"
        ),
    );
    Ok(records)
}

fn agent_profile_ids(manager: &SyncManager) -> Result<Vec<Uuid>, String> {
    Ok(manager
        .agent
        .sync_profiles()?
        .map(|(providers, _)| providers.into_iter().map(|profile| profile.id).collect())
        .unwrap_or_default())
}

/// Apply decrypted remote changes to the device library, credential vault,
/// workspace settings store and (when opted in) AI agent settings.
fn apply_local_changes(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    changes: Vec<LocalChange>,
    include_agent: bool,
) -> Result<(), String> {
    let mut device_upserts = Vec::new();
    let mut device_deletes = Vec::new();
    let mut login_upserts: Vec<SyncVaultEntry> = Vec::new();
    let mut login_deletes = Vec::new();
    let mut workspace_upserts = Vec::new();
    let mut workspace_deletes = Vec::new();
    let mut agent_profiles_change: Option<Option<AgentProfilesPayload>> = None;
    let mut agent_instructions_change: Option<Option<String>> = None;
    let mut agent_key_upserts: Vec<(Uuid, Zeroizing<String>)> = Vec::new();
    let mut agent_key_tombstones: Vec<Uuid> = Vec::new();
    for change in changes {
        let id = Uuid::parse_str(&change.id)
            .map_err(|_| "A synced record has an invalid identifier.".to_string())?;
        match (change.kind, change.payload) {
            (RecordKind::Device, Some(payload)) => device_upserts.push((id, payload)),
            (RecordKind::Device, None) => device_deletes.push(id),
            (RecordKind::Credential, Some(payload)) => {
                let parsed: CredentialPayload = serde_json::from_slice(&payload)
                    .map_err(|_| "A synced saved login could not be read.".to_string())?;
                if parsed.id != change.id {
                    return Err("A synced saved login does not match its identifier.".into());
                }
                login_upserts.push(SyncVaultEntry {
                    id,
                    name: parsed.name,
                    username: parsed.username,
                    scope: parsed.scope,
                    password: parsed.password.map(Zeroizing::new),
                });
            }
            (RecordKind::Credential, None) => login_deletes.push(id),
            (RecordKind::Workspace, Some(payload)) => workspace_upserts.push((id, payload)),
            (RecordKind::Workspace, None) => workspace_deletes.push(id),
            (RecordKind::Agent, _) if !include_agent => {}
            (RecordKind::Agent, Some(payload)) => {
                if id == agent_profiles_uuid() {
                    let parsed: AgentProfilesPayload = serde_json::from_slice(&payload)
                        .map_err(|_| "Synced AI agent settings could not be read.".to_string())?;
                    if parsed.id != change.id {
                        return Err(
                            "Synced AI agent settings do not match their identifier.".into()
                        );
                    }
                    agent_profiles_change = Some(Some(parsed));
                } else if id == agent_instructions_uuid() {
                    let parsed: AgentInstructionsPayload = serde_json::from_slice(&payload)
                        .map_err(|_| {
                            "Synced AI agent instructions could not be read.".to_string()
                        })?;
                    if parsed.id != change.id {
                        return Err(
                            "Synced AI agent instructions do not match their identifier.".into(),
                        );
                    }
                    agent_instructions_change = Some(Some(parsed.text));
                } else {
                    let parsed: AgentKeyPayload = serde_json::from_slice(&payload)
                        .map_err(|_| "A synced AI agent API key could not be read.".to_string())?;
                    if parsed.version != AGENT_RECORD_VERSION {
                        return Err("A synced AI agent API key uses an unsupported version.".into());
                    }
                    if parsed.id != change.id || id != agent_key_uuid(&parsed.profile) {
                        return Err("A synced AI agent API key does not match its provider.".into());
                    }
                    agent_key_upserts.push((parsed.profile, Zeroizing::new(parsed.key)));
                }
            }
            (RecordKind::Agent, None) => {
                if id == agent_profiles_uuid() {
                    agent_profiles_change = Some(None);
                } else if id == agent_instructions_uuid() {
                    agent_instructions_change = Some(None);
                } else {
                    agent_key_tombstones.push(id);
                }
            }
        }
    }
    let (device_ups, device_dels) = (device_upserts.len(), device_deletes.len());
    let (login_ups, login_dels) = (login_upserts.len(), login_deletes.len());
    let (workspace_ups, workspace_dels) = (workspace_upserts.len(), workspace_deletes.len());
    // Key tombstones only carry the deterministic record id, so capture the
    // provider ids this device knew before the profiles change is applied and
    // again after it, to resolve the tombstone to a provider either way.
    let agent_profiles_before = if include_agent {
        agent_profile_ids(manager)?
    } else {
        Vec::new()
    };
    profiles.apply_sync(device_upserts, device_deletes)?;
    let referenced = profiles.referenced_credentials()?;
    login_deletes.retain(|id| !referenced.contains(id));
    vault.apply_sync(login_upserts, login_deletes)?;
    manager
        .workspace
        .apply_sync(workspace_upserts, workspace_deletes)?;
    crate::diagnostics::debug(
        "sync",
        format!(
            "applied remote changes: devices {device_ups} up/{device_dels} del, logins {login_ups} up/{login_dels} del, workspace {workspace_ups} up/{workspace_dels} del"
        ),
    );
    if include_agent {
        if let Some(change) = agent_profiles_change {
            match change {
                Some(payload) => manager
                    .agent
                    .apply_synced_profiles(payload.providers, payload.active)?,
                None => manager.agent.clear_synced_profiles()?,
            }
        }
        if let Some(change) = agent_instructions_change {
            match change {
                Some(text) => manager.agent.apply_synced_instructions(Some(&text))?,
                None => manager.agent.apply_synced_instructions(None)?,
            }
        }
        let mut known_profiles = agent_profiles_before;
        known_profiles.extend(agent_profile_ids(manager)?);
        for tombstone in agent_key_tombstones {
            if let Some(profile) = known_profiles
                .iter()
                .find(|profile| agent_key_uuid(profile) == tombstone)
            {
                manager.agent.set_synced_api_key(*profile, None)?;
            }
        }
        for (profile, key) in agent_key_upserts {
            manager
                .agent
                .set_synced_api_key(profile, Some(key.as_str()))?;
        }
    }
    Ok(())
}

fn prune_entries(directory: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let mut items: Vec<_> = entries.flatten().collect();
    items.sort_by_key(|entry| entry.file_name());
    if items.len() <= keep {
        return;
    }
    for item in items.iter().take(items.len() - keep) {
        let path = item.path();
        if path.is_dir() {
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Copy the local library stores before remote changes are applied, keeping
/// the ten most recent snapshots under `sync/backups/`.
fn backup_local_library(manager: &SyncManager) -> Result<Option<PathBuf>, String> {
    let files = [
        "profiles.json",
        "credentials.json",
        WORKSPACE_FILE,
        AGENT_FILE,
        AGENT_INSTRUCTIONS_FILE,
        AGENT_PENDING_FILE,
    ];
    if !files.iter().any(|name| manager.base.join(name).exists()) {
        return Ok(None);
    }
    let root = manager.directory.join(BACKUP_DIR);
    fs::create_dir_all(&root)
        .map_err(|_| "Could not create the sync backup folder.".to_string())?;
    let stamp = stamp_at(&jiff::ZonedDateTime::now());
    let mut directory = root.join(&stamp);
    let mut suffix = 1;
    while directory.exists() {
        directory = root.join(format!("{stamp}-{suffix}"));
        suffix += 1;
    }
    fs::create_dir_all(&directory)
        .map_err(|_| "Could not create the sync backup folder.".to_string())?;
    for name in files {
        let source = manager.base.join(name);
        if source.exists() {
            fs::copy(&source, directory.join(name))
                .map_err(|_| "Could not back up the local library before syncing.".to_string())?;
        }
    }
    prune_entries(&root, 10);
    Ok(Some(directory))
}

/// Put `profiles.json`, `credentials.json`, `workspace-sync.json` and the
/// agent files back exactly as they were before a failed setup attempt,
/// removing files that did not exist yet.
fn restore_local_library(manager: &SyncManager, backup: Option<&Path>) -> Result<(), String> {
    for name in [
        "profiles.json",
        "credentials.json",
        WORKSPACE_FILE,
        AGENT_FILE,
        AGENT_INSTRUCTIONS_FILE,
        AGENT_PENDING_FILE,
    ] {
        let target = manager.base.join(name);
        let source = backup.map(|directory| directory.join(name));
        match source {
            Some(source) if source.exists() => {
                fs::copy(&source, &target)
                    .map_err(|_| "Could not restore the local library.".to_string())?;
            }
            _ => match fs::remove_file(&target) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("Could not restore the local library.".into()),
            },
        }
    }
    if let Some(directory) = backup {
        let _ = fs::remove_dir_all(directory);
    }
    crate::diagnostics::debug(
        "sync",
        if backup.is_some() {
            "restored local library from the pre-apply backup"
        } else {
            "restored local library by removing files created during the failed attempt"
        },
    );
    Ok(())
}

/// Write losing conflict payloads as encrypted files so a mistaken overwrite
/// can still be recovered. They can only be opened with the sync key.
fn archive_conflicts(
    manager: &SyncManager,
    key: &SyncKey,
    conflicts: &[ConflictArchive],
) -> Result<(), String> {
    if conflicts.is_empty() {
        return Ok(());
    }
    let directory = manager.directory.join(CONFLICT_DIR);
    fs::create_dir_all(&directory)
        .map_err(|_| "Could not create the sync conflict folder.".to_string())?;
    // Kinds and counts only; each losing payload is sealed before it is written.
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for conflict in conflicts {
        *kinds.entry(conflict.kind.as_str()).or_default() += 1;
    }
    crate::diagnostics::debug(
        "sync",
        format!(
            "archiving {} conflicts to {CONFLICT_DIR} ({})",
            conflicts.len(),
            kinds
                .iter()
                .map(|(kind, count)| format!("{kind} {count}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    for (index, conflict) in conflicts.iter().enumerate() {
        let aad = format!(
            "sungrazer-sync-conflict-v1|{}|{}",
            conflict.kind.as_str(),
            conflict.id
        );
        let sealed =
            sync_crypto::seal(key, &aad, conflict.loser_payload.as_deref().unwrap_or(&[]))?;
        let stamp = stamp_at(&jiff::ZonedDateTime::now());
        let document = serde_json::json!({
            "kind": conflict.kind.as_str(),
            "id": conflict.id,
            "winner": conflict.winner,
            "winnerDevice": conflict.winner_device,
            "loserDevice": conflict.loser_device,
            "loserDeleted": conflict.loser_payload.is_none(),
            "sealed": sealed,
        });
        let path = directory.join(format!(
            "{stamp}-{index}-{}-{}.json",
            conflict.kind.as_str(),
            conflict.id
        ));
        write_json(&path, &document)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
    }
    prune_entries(&directory, 50);
    Ok(())
}

/// Record an error message for the status pane without hiding the original.
fn record_failure(manager: &SyncManager, message: &str) {
    let Ok(Some(_config)) = load_config(manager) else {
        return;
    };
    if let Ok(Some(mut state)) = load_state(manager) {
        if state.last_result.as_deref() == Some(message) {
            return;
        }
        state.last_result = Some(message.to_string());
        let _ = save_state(manager, &state);
    }
}

/// Merge the local library with the remote document, store the result and
/// apply remote winners. Retries when another device saves first.
fn run_sync_loop(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    config: SyncConfig,
    state: SyncState,
    key: &SyncKey,
) -> Result<SyncRunResult, String> {
    run_sync_loop_with_progress(manager, profiles, vault, config, state, key, None)
}

fn run_sync_loop_with_progress(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    config: SyncConfig,
    state: SyncState,
    key: &SyncKey,
    progress: Option<ProgressCallback<'_>>,
) -> Result<SyncRunResult, String> {
    run_sync_loop_with_backend(
        manager,
        profiles,
        vault,
        config,
        state,
        key,
        progress,
        &OsSecretBackend,
        &OsDocumentTransport,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_sync_loop_with_backend(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    config: SyncConfig,
    state: SyncState,
    key: &SyncKey,
    progress: Option<ProgressCallback<'_>>,
    backend: &impl SecretBackend,
    transport: &impl DocumentTransport,
) -> Result<SyncRunResult, String> {
    let secret = provider_secret_with(backend, &config)?;
    for _attempt in 0..MAX_ATTEMPTS {
        // Provider kind, retry attempt and saved-login flag only; never the
        // target URL, account key or passphrase.
        crate::diagnostics::debug(
            "sync",
            format!(
                "sync run attempt {}/{}: provider {}, saved logins: {}, workspace sync: enabled",
                _attempt + 1,
                MAX_ATTEMPTS,
                config.provider.provider,
                config.include_credentials
            ),
        );
        report_progress(progress, "connecting", 0, 1);
        let fetched = transport.fetch(&config.provider, secret_str(&secret))?;
        report_progress(progress, "connecting", 1, 1);
        let (mut document, etag) = match fetched {
            Fetched::Missing => {
                crate::diagnostics::debug(
                    "sync",
                    format!(
                        "sync fetch: no document at the {} sync location",
                        config.provider.provider
                    ),
                );
                return Err(
                    "The sync file is missing at this location. Set up sync again to recreate it."
                        .to_string(),
                );
            }
            Fetched::Present { bytes, etag } => {
                let document = sync_model::decode_document(&bytes)?;
                // Counts by kind only; record contents stay encrypted in the
                // document and are never logged.
                let devices = document
                    .records
                    .values()
                    .filter(|record| record.kind == RecordKind::Device)
                    .count();
                let logins = document
                    .records
                    .values()
                    .filter(|record| record.kind == RecordKind::Credential)
                    .count();
                let workspace = document
                    .records
                    .values()
                    .filter(|record| record.kind == RecordKind::Workspace)
                    .count();
                crate::diagnostics::debug(
                    "sync",
                    format!(
                        "sync fetch: {} bytes, document version {}, {devices} devices, {logins} saved logins, {workspace} workspace records, etag present: {}",
                        bytes.len(),
                        document.version,
                        etag.is_some()
                    ),
                );
                (document, etag)
            }
        };
        // Whether saved logins travel with sync is decided when this device is
        // set up. Never let another device widen a local `false` to `true` (or
        // silently narrow `true` to `false`) by editing the remote document.
        if document.include_credentials != config.include_credentials {
            return Err(
                "The sync document's saved-login setting does not match this device's sync settings. Set up sync again to change whether saved logins are shared."
                    .into(),
            );
        }
        if document.include_agent != config.include_agent {
            return Err(
                "The sync document's AI agent setting does not match this device's sync settings. Set up sync again to change whether AI agent settings and API keys are shared."
                    .into(),
            );
        }
        let local = local_records(
            manager,
            profiles,
            vault,
            config.include_credentials,
            config.include_agent,
        )?;
        let mut working_state = state.clone();
        let now = sync_model::now_ms();
        let MergeOutcome {
            records,
            state_records,
            local_changes,
            conflicts,
            pulled,
            pushed,
        } = sync_model::reconcile_with_progress(
            &local,
            &document,
            &mut working_state,
            key,
            now,
            |done, total| report_progress(progress, "syncing", done, total),
        )?;
        // Archive losing edits before overwriting the remote document or
        // applying local changes: if either later step fails, the losing
        // plaintext is still recoverable. A Conflict retry may archive the same
        // loser twice, which is harmless.
        crate::diagnostics::debug(
            "sync",
            format!(
                "merge outcome: {pulled} pulled, {pushed} pushed, {} conflicts, {} local changes",
                conflicts.len(),
                local_changes.len()
            ),
        );
        if !conflicts.is_empty() {
            archive_conflicts(manager, key, &conflicts)?;
        }
        if pushed > 0 {
            // Only write when this device has something new to say. A poll
            // that only pulled remote changes (or found nothing) leaves the
            // remote document untouched, saving a request and a D1 write.
            document.records = records;
            // Never bump a legacy envelope to version 4: the key wrap is
            // authenticated with AAD labels chosen from the document version,
            // so changing version 3 to 4 would make the stored data key
            // unreadable. Version 2 may safely move to version 3 because both
            // versions use the same credentials-only wrapping labels.
            if document.version == 2 {
                document.version = 3;
            }
            document.include_agent = config.include_agent;
            let bytes = sync_model::encode_document(&document)?;
            crate::diagnostics::debug(
                "sync",
                format!(
                    "uploading sync document: {} bytes, {} records, etag precondition: {}",
                    bytes.len(),
                    document.records.len(),
                    etag.is_some()
                ),
            );
            report_progress(progress, "uploading", 0, 1);
            match transport.store(
                &config.provider,
                secret_str(&secret),
                &bytes,
                etag.as_deref().or(Some("*")),
            ) {
                Ok(()) => {
                    crate::diagnostics::debug("sync", "upload accepted by the sync location");
                }
                Err(TransportError::Conflict) => {
                    crate::diagnostics::debug(
                        "sync",
                        format!(
                            "upload conflict: another device saved first, retrying (attempt {}/{})",
                            _attempt + 1,
                            MAX_ATTEMPTS
                        ),
                    );
                    continue;
                }
                Err(TransportError::Message(message)) => return Err(message),
            }
            report_progress(progress, "uploading", 1, 1);
        }
        let conflict_count = conflicts.len();
        report_progress(progress, "finishing", 0, 1);
        let backup = if local_changes.is_empty() {
            None
        } else {
            backup_local_library(manager)?
        };
        // Directory name only; the backup holds copies of local library files.
        if let Some(name) = backup
            .as_ref()
            .and_then(|path| path.file_name())
            .and_then(|name| name.to_str())
        {
            crate::diagnostics::debug(
                "sync",
                format!("saved local library backup {BACKUP_DIR}/{name}"),
            );
        }
        if let Err(error) = apply_local_changes(
            manager,
            profiles,
            vault,
            local_changes,
            config.include_agent,
        ) {
            // A partial apply (profiles written, vault rejected a login) must
            // not leave the library ahead of the saved sync state: put the
            // pre-apply snapshot back so the next sync starts from it. If the
            // restore fails too, say so instead of hiding a half-applied
            // library behind the apply error.
            if let Err(restore) = restore_local_library(manager, backup.as_deref()) {
                return Err(format!(
                    "{error} The local library could not be restored: {restore}"
                ));
            }
            return Err(error);
        }
        working_state.records = state_records;
        working_state.last_sync_at = Some(timestamp());
        working_state.last_result = Some(summary_line(pulled, pushed, conflict_count));
        save_state(manager, &working_state)?;
        save_config(manager, &config)?;
        report_progress(progress, "finishing", 1, 1);
        return Ok(SyncRunResult {
            status: status_from_parts(&config, Some(&working_state)),
            pulled,
            pushed,
            conflicts: conflict_count,
        });
    }
    Err("The sync file kept changing on another device. Try again.".into())
}

/// Build the first document and upload it for a new sync.
fn create_sync(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    request: &SyncSetupRequest,
    progress: Option<ProgressCallback<'_>>,
) -> Result<SyncSetupResult, String> {
    create_sync_with_backend(
        manager,
        profiles,
        vault,
        request,
        progress,
        &OsSecretBackend,
    )
}

fn create_sync_with_backend(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    request: &SyncSetupRequest,
    progress: Option<ProgressCallback<'_>>,
    backend: &impl SecretBackend,
) -> Result<SyncSetupResult, String> {
    create_sync_with_backend_and_transport(
        manager,
        profiles,
        vault,
        request,
        progress,
        backend,
        &OsDocumentTransport,
    )
}

enum UploadConfirmation {
    Landed,
    NotLanded,
    Unknown,
}

/// After an upload error, ask the transport whether our exact document is
/// there. Only a positive `Missing` means the upload did not land; a fetch
/// error, or a different document (a concurrent writer or a partial object),
/// leaves the outcome `Unknown` so the caller keeps the recovery material
/// instead of discarding it.
fn confirm_upload(
    transport: &impl DocumentTransport,
    provider: &ProviderConfig,
    secret: Option<&str>,
    bytes: &[u8],
) -> UploadConfirmation {
    let mut delay = std::time::Duration::from_millis(150);
    for attempt in 0..3 {
        match transport.fetch(provider, secret) {
            Ok(Fetched::Present { bytes: fetched, .. }) if fetched == bytes => {
                return UploadConfirmation::Landed;
            }
            Ok(Fetched::Present { .. }) => return UploadConfirmation::Unknown,
            Ok(Fetched::Missing) => return UploadConfirmation::NotLanded,
            Err(_) if attempt < 2 => {
                crate::diagnostics::debug(
                    "sync",
                    format!(
                        "upload confirmation fetch failed; retrying in {} ms",
                        delay.as_millis()
                    ),
                );
                std::thread::sleep(delay);
                delay *= 2;
            }
            Err(_) => break,
        }
    }
    UploadConfirmation::Unknown
}

fn create_sync_with_backend_and_transport(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    request: &SyncSetupRequest,
    progress: Option<ProgressCallback<'_>>,
    backend: &impl SecretBackend,
    transport: &impl DocumentTransport,
) -> Result<SyncSetupResult, String> {
    let (provider, secret) = build_provider(request)?;
    let device_name = normalize_device_name(request.device_name.clone())?;
    sync_crypto::validate_new_passphrase(&request.passphrase)?;
    // Provider kind and flags only; never the passphrase, secret or URLs.
    crate::diagnostics::debug(
        "sync",
        format!(
            "sync setup create: provider {}, saved logins: {}, passphrase supplied: yes, device: {device_name}",
            provider.provider, request.include_credentials
        ),
    );
    report_progress(progress, "connecting", 0, 1);
    let fetched = transport.fetch(&provider, secret_str(&secret))?;
    report_progress(progress, "connecting", 1, 1);
    if matches!(fetched, Fetched::Present { .. }) {
        return Err(
            "A sync already exists at this location. Join it instead of creating a new one."
                .to_string(),
        );
    }
    report_progress(progress, "preparing", 0, 1);
    let include_credentials = request.include_credentials;
    let include_agent = request.include_agent;
    let (key, envelope, recovery_code) = sync_crypto::create_envelope_with_options(
        &request.passphrase,
        include_credentials,
        include_agent,
    )?;
    report_progress(progress, "preparing", 1, 1);
    let config = SyncConfig {
        provider,
        device_name,
        include_credentials,
        include_agent,
        mfa_device_token: request.mfa_device_token,
    };
    let mut document = SyncDocument {
        format: DOCUMENT_FORMAT.to_string(),
        version: DOCUMENT_VERSION,
        include_credentials,
        include_agent,
        envelope,
        records: BTreeMap::new(),
    };
    let mut state = SyncState::new(Uuid::new_v4().to_string());
    let local = local_records(manager, profiles, vault, include_credentials, include_agent)?;
    let now = sync_model::now_ms();
    let MergeOutcome {
        records,
        state_records,
        local_changes,
        conflicts,
        pulled,
        pushed,
    } = sync_model::reconcile_with_progress(
        &local,
        &document,
        &mut state,
        &key,
        now,
        |done, total| report_progress(progress, "syncing", done, total),
    )?;
    document.records = records;
    let bytes = sync_model::encode_document(&document)?;
    let conflict_count = conflicts.len();
    // Archive losing local payloads before the upload can make them
    // unrecoverable on a later apply failure.
    archive_conflicts(manager, &key, &conflicts)?;
    // Persist secrets before uploading so a successful remote write can never
    // be left without its key material. Restore any previous secrets if the
    // upload itself fails.
    let snapshot = snapshot_secrets(backend)?;
    if let Err(error) = store_secrets_with(backend, &config, &key, &secret) {
        restore_secrets(backend, &snapshot);
        return Err(error);
    }
    report_progress(progress, "uploading", 0, 1);
    match transport.store(&config.provider, secret_str(&secret), &bytes, None) {
        Ok(()) => {
            crate::diagnostics::debug("sync", "setup create upload accepted");
        }
        Err(TransportError::Conflict) => {
            crate::diagnostics::debug(
                "sync",
                "setup create upload rejected: a sync already exists at this location",
            );
            restore_secrets(backend, &snapshot);
            return Err(
                "A sync already exists at this location. Join it instead of creating a new one."
                    .to_string(),
            );
        }
        Err(error) => {
            // A failed upload may still have reached the server (the response
            // was lost). Check before restoring the old secrets and dropping
            // the one-time recovery code; if our document is there, continue
            // as a success so the code is returned and the config is saved.
            match confirm_upload(transport, &config.provider, secret_str(&secret), &bytes) {
                UploadConfirmation::Landed => {
                    crate::diagnostics::debug(
                        "sync",
                        "setup create upload confirmation: document is on the server",
                    );
                }
                UploadConfirmation::NotLanded => {
                    crate::diagnostics::debug(
                        "sync",
                        "setup create upload confirmation: document did not land",
                    );
                    restore_secrets(backend, &snapshot);
                    return Err(error.message());
                }
                UploadConfirmation::Unknown => {
                    crate::diagnostics::debug(
                        "sync",
                        "setup create upload confirmation: outcome unknown, keeping key material and recovery code",
                    );
                    // The upload may or may not have landed and the transport
                    // cannot tell. Keep the key material and the recovery
                    // code, save the state and config so Sync can reconcile
                    // with whatever is at the location, and say the upload
                    // was not confirmed (last_sync_at stays untouched).
                    state.records = state_records;
                    state.last_result = Some(
                        "Upload status unknown; run Sync to check the remote copy.".to_string(),
                    );
                    report_progress(progress, "finishing", 0, 1);
                    save_state(manager, &state)?;
                    save_config(manager, &config)?;
                    report_progress(progress, "finishing", 1, 1);
                    report_progress(progress, "done", 1, 1);
                    return Ok(SyncSetupResult {
                        run: SyncRunResult {
                            status: status_from_parts(&config, Some(&state)),
                            pulled: 0,
                            pushed: 0,
                            conflicts: 0,
                        },
                        recovery_code: Some(recovery_code),
                    });
                }
            }
        }
    }
    report_progress(progress, "uploading", 1, 1);
    state.records = state_records;
    state.last_sync_at = Some(timestamp());
    state.last_result = Some(summary_line(pulled, pushed, conflict_count));
    report_progress(progress, "finishing", 0, 1);
    let finish = (|| -> Result<(), String> {
        let backup = backup_local_library(manager)?;
        let result = (|| -> Result<(), String> {
            save_state(manager, &state)?;
            save_config(manager, &config)?;
            apply_local_changes(manager, profiles, vault, local_changes, include_agent)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = restore_local_library(manager, backup.as_deref());
        }
        result
    })();
    if finish.is_err() {
        // The remote document exists, so return its one-time recovery code
        // instead of losing it. Clear local setup state and secrets so the
        // device can retry cleanly; the recovery code still unlocks the sync.
        let _ = fs::remove_file(manager.directory.join(CONFIG_FILE));
        let _ = fs::remove_file(manager.directory.join(STATE_FILE));
        clear_sync_secrets(backend);
        report_progress(progress, "finishing", 1, 1);
        report_progress(progress, "done", 1, 1);
        return Ok(SyncSetupResult {
            run: SyncRunResult {
                status: unconfigured_status(),
                pulled,
                pushed,
                conflicts: conflict_count,
            },
            recovery_code: Some(recovery_code),
        });
    }
    report_progress(progress, "finishing", 1, 1);
    report_progress(progress, "done", 1, 1);
    Ok(SyncSetupResult {
        run: SyncRunResult {
            status: status_from_parts(&config, Some(&state)),
            pulled,
            pushed,
            conflicts: conflict_count,
        },
        recovery_code: Some(recovery_code),
    })
}

/// Join an existing sync: adopt the remote library, keep local-only records,
/// then push those records.
fn join_sync(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    request: &SyncSetupRequest,
    progress: Option<ProgressCallback<'_>>,
) -> Result<SyncSetupResult, String> {
    join_sync_with_backend(
        manager,
        profiles,
        vault,
        request,
        progress,
        &OsSecretBackend,
    )
}

fn join_sync_with_backend(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    request: &SyncSetupRequest,
    progress: Option<ProgressCallback<'_>>,
    backend: &impl SecretBackend,
) -> Result<SyncSetupResult, String> {
    join_sync_with_backend_and_transport(
        manager,
        profiles,
        vault,
        request,
        progress,
        backend,
        &OsDocumentTransport,
    )
}

fn join_sync_with_backend_and_transport(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    request: &SyncSetupRequest,
    progress: Option<ProgressCallback<'_>>,
    backend: &impl SecretBackend,
    transport: &impl DocumentTransport,
) -> Result<SyncSetupResult, String> {
    let (provider, secret) = build_provider(request)?;
    let device_name = normalize_device_name(request.device_name.clone())?;
    if request.passphrase.is_empty() {
        return Err(if request.use_recovery_code {
            "Enter the recovery code shown when the sync was created.".into()
        } else {
            "Enter the sync passphrase.".into()
        });
    }
    // Provider kind and flags only; never the passphrase, recovery code or secret.
    crate::diagnostics::debug(
        "sync",
        format!(
            "sync setup join: provider {}, saved logins: {}, unlock with recovery code: {}, device: {device_name}",
            provider.provider, request.include_credentials, request.use_recovery_code
        ),
    );
    report_progress(progress, "connecting", 0, 1);
    let fetched = transport.fetch(&provider, secret_str(&secret))?;
    report_progress(progress, "connecting", 1, 1);
    let bytes = match fetched {
        Fetched::Missing => {
            return Err(
                "No sync exists at this location yet. Create it on your first device.".to_string(),
            );
        }
        Fetched::Present { bytes, .. } => bytes,
    };
    let document = sync_model::decode_document(&bytes)?;
    report_progress(progress, "unlocking", 0, 1);
    let key = if request.use_recovery_code {
        sync_crypto::unlock_envelope_with_recovery_with_options(
            &document.envelope,
            &request.passphrase,
            document.version,
            document.include_credentials,
            document.include_agent,
        )?
    } else {
        sync_crypto::unlock_envelope_with_options(
            &document.envelope,
            &request.passphrase,
            document.version,
            document.include_credentials,
            document.include_agent,
        )?
    };
    report_progress(progress, "unlocking", 1, 1);
    // Never adopt the document's saved-login flag silently. The operator's
    // explicit choice must match the existing sync; on versions 2 and 3 the
    // flag is authenticated by the key wrap above, while on legacy version-1
    // documents this confirmation is the protection against a flipped flag.
    if request.include_credentials != document.include_credentials {
        return Err(if document.include_credentials {
            "The existing sync shares saved logins and passwords, but this computer is set to join without them. Tick \"Sync saved logins and passwords\" to match the existing sync and try again."
                .into()
        } else {
            "The existing sync does not share saved logins and passwords, but this computer is set to join with them. Untick \"Sync saved logins and passwords\" to match the existing sync and try again."
                .into()
        });
    }
    if request.include_agent != document.include_agent {
        return Err(if document.include_agent {
            "The existing sync shares AI agent settings and API keys, but this computer is set to join without them. Tick \"Sync AI agent settings and API keys\" to match the existing sync and try again."
                .into()
        } else {
            "The existing sync does not share AI agent settings and API keys, but this computer is set to join with them. Untick \"Sync AI agent settings and API keys\" to match the existing sync and try again."
                .into()
        });
    }
    let include_credentials = request.include_credentials;
    let include_agent = request.include_agent;
    let config = SyncConfig {
        provider,
        device_name,
        include_credentials,
        include_agent,
        mfa_device_token: request.mfa_device_token,
    };
    let mut state = SyncState::new(Uuid::new_v4().to_string());
    let mut changes = Vec::new();
    let mut state_records = BTreeMap::new();
    let total = document.records.len();
    let mut done = 0usize;
    report_progress(progress, "syncing", 0, total);
    for (map_key, record) in &document.records {
        let payload = sync_model::decrypt_record(record, &key)?;
        let hash = payload
            .as_deref()
            .map(sync_model::hash_payload)
            .unwrap_or_default();
        state_records.insert(
            map_key.clone(),
            SyncedRecord {
                hash,
                updated_at: record.updated_at,
                device_id: record.device_id.clone(),
                deleted: record.deleted,
            },
        );
        if record.deleted {
            changes.push(LocalChange {
                kind: record.kind,
                id: record.id.clone(),
                payload: None,
            });
        } else {
            changes.push(LocalChange {
                kind: record.kind,
                id: record.id.clone(),
                payload,
            });
        }
        state.clock = state.clock.max(record.updated_at);
        done += 1;
        report_progress(progress, "syncing", done, total);
    }
    state.records = state_records;
    let pulled_count = changes.len();
    crate::diagnostics::debug(
        "sync",
        format!(
            "sync setup join: unlocked envelope (version {}, saved logins: {}), {pulled_count} remote records decrypted, {} deleted",
            document.version,
            document.include_credentials,
            changes
                .iter()
                .filter(|change| change.payload.is_none())
                .count()
        ),
    );
    report_progress(progress, "finishing", 0, 1);
    // Snapshot every keychain entry and the local library before a join may
    // overwrite or delete them, so a failed apply/save restores the device
    // exactly as it was before the attempt.
    let snapshot = snapshot_secrets(backend)?;
    let backup = backup_local_library(manager)?;
    let finish = (|| -> Result<(), String> {
        store_secrets_with(backend, &config, &key, &secret)?;
        save_state(manager, &state)?;
        save_config(manager, &config)?;
        apply_local_changes(manager, profiles, vault, changes, include_agent)?;
        Ok(())
    })();
    if let Err(error) = finish {
        crate::diagnostics::debug(
            "sync",
            "sync setup join: apply failed, restoring secrets and local library",
        );
        restore_secrets(backend, &snapshot);
        let _ = restore_local_library(manager, backup.as_deref());
        let _ = fs::remove_file(manager.directory.join(CONFIG_FILE));
        let _ = fs::remove_file(manager.directory.join(STATE_FILE));
        return Err(error);
    }
    // The join itself is complete at this point. A failure in this follow-up
    // sync must not turn setup into an error that leaves sync configured but
    // unreachable on retry; record it as a non-fatal sync error instead.
    let run = match run_sync_loop_with_backend(
        manager,
        profiles,
        vault,
        config.clone(),
        state.clone(),
        &key,
        progress,
        backend,
        transport,
    ) {
        Ok(run) => run,
        Err(error) => {
            record_failure(manager, &error);
            let status_state = load_state(manager).ok().flatten().unwrap_or_else(|| {
                let mut fallback = state.clone();
                fallback.last_result = Some(error.clone());
                fallback
            });
            SyncRunResult {
                status: status_from_parts(&config, Some(&status_state)),
                pulled: pulled_count,
                pushed: 0,
                conflicts: 0,
            }
        }
    };
    report_progress(progress, "finishing", 1, 1);
    report_progress(progress, "done", 1, 1);
    Ok(SyncSetupResult {
        run,
        recovery_code: None,
    })
}

fn setup_sync(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    request: SyncSetupRequest,
    mfa: &MfaManager,
    progress: Option<ProgressCallback<'_>>,
) -> Result<SyncSetupResult, String> {
    let _guard = manager
        .lock
        .lock()
        .map_err(|_| "Could not lock sync.".to_string())?;
    crate::diagnostics::debug(
        "sync",
        format!(
            "sync setup: action {}, provider {}",
            request.action.trim(),
            request.provider.trim()
        ),
    );
    if load_config(manager)?.is_some() {
        return Err(
            "Sync is already set up on this device. Disconnect it before changing providers."
                .to_string(),
        );
    }
    let request = apply_setup_authorization(&request, mfa)?;
    match request.action.trim() {
        "create" => create_sync(manager, profiles, vault, &request, progress),
        "join" => join_sync(manager, profiles, vault, &request, progress),
        _ => Err("Choose whether to create a new sync or join an existing one.".into()),
    }
}

fn sync_now_locked(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
) -> Result<SyncRunResult, String> {
    sync_now_locked_with_progress(manager, profiles, vault, None)
}

fn sync_now_locked_with_progress(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    progress: Option<ProgressCallback<'_>>,
) -> Result<SyncRunResult, String> {
    let config = load_config(manager)?.ok_or("Sync is not set up on this device.")?;
    let state = load_state(manager)?.ok_or("The sync state is missing. Set up sync again.")?;
    let key = load_data_key()?;
    run_sync_loop_with_progress(manager, profiles, vault, config, state, &key, progress)
}

fn sync_now_blocking(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
) -> Result<SyncRunResult, String> {
    sync_now_blocking_with_progress(manager, profiles, vault, None)
}

fn sync_now_blocking_with_progress(
    manager: &SyncManager,
    profiles: &Profiles,
    vault: &Vault,
    progress: Option<ProgressCallback<'_>>,
) -> Result<SyncRunResult, String> {
    let _guard = manager
        .lock
        .lock()
        .map_err(|_| "Could not lock sync.".to_string())?;
    sync_now_locked_with_progress(manager, profiles, vault, progress)
}

/// Background poll: exchange changes when sync is configured and no other
/// sync is running. Returns `None` when sync is off or busy.
pub fn auto_sync(app: &tauri::AppHandle) -> Result<Option<SyncRunResult>, String> {
    let manager = app.state::<SyncManager>();
    let Ok(_guard) = manager.lock.try_lock() else {
        crate::diagnostics::debug("sync", "auto-sync tick: idle (another sync is running)");
        return Ok(None);
    };
    if load_config(&manager)?.is_none() {
        crate::diagnostics::debug("sync", "auto-sync tick: not configured");
        return Ok(None);
    }
    let profiles = app.state::<Profiles>();
    let vault = app.state::<Vault>();
    let run = sync_now_locked(&manager, &profiles, &vault)?;
    Ok(Some(run))
}

/// One auto-sync tick called from the background thread; tells the window when
/// records may have changed so it can refresh the device list.
pub fn auto_sync_tick(app: &tauri::AppHandle) {
    match auto_sync(app) {
        Ok(Some(run)) => {
            let changed = run.pulled > 0 || run.pushed > 0 || run.conflicts > 0;
            // One outcome line per tick: changed / unchanged.
            crate::diagnostics::debug(
                "sync",
                format!(
                    "auto-sync tick: {} ({} pulled, {} pushed, {} conflicts)",
                    if changed { "changed" } else { "unchanged" },
                    run.pulled,
                    run.pushed,
                    run.conflicts
                ),
            );
            if changed {
                let _ = app.emit("sync-finished", &run);
            }
        }
        Ok(None) => {}
        Err(error) => {
            crate::diagnostics::debug("sync", "auto-sync tick: error recorded in sync status");
            let manager = app.state::<SyncManager>();
            record_failure(&manager, &error);
            let _ = app.emit("sync-finished", &error);
        }
    }
}

fn snapshot_sync_files(manager: &SyncManager) -> Result<Vec<(PathBuf, Option<Vec<u8>>)>, String> {
    [CONFIG_FILE, STATE_FILE]
        .iter()
        .map(|name| {
            let path = manager.directory.join(name);
            match fs::read(&path) {
                Ok(bytes) => Ok((path, Some(bytes))),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok((path, None)),
                Err(_) => Err("Could not read the sync settings before clearing them.".to_string()),
            }
        })
        .collect()
}

fn restore_sync_files(
    manager: &SyncManager,
    snapshot: &[(PathBuf, Option<Vec<u8>>)],
) -> Result<(), String> {
    let mut failure = None;
    if snapshot
        .iter()
        .any(|(_, bytes)| bytes.is_some())
        && fs::create_dir_all(&manager.directory).is_err()
    {
        failure = Some("Could not restore the previous sync settings.".to_string());
    }
    for (path, previous) in snapshot {
        let restored = match previous {
            Some(bytes) => fs::write(path, bytes),
            // Disconnect only removes files. Never delete a concurrent writer's new file.
            None => continue,
        };
        if restored.is_err() && failure.is_none() {
            failure = Some("Could not restore the previous sync settings.".to_string());
        }
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn rollback_disconnect_state(
    manager: &SyncManager,
    backend: &impl SecretBackend,
    file_snapshot: &[(PathBuf, Option<Vec<u8>>)],
    secret_snapshot: &SecretSnapshot,
    error: &str,
) -> String {
    restore_secrets(backend, secret_snapshot);
    if restore_sync_files(manager, file_snapshot).is_ok() {
        return error.to_string();
    }
    crate::diagnostics::debug(
        "sync",
        "sync disconnect rollback could not restore the previous local sync files",
    );
    "The previous local sync settings could not be fully restored, so this device may be only partially disconnected.".into()
}

/// Remove local sync configuration, state and stored keys. On any failure the
/// previous local files and credentials are restored so the device is never
/// left half-disconnected; remote data is never touched.
fn disconnect_sync_with_backend(
    manager: &SyncManager,
    backend: &impl SecretBackend,
) -> Result<SyncStatus, String> {
    let file_snapshot = snapshot_sync_files(manager)?;
    let secret_snapshot = snapshot_secrets(backend)?;
    for (path, _) in &file_snapshot {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(rollback_disconnect_state(
                    manager,
                    backend,
                    &file_snapshot,
                    &secret_snapshot,
                    "Could not clear the sync settings; this device is still connected.",
                ));
            }
        }
    }
    for name in [KEY_DATA_KEY, KEY_WEBDAV_PASSWORD, KEY_RELAY_TOKEN] {
        if backend.delete(name).is_err() {
            return Err(rollback_disconnect_state(
                manager,
                backend,
                &file_snapshot,
                &secret_snapshot,
                "Could not clear the stored sync keys; this device is still connected.",
            ));
        }
    }
    crate::diagnostics::debug(
        "sync",
        "sync disconnected: removed config and state files and cleared stored sync keys",
    );
    Ok(unconfigured_status())
}

pub(crate) fn disconnect_sync_locked_with_backend(
    manager: &SyncManager,
    backend: &impl SecretBackend,
) -> Result<SyncStatus, String> {
    disconnect_sync_with_backend(manager, backend)
}

fn disconnect_sync(manager: &SyncManager) -> Result<SyncStatus, String> {
    let _guard = manager.lock_sync()?;
    disconnect_sync_locked_with_backend(manager, &OsSecretBackend)
}

#[tauri::command]
pub fn sync_status(manager: State<'_, SyncManager>) -> Result<SyncStatus, String> {
    let config = load_config(&manager)?;
    let Some(config) = config else {
        return Ok(unconfigured_status());
    };
    let state = load_state(&manager)?;
    Ok(status_from_parts(&config, state.as_ref()))
}

/// Open the system folder picker for the sync-folder provider. The dialog runs
/// in Rust so the webview needs no plugin permissions for it.
#[tauri::command]
pub async fn sync_pick_folder(app: tauri::AppHandle) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        Ok(app
            .dialog()
            .file()
            .blocking_pick_folder()
            .and_then(|file| file.into_path().ok())
            .map(|path| path.to_string_lossy().to_string()))
    })
    .await
    .map_err(|_| "Could not open the folder picker.".to_string())?
}

#[tauri::command]
pub async fn sync_setup(
    app: tauri::AppHandle,
    request: SyncSetupRequest,
) -> Result<SyncSetupResult, String> {
    crate::diagnostics::debug(
        "sync",
        format!("sync run start: setup ({})", request.action.trim()),
    );
    tauri::async_runtime::spawn_blocking(move || {
        let app_progress = app.clone();
        let progress = move |event: SyncProgress| {
            let _ = app_progress.emit("sync-progress", &event);
        };
        let result = {
            let manager = app.state::<SyncManager>();
            let profiles = app.state::<Profiles>();
            let vault = app.state::<Vault>();
            let mfa = app.state::<MfaManager>().inner().clone();
            setup_sync(&manager, &profiles, &vault, request, &mfa, Some(&progress))
        };
        if let Err(error) = &result {
            let manager = app.state::<SyncManager>();
            record_failure(&manager, error);
        }
        result
    })
    .await
    .map_err(|_| "Could not complete sync setup.".to_string())?
}

#[tauri::command]
pub async fn sync_now(app: tauri::AppHandle) -> Result<SyncRunResult, String> {
    crate::diagnostics::debug("sync", "sync run start: manual");
    tauri::async_runtime::spawn_blocking(move || {
        let app_progress = app.clone();
        let progress = move |event: SyncProgress| {
            let _ = app_progress.emit("sync-progress", &event);
        };
        let result = {
            let manager = app.state::<SyncManager>();
            let profiles = app.state::<Profiles>();
            let vault = app.state::<Vault>();
            sync_now_blocking_with_progress(&manager, &profiles, &vault, Some(&progress))
        };
        if let Err(error) = &result {
            let manager = app.state::<SyncManager>();
            record_failure(&manager, error);
        }
        result
    })
    .await
    .map_err(|_| "Could not complete the sync.".to_string())?
}

#[tauri::command]
pub async fn sync_disconnect(app: tauri::AppHandle) -> Result<SyncStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let manager = app.state::<SyncManager>();
        disconnect_sync(&manager)
    })
    .await
    .map_err(|_| "Could not stop sync.".to_string())?
}

#[tauri::command]
pub fn workspace_sync_bootstrap(
    manager: State<'_, SyncManager>,
    local: BTreeMap<String, String>,
) -> Result<WorkspaceSnapshot, String> {
    let _guard = manager
        .lock
        .lock()
        .map_err(|_| "Could not lock sync.".to_string())?;
    crate::diagnostics::debug(
        "sync",
        format!(
            "workspace bridge bootstrap: {} local keys supplied",
            local.len()
        ),
    );
    manager.workspace.bootstrap(local)
}

#[tauri::command]
pub fn workspace_sync_update(
    manager: State<'_, SyncManager>,
    changes: Vec<WorkspaceValueChange>,
) -> Result<(), String> {
    // Serialize with a sync run so a local change cannot land between the
    // run's local snapshot and a remote workspace apply.
    let _guard = manager
        .lock
        .lock()
        .map_err(|_| "Could not lock sync.".to_string())?;
    // Changed key names only; workspace values can hold local settings data.
    let keys: Vec<&str> = changes.iter().map(|change| change.key.as_str()).collect();
    crate::diagnostics::debug(
        "sync",
        format!(
            "workspace bridge update: {} changes [{}]",
            changes.len(),
            keys.join(", ")
        ),
    );
    manager.workspace.update(changes)
}

#[tauri::command]
pub fn workspace_sync_snapshot(
    manager: State<'_, SyncManager>,
) -> Result<WorkspaceSnapshot, String> {
    let _guard = manager
        .lock
        .lock()
        .map_err(|_| "Could not lock sync.".to_string())?;
    let snapshot = manager.workspace.snapshot()?;
    crate::diagnostics::debug(
        "sync",
        format!(
            "workspace bridge snapshot: {} managed keys, {} values",
            snapshot.managed.len(),
            snapshot.values.len()
        ),
    );
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_crypto::{
        create_envelope_with, create_envelope_with_options_and_cost, create_legacy_envelope_with,
    };

    fn request(provider: &str) -> SyncSetupRequest {
        SyncSetupRequest {
            action: "create".into(),
            provider: provider.into(),
            folder: None,
            webdav_url: None,
            username: None,
            secret: None,
            authorization_id: None,
            relay_url: None,
            passphrase: "correct horse battery".into(),
            use_recovery_code: false,
            include_credentials: false,
            include_agent: false,
            device_name: None,
            mfa_device_token: false,
        }
    }

    #[test]
    fn timestamps_and_stamps_keep_their_exact_format() {
        let local = jiff::civil::date(2026, 12, 26)
            .at(3, 4, 5, 0)
            .to_zoned_datetime(jiff::tz::TimeZone::posix("MST7").unwrap())
            .unwrap();
        assert_eq!(timestamp_at(&local), "2026-12-26T03:04:05-07:00");
        assert_eq!(stamp_at(&local), "20261226T030405.000");
        let millis = jiff::civil::date(2026, 12, 26)
            .at(3, 4, 5, 120_000_000)
            .to_zoned_datetime(jiff::tz::TimeZone::posix("MST7").unwrap())
            .unwrap();
        assert_eq!(stamp_at(&millis), "20261226T030405.120");
    }

    #[test]
    fn setup_authorization_uses_one_use_relay_token_and_rejects_other_endpoints() {
        let mfa = MfaManager::new();
        let authorization_id =
            mfa.store_authorization("device-token", sync_transport::DEFAULT_RELAY_URL);
        let mut relay = request("relay");
        relay.authorization_id = Some(authorization_id.clone());
        relay.secret = None;
        let resolved = apply_setup_authorization(&relay, &mfa).unwrap();
        assert_eq!(resolved.secret.as_deref(), Some("device-token"));
        assert_eq!(resolved.authorization_id, None);
        assert_eq!(
            resolved.relay_url.as_deref(),
            Some(sync_transport::DEFAULT_RELAY_URL)
        );
        let reused = apply_setup_authorization(&relay, &mfa).unwrap_err();
        assert!(reused.contains("expired or was already used"), "{reused}");

        let mut both = request("relay");
        both.authorization_id = Some(
            mfa.store_authorization("unused-token", sync_transport::DEFAULT_RELAY_URL),
        );
        both.secret = Some("account-key".into());
        let error = apply_setup_authorization(&both, &mfa).unwrap_err();
        assert!(error.contains("either the account key or MFA sign-in"), "{error}");

        let mut custom = request("relay");
        custom.authorization_id = Some(
            mfa.store_authorization("custom-token", sync_transport::DEFAULT_RELAY_URL),
        );
        custom.relay_url = Some("http://localhost:8787/".into());
        let error = apply_setup_authorization(&custom, &mfa).unwrap_err();
        assert!(error.contains("only be used with the Sungrazer Sync server"), "{error}");

        let mut webdav = request("webdav");
        webdav.authorization_id = Some(
            mfa.store_authorization("webdav-token", sync_transport::DEFAULT_RELAY_URL),
        );
        let error = apply_setup_authorization(&webdav, &mfa).unwrap_err();
        assert!(error.contains("only be used with the Sungrazer Sync server"), "{error}");
    }

    #[test]
    fn mfa_authorization_token_is_stored_as_relay_token_and_rolled_back_on_failure() {
        let directory = tempfile::tempdir().unwrap();
        let mfa = MfaManager::new();

        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let mut create = request("relay");
        create.authorization_id = Some(
            mfa.store_authorization("device-token", sync_transport::DEFAULT_RELAY_URL),
        );
        create.secret = None;
        let authorized = apply_setup_authorization(&create, &mfa).unwrap();
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let transport = FakeTransport::new(None, None);
        let created = create_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &authorized, None, &backend, &transport,
        )
        .unwrap();
        assert!(created.recovery_code.is_some());
        let stored = backend.0.borrow();
        assert_eq!(
            stored.get(KEY_RELAY_TOKEN).map(String::as_str),
            Some("device-token"),
            "the MFA device token becomes the relay credential"
        );
        assert!(!stored.contains_key(KEY_WEBDAV_PASSWORD));
        assert!(stored.contains_key(KEY_DATA_KEY));
        drop(stored);
        let config = load_config(&manager).unwrap().unwrap();
        assert_eq!(config.provider.provider, "relay");
        assert_eq!(
            config.provider.relay_url.as_deref(),
            Some(sync_transport::DEFAULT_RELAY_URL)
        );
        assert!(
            config.mfa_device_token,
            "only an MFA device authorization marks the connection as a device token"
        );

        let base_b = directory.path().join("b");
        fs::create_dir_all(&base_b).unwrap();
        let manager_b = SyncManager::new(base_b.clone());
        let profiles_b = Profiles::new(base_b.clone());
        let vault_b = Vault::new(base_b);
        let mut failing = request("relay");
        failing.authorization_id = Some(
            mfa.store_authorization("new-device-token", sync_transport::DEFAULT_RELAY_URL),
        );
        failing.secret = None;
        let authorized = apply_setup_authorization(&failing, &mfa).unwrap();
        let backend_b = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::from([
            (KEY_DATA_KEY.to_string(), "old-key".to_string()),
            (KEY_RELAY_TOKEN.to_string(), "old-device-token".to_string()),
        ])));
        let transport_b = FakeTransport::new(None, Some("upload failed"));
        let error = create_sync_with_backend_and_transport(
            &manager_b, &profiles_b, &vault_b, &authorized, None, &backend_b, &transport_b,
        )
        .unwrap_err();
        assert!(error.contains("upload failed"), "unexpected error: {error}");
        let stored = backend_b.0.borrow();
        assert_eq!(
            stored.get(KEY_DATA_KEY).map(String::as_str),
            Some("old-key")
        );
        assert_eq!(
            stored.get(KEY_RELAY_TOKEN).map(String::as_str),
            Some("old-device-token"),
            "a failed upload restores the previous relay credential"
        );
        assert!(load_config(&manager_b).unwrap().is_none());
    }

    #[test]
    fn provider_validation_reports_missing_fields() {
        let mut folder = request("folder");
        assert!(build_provider(&folder).is_err());
        let directory = tempfile::tempdir().unwrap();
        folder.folder = Some(directory.path().to_string_lossy().to_string());
        let (provider, secret) = build_provider(&folder).unwrap();
        assert_eq!(provider.provider, "folder");
        assert!(secret.is_none());

        let mut webdav = request("webdav");
        webdav.webdav_url = Some("https://cloud.example/dav/".into());
        webdav.username = Some("alice".into());
        assert!(build_provider(&webdav).is_err(), "password is required");
        webdav.secret = Some("secret".into());
        let (provider, secret) = build_provider(&webdav).unwrap();
        assert_eq!(
            provider.webdav_url.as_deref(),
            Some("https://cloud.example/dav")
        );
        assert_eq!(secret.unwrap().as_str(), "secret");

        let mut relay = request("relay");
        assert!(build_provider(&relay).is_err(), "account key is required");
        relay.secret = Some("account-key".into());
        assert!(
            build_provider(&relay).is_ok(),
            "the default relay URL is used"
        );
    }

    #[test]
    fn relay_defaults_to_the_sungrazer_sync_server() {
        let mut relay = request("relay");
        relay.secret = Some("account-key".into());
        let (provider, _) = build_provider(&relay).unwrap();
        assert_eq!(
            provider.relay_url.as_deref(),
            Some("https://sync.sungrazer.dev")
        );
        relay.relay_url = Some("http://localhost:8787/".into());
        let (provider, _) = build_provider(&relay).unwrap();
        assert_eq!(provider.relay_url.as_deref(), Some("http://localhost:8787"));
        assert!(build_provider(&request("carrier-pigeon")).is_err());
    }

    #[test]
    fn device_names_are_trimmed_and_bounded() {
        assert_eq!(
            normalize_device_name(Some("  Laptop  ".into())).unwrap(),
            "Laptop"
        );
        assert!(normalize_device_name(Some("x".repeat(61))).is_err());
        assert!(!normalize_device_name(None).unwrap().is_empty());
    }

    #[test]
    fn config_round_trips_and_status_reports_it() {
        let config = SyncConfig {
            provider: ProviderConfig {
                provider: "relay".into(),
                folder: None,
                webdav_url: None,
                relay_url: Some("https://sync.sungrazer.dev".into()),
                username: None,
            },
            device_name: "Laptop".into(),
            include_credentials: true,
            include_agent: false,
            mfa_device_token: false,
        };
        let mut state = SyncState::new(Uuid::new_v4().to_string());
        state.last_sync_at = Some("2026-01-02T03:04:05Z".into());
        state.last_result = Some("Synced: 1 pulled, 2 pushed".into());
        let status = status_from_parts(&config, Some(&state));
        assert!(status.configured);
        assert_eq!(status.provider.as_deref(), Some("relay"));
        assert_eq!(status.target, "https://sync.sungrazer.dev");
        assert!(status.include_credentials);
        assert_eq!(
            status.last_result.as_deref(),
            Some("Synced: 1 pulled, 2 pushed")
        );
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["lastSyncAt"], "2026-01-02T03:04:05Z");
        assert!(json.get("lastResult").is_some());
    }

    #[test]
    fn conflict_archives_are_encrypted_and_readable_with_the_key() {
        let directory = tempfile::tempdir().unwrap();
        let manager = SyncManager::new(directory.path().to_path_buf());
        let (key, _envelope, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, false, false)
                .unwrap();
        let id = Uuid::new_v4().to_string();
        let conflicts = vec![ConflictArchive {
            kind: RecordKind::Device,
            id: id.clone(),
            winner: sync_model::ConflictWinner::Remote,
            loser_payload: Some(br#"{"name":"lost"}"#.to_vec()),
            winner_device: Uuid::new_v4().to_string(),
            loser_device: Uuid::new_v4().to_string(),
        }];
        archive_conflicts(&manager, &key, &conflicts).unwrap();
        let files: Vec<_> = fs::read_dir(manager.directory.join(CONFLICT_DIR))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(files.len(), 1);
        let raw = fs::read_to_string(files[0].path()).unwrap();
        assert!(
            !raw.contains("lost"),
            "the losing payload must be encrypted"
        );
        let document: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(document["winner"], "remote");
        assert_eq!(document["loserDeleted"], false);
        let aad = format!("sungrazer-sync-conflict-v1|device|{id}");
        let sealed: sync_crypto::SealedBytes =
            serde_json::from_value(document["sealed"].clone()).unwrap();
        assert_eq!(
            sync_crypto::open(&key, &aad, &sealed).unwrap(),
            br#"{"name":"lost"}"#
        );
    }

    #[test]
    fn credential_payloads_are_canonical_and_optional_password() {
        let id = Uuid::new_v4();
        let entry = SyncVaultEntry {
            id,
            name: "Core".into(),
            username: "netops".into(),
            scope: CredentialScope::Shared,
            password: Some(Zeroizing::new("secret".to_string())),
        };
        let payload = credentials_payload(&entry).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(value["password"], "secret");
        assert_eq!(value["scope"], "shared");
        let without = SyncVaultEntry {
            id,
            name: "Core".into(),
            username: "netops".into(),
            scope: CredentialScope::Shared,
            password: None,
        };
        let payload = credentials_payload(&without).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert!(value.get("password").is_none());
    }

    #[test]
    fn two_devices_converge_through_a_sync_folder() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base_a = directory.path().join("a");
        let base_b = directory.path().join("b");
        fs::create_dir_all(&base_a).unwrap();
        fs::create_dir_all(&base_b).unwrap();
        let manager_a = SyncManager::new(base_a.clone());
        let manager_b = SyncManager::new(base_b.clone());
        let profiles_a = Profiles::new(base_a.clone());
        let vault_a = Vault::new(base_a);
        let profiles_b = Profiles::new(base_b.clone());
        let vault_b = Vault::new(base_b);
        let provider = ProviderConfig {
            provider: "folder".into(),
            folder: Some(folder.to_string_lossy().to_string()),
            webdav_url: None,
            relay_url: None,
            username: None,
        };
        let config_a = SyncConfig {
            provider: provider.clone(),
            device_name: "A".into(),
            include_credentials: false,
            include_agent: false,
            mfa_device_token: false,
        };
        let config_b = SyncConfig {
            provider,
            device_name: "B".into(),
            include_credentials: false,
            include_agent: false,
            mfa_device_token: false,
        };
        let (key, envelope, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, false, false)
                .unwrap();
        let empty = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: false,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let bytes = sync_model::encode_document(&empty).unwrap();
        tauri::async_runtime::block_on(sync_transport::store(
            &config_a.provider,
            None,
            &bytes,
            None,
        ))
        .unwrap();

        // Device A publishes one device and one login index entry.
        let device_id = Uuid::new_v4();
        let payload = serde_json::to_vec(&serde_json::json!({
            "id": device_id, "name": "Core switch", "group": "Lab",
            "host": "10.0.0.1", "username": "netops"
        }))
        .unwrap();
        profiles_a
            .apply_sync(vec![(device_id, payload)], vec![])
            .unwrap();
        let login_id = Uuid::new_v4();
        vault_a
            .apply_sync(
                vec![SyncVaultEntry {
                    id: login_id,
                    name: "Lab login".into(),
                    username: "netops".into(),
                    scope: CredentialScope::Shared,
                    password: None,
                }],
                vec![],
            )
            .unwrap();
        let first_a = run_sync_loop(
            &manager_a,
            &profiles_a,
            &vault_a,
            config_a.clone(),
            SyncState::new(Uuid::new_v4().to_string()),
            &key,
        )
        .unwrap();
        assert_eq!(first_a.pushed, 2);
        assert_eq!(first_a.pulled, 0);

        // Device B starts empty and pulls both records.
        let pulled_b = run_sync_loop(
            &manager_b,
            &profiles_b,
            &vault_b,
            config_b.clone(),
            SyncState::new(Uuid::new_v4().to_string()),
            &key,
        )
        .unwrap();
        assert_eq!(pulled_b.pulled, 2);
        assert_eq!(pulled_b.pushed, 0);
        let snapshot_b = profiles_b.sync_snapshot().unwrap();
        assert_eq!(snapshot_b.len(), 1);
        let value: serde_json::Value = serde_json::from_slice(&snapshot_b[0].1).unwrap();
        assert_eq!(value["host"], "10.0.0.1");
        assert_eq!(vault_b.sync_snapshot(false).unwrap().len(), 1);

        // Device B edits the shared device and adds one of its own.
        let edited = serde_json::to_vec(&serde_json::json!({
            "id": device_id, "name": "Core switch", "group": "Lab",
            "host": "10.0.0.2", "username": "netops"
        }))
        .unwrap();
        let device_b = Uuid::new_v4();
        let own = serde_json::to_vec(&serde_json::json!({
            "id": device_b, "name": "Edge router", "group": "",
            "host": "10.0.0.254", "username": "admin"
        }))
        .unwrap();
        profiles_b
            .apply_sync(vec![(device_id, edited), (device_b, own)], vec![])
            .unwrap();
        let pushed_b = run_sync_loop(
            &manager_b,
            &profiles_b,
            &vault_b,
            config_b.clone(),
            load_state(&manager_b).unwrap().unwrap(),
            &key,
        )
        .unwrap();
        assert_eq!(pushed_b.pushed, 2, "only the changed and new device move");
        assert_eq!(pushed_b.pulled, 0);

        let pulled_a = run_sync_loop(
            &manager_a,
            &profiles_a,
            &vault_a,
            config_a.clone(),
            load_state(&manager_a).unwrap().unwrap(),
            &key,
        )
        .unwrap();
        assert_eq!(pulled_a.pulled, 2);
        assert_eq!(pulled_a.pushed, 0, "canonical payloads stay stable");
        let snapshot_a = profiles_a.sync_snapshot().unwrap();
        assert_eq!(snapshot_a.len(), 2);
        let edited_view = snapshot_a
            .iter()
            .map(|(_, payload)| serde_json::from_slice::<serde_json::Value>(payload).unwrap())
            .find(|value| value["id"] == device_id.to_string())
            .unwrap();
        assert_eq!(edited_view["host"], "10.0.0.2");

        // Device B deletes its own device; A removes it on the next sync.
        profiles_b.apply_sync(vec![], vec![device_b]).unwrap();
        let removed_b = run_sync_loop(
            &manager_b,
            &profiles_b,
            &vault_b,
            config_b.clone(),
            load_state(&manager_b).unwrap().unwrap(),
            &key,
        )
        .unwrap();
        assert_eq!(removed_b.pushed, 1);
        let removed_a = run_sync_loop(
            &manager_a,
            &profiles_a,
            &vault_a,
            config_a.clone(),
            load_state(&manager_a).unwrap().unwrap(),
            &key,
        )
        .unwrap();
        assert_eq!(removed_a.pulled, 1);
        let snapshot_a = profiles_a.sync_snapshot().unwrap();
        assert_eq!(snapshot_a.len(), 1);
        assert_eq!(snapshot_a[0].0, device_id);

        // A further sync with no edits is a no-op.
        let steady = run_sync_loop(
            &manager_a,
            &profiles_a,
            &vault_a,
            config_a,
            load_state(&manager_a).unwrap().unwrap(),
            &key,
        )
        .unwrap();
        assert_eq!(steady.pulled, 0);
        assert_eq!(steady.pushed, 0);
    }

    #[test]
    fn conflict_is_archived_before_apply_can_fail() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let provider = ProviderConfig {
            provider: "folder".into(),
            folder: Some(folder.to_string_lossy().to_string()),
            webdav_url: None,
            relay_url: None,
            username: None,
        };
        let config = SyncConfig {
            provider,
            device_name: "A".into(),
            include_credentials: false,
            include_agent: false,
            mfa_device_token: false,
        };
        let (key, envelope, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, false, false)
                .unwrap();
        let empty = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: false,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let bytes = sync_model::encode_document(&empty).unwrap();
        tauri::async_runtime::block_on(sync_transport::store(&config.provider, None, &bytes, None))
            .unwrap();

        let device_id = Uuid::new_v4();
        let local_payload = serde_json::to_vec(&serde_json::json!({
            "id": device_id, "name": "Core switch", "group": "Lab",
            "host": "10.0.0.1", "username": "netops"
        }))
        .unwrap();
        profiles
            .apply_sync(vec![(device_id, local_payload)], vec![])
            .unwrap();
        let first = run_sync_loop(
            &manager,
            &profiles,
            &vault,
            config.clone(),
            SyncState::new(Uuid::new_v4().to_string()),
            &key,
        )
        .unwrap();
        assert_eq!(first.pushed, 1);
        let state = load_state(&manager).unwrap().unwrap();

        // A conflicting local edit and an invalid remote payload that wins.
        let local_payload = serde_json::to_vec(&serde_json::json!({
            "id": device_id, "name": "Core switch", "group": "Lab",
            "host": "10.0.0.2", "username": "netops"
        }))
        .unwrap();
        profiles
            .apply_sync(vec![(device_id, local_payload)], vec![])
            .unwrap();
        let fetched =
            tauri::async_runtime::block_on(sync_transport::fetch(&config.provider, None)).unwrap();
        let (mut document, etag) = match fetched {
            Fetched::Present { bytes, etag } => {
                (sync_model::decode_document(&bytes).unwrap(), etag)
            }
            Fetched::Missing => panic!("expected the sync document"),
        };
        let map_key = sync_model::record_key(RecordKind::Device, &device_id.to_string());
        let existing = document.records[&map_key].updated_at;
        let revision = sync_model::Revision {
            ms: existing.ms + 1_000,
            counter: 0,
        };
        let other_device = Uuid::new_v4().to_string();
        let aad = sync_model::record_aad(
            RecordKind::Device,
            &device_id.to_string(),
            revision,
            &other_device,
            false,
        );
        let sealed = sync_crypto::seal(&key, &aad, b"not valid device json").unwrap();
        document.records.insert(
            map_key,
            sync_model::SyncRecord {
                kind: RecordKind::Device,
                id: device_id.to_string(),
                updated_at: revision,
                device_id: other_device,
                deleted: false,
                sealed,
            },
        );
        let bytes = sync_model::encode_document(&document).unwrap();
        tauri::async_runtime::block_on(sync_transport::store(
            &config.provider,
            None,
            &bytes,
            etag.as_deref(),
        ))
        .unwrap();

        let outcome = run_sync_loop(&manager, &profiles, &vault, config, state, &key).err();
        assert!(
            outcome.is_some(),
            "applying the invalid remote device fails"
        );
        let conflicts = manager.directory.join(CONFLICT_DIR);
        assert!(
            conflicts.exists() && fs::read_dir(&conflicts).unwrap().next().is_some(),
            "the losing local edit was archived before the apply failed"
        );
    }

    #[test]
    fn run_sync_loop_reports_progress_stages() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let provider = ProviderConfig {
            provider: "folder".into(),
            folder: Some(folder.to_string_lossy().to_string()),
            webdav_url: None,
            relay_url: None,
            username: None,
        };
        let config = SyncConfig {
            provider,
            device_name: "A".into(),
            include_credentials: false,
            include_agent: false,
            mfa_device_token: false,
        };
        let (key, envelope, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, false, false)
                .unwrap();
        let empty = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: false,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let bytes = sync_model::encode_document(&empty).unwrap();
        tauri::async_runtime::block_on(sync_transport::store(&config.provider, None, &bytes, None))
            .unwrap();

        let events = std::cell::RefCell::new(Vec::new());
        let progress = |event: SyncProgress| {
            events
                .borrow_mut()
                .push((event.stage, event.done, event.total));
        };
        run_sync_loop_with_progress(
            &manager,
            &profiles,
            &vault,
            config,
            SyncState::new(Uuid::new_v4().to_string()),
            &key,
            Some(&progress),
        )
        .unwrap();
        let captured = events.borrow();
        let stages: Vec<&str> = captured
            .iter()
            .map(|(stage, _, _)| stage.as_str())
            .collect();
        assert!(stages.contains(&"connecting"));
        assert!(stages.contains(&"syncing"));
        assert!(stages.contains(&"finishing"));
        let syncing = captured
            .iter()
            .find(|(stage, _, _)| stage == "syncing")
            .unwrap();
        assert_eq!(
            (syncing.1, syncing.2),
            (0, 0),
            "empty library reports an empty record total"
        );
    }

    struct FakeSecretBackend(std::cell::RefCell<BTreeMap<String, String>>);

    impl SecretBackend for FakeSecretBackend {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>, String> {
            Ok(self
                .0
                .borrow()
                .get(name)
                .map(|value| Zeroizing::new(value.clone())))
        }

        fn set(&self, name: &str, value: &str) -> Result<(), String> {
            self.0
                .borrow_mut()
                .insert(name.to_string(), value.to_string());
            Ok(())
        }

        fn delete(&self, name: &str) -> Result<(), String> {
            self.0.borrow_mut().remove(name);
            Ok(())
        }
    }

    struct FakeTransport {
        fetch_bytes: Option<Vec<u8>>,
        store_error: Option<String>,
        fetch_calls: std::cell::Cell<usize>,
        store_calls: std::cell::Cell<usize>,
    }

    impl FakeTransport {
        fn new(fetch_bytes: Option<Vec<u8>>, store_error: Option<&str>) -> Self {
            Self {
                fetch_bytes,
                store_error: store_error.map(str::to_string),
                fetch_calls: std::cell::Cell::new(0),
                store_calls: std::cell::Cell::new(0),
            }
        }
    }

    impl DocumentTransport for FakeTransport {
        fn fetch(
            &self,
            _provider: &ProviderConfig,
            _secret: Option<&str>,
        ) -> Result<Fetched, String> {
            self.fetch_calls.set(self.fetch_calls.get() + 1);
            Ok(match &self.fetch_bytes {
                Some(bytes) => Fetched::Present {
                    bytes: bytes.clone(),
                    etag: Some("etag".into()),
                },
                None => Fetched::Missing,
            })
        }

        fn store(
            &self,
            _provider: &ProviderConfig,
            _secret: Option<&str>,
            _bytes: &[u8],
            _precondition: Option<&str>,
        ) -> Result<(), TransportError> {
            self.store_calls.set(self.store_calls.get() + 1);
            match &self.store_error {
                Some(error) => Err(TransportError::Message(error.clone())),
                None => Ok(()),
            }
        }
    }

    #[test]
    fn sync_loop_rejects_a_mismatched_saved_login_setting() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let provider = ProviderConfig {
            provider: "folder".into(),
            folder: Some(folder.to_string_lossy().to_string()),
            webdav_url: None,
            relay_url: None,
            username: None,
        };
        let config = SyncConfig {
            provider,
            device_name: "A".into(),
            include_credentials: false,
            include_agent: false,
            mfa_device_token: false,
        };
        let (key, envelope, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, true, false)
                .unwrap();
        let remote = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: true,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let bytes = sync_model::encode_document(&remote).unwrap();
        tauri::async_runtime::block_on(sync_transport::store(&config.provider, None, &bytes, None))
            .unwrap();

        let error = run_sync_loop(
            &manager,
            &profiles,
            &vault,
            config,
            SyncState::new(Uuid::new_v4().to_string()),
            &key,
        )
        .unwrap_err();
        assert!(error.contains("saved-login"), "unexpected error: {error}");
        assert!(
            load_config(&manager).unwrap().is_none(),
            "the local false setting must not be overwritten or saved"
        );
        let fetched = tauri::async_runtime::block_on(sync_transport::fetch(
            &ProviderConfig {
                provider: "folder".into(),
                folder: Some(directory.path().join("cloud").to_string_lossy().to_string()),
                webdav_url: None,
                relay_url: None,
                username: None,
            },
            None,
        ))
        .unwrap();
        let bytes = match fetched {
            Fetched::Present { bytes, .. } => bytes,
            Fetched::Missing => panic!("expected the remote document"),
        };
        assert!(
            sync_model::decode_document(&bytes)
                .unwrap()
                .include_credentials
        );
    }

    struct MemoryTransport {
        stored: std::cell::RefCell<Option<Vec<u8>>>,
    }

    impl MemoryTransport {
        fn new() -> Self {
            Self {
                stored: std::cell::RefCell::new(None),
            }
        }
    }

    impl DocumentTransport for MemoryTransport {
        fn fetch(
            &self,
            _provider: &ProviderConfig,
            _secret: Option<&str>,
        ) -> Result<Fetched, String> {
            Ok(match &*self.stored.borrow() {
                Some(bytes) => Fetched::Present {
                    bytes: bytes.clone(),
                    etag: Some("etag".into()),
                },
                None => Fetched::Missing,
            })
        }

        fn store(
            &self,
            _provider: &ProviderConfig,
            _secret: Option<&str>,
            bytes: &[u8],
            _precondition: Option<&str>,
        ) -> Result<(), TransportError> {
            *self.stored.borrow_mut() = Some(bytes.to_vec());
            Ok(())
        }
    }

    fn join_request(
        folder: &std::path::Path,
        passphrase: &str,
        include_credentials: bool,
        include_agent: bool,
    ) -> SyncSetupRequest {
        let mut join = request("folder");
        join.action = "join".into();
        join.folder = Some(folder.to_string_lossy().to_string());
        join.passphrase = passphrase.into();
        join.include_credentials = include_credentials;
        join.include_agent = include_agent;
        join
    }

    #[test]
    fn join_rejects_a_current_document_with_a_flipped_saved_login_flag() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let (_key, envelope, recovery) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, false, false)
                .unwrap();
        // The document claims saved-login sharing even though the key wrap was
        // bound to false, as a storage operator could flip it after creation.
        let document = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: true,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let transport =
            FakeTransport::new(Some(sync_model::encode_document(&document).unwrap()), None);

        for use_recovery in [false, true] {
            let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
            let mut join = join_request(&folder, "correct horse battery", false, false);
            join.use_recovery_code = use_recovery;
            if use_recovery {
                join.passphrase = recovery.clone();
            }
            let error = join_sync_with_backend_and_transport(
                &manager, &profiles, &vault, &join, None, &backend, &transport,
            )
            .unwrap_err();
            let expected = if use_recovery {
                "recovery code did not unlock"
            } else {
                "passphrase did not unlock"
            };
            assert!(error.contains(expected), "unexpected error: {error}");
            assert!(
                load_config(&manager).unwrap().is_none(),
                "a tampered document must not configure sync"
            );
        }
    }

    #[test]
    fn current_document_join_requires_a_matching_saved_login_choice() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base.clone());

        for remote_flag in [false, true] {
            let (_key, envelope, _) = create_envelope_with_options_and_cost(
                "correct horse battery",
                8,
                1,
                1,
                remote_flag,
                false,
            )
            .unwrap();
            let document = SyncDocument {
                format: DOCUMENT_FORMAT.to_string(),
                version: DOCUMENT_VERSION,
                include_credentials: remote_flag,
                include_agent: false,
                envelope,
                records: BTreeMap::new(),
            };
            let transport =
                FakeTransport::new(Some(sync_model::encode_document(&document).unwrap()), None);
            let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));

            let wrong = join_request(&folder, "correct horse battery", !remote_flag, false);
            let error = join_sync_with_backend_and_transport(
                &manager, &profiles, &vault, &wrong, None, &backend, &transport,
            )
            .unwrap_err();
            assert!(
                error.contains("match the existing sync")
                    && error.contains(if remote_flag { "Tick" } else { "Untick" }),
                "unexpected mismatch error: {error}"
            );
            assert!(
                load_config(&manager).unwrap().is_none(),
                "a mismatched join must not configure sync"
            );

            let matching = join_request(&folder, "correct horse battery", remote_flag, false);
            let result = join_sync_with_backend_and_transport(
                &manager, &profiles, &vault, &matching, None, &backend, &transport,
            )
            .unwrap();
            assert_eq!(result.run.status.include_credentials, remote_flag);
            let saved = load_config(&manager).unwrap().unwrap();
            assert_eq!(saved.include_credentials, remote_flag);
            fs::remove_file(manager.directory.join(CONFIG_FILE)).unwrap();
        }
    }

    #[test]
    fn legacy_version_one_join_requires_explicit_confirmation_of_saved_logins() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let (_key, envelope, _) =
            create_legacy_envelope_with("correct horse battery", 8, 1, 1).unwrap();
        // A legacy document's flag is unauthenticated, so an attacker can forge
        // includeCredentials=true; only the operator's explicit confirmation
        // can adopt it.
        let document = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: sync_model::LEGACY_DOCUMENT_VERSION,
            include_credentials: true,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let transport =
            FakeTransport::new(Some(sync_model::encode_document(&document).unwrap()), None);

        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let unticked = join_request(&folder, "correct horse battery", false, false);
        let error = join_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &unticked, None, &backend, &transport,
        )
        .unwrap_err();
        assert!(
            error.contains("shares saved logins") && error.contains("Tick"),
            "unexpected forged-flag error: {error}"
        );
        assert!(
            load_config(&manager).unwrap().is_none(),
            "a forged legacy flag must not be adopted when the box is unticked"
        );

        let ticked = join_request(&folder, "correct horse battery", true, false);
        let result = join_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &ticked, None, &backend, &transport,
        )
        .unwrap();
        assert!(result.run.status.include_credentials);
        assert!(load_config(&manager).unwrap().unwrap().include_credentials);
    }

    #[test]
    fn create_and_join_round_trip_keeps_saved_login_setting() {
        for include_credentials in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let folder = directory.path().join("cloud");
            fs::create_dir_all(&folder).unwrap();
            let base_a = directory.path().join("a");
            let base_b = directory.path().join("b");
            fs::create_dir_all(&base_a).unwrap();
            fs::create_dir_all(&base_b).unwrap();
            let manager_a = SyncManager::new(base_a.clone());
            let profiles_a = Profiles::new(base_a.clone());
            let vault_a = Vault::new(base_a);
            let manager_b = SyncManager::new(base_b.clone());
            let profiles_b = Profiles::new(base_b.clone());
            let vault_b = Vault::new(base_b);

            let device_id = Uuid::new_v4();
            let payload = serde_json::to_vec(&serde_json::json!({
                "id": device_id, "name": "Core switch", "group": "Lab",
                "host": "10.0.0.1", "username": "netops"
            }))
            .unwrap();
            profiles_a
                .apply_sync(vec![(device_id, payload)], vec![])
                .unwrap();

            let transport = MemoryTransport::new();
            let backend_a = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
            let mut create = request("folder");
            create.folder = Some(folder.to_string_lossy().to_string());
            create.include_credentials = include_credentials;
            let created = create_sync_with_backend_and_transport(
                &manager_a,
                &profiles_a,
                &vault_a,
                &create,
                None,
                &backend_a,
                &transport,
            )
            .unwrap();
            assert!(created.recovery_code.is_some());

            let stored = transport.stored.borrow().clone().unwrap();
            let document = sync_model::decode_document(&stored).unwrap();
            assert_eq!(document.version, DOCUMENT_VERSION);
            assert_eq!(document.include_credentials, include_credentials);
            assert!(!document.records.is_empty());

            let backend_b = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
            let join = join_request(&folder, "correct horse battery", include_credentials, false);
            let joined = join_sync_with_backend_and_transport(
                &manager_b,
                &profiles_b,
                &vault_b,
                &join,
                None,
                &backend_b,
                &transport,
            )
            .unwrap();
            assert_eq!(joined.run.status.include_credentials, include_credentials);
            assert_eq!(
                load_config(&manager_b)
                    .unwrap()
                    .unwrap()
                    .include_credentials,
                include_credentials
            );
            let snapshot = profiles_b.sync_snapshot().unwrap();
            assert_eq!(snapshot.len(), 1);
            assert_eq!(snapshot[0].0, device_id);
        }
    }

    #[test]
    fn failed_join_restores_previously_stored_secrets() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let provider = ProviderConfig {
            provider: "folder".into(),
            folder: Some(folder.to_string_lossy().to_string()),
            webdav_url: None,
            relay_url: None,
            username: None,
        };
        let (key, envelope, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, false, false)
                .unwrap();
        let device_id = Uuid::new_v4();
        let other_device = Uuid::new_v4().to_string();
        let revision = sync_model::Revision {
            ms: 1_000,
            counter: 0,
        };
        let aad = sync_model::record_aad(
            RecordKind::Device,
            &device_id.to_string(),
            revision,
            &other_device,
            false,
        );
        let sealed = sync_crypto::seal(&key, &aad, b"not valid device json").unwrap();
        let mut records = BTreeMap::new();
        records.insert(
            sync_model::record_key(RecordKind::Device, &device_id.to_string()),
            sync_model::SyncRecord {
                kind: RecordKind::Device,
                id: device_id.to_string(),
                updated_at: revision,
                device_id: other_device,
                deleted: false,
                sealed,
            },
        );
        let remote = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: false,
            include_agent: false,
            envelope,
            records,
        };
        let bytes = sync_model::encode_document(&remote).unwrap();
        tauri::async_runtime::block_on(sync_transport::store(&provider, None, &bytes, None))
            .unwrap();

        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::from([
            (KEY_DATA_KEY.to_string(), "still-valid-data-key".to_string()),
            (
                KEY_WEBDAV_PASSWORD.to_string(),
                "still-valid-webdav-password".to_string(),
            ),
        ])));
        let mut join = request("folder");
        join.action = "join".into();
        join.folder = Some(folder.to_string_lossy().to_string());
        join.passphrase = "correct horse battery".into();
        let error =
            join_sync_with_backend(&manager, &profiles, &vault, &join, None, &backend).unwrap_err();
        assert!(!error.is_empty());
        assert!(
            load_config(&manager).unwrap().is_none(),
            "failed join must not save sync settings"
        );
        let stored = backend.0.borrow();
        assert_eq!(
            stored.get(KEY_DATA_KEY).map(String::as_str),
            Some("still-valid-data-key"),
            "a failed join must not destroy the existing sync key"
        );
        assert_eq!(
            stored.get(KEY_WEBDAV_PASSWORD).map(String::as_str),
            Some("still-valid-webdav-password"),
            "a failed join must restore the previous provider secret"
        );
        assert!(!stored.contains_key(KEY_RELAY_TOKEN));
    }

    #[test]
    fn failed_create_upload_rolls_back_secrets() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::from([
            (KEY_DATA_KEY.to_string(), "old-key".to_string()),
            (KEY_WEBDAV_PASSWORD.to_string(), "old-password".to_string()),
        ])));
        let transport = FakeTransport::new(None, Some("upload failed"));
        let mut create = request("webdav");
        create.action = "create".into();
        create.webdav_url = Some("https://cloud.example/dav".into());
        create.username = Some("alice".into());
        create.secret = Some("new-password".into());
        let error = create_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &create, None, &backend, &transport,
        )
        .unwrap_err();
        assert!(error.contains("upload failed"), "unexpected error: {error}");
        assert_eq!(transport.store_calls.get(), 1);
        let stored = backend.0.borrow();
        assert_eq!(
            stored.get(KEY_DATA_KEY).map(String::as_str),
            Some("old-key")
        );
        assert_eq!(
            stored.get(KEY_WEBDAV_PASSWORD).map(String::as_str),
            Some("old-password")
        );
        assert!(!stored.contains_key(KEY_RELAY_TOKEN));
        assert!(load_config(&manager).unwrap().is_none());
    }

    struct LandingFailureTransport {
        stored: std::cell::RefCell<Option<Vec<u8>>>,
    }

    impl DocumentTransport for LandingFailureTransport {
        fn fetch(
            &self,
            _provider: &ProviderConfig,
            _secret: Option<&str>,
        ) -> Result<Fetched, String> {
            Ok(match &*self.stored.borrow() {
                Some(bytes) => Fetched::Present {
                    bytes: bytes.clone(),
                    etag: Some("etag".into()),
                },
                None => Fetched::Missing,
            })
        }

        fn store(
            &self,
            _provider: &ProviderConfig,
            _secret: Option<&str>,
            bytes: &[u8],
            _precondition: Option<&str>,
        ) -> Result<(), TransportError> {
            // The write reaches the server but the response is lost.
            *self.stored.borrow_mut() = Some(bytes.to_vec());
            Err(TransportError::Message("connection reset".into()))
        }
    }

    #[test]
    fn create_recovers_when_upload_lands_but_response_is_lost() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let transport = LandingFailureTransport {
            stored: std::cell::RefCell::new(None),
        };
        let mut create = request("webdav");
        create.action = "create".into();
        create.webdav_url = Some("https://cloud.example/dav".into());
        create.username = Some("alice".into());
        create.secret = Some("new-password".into());
        let result = create_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &create, None, &backend, &transport,
        )
        .unwrap();
        assert!(
            result.recovery_code.is_some(),
            "an upload that landed despite the error must still return its recovery code"
        );
        assert!(
            load_config(&manager).unwrap().is_some(),
            "the config is saved once the upload is confirmed"
        );
        assert!(backend.0.borrow().contains_key(KEY_DATA_KEY));
    }

    struct UnknownUploadTransport {
        stored: std::cell::RefCell<Option<Vec<u8>>>,
    }

    impl DocumentTransport for UnknownUploadTransport {
        fn fetch(
            &self,
            _provider: &ProviderConfig,
            _secret: Option<&str>,
        ) -> Result<Fetched, String> {
            // Nothing exists before the upload attempt; confirmation fetches
            // after it fail the same way the store response was lost.
            if self.stored.borrow().is_some() {
                Err("network unreachable".into())
            } else {
                Ok(Fetched::Missing)
            }
        }

        fn store(
            &self,
            _provider: &ProviderConfig,
            _secret: Option<&str>,
            bytes: &[u8],
            _precondition: Option<&str>,
        ) -> Result<(), TransportError> {
            *self.stored.borrow_mut() = Some(bytes.to_vec());
            Err(TransportError::Message("timeout".into()))
        }
    }

    #[test]
    fn create_reports_unknown_upload_status_with_saved_config() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let transport = UnknownUploadTransport {
            stored: std::cell::RefCell::new(None),
        };
        let mut create = request("webdav");
        create.action = "create".into();
        create.webdav_url = Some("https://cloud.example/dav".into());
        create.username = Some("alice".into());
        create.secret = Some("new-password".into());
        let result = create_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &create, None, &backend, &transport,
        )
        .unwrap();
        assert!(
            result.recovery_code.is_some(),
            "the one-time recovery code is still delivered"
        );
        assert!(
            result.run.status.configured,
            "config is saved so Sync can reconcile"
        );
        assert!(
            result
                .run
                .status
                .last_result
                .as_deref()
                .unwrap_or("")
                .contains("unknown"),
            "the status says the upload was not confirmed"
        );
        assert!(load_config(&manager).unwrap().is_some());
        assert!(
            backend.0.borrow().contains_key(KEY_DATA_KEY),
            "the stored key material stays so the saved config can decrypt the document"
        );
    }

    struct MismatchUploadTransport {
        stored: std::cell::RefCell<bool>,
    }

    impl DocumentTransport for MismatchUploadTransport {
        fn fetch(
            &self,
            _provider: &ProviderConfig,
            _secret: Option<&str>,
        ) -> Result<Fetched, String> {
            if *self.stored.borrow() {
                // Something else is at the location: not our document.
                Ok(Fetched::Present {
                    bytes: b"another document".to_vec(),
                    etag: Some("other-etag".into()),
                })
            } else {
                Ok(Fetched::Missing)
            }
        }

        fn store(
            &self,
            _provider: &ProviderConfig,
            _secret: Option<&str>,
            _bytes: &[u8],
            _precondition: Option<&str>,
        ) -> Result<(), TransportError> {
            *self.stored.borrow_mut() = true;
            Err(TransportError::Message("timeout".into()))
        }
    }

    #[test]
    fn create_treats_a_different_document_as_unknown_status() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let transport = MismatchUploadTransport {
            stored: std::cell::RefCell::new(false),
        };
        let mut create = request("webdav");
        create.action = "create".into();
        create.webdav_url = Some("https://cloud.example/dav".into());
        create.username = Some("alice".into());
        create.secret = Some("new-password".into());
        let result = create_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &create, None, &backend, &transport,
        )
        .unwrap();
        assert!(
            result.recovery_code.is_some(),
            "a present-but-different document is not proof the upload failed"
        );
        assert!(
            result.run.status.configured,
            "config is kept for reconciliation"
        );
        assert!(
            result
                .run
                .status
                .last_result
                .as_deref()
                .unwrap_or("")
                .contains("unknown"),
            "the status says the upload was not confirmed"
        );
        assert!(load_config(&manager).unwrap().is_some());
        assert!(backend.0.borrow().contains_key(KEY_DATA_KEY));
    }

    #[test]
    fn sync_loop_apply_failure_restores_local_library() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base.clone());
        let local_id = Uuid::new_v4();
        let local_payload = serde_json::to_vec(&serde_json::json!({
            "id": local_id, "name": "Local switch", "group": "Lab",
            "host": "10.0.0.1", "username": "netops"
        }))
        .unwrap();
        profiles
            .apply_sync(vec![(local_id, local_payload)], vec![])
            .unwrap();
        let before_profiles = fs::read(base.join("profiles.json")).unwrap();
        manager
            .workspace
            .bootstrap(BTreeMap::from([(
                "terminal".to_string(),
                r#"{"theme":"dark"}"#.to_string(),
            )]))
            .unwrap();
        let before_workspace = fs::read(base.join(WORKSPACE_FILE)).unwrap();

        let (key, envelope, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, false, false)
                .unwrap();
        let remote_device_id = Uuid::new_v4();
        let remote_device_payload = serde_json::to_vec(&serde_json::json!({
            "id": remote_device_id, "name": "Remote switch", "group": "Lab",
            "host": "10.0.0.2", "username": "netops"
        }))
        .unwrap();
        let bad_login_id = Uuid::new_v4();
        let bad_login_payload = serde_json::to_vec(&serde_json::json!({
            "id": bad_login_id, "name": "Bad login", "username": "bad user",
            "scope": "shared"
        }))
        .unwrap();
        let revision = sync_model::Revision {
            ms: 1_000,
            counter: 0,
        };
        let other_device = Uuid::new_v4().to_string();
        let mut records = BTreeMap::new();
        for (kind, id, payload) in [
            (RecordKind::Device, remote_device_id, remote_device_payload),
            (RecordKind::Credential, bad_login_id, bad_login_payload),
        ] {
            let aad = sync_model::record_aad(kind, &id.to_string(), revision, &other_device, false);
            let sealed = sync_crypto::seal(&key, &aad, &payload).unwrap();
            records.insert(
                sync_model::record_key(kind, &id.to_string()),
                sync_model::SyncRecord {
                    kind,
                    id: id.to_string(),
                    updated_at: revision,
                    device_id: other_device.clone(),
                    deleted: false,
                    sealed,
                },
            );
        }
        let remote = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: false,
            include_agent: false,
            envelope,
            records,
        };
        let bytes = sync_model::encode_document(&remote).unwrap();
        let transport = FakeTransport::new(Some(bytes), None);
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let config = SyncConfig {
            provider: ProviderConfig {
                provider: "folder".into(),
                folder: Some(directory.path().to_string_lossy().to_string()),
                webdav_url: None,
                relay_url: None,
                username: None,
            },
            device_name: "A".into(),
            include_credentials: false,
            include_agent: false,
            mfa_device_token: false,
        };
        let error = run_sync_loop_with_backend(
            &manager,
            &profiles,
            &vault,
            config,
            SyncState::new(Uuid::new_v4().to_string()),
            &key,
            None,
            &backend,
            &transport,
        )
        .unwrap_err();
        assert!(
            error.contains("invalid username"),
            "unexpected error: {error}"
        );
        assert_eq!(
            fs::read(base.join("profiles.json")).unwrap(),
            before_profiles,
            "a failed apply restores the local library snapshot taken before it"
        );
        assert_eq!(
            fs::read(base.join(WORKSPACE_FILE)).unwrap(),
            before_workspace,
            "a failed apply also restores workspace-sync.json"
        );
    }

    #[test]
    fn workspace_settings_sync_between_two_devices() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base_a = directory.path().join("a");
        let base_b = directory.path().join("b");
        fs::create_dir_all(&base_a).unwrap();
        fs::create_dir_all(&base_b).unwrap();
        let manager_a = SyncManager::new(base_a.clone());
        let manager_b = SyncManager::new(base_b.clone());
        let profiles_a = Profiles::new(base_a.clone());
        let vault_a = Vault::new(base_a);
        let profiles_b = Profiles::new(base_b.clone());
        let vault_b = Vault::new(base_b.clone());
        let provider = ProviderConfig {
            provider: "folder".into(),
            folder: Some(folder.to_string_lossy().to_string()),
            webdav_url: None,
            relay_url: None,
            username: None,
        };
        let config_a = SyncConfig {
            provider: provider.clone(),
            device_name: "A".into(),
            include_credentials: false,
            include_agent: false,
            mfa_device_token: false,
        };
        let config_b = SyncConfig {
            provider,
            device_name: "B".into(),
            include_credentials: false,
            include_agent: false,
            mfa_device_token: false,
        };
        let (key, envelope, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, false, false)
                .unwrap();
        let empty = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: false,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let bytes = sync_model::encode_document(&empty).unwrap();
        tauri::async_runtime::block_on(sync_transport::store(
            &config_a.provider,
            None,
            &bytes,
            None,
        ))
        .unwrap();

        manager_a
            .workspace
            .bootstrap(BTreeMap::from([(
                "terminal".to_string(),
                r#"{"theme":"dark"}"#.to_string(),
            )]))
            .unwrap();
        let first_a = run_sync_loop(
            &manager_a,
            &profiles_a,
            &vault_a,
            config_a.clone(),
            SyncState::new(Uuid::new_v4().to_string()),
            &key,
        )
        .unwrap();
        assert_eq!(first_a.pushed, 1);
        assert_eq!(first_a.pulled, 0);

        let first_b = run_sync_loop(
            &manager_b,
            &profiles_b,
            &vault_b,
            config_b.clone(),
            SyncState::new(Uuid::new_v4().to_string()),
            &key,
        )
        .unwrap();
        assert_eq!(first_b.pulled, 1);
        assert_eq!(first_b.pushed, 0);
        let snapshot_b = manager_b.workspace.snapshot().unwrap();
        assert_eq!(snapshot_b.managed, vec!["terminal"]);
        assert_eq!(snapshot_b.values["terminal"], r#"{"theme":"dark"}"#);
        let persisted: serde_json::Value =
            serde_json::from_slice(&fs::read(base_b.join(WORKSPACE_FILE)).unwrap()).unwrap();
        assert_eq!(persisted["values"]["terminal"], r#"{"theme":"dark"}"#);

        // A later setting change on device A reaches device B.
        manager_a
            .workspace
            .update(vec![WorkspaceValueChange {
                key: "terminal".into(),
                value: Some(r#"{"theme":"light"}"#.into()),
            }])
            .unwrap();
        let updated_a = run_sync_loop(
            &manager_a,
            &profiles_a,
            &vault_a,
            config_a,
            load_state(&manager_a).unwrap().unwrap(),
            &key,
        )
        .unwrap();
        assert_eq!(updated_a.pushed, 1);
        let updated_b = run_sync_loop(
            &manager_b,
            &profiles_b,
            &vault_b,
            config_b,
            load_state(&manager_b).unwrap().unwrap(),
            &key,
        )
        .unwrap();
        assert_eq!(updated_b.pulled, 1);
        assert_eq!(
            manager_b.workspace.snapshot().unwrap().values["terminal"],
            r#"{"theme":"light"}"#
        );
    }

    #[test]
    fn legacy_version_two_document_unlocks_and_upgrades_to_version_three() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        manager
            .workspace
            .bootstrap(BTreeMap::from([(
                "terminal".to_string(),
                r#"{"theme":"dark"}"#.to_string(),
            )]))
            .unwrap();
        let (key, envelope, recovery) =
            create_envelope_with("correct horse battery", 8, 1, 1, false).unwrap();
        let legacy = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: 2,
            include_credentials: false,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let transport = MemoryTransport::new();
        *transport.stored.borrow_mut() = Some(sync_model::encode_document(&legacy).unwrap());
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let join = join_request(&folder, "correct horse battery", false, false);
        let result = join_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &join, None, &backend, &transport,
        )
        .unwrap();
        assert!(result.run.status.configured);
        let stored = transport.stored.borrow().clone().unwrap();
        let document = sync_model::decode_document(&stored).unwrap();
        assert_eq!(document.version, 3);
        // The upgraded document must still unlock with the same envelope.
        assert_eq!(
            sync_crypto::unlock_envelope_with_options(
                &document.envelope,
                "correct horse battery",
                document.version,
                false,
                false,
            )
            .unwrap()
            .expose(),
            key.expose()
        );
        assert_eq!(
            sync_crypto::unlock_envelope_with_recovery_with_options(
                &document.envelope,
                &recovery,
                document.version,
                false,
                false,
            )
            .unwrap()
            .expose(),
            key.expose()
        );
        let workspace_id = crate::sync_workspace::workspace_uuid("terminal").to_string();
        assert!(
            document
                .records
                .contains_key(&format!("workspace:{workspace_id}"))
        );
        assert_eq!(
            manager.workspace.snapshot().unwrap().values["terminal"],
            r#"{"theme":"dark"}"#
        );

        // A fresh device can still join the upgraded document.
        let base_b = directory.path().join("b");
        fs::create_dir_all(&base_b).unwrap();
        let manager_b = SyncManager::new(base_b.clone());
        let profiles_b = Profiles::new(base_b.clone());
        let vault_b = Vault::new(base_b);
        let backend_b = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let joined = join_sync_with_backend_and_transport(
            &manager_b,
            &profiles_b,
            &vault_b,
            &join,
            None,
            &backend_b,
            &transport,
        )
        .unwrap();
        assert!(joined.run.status.configured);
        assert_eq!(
            manager_b.workspace.snapshot().unwrap().values["terminal"],
            r#"{"theme":"dark"}"#
        );
    }

    #[test]
    fn legacy_version_three_document_keeps_its_version_and_unlocks_after_sync() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        manager
            .workspace
            .bootstrap(BTreeMap::from([(
                "terminal".to_string(),
                r#"{"theme":"light"}"#.to_string(),
            )]))
            .unwrap();
        let (key, envelope, recovery) =
            create_envelope_with("correct horse battery", 8, 1, 1, false).unwrap();
        let legacy = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: 3,
            include_credentials: false,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let transport = MemoryTransport::new();
        *transport.stored.borrow_mut() = Some(sync_model::encode_document(&legacy).unwrap());
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let join = join_request(&folder, "correct horse battery", false, false);
        let result = join_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &join, None, &backend, &transport,
        )
        .unwrap();
        assert!(result.run.status.configured);
        let stored = transport.stored.borrow().clone().unwrap();
        let document = sync_model::decode_document(&stored).unwrap();
        assert_eq!(
            document.version, 3,
            "a version-3 envelope must not be bumped to version 4"
        );
        assert_eq!(
            sync_crypto::unlock_envelope_with_options(
                &document.envelope,
                "correct horse battery",
                document.version,
                false,
                false,
            )
            .unwrap()
            .expose(),
            key.expose()
        );
        assert_eq!(
            sync_crypto::unlock_envelope_with_recovery_with_options(
                &document.envelope,
                &recovery,
                document.version,
                false,
                false,
            )
            .unwrap()
            .expose(),
            key.expose()
        );
    }

    #[test]
    fn legacy_version_one_document_keeps_its_version_and_unlocks_after_sync() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        manager
            .workspace
            .bootstrap(BTreeMap::from([(
                "terminal".to_string(),
                r#"{"theme":"dark"}"#.to_string(),
            )]))
            .unwrap();
        let (key, envelope, recovery) =
            create_legacy_envelope_with("correct horse battery", 8, 1, 1).unwrap();
        let legacy = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: sync_model::LEGACY_DOCUMENT_VERSION,
            include_credentials: false,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let transport = MemoryTransport::new();
        *transport.stored.borrow_mut() = Some(sync_model::encode_document(&legacy).unwrap());
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let join = join_request(&folder, "correct horse battery", false, false);
        let result = join_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &join, None, &backend, &transport,
        )
        .unwrap();
        assert!(result.run.status.configured);
        let stored = transport.stored.borrow().clone().unwrap();
        let document = sync_model::decode_document(&stored).unwrap();
        assert_eq!(
            document.version,
            sync_model::LEGACY_DOCUMENT_VERSION,
            "a version-1 envelope must keep its legacy AAD version"
        );
        assert_eq!(
            sync_crypto::unlock_envelope_with_options(
                &document.envelope,
                "correct horse battery",
                document.version,
                false,
                false,
            )
            .unwrap()
            .expose(),
            key.expose()
        );
        assert_eq!(
            sync_crypto::unlock_envelope_with_recovery_with_options(
                &document.envelope,
                &recovery,
                document.version,
                false,
                false,
            )
            .unwrap()
            .expose(),
            key.expose()
        );
    }

    #[test]
    fn failed_create_finish_returns_recovery_code_and_clears_secrets() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        fs::create_dir_all(&manager.directory).unwrap();
        fs::create_dir_all(manager.directory.join(STATE_FILE)).unwrap();
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let transport = FakeTransport::new(None, None);
        let mut create = request("webdav");
        create.action = "create".into();
        create.webdav_url = Some("https://cloud.example/dav".into());
        create.username = Some("alice".into());
        create.secret = Some("new-password".into());
        let result = create_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &create, None, &backend, &transport,
        )
        .unwrap();
        assert!(
            result.recovery_code.is_some(),
            "a successful upload must still return its one-time recovery code"
        );
        assert!(!result.run.status.configured);
        assert_eq!(transport.store_calls.get(), 1);
        assert!(!manager.directory.join(CONFIG_FILE).exists());
        let stored = backend.0.borrow();
        assert!(!stored.contains_key(KEY_DATA_KEY));
        assert!(
            !stored.contains_key(KEY_WEBDAV_PASSWORD),
            "finish cleanup must clear the provider secret too"
        );
        assert!(!stored.contains_key(KEY_RELAY_TOKEN));
    }

    #[test]
    fn failed_join_restores_local_library_and_secrets() {
        let directory = tempfile::tempdir().unwrap();
        let cloud = directory.path().join("cloud");
        fs::create_dir_all(&cloud).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base.clone());
        let local_id = Uuid::new_v4();
        let local_payload = serde_json::to_vec(&serde_json::json!({
            "id": local_id, "name": "Local switch", "group": "Lab",
            "host": "10.0.0.1", "username": "netops"
        }))
        .unwrap();
        profiles
            .apply_sync(vec![(local_id, local_payload)], vec![])
            .unwrap();
        let before_profiles = fs::read(base.join("profiles.json")).unwrap();

        let (key, envelope, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, false, false)
                .unwrap();
        let remote_device_id = Uuid::new_v4();
        let remote_device_payload = serde_json::to_vec(&serde_json::json!({
            "id": remote_device_id, "name": "Remote switch", "group": "Lab",
            "host": "10.0.0.2", "username": "netops"
        }))
        .unwrap();
        let bad_login_id = Uuid::new_v4();
        let bad_login_payload = serde_json::to_vec(&serde_json::json!({
            "id": bad_login_id, "name": "Bad login", "username": "bad user",
            "scope": "shared"
        }))
        .unwrap();
        let revision = sync_model::Revision {
            ms: 1_000,
            counter: 0,
        };
        let other_device = Uuid::new_v4().to_string();
        let mut records = BTreeMap::new();
        for (kind, id, payload) in [
            (RecordKind::Device, remote_device_id, remote_device_payload),
            (RecordKind::Credential, bad_login_id, bad_login_payload),
        ] {
            let aad = sync_model::record_aad(kind, &id.to_string(), revision, &other_device, false);
            let sealed = sync_crypto::seal(&key, &aad, &payload).unwrap();
            records.insert(
                sync_model::record_key(kind, &id.to_string()),
                sync_model::SyncRecord {
                    kind,
                    id: id.to_string(),
                    updated_at: revision,
                    device_id: other_device.clone(),
                    deleted: false,
                    sealed,
                },
            );
        }
        let remote = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: false,
            include_agent: false,
            envelope,
            records,
        };
        let bytes = sync_model::encode_document(&remote).unwrap();
        let transport = FakeTransport::new(Some(bytes), None);
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::from([
            (KEY_DATA_KEY.to_string(), "old-key".to_string()),
            (KEY_WEBDAV_PASSWORD.to_string(), "old-password".to_string()),
        ])));
        let mut join = request("folder");
        join.action = "join".into();
        join.folder = Some(cloud.to_string_lossy().to_string());
        join.passphrase = "correct horse battery".into();
        let error = join_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &join, None, &backend, &transport,
        )
        .unwrap_err();
        assert!(
            error.contains("invalid username"),
            "unexpected error: {error}"
        );
        assert!(load_config(&manager).unwrap().is_none());
        assert!(load_state(&manager).unwrap().is_none());
        assert_eq!(
            fs::read(base.join("profiles.json")).unwrap(),
            before_profiles,
            "failed join must restore the profiles file exactly"
        );
        assert!(
            !base.join("credentials.json").exists(),
            "failed join must not leave a new credentials file"
        );
        let stored = backend.0.borrow();
        assert_eq!(
            stored.get(KEY_DATA_KEY).map(String::as_str),
            Some("old-key")
        );
        assert_eq!(
            stored.get(KEY_WEBDAV_PASSWORD).map(String::as_str),
            Some("old-password")
        );
        let snapshot = profiles.sync_snapshot().unwrap();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].0, local_id);
    }

    #[test]
    fn join_final_push_failure_is_non_fatal_and_reports_progress() {
        let directory = tempfile::tempdir().unwrap();
        let cloud = directory.path().join("cloud");
        fs::create_dir_all(&cloud).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let local_id = Uuid::new_v4();
        let local_payload = serde_json::to_vec(&serde_json::json!({
            "id": local_id, "name": "Local switch", "group": "Lab",
            "host": "10.0.0.1", "username": "netops"
        }))
        .unwrap();
        profiles
            .apply_sync(vec![(local_id, local_payload)], vec![])
            .unwrap();

        let (_key, envelope, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, false, false)
                .unwrap();
        let remote = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: false,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let bytes = sync_model::encode_document(&remote).unwrap();
        let transport = FakeTransport::new(Some(bytes), Some("push failed"));
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let events = std::cell::RefCell::new(Vec::new());
        let progress = |event: SyncProgress| {
            events
                .borrow_mut()
                .push((event.stage, event.done, event.total));
        };
        let mut join = request("folder");
        join.action = "join".into();
        join.folder = Some(cloud.to_string_lossy().to_string());
        join.passphrase = "correct horse battery".into();
        let result = join_sync_with_backend_and_transport(
            &manager,
            &profiles,
            &vault,
            &join,
            Some(&progress),
            &backend,
            &transport,
        )
        .unwrap();
        assert!(result.recovery_code.is_none());
        assert!(result.run.status.configured);
        assert!(
            result
                .run
                .status
                .last_result
                .as_deref()
                .unwrap_or("")
                .contains("push failed"),
            "push failure should be surfaced as a sync error"
        );
        assert_eq!(transport.fetch_calls.get(), 2);
        assert_eq!(transport.store_calls.get(), 1);
        assert!(
            load_config(&manager).unwrap().is_some(),
            "the join must stay configured so the next sync can retry"
        );
        let saved_state = load_state(&manager).unwrap().unwrap();
        assert!(
            saved_state
                .last_result
                .as_deref()
                .unwrap_or("")
                .contains("push failed")
        );
        let stages: Vec<String> = events
            .borrow()
            .iter()
            .map(|(stage, _, _)| stage.clone())
            .collect();
        assert!(
            stages.iter().any(|stage| stage == "uploading"),
            "progress callback must reach the follow-up sync: {stages:?}"
        );
    }

    #[test]
    fn backups_keep_only_the_ten_newest_snapshots() {
        let directory = tempfile::tempdir().unwrap();
        let manager = SyncManager::new(directory.path().to_path_buf());
        fs::create_dir_all(manager.directory.join(BACKUP_DIR)).unwrap();
        for name in 0..12 {
            let dir = manager
                .directory
                .join(BACKUP_DIR)
                .join(format!("2026010{name:02}-000000"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("profiles.json"), b"[]").unwrap();
        }
        // Simulate the prune inside backup_local_library without touching the
        // real library files.
        prune_entries(&manager.directory.join(BACKUP_DIR), 10);
        let remaining = fs::read_dir(manager.directory.join(BACKUP_DIR))
            .unwrap()
            .count();
        assert_eq!(remaining, 10);
    }

    const TEST_KEY_1: &str = "test-key-value";
    const TEST_KEY_2: &str = "changed-key-value";
    const TEST_KEY_3: &str = "second-key-value";
    const POLICY_BODY_1: &str =
        "---\nversion: 1\nautonomy: confirm\ntools: [read_terminal]\n---\nFirst prose.\n";
    const POLICY_BODY_2: &str =
        "---\nversion: 1\nautonomy: confirm\ntools: [read_terminal]\n---\nSecond prose.\n";

    fn test_provider(id: Uuid, label: &str) -> ProviderProfile {
        ProviderProfile {
            id,
            label: label.into(),
            protocol: crate::agent::ProviderProtocol::ChatCompletions,
            base_url: "https://api.example/v1".into(),
            model: "model-x".into(),
            session_header: None,
        }
    }

    fn folder_create_request(
        folder: &std::path::Path,
        include_credentials: bool,
        include_agent: bool,
    ) -> SyncSetupRequest {
        let mut create = request("folder");
        create.folder = Some(folder.to_string_lossy().to_string());
        create.include_credentials = include_credentials;
        create.include_agent = include_agent;
        create
    }

    fn api_key_text(manager: &SyncManager, profile: Uuid) -> Option<String> {
        manager
            .agent
            .api_key(profile)
            .unwrap()
            .map(|key| key.to_string())
    }

    #[test]
    fn create_with_agent_uploads_v4_agent_records_and_seals_keys() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);

        let profile_id = Uuid::new_v4();
        manager
            .agent
            .save_provider(test_provider(profile_id, "Lab"))
            .unwrap();
        manager.agent.set_api_key(profile_id, TEST_KEY_1).unwrap();
        manager.agent.write_instructions(POLICY_BODY_1).unwrap();

        let transport = MemoryTransport::new();
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let create = folder_create_request(&folder, false, true);
        let created = create_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &create, None, &backend, &transport,
        )
        .unwrap();
        assert!(created.recovery_code.is_some());

        let stored = transport.stored.borrow().clone().unwrap();
        let document = sync_model::decode_document(&stored).unwrap();
        assert_eq!(document.version, 4);
        assert_eq!(document.version, DOCUMENT_VERSION);
        assert!(document.include_agent);
        assert!(!document.include_credentials);
        let profiles_key = format!("agent:{}", agent_profiles_uuid());
        let instructions_key = format!("agent:{}", agent_instructions_uuid());
        let key_record_id = agent_key_uuid(&profile_id);
        let key_key = format!("agent:{key_record_id}");
        assert!(document.records.contains_key(&profiles_key));
        assert!(document.records.contains_key(&instructions_key));
        assert!(document.records.contains_key(&key_key));

        let raw = String::from_utf8_lossy(&stored);
        assert!(
            !raw.contains(TEST_KEY_1),
            "the agent API key must be sealed in the document"
        );
        let key = sync_crypto::unlock_envelope_with_options(
            &document.envelope,
            "correct horse battery",
            document.version,
            document.include_credentials,
            document.include_agent,
        )
        .unwrap();
        let key_payload = sync_model::decrypt_record(&document.records[&key_key], &key)
            .unwrap()
            .unwrap();
        let key_value: serde_json::Value = serde_json::from_slice(&key_payload).unwrap();
        assert_eq!(key_value["id"], key_record_id.to_string());
        assert_eq!(key_value["version"], 1);
        assert_eq!(key_value["profile"], profile_id.to_string());
        assert_eq!(key_value["key"], TEST_KEY_1);
        let profiles_payload = sync_model::decrypt_record(&document.records[&profiles_key], &key)
            .unwrap()
            .unwrap();
        let profiles_value: serde_json::Value = serde_json::from_slice(&profiles_payload).unwrap();
        assert_eq!(profiles_value["id"], agent_profiles_uuid().to_string());
        assert_eq!(profiles_value["version"], 1);
        assert_eq!(profiles_value["providers"][0]["id"], profile_id.to_string());
        assert_eq!(profiles_value["active"], profile_id.to_string());
        let instructions_payload =
            sync_model::decrypt_record(&document.records[&instructions_key], &key)
                .unwrap()
                .unwrap();
        let instructions_value: serde_json::Value =
            serde_json::from_slice(&instructions_payload).unwrap();
        assert_eq!(instructions_value["text"], POLICY_BODY_1);

        assert!(
            manager
                .agent
                .providers()
                .unwrap()
                .iter()
                .any(|profile| profile.id == profile_id)
        );
        assert_eq!(
            api_key_text(&manager, profile_id).as_deref(),
            Some(TEST_KEY_1)
        );
        assert_eq!(
            manager.agent.read_instructions().unwrap().as_deref(),
            Some(POLICY_BODY_1)
        );
        let _ = manager.agent.clear_api_key(profile_id);
    }

    #[test]
    fn create_without_agent_flag_excludes_agent_records_and_joins_without_them() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base_a = directory.path().join("a");
        let base_b = directory.path().join("b");
        fs::create_dir_all(&base_a).unwrap();
        fs::create_dir_all(&base_b).unwrap();
        let manager_a = SyncManager::new(base_a.clone());
        let profiles_a = Profiles::new(base_a.clone());
        let vault_a = Vault::new(base_a);
        let manager_b = SyncManager::new(base_b.clone());
        let profiles_b = Profiles::new(base_b.clone());
        let vault_b = Vault::new(base_b.clone());

        let profile_id = Uuid::new_v4();
        manager_a
            .agent
            .save_provider(test_provider(profile_id, "Lab"))
            .unwrap();
        manager_a.agent.set_api_key(profile_id, TEST_KEY_1).unwrap();
        manager_a.agent.write_instructions(POLICY_BODY_1).unwrap();

        let transport = MemoryTransport::new();
        let backend_a = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let create = folder_create_request(&folder, false, false);
        create_sync_with_backend_and_transport(
            &manager_a,
            &profiles_a,
            &vault_a,
            &create,
            None,
            &backend_a,
            &transport,
        )
        .unwrap();
        let stored = transport.stored.borrow().clone().unwrap();
        let document = sync_model::decode_document(&stored).unwrap();
        assert_eq!(document.version, 4);
        assert!(!document.include_agent);
        assert!(
            !document.records.keys().any(|key| key.starts_with("agent:")),
            "no agent records may be uploaded when the agent flag is off"
        );

        let backend_b = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let join = join_request(&folder, "correct horse battery", false, false);
        let joined = join_sync_with_backend_and_transport(
            &manager_b,
            &profiles_b,
            &vault_b,
            &join,
            None,
            &backend_b,
            &transport,
        )
        .unwrap();
        assert!(!joined.run.status.include_agent);
        assert!(!load_config(&manager_b).unwrap().unwrap().include_agent);
        assert!(!base_b.join(AGENT_FILE).exists());
        assert!(!base_b.join(AGENT_INSTRUCTIONS_FILE).exists());
        assert!(!base_b.join(AGENT_PENDING_FILE).exists());
        let _ = manager_a.agent.clear_api_key(profile_id);
    }

    #[test]
    fn join_rejects_agent_sharing_mismatch_in_both_directions() {
        for remote_agent in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let folder = directory.path().join("cloud");
            fs::create_dir_all(&folder).unwrap();
            let base = directory.path().join("a");
            fs::create_dir_all(&base).unwrap();
            let manager = SyncManager::new(base.clone());
            let profiles = Profiles::new(base.clone());
            let vault = Vault::new(base);
            let (_key, envelope, _) = create_envelope_with_options_and_cost(
                "correct horse battery",
                8,
                1,
                1,
                false,
                remote_agent,
            )
            .unwrap();
            let document = SyncDocument {
                format: DOCUMENT_FORMAT.to_string(),
                version: DOCUMENT_VERSION,
                include_credentials: false,
                include_agent: remote_agent,
                envelope,
                records: BTreeMap::new(),
            };
            let transport =
                FakeTransport::new(Some(sync_model::encode_document(&document).unwrap()), None);
            let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
            let wrong = join_request(&folder, "correct horse battery", false, !remote_agent);
            let error = join_sync_with_backend_and_transport(
                &manager, &profiles, &vault, &wrong, None, &backend, &transport,
            )
            .unwrap_err();
            let expected = if remote_agent {
                "The existing sync shares AI agent settings and API keys, but this computer is set to join without them. Tick \"Sync AI agent settings and API keys\" to match the existing sync and try again."
            } else {
                "The existing sync does not share AI agent settings and API keys, but this computer is set to join with them. Untick \"Sync AI agent settings and API keys\" to match the existing sync and try again."
            };
            assert_eq!(error, expected);
            assert!(load_config(&manager).unwrap().is_none());

            let matching = join_request(&folder, "correct horse battery", false, remote_agent);
            let result = join_sync_with_backend_and_transport(
                &manager, &profiles, &vault, &matching, None, &backend, &transport,
            )
            .unwrap();
            assert_eq!(result.run.status.include_agent, remote_agent);
            assert_eq!(
                load_config(&manager).unwrap().unwrap().include_agent,
                remote_agent
            );
        }
    }

    #[test]
    fn join_pre_version_four_document_treats_agent_sharing_as_off() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base);
        let (_key, envelope, _) =
            create_envelope_with("correct horse battery", 8, 1, 1, false).unwrap();
        let legacy = SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: 3,
            include_credentials: false,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        };
        let transport = MemoryTransport::new();
        *transport.stored.borrow_mut() = Some(sync_model::encode_document(&legacy).unwrap());
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let join = join_request(&folder, "correct horse battery", false, false);
        let result = join_sync_with_backend_and_transport(
            &manager, &profiles, &vault, &join, None, &backend, &transport,
        )
        .unwrap();
        assert!(result.run.status.configured);
        assert!(!result.run.status.include_agent);
        assert!(!load_config(&manager).unwrap().unwrap().include_agent);
    }

    #[test]
    fn flipped_include_agent_flag_fails_to_unlock() {
        for (envelope_agent, flipped_agent) in [(true, false), (false, true)] {
            let directory = tempfile::tempdir().unwrap();
            let folder = directory.path().join("cloud");
            fs::create_dir_all(&folder).unwrap();
            let base = directory.path().join("a");
            fs::create_dir_all(&base).unwrap();
            let manager = SyncManager::new(base.clone());
            let profiles = Profiles::new(base.clone());
            let vault = Vault::new(base);
            let (_key, envelope, recovery) = create_envelope_with_options_and_cost(
                "correct horse battery",
                8,
                1,
                1,
                false,
                envelope_agent,
            )
            .unwrap();
            let document = SyncDocument {
                format: DOCUMENT_FORMAT.to_string(),
                version: DOCUMENT_VERSION,
                include_credentials: false,
                include_agent: envelope_agent,
                envelope,
                records: BTreeMap::new(),
            };
            let mut value = serde_json::to_value(&document).unwrap();
            value["includeAgent"] = serde_json::Value::Bool(flipped_agent);
            let tampered = serde_json::to_vec(&value).unwrap();
            let transport = FakeTransport::new(Some(tampered), None);

            for use_recovery in [false, true] {
                let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
                let mut join = join_request(&folder, "correct horse battery", false, flipped_agent);
                join.use_recovery_code = use_recovery;
                if use_recovery {
                    join.passphrase = recovery.clone();
                }
                let error = join_sync_with_backend_and_transport(
                    &manager, &profiles, &vault, &join, None, &backend, &transport,
                )
                .unwrap_err();
                let expected = if use_recovery {
                    "recovery code did not unlock"
                } else {
                    "passphrase did not unlock"
                };
                assert!(error.contains(expected), "unexpected error: {error}");
                assert!(load_config(&manager).unwrap().is_none());
            }
        }
    }

    #[test]
    fn two_device_agent_sync_parks_a_different_policy_as_pending() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base_a = directory.path().join("a");
        let base_b = directory.path().join("b");
        fs::create_dir_all(&base_a).unwrap();
        fs::create_dir_all(&base_b).unwrap();
        let manager_a = SyncManager::new(base_a.clone());
        let profiles_a = Profiles::new(base_a.clone());
        let vault_a = Vault::new(base_a);
        let manager_b = SyncManager::new(base_b.clone());
        let profiles_b = Profiles::new(base_b.clone());
        let vault_b = Vault::new(base_b.clone());

        let profile_id = Uuid::new_v4();
        manager_a
            .agent
            .save_provider(test_provider(profile_id, "Lab"))
            .unwrap();
        manager_a.agent.set_api_key(profile_id, TEST_KEY_1).unwrap();
        manager_a.agent.write_instructions(POLICY_BODY_1).unwrap();

        let transport = MemoryTransport::new();
        let backend_a = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let create = folder_create_request(&folder, false, true);
        create_sync_with_backend_and_transport(
            &manager_a,
            &profiles_a,
            &vault_a,
            &create,
            None,
            &backend_a,
            &transport,
        )
        .unwrap();
        let stored = transport.stored.borrow().clone().unwrap();
        assert!(sync_model::decode_document(&stored).unwrap().include_agent);

        let backend_b = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let join = join_request(&folder, "correct horse battery", false, true);
        let joined = join_sync_with_backend_and_transport(
            &manager_b,
            &profiles_b,
            &vault_b,
            &join,
            None,
            &backend_b,
            &transport,
        )
        .unwrap();
        assert!(joined.run.status.include_agent);
        assert!(base_b.join(AGENT_FILE).exists());
        assert!(
            manager_b
                .agent
                .providers()
                .unwrap()
                .iter()
                .any(|profile| profile.id == profile_id)
        );
        assert_eq!(
            manager_b.agent.active().unwrap().map(|profile| profile.id),
            Some(profile_id)
        );
        assert!(
            !manager_b.agent.instructions_path().exists(),
            "a policy with different frontmatter must not be applied directly"
        );
        assert!(manager_b.agent.pending_policy_path().exists());
        assert_eq!(
            manager_b.agent.pending_policy().unwrap().as_deref(),
            Some(POLICY_BODY_1)
        );
        assert_eq!(
            api_key_text(&manager_b, profile_id).as_deref(),
            Some(TEST_KEY_1)
        );

        manager_b.agent.confirm_pending_policy().unwrap();
        assert_eq!(
            manager_b.agent.read_instructions().unwrap().as_deref(),
            Some(POLICY_BODY_1)
        );
        assert!(!manager_b.agent.pending_policy_path().exists());
        let _ = manager_a.agent.clear_api_key(profile_id);
        let _ = manager_b.agent.clear_api_key(profile_id);
    }

    #[test]
    fn same_policy_body_update_applies_without_a_pending_file() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base_a = directory.path().join("a");
        let base_b = directory.path().join("b");
        fs::create_dir_all(&base_a).unwrap();
        fs::create_dir_all(&base_b).unwrap();
        let manager_a = SyncManager::new(base_a.clone());
        let profiles_a = Profiles::new(base_a.clone());
        let vault_a = Vault::new(base_a);
        let manager_b = SyncManager::new(base_b.clone());
        let profiles_b = Profiles::new(base_b.clone());
        let vault_b = Vault::new(base_b.clone());

        manager_a.agent.write_instructions(POLICY_BODY_2).unwrap();
        manager_b.agent.write_instructions(POLICY_BODY_1).unwrap();
        assert_ne!(POLICY_BODY_1, POLICY_BODY_2);
        assert_eq!(
            POLICY_BODY_1.split("---").nth(1),
            POLICY_BODY_2.split("---").nth(1),
            "the test policies differ only in body prose"
        );

        let transport = MemoryTransport::new();
        let backend_a = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let create = folder_create_request(&folder, false, true);
        create_sync_with_backend_and_transport(
            &manager_a,
            &profiles_a,
            &vault_a,
            &create,
            None,
            &backend_a,
            &transport,
        )
        .unwrap();

        let backend_b = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let join = join_request(&folder, "correct horse battery", false, true);
        join_sync_with_backend_and_transport(
            &manager_b,
            &profiles_b,
            &vault_b,
            &join,
            None,
            &backend_b,
            &transport,
        )
        .unwrap();
        assert_eq!(
            manager_b.agent.read_instructions().unwrap().as_deref(),
            Some(POLICY_BODY_2)
        );
        assert!(!manager_b.agent.pending_policy_path().exists());
        assert_eq!(
            fs::read_to_string(base_b.join(AGENT_INSTRUCTIONS_FILE)).unwrap(),
            POLICY_BODY_2
        );
    }

    #[test]
    fn apply_local_changes_ignores_agent_records_when_flag_is_off() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().join("a");
        fs::create_dir_all(&base).unwrap();
        let manager = SyncManager::new(base.clone());
        let profiles = Profiles::new(base.clone());
        let vault = Vault::new(base.clone());
        let profile_id = Uuid::new_v4();
        let id = agent_profiles_uuid();
        let payload = agent_profiles_payload(
            &id,
            vec![test_provider(profile_id, "Lab")],
            Some(profile_id),
        )
        .unwrap();
        apply_local_changes(
            &manager,
            &profiles,
            &vault,
            vec![LocalChange {
                kind: RecordKind::Agent,
                id: id.to_string(),
                payload: Some(payload),
            }],
            false,
        )
        .unwrap();
        assert!(!base.join(AGENT_FILE).exists());
        assert!(!base.join(AGENT_INSTRUCTIONS_FILE).exists());
        assert!(!base.join(AGENT_PENDING_FILE).exists());
        assert!(manager.agent.sync_profiles().unwrap().is_none());
    }

    #[test]
    fn agent_profile_and_key_changes_propagate_between_devices() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("cloud");
        fs::create_dir_all(&folder).unwrap();
        let base_a = directory.path().join("a");
        let base_b = directory.path().join("b");
        fs::create_dir_all(&base_a).unwrap();
        fs::create_dir_all(&base_b).unwrap();
        let manager_a = SyncManager::new(base_a.clone());
        let profiles_a = Profiles::new(base_a.clone());
        let vault_a = Vault::new(base_a);
        let manager_b = SyncManager::new(base_b.clone());
        let profiles_b = Profiles::new(base_b.clone());
        let vault_b = Vault::new(base_b.clone());

        let provider_1 = Uuid::new_v4();
        let provider_2 = Uuid::new_v4();
        manager_a
            .agent
            .save_provider(test_provider(provider_1, "First"))
            .unwrap();
        manager_a.agent.set_api_key(provider_1, TEST_KEY_1).unwrap();
        manager_a.agent.write_instructions(POLICY_BODY_1).unwrap();

        let transport = MemoryTransport::new();
        let backend_a = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let create = folder_create_request(&folder, false, true);
        create_sync_with_backend_and_transport(
            &manager_a,
            &profiles_a,
            &vault_a,
            &create,
            None,
            &backend_a,
            &transport,
        )
        .unwrap();
        let stored = transport.stored.borrow().clone().unwrap();
        let document = sync_model::decode_document(&stored).unwrap();
        let key = sync_crypto::unlock_envelope_with_options(
            &document.envelope,
            "correct horse battery",
            document.version,
            document.include_credentials,
            document.include_agent,
        )
        .unwrap();
        let config_a = load_config(&manager_a).unwrap().unwrap();
        assert!(config_a.include_agent);

        let backend_b = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let join = join_request(&folder, "correct horse battery", false, true);
        join_sync_with_backend_and_transport(
            &manager_b,
            &profiles_b,
            &vault_b,
            &join,
            None,
            &backend_b,
            &transport,
        )
        .unwrap();
        manager_b.agent.confirm_pending_policy().unwrap();
        assert_eq!(
            manager_b.agent.read_instructions().unwrap().as_deref(),
            Some(POLICY_BODY_1)
        );
        let config_b = load_config(&manager_b).unwrap().unwrap();

        // Device A edits the policy prose, rotates one key and adds a provider.
        manager_a.agent.write_instructions(POLICY_BODY_2).unwrap();
        manager_a.agent.set_api_key(provider_1, TEST_KEY_2).unwrap();
        manager_a
            .agent
            .save_provider(test_provider(provider_2, "Second"))
            .unwrap();
        manager_a.agent.set_api_key(provider_2, TEST_KEY_3).unwrap();
        let backend_a_sync = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let pushed_a = run_sync_loop_with_backend(
            &manager_a,
            &profiles_a,
            &vault_a,
            config_a.clone(),
            load_state(&manager_a).unwrap().unwrap(),
            &key,
            None,
            &backend_a_sync,
            &transport,
        )
        .unwrap();
        assert_eq!(pushed_a.pushed, 4);
        assert_eq!(pushed_a.pulled, 0);

        // Simulate separate device keychains: A's new keys are not yet on B.
        manager_b.agent.clear_api_key(provider_1).unwrap();
        manager_a.agent.clear_api_key(provider_2).unwrap();
        let backend_b_sync = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let pulled_b = run_sync_loop_with_backend(
            &manager_b,
            &profiles_b,
            &vault_b,
            config_b.clone(),
            load_state(&manager_b).unwrap().unwrap(),
            &key,
            None,
            &backend_b_sync,
            &transport,
        )
        .unwrap();
        assert_eq!(pulled_b.pulled, 4);
        assert_eq!(pulled_b.pushed, 0);
        assert_eq!(
            manager_b.agent.read_instructions().unwrap().as_deref(),
            Some(POLICY_BODY_2)
        );
        assert_eq!(
            api_key_text(&manager_b, provider_1).as_deref(),
            Some(TEST_KEY_2)
        );
        assert_eq!(
            api_key_text(&manager_b, provider_2).as_deref(),
            Some(TEST_KEY_3)
        );
        let providers_b = manager_b.agent.providers().unwrap();
        assert_eq!(providers_b.len(), 2);
        assert!(providers_b.iter().any(|profile| profile.id == provider_2));

        // Deleting a provider on A removes it (and its key) on B.
        manager_a.agent.delete_provider(provider_2).unwrap();
        let backend_a_delete = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let deleted_a = run_sync_loop_with_backend(
            &manager_a,
            &profiles_a,
            &vault_a,
            config_a,
            load_state(&manager_a).unwrap().unwrap(),
            &key,
            None,
            &backend_a_delete,
            &transport,
        )
        .unwrap();
        assert_eq!(deleted_a.pushed, 2);
        let backend_b_delete = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        run_sync_loop_with_backend(
            &manager_b,
            &profiles_b,
            &vault_b,
            config_b,
            load_state(&manager_b).unwrap().unwrap(),
            &key,
            None,
            &backend_b_delete,
            &transport,
        )
        .unwrap();
        let providers_b = manager_b.agent.providers().unwrap();
        assert_eq!(providers_b.len(), 1);
        assert!(providers_b.iter().any(|profile| profile.id == provider_1));
        assert_eq!(
            api_key_text(&manager_b, provider_1).as_deref(),
            Some(TEST_KEY_2)
        );
        assert_eq!(api_key_text(&manager_b, provider_2), None);
        let _ = manager_a.agent.clear_api_key(provider_1);
        let _ = manager_b.agent.clear_api_key(provider_1);
        let _ = manager_a.agent.clear_api_key(provider_2);
    }

    struct FailingDeleteBackend<'a>(&'a FakeSecretBackend, Option<PathBuf>);

    impl SecretBackend for FailingDeleteBackend<'_> {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>, String> {
            self.0.get(name)
        }

        fn set(&self, name: &str, value: &str) -> Result<(), String> {
            self.0.set(name, value)
        }

        fn delete(&self, _name: &str) -> Result<(), String> {
            if let Some(path) = &self.1 {
                fs::create_dir_all(path).unwrap();
            }
            Err("keychain unavailable".to_string())
        }
    }

    #[test]
    fn restore_sync_files_reports_failures_and_preserves_new_files() {
        let directory = tempfile::tempdir().unwrap();
        let manager = SyncManager::new(directory.path().join("a"));
        fs::create_dir_all(&manager.directory).unwrap();
        let config = manager.directory.join(CONFIG_FILE);
        let state = manager.directory.join(STATE_FILE);
        fs::write(&config, b"created after snapshot").unwrap();
        fs::write(&state, b"state before snapshot").unwrap();
        let snapshot = vec![
            (config.clone(), None),
            (state.clone(), Some(b"state before snapshot".to_vec())),
        ];

        restore_sync_files(&manager, &snapshot).unwrap();
        assert_eq!(fs::read(&config).unwrap(), b"created after snapshot");
        assert_eq!(fs::read(&state).unwrap(), b"state before snapshot");

        let blocked = manager.directory.join("blocked");
        fs::create_dir_all(&blocked).unwrap();
        let error = restore_sync_files(&manager, &[(blocked, Some(b"data".to_vec()))]).unwrap_err();
        assert!(error.contains("restore"), "unexpected restore error: {error}");
    }

    #[test]
    fn disconnect_rolls_back_files_and_keys_and_reports_failed_rollback() {
        let directory = tempfile::tempdir().unwrap();
        let manager = SyncManager::new(directory.path().join("a"));
        fs::create_dir_all(&manager.directory).unwrap();
        let config = manager.directory.join(CONFIG_FILE);
        let state = manager.directory.join(STATE_FILE);
        fs::write(&config, b"config before disconnect").unwrap();
        fs::write(&state, b"state before disconnect").unwrap();
        let backend = FakeSecretBackend(std::cell::RefCell::new(BTreeMap::from([
            (KEY_DATA_KEY.to_string(), "data-key".to_string()),
            (KEY_WEBDAV_PASSWORD.to_string(), "webdav-password".to_string()),
            (KEY_RELAY_TOKEN.to_string(), "relay-token".to_string()),
        ])));

        let error = disconnect_sync_locked_with_backend(&manager, &FailingDeleteBackend(&backend, None))
            .unwrap_err();
        assert!(error.contains("still connected"), "unexpected error: {error}");
        assert_eq!(fs::read(&config).unwrap(), b"config before disconnect");
        assert_eq!(fs::read(&state).unwrap(), b"state before disconnect");
        assert_eq!(
            backend
                .get(KEY_DATA_KEY)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("data-key")
        );
        assert_eq!(
            backend
                .get(KEY_RELAY_TOKEN)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("relay-token")
        );

        let failed_directory = tempfile::tempdir().unwrap();
        let failed_manager = SyncManager::new(failed_directory.path().join("a"));
        fs::create_dir_all(&failed_manager.directory).unwrap();
        let failed_config = failed_manager.directory.join(CONFIG_FILE);
        fs::write(&failed_config, b"original").unwrap();
        let failed_backend =
            FakeSecretBackend(std::cell::RefCell::new(BTreeMap::new()));
        let failed_error = disconnect_sync_locked_with_backend(
            &failed_manager,
            &FailingDeleteBackend(&failed_backend, Some(failed_config.clone())),
        )
        .unwrap_err();
        assert!(
            failed_error.contains("partially disconnected"),
            "rollback failure must be surfaced: {failed_error}"
        );
        assert!(failed_config.is_dir(), "the simulated restore blocker is present");
    }
}
