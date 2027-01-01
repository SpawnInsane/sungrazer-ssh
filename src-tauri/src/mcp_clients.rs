//! Per-client MCP identities, bearer-token hashes and tool permissions.
//!
//! Each external MCP client has its own random token and its own permission
//! set. Only a salted SHA-256 token hash is stored locally; the plaintext token
//! is returned once when a client is created or regenerated. Revoking a client
//! deletes its record, so the next request fails authentication immediately.

use crate::mcp::McpManager;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Manager};
use uuid::Uuid;

const CLIENTS_FILE: &str = "mcp-clients.json";
const CLIENTS_VERSION: u32 = 1;
const MAX_CLIENT_NAME_CHARS: usize = 80;

/// The legacy single token kept in the OS credential store is still accepted
/// as a full-access identity so existing MCP configurations keep working.
pub(crate) fn legacy_client_id() -> Uuid {
    Uuid::from_u128(0x6c65_6761_6379_0000_0000_0000_0000_0001)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct McpClientPermissions {
    #[serde(default)]
    pub(crate) list_sessions: bool,
    #[serde(default)]
    pub(crate) read_terminal: bool,
    #[serde(default)]
    pub(crate) device_identity: bool,
    #[serde(default)]
    pub(crate) run_command: bool,
    /// Saved-device session lifecycle tools are opt-in per client.
    #[serde(default)]
    pub(crate) list_devices: bool,
    #[serde(default)]
    pub(crate) open_session: bool,
    #[serde(default)]
    pub(crate) close_session: bool,
    #[serde(default)]
    pub(crate) reconnect_session: bool,
}

impl McpClientPermissions {
    pub(crate) fn full() -> Self {
        Self {
            list_sessions: true,
            read_terminal: true,
            device_identity: true,
            run_command: true,
            list_devices: false,
            open_session: false,
            close_session: false,
            reconnect_session: false,
        }
    }

    /// Grant the saved-device lifecycle tools as well as the original four.
    #[cfg(test)]
    pub(crate) fn full_with_connections() -> Self {
        Self {
            list_devices: true,
            open_session: true,
            close_session: true,
            reconnect_session: true,
            ..Self::full()
        }
    }

    #[cfg(test)]
    pub(crate) fn read_only() -> Self {
        Self {
            list_sessions: true,
            read_terminal: true,
            device_identity: true,
            run_command: false,
            list_devices: false,
            open_session: false,
            close_session: false,
            reconnect_session: false,
        }
    }

    pub(crate) fn allows(&self, tool: &str) -> bool {
        match tool {
            "list_sessions" => self.list_sessions,
            "read_terminal" => self.read_terminal,
            "device_identity" => self.device_identity,
            "run_command" => self.run_command,
            "list_devices" => self.list_devices,
            "open_session" => self.open_session,
            "close_session" => self.close_session,
            "reconnect_session" => self.reconnect_session,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct McpClient {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) permissions: McpClientPermissions,
    /// Hex SHA-256 of `mcp-client:<token>`; never the plaintext token.
    pub(crate) token_hash: String,
}

impl McpClient {
    pub(crate) fn legacy() -> Self {
        Self {
            id: legacy_client_id(),
            name: "Default token client".into(),
            permissions: McpClientPermissions::full(),
            token_hash: String::new(),
        }
    }

    pub(crate) fn is_legacy(&self) -> bool {
        self.id == legacy_client_id()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientsFile {
    #[serde(default = "clients_version")]
    version: u32,
    #[serde(default)]
    clients: Vec<McpClient>,
}

fn clients_version() -> u32 {
    CLIENTS_VERSION
}

impl Default for ClientsFile {
    fn default() -> Self {
        Self {
            version: CLIENTS_VERSION,
            clients: Vec::new(),
        }
    }
}

fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mcp-client:");
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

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

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn validate_client(client: &McpClient) -> Result<(), String> {
    if client.name.trim().is_empty()
        || client.name.chars().count() > MAX_CLIENT_NAME_CHARS
        || client.name.chars().any(char::is_control)
    {
        return Err(format!(
            "An MCP client name is required and can be up to {MAX_CLIENT_NAME_CHARS} characters."
        ));
    }
    if client.token_hash.len() != 64
        || !client
            .token_hash
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    {
        return Err("The MCP client file contains an invalid token hash.".into());
    }
    if client.is_legacy() {
        return Err("The default token cannot be stored as a custom MCP client.".into());
    }
    Ok(())
}

/// Local store for custom MCP clients.
#[derive(Clone)]
pub(crate) struct McpClientsStore {
    directory: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl McpClientsStore {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            lock: Arc::new(Mutex::new(())),
        }
    }

    fn path(&self) -> PathBuf {
        self.directory.join(CLIENTS_FILE)
    }

    fn read_unlocked(&self) -> Result<ClientsFile, String> {
        let bytes = match fs::read(self.path()) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(ClientsFile::default()),
            Err(err) => return Err(format!("Could not read the MCP clients file: {err}")),
        };
        let file: ClientsFile = serde_json::from_slice(&bytes)
            .map_err(|_| "The MCP clients file is malformed.".to_string())?;
        if file.version != CLIENTS_VERSION {
            return Err(format!(
                "Unsupported MCP clients file version {}; expected {CLIENTS_VERSION}.",
                file.version
            ));
        }
        let mut seen = HashSet::new();
        for client in &file.clients {
            if !seen.insert(client.id) {
                return Err("The MCP clients file contains duplicate client ids.".into());
            }
            validate_client(client)?;
        }
        Ok(file)
    }

    pub(crate) fn list(&self) -> Result<Vec<McpClient>, String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not access the MCP clients.".to_string())?;
        Ok(self.read_unlocked()?.clients)
    }

    fn write_unlocked(&self, file: &ClientsFile) -> Result<(), String> {
        fs::create_dir_all(&self.directory)
            .map_err(|err| format!("Could not create the configuration folder: {err}"))?;
        let mut text = serde_json::to_string_pretty(file)
            .map_err(|_| "Could not encode the MCP clients.".to_string())?;
        text.push('\n');
        let temporary = self.directory.join(format!("{CLIENTS_FILE}.tmp"));
        fs::write(&temporary, text)
            .map_err(|err| format!("Could not write the MCP clients: {err}"))?;
        fs::rename(&temporary, self.path())
            .map_err(|err| format!("Could not save the MCP clients: {err}"))
    }

    pub(crate) fn create(
        &self,
        name: &str,
        permissions: McpClientPermissions,
    ) -> Result<(McpClient, String), String> {
        let name = name.trim().to_owned();
        if name.is_empty()
            || name.chars().any(char::is_control)
            || name.chars().count() > MAX_CLIENT_NAME_CHARS
        {
            return Err(format!(
                "Enter an MCP client name of up to {MAX_CLIENT_NAME_CHARS} characters without control characters."
            ));
        }
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not access the MCP clients.".to_string())?;
        let mut file = self.read_unlocked()?;
        if file
            .clients
            .iter()
            .any(|client| client.name.to_lowercase() == name.to_lowercase())
        {
            return Err("An MCP client with that name already exists.".into());
        }
        let token = generate_token();
        let client = McpClient {
            id: Uuid::new_v4(),
            name,
            permissions,
            token_hash: hash_token(&token),
        };
        validate_client(&client)?;
        file.clients.push(client.clone());
        self.write_unlocked(&file)?;
        Ok((client, token))
    }

    pub(crate) fn update_permissions(
        &self,
        id: Uuid,
        permissions: McpClientPermissions,
    ) -> Result<McpClient, String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not access the MCP clients.".to_string())?;
        let mut file = self.read_unlocked()?;
        let client = file
            .clients
            .iter_mut()
            .find(|client| client.id == id)
            .ok_or("That MCP client no longer exists.")?;
        client.permissions = permissions;
        let updated = client.clone();
        self.write_unlocked(&file)?;
        Ok(updated)
    }

    pub(crate) fn regenerate_token(&self, id: Uuid) -> Result<(McpClient, String), String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not access the MCP clients.".to_string())?;
        let mut file = self.read_unlocked()?;
        let client = file
            .clients
            .iter_mut()
            .find(|client| client.id == id)
            .ok_or("That MCP client no longer exists.")?;
        let token = generate_token();
        client.token_hash = hash_token(&token);
        let updated = client.clone();
        self.write_unlocked(&file)?;
        Ok((updated, token))
    }

    pub(crate) fn revoke(&self, id: Uuid) -> Result<bool, String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not access the MCP clients.".to_string())?;
        let mut file = self.read_unlocked()?;
        let before = file.clients.len();
        file.clients.retain(|client| client.id != id);
        if file.clients.len() == before {
            return Ok(false);
        }
        self.write_unlocked(&file)?;
        Ok(true)
    }

    /// Resolve a bearer token to an authenticated client identity. The legacy
    /// keyring token maps to a full-access default client; custom clients match
    /// only through their stored token hash.
    pub(crate) fn authenticate(
        &self,
        token: &str,
        legacy_token: Option<&str>,
    ) -> Result<Option<McpClient>, String> {
        if token.is_empty() {
            return Ok(None);
        }
        if let Some(legacy) = legacy_token
            && constant_time_eq(token.as_bytes(), legacy.as_bytes())
        {
            let mut client = McpClient::legacy();
            client.token_hash = hash_token(token);
            return Ok(Some(client));
        }
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not access the MCP clients.".to_string())?;
        let file = self.read_unlocked()?;
        let candidate = hash_token(token);
        Ok(file
            .clients
            .into_iter()
            .find(|client| constant_time_eq(client.token_hash.as_bytes(), candidate.as_bytes())))
    }

    /// True while the authenticated client is still allowed to make requests.
    /// Used after an approval wait so a revoked or edited client cannot act.
    pub(crate) fn is_active(
        &self,
        client: &McpClient,
        legacy_token: Option<&str>,
    ) -> Result<bool, String> {
        if client.is_legacy() {
            let Some(current) = legacy_token else {
                return Ok(false);
            };
            if client.token_hash.is_empty() {
                return Ok(true);
            }
            return Ok(constant_time_eq(
                client.token_hash.as_bytes(),
                hash_token(current).as_bytes(),
            ));
        }
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not access the MCP clients.".to_string())?;
        let file = self.read_unlocked()?;
        Ok(file.clients.into_iter().any(|current| {
            current.id == client.id
                && current.permissions == client.permissions
                && current.token_hash == client.token_hash
        }))
    }
}

// ---------------------------------------------------------------------------
// IPC views and commands
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct McpClientView {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) permissions: McpClientPermissions,
    pub(crate) legacy: bool,
}

impl From<&McpClient> for McpClientView {
    fn from(client: &McpClient) -> Self {
        Self {
            id: client.id,
            name: client.name.clone(),
            permissions: client.permissions.clone(),
            legacy: client.is_legacy(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct McpClientsStatus {
    pub(crate) legacy_token_present: bool,
    pub(crate) clients: Vec<McpClientView>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct McpClientCreated {
    pub(crate) client: McpClientView,
    /// Plaintext token shown once; never stored or returned again.
    pub(crate) token: String,
}

fn store_for(app: &AppHandle) -> McpClientsStore {
    McpClientsStore::new(app.state::<McpManager>().directory().to_owned())
}

fn status_for(app: &AppHandle) -> Result<McpClientsStatus, String> {
    let store = store_for(app);
    let mut clients: Vec<McpClientView> = Vec::new();
    let legacy_token_present = crate::mcp::legacy_token_present();
    if legacy_token_present {
        clients.push(McpClientView {
            id: legacy_client_id(),
            name: "Default token client".into(),
            permissions: McpClientPermissions::full(),
            legacy: true,
        });
    }
    clients.extend(store.list()?.iter().map(McpClientView::from));
    Ok(McpClientsStatus {
        legacy_token_present,
        clients,
    })
}

#[tauri::command]
pub(crate) fn mcp_clients_status(app: AppHandle) -> Result<McpClientsStatus, String> {
    status_for(&app)
}

#[tauri::command]
pub(crate) fn mcp_client_create(
    app: AppHandle,
    name: String,
    permissions: McpClientPermissions,
) -> Result<McpClientCreated, String> {
    let (client, token) = store_for(&app).create(&name, permissions)?;
    Ok(McpClientCreated {
        client: McpClientView::from(&client),
        token,
    })
}

#[tauri::command]
pub(crate) fn mcp_client_update_permissions(
    app: AppHandle,
    id: Uuid,
    permissions: McpClientPermissions,
) -> Result<McpClientsStatus, String> {
    if id == legacy_client_id() {
        return Err(
            "The default token client keeps its permissions; revoke or rotate its token instead."
                .into(),
        );
    }
    store_for(&app).update_permissions(id, permissions)?;
    crate::mcp::cancel_client_pending(&app, id);
    status_for(&app)
}

#[tauri::command]
pub(crate) fn mcp_client_regenerate_token(
    app: AppHandle,
    id: Uuid,
) -> Result<McpClientCreated, String> {
    if id == legacy_client_id() {
        return Err(
            "Use Regenerate token on the MCP server settings for the default client.".into(),
        );
    }
    let (client, token) = store_for(&app).regenerate_token(id)?;
    crate::mcp::cancel_client_pending(&app, id);
    Ok(McpClientCreated {
        client: McpClientView::from(&client),
        token,
    })
}

#[tauri::command]
pub(crate) fn mcp_client_revoke(app: AppHandle, id: Uuid) -> Result<McpClientsStatus, String> {
    if id == legacy_client_id() {
        return Err(
            "Use Regenerate token on the MCP server settings to revoke the default client.".into(),
        );
    }
    if !store_for(&app).revoke(id)? {
        return Err("That MCP client no longer exists.".into());
    }
    crate::mcp::cancel_client_pending(&app, id);
    status_for(&app)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_are_created_with_hashed_tokens_and_independent_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let store = McpClientsStore::new(directory.path().to_owned());
        let (read, read_token) = store
            .create("Dashboard", McpClientPermissions::read_only())
            .unwrap();
        let (full, full_token) = store
            .create("Operator", McpClientPermissions::full())
            .unwrap();
        assert_eq!(read_token.len(), 64);
        assert_ne!(read_token, full_token);
        assert_ne!(read.id, full.id);

        let raw = fs::read_to_string(directory.path().join(CLIENTS_FILE)).unwrap();
        assert!(!raw.contains(&read_token));
        assert!(!raw.contains(&full_token));
        assert!(raw.contains(&hash_token(&read_token)));

        assert_eq!(
            store.authenticate(&read_token, None).unwrap().unwrap().id,
            read.id
        );
        assert_eq!(
            store.authenticate(&full_token, None).unwrap().unwrap().id,
            full.id
        );
        assert!(store.authenticate("wrong", None).unwrap().is_none());
        assert!(store.authenticate("", None).unwrap().is_none());
        assert!(
            store
                .authenticate(&read_token, None)
                .unwrap()
                .unwrap()
                .permissions
                .allows("read_terminal")
        );
        assert!(
            !store
                .authenticate(&read_token, None)
                .unwrap()
                .unwrap()
                .permissions
                .allows("run_command")
        );
    }

    #[test]
    fn permissions_and_tokens_can_be_updated_and_revoked() {
        let directory = tempfile::tempdir().unwrap();
        let store = McpClientsStore::new(directory.path().to_owned());
        let (client, first_token) = store
            .create("First", McpClientPermissions::default())
            .unwrap();
        let updated = store
            .update_permissions(client.id, McpClientPermissions::read_only())
            .unwrap();
        assert!(updated.permissions.read_terminal);
        assert!(!updated.permissions.run_command);

        let (same, second_token) = store.regenerate_token(client.id).unwrap();
        assert_eq!(same.id, client.id);
        assert_ne!(first_token, second_token);
        assert!(store.authenticate(&first_token, None).unwrap().is_none());
        assert!(store.authenticate(&second_token, None).unwrap().is_some());

        assert!(store.revoke(client.id).unwrap());
        assert!(!store.revoke(client.id).unwrap());
        assert!(store.authenticate(&second_token, None).unwrap().is_none());
        assert!(!store.is_active(&same, None).unwrap());
    }

    #[test]
    fn legacy_token_is_a_full_access_default_client() {
        let directory = tempfile::tempdir().unwrap();
        let store = McpClientsStore::new(directory.path().to_owned());
        let legacy = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let client = store.authenticate(legacy, Some(legacy)).unwrap().unwrap();
        assert!(client.is_legacy());
        assert_eq!(client.permissions, McpClientPermissions::full());
        assert!(store.authenticate("wrong", Some(legacy)).unwrap().is_none());
        assert!(store.is_active(&client, Some(legacy)).unwrap());
        assert!(!store.is_active(&client, None).unwrap());
        for tool in [
            "list_devices",
            "open_session",
            "close_session",
            "reconnect_session",
        ] {
            assert!(
                !client.permissions.allows(tool),
                "the default token client is excluded from {tool}"
            );
        }
    }

    #[test]
    fn stored_clients_without_lifecycle_fields_default_them_to_denied() {
        let directory = tempfile::tempdir().unwrap();
        let store = McpClientsStore::new(directory.path().to_owned());
        let (client, _token) = store
            .create("Legacy file", McpClientPermissions::full())
            .unwrap();
        // Simulate a clients file written before the lifecycle permissions existed.
        let raw = fs::read_to_string(directory.path().join(CLIENTS_FILE)).unwrap();
        let mut document: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let permissions = document["clients"][0]["permissions"].as_object_mut().unwrap();
        for key in [
            "listDevices",
            "openSession",
            "closeSession",
            "reconnectSession",
        ] {
            permissions.remove(key);
        }
        fs::write(
            directory.path().join(CLIENTS_FILE),
            serde_json::to_string(&document).unwrap(),
        )
        .unwrap();
        let loaded = store
            .list()
            .unwrap()
            .into_iter()
            .find(|entry| entry.id == client.id)
            .unwrap();
        for tool in [
            "list_devices",
            "open_session",
            "close_session",
            "reconnect_session",
        ] {
            assert!(!loaded.permissions.allows(tool));
        }
        assert!(loaded.permissions.allows("read_terminal"));

        let granted = store
            .update_permissions(client.id, McpClientPermissions::full_with_connections())
            .unwrap();
        for tool in [
            "list_devices",
            "open_session",
            "close_session",
            "reconnect_session",
        ] {
            assert!(granted.permissions.allows(tool));
        }
    }

    #[test]
    fn malformed_client_files_fail_closed_and_names_are_validated() {
        let directory = tempfile::tempdir().unwrap();
        let store = McpClientsStore::new(directory.path().to_owned());
        assert!(
            store
                .create("  ", McpClientPermissions::read_only())
                .is_err()
        );
        assert!(
            store
                .create(
                    &"x".repeat(MAX_CLIENT_NAME_CHARS + 1),
                    McpClientPermissions::read_only()
                )
                .is_err()
        );
        store
            .create("Good", McpClientPermissions::read_only())
            .unwrap();
        assert!(
            store
                .create("good", McpClientPermissions::read_only())
                .is_err()
        );

        fs::write(directory.path().join(CLIENTS_FILE), "not json").unwrap();
        assert!(store.list().is_err());
        assert!(store.authenticate("token", None).is_err());
    }

    #[test]
    fn revoked_or_changed_client_identity_is_not_active() {
        let directory = tempfile::tempdir().unwrap();
        let store = McpClientsStore::new(directory.path().to_owned());
        let (client, token) = store
            .create("Client", McpClientPermissions::read_only())
            .unwrap();
        assert!(store.is_active(&client, None).unwrap());
        // Permission change without a new client object makes the old snapshot stale.
        store
            .update_permissions(client.id, McpClientPermissions::full())
            .unwrap();
        assert!(!store.is_active(&client, None).unwrap());
        let current = store.authenticate(&token, None).unwrap().unwrap();
        assert!(store.is_active(&current, None).unwrap());
    }
}
