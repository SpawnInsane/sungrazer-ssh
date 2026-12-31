use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::PathBuf,
    sync::{Mutex, MutexGuard},
};
use tauri::Manager;
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::Zeroizing;

const SERVICE: &str = "dev.sungrazer.ssh.vault";
/// Service used by the release candidate built before the namespace moved.
/// Entries stored here are adopted the first time they are read.
const LEGACY_SERVICE: &str = "com.spawninsane.sungrazer-ssh.vault";

/// Where a saved login belongs: the shared vault, or the settings-export
/// session that carried it.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum CredentialScope {
    /// Created in the vault and offered to every device.
    #[default]
    Shared,
    /// Imported with a settings export; stays with the sessions that use it.
    Session,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Credential {
    id: Uuid,
    name: String,
    username: String,
    #[serde(default)]
    scope: CredentialScope,
    /// Settings export that created this entry (content fingerprint), so a
    /// repeated import refreshes only its own logins. Manual saves clear it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    import_source: Option<String>,
    /// Export-internal reference of the login inside that source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    import_key: Option<String>,
}

#[derive(Deserialize)]
pub struct CredentialFields {
    name: String,
    username: String,
    password: Option<String>,
}

pub struct Vault {
    file: PathBuf,
    lock: Mutex<()>,
}

/// One saved login handed to the backup encoder. The password stays zeroized
/// in memory and is only serialized inside the encrypted payload.
pub(crate) struct ExportedVaultCredential {
    pub id: Uuid,
    pub name: String,
    pub username: String,
    pub scope: CredentialScope,
    pub password: Zeroizing<String>,
}

/// One saved login handed to the sync engine, with its password only when the
/// sync is configured to carry saved logins.
pub(crate) struct SyncVaultEntry {
    pub id: Uuid,
    pub name: String,
    pub username: String,
    pub scope: CredentialScope,
    pub password: Option<Zeroizing<String>>,
}

/// Result of importing one login from a backup or settings export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ImportedLogin {
    pub id: Uuid,
    /// The vault already held this export's login, so the import refreshed it
    /// in place instead of creating a new entry.
    pub duplicate: bool,
}

/// Why an imported login was not stored. `Skipped` is a benign per-entry
/// condition (invalid entry data); `Failed` is a storage, permission or
/// locked-store failure that must be surfaced so the caller does not treat the
/// whole import as successful. An entry that already exists is not an error:
/// it is refreshed in place and reported through `ImportedLogin::duplicate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ImportLoginError {
    Skipped(String),
    Failed(String),
}

impl ImportLoginError {
    pub(crate) fn message(&self) -> &str {
        match self {
            Self::Skipped(message) | Self::Failed(message) => message,
        }
    }

    pub(crate) fn into_message(self) -> String {
        match self {
            Self::Skipped(message) | Self::Failed(message) => message,
        }
    }
}

impl std::fmt::Display for ImportLoginError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl Vault {
    pub fn new(directory: PathBuf) -> Self {
        Self {
            file: directory.join("credentials.json"),
            lock: Mutex::new(()),
        }
    }

    fn transaction(&self) -> Result<(MutexGuard<'_, ()>, File), String> {
        let guard = self
            .lock
            .lock()
            .map_err(|_| "Could not lock the credential vault.")?;
        let directory = self
            .file
            .parent()
            .ok_or("Credential vault directory unavailable.")?;
        let lock = (|| -> io::Result<File> {
            fs::create_dir_all(directory)?;
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(directory.join("credentials.lock"))?;
            file.lock()?;
            Ok(file)
        })()
        .map_err(|err| format!("Could not lock the credential vault: {err}"))?;
        Ok((guard, lock))
    }

    fn read(&self) -> Result<Vec<Credential>, String> {
        match fs::read(&self.file) {
            Ok(contents) => serde_json::from_slice(&contents)
                .map_err(|_| "Could not read the credential labels.".into()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(err) => Err(format!("Could not load the credential labels: {err}")),
        }
    }

    fn write(&self, entries: &[Credential]) -> Result<(), String> {
        fn persist(
            path: &std::path::Path,
            entries: &[Credential],
        ) -> Result<(), Box<dyn std::error::Error>> {
            let directory = path.parent().ok_or("Credential directory unavailable")?;
            fs::create_dir_all(directory)?;
            let mut file = NamedTempFile::new_in(directory)?;
            serde_json::to_writer_pretty(&mut file, entries)?;
            file.write_all(b"\n")?;
            file.as_file().sync_all()?;
            file.persist(path)?;
            Ok(())
        }
        persist(&self.file, entries)
            .map_err(|err| format!("Could not save the credential labels: {err}"))
    }

    pub fn resolve(&self, id: Uuid) -> Result<(String, Zeroizing<String>), String> {
        let _lock = self.transaction()?;
        let item = self
            .read()?
            .into_iter()
            .find(|entry| entry.id == id)
            .ok_or("This saved login is missing. Edit the device or reconnect manually.")?;
        let password = read_password(item.id)?;
        crate::diagnostics::debug(
            "vault",
            format!("resolved saved login {id} from the OS credential store"),
        );
        Ok((item.username, password))
    }

    /// Saved logins an encrypted device backup carries: every shared vault
    /// login plus each session login one of the exported devices references.
    pub(crate) fn export_credentials(
        &self,
        referenced: &HashSet<Uuid>,
    ) -> Result<Vec<ExportedVaultCredential>, String> {
        let _lock = self.transaction()?;
        let entries = self.read()?;
        let mut exported = Vec::new();
        for entry in entries {
            let included = entry.scope == CredentialScope::Shared || referenced.contains(&entry.id);
            if !included {
                continue;
            }
            let password = read_password(entry.id)?;
            exported.push(ExportedVaultCredential {
                id: entry.id,
                name: entry.name,
                username: entry.username,
                scope: entry.scope,
                password,
            });
        }
        crate::diagnostics::debug(
            "vault",
            format!(
                "export credentials: {} exported, {} referenced",
                exported.len(),
                referenced.len()
            ),
        );
        Ok(exported)
    }

    fn save(&self, id: Option<Uuid>, fields: CredentialFields) -> Result<Vec<Credential>, String> {
        self.upsert(id, fields, None, None)
            .map(|(entries, _)| entries)
    }

    /// Name and scope of an existing credential, for a save that updates it in
    /// place or isolates a shared login for one device.
    fn saved_entry(&self, id: Uuid) -> Result<Option<(String, CredentialScope)>, String> {
        let _lock = self.transaction()?;
        Ok(self
            .read()?
            .into_iter()
            .find(|entry| entry.id == id)
            .map(|entry| (entry.name, entry.scope)))
    }

    /// An explicit scope comes from an import, which decides from the export
    /// whether the login is shared. A manual save keeps the scope the entry
    /// already had, and new manual entries are shared.
    fn upsert(
        &self,
        id: Option<Uuid>,
        fields: CredentialFields,
        scope: Option<CredentialScope>,
        origin: Option<(String, String)>,
    ) -> Result<(Vec<Credential>, Uuid), String> {
        let password = fields.password.map(Zeroizing::new);
        let name = fields.name.trim().to_owned();
        let username = fields.username.trim().to_owned();
        if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
            return Err("Enter a credential name of up to 80 characters.".into());
        }
        if !crate::ssh::valid_username(&username) {
            return Err(
                "Enter a valid SSH username, or leave it blank to use the device username.".into(),
            );
        }
        if let Some(password) = password.as_ref() {
            validate_password(password)?;
        } else if id.is_none() {
            return Err("Enter a password for the new login.".into());
        }

        let _lock = self.transaction()?;
        let mut entries = self.read()?;
        let (import_source, import_key) = match origin {
            Some((source, key)) => (Some(source), Some(key)),
            None => (None, None),
        };
        let mut item = Credential {
            id: id.unwrap_or_else(Uuid::new_v4),
            name,
            username,
            scope: scope.unwrap_or_default(),
            import_source,
            import_key,
        };
        if let Some(id) = id {
            let saved = entries
                .iter_mut()
                .find(|entry| entry.id == id)
                .ok_or("The saved login could not be found.")?;
            item.scope = scope.unwrap_or(saved.scope);
            *saved = item.clone();
        } else {
            entries.push(item.clone());
        }
        let stored_password = password.is_some();
        if let Some(password) = password {
            let entry = key(item.id)?;
            let previous = match entry.get_password() {
                Ok(password) => Some(Zeroizing::new(password)),
                Err(keyring::Error::NoEntry) => None,
                Err(error) => return Err(keyring_error(error)),
            };
            entry
                .set_password(password.as_str())
                .map_err(keyring_error)?;
            if let Err(error) = self.write(&entries) {
                let restored = match previous {
                    Some(previous) => entry.set_password(previous.as_str()).map_err(keyring_error),
                    None => delete_password(&entry),
                };
                restored.map_err(|recovery| {
                    format!("{error} The credential store could not be restored: {recovery}")
                })?;
                return Err(error);
            }
        } else {
            self.write(&entries)?;
        }
        if stored_password {
            forget_legacy_if_current_readable(item.id);
        }
        // Id, scope and counts only; never the password or its length.
        crate::diagnostics::debug(
            "vault",
            format!(
                "saved login {} ({:?}, scope {:?}, password supplied: {}), {} total",
                item.id,
                if id.is_some() { "updated" } else { "new" },
                item.scope,
                if stored_password { "yes" } else { "no" },
                entries.len()
            ),
        );
        Ok((entries, item.id))
    }

    fn remove(&self, id: Uuid) -> Result<Vec<Credential>, String> {
        let _lock = self.transaction()?;
        let previous = self.read()?;
        let entries: Vec<_> = previous
            .iter()
            .filter(|entry| entry.id != id)
            .cloned()
            .collect();
        if entries.len() == previous.len() {
            crate::diagnostics::debug("vault", format!("remove saved login {id}: not present"));
            return Ok(entries);
        }
        let secret = key(id)?;
        self.write(&entries)?;
        if let Err(error) = delete_password(&secret) {
            self.write(&previous).map_err(|recovery| {
                format!("{error} Could not restore the credential label: {recovery}")
            })?;
            return Err(error);
        }
        delete_legacy(id);
        crate::diagnostics::debug(
            "vault",
            format!("removed saved login {id}, {} remaining", entries.len()),
        );
        Ok(entries)
    }

    /// Delete the saved logins a settings export carried: they belong where the
    /// sessions that use them live, not in the shared vault list.
    pub fn prune(&self, referenced: &HashSet<Uuid>) -> Result<(), String> {
        let _lock = self.transaction()?;
        let previous = self.read()?;
        let orphaned = |entry: &Credential| {
            entry.scope == CredentialScope::Session && !referenced.contains(&entry.id)
        };
        if !previous.iter().any(orphaned) {
            return Ok(());
        }
        let removed = previous.iter().filter(|entry| orphaned(entry)).count();
        let kept: Vec<Credential> = previous
            .iter()
            .filter(|entry| !orphaned(entry))
            .cloned()
            .collect();
        self.write(&kept)?;
        for entry in previous.iter().filter(|entry| orphaned(entry)) {
            let secret = key(entry.id)?;
            if let Err(error) = delete_password(&secret) {
                self.write(&previous).map_err(|recovery| {
                    format!("{error} Could not restore the saved logins: {recovery}")
                })?;
                return Err(error);
            }
            delete_legacy(entry.id);
        }
        crate::diagnostics::debug(
            "vault",
            format!(
                "pruned {removed} orphaned session login(s), {} kept",
                kept.len()
            ),
        );
        Ok(())
    }

    /// Ids of every login this installation holds, for import validation.
    pub fn credential_ids(&self) -> Result<Vec<Uuid>, String> {
        let ids: Vec<Uuid> = self.read()?.into_iter().map(|entry| entry.id).collect();
        crate::diagnostics::debug(
            "vault",
            format!("credential index holds {} id(s)", ids.len()),
        );
        Ok(ids)
    }

    /// Insert the login a settings export carried. A repeated import refreshes
    /// the password only for an entry created from the same export content and
    /// the same export-internal login key; anything else becomes a new object,
    /// so an import can never replace an unrelated saved login.
    pub fn import_login(
        &self,
        key: &str,
        source: &str,
        name: &str,
        username: &str,
        password: &Zeroizing<String>,
        scope: CredentialScope,
    ) -> Result<Uuid, ImportLoginError> {
        self.import_login_tracked(key, source, name, username, password, scope)
            .map(|imported| imported.id)
    }

    /// Like `import_login`, but also reports whether the vault already held
    /// this export's login (a duplicate refreshed in place).
    pub(crate) fn import_login_tracked(
        &self,
        key: &str,
        source: &str,
        name: &str,
        username: &str,
        password: &Zeroizing<String>,
        scope: CredentialScope,
    ) -> Result<ImportedLogin, ImportLoginError> {
        let key = key.trim();
        let source = source.trim();
        if key.is_empty() || source.is_empty() {
            return Err(ImportLoginError::Skipped(
                "The settings export is missing the login's identity.".into(),
            ));
        }
        if key.chars().count() > 300 || source.chars().count() > 300 {
            return Err(ImportLoginError::Skipped(
                "The settings export carries an unusable login identity.".into(),
            ));
        }
        // These are per-entry data problems: skip the entry without treating
        // the whole import as a storage failure.
        if !crate::ssh::valid_username(username) {
            return Err(ImportLoginError::Skipped(
                "Enter a valid SSH username, or leave it blank to use the device username.".into(),
            ));
        }
        if let Err(error) = validate_password(password) {
            return Err(ImportLoginError::Skipped(error));
        }
        let (existing, label) = {
            let _lock = self.transaction().map_err(ImportLoginError::Failed)?;
            let entries = self.read().map_err(ImportLoginError::Failed)?;
            let trimmed = name.trim();
            match entries.iter().find(|entry| {
                entry.import_source.as_deref() == Some(source)
                    && entry.import_key.as_deref() == Some(key)
                    && entry.username == username
            }) {
                Some(found) => (Some(found.id), found.name.clone()),
                None => (None, free_label(&entries, trimmed, username)),
            }
        };
        let duplicate = existing.is_some();
        crate::diagnostics::debug(
            "vault",
            format!(
                "import saved login: {}, scope {:?}, password supplied: yes",
                if duplicate {
                    "duplicate refresh"
                } else {
                    "new"
                },
                scope
            ),
        );
        let (entries, _) = self
            .upsert(
                existing,
                CredentialFields {
                    name: label.clone(),
                    username: username.to_owned(),
                    password: Some(password.as_str().to_owned()),
                },
                Some(scope),
                Some((source.to_owned(), key.to_owned())),
            )
            .map_err(ImportLoginError::Failed)?;
        entries
            .iter()
            .find(|entry| {
                entry.import_source.as_deref() == Some(source)
                    && entry.import_key.as_deref() == Some(key)
                    && entry.username == username
            })
            .map(|entry| ImportedLogin {
                id: entry.id,
                duplicate,
            })
            .ok_or_else(|| {
                ImportLoginError::Failed("The imported login could not be stored.".to_string())
            })
    }

    /// Every saved login for the sync engine. Passwords are read only when
    /// `include_passwords` is true; a login whose OS entry is gone yields
    /// `None` rather than failing the whole sync.
    pub(crate) fn sync_snapshot(
        &self,
        include_passwords: bool,
    ) -> Result<Vec<SyncVaultEntry>, String> {
        let _lock = self.transaction()?;
        let entries = self.read()?;
        let mut result = Vec::with_capacity(entries.len());
        for entry in entries {
            let password = if include_passwords {
                password_for_sync(entry.id)?
            } else {
                None
            };
            result.push(SyncVaultEntry {
                id: entry.id,
                name: entry.name,
                username: entry.username,
                scope: entry.scope,
                password,
            });
        }
        crate::diagnostics::debug(
            "vault",
            format!(
                "sync snapshot: {} login(s), passwords included: {}",
                result.len(),
                if include_passwords { "yes" } else { "no" }
            ),
        );
        Ok(result)
    }

    /// Apply synced logins: upserts write the index and the OS credential
    /// store, deletes remove both. Entries the sync did not mention are kept.
    pub(crate) fn apply_sync(
        &self,
        upserts: Vec<SyncVaultEntry>,
        deletes: Vec<Uuid>,
    ) -> Result<(), String> {
        for entry in &upserts {
            let name = entry.name.trim();
            if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
                return Err("A synced login has an invalid name.".into());
            }
            if !crate::ssh::valid_username(&entry.username) {
                return Err(format!(
                    "The synced login \"{name}\" has an invalid username."
                ));
            }
            if let Some(password) = &entry.password {
                validate_password(password)?;
            }
        }
        let _lock = self.transaction()?;
        let mut entries = self.read()?;
        let mut changed_index = false;
        let existing_ids: HashSet<Uuid> = entries.iter().map(|entry| entry.id).collect();
        let delete_set: HashSet<Uuid> = deletes.into_iter().collect();
        let upsert_ids: HashSet<Uuid> = upserts.iter().map(|entry| entry.id).collect();

        // Remove deleted labels from the index, but leave their OS secrets in
        // place until the new index has been written so a later failure cannot
        // leave an index pointing at a password that is already gone.
        for id in &delete_set {
            if upsert_ids.contains(id) {
                continue;
            }
            if let Some(index) = entries.iter().position(|entry| entry.id == *id) {
                entries.remove(index);
                changed_index = true;
            }
        }
        for entry in &upserts {
            let name = entry.name.trim().to_owned();
            let username = entry.username.trim().to_owned();
            let (import_source, import_key) = entries
                .iter()
                .find(|item| item.id == entry.id)
                .map(|item| (item.import_source.clone(), item.import_key.clone()))
                .unwrap_or((None, None));
            let stored = Credential {
                id: entry.id,
                name,
                username,
                scope: entry.scope,
                import_source,
                import_key,
            };
            match entries.iter_mut().find(|item| item.id == entry.id) {
                Some(existing) => {
                    if *existing != stored {
                        *existing = stored;
                        changed_index = true;
                    }
                }
                None => {
                    entries.push(stored);
                    changed_index = true;
                }
            }
        }

        // Write the new passwords first, keeping the previous values so they
        // can be restored if a later write or the index save fails.
        let mut applied: Vec<(Uuid, Option<Zeroizing<String>>)> = Vec::new();
        for entry in &upserts {
            let Some(password) = &entry.password else {
                continue;
            };
            let secret = key(entry.id)?;
            let previous = match secret.get_password() {
                Ok(previous) => Some(Zeroizing::new(previous)),
                Err(keyring::Error::NoEntry) => None,
                Err(error) => return Err(keyring_error(error)),
            };
            if let Err(error) = secret.set_password(password.as_str()) {
                for (id, previous) in applied.iter().rev() {
                    restore_password(*id, previous.as_ref().map(|value| value.as_str()));
                }
                return Err(keyring_error(error));
            }
            applied.push((entry.id, previous));
        }
        if changed_index {
            if let Err(error) = self.write(&entries) {
                for (id, previous) in applied.iter().rev() {
                    restore_password(*id, previous.as_ref().map(|value| value.as_str()));
                }
                return Err(error);
            }
        }
        for (id, _) in &applied {
            forget_legacy_if_current_readable(*id);
        }
        // The index no longer references these logins, so removing their OS
        // secrets is now safe.
        let delete_total = delete_set.len();
        let mut delete_error: Option<String> = None;
        for id in delete_set {
            if upsert_ids.contains(&id) || !existing_ids.contains(&id) {
                continue;
            }
            let secret = match key(id) {
                Ok(secret) => secret,
                Err(error) => {
                    delete_error.get_or_insert(error);
                    continue;
                }
            };
            match delete_password(&secret) {
                Ok(()) => delete_legacy(id),
                Err(error) => {
                    delete_error.get_or_insert(error);
                }
            }
        }
        if let Some(error) = delete_error {
            return Err(error);
        }
        crate::diagnostics::debug(
            "vault",
            format!(
                "sync apply: {} upsert(s), {} delete(s), {} password(s) written, index changed: {}",
                upserts.len(),
                delete_total,
                applied.len(),
                if changed_index { "yes" } else { "no" }
            ),
        );
        Ok(())
    }
}

/// A label the credentials list can show without colliding with another login.
fn free_label(entries: &[Credential], name: &str, username: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    let cleaned = cleaned.trim();
    let base: String = match (cleaned.is_empty(), username.is_empty()) {
        (true, true) => "Imported login".into(),
        (true, false) => format!("{username} login"),
        (false, _) => cleaned.to_owned(),
    };
    let base: String = base.chars().take(72).collect();
    if !entries
        .iter()
        .any(|entry| entry.name.eq_ignore_ascii_case(&base))
    {
        return base;
    }
    for number in 2..=9999u32 {
        let suffix = format!(" ({number})");
        let room = 80 - suffix.chars().count();
        if room <= suffix.chars().count() {
            break;
        }
        let stem: String = base.chars().take(room).collect();
        let candidate = format!("{}{suffix}", stem.trim_end());
        if !entries
            .iter()
            .any(|entry| entry.name.eq_ignore_ascii_case(&candidate))
        {
            return candidate;
        }
    }
    base
}

pub fn validate_password(password: &str) -> Result<(), String> {
    // OpenSSH reads at most 1023 bytes from the askpass program.
    if password.is_empty() || password.len() > 1023 || password.contains(['\r', '\n', '\0']) {
        return Err(
            "Enter a password of up to 1023 bytes without line breaks or null characters.".into(),
        );
    }
    Ok(())
}

fn key(id: Uuid) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SERVICE, &id.to_string()).map_err(keyring_error)
}

fn legacy_key(id: Uuid) -> Result<keyring::Entry, String> {
    keyring::Entry::new(LEGACY_SERVICE, &id.to_string()).map_err(keyring_error)
}

fn get_password(entry: &keyring::Entry) -> Result<Zeroizing<String>, String> {
    let password = Zeroizing::new(entry.get_password().map_err(keyring_error)?);
    validate_password(&password)?;
    Ok(password)
}

/// Read a login's password, moving one still stored under the previous service
/// name into the current one so an upgrade keeps its saved logins.
fn read_password(id: Uuid) -> Result<Zeroizing<String>, String> {
    let entry = key(id)?;
    match entry.get_password() {
        Ok(password) => {
            let password = Zeroizing::new(password);
            validate_password(&password)?;
            Ok(password)
        }
        Err(keyring::Error::NoEntry) => {
            let legacy = legacy_key(id)?;
            let password = match legacy.get_password() {
                Ok(password) => Zeroizing::new(password),
                Err(keyring::Error::NoEntry) => {
                    return Err(
                        "The operating system no longer has this password. Update the saved login."
                            .into(),
                    );
                }
                Err(error) => return Err(keyring_error(error)),
            };
            validate_password(&password)?;
            // Adopt the entry, but keep the previous copy until the new one can
            // be read back: some backends accept a write they never serve.
            let adopted = entry.set_password(password.as_str()).is_ok()
                && get_password(&entry)
                    .map(|stored| stored.as_str() == password.as_str())
                    .unwrap_or(false);
            if adopted {
                let _ = legacy.delete_credential();
            }
            crate::diagnostics::debug(
                "vault",
                format!(
                    "saved login {id}: read from legacy keyring service, adopted: {}",
                    if adopted { "yes" } else { "no" }
                ),
            );
            Ok(password)
        }
        Err(error) => Err(keyring_error(error)),
    }
}

/// Read a login's password for sync; a missing OS entry is reported as `None`
/// so one absent password does not fail the whole sync.
fn password_for_sync(id: Uuid) -> Result<Option<Zeroizing<String>>, String> {
    let entry = key(id)?;
    match entry.get_password() {
        Ok(password) => {
            let password = Zeroizing::new(password);
            validate_password(&password)?;
            Ok(Some(password))
        }
        Err(keyring::Error::NoEntry) => {
            let legacy = legacy_key(id)?;
            match legacy.get_password() {
                Ok(password) => {
                    let password = Zeroizing::new(password);
                    validate_password(&password)?;
                    Ok(Some(password))
                }
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(error) => Err(keyring_error(error)),
            }
        }
        Err(error) => Err(keyring_error(error)),
    }
}

/// Drop the previous-service copy once this one can be read back. A save that
/// did not take must not cost the only copy of the password.
fn forget_legacy_if_current_readable(id: Uuid) {
    let Ok(current) = key(id) else {
        return;
    };
    if get_password(&current).is_err() {
        return;
    }
    if let Ok(legacy) = legacy_key(id) {
        let _ = legacy.delete_credential();
    }
}

/// Drop the previous-service copy when the login itself is being removed.
fn delete_legacy(id: Uuid) {
    if let Ok(legacy) = legacy_key(id) {
        let _ = legacy.delete_credential();
    }
}

fn delete_password(entry: &keyring::Entry) -> Result<(), String> {
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(keyring_error(error)),
    }
}

/// Best-effort restore of a password written during a failed sync apply.
fn restore_password(id: Uuid, previous: Option<&str>) {
    let Ok(entry) = key(id) else {
        return;
    };
    match previous {
        Some(previous) => {
            let _ = entry.set_password(previous);
        }
        None => {
            let _ = delete_password(&entry);
        }
    }
}

fn keyring_error(error: keyring::Error) -> String {
    // Platform errors can carry raw input bytes. Return only controlled messages.
    match error {
        keyring::Error::NoEntry => "The operating system no longer has this password. Update the saved login.".into(),
        keyring::Error::NoStorageAccess(_) => "The credential store is locked or inaccessible. Unlock it and try again.".into(),
        _ if cfg!(target_os = "linux") => "Could not access the system credential store. Check that an unlocked Secret Service is running.".into(),
        _ => "Could not access the operating system's credential store.".into(),
    }
}

/// Report a vault failure to the diagnostic log. Callers log only the curated
/// error text, never a password or a password-shaped field.
fn logged<T>(context: &str, result: Result<T, String>) -> Result<T, String> {
    if let Err(err) = &result {
        crate::diagnostics::warn("vault", format!("{context}: {err}"));
    }
    result
}

#[tauri::command]
pub fn list_credentials(app: tauri::AppHandle) -> Result<Vec<Credential>, String> {
    logged(
        "Listing saved logins",
        (|| {
            let vault = app.state::<Vault>();
            // Drop session logins whose devices are gone before offering the list.
            let referenced = app
                .state::<crate::profiles::Profiles>()
                .referenced_credentials()?;
            vault.prune(&referenced)?;
            let entries = vault.read()?;
            crate::diagnostics::debug(
                "vault",
                format!(
                    "list saved logins: {} entries, {} referenced by devices",
                    entries.len(),
                    referenced.len()
                ),
            );
            Ok(entries)
        })(),
    )
}

#[tauri::command]
pub async fn save_credential(
    app: tauri::AppHandle,
    id: Option<Uuid>,
    fields: CredentialFields,
) -> Result<Vec<Credential>, String> {
    logged(
        "Saving a login",
        tauri::async_runtime::spawn_blocking(move || app.state::<Vault>().save(id, fields))
            .await
            .map_err(|_| "Could not complete the credential update.".to_string())?,
    )
}

/// The saved vault login a manual terminal password was stored under, plus the
/// device library it may have been attached to.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedSessionLogin {
    pub credential_id: Uuid,
    pub name: String,
    pub profiles: Vec<crate::profiles::Profile>,
}

/// A safe label for a login saved from the terminal sign-in dialog.
fn sanitize_login_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    let limited: String = cleaned.trim().chars().take(80).collect();
    let limited = limited.trim();
    if limited.is_empty() {
        "Saved login".to_owned()
    } else {
        limited.to_owned()
    }
}

fn save_session_login_with(
    vault: &Vault,
    profiles: &crate::profiles::Profiles,
    profile_id: Option<Uuid>,
    name: Option<String>,
    username: String,
    password: String,
) -> Result<SavedSessionLogin, String> {
    crate::session_login::validate_answer_text(&password)?;
    let device = match profile_id {
        Some(id) => profiles.login_reference(id)?,
        None => None,
    };
    let saved_binding = device
        .as_ref()
        .and_then(|(_, credential_id)| *credential_id);
    let existing = match saved_binding {
        Some(credential_id) => vault
            .saved_entry(credential_id)?
            .map(|(name, scope)| (credential_id, name, scope)),
        None => None,
    };
    let shared = match (existing.is_some(), saved_binding) {
        (true, Some(credential_id)) => {
            profiles.credential_reference_count(credential_id)? > 1
        }
        _ => false,
    };
    let stale_binding = saved_binding.is_some() && existing.is_none();
    let (update_id, source_name, scope) = match existing {
        Some((credential_id, existing_name, _)) if !shared => {
            (Some(credential_id), existing_name, None)
        }
        Some((_, existing_name, existing_scope)) => {
            (None, existing_name, Some(existing_scope))
        }
        None => {
            let fallback = match &device {
                Some((device_name, _)) => device_name.clone(),
                None => name.unwrap_or_default(),
            };
            (None, fallback, None)
        }
    };
    let login_name = sanitize_login_name(&source_name);
    let password = Zeroizing::new(password);
    let (entries, credential_id) = vault.upsert(
        update_id,
        CredentialFields {
            name: login_name.clone(),
            username,
            password: Some(password.to_string()),
        },
        scope,
        None,
    )?;
    let saved_name = entries
        .iter()
        .find(|entry| entry.id == credential_id)
        .map(|entry| entry.name.clone())
        .unwrap_or(login_name);
    // Bind whenever the device has no login, pointed at a deleted login (stale),
    // or the stored login was replaced. Never leave a dangling binding behind.
    let updated_profiles = match (device.as_ref(), profile_id) {
        (Some(_), Some(profile_id)) if saved_binding != Some(credential_id) => {
            if stale_binding {
                crate::diagnostics::debug(
                    "vault",
                    format!("session login: replacing stale binding on device {profile_id}"),
                );
            }
            profiles.attach_credential(profile_id, credential_id)?
        }
        _ => profiles.all_profiles()?,
    };
    // Name and id only; never the password or username.
    crate::diagnostics::debug(
        "vault",
        format!("session login saved: {} (id {credential_id})", saved_name),
    );
    Ok(SavedSessionLogin {
        credential_id,
        name: saved_name,
        profiles: updated_profiles,
    })
}

fn save_session_login_now(
    app: &tauri::AppHandle,
    profile_id: Option<Uuid>,
    name: Option<String>,
    username: String,
    password: String,
) -> Result<SavedSessionLogin, String> {
    let vault = app.state::<Vault>();
    let profiles = app.state::<crate::profiles::Profiles>();
    save_session_login_with(&vault, &profiles, profile_id, name, username, password)
}

/// Save the password typed at a manual terminal sign-in dialog into the
/// credential vault, updating the device's existing login when it still exists
/// and binding the saved login to the device when one was opened.
#[tauri::command]
pub async fn save_session_login(
    app: tauri::AppHandle,
    profile_id: Option<Uuid>,
    name: Option<String>,
    username: String,
    password: String,
) -> Result<SavedSessionLogin, String> {
    logged(
        "Saving a login",
        tauri::async_runtime::spawn_blocking(move || {
            save_session_login_now(&app, profile_id, name, username, password)
        })
        .await
        .map_err(|_| "Could not complete the credential update.".to_string())?,
    )
}

#[tauri::command]
pub async fn delete_credential(app: tauri::AppHandle, id: Uuid) -> Result<Vec<Credential>, String> {
    logged(
        "Removing a login",
        tauri::async_runtime::spawn_blocking(move || app.state::<Vault>().remove(id))
            .await
            .map_err(|_| "Could not complete the credential removal.".to_string())?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_apply_keeps_login_index_without_passwords() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let id = Uuid::new_v4();
        vault
            .apply_sync(
                vec![SyncVaultEntry {
                    id,
                    name: "Core login".into(),
                    username: "netops".into(),
                    scope: CredentialScope::Shared,
                    password: None,
                }],
                vec![],
            )
            .unwrap();
        let entries = vault.read().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "Core login");
        let snapshot = vault.sync_snapshot(false).unwrap();
        assert_eq!(snapshot.len(), 1);
        assert!(snapshot[0].password.is_none());
        assert_eq!(snapshot[0].id, id);
        // A login name that would violate the editor rules is refused before
        // anything is written.
        let bad = vault.apply_sync(
            vec![SyncVaultEntry {
                id: Uuid::new_v4(),
                name: "x".repeat(81),
                username: "netops".into(),
                scope: CredentialScope::Shared,
                password: None,
            }],
            vec![],
        );
        assert!(bad.is_err());
    }

    #[test]
    fn sync_apply_preserves_import_metadata() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let id = Uuid::new_v4();
        vault
            .write(&[Credential {
                id,
                name: "Imported login".into(),
                username: "netops".into(),
                scope: CredentialScope::Shared,
                import_source: Some("export-a".into()),
                import_key: Some("credential:site login".into()),
            }])
            .unwrap();
        vault
            .apply_sync(
                vec![SyncVaultEntry {
                    id,
                    name: "Renamed by sync".into(),
                    username: "netops".into(),
                    scope: CredentialScope::Shared,
                    password: None,
                }],
                vec![],
            )
            .unwrap();
        let entries = vault.read().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "Renamed by sync");
        assert_eq!(entries[0].import_source.as_deref(), Some("export-a"));
        assert_eq!(
            entries[0].import_key.as_deref(),
            Some("credential:site login")
        );
    }

    #[test]
    fn application_metadata_contains_only_login_labels() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let credential = Credential {
            id: Uuid::new_v4(),
            name: "Core switch".into(),
            username: "netops".into(),
            scope: CredentialScope::Shared,
            import_source: None,
            import_key: None,
        };
        vault.write(&[credential]).unwrap();
        let raw: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(&vault.file).unwrap()).unwrap();
        let item = raw[0].as_object().unwrap();
        assert_eq!(item.len(), 4);
        assert!(
            item.contains_key("id")
                && item.contains_key("name")
                && item.contains_key("username")
                && item.contains_key("scope")
        );
        assert!(!item.contains_key("password") && !item.contains_key("secret"));
    }

    #[test]
    fn imported_logins_are_idempotent_and_keep_distinct_labels() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let password = Zeroizing::new("first-secret".to_string());
        let first = vault
            .import_login(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &password,
                CredentialScope::Shared,
            )
            .unwrap();
        // Importing the same export again refreshes the password in place.
        let again = vault
            .import_login(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &Zeroizing::new("second-secret".to_string()),
                CredentialScope::Shared,
            )
            .unwrap();
        assert_eq!(first, again);
        assert_eq!(vault.read().unwrap().len(), 1);

        // A different user under the same export name keeps its own entry.
        let other = vault
            .import_login(
                "credential:site login",
                "export-a",
                "Site login",
                "admin",
                &password,
                CredentialScope::Shared,
            )
            .unwrap();
        assert_ne!(other, first);
        let entries = vault.read().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].name, "Site login (2)");
        assert_eq!(entries[1].username, "admin");
    }

    #[test]
    fn import_errors_distinguish_skipped_entries_from_store_failures() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let password = Zeroizing::new("secret".to_string());
        // Invalid entry data is a benign per-entry skip.
        let bad_username = vault
            .import_login_tracked(
                "credential:site login",
                "export-a",
                "Site login",
                "bad\nuser",
                &password,
                CredentialScope::Shared,
            )
            .unwrap_err();
        assert!(matches!(bad_username, ImportLoginError::Skipped(_)));
        let empty_password = vault
            .import_login_tracked(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &Zeroizing::new(String::new()),
                CredentialScope::Shared,
            )
            .unwrap_err();
        assert!(matches!(empty_password, ImportLoginError::Skipped(_)));
        assert!(vault.read().unwrap().is_empty());

        // Importing the same export login twice refreshes it in place and
        // reports the second import as a duplicate.
        let first = vault
            .import_login_tracked(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &password,
                CredentialScope::Shared,
            )
            .unwrap();
        assert!(!first.duplicate);
        let again = vault
            .import_login_tracked(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &password,
                CredentialScope::Shared,
            )
            .unwrap();
        assert!(again.duplicate);
        assert_eq!(again.id, first.id);
    }

    #[test]
    fn a_foreign_import_never_replaces_an_existing_login() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let saved = vault
            .save(
                None,
                CredentialFields {
                    name: "Site login".into(),
                    username: "netops".into(),
                    password: Some("local-secret".into()),
                },
            )
            .unwrap();
        let local = saved[0].id;

        // A crafted export reuses the same label and username but comes from a
        // different source, so it must become a separate object.
        let imported = vault
            .import_login(
                "credential:site login",
                "export-b",
                "Site login",
                "netops",
                &Zeroizing::new("attacker-secret".to_string()),
                CredentialScope::Shared,
            )
            .unwrap();
        assert_ne!(imported, local);
        let entries = vault.read().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries.iter().find(|entry| entry.id == local).unwrap().name,
            "Site login"
        );
        assert_eq!(
            entries
                .iter()
                .find(|entry| entry.id == imported)
                .unwrap()
                .name,
            "Site login (2)"
        );
        drop(entries);
        assert_eq!(
            get_password(&key(local).unwrap()).unwrap().as_str(),
            "local-secret",
            "the local password is never replaced"
        );

        // Re-importing the same export refreshes only its own entry.
        let again = vault
            .import_login(
                "credential:site login",
                "export-b",
                "Site login",
                "netops",
                &Zeroizing::new("another-secret".to_string()),
                CredentialScope::Shared,
            )
            .unwrap();
        assert_eq!(again, imported);
        assert_eq!(vault.read().unwrap().len(), 2);
        assert_eq!(
            get_password(&key(local).unwrap()).unwrap().as_str(),
            "local-secret"
        );
    }

    #[test]
    fn manual_edits_stop_later_imports_from_adopting_a_login() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let imported = vault
            .import_login(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &Zeroizing::new("imported-secret".to_string()),
                CredentialScope::Shared,
            )
            .unwrap();
        // The operator edits the imported login by hand.
        vault
            .save(
                Some(imported),
                CredentialFields {
                    name: "Site login".into(),
                    username: "netops".into(),
                    password: Some("edited-secret".into()),
                },
            )
            .unwrap();
        // The same export no longer owns that entry, so it creates a new object
        // instead of replacing the edited credential.
        let again = vault
            .import_login(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &Zeroizing::new("imported-secret".to_string()),
                CredentialScope::Shared,
            )
            .unwrap();
        assert_ne!(again, imported);
        assert_eq!(vault.read().unwrap().len(), 2);
        assert_eq!(
            get_password(&key(imported).unwrap()).unwrap().as_str(),
            "edited-secret"
        );
    }

    #[test]
    fn imported_logins_belong_to_their_sessions() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let password = Zeroizing::new("secret".to_string());
        let id = vault
            .import_login(
                "session:lab",
                "export-a",
                "Lab",
                "netops",
                &password,
                CredentialScope::Session,
            )
            .unwrap();
        assert_eq!(vault.read().unwrap()[0].scope, CredentialScope::Session);

        // Pruning keeps logins a saved device still points at.
        vault.prune(&HashSet::from([id])).unwrap();
        assert_eq!(vault.read().unwrap().len(), 1);

        // Once the last device is gone the login leaves the vault too.
        vault.prune(&HashSet::new()).unwrap();
        assert!(vault.read().unwrap().is_empty());
    }

    #[test]
    fn shared_imports_stay_in_the_vault_and_session_imports_never_do() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let password = Zeroizing::new("secret".to_string());
        // A login from the export's Credentials store is shared: it survives
        // pruning even while no saved device points at it.
        let shared_login = vault
            .import_login(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &password,
                CredentialScope::Shared,
            )
            .unwrap();
        vault.prune(&HashSet::new()).unwrap();
        let entries = vault.read().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].scope, CredentialScope::Shared);
        assert_eq!(entries[0].id, shared_login);

        // A password one session saved for itself stays with the session.
        let single = vault
            .import_login(
                "session:branch rack",
                "export-a",
                "Branch rack",
                "netops",
                &password,
                CredentialScope::Session,
            )
            .unwrap();
        vault.prune(&HashSet::new()).unwrap();
        let entries = vault.read().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, shared_login);
        assert!(!entries.iter().any(|entry| entry.id == single));
    }

    #[test]
    fn reimporting_moves_a_login_between_scopes() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let password = Zeroizing::new("secret".to_string());

        // An earlier import filed everything as session-only; re-importing the
        // same export now puts the shared credential back in the vault.
        let first = vault
            .import_login(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &password,
                CredentialScope::Session,
            )
            .unwrap();
        let promoted = vault
            .import_login(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &password,
                CredentialScope::Shared,
            )
            .unwrap();
        assert_eq!(first, promoted);
        assert_eq!(vault.read().unwrap()[0].scope, CredentialScope::Shared);

        // The reverse import also wins: the export decides the scope.
        let demoted = vault
            .import_login(
                "credential:site login",
                "export-a",
                "Site login",
                "netops",
                &password,
                CredentialScope::Session,
            )
            .unwrap();
        assert_eq!(demoted, first);
        assert_eq!(vault.read().unwrap()[0].scope, CredentialScope::Session);

        // Editing a login by hand keeps the scope it already had.
        vault
            .save(
                Some(first),
                CredentialFields {
                    name: "Site login".into(),
                    username: "netops".into(),
                    password: None,
                },
            )
            .unwrap();
        assert_eq!(vault.read().unwrap()[0].scope, CredentialScope::Session);
    }

    #[test]
    fn imported_logins_without_a_name_still_get_a_label() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let id = vault
            .import_login(
                "session:unknown",
                "export-a",
                "",
                "netops",
                &Zeroizing::new("secret".to_string()),
                CredentialScope::Session,
            )
            .unwrap();
        let entries = vault.read().unwrap();
        assert_eq!(entries[0].name, "netops login");
        assert_eq!(entries[0].id, id);
    }

    #[test]
    fn rejects_passwords_the_askpass_pipe_could_truncate() {
        let _keyring = crate::keyring_test_lock();
        assert!(validate_password(" spaces are preserved ").is_ok());
        assert!(validate_password("").is_err());
        assert!(validate_password("first\nsecond").is_err());
        assert!(validate_password("a\0b").is_err());
        assert!(validate_password(&"a".repeat(1024)).is_err());
    }

    #[test]
    fn adopts_a_password_saved_under_the_previous_service() {
        let _keyring = crate::keyring_test_lock();
        let id = Uuid::new_v4();
        let legacy = legacy_key(id).unwrap();
        let _ = legacy.delete_credential();
        let _ = key(id).unwrap().delete_credential();
        legacy.set_password("legacy-secret").unwrap();

        assert_eq!(read_password(id).unwrap().as_str(), "legacy-secret");

        // Moved to the current service, and the previous copy is gone.
        assert_eq!(
            get_password(&key(id).unwrap()).unwrap().as_str(),
            "legacy-secret"
        );
        assert!(matches!(
            legacy.get_password(),
            Err(keyring::Error::NoEntry)
        ));

        let _ = key(id).unwrap().delete_credential();
    }

    #[test]
    fn keeps_the_previous_copy_when_the_current_entry_is_unreadable() {
        let _keyring = crate::keyring_test_lock();
        let id = Uuid::new_v4();
        let legacy = legacy_key(id).unwrap();
        let _ = legacy.delete_credential();
        let _ = key(id).unwrap().delete_credential();
        legacy.set_password("keep-me").unwrap();

        // Nothing was written under the current service, so the only copy stays.
        forget_legacy_if_current_readable(id);

        assert_eq!(legacy.get_password().unwrap(), "keep-me");
        let _ = legacy.delete_credential();
    }

    #[test]
    fn sanitizes_labels_for_logins_saved_from_a_session() {
        assert_eq!(sanitize_login_name("  Core router  "), "Core router");
        assert_eq!(sanitize_login_name("Core\nrouter\x07"), "Corerouter");
        assert_eq!(sanitize_login_name("   "), "Saved login");
        assert_eq!(sanitize_login_name(""), "Saved login");
        assert_eq!(sanitize_login_name(&"a".repeat(100)), "a".repeat(80));
    }

    #[test]
    fn session_login_save_validates_the_password_before_storing() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let profiles = crate::profiles::Profiles::new(directory.path().to_path_buf());
        for password in [
            String::new(),
            "a".repeat(1024),
            "line\nbreak".to_owned(),
            "carriage\rreturn".to_owned(),
            "null\0byte".to_owned(),
            "escape\u{1b}code".to_owned(),
        ] {
            let result = save_session_login_with(
                &vault,
                &profiles,
                None,
                None,
                "netops".to_owned(),
                password,
            );
            assert!(result.is_err());
        }
        assert!(vault.read().unwrap().is_empty());
    }

    #[test]
    fn session_login_save_replaces_a_stale_device_binding() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let profiles = crate::profiles::Profiles::new(directory.path().to_path_buf());
        let profile_id = Uuid::new_v4();
        let payload = serde_json::to_vec(&serde_json::json!({
            "id": profile_id,
            "name": "Core",
            "group": "Lab",
            "host": "10.0.0.1",
            "username": "netops"
        }))
        .unwrap();
        profiles
            .apply_sync(vec![(profile_id, payload)], vec![])
            .unwrap();
        let stale_login = Uuid::new_v4();
        profiles.attach_credential(profile_id, stale_login).unwrap();
        assert_eq!(
            profiles.login_reference(profile_id).unwrap().unwrap().1,
            Some(stale_login)
        );

        let saved = save_session_login_with(
            &vault,
            &profiles,
            Some(profile_id),
            None,
            "netops".to_owned(),
            format!("synthetic-{}", Uuid::new_v4().simple()),
        )
        .unwrap();

        assert_ne!(saved.credential_id, stale_login);
        assert_eq!(
            profiles.login_reference(profile_id).unwrap().unwrap().1,
            Some(saved.credential_id)
        );
        let entries = vault.read().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, saved.credential_id);
        assert_eq!(entries[0].name, "Core");
    }

    #[test]
    fn session_login_save_isolates_a_shared_credential_from_other_profiles() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let profiles = crate::profiles::Profiles::new(directory.path().to_path_buf());
        let first_id = Uuid::new_v4();
        let second_id = Uuid::new_v4();
        for (id, name) in [(first_id, "Core"), (second_id, "Edge")] {
            let payload = serde_json::to_vec(&serde_json::json!({
                "id": id,
                "name": name,
                "group": "Lab",
                "host": "10.0.0.1",
                "username": "netops"
            }))
            .unwrap();
            profiles.apply_sync(vec![(id, payload)], vec![]).unwrap();
        }
        let shared_secret = format!("synthetic-{}", Uuid::new_v4().simple());
        let isolated_secret = format!("synthetic-{}", Uuid::new_v4().simple());
        let shared_id = vault
            .save(
                None,
                CredentialFields {
                    name: "Shared login".into(),
                    username: "netops".into(),
                    password: Some(shared_secret.clone()),
                },
            )
            .unwrap()[0]
            .id;
        profiles.attach_credential(first_id, shared_id).unwrap();
        profiles.attach_credential(second_id, shared_id).unwrap();

        let saved = save_session_login_with(
            &vault,
            &profiles,
            Some(first_id),
            None,
            "netops".to_owned(),
            isolated_secret.clone(),
        )
        .unwrap();

        assert_ne!(saved.credential_id, shared_id);
        assert_eq!(
            profiles.login_reference(first_id).unwrap().unwrap().1,
            Some(saved.credential_id)
        );
        assert_eq!(
            profiles.login_reference(second_id).unwrap().unwrap().1,
            Some(shared_id),
            "the other profile keeps its original saved login"
        );
        assert_eq!(
            get_password(&key(shared_id).unwrap()).unwrap().as_str(),
            shared_secret,
            "the shared credential's password must not be overwritten"
        );
        assert_eq!(
            get_password(&key(saved.credential_id).unwrap())
                .unwrap()
                .as_str(),
            isolated_secret
        );
        assert_eq!(vault.read().unwrap().len(), 2);
    }

    #[test]
    fn session_login_save_updates_a_login_owned_by_only_one_profile_in_place() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let profiles = crate::profiles::Profiles::new(directory.path().to_path_buf());
        let profile_id = Uuid::new_v4();
        let payload = serde_json::to_vec(&serde_json::json!({
            "id": profile_id,
            "name": "Core",
            "group": "Lab",
            "host": "10.0.0.1",
            "username": "netops"
        }))
        .unwrap();
        profiles
            .apply_sync(vec![(profile_id, payload)], vec![])
            .unwrap();
        let old_secret = format!("synthetic-{}", Uuid::new_v4().simple());
        let new_secret = format!("synthetic-{}", Uuid::new_v4().simple());
        let original_id = vault
            .save(
                None,
                CredentialFields {
                    name: "Core".into(),
                    username: "netops".into(),
                    password: Some(old_secret),
                },
            )
            .unwrap()[0]
            .id;
        profiles.attach_credential(profile_id, original_id).unwrap();

        let saved = save_session_login_with(
            &vault,
            &profiles,
            Some(profile_id),
            None,
            "netops".to_owned(),
            new_secret.clone(),
        )
        .unwrap();

        assert_eq!(saved.credential_id, original_id);
        assert_eq!(
            profiles.login_reference(profile_id).unwrap().unwrap().1,
            Some(original_id)
        );
        assert_eq!(vault.read().unwrap().len(), 1);
        assert_eq!(
            get_password(&key(original_id).unwrap()).unwrap().as_str(),
            new_secret
        );
    }

    #[test]
    fn session_login_save_with_an_unknown_device_does_not_bind_a_login() {
        let _keyring = crate::keyring_test_lock();
        let directory = tempfile::tempdir().unwrap();
        let vault = Vault::new(directory.path().to_path_buf());
        let profiles = crate::profiles::Profiles::new(directory.path().to_path_buf());
        let unknown = Uuid::new_v4();

        let saved = save_session_login_with(
            &vault,
            &profiles,
            Some(unknown),
            None,
            "netops".to_owned(),
            format!("synthetic-{}", Uuid::new_v4().simple()),
        )
        .unwrap();

        assert!(saved.profiles.is_empty());
        assert!(profiles.login_reference(unknown).unwrap().is_none());
        let entries = vault.read().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, saved.credential_id);
    }
}
