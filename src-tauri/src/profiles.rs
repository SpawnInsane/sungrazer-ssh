use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tempfile::NamedTempFile;
use uuid::Uuid;

use crate::ssh::{Endpoint, SessionKind};

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProfileFields {
    name: String,
    #[serde(default)]
    description: String,
    group: String,
    /// Transport the device opens with: ssh, sftp, telnet or raw.
    #[serde(default)]
    protocol: SessionKind,
    #[serde(flatten)]
    endpoint: Endpoint,
}

impl ProfileFields {
    fn validated(mut self) -> Result<Self, String> {
        self.name = self.name.trim().to_owned();
        self.group = self.group.trim().to_owned();
        self.description = self.description.trim().to_owned();
        if self.description.chars().count() > 250 || self.description.chars().any(char::is_control)
        {
            return Err(
                "Use a description of up to 250 characters without control characters.".into(),
            );
        }
        if self.name.is_empty() || self.name.chars().count() > 80 {
            return Err("Enter a device name of up to 80 characters.".into());
        }
        if self.group.chars().count() > 60
            || self
                .name
                .chars()
                .chain(self.group.chars())
                .any(char::is_control)
        {
            return Err("Use a group of up to 60 characters and avoid control characters.".into());
        }
        if !matches!(
            self.protocol,
            SessionKind::Ssh | SessionKind::Sftp | SessionKind::Telnet | SessionKind::Raw
        ) {
            return Err("Choose SSH, SFTP, Telnet, or Raw TCP for a saved device.".into());
        }
        self.endpoint = self.endpoint.validated()?;
        Ok(self)
    }

    fn secret_free(&self) -> Self {
        let mut fields = self.clone();
        fields.endpoint.credential_id = None;
        fields
    }

    /// Whether two profiles describe the same connection target, so a local
    /// saved-login binding can stay attached across an update.
    fn same_connection_target(&self, other: &Self) -> bool {
        self.protocol == other.protocol && self.endpoint.same_connection_target(&other.endpoint)
    }

    /// Adopt synced logon automation without letting the record arm it on this
    /// computer. Whether automation is enabled is a local review decision: keep
    /// it only when the stored device has the same connection target and the
    /// same actions; new or changed automation is stored disabled.
    fn reconcile_synced_logon_automation(&mut self, existing: Option<&Self>) {
        let keep_enabled = existing.is_some_and(|existing| {
            existing.same_connection_target(self)
                && existing.endpoint.logon_automation_enabled()
                && existing
                    .endpoint
                    .logon_actions()
                    .same_actions(self.endpoint.logon_actions())
        });
        self.endpoint.set_logon_automation_enabled(keep_enabled);
    }
}

/// One saved device prepared for a GUI backup, with its vault reference kept
/// apart so the caller can replace it with an export-local credential key.
pub(crate) struct BackupDevice {
    pub credential_id: Option<Uuid>,
    pub fields: serde_json::Value,
}

/// Name/folder filters for batch export, mirroring the include/exclude filters of a terminal client.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionFilter {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl SessionFilter {
    pub fn matches(&self, fields: &ProfileFields) -> bool {
        let name = fields.name.to_lowercase();
        let group = fields.group.to_lowercase();
        let path = if group.is_empty() {
            name.clone()
        } else {
            format!("{group}/{name}")
        };
        let hit = |pattern: &str| {
            let pattern = pattern.to_lowercase();
            glob(&pattern, &name) || glob(&pattern, &group) || glob(&pattern, &path)
        };
        (self.include.is_empty() || self.include.iter().any(|pattern| hit(pattern)))
            && !self.exclude.iter().any(|pattern| hit(pattern))
    }
}

/// Case-insensitive `*` / `?` glob match used by the session filters.
pub fn glob(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let value: Vec<char> = value.chars().flat_map(char::to_lowercase).collect();
    let (mut p, mut v) = (0, 0);
    let mut star: Option<usize> = None;
    let mut mark = 0;
    while v < value.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == value[v]) {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = v;
            p += 1;
        } else if let Some(position) = star {
            p = position + 1;
            mark += 1;
            v = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Profile {
    id: Uuid,
    #[serde(flatten)]
    fields: ProfileFields,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", tag = "mode", content = "value")]
enum PortEdit {
    Default,
    Explicit(u16),
}

#[derive(Deserialize)]
pub struct ProfileEdit {
    description: Option<String>,
    group: Option<String>,
    username: Option<String>,
    port: Option<PortEdit>,
}

impl ProfileEdit {
    fn apply(&self, fields: &ProfileFields) -> Result<ProfileFields, String> {
        let mut fields = fields.clone();
        if let Some(description) = &self.description {
            fields.description.clone_from(description);
        }
        if let Some(group) = &self.group {
            fields.group.clone_from(group);
        }
        if let Some(username) = &self.username {
            fields.endpoint.username.clone_from(username);
        }
        if let Some(port) = &self.port {
            fields.endpoint.port = match port {
                PortEdit::Default => None,
                PortEdit::Explicit(port) => Some(*port),
            };
        }
        fields.validated()
    }
}

/// Immutable snapshot of one saved SSH device resolved for an authorized
/// agent connection. Approvals and the visible connect flow both bind to the
/// same snapshot so editing the device library cannot redirect them.
#[derive(Clone, PartialEq)]
pub(crate) struct SavedSshDevice {
    pub(crate) name: String,
    pub(crate) folder: String,
    pub(crate) endpoint: Endpoint,
}

pub struct Profiles {
    file: PathBuf,
    lock: Mutex<()>,
}

impl Profiles {
    pub fn new(directory: PathBuf) -> Self {
        Self {
            file: directory.join("profiles.json"),
            lock: Mutex::new(()),
        }
    }

    pub fn saved_endpoint(&self, id: Uuid) -> Result<Endpoint, String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not load the saved device.")?;
        self.read()?
            .into_iter()
            .find(|profile| profile.id == id)
            .map(|profile| profile.fields.endpoint)
            .ok_or_else(|| "The saved device could not be found.".into())
    }

    /// Current saved SSH device snapshot. Rejects a missing device and any
    /// non-SSH device so agent-opened connections only reuse the saved SSH
    /// connection path.
    pub(crate) fn saved_ssh_device(&self, id: Uuid) -> Result<SavedSshDevice, String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not load the saved device.".to_string())?;
        let profile = self
            .read()?
            .into_iter()
            .find(|profile| profile.id == id)
            .ok_or_else(|| "The saved device could not be found.".to_string())?;
        if profile.fields.protocol != SessionKind::Ssh {
            return Err("This saved device is not an SSH device.".into());
        }
        Ok(SavedSshDevice {
            name: profile.fields.name,
            folder: profile.fields.group.trim().to_owned(),
            endpoint: profile.fields.endpoint,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn saved_ssh_endpoint(
        &self,
        id: Uuid,
    ) -> Result<(String, String, Endpoint), String> {
        let saved = self.saved_ssh_device(id)?;
        Ok((saved.name, saved.folder, saved.endpoint))
    }

    /// A device's name and its current saved-login binding, or `None` when the
    /// device no longer exists.
    pub(crate) fn login_reference(
        &self,
        id: Uuid,
    ) -> Result<Option<(String, Option<Uuid>)>, String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not load the saved device.")?;
        Ok(self
            .read()?
            .into_iter()
            .find(|profile| profile.id == id)
            .map(|profile| {
                (
                    profile.fields.name.clone(),
                    profile.fields.endpoint.credential_id,
                )
            }))
    }

    /// Bind a device to a saved login and return the updated library.
    pub(crate) fn attach_credential(
        &self,
        id: Uuid,
        credential_id: Uuid,
    ) -> Result<Vec<Profile>, String> {
        let _lock = self.lock.lock().map_err(|err| err.to_string())?;
        let mut profiles = self.read()?;
        let profile = profiles
            .iter_mut()
            .find(|profile| profile.id == id)
            .ok_or("This saved device could not be found.")?;
        profile.fields.endpoint.credential_id = Some(credential_id);
        self.write(&profiles)?;
        crate::diagnostics::debug(
            "profiles",
            format!("device {id}: saved login {credential_id} attached"),
        );
        Ok(profiles)
    }

    /// Folder (group path) of a saved device, used to resolve inherited
    /// per-folder agent policies. Returns `None` when the device no longer
    /// exists; the device's own assignment can still apply by id.
    pub(crate) fn device_folder(&self, id: Uuid) -> Result<Option<String>, String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not load the saved device.".to_string())?;
        Ok(self
            .read()?
            .into_iter()
            .find(|profile| profile.id == id)
            .map(|profile| profile.fields.group))
    }

    /// Id, name and folder for every saved device, for the AI access settings.
    pub(crate) fn device_directory(&self) -> Result<Vec<(Uuid, String, String)>, String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not load the saved devices.".to_string())?;
        Ok(self
            .read()?
            .into_iter()
            .map(|profile| (profile.id, profile.fields.name, profile.fields.group))
            .collect())
    }

    /// Id, name and folder for every saved SSH device only, for agent-managed
    /// connection grants. SFTP, Telnet, Raw and Local devices are excluded.
    pub(crate) fn ssh_device_directory(&self) -> Result<Vec<(Uuid, String, String)>, String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not load the saved devices.".to_string())?;
        Ok(self
            .read()?
            .into_iter()
            .filter(|profile| profile.fields.protocol == SessionKind::Ssh)
            .map(|profile| (profile.id, profile.fields.name, profile.fields.group))
            .collect())
    }

    /// Every stored device, read under the library lock.
    pub(crate) fn all_profiles(&self) -> Result<Vec<Profile>, String> {
        let _lock = self.lock.lock().map_err(|err| err.to_string())?;
        self.read()
    }

    /// How many stored devices currently reference a saved login.
    pub(crate) fn credential_reference_count(&self, credential_id: Uuid) -> Result<usize, String> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| "Could not load the saved devices.")?;
        Ok(self
            .read()?
            .iter()
            .filter(|profile| profile.fields.endpoint.credential_id == Some(credential_id))
            .count())
    }

    /// Credential ids any saved device still points at.
    pub fn referenced_credentials(&self) -> Result<HashSet<Uuid>, String> {
        Ok(Self::references(&self.read()?))
    }

    fn references(profiles: &[Profile]) -> HashSet<Uuid> {
        profiles
            .iter()
            .filter_map(|profile| profile.fields.endpoint.credential_id)
            .collect()
    }

    fn read(&self) -> Result<Vec<Profile>, String> {
        match fs::read(&self.file) {
            Ok(bytes) => {
                let profiles: Vec<Profile> = serde_json::from_slice(&bytes).map_err(|err| {
                    let message = format!("Could not read saved devices: {err}");
                    crate::diagnostics::error("profiles", &message);
                    message
                })?;
                crate::diagnostics::debug(
                    "profiles",
                    format!(
                        "library read: {} device(s) in {} folder(s)",
                        profiles.len(),
                        folder_count(&profiles)
                    ),
                );
                Ok(profiles)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(err) => {
                let message = format!("Could not load saved devices: {err}");
                crate::diagnostics::error("profiles", &message);
                Err(message)
            }
        }
    }

    pub(crate) fn write(&self, profiles: &[Profile]) -> Result<(), String> {
        fn persist(file: &Path, profiles: &[Profile]) -> Result<(), Box<dyn std::error::Error>> {
            let directory = file.parent().ok_or("Profile directory unavailable")?;
            fs::create_dir_all(directory)?;
            let mut temporary = NamedTempFile::new_in(directory)?;
            serde_json::to_writer_pretty(&mut temporary, profiles)?;
            temporary.write_all(b"\n")?;
            temporary.as_file().sync_all()?;
            temporary.persist(file)?;
            Ok(())
        }

        persist(&self.file, profiles).map_err(|err| {
            let message = format!("Could not save devices: {err}");
            crate::diagnostics::error("profiles", &message);
            message
        })?;
        crate::diagnostics::debug(
            "profiles",
            format!(
                "library saved: {} device(s) in {} folder(s)",
                profiles.len(),
                folder_count(profiles)
            ),
        );
        Ok(())
    }

    fn update_many(&self, ids: Vec<Uuid>, edit: ProfileEdit) -> Result<Vec<Profile>, String> {
        let ids: HashSet<_> = ids.into_iter().collect();
        if ids.is_empty() {
            return Err("Select at least one device.".into());
        }
        let _lock = self.lock.lock().map_err(|err| err.to_string())?;
        let mut profiles = self.read()?;
        let mut matched = 0;
        for profile in &mut profiles {
            if ids.contains(&profile.id) {
                profile.fields = edit
                    .apply(&profile.fields)
                    .map_err(|err| format!("{}: {err}", profile.fields.name))?;
                matched += 1;
            }
        }
        if matched != ids.len() {
            return Err("One or more selected devices no longer exist. Refresh the device list and try again.".into());
        }
        self.write(&profiles)?;
        crate::diagnostics::debug(
            "profiles",
            format!(
                "bulk edit: {matched} device(s) updated, {} stored",
                profiles.len()
            ),
        );
        Ok(profiles)
    }

    /// Validate and merge entries, skipping duplicates. Returns the store and
    /// the number of devices that were actually added. Credential references are
    /// kept only when the vault of this installation holds that login.
    fn import_entries(
        &self,
        entries: Vec<ProfileFields>,
        credentials: &HashSet<Uuid>,
    ) -> Result<(Vec<Profile>, usize), String> {
        if entries.len() > 5000 {
            return Err("Import up to 5,000 devices at a time.".into());
        }
        let entries = entries
            .into_iter()
            .enumerate()
            .map(|(index, mut entry)| {
                entry.endpoint.credential_id = entry
                    .endpoint
                    .credential_id
                    .filter(|id| credentials.contains(id));
                let mut entry = entry
                    .validated()
                    .map_err(|err| format!("Device {}: {err}", index + 1))?;
                // A file never arms logon automation by itself: the operator has
                // to review the actions and enable them on the saved device.
                entry.endpoint.disable_logon_automation();
                Ok(entry)
            })
            .collect::<Result<Vec<_>, String>>()?;
        let _lock = self.lock.lock().map_err(|err| err.to_string())?;
        let mut profiles = self.read()?;
        let before = profiles.len();
        let submitted = entries.len();
        for fields in entries {
            if !profiles
                .iter()
                .any(|entry| entry.fields.secret_free() == fields)
            {
                profiles.push(Profile {
                    id: Uuid::new_v4(),
                    fields,
                });
            }
        }
        let added = profiles.len() - before;
        if added > 0 {
            self.write(&profiles)?;
        }
        crate::diagnostics::debug(
            "profiles",
            format!(
                "import entries: {} submitted, {} added, {} skipped as duplicate(s)",
                submitted,
                added,
                submitted.saturating_sub(added)
            ),
        );
        Ok((profiles, added))
    }

    /// Devices the GUI export includes, without ids or local vault references.
    /// Selected ids must all still exist; a redacted export drops usernames
    /// and host-specific login paths just like the device manager's copy.
    pub(crate) fn export_devices(
        &self,
        ids: Option<&HashSet<Uuid>>,
        redact: bool,
    ) -> Result<Vec<BackupDevice>, String> {
        let _lock = self.lock.lock().map_err(|err| err.to_string())?;
        let all = self.read()?;
        let profiles = match ids {
            Some(ids) => {
                if ids.is_empty() {
                    return Err("Select at least one device to export.".into());
                }
                if all
                    .iter()
                    .filter(|profile| ids.contains(&profile.id))
                    .count()
                    != ids.len()
                {
                    return Err(
                        "One or more selected devices no longer exist. Refresh the device list and try again."
                            .into(),
                    );
                }
                all.into_iter()
                    .filter(|profile| ids.contains(&profile.id))
                    .collect()
            }
            None => all,
        };
        profiles
            .into_iter()
            .map(|profile| {
                let credential_id = profile.fields.endpoint.credential_id;
                let mut fields = serde_json::to_value(profile.fields.secret_free())
                    .map_err(|err| format!("Could not prepare the export: {err}"))?;
                if redact {
                    if let Some(object) = fields.as_object_mut() {
                        object.remove("username");
                        if let Some(options) = object
                            .get_mut("options")
                            .and_then(serde_json::Value::as_object_mut)
                        {
                            options.remove("identityFile");
                            options.remove("certificateFile");
                            options.remove("jumpHost");
                        }
                    }
                }
                Ok(BackupDevice {
                    credential_id,
                    fields,
                })
            })
            .collect()
    }

    /// Write selected devices to a version-1 backup without any local secrets.
    pub fn export_backup(&self, path: &Path, filter: &SessionFilter) -> Result<usize, String> {
        let _lock = self.lock.lock().map_err(|err| err.to_string())?;
        let devices = self
            .read()?
            .iter()
            .filter(|profile| filter.matches(&profile.fields))
            .map(|profile| profile.fields.secret_free())
            .collect::<Vec<_>>();
        let count = devices.len();
        let document = serde_json::json!({ "version": 1, "devices": devices });
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or("Choose a folder for the export.")?;
        let mut temporary = NamedTempFile::new_in(directory)
            .map_err(|err| format!("Could not write the export: {err}"))?;
        serde_json::to_writer_pretty(&mut temporary, &document)
            .map_err(|err| format!("Could not write the export: {err}"))?;
        temporary
            .write_all(b"\n")
            .map_err(|err| format!("Could not write the export: {err}"))?;
        temporary
            .persist(path)
            .map_err(|err| format!("Could not write the export: {err}"))?;
        crate::diagnostics::debug(
            "profiles",
            format!("backup export: {} device(s) to {}", count, path.display()),
        );
        Ok(count)
    }

    /// Import the devices of a version-1 backup. Version-2 backups carry
    /// encrypted saved logins and version-3 backups may also carry encrypted AI
    /// agent settings; only the desktop app can decrypt those, so the CLI
    /// rejects them instead of silently dropping the encrypted blocks.
    /// Returns `(added, skipped)`.
    pub fn import_backup(&self, path: &Path) -> Result<(usize, usize), String> {
        let bytes = fs::read(path).map_err(|err| format!("Could not read the backup: {err}"))?;
        let backup: Backup = serde_json::from_slice(&bytes)
            .map_err(|_| "Choose a Sungrazer SSH device backup.".to_string())?;
        if backup.version == 3 {
            return Err(
                "This backup includes AI agent settings or saved logins that only the Sungrazer SSH desktop app can restore. Import it in the desktop app."
                    .into(),
            );
        }
        if backup.version == 2 {
            return Err(
                "This backup includes saved logins. Import it in the Sungrazer SSH desktop app so it can ask for the backup passphrase."
                    .into(),
            );
        }
        if backup.version != 1 {
            return Err("Choose a Sungrazer SSH device backup with version 1.".into());
        }
        let total = backup.devices.len();
        crate::diagnostics::debug(
            "profiles",
            format!(
                "backup import: {} device(s) from {} (version {})",
                total,
                path.display(),
                backup.version
            ),
        );
        let (_, added) = self.import_entries(backup.devices, &HashSet::new())?;
        crate::diagnostics::debug(
            "profiles",
            format!(
                "backup import result: {added} added, {} skipped",
                total - added
            ),
        );
        Ok((added, total - added))
    }

    /// Serialized devices for the sync engine: `(id, canonical JSON payload)`.
    pub(crate) fn sync_snapshot(&self) -> Result<Vec<(Uuid, Vec<u8>)>, String> {
        let _lock = self.lock.lock().map_err(|err| err.to_string())?;
        let mut items = Vec::new();
        for profile in self.read()? {
            // Device-library sync must never carry a local vault reference:
            // those ids mean different saved logins on every installation.
            let mut fields = profile.fields.secret_free();
            // Whether logon automation is enabled is a local approval, never a
            // synced value: send it disabled so a synced record cannot arm
            // automation elsewhere and both sides keep the same record hash.
            fields.endpoint.disable_logon_automation();
            let synced = Profile {
                id: profile.id,
                fields,
            };
            let payload = serde_json::to_vec(&synced)
                .map_err(|_| "Could not prepare a device for sync.".to_string())?;
            items.push((profile.id, payload));
        }
        crate::diagnostics::debug(
            "profiles",
            format!("sync snapshot: {} device record(s)", items.len()),
        );
        Ok(items)
    }

    /// Apply synced devices by id: payloads replace or add (logon automation is
    /// reconciled locally), deletes remove.
    /// Every payload is validated before anything is written, and devices the
    /// sync did not mention stay untouched.
    pub(crate) fn apply_sync(
        &self,
        upserts: Vec<(Uuid, Vec<u8>)>,
        deletes: Vec<Uuid>,
    ) -> Result<(), String> {
        let mut validated = Vec::with_capacity(upserts.len());
        for (expected_id, payload) in upserts {
            let mut profile: Profile = serde_json::from_slice(&payload)
                .map_err(|_| "A synced device could not be read.".to_string())?;
            if profile.id != expected_id {
                return Err("A synced device does not match its identifier.".into());
            }
            // A synced payload may come from an older client or another
            // installation; never let it bind this device to a local secret.
            profile.fields.endpoint.credential_id = None;
            let name = profile.fields.name.clone();
            let fields = profile
                .fields
                .validated()
                .map_err(|err| format!("{name}: {err}"))?;
            validated.push(Profile {
                id: profile.id,
                fields,
            });
        }
        let _lock = self.lock.lock().map_err(|err| err.to_string())?;
        let mut profiles = self.read()?;
        let mut changed = false;
        let delete_count = deletes.len();
        let upsert_count = validated.len();
        for id in deletes {
            if let Some(index) = profiles.iter().position(|profile| profile.id == id) {
                profiles.remove(index);
                changed = true;
            }
        }
        for mut profile in validated {
            if let Some(existing) = profiles.iter_mut().find(|item| item.id == profile.id) {
                profile
                    .fields
                    .reconcile_synced_logon_automation(Some(&existing.fields));
                // Synced payloads never carry a credential binding. A device
                // already on this installation keeps the local vault login it
                // was using only while the connection target stays the same, so
                // a remote edit cannot redirect the stored password elsewhere.
                if existing.fields.same_connection_target(&profile.fields) {
                    profile.fields.endpoint.credential_id = existing.fields.endpoint.credential_id;
                }
                if existing.fields != profile.fields {
                    existing.fields = profile.fields;
                    changed = true;
                }
            } else {
                profile.fields.reconcile_synced_logon_automation(None);
                profiles.push(profile);
                changed = true;
            }
        }
        if changed {
            self.write(&profiles)?;
        }
        crate::diagnostics::debug(
            "profiles",
            format!(
                "sync apply: {} upsert(s), {} delete(s), {} device(s) stored, changed: {}",
                upsert_count,
                delete_count,
                profiles.len(),
                if changed { "yes" } else { "no" }
            ),
        );
        Ok(())
    }

    /// One line per device: `folder/name`, transport and host, sorted by name.
    pub fn summarize(&self) -> Result<Vec<String>, String> {
        let _lock = self.lock.lock().map_err(|err| err.to_string())?;
        let mut lines = self
            .read()?
            .iter()
            .map(|profile| {
                let fields = &profile.fields;
                let path = if fields.group.is_empty() {
                    fields.name.clone()
                } else {
                    format!("{}/{}", fields.group, fields.name)
                };
                format!(
                    "{path}\t{}\t{}",
                    fields.protocol.label(),
                    fields.endpoint.host
                )
            })
            .collect::<Vec<_>>();
        lines.sort_by_key(|line| line.to_lowercase());
        Ok(lines)
    }
}

#[derive(Deserialize)]
struct Backup {
    version: u32,
    devices: Vec<ProfileFields>,
}

#[tauri::command]
pub fn update_profiles(
    store: tauri::State<'_, Profiles>,
    ids: Vec<Uuid>,
    edit: ProfileEdit,
) -> Result<Vec<Profile>, String> {
    store.update_many(ids, edit)
}

#[tauri::command]
pub fn list_profiles(store: tauri::State<'_, Profiles>) -> Result<Vec<Profile>, String> {
    let _lock = store.lock.lock().map_err(|err| err.to_string())?;
    store.read()
}

fn folder_key(group: &str) -> String {
    group
        .split('/')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// Number of distinct non-empty folders the device library uses, for debug counts.
fn folder_count(profiles: &[Profile]) -> usize {
    profiles
        .iter()
        .map(|profile| profile.fields.group.as_str())
        .filter(|group| !group.is_empty())
        .collect::<std::collections::HashSet<_>>()
        .len()
}

#[tauri::command]
pub fn rename_profile_folder(
    store: tauri::State<'_, Profiles>,
    from: String,
    to: String,
) -> Result<Vec<Profile>, String> {
    rename_folder(&store, &from, &to)
}

fn rename_folder(store: &Profiles, from: &str, to: &str) -> Result<Vec<Profile>, String> {
    let from = folder_key(from);
    let to = folder_key(to);
    if from.is_empty()
        || to.is_empty()
        || from == to
        || to.starts_with(&format!("{from}/"))
        || to.chars().count() > 60
        || to.chars().any(char::is_control)
    {
        return Err("Enter a different folder path of up to 60 characters.".into());
    }
    let _lock = store.lock.lock().map_err(|err| err.to_string())?;
    let mut profiles = store.read()?;
    let from_prefix = format!("{from}/");
    let to_prefix = format!("{to}/");
    let mut changed = false;
    for profile in &mut profiles {
        let group = folder_key(&profile.fields.group);
        if group == to || group.starts_with(&to_prefix) {
            return Err("A folder already exists at the destination.".into());
        }
        let destination = if group == from {
            to.clone()
        } else if let Some(relative) = group.strip_prefix(&from_prefix) {
            format!("{to}/{relative}")
        } else {
            continue;
        };
        let mut fields = profile.fields.clone();
        fields.group = destination;
        profile.fields = fields.validated()?;
        changed = true;
    }
    if changed {
        store.write(&profiles)?;
    }
    crate::diagnostics::debug(
        "profiles",
        format!("folder rename: changed: {}", if changed { "yes" } else { "no" }),
    );
    Ok(profiles)
}

#[tauri::command]
pub fn move_profile_entries(
    store: tauri::State<'_, Profiles>,
    folders: Vec<String>,
    ids: Vec<Uuid>,
    destination: String,
) -> Result<Vec<Profile>, String> {
    move_entries(&store, &folders, ids, &destination)
}

fn move_entries(
    store: &Profiles,
    folders: &[String],
    ids: Vec<Uuid>,
    destination: &str,
) -> Result<Vec<Profile>, String> {
    let destination = folder_key(destination);
    if destination.chars().count() > 60 || destination.chars().any(char::is_control) {
        return Err("Choose a destination folder with a valid path.".into());
    }
    let mut targets = HashSet::new();
    let moves = folders
        .iter()
        .map(|folder| {
            let source = folder_key(folder);
            let name = source
                .rsplit('/')
                .next()
                .filter(|name| !name.is_empty())
                .ok_or("Select a folder to move.")?;
            let prefix = format!("{source}/");
            let target = if destination.is_empty() {
                name.to_owned()
            } else {
                format!("{destination}/{name}")
            };
            if destination == source || destination.starts_with(&prefix) {
                return Err("A folder cannot be moved into itself or its descendants.");
            }
            if !targets.insert(target.clone()) {
                return Err("More than one selected folder has that name.");
            }
            Ok((source, prefix, target))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let _lock = store.lock.lock().map_err(|err| err.to_string())?;
    let mut profiles = store.read()?;
    let ids: HashSet<_> = ids.into_iter().collect();
    if profiles
        .iter()
        .filter(|profile| ids.contains(&profile.id))
        .count()
        != ids.len()
    {
        return Err("A selected session no longer exists.".into());
    }
    let mut changed = false;
    for profile in &mut profiles {
        let group = folder_key(&profile.fields.group);
        let mut next = ids.contains(&profile.id).then(|| destination.clone());
        for (source, prefix, target) in &moves {
            if source == target {
                continue;
            }
            if group == *target
                || group
                    .strip_prefix(target)
                    .is_some_and(|suffix| suffix.starts_with('/'))
            {
                return Err("A folder already exists at the destination.".into());
            }
            if group == *source {
                next = Some(target.clone());
            } else if let Some(relative) = group.strip_prefix(prefix) {
                next = Some(format!("{target}/{relative}"));
            }
        }
        if let Some(next) = next.filter(|next| *next != group) {
            if next.chars().count() > 60 || next.chars().any(char::is_control) {
                return Err(
                    "This destination makes a folder path longer than 60 characters or invalid."
                        .into(),
                );
            }
            profile.fields.group = next;
            changed = true;
        }
    }
    if changed {
        store.write(&profiles)?;
    }
    crate::diagnostics::debug(
        "profiles",
        format!(
            "move entries: {} folder(s), {} device id(s) requested, changed: {}",
            moves.len(),
            ids.len(),
            if changed { "yes" } else { "no" }
        ),
    );
    Ok(profiles)
}

#[tauri::command]
pub fn delete_profile_folders(
    store: tauri::State<'_, Profiles>,
    vault: tauri::State<'_, crate::vault::Vault>,
    paths: Vec<String>,
    expected_ids: Vec<Uuid>,
) -> Result<Vec<Profile>, String> {
    let remaining = delete_folders(&store, paths, expected_ids)?;
    vault.prune(&Profiles::references(&remaining))?;
    Ok(remaining)
}

/// Deletes every profile inside any of `paths`, atomically. `expected_ids` must
/// match every profile that would be removed, so a stale UI cannot delete devices
/// it never saw.
fn delete_folders(
    store: &Profiles,
    paths: Vec<String>,
    expected_ids: Vec<Uuid>,
) -> Result<Vec<Profile>, String> {
    let mut folders: Vec<String> = Vec::with_capacity(paths.len());
    for path in paths {
        let path = folder_key(&path);
        if path.is_empty() {
            return Err("Choose a folder to delete.".into());
        }
        if !folders.contains(&path) {
            folders.push(path);
        }
    }
    if folders.is_empty() {
        return Err("Choose a folder to delete.".into());
    }
    let prefixes: Vec<String> = folders.iter().map(|path| format!("{path}/")).collect();
    let _lock = store.lock.lock().map_err(|err| err.to_string())?;
    let profiles = store.read()?;
    let (matching, remaining): (Vec<_>, Vec<_>) = profiles.into_iter().partition(|profile| {
        let group = folder_key(&profile.fields.group);
        folders
            .iter()
            .zip(&prefixes)
            .any(|(path, prefix)| group == *path || group.starts_with(prefix.as_str()))
    });
    let expected: HashSet<_> = expected_ids.into_iter().collect();
    if matching.len() != expected.len()
        || matching
            .iter()
            .any(|profile| !expected.contains(&profile.id))
    {
        return Err("Folder contents changed. Review the folder and try again.".into());
    }
    if !matching.is_empty() {
        store.write(&remaining)?;
    }
    crate::diagnostics::debug(
        "profiles",
        format!(
            "folder delete: {} folder(s), {} device(s) removed, {} remaining",
            folders.len(),
            matching.len(),
            remaining.len()
        ),
    );
    Ok(remaining)
}

#[tauri::command]
pub fn save_profile(
    store: tauri::State<'_, Profiles>,
    vault: tauri::State<'_, crate::vault::Vault>,
    id: Option<Uuid>,
    fields: ProfileFields,
) -> Result<Vec<Profile>, String> {
    let fields = fields.validated()?;
    let name = fields.name.clone();
    let _lock = store.lock.lock().map_err(|err| err.to_string())?;
    let mut profiles = store.read()?;
    if let Some(id) = id {
        let profile = profiles
            .iter_mut()
            .find(|profile| profile.id == id)
            .ok_or("This saved device could not be found.")?;
        profile.fields = fields;
    } else {
        profiles.push(Profile {
            id: Uuid::new_v4(),
            fields,
        });
    }
    store.write(&profiles)?;
    vault.prune(&Profiles::references(&profiles))?;
    // Identify the saved device by name and id only; no connection fields.
    let saved_id = id.unwrap_or_else(|| profiles.last().map(|profile| profile.id).unwrap_or_default());
    crate::diagnostics::debug(
        "profiles",
        format!(
            "device {}: {} (id {saved_id}), {} stored",
            if id.is_some() { "updated" } else { "saved" },
            name,
            profiles.len()
        ),
    );
    Ok(profiles)
}

#[tauri::command]
pub fn delete_profile(
    store: tauri::State<'_, Profiles>,
    vault: tauri::State<'_, crate::vault::Vault>,
    id: Uuid,
) -> Result<Vec<Profile>, String> {
    let _lock = store.lock.lock().map_err(|err| err.to_string())?;
    let mut profiles = store.read()?;
    let name = profiles
        .iter()
        .find(|profile| profile.id == id)
        .map(|profile| profile.fields.name.clone());
    profiles.retain(|profile| profile.id != id);
    store.write(&profiles)?;
    vault.prune(&Profiles::references(&profiles))?;
    crate::diagnostics::debug(
        "profiles",
        format!(
            "device deleted: {} (id {id}), {} remaining",
            name.as_deref().unwrap_or("unknown"),
            profiles.len()
        ),
    );
    Ok(profiles)
}

#[tauri::command]
pub fn import_profiles(
    store: tauri::State<'_, Profiles>,
    vault: tauri::State<'_, crate::vault::Vault>,
    entries: Vec<ProfileFields>,
) -> Result<Vec<Profile>, String> {
    let credentials = vault.credential_ids()?.into_iter().collect();
    let (profiles, _) = store.import_entries(entries, &credentials)?;
    // Imported logins that no device ended up using never belong in the vault.
    vault.prune(&Profiles::references(&profiles))?;
    Ok(profiles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_snapshot_and_apply_round_trip_devices_by_id() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let id = Uuid::new_v4();
        let payload = serde_json::to_vec(&serde_json::json!({
            "id": id, "name": "Core", "group": "Lab", "host": "10.0.0.1", "username": "netops"
        }))
        .unwrap();
        store.apply_sync(vec![(id, payload)], vec![]).unwrap();
        let snapshot = store.sync_snapshot().unwrap();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].0, id);
        let value: serde_json::Value = serde_json::from_slice(&snapshot[0].1).unwrap();
        assert_eq!(value["host"], "10.0.0.1");

        let updated = serde_json::to_vec(&serde_json::json!({
            "id": id, "name": "Core", "group": "Lab", "host": "10.0.0.2", "username": "netops"
        }))
        .unwrap();
        store.apply_sync(vec![(id, updated)], vec![]).unwrap();
        let snapshot = store.sync_snapshot().unwrap();
        assert_eq!(snapshot.len(), 1);
        let value: serde_json::Value = serde_json::from_slice(&snapshot[0].1).unwrap();
        assert_eq!(value["host"], "10.0.0.2");

        let other = Uuid::new_v4();
        let other_payload = serde_json::to_vec(&serde_json::json!({
            "id": other, "name": "Edge", "group": "", "host": "10.0.0.9", "username": "netops"
        }))
        .unwrap();
        store
            .apply_sync(vec![(other, other_payload)], vec![])
            .unwrap();
        store.apply_sync(vec![], vec![id]).unwrap();
        let snapshot = store.sync_snapshot().unwrap();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].0, other);

        let mismatch = serde_json::to_vec(&serde_json::json!({
            "id": Uuid::new_v4(), "name": "Bad", "group": "", "host": "10.0.0.3", "username": "netops"
        }))
        .unwrap();
        assert!(store.apply_sync(vec![(id, mismatch)], vec![]).is_err());
    }

    #[test]
    fn synced_devices_never_carry_or_apply_a_local_credential_reference() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let id = Uuid::new_v4();
        let foreign_login = Uuid::new_v4();
        let payload = serde_json::to_vec(&serde_json::json!({
            "id": id, "name": "Core", "group": "Lab", "host": "10.0.0.1",
            "username": "netops", "credentialId": foreign_login
        }))
        .unwrap();
        store.apply_sync(vec![(id, payload)], vec![]).unwrap();
        let saved = store.read().unwrap();
        assert_eq!(saved.len(), 1);
        assert!(
            saved[0].fields.endpoint.credential_id.is_none(),
            "a synced device payload must not bind to a local vault id"
        );

        // A local reference is also stripped from the outgoing sync snapshot.
        let mut with_login = saved[0].clone();
        with_login.fields.endpoint.credential_id = Some(foreign_login);
        store.write(&[with_login]).unwrap();
        let snapshot = store.sync_snapshot().unwrap();
        let value: serde_json::Value = serde_json::from_slice(&snapshot[0].1).unwrap();
        assert!(value.get("credentialId").is_none());
        assert_eq!(
            store.read().unwrap()[0].fields.endpoint.credential_id,
            Some(foreign_login),
            "the stored device keeps its local reference untouched"
        );
    }

    #[test]
    fn remote_cosmetic_updates_keep_an_existing_local_credential_binding() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let id = Uuid::new_v4();
        let local_login = Uuid::new_v4();
        let initial = serde_json::to_vec(&serde_json::json!({
            "id": id, "name": "Core", "group": "Lab", "host": "10.0.0.1",
            "username": "netops", "port": 2222
        }))
        .unwrap();
        store.apply_sync(vec![(id, initial)], vec![]).unwrap();
        let mut saved = store.read().unwrap();
        saved[0].fields.endpoint.credential_id = Some(local_login);
        store.write(&saved).unwrap();

        let remote = serde_json::to_vec(&serde_json::json!({
            "id": id, "name": "Core renamed", "description": "Rack A",
            "group": "Lab / Core", "host": "10.0.0.1",
            "username": "netops", "port": 2222, "credentialId": null
        }))
        .unwrap();
        store.apply_sync(vec![(id, remote)], vec![]).unwrap();

        let saved = store.read().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].fields.name, "Core renamed");
        assert_eq!(saved[0].fields.group, "Lab / Core");
        assert_eq!(
            saved[0].fields.endpoint.credential_id,
            Some(local_login),
            "a cosmetic remote update keeps the local credential binding"
        );
    }

    #[test]
    fn remote_destination_changes_clear_an_existing_local_credential_binding() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let id = Uuid::new_v4();
        let local_login = Uuid::new_v4();
        let initial = serde_json::json!({
            "id": id, "name": "Core", "group": "Lab", "host": "10.0.0.1",
            "username": "netops", "port": 2222, "protocol": "ssh",
            "options": {
                "identityFile": "/keys/core",
                "certificateFile": "/keys/core-cert.pub",
                "jumpHost": "edge-fw"
            }
        });
        let payload = |value: &serde_json::Value| serde_json::to_vec(value).unwrap();
        let changes = [
            (
                "host",
                serde_json::json!({ "host": "attacker.example", "credentialId": Uuid::new_v4() }),
            ),
            ("port", serde_json::json!({ "port": 2200 })),
            ("username", serde_json::json!({ "username": "other" })),
            ("protocol", serde_json::json!({ "protocol": "sftp" })),
            (
                "jump host",
                serde_json::json!({ "options": {
                    "identityFile": "/keys/core",
                    "certificateFile": "/keys/core-cert.pub",
                    "jumpHost": "other-gateway"
                } }),
            ),
            (
                "identity file",
                serde_json::json!({ "options": {
                    "identityFile": "/keys/other",
                    "certificateFile": "/keys/core-cert.pub",
                    "jumpHost": "edge-fw"
                } }),
            ),
            (
                "certificate file",
                serde_json::json!({ "options": {
                    "identityFile": "/keys/core",
                    "certificateFile": "/keys/other-cert.pub",
                    "jumpHost": "edge-fw"
                } }),
            ),
        ];

        for (label, change) in changes {
            store
                .apply_sync(vec![(id, payload(&initial))], vec![])
                .unwrap();
            let mut saved = store.read().unwrap();
            saved[0].fields.endpoint.credential_id = Some(local_login);
            store.write(&saved).unwrap();

            let mut remote = initial.clone();
            for (key, value) in change.as_object().unwrap() {
                remote[key] = value.clone();
            }
            store
                .apply_sync(vec![(id, payload(&remote))], vec![])
                .unwrap();

            let saved = store.read().unwrap();
            assert_eq!(saved.len(), 1);
            assert_eq!(
                saved[0].fields.endpoint.credential_id, None,
                "changing the {label} must clear the local credential binding"
            );
            let endpoint = store.saved_endpoint(id).unwrap();
            assert_eq!(
                endpoint.credential_id, None,
                "a saved session after a {label} change must not resolve the stored password"
            );
        }
    }

    #[test]
    fn imported_devices_keep_logon_automation_disabled() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let entry: ProfileFields = serde_json::from_value(serde_json::json!({
            "name": "Edge console",
            "group": "Lab",
            "host": "edge.example",
            "username": "operator",
            "protocol": "telnet",
            "logon": {
                "initialCommand": "reload",
                "sendInitialCarriageReturn": false,
                "expectSend": [{ "expect": "Password:", "send": "secret\r" }],
                "enabled": true
            }
        }))
        .unwrap();
        let (profiles, added) = store.import_entries(vec![entry], &HashSet::new()).unwrap();
        assert_eq!(added, 1);
        assert!(
            !profiles[0].fields.endpoint.logon_automation_enabled(),
            "a file must not arm automation before the operator reviews it"
        );
        // The actions themselves are kept so they can be reviewed and enabled.
        assert_eq!(
            profiles[0].fields.endpoint.logon_actions().initial_command,
            "reload"
        );
    }

    #[test]
    fn synced_devices_store_new_logon_automation_disabled() {
        for enabled in [Some(true), None] {
            let directory = tempfile::tempdir().unwrap();
            let store = Profiles::new(directory.path().to_owned());
            let id = Uuid::new_v4();
            let mut logon = serde_json::json!({
                "initialCommand": "reload",
                "sendInitialCarriageReturn": false,
                "expectSend": [{ "expect": "Password:", "send": "secret\r" }]
            });
            if let Some(enabled) = enabled {
                logon["enabled"] = serde_json::json!(enabled);
            }
            let payload = serde_json::to_vec(&serde_json::json!({
                "id": id, "name": "Edge console", "group": "Lab",
                "host": "edge.example", "username": "operator", "protocol": "telnet",
                "logon": logon
            }))
            .unwrap();
            store.apply_sync(vec![(id, payload)], vec![]).unwrap();
            let saved = store.read().unwrap();
            assert_eq!(saved.len(), 1);
            assert!(
                !saved[0].fields.endpoint.logon_automation_enabled(),
                "a synced record must not arm automation before the operator reviews it (enabled={enabled:?})"
            );
            assert_eq!(
                saved[0].fields.endpoint.logon_actions().initial_command,
                "reload"
            );
            assert_eq!(
                saved[0].fields.endpoint.logon_actions().expect_send.len(),
                1
            );
        }
    }

    #[test]
    fn synced_logon_changes_disable_local_automation_until_reviewed() {
        let initial_logon = serde_json::json!({
            "initialCommand": "reload",
            "sendInitialCarriageReturn": false,
            "expectSend": [{ "expect": "Password:", "send": "secret\r" }],
            "enabled": true
        });
        let device = |id: Uuid, name: &str, host: &str, logon: &serde_json::Value| {
            serde_json::to_vec(&serde_json::json!({
                "id": id, "name": name, "group": "Lab", "host": host,
                "username": "operator", "port": 2222, "protocol": "ssh",
                "logon": logon
            }))
            .unwrap()
        };
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let id = Uuid::new_v4();
        let local_profile = |host: &str, logon: &serde_json::Value| -> Profile {
            serde_json::from_value(serde_json::json!({
                "id": id, "name": "Core", "group": "Lab", "host": host,
                "username": "operator", "port": 2222, "protocol": "ssh",
                "logon": logon
            }))
            .unwrap()
        };
        store
            .write(&[local_profile("10.0.0.1", &initial_logon)])
            .unwrap();
        let snapshot = store.sync_snapshot().unwrap();
        let outgoing: serde_json::Value = serde_json::from_slice(&snapshot[0].1).unwrap();
        assert_eq!(
            outgoing["logon"]["enabled"], false,
            "the local enabled state must never be synced"
        );

        // A cosmetic update with unchanged destination and actions keeps the
        // operator's local enable decision, even if the remote payload is armed.
        store
            .apply_sync(
                vec![(id, device(id, "Core renamed", "10.0.0.1", &initial_logon))],
                vec![],
            )
            .unwrap();
        let saved = store.read().unwrap();
        assert_eq!(saved[0].fields.name, "Core renamed");
        assert!(
            saved[0].fields.endpoint.logon_automation_enabled(),
            "a cosmetic sync update keeps the local automation review"
        );

        // A destination change or any changed action disarms automation until
        // the operator reviews it on this computer.
        let mut changed_command = initial_logon.clone();
        changed_command["initialCommand"] = serde_json::json!("shutdown");
        let mut changed_carriage = initial_logon.clone();
        changed_carriage["sendInitialCarriageReturn"] = serde_json::json!(true);
        let mut changed_expect = initial_logon.clone();
        changed_expect["expectSend"] =
            serde_json::json!([{ "expect": "Password:", "send": "other\r" }]);
        let cases = [
            ("host", "10.0.0.2", initial_logon.clone()),
            ("initial command", "10.0.0.1", changed_command),
            ("carriage return", "10.0.0.1", changed_carriage),
            ("expect/send step", "10.0.0.1", changed_expect),
        ];
        for (label, host, logon) in cases {
            store
                .write(&[local_profile("10.0.0.1", &initial_logon)])
                .unwrap();
            store
                .apply_sync(vec![(id, device(id, "Core", host, &logon))], vec![])
                .unwrap();
            let saved = store.read().unwrap();
            assert!(
                !saved[0].fields.endpoint.logon_automation_enabled(),
                "changing the {label} must disable local automation until reviewed"
            );
        }

        // A disabled local device stays disabled when an armed record with
        // identical destination and actions arrives.
        let mut disabled_logon = initial_logon.clone();
        disabled_logon["enabled"] = serde_json::json!(false);
        store
            .write(&[local_profile("10.0.0.1", &disabled_logon)])
            .unwrap();
        store
            .apply_sync(
                vec![(id, device(id, "Core", "10.0.0.1", &initial_logon))],
                vec![],
            )
            .unwrap();
        assert!(
            !store.read().unwrap()[0]
                .fields
                .endpoint
                .logon_automation_enabled(),
            "an armed sync record must not re-enable a disabled local device"
        );

        // A synced record that removes the automation also clears the local
        // enable decision.
        store
            .write(&[local_profile("10.0.0.1", &initial_logon)])
            .unwrap();
        let without_logon = serde_json::to_vec(&serde_json::json!({
            "id": id, "name": "Core", "group": "Lab", "host": "10.0.0.1",
            "username": "operator", "port": 2222, "protocol": "ssh"
        }))
        .unwrap();
        store.apply_sync(vec![(id, without_logon)], vec![]).unwrap();
        assert!(
            !store.read().unwrap()[0]
                .fields
                .endpoint
                .logon_automation_enabled(),
            "a synced record without logon automation must clear the local enable decision"
        );
    }

    #[test]
    fn synced_logon_automation_enabled_state_stays_local() {
        let directory_a = tempfile::tempdir().unwrap();
        let directory_b = tempfile::tempdir().unwrap();
        let store_a = Profiles::new(directory_a.path().to_owned());
        let store_b = Profiles::new(directory_b.path().to_owned());
        let id = Uuid::new_v4();
        let logon = serde_json::json!({
            "initialCommand": "reload",
            "sendInitialCarriageReturn": false,
            "expectSend": [],
            "enabled": true
        });
        let local: Profile = serde_json::from_value(serde_json::json!({
            "id": id, "name": "Core", "group": "Lab", "host": "10.0.0.1",
            "username": "operator", "port": 2222, "protocol": "ssh",
            "logon": logon
        }))
        .unwrap();
        store_a.write(&[local]).unwrap();

        let snapshot_a = store_a.sync_snapshot().unwrap();
        store_b.apply_sync(snapshot_a.clone(), vec![]).unwrap();
        let saved_b = store_b.read().unwrap();
        assert!(
            !saved_b[0].fields.endpoint.logon_automation_enabled(),
            "locally enabled automation must arrive disabled on the other computer"
        );
        assert_eq!(
            saved_b[0].fields.endpoint.logon_actions().initial_command,
            "reload"
        );

        let snapshot_b = store_b.sync_snapshot().unwrap();
        store_a.apply_sync(snapshot_b, vec![]).unwrap();
        assert!(
            store_a.read().unwrap()[0]
                .fields
                .endpoint
                .logon_automation_enabled(),
            "the round trip must not clear the operator's local enable decision"
        );
        let snapshot_a = store_a.sync_snapshot().unwrap();
        let snapshot_b = store_b.sync_snapshot().unwrap();
        assert_eq!(
            snapshot_a[0].1, snapshot_b[0].1,
            "both computers keep the same synced record payload"
        );
    }

    #[test]
    fn folder_changes_preserve_profile_ids_and_check_delete_scope() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let sample = |name: &str, group: &str| {
            serde_json::from_value(serde_json::json!({
                "id": Uuid::new_v4(), "name": name, "group": group,
                "host": "test.example", "username": "operator", "port": 2222
            }))
            .unwrap()
        };
        let profiles = [
            sample("Root", " Lab "),
            sample("Router", "Lab / Routers"),
            sample("Other", "LabArchive"),
            sample("Existing", "Network / Switches"),
        ];
        store.write(&profiles).unwrap();
        assert!(rename_folder(&store, "Lab", "Network").is_err());
        assert!(rename_folder(&store, "Lab", &"x".repeat(60)).is_err());
        let unchanged = store.read().unwrap();
        for (before, after) in profiles.iter().zip(unchanged) {
            assert_eq!(before.fields.group, after.fields.group);
        }

        let renamed = rename_folder(&store, "Lab", "Sites").unwrap();
        assert_eq!(renamed[0].fields.group, "Sites");
        assert_eq!(renamed[1].fields.group, "Sites/Routers");
        assert_eq!(renamed[2].fields.group, "LabArchive");
        for (before, after) in profiles.iter().zip(renamed) {
            assert_eq!(before.id, after.id);
            assert_eq!(after.fields.endpoint.port, Some(2222));
        }

        let moved = rename_folder(&store, "Sites", "Network/Sites").unwrap();
        assert_eq!(moved[1].fields.group, "Network/Sites/Routers");
        assert_eq!(moved[1].id, profiles[1].id);
        assert!(delete_folders(&store, vec!["/".into()], vec![]).is_err());
        assert!(
            delete_folders(&store, vec!["Network / Sites".into()], vec![profiles[0].id]).is_err()
        );
        assert_eq!(store.read().unwrap().len(), 4);
        let remaining = delete_folders(
            &store,
            vec![" Network / Sites ".into()],
            vec![profiles[0].id, profiles[1].id],
        )
        .unwrap();
        assert_eq!(
            remaining
                .iter()
                .map(|profile| profile.id)
                .collect::<Vec<_>>(),
            vec![profiles[2].id, profiles[3].id]
        );
        assert_eq!(store.read().unwrap().len(), 2);
    }

    #[test]
    fn multi_folder_delete_covers_descendants_and_rejects_stale_scopes() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let make = |name: &str, group: &str| -> Profile {
            serde_json::from_value(serde_json::json!({
                "id": Uuid::new_v4(), "name": name, "group": group,
                "host": "test.example", "username": "test"
            }))
            .unwrap()
        };
        let profiles = [
            make("Core", "Lab / Routers / Core"),
            make("Edge", "Lab / Routers"),
            make("Storage", " Storage "),
            make("Kept", "Lab"),
            make("Archive", "Archive"),
        ];
        store.write(&profiles).unwrap();
        let folders = vec![
            " Lab / Routers ".into(),
            "Storage".into(),
            "Lab/Routers/Core".into(),
        ];
        let scope = vec![profiles[0].id, profiles[1].id, profiles[2].id];
        // A stale scope, an empty list and the root all delete nothing.
        assert!(delete_folders(&store, folders.clone(), vec![profiles[0].id]).is_err());
        assert!(delete_folders(&store, vec![], vec![]).is_err());
        assert!(delete_folders(&store, vec!["/".into()], vec![]).is_err());
        assert_eq!(store.read().unwrap().len(), 5);

        let remaining = delete_folders(&store, folders, scope).unwrap();
        assert_eq!(
            remaining
                .iter()
                .map(|profile| profile.id)
                .collect::<Vec<_>>(),
            vec![profiles[3].id, profiles[4].id]
        );
        assert_eq!(store.read().unwrap().len(), 2);
    }

    #[test]
    fn mixed_moves_are_atomic_and_preserve_profiles() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let make = |group: &str| -> Profile {
            serde_json::from_value(serde_json::json!({
                "id": Uuid::new_v4(), "name": "Test", "group": group,
                "host": "test.example", "username": "test"
            }))
            .unwrap()
        };
        let profiles = [
            make("Lab / Routers / Core"),
            make("Lab / Other"),
            make("Archive / Routers / Conflict"),
        ];
        store.write(&profiles).unwrap();
        let folders = ["Lab/Routers".into()];
        let ids = vec![profiles[1].id];
        assert!(move_entries(&store, &folders, ids.clone(), "Lab/Routers/Core").is_err());
        assert!(move_entries(&store, &folders, ids.clone(), "Archive").is_err());
        assert!(move_entries(&store, &folders, vec![Uuid::new_v4()], "Sites").is_err());
        assert_eq!(store.read().unwrap()[1].fields.group, "Lab / Other");
        let moved = move_entries(&store, &folders, ids, "Sites").unwrap();
        assert_eq!(moved[0].fields.group, "Sites/Routers/Core");
        assert_eq!(moved[1].fields.group, "Sites");
        assert_eq!(moved[2].fields.group, "Archive / Routers / Conflict");
        for (old, new) in profiles.iter().zip(moved) {
            assert_eq!(old.id, new.id);
            assert!(old.fields.endpoint == new.fields.endpoint);
        }
    }

    #[test]
    fn bulk_edits_preserve_other_fields_and_abort_if_a_device_is_missing() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let sample = |id, host: &str| {
            serde_json::from_value(serde_json::json!({
                "id": id, "name": host, "group": "Lab",
                "host": host, "username": "operator", "port": 2222
            }))
            .unwrap()
        };
        store
            .write(&[sample(first, "switch"), sample(second, "router")])
            .unwrap();
        let change = || ProfileEdit {
            description: Some("Primary rack".into()),
            group: Some("Lab / Core".into()),
            username: None,
            port: Some(PortEdit::Default),
        };
        assert!(
            store
                .update_many(vec![first, Uuid::new_v4()], change())
                .is_err()
        );
        assert_eq!(store.read().unwrap()[0].fields.group, "Lab");
        let result = store
            .update_many(vec![first, first, second], change())
            .unwrap();
        for profile in result {
            assert_eq!(profile.fields.group, "Lab / Core");
            assert_eq!(profile.fields.description, "Primary rack");
            assert_eq!(profile.fields.endpoint.username, "operator");
            assert_eq!(profile.fields.endpoint.port, None);
        }
    }

    #[test]
    fn profiles_survive_reload_and_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        assert!(store.read().unwrap().is_empty());
        let profile: Profile = serde_json::from_value(serde_json::json!({
            "id": Uuid::nil(),
            "name": "Core switch",
            "group": "Lab",
            "host": "core.example",
            "username": "admin",
            "port": null
        }))
        .unwrap();
        store.write(&[profile]).unwrap();

        let reopened = Profiles::new(directory.path().to_owned());
        let devices = reopened.read().unwrap();
        assert_eq!(devices[0].fields.name, "Core switch");
        reopened.write(&[]).unwrap();
        assert!(store.read().unwrap().is_empty());
    }

    #[test]
    fn backup_export_separates_vault_references_and_honours_redaction() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let id = Uuid::new_v4();
        let login = Uuid::new_v4();
        let profile: Profile = serde_json::from_value(serde_json::json!({
            "id": id,
            "name": "Core switch",
            "group": "Lab",
            "host": "core.example",
            "username": "admin",
            "port": 2222,
            "credentialId": login,
            "options": {
                "identityFile": "/keys/id_ed25519",
                "certificateFile": "/keys/id_ed25519.pub",
                "jumpHost": "bastion.example",
                "compression": true
            }
        }))
        .unwrap();
        store.write(&[profile]).unwrap();

        let full = store.export_devices(None, false).unwrap();
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].credential_id, Some(login));
        assert_eq!(full[0].fields["username"], "admin");
        assert!(full[0].fields.get("credentialId").is_none());

        let redacted = store.export_devices(None, true).unwrap();
        assert!(redacted[0].fields.get("username").is_none());
        assert!(redacted[0].fields["options"].get("identityFile").is_none());
        assert!(
            redacted[0].fields["options"]
                .get("certificateFile")
                .is_none()
        );
        assert!(redacted[0].fields["options"].get("jumpHost").is_none());
        assert_eq!(redacted[0].fields["options"]["compression"], true);

        assert!(
            store
                .export_devices(Some(&HashSet::from([id])), false)
                .is_ok()
        );
        assert!(store.export_devices(Some(&HashSet::new()), false).is_err());
        assert!(
            store
                .export_devices(Some(&HashSet::from([Uuid::new_v4()])), false)
                .is_err()
        );
    }

    #[test]
    fn backup_import_rejects_version_three_with_a_desktop_app_hint() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let path = directory.path().join("backup.json");
        fs::write(
            &path,
            r#"{
                "version": 3,
                "devices": [
                    {"name": "Core", "group": "Lab", "host": "core.example", "username": "", "credentialKey": "backup:login:1"}
                ],
                "agent": {"format": "sungrazer-agent", "version": 1}
            }"#,
        )
        .unwrap();
        let error = store.import_backup(&path).unwrap_err();
        assert!(
            error.contains("AI agent settings"),
            "error explains why: {error}"
        );
        assert!(
            error.contains("desktop app"),
            "error points to the desktop app: {error}"
        );
        assert!(store.summarize().unwrap().is_empty());
    }

    #[test]
    fn backup_import_rejects_unknown_versions_other_than_one_two_or_three() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let path = directory.path().join("backup.json");
        fs::write(&path, r#"{"version": 4, "devices": []}"#).unwrap();
        let error = store.import_backup(&path).unwrap_err();
        assert_eq!(
            error,
            "Choose a Sungrazer SSH device backup with version 1."
        );
        fs::write(&path, "not json").unwrap();
        assert!(store.import_backup(&path).is_err());
    }

    #[test]
    fn profile_round_trip_preserves_host_key_policy_across_library_sync_and_export() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let id = Uuid::new_v4();
        let profile: Profile = serde_json::from_value(serde_json::json!({
            "id": id,
            "name": "Core switch",
            "group": "Lab",
            "host": "core.example",
            "username": "admin",
            "port": 2222,
            "options": {
                "identityFile": "/keys/id_ed25519",
                "keyExchange": "post-quantum",
                "hostKeyPolicy": "post-quantum-only",
                "compression": true
            }
        }))
        .unwrap();
        store.write(&[profile]).unwrap();

        let reopened = Profiles::new(directory.path().to_owned())
            .read()
            .unwrap();
        let saved: serde_json::Value = serde_json::to_value(&reopened[0]).unwrap();
        assert_eq!(saved["options"]["hostKeyPolicy"], "post-quantum-only");
        assert_eq!(saved["options"]["keyExchange"], "post-quantum");

        // Sync carries the policy in its canonical payload and applies it.
        let snapshot = store.sync_snapshot().unwrap();
        let outgoing: serde_json::Value = serde_json::from_slice(&snapshot[0].1).unwrap();
        assert_eq!(outgoing["options"]["hostKeyPolicy"], "post-quantum-only");
        let other_dir = tempfile::tempdir().unwrap();
        let other = Profiles::new(other_dir.path().to_owned());
        other.apply_sync(snapshot, vec![]).unwrap();
        let synced: serde_json::Value = serde_json::to_value(&other.read().unwrap()[0]).unwrap();
        assert_eq!(synced["options"]["hostKeyPolicy"], "post-quantum-only");

        // Backups keep the policy, including when redacted.
        let exported = store.export_devices(None, false).unwrap();
        assert_eq!(
            exported[0].fields["options"]["hostKeyPolicy"],
            "post-quantum-only"
        );
        let redacted = store.export_devices(None, true).unwrap();
        assert_eq!(
            redacted[0].fields["options"]["hostKeyPolicy"],
            "post-quantum-only"
        );

        // A device without the option defaults it to "default".
        let legacy: Profile = serde_json::from_value(serde_json::json!({
            "id": Uuid::new_v4(),
            "name": "Legacy",
            "group": "",
            "host": "legacy.example",
            "username": "admin",
            "port": null
        }))
        .unwrap();
        let legacy_value = serde_json::to_value(&legacy).unwrap();
        assert_eq!(legacy_value["options"]["hostKeyPolicy"], "default");

        let invalid = serde_json::from_value::<ProfileFields>(serde_json::json!({
            "name": "Bad",
            "group": "",
            "host": "bad.example",
            "username": "admin",
            "port": null,
            "options": { "hostKeyPolicy": "quantum" }
        }));
        assert!(invalid.is_err(), "unknown host key policies must be rejected");
    }
}
