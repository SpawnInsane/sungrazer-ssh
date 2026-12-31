//! Local store and sync records for workspace settings.
//!
//! Every workspace setting is stored as its raw local JSON text under a fixed
//! logical key. The key maps to a deterministic UUID v5 record id so workspace
//! settings travel through the same encrypted sync document as device library
//! entries and saved logins.

use crate::sync_model::{LocalRecord, RecordKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tempfile::NamedTempFile;
use uuid::Uuid;

pub const WORKSPACE_FILE: &str = "workspace-sync.json";
const STORE_VERSION: u32 = 1;
/// Maximum raw JSON size for one workspace value. The record envelope and
/// authenticated encryption overhead still have to fit the per-record
/// ciphertext limit and the 1 MiB document limit.
pub const MAX_WORKSPACE_VALUE_BYTES: usize = 384 * 1024;

/// Fixed logical workspace setting keys. The order is also the deterministic
/// order used when enumerating records.
pub const WORKSPACE_KEYS: [&str; 17] = [
    "terminal",
    "snapshots",
    "notes",
    "connection-defaults",
    "device-library",
    "sidebar",
    "app-theme",
    "app-accent",
    "ui-appearance",
    "keywords",
    "updates",
    "shortcuts",
    "custom-schemes",
    "commands",
    "command-dock",
    "button-bar",
    "command-history",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSnapshot {
    pub managed: Vec<String>,
    pub values: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceValueChange {
    pub key: String,
    pub value: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedWorkspace {
    version: u32,
    managed: BTreeSet<String>,
    values: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
struct WorkspaceState {
    managed: BTreeSet<String>,
    values: BTreeMap<String, String>,
}

pub struct WorkspaceStore {
    path: PathBuf,
    state: Mutex<Result<WorkspaceState, String>>,
}

impl WorkspaceStore {
    pub fn new(base: &Path) -> Self {
        let path = base.join(WORKSPACE_FILE);
        let loaded = load_state(&path);
        Self {
            path,
            state: Mutex::new(loaded),
        }
    }

    /// Seed unmanaged keys from existing local storage exactly once. Keys the
    /// store already manages (including tombstones) are never re-seeded.
    pub fn bootstrap(&self, local: BTreeMap<String, String>) -> Result<WorkspaceSnapshot, String> {
        let mut guard = self.lock()?;
        let mut state = guard.as_ref().map_err(|error| error.clone())?.clone();
        let mut changed = false;
        let mut seeded: Vec<&str> = Vec::new();
        for key in WORKSPACE_KEYS {
            if state.managed.contains(key) {
                continue;
            }
            if let Some(value) = local.get(key) {
                if validate_value(value).is_ok() {
                    state.managed.insert(key.to_string());
                    state.values.insert(key.to_string(), value.clone());
                    seeded.push(key);
                    changed = true;
                }
            }
        }
        if changed {
            persist(&self.path, &state)?;
            *guard = Ok(state.clone());
        }
        crate::diagnostics::debug(
            "sync",
            format!(
                "workspace bootstrap: {} local keys supplied, seeded {} ({}), {} managed keys, {} values",
                local.len(),
                seeded.len(),
                if seeded.is_empty() {
                    "none".to_string()
                } else {
                    seeded.join(", ")
                },
                state.managed.len(),
                state.values.len()
            ),
        );
        Ok(snapshot_of(&state))
    }

    /// Apply explicit local edits. `None` records a deletion tombstone so the
    /// deleted key is not re-seeded from local storage or resurrected by sync.
    pub fn update(&self, changes: Vec<WorkspaceValueChange>) -> Result<(), String> {
        for change in &changes {
            if !is_known_key(&change.key) {
                return Err(format!("Unknown workspace setting key: {}.", change.key));
            }
            if let Some(value) = &change.value {
                validate_value(value).map_err(|error| {
                    format!(
                        "The workspace setting \"{}\" is invalid: {error}",
                        change.key
                    )
                })?;
            }
        }
        let mut guard = self.lock()?;
        guard.as_ref().map_err(|error| error.clone())?;
        if changes.is_empty() {
            return Ok(());
        }
        // Key names and value sizes only; workspace values may hold local data.
        crate::diagnostics::debug(
            "sync",
            format!(
                "workspace update: {}",
                changes
                    .iter()
                    .map(|change| match &change.value {
                        Some(value) => format!("{} set ({} bytes)", change.key, value.len()),
                        None => format!("{} deleted", change.key),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        let mut state = guard.as_ref().map_err(|error| error.clone())?.clone();
        for change in changes {
            match change.value {
                Some(value) => {
                    state.managed.insert(change.key.clone());
                    state.values.insert(change.key, value);
                }
                None => {
                    state.values.remove(&change.key);
                    state.managed.insert(change.key);
                }
            }
        }
        persist(&self.path, &state)?;
        *guard = Ok(state);
        Ok(())
    }

    /// All managed keys and the current value of every non-deleted key.
    pub fn snapshot(&self) -> Result<WorkspaceSnapshot, String> {
        let guard = self.lock()?;
        let state = guard.as_ref().map_err(|error| error.clone())?;
        crate::diagnostics::debug(
            "sync",
            format!(
                "workspace snapshot: {} managed keys, {} values",
                state.managed.len(),
                state.values.len()
            ),
        );
        Ok(snapshot_of(state))
    }

    /// The workspace values as sync records. Tombstoned keys have no local
    /// record; reconciliation turns them into tombstones remotely.
    pub fn sync_records(&self) -> Result<Vec<LocalRecord>, String> {
        let guard = self.lock()?;
        let state = guard.as_ref().map_err(|error| error.clone())?;
        let mut records = Vec::new();
        for key in WORKSPACE_KEYS {
            if let Some(value) = state.values.get(key) {
                let id = workspace_uuid(key).to_string();
                records.push(LocalRecord::new(
                    RecordKind::Workspace,
                    &id,
                    value.as_bytes().to_vec(),
                ));
            }
        }
        crate::diagnostics::debug(
            "sync",
            format!(
                "workspace sync records: {} records, {} bytes of values",
                records.len(),
                records
                    .iter()
                    .map(|record| record.payload.len())
                    .sum::<usize>()
            ),
        );
        Ok(records)
    }

    /// Apply decrypted remote workspace changes. All identifiers and payloads
    /// are validated before anything is persisted.
    pub fn apply_sync(
        &self,
        upserts: Vec<(Uuid, Vec<u8>)>,
        deletes: Vec<Uuid>,
    ) -> Result<(), String> {
        let mut parsed_upserts = Vec::with_capacity(upserts.len());
        for (id, payload) in upserts {
            let key = key_for_uuid(&id).ok_or_else(|| {
                "A synced workspace setting has an unknown identifier.".to_string()
            })?;
            let text = String::from_utf8(payload)
                .map_err(|_| "A synced workspace setting is not valid UTF-8.".to_string())?;
            validate_value(&text)
                .map_err(|error| format!("A synced workspace setting is invalid: {error}"))?;
            parsed_upserts.push((key, text));
        }
        let mut parsed_deletes = Vec::with_capacity(deletes.len());
        for id in deletes {
            let key = key_for_uuid(&id).ok_or_else(|| {
                "A synced workspace setting has an unknown identifier.".to_string()
            })?;
            parsed_deletes.push(key);
        }
        let mut guard = self.lock()?;
        guard.as_ref().map_err(|error| error.clone())?;
        if parsed_upserts.is_empty() && parsed_deletes.is_empty() {
            return Ok(());
        }
        // Key names only; the values are decrypted remote settings.
        crate::diagnostics::debug(
            "sync",
            format!(
                "workspace apply: {} upserts ({}), {} deletes ({}), {} bytes of upsert values",
                parsed_upserts.len(),
                parsed_upserts
                    .iter()
                    .map(|(key, _)| *key)
                    .collect::<Vec<_>>()
                    .join(", "),
                parsed_deletes.len(),
                parsed_deletes.join(", "),
                parsed_upserts
                    .iter()
                    .map(|(_, value)| value.len())
                    .sum::<usize>()
            ),
        );
        let mut state = guard.as_ref().map_err(|error| error.clone())?.clone();
        for (key, value) in parsed_upserts {
            state.managed.insert(key.to_string());
            state.values.insert(key.to_string(), value);
        }
        for key in parsed_deletes {
            state.values.remove(key);
            state.managed.insert(key.to_string());
        }
        persist(&self.path, &state)?;
        *guard = Ok(state);
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Result<WorkspaceState, String>>, String> {
        self.state
            .lock()
            .map_err(|_| "Could not lock the workspace settings store.".to_string())
    }
}

/// The deterministic UUID v5 for a logical workspace key under UUID
/// NAMESPACE_OID.
pub fn workspace_uuid(key: &str) -> Uuid {
    uuid_v5_oid(&format!("sungrazer-ssh-workspace:{key}"))
}

pub fn key_for_uuid(id: &Uuid) -> Option<&'static str> {
    WORKSPACE_KEYS
        .iter()
        .copied()
        .find(|key| workspace_uuid(key) == *id)
}

fn is_known_key(key: &str) -> bool {
    WORKSPACE_KEYS.contains(&key)
}

fn snapshot_of(state: &WorkspaceState) -> WorkspaceSnapshot {
    WorkspaceSnapshot {
        managed: state.managed.iter().cloned().collect(),
        values: state.values.clone(),
    }
}

/// Stored values are raw local JSON text, so they must be valid JSON and stay
/// within the record size limit.
fn validate_value(value: &str) -> Result<(), String> {
    if value.len() > MAX_WORKSPACE_VALUE_BYTES {
        return Err("The workspace setting is too large to sync.".into());
    }
    serde_json::from_str::<serde_json::Value>(value)
        .map(|_| ())
        .map_err(|_| "The workspace setting is not valid JSON.".to_string())
}

fn load_state(path: &Path) -> Result<WorkspaceState, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::diagnostics::debug(
                "sync",
                "workspace store missing; starting with an empty workspace store",
            );
            return Ok(WorkspaceState::default());
        }
        Err(_) => return Err("The workspace sync store could not be read.".into()),
    };
    let persisted: PersistedWorkspace = serde_json::from_slice(&bytes)
        .map_err(|_| "The workspace sync store is damaged.".to_string())?;
    if persisted.version != STORE_VERSION {
        return Err("The workspace sync store uses an unsupported version.".into());
    }
    for key in persisted.managed.iter().chain(persisted.values.keys()) {
        if !is_known_key(key) {
            return Err("The workspace sync store contains an unknown setting.".into());
        }
    }
    for (key, value) in &persisted.values {
        if !persisted.managed.contains(key) {
            return Err("The workspace sync store is inconsistent.".into());
        }
        validate_value(value)
            .map_err(|error| format!("The workspace sync store is damaged: {error}"))?;
    }
    Ok(WorkspaceState {
        managed: persisted.managed,
        values: persisted.values,
    })
}

fn persist(path: &Path, state: &WorkspaceState) -> Result<(), String> {
    let directory = path
        .parent()
        .ok_or_else(|| "The workspace sync folder is unavailable.".to_string())?;
    fs::create_dir_all(directory)
        .map_err(|_| "Could not create the workspace sync folder.".to_string())?;
    let persisted = PersistedWorkspace {
        version: STORE_VERSION,
        managed: state.managed.clone(),
        values: state.values.clone(),
    };
    let mut temporary = NamedTempFile::new_in(directory)
        .map_err(|_| "Could not write the workspace settings.".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "Could not write the workspace settings.".to_string())?;
    }
    serde_json::to_writer_pretty(&mut temporary, &persisted)
        .map_err(|_| "Could not encode the workspace settings.".to_string())?;
    temporary
        .write_all(b"\n")
        .and_then(|_| temporary.as_file().sync_all())
        .map_err(|_| "Could not write the workspace settings.".to_string())?;
    temporary
        .persist(path)
        .map_err(|_| "Could not write the workspace settings.".to_string())?;
    // Size and key counts only; the stored values are local JSON text.
    crate::diagnostics::debug(
        "sync",
        format!(
            "workspace store saved: {} bytes, {} managed keys, {} values, keys [{}]",
            fs::metadata(path).map(|meta| meta.len()).unwrap_or(0),
            state.managed.len(),
            state.values.len(),
            state.values.keys().cloned().collect::<Vec<_>>().join(", ")
        ),
    );
    Ok(())
}

// --- Minimal UUID v5 (RFC 4122) support -------------------------------------
// The pinned uuid dependency only enables v4/serde, so the deterministic v5
// derivation is implemented locally rather than widening the dependency set.

pub(crate) fn uuid_v5_oid(name: &str) -> Uuid {
    let namespace = Uuid::NAMESPACE_OID;
    let mut input = Vec::with_capacity(16 + name.len());
    input.extend_from_slice(namespace.as_bytes());
    input.extend_from_slice(name.as_bytes());
    let mut bytes = sha1(&input);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes[..16]);
    Uuid::from_bytes(id)
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut hash: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_length = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_length.to_be_bytes());
    for chunk in message.chunks_exact(64) {
        let mut words = [0u32; 80];
        for (index, word) in chunk.chunks_exact(4).enumerate() {
            words[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (hash[0], hash[1], hash[2], hash[3], hash[4]);
        for (index, word) in words.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        hash[0] = hash[0].wrapping_add(a);
        hash[1] = hash[1].wrapping_add(b);
        hash[2] = hash[2].wrapping_add(c);
        hash[3] = hash[3].wrapping_add(d);
        hash[4] = hash[4].wrapping_add(e);
    }
    let mut output = [0u8; 20];
    for (index, word) in hash.iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_KEYS: [(&str, &str); 17] = [
        ("terminal", "151ca1fe-e787-5591-850b-5503be022938"),
        ("snapshots", "b1a9879a-cde7-5915-bede-36db486389b8"),
        ("notes", "b1d2f5d9-6112-5e62-a35f-fef9a85e7604"),
        (
            "connection-defaults",
            "71f48c9d-41f4-5403-9006-1e465397fdb8",
        ),
        ("device-library", "84454fdc-80ef-5c96-85b6-79f74681e7a8"),
        ("sidebar", "e59f942b-7c16-5de5-8908-580dfc382f60"),
        ("app-theme", "06087f74-00e4-5fa2-bf17-41e254de8eed"),
        ("app-accent", "06c5f8c6-52b1-5de3-8a61-a4fdd2155683"),
        ("ui-appearance", "697f36ac-e0ae-5b25-9f0a-3ad1292e387d"),
        ("keywords", "d254da68-907b-5662-b6b9-6e1f080d78db"),
        ("updates", "8fc416b4-1d27-5bff-a586-937b88220c54"),
        ("shortcuts", "e0e5b2dc-67b4-59d4-963e-0ffd35b010d6"),
        ("custom-schemes", "92547827-74ad-5315-a743-97bf271cc252"),
        ("commands", "21e7ff16-8e51-569d-9c6a-7fd2b687a2eb"),
        ("command-dock", "d999d29c-7ce4-5ed5-b194-e0274ace8fb0"),
        ("button-bar", "7a7222b3-413d-5583-890c-d40167d5b077"),
        ("command-history", "b3033db6-3fe5-5b14-90b2-82457f16ef6d"),
    ];

    fn store() -> (tempfile::TempDir, WorkspaceStore) {
        let directory = tempfile::tempdir().unwrap();
        let store = WorkspaceStore::new(directory.path());
        (directory, store)
    }

    fn snapshot_json(store: &WorkspaceStore) -> serde_json::Value {
        serde_json::from_slice(&fs::read(store.path.clone()).unwrap()).unwrap()
    }

    #[test]
    fn key_table_matches_deterministic_uuid_v5_values_and_is_unique() {
        assert_eq!(WORKSPACE_KEYS.len(), EXPECTED_KEYS.len());
        for (key, expected) in EXPECTED_KEYS {
            assert!(is_known_key(key));
            assert_eq!(workspace_uuid(key).to_string(), expected, "uuid for {key}");
            let id = Uuid::parse_str(expected).unwrap();
            assert_eq!(key_for_uuid(&id), Some(key));
        }
        let unique: BTreeSet<String> = WORKSPACE_KEYS
            .iter()
            .map(|key| workspace_uuid(key).to_string())
            .collect();
        assert_eq!(unique.len(), WORKSPACE_KEYS.len());
        assert_eq!(key_for_uuid(&Uuid::new_v4()), None);
    }

    #[test]
    fn bootstrap_seeds_once_and_never_reseeds_tombstones() {
        let (directory, store) = store();
        let local = BTreeMap::from([
            ("terminal".to_string(), r#"{"theme":"dark"}"#.to_string()),
            ("snapshots".to_string(), r#"[{"id":1}]"#.to_string()),
            ("notes".to_string(), "not json".to_string()),
            ("unknown-key".to_string(), r#""ignored""#.to_string()),
            (
                "keywords".to_string(),
                format!("\"{}\"", "a".repeat(MAX_WORKSPACE_VALUE_BYTES)),
            ),
        ]);
        let seeded = store.bootstrap(local.clone()).unwrap();
        assert_eq!(seeded.managed, vec!["snapshots", "terminal"]);
        assert_eq!(seeded.values.len(), 2);
        assert_eq!(seeded.values["terminal"], r#"{"theme":"dark"}"#);
        assert!(!seeded.values.contains_key("notes"));
        assert!(!seeded.values.contains_key("unknown-key"));
        assert!(!seeded.values.contains_key("keywords"));

        // The persisted shape keeps raw JSON strings, sorted managed keys and
        // version 1.
        let persisted = snapshot_json(&store);
        assert_eq!(persisted["version"], 1);
        assert_eq!(
            persisted["managed"],
            serde_json::json!(["snapshots", "terminal"])
        );
        assert_eq!(persisted["values"]["terminal"], r#"{"theme":"dark"}"#);

        // Deleting a key leaves a tombstone that bootstrap must not re-seed.
        store
            .update(vec![WorkspaceValueChange {
                key: "terminal".into(),
                value: None,
            }])
            .unwrap();
        let tombstoned = store.bootstrap(local).unwrap();
        assert_eq!(tombstoned.managed, vec!["snapshots", "terminal"]);
        assert!(!tombstoned.values.contains_key("terminal"));
        assert_eq!(tombstoned.values["snapshots"], r#"[{"id":1}]"#);

        // A fresh store reads the same state from disk.
        let reloaded = WorkspaceStore::new(directory.path()).snapshot().unwrap();
        assert_eq!(reloaded, tombstoned);
        assert!(store.sync_records().unwrap().len() == 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(directory.path().join(WORKSPACE_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn update_validates_keys_values_and_marks_tombstones() {
        let (_directory, store) = store();
        assert!(
            store
                .update(vec![WorkspaceValueChange {
                    key: "not-a-key".into(),
                    value: Some("\"x\"".into()),
                }])
                .unwrap_err()
                .contains("Unknown workspace setting key")
        );
        assert!(
            store
                .update(vec![WorkspaceValueChange {
                    key: "terminal".into(),
                    value: Some("{broken".into()),
                }])
                .unwrap_err()
                .contains("not valid JSON")
        );
        let huge = format!("\"{}\"", "a".repeat(MAX_WORKSPACE_VALUE_BYTES));
        assert!(
            store
                .update(vec![WorkspaceValueChange {
                    key: "terminal".into(),
                    value: Some(huge),
                }])
                .unwrap_err()
                .contains("too large")
        );
        assert!(store.snapshot().unwrap().managed.is_empty());

        store
            .update(vec![
                WorkspaceValueChange {
                    key: "app-theme".into(),
                    value: Some(r#""dark""#.into()),
                },
                WorkspaceValueChange {
                    key: "terminal".into(),
                    value: Some(r#"{"fontSize":14}"#.into()),
                },
            ])
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        assert_eq!(snapshot.managed, vec!["app-theme", "terminal"]);
        assert_eq!(snapshot.values["app-theme"], r#""dark""#);
        assert_eq!(snapshot.values["terminal"], r#"{"fontSize":14}"#);

        store
            .update(vec![WorkspaceValueChange {
                key: "app-theme".into(),
                value: None,
            }])
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        assert_eq!(snapshot.managed, vec!["app-theme", "terminal"]);
        assert!(!snapshot.values.contains_key("app-theme"));
    }

    #[test]
    fn sync_records_cover_present_values_only() {
        let (_directory, store) = store();
        store
            .bootstrap(BTreeMap::from([
                ("terminal".to_string(), r#"{"a":1}"#.to_string()),
                ("sidebar".to_string(), r#"{"open":true}"#.to_string()),
            ]))
            .unwrap();
        store
            .update(vec![WorkspaceValueChange {
                key: "sidebar".into(),
                value: None,
            }])
            .unwrap();
        let records = store.sync_records().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, RecordKind::Workspace);
        assert_eq!(records[0].id, "151ca1fe-e787-5591-850b-5503be022938");
        assert_eq!(records[0].payload, br#"{"a":1}"#);
    }

    #[test]
    fn apply_sync_validates_everything_before_writing() {
        let (_directory, store) = store();
        let terminal = Uuid::parse_str("151ca1fe-e787-5591-850b-5503be022938").unwrap();
        let sidebar = Uuid::parse_str("e59f942b-7c16-5de5-8908-580dfc382f60").unwrap();

        // Unknown identifier.
        assert!(
            store
                .apply_sync(vec![(Uuid::new_v4(), b"\"x\"".to_vec())], vec![])
                .unwrap_err()
                .contains("unknown identifier")
        );
        assert!(
            store
                .apply_sync(vec![], vec![Uuid::new_v4()])
                .unwrap_err()
                .contains("unknown identifier")
        );
        // Invalid UTF-8, invalid JSON and oversize payloads.
        assert!(
            store
                .apply_sync(vec![(terminal, vec![0xff, 0xfe])], vec![])
                .unwrap_err()
                .contains("UTF-8")
        );
        assert!(
            store
                .apply_sync(vec![(terminal, b"not json".to_vec())], vec![])
                .unwrap_err()
                .contains("not valid JSON")
        );
        let huge = format!("\"{}\"", "a".repeat(MAX_WORKSPACE_VALUE_BYTES)).into_bytes();
        assert!(
            store
                .apply_sync(vec![(terminal, huge)], vec![])
                .unwrap_err()
                .contains("too large")
        );
        // A rejected batch must not apply its valid upsert.
        assert!(
            store
                .apply_sync(
                    vec![(terminal, b"\"ok\"".to_vec()), (sidebar, b"bad".to_vec()),],
                    vec![],
                )
                .is_err()
        );
        assert!(store.snapshot().unwrap().managed.is_empty());

        store
            .apply_sync(
                vec![
                    (terminal, br#"{"theme":"dark"}"#.to_vec()),
                    (sidebar, br#"{"open":true}"#.to_vec()),
                ],
                vec![],
            )
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        assert_eq!(snapshot.managed, vec!["sidebar", "terminal"]);
        assert_eq!(snapshot.values["terminal"], r#"{"theme":"dark"}"#);

        store.apply_sync(vec![], vec![terminal]).unwrap();
        let snapshot = store.snapshot().unwrap();
        assert_eq!(snapshot.managed, vec!["sidebar", "terminal"]);
        assert!(!snapshot.values.contains_key("terminal"));
        assert_eq!(snapshot.values["sidebar"], r#"{"open":true}"#);
    }
}
