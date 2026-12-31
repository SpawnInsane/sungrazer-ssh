//! Sync document format, hybrid logical clock and merge rules.
//!
//! The sync data key is wrapped in a JSON envelope plus a map of encrypted
//! records keyed by `kind:id`. Each local change is sealed under the sync data
//! key with associated data binding its kind, id, revision, device and deletion
//! flag (including empty authenticated tombstones). Local-only changes get a
//! hybrid logical clock revision; when both sides changed and local edit times
//! are unavailable the remote edit wins, and the losing edit is returned so the
//! caller can archive it.

use crate::sync_crypto::{self, SealedBytes, SyncEnvelope, SyncKey};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const DOCUMENT_FORMAT: &str = "sungrazer-sync";
/// Version 3 adds workspace settings records and keeps the version-2
/// flag-bound data-key wrap AAD. Version 4 adds opt-in AI agent records and
/// an `includeAgent` flag that is bound into the key wrap alongside
/// `includeCredentials` under the dual-flag version-3 AAD labels.
pub const DOCUMENT_VERSION: u32 = 4;
/// Version 1 documents are still readable; their saved-login flag is
/// unauthenticated and must be confirmed explicitly by the joining operator.
/// Versions 2 and 3 also remain readable under the flag-bound AAD; documents
/// older than version 4 always treat the agent flag as off.
pub const LEGACY_DOCUMENT_VERSION: u32 = 1;
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
pub const MAX_RECORDS: usize = 5000;
pub const MAX_RECORD_CIPHERTEXT_BYTES: usize = 512 * 1024;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum RecordKind {
    Device,
    Credential,
    Workspace,
    Agent,
}

impl RecordKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RecordKind::Device => "device",
            RecordKind::Credential => "credential",
            RecordKind::Workspace => "workspace",
            RecordKind::Agent => "agent",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "device" => Some(RecordKind::Device),
            "credential" => Some(RecordKind::Credential),
            "workspace" => Some(RecordKind::Workspace),
            "agent" => Some(RecordKind::Agent),
            _ => None,
        }
    }
}

/// Hybrid logical clock timestamp. Ordering is `(ms, counter)`, with the
/// device id breaking exact ties.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Revision {
    pub ms: u64,
    pub counter: u32,
}

impl Revision {
    pub fn order_with(
        &self,
        device_id: &str,
        other: &Revision,
        other_device: &str,
    ) -> std::cmp::Ordering {
        (self.ms, self.counter, device_id).cmp(&(other.ms, other.counter, other_device))
    }
}

/// One encrypted record in the sync document.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncRecord {
    pub kind: RecordKind,
    pub id: String,
    pub updated_at: Revision,
    pub device_id: String,
    #[serde(default)]
    pub deleted: bool,
    pub sealed: SealedBytes,
}

impl SyncRecord {
    pub fn aad(&self) -> String {
        record_aad(
            self.kind,
            &self.id,
            self.updated_at,
            &self.device_id,
            self.deleted,
        )
    }
}

pub fn record_key(kind: RecordKind, id: &str) -> String {
    format!("{}:{}", kind.as_str(), id)
}

pub fn split_record_key(key: &str) -> Option<(RecordKind, &str)> {
    let (kind, id) = key.split_once(':')?;
    Some((RecordKind::parse(kind)?, id))
}

/// Associated data that binds a sealed payload to where and when it belongs.
pub fn record_aad(
    kind: RecordKind,
    id: &str,
    updated_at: Revision,
    device_id: &str,
    deleted: bool,
) -> String {
    format!(
        "sungrazer-sync-record-v1|{}|{}|{}|{}|{}|{}",
        kind.as_str(),
        id,
        updated_at.ms,
        updated_at.counter,
        device_id,
        if deleted { "1" } else { "0" }
    )
}

/// The whole synced document. Everything except the envelope metadata is
/// encrypted per record.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncDocument {
    pub format: String,
    pub version: u32,
    pub include_credentials: bool,
    #[serde(default)]
    pub include_agent: bool,
    pub envelope: SyncEnvelope,
    #[serde(default)]
    pub records: BTreeMap<String, SyncRecord>,
}

/// What this device remembers about the last successful sync, per record.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncedRecord {
    /// SHA-256 hex of the local plaintext payload when it was last synced.
    /// Empty for a tombstone.
    pub hash: String,
    pub updated_at: Revision,
    pub device_id: String,
    #[serde(default)]
    pub deleted: bool,
}

/// Local sync state persisted between runs.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncState {
    pub device_id: String,
    pub clock: Revision,
    #[serde(default)]
    pub records: BTreeMap<String, SyncedRecord>,
    #[serde(default)]
    pub last_sync_at: Option<String>,
    #[serde(default)]
    pub last_result: Option<String>,
}

impl SyncState {
    pub fn new(device_id: String) -> Self {
        Self {
            device_id,
            clock: Revision::default(),
            records: BTreeMap::new(),
            last_sync_at: None,
            last_result: None,
        }
    }
}

/// A local record ready to compare: the plaintext payload the app stores and
/// its content hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalRecord {
    pub kind: RecordKind,
    pub id: String,
    pub payload: Vec<u8>,
    pub hash: String,
}

impl LocalRecord {
    pub fn new(kind: RecordKind, id: &str, payload: Vec<u8>) -> Self {
        let hash = hash_payload(&payload);
        Self {
            kind,
            id: id.to_owned(),
            payload,
            hash,
        }
    }

    pub fn key(&self) -> String {
        record_key(self.kind, &self.id)
    }
}

/// A change the caller must apply to the local library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalChange {
    pub kind: RecordKind,
    pub id: String,
    /// The decrypted payload, or `None` when the record was deleted.
    pub payload: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ConflictWinner {
    Local,
    Remote,
}

/// The edit that lost a conflict, handed back for archiving.
#[derive(Clone, Debug)]
pub struct ConflictArchive {
    pub kind: RecordKind,
    pub id: String,
    pub winner: ConflictWinner,
    /// The losing side's plaintext payload, or `None` when the losing side
    /// deleted the record.
    pub loser_payload: Option<Vec<u8>>,
    pub winner_device: String,
    pub loser_device: String,
}

pub struct MergeOutcome {
    /// The records map the next document carries.
    pub records: BTreeMap<String, SyncRecord>,
    /// The state map to persist after the document is stored.
    pub state_records: BTreeMap<String, SyncedRecord>,
    pub local_changes: Vec<LocalChange>,
    pub conflicts: Vec<ConflictArchive>,
    pub pulled: usize,
    pub pushed: usize,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// Hash used for change detection; the payload bytes are the canonical JSON
/// the app writes for that record.
pub fn hash_payload(payload: &[u8]) -> String {
    let digest = Sha256::digest(payload);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Advance the clock for a new local edit.
pub fn next_revision(clock: &mut Revision, now: u64) -> Revision {
    if now > clock.ms {
        clock.ms = now;
        clock.counter = 0;
    } else {
        clock.counter = clock.counter.saturating_add(1);
    }
    *clock
}

/// Pull the local clock up to a revision seen remotely without treating the
/// observation itself as an edit.
pub fn observe_revision(clock: &mut Revision, remote: Revision) {
    if remote > *clock {
        *clock = remote;
    }
}

fn make_record(
    kind: RecordKind,
    id: &str,
    payload: Option<&[u8]>,
    revision: Revision,
    device_id: &str,
    crypto_key: &SyncKey,
) -> Result<SyncRecord, String> {
    let deleted = payload.is_none();
    let aad = record_aad(kind, id, revision, device_id, deleted);
    let sealed = sync_crypto::seal(crypto_key, &aad, payload.unwrap_or(&[]))?;
    Ok(SyncRecord {
        kind,
        id: id.to_owned(),
        updated_at: revision,
        device_id: device_id.to_owned(),
        deleted,
        sealed,
    })
}

pub(crate) fn decrypt_record(
    record: &SyncRecord,
    crypto_key: &SyncKey,
) -> Result<Option<Vec<u8>>, String> {
    let plaintext = sync_crypto::open(crypto_key, &record.aad(), &record.sealed).map_err(|_| {
        "A synced record could not be decrypted; the sync data may be damaged.".to_string()
    })?;
    if record.deleted {
        // Tombstones carry no payload, but the seal must still authenticate:
        // otherwise anyone who can write the storage could forge a deletion.
        if !plaintext.is_empty() {
            return Err("A synced deletion record is malformed.".into());
        }
        Ok(None)
    } else {
        Ok(Some(plaintext))
    }
}

fn synced_from_record(record: &SyncRecord, hash: String) -> SyncedRecord {
    SyncedRecord {
        hash: if record.deleted { String::new() } else { hash },
        updated_at: record.updated_at,
        device_id: record.device_id.clone(),
        deleted: record.deleted,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_local(
    map_key: &str,
    kind: RecordKind,
    id: &str,
    local_record: Option<&LocalRecord>,
    revision: Revision,
    device_id: &str,
    crypto_key: &SyncKey,
    outcome: &mut MergeOutcome,
    state_records: &mut BTreeMap<String, SyncedRecord>,
) -> Result<(), String> {
    let payload = local_record.map(|record| record.payload.as_slice());
    let record = make_record(kind, id, payload, revision, device_id, crypto_key)?;
    outcome.records.insert(map_key.to_owned(), record);
    state_records.insert(
        map_key.to_owned(),
        SyncedRecord {
            hash: local_record
                .map(|record| record.hash.clone())
                .unwrap_or_default(),
            updated_at: revision,
            device_id: device_id.to_owned(),
            deleted: local_record.is_none(),
        },
    );
    outcome.pushed += 1;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_remote(
    map_key: &str,
    kind: RecordKind,
    id: &str,
    remote: &SyncRecord,
    crypto_key: &SyncKey,
    local_record: Option<&LocalRecord>,
    outcome: &mut MergeOutcome,
    state_records: &mut BTreeMap<String, SyncedRecord>,
) -> Result<(), String> {
    let payload = decrypt_record(remote, crypto_key)?;
    let hash = payload.as_deref().map(hash_payload).unwrap_or_default();
    outcome.records.insert(map_key.to_owned(), remote.clone());
    state_records.insert(map_key.to_owned(), synced_from_record(remote, hash));
    if remote.deleted {
        if local_record.is_some() {
            outcome.local_changes.push(LocalChange {
                kind,
                id: id.to_owned(),
                payload: None,
            });
        }
    } else {
        outcome.local_changes.push(LocalChange {
            kind,
            id: id.to_owned(),
            payload: payload.clone(),
        });
    }
    outcome.pulled += 1;
    Ok(())
}

/// Merge the local library, the remote document and the last-synced state.
///
/// Per record:
/// - changed only locally -> push a new revision
/// - changed only remotely -> apply it locally and record it
/// - changed on both sides -> prefer the remote record (per-record local edit
///   times are not available) and return the local losing plaintext in `conflicts`
/// - unchanged -> keep the remote record as-is
pub fn reconcile(
    local: &BTreeMap<String, LocalRecord>,
    document: &SyncDocument,
    state: &mut SyncState,
    crypto_key: &SyncKey,
    now: u64,
) -> Result<MergeOutcome, String> {
    reconcile_with_progress(local, document, state, crypto_key, now, |_, _| {})
}

/// Same as [`reconcile`], reporting `(done, total)` record keys as it goes so
/// long syncs can paint progress.
pub fn reconcile_with_progress<F: FnMut(usize, usize)>(
    local: &BTreeMap<String, LocalRecord>,
    document: &SyncDocument,
    state: &mut SyncState,
    crypto_key: &SyncKey,
    now: u64,
    mut on_progress: F,
) -> Result<MergeOutcome, String> {
    let device_id = state.device_id.clone();
    if Uuid::parse_str(&device_id).is_err() {
        return Err("The sync device identity is invalid.".into());
    }
    let mut keys: BTreeSet<String> = BTreeSet::new();
    keys.extend(local.keys().cloned());
    keys.extend(document.records.keys().cloned());
    keys.extend(state.records.keys().cloned());
    let total = keys.len();
    let mut done = 0usize;
    on_progress(done, total);

    let mut outcome = MergeOutcome {
        records: BTreeMap::new(),
        state_records: BTreeMap::new(),
        local_changes: Vec::new(),
        conflicts: Vec::new(),
        pulled: 0,
        pushed: 0,
    };
    let mut state_records = state.records.clone();
    let mut clock = state.clock;
    let mut highest_remote: Option<Revision> = None;

    for map_key in keys {
        done += 1;
        let Some((kind, id)) = split_record_key(&map_key) else {
            return Err("The sync state contains an invalid record key.".into());
        };
        if Uuid::parse_str(id).is_err() {
            return Err("The sync state contains an invalid record identifier.".into());
        }
        if let Some(local_record) = local.get(&map_key) {
            if local_record.kind != kind || local_record.id != id {
                return Err("A local sync record does not match its key.".into());
            }
        }
        if let Some(remote) = document.records.get(&map_key) {
            if remote.kind != kind || remote.id != id {
                return Err("The sync file contains a record that does not match its key.".into());
            }
            highest_remote = Some(
                highest_remote.map_or(remote.updated_at, |current| current.max(remote.updated_at)),
            );
        }
        let last = state.records.get(&map_key).cloned();
        let local_record = local.get(&map_key);
        let remote = document.records.get(&map_key);

        let local_dirty = match (&last, local_record) {
            (None, None) => false,
            (None, Some(_)) => true,
            (Some(synced), None) => !synced.deleted,
            (Some(synced), Some(record)) => synced.deleted || synced.hash != record.hash,
        };
        let remote_changed = match (&last, remote) {
            (None, None) => false,
            (None, Some(_)) => true,
            (Some(synced), None) => !synced.deleted,
            (Some(synced), Some(record)) => {
                synced.deleted != record.deleted
                    || synced.device_id != record.device_id
                    || synced.updated_at != record.updated_at
            }
        };

        match (local_dirty, remote_changed) {
            (false, false) => {
                if let Some(remote) = remote {
                    outcome.records.insert(map_key.clone(), remote.clone());
                } else if let Some(synced) = &last {
                    // A tombstone whose remote copy is already gone stays in
                    // state so a later local edit still counts as a change.
                    state_records.insert(map_key.clone(), synced.clone());
                }
            }
            (true, false) => {
                let revision = next_revision(&mut clock, now);
                push_local(
                    &map_key,
                    kind,
                    id,
                    local_record,
                    revision,
                    &device_id,
                    crypto_key,
                    &mut outcome,
                    &mut state_records,
                )?;
            }
            (false, true) => {
                if let Some(remote) = remote {
                    apply_remote(
                        &map_key,
                        kind,
                        id,
                        remote,
                        crypto_key,
                        local_record,
                        &mut outcome,
                        &mut state_records,
                    )?;
                } else {
                    // The remote lost this record while the local copy is
                    // unchanged: upload it again so the document converges.
                    let revision = next_revision(&mut clock, now);
                    push_local(
                        &map_key,
                        kind,
                        id,
                        local_record,
                        revision,
                        &device_id,
                        crypto_key,
                        &mut outcome,
                        &mut state_records,
                    )?;
                }
            }
            (true, true) => {
                let Some(remote) = remote else {
                    if local_record.is_none() {
                        // Both sides deleted the record and it is already gone
                        // from the remote document: converged.
                        state_records.remove(&map_key);
                        on_progress(done, total);
                        continue;
                    }
                    let revision = next_revision(&mut clock, now);
                    push_local(
                        &map_key,
                        kind,
                        id,
                        local_record,
                        revision,
                        &device_id,
                        crypto_key,
                        &mut outcome,
                        &mut state_records,
                    )?;
                    on_progress(done, total);
                    continue;
                };
                let remote_payload = decrypt_record(remote, crypto_key)?;
                let same_content = match (local_record, remote_payload.as_deref()) {
                    (None, None) => true,
                    (Some(local), Some(payload)) => local.payload.as_slice() == payload,
                    _ => false,
                };
                if same_content {
                    // Identical content (including both sides deleting) is
                    // converged, not a conflict; adopt the remote revision.
                    outcome.records.insert(map_key.clone(), remote.clone());
                    let hash = remote_payload
                        .as_deref()
                        .map(hash_payload)
                        .unwrap_or_default();
                    state_records.insert(map_key.clone(), synced_from_record(remote, hash));
                } else {
                    // Per-record local edit times are not available, so prefer
                    // the remote edit and archive the local losing payload
                    // rather than letting the sync clock let a stale local
                    // copy overwrite a newer remote change.
                    apply_remote(
                        &map_key,
                        kind,
                        id,
                        remote,
                        crypto_key,
                        local_record,
                        &mut outcome,
                        &mut state_records,
                    )?;
                    outcome.conflicts.push(ConflictArchive {
                        kind,
                        id: id.to_owned(),
                        winner: ConflictWinner::Remote,
                        loser_payload: local_record.map(|record| record.payload.clone()),
                        winner_device: remote.device_id.clone(),
                        loser_device: device_id.clone(),
                    });
                }
            }
        }
        on_progress(done, total);
    }

    if let Some(highest) = highest_remote {
        observe_revision(&mut clock, highest);
    }
    crate::diagnostics::debug(
        "sync",
        format!(
            "reconcile: {total} record keys, {} pulled, {} pushed, {} local changes, {} conflicts",
            outcome.pulled,
            outcome.pushed,
            outcome.local_changes.len(),
            outcome.conflicts.len()
        ),
    );
    if !outcome.conflicts.is_empty() {
        // Conflicted record kinds only; the losing payloads stay in memory
        // until the caller archives them encrypted.
        let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
        for conflict in &outcome.conflicts {
            *kinds.entry(conflict.kind.as_str()).or_default() += 1;
        }
        let summary = kinds
            .iter()
            .map(|(kind, count)| format!("{kind} {count}"))
            .collect::<Vec<_>>()
            .join(", ");
        crate::diagnostics::debug(
            "sync",
            format!("reconcile conflicts (remote wins): {summary}"),
        );
    }
    // The caller persists the state only after the upload succeeds, so only
    // advance the clock once the whole merge has completed successfully.
    state.clock = clock;
    outcome.state_records = state_records;
    Ok(outcome)
}

/// Serialize a validated document, refusing anything over the 1 MiB limit.
pub fn encode_document(document: &SyncDocument) -> Result<Vec<u8>, String> {
    validate_document(document)?;
    let bytes =
        serde_json::to_vec(document).map_err(|_| "Could not encode the sync file.".to_string())?;
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err("The sync file is larger than the 1 MiB limit.".into());
    }
    crate::diagnostics::debug(
        "sync",
        format!(
            "encoded sync document: version {}, {} records, saved logins: {}, {} bytes",
            document.version,
            document.records.len(),
            document.include_credentials,
            bytes.len()
        ),
    );
    Ok(bytes)
}

/// Parse and validate a sync document fetched from a transport.
pub fn decode_document(bytes: &[u8]) -> Result<SyncDocument, String> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err("The sync file is larger than the 1 MiB limit.".into());
    }
    let mut document: SyncDocument = serde_json::from_slice(bytes)
        .map_err(|_| "This is not a Sungrazer SSH sync file.".to_string())?;
    if document.version < 4 {
        // Documents older than version 4 predate agent sync; the agent flag is
        // always off even if a storage operator injected the field.
        document.include_agent = false;
    }
    validate_document(&document)?;
    crate::diagnostics::debug(
        "sync",
        format!(
            "decoded sync document: version {}, {} records, saved logins: {}, {} bytes",
            document.version,
            document.records.len(),
            document.include_credentials,
            bytes.len()
        ),
    );
    Ok(document)
}

fn sealed_shape_ok(sealed: &SealedBytes, max_ciphertext: usize, min_ciphertext: usize) -> bool {
    let Ok(nonce) = STANDARD.decode(&sealed.nonce) else {
        return false;
    };
    let Ok(ciphertext) = STANDARD.decode(&sealed.ciphertext) else {
        return false;
    };
    nonce.len() == 24 && ciphertext.len() >= min_ciphertext && ciphertext.len() <= max_ciphertext
}

pub fn validate_document(document: &SyncDocument) -> Result<(), String> {
    if document.format != DOCUMENT_FORMAT
        || !(LEGACY_DOCUMENT_VERSION..=DOCUMENT_VERSION).contains(&document.version)
    {
        return Err("This is not a supported Sungrazer SSH sync file.".into());
    }
    if document.records.len() > MAX_RECORDS {
        return Err("The sync file holds more records than this app supports.".into());
    }
    if !sealed_shape_ok(&document.envelope.wrapped_key, 1024, 16)
        || !sealed_shape_ok(&document.envelope.recovery_wrapped_key, 1024, 16)
    {
        return Err("The sync file has an invalid key envelope.".into());
    }
    for (key, record) in &document.records {
        if record_key(record.kind, &record.id) != *key {
            return Err("The sync file has a record that does not match its key.".into());
        }
        if Uuid::parse_str(&record.id).is_err() || Uuid::parse_str(&record.device_id).is_err() {
            return Err("The sync file has an invalid record identifier.".into());
        }
        if !sealed_shape_ok(&record.sealed, MAX_RECORD_CIPHERTEXT_BYTES, 16) {
            return Err("The sync file has an invalid record payload.".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_crypto::create_envelope_with;

    fn crypto() -> (SyncKey, SyncEnvelope) {
        let (key, envelope, _) =
            create_envelope_with("correct horse battery", 8, 1, 1, false).unwrap();
        (key, envelope)
    }

    fn empty_document(envelope: SyncEnvelope) -> SyncDocument {
        SyncDocument {
            format: DOCUMENT_FORMAT.to_string(),
            version: DOCUMENT_VERSION,
            include_credentials: false,
            include_agent: false,
            envelope,
            records: BTreeMap::new(),
        }
    }

    fn one_local() -> (String, LocalRecord) {
        let id = Uuid::new_v4().to_string();
        let record = LocalRecord::new(
            RecordKind::Device,
            &id,
            br#"{"name":"core","host":"10.0.0.1"}"#.to_vec(),
        );
        (record.key(), record)
    }

    fn commit(state: &mut SyncState, outcome: &MergeOutcome, document: &mut SyncDocument) {
        state.records = outcome.state_records.clone();
        document.records = outcome.records.clone();
    }

    fn remote_record(
        key: &SyncKey,
        kind: RecordKind,
        id: &str,
        payload: Option<&[u8]>,
        revision: Revision,
        device_id: &str,
    ) -> SyncRecord {
        make_record(kind, id, payload, revision, device_id, key).unwrap()
    }

    #[test]
    fn first_sync_pushes_local_records_and_is_idempotent() {
        let (key, envelope) = crypto();
        let (map_key, record) = one_local();
        let id = record.id.clone();
        let mut local = BTreeMap::new();
        local.insert(map_key.clone(), record.clone());
        let mut document = empty_document(envelope);
        let mut state = SyncState::new(Uuid::new_v4().to_string());
        let now = 1_700_000_000_000;

        let outcome = reconcile(&local, &document, &mut state, &key, now).unwrap();
        assert_eq!(outcome.pushed, 1);
        assert_eq!(outcome.pulled, 0);
        assert!(outcome.conflicts.is_empty());
        assert!(outcome.local_changes.is_empty());
        assert!(outcome.records.contains_key(&map_key));
        assert_eq!(outcome.state_records[&map_key].hash, record.hash);
        assert!(!outcome.state_records[&map_key].deleted);
        commit(&mut state, &outcome, &mut document);

        // Same inputs: nothing to push or pull and no conflict.
        let again = reconcile(&local, &document, &mut state, &key, now + 5_000).unwrap();
        assert_eq!(again.pushed, 0);
        assert_eq!(again.pulled, 0);
        assert!(again.local_changes.is_empty());
        assert_eq!(
            again.records[&map_key].updated_at,
            outcome.records[&map_key].updated_at
        );
        assert_eq!(again.state_records[&map_key].hash, record.hash);
        let _ = id;
    }

    #[test]
    fn remote_change_is_pulled_and_local_change_is_pushed() {
        let (key, envelope) = crypto();
        let device_a = Uuid::new_v4().to_string();
        let device_b = Uuid::new_v4().to_string();
        let (map_key, record) = one_local();
        let id = record.id.clone();
        let mut local = BTreeMap::new();
        local.insert(map_key.clone(), record.clone());
        let mut document = empty_document(envelope);
        let mut state = SyncState::new(device_a.clone());
        let now = 1_700_000_000_000;
        let first = reconcile(&local, &document, &mut state, &key, now).unwrap();
        commit(&mut state, &first, &mut document);

        // Device B publishes a newer version of the same device.
        let remote_payload = br#"{"name":"core","host":"10.0.0.2"}"#;
        document.records.insert(
            map_key.clone(),
            remote_record(
                &key,
                RecordKind::Device,
                &id,
                Some(remote_payload),
                Revision {
                    ms: now + 10_000,
                    counter: 0,
                },
                &device_b,
            ),
        );
        let pulled = reconcile(&local, &document, &mut state, &key, now + 2_000).unwrap();
        assert_eq!(pulled.pulled, 1);
        assert_eq!(pulled.pushed, 0);
        assert!(pulled.conflicts.is_empty());
        assert_eq!(pulled.local_changes.len(), 1);
        assert_eq!(
            pulled.local_changes[0].payload.as_deref(),
            Some(&remote_payload[..])
        );
        assert_eq!(
            pulled.state_records[&map_key].hash,
            hash_payload(remote_payload)
        );
        commit(&mut state, &pulled, &mut document);

        // Now device A edits locally and pushes.
        local.insert(
            map_key.clone(),
            LocalRecord::new(
                RecordKind::Device,
                &id,
                br#"{"name":"core","host":"10.0.0.3"}"#.to_vec(),
            ),
        );
        let pushed = reconcile(&local, &document, &mut state, &key, now + 20_000).unwrap();
        assert_eq!(pushed.pushed, 1);
        assert_eq!(pushed.pulled, 0);
        assert_eq!(
            pushed.records[&map_key].device_id, device_a,
            "the new revision belongs to the editing device"
        );
        assert_eq!(
            pushed.records[&map_key].updated_at,
            Revision {
                ms: now + 20_000,
                counter: 0
            }
        );
    }

    #[test]
    fn local_and_remote_deletions_become_tombstones() {
        let (key, envelope) = crypto();
        let (map_key, record) = one_local();
        let id = record.id.clone();
        let mut local = BTreeMap::new();
        local.insert(map_key.clone(), record.clone());
        let mut document = empty_document(envelope);
        let mut state = SyncState::new(Uuid::new_v4().to_string());
        let now = 1_700_000_000_000;
        let first = reconcile(&local, &document, &mut state, &key, now).unwrap();
        commit(&mut state, &first, &mut document);

        // Deleting locally writes a tombstone remote record.
        local.remove(&map_key);
        let deleted = reconcile(&local, &document, &mut state, &key, now + 1_000).unwrap();
        assert_eq!(deleted.pushed, 1);
        assert!(deleted.records[&map_key].deleted);
        assert!(deleted.state_records[&map_key].deleted);
        assert!(deleted.local_changes.is_empty());
        commit(&mut state, &deleted, &mut document);
        let stable = reconcile(&local, &document, &mut state, &key, now + 2_000).unwrap();
        assert_eq!(stable.pushed, 0);
        assert_eq!(stable.pulled, 0);

        // A remote deletion removes the local copy.
        let (key2, envelope2) = crypto();
        let (device_b, origin) = (Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
        let mut local_b = BTreeMap::new();
        local_b.insert(map_key.clone(), record.clone());
        let mut document_b = empty_document(envelope2);
        let mut state_b = SyncState::new(device_b);
        let base = reconcile(&local_b, &document_b, &mut state_b, &key2, now).unwrap();
        commit(&mut state_b, &base, &mut document_b);
        document_b.records.insert(
            map_key.clone(),
            remote_record(
                &key2,
                RecordKind::Device,
                &id,
                None,
                Revision {
                    ms: now + 9_000,
                    counter: 0,
                },
                &origin,
            ),
        );
        let removal = reconcile(&local_b, &document_b, &mut state_b, &key2, now + 3_000).unwrap();
        assert_eq!(removal.pulled, 1);
        assert_eq!(removal.local_changes.len(), 1);
        assert!(removal.local_changes[0].payload.is_none());
        assert!(removal.state_records[&map_key].deleted);
    }

    #[test]
    fn conflicting_edits_resolve_last_write_wins_and_archive_the_loser() {
        let (key, envelope) = crypto();
        let device = Uuid::new_v4().to_string();
        let other = Uuid::new_v4().to_string();
        let (map_key, record) = one_local();
        let id = record.id.clone();
        let now = 1_700_000_000_000;
        let mut local = BTreeMap::new();
        local.insert(map_key.clone(), record.clone());
        let mut document = empty_document(envelope);
        let mut state = SyncState::new(device.clone());
        let first = reconcile(&local, &document, &mut state, &key, now).unwrap();
        commit(&mut state, &first, &mut document);

        // Remote edit newer than the local edit: remote wins.
        let local_new = br#"{"name":"core","host":"local"}"#.to_vec();
        local.insert(
            map_key.clone(),
            LocalRecord::new(RecordKind::Device, &id, local_new.clone()),
        );
        let remote_payload = br#"{"name":"core","host":"remote"}"#;
        document.records.insert(
            map_key.clone(),
            remote_record(
                &key,
                RecordKind::Device,
                &id,
                Some(remote_payload),
                Revision {
                    ms: now + 50_000,
                    counter: 0,
                },
                &other,
            ),
        );
        let remote_wins = reconcile(&local, &document, &mut state, &key, now + 1_000).unwrap();
        assert_eq!(remote_wins.conflicts.len(), 1);
        assert_eq!(remote_wins.conflicts[0].winner, ConflictWinner::Remote);
        assert_eq!(
            remote_wins.conflicts[0].loser_payload.as_deref(),
            Some(&local_new[..])
        );
        assert_eq!(remote_wins.pulled, 1);
        assert_eq!(remote_wins.local_changes.len(), 1);
        assert_eq!(
            remote_wins.local_changes[0].payload.as_deref(),
            Some(&remote_payload[..])
        );

        // Without per-record local edit times, a conflict prefers the remote
        // edit and archives the local losing payload.
        let mut state = SyncState::new(device.clone());
        let mut baseline = BTreeMap::new();
        baseline.insert(map_key.clone(), record.clone());
        let mut doc = empty_document(document.envelope.clone());
        let first = reconcile(&baseline, &doc, &mut state, &key, now).unwrap();
        commit(&mut state, &first, &mut doc);
        doc.records.insert(
            map_key.clone(),
            remote_record(
                &key,
                RecordKind::Device,
                &id,
                Some(remote_payload),
                Revision {
                    ms: now + 5_000,
                    counter: 0,
                },
                &other,
            ),
        );
        let remote_wins_again = reconcile(&local, &doc, &mut state, &key, now + 6_000).unwrap();
        assert_eq!(remote_wins_again.conflicts.len(), 1);
        assert_eq!(
            remote_wins_again.conflicts[0].winner,
            ConflictWinner::Remote
        );
        assert_eq!(
            remote_wins_again.conflicts[0].loser_payload.as_deref(),
            Some(&local_new[..])
        );
        assert_eq!(remote_wins_again.pushed, 0);
        assert_eq!(remote_wins_again.pulled, 1);
        assert_eq!(remote_wins_again.records[&map_key].device_id, other);
        assert_eq!(
            remote_wins_again.local_changes[0].payload.as_deref(),
            Some(&remote_payload[..])
        );
    }

    #[test]
    fn forged_tombstones_are_rejected() {
        let (key, envelope) = crypto();
        let map_key = record_key(RecordKind::Device, &Uuid::new_v4().to_string());
        let (kind, id) = split_record_key(&map_key).unwrap();
        let forged = SyncRecord {
            kind,
            id: id.to_owned(),
            updated_at: Revision {
                ms: 9_999,
                counter: 0,
            },
            device_id: Uuid::new_v4().to_string(),
            deleted: true,
            sealed: SealedBytes {
                nonce: STANDARD.encode([0u8; 24]),
                ciphertext: STANDARD.encode([0u8; 16]),
            },
        };
        let local = BTreeMap::new();
        let mut document = empty_document(envelope);
        document.records.insert(map_key, forged);
        let mut state = SyncState::new(Uuid::new_v4().to_string());
        let error = reconcile(&local, &document, &mut state, &key, 1_000)
            .err()
            .expect("a forged tombstone must not delete a local record");
        assert!(error.contains("could not be decrypted"));
    }

    #[test]
    fn revision_ties_break_on_device_id() {
        let earlier = Revision { ms: 10, counter: 0 };
        let later = Revision { ms: 11, counter: 0 };
        assert_eq!(
            later.order_with("aaa", &earlier, "zzz"),
            std::cmp::Ordering::Greater
        );
        let same = Revision { ms: 10, counter: 2 };
        assert_eq!(
            same.order_with("bbb", &same, "aaa"),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn a_remote_record_lost_from_the_document_is_uploaded_again() {
        let (key, envelope) = crypto();
        let (map_key, record) = one_local();
        let mut local = BTreeMap::new();
        local.insert(map_key.clone(), record);
        let mut document = empty_document(envelope);
        let mut state = SyncState::new(Uuid::new_v4().to_string());
        let now = 1_700_000_000_000;
        let first = reconcile(&local, &document, &mut state, &key, now).unwrap();
        commit(&mut state, &first, &mut document);

        document.records.clear();
        let restored = reconcile(&local, &document, &mut state, &key, now + 1_000).unwrap();
        assert_eq!(restored.pushed, 1);
        assert!(restored.records.contains_key(&map_key));
    }

    #[test]
    fn workspace_record_kind_uses_its_wire_name() {
        assert_eq!(
            serde_json::to_string(&RecordKind::Workspace).unwrap(),
            "\"workspace\""
        );
        assert_eq!(
            serde_json::from_str::<RecordKind>("\"workspace\"").unwrap(),
            RecordKind::Workspace
        );
        assert_eq!(RecordKind::Workspace.as_str(), "workspace");
        assert_eq!(RecordKind::parse("workspace"), Some(RecordKind::Workspace));
        let id = Uuid::new_v4().to_string();
        assert_eq!(
            record_key(RecordKind::Workspace, &id),
            format!("workspace:{id}")
        );
        assert_eq!(
            split_record_key(&format!("workspace:{id}")),
            Some((RecordKind::Workspace, id.as_str()))
        );
    }

    #[test]
    fn document_round_trips_and_rejects_malformed_input() {
        let (key, envelope) = crypto();
        let (map_key, record) = one_local();
        let mut local = BTreeMap::new();
        local.insert(map_key.clone(), record);
        let mut document = empty_document(envelope.clone());
        let mut state = SyncState::new(Uuid::new_v4().to_string());
        let outcome = reconcile(&local, &document, &mut state, &key, 10).unwrap();
        document.records = outcome.records;
        let bytes = encode_document(&document).unwrap();
        let parsed = decode_document(&bytes).unwrap();
        assert_eq!(parsed, document);

        let mut mismatch = document.clone();
        let existing_key = mismatch.records.keys().next().unwrap().clone();
        let mut moved = mismatch.records.remove(&existing_key).unwrap();
        moved.id = Uuid::new_v4().to_string();
        mismatch.records.insert(existing_key, moved);
        assert!(encode_document(&mismatch).is_err());

        assert!(decode_document(b"not json").is_err());
        assert!(decode_document(&vec![b' '; MAX_DOCUMENT_BYTES + 1]).is_err());

        // Versions 1 through 4 documents remain readable, while version 5 and
        // version 0 are refused. (A version-2 envelope downgraded to 1 is
        // rejected by the key unwrap, not by parsing.)
        for version in [LEGACY_DOCUMENT_VERSION, 2, 3, DOCUMENT_VERSION] {
            let mut readable = document.clone();
            readable.version = version;
            let bytes = encode_document(&readable).unwrap();
            assert_eq!(decode_document(&bytes).unwrap().version, version);
        }
        let mut future = document.clone();
        future.version = DOCUMENT_VERSION + 1;
        assert!(encode_document(&future).is_err());
        assert!(decode_document(&serde_json::to_vec(&future).unwrap()).is_err());
        let mut zero = document.clone();
        zero.version = 0;
        assert!(encode_document(&zero).is_err());
        assert!(decode_document(&serde_json::to_vec(&zero).unwrap()).is_err());
    }

    #[test]
    fn agent_record_kind_uses_its_wire_name() {
        assert_eq!(
            serde_json::to_string(&RecordKind::Agent).unwrap(),
            "\"agent\""
        );
        assert_eq!(
            serde_json::from_str::<RecordKind>("\"agent\"").unwrap(),
            RecordKind::Agent
        );
        assert_eq!(RecordKind::Agent.as_str(), "agent");
        assert_eq!(RecordKind::parse("agent"), Some(RecordKind::Agent));
        let id = Uuid::new_v4().to_string();
        assert_eq!(record_key(RecordKind::Agent, &id), format!("agent:{id}"));
        assert_eq!(
            split_record_key(&format!("agent:{id}")),
            Some((RecordKind::Agent, id.as_str()))
        );
    }

    #[test]
    fn version_four_document_round_trips_include_agent() {
        let (_, envelope) = crypto();
        for include_agent in [false, true] {
            let mut document = empty_document(envelope.clone());
            document.include_agent = include_agent;
            let bytes = encode_document(&document).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["version"], 4);
            assert_eq!(value["includeAgent"], include_agent);
            let parsed = decode_document(&bytes).unwrap();
            assert_eq!(parsed.include_agent, include_agent);
            assert_eq!(parsed, document);
        }
    }

    #[test]
    fn older_documents_ignore_a_tampered_include_agent_flag() {
        let (_, envelope) = crypto();
        let mut document = empty_document(envelope);
        document.version = 3;
        document.include_credentials = true;

        // A genuine version-3 document has no includeAgent field.
        let mut value = serde_json::to_value(&document).unwrap();
        value.as_object_mut().unwrap().remove("includeAgent");
        let parsed = decode_document(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(parsed.version, 3);
        assert!(!parsed.include_agent);

        // Injecting includeAgent: true into a version-3 document is ignored.
        value
            .as_object_mut()
            .unwrap()
            .insert("includeAgent".to_string(), serde_json::Value::Bool(true));
        let parsed = decode_document(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(parsed.version, 3);
        assert!(!parsed.include_agent);
    }
}
