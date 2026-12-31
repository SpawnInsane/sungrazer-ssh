//! Encrypted device backups.
//!
//! A plain backup (version 1) carries devices only. When the operator chooses
//! to include saved logins during export, the desktop app writes a version-2
//! backup: the exported devices keep their login links through an export-local
//! `credentialKey`, and a `credentials` block holds the passwords saved for
//! those devices plus every login in the vault, encrypted under a passphrase
//! the operator enters at export time.
//!
//! Passwords are read from the operating-system credential store in Rust and
//! only exist in plaintext inside the encrypted payload; they never cross the
//! IPC boundary into the web view, are never logged, and are zeroized after the
//! payload is encrypted or stored. The payload is protected with a key derived
//! by `bcrypt_pbkdf`, AES-256-CBC for confidentiality, and HMAC-SHA256 over the
//! metadata and ciphertext so a wrong passphrase or a modified backup is
//! rejected before anything is imported.

use aes::Aes256;
use cbc::cipher::{
    BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Write,
    path::Path,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use tauri::Manager;
use tauri_plugin_dialog::DialogExt;
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::profiles::{BackupDevice, Profiles};
use crate::vault::{
    CredentialScope, ExportedVaultCredential, ImportLoginError, Vault,
};

const FORMAT: &str = "sungrazer-credentials";
const FORMAT_VERSION: u32 = 1;
const KDF: &str = "bcrypt-pbkdf";
const CIPHER: &str = "aes-256-cbc";
const MAC: &str = "hmac-sha256";
const BCRYPT_ROUNDS: u32 = 16;
/// 32-byte AES key followed by a 32-byte HMAC key.
const DERIVED_LEN: usize = 64;
const SALT_LEN: usize = 16;
const IV_LEN: usize = 16;
const TAG_LEN: usize = 32;
const MAX_CREDENTIALS: usize = 5000;
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

/// Sentinel returned by the decrypt command when the passphrase did not open
/// the payload; the web view maps it back to the passphrase prompt.
pub(crate) const WRONG_PASSPHRASE: &str = "wrong-passphrase";

fn damaged() -> String {
    "This backup's saved logins are damaged or could not be read.".into()
}

fn unsupported() -> String {
    "This backup's saved logins use an unsupported format.".into()
}

/// One encrypted credential block inside a version-2 backup.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedCredentials {
    pub format: String,
    pub version: u32,
    pub kdf: String,
    pub rounds: u32,
    pub salt: String,
    pub iv: String,
    pub cipher: String,
    pub mac: String,
    pub data: String,
    pub tag: String,
    pub export_id: String,
    /// Number of saved logins in the encrypted payload, for progress messages.
    pub count: u32,
}

#[derive(Serialize)]
struct PlainCredentialView<'a> {
    key: &'a str,
    name: &'a str,
    username: &'a str,
    scope: CredentialScope,
    password: &'a str,
}

#[derive(Deserialize)]
struct StoredCredential {
    key: String,
    name: String,
    username: String,
    #[serde(default)]
    scope: CredentialScope,
    password: String,
}

/// A saved login opened from a backup, still carrying its zeroized password.
pub(crate) struct DecryptedCredential {
    pub key: String,
    pub name: String,
    pub username: String,
    pub scope: CredentialScope,
    pub password: Zeroizing<String>,
}

/// A passphrase is required whenever saved logins are included in an export.
pub(crate) fn validate_export_passphrase(passphrase: &str) -> Result<(), String> {
    if passphrase.chars().count() < 8 {
        return Err("Use a passphrase of at least 8 characters.".into());
    }
    if passphrase.len() > 1024 {
        return Err("Use a passphrase of at most 1,024 bytes.".into());
    }
    if passphrase.contains('\0') {
        return Err("Use a passphrase without null characters.".into());
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return Err(damaged());
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16).ok_or_else(damaged)?;
        let low = (pair[1] as char).to_digit(16).ok_or_else(damaged)?;
        bytes.push((high * 16 + low) as u8);
    }
    Ok(bytes)
}

fn derive_keys(passphrase: &str, salt: &[u8]) -> Zeroizing<[u8; DERIVED_LEN]> {
    let mut derived = Zeroizing::new([0u8; DERIVED_LEN]);
    crate::settings_export::bcrypt_pbkdf(
        passphrase.as_bytes(),
        salt,
        BCRYPT_ROUNDS,
        &mut derived[..],
    );
    derived
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; TAG_LEN] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for index in 0..64 {
        ipad[index] ^= key_block[index];
        opad[index] ^= key_block[index];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    let mut output = [0u8; TAG_LEN];
    output.copy_from_slice(&outer.finalize());
    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    output
}

fn mac_input(
    salt: &[u8],
    iv: &[u8],
    export_id: &str,
    count: u32,
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut input = Vec::with_capacity(64 + salt.len() + iv.len() + ciphertext.len());
    input.extend_from_slice(b"sungrazer-credentials-v1\0");
    input.extend_from_slice(salt);
    input.extend_from_slice(iv);
    input.extend_from_slice(export_id.as_bytes());
    input.extend_from_slice(&count.to_be_bytes());
    input.extend_from_slice(ciphertext);
    input
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

pub(crate) fn encrypt_credentials(
    entries: &[ExportedVaultCredential],
    passphrase: &str,
    export_id: Uuid,
) -> Result<EncryptedCredentials, String> {
    validate_export_passphrase(passphrase)?;
    if entries.len() > MAX_CREDENTIALS {
        return Err("Export up to 5,000 saved logins at a time.".into());
    }
    // Keys are assigned by the export's stable order, not by local vault ids.
    let keys: Vec<String> = (0..entries.len())
        .map(|index| format!("backup:login:{}", index + 1))
        .collect();
    let views: Vec<_> = entries
        .iter()
        .zip(&keys)
        .map(|(entry, key)| PlainCredentialView {
            key,
            name: &entry.name,
            username: &entry.username,
            scope: entry.scope,
            password: entry.password.as_str(),
        })
        .collect();
    let mut plaintext = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *plaintext, &views)
        .map_err(|err| format!("Could not protect the saved logins: {err}"))?;

    let salt = Uuid::new_v4().into_bytes();
    let iv = Uuid::new_v4().into_bytes();
    let derived = derive_keys(passphrase, &salt);
    let (key, mac_key) = derived.split_at(32);
    // Allocate the padded output ourselves: `encrypt_padded_vec` is gated on
    // cipher's `alloc` feature, which is not enabled on every platform.
    let mut padded = Zeroizing::new(vec![0u8; plaintext.len() + 16]);
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(key, &iv)
        .map_err(|_| "Could not protect the saved logins.".to_string())?
        .encrypt_padded_b2b::<Pkcs7>(plaintext.as_slice(), &mut padded[..])
        .map_err(|_| "Could not protect the saved logins.".to_string())?
        .to_vec();
    let export_id = export_id.to_string();
    let count = u32::try_from(entries.len())
        .map_err(|_| "Too many saved logins to export.".to_string())?;
    let tag = hmac_sha256(
        mac_key,
        &mac_input(&salt, &iv, &export_id, count, &ciphertext),
    );
    // Counts and algorithm names only; never the passphrase or plaintext.
    crate::diagnostics::debug(
        "backup",
        format!(
            "encrypt credentials: {count} login(s), {} ciphertext byte(s), kdf {KDF} rounds {BCRYPT_ROUNDS}, cipher {CIPHER}",
            ciphertext.len()
        ),
    );
    Ok(EncryptedCredentials {
        format: FORMAT.into(),
        version: FORMAT_VERSION,
        kdf: KDF.into(),
        rounds: BCRYPT_ROUNDS,
        salt: hex_encode(&salt),
        iv: hex_encode(&iv),
        cipher: CIPHER.into(),
        mac: MAC.into(),
        data: hex_encode(&ciphertext),
        tag: hex_encode(&tag),
        export_id,
        count,
    })
}

pub(crate) fn decrypt_credentials(
    encrypted: &EncryptedCredentials,
    passphrase: &str,
) -> Result<Vec<DecryptedCredential>, String> {
    if encrypted.format != FORMAT
        || encrypted.version != FORMAT_VERSION
        || encrypted.kdf != KDF
        || encrypted.cipher != CIPHER
        || encrypted.mac != MAC
        || encrypted.rounds != BCRYPT_ROUNDS
    {
        return Err(unsupported());
    }
    if encrypted.export_id.len() > 64 || Uuid::parse_str(&encrypted.export_id).is_err() {
        return Err(damaged());
    }
    if encrypted.salt.len() != SALT_LEN * 2
        || encrypted.iv.len() != IV_LEN * 2
        || encrypted.tag.len() != TAG_LEN * 2
        || encrypted.data.len() < 32
        || encrypted.data.len() > MAX_PAYLOAD * 2
        || !encrypted.data.len().is_multiple_of(32)
    {
        return Err(damaged());
    }
    let salt = hex_decode(&encrypted.salt)?;
    let iv = hex_decode(&encrypted.iv)?;
    let data = hex_decode(&encrypted.data)?;
    let tag = hex_decode(&encrypted.tag)?;
    if salt.len() != SALT_LEN
        || iv.len() != IV_LEN
        || tag.len() != TAG_LEN
        || data.is_empty()
        || !data.len().is_multiple_of(16)
        || data.len() > MAX_PAYLOAD
    {
        return Err(damaged());
    }
    if encrypted.count as usize > MAX_CREDENTIALS {
        return Err(damaged());
    }
    let derived = derive_keys(passphrase, &salt);
    let (key, mac_key) = derived.split_at(32);
    let expected = hmac_sha256(
        mac_key,
        &mac_input(&salt, &iv, &encrypted.export_id, encrypted.count, &data),
    );
    if !constant_time_eq(&expected, &tag) {
        crate::diagnostics::debug("backup", "credential decrypt: mac mismatch (wrong passphrase or modified payload)");
        return Err(WRONG_PASSPHRASE.into());
    }
    let mut buffer = Zeroizing::new(data);
    let plaintext = Zeroizing::new(
        cbc::Decryptor::<Aes256>::new_from_slices(key, &iv)
            .map_err(|_| damaged())?
            .decrypt_padded::<Pkcs7>(&mut buffer[..])
            .map_err(|_| damaged())?
            .to_vec(),
    );
    if plaintext.len() > MAX_PAYLOAD {
        return Err(damaged());
    }
    let stored: Vec<StoredCredential> =
        serde_json::from_slice(&plaintext).map_err(|_| damaged())?;
    if stored.len() > MAX_CREDENTIALS || stored.len() as u32 != encrypted.count {
        return Err(damaged());
    }
    let mut seen = HashSet::new();
    let mut credentials = Vec::with_capacity(stored.len());
    for entry in stored {
        if entry.key.is_empty()
            || entry.key.chars().count() > 300
            || entry.name.chars().count() > 80
            || entry.name.is_empty()
            || !seen.insert(entry.key.clone())
        {
            return Err(damaged());
        }
        credentials.push(DecryptedCredential {
            key: entry.key,
            name: entry.name,
            username: entry.username,
            scope: entry.scope,
            password: Zeroizing::new(entry.password),
        });
    }
    crate::diagnostics::debug(
        "backup",
        format!("credential decrypt: {} login(s) recovered", credentials.len()),
    );
    Ok(credentials)
}

/// Appearance settings carried in a device/settings backup.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportedAppearance {
    pub theme: String,
    pub accent: String,
    pub ui: ExportedUiAppearance,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_schemes: Vec<ExportedCustomScheme>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportedCustomScheme {
    pub id: String,
    pub name: String,
    pub theme: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportedUiAppearance {
    pub font_size: u8,
    pub line_height: f64,
    pub density: String,
}

impl ExportedAppearance {
    fn validate(&self) -> Result<(), String> {
        const THEMES: [&str; 6] = ["midnight", "graphite", "paper", "high-contrast", "system", "terminal"];
        if !THEMES.contains(&self.theme.as_str()) {
            return Err(format!("Unknown appearance theme \"{}\".", self.theme));
        }
        let accent = self.accent.as_str();
        let hex = |text: &str| !text.is_empty() && text.chars().all(|c| c.is_ascii_hexdigit());
        if !accent.is_empty() && !(accent.len() == 7 && accent.starts_with('#') && hex(&accent[1..])) {
            return Err(format!("Invalid accent colour \"{accent}\"."));
        }
        if !(12..=18).contains(&self.ui.font_size) {
            return Err("UI font size must be between 12 and 18.".into());
        }
        if !(1.2..=1.8).contains(&self.ui.line_height) {
            return Err("UI line height must be between 1.2 and 1.8.".into());
        }
        if !matches!(self.ui.density.as_str(), "comfortable" | "compact") {
            return Err(format!("Unknown UI density \"{}\".", self.ui.density));
        }
        if self.custom_schemes.len() > 100 {
            return Err("A backup can carry up to 100 custom colour schemes.".into());
        }
        const SLOTS: [&str; 26] = [
            "foreground", "background", "cursor", "cursorAccent",
            "selectionBackground", "selectionForeground", "selectionInactiveBackground",
            "scrollbarSliderBackground", "scrollbarSliderHoverBackground", "scrollbarSliderActiveBackground",
            "black", "red", "green", "yellow", "blue", "magenta", "cyan", "white",
            "brightBlack", "brightRed", "brightGreen", "brightYellow",
            "brightBlue", "brightMagenta", "brightCyan", "brightWhite",
        ];
        let mut seen = std::collections::BTreeSet::new();
        for scheme in &self.custom_schemes {
            let valid_id = scheme.id.starts_with("custom-")
                && scheme.id.len() <= 100
                && scheme.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            if !valid_id || !seen.insert(scheme.id.as_str()) {
                return Err(format!("Invalid custom colour scheme id \"{}\".", scheme.id));
            }
            if scheme.name.trim().is_empty() || scheme.name.chars().count() > 80 {
                return Err("Use custom colour scheme names of at most 80 characters.".into());
            }
            if scheme.theme.is_empty() {
                return Err("A custom colour scheme carried no colours.".into());
            }
            for (slot, value) in &scheme.theme {
                let valid_slot = SLOTS.iter().any(|known| known == slot);
                let valid_hex = value.len() == 7
                    && value.starts_with('#')
                    && value[1..].chars().all(|c| c.is_ascii_hexdigit());
                if !valid_slot || !valid_hex {
                    return Err(format!("Invalid custom colour scheme entry \"{slot}\"."));
                }
            }
        }
        Ok(())
    }
}

fn attach_appearance(
    mut document: Value,
    appearance: Option<ExportedAppearance>,
) -> Result<Value, String> {
    if let Some(appearance) = appearance {
        appearance.validate()?;
        let value = serde_json::to_value(appearance)
            .map_err(|err| format!("Could not encode appearance settings: {err}"))?;
        if let Some(object) = document.as_object_mut() {
            object.insert("appearance".into(), value);
        }
    }
    Ok(document)
}

/// Build the backup document. `credentials` present means the operator chose
/// to include saved logins, so the backup becomes version 2 and every exported
/// device that used one keeps an export-local credential key.
pub(crate) fn build_backup_document(
    devices: Vec<BackupDevice>,
    credentials: Option<Vec<ExportedVaultCredential>>,
    passphrase: &str,
    appearance: Option<ExportedAppearance>,
) -> Result<(Value, usize), String> {
    let Some(credentials) = credentials else {
        let values: Vec<_> = devices.into_iter().map(|device| device.fields).collect();
        crate::diagnostics::debug(
            "backup",
            format!(
                "build backup document: version 1, {} device(s), no saved logins, appearance: {}",
                values.len(),
                if appearance.is_some() { "yes" } else { "no" }
            ),
        );
        return Ok((attach_appearance(json!({ "version": 1, "devices": values }), appearance)?, 0));
    };
    validate_export_passphrase(passphrase)?;
    crate::diagnostics::debug(
        "backup",
        format!(
            "build backup document: version 2, {} device(s), {} saved login(s), passphrase supplied: yes, appearance: {}",
            devices.len(),
            credentials.len(),
            if appearance.is_some() { "yes" } else { "no" }
        ),
    );
    let keys: HashMap<Uuid, String> = credentials
        .iter()
        .enumerate()
        .map(|(index, credential)| (credential.id, format!("backup:login:{}", index + 1)))
        .collect();
    let values: Vec<_> = devices
        .into_iter()
        .map(|device| {
            let mut fields = device.fields;
            if let Some(key) = device
                .credential_id
                .and_then(|id| keys.get(&id))
            {
                if let Some(object) = fields.as_object_mut() {
                    object.insert("credentialKey".into(), Value::String(key.clone()));
                }
            }
            fields
        })
        .collect();
    let encrypted = encrypt_credentials(&credentials, passphrase, Uuid::new_v4())?;
    let count = encrypted.count as usize;
    Ok((
        attach_appearance(
            json!({ "version": 2, "devices": values, "credentials": encrypted }),
            appearance,
        )?,
        count,
    ))
}

fn write_document(path: &Path, document: &Value) -> Result<(), String> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or("Choose a folder for the export.")?;
    let mut temporary = NamedTempFile::new_in(directory)
        .map_err(|err| format!("Could not write the export: {err}"))?;
    serde_json::to_writer_pretty(&mut temporary, document)
        .map_err(|err| format!("Could not write the export: {err}"))?;
    temporary
        .write_all(b"\n")
        .map_err(|err| format!("Could not write the export: {err}"))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|err| format!("Could not write the export: {err}"))?;
    temporary
        .persist(path)
        .map_err(|err| format!("Could not write the export: {err}"))?;
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportOutcome {
    pub saved: bool,
    pub devices: usize,
    pub credentials: usize,
}

#[tauri::command]
pub async fn export_device_backup(
    app: tauri::AppHandle,
    ids: Option<Vec<Uuid>>,
    redact: bool,
    include_credentials: bool,
    passphrase: String,
    appearance: Option<ExportedAppearance>,
) -> Result<ExportOutcome, String> {
    let passphrase = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        crate::diagnostics::debug(
            "backup",
            format!(
                "backup export start: {}, {}, {}, passphrase supplied: {}",
                match &ids {
                    Some(ids) => format!("{} selected device id(s)", ids.len()),
                    None => "all devices".to_owned(),
                },
                if redact { "redacted" } else { "full" },
                if include_credentials { "with saved logins" } else { "devices only" },
                if passphrase.is_empty() { "no" } else { "yes" }
            ),
        );
        if include_credentials {
            validate_export_passphrase(&passphrase)?;
        }
        let selected = ids.map(|ids| ids.into_iter().collect::<HashSet<_>>());
        let store = app.state::<Profiles>();
        let devices = store.export_devices(selected.as_ref(), redact)?;
        if devices.is_empty() {
            return Err("There are no saved devices to export.".into());
        }
        let (title, filename) = if include_credentials {
            (
                "Device backup with saved logins",
                "sungrazer-ssh-devices-with-logins.json",
            )
        } else {
            ("Device backup", "sungrazer-ssh-devices.json")
        };
        let Some(path) = app
            .dialog()
            .file()
            .set_title(title)
            .set_file_name(filename)
            .add_filter(title, &["json"])
            .blocking_save_file()
        else {
            crate::diagnostics::debug("backup", "backup export cancelled at the save dialog");
            return Ok(ExportOutcome {
                saved: false,
                devices: 0,
                credentials: 0,
            });
        };
        let path = path.into_path().map_err(|err| err.to_string())?;
        let credentials = if include_credentials {
            let references: HashSet<Uuid> = devices
                .iter()
                .filter_map(|device| device.credential_id)
                .collect();
            let vault = app.state::<Vault>();
            Some(vault.export_credentials(&references)?)
        } else {
            None
        };
        let (document, credential_count) =
            build_backup_document(devices, credentials, &passphrase, appearance)?;
        write_document(&path, &document)?;
        let device_count = document["devices"]
            .as_array()
            .map(|devices| devices.len())
            .unwrap_or(0);
        crate::diagnostics::debug(
            "backup",
            format!(
                "backup export written: {device_count} device(s), {credential_count} saved login(s), version {}, destination {}",
                document["version"].as_u64().unwrap_or(0),
                path.display()
            ),
        );
        Ok(ExportOutcome {
            saved: true,
            devices: device_count,
            credentials: credential_count,
        })
    })
    .await
    .map_err(|_| "Could not complete the export.".to_string())?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupCredentialImport {
    /// Export-local credential key to the vault id it was stored as.
    pub ids: BTreeMap<String, Uuid>,
    pub imported: usize,
    pub skipped: usize,
}

static IMPORT_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static LAST_IMPORT_START_MS: AtomicU64 = AtomicU64::new(0);
const IMPORT_COOLDOWN_MS: u64 = 750;

struct ImportSlot;

impl Drop for ImportSlot {
    fn drop(&mut self) {
        IMPORT_IN_FLIGHT.store(false, Ordering::Release);
    }
}

/// Keep passphrase-backed imports single-flight and spaced apart so a
/// compromised web view cannot call the bcrypt derivation in a tight loop.
fn acquire_import_slot() -> Result<ImportSlot, String> {
    if IMPORT_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("A saved login import is already running.".into());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);
    let last = LAST_IMPORT_START_MS.load(Ordering::Acquire);
    if now.saturating_sub(last) < IMPORT_COOLDOWN_MS {
        IMPORT_IN_FLIGHT.store(false, Ordering::Release);
        return Err("Wait a moment before importing saved logins again.".into());
    }
    LAST_IMPORT_START_MS.store(now, Ordering::Release);
    Ok(ImportSlot)
}

#[tauri::command]
pub async fn import_backup_credentials(
    app: tauri::AppHandle,
    passphrase: String,
    credentials: EncryptedCredentials,
) -> Result<BackupCredentialImport, String> {
    let slot = acquire_import_slot()?;
    crate::diagnostics::debug(
        "backup",
        format!(
            "backup credential import start: {} login(s) claimed, passphrase supplied: {}",
            credentials.count,
            if passphrase.is_empty() { "no" } else { "yes" }
        ),
    );
    let passphrase = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        let _slot = slot;
        let entries = decrypt_credentials(&credentials, &passphrase)?;
        let export_id = Uuid::parse_str(&credentials.export_id).map_err(|_| damaged())?;
        let source = format!("backup:{export_id}");
        let vault = app.state::<Vault>();
        let mut ids = BTreeMap::new();
        let mut imported = 0;
        let mut skipped = 0;
        for entry in entries {
            match vault.import_login_tracked(
                &entry.key,
                &source,
                &entry.name,
                &entry.username,
                &entry.password,
                entry.scope,
            ) {
                Ok(stored) => {
                    // A duplicate is refreshed in place and still bound to its
                    // device, so it counts as imported rather than left out.
                    ids.insert(entry.key, stored.id);
                    imported += 1;
                }
                // Benign per-entry data problems stay reported as skipped, but
                // a storage, permission or locked-store failure must fail the
                // whole command so the UI keeps the backup and the operator
                // can retry after fixing the environment.
                Err(ImportLoginError::Skipped(_)) => skipped += 1,
                Err(ImportLoginError::Failed(message)) => return Err(message),
            }
        }
        crate::diagnostics::debug(
            "backup",
            format!("backup credential import finished: {imported} imported, {skipped} skipped"),
        );
        Ok(BackupCredentialImport {
            ids,
            imported,
            skipped,
        })
    })
    .await
    .map_err(|_| "Could not complete the saved login import.".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential(name: &str, username: &str, password: &str, scope: CredentialScope) -> ExportedVaultCredential {
        ExportedVaultCredential {
            id: Uuid::new_v4(),
            name: name.into(),
            username: username.into(),
            scope,
            password: Zeroizing::new(password.into()),
        }
    }

    fn device(fields: Value, credential_id: Option<Uuid>) -> BackupDevice {
        BackupDevice {
            credential_id,
            fields,
        }
    }

    fn decrypt_error(
        result: Result<Vec<DecryptedCredential>, String>,
    ) -> String {
        match result {
            Err(error) => error,
            Ok(_) => panic!("expected the credentials to be rejected"),
        }
    }

    #[test]
    fn requires_a_passphrase_of_eight_characters() {
        assert!(validate_export_passphrase("").is_err());
        assert!(validate_export_passphrase("short").is_err());
        assert!(validate_export_passphrase("1234567").is_err());
        assert!(validate_export_passphrase("12345678").is_ok());
        assert!(validate_export_passphrase("a passphrase with spaces").is_ok());
    }

    #[test]
    fn round_trips_saved_logins_under_a_passphrase() {
        let export_id = Uuid::new_v4();
        let entries = vec![
            credential("Router", "admin", "p@ss w0rd \u{2713}", CredentialScope::Shared),
            credential("Console", "", "session-secret", CredentialScope::Session),
        ];
        let encrypted = encrypt_credentials(&entries, "correct horse", export_id).unwrap();
        assert_eq!(encrypted.count, 2);
        let serialized = serde_json::to_string(&encrypted).unwrap();
        assert!(!serialized.contains("session-secret"));
        assert!(!serialized.contains("p@ss"));

        let decrypted = decrypt_credentials(&encrypted, "correct horse").unwrap();
        assert_eq!(decrypted.len(), 2);
        assert_eq!(decrypted[0].key, "backup:login:1");
        assert_eq!(decrypted[0].name, "Router");
        assert_eq!(decrypted[0].username, "admin");
        assert_eq!(decrypted[0].password.as_str(), "p@ss w0rd \u{2713}");
        assert_eq!(decrypted[0].scope, CredentialScope::Shared);
        assert_eq!(decrypted[1].scope, CredentialScope::Session);
    }

    #[test]
    fn rejects_a_wrong_passphrase_or_a_modified_payload() {
        let entries = vec![credential("Router", "admin", "secret", CredentialScope::Shared)];
        let encrypted = encrypt_credentials(&entries, "correct horse", Uuid::new_v4()).unwrap();
        assert_eq!(
            decrypt_error(decrypt_credentials(&encrypted, "wrong horse")),
            WRONG_PASSPHRASE
        );

        let mut changed_data = encrypted.clone();
        let mut bytes = hex_decode(&changed_data.data).unwrap();
        bytes[0] ^= 1;
        changed_data.data = hex_encode(&bytes);
        assert_eq!(
            decrypt_error(decrypt_credentials(&changed_data, "correct horse")),
            WRONG_PASSPHRASE
        );

        let mut changed_id = encrypted.clone();
        changed_id.export_id = Uuid::new_v4().to_string();
        assert_eq!(
            decrypt_error(decrypt_credentials(&changed_id, "correct horse")),
            WRONG_PASSPHRASE
        );

        let mut changed_count = encrypted.clone();
        changed_count.count += 1;
        assert_eq!(
            decrypt_error(decrypt_credentials(&changed_count, "correct horse")),
            WRONG_PASSPHRASE
        );
    }

    #[test]
    fn rejects_unsupported_or_damaged_credential_blocks() {
        let entries = vec![credential("Router", "admin", "secret", CredentialScope::Shared)];
        let encrypted = encrypt_credentials(&entries, "correct horse", Uuid::new_v4()).unwrap();
        let mut newer = encrypted.clone();
        newer.version = 2;
        assert_eq!(decrypt_error(decrypt_credentials(&newer, "correct horse")), unsupported());
        let mut bad_salt = encrypted.clone();
        bad_salt.salt = "00".into();
        assert_eq!(decrypt_error(decrypt_credentials(&bad_salt, "correct horse")), damaged());
    }

    #[test]
    fn a_plain_backup_stays_version_one() {
        let stored = device(json!({"name": "Core", "host": "core.example"}), Some(Uuid::new_v4()));
        let (document, count) = build_backup_document(vec![stored], None, "", None).unwrap();
        assert_eq!(count, 0);
        assert_eq!(document["version"], 1);
        assert!(document.get("credentials").is_none());
        assert!(document["devices"][0].get("credentialKey").is_none());
    }

    #[test]
    fn an_encrypted_backup_links_devices_to_opaque_credential_keys() {
        let login = credential("Core login", "admin", "secret-password", CredentialScope::Shared);
        let login_id = login.id;
        let devices = vec![
            device(json!({"name": "Core", "host": "core.example"}), Some(login_id)),
            device(json!({"name": "Edge", "host": "edge.example"}), None),
        ];
        let (document, count) =
            build_backup_document(devices, Some(vec![login]), "correct horse", None).unwrap();
        assert_eq!(count, 1);
        assert_eq!(document["version"], 2);
        assert_eq!(document["devices"][0]["credentialKey"], "backup:login:1");
        assert!(document["devices"][1].get("credentialKey").is_none());
        let text = serde_json::to_string(&document).unwrap();
        assert!(!text.contains("secret-password"));
        let encrypted: EncryptedCredentials =
            serde_json::from_value(document["credentials"].clone()).unwrap();
        let decrypted = decrypt_credentials(&encrypted, "correct horse").unwrap();
        assert_eq!(decrypted[0].password.as_str(), "secret-password");
    }

    #[test]
    fn including_saved_logins_requires_a_passphrase() {
        let login = credential("Core login", "admin", "secret-password", CredentialScope::Shared);
        let devices = vec![device(json!({"name": "Core"}), Some(login.id))];
        let error = build_backup_document(devices, Some(vec![login]), "", None).unwrap_err();
        assert!(error.contains("passphrase"));
    }

    #[test]
    fn a_backup_carries_and_validates_appearance_settings() {
        let appearance = ExportedAppearance {
            theme: "graphite".into(),
            accent: "#7aa2f7".into(),
            ui: ExportedUiAppearance {
                font_size: 16,
                line_height: 1.6,
                density: "compact".into(),
            },
            custom_schemes: Vec::new(),
        };
        let (document, _) =
            build_backup_document(Vec::new(), None, "", Some(appearance.clone())).unwrap();
        assert_eq!(document["appearance"]["theme"], "graphite");
        assert_eq!(document["appearance"]["ui"]["fontSize"], 16);
        let parsed: ExportedAppearance =
            serde_json::from_value(document["appearance"].clone()).unwrap();
        assert_eq!(parsed, appearance);

        let bad = ExportedAppearance {
            theme: "unknown".into(),
            accent: appearance.accent.clone(),
            ui: appearance.ui.clone(),
            custom_schemes: Vec::new(),
        };
        assert!(build_backup_document(Vec::new(), None, "", Some(bad)).is_err());

        let mut with_scheme = appearance.clone();
        with_scheme.custom_schemes.push(ExportedCustomScheme {
            id: "custom-soft".into(),
            name: "Softy".into(),
            theme: std::collections::BTreeMap::from([
                ("background".to_string(), "#101010".to_string()),
                ("foreground".to_string(), "#eeeeee".to_string()),
            ]),
        });
        let (document, _) =
            build_backup_document(Vec::new(), None, "", Some(with_scheme)).unwrap();
        assert_eq!(document["appearance"]["customSchemes"][0]["id"], "custom-soft");
        let mut broken_scheme = appearance.clone();
        broken_scheme.custom_schemes.push(ExportedCustomScheme {
            id: "custom-soft".into(),
            name: "Softy".into(),
            theme: std::collections::BTreeMap::from([("background".to_string(), "nope".to_string())]),
        });
        assert!(build_backup_document(Vec::new(), None, "", Some(broken_scheme)).is_err());
    }
}
