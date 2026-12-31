//! End-to-end encryption for the device-library sync feature.
//!
//! The sync passphrase never leaves the machine: Argon2id derives a key that
//! wraps a random 256-bit data key, and every synced record is sealed with
//! XChaCha20-Poly1305 under that data key. The server (or the cloud folder)
//! only ever sees ciphertext and opaque identifiers.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Generate, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const SYNC_KDF_ALGORITHM: &str = "argon2id";
pub const PRODUCTION_MEMORY_KIB: u32 = 64 * 1024;
pub const PRODUCTION_ITERATIONS: u32 = 3;
pub const PRODUCTION_PARALLELISM: u32 = 1;

const SALT_LEN: usize = 16;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const RECOVERY_BYTES: usize = 32;
const MAX_MEMORY_KIB: u32 = 512 * 1024;
const MAX_ITERATIONS: u32 = 10;
const MAX_PARALLELISM: u32 = 8;

/// Associated data used by version-1 envelopes, before the saved-login flag
/// was bound into the key wrap. Kept only to read existing syncs.
const LEGACY_KEY_AAD: &str = "sungrazer-sync-key-v1";
const LEGACY_RECOVERY_AAD: &str = "sungrazer-sync-recovery-v1";

/// Version-2 and version-3 envelopes bind whether saved logins travel with the
/// sync into the key-encryption wrap, so a storage operator cannot flip the
/// document flag. Version 3 adds workspace records without changing the wrap.
fn key_aad(include_credentials: bool) -> String {
    format!(
        "sungrazer-sync-key-v2|credentials={}",
        u8::from(include_credentials)
    )
}

fn recovery_aad(include_credentials: bool) -> String {
    format!(
        "sungrazer-sync-recovery-v2|credentials={}",
        u8::from(include_credentials)
    )
}

/// Version-4 documents bind both the saved-login flag and the AI agent flag
/// into the key-encryption wrap. The labels are protocol version 3 so that
/// they cannot collide with the credentials-only version-2 labels, and both
/// flags are always present (including `agent=0`) so neither can be dropped.
fn key_aad_v3(include_credentials: bool, include_agent: bool) -> String {
    format!(
        "sungrazer-sync-key-v3|credentials={}|agent={}",
        u8::from(include_credentials),
        u8::from(include_agent)
    )
}

fn recovery_aad_v3(include_credentials: bool, include_agent: bool) -> String {
    format!(
        "sungrazer-sync-recovery-v3|credentials={}|agent={}",
        u8::from(include_credentials),
        u8::from(include_agent)
    )
}

/// Pick the key-wrap AAD for a document version.
///
/// - version 4: dual-flag version-3 labels (`include_agent` is bound)
/// - versions 2 and 3: credentials-only version-2 labels (`include_agent` is
///   ignored, because those documents have no agent flag)
/// - version 1: legacy constant labels
fn wrapping_aad(
    version: u32,
    include_credentials: bool,
    include_agent: bool,
    recovery: bool,
) -> Result<String, String> {
    match version {
        // Version 4 binds both flags under the v3 labels only.
        4 => Ok(if recovery {
            recovery_aad_v3(include_credentials, include_agent)
        } else {
            key_aad_v3(include_credentials, include_agent)
        }),
        // Versions 2 and 3 must decrypt under the flag-bound AAD only: a
        // tampered flag fails here, and an envelope downgraded to version 1 is
        // rejected because version 1 only accepts the legacy AAD.
        2 | 3 => Ok(if recovery {
            recovery_aad(include_credentials)
        } else {
            key_aad(include_credentials)
        }),
        1 => Ok(if recovery {
            LEGACY_RECOVERY_AAD.to_string()
        } else {
            LEGACY_KEY_AAD.to_string()
        }),
        _ => Err("This is not a supported Sungrazer SSH sync file.".into()),
    }
}

/// Parameters of one passphrase-to-key derivation, stored with the envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfSettings {
    pub algorithm: String,
    /// Base64 of the random salt.
    pub salt: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

/// A nonce and ciphertext, both base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBytes {
    pub nonce: String,
    pub ciphertext: String,
}

/// The public half of a sync: everything a second device needs to try the
/// passphrase. It contains no plaintext device data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncEnvelope {
    pub kdf: KdfSettings,
    pub wrapped_key: SealedBytes,
    pub recovery_kdf: KdfSettings,
    pub recovery_wrapped_key: SealedBytes,
}

/// A 256-bit sync data key. Zeroized on drop and never printed.
pub struct SyncKey([u8; KEY_LEN]);

impl SyncKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(self.0))
    }

    pub fn from_base64(text: &str) -> Result<Self, String> {
        let bytes = STANDARD
            .decode(text.trim())
            .map_err(|_| "The stored sync key is not valid.".to_string())?;
        let array: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| "The stored sync key has the wrong length.".to_string())?;
        Ok(Self(array))
    }
}

impl std::fmt::Debug for SyncKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SyncKey(<redacted>)")
    }
}

impl Drop for SyncKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Fill an array from the operating system's random source.
fn random_bytes<const N: usize>() -> [u8; N] {
    <[u8; N] as Generate>::generate()
}

/// A new sync passphrase must be long enough to make Argon2id worthwhile.
pub fn validate_new_passphrase(passphrase: &str) -> Result<(), String> {
    let length = passphrase.chars().count();
    if length < 10 {
        return Err("Use a sync passphrase of at least 10 characters.".into());
    }
    if length > 256 {
        return Err("Use a sync passphrase of up to 256 characters.".into());
    }
    if passphrase.chars().any(char::is_control) {
        return Err("The sync passphrase cannot contain control characters.".into());
    }
    Ok(())
}

fn derive_kek(secret: &str, kdf: &KdfSettings) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    if kdf.algorithm != SYNC_KDF_ALGORITHM {
        return Err("The sync uses a key derivation this app cannot read.".into());
    }
    if kdf.memory_kib < 8
        || kdf.memory_kib > MAX_MEMORY_KIB
        || kdf.iterations == 0
        || kdf.iterations > MAX_ITERATIONS
        || kdf.parallelism == 0
        || kdf.parallelism > MAX_PARALLELISM
    {
        return Err("The sync key settings are outside the supported range.".into());
    }
    let salt = STANDARD
        .decode(&kdf.salt)
        .map_err(|_| "The sync key salt is not valid.".to_string())?;
    if salt.len() < 8 || salt.len() > 64 {
        return Err("The sync key salt has the wrong length.".into());
    }
    let params = Params::new(
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| "The sync key settings are invalid.".to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(secret.as_bytes(), &salt, &mut derived[..])
        .map_err(|_| "Could not derive the sync key.".to_string())?;
    Ok(derived)
}

fn kdf_settings(memory_kib: u32, iterations: u32, parallelism: u32) -> KdfSettings {
    KdfSettings {
        algorithm: SYNC_KDF_ALGORITHM.to_string(),
        salt: STANDARD.encode(random_bytes::<SALT_LEN>()),
        memory_kib,
        iterations,
        parallelism,
    }
}

/// Seal bytes under the sync data key with associated data binding context.
pub fn seal(key: &SyncKey, aad: &str, plaintext: &[u8]) -> Result<SealedBytes, String> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.expose())
        .map_err(|_| "The sync key is invalid.".to_string())?;
    let nonce = random_bytes::<NONCE_LEN>();
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "Could not encrypt the sync data.".to_string())?;
    Ok(SealedBytes {
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(ciphertext),
    })
}

/// Open sealed bytes, failing when the key, nonce, ciphertext or context differ.
pub fn open(key: &SyncKey, aad: &str, sealed: &SealedBytes) -> Result<Vec<u8>, String> {
    let nonce = STANDARD
        .decode(&sealed.nonce)
        .map_err(|_| "The sync data has an invalid nonce.".to_string())?;
    let nonce: XNonce = XNonce::try_from(nonce.as_slice())
        .map_err(|_| "The sync data has an invalid nonce.".to_string())?;
    let ciphertext = STANDARD
        .decode(&sealed.ciphertext)
        .map_err(|_| "The sync data has invalid ciphertext.".to_string())?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.expose())
        .map_err(|_| "The sync key is invalid.".to_string())?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "The sync data could not be decrypted.".to_string())
}

fn wrap_key(kek: &[u8; KEY_LEN], key: &SyncKey, aad: &str) -> Result<SealedBytes, String> {
    let wrap_key = SyncKey::from_bytes(*kek);
    seal(&wrap_key, aad, key.expose())
}

fn unwrap_key(
    kek: &[u8; KEY_LEN],
    wrapped: &SealedBytes,
    aad: &str,
    failure: &str,
) -> Result<SyncKey, String> {
    let wrap_key = SyncKey::from_bytes(*kek);
    let plaintext = open(&wrap_key, aad, wrapped).map_err(|_| failure.to_string())?;
    let bytes: [u8; KEY_LEN] = plaintext.try_into().map_err(|_| failure.to_string())?;
    Ok(SyncKey::from_bytes(bytes))
}

/// Create a fresh data key and the envelope that carries it, wrapped under
/// `passphrase` and under a newly generated recovery code. Returns the key,
/// the envelope and the one-time recovery code.
/// Kept for tests of the credentials-only (v2/v3) envelope shape; production
/// creation uses [`create_envelope_with_options`].
#[cfg(test)]
pub fn create_envelope(
    passphrase: &str,
    include_credentials: bool,
) -> Result<(SyncKey, SyncEnvelope, String), String> {
    create_envelope_with(
        passphrase,
        PRODUCTION_MEMORY_KIB,
        PRODUCTION_ITERATIONS,
        PRODUCTION_PARALLELISM,
        include_credentials,
    )
}

/// Same as [`create_envelope`] with explicit KDF cost, for fast unit tests.
/// Preserves the credentials-only version-2 AAD for existing callers.
#[cfg(test)]
pub(crate) fn create_envelope_with(
    passphrase: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    include_credentials: bool,
) -> Result<(SyncKey, SyncEnvelope, String), String> {
    validate_new_passphrase(passphrase)?;
    let key = SyncKey::from_bytes(random_bytes::<KEY_LEN>());
    let recovery_code = format_recovery_code(&hex_upper(&random_bytes::<RECOVERY_BYTES>()));
    let envelope = build_envelope(
        &key,
        passphrase,
        &recovery_code,
        memory_kib,
        iterations,
        parallelism,
        include_credentials,
    )?;
    Ok((key, envelope, recovery_code))
}

/// Create a version-4 data key and envelope. New documents always bind both
/// `include_credentials` and `include_agent` under the dual-flag version-3
/// labels, even when `include_agent` is false.
pub fn create_envelope_with_options(
    passphrase: &str,
    include_credentials: bool,
    include_agent: bool,
) -> Result<(SyncKey, SyncEnvelope, String), String> {
    create_envelope_with_options_and_cost(
        passphrase,
        PRODUCTION_MEMORY_KIB,
        PRODUCTION_ITERATIONS,
        PRODUCTION_PARALLELISM,
        include_credentials,
        include_agent,
    )
}

/// Same as [`create_envelope_with_options`] with explicit KDF cost, for fast
/// unit tests.
pub(crate) fn create_envelope_with_options_and_cost(
    passphrase: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    include_credentials: bool,
    include_agent: bool,
) -> Result<(SyncKey, SyncEnvelope, String), String> {
    validate_new_passphrase(passphrase)?;
    let key = SyncKey::from_bytes(random_bytes::<KEY_LEN>());
    let recovery_code = format_recovery_code(&hex_upper(&random_bytes::<RECOVERY_BYTES>()));
    let envelope = build_envelope_v3(
        &key,
        passphrase,
        &recovery_code,
        memory_kib,
        iterations,
        parallelism,
        include_credentials,
        include_agent,
    )?;
    Ok((key, envelope, recovery_code))
}

/// Build a version-1 envelope whose key wrap uses the legacy constant AAD.
/// Used only by tests that need to exercise joining an existing old sync.
#[cfg(test)]
pub(crate) fn create_legacy_envelope_with(
    passphrase: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<(SyncKey, SyncEnvelope, String), String> {
    validate_new_passphrase(passphrase)?;
    let key = SyncKey::from_bytes(random_bytes::<KEY_LEN>());
    let recovery_code = format_recovery_code(&hex_upper(&random_bytes::<RECOVERY_BYTES>()));
    let envelope = build_envelope_with_aads(
        &key,
        passphrase,
        &recovery_code,
        memory_kib,
        iterations,
        parallelism,
        LEGACY_KEY_AAD,
        LEGACY_RECOVERY_AAD,
    )?;
    Ok((key, envelope, recovery_code))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn build_envelope(
    key: &SyncKey,
    passphrase: &str,
    recovery_code: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    include_credentials: bool,
) -> Result<SyncEnvelope, String> {
    let key_aad = key_aad(include_credentials);
    let recovery_aad = recovery_aad(include_credentials);
    build_envelope_with_aads(
        key,
        passphrase,
        recovery_code,
        memory_kib,
        iterations,
        parallelism,
        &key_aad,
        &recovery_aad,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_envelope_v3(
    key: &SyncKey,
    passphrase: &str,
    recovery_code: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    include_credentials: bool,
    include_agent: bool,
) -> Result<SyncEnvelope, String> {
    let key_aad = key_aad_v3(include_credentials, include_agent);
    let recovery_aad = recovery_aad_v3(include_credentials, include_agent);
    build_envelope_with_aads(
        key,
        passphrase,
        recovery_code,
        memory_kib,
        iterations,
        parallelism,
        &key_aad,
        &recovery_aad,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_envelope_with_aads(
    key: &SyncKey,
    passphrase: &str,
    recovery_code: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    key_aad: &str,
    recovery_aad: &str,
) -> Result<SyncEnvelope, String> {
    let kdf = kdf_settings(memory_kib, iterations, parallelism);
    let kek = derive_kek(passphrase, &kdf)?;
    let wrapped_key = wrap_key(&kek, key, key_aad)?;
    let recovery_kdf = kdf_settings(memory_kib, iterations, parallelism);
    let recovery_kek = derive_kek(&normalize_recovery_code(recovery_code), &recovery_kdf)?;
    let recovery_wrapped_key = wrap_key(&recovery_kek, key, recovery_aad)?;
    Ok(SyncEnvelope {
        kdf,
        wrapped_key,
        recovery_kdf,
        recovery_wrapped_key,
    })
}

/// Unwrap the data key with the sync passphrase. `version` and
/// `include_credentials` come from the decoded document: versions 2 and 3
/// require the flag-bound AAD, while version 1 uses the legacy constant AAD.
/// This wrapper treats the agent flag as off; for version 4 it therefore only
/// unlocks envelopes created with `include_agent = false`. Prefer
/// [`unlock_envelope_with_options`] for version-4 documents.
#[cfg(test)]
pub fn unlock_envelope(
    envelope: &SyncEnvelope,
    passphrase: &str,
    version: u32,
    include_credentials: bool,
) -> Result<SyncKey, String> {
    unlock_envelope_with_options(envelope, passphrase, version, include_credentials, false)
}

/// Unwrap the data key with the recovery code shown when the sync was created.
/// As with the passphrase path, versions 2 and 3 bind the saved-login flag into
/// the AAD and version 1 uses the legacy constant AAD. This wrapper treats the
/// agent flag as off; use [`unlock_envelope_with_recovery_with_options`] for
/// version-4 documents that may carry agent records.
#[cfg(test)]
pub fn unlock_envelope_with_recovery(
    envelope: &SyncEnvelope,
    recovery_code: &str,
    version: u32,
    include_credentials: bool,
) -> Result<SyncKey, String> {
    unlock_envelope_with_recovery_with_options(
        envelope,
        recovery_code,
        version,
        include_credentials,
        false,
    )
}

/// Unwrap the data key with the sync passphrase, binding both the
/// `include_credentials` and `include_agent` flags. Version 4 documents use the
/// dual-flag version-3 labels; versions 2 and 3 use the credentials-only
/// version-2 labels and ignore `include_agent`.
pub fn unlock_envelope_with_options(
    envelope: &SyncEnvelope,
    passphrase: &str,
    version: u32,
    include_credentials: bool,
    include_agent: bool,
) -> Result<SyncKey, String> {
    if passphrase.is_empty() {
        return Err("Enter the sync passphrase.".into());
    }
    let aad = wrapping_aad(version, include_credentials, include_agent, false)?;
    let kek = derive_kek(passphrase, &envelope.kdf)?;
    unwrap_key(
        &kek,
        &envelope.wrapped_key,
        &aad,
        "That sync passphrase did not unlock the data.",
    )
}

/// Unwrap the data key with the recovery code, binding both the
/// `include_credentials` and `include_agent` flags. Version 4 documents use the
/// dual-flag version-3 labels; versions 2 and 3 use the credentials-only
/// version-2 labels and ignore `include_agent`.
pub fn unlock_envelope_with_recovery_with_options(
    envelope: &SyncEnvelope,
    recovery_code: &str,
    version: u32,
    include_credentials: bool,
    include_agent: bool,
) -> Result<SyncKey, String> {
    if decode_recovery_code(recovery_code).is_err() {
        return Err("That recovery code is not valid.".into());
    }
    let aad = wrapping_aad(version, include_credentials, include_agent, true)?;
    let kek = derive_kek(
        &normalize_recovery_code(recovery_code),
        &envelope.recovery_kdf,
    )?;
    unwrap_key(
        &kek,
        &envelope.recovery_wrapped_key,
        &aad,
        "That recovery code did not unlock the data.",
    )
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// Group the hex recovery code in blocks of eight for easier typing.
fn format_recovery_code(code: &str) -> String {
    let characters: Vec<char> = code.chars().collect();
    characters
        .chunks(8)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

fn normalize_recovery_code(input: &str) -> String {
    input
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

fn decode_recovery_code(input: &str) -> Result<Vec<u8>, String> {
    let normalized = normalize_recovery_code(input);
    if normalized.len() != RECOVERY_BYTES * 2 {
        return Err("That recovery code is not valid.".into());
    }
    let mut bytes = Vec::with_capacity(RECOVERY_BYTES);
    for pair in normalized.as_bytes().chunks(2) {
        let text = std::str::from_utf8(pair)
            .map_err(|_| "That recovery code is not valid.".to_string())?;
        let byte = u8::from_str_radix(text, 16)
            .map_err(|_| "That recovery code is not valid.".to_string())?;
        bytes.push(byte);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_envelope() -> (SyncKey, SyncEnvelope, String) {
        create_envelope_with("correct horse battery", 8, 1, 1, false).unwrap()
    }

    #[test]
    fn envelope_round_trips_with_passphrase_and_recovery_code() {
        let (key, envelope, recovery) = fast_envelope();
        let unlocked = unlock_envelope(&envelope, "correct horse battery", 2, false).unwrap();
        assert_eq!(unlocked.expose(), key.expose());
        let recovered = unlock_envelope_with_recovery(&envelope, &recovery, 2, false).unwrap();
        assert_eq!(recovered.expose(), key.expose());
        // Dashes and spaces are optional when typing the code back.
        let compact: String = recovery.chars().filter(|c| *c != '-').collect();
        assert_eq!(
            unlock_envelope_with_recovery(&envelope, &compact, 2, false)
                .unwrap()
                .expose(),
            key.expose()
        );
    }

    #[test]
    fn wrong_passphrase_or_recovery_code_is_rejected() {
        let (_, envelope, recovery) = fast_envelope();
        assert!(unlock_envelope(&envelope, "wrong passphrase!", 2, false).is_err());
        let mut broken = recovery.clone();
        let last = broken.pop().unwrap();
        broken.push(if last == 'A' { 'B' } else { 'A' });
        assert!(unlock_envelope_with_recovery(&envelope, &broken, 2, false).is_err());
    }

    #[test]
    fn short_passphrases_are_rejected_for_new_syncs() {
        assert!(validate_new_passphrase("short").is_err());
        assert!(validate_new_passphrase("long-enough passphrase").is_ok());
    }

    #[test]
    fn sealed_bytes_bind_their_context() {
        let (key, _, _) = fast_envelope();
        let sealed = seal(&key, "device|a", b"payload").unwrap();
        assert_eq!(open(&key, "device|a", &sealed).unwrap(), b"payload");
        assert!(open(&key, "device|b", &sealed).is_err());
        let mut tampered = sealed.clone();
        let mut bytes = STANDARD.decode(&tampered.ciphertext).unwrap();
        bytes[0] ^= 0x01;
        tampered.ciphertext = STANDARD.encode(bytes);
        assert!(open(&key, "device|a", &tampered).is_err());
    }

    #[test]
    fn envelope_rejects_excessive_kdf_costs() {
        let (_, mut envelope, _) = fast_envelope();
        envelope.kdf.memory_kib = 10_000_000;
        assert!(unlock_envelope(&envelope, "correct horse battery", 2, false).is_err());
    }

    #[test]
    fn version_three_envelope_uses_the_flag_bound_aad_and_rejects_other_versions() {
        let (key, envelope, recovery) =
            create_envelope_with("correct horse battery", 8, 1, 1, true).unwrap();
        assert_eq!(wrapping_aad(3, true, false, false).unwrap(), key_aad(true));
        assert_eq!(
            wrapping_aad(3, true, false, true).unwrap(),
            recovery_aad(true)
        );
        assert_eq!(
            unlock_envelope(&envelope, "correct horse battery", 3, true)
                .unwrap()
                .expose(),
            key.expose()
        );
        assert_eq!(
            unlock_envelope_with_recovery(&envelope, &recovery, 3, true)
                .unwrap()
                .expose(),
            key.expose()
        );
        // The same envelope unlocks as legacy version 2 under the same AAD.
        assert_eq!(
            unlock_envelope(&envelope, "correct horse battery", 2, true)
                .unwrap()
                .expose(),
            key.expose()
        );
        // Flipping the flag or using an unsupported version still fails.
        assert!(unlock_envelope(&envelope, "correct horse battery", 3, false).is_err());
        assert!(unlock_envelope_with_recovery(&envelope, &recovery, 3, false).is_err());
        assert!(unlock_envelope(&envelope, "correct horse battery", 5, true).is_err());
        assert!(wrapping_aad(5, true, false, false).is_err());
        assert!(wrapping_aad(0, false, false, false).is_err());
    }

    #[test]
    fn flag_bound_envelope_binds_the_saved_login_flag_for_versions_two_and_three() {
        let (key, envelope, recovery) =
            create_envelope_with("correct horse battery", 8, 1, 1, true).unwrap();
        for version in [2, 3] {
            assert_eq!(
                unlock_envelope(&envelope, "correct horse battery", version, true)
                    .unwrap()
                    .expose(),
                key.expose()
            );
            assert_eq!(
                unlock_envelope_with_recovery(&envelope, &recovery, version, true)
                    .unwrap()
                    .expose(),
                key.expose()
            );
            // Flipping the flag after creation must fail for both key wraps.
            assert!(unlock_envelope(&envelope, "correct horse battery", version, false).is_err());
            assert!(unlock_envelope_with_recovery(&envelope, &recovery, version, false).is_err());
        }
        // Downgrading the document to version 1 must not unlock either.
        assert!(unlock_envelope(&envelope, "correct horse battery", 1, true).is_err());
        assert!(unlock_envelope_with_recovery(&envelope, &recovery, 1, true).is_err());
    }

    #[test]
    fn legacy_version_one_envelope_still_unlocks_under_the_legacy_aad() {
        let (key, envelope, recovery) =
            create_legacy_envelope_with("correct horse battery", 8, 1, 1).unwrap();
        assert_eq!(
            unlock_envelope(&envelope, "correct horse battery", 1, false)
                .unwrap()
                .expose(),
            key.expose()
        );
        assert_eq!(
            unlock_envelope_with_recovery(&envelope, &recovery, 1, true)
                .unwrap()
                .expose(),
            key.expose()
        );
        // A legacy envelope cannot masquerade as a version-2 or version-3
        // document.
        for version in [2, 3] {
            assert!(unlock_envelope(&envelope, "correct horse battery", version, false).is_err());
            assert!(unlock_envelope_with_recovery(&envelope, &recovery, version, false).is_err());
        }
    }

    #[test]
    fn version_four_wrapping_aad_binds_both_flags() {
        for credentials in [false, true] {
            for agent in [false, true] {
                assert_eq!(
                    wrapping_aad(4, credentials, agent, false).unwrap(),
                    format!(
                        "sungrazer-sync-key-v3|credentials={}|agent={}",
                        u8::from(credentials),
                        u8::from(agent)
                    )
                );
                assert_eq!(
                    wrapping_aad(4, credentials, agent, true).unwrap(),
                    format!(
                        "sungrazer-sync-recovery-v3|credentials={}|agent={}",
                        u8::from(credentials),
                        u8::from(agent)
                    )
                );
            }
        }
        assert_eq!(
            wrapping_aad(4, true, false, false).unwrap(),
            "sungrazer-sync-key-v3|credentials=1|agent=0"
        );
        assert_eq!(
            wrapping_aad(4, false, true, true).unwrap(),
            "sungrazer-sync-recovery-v3|credentials=0|agent=1"
        );
    }

    #[test]
    fn version_four_envelope_round_trips_all_flag_combinations() {
        for credentials in [false, true] {
            for agent in [false, true] {
                let (key, envelope, recovery) = create_envelope_with_options_and_cost(
                    "correct horse battery",
                    8,
                    1,
                    1,
                    credentials,
                    agent,
                )
                .unwrap();
                assert_eq!(
                    unlock_envelope_with_options(
                        &envelope,
                        "correct horse battery",
                        4,
                        credentials,
                        agent,
                    )
                    .unwrap()
                    .expose(),
                    key.expose()
                );
                assert_eq!(
                    unlock_envelope_with_recovery_with_options(
                        &envelope,
                        &recovery,
                        4,
                        credentials,
                        agent,
                    )
                    .unwrap()
                    .expose(),
                    key.expose()
                );
                // Flipping either flag must fail for both key wraps.
                assert!(
                    unlock_envelope_with_options(
                        &envelope,
                        "correct horse battery",
                        4,
                        credentials,
                        !agent,
                    )
                    .is_err()
                );
                assert!(
                    unlock_envelope_with_recovery_with_options(
                        &envelope,
                        &recovery,
                        4,
                        credentials,
                        !agent,
                    )
                    .is_err()
                );
                assert!(
                    unlock_envelope_with_options(
                        &envelope,
                        "correct horse battery",
                        4,
                        !credentials,
                        agent,
                    )
                    .is_err()
                );
                assert!(
                    unlock_envelope_with_recovery_with_options(
                        &envelope,
                        &recovery,
                        4,
                        !credentials,
                        agent,
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn version_four_envelope_rejects_downgrade_and_unsupported_versions() {
        let (_key, envelope, recovery) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, true, true)
                .unwrap();
        // A v4 envelope must not unlock as v3, v2 or v1 through the legacy
        // wrappers (credentials-only or constant AAD).
        for version in [3, 2] {
            assert!(unlock_envelope(&envelope, "correct horse battery", version, true).is_err());
            assert!(unlock_envelope_with_recovery(&envelope, &recovery, version, true).is_err());
        }
        assert!(unlock_envelope(&envelope, "correct horse battery", 1, true).is_err());
        assert!(unlock_envelope_with_recovery(&envelope, &recovery, 1, true).is_err());
        // Even as v4, the legacy wrapper assumes agent=false, so it must not
        // unlock an agent-bearing envelope.
        assert!(unlock_envelope(&envelope, "correct horse battery", 4, true).is_err());
        assert!(unlock_envelope_with_recovery(&envelope, &recovery, 4, true).is_err());
        assert!(
            unlock_envelope_with_recovery_with_options(&envelope, &recovery, 4, true, false)
                .is_err()
        );

        // Versions 5 and 0 are unsupported for unlock and AAD selection.
        for version in [5, 0] {
            assert!(
                unlock_envelope_with_options(
                    &envelope,
                    "correct horse battery",
                    version,
                    true,
                    true
                )
                .is_err()
            );
            assert!(
                unlock_envelope_with_recovery_with_options(
                    &envelope, &recovery, version, true, true
                )
                .is_err()
            );
            assert!(wrapping_aad(version, true, true, false).is_err());
            assert!(wrapping_aad(version, true, true, true).is_err());
        }

        // A v4 envelope created with agent=false is still bound to the v3
        // labels even though the legacy wrapper can open it as version 4.
        let (key, plain, _) =
            create_envelope_with_options_and_cost("correct horse battery", 8, 1, 1, true, false)
                .unwrap();
        assert_eq!(
            unlock_envelope(&plain, "correct horse battery", 4, true)
                .unwrap()
                .expose(),
            key.expose()
        );
        assert_eq!(
            unlock_envelope_with_options(&plain, "correct horse battery", 4, true, false)
                .unwrap()
                .expose(),
            key.expose()
        );
        assert!(
            unlock_envelope_with_options(&plain, "correct horse battery", 3, true, false).is_err()
        );
    }

    #[test]
    fn version_three_envelopes_still_unlock_through_the_option_unlockers() {
        let (key, envelope, recovery) =
            create_envelope_with("correct horse battery", 8, 1, 1, true).unwrap();
        assert_eq!(
            unlock_envelope_with_options(&envelope, "correct horse battery", 3, true, false)
                .unwrap()
                .expose(),
            key.expose()
        );
        assert_eq!(
            unlock_envelope_with_recovery_with_options(&envelope, &recovery, 3, true, false)
                .unwrap()
                .expose(),
            key.expose()
        );
        // The agent flag is ignored for versions 2 and 3.
        assert_eq!(
            unlock_envelope_with_options(&envelope, "correct horse battery", 3, true, true)
                .unwrap()
                .expose(),
            key.expose()
        );
        assert_eq!(
            unlock_envelope(&envelope, "correct horse battery", 3, true)
                .unwrap()
                .expose(),
            key.expose()
        );
        assert_eq!(
            unlock_envelope_with_recovery(&envelope, &recovery, 3, true)
                .unwrap()
                .expose(),
            key.expose()
        );
        // Flipping credentials still fails on the option unlockers.
        assert!(
            unlock_envelope_with_options(&envelope, "correct horse battery", 3, false, false)
                .is_err()
        );
    }
}
