//! End-to-end encryption for the device-library sync feature.
//!
//! The sync passphrase never leaves the machine: Argon2id derives a key that
//! wraps a random 256-bit data key, and every synced record is sealed with
//! XChaCha20-Poly1305 under that data key. The server (or the cloud folder)
//! only ever sees ciphertext and opaque identifiers.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{
    Engine as _,
    engine::general_purpose::STANDARD,
};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, OsRng, Payload, rand_core::RngCore},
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

const KEY_AAD: &str = "sungrazer-sync-key-v1";
const RECOVERY_AAD: &str = "sungrazer-sync-recovery-v1";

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
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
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
            XNonce::from_slice(&nonce),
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
    if nonce.len() != NONCE_LEN {
        return Err("The sync data has an invalid nonce.".into());
    }
    let ciphertext = STANDARD
        .decode(&sealed.ciphertext)
        .map_err(|_| "The sync data has invalid ciphertext.".to_string())?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.expose())
        .map_err(|_| "The sync key is invalid.".to_string())?;
    cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "The sync data could not be decrypted.".to_string())
}

fn wrap_key(
    kek: &[u8; KEY_LEN],
    key: &SyncKey,
    aad: &str,
) -> Result<SealedBytes, String> {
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
    let bytes: [u8; KEY_LEN] = plaintext
        .try_into()
        .map_err(|_| failure.to_string())?;
    Ok(SyncKey::from_bytes(bytes))
}

/// Create a fresh data key and the envelope that carries it, wrapped under
/// `passphrase` and under a newly generated recovery code. Returns the key,
/// the envelope and the one-time recovery code.
pub fn create_envelope(passphrase: &str) -> Result<(SyncKey, SyncEnvelope, String), String> {
    create_envelope_with(
        passphrase,
        PRODUCTION_MEMORY_KIB,
        PRODUCTION_ITERATIONS,
        PRODUCTION_PARALLELISM,
    )
}

/// Same as [`create_envelope`] with explicit KDF cost, for fast unit tests.
pub(crate) fn create_envelope_with(
    passphrase: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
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
    )?;
    Ok((key, envelope, recovery_code))
}

fn build_envelope(
    key: &SyncKey,
    passphrase: &str,
    recovery_code: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<SyncEnvelope, String> {
    let kdf = kdf_settings(memory_kib, iterations, parallelism);
    let kek = derive_kek(passphrase, &kdf)?;
    let wrapped_key = wrap_key(&kek, key, KEY_AAD)?;
    let recovery_kdf = kdf_settings(memory_kib, iterations, parallelism);
    let recovery_kek = derive_kek(&normalize_recovery_code(recovery_code), &recovery_kdf)?;
    let recovery_wrapped_key = wrap_key(&recovery_kek, key, RECOVERY_AAD)?;
    Ok(SyncEnvelope {
        kdf,
        wrapped_key,
        recovery_kdf,
        recovery_wrapped_key,
    })
}

/// Unwrap the data key with the sync passphrase.
pub fn unlock_envelope(envelope: &SyncEnvelope, passphrase: &str) -> Result<SyncKey, String> {
    if passphrase.is_empty() {
        return Err("Enter the sync passphrase.".into());
    }
    let kek = derive_kek(passphrase, &envelope.kdf)?;
    unwrap_key(
        &kek,
        &envelope.wrapped_key,
        KEY_AAD,
        "That sync passphrase did not unlock the data.",
    )
}

/// Unwrap the data key with the recovery code shown when the sync was created.
pub fn unlock_envelope_with_recovery(
    envelope: &SyncEnvelope,
    recovery_code: &str,
) -> Result<SyncKey, String> {
    if decode_recovery_code(recovery_code).is_err() {
        return Err("That recovery code is not valid.".into());
    }
    let kek = derive_kek(&normalize_recovery_code(recovery_code), &envelope.recovery_kdf)?;
    unwrap_key(
        &kek,
        &envelope.recovery_wrapped_key,
        RECOVERY_AAD,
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
        let text = std::str::from_utf8(pair).map_err(|_| "That recovery code is not valid.".to_string())?;
        let byte = u8::from_str_radix(text, 16).map_err(|_| "That recovery code is not valid.".to_string())?;
        bytes.push(byte);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_envelope() -> (SyncKey, SyncEnvelope, String) {
        create_envelope_with("correct horse battery", 8, 1, 1).unwrap()
    }

    #[test]
    fn envelope_round_trips_with_passphrase_and_recovery_code() {
        let (key, envelope, recovery) = fast_envelope();
        let unlocked = unlock_envelope(&envelope, "correct horse battery").unwrap();
        assert_eq!(unlocked.expose(), key.expose());
        let recovered = unlock_envelope_with_recovery(&envelope, &recovery).unwrap();
        assert_eq!(recovered.expose(), key.expose());
        // Dashes and spaces are optional when typing the code back.
        let compact: String = recovery.chars().filter(|c| *c != '-').collect();
        assert_eq!(
            unlock_envelope_with_recovery(&envelope, &compact)
                .unwrap()
                .expose(),
            key.expose()
        );
    }

    #[test]
    fn wrong_passphrase_or_recovery_code_is_rejected() {
        let (_, envelope, recovery) = fast_envelope();
        assert!(unlock_envelope(&envelope, "wrong passphrase!").is_err());
        let mut broken = recovery.clone();
        let last = broken.pop().unwrap();
        broken.push(if last == 'A' { 'B' } else { 'A' });
        assert!(unlock_envelope_with_recovery(&envelope, &broken).is_err());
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
        assert!(unlock_envelope(&envelope, "correct horse battery").is_err());
    }
}
