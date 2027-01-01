use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const PUBLISHED_PLATFORMS: [&str; 4] = [
    "windows-x86_64",
    "darwin-x86_64",
    "darwin-aarch64",
    "linux-x86_64",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    platforms: Platforms,
}

#[derive(Debug)]
struct Platforms(BTreeMap<String, PlatformEntry>);

impl<'de> Deserialize<'de> for Platforms {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PlatformsVisitor;

        impl<'de> Visitor<'de> for PlatformsVisitor {
            type Value = Platforms;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of updater platform entries")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut platforms = BTreeMap::new();
                while let Some((platform, entry)) = map.next_entry::<String, PlatformEntry>()? {
                    if !PUBLISHED_PLATFORMS.contains(&platform.as_str()) {
                        return Err(de::Error::custom(format!(
                            "unknown updater platform key: {platform:?}"
                        )));
                    }
                    if platforms.contains_key(&platform) {
                        return Err(de::Error::custom(format!(
                            "duplicate updater platform key: {platform:?}"
                        )));
                    }
                    platforms.insert(platform, entry);
                }
                Ok(Platforms(platforms))
            }
        }

        deserializer.deserialize_map(PlatformsVisitor)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformEntry {
    url: String,
    version: String,
    sha256: String,
    signature: String,
}

/// Verify an updater manifest entry and the downloaded artifact.
///
/// `manifest` is the strict JSON manifest containing a `platforms` object.
/// The selected entry's `url`, `version`, `sha256`, and `signature` must match
/// the arguments and artifact. The signature must be a valid ML-DSA-65
/// signature, with an empty context, over:
///
/// ```text
/// sungrazer-ssh-update-v2
/// {version}
/// {platform}
/// {url}
/// {sha256}
/// ```
///
/// including the trailing LF after `{sha256}`.
pub fn verify(
    manifest: &[u8],
    public_key_b64: &str,
    version: &str,
    platform: &str,
    url: &str,
    artifact: &[u8],
) -> Result<(), String> {
    if !PUBLISHED_PLATFORMS.contains(&platform) {
        return Err(format!("unknown updater platform: {platform:?}"));
    }
    validate_version(version)?;
    validate_url(url)?;

    let parsed: Manifest =
        serde_json::from_slice(manifest).map_err(|error| format!("invalid update manifest: {error}"))?;
    let entry = parsed
        .platforms
        .0
        .get(platform)
        .ok_or_else(|| format!("update manifest has no entry for platform {platform}"))?;

    if entry.version != version {
        return Err(format!(
            "update manifest version {:?} does not match expected {:?}",
            entry.version, version
        ));
    }
    if entry.url != url {
        return Err("update manifest URL does not match the requested URL".to_string());
    }
    validate_version(&entry.version)?;
    validate_url(&entry.url)?;
    validate_sha256(&entry.sha256)?;

    let actual_sha256 = sha256_hex(artifact);
    if entry.sha256 != actual_sha256 {
        return Err("update artifact SHA-256 does not match the manifest".to_string());
    }

    let key_bytes = STANDARD
        .decode(public_key_b64)
        .map_err(|error| format!("invalid ML-DSA-65 public key base64: {error}"))?;
    let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(key_bytes.as_slice())
        .map_err(|_| "invalid ML-DSA-65 public key length".to_string())?;
    let verifying_key = VerifyingKey::<MlDsa65>::decode(&encoded_key);

    let signature_bytes = STANDARD
        .decode(&entry.signature)
        .map_err(|error| format!("invalid ML-DSA-65 signature base64: {error}"))?;
    let signature = Signature::<MlDsa65>::try_from(signature_bytes.as_slice())
        .map_err(|_| "invalid ML-DSA-65 signature encoding".to_string())?;

    let statement = format!(
        "sungrazer-ssh-update-v2\n{}\n{}\n{}\n{}\n",
        version, platform, url, entry.sha256
    );
    if !verifying_key.verify_with_context(statement.as_bytes(), &[], &signature) {
        return Err("update manifest ML-DSA-65 signature verification failed".to_string());
    }
    Ok(())
}

fn validate_version(version: &str) -> Result<(), String> {
    if version.is_empty() || version.len() > 128 {
        return Err("invalid updater version".to_string());
    }
    if version.starts_with('v') || version.starts_with('V') {
        return Err("updater version must not have a v prefix".to_string());
    }
    let (core, prerelease) = match version.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (version, None),
    };
    if core.contains('+') || prerelease.is_some_and(|pre| pre.contains('+')) {
        return Err("updater version must not contain build metadata".to_string());
    }
    let mut parts = core.split('.');
    for _ in 0..3 {
        let part = parts
            .next()
            .ok_or_else(|| "updater version must have three numeric components".to_string())?;
        validate_numeric_identifier(part)
            .map_err(|_| format!("invalid updater version {version:?}"))?;
    }
    if parts.next().is_some() {
        return Err(format!("invalid updater version {version:?}"));
    }
    if let Some(prerelease) = prerelease {
        if prerelease.is_empty() {
            return Err(format!("invalid updater version {version:?}"));
        }
        for identifier in prerelease.split('.') {
            if identifier.is_empty() {
                return Err(format!("invalid updater version {version:?}"));
            }
            if identifier
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'-'))
            {
                return Err(format!("invalid updater version {version:?}"));
            }
            if identifier.bytes().all(|b| b.is_ascii_digit()) {
                validate_numeric_identifier(identifier)
                    .map_err(|_| format!("invalid updater version {version:?}"))?;
            }
        }
    }
    Ok(())
}

fn validate_numeric_identifier(value: &str) -> Result<(), ()> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    if value.len() > 1 && value.starts_with('0') {
        return Err(());
    }
    Ok(())
}

fn validate_url(url: &str) -> Result<(), String> {
    if url.is_empty() || url.len() > 4096 {
        return Err("invalid updater URL".to_string());
    }
    if url.chars().any(|character| character.is_control()) {
        return Err("updater URL must not contain control characters".to_string());
    }
    Ok(())
}

fn validate_sha256(sha256: &str) -> Result<(), String> {
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("update manifest SHA-256 must be 64 lowercase hex characters".to_string());
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Generate, Keypair, MlDsa65, SigningKey};
    use sha2::{Digest, Sha256};

    const PLATFORM: &str = "linux-x86_64";
    const VERSION: &str = "1.2.3";
    const URL: &str = "https://github.com/SpawnInsane/sungrazer-ssh/releases/download/v1.2.3/Sungrazer%20SSH_1.2.3_amd64.AppImage";

    fn statement(version: &str, platform: &str, url: &str, sha256: &str) -> String {
        format!("sungrazer-ssh-update-v2\n{version}\n{platform}\n{url}\n{sha256}\n")
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for byte in digest {
            out.push_str(&format!("{:02x}", byte));
        }
        out
    }

    struct Fixture {
        manifest: String,
        public_key: String,
        artifact: Vec<u8>,
    }

    fn fixture_for(version: &str, platform: &str, url: &str, artifact: &[u8]) -> Fixture {
        let key = SigningKey::<MlDsa65>::generate();
        let public_key = STANDARD.encode(key.verifying_key().encode().as_slice());
        let digest = sha256_hex(artifact);
        let message = statement(version, platform, url, &digest);
        let signature = key.expanded_key().sign_deterministic(message.as_bytes(), &[]).unwrap();
        let signature = STANDARD.encode(signature.encode().as_slice());
        let manifest = format!(
            "{{\"platforms\":{{\"{platform}\":{{\"url\":\"{url}\",\"version\":\"{version}\",\"sha256\":\"{digest}\",\"signature\":\"{signature}\"}}}}}}"
        );
        Fixture {
            manifest,
            public_key,
            artifact: artifact.to_vec(),
        }
    }

    fn fixture() -> Fixture {
        fixture_for(VERSION, PLATFORM, URL, b"artifact bytes")
    }

    fn verify_fixture(f: &Fixture) -> Result<(), String> {
        verify(
            f.manifest.as_bytes(),
            &f.public_key,
            VERSION,
            PLATFORM,
            URL,
            &f.artifact,
        )
    }

    #[test]
    fn accepts_valid_signature() {
        assert_eq!(verify_fixture(&fixture()), Ok(()));
    }

    #[test]
    fn accepts_every_published_platform_key() {
        for platform in [
            "windows-x86_64",
            "darwin-x86_64",
            "darwin-aarch64",
            "linux-x86_64",
        ] {
            let f = fixture_for(VERSION, platform, URL, b"payload");
            assert_eq!(
                verify(
                    f.manifest.as_bytes(),
                    &f.public_key,
                    VERSION,
                    platform,
                    URL,
                    &f.artifact
                ),
                Ok(()),
                "{platform}"
            );
        }
    }

    #[test]
    fn accepts_empty_artifact() {
        let f = fixture_for(VERSION, PLATFORM, URL, b"");
        assert_eq!(verify_fixture(&f), Ok(()));
    }

    #[test]
    fn rejects_tampered_artifact() {
        let mut f = fixture();
        f.artifact.push(0);
        assert!(verify_fixture(&f).is_err());
        let mut f = fixture();
        f.artifact[0] ^= 1;
        assert!(verify_fixture(&f).is_err());
    }

    #[test]
    fn rejects_signature_byte_tampering() {
        let f = fixture();
        let mut sig = STANDARD
            .decode(f.manifest.split("\"signature\":\"").nth(1).unwrap().split('"').next().unwrap())
            .unwrap();
        sig[100] ^= 1;
        let tampered = f.manifest.replace(
            f.manifest.split("\"signature\":\"").nth(1).unwrap().split('"').next().unwrap(),
            &STANDARD.encode(&sig),
        );
        assert!(verify(
            tampered.as_bytes(),
            &f.public_key,
            VERSION,
            PLATFORM,
            URL,
            &f.artifact
        )
        .is_err());
    }

    #[test]
    fn rejects_wrong_public_key() {
        let f = fixture();
        let other = SigningKey::<MlDsa65>::generate();
        let other_pub = STANDARD.encode(other.verifying_key().encode().as_slice());
        assert!(verify(
            f.manifest.as_bytes(),
            &other_pub,
            VERSION,
            PLATFORM,
            URL,
            &f.artifact
        )
        .is_err());
    }

    #[test]
    fn rejects_wrong_expected_values() {
        let f = fixture();
        assert!(verify(f.manifest.as_bytes(), &f.public_key, "1.2.4", PLATFORM, URL, &f.artifact).is_err());
        assert!(verify(f.manifest.as_bytes(), &f.public_key, "v1.2.3", PLATFORM, URL, &f.artifact).is_err());
        assert!(verify(f.manifest.as_bytes(), &f.public_key, VERSION, "windows-x86_64", URL, &f.artifact).is_err());
        assert!(verify(
            f.manifest.as_bytes(),
            &f.public_key,
            VERSION,
            PLATFORM,
            "https://example.invalid/Sungrazer.AppImage",
            &f.artifact
        )
        .is_err());
    }

    #[test]
    fn rejects_manifest_field_tampering() {
        let f = fixture();
        let other_url = "https://example.invalid/other.AppImage";
        let tampered = f.manifest.replace(URL, other_url);
        assert!(verify(
            tampered.as_bytes(),
            &f.public_key,
            VERSION,
            PLATFORM,
            other_url,
            &f.artifact
        )
        .is_err());

        let other_version = "1.2.4";
        let tampered = f.manifest.replace(VERSION, other_version);
        assert!(verify(
            tampered.as_bytes(),
            &f.public_key,
            other_version,
            PLATFORM,
            URL,
            &f.artifact
        )
        .is_err());

        let digest = sha256_hex(b"artifact bytes");
        let other_digest = sha256_hex(b"different");
        let tampered = f.manifest.replace(&digest, &other_digest);
        assert!(verify(
            tampered.as_bytes(),
            &f.public_key,
            VERSION,
            PLATFORM,
            URL,
            &f.artifact
        )
        .is_err());
    }

    #[test]
    fn rejects_signature_over_wrong_context_or_statement() {
        let key = SigningKey::<MlDsa65>::generate();
        let public_key = STANDARD.encode(key.verifying_key().encode().as_slice());
        let artifact = b"artifact bytes";
        let digest = sha256_hex(artifact);
        let url = "https://example.invalid/a";
        let message = statement(VERSION, PLATFORM, url, &digest);

        // Correct statement but non-empty context must not verify.
        let sig = key.expanded_key().sign_deterministic(message.as_bytes(), b"x").unwrap();
        let manifest = format!(
            "{{\"platforms\":{{\"{PLATFORM}\":{{\"url\":\"{url}\",\"version\":\"{VERSION}\",\"sha256\":\"{digest}\",\"signature\":\"{}\"}}}}}}",
            STANDARD.encode(sig.encode().as_slice())
        );
        assert!(verify(manifest.as_bytes(), &public_key, VERSION, PLATFORM, url, artifact).is_err());

        // Old domain separator must not verify.
        let old = format!("sungrazer-update/v1\nversion={VERSION}\ntarget={PLATFORM}\nsha256={digest}\nlength=14\n");
        let sig = key.expanded_key().sign_deterministic(old.as_bytes(), &[]).unwrap();
        let manifest = format!(
            "{{\"platforms\":{{\"{PLATFORM}\":{{\"url\":\"{url}\",\"version\":\"{VERSION}\",\"sha256\":\"{digest}\",\"signature\":\"{}\"}}}}}}",
            STANDARD.encode(sig.encode().as_slice())
        );
        assert!(verify(manifest.as_bytes(), &public_key, VERSION, PLATFORM, url, artifact).is_err());

        // Missing trailing newline must not verify.
        let no_lf = format!("sungrazer-ssh-update-v2\n{VERSION}\n{PLATFORM}\n{url}\n{digest}");
        let sig = key.expanded_key().sign_deterministic(no_lf.as_bytes(), &[]).unwrap();
        let manifest = format!(
            "{{\"platforms\":{{\"{PLATFORM}\":{{\"url\":\"{url}\",\"version\":\"{VERSION}\",\"sha256\":\"{digest}\",\"signature\":\"{}\"}}}}}}",
            STANDARD.encode(sig.encode().as_slice())
        );
        assert!(verify(manifest.as_bytes(), &public_key, VERSION, PLATFORM, url, artifact).is_err());
    }

    #[test]
    fn rejects_duplicate_and_unknown_fields() {
        let f = fixture();
        let mut cases = Vec::new();
        // Duplicate top-level key.
        cases.push(format!("{{\"platforms\":{{}},\"platforms\":{{}}}}"));
        // Duplicate platform key with the same valid entry twice.
        let body = f.manifest.strip_prefix("{\"platforms\":{").unwrap().strip_suffix("}}").unwrap();
        cases.push(format!("{{\"platforms\":{{{body},{body}}}}}"));
        // Duplicate entry field.
        cases.push(f.manifest.replacen("\"url\":", "\"url\":\"x\",\"url\":", 1));
        // Unknown top-level field.
        cases.push(f.manifest.replacen("{\"platforms\":", "{\"extra\":1,\"platforms\":", 1));
        // Unknown entry field.
        cases.push(f.manifest.replacen("{\"url\":", "{\"extra\":1,\"url\":", 1));
        // Missing entry field.
        let missing = f.manifest.split(",\"version\"").next().unwrap().to_string() + "}}}";
        cases.push(missing);
        // Unknown platform key in the manifest.
        cases.push(f.manifest.replace(PLATFORM, "linux-arm64"));
        // Trailing data.
        cases.push(format!("{} trailing", f.manifest));
        // Non-object manifest.
        cases.push("[]".to_string());
        // Entry field wrong type.
        cases.push(f.manifest.replace("\"version\":\"1.2.3\"", "\"version\":123"));
        // Null field.
        cases.push(f.manifest.replace("\"url\":", "\"url\":null,\"x\":"));
        for (index, manifest) in cases.iter().enumerate() {
            assert!(
                verify(manifest.as_bytes(), &f.public_key, VERSION, PLATFORM, URL, &f.artifact).is_err(),
                "case {index} unexpectedly accepted: {manifest}"
            );
        }
    }

    #[test]
    fn rejects_malformed_encodings_and_bounds() {
        let f = fixture();
        // Unpadded public key.
        let unpadded = f.public_key.trim_end_matches('=');
        assert!(verify(f.manifest.as_bytes(), unpadded, VERSION, PLATFORM, URL, &f.artifact).is_err());
        // Public key with whitespace.
        let spaced = format!(" {} ", f.public_key);
        assert!(verify(f.manifest.as_bytes(), &spaced, VERSION, PLATFORM, URL, &f.artifact).is_err());
        // Truncated public key.
        let short = STANDARD.encode([0u8; 100]);
        assert!(verify(f.manifest.as_bytes(), &short, VERSION, PLATFORM, URL, &f.artifact).is_err());
        // Uppercase hex digest in the manifest.
        let digest = sha256_hex(&f.artifact);
        let upper = f.manifest.replace(&digest, &digest.to_ascii_uppercase());
        assert!(verify(upper.as_bytes(), &f.public_key, VERSION, PLATFORM, URL, &f.artifact).is_err());
        // Malformed digest width.
        let short_digest = f.manifest.replace(&digest, &digest[..63]);
        assert!(verify(short_digest.as_bytes(), &f.public_key, VERSION, PLATFORM, URL, &f.artifact).is_err());
        // Non-UTF-8 manifest.
        assert!(verify(&[0xff, 0xfe], &f.public_key, VERSION, PLATFORM, URL, &f.artifact).is_err());
        // Version with v prefix in manifest and argument.
        assert!(verify(&f.manifest.as_bytes().to_vec(), &f.public_key, "v1.2.3", PLATFORM, URL, &f.artifact).is_err());
    }

    #[test]
    fn rejects_malformed_signature_encoding() {
        let f = fixture();
        let sig = f.manifest.split("\"signature\":\"").nth(1).unwrap().split('"').next().unwrap();
        let extra_padding = format!("{sig}=");
        let padded_manifest = f.manifest.replace(sig, &extra_padding);
        assert!(verify(padded_manifest.as_bytes(), &f.public_key, VERSION, PLATFORM, URL, &f.artifact).is_err());
        let bad_alphabet = format!("{}*{}", &sig[..10], &sig[11..]);
        let bad_manifest = f.manifest.replace(sig, &bad_alphabet);
        assert!(verify(bad_manifest.as_bytes(), &f.public_key, VERSION, PLATFORM, URL, &f.artifact).is_err());
        let short_sig = STANDARD.encode([0u8; 10]);
        let short_manifest = f.manifest.replace(sig, &short_sig);
        assert!(verify(short_manifest.as_bytes(), &f.public_key, VERSION, PLATFORM, URL, &f.artifact).is_err());
    }
}
