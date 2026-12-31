//! Opt-in, test-only release rehearsal against real downloaded installers.
//!
//! This test never runs an installer, never touches the network, never writes
//! to the release artifact cache or repository, and never uses production
//! keys. It is skipped unless `RELEASE_REHEARSAL=1` is set explicitly.
//!
//! When enabled, it invokes `.github/scripts/rehearse-release.cjs` with Node 26
//! to:
//!   * verify the real v0.11.2 Minisign signatures for every published platform
//!     against the embedded Tauri public key in `src-tauri/tauri.conf.json`;
//!   * reject the older sibling v0.11.1 `latest.json` against the v0.11.2 bytes;
//!   * sign a real `latest-v2.json` with the real bridge signer and a fresh
//!     ephemeral ML-DSA-65 key.
//!
//! The test then verifies the signed real installers with the production Rust
//! `update_bridge::verify` on all four platforms.
//!
//! Defaults:
//!   stable cache: ./sg3-stable
//!   old manifest: sibling `sg3-old`
//! Both can be overridden with `RELEASE_REHEARSAL_STABLE_DIR` and
//! `RELEASE_REHEARSAL_OLD_DIR`. `RELEASE_REHEARSAL_NODE` optionally names the
//! Node 26 binary.

#[path = "../src/update_bridge.rs"]
mod update_bridge;

use base64::Engine as _;
use serde_json::Value;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const PLATFORMS: [&str; 4] = [
    "windows-x86_64",
    "darwin-x86_64",
    "darwin-aarch64",
    "linux-x86_64",
];
const DEFAULT_STABLE_DIR: &str = "./sg3-stable";

fn opted_in() -> bool {
    matches!(
        env::var("RELEASE_REHEARSAL")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn stable_dir() -> PathBuf {
    PathBuf::from(env::var_os("RELEASE_REHEARSAL_STABLE_DIR").unwrap_or_else(|| DEFAULT_STABLE_DIR.into()))
}

fn old_dir(stable: &Path) -> PathBuf {
    match env::var_os("RELEASE_REHEARSAL_OLD_DIR") {
        Some(path) => PathBuf::from(path),
        None => stable
            .parent()
            .expect("stable cache directory has a sibling parent")
            .join("sg3-old"),
    }
}

fn script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("src-tauri has a repository parent")
        .join(".github/scripts/rehearse-release.cjs")
}

fn run_rehearsal(stable: &Path, old: &Path) -> Value {
    let script = script_path();
    assert!(
        script.is_file(),
        "missing release rehearsal script {}",
        script.display()
    );
    let node = env::var("RELEASE_REHEARSAL_NODE").unwrap_or_else(|_| "node".to_string());
    let output = Command::new(&node)
        .arg(&script)
        .arg("--stable")
        .arg(stable)
        .arg("--old")
        .arg(old)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "could not run {node} {} (run through npm exec --yes --package=node@26): {error}",
                script.display()
            )
        });
    assert!(
        output.status.success(),
        "release rehearsal script failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "release rehearsal script did not emit JSON: {error}\nstdout:\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

#[test]
fn reissues_real_installers_through_minisign_bridge_and_rust() {
    if !opted_in() {
        eprintln!(
            "release_rehearsal skipped: set RELEASE_REHEARSAL=1 to run against the local v0.11.2 cache"
        );
        return;
    }

    let stable = stable_dir();
    let old = old_dir(&stable);
    assert!(
        stable.is_dir(),
        "stable release cache is missing: {}",
        stable.display()
    );
    assert!(
        old.is_dir(),
        "older release cache is missing: {}",
        old.display()
    );
    assert!(stable.join("latest.json").is_file());
    assert!(old.join("latest.json").is_file());

    let report = run_rehearsal(&stable, &old);

    assert_eq!(report["ok"], Value::Bool(true), "rehearsal report not ok");
    assert_eq!(report["testOnly"], Value::Bool(true));
    let node_version = report["nodeVersion"]
        .as_str()
        .expect("rehearsal report has nodeVersion");
    let node_major: u64 = node_version
        .split('.')
        .next()
        .and_then(|part| part.parse().ok())
        .unwrap_or_else(|| panic!("unparseable Node version {node_version}"));
    assert!(
        node_major >= 26,
        "Node 26+ is required for ML-DSA-65, found {node_version}"
    );

    let embedded_key_id = report["embeddedTauriKey"]["keyId"]
        .as_str()
        .expect("report has embedded Tauri key id");
    assert_eq!(embedded_key_id.len(), 16, "embedded Minisign key id is 8 bytes");

    let stable_version = report["stable"]["version"]
        .as_str()
        .expect("report has stable version");
    assert_eq!(stable_version, "0.11.2");
    assert_eq!(
        report["stable"]["latestJsonUnchanged"],
        Value::Bool(true),
        "stable latest.json changed"
    );
    let old_version = report["old"]["version"]
        .as_str()
        .expect("report has older version");
    assert_eq!(old_version, "0.11.1");
    assert_eq!(
        report["old"]["latestJsonUnchanged"],
        Value::Bool(true),
        "older latest.json changed"
    );
    assert_eq!(report["old"]["stale"], Value::Bool(true));

    let stable_platforms = report["stable"]["platforms"]
        .as_object()
        .expect("report has stable platforms");
    assert_eq!(stable_platforms.len(), PLATFORMS.len());
    let old_rejections = report["old"]["rejectedAgainstStable"]
        .as_object()
        .expect("report has old rejection results");
    assert_eq!(old_rejections.len(), PLATFORMS.len());
    for platform in PLATFORMS {
        let platform_report = stable_platforms
            .get(platform)
            .unwrap_or_else(|| panic!("report is missing stable platform {platform}"));
        assert_eq!(
            platform_report["minisign"]["verified"],
            Value::Bool(true),
            "Minisign verification failed for {platform}: {}",
            platform_report["minisign"]
        );
        assert_eq!(
            platform_report["minisign"]["signedVersion"],
            Value::String(stable_version.to_string()),
            "signed version mismatch for {platform}"
        );
        assert_eq!(
            old_rejections
                .get(platform)
                .unwrap_or_else(|| panic!("report is missing old rejection for {platform}"))["minisign"]
                ["verified"],
            Value::Bool(false),
            "older signature unexpectedly verified {platform}"
        );
    }

    let bridge = &report["bridge"];
    assert_eq!(bridge["ephemeralKeyGenerated"], Value::Bool(true));
    assert_eq!(bridge["cliSignOk"], Value::Bool(true));
    assert_eq!(bridge["cliVerifyOk"], Value::Bool(true));
    assert_eq!(bridge["nodeVerifyOk"], Value::Bool(true));
    assert_eq!(bridge["version"], Value::String(stable_version.to_string()));
    assert_eq!(bridge["publicKeyBytes"].as_u64(), Some(1952));

    let public_key = bridge["publicKey"]
        .as_str()
        .expect("bridge report has ephemeral public key");
    let raw_public = base64::engine::general_purpose::STANDARD
        .decode(public_key)
        .expect("ephemeral public key is standard base64");
    assert_eq!(raw_public.len(), 1952);

    let manifest_text = bridge["manifestText"]
        .as_str()
        .expect("bridge report has manifest text");
    let manifest_doc: Value =
        serde_json::from_str(manifest_text).expect("bridge manifest text is valid JSON");
    assert_eq!(
        manifest_doc
            .as_object()
            .expect("manifest is an object")
            .keys()
            .collect::<Vec<_>>(),
        vec!["platforms"],
        "bridge manifest must contain only platforms"
    );

    let mut verified_bytes = 0u64;
    for platform in PLATFORMS {
        let platform_report = &stable_platforms[platform];
        let url = platform_report["url"]
            .as_str()
            .unwrap_or_else(|| panic!("{platform} report is missing url"));
        let basename = platform_report["file"]
            .as_str()
            .unwrap_or_else(|| panic!("{platform} report is missing file"));
        let artifact_path = stable.join(basename);
        let bytes = fs::read(&artifact_path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", artifact_path.display()));
        assert_eq!(
            bytes.len() as u64,
            platform_report["bytes"].as_u64().unwrap_or(u64::MAX),
            "{platform} artifact size changed"
        );
        update_bridge::verify(
            manifest_text.as_bytes(),
            public_key,
            stable_version,
            platform,
            url,
            &bytes,
        )
        .unwrap_or_else(|error| {
            panic!("Rust ML-DSA-65 verification failed for {platform}: {error}")
        });

        let entry = &manifest_doc["platforms"][platform];
        assert_eq!(entry["version"], Value::String(stable_version.to_string()));
        assert_eq!(entry["url"], Value::String(url.to_string()));
        assert_eq!(entry["sha256"], platform_report["sha256"]);
        verified_bytes += bytes.len() as u64;
        eprintln!(
            "release rehearsal: {platform} verified with Minisign and Rust ML-DSA-65 ({} bytes)",
            bytes.len()
        );
    }

    // Rust must reject tampered bytes for the signed manifest too.
    let windows_file = stable_platforms["windows-x86_64"]["file"]
        .as_str()
        .expect("windows report has file");
    let mut tampered = fs::read(stable.join(windows_file)).expect("read windows installer");
    let original_len = tampered.len();
    tampered[0] ^= 0x01;
    assert!(
        update_bridge::verify(
            manifest_text.as_bytes(),
            public_key,
            stable_version,
            "windows-x86_64",
            stable_platforms["windows-x86_64"]["url"]
                .as_str()
                .expect("windows report has url"),
            &tampered,
        )
        .is_err(),
        "tampered windows installer unexpectedly verified"
    );

    eprintln!(
        "release rehearsal passed: v{old_version} -> v{stable_version}, 4 platforms, {verified_bytes} real installer bytes, ephemeral bridge key {}, embedded Minisign key id {} (windows tamper test rejected {} bytes)",
        &public_key[..16],
        embedded_key_id,
        original_len
    );
}
