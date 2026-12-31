//! Test-only interoperability between the Node 26 ML-DSA-65 signing harness
//! (`.github/scripts/interop-ml-dsa.cjs`) and the Rust updater verifier.
//!
//! The production verifier is included through `#[path]` so this test adds no
//! production code or public API. When Node 26 with ML-DSA-65 is unavailable,
//! the tests skip so a plain `cargo test` still works. Set
//! `UPDATE_BRIDGE_INTEROP=1` to turn a missing harness into a hard failure
//! (the PR workflow does this).

#[path = "../src/update_bridge.rs"]
mod update_bridge;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const VERSION: &str = "1.2.3";
const PLATFORM: &str = "linux-x86_64";
const PUB_DATE: &str = "2026-01-01T00:00:00.000Z";

fn script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("src-tauri has a repository parent")
        .join(".github/scripts/interop-ml-dsa.cjs")
}

fn probe_result() -> Result<Value, String> {
    static PROBE: OnceLock<Result<Value, String>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let script = script_path();
            if !script.is_file() {
                return Err(format!("missing harness {}", script.display()));
            }
            let output = Command::new("node")
                .arg(&script)
                .arg("probe")
                .output()
                .map_err(|error| format!("could not run node: {error}"))?;
            if !output.status.success() {
                return Err(format!(
                    "node ML-DSA-65 probe failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            let probe: Value = serde_json::from_slice(&output.stdout)
                .map_err(|error| format!("invalid probe output: {error}"))?;
            if probe["mlDsa65"] != Value::Bool(true) {
                return Err("node probe did not report ML-DSA-65 support".to_string());
            }
            let node_version = probe["nodeVersion"]
                .as_str()
                .ok_or_else(|| "node probe did not report a version".to_string())?;
            let major: u64 = node_version
                .split('.')
                .next()
                .and_then(|part| part.parse().ok())
                .ok_or_else(|| format!("unparseable node version {node_version}"))?;
            if major < 26 {
                return Err(format!("Node 26 is required, found {node_version}"));
            }
            Ok(probe)
        })
        .clone()
}

fn require_node_26() -> bool {
    let mode = std::env::var("UPDATE_BRIDGE_INTEROP").unwrap_or_default();
    if mode == "0" {
        eprintln!("update_bridge interop tests skipped: UPDATE_BRIDGE_INTEROP=0");
        return false;
    }
    match probe_result() {
        Ok(_) => true,
        Err(reason) => {
            if mode == "1" || mode.eq_ignore_ascii_case("true") {
                panic!("UPDATE_BRIDGE_INTEROP is set but Node 26 ML-DSA-65 is unavailable: {reason}");
            }
            eprintln!("update_bridge interop tests skipped: {reason}");
            false
        }
    }
}

fn fixture(request: Value) -> Value {
    let script = script_path();
    assert!(
        script.is_file(),
        "missing Node 26 interop harness {}",
        script.display()
    );
    let mut child = Command::new("node")
        .arg(&script)
        .arg("fixture")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node interop harness");
    child
        .stdin
        .as_mut()
        .expect("harness stdin")
        .write_all(request.to_string().as_bytes())
        .expect("write harness request");
    let output = child.wait_with_output().expect("wait for node harness");
    assert!(
        output.status.success(),
        "node harness failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON fixture from node harness")
}

fn decode_field(f: &Value, key: &str) -> Vec<u8> {
    let encoded = f[key]
        .as_str()
        .unwrap_or_else(|| panic!("fixture is missing string field {key}"));
    STANDARD
        .decode(encoded)
        .unwrap_or_else(|error| panic!("fixture field {key} is not standard base64: {error}"))
}

fn manifest_json(f: &Value) -> Value {
    serde_json::from_str(f["manifest"].as_str().expect("fixture manifest string"))
        .expect("fixture manifest is JSON")
}

fn verify_parts(
    _f: &Value,
    manifest: &[u8],
    public_key: &str,
    version: &str,
    platform: &str,
    url: &str,
    artifact: &[u8],
) -> Result<(), String> {
    update_bridge::verify(manifest, public_key, version, platform, url, artifact)
}

fn verify_fixture(f: &Value) -> Result<(), String> {
    let artifact = decode_field(f, "artifactBase64");
    update_bridge::verify(
        f["manifest"].as_str().expect("fixture manifest").as_bytes(),
        f["publicKey"].as_str().expect("fixture public key"),
        f["version"].as_str().expect("fixture version"),
        f["platform"].as_str().expect("fixture platform"),
        f["url"].as_str().expect("fixture url"),
        &artifact,
    )
}

fn verify_doc(f: &Value, doc: &Value) -> Result<(), String> {
    let artifact = decode_field(f, "artifactBase64");
    let serialized = serde_json::to_string(doc).expect("serialize manifest");
    update_bridge::verify(
        serialized.as_bytes(),
        f["publicKey"].as_str().expect("fixture public key"),
        f["version"].as_str().expect("fixture version"),
        f["platform"].as_str().expect("fixture platform"),
        f["url"].as_str().expect("fixture url"),
        &artifact,
    )
}

#[test]
fn node26_ml_dsa_65_signature_verifies_against_rust() {
    if !require_node_26() {
        return;
    }
    let f = fixture(json!({
        "version": VERSION,
        "platform": PLATFORM,
    }));

    assert_eq!(f["selfVerified"], Value::Bool(true));
    assert_eq!(f["nodeVersion"].as_str().unwrap().split('.').next(), Some("26"));
    assert_eq!(f["version"], VERSION);
    assert_eq!(f["platform"], PLATFORM);
    assert_eq!(f["publicKeyBytes"], 1952);
    assert_eq!(f["signatureBytes"], 3309);
    assert_eq!(decode_field(&f, "publicKey").len(), 1952);
    assert_eq!(decode_field(&f, "signature").len(), 3309);

    let expected_statement = format!(
        "sungrazer-ssh-update-v2\n{}\n{}\n{}\n{}\n",
        f["version"].as_str().unwrap(),
        f["platform"].as_str().unwrap(),
        f["url"].as_str().unwrap(),
        f["sha256"].as_str().unwrap()
    );
    assert_eq!(f["message"], expected_statement.as_str());
    assert!(f["sha256"]
        .as_str()
        .unwrap()
        .chars()
        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));

    let doc = manifest_json(&f);
    assert!(doc.get("version").is_none());
    assert!(doc.get("pub_date").is_none());
    let entry = &doc["platforms"][PLATFORM];
    assert_eq!(entry["version"], VERSION);
    assert_eq!(entry["url"], f["url"]);
    assert_eq!(entry["sha256"], f["sha256"]);
    assert_eq!(entry["signature"], f["signature"]);

    assert_eq!(verify_fixture(&f), Ok(()));
}

#[test]
fn every_published_platform_key_verifies() {
    if !require_node_26() {
        return;
    }
    for platform in [
        "windows-x86_64",
        "darwin-x86_64",
        "darwin-aarch64",
        "linux-x86_64",
    ] {
        let f = fixture(json!({
            "version": VERSION,
            "platform": platform,
        }));
        assert_eq!(f["selfVerified"], Value::Bool(true), "{platform}");
        assert_eq!(verify_fixture(&f), Ok(()), "{platform}");
    }
}

#[test]
fn empty_artifact_verifies() {
    if !require_node_26() {
        return;
    }
    let f = fixture(json!({
        "version": VERSION,
        "platform": PLATFORM,
        "artifactUtf8": "",
    }));
    assert_eq!(f["selfVerified"], Value::Bool(true));
    assert_eq!(decode_field(&f, "artifactBase64").len(), 0);
    assert_eq!(f["sha256"], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(verify_fixture(&f), Ok(()));
}

#[test]
fn tampered_artifact_and_signature_are_rejected() {
    if !require_node_26() {
        return;
    }
    let f = fixture(json!({}));
    let artifact = decode_field(&f, "artifactBase64");
    let manifest = f["manifest"].as_str().unwrap();
    let public_key = f["publicKey"].as_str().unwrap();
    let url = f["url"].as_str().unwrap();

    let mut flipped = artifact.clone();
    flipped[0] ^= 1;
    assert!(verify_parts(
        &f,
        manifest.as_bytes(),
        public_key,
        VERSION,
        PLATFORM,
        url,
        &flipped
    )
    .is_err());

    let mut appended = artifact.clone();
    appended.push(0);
    assert!(verify_parts(
        &f,
        manifest.as_bytes(),
        public_key,
        VERSION,
        PLATFORM,
        url,
        &appended
    )
    .is_err());

    let mut doc = manifest_json(&f);
    let signature = STANDARD
        .decode(doc["platforms"][PLATFORM]["signature"].as_str().unwrap())
        .unwrap();
    let mut bad_signature = signature;
    bad_signature[17] ^= 1;
    doc["platforms"][PLATFORM]["signature"] = json!(STANDARD.encode(bad_signature));
    assert!(verify_doc(&f, &doc).is_err());
}

#[test]
fn wrong_expected_inputs_and_public_key_are_rejected() {
    if !require_node_26() {
        return;
    }
    let f = fixture(json!({}));
    let other = fixture(json!({ "artifactUtf8": "a different ephemeral artifact" }));
    let artifact = decode_field(&f, "artifactBase64");
    let manifest = f["manifest"].as_str().unwrap();
    let public_key = f["publicKey"].as_str().unwrap();
    let url = f["url"].as_str().unwrap();

    // Version, platform, and URL must match exactly; a v prefix is not canonical.
    assert!(verify_parts(
        &f,
        manifest.as_bytes(),
        public_key,
        "1.2.4",
        PLATFORM,
        url,
        &artifact
    )
    .is_err());
    assert!(verify_parts(
        &f,
        manifest.as_bytes(),
        public_key,
        "v1.2.3",
        PLATFORM,
        url,
        &artifact
    )
    .is_err());
    assert!(verify_parts(
        &f,
        manifest.as_bytes(),
        public_key,
        VERSION,
        "windows-x86_64",
        url,
        &artifact
    )
    .is_err());
    assert!(verify_parts(
        &f,
        manifest.as_bytes(),
        public_key,
        VERSION,
        PLATFORM,
        "https://example.invalid/other.AppImage",
        &artifact
    )
    .is_err());

    // Another ephemeral key must not validate this signature.
    assert!(verify_parts(
        &f,
        manifest.as_bytes(),
        other["publicKey"].as_str().unwrap(),
        VERSION,
        PLATFORM,
        url,
        &artifact
    )
    .is_err());

    // Changing a signed manifest field without re-signing must fail even when
    // the verifier is given the changed value.
    let other_url = "https://example.invalid/other.AppImage";
    let mut doc = manifest_json(&f);
    doc["platforms"][PLATFORM]["url"] = json!(other_url);
    let serialized = serde_json::to_string(&doc).unwrap();
    assert!(verify_parts(
        &f,
        serialized.as_bytes(),
        public_key,
        VERSION,
        PLATFORM,
        other_url,
        &artifact
    )
    .is_err());

    let mut doc = manifest_json(&f);
    doc["platforms"][PLATFORM]["version"] = json!("1.2.4");
    let serialized = serde_json::to_string(&doc).unwrap();
    assert!(verify_parts(
        &f,
        serialized.as_bytes(),
        public_key,
        "1.2.4",
        PLATFORM,
        url,
        &artifact
    )
    .is_err());

    let mut doc = manifest_json(&f);
    doc["platforms"][PLATFORM]["sha256"] = json!(other["sha256"]);
    assert!(verify_doc(&f, &doc).is_err());

    // A changed per-platform version must still match the signed statement.
    let mut doc = manifest_json(&f);
    doc["platforms"][PLATFORM]["version"] = json!("9.9.9");
    let serialized = serde_json::to_string(&doc).unwrap();
    assert!(verify_parts(
        &f,
        serialized.as_bytes(),
        public_key,
        "9.9.9",
        PLATFORM,
        url,
        &artifact
    )
    .is_err());
}

#[test]
fn statement_and_context_variants_are_rejected() {
    if !require_node_26() {
        return;
    }
    let base = fixture(json!({
        "version": VERSION,
        "platform": PLATFORM,
    }));
    let message = base["message"].as_str().unwrap();
    let sha = base["sha256"].as_str().unwrap();
    let url = base["url"].as_str().unwrap();
    let artifact_len = decode_field(&base, "artifactBase64").len();

    let variants = [
        (
            "statement without trailing LF",
            json!({ "signMessage": message.strip_suffix('\n').unwrap() }),
        ),
        (
            "statement with CRLF line endings",
            json!({ "signMessage": message.replace('\n', "\r\n") }),
        ),
        (
            "statement with a v-prefixed version",
            json!({ "signMessage": format!("sungrazer-ssh-update-v2\nv{VERSION}\n{PLATFORM}\n{url}\n{sha}\n") }),
        ),
        (
            "legacy v1 domain separator",
            json!({ "signMessage": format!("sungrazer-update/v1\nversion={VERSION}\ntarget={PLATFORM}\nsha256={sha}\nlength={artifact_len}\n") }),
        ),
        (
            "statement with a different version",
            json!({ "signMessage": format!("sungrazer-ssh-update-v2\n1.2.4\n{PLATFORM}\n{url}\n{sha}\n") }),
        ),
        (
            "statement with a different URL",
            json!({ "signMessage": format!("sungrazer-ssh-update-v2\n{VERSION}\n{PLATFORM}\nhttps://example.invalid/other\n{sha}\n") }),
        ),
        (
            "non-empty ML-DSA context",
            json!({ "context": "sungrazer-ssh-update-v2" }),
        ),
    ];

    for (label, request) in variants {
        let f = fixture(request);
        assert_eq!(f["selfVerified"], Value::Bool(true), "{label}");
        assert!(
            verify_fixture(&f).is_err(),
            "signature over {label} was accepted"
        );
    }
}

#[test]
fn legacy_manifests_are_rejected() {
    if !require_node_26() {
        return;
    }
    let f = fixture(json!({}));
    let artifact = decode_field(&f, "artifactBase64");
    let public_key = f["publicKey"].as_str().unwrap();
    let url = f["url"].as_str().unwrap();

    // Legacy Tauri entry: url + signature only, no per-platform version/sha256.
    let mut legacy = manifest_json(&f);
    let entry = legacy["platforms"][PLATFORM].as_object_mut().unwrap();
    entry.remove("version");
    entry.remove("sha256");
    assert!(verify_doc(&f, &legacy).is_err());

    // Partial upgrade: sha256 present but version missing.
    let mut legacy = manifest_json(&f);
    legacy["platforms"][PLATFORM]
        .as_object_mut()
        .unwrap()
        .remove("version");
    assert!(verify_doc(&f, &legacy).is_err());

    // Partial upgrade: version present but sha256 missing.
    let mut legacy = manifest_json(&f);
    legacy["platforms"][PLATFORM]
        .as_object_mut()
        .unwrap()
        .remove("sha256");
    assert!(verify_doc(&f, &legacy).is_err());

    // Wholesale legacy latest.json shape with a Tauri-style entry.
    let legacy_manifest = json!({
        "version": VERSION,
        "pub_date": PUB_DATE,
        "platforms": {
            PLATFORM: {
                "url": url,
                "signature": f["signature"],
            }
        }
    });
    let serialized = serde_json::to_string(&legacy_manifest).unwrap();
    assert!(verify_parts(
        &f,
        serialized.as_bytes(),
        public_key,
        VERSION,
        PLATFORM,
        url,
        &artifact
    )
    .is_err());

    // A legacy v-prefixed version is not canonical, even if signed and passed
    // as the expected version.
    let mut v_prefixed = manifest_json(&f);
    v_prefixed["platforms"][PLATFORM]["version"] = json!("v1.2.3");
    let serialized = serde_json::to_string(&v_prefixed).unwrap();
    assert!(verify_parts(
        &f,
        serialized.as_bytes(),
        public_key,
        "v1.2.3",
        PLATFORM,
        url,
        &artifact
    )
    .is_err());
}

#[test]
fn strict_manifest_and_encoding_are_enforced() {
    if !require_node_26() {
        return;
    }
    let f = fixture(json!({}));
    let artifact = decode_field(&f, "artifactBase64");
    let manifest = f["manifest"].as_str().unwrap();
    let public_key = f["publicKey"].as_str().unwrap();
    let url = f["url"].as_str().unwrap();

    // The raw public key must be standard padded base64 with no whitespace.
    let unpadded = public_key.trim_end_matches('=');
    assert!(verify_parts(
        &f,
        manifest.as_bytes(),
        unpadded,
        VERSION,
        PLATFORM,
        url,
        &artifact
    )
    .is_err());
    let spaced = format!(" {public_key} ");
    assert!(verify_parts(
        &f,
        manifest.as_bytes(),
        &spaced,
        VERSION,
        PLATFORM,
        url,
        &artifact
    )
    .is_err());
    let short_key = STANDARD.encode([0u8; 100]);
    assert!(verify_parts(
        &f,
        manifest.as_bytes(),
        &short_key,
        VERSION,
        PLATFORM,
        url,
        &artifact
    )
    .is_err());

    // sha256 must be lowercase hex even when the signature covers the uppercase form.
    let uppercase = fixture(json!({ "digestCase": "upper" }));
    assert!(uppercase["sha256"]
        .as_str()
        .unwrap()
        .chars()
        .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c)));
    assert!(verify_fixture(&uppercase).is_err());

    let short_signature = STANDARD.encode([0u8; 10]);
    let mut doc = manifest_json(&f);
    doc["platforms"][PLATFORM]["signature"] = json!(short_signature);
    assert!(verify_doc(&f, &doc).is_err());

    // Manifest must be exactly one UTF-8 JSON object.
    assert!(update_bridge::verify(&[0xff, 0xfe], public_key, VERSION, PLATFORM, url, &artifact).is_err());
    let trailing = format!("{manifest} trailing");
    assert!(verify_parts(
        &f,
        trailing.as_bytes(),
        public_key,
        VERSION,
        PLATFORM,
        url,
        &artifact
    )
    .is_err());

    // Unknown and duplicate fields must be rejected, not ignored.
    let mut doc = manifest_json(&f);
    doc["extra"] = json!(1);
    assert!(verify_doc(&f, &doc).is_err());

    let mut doc = manifest_json(&f);
    doc["platforms"][PLATFORM]["extra"] = json!(1);
    assert!(verify_doc(&f, &doc).is_err());

    let mut doc = manifest_json(&f);
    doc["platforms"][PLATFORM]["version"] = json!(123);
    assert!(verify_doc(&f, &doc).is_err());

    let platforms_json = manifest
        .strip_prefix("{\"platforms\":")
        .and_then(|rest| rest.strip_suffix('}'))
        .expect("fixture manifest has only a platforms object");
    let duplicate_top = format!(
        "{{\"platforms\":{platforms_json},\"platforms\":{platforms_json}}}"
    );
    assert!(verify_parts(
        &f,
        duplicate_top.as_bytes(),
        public_key,
        VERSION,
        PLATFORM,
        url,
        &artifact
    )
    .is_err());

    let duplicate_entry = manifest.replacen(
        "\"url\":",
        "\"url\":\"https://example.invalid/other\",\"url\":",
        1,
    );
    assert!(verify_parts(
        &f,
        duplicate_entry.as_bytes(),
        public_key,
        VERSION,
        PLATFORM,
        url,
        &artifact
    )
    .is_err());
}
