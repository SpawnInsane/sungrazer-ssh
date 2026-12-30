//! AI agent settings: provider profiles in `agent.json` and API keys in the OS
//! credential store.
//!
//! `agent.json` holds non-secret metadata only. API keys live under the
//! [`AGENT_SERVICE`] credential-store service with the profile id as the
//! account name, so a settings file never carries a secret.

use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    io::{self, Write},
    net::{IpAddr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Operating-system credential store service for provider API keys.
pub(crate) const AGENT_SERVICE: &str = "dev.sungrazer.ssh.agent";

const FILE_NAME: &str = "agent.json";
const DOCUMENT_VERSION: u32 = 1;
const LOG_TARGET: &str = "agent";

/// Wire schema a provider profile speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ProviderProtocol {
    ChatCompletions,
    Messages,
    CustomEndpoint,
}

/// Non-secret metadata of one configured provider endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProviderProfile {
    pub(crate) id: Uuid,
    pub(crate) label: String,
    pub(crate) protocol: ProviderProtocol,
    pub(crate) base_url: String,
    pub(crate) model: String,
}

impl ProviderProfile {
    /// Trim and check every field, returning the profile as it should be stored.
    pub(crate) fn validated(mut self) -> Result<ProviderProfile, String> {
        self.label = self.label.trim().to_owned();
        if self.label.is_empty()
            || self.label.chars().count() > 80
            || self.label.chars().any(char::is_control)
        {
            return Err(
                "Enter a provider label of up to 80 characters without control characters.".into(),
            );
        }
        self.model = self.model.trim().to_owned();
        if self.model.is_empty()
            || self.model.chars().count() > 200
            || self.model.chars().any(char::is_control)
        {
            return Err(format!(
                "Enter a model for the provider \"{}\" of up to 200 characters without control characters.",
                self.label
            ));
        }
        self.base_url = validated_base_url(&self.base_url)?;
        Ok(self)
    }
}

/// The stored `agent.json` document.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentDocument {
    version: u32,
    #[serde(default)]
    providers: Vec<ProviderProfile>,
    #[serde(default)]
    active: Option<Uuid>,
}

impl Default for AgentDocument {
    fn default() -> Self {
        Self {
            version: DOCUMENT_VERSION,
            providers: Vec::new(),
            active: None,
        }
    }
}

/// Settings store for the AI agent: provider profiles in `agent.json` beside
/// the other configuration files, API keys in the OS credential store.
pub(crate) struct AgentStore {
    file: PathBuf,
    directory: PathBuf,
    lock: Mutex<()>,
}

impl AgentStore {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self {
            file: directory.join(FILE_NAME),
            directory,
            lock: Mutex::new(()),
        }
    }

    /// Configuration directory; later phases place `agent.md` beside `agent.json`.
    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn providers(&self) -> Result<Vec<ProviderProfile>, String> {
        let _lock = self.acquire()?;
        Ok(self.read()?.providers)
    }

    pub(crate) fn active(&self) -> Result<Option<ProviderProfile>, String> {
        let _lock = self.acquire()?;
        let document = self.read()?;
        let active = document.active.and_then(|id| {
            document
                .providers
                .into_iter()
                .find(|profile| profile.id == id)
        });
        Ok(active)
    }

    pub(crate) fn save_provider(
        &self,
        profile: ProviderProfile,
    ) -> Result<ProviderProfile, String> {
        let mut profile = profile.validated()?;
        let _lock = self.acquire()?;
        let mut document = self.read()?;
        if profile.id.is_nil() {
            profile.id = Uuid::new_v4();
        }
        match document
            .providers
            .iter_mut()
            .find(|existing| existing.id == profile.id)
        {
            Some(existing) => *existing = profile.clone(),
            None => document.providers.push(profile.clone()),
        }
        // The first provider saved becomes active; later saves never steal it.
        if document.active.is_none() {
            document.active = Some(profile.id);
        }
        self.write(&document)?;
        Ok(profile)
    }

    pub(crate) fn delete_provider(&self, id: Uuid) -> Result<(), String> {
        let _lock = self.acquire()?;
        let mut document = self.read()?;
        let Some(index) = document
            .providers
            .iter()
            .position(|profile| profile.id == id)
        else {
            return Err("The AI agent provider could not be found.".into());
        };
        // Remove the API key first: a credential-store failure aborts the
        // delete before the settings file changes, so the profile keeps its key.
        delete_api_key(id)?;
        document.providers.remove(index);
        if document.active == Some(id) {
            document.active = document.providers.first().map(|profile| profile.id);
        }
        self.write(&document)
    }

    pub(crate) fn set_active_provider(&self, id: Uuid) -> Result<(), String> {
        let _lock = self.acquire()?;
        let mut document = self.read()?;
        if !document.providers.iter().any(|profile| profile.id == id) {
            return Err("The AI agent provider could not be found.".into());
        }
        document.active = Some(id);
        self.write(&document)
    }

    pub(crate) fn set_api_key(&self, id: Uuid, key: &str) -> Result<(), String> {
        validate_api_key(key)?;
        let _lock = self.acquire()?;
        let document = self.read()?;
        if !document.providers.iter().any(|profile| profile.id == id) {
            return Err("The AI agent provider could not be found.".into());
        }
        let entry = key_entry(id)?;
        entry.set_password(key).map_err(keyring_error)
    }

    pub(crate) fn api_key(&self, id: Uuid) -> Result<Option<Zeroizing<String>>, String> {
        let entry = key_entry(id)?;
        match entry.get_password() {
            Ok(key) => Ok(Some(Zeroizing::new(key))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(keyring_error(error)),
        }
    }

    pub(crate) fn has_api_key(&self, id: Uuid) -> Result<bool, String> {
        Ok(self.api_key(id)?.is_some())
    }

    pub(crate) fn clear_api_key(&self, id: Uuid) -> Result<(), String> {
        delete_api_key(id)
    }

    fn acquire(&self) -> Result<MutexGuard<'_, ()>, String> {
        self.lock
            .lock()
            .map_err(|_| "Could not access the AI agent settings.".into())
    }

    fn read(&self) -> Result<AgentDocument, String> {
        let result = match fs::read(&self.file) {
            Ok(bytes) => parse_document(&bytes),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(AgentDocument::default()),
            Err(err) => Err(format!("Could not load the AI agent settings: {err}")),
        };
        if let Err(message) = &result {
            crate::diagnostics::error(LOG_TARGET, message);
        }
        result
    }

    fn write(&self, document: &AgentDocument) -> Result<(), String> {
        fn persist(
            file: &Path,
            document: &AgentDocument,
        ) -> Result<(), Box<dyn std::error::Error>> {
            let directory = file
                .parent()
                .ok_or("Agent settings directory unavailable")?;
            fs::create_dir_all(directory)?;
            let mut temporary = NamedTempFile::new_in(directory)?;
            serde_json::to_writer_pretty(&mut temporary, document)?;
            temporary.write_all(b"\n")?;
            temporary.as_file().sync_all()?;
            temporary.persist(file)?;
            Ok(())
        }

        persist(&self.file, document).map_err(|err| {
            let message = format!("Could not save the AI agent settings: {err}");
            crate::diagnostics::error(LOG_TARGET, &message);
            message
        })
    }
}

/// Parse and check an `agent.json` document. A corrupt file, an unsupported
/// version, duplicate provider ids or an invalid profile is an error; the store
/// never silently resets to an empty one.
fn parse_document(bytes: &[u8]) -> Result<AgentDocument, String> {
    let document: AgentDocument = serde_json::from_slice(bytes)
        .map_err(|err| format!("Could not read the AI agent settings: {err}"))?;
    if document.version != DOCUMENT_VERSION {
        return Err(format!(
            "The AI agent settings use unsupported version {}; only version {DOCUMENT_VERSION} can be read.",
            document.version
        ));
    }
    let mut seen = HashSet::new();
    let mut providers = Vec::with_capacity(document.providers.len());
    for (index, profile) in document.providers.into_iter().enumerate() {
        let position = provider_position(index, &profile.label);
        let profile = profile
            .validated()
            .map_err(|err| format!("{position}: {err}"))?;
        if !seen.insert(profile.id) {
            return Err(format!(
                "{position}: the provider id appears more than once."
            ));
        }
        providers.push(profile);
    }
    // An active id that no longer names a provider is simply no active profile.
    let active = document
        .active
        .filter(|id| providers.iter().any(|profile| profile.id == *id));
    Ok(AgentDocument {
        version: DOCUMENT_VERSION,
        providers,
        active,
    })
}

/// Name the provider in an error: the sanitised label when there is one, the
/// position in the file otherwise.
fn provider_position(index: usize, label: &str) -> String {
    let cleaned: String = label
        .chars()
        .filter(|character| !character.is_control())
        .take(40)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        format!("Provider {}", index + 1)
    } else {
        format!("Provider \"{cleaned}\" ({})", index + 1)
    }
}

/// Check a base URL and return it trimmed with trailing slashes removed.
fn validated_base_url(value: &str) -> Result<String, String> {
    let url = value.trim();
    if url.is_empty() || url.chars().count() > 2048 {
        return Err("Enter a base URL of up to 2048 characters.".into());
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Enter a base URL without spaces or control characters.".into());
    }
    if url.contains('\\') {
        return Err("Enter a base URL without backslashes.".into());
    }
    if url.contains('?') || url.contains('#') {
        return Err("Enter a base URL without a query string or fragment.".into());
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err("Enter a base URL that starts with https:// or http://.".into());
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err("Enter a base URL that starts with https:// or http://.".into());
    }
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("Enter a base URL with a host name.".into());
    }
    if authority.contains('@') {
        return Err("Enter a base URL without a user name or password.".into());
    }
    let loopback = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((literal, after)) = bracketed.split_once(']') else {
            return Err("Enter a base URL with a valid bracketed IPv6 host.".into());
        };
        let Some(address) = literal.parse::<Ipv6Addr>().ok() else {
            return Err("Enter a base URL with a valid bracketed IPv6 host.".into());
        };
        match after.strip_prefix(':') {
            Some(port) => {
                parse_port(port)?;
            }
            None if after.is_empty() => {}
            None => {
                return Err("Enter a base URL with a valid host and optional port.".into());
            }
        }
        address.is_loopback()
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if !valid_host(host) {
            return Err("Enter a base URL with a valid host and optional port.".into());
        }
        if let Some(port) = port {
            parse_port(port)?;
        }
        is_loopback_host(host)
    };
    if scheme == "http" && !loopback {
        return Err(
            "Enter an https:// base URL. Plain http:// is only allowed for localhost or a loopback address."
                .into(),
        );
    }
    Ok(url.trim_end_matches('/').to_owned())
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.contains("..")
        && host.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '.' | '_')
        })
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>()
        .map(|address| address.is_loopback())
        .unwrap_or(false)
}

fn parse_port(value: &str) -> Result<u16, String> {
    let invalid = || "Enter a base URL with a valid port between 1 and 65535.".to_string();
    if value.is_empty() || value.len() > 5 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    match value.parse::<u16>() {
        Ok(0) | Err(_) => Err(invalid()),
        Ok(port) => Ok(port),
    }
}

/// A key must be storable in one credential-store entry and free of characters
/// that a request header or settings field cannot carry.
fn validate_api_key(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("Enter an API key.".into());
    }
    if key.len() > 4096 {
        return Err("Enter an API key of up to 4096 bytes.".into());
    }
    if key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Enter an API key without spaces or control characters.".into());
    }
    Ok(())
}

fn key_entry(id: Uuid) -> Result<keyring::Entry, String> {
    keyring::Entry::new(AGENT_SERVICE, &id.to_string()).map_err(keyring_error)
}

fn delete_api_key(id: Uuid) -> Result<(), String> {
    let entry = key_entry(id)?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(keyring_error(error)),
    }
}

fn keyring_error(error: keyring::Error) -> String {
    // Platform errors can carry raw input; return only controlled messages.
    match error {
        keyring::Error::NoEntry => {
            "The operating system no longer has this API key. Save the key again.".into()
        }
        keyring::Error::NoStorageAccess(_) => {
            "The credential store is locked or inaccessible. Unlock it and try again.".into()
        }
        _ if cfg!(target_os = "linux") => {
            "Could not access the system credential store. Check that an unlocked Secret Service is running."
                .into()
        }
        _ => "Could not access the operating system's credential store.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, AgentStore) {
        let directory = tempfile::tempdir().unwrap();
        let store = AgentStore::new(directory.path().to_owned());
        (directory, store)
    }

    fn sample(id: Uuid, label: &str) -> ProviderProfile {
        ProviderProfile {
            id,
            label: label.to_owned(),
            protocol: ProviderProtocol::ChatCompletions,
            base_url: "https://gateway.example/v1".to_owned(),
            model: "model-a".to_owned(),
        }
    }

    fn write_raw(store: &AgentStore, value: &serde_json::Value) {
        fs::write(
            store.directory().join(FILE_NAME),
            serde_json::to_vec_pretty(value).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn empty_store_has_no_providers_and_writes_no_file() {
        let (_directory, store) = store();
        assert!(store.providers().unwrap().is_empty());
        assert!(store.active().unwrap().is_none());
        assert!(!store.directory().join(FILE_NAME).exists());
    }

    #[test]
    fn save_normalises_fields_and_activates_the_first_provider() {
        let (_directory, store) = store();
        let saved = store
            .save_provider(ProviderProfile {
                id: Uuid::nil(),
                label: "  Gateway  ".into(),
                protocol: ProviderProtocol::Messages,
                base_url: "  https://gateway.example/v1///  ".into(),
                model: "  model-a  ".into(),
            })
            .unwrap();
        assert!(!saved.id.is_nil(), "a nil id is assigned a fresh one");
        assert_eq!(saved.label, "Gateway");
        assert_eq!(saved.base_url, "https://gateway.example/v1");
        assert_eq!(saved.model, "model-a");
        assert_eq!(saved.protocol, ProviderProtocol::Messages);
        assert_eq!(store.active().unwrap().unwrap(), saved);

        let second = store.save_provider(sample(Uuid::nil(), "Backup")).unwrap();
        assert_ne!(second.id, saved.id);
        assert_eq!(store.providers().unwrap().len(), 2);
        assert_eq!(
            store.active().unwrap().unwrap().id,
            saved.id,
            "saving another provider keeps the first one active"
        );
    }

    #[test]
    fn updating_a_provider_in_place_keeps_its_position() {
        let (_directory, store) = store();
        let first = store
            .save_provider(sample(Uuid::new_v4(), "First"))
            .unwrap();
        let second = store
            .save_provider(sample(Uuid::new_v4(), "Second"))
            .unwrap();
        let mut changed = first.clone();
        changed.label = "First renamed".into();
        changed.model = "model-b".into();
        changed.base_url = "https://gateway.example/v2".into();

        let stored = store.save_provider(changed.clone()).unwrap();
        assert_eq!(stored, changed);
        let providers = store.providers().unwrap();
        assert_eq!(
            providers.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![first.id, second.id]
        );
        assert_eq!(providers[0].label, "First renamed");
        assert_eq!(providers[0].model, "model-b");
        assert_eq!(store.active().unwrap().unwrap().id, first.id);
    }

    #[test]
    fn settings_persist_across_store_instances() {
        let directory = tempfile::tempdir().unwrap();
        let first_id;
        let second_id;
        {
            let store = AgentStore::new(directory.path().to_owned());
            first_id = store
                .save_provider(sample(Uuid::new_v4(), "First"))
                .unwrap()
                .id;
            second_id = store
                .save_provider(sample(Uuid::new_v4(), "Second"))
                .unwrap()
                .id;
            store.set_active_provider(second_id).unwrap();
        }
        let reopened = AgentStore::new(directory.path().to_owned());
        assert_eq!(reopened.directory(), directory.path());
        let providers = reopened.providers().unwrap();
        assert_eq!(
            providers.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![first_id, second_id]
        );
        assert_eq!(reopened.active().unwrap().unwrap().id, second_id);
    }

    #[test]
    fn set_active_rejects_unknown_providers() {
        let (_directory, store) = store();
        let first = store
            .save_provider(sample(Uuid::new_v4(), "First"))
            .unwrap();
        let second = store
            .save_provider(sample(Uuid::new_v4(), "Second"))
            .unwrap();
        let error = store.set_active_provider(Uuid::new_v4()).unwrap_err();
        assert!(error.contains("could not be found"), "{error}");
        assert_eq!(store.active().unwrap().unwrap().id, first.id);

        store.set_active_provider(second.id).unwrap();
        assert_eq!(store.active().unwrap().unwrap().id, second.id);
    }

    #[test]
    fn deleting_providers_reassigns_or_clears_the_active_profile() {
        let (_directory, store) = store();
        let first = store
            .save_provider(sample(Uuid::new_v4(), "First"))
            .unwrap();
        let second = store
            .save_provider(sample(Uuid::new_v4(), "Second"))
            .unwrap();
        let third = store
            .save_provider(sample(Uuid::new_v4(), "Third"))
            .unwrap();
        store.set_active_provider(second.id).unwrap();

        let error = store.delete_provider(Uuid::new_v4()).unwrap_err();
        assert!(error.contains("could not be found"), "{error}");
        assert_eq!(store.providers().unwrap().len(), 3);

        store.delete_provider(second.id).unwrap();
        assert_eq!(
            store.active().unwrap().unwrap().id,
            first.id,
            "removing the active provider falls back to the first remaining one"
        );

        store.set_active_provider(third.id).unwrap();
        store.delete_provider(first.id).unwrap();
        assert_eq!(
            store.active().unwrap().unwrap().id,
            third.id,
            "removing another provider keeps the active one"
        );

        store.delete_provider(third.id).unwrap();
        assert!(store.active().unwrap().is_none());
        assert!(store.providers().unwrap().is_empty());
    }

    #[test]
    fn provider_labels_and_models_are_validated() {
        let (_directory, store) = store();
        let with = |label: &str, model: &str, base_url: &str| ProviderProfile {
            id: Uuid::new_v4(),
            label: label.into(),
            protocol: ProviderProtocol::ChatCompletions,
            base_url: base_url.into(),
            model: model.into(),
        };
        let base = "https://gateway.example/v1";
        let bad_label = |label: &str| {
            let error = with(label, "model-a", base).validated().unwrap_err();
            assert!(error.contains("provider label"), "{label:?}: {error}");
            assert!(error.ends_with('.'), "{error}");
            assert!(store.save_provider(with(label, "model-a", base)).is_err());
        };
        bad_label("");
        bad_label("   ");
        bad_label(&"x".repeat(81));
        bad_label("bad\nlabel");
        bad_label("bad\u{7}label");
        bad_label("bad\u{1b}label");
        let bad_model = |model: &str| {
            let error = with("Gateway", model, base).validated().unwrap_err();
            assert!(error.contains("Gateway"), "{model:?}: {error}");
            assert!(error.ends_with('.'), "{error}");
            assert!(store.save_provider(with("Gateway", model, base)).is_err());
        };
        bad_model("");
        bad_model("   ");
        bad_model(&"m".repeat(201));
        bad_model("bad\nmodel");
        bad_model("bad\tmodel");
        bad_model("bad\u{1b}model");
        assert!(
            with(&"x".repeat(80), &"m".repeat(200), base)
                .validated()
                .is_ok()
        );
        assert!(
            with(" Gateway ", " model-a ", base)
                .validated()
                .unwrap()
                .label
                == "Gateway"
        );
        assert!(
            store.providers().unwrap().is_empty(),
            "no rejected profile was stored"
        );
        assert!(!store.directory().join(FILE_NAME).exists());
    }

    #[test]
    fn base_urls_are_validated_and_normalised() {
        let cases: &[(&str, Option<&str>)] = &[
            (
                "https://gateway.example/v1",
                Some("https://gateway.example/v1"),
            ),
            ("https://gateway.example", Some("https://gateway.example")),
            ("https://gateway.example/", Some("https://gateway.example")),
            (
                "https://gateway.example/v1///",
                Some("https://gateway.example/v1"),
            ),
            (
                "  https://gateway.example/v1/  ",
                Some("https://gateway.example/v1"),
            ),
            (
                "HTTPS://gateway.example/v1",
                Some("HTTPS://gateway.example/v1"),
            ),
            (
                "https://gateway.example:443/v1",
                Some("https://gateway.example:443/v1"),
            ),
            (
                "https://gateway.example:0080/v1",
                Some("https://gateway.example:0080/v1"),
            ),
            (
                "https://[2001:db8::1]:8443/v1",
                Some("https://[2001:db8::1]:8443/v1"),
            ),
            ("https://[2001:db8::1]", Some("https://[2001:db8::1]")),
            ("http://localhost:8080/v1", Some("http://localhost:8080/v1")),
            ("http://LOCALHOST/v1", Some("http://LOCALHOST/v1")),
            (
                "http://127.0.0.1:11434/v1",
                Some("http://127.0.0.1:11434/v1"),
            ),
            ("http://127.8.9.10/v1", Some("http://127.8.9.10/v1")),
            ("http://[::1]:8080/v1", Some("http://[::1]:8080/v1")),
            ("http://[::1]/", Some("http://[::1]")),
            ("", None),
            ("   ", None),
            ("gateway.example/v1", None),
            ("ftp://gateway.example/v1", None),
            ("https:/gateway.example/v1", None),
            ("https://", None),
            ("https:///v1", None),
            ("http://gateway.example/v1", None),
            ("http://[2001:db8::1]/v1", None),
            ("https://user:secret@gateway.example/v1", None),
            ("https://user@gateway.example/v1", None),
            ("https://gateway.example/v1?key=1", None),
            ("https://gateway.example/v1#frag", None),
            ("https://gateway.example:0/v1", None),
            ("https://gateway.example:65536/v1", None),
            ("https://gateway.example:abc/v1", None),
            ("https://gateway.example:/v1", None),
            ("https://gateway.example:80:90/v1", None),
            ("https://gate way.example/v1", None),
            ("https://gateway.example/v1\u{0}", None),
            ("https://[::1/v1", None),
            ("https://[127.0.0.1]/v1", None),
            ("https://[2001:db8::1]x/v1", None),
            ("https://gateway..example/v1", None),
            ("https:///", None),
        ];
        for (input, expected) in cases {
            let profile = ProviderProfile {
                id: Uuid::new_v4(),
                label: "Gateway".into(),
                protocol: ProviderProtocol::ChatCompletions,
                base_url: (*input).into(),
                model: "model-a".into(),
            };
            match expected {
                Some(expected) => {
                    let stored = profile
                        .validated()
                        .unwrap_or_else(|err| panic!("{input:?} should be valid: {err}"));
                    assert_eq!(stored.base_url, *expected, "{input:?}");
                }
                None => {
                    let error = profile
                        .validated()
                        .expect_err(&format!("{input:?} should be rejected"));
                    assert!(error.ends_with('.'), "{input:?}: {error}");
                    let first = error.chars().next().unwrap_or_default();
                    assert!(first.is_uppercase(), "{input:?}: {error}");
                    assert!(!error.contains("secret"), "{input:?}: {error}");
                }
            }
        }

        // Length boundary: 2048 characters are accepted, one more is not.
        let prefix = "https://gateway.example/";
        let exact = format!("{prefix}{}", "a".repeat(2048 - prefix.len()));
        assert_eq!(exact.chars().count(), 2048);
        let valid = ProviderProfile {
            base_url: exact,
            ..sample(Uuid::new_v4(), "Gateway")
        };
        assert!(valid.validated().is_ok());
        let long = ProviderProfile {
            base_url: format!("{prefix}{}", "a".repeat(2049 - prefix.len())),
            ..sample(Uuid::new_v4(), "Gateway")
        };
        let error = long.validated().unwrap_err();
        assert!(error.contains("2048"), "{error}");
    }

    #[test]
    fn unreadable_settings_are_reported_and_never_reset() {
        let (_directory, store) = store();
        let path = store.directory().join(FILE_NAME);
        fs::write(&path, b"{ not json").unwrap();
        let error = store.providers().unwrap_err();
        assert!(
            error.starts_with("Could not read the AI agent settings"),
            "{error}"
        );
        assert!(store.active().is_err());
        assert!(store.set_active_provider(Uuid::new_v4()).is_err());
        assert!(
            store
                .save_provider(sample(Uuid::new_v4(), "Gateway"))
                .is_err()
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            b"{ not json",
            "a failed read must never overwrite the file"
        );
    }

    #[test]
    fn unsupported_versions_are_rejected() {
        let (_directory, store) = store();
        write_raw(
            &store,
            &serde_json::json!({ "version": 2, "providers": [], "active": null }),
        );
        let error = store.providers().unwrap_err();
        assert!(error.contains("version 2"), "{error}");
        assert!(
            store
                .save_provider(sample(Uuid::new_v4(), "Gateway"))
                .is_err()
        );
        let raw: serde_json::Value =
            serde_json::from_slice(&fs::read(store.directory().join(FILE_NAME)).unwrap()).unwrap();
        assert_eq!(raw["version"], 2, "the file is left as it was");
    }

    #[test]
    fn duplicate_ids_and_invalid_stored_profiles_are_rejected() {
        let (_directory, store) = store();
        let id = Uuid::new_v4();
        let one = serde_json::to_value(sample(id, "One")).unwrap();
        let two = serde_json::to_value(sample(id, "Two")).unwrap();
        write_raw(
            &store,
            &serde_json::json!({ "version": 1, "providers": [one, two], "active": id }),
        );
        let error = store.providers().unwrap_err();
        assert!(error.contains("Provider \"Two\""), "{error}");
        assert!(error.contains("more than once"), "{error}");

        let mut broken = serde_json::to_value(sample(Uuid::new_v4(), "Broken")).unwrap();
        broken["baseUrl"] = serde_json::json!("ftp://gateway.example/v1");
        write_raw(
            &store,
            &serde_json::json!({ "version": 1, "providers": [broken], "active": null }),
        );
        let error = store.providers().unwrap_err();
        assert!(error.contains("Provider \"Broken\""), "{error}");
        assert!(error.contains("base URL"), "{error}");

        let mut unlabelled = serde_json::to_value(sample(Uuid::new_v4(), "")).unwrap();
        unlabelled["baseUrl"] = serde_json::json!("https://gateway.example/v1");
        write_raw(
            &store,
            &serde_json::json!({ "version": 1, "providers": [unlabelled], "active": null }),
        );
        let error = store.providers().unwrap_err();
        assert!(error.starts_with("Provider 1:"), "{error}");
    }

    #[test]
    fn an_active_id_missing_from_the_providers_becomes_none() {
        let (_directory, store) = store();
        let kept = sample(Uuid::new_v4(), "Kept");
        write_raw(
            &store,
            &serde_json::json!({
                "version": 1,
                "providers": [kept.clone()],
                "active": Uuid::new_v4()
            }),
        );
        assert!(store.active().unwrap().is_none());
        assert_eq!(store.providers().unwrap(), vec![kept]);
        let saved = store.save_provider(sample(Uuid::new_v4(), "New")).unwrap();
        assert_eq!(store.active().unwrap().unwrap().id, saved.id);
    }

    #[test]
    fn agent_json_holds_camel_case_metadata_and_never_a_key() {
        let (_directory, store) = store();
        let id = Uuid::new_v4();
        let saved = store
            .save_provider(ProviderProfile {
                id,
                label: "Gateway".into(),
                protocol: ProviderProtocol::CustomEndpoint,
                base_url: "https://gateway.example/v1".into(),
                model: "model-a".into(),
            })
            .unwrap();
        assert_eq!(saved.id, id, "an explicit id is kept");
        let messages = store
            .save_provider(ProviderProfile {
                id: Uuid::new_v4(),
                label: "Messages".into(),
                protocol: ProviderProtocol::Messages,
                base_url: "https://gateway.example/messages".into(),
                model: "model-b".into(),
            })
            .unwrap();
        store.set_api_key(id, "test-key-value").unwrap();

        let text = fs::read_to_string(store.directory().join(FILE_NAME)).unwrap();
        assert!(text.ends_with('\n'));
        assert!(!text.contains("test-key-value"));
        let raw: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(raw["version"], 1);
        assert_eq!(raw["active"], id.to_string());
        let first = &raw["providers"][0];
        assert_eq!(first["protocol"], "custom-endpoint");
        assert_eq!(first["baseUrl"], "https://gateway.example/v1");
        assert!(first.get("base_url").is_none());
        assert!(first.get("apiKey").is_none());
        assert!(first.get("key").is_none());
        assert!(first.get("label").is_some() && first.get("model").is_some());
        assert_eq!(raw["providers"][1]["protocol"], "messages");
        assert_eq!(raw["providers"][1]["id"], messages.id.to_string());
        assert_eq!(
            serde_json::to_value(ProviderProtocol::ChatCompletions).unwrap(),
            "chat-completions"
        );
        assert_eq!(
            serde_json::to_value(ProviderProtocol::Messages).unwrap(),
            "messages"
        );
        assert_eq!(
            serde_json::to_value(ProviderProtocol::CustomEndpoint).unwrap(),
            "custom-endpoint"
        );

        let _ = store.clear_api_key(id);
    }

    #[test]
    fn api_keys_live_in_the_keyring_only() {
        let (_directory, store) = store();
        let saved = store
            .save_provider(sample(Uuid::new_v4(), "Gateway"))
            .unwrap();
        let id = saved.id;
        assert!(!store.has_api_key(id).unwrap());
        assert!(store.api_key(id).unwrap().is_none());

        store.set_api_key(id, "test-key-value").unwrap();
        assert!(store.has_api_key(id).unwrap());
        assert_eq!(
            store.api_key(id).unwrap().unwrap().as_str(),
            "test-key-value"
        );

        store.set_api_key(id, "replacement-key").unwrap();
        assert_eq!(
            store.api_key(id).unwrap().unwrap().as_str(),
            "replacement-key"
        );
        let text = fs::read_to_string(store.directory().join(FILE_NAME)).unwrap();
        assert!(!text.contains("test-key-value") && !text.contains("replacement-key"));

        store.clear_api_key(id).unwrap();
        assert!(!store.has_api_key(id).unwrap());
        assert!(store.api_key(id).unwrap().is_none());
        store.clear_api_key(id).unwrap();

        store.set_api_key(id, "test-key-value").unwrap();
        store.delete_provider(id).unwrap();
        assert!(
            !store.has_api_key(id).unwrap(),
            "deleting a provider removes its API key"
        );
        assert!(store.api_key(id).unwrap().is_none());
        let _ = store.clear_api_key(id);
    }

    #[test]
    fn api_keys_are_validated_and_unknown_providers_are_rejected() {
        let (_directory, store) = store();
        let saved = store
            .save_provider(sample(Uuid::new_v4(), "Gateway"))
            .unwrap();
        for key in [
            "",
            "   ",
            "key value",
            "key\nvalue",
            "key\tvalue",
            "key\u{7}value",
        ] {
            let error = store.set_api_key(saved.id, key).unwrap_err();
            assert!(error.ends_with('.'), "{key:?}: {error}");
            assert!(!error.contains("key value"), "{error}");
        }
        let too_long = "k".repeat(4097);
        let error = store.set_api_key(saved.id, &too_long).unwrap_err();
        assert!(error.contains("4096"), "{error}");
        assert!(!error.contains(too_long.as_str()), "{error}");
        assert!(
            !store.has_api_key(saved.id).unwrap(),
            "a rejected key is never stored"
        );
        assert!(validate_api_key(&"k".repeat(4096)).is_ok());
        assert!(validate_api_key(&"k".repeat(4097)).is_err());

        let missing = Uuid::new_v4();
        let error = store.set_api_key(missing, "test-key-value").unwrap_err();
        assert!(error.contains("could not be found"), "{error}");
        assert!(!store.has_api_key(missing).unwrap());
        let _ = store.clear_api_key(missing);
    }
}
