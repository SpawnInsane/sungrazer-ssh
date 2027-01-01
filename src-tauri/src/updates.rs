//! Update checks against the project's published GitHub releases.
//!
//! The app asks GitHub for recent releases, keeps the newest one that is newer
//! than the running build, and reports its tag, notes, and page URL. Downloading
//! and installing stays an explicit operator action: the app only opens the
//! release page so the installer keeps its usual platform signature story.

use std::cmp::Ordering;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::ipc::Channel;
use tauri::AppHandle;
use tauri_plugin_updater::UpdaterExt;

const RELEASES_URL: &str = "https://api.github.com/repos/SpawnInsane/sungrazer-ssh/releases?per_page=50";
const RELEASE_PAGE_PREFIX: &str = "https://github.com/SpawnInsane/sungrazer-ssh/releases/";
const ISSUE_FORM_PREFIX: &str = "https://github.com/SpawnInsane/sungrazer-ssh/issues/new?";
const STABLE_MANIFEST: &str = "https://github.com/SpawnInsane/sungrazer-ssh/releases/latest/download/latest.json";
const RELEASE_DOWNLOAD: &str = "https://github.com/SpawnInsane/sungrazer-ssh/releases/download";
const PQ_MANIFEST_FILE: &str = "latest-v2.json";
const MAX_PQ_MANIFEST_BYTES: usize = 512 * 1024;
/// Opt-in ML-DSA-65 update trust. The value is the raw standard-base64
/// public key compiled into the build; any value, including an empty string,
/// requires both the Tauri signature and the ML-DSA-65 signature.
const UPDATE_MLDSA65_PUBLIC_KEY: Option<&str> = option_env!("SUNGRAZER_UPDATE_MLDSA65_PUBLIC_KEY");

#[derive(Debug, Deserialize, PartialEq)]
struct Release {
    tag_name: String,
    name: Option<String>,
    html_url: String,
    published_at: Option<String>,
    body: Option<String>,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub tag: String,
    pub name: String,
    pub url: String,
    pub published_at: Option<String>,
    pub notes: String,
    pub prerelease: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    /// `None` means a stable release, which sorts after any pre-release of the
    /// same core version.
    prerelease: Option<(String, u64)>,
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        compare(self, other)
    }
}

fn parse_version(tag: &str) -> Option<Version> {
    let tag = tag.trim();
    let tag = tag.strip_prefix('v').unwrap_or(tag);
    let (core, prerelease) = match tag.split_once('-') {
        Some((core, suffix)) => (core, Some(suffix)),
        None => (tag, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let prerelease = match prerelease {
        None => None,
        Some(suffix) => {
            let (label, number) = match suffix.rsplit_once('.') {
                Some((label, number)) => (label, number.parse::<u64>().unwrap_or(0)),
                None => (suffix, 0),
            };
            if label.is_empty()
                || label.len() > 16
                || !label.chars().all(|character| character.is_ascii_alphanumeric() || character == '-')
            {
                return None;
            }
            Some((label.to_ascii_lowercase(), number))
        }
    };
    Some(Version {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn compare(left: &Version, right: &Version) -> Ordering {
    (left.major, left.minor, left.patch)
        .cmp(&(right.major, right.minor, right.patch))
        .then_with(|| match (&left.prerelease, &right.prerelease) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some((left_label, left_number)), Some((right_label, right_number))) => {
                left_label.cmp(right_label).then(left_number.cmp(right_number))
            }
        })
}

fn select_update<'a>(releases: &'a [Release], current: &str, include_prereleases: bool) -> Option<&'a Release> {
    let current = parse_version(current)?;
    releases
        .iter()
        .filter(|release| !release.draft && (include_prereleases || !release.prerelease))
        .filter_map(|release| parse_version(&release.tag_name).map(|version| (version, release)))
        .filter(|(version, _)| compare(version, &current) == Ordering::Greater)
        .max_by(|(left, _), (right, _)| compare(left, right))
        .map(|(_, release)| release)
}

fn valid_release_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix(RELEASE_PAGE_PREFIX) else {
        return false;
    };
    !rest.is_empty()
        && url.len() <= 512
        && !rest.starts_with('/')
        && rest.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | '/' | '#')
        })
}

fn valid_issue_url(url: &str) -> bool {
    let Some(query) = url.strip_prefix(ISSUE_FORM_PREFIX) else {
        return false;
    };
    !query.is_empty()
        && url.len() <= 1024
        && query.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '-' | '_' | '.' | '~' | '/' | '?' | '&' | '=' | '%' | ':' | '+')
        })
}

fn select_error(status: u16) -> String {
    match status {
        403 | 429 => "GitHub rate limited the update check. Try again in a few minutes.".to_string(),
        _ => format!("GitHub answered the update check with status {status}."),
    }
}

async fn fetch_releases() -> Result<Vec<Release>, String> {
    crate::diagnostics::debug(
        "updates",
        format!("update check request: GET {RELEASES_URL} (timeout 15s)"),
    );
    let client = reqwest::Client::builder()
        .user_agent(format!("Sungrazer-SSH/{}", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| "Could not start the update check.".to_string())?;
    let response = client
        .get(RELEASES_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|_| "Could not reach GitHub to check for updates.".to_string())?;
    let status = response.status();
    crate::diagnostics::debug(
        "updates",
        format!("update check response: HTTP {}", status.as_u16()),
    );
    if !status.is_success() {
        return Err(select_error(status.as_u16()));
    }
    let releases = response
        .json::<Vec<Release>>()
        .await
        .map_err(|_| "GitHub sent an update response this app cannot read.".to_string())?;
    crate::diagnostics::debug(
        "updates",
        format!("update check fetched {} releases", releases.len()),
    );
    Ok(releases)
}

/// Report the newest published release that is newer than `current`.
#[tauri::command]
pub async fn check_for_update(current: String, include_prereleases: bool) -> Result<Option<UpdateInfo>, String> {
    let releases = fetch_releases().await.map_err(|err| {
        crate::diagnostics::warn("updates", &err);
        err
    })?;
    let selected = select_update(&releases, &current, include_prereleases);
    if crate::diagnostics::debug_enabled() {
        // Tag and publish times only: release bodies and notes can be large
        // and are never logged.
        let newest = releases
            .first()
            .map(|release| {
                format!(
                    "{} published {}",
                    release.tag_name,
                    release.published_at.as_deref().unwrap_or("unknown")
                )
            })
            .unwrap_or_else(|| "none".to_string());
        crate::diagnostics::debug(
            "updates",
            format!(
                "update check selection: running {current}, include prereleases: {include_prereleases}, selected: {}, first listed: {newest}",
                selected
                    .as_ref()
                    .map(|release| release.tag_name.as_str())
                    .unwrap_or("none")
            ),
        );
    }
    match &selected {
        Some(release) => crate::diagnostics::info_message(
            "updates",
            format!(
                "Update available: {} (running {current}, prereleases: {include_prereleases})",
                release.tag_name
            ),
        ),
        None => crate::diagnostics::info_message(
            "updates",
            format!("No release is newer than {current} (prereleases: {include_prereleases})"),
        ),
    }
    Ok(selected.map(|release| UpdateInfo {
        tag: release.tag_name.clone(),
        name: release
            .name
            .clone()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| release.tag_name.clone()),
        url: release.html_url.clone(),
        published_at: release.published_at.clone(),
        notes: release.body.clone().unwrap_or_default(),
        prerelease: release.prerelease,
    }))
}

/// Open a release page in the operator's default browser.
#[tauri::command]
pub fn open_release_page(url: String) -> Result<(), String> {
    if !valid_release_url(&url) {
        return Err("Open a release page from the Sungrazer SSH repository.".into());
    }
    tauri_plugin_opener::open_url(url, None::<&str>).map_err(|_| "Could not open the release page in a browser.".to_string())
}

/// Open a pre-filled issue form from this repository in the operator's default browser.
#[tauri::command]
pub fn open_issue_page(url: String) -> Result<(), String> {
    if !valid_issue_url(&url) {
        return Err("Open an issue form from the Sungrazer SSH repository.".into());
    }
    tauri_plugin_opener::open_url(url, None::<&str>).map_err(|_| "Could not open the issue form in a browser.".to_string())
}

/// Progress reported while an in-place update installs.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase", tag = "event")]
pub enum InstallProgress {
    Started { version: String },
    Downloading { chunk: u64, total: Option<u64> },
    Installing { version: String },
}

fn valid_tag(tag: &str) -> bool {
    parse_version(tag).is_some()
        && tag.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-'))
}

fn manifest_endpoint(tag: Option<&str>) -> Result<tauri::Url, String> {
    let address = match tag {
        Some(tag) if valid_tag(tag) => format!("{RELEASE_DOWNLOAD}/{tag}/latest.json"),
        Some(_) => return Err("GitHub returned a release tag this app cannot use.".into()),
        None => STABLE_MANIFEST.to_string(),
    };
    tauri::Url::parse(&address).map_err(|_| "Could not build the update download address.".to_string())
}

fn newest_release_tag(releases: &[Release]) -> Option<&str> {
    releases
        .iter()
        .filter(|release| !release.draft)
        .filter_map(|release| parse_version(&release.tag_name).map(|version| (version, release.tag_name.as_str())))
        .max_by(|left, right| left.0.cmp(&right.0))
        .map(|(_, tag)| tag)
}

fn version_without_v(tag: &str) -> Option<String> {
    let version = tag.strip_prefix('v').unwrap_or(tag);
    (parse_version(version).is_some() && !version.starts_with('v')).then(|| version.to_string())
}

fn pq_verification_required(public_key: Option<&str>) -> bool {
    public_key.is_some()
}

fn current_update_platform() -> Result<String, String> {
    tauri_plugin_updater::target().ok_or_else(|| "This platform cannot install updates.".to_string())
}

/// The ML-DSA manifest is published next to the `latest.json` manifest the
/// updater actually trusts, so prerelease downloads stay on their pinned tag.
fn pq_manifest_url(trusted_manifest: &tauri::Url) -> Result<tauri::Url, String> {
    if trusted_manifest.scheme() != "https"
        || trusted_manifest.host_str().is_none()
        || !trusted_manifest.username().is_empty()
        || trusted_manifest.password().is_some()
        || trusted_manifest.query().is_some()
        || trusted_manifest.fragment().is_some()
    {
        return Err("Could not build the update verification address.".into());
    }
    let directory = trusted_manifest
        .path()
        .strip_suffix("/latest.json")
        .filter(|directory| !directory.is_empty())
        .ok_or_else(|| "Could not build the update verification address.".to_string())?;
    let mut sibling = trusted_manifest.clone();
    sibling.set_path(&format!("{directory}/{PQ_MANIFEST_FILE}"));
    Ok(sibling)
}

fn validate_pq_selection(
    version: &str,
    current: &str,
    include_prereleases: bool,
    pinned_version: Option<&str>,
) -> Result<(), String> {
    if version.is_empty() || version.starts_with(['v', 'V']) || version.trim() != version {
        return Err("The update version is not in canonical form.".into());
    }
    let Some(selected) = parse_version(version) else {
        return Err("The update version is not in canonical form.".into());
    };
    let Some(running) = parse_version(current) else {
        return Err("The running version is not in canonical form.".into());
    };
    if compare(&selected, &running) != Ordering::Greater {
        return Err("The update is not newer than the running version.".into());
    }
    match (include_prereleases, pinned_version) {
        (true, Some(expected)) => {
            if expected != version {
                return Err("The update does not match the selected release tag.".into());
            }
        }
        (true, None) => return Err("The update channel has no selected release tag.".into()),
        (false, Some(_)) => return Err("The stable update channel received a pinned release.".into()),
        (false, None) => {
            if selected.prerelease.is_some() {
                return Err("The stable update channel cannot install a prerelease.".into());
            }
        }
    }
    Ok(())
}

fn append_bounded_manifest_chunk(bytes: &mut Vec<u8>, chunk: &[u8], limit: usize) -> Result<(), String> {
    if bytes.len().checked_add(chunk.len()).is_none_or(|length| length > limit) {
        return Err("The update verification manifest is too large.".into());
    }
    bytes.extend_from_slice(chunk);
    Ok(())
}

fn pq_http_client() -> Result<reqwest::Client, String> {
    let redirect = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.url().scheme() != "https" {
            attempt.error("update manifest redirect left https")
        } else if attempt.previous().len() > 5 {
            attempt.error("too many update manifest redirects")
        } else {
            attempt.follow()
        }
    });
    reqwest::Client::builder()
        .user_agent(format!("Sungrazer-SSH/{}", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(10))
        .redirect(redirect)
        .build()
        .map_err(|_| "Could not start the update verification request.".to_string())
}

async fn fetch_pq_manifest(url: &tauri::Url) -> Result<Vec<u8>, String> {
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err("The update verification address is not https.".into());
    }
    crate::diagnostics::debug(
        "updates",
        format!("update verification request: GET {url} (timeout 15s, limit {MAX_PQ_MANIFEST_BYTES} bytes)"),
    );
    let client = pq_http_client()?;
    let mut response = client
        .get(url.clone())
        .send()
        .await
        .map_err(|_| "Could not reach GitHub to read the update verification manifest.".to_string())?;
    let status = response.status();
    if response.url().scheme() != "https" {
        return Err("The update verification request did not stay on https.".into());
    }
    crate::diagnostics::debug(
        "updates",
        format!(
            "update verification response: HTTP {}, content length: {}",
            status.as_u16(),
            response
                .content_length()
                .map(|length| length.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        ),
    );
    if !status.is_success() {
        return Err(format!("GitHub answered the update verification request with status {}.", status.as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_PQ_MANIFEST_BYTES as u64)
    {
        return Err("The update verification manifest is too large.".into());
    }
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => append_bounded_manifest_chunk(&mut bytes, &chunk, MAX_PQ_MANIFEST_BYTES)?,
            Ok(None) => break,
            Err(_) => return Err("Could not read the update verification manifest.".into()),
        }
    }
    crate::diagnostics::debug(
        "updates",
        format!("update verification manifest downloaded: {} bytes", bytes.len()),
    );
    Ok(bytes)
}

/// Download and install the newest release after the operator confirms it.
///
/// The package is verified against the updater public key before it runs.
/// Windows restarts the app once the installer launches; macOS and Linux
/// return so the operator can restart with [`restart_app`].
#[tauri::command]
pub async fn install_update(
    app: AppHandle,
    include_prereleases: bool,
    progress: Channel<InstallProgress>,
) -> Result<String, String> {
    let (endpoint, pinned_version) = if include_prereleases {
        let releases = fetch_releases().await?;
        let tag = newest_release_tag(&releases)
            .ok_or_else(|| "GitHub has no published release to install.".to_string())?
            .to_string();
        let version = version_without_v(&tag)
            .ok_or_else(|| "GitHub returned a release tag this app cannot use.".to_string())?;
        crate::diagnostics::debug(
            "updates",
            format!("install update: newest published tag {tag}"),
        );
        (manifest_endpoint(Some(&tag))?, Some(version))
    } else {
        (manifest_endpoint(None)?, None)
    };
    let pq_public_key = UPDATE_MLDSA65_PUBLIC_KEY;
    let pq_required = pq_verification_required(pq_public_key);
    if pq_required && pq_public_key == Some("") {
        return Err("The configured ML-DSA update public key is empty.".into());
    }
    let platform = if pq_required {
        Some(current_update_platform()?)
    } else {
        None
    };
    crate::diagnostics::debug(
        "updates",
        format!(
            "install update: manifest {} (include prereleases: {include_prereleases}, running {}, PQ required: {pq_required})",
            endpoint.as_str(),
            env!("CARGO_PKG_VERSION")
        ),
    );

    let builder = app
        .updater_builder()
        .endpoints(vec![endpoint.clone()])
        .map_err(|_| "Could not prepare the update installer.".to_string())?;
    let builder = match &platform {
        Some(platform) => builder.target(platform.clone()),
        None => builder,
    };
    let updater = builder
        .build()
        .map_err(|_| "Could not prepare the update installer.".to_string())?;
    let Some(update) = updater.check().await.map_err(|err| {
        let message = "Could not read the published update manifest.".to_string();
        crate::diagnostics::error("updates", format!("{message} ({err})"));
        message
    })?
    else {
        crate::diagnostics::info_message("updates", "Already running the newest release");
        return Err("Sungrazer SSH is already up to date.".into());
    };

    let version = update.version.clone();
    if pq_required {
        validate_pq_selection(
            &version,
            env!("CARGO_PKG_VERSION"),
            include_prereleases,
            pinned_version.as_deref(),
        )?;
    }
    crate::diagnostics::debug(
        "updates",
        format!(
            "install update: current {} -> target {version}",
            env!("CARGO_PKG_VERSION")
        ),
    );
    crate::diagnostics::info_message("updates", format!("Installing update {version}"));
    let _ = progress.send(InstallProgress::Started { version: version.clone() });

    if pq_required {
        let public_key = pq_public_key.ok_or_else(|| "The configured ML-DSA update public key is missing.".to_string())?;
        let platform = platform.as_deref().ok_or_else(|| "Could not determine the update platform.".to_string())?;
        let download_progress = progress.clone();
        let installed = version.clone();
        // Byte totals for the debug trail; chunk callbacks are not logged one by one.
        let downloaded_bytes = Arc::new(AtomicU64::new(0));
        let total_logged = Arc::new(AtomicBool::new(false));
        let chunk_bytes = Arc::clone(&downloaded_bytes);
        let chunk_total_logged = Arc::clone(&total_logged);
        let finish_bytes = Arc::clone(&downloaded_bytes);
        let artifact = update
            .download(
                move |chunk, total| {
                    chunk_bytes.fetch_add(chunk as u64, AtomicOrdering::Relaxed);
                    if let Some(total) = total {
                        if !chunk_total_logged.swap(true, AtomicOrdering::Relaxed) {
                            crate::diagnostics::debug(
                                "updates",
                                format!("update download size: {total} bytes"),
                            );
                        }
                    }
                    let _ = download_progress.send(InstallProgress::Downloading {
                        chunk: chunk as u64,
                        total,
                    });
                },
                move || {
                    crate::diagnostics::debug(
                        "updates",
                        format!(
                            "update download finished for {installed}: {} bytes; verifying ML-DSA manifest before install",
                            finish_bytes.load(AtomicOrdering::Relaxed)
                        ),
                    );
                },
            )
            .await
            .map_err(|error| {
                crate::diagnostics::debug("updates", format!("update download failed: {error}"));
                format!("Could not download the update: {error}")
            })?;
        let manifest_url = pq_manifest_url(&endpoint)?;
        crate::diagnostics::debug(
            "updates",
            format!("install update: verifying against {manifest_url}"),
        );
        let manifest = fetch_pq_manifest(&manifest_url).await.map_err(|err| {
            crate::diagnostics::error("updates", format!("update verification manifest failed: {err}"));
            err
        })?;
        crate::update_bridge::verify(
            &manifest,
            public_key,
            &version,
            platform,
            update.download_url.as_str(),
            &artifact,
        )
        .map_err(|err| {
            crate::diagnostics::error("updates", "update ML-DSA verification failed");
            format!("Could not verify the update: {err}")
        })?;
        let _ = progress.send(InstallProgress::Installing {
            version: version.clone(),
        });
        update.install(&artifact).map_err(|error| {
            crate::diagnostics::debug("updates", format!("update install failed: {error}"));
            format!("Could not install the update: {error}")
        })?;
        crate::diagnostics::debug("updates", format!("update installer launched for {version}"));
        return Ok(version);
    }

    let download_progress = progress.clone();
    let install_progress = progress.clone();
    let installed = version.clone();
    // Byte totals for the debug trail; chunk callbacks are not logged one by one.
    let downloaded_bytes = Arc::new(AtomicU64::new(0));
    let total_logged = Arc::new(AtomicBool::new(false));
    let chunk_bytes = Arc::clone(&downloaded_bytes);
    let chunk_total_logged = Arc::clone(&total_logged);
    let finish_bytes = Arc::clone(&downloaded_bytes);
    update
        .download_and_install(
            move |chunk, total| {
                chunk_bytes.fetch_add(chunk as u64, AtomicOrdering::Relaxed);
                if let Some(total) = total {
                    if !chunk_total_logged.swap(true, AtomicOrdering::Relaxed) {
                        crate::diagnostics::debug(
                            "updates",
                            format!("update download size: {total} bytes"),
                        );
                    }
                }
                let _ = download_progress.send(InstallProgress::Downloading {
                    chunk: chunk as u64,
                    total,
                });
            },
            move || {
                crate::diagnostics::debug(
                    "updates",
                    format!(
                        "update download finished for {installed}: {} bytes; verifying and launching installer",
                        finish_bytes.load(AtomicOrdering::Relaxed)
                    ),
                );
                let _ = install_progress.send(InstallProgress::Installing {
                    version: installed.clone(),
                });
            },
        )
        .await
        .map_err(|error| {
            crate::diagnostics::debug("updates", format!("update install failed: {error}"));
            format!("Could not install the update: {error}")
        })?;
    crate::diagnostics::debug("updates", format!("update installer launched for {version}"));
    Ok(version)
}

/// Restart into a freshly installed version on macOS and Linux.
#[tauri::command]
pub fn restart_app(app: AppHandle) {
    app.restart();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str, prerelease: bool, draft: bool) -> Release {
        Release {
            tag_name: tag.to_string(),
            name: Some(format!("Release {tag}")),
            html_url: format!("https://github.com/SpawnInsane/sungrazer-ssh/releases/tag/{tag}"),
            published_at: Some("2026-12-01T00:00:00Z".to_string()),
            body: Some("- notes".to_string()),
            prerelease,
            draft,
        }
    }

    #[test]
    fn compares_stable_and_candidate_versions() {
        assert!(parse_version("v0.2.0") > parse_version("v0.1.9"));
        assert!(parse_version("v0.1.0") > parse_version("v0.1.0-rc.5"));
        assert!(parse_version("v0.1.0-rc.6") > parse_version("v0.1.0-rc.5"));
        assert!(parse_version("v0.1.0-rc.5") < parse_version("v0.1.1-rc.1"));
        assert_eq!(parse_version("1.2.3"), parse_version("v1.2.3"));
        assert!(parse_version("v1.2.10") > parse_version("v1.2.9"));
        assert_eq!(parse_version("latest"), None);
        assert_eq!(parse_version("v1.2"), None);
    }

    #[test]
    fn skips_drafts_and_ignores_candidates_unless_opted_in() {
        let releases = vec![
            release("v0.3.0-rc.1", true, false),
            release("v0.2.0", false, false),
            release("v0.4.0", false, true),
        ];
        let current = "v0.1.0-rc.5";
        assert_eq!(select_update(&releases, current, false).map(|r| r.tag_name.as_str()), Some("v0.2.0"));
        assert_eq!(select_update(&releases, current, true).map(|r| r.tag_name.as_str()), Some("v0.3.0-rc.1"));
        assert_eq!(select_update(&releases, "v0.2.0", false), None);
        assert_eq!(select_update(&releases, "v0.2.0", true).map(|r| r.tag_name.as_str()), Some("v0.3.0-rc.1"));
    }

    #[test]
    fn picks_the_highest_newer_release_regardless_of_listing_order() {
        let releases = vec![release("v0.2.0", false, false), release("v0.10.0", false, false), release("v0.9.0", false, false)];
        assert_eq!(select_update(&releases, "v0.1.0", false).map(|r| r.tag_name.as_str()), Some("v0.10.0"));
    }

    #[test]
    fn upgrades_legacy_candidate_to_newer_preview_then_stable() {
        let preview = [release("v0.2.1-pre", true, false)];
        assert_eq!(select_update(&preview, "v0.2.0-rc.1", true).unwrap().tag_name, "v0.2.1-pre");
        assert!(select_update(&preview, "v0.2.0", false).is_none());
        let stable = [release("v0.2.1", false, false)];
        assert!(select_update(&stable, "v0.2.1-pre", true).is_some());
    }

    #[test]
    fn builds_manifest_addresses_per_channel() {
        assert_eq!(manifest_endpoint(None).unwrap().as_str(), STABLE_MANIFEST);
        assert_eq!(
            manifest_endpoint(Some("v0.2.0-rc.1")).unwrap().as_str(),
            "https://github.com/SpawnInsane/sungrazer-ssh/releases/download/v0.2.0-rc.1/latest.json"
        );
        assert!(manifest_endpoint(Some("latest")).is_err());
        assert!(manifest_endpoint(Some("../../etc/passwd")).is_err());
        assert!(manifest_endpoint(Some("v0.2.0?x=1")).is_err());
    }

    #[test]
    fn newest_tag_ignores_drafts() {
        let releases = vec![release("v0.3.0", false, true), release("v0.2.0-rc.2", true, false), release("v0.2.0", false, false)];
        assert_eq!(newest_release_tag(&releases), Some("v0.2.0"));
        assert_eq!(newest_release_tag(&[]), None);
    }

    #[test]
    fn only_opens_release_pages_from_this_repository() {
        assert!(valid_release_url("https://github.com/SpawnInsane/sungrazer-ssh/releases/tag/v0.2.0"));
        assert!(valid_release_url("https://github.com/SpawnInsane/sungrazer-ssh/releases/latest"));
        assert!(!valid_release_url("http://github.com/SpawnInsane/sungrazer-ssh/releases/tag/v0.2.0"));
        assert!(!valid_release_url("https://github.com/other/repo/releases/tag/v1"));
        assert!(!valid_release_url("https://github.com/SpawnInsane/sungrazer-ssh/releases/tag/v1?x=1"));
        assert!(!valid_release_url("javascript:alert(1)"));
        assert!(!valid_release_url("https://github.com/SpawnInsane/sungrazer-ssh/releases/"));
    }

    #[test]
    fn only_opens_issue_forms_from_this_repository() {
        assert!(valid_issue_url(
            "https://github.com/SpawnInsane/sungrazer-ssh/issues/new?template=bug-report.yml&title=%5BBug%5D%3A+&app-version=v0.1.0&platform=Linux"
        ));
        assert!(valid_issue_url(
            "https://github.com/SpawnInsane/sungrazer-ssh/issues/new?template=feature-request.yml&title=%5BFeature%5D%3A+"
        ));
        assert!(!valid_issue_url("https://github.com/SpawnInsane/sungrazer-ssh/issues/new?"));
        assert!(!valid_issue_url("https://github.com/SpawnInsane/sungrazer-ssh/issues"));
        assert!(!valid_issue_url("https://github.com/other/repo/issues/new?template=bug-report.yml"));
        assert!(!valid_issue_url("http://github.com/SpawnInsane/sungrazer-ssh/issues/new?template=bug-report.yml"));
        assert!(!valid_issue_url("https://github.com/SpawnInsane/sungrazer-ssh/issues/new?body=<script>"));
        assert!(!valid_issue_url("https://github.com/SpawnInsane/sungrazer-ssh/issues/new?body=a#fragment"));
        assert!(!valid_issue_url("javascript:alert(1)"));
    }

    #[test]
    fn opt_in_pq_policy_requires_pq_even_for_an_empty_key() {
        assert!(!pq_verification_required(None));
        assert!(pq_verification_required(Some("")));
        assert!(pq_verification_required(Some("cHVibGlj")));
    }

    #[test]
    fn builds_latest_v2_sibling_of_the_trusted_manifest() {
        let stable = manifest_endpoint(None).unwrap();
        assert_eq!(
            pq_manifest_url(&stable).unwrap().as_str(),
            "https://github.com/SpawnInsane/sungrazer-ssh/releases/latest/download/latest-v2.json"
        );
        let prerelease = manifest_endpoint(Some("v0.2.0-rc.1")).unwrap();
        assert_eq!(
            pq_manifest_url(&prerelease).unwrap().as_str(),
            "https://github.com/SpawnInsane/sungrazer-ssh/releases/download/v0.2.0-rc.1/latest-v2.json"
        );
        assert_eq!(version_without_v("v0.2.0-rc.1").as_deref(), Some("0.2.0-rc.1"));
        assert_eq!(version_without_v("0.2.0").as_deref(), Some("0.2.0"));
        assert_eq!(version_without_v("latest"), None);
        assert_eq!(version_without_v("vv0.2.0"), None);
    }

    #[test]
    fn rejects_unsafe_or_non_sibling_pq_manifest_addresses() {
        for address in [
            "http://github.com/SpawnInsane/sungrazer-ssh/releases/latest/download/latest.json",
            "https://user@github.com/SpawnInsane/sungrazer-ssh/releases/latest/download/latest.json",
            "https://github.com/SpawnInsane/sungrazer-ssh/releases/latest/download/latest.json?x=1",
            "https://github.com/SpawnInsane/sungrazer-ssh/releases/latest/download/latest.json#fragment",
            "https://github.com/SpawnInsane/sungrazer-ssh/releases/latest/download/latest-v2.json",
            "https://github.com/latest.json",
        ] {
            assert!(pq_manifest_url(&tauri::Url::parse(address).unwrap()).is_err(), "{address}");
        }
    }

    #[test]
    fn validates_intended_pq_version_channel_and_newer() {
        assert!(validate_pq_selection("0.2.0", "0.1.0", false, None).is_ok());
        assert!(validate_pq_selection("0.2.0-rc.1", "0.1.0", true, Some("0.2.0-rc.1")).is_ok());
        assert!(validate_pq_selection("0.2.0", "0.1.0", true, Some("0.2.0")).is_ok());

        assert!(validate_pq_selection("v0.2.0", "0.1.0", false, None).is_err());
        assert!(validate_pq_selection("0.1.0", "0.1.0", false, None).is_err());
        assert!(validate_pq_selection("0.1.0", "0.2.0", false, None).is_err());
        assert!(validate_pq_selection("0.2.0-rc.1", "0.1.0", false, None).is_err());
        assert!(validate_pq_selection("0.2.0", "0.1.0", true, Some("0.2.1")).is_err());
        assert!(validate_pq_selection("0.2.0", "0.1.0", true, None).is_err());
        assert!(validate_pq_selection("0.2.0", "0.1.0", false, Some("0.2.0")).is_err());
        assert!(validate_pq_selection("latest", "0.1.0", false, None).is_err());
    }

    #[test]
    fn bounds_the_pq_manifest_body() {
        let mut bytes = Vec::new();
        append_bounded_manifest_chunk(&mut bytes, b"1234", 4).unwrap();
        assert!(append_bounded_manifest_chunk(&mut bytes, b"x", 4).is_err());
        assert_eq!(bytes, b"1234");
        assert!(append_bounded_manifest_chunk(&mut bytes, b"", 4).is_ok());
    }
}
