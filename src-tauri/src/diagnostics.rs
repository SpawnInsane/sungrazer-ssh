//! Application-level diagnostic log.
//!
//! This is the log a support report needs: startup, connection attempts and
//! their failures, library and vault errors, update checks, and panics. It is
//! separate from the per-session transcript logger in [`crate::logging`], which
//! writes what the user chose to record from a terminal and is off by default.
//!
//! One file is kept per installation (`logs/sungrazer.log` inside the app data
//! directory) and rotated by size, so the file a user sends never grows without
//! bound. Call sites log the host, the user name and the error text; values
//! assigned to a credential marker (`password=`, `passphrase:`, `secret=`,
//! `token=`) are replaced with `[redacted]` before a record is written.

use jiff::ZonedDateTime;
use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

/// Name of the file being appended to.
pub const CURRENT_FILE: &str = "sungrazer.log";
/// Rotate once the current file reaches this size.
const DEFAULT_LIMIT: u64 = 1024 * 1024;
/// How many rotated files to keep beside the current one.
const DEFAULT_ARCHIVES: usize = 5;
/// Longest message written for one record; the rest is dropped.
const MAX_MESSAGE_CHARS: usize = 4000;
/// Words whose assigned value is replaced before a record is written.
const SECRET_MARKERS: [&str; 4] = ["password", "passphrase", "secret", "token"];
/// What a redacted value becomes.
const REDACTED: &str = "[redacted]";

/// The version the product reports about itself: the workspace header, the
/// update check and the README all read this file. `CARGO_PKG_VERSION` is not
/// it — the crate stays at `0.1.0` and release builds inject the tag through
/// `tauri build --config`, so a log built from `develop` would claim `0.1.0`
/// while the window shows `v0.7.3`.
const VERSION_FILE: &str = include_str!("../../src/version.json");

/// The version string shown in the app, for the startup record.
pub fn product_version() -> String {
    #[derive(serde::Deserialize)]
    struct VersionFile {
        version: String,
    }
    serde_json::from_str::<VersionFile>(VERSION_FILE)
        .map(|file| file.version)
        .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_owned())
}

/// Severity of a diagnostic record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
}

impl Level {
    fn label(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    /// Threshold from `SUNGRAZER_LOG`, defaulting to `info`. `off` disables the
    /// file entirely, which the CLI honours for scripted runs.
    fn from_env() -> Option<Self> {
        match std::env::var("SUNGRAZER_LOG")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "debug" => Some(Self::Debug),
            "warn" | "warning" => Some(Self::Warn),
            "error" => Some(Self::Error),
            "off" | "none" => None,
            _ => Some(Self::Info),
        }
    }
}

/// Path and settings of the file, plus what a settings entry needs to describe it.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogInfo {
    pub path: String,
    pub directory: String,
    pub exists: bool,
    pub size: u64,
}

/// A single append-only diagnostic file with size rotation.
pub struct AppLog {
    directory: PathBuf,
    path: PathBuf,
    file: Option<File>,
    written: u64,
    limit: u64,
    archives: usize,
    threshold: Option<Level>,
}

impl AppLog {
    pub fn open(directory: &Path, threshold: Option<Level>) -> Result<Self, String> {
        Self::open_with(directory, threshold, DEFAULT_LIMIT, DEFAULT_ARCHIVES)
    }

    fn open_with(
        directory: &Path,
        threshold: Option<Level>,
        limit: u64,
        archives: usize,
    ) -> Result<Self, String> {
        fs::create_dir_all(directory)
            .map_err(|err| format!("Could not create the log directory: {err}"))?;
        let path = directory.join(CURRENT_FILE);
        let written = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        let file = Some(open_append(&path)?);
        Ok(Self {
            directory: directory.to_owned(),
            path,
            file,
            written,
            limit,
            archives,
            threshold,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn info(&self) -> LogInfo {
        LogInfo {
            path: self.path.display().to_string(),
            directory: self.directory.display().to_string(),
            exists: self.path.exists(),
            size: fs::metadata(&self.path).map(|meta| meta.len()).unwrap_or(0),
        }
    }

    /// Append one record unless it is below the configured threshold.
    pub fn write_at(
        &mut self,
        level: Level,
        target: &str,
        message: &str,
        at: ZonedDateTime,
    ) -> Result<(), String> {
        if self.threshold.is_some_and(|threshold| level < threshold) {
            return Ok(());
        }
        let line = format!(
            "{} {:<5} {}: {}\n",
            at.strftime("%Y-%m-%d %H:%M:%S%.3f"),
            level.label(),
            sanitize(target),
            sanitize(&redact(message))
        );
        if self.written + line.len() as u64 > self.limit {
            self.rotate(at)?;
        }
        let file = self.file.as_mut().ok_or("The log file is closed.")?;
        file.write_all(line.as_bytes())
            .and_then(|()| file.flush())
            .map_err(|err| format!("Could not write the diagnostic log: {err}"))?;
        self.written += line.len() as u64;
        Ok(())
    }

    /// Close the current file, keep it as an archive, and start an empty one.
    fn rotate(&mut self, at: ZonedDateTime) -> Result<(), String> {
        if let Some(mut file) = self.file.take() {
            let _ = file.flush();
        }
        let archive = self.archive_path(at, 0);
        if let Err(err) = fs::rename(&self.path, &archive) {
            // A locked or read-only archive must not stop diagnostics; start a
            // fresh file and report the problem on stderr, never through the
            // global logger this call already holds.
            if err.kind() != std::io::ErrorKind::NotFound {
                eprintln!("sungrazer-ssh: could not archive the diagnostic log: {err}");
            }
        }
        self.file = Some(open_truncate(&self.path)?);
        self.written = 0;
        self.prune();
        Ok(())
    }

    fn archive_path(&self, at: ZonedDateTime, attempt: u32) -> PathBuf {
        let stem = at.strftime("sungrazer-%Y%m%d-%H%M%S");
        let name = if attempt == 0 {
            format!("{stem}.log")
        } else {
            format!("{stem}-{attempt}.log")
        };
        let path = self.directory.join(name);
        if path.exists() {
            self.archive_path(at, attempt + 1)
        } else {
            path
        }
    }

    /// Keep only the newest archives; names sort chronologically.
    fn prune(&self) {
        let Ok(entries) = fs::read_dir(&self.directory) else {
            return;
        };
        let mut archives: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name().is_some_and(|name| {
                    let name = name.to_string_lossy();
                    name != CURRENT_FILE && name.starts_with("sungrazer-") && name.ends_with(".log")
                })
            })
            .collect();
        if archives.len() <= self.archives {
            return;
        }
        archives.sort();
        let excess = archives.len() - self.archives;
        for path in archives.into_iter().take(excess) {
            let _ = fs::remove_file(path);
        }
    }
}

fn open_append(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|err| format!("Could not open the diagnostic log: {err}"))
}

/// Start a fresh log after rotation, with the same owner-only mode as a new one.
fn open_truncate(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|err| format!("Could not restart the diagnostic log: {err}"))
}

/// Replace the value assigned to a credential-shaped word, so an error text that
/// echoes a typed secret does not carry it into the file. Prose such as
/// "password prompt" has no assignment and is left alone.
fn redact(message: &str) -> String {
    let bytes = message.as_bytes();
    let lowered = message.to_ascii_lowercase().into_bytes();
    let mut output = String::with_capacity(message.len());
    let mut copied = 0usize;
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let marker = SECRET_MARKERS
            .iter()
            .filter_map(|word| {
                lowered[cursor..]
                    .windows(word.len())
                    .position(|window| window == word.as_bytes())
                    .map(|at| (cursor + at, word.len()))
            })
            .min_by_key(|(at, _)| *at);
        let Some((start, len)) = marker else { break };
        let mut value = start + len;
        while value < bytes.len() && bytes[value].is_ascii_whitespace() {
            value += 1;
        }
        if !matches!(bytes.get(value), Some(b':') | Some(b'=')) {
            cursor = start + len;
            continue;
        }
        value += 1;
        while value < bytes.len() && bytes[value].is_ascii_whitespace() {
            value += 1;
        }
        let end = match bytes.get(value) {
            Some(&quote) if quote == b'"' || quote == b'\'' => {
                let mut end = value + 1;
                while end < bytes.len() && bytes[end] != quote {
                    end += 1;
                }
                (end + 1).min(bytes.len())
            }
            _ => {
                let mut end = value;
                while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
                    end += 1;
                }
                end
            }
        };
        output.push_str(&message[copied..value]);
        output.push_str(REDACTED);
        copied = end;
        cursor = end;
    }
    output.push_str(&message[copied..]);
    output
}

/// One line per record, so a log stays greppable: control characters and line
/// breaks become spaces, and hostile output cannot forge a second record.
fn sanitize(message: &str) -> String {
    let mut output = String::with_capacity(message.len().min(MAX_MESSAGE_CHARS));
    let mut count = 0;
    for ch in message.chars() {
        if count >= MAX_MESSAGE_CHARS {
            output.push('…');
            break;
        }
        output.push(if ch.is_control() { ' ' } else { ch });
        count += 1;
    }
    output.trim_end().to_owned()
}

struct Shared {
    log: Option<AppLog>,
    info: Option<LogInfo>,
}

static SHARED: OnceLock<Mutex<Shared>> = OnceLock::new();

fn shared() -> &'static Mutex<Shared> {
    SHARED.get_or_init(|| Mutex::new(Shared { log: None, info: None }))
}

/// Start the diagnostic log, once per process. A second call keeps the file
/// already open, so the GUI setup and a CLI entry point cannot fight over it.
pub fn init(directory: &Path) -> Result<LogInfo, String> {
    if let Some(info) = info() {
        return Ok(info);
    }
    let log = AppLog::open(&directory.join("logs"), Level::from_env())?;
    let info = log.info();
    if let Ok(mut shared) = shared().lock() {
        if shared.log.is_some() {
            return Ok(shared.info.clone().unwrap_or(info));
        }
        shared.log = Some(log);
        shared.info = Some(info.clone());
    }
    install_panic_hook();
    info_message(
        "app",
        format!(
            "Sungrazer SSH {} started on {} {} (log: {})",
            product_version(),
            std::env::consts::OS,
            std::env::consts::ARCH,
            info.path
        )
    );
    Ok(info)
}

/// Where the log is written, if it is running.
pub fn info() -> Option<LogInfo> {
    shared().lock().ok().and_then(|shared| shared.info.clone())
}

pub fn record(level: Level, target: &str, message: impl AsRef<str>) {
    let Ok(mut shared) = shared().lock() else {
        return;
    };
    let Some(log) = shared.log.as_mut() else {
        return;
    };
    let _ = log.write_at(level, target, message.as_ref(), ZonedDateTime::now());
    let path = log.path().to_owned();
    let size = fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    // Keep the reported size honest for a settings dialog that asks.
    if let Some(info) = shared.info.as_mut() {
        info.size = size;
        info.exists = true;
    }
}

pub fn info_message(target: &str, message: impl AsRef<str>) {
    record(Level::Info, target, message);
}

pub fn warn(target: &str, message: impl AsRef<str>) {
    record(Level::Warn, target, message);
}

pub fn error(target: &str, message: impl AsRef<str>) {
    record(Level::Error, target, message);
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let location = panic
            .location()
            .map(|location| format!("{}:{}", location.file(), location.line()))
            .unwrap_or_else(|| "unknown location".into());
        let message = panic
            .payload()
            .downcast_ref::<&str>()
            .map(|text| (*text).to_owned())
            .or_else(|| panic.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic payload".into());
        record(Level::Error, "panic", format!("{message} at {location}"));
        previous(panic);
    }));
}

/// Open the current log file in the system viewer, creating it when missing so
/// the button works before the first record lands.
#[tauri::command]
pub fn diagnostic_log(app: tauri::AppHandle) -> Result<LogInfo, String> {
    use tauri::Manager;
    if let Some(info) = info() {
        return Ok(info);
    }
    let directory = app.path().app_data_dir().map_err(|err| err.to_string())?;
    init(&directory)
}

#[tauri::command]
pub fn reveal_diagnostic_log(app: tauri::AppHandle) -> Result<(), String> {
    let info = diagnostic_log(app)?;
    tauri_plugin_opener::reveal_item_in_dir(PathBuf::from(&info.path))
        .map_err(|err| format!("Could not open the log folder: {err}"))
}

/// Record a failure the front end caught and showed as a toast, so a support
/// report carries the same errors the operator saw.
#[tauri::command]
pub fn log_ui_error(context: String, message: String) -> Result<(), String> {
    record(Level::Error, &format!("ui/{context}"), message);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(hour: u32, minute: u32, second: u32) -> ZonedDateTime {
        jiff::civil::date(2026, 12, 13)
            .at(hour as i8, minute as i8, second as i8, 0)
            .to_zoned_datetime(jiff::tz::TimeZone::system())
            .unwrap()
    }

    fn read(path: &Path) -> String {
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn the_logged_version_is_the_one_the_app_shows() {
        // The startup record must name the version in the workspace header,
        // not the crate's `0.1.0`, which release builds never ship.
        let file: serde_json::Value =
            serde_json::from_str(include_str!("../../src/version.json")).unwrap();
        let shown = file["version"].as_str().unwrap();
        assert_eq!(product_version(), shown);
    }

    #[test]
    fn records_carry_a_timestamp_level_and_target() {
        let directory = tempfile::tempdir().unwrap();
        let mut log = AppLog::open(directory.path(), Some(Level::Debug)).unwrap();
        log.write_at(Level::Info, "ssh", "opened host-1 as admin", at(9, 5, 0))
            .unwrap();
        log.write_at(Level::Warn, "updates", "check failed", at(9, 5, 1))
            .unwrap();
        let text = read(log.path());
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("2026-12-13 09:05:00.000 INFO  ssh: opened host-1 as admin"));
        assert!(lines[1].starts_with("2026-12-13 09:05:01.000 WARN  updates: check failed"));
    }

    #[test]
    fn controls_and_line_breaks_cannot_forge_a_second_record() {
        let directory = tempfile::tempdir().unwrap();
        let mut log = AppLog::open(directory.path(), Some(Level::Debug)).unwrap();
        log.write_at(
            Level::Error,
            "ssh",
            "first line\n2026-01-01 00:00:00.000 WARN  sample: injected\r\t",
            at(9, 5, 0),
        )
        .unwrap();
        let text = read(log.path());
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains("first line 2026-01-01"));
    }

    #[test]
    fn targets_stay_on_one_line_too() {
        let directory = tempfile::tempdir().unwrap();
        let mut log = AppLog::open(directory.path(), Some(Level::Debug)).unwrap();
        log.write_at(Level::Error, "ui\nWARN  sample", "kept", at(9, 5, 0))
            .unwrap();
        let text = read(log.path());
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains("ui WARN  sample: kept"));
    }

    #[test]
    fn credential_values_are_redacted_before_writing() {
        let directory = tempfile::tempdir().unwrap();
        let mut log = AppLog::open(directory.path(), Some(Level::Debug)).unwrap();
        let message = concat!(
            "login failed password=", "demo-one",
            " passphrase: ", "two words",
            " token=", "demo-two",
            " secret=", "s",
            " while the password prompt waited",
        );
        log.write_at(Level::Error, "ssh", message, at(9, 5, 0)).unwrap();
        let text = read(log.path());
        assert!(!text.contains("demo-one"));
        assert!(!text.contains("two words"));
        assert!(!text.contains("demo-two"));
        assert!(text.contains("while the password prompt waited"));
        assert_eq!(text.matches(REDACTED).count(), 4);
    }

    #[test]
    fn front_end_errors_become_ui_records() {
        let directory = tempfile::tempdir().unwrap();
        let info = init(directory.path()).unwrap();
        log_ui_error(
            ("toast\ncopy").to_string(),
            ("copy failed password=demo-one\nby the way").to_string(),
        )
        .unwrap();
        let text = read(Path::new(&info.path));
        let records = text.lines().filter(|line| line.contains("ui/toast")).count();
        assert_eq!(records, 1, "{text}");
        assert!(text.contains("copy failed password=[redacted] by the way"));
    }

    #[cfg(unix)]
    #[test]
    fn a_rotated_log_starts_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let mut log = AppLog::open_with(directory.path(), Some(Level::Debug), 120, 5).unwrap();
        for minute in 0..4 {
            log.write_at(Level::Info, "ssh", "a record that keeps filling the file", at(9, 5, minute))
                .unwrap();
        }
        let mode = fs::metadata(log.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
    }

    #[test]
    fn long_messages_are_capped() {
        let directory = tempfile::tempdir().unwrap();
        let mut log = AppLog::open(directory.path(), Some(Level::Debug)).unwrap();
        log.write_at(
            Level::Error,
            "ssh",
            &"x".repeat(MAX_MESSAGE_CHARS + 500),
            at(9, 5, 0),
        )
            .unwrap();
        let text = read(log.path());
        assert!(text.chars().count() < MAX_MESSAGE_CHARS + 100);
        assert!(text.ends_with("…\n"));
    }

    #[test]
    fn the_threshold_drops_quieter_records() {
        let directory = tempfile::tempdir().unwrap();
        let mut log = AppLog::open(directory.path(), Some(Level::Warn)).unwrap();
        log.write_at(Level::Info, "ssh", "hidden", at(9, 5, 0))
            .unwrap();
        log.write_at(Level::Warn, "ssh", "kept", at(9, 5, 1))
            .unwrap();
        let text = read(log.path());
        assert!(!text.contains("hidden"));
        assert!(text.contains("kept"));
    }

    #[test]
    fn reaching_the_limit_archives_the_file_and_starts_a_fresh_one() {
        let directory = tempfile::tempdir().unwrap();
        let mut log = AppLog::open_with(directory.path(), Some(Level::Debug), 200, 5).unwrap();
        for minute in 0..5 {
            log.write_at(
                Level::Info,
                "ssh",
                "a record long enough to reach the size limit",
                at(9, 5, minute),
            )
            .unwrap();
        }
        assert!(fs::metadata(log.path()).unwrap().len() < 200);
        let archives: Vec<String> = fs::read_dir(directory.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name != CURRENT_FILE)
            .collect();
        assert_eq!(archives.len(), 2, "{archives:?}");
        assert!(archives.iter().all(|name| name.starts_with("sungrazer-")));
    }

    #[test]
    fn only_the_newest_archives_are_kept() {
        let directory = tempfile::tempdir().unwrap();
        let mut log = AppLog::open_with(directory.path(), Some(Level::Debug), 120, 2).unwrap();
        for minute in 0..8 {
            log.write_at(
                Level::Info,
                "ssh",
                "another record that keeps filling the file",
                at(9, 5, minute),
            )
            .unwrap();
        }
        let archives = fs::read_dir(directory.path())
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy() != CURRENT_FILE)
            .count();
        assert_eq!(archives, 2);
    }

    #[test]
    fn a_missing_directory_is_created_on_demand() {
        let directory = tempfile::tempdir().unwrap();
        let nested = directory.path().join("logs");
        let mut log = AppLog::open(&nested, Some(Level::Info)).unwrap();
        log.write_at(Level::Info, "app", "ready", at(9, 5, 0))
            .unwrap();
        assert!(nested.join(CURRENT_FILE).exists());
    }

    #[test]
    fn info_describes_the_file_for_the_settings_dialog() {
        let directory = tempfile::tempdir().unwrap();
        let mut log = AppLog::open(directory.path(), Some(Level::Info)).unwrap();
        log.write_at(Level::Info, "app", "ready", at(9, 5, 0))
            .unwrap();
        let info = log.info();
        assert!(info.exists);
        assert!(info.size > 0);
        assert!(info.path.ends_with(CURRENT_FILE));
    }
}
