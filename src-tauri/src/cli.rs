//! Headless command-line parity with the desktop workspace.
//!
//! GUI launch with no arguments is unchanged; `--import`, `--export` and
//! `--list-sessions` operate on the same `profiles.json` the app uses, which
//! makes configuration migration scriptable (export and import commands).

use crate::profiles::{Profiles, SessionFilter};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

const IDENTIFIER: &str = "dev.sungrazer.ssh";
/// Identifier used before the namespace moved to sungrazer.dev. A release
/// candidate shipped under it, so its directory can still hold a device library.
const LEGACY_IDENTIFIER: &str = "com.spawninsane.sungrazer-ssh";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    List,
    Export {
        path: PathBuf,
        filter: SessionFilter,
    },
    Import {
        path: PathBuf,
    },
}

fn next_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("'{flag}' requires an argument."))
}

pub fn parse(args: &[String]) -> Result<Option<Command>, String> {
    if args.is_empty() {
        return Ok(None);
    }
    let mut export: Option<PathBuf> = None;
    let mut import: Option<PathBuf> = None;
    let mut include = Vec::new();
    let mut exclude = Vec::new();
    let mut list = false;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].clone();
        match arg.as_str() {
            "-h" | "--help" => return Ok(Some(Command::Help)),
            "-V" | "--version" => return Ok(Some(Command::Version)),
            "--list-sessions" => list = true,
            "--export" => {
                if export.is_some() {
                    return Err("--export was given more than once.".into());
                }
                export = Some(PathBuf::from(next_value(args, &mut index, &arg)?));
            }
            "--import" => {
                if import.is_some() {
                    return Err("--import was given more than once.".into());
                }
                import = Some(PathBuf::from(next_value(args, &mut index, &arg)?));
            }
            "--include" => include.push(next_value(args, &mut index, &arg)?),
            "--exclude" => exclude.push(next_value(args, &mut index, &arg)?),
            other => return Err(format!("unknown option '{other}'.")),
        }
        index += 1;
    }
    if export.is_some() && import.is_some() {
        return Err("choose either --export or --import.".into());
    }
    if list && (export.is_some() || import.is_some()) {
        return Err("--list-sessions cannot be combined with --export or --import.".into());
    }
    if !include.is_empty() || !exclude.is_empty() {
        if export.is_none() {
            return Err("--include and --exclude only apply to --export.".into());
        }
        for pattern in include.iter().chain(exclude.iter()) {
            if pattern.trim().is_empty() || pattern.chars().count() > 120 {
                return Err("Use filter patterns of 1–120 characters.".into());
            }
        }
    }
    if let Some(path) = export {
        return Ok(Some(Command::Export {
            path,
            filter: SessionFilter { include, exclude },
        }));
    }
    if let Some(path) = import {
        return Ok(Some(Command::Import { path }));
    }
    if list {
        return Ok(Some(Command::List));
    }
    Err("no command was given.".into())
}

pub fn usage() -> String {
    format!(
        "Sungrazer SSH {}\n\n\
         Usage:\n  \
         sungrazer-ssh                           open the desktop app\n  \
         sungrazer-ssh --list-sessions           print saved devices\n  \
         sungrazer-ssh --export FILE [--include PATTERN] [--exclude PATTERN]\n  \
         sungrazer-ssh --import FILE\n\n\
         Filters match a device name, folder, or folder/name and support * and ?.\n\
         Devices are exported without passwords or local vault references.\n\n\
         Options:\n  \
         -h, --help      show this help\n  \
         -V, --version   show the version\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// Platform application-data directory used for `profiles.json`.
pub fn config_dir() -> Result<PathBuf, String> {
    if let Some(directory) = std::env::var_os("SUNGRAZER_SSH_CONFIG_DIR") {
        return Ok(PathBuf::from(directory));
    }
    let directory = app_data_base()?.join(IDENTIFIER);
    adopt_legacy_library(&directory);
    Ok(directory)
}

/// The per-platform base directory that holds one folder per application.
fn app_data_base() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "APPDATA is not set, so the device library cannot be located.".into())
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|home| PathBuf::from(home).join("Library/Application Support"))
            .ok_or_else(|| "HOME is not set, so the device library cannot be located.".into())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share"))
            })
            .ok_or_else(|| "HOME is not set, so the device library cannot be located.".into())
    }
}

/// Take over the device library an earlier release candidate saved under the
/// pre-sungrazer.dev identifier, once, so an upgrade opens with its devices.
pub fn adopt_legacy_library(current: &Path) {
    let Some(base) = current.parent() else {
        return;
    };
    let legacy = base.join(LEGACY_IDENTIFIER);
    if current.exists() || !legacy.exists() {
        return;
    }
    if std::fs::rename(&legacy, current).is_ok() {
        crate::diagnostics::debug("cli", "adopted legacy device library by rename");
        return;
    }
    // A rename fails across volumes. Stage a complete copy beside the target and
    // only move it into place once every file has been copied, so a failed copy
    // never leaves a partial library that the next launch would accept as real.
    crate::diagnostics::debug("cli", "legacy device library rename failed; staging a copy");
    let _ = stage_and_move(&legacy, current);
}

/// Copy `legacy` into a staging directory, then swap it into `current`.
fn stage_and_move(legacy: &Path, current: &Path) -> std::io::Result<()> {
    let base = current
        .parent()
        .ok_or_else(|| std::io::Error::other("the library has no parent directory"))?;
    let name = current
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("library");
    let staging = base.join(format!(".{name}.adopting"));
    let _ = std::fs::remove_dir_all(&staging);

    let copied = copy_tree(legacy, &staging);
    if copied.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
        return copied;
    }
    if let Err(error) = std::fs::rename(&staging, current) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(error);
    }
    let _ = std::fs::remove_dir_all(legacy);
    Ok(())
}

/// Copy a directory tree, subdirectories included. Any failure aborts the copy
/// so the caller can discard the staging directory.
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Short subcommand name for the diagnostic log.
fn label(command: &Command) -> &'static str {
    match command {
        Command::Help => "help",
        Command::Version => "version",
        Command::List => "list-sessions",
        Command::Export { .. } => "export",
        Command::Import { .. } => "import",
    }
}

pub fn execute(command: Command, store: &Profiles) -> Result<String, String> {
    match command {
        Command::Help => Ok(usage()),
        Command::Version => Ok(format!("Sungrazer SSH {}", env!("CARGO_PKG_VERSION"))),
        Command::List => {
            let lines = store.summarize()?;
            crate::diagnostics::debug("cli", format!("list-sessions: {} device(s)", lines.len()));
            if lines.is_empty() {
                Ok("No saved devices.".into())
            } else {
                Ok(lines.join("\n"))
            }
        }
        Command::Export { path, filter } => {
            crate::diagnostics::debug(
                "cli",
                format!(
                    "export: {} include filter(s), {} exclude filter(s), destination {}",
                    filter.include.len(),
                    filter.exclude.len(),
                    display(&path)
                ),
            );
            let count = store.export_backup(&path, &filter)?;
            crate::diagnostics::debug(
                "cli",
                format!("export finished: {count} device(s) to {}", display(&path)),
            );
            Ok(format!(
                "Exported {count} {} to {}.",
                if count == 1 { "device" } else { "devices" },
                display(&path)
            ))
        }
        Command::Import { path } => {
            crate::diagnostics::debug("cli", format!("import: source {}", display(&path)));
            let (added, skipped) = store.import_backup(&path)?;
            crate::diagnostics::debug(
                "cli",
                format!("import finished: {added} added, {skipped} already present"),
            );
            Ok(format!(
                "Imported {added} {} ({skipped} already present).",
                if added == 1 { "device" } else { "devices" }
            ))
        }
    }
}

/// Run a headless command when one was requested. Returns an exit code, or
/// `None` when the desktop app should start.
pub fn run_from_args(args: Vec<String>) -> Option<i32> {
    let command = match parse(&args) {
        Ok(Some(command)) => command,
        Ok(None) => return None,
        Err(error) => {
            crate::diagnostics::warn("cli", format!("bad arguments: {error}"));
            eprintln!("sungrazer-ssh: {error}\n\n{}", usage());
            return Some(2);
        }
    };
    if matches!(command, Command::Help | Command::Version) {
        crate::diagnostics::debug("cli", format!("command: {}", label(&command)));
        let mut output = std::io::stdout();
        let text = execute(command, &Profiles::new(PathBuf::from("."))).unwrap_or_default();
        let _ = writeln!(output, "{text}");
        return Some(0);
    }
    crate::diagnostics::debug("cli", format!("command: {}", label(&command)));
    let directory = match config_dir() {
        Ok(directory) => directory,
        Err(error) => {
            crate::diagnostics::error("cli", &error);
            eprintln!("sungrazer-ssh: {error}");
            return Some(1);
        }
    };
    let store = Profiles::new(directory.clone());
    crate::diagnostics::debug("cli", format!("device library: {}", display(&directory)));
    match execute(command, &store) {
        Ok(text) => {
            crate::diagnostics::info_message(
                "cli",
                format!("completed successfully ({} line(s) of output)", text.lines().count()),
            );
            let _ = writeln!(std::io::stdout(), "{text}");
            Some(0)
        }
        Err(error) => {
            crate::diagnostics::error("cli", &error);
            eprintln!("sungrazer-ssh: {error}");
            Some(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::glob;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn no_arguments_starts_the_desktop_app() {
        assert_eq!(parse(&[]).unwrap(), None);
    }

    #[test]
    fn parses_export_with_filters_and_rejects_bad_combinations() {
        let command = parse(&args(&[
            "--export",
            "backup.json",
            "--include",
            "Lab/*",
            "--exclude",
            "*test*",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(
            command,
            Command::Export {
                path: PathBuf::from("backup.json"),
                filter: SessionFilter {
                    include: vec!["Lab/*".into()],
                    exclude: vec!["*test*".into()],
                },
            }
        );
        assert!(parse(&args(&["--export"])).is_err());
        assert!(parse(&args(&["--bogus"])).is_err());
        assert!(parse(&args(&["--include", "Lab"])).is_err());
        assert!(parse(&args(&["--import", "a.json", "--export", "b.json"])).is_err());
        assert!(parse(&args(&["--list-sessions", "--import", "a.json"])).is_err());
    }

    #[test]
    fn glob_matches_names_folders_and_paths() {
        assert!(glob("lab/*", "lab/switches"));
        assert!(glob("*switch*", "core-switch-1"));
        assert!(glob("c?re", "core"));
        assert!(!glob("c?re", "core1"));
        assert!(glob("*", ""));
        assert!(!glob("lab", "lab/switches"));
        assert!(glob("", ""));
    }

    #[test]
    fn export_then_import_round_trips_without_secrets() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let backup = directory.path().join("backup.json");
        let sample = |name: &str, group: &str, host: &str, protocol: &str| {
            serde_json::from_value::<crate::profiles::Profile>(serde_json::json!({
                "id": uuid::Uuid::new_v4(),
                "name": name, "group": group, "host": host, "username": "", "port": null,
                "protocol": protocol, "credentialId": "5c0d1d31-6a51-4a44-9d3f-6f4cf9a1e9a2"
            }))
            .unwrap()
        };
        store
            .write(&[
                sample("Core", "Lab/Switches", "core.example", "ssh"),
                sample("Branch", "Lab/Routers", "branch.example", "telnet"),
                sample("Prod", "Prod", "prod.example", "ssh"),
            ])
            .unwrap();

        let filter = SessionFilter {
            include: vec!["Lab/*".into()],
            ..SessionFilter::default()
        };
        assert_eq!(store.export_backup(&backup, &filter).unwrap(), 2);
        let text = std::fs::read_to_string(&backup).unwrap();
        assert!(text.contains("\"devices\""));
        assert!(!text.contains("credentialId"));

        let destination = Profiles::new(directory.path().join("second"));
        std::fs::create_dir_all(directory.path().join("second")).unwrap();
        assert_eq!(destination.import_backup(&backup).unwrap(), (2, 0));
        assert_eq!(destination.import_backup(&backup).unwrap(), (0, 2));
        let summary = destination.summarize().unwrap();
        assert_eq!(
            summary,
            vec![
                "Lab/Routers/Branch\tTelnet\tbranch.example",
                "Lab/Switches/Core\tSSH\tcore.example"
            ]
        );
    }

    #[test]
    fn import_rejects_unknown_backup_versions() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let path = directory.path().join("backup.json");
        std::fs::write(&path, r#"{"version": 3, "devices": []}"#).unwrap();
        assert!(store.import_backup(&path).is_err());
        std::fs::write(&path, "not json").unwrap();
        assert!(store.import_backup(&path).is_err());
    }

    #[test]
    fn rejects_version_two_backups_in_the_cli_with_a_desktop_app_hint() {
        let directory = tempfile::tempdir().unwrap();
        let store = Profiles::new(directory.path().to_owned());
        let path = directory.path().join("backup.json");
        std::fs::write(
            &path,
            r#"{
                "version": 2,
                "devices": [
                    {"name": "Core", "group": "Lab", "host": "core.example", "username": "", "credentialKey": "backup:login:1"}
                ],
                "credentials": {"format": "sungrazer-credentials", "version": 1}
            }"#,
        )
        .unwrap();
        let error = store.import_backup(&path).unwrap_err();
        assert!(error.contains("saved logins"), "error explains why: {error}");
        assert!(error.contains("desktop app"), "error points to the desktop app: {error}");
        assert!(store.summarize().unwrap().is_empty());
    }

    #[test]
    fn adopts_the_device_library_from_the_previous_identifier() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join(LEGACY_IDENTIFIER);
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("profiles.json"), b"[]").unwrap();
        let current = root.path().join(IDENTIFIER);

        adopt_legacy_library(&current);

        assert!(current.join("profiles.json").exists());
        assert!(!legacy.exists());
    }

    #[test]
    fn leaves_a_current_library_untouched() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join(LEGACY_IDENTIFIER);
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("profiles.json"), b"[]").unwrap();
        let current = root.path().join(IDENTIFIER);
        std::fs::create_dir_all(&current).unwrap();
        std::fs::write(current.join("profiles.json"), b"[]").unwrap();

        adopt_legacy_library(&current);

        // The newer library wins; the older directory is left where it is.
        assert!(current.join("profiles.json").exists());
        assert!(legacy.exists());
    }

    #[test]
    fn stages_a_complete_copy_before_swapping_it_in() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join(LEGACY_IDENTIFIER);
        std::fs::create_dir_all(legacy.join("nested")).unwrap();
        std::fs::write(legacy.join("profiles.json"), b"[]").unwrap();
        std::fs::write(legacy.join("nested").join("credentials.json"), b"[]").unwrap();
        let current = root.path().join(IDENTIFIER);

        stage_and_move(&legacy, &current).unwrap();

        // Subdirectories come across, the legacy folder is gone, and no staging
        // directory is left behind for the next launch to trip over.
        assert!(current.join("profiles.json").exists());
        assert!(current.join("nested").join("credentials.json").exists());
        assert!(!legacy.exists());
        assert!(!root.path().join(format!(".{IDENTIFIER}.adopting")).exists());
    }
}
