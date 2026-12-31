//! Actions a saved command can trigger: send fields from a saved login to an
//! active session, and launch a local script or application.
//!
//! Saved-login values never cross the web-view boundary: the backend resolves
//! them from the vault, writes the payload straight to the session writer and
//! zeroizes every sensitive buffer. Local launches never go through a shell.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;
use tauri::Manager;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ssh;

const MAX_CREDENTIAL_FIELD_BYTES: usize = 16 * 1024;
const MAX_LAUNCH_PATH_CHARS: usize = 1024;
const MAX_LAUNCH_ARGUMENTS: usize = 64;
const MAX_LAUNCH_ARGUMENT_BYTES: usize = 8 * 1024;

/// Which fields of a saved login a Credentials command sends.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialFieldChoice {
    Username,
    Password,
    UsernameAndPassword,
}

/// Compose the terminal payload for the selected saved-login fields. Each
/// field is followed by a carriage return so the remote login prompt submits
/// it.
fn credential_payload(
    username: &str,
    password: &str,
    fields: CredentialFieldChoice,
) -> Zeroizing<Vec<u8>> {
    let mut payload = Zeroizing::new(Vec::new());
    match fields {
        CredentialFieldChoice::Username => {
            payload.extend_from_slice(username.as_bytes());
            payload.push(b'\r');
        }
        CredentialFieldChoice::Password => {
            payload.extend_from_slice(password.as_bytes());
            payload.push(b'\r');
        }
        CredentialFieldChoice::UsernameAndPassword => {
            payload.extend_from_slice(username.as_bytes());
            payload.push(b'\r');
            payload.extend_from_slice(password.as_bytes());
            payload.push(b'\r');
        }
    }
    payload
}

/// Bound the selected fields before composing the payload, so an oversized
/// saved login is refused instead of being written to the session.
fn checked_credential_payload(
    username: &str,
    password: &str,
    fields: CredentialFieldChoice,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let includes_username = matches!(
        fields,
        CredentialFieldChoice::Username | CredentialFieldChoice::UsernameAndPassword
    );
    let includes_password = matches!(
        fields,
        CredentialFieldChoice::Password | CredentialFieldChoice::UsernameAndPassword
    );
    if (includes_username && username.len() > MAX_CREDENTIAL_FIELD_BYTES)
        || (includes_password && password.len() > MAX_CREDENTIAL_FIELD_BYTES)
    {
        return Err("The saved login is too large to send.".into());
    }
    Ok(credential_payload(username, password, fields))
}

/// Send the selected fields of a saved login to an active session without
/// returning any of its values to the caller.
#[tauri::command]
pub async fn send_saved_credential(
    app: tauri::AppHandle,
    state: tauri::State<'_, ssh::Sessions>,
    id: Uuid,
    credential_id: Uuid,
    fields: CredentialFieldChoice,
) -> Result<(), String> {
    let vault_app = app.clone();
    let resolved = tauri::async_runtime::spawn_blocking(move || {
        vault_app
            .state::<crate::vault::Vault>()
            .resolve(credential_id)
    })
    .await
    .map_err(|err| err.to_string())?;
    let (username, password) = resolved?;
    let username = Zeroizing::new(username);
    let payload = checked_credential_payload(&username, &password, fields)?;
    // Action kind, ids and payload size only: never the sent credential values.
    crate::diagnostics::debug(
        "commands",
        format!(
            "send saved credential: session {}, credential {credential_id}, fields {fields:?}, {} byte(s)",
            &id.simple().to_string()[..8],
            payload.len()
        ),
    );
    let sessions = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        ssh::write_session_bytes(&sessions, id, payload.as_slice())
    })
    .await
    .map_err(|err| err.to_string())?
}

/// Check the launch target and arguments before spawning anything. Returns
/// the resolved file path so the caller spawns exactly what was validated.
fn validate_launch(path: &str, args: &[String]) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_LAUNCH_PATH_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err("Choose an existing absolute file path.".into());
    }
    let candidate = Path::new(trimmed);
    if !candidate.is_absolute() {
        return Err("Choose an existing absolute file path.".into());
    }
    let metadata = match std::fs::metadata(candidate) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err("The application or script file could not be found.".into());
        }
        Err(err) => {
            return Err(format!(
                "The application or script file could not be used: {err}"
            ));
        }
    };
    if !metadata.is_file() {
        return Err("Choose an existing file to launch.".into());
    }
    if args.len() > MAX_LAUNCH_ARGUMENTS {
        return Err("Too many script arguments.".into());
    }
    let mut total = 0usize;
    for arg in args {
        total = total.saturating_add(arg.len());
        if arg.contains('\0') || total > MAX_LAUNCH_ARGUMENT_BYTES {
            return Err("The script arguments are too long.".into());
        }
    }
    Ok(candidate.to_path_buf())
}

fn launch_display_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("the application")
        .to_owned()
}

fn spawn_local(path: &Path, args: &[String]) -> Result<(), String> {
    let mut command = Command::new(path);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(parent) = path.parent()
        && parent.is_dir()
    {
        command.current_dir(parent);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW keeps console scripts from flashing a console window.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
        .spawn()
        .map(|_child| {
            // Path and argument count only; arguments may embed secrets.
            crate::diagnostics::debug(
                "commands",
                format!(
                    "launch application: {} with {} argument(s)",
                    path.display(),
                    args.len()
                ),
            );
        })
        .map_err(|err| format!("Could not launch {}: {err}", launch_display_name(path)))
}

/// Launch a local script or application directly, without a shell. Returns as
/// soon as the process has started.
#[tauri::command]
pub fn launch_local(path: String, args: Vec<String>) -> Result<(), String> {
    let executable = validate_launch(&path, &args)?;
    spawn_local(&executable, &args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_payload_sends_username_with_carriage_return() {
        let payload = credential_payload("alice", "s3cret", CredentialFieldChoice::Username);
        assert_eq!(payload.as_slice(), b"alice\r");
    }

    #[test]
    fn credential_payload_sends_password_with_carriage_return() {
        let payload = credential_payload("alice", "s3cret", CredentialFieldChoice::Password);
        assert_eq!(payload.as_slice(), b"s3cret\r");
    }

    #[test]
    fn credential_payload_sends_username_then_password() {
        let payload = credential_payload(
            "alice",
            "s3cret",
            CredentialFieldChoice::UsernameAndPassword,
        );
        assert_eq!(payload.as_slice(), b"alice\rs3cret\r");
    }

    #[test]
    fn credential_payload_handles_empty_fields() {
        assert_eq!(
            credential_payload("", "", CredentialFieldChoice::Username).as_slice(),
            b"\r"
        );
        assert_eq!(
            credential_payload("", "", CredentialFieldChoice::UsernameAndPassword).as_slice(),
            b"\r\r"
        );
    }

    #[test]
    fn credential_payload_accepts_fields_at_the_size_limit() {
        let value = "a".repeat(MAX_CREDENTIAL_FIELD_BYTES);
        let payload =
            checked_credential_payload(&value, &value, CredentialFieldChoice::UsernameAndPassword)
                .expect("fields at the limit are accepted");
        assert_eq!(payload.len(), MAX_CREDENTIAL_FIELD_BYTES * 2 + 2);
    }

    #[test]
    fn checked_credential_payload_rejects_oversized_selected_fields() {
        let oversized = "a".repeat(MAX_CREDENTIAL_FIELD_BYTES + 1);
        for fields in [
            CredentialFieldChoice::Username,
            CredentialFieldChoice::UsernameAndPassword,
        ] {
            assert_eq!(
                checked_credential_payload(&oversized, "ok", fields).unwrap_err(),
                "The saved login is too large to send."
            );
        }
        for fields in [
            CredentialFieldChoice::Password,
            CredentialFieldChoice::UsernameAndPassword,
        ] {
            assert_eq!(
                checked_credential_payload("ok", &oversized, fields).unwrap_err(),
                "The saved login is too large to send."
            );
        }
    }

    #[test]
    fn checked_credential_payload_ignores_unselected_fields() {
        let oversized = "a".repeat(MAX_CREDENTIAL_FIELD_BYTES + 1);
        let username_only =
            checked_credential_payload("alice", &oversized, CredentialFieldChoice::Username)
                .expect("the unselected password is not sent");
        assert_eq!(username_only.as_slice(), b"alice\r");
        let password_only =
            checked_credential_payload(&oversized, "s3cret", CredentialFieldChoice::Password)
                .expect("the unselected username is not sent");
        assert_eq!(password_only.as_slice(), b"s3cret\r");
    }

    #[test]
    fn credential_field_choice_parses_kebab_case_names() {
        let username: CredentialFieldChoice = serde_json::from_str("\"username\"").unwrap();
        let password: CredentialFieldChoice = serde_json::from_str("\"password\"").unwrap();
        let both: CredentialFieldChoice =
            serde_json::from_str("\"username-and-password\"").unwrap();
        assert_eq!(username, CredentialFieldChoice::Username);
        assert_eq!(password, CredentialFieldChoice::Password);
        assert_eq!(both, CredentialFieldChoice::UsernameAndPassword);
        assert!(serde_json::from_str::<CredentialFieldChoice>("\"both\"").is_err());
    }

    fn existing_file(directory: &Path) -> PathBuf {
        let path = directory.join("script.cmd");
        std::fs::write(&path, b"@echo off\r\n").unwrap();
        path
    }

    #[test]
    fn validate_launch_accepts_an_existing_absolute_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = existing_file(directory.path());
        let text = path.to_str().unwrap();
        assert_eq!(validate_launch(text, &[]).unwrap(), path);
        assert_eq!(
            validate_launch(&format!("  {text}  "), &["one".to_owned()]).unwrap(),
            path
        );
    }

    #[test]
    fn validate_launch_rejects_empty_relative_and_control_paths() {
        for path in [
            "",
            "   ",
            "script.cmd",
            "./script.cmd",
            "scripts/../script.cmd",
        ] {
            assert_eq!(
                validate_launch(path, &[]).unwrap_err(),
                "Choose an existing absolute file path."
            );
        }
        let directory = tempfile::tempdir().unwrap();
        let path = existing_file(directory.path());
        let mut with_nul = path.to_str().unwrap().to_owned();
        with_nul.push('\0');
        assert_eq!(
            validate_launch(&with_nul, &[]).unwrap_err(),
            "Choose an existing absolute file path."
        );
        let too_long = format!("/{}", "a".repeat(MAX_LAUNCH_PATH_CHARS));
        assert_eq!(
            validate_launch(&too_long, &[]).unwrap_err(),
            "Choose an existing absolute file path."
        );
    }

    #[test]
    fn validate_launch_rejects_missing_files_and_directories() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.cmd");
        assert_eq!(
            validate_launch(missing.to_str().unwrap(), &[]).unwrap_err(),
            "The application or script file could not be found."
        );
        assert_eq!(
            validate_launch(directory.path().to_str().unwrap(), &[]).unwrap_err(),
            "Choose an existing file to launch."
        );
    }

    #[test]
    fn validate_launch_bounds_arguments() {
        let directory = tempfile::tempdir().unwrap();
        let path = existing_file(directory.path());
        let text = path.to_str().unwrap();

        let too_many: Vec<String> = (0..=MAX_LAUNCH_ARGUMENTS).map(|_| "a".to_owned()).collect();
        assert_eq!(
            validate_launch(text, &too_many).unwrap_err(),
            "Too many script arguments."
        );
        let most: Vec<String> = (0..MAX_LAUNCH_ARGUMENTS).map(|_| "a".to_owned()).collect();
        assert_eq!(validate_launch(text, &most).unwrap(), path);

        let too_long = vec!["a".repeat(MAX_LAUNCH_ARGUMENT_BYTES + 1)];
        assert_eq!(
            validate_launch(text, &too_long).unwrap_err(),
            "The script arguments are too long."
        );
        let split_long = vec!["a".repeat(MAX_LAUNCH_ARGUMENT_BYTES), "b".to_owned()];
        assert_eq!(
            validate_launch(text, &split_long).unwrap_err(),
            "The script arguments are too long."
        );
        let at_limit = vec!["a".repeat(MAX_LAUNCH_ARGUMENT_BYTES)];
        assert_eq!(validate_launch(text, &at_limit).unwrap(), path);

        let with_nul = vec!["bad\0arg".to_owned()];
        assert_eq!(
            validate_launch(text, &with_nul).unwrap_err(),
            "The script arguments are too long."
        );
    }
}
