use serde::Deserialize;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use tauri::Manager;
use tauri_plugin_dialog::DialogExt;
use tempfile::{Builder, NamedTempFile};

/// Prefix of the printable transcript pages kept in the app cache directory.
const PRINTABLE_PREFIX: &str = "sungrazer-ssh-transcript-";

/// How long a printed transcript stays on disk after the viewer opens it.
const PRINTABLE_LIFETIME: std::time::Duration = std::time::Duration::from_secs(600);

/// Pages older than this were left behind by a run that exited before its
/// delayed delete; the next print removes them.
const PRINTABLE_STALE_AGE: std::time::Duration = std::time::Duration::from_secs(3600);

fn escape_html(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            _ => output.push(ch),
        }
    }
    output
}

fn printable_html(text: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Sungrazer SSH transcript</title>\
         <style>body{{margin:24px;font:12px/1.45 ui-monospace,Consolas,monospace}}\
         pre{{white-space:pre-wrap;word-break:break-word}}</style></head>\
         <body><h1 style=\"font:600 16px system-ui\">Sungrazer SSH transcript</h1>\
         <pre>{}</pre></body></html>",
        escape_html(text)
    )
}

/// Write the printable page to a private file inside the app cache directory.
///
/// The cache directory belongs to this user, and `tempfile` creates the file
/// with an owner-only mode on Unix, so another local account cannot read a
/// transcript while it waits for the viewer — even when the operating-system
/// temporary directory is shared or redirected.
fn write_printable_page(directory: &Path, text: &str) -> Result<NamedTempFile, String> {
    std::fs::create_dir_all(directory)
        .map_err(|err| format!("Could not create the print directory: {err}"))?;
    remove_stale_pages(directory);
    let mut page = Builder::new()
        .prefix(PRINTABLE_PREFIX)
        .suffix(".html")
        .tempfile_in(directory)
        .map_err(|err| format!("Could not write the printable transcript: {err}"))?;
    page.write_all(printable_html(text).as_bytes())
        .and_then(|()| page.flush())
        .map_err(|err| format!("Could not write the printable transcript: {err}"))?;
    Ok(page)
}

/// Remove printable pages an earlier run left behind when it exited, or was
/// killed, before its delayed delete could run.
///
/// Best effort: an entry that cannot be read or removed stays in place.
fn remove_stale_pages(directory: &Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(PRINTABLE_PREFIX) || !name.ends_with(".html") {
            continue;
        }
        let modified = entry.metadata().ok().and_then(|meta| meta.modified().ok());
        if modified.is_some_and(|modified| {
            modified
                .elapsed()
                .is_ok_and(|age| age > PRINTABLE_STALE_AGE)
        }) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Write the transcript to a printable page and hand it to the OS viewer.
#[tauri::command]
pub async fn open_printable(app: tauri::AppHandle, text: String) -> Result<bool, String> {
    if text.len() > 20 * 1024 * 1024 {
        return Err("This transcript exceeds 20 MB. Save it instead.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let directory = app
            .path()
            .app_cache_dir()
            .map_err(|err| format!("Could not locate the print directory: {err}"))?;
        let page = write_printable_page(&directory, &text)?;
        let path = page.path().to_path_buf();
        crate::diagnostics::debug(
            "export",
            format!(
                "printable transcript: {} byte(s) written to {}",
                text.len(),
                path.display()
            ),
        );
        #[cfg(windows)]
        let opened = Command::new("cmd")
            .arg("/C")
            .arg("start")
            .arg("")
            .arg(&path)
            .spawn();
        #[cfg(target_os = "macos")]
        let opened = Command::new("open").arg(&path).spawn();
        #[cfg(all(unix, not(target_os = "macos")))]
        let opened = Command::new("xdg-open").arg(&path).spawn();
        opened.map_err(|err| format!("Could not open the printable transcript: {err}"))?;
        // The page is deleted when its handle drops, so keep it until the
        // viewer has had time to read it, then remove it.
        std::thread::spawn(move || {
            std::thread::sleep(PRINTABLE_LIFETIME);
            drop(page);
        });
        Ok(true)
    })
    .await
    .map_err(|_| "Could not prepare the printable transcript.".to_string())?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExportKind {
    Profiles,
    Commands,
    Transcript,
    Notes,
}

impl ExportKind {
    /// Short kind name for the diagnostic log.
    fn label(&self) -> &'static str {
        match self {
            ExportKind::Profiles => "profiles",
            ExportKind::Commands => "commands",
            ExportKind::Transcript => "transcript",
            ExportKind::Notes => "notes",
        }
    }
}

#[tauri::command]
pub async fn save_text(
    app: tauri::AppHandle,
    kind: ExportKind,
    text: String,
) -> Result<bool, String> {
    if text.len() > 20 * 1024 * 1024 {
        return Err("This export exceeds 20 MB. Try exporting a smaller selection.".into());
    }
    crate::diagnostics::debug(
        "export",
        format!("save text export start: kind {}, {} byte(s)", kind.label(), text.len()),
    );
    let (filename, label, extension) = match kind {
        ExportKind::Profiles => ("sungrazer-ssh-devices.json", "Device backup", "json"),
        ExportKind::Commands => ("sungrazer-ssh-commands.json", "Command backup", "json"),
        ExportKind::Transcript => ("sungrazer-ssh-transcript.txt", "Text transcript", "txt"),
        ExportKind::Notes => ("sungrazer-ssh-notes.txt", "Text file", "txt"),
    };
    tauri::async_runtime::spawn_blocking(move || {
        let Some(path) = app
            .dialog()
            .file()
            .set_title(label)
            .set_file_name(filename)
            .add_filter(label, &[extension])
            .blocking_save_file()
        else {
            return Ok(false);
        };
        let path = path.into_path().map_err(|err| err.to_string())?;
        let parent = path
            .parent()
            .ok_or("Select a local folder for this export.")?;
        let mut output = NamedTempFile::new_in(parent).map_err(|err| err.to_string())?;
        output
            .write_all(text.as_bytes())
            .map_err(|err| err.to_string())?;
        let destination = path.display().to_string();
        output.persist(path).map_err(|err| err.to_string())?;
        // Byte size and destination only; never the exported contents.
        crate::diagnostics::debug(
            "export",
            format!("text export saved: {} byte(s) to {destination}", text.len()),
        );
        Ok(true)
    })
    .await
    .map_err(|err| err.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_printable_pages_are_removed_but_fresh_ones_are_kept() {
        let directory = tempfile::tempdir().unwrap();
        let stale = directory.path().join("sungrazer-ssh-transcript-old.html");
        let fresh = directory.path().join("sungrazer-ssh-transcript-new.html");
        let unrelated = directory.path().join("sungrazer-ssh-devices.json");
        for path in [&stale, &fresh, &unrelated] {
            std::fs::write(path, "page").unwrap();
        }
        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(two_hours_ago))
            .unwrap();
        remove_stale_pages(directory.path());
        assert!(!stale.exists(), "an abandoned print page should be swept");
        assert!(fresh.exists(), "a page the viewer may still need stays");
        assert!(unrelated.exists(), "only printable pages are swept");
    }

    #[test]
    fn printable_pages_are_written_to_a_private_file() {
        let directory = tempfile::tempdir().unwrap();
        let page = write_printable_page(directory.path(), "show version").unwrap();
        let name = page
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(name.starts_with("sungrazer-ssh-transcript-"));
        let html = std::fs::read_to_string(page.path()).unwrap();
        assert!(html.contains("show version"));
        assert_eq!(page.path().extension().unwrap(), "html");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(page.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "the transcript must stay owner-only");
        }
    }

    #[test]
    fn printable_pages_escape_markup_from_terminal_output() {
        let html = printable_html("<script>alert('x')</script> & \"quoted\"");
        assert!(html.contains("&lt;script&gt;alert('x')&lt;/script&gt; &amp; &quot;quoted&quot;"));
        assert!(!html.contains("<script>"));
        assert!(html.starts_with("<!doctype html>"));
    }
}
