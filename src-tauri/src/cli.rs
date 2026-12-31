//! Headless command-line parity with the desktop workspace.
//!
//! GUI launch with no arguments is unchanged; `--import`, `--export` and
//! `--list-sessions` operate on the same `profiles.json` the app uses, which
//! makes configuration migration scriptable (export and import commands).

use crate::profiles::{Profiles, SessionFilter};
use std::{
    io::{BufRead, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    time::Duration,
};

/// How long the bridge waits for one MCP response. `tools/call` can wait for
/// an operator approval (up to two minutes) before the remote command runs.
const BRIDGE_TIMEOUT: Duration = Duration::from_secs(300);

const IDENTIFIER: &str = "dev.sungrazer.ssh";
/// Identifier used before the namespace moved to sungrazer.dev. A release
/// candidate shipped under it, so its directory can still hold a device library.
const LEGACY_IDENTIFIER: &str = "com.spawninsane.sungrazer-ssh";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Mcp,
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
    if args.iter().any(|arg| arg == "--mcp") {
        if args.len() == 1 {
            return Ok(Some(Command::Mcp));
        }
        return Err("--mcp cannot be combined with other arguments.".into());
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
         sungrazer-ssh --import FILE\n  \
         sungrazer-ssh --mcp                     run a stdio MCP bridge to the running MCP server\n\n\
         Filters match a device name, folder, or folder/name and support * and ?.\n\
         Devices are exported without passwords or local vault references.\n\
         --mcp requires the MCP server to be enabled in Settings → MCP Server inside the running app.\n\n\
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
        Command::Mcp => "mcp",
    }
}

pub fn execute(command: Command, store: &Profiles) -> Result<String, String> {
    match command {
        Command::Help => Ok(usage()),
        Command::Version => Ok(format!("Sungrazer SSH {}", env!("CARGO_PKG_VERSION"))),
        Command::Mcp => Err("--mcp runs before the device library is read.".into()),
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
    if matches!(command, Command::Mcp) {
        return Some(run_mcp_bridge());
    }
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
                format!(
                    "completed successfully ({} line(s) of output)",
                    text.lines().count()
                ),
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

/// Run the `--mcp` stdio bridge against the running loopback MCP server.
fn run_mcp_bridge() -> i32 {
    let directory = match config_dir() {
        Ok(directory) => directory,
        Err(error) => {
            crate::diagnostics::error("cli", &error);
            eprintln!("sungrazer-ssh: {error}");
            return 1;
        }
    };
    let (url, token) = match crate::mcp::client_target(&directory) {
        Ok(target) => target,
        Err(error) => {
            crate::diagnostics::error("cli", &error);
            eprintln!("sungrazer-ssh: {error}");
            return 1;
        }
    };
    let (host_port, path) = match parse_target(&url) {
        Ok(target) => target,
        Err(error) => {
            crate::diagnostics::error("cli", &error);
            eprintln!("sungrazer-ssh: {error}");
            return 1;
        }
    };
    let mut output = std::io::stdout();
    let input = std::io::stdin();
    match bridge_stdio(&host_port, &path, &token, &url, input.lock(), &mut output) {
        Ok(()) => {
            crate::diagnostics::info_message("cli", "MCP bridge finished at end of input");
            0
        }
        Err(error) => {
            crate::diagnostics::error("cli", &format!("MCP bridge failed: {error}"));
            eprintln!("sungrazer-ssh: MCP bridge failed: {error}");
            1
        }
    }
}

/// Forward every JSON-RPC line from `input` to the loopback MCP server and
/// write each reply as one line on `output`, until `input` reaches EOF.
fn bridge_stdio<R: BufRead, W: Write>(
    host_port: &str,
    path: &str,
    token: &str,
    url: &str,
    mut input: R,
    mut output: W,
) -> std::io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let request_line = line.trim_end_matches(['\r', '\n']);
        if request_line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = forward_line(host_port, path, token, url, request_line) {
            writeln!(output, "{reply}")?;
            output.flush()?;
        }
    }
}

/// One request/response exchange with the MCP server. Returns the reply line to
/// print, or `None` when the server accepted a notification without a body.
fn forward_line(
    host_port: &str,
    path: &str,
    token: &str,
    url: &str,
    request_line: &str,
) -> Option<String> {
    let request = build_http_request(host_port, path, token, request_line);
    match post_request(host_port, &request) {
        Ok((status, body)) => {
            if status == 200 {
                if body.trim().is_empty() {
                    None
                } else {
                    Some(body.trim_end_matches(['\r', '\n']).to_string())
                }
            } else if status == 202 {
                None
            } else {
                Some(error_line_for(
                    request_line,
                    &format!("HTTP {status} from the MCP server"),
                ))
            }
        }
        Err(error) => Some(error_line_for(
            request_line,
            &format!("could not reach the MCP server at {url}: {error}"),
        )),
    }
}

/// Send one HTTP request to `127.0.0.1`-style `host:port` and read the reply.
fn post_request(host_port: &str, request: &str) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect(host_port).map_err(|error| error.to_string())?;
    let _ = stream.set_read_timeout(Some(BRIDGE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(BRIDGE_TIMEOUT));
    stream
        .write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())?;
    let response = read_http_message(&mut stream).map_err(|error| error.to_string())?;
    parse_http_response(&response)
}

/// Read an HTTP message (headers plus a Content-Length body, or up to EOF when
/// the server closes the connection) from `stream`.
fn read_http_message(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(buffer);
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some((header_len, body_start)) = header_boundary(&buffer) {
            let headers = String::from_utf8_lossy(&buffer[..header_len]);
            if let Some(length) = content_length(&headers) {
                if buffer.len() - body_start >= length {
                    return Ok(buffer);
                }
            }
        }
    }
}

/// Split an `http://host:port/path` loopback URL into its authority and path.
fn parse_target(url: &str) -> Result<(String, String), String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        format!("unsupported MCP server URL '{url}': only plain http:// loopback is supported")
    })?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(format!(
            "invalid MCP server URL '{url}': the host is missing"
        ));
    }
    Ok((authority.to_string(), path.to_string()))
}

/// Build the HTTP/1.1 POST for one JSON-RPC request line.
fn build_http_request(host_port: &str, path: &str, token: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    )
}

/// Parse a raw HTTP response into its status code and body text.
fn parse_http_response(response: &[u8]) -> Result<(u16, String), String> {
    let (header_len, body_start) = header_boundary(response).ok_or_else(|| {
        "the MCP server closed the connection before sending a complete response".to_string()
    })?;
    let headers = String::from_utf8_lossy(&response[..header_len]);
    let status_line = headers.lines().next().unwrap_or_default().trim();
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    if parts.len() < 2 || !parts[0].starts_with("HTTP/") {
        return Err(format!(
            "unexpected status line from the MCP server: '{status_line}'"
        ));
    }
    let status: u16 = parts[1]
        .parse()
        .map_err(|_| format!("unexpected status line from the MCP server: '{status_line}'"))?;
    let mut body = &response[body_start..];
    if let Some(length) = content_length(&headers) {
        if body.len() > length {
            body = &body[..length];
        }
    }
    Ok((status, String::from_utf8_lossy(body).into_owned()))
}

/// Locate the end of the header block: returns `(header_len, body_start)`.
fn header_boundary(bytes: &[u8]) -> Option<(usize, usize)> {
    find_bytes(bytes, b"\r\n\r\n")
        .map(|index| (index, index + 4))
        .or_else(|| find_bytes(bytes, b"\n\n").map(|index| (index, index + 2)))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The `Content-Length` header value, if the response declares one.
fn content_length(headers: &str) -> Option<usize> {
    headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-length") {
            value.trim().parse().ok()
        } else {
            None
        }
    })
}

/// A single JSON-RPC error line for a request that could not be answered.
fn error_line_for(request_line: &str, reason: &str) -> String {
    let id = serde_json::from_str::<serde_json::Value>(request_line)
        .ok()
        .and_then(|value| value.get("id").cloned())
        .filter(|id| id.is_string() || id.is_number())
        .and_then(|id| serde_json::to_string(&id).ok())
        .unwrap_or_else(|| "null".into());
    let message = serde_json::to_string(reason).unwrap_or_else(|_| "\"MCP request failed\"".into());
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":-32000,\"message\":{message}}}}}"
    )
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
        assert!(
            error.contains("saved logins"),
            "error explains why: {error}"
        );
        assert!(
            error.contains("desktop app"),
            "error points to the desktop app: {error}"
        );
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

    #[test]
    fn parses_mcp_only_as_the_sole_argument() {
        assert_eq!(parse(&args(&["--mcp"])).unwrap(), Some(Command::Mcp));
        assert!(parse(&args(&["--mcp", "--list-sessions"])).is_err());
        assert!(parse(&args(&["--export", "a.json", "--mcp"])).is_err());
        assert!(parse(&args(&["--mcp", "extra"])).is_err());
    }

    #[test]
    fn usage_lists_the_mcp_bridge_and_its_settings_hint() {
        let text = usage();
        assert!(text.contains("sungrazer-ssh --mcp"));
        assert!(text.contains("stdio MCP bridge"));
        assert!(text.contains("Settings → MCP Server"));
        assert!(text.contains("--list-sessions"));
        assert!(text.contains("--export FILE"));
        assert!(text.contains("--import FILE"));
    }

    #[test]
    fn parse_target_splits_loopback_urls_and_rejects_others() {
        assert_eq!(
            parse_target("http://127.0.0.1:47125/mcp").unwrap(),
            ("127.0.0.1:47125".into(), "/mcp".into())
        );
        assert_eq!(
            parse_target("http://127.0.0.1:47125").unwrap(),
            ("127.0.0.1:47125".into(), "/".into())
        );
        assert!(parse_target("https://127.0.0.1:47125/mcp").is_err());
        assert!(parse_target("http:///mcp").is_err());
        assert!(parse_target("127.0.0.1:47125/mcp").is_err());
    }

    #[test]
    fn build_http_request_writes_the_bridge_headers_and_body() {
        let body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}";
        let request = build_http_request("127.0.0.1:47125", "/mcp", "tok-123", body);
        assert!(request.starts_with("POST /mcp HTTP/1.1\r\n"));
        assert!(request.contains("\r\nHost: 127.0.0.1:47125\r\n"));
        assert!(request.contains("\r\nAuthorization: Bearer tok-123\r\n"));
        assert!(request.contains("\r\nContent-Type: application/json\r\n"));
        assert!(request.contains("\r\nAccept: application/json, text/event-stream\r\n"));
        assert!(request.contains(&format!("\r\nContent-Length: {}\r\n", body.len())));
        assert!(request.contains("\r\nConnection: close\r\n"));
        assert!(request.ends_with(&format!("\r\n\r\n{body}")));
    }

    #[test]
    fn parse_http_response_reads_status_and_content_length_body() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}trailing";
        let (status, body) = parse_http_response(response).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "{}");

        let (status, body) =
            parse_http_response(b"HTTP/1.1 401 Unauthorized\r\n\n{\"error\":\"nope\"}").unwrap();
        assert_eq!(status, 401);
        assert_eq!(body, "{\"error\":\"nope\"}");

        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\n").is_err());
        assert!(parse_http_response(b"not http\r\n\r\n{}").is_err());
    }

    #[test]
    fn error_line_echoes_the_request_id_or_null() {
        let line = error_line_for(
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}",
            "HTTP 401 from the MCP server",
        );
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["id"], 7);
        assert_eq!(value["error"]["code"], -32000);
        assert_eq!(value["error"]["message"], "HTTP 401 from the MCP server");

        let line = error_line_for(
            "{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"method\":\"ping\"}",
            "could not reach the MCP server at http://127.0.0.1:1/mcp",
        );
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["id"], "abc");

        let line = error_line_for("not json", "HTTP 500 from the MCP server");
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert!(value["id"].is_null());

        let line = error_line_for(
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
            "HTTP 500 from the MCP server",
        );
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert!(value["id"].is_null());
    }

    /// Run one line through the bridge against a one-shot listener that replies
    /// with `response`. Returns the request bytes the server received and the
    /// bridge's stdout text.
    fn bridge_once(input_line: &str, token: &str, response: &str) -> (String, String) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let url = format!("http://{address}/mcp");
        let response = response.to_string();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let received = read_http_message(&mut stream).unwrap();
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
            String::from_utf8(received).unwrap()
        });
        let (host_port, path) = parse_target(&url).unwrap();
        let input = format!("{input_line}\n");
        let mut output = Vec::new();
        bridge_stdio(
            &host_port,
            &path,
            token,
            &url,
            input.as_bytes(),
            &mut output,
        )
        .unwrap();
        let received = server.join().unwrap();
        (received, String::from_utf8(output).unwrap())
    }

    #[test]
    fn bridge_forwards_a_line_and_returns_the_response_body() {
        let request = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}";
        let body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"tools\":[]}}";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let (received, output) = bridge_once(request, "secret-token", &response);
        assert!(received.starts_with("POST /mcp HTTP/1.1\r\n"), "{received}");
        assert!(received.contains("\r\nHost: 127.0.0.1:"), "{received}");
        assert!(
            received.contains("\r\nAuthorization: Bearer secret-token\r\n"),
            "{received}"
        );
        assert!(
            received.contains("\r\nContent-Type: application/json\r\n"),
            "{received}"
        );
        assert!(
            received.contains("\r\nAccept: application/json, text/event-stream\r\n"),
            "{received}"
        );
        assert!(
            received.contains(&format!("\r\nContent-Length: {}\r\n", request.len())),
            "{received}"
        );
        assert!(received.contains("\r\nConnection: close\r\n"), "{received}");
        assert!(
            received.ends_with(&format!("\r\n\r\n{request}")),
            "{received}"
        );
        assert_eq!(output, format!("{body}\n"));
    }

    #[test]
    fn bridge_writes_nothing_for_a_202_notification() {
        let request = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
        let response = "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (received, output) = bridge_once(request, "secret-token", response);
        assert!(received.starts_with("POST /mcp HTTP/1.1\r\n"));
        assert_eq!(output, "");
    }

    #[test]
    fn bridge_writes_an_error_line_when_the_server_rejects_the_token() {
        let request = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}";
        let response =
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (_, output) = bridge_once(request, "secret-token", response);
        let line = output.trim_end_matches('\n');
        assert!(!line.contains('\n'), "one error line: {output}");
        assert!(
            !line.contains("secret-token"),
            "token is never echoed: {output}"
        );
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["id"], 7);
        assert_eq!(value["error"]["code"], -32000);
        assert_eq!(value["error"]["message"], "HTTP 401 from the MCP server");
    }

    #[test]
    fn bridge_skips_blank_lines_and_continues_after_a_transport_error() {
        // The server accepts and closes without a reply, so the bridge reports
        // one error line for the request and still reaches EOF.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            drop(stream);
        });
        let url = format!("http://{address}/mcp");
        let (host_port, path) = parse_target(&url).unwrap();
        let input = "\n   \n{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}\n";
        let mut output = Vec::new();
        bridge_stdio(
            &host_port,
            &path,
            "secret-token",
            &url,
            input.as_bytes(),
            &mut output,
        )
        .unwrap();
        server.join().unwrap();
        let output = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 1, "{output}");
        let value: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(value["id"], 3);
        assert_eq!(value["error"]["code"], -32000);
        let message = value["error"]["message"].as_str().unwrap();
        assert!(
            message.starts_with("could not reach the MCP server at http://127.0.0.1:"),
            "{message}"
        );
        assert!(!output.contains("secret-token"));
    }
}
